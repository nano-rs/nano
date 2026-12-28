// SPDX-License-Identifier: AGPL-3.0-or-later

//! Upgraded $0 Deterministic `OcsfParserIr` Synthesizer (offline baseline + CEGIS counterexample repair).
//! Owned by Worker 3 (`NAN-6005`).

use crate::ir::{
    ActivityRule, BranchMatch, BranchSpec, FieldBinding, FramingSpec, HashAlgo, HostPortPart,
    NamedRegexRule, OcsfParserIr, RouterSpec, StatusRule, TransformOp,
};
use crate::types::{DetectedFormat, Diagnostic, FeedProfile, FieldShapeProfile, SubClusterProfile};
use anyhow::Result;
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};

fn is_ts_shape(f: &FieldShapeProfile) -> bool {
    f.rfc3339_ratio >= 0.5
        || f.utc_space_ts_ratio >= 0.5
        || f.epoch_ms_ratio >= 0.5
        || f.epoch_sec_ratio >= 0.5
        || f.epoch_ns_ratio >= 0.5
}

/// Synthesize a complete [`OcsfParserIr`] deterministically ($0, zero LLM) from a [`FeedProfile`],
/// optionally applying structured diagnostics from a previous CEGIS verification round.
pub fn synthesize_ir_deterministic(
    profile: &FeedProfile,
    source_hint: Option<&str>,
    prior_ir: Option<&OcsfParserIr>,
    prior_diagnostics: &[Diagnostic],
) -> Result<OcsfParserIr> {
    if let (Some(prev), false) = (prior_ir, prior_diagnostics.is_empty()) {
        let upgrading_from_all_base = !prev.router.branches.is_empty()
            && prev.router.branches.iter().all(|b| b.class_uid == 0)
            && prior_diagnostics.iter().any(|d| {
                matches!(
                    d.code.as_str(),
                    "STRUCTURED_APP_MAPPED_TO_BASE"
                        | "ALL_EVENTS_ROUTED_TO_BASE"
                        | "PARSE_RATE_BELOW_THRESHOLD"
                )
            });
        if !upgrading_from_all_base {
            return Ok(repair_ir_from_diagnostics(prev, profile, prior_diagnostics));
        }
    }

    let (source_type, vendor_name, product_name) = infer_source_identity(profile, source_hint);
    let parser_name = format!("{source_type}_ocsf");
    let ocsf_version = crate::contract::OcsfContract::global().version().to_string();

    let is_cisco_asa = matches!(
        profile.format,
        DetectedFormat::Syslog | DetectedFormat::UnstructuredText
    ) && profile.unwrapped_samples.iter().any(|s| {
        s.contains("%ASA-")
            || s.contains("%PIX-")
            || s.contains("%FWSM-")
            || (s.contains("%FTD-") && !s.contains("SrcIP:") && !s.contains("DeviceUUID:"))
    });

    let is_app_kv_log = !is_cisco_asa
        && matches!(profile.format, DetectedFormat::UnstructuredText)
        && profile
            .sub_clusters
            .iter()
            .all(|c| !c.profile_hints.iter().any(|h| h.starts_with("positional_regex:")))
        && is_timestamped_app_kv_log(&profile.unwrapped_samples);

    let unstructured_domain = if !is_cisco_asa
        && !is_app_kv_log
        && matches!(profile.format, DetectedFormat::UnstructuredText)
        && profile
            .sub_clusters
            .iter()
            .all(|c| !c.profile_hints.iter().any(|h| h.starts_with("positional_regex:")))
    {
        synthesize_unstructured_domain_ir(profile)
    } else {
        None
    };

    let syslog_domain = if !is_cisco_asa && matches!(profile.format, DetectedFormat::Syslog) {
        synthesize_syslog_domain_branches(profile)
    } else {
        None
    };

    let app_kv_ts_group = if is_app_kv_log {
        preferred_profiled_ts_group_name(profile)
    } else {
        "timestamp".to_string()
    };

    let regex_templates = if is_cisco_asa && matches!(profile.format, DetectedFormat::UnstructuredText) {
        vec![NamedRegexRule {
            name: "cisco_asa_line".to_string(),
            pattern: r"^(?P<message>%(?:ASA|PIX|FWSM|FTD)-\d+-\d+:.*)$".to_string(),
        }]
    } else if is_app_kv_log {
        vec![NamedRegexRule {
            name: "app_ts_level_kv".to_string(),
            pattern: format!(
                r"^(?P<{app_kv_ts_group}>\d{{4}}-\d{{2}}-\d{{2}}[T ]\d{{2}}:\d{{2}}:\d{{2}}(?:\.\d+)?(?:Z|[+-]\d{{2}}:?\d{{2}})?)\s+(?P<level>TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL)\s+(?:\[(?P<thread>[^\]]+)\]\s+)?(?P<logger>\S+)\s+-\s+(?P<message>[^\r\n]+)"
            ),
        }]
    } else if let Some((ref rules, _)) = unstructured_domain {
        rules.clone()
    } else if matches!(profile.format, DetectedFormat::UnstructuredText) {
        synthesize_unstructured_regex_templates(profile)
    } else if matches!(
        profile.format,
        DetectedFormat::KeyValue | DetectedFormat::JsonOrKv
    ) {
        synthesize_kv_strip_prefix_templates(profile)
    } else {
        Vec::new()
    };

    let mut branches = Vec::new();
    let has_domain_router = is_cisco_asa
        || is_app_kv_log
        || unstructured_domain.is_some()
        || syslog_domain.is_some();
    if is_cisco_asa {
        branches = synthesize_cisco_asa_branches(profile);
    } else if is_app_kv_log {
        branches = synthesize_app_kv_log_branches(profile, &app_kv_ts_group);
    } else if let Some((_, dom_branches)) = unstructured_domain {
        branches = dom_branches;
    } else if let Some(dom_branches) = syslog_domain {
        branches = dom_branches;
    } else if profile.sub_clusters.is_empty() {
        branches.push(default_base_branch());
    } else if profile.sub_clusters.len() == 1
        && profile.discriminator_path.is_none()
        && is_mixed_dns_and_vpcflow_json(&profile.sub_clusters[0])
    {
        branches = synthesize_mixed_dns_and_vpcflow_branches(&profile.sub_clusters[0]);
    } else {
        for (idx, cluster) in profile.sub_clusters.iter().enumerate() {
            branches.push(synthesize_branch(
                profile,
                cluster,
                idx,
                &source_type,
                &vendor_name,
            ));
        }
        branches = merge_equivalent_branches(branches);
    }

    let discriminator_path = if has_domain_router {
        None
    } else if branches.len() > 1
        || branches
            .first()
            .is_some_and(BranchSpec::has_match_criteria)
    {
        profile.discriminator_path.clone()
    } else {
        None
    };
    let discriminator_normalize = if discriminator_path.is_some() {
        profile.discriminator_normalize.clone()
    } else {
        None
    };

    let mut ir = OcsfParserIr {
        parser_name,
        source_type,
        vendor_name,
        product_name,
        ocsf_version,
        framing: FramingSpec {
            envelope: profile.envelope,
            format: profile.format.clone(),
            regex_templates,
        },
        router: RouterSpec {
            discriminator_path,
            discriminator_normalize,
            branches,
        },
        golden_samples: Vec::new(),
    };

    if let Some(prev) = prior_ir {
        match crate::ir::merge_additive_ir(prev, &ir) {
            Ok(merged) => ir = merged,
            Err(err) => {
                tracing::warn!(
                    error = %format!("{err:#}"),
                    "deterministic synthesis additive prior IR merge failed; preserving candidate"
                );
            }
        }
    }

    Ok(ir)
}

fn default_base_branch() -> BranchSpec {
    BranchSpec {
        name: "default".to_string(),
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
        time: None,
        status: None,
        severity_source: None,
        bindings: Vec::new(),
        explicit_profiles: Vec::new(),
    }
}

/// Collapse consecutive/sibling branches with identical class, activity, status, time, and bindings
/// into a single branch using `BranchMatch::EqualsAny` (e.g. CrowdStrike `ProcessRollup2` +
/// `SyntheticProcessRollup2`).
fn is_plain_discriminator_match(b: &BranchSpec) -> bool {
    !b.match_values.is_empty()
        && b.match_conditions.iter().all(|c| {
            matches!(
                c,
                BranchMatch::EqualsAny {
                    field_path: None,
                    ..
                }
            )
        })
}

fn merge_equivalent_branches(branches: Vec<BranchSpec>) -> Vec<BranchSpec> {
    if branches.len() <= 1 {
        return branches;
    }
    let mut merged: Vec<BranchSpec> = Vec::with_capacity(branches.len());
    for branch in branches {
        let same_idx = merged.iter().position(|existing| {
            let net_dev_host_compat = !matches!(existing.class_uid, 4001 | 4002 | 4003)
                || (existing.bindings.iter().any(|x| x.target_path == "device.hostname")
                    == branch.bindings.iter().any(|x| x.target_path == "device.hostname"));
            existing.class_uid != 0
                && is_plain_discriminator_match(existing)
                && is_plain_discriminator_match(&branch)
                && existing.class_uid == branch.class_uid
                && existing.activity == branch.activity
                && existing.time == branch.time
                && existing.status == branch.status
                && existing.severity_source == branch.severity_source
                && net_dev_host_compat
                && crate::ir::bindings_compatible_for_compaction(
                    &existing.bindings,
                    &branch.bindings,
                )
        });
        if let Some(idx) = same_idx {
            let target = &mut merged[idx];
            for mv in branch.match_values {
                if !target.match_values.contains(&mv) {
                    target.match_values.push(mv);
                }
            }
            for bind in branch.bindings {
                if !target
                    .bindings
                    .iter()
                    .any(|b| b.target_path == bind.target_path)
                {
                    target.bindings.push(bind);
                }
            }
            for prof in branch.explicit_profiles {
                if !target.explicit_profiles.contains(&prof) {
                    target.explicit_profiles.push(prof);
                }
            }
            if target.match_values.len() >= 2 {
                let values = target.match_values.clone();
                target.match_conditions = vec![BranchMatch::EqualsAny {
                    values,
                    field_path: None,
                }];
            }
        } else {
            merged.push(branch);
        }
    }
    merged
}

/// Synthesize Cisco ASA `RegexMatch` branches (`%ASA-\d-1130\d{2}` -> `3002`,
/// `%ASA-\d-1110\d{2}` -> `6003` CLI audit, `%ASA-\d-(?:3020|1060|1061)\d{2}` -> `4001`)
/// for Syslog & UnstructuredText ASA streams.
fn synthesize_cisco_asa_branches(profile: &FeedProfile) -> Vec<BranchSpec> {
    let has_auth = profile.unwrapped_samples.iter().any(|s| {
        s.contains("-1130") || s.contains("AAA user authentication")
    });
    let has_cmd = profile.unwrapped_samples.iter().any(|s| {
        s.contains("-1110") || s.contains("executed cmd:")
    });
    let has_net = profile.unwrapped_samples.iter().any(|s| {
        s.contains("-3020")
            || s.contains("-1060")
            || s.contains("-1061")
            || s.contains("Built ")
            || s.contains("Teardown ")
            || s.contains("Deny ")
    });
    let is_syslog = matches!(profile.format, DetectedFormat::Syslog);
    // Double-timestamp relay syslog (`Nov 18 ... 198.51.100.157 2025-11-15T... ciscoasa : %ASA-...`)
    // puts the reporting appliance IP in `relay` and the host label in `hostname`.
    let syslog_ip_field = if is_syslog
        && profile.sub_clusters.iter().any(|c| {
            c.fields.get("relay").is_some_and(|f| f.ip_ratio >= 0.5)
                && c.fields
                    .get("hostname")
                    .is_none_or(|f| f.ip_ratio < 0.5)
        }) {
        "relay"
    } else {
        "hostname"
    };
    let ts_op = if is_syslog {
        Some(TransformOp::ParseTimestamp {
            input: Box::new(TransformOp::Path {
                segments: vec!["timestamp".to_string()],
            }),
            format_hint: None,
        })
    } else {
        None
    };

    let msg_path = || TransformOp::Path {
        segments: vec!["message".to_string()],
    };

    let mut branches = Vec::new();
    if has_auth {
        let (class_name, category_uid, category_name) = class_metadata(3002);
        let mut bindings = Vec::new();
        if is_syslog {
            bindings.push(bind(
                "device.hostname",
                TransformOp::HostnameGuard {
                    input: Box::new(TransformOp::Path {
                        segments: vec!["hostname".to_string()],
                    }),
                },
            ));
            bindings.push(bind(
                "device.ip",
                TransformOp::IpGuard {
                    input: Box::new(TransformOp::Path {
                        segments: vec![syslog_ip_field.to_string()],
                    }),
                },
            ));
        }
        bindings.push(bind("message", msg_path()));
        bindings.push(bind(
            "user.name",
            TransformOp::RegexExtract {
                input: Box::new(msg_path()),
                pattern: r"user\s*=\s*(?P<user>[^\s:;,]+)".to_string(),
                group: "user".to_string(),
            },
        ));
        let has_auth_ip = profile
            .unwrapped_samples
            .iter()
            .any(|s| s.contains("-1130") && (s.contains("user IP") || s.contains(" from ")));
        if has_auth_ip {
            bindings.push(bind(
                "src_endpoint.ip",
                TransformOp::IpGuard {
                    input: Box::new(TransformOp::RegexExtract {
                        input: Box::new(msg_path()),
                        pattern: r"(?:user IP|from)\s*=?\s*(?P<ip>(?:\d{1,3}\.){3}\d{1,3})".to_string(),
                        group: "ip".to_string(),
                    }),
                },
            ));
        }
        bindings.push(bind(
            "service.name",
            TransformOp::Constant {
                value: Value::String("Cisco ASA AAA".to_string()),
            },
        ));
        let status = Some(StatusRule {
            source: TransformOp::RegexExtract {
                input: Box::new(msg_path()),
                pattern: r"authentication\s+(?P<res>Rejected|Successful|Succeeded|Failed)".to_string(),
                group: "res".to_string(),
            },
            failure_values: vec!["rejected".to_string(), "failed".to_string()],
            success_values: vec!["successful".to_string(), "succeeded".to_string()],
            emit_disposition: false,
        });
        branches.push(BranchSpec {
            name: "asa_aaa_auth_3002".to_string(),
            match_values: Vec::new(),
            match_conditions: vec![BranchMatch::RegexMatch {
                pattern: r"%(?:ASA|PIX|FWSM|FTD)-\d-1130\d{2}".to_string(),
                field_path: Some(vec!["message".to_string()]),
            }],
            class_uid: 3002,
            class_name,
            category_uid,
            category_name,
            activity: ActivityRule::Constant {
                activity_id: 1,
                activity_name: "Logon".to_string(),
            },
            time: ts_op.clone(),
            status,
            severity_source: None,
            bindings,
            explicit_profiles: Vec::new(),
        });
    }

    if has_cmd {
        let (class_name, category_uid, category_name) = class_metadata(6003);
        let mut bindings = Vec::new();
        if is_syslog {
            bindings.push(bind(
                "device.hostname",
                TransformOp::HostnameGuard {
                    input: Box::new(TransformOp::Path {
                        segments: vec!["hostname".to_string()],
                    }),
                },
            ));
            bindings.push(bind(
                "device.ip",
                TransformOp::IpGuard {
                    input: Box::new(TransformOp::Path {
                        segments: vec![syslog_ip_field.to_string()],
                    }),
                },
            ));
            bindings.push(bind(
                "src_endpoint.hostname",
                TransformOp::HostnameGuard {
                    input: Box::new(TransformOp::Path {
                        segments: vec!["hostname".to_string()],
                    }),
                },
            ));
            bindings.push(bind(
                "src_endpoint.ip",
                TransformOp::IpGuard {
                    input: Box::new(TransformOp::Path {
                        segments: vec![syslog_ip_field.to_string()],
                    }),
                },
            ));
        }
        bindings.push(bind("message", msg_path()));
        bindings.push(bind(
            "actor.user.name",
            TransformOp::RegexExtract {
                input: Box::new(msg_path()),
                pattern: r"User\s+'(?P<user>[^']+)'".to_string(),
                group: "user".to_string(),
            },
        ));
        bindings.push(bind(
            "api.operation",
            TransformOp::RegexExtract {
                input: Box::new(msg_path()),
                pattern: r"executed (?:cmd:\s*|the ')(?P<cmd>.+?)(?:' command\.?|$)".to_string(),
                group: "cmd".to_string(),
            },
        ));
        bindings.push(bind(
            "api.service.name",
            TransformOp::Constant {
                value: Value::String("Cisco ASA CLI".to_string()),
            },
        ));
        branches.push(BranchSpec {
            name: "asa_cli_cmd_6003".to_string(),
            match_values: Vec::new(),
            match_conditions: vec![BranchMatch::RegexMatch {
                pattern: r"%(?:ASA|PIX|FWSM|FTD)-\d-1110\d{2}|executed cmd:".to_string(),
                field_path: Some(vec!["message".to_string()]),
            }],
            class_uid: 6003,
            class_name,
            category_uid,
            category_name,
            activity: ActivityRule::Constant {
                activity_id: 2,
                activity_name: "Read".to_string(),
            },
            time: ts_op.clone(),
            status: None,
            severity_source: None,
            bindings,
            explicit_profiles: Vec::new(),
        });
    }

    if has_net || branches.is_empty() {
        let (class_name, category_uid, category_name) = class_metadata(4001);
        let mut bindings = Vec::new();
        if is_syslog {
            bindings.push(bind(
                "device.hostname",
                TransformOp::HostnameGuard {
                    input: Box::new(TransformOp::Path {
                        segments: vec!["hostname".to_string()],
                    }),
                },
            ));
            bindings.push(bind(
                "device.ip",
                TransformOp::IpGuard {
                    input: Box::new(TransformOp::Path {
                        segments: vec![syslog_ip_field.to_string()],
                    }),
                },
            ));
        }
        bindings.push(bind("message", msg_path()));
        bindings.push(bind(
            "connection_info.protocol_name",
            TransformOp::Lowercase {
                input: Box::new(TransformOp::RegexExtract {
                    input: Box::new(msg_path()),
                    pattern: r"(?i)\b(?P<proto>tcp|udp|icmp)\b".to_string(),
                    group: "proto".to_string(),
                }),
            },
        ));
        bindings.push(bind(
            "dst_endpoint.ip",
            TransformOp::IpGuard {
                input: Box::new(TransformOp::RegexExtract {
                    input: Box::new(msg_path()),
                    pattern: r"(?:for|dst)\s+[^:\s]+:(?P<ip>(?:\d{1,3}\.){3}\d{1,3})/(?P<port>\d+)"
                        .to_string(),
                    group: "ip".to_string(),
                }),
            },
        ));
        bindings.push(bind(
            "dst_endpoint.port",
            TransformOp::ToInt {
                input: Box::new(TransformOp::RegexExtract {
                    input: Box::new(msg_path()),
                    pattern: r"(?:for|dst)\s+[^:\s]+:(?P<ip>(?:\d{1,3}\.){3}\d{1,3})/(?P<port>\d+)"
                        .to_string(),
                    group: "port".to_string(),
                }),
            },
        ));
        bindings.push(bind(
            "src_endpoint.ip",
            TransformOp::IpGuard {
                input: Box::new(TransformOp::RegexExtract {
                    input: Box::new(msg_path()),
                    pattern: r"(?:to|src)\s+[^:\s]+:(?P<ip>(?:\d{1,3}\.){3}\d{1,3})/(?P<port>\d+)"
                        .to_string(),
                    group: "ip".to_string(),
                }),
            },
        ));
        bindings.push(bind(
            "src_endpoint.port",
            TransformOp::ToInt {
                input: Box::new(TransformOp::RegexExtract {
                    input: Box::new(msg_path()),
                    pattern: r"(?:to|src)\s+[^:\s]+:(?P<ip>(?:\d{1,3}\.){3}\d{1,3})/(?P<port>\d+)"
                        .to_string(),
                    group: "port".to_string(),
                }),
            },
        ));
        let status = Some(StatusRule {
            source: TransformOp::RegexExtract {
                input: Box::new(msg_path()),
                pattern: r"(?i)\b(?P<act>Built|Teardown|Deny|Denied)\b".to_string(),
                group: "act".to_string(),
            },
            failure_values: vec!["deny".to_string(), "denied".to_string()],
            success_values: vec!["built".to_string(), "teardown".to_string()],
            emit_disposition: true,
        });
        branches.push(BranchSpec {
            name: "asa_network_4001".to_string(),
            match_values: Vec::new(),
            match_conditions: vec![BranchMatch::RegexMatch {
                pattern: r"%(?:ASA|PIX|FWSM|FTD)-\d-(?:3020\d{2}|1060\d{2}|1061\d{2}|3050\d{2}|3130\d{2}|4000\d{2})".to_string(),
                field_path: Some(vec!["message".to_string()]),
            }],
            class_uid: 4001,
            class_name,
            category_uid,
            category_name,
            activity: ActivityRule::Constant {
                activity_id: 6,
                activity_name: "Traffic".to_string(),
            },
            time: ts_op,
            status,
            severity_source: None,
            bindings,
            explicit_profiles: Vec::new(),
        });
    }

    branches
}

/// Synthesize clean domain branches for Syslog streams whose payload lives in `message`
/// (strongSwan/charon IPsec, SSH honeypot `ACCEPT/CLOSE host=`, hypervisor shell/Hostd CLI & login).
fn synthesize_syslog_domain_branches(profile: &FeedProfile) -> Option<Vec<BranchSpec>> {
    let samples = &profile.unwrapped_samples;
    if samples.is_empty() {
        return None;
    }
    let ts_op = Some(TransformOp::ParseTimestamp {
        input: Box::new(TransformOp::Path {
            segments: vec!["timestamp".to_string()],
        }),
        format_hint: None,
    });
    let msg_path = || TransformOp::Path {
        segments: vec!["message".to_string()],
    };
    let host_path = || TransformOp::Path {
        segments: vec!["hostname".to_string()],
    };

    // 1. strongSwan / charon IPsec IKE syslog -> 4001 Network Activity
    let is_ipsec = samples.iter().any(|s| {
        s.contains("IKE_AUTH")
            || s.contains("IKE_SA_INIT")
            || s.contains("peer configs matching")
            || s.contains("selected proposal: IKE:")
    });
    if is_ipsec {
        let (class_name, category_uid, category_name) = class_metadata(4001);
        let mut bindings = vec![
            bind(
                "device.hostname",
                TransformOp::HostnameGuard {
                    input: Box::new(host_path()),
                },
            ),
            bind(
                "src_endpoint.hostname",
                TransformOp::HostnameGuard {
                    input: Box::new(host_path()),
                },
            ),
            bind(
                "src_endpoint.ip",
                TransformOp::IpGuard {
                    input: Box::new(TransformOp::RegexExtract {
                        input: Box::new(msg_path()),
                        pattern: r"matching\s+(?P<ip>[0-9a-fA-F.:]+)".to_string(),
                        group: "ip".to_string(),
                    }),
                },
            ),
            bind(
                "dst_endpoint.ip",
                TransformOp::IpGuard {
                    input: Box::new(TransformOp::RegexExtract {
                        input: Box::new(msg_path()),
                        pattern: r"\.\.\.(?P<ip>[0-9a-fA-F.:]+)".to_string(),
                        group: "ip".to_string(),
                    }),
                },
            ),
            bind(
                "connection_info.protocol_name",
                TransformOp::Constant {
                    value: Value::String("ike".to_string()),
                },
            ),
            bind(
                "connection_info.uid",
                TransformOp::RegexExtract {
                    input: Box::new(msg_path()),
                    pattern: r"<(?P<uid>[^>]+)>".to_string(),
                    group: "uid".to_string(),
                },
            ),
            bind(
                "app_name",
                TransformOp::Path {
                    segments: vec!["appname".to_string()],
                },
            ),
            bind("message", msg_path()),
        ];
        if samples.iter().any(|s| s.contains("selected proposal:")) {
            bindings.push(bind(
                "tls.cipher",
                TransformOp::RegexExtract {
                    input: Box::new(msg_path()),
                    pattern: r"selected proposal:\s*(?P<prop>\S+)".to_string(),
                    group: "prop".to_string(),
                },
            ));
        }
        return Some(vec![BranchSpec {
            name: "syslog_ipsec_4001".to_string(),
            match_values: Vec::new(),
            match_conditions: Vec::new(),
            class_uid: 4001,
            class_name,
            category_uid,
            category_name,
            activity: ActivityRule::Constant {
                activity_id: 1,
                activity_name: "Open".to_string(),
            },
            time: ts_op,
            status: None,
            severity_source: Some(TransformOp::Path {
                segments: vec!["severity".to_string()],
            }),
            bindings,
            explicit_profiles: Vec::new(),
        }]);
    }

    // 2. TCP/SSH tarpit / connection-only KV-in-syslog `ACCEPT host=... port=...` / `CLOSE host=... port=...` -> 4001
    //    (No username exists in tarpit connection events; emit genuine Network Activity 4001 with
    //    IP/port/bytes extracted reliably. Note: `parse_syslog` splits IPv6 `host=::ffff:...` /
    //    `host=2001:db8:...` at the first colon into `appname` + `message`, swallowing the `:`,
    //    so joining `appname` and `message` with `":"` restores the exact IPv6 address!)
    let is_honeypot_kv = samples.iter().any(|s| {
        (s.contains("ACCEPT host=") || s.contains("CLOSE host=")) && s.contains("port=")
    });
    if is_honeypot_kv {
        let (class_name, category_uid, category_name) = class_metadata(4001);
        let has_field = |k: &str| profile.sub_clusters.iter().any(|c| c.fields.contains_key(k));
        let kv_colon_line = || TransformOp::Concat {
            parts: vec![
                TransformOp::Path {
                    segments: vec!["appname".to_string()],
                },
                msg_path(),
            ],
            separator: ":".to_string(),
        };
        let mut bindings = vec![
            bind(
                "src_endpoint.ip",
                TransformOp::IpGuard {
                    input: Box::new(TransformOp::RegexExtract {
                        input: Box::new(kv_colon_line()),
                        pattern: r"\bhost=(?:::ffff:)?(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]+)"
                            .to_string(),
                        group: "ip".to_string(),
                    }),
                },
            ),
            bind(
                "src_endpoint.port",
                TransformOp::ToInt {
                    input: Box::new(if has_field("port") {
                        TransformOp::Path {
                            segments: vec!["port".to_string()],
                        }
                    } else {
                        TransformOp::RegexExtract {
                            input: Box::new(kv_colon_line()),
                            pattern: r"\bport=(?P<port>\d+)".to_string(),
                            group: "port".to_string(),
                        }
                    }),
                },
            ),
            bind(
                "connection_info.protocol_name",
                TransformOp::Constant {
                    value: Value::String("tcp".to_string()),
                },
            ),
            bind("message", kv_colon_line()),
        ];
        if has_field("bytes") || samples.iter().any(|s| s.contains("bytes=")) {
            bindings.push(bind(
                "traffic.bytes",
                TransformOp::ToInt {
                    input: Box::new(if has_field("bytes") {
                        TransformOp::Path {
                            segments: vec!["bytes".to_string()],
                        }
                    } else {
                        TransformOp::RegexExtract {
                            input: Box::new(kv_colon_line()),
                            pattern: r"\bbytes=(?P<bytes>\d+)".to_string(),
                            group: "bytes".to_string(),
                        }
                    }),
                },
            ));
        }
        if has_field("time") {
            bindings.push(bind(
                "duration",
                TransformOp::ToInt {
                    input: Box::new(TransformOp::Path {
                        segments: vec!["time".to_string()],
                    }),
                },
            ));
        }
        let mut act_cases = BTreeMap::new();
        act_cases.insert("accept".to_string(), (1, "Open".to_string()));
        act_cases.insert("close".to_string(), (2, "Close".to_string()));

        // Default branch for non-connection daemon/startup config lines (e.g. `BindFamily IPv4 Mapped IPv6`,
        // `Delay 10000`) so they preserve their parsed timestamp (`time > 0`) and reconstruct the clean
        // message without leaking bogus `hostname: "BindFamily", appname: "IPv4"` into unmapped.
        let startup_msg = TransformOp::Concat {
            parts: vec![
                host_path(),
                TransformOp::Path {
                    segments: vec!["appname".to_string()],
                },
                msg_path(),
            ],
            separator: " ".to_string(),
        };
        let startup_base_branch = BranchSpec {
            name: "syslog_tarpit_daemon_info_0".to_string(),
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
            time: ts_op.clone(),
            status: None,
            severity_source: None,
            bindings: vec![bind("message", startup_msg)],
            explicit_profiles: Vec::new(),
        };

        return Some(vec![
            BranchSpec {
                name: "syslog_tarpit_net_4001".to_string(),
                match_values: Vec::new(),
                match_conditions: vec![BranchMatch::RegexMatch {
                    pattern: r"\bport=\d+".to_string(),
                    field_path: Some(vec!["message".to_string()]),
                }],
                class_uid: 4001,
                class_name,
                category_uid,
                category_name,
                activity: ActivityRule::Mapped {
                    source: host_path(),
                    cases: act_cases,
                    default_id: 99,
                    default_name: "Other".to_string(),
                },
                time: ts_op,
                status: Some(StatusRule {
                    source: host_path(),
                    failure_values: vec!["deny".to_string(), "reject".to_string()],
                    success_values: vec!["accept".to_string(), "close".to_string()],
                    emit_disposition: false,
                }),
                severity_source: None,
                bindings,
                explicit_profiles: Vec::new(),
            },
            startup_base_branch,
        ]);
    }

    // 2b. Arrow-tuple firewall syslog (`proto TCP/UDP, <src_ip>:<src_port>-><dst_ip>:<dst_port>`)
    //     optionally interleaved with system login failure lines -> 4001 Network + 3002 Auth
    let arrow_flow_hits = samples
        .iter()
        .filter(|s| s.contains("->") && (s.contains("proto TCP") || s.contains("proto UDP") || s.contains("proto ICMP")))
        .count();
    if arrow_flow_hits * 2 >= samples.len() {
        let mut branches = Vec::new();
        let has_login = samples
            .iter()
            .any(|s| s.contains("login failure") || s.contains("logged in"));
        if has_login {
            let (cn3, cu3, cat3) = class_metadata(3002);
            branches.push(BranchSpec {
                name: "syslog_fw_login_3002".to_string(),
                match_values: Vec::new(),
                match_conditions: vec![BranchMatch::RegexMatch {
                    pattern: r"(?i)\blogin\s+(?:failure|failed|succeeded)|logged\s+in\b".to_string(),
                    field_path: Some(vec!["message".to_string()]),
                }],
                class_uid: 3002,
                class_name: cn3,
                category_uid: cu3,
                category_name: cat3,
                activity: ActivityRule::Constant {
                    activity_id: 1,
                    activity_name: "Logon".to_string(),
                },
                time: ts_op.clone(),
                status: Some(StatusRule {
                    source: TransformOp::RegexExtract {
                        input: Box::new(msg_path()),
                        pattern: r"(?i)\b(?P<res>failure|failed|succeeded|logged in)\b".to_string(),
                        group: "res".to_string(),
                    },
                    failure_values: vec!["failure".to_string(), "failed".to_string()],
                    success_values: vec!["succeeded".to_string(), "logged in".to_string()],
                    emit_disposition: false,
                }),
                severity_source: None,
                bindings: vec![
                    bind(
                        "device.hostname",
                        TransformOp::HostnameGuard {
                            input: Box::new(host_path()),
                        },
                    ),
                    bind(
                        "device.ip",
                        TransformOp::IpGuard {
                            input: Box::new(host_path()),
                        },
                    ),
                    bind(
                        "user.name",
                        TransformOp::RegexExtract {
                            input: Box::new(msg_path()),
                            pattern: r"(?i)\bfor\s+user\s+(?P<u>\S+)".to_string(),
                            group: "u".to_string(),
                        },
                    ),
                    bind(
                        "src_endpoint.ip",
                        TransformOp::IpGuard {
                            input: Box::new(TransformOp::RegexExtract {
                                input: Box::new(msg_path()),
                                pattern: r"\bfrom\s+(?P<ip>[0-9a-fA-F.:]+)".to_string(),
                                group: "ip".to_string(),
                            }),
                        },
                    ),
                    bind(
                        "service.name",
                        TransformOp::RegexExtract {
                            input: Box::new(msg_path()),
                            pattern: r"\bvia\s+(?P<svc>\S+)".to_string(),
                            group: "svc".to_string(),
                        },
                    ),
                    bind("message", msg_path()),
                ],
                explicit_profiles: Vec::new(),
            });
        }
        let (cn4, cu4, cat4) = class_metadata(4001);
        let mut net_bindings = vec![
            bind(
                "device.hostname",
                TransformOp::HostnameGuard {
                    input: Box::new(host_path()),
                },
            ),
            bind(
                "device.ip",
                TransformOp::IpGuard {
                    input: Box::new(host_path()),
                },
            ),
            bind(
                "src_endpoint.ip",
                TransformOp::IpGuard {
                    input: Box::new(TransformOp::RegexExtract {
                        input: Box::new(msg_path()),
                        pattern: r"(?P<sip>\[[0-9a-fA-F:]+\]|(?:\d{1,3}\.){3}\d{1,3}):\d+->".to_string(),
                        group: "sip".to_string(),
                    }),
                },
            ),
            bind(
                "src_endpoint.port",
                TransformOp::ToInt {
                    input: Box::new(TransformOp::RegexExtract {
                        input: Box::new(msg_path()),
                        pattern: r"(?:\[[0-9a-fA-F:]+\]|(?:\d{1,3}\.){3}\d{1,3}):(?P<sp>\d+)->".to_string(),
                        group: "sp".to_string(),
                    }),
                },
            ),
            bind(
                "dst_endpoint.ip",
                TransformOp::IpGuard {
                    input: Box::new(TransformOp::RegexExtract {
                        input: Box::new(msg_path()),
                        pattern: r"->(?P<dip>\[[0-9a-fA-F:]+\]|(?:\d{1,3}\.){3}\d{1,3}):\d+".to_string(),
                        group: "dip".to_string(),
                    }),
                },
            ),
            bind(
                "dst_endpoint.port",
                TransformOp::ToInt {
                    input: Box::new(TransformOp::RegexExtract {
                        input: Box::new(msg_path()),
                        pattern: r"->(?:\[[0-9a-fA-F:]+\]|(?:\d{1,3}\.){3}\d{1,3}):(?P<dp>\d+)".to_string(),
                        group: "dp".to_string(),
                    }),
                },
            ),
            bind(
                "connection_info.protocol_name",
                TransformOp::Lowercase {
                    input: Box::new(TransformOp::RegexExtract {
                        input: Box::new(msg_path()),
                        pattern: r"\bproto\s+(?P<proto>[A-Za-z0-9]+)".to_string(),
                        group: "proto".to_string(),
                    }),
                },
            ),
            bind(
                "src_endpoint.interface_name",
                TransformOp::RegexExtract {
                    input: Box::new(msg_path()),
                    pattern: r"\bin:(?P<inif>[^\s,]+)".to_string(),
                    group: "inif".to_string(),
                },
            ),
            bind(
                "traffic.bytes",
                TransformOp::ToInt {
                    input: Box::new(TransformOp::RegexExtract {
                        input: Box::new(msg_path()),
                        pattern: r"\blen\s+(?P<len>\d+)".to_string(),
                        group: "len".to_string(),
                    }),
                },
            ),
            bind("message", msg_path()),
        ];
        if samples.iter().any(|s| s.contains("src-mac ")) {
            net_bindings.push(bind(
                "src_endpoint.mac",
                TransformOp::RegexExtract {
                    input: Box::new(msg_path()),
                    pattern: r"\bsrc-mac\s+(?P<mac>[0-9a-fA-F:]{17})".to_string(),
                    group: "mac".to_string(),
                },
            ));
        }
        branches.push(BranchSpec {
            name: "syslog_fw_arrow_4001".to_string(),
            match_values: Vec::new(),
            match_conditions: vec![BranchMatch::RegexMatch {
                pattern: r"->".to_string(),
                field_path: Some(vec!["message".to_string()]),
            }],
            class_uid: 4001,
            class_name: cn4,
            category_uid: cu4,
            category_name: cat4,
            activity: ActivityRule::Constant {
                activity_id: 6,
                activity_name: "Traffic".to_string(),
            },
            time: ts_op,
            status: Some(StatusRule {
                source: TransformOp::RegexExtract {
                    input: Box::new(msg_path()),
                    pattern: r"(?i)\b(?P<act>drop|deny|reject|block|accept|allow)\b".to_string(),
                    group: "act".to_string(),
                },
                failure_values: vec![
                    "drop".to_string(),
                    "deny".to_string(),
                    "reject".to_string(),
                    "block".to_string(),
                ],
                success_values: vec!["accept".to_string(), "allow".to_string()],
                emit_disposition: true,
            }),
            severity_source: None,
            bindings: net_bindings,
            explicit_profiles: Vec::new(),
        });
        return Some(branches);
    }

    // 3. Hypervisor / ESXi shell + Hostd management syslog -> 6003 API Activity
    //    Only trigger this legacy 2-pattern ESXi handler on pure Hostd-login/shell-only feeds;
    //    mixed ESXi feeds containing `Cannot login` / `logged out` / `sshd[` / `vobd[` are
    //    structured generically by Stage-1/Stage-3 Step 7e into full 6/6 OCSF events!
    let is_esxi_mgmt = (samples.iter().any(|s| s.contains("esxcli "))
        || (samples.iter().any(|s| s.contains("Hostd["))
            && samples.iter().any(|s| s.contains("logged in as "))))
        && !samples.iter().any(|s| {
            s.contains("Cannot login") || s.contains("sshd[") || s.contains("vobd[")
        });
    if is_esxi_mgmt {
        let (class_name, category_uid, category_name) = class_metadata(6003);
        let mut branches = Vec::new();
        // Match Hostd user login events FIRST so numeric PIDs (`Hostd[263192]:`) never match shell branch.
        branches.push(BranchSpec {
            name: "syslog_esxi_hostd_6003".to_string(),
            match_values: Vec::new(),
            match_conditions: vec![BranchMatch::RegexMatch {
                pattern: r"User\s+\S+@\S+\s+logged in".to_string(),
                field_path: Some(vec!["message".to_string()]),
            }],
            class_uid: 6003,
            class_name: class_name.clone(),
            category_uid,
            category_name: category_name.clone(),
            activity: ActivityRule::Constant {
                activity_id: 1,
                activity_name: "Create".to_string(),
            },
            time: ts_op.clone(),
            status: Some(StatusRule {
                source: TransformOp::Constant {
                    value: Value::String("success".to_string()),
                },
                failure_values: vec!["failed".to_string()],
                success_values: vec!["success".to_string()],
                emit_disposition: false,
            }),
            severity_source: None,
            bindings: vec![
                bind(
                    "device.hostname",
                    TransformOp::HostnameGuard {
                        input: Box::new(host_path()),
                    },
                ),
                bind(
                    "actor.user.name",
                    TransformOp::RegexExtract {
                        input: Box::new(msg_path()),
                        pattern: r"User\s+(?P<user>[^@\s]+)@".to_string(),
                        group: "user".to_string(),
                    },
                ),
                bind(
                    "src_endpoint.ip",
                    TransformOp::IpGuard {
                        input: Box::new(TransformOp::RegexExtract {
                            input: Box::new(msg_path()),
                            pattern: r"User\s+[^@\s]+@(?P<ip>[0-9a-fA-F.:]+)".to_string(),
                            group: "ip".to_string(),
                        }),
                    },
                ),
                bind(
                    "http_request.user_agent",
                    TransformOp::RegexExtract {
                        input: Box::new(msg_path()),
                        pattern: r"logged in as\s+(?P<ua>.+)$".to_string(),
                        group: "ua".to_string(),
                    },
                ),
                bind(
                    "api.operation",
                    TransformOp::Constant {
                        value: Value::String("UserLogin".to_string()),
                    },
                ),
                bind(
                    "api.service.name",
                    TransformOp::Constant {
                        value: Value::String("Hostd".to_string()),
                    },
                ),
                bind("message", msg_path()),
            ],
            explicit_profiles: Vec::new(),
        });
        branches.push(BranchSpec {
            name: "syslog_esxi_shell_6003".to_string(),
            match_values: Vec::new(),
            match_conditions: vec![BranchMatch::RegexMatch {
                pattern: r"(?:^|\s)\[[a-zA-Z_][a-zA-Z0-9_.-]*\]:\s+\S+".to_string(),
                field_path: Some(vec!["message".to_string()]),
            }],
            class_uid: 6003,
            class_name,
            category_uid,
            category_name,
            activity: ActivityRule::Constant {
                activity_id: 2,
                activity_name: "Read".to_string(),
            },
            time: ts_op,
            status: None,
            severity_source: None,
            bindings: vec![
                bind(
                    "device.hostname",
                    TransformOp::HostnameGuard {
                        input: Box::new(host_path()),
                    },
                ),
                bind(
                    "src_endpoint.hostname",
                    TransformOp::HostnameGuard {
                        input: Box::new(host_path()),
                    },
                ),
                bind(
                    "actor.user.name",
                    TransformOp::RegexExtract {
                        input: Box::new(msg_path()),
                        pattern: r"(?:^|\s)\[(?P<user>[a-zA-Z_][a-zA-Z0-9_.-]*)\]:\s+".to_string(),
                        group: "user".to_string(),
                    },
                ),
                bind(
                    "api.operation",
                    TransformOp::RegexExtract {
                        input: Box::new(msg_path()),
                        pattern: r"(?:^|\s)\[[a-zA-Z_][a-zA-Z0-9_.-]*\]:\s+(?P<cmd>.+)$".to_string(),
                        group: "cmd".to_string(),
                    },
                ),
                bind(
                    "api.service.name",
                    TransformOp::Constant {
                        value: Value::String("esxi-shell".to_string()),
                    },
                ),
                bind("message", msg_path()),
            ],
            explicit_profiles: Vec::new(),
        });
        return Some(branches);
    }

    None
}

/// Choose the single-segment timestamp capture group name that aligns with the Stage-1 profiled
/// timestamp field (e.g. `slot_1` from Drain mining or `timestamp`) so custom unstructured regex
/// templates stay consistent with `FeedProfile` field names.
fn preferred_profiled_ts_group_name(profile: &FeedProfile) -> String {
    let is_safe_group = |f: &FieldShapeProfile| -> bool {
        f.path_segments.len() == 1
            && f.non_empty_count > 0
            && !f.path.is_empty()
            && f.path
                .bytes()
                .enumerate()
                .all(|(i, b)| (i > 0 && b.is_ascii_digit()) || b.is_ascii_alphabetic() || b == b'_')
            && !matches!(
                f.path.as_str(),
                "level"
                    | "thread"
                    | "logger"
                    | "message"
                    | "module"
                    | "client_ip"
                    | "client_port"
                    | "client_host"
                    | "user"
                    | "method"
                    | "path"
                    | "status"
                    | "kv"
                    | "sender"
                    | "helo"
                    | "auth_mech"
                    | "tls_info"
                    | "bytes"
                    | "referer"
                    | "ua"
                    | "proto"
                    | "qname"
                    | "qtype"
                    | "qclass"
                    | "view"
                    | "flags"
                    | "server_ip"
                    | "src_ip"
                    | "ip"
                    | "port"
                    | "pid"
                    | "proc"
                    | "host"
                    | "hostname"
                    | "event_uid"
                    | "scope"
                    | "service"
                    | "target"
                    | "reason"
            )
    };
    let looks_like_date_or_time_token = |f: &FieldShapeProfile| -> bool {
        static RE_DATE_OR_TIME: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        let re = RE_DATE_OR_TIME.get_or_init(|| {
            regex::Regex::new(r"(?:\d{4}[-/]\d{2}[-/]\d{2}|\d{2}:\d{2}:\d{2})")
                .expect("valid date/time probe regex")
        });
        f.sample_values.iter().any(|v| re.is_match(v))
    };

    // Priority 1: full timestamp-shaped profiled field
    for c in &profile.sub_clusters {
        for f in c.fields.values() {
            if is_safe_group(f) && crate::contract_binder::is_valid_timestamp_shaped(f) {
                return f.path.clone();
            }
        }
    }
    // Priority 2: Drain-split date slot (`YYYY-MM-DD` where whitespace split date + time)
    for c in &profile.sub_clusters {
        for f in c.fields.values() {
            if is_safe_group(f) && f.date_only_ratio >= 0.5 {
                return f.path.clone();
            }
        }
    }
    // Priority 3: Drain-split time-of-day slot
    for c in &profile.sub_clusters {
        for f in c.fields.values() {
            if is_safe_group(f) && f.time_only_ratio >= 0.5 {
                return f.path.clone();
            }
        }
    }
    // Priority 4: bracketed/prefixed date/time token slot (e.g. `[2024-03-07`)
    for c in &profile.sub_clusters {
        for f in c.fields.values() {
            if is_safe_group(f) && looks_like_date_or_time_token(f) {
                return f.path.clone();
            }
        }
    }
    "timestamp".to_string()
}

/// Synthesize universal regex templates + OCSF branches for well-known unstructured server log
/// grammars (mixed Apache/Nginx/Proxy access+error, BIND9 DNS, Exim SMTP/auth, MySQL/MariaDB auth,
/// Elixir/Supavisor time-KV, bracketed `[ts][module][LEVEL]`, epoch-prefixed auth, Go auth logs).
fn synthesize_unstructured_domain_ir(
    profile: &FeedProfile,
) -> Option<(Vec<NamedRegexRule>, Vec<BranchSpec>)> {
    let lines: Vec<&str> = profile
        .unwrapped_samples
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if lines.is_empty() {
        return None;
    }
    let min_hits = (lines.len() + 1) / 2;
    let ts_group = preferred_profiled_ts_group_name(profile);

    let path_p = |name: &str| TransformOp::Path {
        segments: vec![name.to_string()],
    };
    let ts_path = || {
        Some(TransformOp::ParseTimestamp {
            input: Box::new(path_p(&ts_group)),
            format_hint: None,
        })
    };
    let rename_ts_group = |pat: &str| -> String {
        if ts_group == "timestamp" {
            pat.to_string()
        } else {
            pat.replace("(?P<timestamp>", &format!("(?P<{ts_group}>"))
        }
    };

    // 1. Mixed Web Server Access / Reverse-Proxy / Error logs (CLF/vhost, NPM, NPMplus, Nginx error, Apache error)
    let web_patterns: [(&str, &str); 5] = [
        (
            "web_access_clf",
            r#"^(?:(?P<vhost>\S+)\s+)?(?P<client_ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<timestamp>[^\]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<uri>\S+)(?:\s+HTTP/(?P<http_ver>[^"]+))?"\s+(?P<status>\d{3})\s+(?P<bytes>\d+|-)(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?"#,
        ),
        (
            "web_npm_access",
            r#"^\[(?P<timestamp>[^\]]+)\]\s+(?:-\s+)?(?P<status>\d{3})\s+(?:\d{3}\s+)?-\s+(?P<method>[A-Z]+)\s+(?P<scheme>https?)\s+(?P<host>\S+)\s+"(?P<uri>[^"]*)"\s+\[Client\s+(?P<client_ip>[^\]]+)\]\s+\[Length\s+(?P<bytes>\d+|-)\](?:\s+\[Gzip\s+[^\]]*\])?(?:\s+\[Sent-to\s+(?P<upstream>[^\]]+)\])?(?:\s+"(?P<user_agent>[^"]*)")?(?:\s+"(?P<referer>[^"]*)")?"#,
        ),
        (
            "web_npmplus_access",
            r#"^\[(?P<timestamp>[^\]]+)\]\s+(?P<host>\S+)\s+(?P<client_ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]+)\s+(?P<duration>[\d.]+)\s+"(?P<method>[A-Z]+)\s+(?P<uri>\S+)(?:\s+HTTP/(?P<http_ver>[^"]+))?"\s+(?P<status>\d{3})\s+(?P<bytes>\d+)\s+\d+\s+(?P<referer>\S+)\s+(?P<user_agent>.+)$"#,
        ),
        (
            "web_nginx_error",
            r#"^(?P<timestamp>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+\[(?P<level>\w+)\]\s+\d+#\d+:\s+(?:\*\d+\s+)?(?P<message>.*?),\s*client:\s*(?P<client_ip>[^,\s]+)(?:,\s*server:\s*(?P<host>[^,\s]+))?(?:,\s*request:\s*"(?P<method>[A-Z]+)\s+(?P<uri>[^\s"]+)(?:\s+HTTP/(?P<http_ver>[^"]+))?")?(?:,\s*upstream:\s*"(?P<upstream>[^"]+)")?(?:,\s*host:\s*"(?P<req_host>[^"]+)")?"#,
        ),
        (
            "web_apache_error",
            r"^\[(?P<timestamp>[A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+\d{4})\]\s+\[(?P<module>[^:\]]*):(?P<level>[^\]]+)\](?:\s+\[pid\s+\d+(?::tid\s+\d+)?\])?\s+(?:.*?)\[client\s+(?P<client_addr>[^\]]+)\]\s+(?P<message>.+)$",
        ),
    ];
    let compiled_web: Vec<(&str, &str, regex::Regex)> = web_patterns
        .iter()
        .filter_map(|(n, p)| regex::Regex::new(p).ok().map(|re| (*n, *p, re)))
        .collect();
    let web_hits = lines
        .iter()
        .filter(|l| compiled_web.iter().any(|(_, _, re)| re.is_match(l)))
        .count();
    let is_app_auth_prose = profile.sub_clusters.iter().any(|c| {
        c.profile_hints.iter().any(|h| h == "app_security_prose")
            && c.fields.contains_key("auth_status")
    });
    if web_hits >= min_hits && !is_app_auth_prose {
        let mut rules = Vec::new();
        for (n, p, re) in &compiled_web {
            if lines.iter().any(|l| re.is_match(l)) {
                rules.push(NamedRegexRule {
                    name: (*n).to_string(),
                    pattern: rename_ts_group(p),
                });
            }
        }
        let (class_name, category_uid, category_name) = class_metadata(4002);
        let client_coalesce = TransformOp::Coalesce {
            paths: vec![vec!["client_ip".to_string()], vec!["client_addr".to_string()]],
        };
        let host_coalesce = TransformOp::Coalesce {
            paths: vec![
                vec!["host".to_string()],
                vec!["req_host".to_string()],
                vec!["vhost".to_string()],
            ],
        };
        let bindings = vec![
            bind(
                "src_endpoint.ip",
                TransformOp::IpGuard {
                    input: Box::new(TransformOp::SplitHostPort {
                        input: Box::new(client_coalesce),
                        part: HostPortPart::Host,
                    }),
                },
            ),
            bind(
                "src_endpoint.port",
                TransformOp::SplitHostPort {
                    input: Box::new(path_p("client_addr")),
                    part: HostPortPart::Port,
                },
            ),
            bind(
                "dst_endpoint.hostname",
                TransformOp::HostnameGuard {
                    input: Box::new(host_coalesce.clone()),
                },
            ),
            bind(
                "http_request.url.hostname",
                TransformOp::HostnameGuard {
                    input: Box::new(host_coalesce),
                },
            ),
            bind("http_request.http_method", path_p("method")),
            bind("http_request.url.path", path_p("uri")),
            bind("http_request.url.scheme", path_p("scheme")),
            bind("http_request.version", path_p("http_ver")),
            bind("http_request.user_agent", path_p("user_agent")),
            bind("http_request.referrer", path_p("referer")),
            bind(
                "http_response.code",
                TransformOp::ToInt {
                    input: Box::new(path_p("status")),
                },
            ),
            bind(
                "http_response.length",
                TransformOp::ToInt {
                    input: Box::new(path_p("bytes")),
                },
            ),
            bind("http_response.message", path_p("message")),
            bind("actor.user.name", path_p("user")),
            bind("message", path_p("message")),
        ];
        return Some((
            rules,
            vec![BranchSpec {
                name: "web_http_4002".to_string(),
                match_values: Vec::new(),
                match_conditions: Vec::new(),
                class_uid: 4002,
                class_name,
                category_uid,
                category_name,
                activity: http_method_activity_rule(path_p("method")),
                time: ts_path(),
                status: Some(http_code_status_rule(path_p("status"))),
                severity_source: Some(path_p("level")),
                bindings,
                explicit_profiles: Vec::new(),
            }],
        ));
    }

    // 2. BIND9 DNS text log -> 4003 DNS Activity
    let bind9_pat = r"^(?P<timestamp>\d{2}-[A-Z][a-z]{2}-\d{4}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+(?:(?P<category>[a-z-]+):\s+)?(?:(?P<level>info|error|warning|notice|debug|critical):\s+)?client\s+(?:@\S+\s+)?(?P<client_ip>[^\s#]+)#(?P<client_port>\d+)\s+\((?P<query>[^)]+)\):\s+(?P<message>.+)$";
    if let Ok(re) = regex::Regex::new(bind9_pat) {
        if lines.iter().filter(|l| re.is_match(l)).count() >= min_hits {
            let (class_name, category_uid, category_name) = class_metadata(4003);
            let bindings = vec![
                bind(
                    "src_endpoint.ip",
                    TransformOp::IpGuard {
                        input: Box::new(path_p("client_ip")),
                    },
                ),
                bind(
                    "src_endpoint.port",
                    TransformOp::ToInt {
                        input: Box::new(path_p("client_port")),
                    },
                ),
                bind(
                    "query.hostname",
                    TransformOp::Lowercase {
                        input: Box::new(path_p("query")),
                    },
                ),
                bind(
                    "query.type",
                    TransformOp::RegexExtract {
                        input: Box::new(path_p("message")),
                        pattern: r"'[^'/]+/(?P<qtype>[A-Z]+)/IN'".to_string(),
                        group: "qtype".to_string(),
                    },
                ),
                bind("message", path_p("message")),
            ];
            return Some((
                vec![NamedRegexRule {
                    name: "bind9_dns_line".to_string(),
                    pattern: rename_ts_group(bind9_pat),
                }],
                vec![BranchSpec {
                    name: "bind9_dns_4003".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 4003,
                    class_name,
                    category_uid,
                    category_name,
                    activity: ActivityRule::Constant {
                        activity_id: 1,
                        activity_name: "Query".to_string(),
                    },
                    time: ts_path(),
                    status: Some(StatusRule {
                        source: TransformOp::RegexExtract {
                            input: Box::new(path_p("message")),
                            pattern: r"(?i)\b(?P<res>denied|bad|refused|failed)\b".to_string(),
                            group: "res".to_string(),
                        },
                        failure_values: vec![
                            "denied".to_string(),
                            "bad".to_string(),
                            "refused".to_string(),
                            "failed".to_string(),
                        ],
                        success_values: vec!["allowed".to_string()],
                        emit_disposition: true,
                    }),
                    severity_source: Some(path_p("level")),
                    bindings,
                    explicit_profiles: Vec::new(),
                }],
            ));
        }
    }

    // 3. Exim SMTP / Auth log -> 3002 Auth + 4009 Email + 4001 Network
    let exim_auth_pat = r"^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+(?P<auth_mech>\S+)\s+authenticator failed for\s+(?:\((?P<helo>[^)]+)\)\s+)?(?:(?P<client_host>\S+)\s+)?\[(?P<client_ip>[^\]]+)\](?::(?P<client_port>\d+))?:\s*(?P<message>.*?)(?:\s+\(set_id=(?P<user>[^)]+)\))?$";
    let exim_from_pat = r"^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+H=(?:\((?P<helo>[^)]+)\)|(?P<client_host>\S+))\s+\[(?P<client_ip>[^\]]+)\](?::(?P<client_port>\d+))?\s+(?:X=(?P<tls_info>\S+)\s+)?(?:CV=\S+\s+)?F=<(?P<sender>[^>]*)>\s+(?P<message>.+)$";
    let exim_verify_pat = r"^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+H=(?:\((?P<helo>[^)]+)\)|(?P<client_host>\S+))\s+\[(?P<client_ip>[^\]]+)\](?::(?P<client_port>\d+))?\s+(?:X=(?P<tls_info>\S+)\s+)?(?:CV=\S+\s+)?(?P<message>sender verify fail for <(?P<sender>[^>]+)>.*)$";
    let exim_conn_pat = r"^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+H=(?:\((?P<helo>[^)]+)\)|(?P<client_host>\S+))\s+\[(?P<client_ip>[^\]]+)\](?::(?P<client_port>\d+))?\s+(?P<message>.+)$";
    if let (Ok(re_a), Ok(re_f), Ok(re_v), Ok(re_c)) = (
        regex::Regex::new(exim_auth_pat),
        regex::Regex::new(exim_from_pat),
        regex::Regex::new(exim_verify_pat),
        regex::Regex::new(exim_conn_pat),
    ) {
        let exim_hits = lines
            .iter()
            .filter(|l| re_a.is_match(l) || re_f.is_match(l) || re_v.is_match(l) || re_c.is_match(l))
            .count();
        if exim_hits >= min_hits {
            let mut rules = Vec::new();
            for (n, p, re) in [
                ("exim_auth", exim_auth_pat, &re_a),
                ("exim_from", exim_from_pat, &re_f),
                ("exim_verify", exim_verify_pat, &re_v),
                ("exim_conn", exim_conn_pat, &re_c),
            ] {
                if lines.iter().any(|l| re.is_match(l)) {
                    rules.push(NamedRegexRule {
                        name: n.to_string(),
                        pattern: rename_ts_group(p),
                    });
                }
            }
            let fail_status = || {
                Some(StatusRule {
                    source: TransformOp::Constant {
                        value: Value::String("failed".to_string()),
                    },
                    failure_values: vec!["failed".to_string()],
                    success_values: vec!["success".to_string()],
                    emit_disposition: false,
                })
            };
            let (cn3, cu3, cat3) = class_metadata(3002);
            let (cn49, cu49, cat49) = class_metadata(4009);
            let (cn41, cu41, cat41) = class_metadata(4001);
            let auth_branch = BranchSpec {
                name: "exim_auth_3002".to_string(),
                match_values: Vec::new(),
                match_conditions: vec![BranchMatch::RegexMatch {
                    pattern: r"\S".to_string(),
                    field_path: Some(vec!["auth_mech".to_string()]),
                }],
                class_uid: 3002,
                class_name: cn3,
                category_uid: cu3,
                category_name: cat3,
                activity: ActivityRule::Constant {
                    activity_id: 1,
                    activity_name: "Logon".to_string(),
                },
                time: ts_path(),
                status: fail_status(),
                severity_source: None,
                bindings: vec![
                    bind("user.name", path_p("user")),
                    bind("auth_protocol", path_p("auth_mech")),
                    bind(
                        "src_endpoint.ip",
                        TransformOp::IpGuard {
                            input: Box::new(path_p("client_ip")),
                        },
                    ),
                    bind(
                        "src_endpoint.port",
                        TransformOp::ToInt {
                            input: Box::new(path_p("client_port")),
                        },
                    ),
                    bind(
                        "service.name",
                        TransformOp::Constant {
                            value: Value::String("exim".to_string()),
                        },
                    ),
                    bind("message", path_p("message")),
                ],
                explicit_profiles: Vec::new(),
            };
            let email_branch = BranchSpec {
                name: "exim_smtp_4009".to_string(),
                match_values: Vec::new(),
                match_conditions: vec![BranchMatch::RegexMatch {
                    pattern: r"\S".to_string(),
                    field_path: Some(vec!["sender".to_string()]),
                }],
                class_uid: 4009,
                class_name: cn49,
                category_uid: cu49,
                category_name: cat49,
                activity: ActivityRule::Constant {
                    activity_id: 2,
                    activity_name: "Receive".to_string(),
                },
                time: ts_path(),
                status: fail_status(),
                severity_source: None,
                bindings: vec![
                    bind("email.from", path_p("sender")),
                    bind(
                        "email.to",
                        TransformOp::RegexExtract {
                            input: Box::new(path_p("message")),
                            pattern: r"RCPT <(?P<to>[^>]+)>".to_string(),
                            group: "to".to_string(),
                        },
                    ),
                    bind(
                        "src_endpoint.ip",
                        TransformOp::IpGuard {
                            input: Box::new(path_p("client_ip")),
                        },
                    ),
                    bind(
                        "src_endpoint.port",
                        TransformOp::ToInt {
                            input: Box::new(path_p("client_port")),
                        },
                    ),
                    bind("message", path_p("message")),
                ],
                explicit_profiles: Vec::new(),
            };
            let conn_branch = BranchSpec {
                name: "exim_conn_4001".to_string(),
                match_values: Vec::new(),
                match_conditions: Vec::new(),
                class_uid: 4001,
                class_name: cn41,
                category_uid: cu41,
                category_name: cat41,
                activity: ActivityRule::Constant {
                    activity_id: 5,
                    activity_name: "Refuse".to_string(),
                },
                time: ts_path(),
                status: fail_status(),
                severity_source: None,
                bindings: vec![
                    bind(
                        "src_endpoint.ip",
                        TransformOp::IpGuard {
                            input: Box::new(path_p("client_ip")),
                        },
                    ),
                    bind(
                        "src_endpoint.port",
                        TransformOp::ToInt {
                            input: Box::new(path_p("client_port")),
                        },
                    ),
                    bind("message", path_p("message")),
                ],
                explicit_profiles: Vec::new(),
            };
            return Some((rules, vec![auth_branch, email_branch, conn_branch]));
        }
    }

    // 4. MariaDB / MySQL access denied auth log -> 3002 Authentication
    let mysql_pat = r"^(?P<timestamp>(?:\d{4}-\d{2}-\d{2}|\d{6})\s+\d{1,2}:\d{2}:\d{2})\s+(?:\d+\s+)?\[(?P<level>\w+)\]\s+(?P<message>Access denied for user '(?P<user>[^']*)'@'(?P<client_ip>[^']*)'.*)$";
    if let Ok(re) = regex::Regex::new(mysql_pat) {
        if lines.iter().filter(|l| re.is_match(l)).count() >= min_hits {
            let (class_name, category_uid, category_name) = class_metadata(3002);
            return Some((
                vec![NamedRegexRule {
                    name: "mysql_auth_denied".to_string(),
                    pattern: rename_ts_group(mysql_pat),
                }],
                vec![BranchSpec {
                    name: "mysql_auth_3002".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 3002,
                    class_name,
                    category_uid,
                    category_name,
                    activity: ActivityRule::Constant {
                        activity_id: 1,
                        activity_name: "Logon".to_string(),
                    },
                    time: ts_path(),
                    status: Some(StatusRule {
                        source: TransformOp::Constant {
                            value: Value::String("failed".to_string()),
                        },
                        failure_values: vec!["failed".to_string()],
                        success_values: vec!["success".to_string()],
                        emit_disposition: false,
                    }),
                    severity_source: Some(path_p("level")),
                    bindings: vec![
                        bind("user.name", path_p("user")),
                        bind(
                            "src_endpoint.ip",
                            TransformOp::IpGuard {
                                input: Box::new(path_p("client_ip")),
                            },
                        ),
                        bind(
                            "service.name",
                            TransformOp::Constant {
                                value: Value::String("mariadb".to_string()),
                            },
                        ),
                        bind("message", path_p("message")),
                    ],
                    explicit_profiles: Vec::new(),
                }],
            ));
        }
    }

    // 5. Time-of-day + inline KV + `[level] msg` (Elixir/Supavisor style) -> 3002 Auth + 4002 HTTP
    let tod_kv_pat = r"^(?P<timestamp>\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+(?P<kv>(?:[a-z_]+=\S+\s+)*)\[(?P<level>debug|info|warn|warning|error)\]\s+(?P<message>.+)$";
    if let Ok(re) = regex::Regex::new(tod_kv_pat) {
        if lines.iter().filter(|l| re.is_match(l)).count() >= min_hits {
            let (cn3, cu3, cat3) = class_metadata(3002);
            let (cn42, cu42, cat42) = class_metadata(4002);
            let http_branch = BranchSpec {
                name: "tod_kv_http_4002".to_string(),
                match_values: Vec::new(),
                match_conditions: vec![BranchMatch::RegexMatch {
                    pattern: r"^(?:GET|POST|PUT|DELETE|HEAD|PATCH)\s+/".to_string(),
                    field_path: Some(vec!["message".to_string()]),
                }],
                class_uid: 4002,
                class_name: cn42,
                category_uid: cu42,
                category_name: cat42,
                activity: http_method_activity_rule(TransformOp::RegexExtract {
                    input: Box::new(path_p("message")),
                    pattern: r"^(?P<method>GET|POST|PUT|DELETE|HEAD|PATCH)\s+".to_string(),
                    group: "method".to_string(),
                }),
                time: ts_path(),
                status: None,
                severity_source: Some(path_p("level")),
                bindings: vec![
                    bind(
                        "http_request.http_method",
                        TransformOp::RegexExtract {
                            input: Box::new(path_p("message")),
                            pattern: r"^(?P<method>GET|POST|PUT|DELETE|HEAD|PATCH)\s+".to_string(),
                            group: "method".to_string(),
                        },
                    ),
                    bind(
                        "http_request.url.path",
                        TransformOp::RegexExtract {
                            input: Box::new(path_p("message")),
                            pattern: r"^(?:GET|POST|PUT|DELETE|HEAD|PATCH)\s+(?P<path>\S+)".to_string(),
                            group: "path".to_string(),
                        },
                    ),
                    bind("message", path_p("message")),
                ],
                explicit_profiles: Vec::new(),
            };
            let auth_branch = BranchSpec {
                name: "tod_kv_auth_3002".to_string(),
                match_values: Vec::new(),
                match_conditions: vec![BranchMatch::RegexMatch {
                    pattern: r"ClientHandler:|auth_query|Wrong password|User not found|without SSL".to_string(),
                    field_path: Some(vec!["message".to_string()]),
                }],
                class_uid: 3002,
                class_name: cn3,
                category_uid: cu3,
                category_name: cat3,
                activity: ActivityRule::Constant {
                    activity_id: 1,
                    activity_name: "Logon".to_string(),
                },
                time: ts_path(),
                status: Some(StatusRule {
                    source: path_p("level"),
                    failure_values: vec!["error".to_string(), "warn".to_string(), "warning".to_string()],
                    success_values: vec!["info".to_string()],
                    emit_disposition: false,
                }),
                severity_source: Some(path_p("level")),
                bindings: vec![
                    bind(
                        "user.name",
                        TransformOp::RegexExtract {
                            input: Box::new(path_p("kv")),
                            pattern: r"\buser=(?P<user>\S+)".to_string(),
                            group: "user".to_string(),
                        },
                    ),
                    bind(
                        "src_endpoint.ip",
                        TransformOp::IpGuard {
                            input: Box::new(TransformOp::RegexExtract {
                                input: Box::new(path_p("kv")),
                                pattern: r"\bpeer_ip=(?P<ip>\S+)".to_string(),
                                group: "ip".to_string(),
                            }),
                        },
                    ),
                    bind(
                        "service.name",
                        TransformOp::RegexExtract {
                            input: Box::new(path_p("kv")),
                            pattern: r"\bapp_name=(?P<app>\S+)".to_string(),
                            group: "app".to_string(),
                        },
                    ),
                    bind("message", path_p("message")),
                ],
                explicit_profiles: Vec::new(),
            };
            return Some((
                vec![NamedRegexRule {
                    name: "tod_kv_level_line".to_string(),
                    pattern: rename_ts_group(tod_kv_pat),
                }],
                vec![http_branch, auth_branch],
            ));
        }
    }

    // 6. Bracketed `[ts][module][LEVEL] msg` auth/app logger (Vaultwarden / Rust fern style) -> 3002
    let bracket_mod_pat = r"^\[(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{4}|Z)?)\]\[(?P<module>[^\]]+)\]\[(?P<level>TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL)\]\s+(?P<message>.+)$";
    if let Ok(re) = regex::Regex::new(bracket_mod_pat) {
        if lines.iter().filter(|l| re.is_match(l)).count() >= min_hits {
            let (class_name, category_uid, category_name) = class_metadata(3002);
            return Some((
                vec![NamedRegexRule {
                    name: "bracket_module_log".to_string(),
                    pattern: rename_ts_group(bracket_mod_pat),
                }],
                vec![BranchSpec {
                    name: "bracket_auth_3002".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 3002,
                    class_name,
                    category_uid,
                    category_name,
                    activity: ActivityRule::Constant {
                        activity_id: 1,
                        activity_name: "Logon".to_string(),
                    },
                    time: ts_path(),
                    status: Some(StatusRule {
                        source: path_p("level"),
                        failure_values: vec!["error".to_string(), "warn".to_string(), "warning".to_string(), "fatal".to_string()],
                        success_values: vec!["info".to_string()],
                        emit_disposition: false,
                    }),
                    severity_source: Some(path_p("level")),
                    bindings: vec![
                        bind(
                            "src_endpoint.ip",
                            TransformOp::IpGuard {
                                input: Box::new(TransformOp::RegexExtract {
                                    input: Box::new(path_p("message")),
                                    pattern: r"\bIP:\s*(?P<ip>[0-9a-fA-F.:]+?)(?:\.(?:\s|$)|\s|$)".to_string(),
                                    group: "ip".to_string(),
                                }),
                            },
                        ),
                        bind(
                            "user.name",
                            TransformOp::RegexExtract {
                                input: Box::new(path_p("message")),
                                pattern: r"\bUsername:\s*(?P<user>\S+?)\.?$".to_string(),
                                group: "user".to_string(),
                            },
                        ),
                        bind(
                            "user.email_addr",
                            TransformOp::RegexExtract {
                                input: Box::new(path_p("message")),
                                pattern: r"\bUsername:\s*(?P<user>\S+?)\.?$".to_string(),
                                group: "user".to_string(),
                            },
                        ),
                        bind("service.name", path_p("module")),
                        bind("message", path_p("message")),
                    ],
                    explicit_profiles: Vec::new(),
                }],
            ));
        }
    }

    // 7. Epoch-prefixed `[D/Mon/YYYY HH:MM:SS] user - ip ... "status"` auth log (Webmin/miniserv) -> 3002
    let epoch_bracket_pat = r#"^(?P<event_uid>\d+(?:\.\d+)*)\s+\[(?P<timestamp>\d{1,2}/[A-Z][a-z]{2}/\d{4}\s+\d{2}:\d{2}:\d{2})\]\s+(?P<user>\S+)\s+-\s+(?P<client_ip>\S+)\s+(?P<scope>\S+)\s+(?P<service>\S+)\s+"(?P<status>[^"]*)"\s+"(?P<target>[^"]*)"\s+"(?P<reason>[^"]*)""#;
    if let Ok(re) = regex::Regex::new(epoch_bracket_pat) {
        if lines.iter().filter(|l| re.is_match(l)).count() >= min_hits {
            let (class_name, category_uid, category_name) = class_metadata(3002);
            return Some((
                vec![NamedRegexRule {
                    name: "epoch_bracket_auth".to_string(),
                    pattern: rename_ts_group(epoch_bracket_pat),
                }],
                vec![BranchSpec {
                    name: "epoch_bracket_auth_3002".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 3002,
                    class_name,
                    category_uid,
                    category_name,
                    activity: ActivityRule::Constant {
                        activity_id: 1,
                        activity_name: "Logon".to_string(),
                    },
                    time: ts_path(),
                    status: Some(action_status_rule(path_p("status"), false)),
                    severity_source: None,
                    bindings: vec![
                        bind("user.name", path_p("user")),
                        bind(
                            "src_endpoint.ip",
                            TransformOp::IpGuard {
                                input: Box::new(path_p("client_ip")),
                            },
                        ),
                        bind("service.name", path_p("service")),
                        bind("status_detail", path_p("reason")),
                        bind("metadata.correlation_uid", path_p("event_uid")),
                    ],
                    explicit_profiles: Vec::new(),
                }],
            ));
        }
    }

    // 8. Go-style `YYYY/MM/DD HH:MM:SS <src> [I|W|E] ... for <user> from <ip:port>: <detail>` -> 3002
    let go_auth_pat = r"^(?P<timestamp>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+(?P<source_loc>\S+)\s+\[(?P<level>[A-Z])\]\s+(?:\[(?P<req_id>[^\]]+)\]\s+)?(?P<message>.*?\bfor\s+(?P<user>\S+)\s+from\s+(?P<client_addr>\[[0-9a-fA-F:]+\]:\d+|[0-9a-fA-F.:]+):\s*(?P<detail>.+))$";
    if let Ok(re) = regex::Regex::new(go_auth_pat) {
        if lines.iter().filter(|l| re.is_match(l)).count() >= min_hits {
            let (class_name, category_uid, category_name) = class_metadata(3002);
            return Some((
                vec![NamedRegexRule {
                    name: "go_auth_log".to_string(),
                    pattern: rename_ts_group(go_auth_pat),
                }],
                vec![BranchSpec {
                    name: "go_auth_3002".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 3002,
                    class_name,
                    category_uid,
                    category_name,
                    activity: ActivityRule::Constant {
                        activity_id: 1,
                        activity_name: "Logon".to_string(),
                    },
                    time: ts_path(),
                    status: Some(StatusRule {
                        source: TransformOp::RegexExtract {
                            input: Box::new(path_p("message")),
                            pattern: r"(?i)\b(?P<res>failed|invalid|succeeded|accepted)\b".to_string(),
                            group: "res".to_string(),
                        },
                        failure_values: vec!["failed".to_string(), "invalid".to_string()],
                        success_values: vec!["succeeded".to_string(), "accepted".to_string()],
                        emit_disposition: false,
                    }),
                    severity_source: Some(path_p("level")),
                    bindings: vec![
                        bind("user.name", path_p("user")),
                        bind("user.email_addr", path_p("user")),
                        bind(
                            "src_endpoint.ip",
                            TransformOp::IpGuard {
                                input: Box::new(TransformOp::SplitHostPort {
                                    input: Box::new(path_p("client_addr")),
                                    part: HostPortPart::Host,
                                }),
                            },
                        ),
                        bind(
                            "src_endpoint.port",
                            TransformOp::SplitHostPort {
                                input: Box::new(path_p("client_addr")),
                                part: HostPortPart::Port,
                            },
                        ),
                        bind("service.name", path_p("source_loc")),
                        bind("status_detail", path_p("detail")),
                        bind("message", path_p("message")),
                    ],
                    explicit_profiles: Vec::new(),
                }],
            ));
        }
    }

    None
}

fn is_timestamped_app_kv_log(samples: &[String]) -> bool {
    static HEADER_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    static KV_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();

    let non_empty: Vec<&str> = samples
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if non_empty.is_empty() {
        return false;
    }
    let header_re = HEADER_RE.get_or_init(|| {
        regex::Regex::new(
            r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+(?:TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL)\s+",
        )
        .expect("valid app header regex")
    });
    let kv_re = KV_RE.get_or_init(|| {
        regex::Regex::new(r"\b(?:user|ip|method|uri|status|reason)=\S+")
            .expect("valid app kv regex")
    });
    let header_hits = non_empty.iter().filter(|s| header_re.is_match(s)).count();
    let kv_hits = non_empty.iter().filter(|s| kv_re.is_match(s)).count();
    header_hits * 2 >= non_empty.len() && kv_hits * 2 >= non_empty.len()
}

/// Synthesize conditional OCSF branches (`4002` HTTP / `3002` Auth / `0` Base Event fallback)
/// for timestamped application / multiline stacktrace logs carrying embedded `key=value` tokens.
fn synthesize_app_kv_log_branches(profile: &FeedProfile, ts_group: &str) -> Vec<BranchSpec> {
    let has_http = profile
        .unwrapped_samples
        .iter()
        .any(|s| s.contains("method=") && (s.contains("uri=") || s.contains("status=")));
    let has_auth = profile
        .unwrapped_samples
        .iter()
        .any(|s| s.contains("user="));

    let ts_op = Some(TransformOp::ParseTimestamp {
        input: Box::new(TransformOp::Path {
            segments: vec![ts_group.to_string()],
        }),
        format_hint: None,
    });
    let sev_op = Some(TransformOp::Path {
        segments: vec!["level".to_string()],
    });
    let msg_path = || TransformOp::Path {
        segments: vec!["message".to_string()],
    };

    let mut branches = Vec::new();
    if has_http {
        let (class_name, category_uid, category_name) = class_metadata(4002);
        let method_op = TransformOp::RegexExtract {
            input: Box::new(msg_path()),
            pattern: r"\bmethod=(?P<m>[A-Z]+)\b".to_string(),
            group: "m".to_string(),
        };
        let status_op = TransformOp::RegexExtract {
            input: Box::new(msg_path()),
            pattern: r"\bstatus=(?P<c>\d{3})\b".to_string(),
            group: "c".to_string(),
        };
        let bindings = vec![
            bind(
                "http_request.http_method",
                TransformOp::Uppercase {
                    input: Box::new(method_op.clone()),
                },
            ),
            bind(
                "http_request.url.path",
                TransformOp::RegexExtract {
                    input: Box::new(msg_path()),
                    pattern: r"\buri=(?P<u>\S+)".to_string(),
                    group: "u".to_string(),
                },
            ),
            bind(
                "http_response.code",
                TransformOp::ToInt {
                    input: Box::new(status_op.clone()),
                },
            ),
            bind(
                "src_endpoint.ip",
                TransformOp::IpGuard {
                    input: Box::new(TransformOp::RegexExtract {
                        input: Box::new(msg_path()),
                        pattern: r"\bip=(?P<ip>\S+)".to_string(),
                        group: "ip".to_string(),
                    }),
                },
            ),
            bind(
                "actor.user.name",
                TransformOp::RegexExtract {
                    input: Box::new(msg_path()),
                    pattern: r"\buser=(?P<u>\S+)".to_string(),
                    group: "u".to_string(),
                },
            ),
            bind("message", msg_path()),
        ];
        branches.push(BranchSpec {
            name: "app_kv_http_4002".to_string(),
            match_values: Vec::new(),
            match_conditions: vec![BranchMatch::RegexMatch {
                pattern: r"\bmethod=(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b".to_string(),
                field_path: Some(vec!["message".to_string()]),
            }],
            class_uid: 4002,
            class_name,
            category_uid,
            category_name,
            activity: http_method_activity_rule(method_op),
            time: ts_op.clone(),
            status: Some(http_code_status_rule(status_op)),
            severity_source: sev_op.clone(),
            bindings,
            explicit_profiles: Vec::new(),
        });
    }

    if has_auth {
        let (class_name, category_uid, category_name) = class_metadata(3002);
        let bindings = vec![
            bind(
                "user.name",
                TransformOp::RegexExtract {
                    input: Box::new(msg_path()),
                    pattern: r"\buser=(?P<u>\S+)".to_string(),
                    group: "u".to_string(),
                },
            ),
            bind(
                "src_endpoint.ip",
                TransformOp::IpGuard {
                    input: Box::new(TransformOp::RegexExtract {
                        input: Box::new(msg_path()),
                        pattern: r"\bip=(?P<ip>\S+)".to_string(),
                        group: "ip".to_string(),
                    }),
                },
            ),
            bind(
                "service.name",
                TransformOp::Path {
                    segments: vec!["logger".to_string()],
                },
            ),
            bind("message", msg_path()),
        ];
        let status = Some(StatusRule {
            source: TransformOp::RegexExtract {
                input: Box::new(msg_path()),
                pattern: r"(?i)\b(?P<r>Authenticated|Rejected|Denied|Expired|Failed|Succeeded)\b"
                    .to_string(),
                group: "r".to_string(),
            },
            success_values: vec!["authenticated".to_string(), "succeeded".to_string()],
            failure_values: vec![
                "rejected".to_string(),
                "denied".to_string(),
                "expired".to_string(),
                "failed".to_string(),
            ],
            emit_disposition: false,
        });
        branches.push(BranchSpec {
            name: "app_kv_auth_3002".to_string(),
            match_values: Vec::new(),
            match_conditions: vec![BranchMatch::RegexMatch {
                pattern: r"\buser=\S+".to_string(),
                field_path: Some(vec!["message".to_string()]),
            }],
            class_uid: 3002,
            class_name,
            category_uid,
            category_name,
            activity: ActivityRule::Constant {
                activity_id: 1,
                activity_name: "Logon".to_string(),
            },
            time: ts_op,
            status,
            severity_source: sev_op,
            bindings,
            explicit_profiles: Vec::new(),
        });
    }

    if branches.is_empty() {
        branches.push(default_base_branch());
    }
    branches
}

/// Human-readable `(class_name, category_uid, category_name)` for OCSF 1.9 classes,
/// consulting [`crate::contract::OcsfContract::global`] first and falling back to built-in table.
fn class_metadata(class_uid: u32) -> (String, u32, String) {
    if let Some(meta) = crate::contract::OcsfContract::global().class_metadata(class_uid) {
        return meta;
    }
    let (cname, cat_uid, cat_name) = match class_uid {
        1001 => ("File System Activity", 1, "System Activity"),
        1005 => ("Module Activity", 1, "System Activity"),
        1007 => ("Process Activity", 1, "System Activity"),
        2004 => ("Detection Finding", 2, "Findings"),
        3002 => ("Authentication", 3, "Identity & Access Management"),
        3003 => ("Authorize Session", 3, "Identity & Access Management"),
        4001 => ("Network Activity", 4, "Network Activity"),
        4002 => ("HTTP Activity", 4, "Network Activity"),
        4003 => ("DNS Activity", 4, "Network Activity"),
        6002 => ("Application Lifecycle", 6, "Application Activity"),
        6003 => ("API Activity", 6, "Application Activity"),
        _ => ("Base Event", 0, "Uncategorized"),
    };
    (cname.to_string(), cat_uid, cat_name.to_string())
}

fn sanitize_slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_us = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_us = false;
        } else if !prev_us && !out.is_empty() {
            out.push('_');
            prev_us = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        "auto_custom".to_string()
    } else {
        out
    }
}

fn fnv1a_64_update(mut hash: u64, bytes: &[u8]) -> u64 {
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

/// Compute a deterministic 8-hex-char structural fingerprint of a [`FeedProfile`] (zero external
/// crates) so unhinted forged parsers never collide with built-in `deploy/parsers-ocsf/*` parsers
/// or overwrite a shared `auto_custom_ocsf` slot.
pub(crate) fn structural_profile_fingerprint_8(profile: &FeedProfile) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let env_tag = format!("{:?}", profile.envelope);
    h = fnv1a_64_update(h, env_tag.as_bytes());
    h = fnv1a_64_update(h, b"|");
    let fmt_tag = match &profile.format {
        DetectedFormat::Csv { headers } => format!("csv:{}", headers.join(",")),
        other => format!("{other:?}"),
    };
    h = fnv1a_64_update(h, fmt_tag.as_bytes());
    h = fnv1a_64_update(h, b"|");
    if let Some(disc) = &profile.discriminator_path {
        h = fnv1a_64_update(h, disc.join(".").as_bytes());
    }
    if let Some(norm) = &profile.discriminator_normalize {
        if let Ok(norm_json) = serde_json::to_string(norm) {
            h = fnv1a_64_update(h, b"#norm:");
            h = fnv1a_64_update(h, norm_json.as_bytes());
        }
    }
    h = fnv1a_64_update(h, b"|");

    let mut structural_keys: Vec<String> = Vec::new();
    for cluster in &profile.sub_clusters {
        if let Some(dv) = &cluster.discriminator_value {
            structural_keys.push(format!("dv:{dv}"));
        }
        for tpl in &cluster.templates {
            structural_keys.push(format!("tpl:{}", tpl.template));
        }
        for path in cluster.fields.keys() {
            structural_keys.push(format!("f:{path}"));
        }
        for hint in &cluster.profile_hints {
            structural_keys.push(format!("h:{hint}"));
        }
    }
    structural_keys.sort();
    structural_keys.dedup();
    if structural_keys.is_empty() {
        for sample in profile.unwrapped_samples.iter().take(4) {
            let trimmed = sample.trim();
            h = fnv1a_64_update(h, trimmed.as_bytes());
            h = fnv1a_64_update(h, b"\n");
        }
    } else {
        for key in &structural_keys {
            h = fnv1a_64_update(h, key.as_bytes());
            h = fnv1a_64_update(h, b";");
        }
    }

    let folded = ((h >> 32) ^ h) as u32;
    format!("{folded:08x}")
}

/// Whether `name` already carries a `_forged_<8hex>` namespace suffix (e.g. `<stem>_forged_1a2b3c4d_ocsf`).
pub(crate) fn is_already_forged_namespaced(name: &str) -> bool {
    let trimmed = name.trim();
    let core = trimmed.strip_suffix("_ocsf").unwrap_or(trimmed);
    let Some((_, fp)) = core.rsplit_once("_forged_") else {
        return false;
    };
    fp.len() == 8 && fp.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Namespace an unhinted forged parser's `(source_type, parser_name)` as
/// `(<stem>_forged_<fp8>, <stem>_forged_<fp8>_ocsf)` so it never collides with built-in parsers
/// or silently overwrites `auto_custom_ocsf`.
pub(crate) fn namespace_unhinted_parser_identity(
    profile: &FeedProfile,
    raw_stem: &str,
) -> (String, String) {
    let clean = raw_stem.trim().strip_suffix("_ocsf").unwrap_or(raw_stem.trim());
    let stem = sanitize_slug(clean);
    let fp8 = structural_profile_fingerprint_8(profile);
    let source_type = format!("{stem}_forged_{fp8}");
    let parser_name = format!("{source_type}_ocsf");
    (source_type, parser_name)
}

fn infer_source_identity(
    profile: &FeedProfile,
    source_hint: Option<&str>,
) -> (String, String, String) {
    let all_fields: Vec<&FieldShapeProfile> = profile
        .sub_clusters
        .iter()
        .flat_map(|c| c.fields.values())
        .collect();

    let has_sample_containing = |leaf: &str, needle: &str| {
        all_fields.iter().any(|f| {
            f.leaf_name == leaf
                && f.sample_values
                    .iter()
                    .any(|v| v.to_ascii_lowercase().contains(needle))
        })
    };
    let has_leaf = |leaf: &str| all_fields.iter().any(|f| f.leaf_name == leaf);

    let (default_src, vendor, product) = match &profile.format {
        DetectedFormat::ApacheCombined
        | DetectedFormat::ApacheCommon
        | DetectedFormat::ApacheError => (
            "apache_access",
            "Apache Software Foundation",
            "Apache HTTP Server",
        ),
        DetectedFormat::NginxCombined => ("nginx_access", "NGINX", "NGINX"),
        _ if has_sample_containing("channel", "sysmon")
            || has_sample_containing("provider_name", "sysmon") =>
        {
            ("windows_sysmon", "Microsoft", "Sysmon")
        }
        _ if has_sample_containing("provider_name", "security-auditing")
            || (has_sample_containing("channel", "security") && has_leaf("targetusername")) =>
        {
            ("windows_security", "Microsoft", "Windows Security")
        }
        _ if has_leaf("awsregion")
            || has_leaf("recipientaccountid")
            || has_sample_containing("eventsource", "amazonaws.com") =>
        {
            ("aws_cloudtrail", "AWS", "CloudTrail")
        }
        _ if has_leaf("devid") && has_leaf("logid") => ("fortinet_fortigate", "Fortinet", "FortiGate"),
        _ if has_leaf("event_simplename") && (has_leaf("aid") || has_leaf("cid") || has_leaf("computername")) => {
            ("crowdstrike_falcon", "CrowdStrike", "Falcon")
        }
        _ if has_leaf("eventtype") && has_leaf("displaymessage") && has_leaf("published") => {
            ("okta_system", "Okta", "Okta")
        }
        _ if has_leaf("event_type") && (has_leaf("flow_id") || has_leaf("in_iface") || has_leaf("rrname")) => {
            ("suricata_eve", "OISF", "Suricata")
        }
        _ if has_leaf("action") && (has_leaf("org") || has_leaf("repo") || has_leaf("actor_ip")) => {
            ("github_audit", "GitHub", "GitHub Audit")
        }
        _ if profile.unwrapped_samples.iter().any(|s| {
            s.contains("%ASA-") || s.contains("%PIX-") || s.contains("%FWSM-") || s.contains("%FTD-")
        }) => {
            ("cisco_asa", "Cisco", "ASA")
        }
        _ => ("auto_custom", "AutoOCSF", "Custom"),
    };

    let source_type = match source_hint {
        Some(hint) => sanitize_slug(hint),
        None => namespace_unhinted_parser_identity(profile, default_src).0,
    };
    let product_name = if product == "Custom" {
        source_type.clone()
    } else {
        product.to_string()
    };
    (source_type, vendor.to_string(), product_name)
}

/// Ancestor semantic-role bitflags derived from `path_segments[..n-1]` so nested objects and
/// multi-line section-KV blocks (`Subject:` vs `New Logon:`, `Process Information:` vs `Creator`,
/// `actor.*` vs `file.destination.*`) disambiguate identical leaf names without vendor hardcoding.
const ROLE_ACTOR: u16 = 1 << 0;
const ROLE_TARGET: u16 = 1 << 1;
const ROLE_SRC: u16 = 1 << 2;
const ROLE_DST: u16 = 1 << 3;
const ROLE_CHILD_PROC: u16 = 1 << 4;
const ROLE_PARENT_PROC: u16 = 1 << 5;
const ROLE_FILE: u16 = 1 << 6;
const ROLE_AUTH_PROTO: u16 = 1 << 7;

/// Leaf-scoped field lookup over a [`SubClusterProfile`]'s fields.
/// Strictly scopes nested payload containers (`event_data.*`, `detail.*`, `data.*`) ahead of
/// outer wrapper metadata (`process_id`, `user_name`) so Sysmon/WinEvent fields are never shadowed
/// by the reporting agent's own PID or `NT AUTHORITY\SYSTEM`.
pub(crate) struct FieldLookup<'a> {
    fields: &'a BTreeMap<String, FieldShapeProfile>,
}

impl<'a> FieldLookup<'a> {
    pub(crate) fn new(fields: &'a BTreeMap<String, FieldShapeProfile>) -> Self {
        Self { fields }
    }

    fn is_sentinel_only(f: &FieldShapeProfile) -> bool {
        if f.non_empty_count == 0 && !f.sample_values.is_empty() {
            return true;
        }
        if f.sample_values.is_empty() {
            return f.non_empty_count == 0;
        }
        f.sample_values.iter().all(|v| {
            let t = v.trim();
            t.is_empty() || t == "-" || t == "?" || t.eq_ignore_ascii_case("null")
        })
    }

    fn is_wildcard_path(f: &FieldShapeProfile) -> bool {
        f.path_segments.iter().any(|s| s == "*")
    }

    /// Prefer normalized/detected subtrees (`msg.normalizedHeader.*`, `detected*`) over raw/labeled
    /// echo subtrees (`msg.header.*`, `raw*`, `labeled*`) when both match the same semantic target.
    fn normalized_echo_rank(f: &FieldShapeProfile) -> u8 {
        let mut saw_norm = false;
        let mut saw_raw = false;
        for seg in &f.path_segments {
            let c = crate::profiler::canonical_snake_ident(seg);
            if c.starts_with("normalized") || c.starts_with("detected") || c.starts_with("verified")
            {
                saw_norm = true;
            } else if c == "header"
                || c.starts_with("raw_")
                || c.starts_with("labeled")
                || c.starts_with("original_")
            {
                saw_raw = true;
            }
        }
        if saw_norm {
            2
        } else if saw_raw {
            0
        } else {
            1
        }
    }

    /// Compute ancestor semantic-role bitflags over `path_segments[..n-1]`.
    fn ancestor_roles(f: &FieldShapeProfile) -> u16 {
        let mut mask = 0u16;
        if f.path_segments.len() < 2 {
            return mask;
        }
        for seg in &f.path_segments[..f.path_segments.len() - 1] {
            let c = crate::profiler::canonical_snake_ident(seg);
            if matches!(
                c.as_str(),
                "actor" | "subject" | "initiator" | "caller" | "source_user" | "creator" | "sender"
            ) || c.contains("subject")
                || c.starts_with("actor")
            {
                mask |= ROLE_ACTOR;
            }
            if matches!(
                c.as_str(),
                "target"
                    | "new_logon"
                    | "account_for_which_logon_failed"
                    | "target_account"
                    | "principal"
                    | "recipient"
                    | "envelope"
            ) || c.contains("new_logon")
                || c.contains("logon_failed")
                || c.starts_with("target")
            {
                mask |= ROLE_TARGET;
            }
            if matches!(
                c.as_str(),
                "src"
                    | "source"
                    | "client"
                    | "origin"
                    | "connection"
                    | "network_information"
                    | "inbound"
                    | "access_device"
            ) {
                mask |= ROLE_SRC;
            }
            if matches!(
                c.as_str(),
                "dst" | "dest" | "destination" | "server" | "responder" | "outbound"
            ) {
                mask |= ROLE_DST;
            }
            if matches!(
                c.as_str(),
                "process" | "new_process" | "process_information" | "process_exec"
            ) {
                mask |= ROLE_CHILD_PROC;
            }
            if matches!(c.as_str(), "parent" | "creator_process" | "initiating_process")
                || c.starts_with("parent_")
            {
                mask |= ROLE_PARENT_PROC;
            }
            if matches!(
                c.as_str(),
                "file" | "attachment" | "attachments" | "msg_parts" | "part" | "parts" | "document"
            ) {
                mask |= ROLE_FILE;
            }
            if matches!(
                c.as_str(),
                "auth"
                    | "spf"
                    | "dkim"
                    | "dkimv"
                    | "dmarc"
                    | "authentication"
                    | "detailed_authentication_information"
            ) {
                mask |= ROLE_AUTH_PROTO;
            }
        }
        mask
    }

    fn container_priority(f: &FieldShapeProfile) -> u8 {
        if let Some(first) = f.path_segments.first() {
            if first.starts_with('_') {
                return 0;
            }
        }
        for seg in f.path_segments.iter().take(4) {
            let sl = seg.to_ascii_lowercase();
            if matches!(
                sl.as_str(),
                "event_data"
                    | "eventdata"
                    | "userdata"
                    | "user_data"
                    | "detail"
                    | "data"
                    | "protopayload"
                    | "httprequest"
                    | "access_device"
                    | "useridentity"
                    | "properties"
                    | "service"
                    | "http"
                    | "dns"
                    | "flow"
                    | "alert"
                    | "tls"
                    | "actor"
                    | "client"
                    | "outcome"
                    | "authenticationcontext"
                    | "requestmetadata"
                    | "authenticationinfo"
                    | "objectref"
                    | "responsestatus"
                    | "normalizedheader"
                    | "envelope"
                    | "activity"
                    | "policy"
                    | "detector"
                    | "new_logon"
                    | "account_for_which_logon_failed"
                    | "process_information"
                    | "network_information"
                    | "detailed_authentication_information"
                    | "failure_information"
            ) {
                return 2;
            }
        }
        1
    }

    /// Find best field matching any exact lowercased leaf name in priority order.
    fn find_leaves(&self, leaf_candidates: &[&str]) -> Option<&'a FieldShapeProfile> {
        self.find_leaves_filtered(leaf_candidates, |_| true)
    }

    /// Find best field matching exact lowercased leaf names, preferring non-sentinel populated fields.
    fn find_leaves_non_sentinel(&self, leaf_candidates: &[&str]) -> Option<&'a FieldShapeProfile> {
        self.find_leaves_filtered(leaf_candidates, |f| !Self::is_sentinel_only(f))
    }

    /// Find best non-array, non-sentinel field matching exact lowercased leaf names.
    fn find_scalar_leaves_non_sentinel(
        &self,
        leaf_candidates: &[&str],
    ) -> Option<&'a FieldShapeProfile> {
        self.find_leaves_filtered(leaf_candidates, |f| !f.is_array && !Self::is_sentinel_only(f))
    }

    /// Find best non-sentinel field matching `leaf_candidates` whose ancestor segments carry at least
    /// one role in `required_role` and none in `forbidden_role`.
    fn find_by_ancestor_role(
        &self,
        required_role: u16,
        forbidden_role: u16,
        leaf_candidates: &[&str],
        scalar_only: bool,
    ) -> Option<&'a FieldShapeProfile> {
        self.find_leaves_filtered(leaf_candidates, |f| {
            if Self::is_sentinel_only(f) || (scalar_only && f.is_array) {
                return false;
            }
            let roles = Self::ancestor_roles(f);
            (required_role == 0 || (roles & required_role) != 0)
                && (forbidden_role == 0 || (roles & forbidden_role) == 0)
        })
    }

    /// Find best scalar field matching `leaf_candidates`, automatically falling back to a 1-element
    /// / scalar-element array (e.g. `msg.header.subject = ["..."]` or wildcard `msgParts.*.name`)
    /// when no scalar sibling exists.
    fn find_scalar_or_first_elem(&self, leaf_candidates: &[&str]) -> Option<(TransformOp, &'a FieldShapeProfile)> {
        if let Some((op, f)) = self.find_leaves_coalesced_op(leaf_candidates, true) {
            return Some((op, f));
        }
        let arr_f = self.find_leaves_non_sentinel(leaf_candidates)?;
        if arr_f.is_array && !Self::is_wildcard_path(arr_f) {
            let mut segs = arr_f.path_segments.clone();
            segs.push("0".to_string());
            Some((TransformOp::Path { segments: segs }, arr_f))
        } else {
            Some((path_op(arr_f), arr_f))
        }
    }

    /// Match a candidate name against:
    /// - rank 3: exact lowercased leaf (`client_ip` == `client_ip`)
    /// - rank 2: canonical snake token match (`message-id` / `messageId` -> `message_id`,
    ///           `fileName` -> `file_name`, `endpointIp` -> `endpoint_ip`)
    /// - rank 1: compound `parent_leaf` / `parentleaf` for nested JSON/ECS/SectionKv objects
    ///           (`client.ip` -> `"client_ip"`, `connection.ip` -> `"connection_ip"`).
    /// Exact leaf matches always outrank canonical/compound matches so flat schemas never shift.
    fn candidate_match_rank(f: &FieldShapeProfile, target: &str) -> u8 {
        let leaf_lc = f.leaf_name.to_ascii_lowercase();
        if leaf_lc == target {
            return 3;
        }
        // Use original-case leaf segment (when not a KV-array virtual path) so camelCase/PascalCase
        // like `endpointIp` -> `endpoint_ip` and `policyName` -> `policy_name` split properly!
        let raw_leaf = if !is_kv_array_field(f) {
            f.path_segments
                .last()
                .map(String::as_str)
                .unwrap_or(f.leaf_name.as_str())
        } else {
            f.leaf_name.as_str()
        };
        let canon_leaf = crate::profiler::canonical_snake_ident(raw_leaf);
        let canon_target = crate::profiler::canonical_snake_ident(target);
        if !canon_leaf.is_empty() {
            if canon_leaf == target || (!canon_target.is_empty() && canon_leaf == canon_target) {
                return 2;
            }
            if !target.contains('_') && canon_leaf.contains('_') {
                let compact: String = canon_leaf.chars().filter(|&c| c != '_').collect();
                if compact == target {
                    return 2;
                }
            }
        }
        // Slash-scoped vendor event keys (e.g. `event_values["processEvent/processPath"]` or
        // `event_values["fileWriteEvent/sha256"]`): match the semantic leaf after the final `/`.
        if let Some((_, after_slash)) = raw_leaf.rsplit_once('/') {
            let slash_canon = crate::profiler::canonical_snake_ident(after_slash);
            if !slash_canon.is_empty() {
                if slash_canon == target || (!canon_target.is_empty() && slash_canon == canon_target) {
                    return 2;
                }
                if !target.contains('_') && slash_canon.contains('_') {
                    let compact: String = slash_canon.chars().filter(|&c| c != '_').collect();
                    if compact == target {
                        return 2;
                    }
                }
            }
        }
        if f.path_segments.len() >= 2 && !target.contains('.') {
            let raw_parent = &f.path_segments[f.path_segments.len() - 2];
            let parent = crate::profiler::normalize_field_leaf_name(raw_parent);
            let canon_parent = crate::profiler::canonical_snake_ident(raw_parent);
            if !parent.is_empty() {
                if target.contains('_') {
                    if target.len() == parent.len() + 1 + leaf_lc.len()
                        && target.starts_with(parent.as_str())
                        && target.as_bytes()[parent.len()] == b'_'
                        && target[parent.len() + 1..] == leaf_lc
                    {
                        return 1;
                    }
                    if !canon_parent.is_empty()
                        && !canon_leaf.is_empty()
                        && target.len() == canon_parent.len() + 1 + canon_leaf.len()
                        && target.starts_with(canon_parent.as_str())
                        && target.as_bytes()[canon_parent.len()] == b'_'
                        && target[canon_parent.len() + 1..] == canon_leaf
                    {
                        return 1;
                    }
                } else if parent.len() >= 2
                    && target.len() == parent.len() + leaf_lc.len()
                    && target.starts_with(parent.as_str())
                    && target[parent.len()..] == leaf_lc
                {
                    return 1;
                }
            }
        }
        0
    }

    /// Find all non-array, non-sentinel fields matching `leaf_candidates` in priority order and
    /// return a single `TransformOp` (`Get` if the primary is always populated or sole match,
    /// `Coalesce` across matching dialect synonyms when the primary has `null_rate > 0.0`).
    fn find_scalar_leaves_coalesced(&self, leaf_candidates: &[&str]) -> Option<TransformOp> {
        let primary = self.find_scalar_leaves_non_sentinel(leaf_candidates)?;
        if primary.null_rate <= 0.0 {
            return Some(self.path_op_coalesced(primary));
        }
        let mut paths: Vec<Vec<String>> = vec![primary.path_segments.clone()];
        for cand in leaf_candidates {
            for f in self.fields.values() {
                if !f.is_array
                    && !Self::is_sentinel_only(f)
                    && Self::candidate_match_rank(f, cand) > 0
                    && !paths.contains(&f.path_segments)
                {
                    paths.push(f.path_segments.clone());
                }
            }
        }
        if paths.len() == 1 {
            Some(self.path_op_coalesced(primary))
        } else {
            Some(TransformOp::Coalesce { paths })
        }
    }

    /// Build a `TransformOp` for `primary`, automatically coalescing any case-insensitive
    /// path-casing sibling fields (e.g. `eventName` + `eventname`, `httpRequest.remoteIp` +
    /// `httprequest.remoteIp`) when `primary` has nulls (`null_rate > 0.0`).
    fn path_op_coalesced(&self, primary: &FieldShapeProfile) -> TransformOp {
        if primary.null_rate <= 0.0 || is_kv_array_field(primary) {
            return path_op(primary);
        }
        let target_lc = primary.path.to_ascii_lowercase();
        let mut paths: Vec<Vec<String>> = vec![primary.path_segments.clone()];
        let mut siblings: Vec<&FieldShapeProfile> = self
            .fields
            .values()
            .filter(|f| {
                f.path != primary.path
                    && !Self::is_sentinel_only(f)
                    && !is_kv_array_field(f)
                    && f.is_array == primary.is_array
                    && f.path.to_ascii_lowercase() == target_lc
            })
            .collect();
        siblings.sort_by(|a, b| {
            b.non_empty_count
                .cmp(&a.non_empty_count)
                .then_with(|| a.path.cmp(&b.path))
        });
        for sib in siblings {
            if !paths.contains(&sib.path_segments) && paths.len() < 6 {
                paths.push(sib.path_segments.clone());
            }
        }
        if paths.len() > 1 {
            TransformOp::Coalesce { paths }
        } else {
            path_op(primary)
        }
    }

    /// Find best non-sentinel field matching `leaf_candidates` and coalesce any same-leaf or
    /// fallback candidate paths when the primary field is sparse (`null_rate > 0.0`).
    fn find_leaves_coalesced_op(
        &self,
        leaf_candidates: &[&str],
        scalar_only: bool,
    ) -> Option<(TransformOp, &'a FieldShapeProfile)> {
        let primary = if scalar_only {
            self.find_scalar_leaves_non_sentinel(leaf_candidates)?
        } else {
            self.find_leaves_non_sentinel(leaf_candidates)?
        };
        if primary.null_rate <= 0.0 || is_kv_array_field(primary) {
            return Some((path_op(primary), primary));
        }
        let mut paths: Vec<Vec<String>> = vec![primary.path_segments.clone()];
        for &target_leaf in leaf_candidates {
            let mut matches: Vec<&FieldShapeProfile> = self
                .fields
                .values()
                .filter(|f| {
                    f.path != primary.path
                        && !Self::is_sentinel_only(f)
                        && !is_kv_array_field(f)
                        && (!scalar_only || !f.is_array)
                        && f.is_array == primary.is_array
                        && Self::candidate_match_rank(f, target_leaf) > 0
                })
                .collect();
            matches.sort_by(|a, b| {
                Self::candidate_match_rank(b, target_leaf)
                    .cmp(&Self::candidate_match_rank(a, target_leaf))
                    .then_with(|| Self::container_priority(b).cmp(&Self::container_priority(a)))
                    .then_with(|| b.non_empty_count.cmp(&a.non_empty_count))
                    .then_with(|| a.path.cmp(&b.path))
            });
            for m in matches {
                if !paths.contains(&m.path_segments) && paths.len() < 6 {
                    paths.push(m.path_segments.clone());
                }
            }
        }
        let op = if paths.len() > 1 {
            TransformOp::Coalesce { paths }
        } else {
            path_op(primary)
        };
        Some((op, primary))
    }

    /// Find exact path (case-insensitive) and coalesce all case-variant siblings if sparse.
    fn find_path_ci_coalesced(&self, dotted: &str) -> Option<(TransformOp, &'a FieldShapeProfile)> {
        let primary = self.find_path_ci(dotted)?;
        Some((self.path_op_coalesced(primary), primary))
    }

    fn find_leaves_filtered<F>(
        &self,
        leaf_candidates: &[&str],
        predicate: F,
    ) -> Option<&'a FieldShapeProfile>
    where
        F: Fn(&FieldShapeProfile) -> bool,
    {
        for &target_leaf in leaf_candidates {
            let mut best: Option<(&FieldShapeProfile, u8)> = None;
            for f in self.fields.values() {
                let rank = Self::candidate_match_rank(f, target_leaf);
                if rank == 0 || !predicate(f) {
                    continue;
                }
                best = match best {
                    None => Some((f, rank)),
                    Some((prev, prev_rank)) => {
                        let score_f = (
                            !Self::is_sentinel_only(f) as u8,
                            rank,
                            Self::normalized_echo_rank(f),
                            Self::container_priority(f),
                            f.non_empty_count,
                            !Self::is_wildcard_path(f) as u8,
                        );
                        let score_p = (
                            !Self::is_sentinel_only(prev) as u8,
                            prev_rank,
                            Self::normalized_echo_rank(prev),
                            Self::container_priority(prev),
                            prev.non_empty_count,
                            !Self::is_wildcard_path(prev) as u8,
                        );
                        if score_f > score_p {
                            Some((f, rank))
                        } else {
                            Some((prev, prev_rank))
                        }
                    }
                };
            }
            if let Some((f, _)) = best {
                return Some(f);
            }
        }
        None
    }

    /// Find exact path (case-insensitive) by full dot-joined path.
    fn find_path_ci(&self, dotted: &str) -> Option<&'a FieldShapeProfile> {
        let needle = dotted.to_ascii_lowercase();
        self.fields
            .values()
            .find(|f| f.path.to_ascii_lowercase() == needle && !Self::is_sentinel_only(f))
    }

    /// Find best non-sentinel field matching normalized parent segment and leaf name
    /// (e.g. `net:Source.@ip` matches parent `"source"` and leaf `"ip"`).
    fn find_by_parent_and_leaf(
        &self,
        parent_candidates: &[&str],
        leaf_candidates: &[&str],
    ) -> Option<&'a FieldShapeProfile> {
        for &target_parent in parent_candidates {
            for &target_leaf in leaf_candidates {
                let mut best: Option<&FieldShapeProfile> = None;
                for f in self.fields.values() {
                    if Self::is_sentinel_only(f) || f.path_segments.len() < 2 {
                        continue;
                    }
                    if f.leaf_name != target_leaf {
                        continue;
                    }
                    let parent = crate::profiler::normalize_field_leaf_name(
                        &f.path_segments[f.path_segments.len() - 2],
                    );
                    if parent != target_parent {
                        continue;
                    }
                    best = match best {
                        None => Some(f),
                        Some(prev) if f.non_empty_count > prev.non_empty_count => Some(f),
                        Some(prev) => Some(prev),
                    };
                }
                if best.is_some() {
                    return best;
                }
            }
        }
        None
    }

    /// Return all non-sentinel positional CSV columns (`col_0`, `col_1`, ...) or Drain-profiled
    /// unstructured capture slots (`slot_1`, `slot_2`, ...) sorted by index.
    fn positional_columns(&self) -> Vec<(usize, &'a FieldShapeProfile)> {
        let mut cols: Vec<(usize, &FieldShapeProfile)> = self
            .fields
            .values()
            .filter(|f| !Self::is_sentinel_only(f))
            .filter_map(|f| {
                let rest = f
                    .leaf_name
                    .strip_prefix("col_")
                    .or_else(|| f.leaf_name.strip_prefix("slot_"))?;
                let idx = rest.parse::<usize>().ok()?;
                Some((idx, f))
            })
            .collect();
        cols.sort_by_key(|(idx, _)| *idx);
        cols
    }

    fn find_best_by<F>(&self, score_fn: F) -> Option<&'a FieldShapeProfile>
    where
        F: Fn(&FieldShapeProfile) -> f64,
    {
        let mut best: Option<(&FieldShapeProfile, f64)> = None;
        for f in self.fields.values() {
            if Self::is_sentinel_only(f) {
                continue;
            }
            let s = score_fn(f);
            if s <= 0.0 {
                continue;
            }
            if best.is_none_or(|(_, bs)| s > bs) {
                best = Some((f, s));
            }
        }
        best.map(|(f, _)| f)
    }

    fn has_leaf(&self, leaf: &str) -> bool {
        self.find_leaves(&[leaf]).is_some()
    }
}

fn is_kv_array_field(f: &FieldShapeProfile) -> bool {
    if f.path_segments.len() >= 3 {
        let bracket = &f.path_segments[f.path_segments.len() - 2];
        return bracket.starts_with('[') && bracket.ends_with(']') && bracket.contains('=');
    }
    false
}

/// Guard an IP transform, extracting the host part cleanly when the field mixes bare IPs and `ip:port`
/// (e.g. Azure Monitor `callerIpAddress`, SFTPGo `clientIp`, Teleport `addr.remote`).
fn ip_op_for_field(op: TransformOp, f: &FieldShapeProfile) -> TransformOp {
    if f.ip_port_ratio > 0.0 {
        TransformOp::IpGuard {
            input: Box::new(TransformOp::SplitHostPort {
                input: Box::new(op),
                part: HostPortPart::Host,
            }),
        }
    } else {
        TransformOp::IpGuard {
            input: Box::new(op),
        }
    }
}

/// True when a sub-cluster carries space-delimited AWS VPC Flow rows inside `message`
/// (`<ver> <12-digit-acct> eni-...`) without structured top-level `srcaddr`/`dstaddr` fields.
fn is_vpcflow_in_message_cluster(cluster: &SubClusterProfile) -> bool {
    let fl = FieldLookup::new(&cluster.fields);
    if fl.find_leaves_non_sentinel(&["srcaddr", "src_addr", "src_ip"]).is_some()
        && fl.find_leaves_non_sentinel(&["dstaddr", "dst_addr", "dst_ip"]).is_some()
    {
        return false;
    }
    fl.find_leaves_non_sentinel(&["message"]).is_some_and(|m| {
        m.sample_values.iter().any(|v| {
            let parts: Vec<&str> = v.split_whitespace().collect();
            parts.len() >= 8
                && parts[0].chars().all(|c| c.is_ascii_digit())
                && parts[1].len() == 12
                && parts[1].chars().all(|c| c.is_ascii_digit())
                && parts[2].starts_with("eni-")
        })
    })
}

/// Detect mixed Route53 DNS + CloudWatch VPC Flow JSON feeds where a single batch carries
/// structured `query_name` rows alongside `message` lines matching AWS VPC Flow format.
fn is_mixed_dns_and_vpcflow_json(cluster: &SubClusterProfile) -> bool {
    let fl = FieldLookup::new(&cluster.fields);
    let has_sparse_dns = fl
        .find_leaves_non_sentinel(&["query_name", "queryname"])
        .is_some_and(|f| f.null_rate > 0.0 && f.null_rate < 0.85);
    has_sparse_dns && is_vpcflow_in_message_cluster(cluster)
}

fn build_vpcflow_message_branch(
    fl: &FieldLookup<'_>,
    name: String,
    match_values: Vec<String>,
    match_conditions: Vec<BranchMatch>,
    time: Option<TransformOp>,
    sev: Option<TransformOp>,
) -> BranchSpec {
    let (net_cn, net_cat_uid, net_cat_name) = class_metadata(4001);
    let msg_op = || TransformOp::Path {
        segments: vec!["message".to_string()],
    };
    let mut net_bindings = vec![
        bind(
            "cloud.account.uid",
            TransformOp::SplitIndex {
                input: Box::new(msg_op()),
                delim: " ".to_string(),
                index: 1,
            },
        ),
        bind(
            "cloud.provider",
            TransformOp::Constant {
                value: Value::String("AWS".to_string()),
            },
        ),
        bind(
            "src_endpoint.interface_uid",
            TransformOp::SplitIndex {
                input: Box::new(msg_op()),
                delim: " ".to_string(),
                index: 2,
            },
        ),
        bind(
            "src_endpoint.ip",
            TransformOp::IpGuard {
                input: Box::new(TransformOp::SplitIndex {
                    input: Box::new(msg_op()),
                    delim: " ".to_string(),
                    index: 3,
                }),
            },
        ),
        bind(
            "dst_endpoint.ip",
            TransformOp::IpGuard {
                input: Box::new(TransformOp::SplitIndex {
                    input: Box::new(msg_op()),
                    delim: " ".to_string(),
                    index: 4,
                }),
            },
        ),
        bind(
            "src_endpoint.port",
            TransformOp::ToInt {
                input: Box::new(TransformOp::SplitIndex {
                    input: Box::new(msg_op()),
                    delim: " ".to_string(),
                    index: 5,
                }),
            },
        ),
        bind(
            "dst_endpoint.port",
            TransformOp::ToInt {
                input: Box::new(TransformOp::SplitIndex {
                    input: Box::new(msg_op()),
                    delim: " ".to_string(),
                    index: 6,
                }),
            },
        ),
        bind(
            "connection_info.protocol_num",
            TransformOp::ToInt {
                input: Box::new(TransformOp::SplitIndex {
                    input: Box::new(msg_op()),
                    delim: " ".to_string(),
                    index: 7,
                }),
            },
        ),
        bind(
            "traffic.packets",
            TransformOp::ToInt {
                input: Box::new(TransformOp::SplitIndex {
                    input: Box::new(msg_op()),
                    delim: " ".to_string(),
                    index: 8,
                }),
            },
        ),
        bind(
            "traffic.bytes",
            TransformOp::ToInt {
                input: Box::new(TransformOp::SplitIndex {
                    input: Box::new(msg_op()),
                    delim: " ".to_string(),
                    index: 9,
                }),
            },
        ),
        bind("message", msg_op()),
    ];
    if let Some(evid) = fl.find_leaves_non_sentinel(&["eventid"]) {
        net_bindings.push(bind("metadata.correlation_uid", path_op(evid)));
    }
    let net_status = Some(action_status_rule(
        TransformOp::SplitIndex {
            input: Box::new(msg_op()),
            delim: " ".to_string(),
            index: 12,
        },
        true,
    ));
    BranchSpec {
        name,
        match_values,
        match_conditions,
        class_uid: 4001,
        class_name: net_cn,
        category_uid: net_cat_uid,
        category_name: net_cat_name,
        activity: ActivityRule::Constant {
            activity_id: 6,
            activity_name: "Traffic".to_string(),
        },
        time,
        status: net_status,
        severity_source: sev,
        bindings: net_bindings,
        explicit_profiles: Vec::new(),
    }
}

fn synthesize_mixed_dns_and_vpcflow_branches(cluster: &SubClusterProfile) -> Vec<BranchSpec> {
    let fl = FieldLookup::new(&cluster.fields);
    let time = find_timestamp_op(&fl);
    let sev = find_severity_op(&fl);

    let (dns_cn, dns_cat_uid, dns_cat_name) = class_metadata(4003);
    let mut dns_branch = synth_dns_4003(
        &fl,
        "branch_dns_4003".to_string(),
        Vec::new(),
        dns_cn,
        dns_cat_uid,
        dns_cat_name,
        time.clone(),
        sev.clone(),
    );
    if let Some(qf) = fl.find_leaves_non_sentinel(&["query_name", "queryname"]) {
        dns_branch.match_conditions = vec![BranchMatch::RegexMatch {
            pattern: r".+".to_string(),
            field_path: Some(qf.path_segments.clone()),
        }];
    }

    let net_branch = build_vpcflow_message_branch(
        &fl,
        "branch_vpcflow_4001".to_string(),
        Vec::new(),
        vec![BranchMatch::RegexMatch {
            pattern: r"^\d+\s+\d{12}\s+eni-".to_string(),
            field_path: Some(vec!["message".to_string()]),
        }],
        time,
        sev,
    );
    vec![dns_branch, net_branch]
}

fn path_op(f: &FieldShapeProfile) -> TransformOp {
    if f.path_segments.len() >= 3 {
        let n = f.path_segments.len();
        let bracket = &f.path_segments[n - 2];
        if let Some(inner) = bracket.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if let Some((key_field, key_value)) = inner.split_once('=') {
                return TransformOp::KvArrayLookup {
                    array_path: f.path_segments[..n - 2].to_vec(),
                    key_field: key_field.to_string(),
                    key_value: key_value.to_string(),
                    value_field: f.path_segments[n - 1].clone(),
                };
            }
        }
    }
    TransformOp::Path {
        segments: f.path_segments.clone(),
    }
}

fn bind(target_path: &str, transform: TransformOp) -> FieldBinding {
    FieldBinding {
        target_path: target_path.to_string(),
        transform,
        omit_if_empty: true,
    }
}

fn infer_class_uid(profile: &FeedProfile, cluster: &SubClusterProfile) -> u32 {
    // 1. Respect profiler's top candidate when present with positive score, UNLESS the profiler
    //    had very weak/generic evidence and stemmed abbreviated keys strongly identify a domain class.
    if let Some(top) = cluster.candidate_classes.first() {
        if top.score > 0.0 && top.class_uid != 0 {
            let stemmed = crate::contract_binder::infer_stemmed_class_uid(&cluster.fields);
            if stemmed != 0 && stemmed != top.class_uid && top.score < 3.0 {
                return stemmed;
            }
            return top.class_uid;
        }
    }

    // 2. Format-driven inference
    if matches!(
        profile.format,
        DetectedFormat::ApacheCombined
            | DetectedFormat::ApacheCommon
            | DetectedFormat::ApacheError
            | DetectedFormat::NginxCombined
    ) {
        return 4002;
    }

    // 3. Leaf-scoped domain inference fallback (zero naive substring poisoning!)
    let fl = FieldLookup::new(&cluster.fields);

    if fl.has_leaf("imageloaded") {
        return 1005;
    }
    if fl.has_leaf("queryname")
        || fl.has_leaf("query_name")
        || fl.has_leaf("queryresults")
        || fl.has_leaf("qname")
        || fl.has_leaf("dns_query")
    {
        return 4003;
    }
    if fl.has_leaf("targetusername")
        && (fl.has_leaf("logontype")
            || fl.has_leaf("authenticationpackagename")
            || fl.has_leaf("logonprocessname")
            || fl.has_leaf("failurereason"))
    {
        return 3002;
    }
    if fl.has_leaf("commandline")
        || fl.has_leaf("parentimage")
        || fl.has_leaf("targetimage")
        || fl.has_leaf("sourceimage")
        || fl.has_leaf("newprocessname")
        || (fl.has_leaf("image") && fl.has_leaf("processguid") && !fl.has_leaf("destinationip"))
    {
        return 1007;
    }
    if fl.has_leaf("targetfilename") {
        return 1001;
    }
    let has_http_method = fl
        .find_best_by(|f| {
            if f.http_method_ratio >= 0.5
                || matches!(
                    f.leaf_name.as_str(),
                    "method" | "http_method" | "request_method"
                )
            {
                1.0
            } else {
                0.0
            }
        })
        .is_some();
    if has_http_method
        && (fl.has_leaf("full_url")
            || fl.has_leaf("url")
            || fl.has_leaf("path")
            || fl.has_leaf("status_code")
            || fl.has_leaf("status")
            || fl.has_leaf("upstream_addr"))
    {
        return 4002;
    }
    if (fl.has_leaf("sourceip") || fl.has_leaf("src_ip") || fl.has_leaf("srcip"))
        && (fl.has_leaf("destinationip")
            || fl.has_leaf("dst_ip")
            || fl.has_leaf("dest_ip")
            || fl.has_leaf("dstip"))
    {
        return 4001;
    }
    if fl.has_leaf("finding_uid")
        || fl.has_leaf("finding_id")
        || fl.has_leaf("finding_title")
        || fl.has_leaf("alert_id")
        || fl.has_leaf("alertid")
        || fl.has_leaf("detection_id")
        || fl.has_leaf("threat_name")
        || fl.has_leaf("threatname")
        || fl.has_leaf("threat")
        || fl.has_leaf("malware_family")
    {
        return 2004;
    }
    if fl.has_leaf("eventname")
        && (fl.has_leaf("eventsource")
            || fl.has_leaf("awsregion")
            || fl.has_leaf("recipientaccountid"))
    {
        return 6003;
    }

    // 4. General stemmed security-telemetry key + value-shape class inference for cryptic appliances.
    crate::contract_binder::infer_stemmed_class_uid(&cluster.fields)
}

fn find_timestamp_op(fl: &FieldLookup<'_>) -> Option<TransformOp> {
    // Detect FortiGate-style split `date` (YYYY-MM-DD) + `time` (HH:MM:SS) -> ParseTimestamp(Concat([date, time], "T"))
    let date_only = fl.find_best_by(|f| if f.date_only_ratio >= 0.5 { f.date_only_ratio } else { 0.0 });
    let time_only = fl.find_best_by(|f| if f.time_only_ratio >= 0.5 { f.time_only_ratio } else { 0.0 });
    let has_full_ts = fl
        .find_best_by(|f| {
            let r = f.rfc3339_ratio + f.utc_space_ts_ratio;
            if r >= 0.5 { r } else { 0.0 }
        })
        .is_some();

    if let (Some(df), Some(tf)) = (date_only, time_only) {
        if !has_full_ts && df.path != tf.path {
            return Some(TransformOp::ParseTimestamp {
                input: Box::new(TransformOp::Concat {
                    parts: vec![path_op(df), path_op(tf)],
                    separator: "T".to_string(),
                }),
                format_hint: None,
            });
        }
    }

    const PREFERRED_TS_LEAVES: &[&str] = &[
        "timestamp",
        "@timestamp",
        "isotimestamp",
        "systemtime",
        "published",
        "timeutc",
        "time_utc",
        "eventtime",
        "event_time",
        "eventtimestamp",
        "event_timestamp",
        "eventtimestampms",
        "event_timestamp_ms",
        "query_timestamp",
        "messagetime",
        "actiontimestamp",
        "requestreceivedtimestamp",
        "stagetimestamp",
        "createddatetime",
        "generateddatetime",
        "contexttimestamp",
        "utctimestamp",
        "utc_time",
        "effective_at",
        "observed_at",
        "creationtime",
        "date_create",
        "receivetimestamp",
        "receivedtime",
        "received_time",
        "devicereceipttime",
        "receipttime",
        "eventstarttime",
        "eventendtime",
        "startlocal",
        "startutc",
        "devtime",
        "rt",
        "edgestarttimestamp",
        "requesttimestamp",
        "eventsecond",
        "firstpacketsecond",
        "calendartime",
        "unixtime",
        "logtime",
        "log_time",
        "time",
        "start_time",
        "starttime",
        "end_time",
        "endtime",
        "ts",
        "t",
        "timegenerated",
        "time_generated",
        "_write_ts",
        "write_ts",
        "utctime",
        "datetime",
        "date_time",
        "created_at",
        "createdat",
        "created",
        "updatedat",
        "processedat",
        "detectedat",
        "firstobserved",
        "first_observed",
        "creationdate",
        "creation_date",
        "ingestiontime",
        "_insertion_epoch_timestamp",
        "when",
        "reqtimesec",
        "jotstp",
        "alert_time",
        "triggered",
        "spycloud_publish_date",
        "publish_date",
        "local_time",
        "localtime",
        "gmttime",
        "ibm_datetime",
        "updatetime",
        "update_time",
        "last_contact_time",
        "lastlogin",
        "last_login",
        "lastupdated",
        "last_updated",
        "lastsync",
        "last_analysis_date",
        "datecreated",
        "dateadded",
        "lastmodified",
        "generated",
        "enrolleddatetime",
        "configurationitemcapturetime",
        "createdon",
        "recordtime",
        "event_time_utc",
        "submittedat",
    ];
    let is_epoch_zero_only = |f: &FieldShapeProfile| -> bool {
        !f.sample_values.is_empty()
            && f.sample_values.iter().all(|s| {
                let t = s.trim();
                t.is_empty()
                    || t == "0"
                    || t.starts_with("1/1/1970")
                    || t.starts_with("01/01/1970")
                    || t.starts_with("1970-01-01")
                    || t.parse::<f64>()
                        .is_ok_and(|n| !n.is_finite() || n <= 1_000_000_000.0)
            })
    };
    let preferred = fl.find_leaves_filtered(PREFERRED_TS_LEAVES, |f| {
        !f.is_array && !FieldLookup::is_sentinel_only(f) && !is_epoch_zero_only(f)
    });
    let has_w3c = crate::contract_binder::cluster_has_w3c_client_fields(fl.fields);
    let has_local = crate::contract_binder::cluster_has_local_endpoint_fields(fl.fields);
    let chosen = preferred
        .or_else(|| {
            // Stemmed security-telemetry timestamp keys (`orig_ts`, `evt_tm`, `x_tstamp`, ...)
            // strictly validated against empirical timestamp value shapes.
            fl.find_best_by(|f| {
                if f.is_array
                    || is_epoch_zero_only(f)
                    || !crate::contract_binder::is_valid_timestamp_shaped(f)
                {
                    return 0.0;
                }
                let st = crate::contract_binder::canonicalize_telemetry_key(f, has_w3c, has_local);
                if st.concept_without_dir == "timestamp" {
                    2.0 + f.rfc3339_ratio
                        + f.utc_space_ts_ratio
                        + f.epoch_ms_ratio
                        + f.epoch_sec_ratio
                        + f.epoch_ns_ratio
                } else {
                    0.0
                }
            })
        })
        .or_else(|| {
            fl.find_best_by(|f| {
                if f.is_array || is_epoch_zero_only(f) {
                    return 0.0;
                }
                let ts_ratio = f.rfc3339_ratio
                    + f.utc_space_ts_ratio
                    + f.epoch_ms_ratio
                    + f.epoch_ns_ratio
                    + f.epoch_sec_ratio;
                if ts_ratio >= 0.5 {
                    ts_ratio
                } else {
                    0.0
                }
            })
        });
    if let Some(primary) = chosen {
        let input_op = if primary.null_rate > 0.0 && !is_kv_array_field(primary) {
            let mut paths: Vec<Vec<String>> = vec![primary.path_segments.clone()];
            for &leaf in PREFERRED_TS_LEAVES {
                let mut cands: Vec<&FieldShapeProfile> = fl
                    .fields
                    .values()
                    .filter(|f| {
                        f.path != primary.path
                            && !f.is_array
                            && !FieldLookup::is_sentinel_only(f)
                            && !is_epoch_zero_only(f)
                            && !is_kv_array_field(f)
                            && f.leaf_name.to_ascii_lowercase() == leaf
                    })
                    .collect();
                cands.sort_by(|a, b| {
                    b.non_empty_count
                        .cmp(&a.non_empty_count)
                        .then_with(|| a.path.cmp(&b.path))
                });
                for c in cands {
                    if !paths.contains(&c.path_segments) && paths.len() < 6 {
                        paths.push(c.path_segments.clone());
                    }
                }
            }
            if paths.len() > 1 {
                TransformOp::Coalesce { paths }
            } else {
                path_op(primary)
            }
        } else {
            path_op(primary)
        };
        return Some(TransformOp::ParseTimestamp {
            input: Box::new(input_op),
            format_hint: None,
        });
    }

    // Laurel / auditd event ID carrying `<epoch_sec>.<ms>:<serial>` (e.g. `"1696506989.042:1262"`).
    if let Some(id_f) = fl.find_scalar_leaves_non_sentinel(&["id", "event_id"]).filter(|f| {
        f.sample_values.iter().any(|v| {
            v.split_once(':').is_some_and(|(lhs, rhs)| {
                lhs.parse::<f64>()
                    .is_ok_and(|ts| (1_000_000_000.0..=4_102_444_800.0).contains(&ts))
                    && !rhs.is_empty()
                    && rhs.bytes().all(|b| b.is_ascii_digit())
            })
        })
    }) {
        return Some(TransformOp::ParseTimestamp {
            input: Box::new(TransformOp::SplitIndex {
                input: Box::new(path_op(id_f)),
                delim: ":".to_string(),
                index: 0,
            }),
            format_hint: None,
        });
    }

    // Linux auditd `msg=audit(1723034043.944:39397):` or `msg=audit(03/12/2026 12:50:53.064:362729)`.
    if let Some(msg_f) = fl.find_scalar_leaves_non_sentinel(&["msg"]).filter(|f| {
        f.sample_values
            .iter()
            .any(|v| v.contains("audit(") && v.contains(':'))
    }) {
        return Some(TransformOp::ParseTimestamp {
            input: Box::new(TransformOp::RegexExtract {
                input: Box::new(path_op(msg_f)),
                pattern: r"audit\((?P<ts>(?:\d+\.\d+|\d{2}/\d{2}/\d{4}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?)):\d+\)".to_string(),
                group: "ts".to_string(),
            }),
            format_hint: None,
        });
    }

    None
}

fn find_feed_timestamp_op(profile: &FeedProfile) -> Option<TransformOp> {
    for c in &profile.sub_clusters {
        let fl = FieldLookup::new(&c.fields);
        if let Some(op) = find_timestamp_op(&fl) {
            return Some(op);
        }
    }
    None
}

fn find_severity_op(fl: &FieldLookup<'_>) -> Option<TransformOp> {
    fl.find_leaves_non_sentinel(&[
        "severity",
        "event_severity",
        "sev",
        "priority",
        "level",
        "log_level",
        "syslog_severity",
    ])
    .map(path_op)
}

fn http_method_activity_rule(source: TransformOp) -> ActivityRule {
    let mut cases = BTreeMap::new();
    cases.insert("connect".to_string(), (1, "Connect".to_string()));
    cases.insert("delete".to_string(), (2, "Delete".to_string()));
    cases.insert("get".to_string(), (3, "Get".to_string()));
    cases.insert("head".to_string(), (4, "Head".to_string()));
    cases.insert("options".to_string(), (5, "Options".to_string()));
    cases.insert("post".to_string(), (6, "Post".to_string()));
    cases.insert("put".to_string(), (7, "Put".to_string()));
    cases.insert("trace".to_string(), (8, "Trace".to_string()));
    cases.insert("patch".to_string(), (9, "Patch".to_string()));
    ActivityRule::Mapped {
        source,
        cases,
        default_id: 99,
        default_name: "Other".to_string(),
    }
}

fn action_status_rule(source: TransformOp, emit_disposition: bool) -> StatusRule {
    StatusRule {
        source,
        failure_values: vec![
            "block", "blocked", "block-url", "deny", "denied", "drop", "dropped", "reject",
            "rejected", "fail", "failed", "failure", "error", "refused", "reset", "false",
            "login_error",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
        success_values: vec![
            "allow",
            "allowed",
            "accept",
            "accepted",
            "permit",
            "permitted",
            "pass",
            "passed",
            "observed",
            "success",
            "succeeded",
            "ok",
            "true",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
        emit_disposition,
    }
}

fn http_code_status_rule(source: TransformOp) -> StatusRule {
    let mut success_values: Vec<String> = (200..400).map(|c| c.to_string()).collect();
    success_values.push("100".to_string());
    success_values.push("101".to_string());
    let failure_values: Vec<String> = (400..600).map(|c| c.to_string()).collect();
    StatusRule {
        source,
        failure_values,
        success_values,
        emit_disposition: false,
    }
}

/// True when a `4001` candidate cluster carries explicit authentication/login indicators and a
/// user/credential field while lacking network flow counters or firewall allow/deny actions
/// (the exact domain condition flagged by `SEM-008`).
fn cluster_is_auth_misclassified_as_network(cluster: &SubClusterProfile) -> bool {
    let fl = FieldLookup::new(&cluster.fields);
    let has_w3c = crate::contract_binder::cluster_has_w3c_client_fields(&cluster.fields);
    let has_local = crate::contract_binder::cluster_has_local_endpoint_fields(&cluster.fields);
    let has_user = fl
        .find_scalar_leaves_non_sentinel(&["user", "username", "user_name", "login", "password", "passwd"])
        .is_some()
        || cluster.fields.values().any(|f| {
            !f.is_array
                && f.non_empty_count > 0
                && !FieldLookup::is_sentinel_only(f)
                && matches!(
                    crate::contract_binder::canonicalize_telemetry_key(f, has_w3c, has_local)
                        .concept_without_dir
                        .as_str(),
                    "account_name" | "user_name" | "user_email" | "user_uid" | "user_domain"
                )
        });
    if !has_user {
        return false;
    }
    let has_flow_counters = fl
        .find_leaves_non_sentinel(&[
            "bytes",
            "bytes_in",
            "bytes_out",
            "sentbyte",
            "rcvdbyte",
            "orig_bytes",
            "resp_bytes",
            "packets",
            "pkts",
            "sentpkt",
            "rcvdpkt",
            "orig_pkts",
            "resp_pkts",
            "duration",
        ])
        .is_some()
        || cluster.fields.values().any(|f| {
            !f.is_array
                && f.non_empty_count > 0
                && !FieldLookup::is_sentinel_only(f)
                && matches!(
                    crate::contract_binder::canonicalize_telemetry_key(f, has_w3c, has_local)
                        .concept_without_dir
                        .as_str(),
                    "bytes" | "bytes_in" | "bytes_out" | "packets" | "packets_in" | "packets_out" | "duration"
                )
        });
    let has_fw_action = fl
        .find_leaves_non_sentinel(&["action"])
        .is_some_and(|f| {
            f.sample_values.iter().any(|v| {
                matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "drop" | "deny" | "allow" | "accept" | "reject" | "block"
                )
            })
        })
        || cluster.fields.values().any(|f| {
            !f.is_array
                && f.non_empty_count > 0
                && matches!(
                    crate::contract_binder::canonicalize_telemetry_key(f, has_w3c, has_local)
                        .concept_without_dir
                        .as_str(),
                    "action" | "disposition"
                )
                && f.sample_values.iter().any(|v| {
                    matches!(
                        v.trim().to_ascii_lowercase().as_str(),
                        "drop" | "deny" | "allow" | "accept" | "reject" | "block"
                    )
                })
        });
    if has_flow_counters || has_fw_action {
        return false;
    }
    // Check explicit auth/login key or sample-value indicators (`login`, `logon`, `authentication`, `cowrie.login`).
    let has_login_key = fl
        .find_leaves_non_sentinel(&["login", "logon", "auth_method", "auth_type"])
        .is_some()
        || cluster.fields.values().any(|f| {
            !f.is_array
                && f.non_empty_count > 0
                && matches!(
                    crate::contract_binder::canonicalize_telemetry_key(f, has_w3c, has_local)
                        .concept_without_dir
                        .as_str(),
                    "auth" | "session_uid" | "credential"
                )
        });
    let has_auth_val = cluster.fields.values().any(|f| {
        f.sample_values.iter().any(|v| {
            let l = v.to_ascii_lowercase();
            l.contains("login")
                || l.contains("logon")
                || l.contains("authentication")
                || l.contains("auth_fail")
                || l.contains("auth_ok")
                || l.contains("auth_denied")
        })
    });
    has_login_key || has_auth_val
}

/// True when a `4001` candidate cluster carries at least one genuine non-version IP field (or
/// VPC Flow message payload) so emitting Network Activity 4001 will satisfy its defining key fields.
fn cluster_has_non_version_ip(cluster: &SubClusterProfile) -> bool {
    if is_vpcflow_in_message_cluster(cluster) {
        return true;
    }
    let has_w3c = crate::contract_binder::cluster_has_w3c_client_fields(&cluster.fields);
    let has_local = crate::contract_binder::cluster_has_local_endpoint_fields(&cluster.fields);
    cluster.fields.values().any(|f| {
        if !crate::contract_binder::has_valid_ip_value(f) {
            return false;
        }
        let st = crate::contract_binder::canonicalize_telemetry_key(f, has_w3c, has_local);
        !crate::contract_binder::looks_like_version_or_mask_key(&st.raw_tokens)
    })
}

/// True when any sub-cluster in the feed carries a timestamp-shaped field (or split `date`+`time`).
fn feed_has_any_timestamp_field(profile: &FeedProfile) -> bool {
    profile.sub_clusters.iter().any(|c| {
        let has_single = c.fields.values().any(|f| {
            f.rfc3339_ratio >= 0.5
                || f.utc_space_ts_ratio >= 0.5
                || f.epoch_ms_ratio >= 0.5
                || f.epoch_ns_ratio >= 0.5
                || f.epoch_sec_ratio >= 0.5
        });
        let has_split = c.fields.values().any(|f| f.date_only_ratio >= 0.5)
            && c.fields.values().any(|f| f.time_only_ratio >= 0.5);
        has_single || has_split
    })
}

/// True when a field path refers to an entity/account/certificate/lifecycle date rather than an
/// event timestamp (e.g. `account_created_at`, `user_registered`, `cert_not_before`, `expires_at`,
/// `last_login`, `birth_date`, `password_updated_at`). Must NEVER be promoted as event `time`.
fn is_entity_lifecycle_date_key(f: &FieldShapeProfile, outer_is_wrapper: bool) -> bool {
    let full = f.path.to_ascii_lowercase();
    let leaf = f.leaf_name.to_ascii_lowercase();
    const ENTITY_DENY_SUBSTRS: &[&str] = &[
        "created",
        "updated",
        "modified",
        "expires",
        "expiry",
        "expiration",
        "birth",
        "dob",
        "registered",
        "enrolled",
        "last_login",
        "lastlogin",
        "last_seen",
        "lastseen",
        "first_seen",
        "firstseen",
        "password",
        "not_before",
        "notbefore",
        "not_after",
        "notafter",
        "valid_from",
        "validfrom",
        "valid_until",
        "validuntil",
        "issued_at",
        "issuedat",
        "account_",
        "user_",
        "cert_",
        "token_",
        "session_start",
        "boot_time",
        "boottime",
    ];
    if ENTITY_DENY_SUBSTRS
        .iter()
        .any(|s| full.contains(s) || leaf.contains(s))
    {
        return true;
    }
    if !outer_is_wrapper && (leaf == "start_time" || leaf == "starttime") {
        return true;
    }
    false
}

/// True ONLY when the outer primary timestamp key's own name is an explicit envelope/ingest/delivery
/// wrapper rather than a direct event timestamp (never inferring wrapper status merely from nested
/// `data.*`/`event.*` date fields, so bursty same-second `timestamp` batches are never hijacked by
/// nested historical dates like `data.time`).
fn is_outer_envelope_ts_key(primary_segs: &[String]) -> bool {
    let leaf = primary_segs
        .last()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    matches!(
        leaf.as_str(),
        "ingest_time"
            | "ingesttime"
            | "ingested_at"
            | "received_at"
            | "receivedat"
            | "receive_timestamp"
            | "receivetimestamp"
            | "collected_at"
            | "collectedat"
            | "log_time"
            | "logtime"
            | "syslog_ts"
            | "_syslog_ts"
            | "wrapper_ts"
            | "generateddatetime"
            | "generated_at"
            | "batch_time"
            | "envelope_time"
            | "_time"
    )
}

/// True when the inner candidate key is an explicit event-time key (never an arbitrary date).
fn is_explicit_event_time_leaf(leaf_name: &str) -> bool {
    matches!(
        leaf_name.to_ascii_lowercase().as_str(),
        "timestamp"
            | "@timestamp"
            | "event_time"
            | "eventtime"
            | "occurred_at"
            | "occurredat"
            | "time"
            | "datetime"
            | "ts"
            | "iso_timestamp"
            | "isotimestamp"
            | "utc_time"
            | "utctime"
            | "event_timestamp"
            | "eventtimestamp"
    )
}

/// When a batch-exported or webhook-envelope feed carries an outer envelope/ingest timestamp that
/// is completely constant across all profiled samples (`distinct == 1` over `>= 2` samples) while
/// an inner explicit event-time field in this sub-cluster carries a distinct event timestamp,
/// coalesce the inner event-time field ahead of the outer wrapper timestamp.
///
/// Strictly refuses to promote entity/lifecycle dates (`account_created_at`, `updated_at`,
/// `expires_at`, `last_login`, etc.) or replace a genuine event `timestamp` during same-second bursts.
fn coalesce_inner_ts_if_outer_constant(
    profile: &FeedProfile,
    cluster: &SubClusterProfile,
    time: Option<TransformOp>,
) -> Option<TransformOp> {
    let Some(TransformOp::ParseTimestamp { input, format_hint }) = time else {
        return time;
    };
    let TransformOp::Path { segments: primary_segs } = input.as_ref() else {
        return Some(TransformOp::ParseTimestamp { input, format_hint });
    };
    let outer_is_wrapper = is_outer_envelope_ts_key(primary_segs);
    if !outer_is_wrapper {
        return Some(TransformOp::ParseTimestamp { input, format_hint });
    }
    let mut total_non_empty = 0usize;
    let mut primary_vals: HashSet<String> = HashSet::new();
    for c in &profile.sub_clusters {
        for f in c.fields.values() {
            if f.path_segments == *primary_segs {
                total_non_empty += f.non_empty_count;
                for v in &f.sample_values {
                    let t = v.trim();
                    if !t.is_empty() && t != "-" {
                        primary_vals.insert(t.to_string());
                    }
                }
            }
        }
    }
    if total_non_empty < 2 || primary_vals.len() != 1 {
        return Some(TransformOp::ParseTimestamp { input, format_hint });
    }
    let mut alts: Vec<&FieldShapeProfile> = cluster
        .fields
        .values()
        .filter(|f| {
            !f.is_array
                && f.path_segments != *primary_segs
                && f.non_empty_count > 0
                && is_explicit_event_time_leaf(&f.leaf_name)
                && !is_entity_lifecycle_date_key(f, outer_is_wrapper)
                && crate::contract_binder::is_valid_timestamp_shaped(f)
                && f.sample_values
                    .iter()
                    .any(|v| {
                        let t = v.trim();
                        !t.is_empty() && t != "-" && !primary_vals.contains(t)
                    })
        })
        .collect();
    if alts.is_empty() {
        return Some(TransformOp::ParseTimestamp { input, format_hint });
    }
    alts.sort_by(|a, b| {
        b.distinct_count
            .cmp(&a.distinct_count)
            .then_with(|| b.non_empty_count.cmp(&a.non_empty_count))
            .then_with(|| a.path.cmp(&b.path))
    });
    let mut paths: Vec<Vec<String>> = alts
        .into_iter()
        .take(3)
        .map(|f| f.path_segments.clone())
        .collect();
    paths.push(primary_segs.clone());
    Some(TransformOp::ParseTimestamp {
        input: Box::new(TransformOp::Coalesce { paths }),
        format_hint,
    })
}

/// Canonical event-timestamp fallback coalesce for minimal/stripped telemetry fixtures that carry
/// zero timestamp fields in the sample batch: in production it parses standard event timestamps
/// (`timestamp`, `time`, `eventTime`, `created_at`, `isotimestamp`, `start`, `id.time`, ...), and
/// when genuinely absent on an event, `vrl_compiler`'s `_ts_missing` path falls back to ingest time
/// (`_ref_ts`) instead of emitting epoch zero (`1970-01-01`).
fn fallback_canonical_timestamp_op() -> TransformOp {
    TransformOp::ParseTimestamp {
        input: Box::new(TransformOp::Coalesce {
            paths: vec![
                vec!["timestamp".to_string()],
                vec!["@timestamp".to_string()],
                vec!["time".to_string()],
                vec!["eventTime".to_string()],
                vec!["created_at".to_string()],
                vec!["isotimestamp".to_string()],
                vec!["requestReceivedTimestamp".to_string()],
                vec!["stageTimestamp".to_string()],
                vec!["start".to_string()],
                vec!["id".to_string(), "time".to_string()],
            ],
        }),
        format_hint: None,
    }
}

/// Map specialized OCSF classes that lack a dedicated deterministic synthesizer cleanly onto
/// their supported parent OCSF family synthesizer so offline synthesis never emits incomplete
/// `synth_generic_base` stubs missing class-specific required objects (`job`, `user`, `actor`).
fn normalize_deterministic_class_uid(raw_uid: u32, cluster: &SubClusterProfile) -> u32 {
    if raw_uid == 4001 {
        if cluster_is_auth_misclassified_as_network(cluster) {
            return 3002;
        }
        if !cluster_has_non_version_ip(cluster) {
            if let Some(alt) = cluster
                .candidate_classes
                .iter()
                .map(|c| c.class_uid)
                .find(|u| {
                    *u != 4001
                        && matches!(
                            u,
                            1001 | 1005 | 1007 | 2004 | 3002 | 4002 | 4003 | 4009 | 6003
                        )
                })
            {
                return alt;
            }
            let fl = FieldLookup::new(&cluster.fields);
            return if fl.has_leaf("processid") || fl.has_leaf("appname") || fl.has_leaf("modulename") {
                1007
            } else {
                6003
            };
        }
    }
    match raw_uid {
        1001 | 1005 | 1007 | 2002 | 2004 | 3002 | 4001 | 4002 | 4003 | 4009 | 5001 | 5003 | 5021
        | 5023 | 6002 | 6003 | 6007 => raw_uid,
        // Device Config / Patch State -> Device Inventory Info (5001)
        5002 | 5004 => 5001,
        // Specialized network protocols -> Network Activity (4001)
        4004 | 4005 | 4006 | 4007 | 4008 | 4010 | 4013 | 4014 => 4001,
        // DNS Zone Transfer -> DNS Activity (4003)
        4015 => 4003,
        // Email File / Email URL -> Email Activity (4009)
        4011 | 4012 => 4009,
        // Account Change / Group Management / SaaS App classes -> API Activity (6003)
        3001 | 3006 | 6005 | 6006 | 6008 => 6003,
        // Authorize Session -> Authentication (3002)
        3003 => 3002,
        // Specialized System / Windows Extension classes -> next supported candidate, else 1007/6003
        1006 | 1008 | 1009 | 201001 | 201002 | 201003 | 201004 => cluster
            .candidate_classes
            .iter()
            .map(|c| c.class_uid)
            .find(|u| {
                matches!(
                    u,
                    1001 | 1005 | 1007 | 2004 | 3002 | 4001 | 4002 | 4003 | 4009 | 6003
                )
            })
            .unwrap_or_else(|| {
                let fl = FieldLookup::new(&cluster.fields);
                if fl.has_leaf("operationname") || fl.has_leaf("calleripaddress") {
                    6003
                } else {
                    1007
                }
            }),
        _ => crate::contract_binder::infer_stemmed_class_uid(&cluster.fields),
    }
}

fn synthesize_branch(
    profile: &FeedProfile,
    cluster: &SubClusterProfile,
    idx: usize,
    source_type: &str,
    vendor_name: &str,
) -> BranchSpec {
    let class_uid = normalize_deterministic_class_uid(infer_class_uid(profile, cluster), cluster);
    let (class_name, category_uid, category_name) = class_metadata(class_uid);
    let fl = FieldLookup::new(&cluster.fields);

    let match_values = match cluster.discriminator_value.as_deref() {
        Some("__other__") | None => Vec::new(),
        Some(v) => vec![v.to_string()],
    };
    let name = match cluster.discriminator_value.as_deref() {
        Some("__other__") => format!("branch_default_{class_uid}"),
        Some(v) => format!("branch_{}_{}", sanitize_slug(v), class_uid),
        None => format!("branch_{idx}_{class_uid}"),
    };

    let time = coalesce_inner_ts_if_outer_constant(
        profile,
        cluster,
        find_timestamp_op(&fl)
            .or_else(|| find_feed_timestamp_op(profile))
            .or_else(|| {
                if class_uid != 0 && !feed_has_any_timestamp_field(profile) {
                    Some(fallback_canonical_timestamp_op())
                } else {
                    None
                }
            }),
    );
    let severity_source = find_severity_op(&fl);

    if is_vpcflow_in_message_cluster(cluster) {
        let mut branch = build_vpcflow_message_branch(
            &fl,
            format!("branch_vpcflow_{idx}_4001"),
            match_values,
            Vec::new(),
            time,
            severity_source,
        );
        crate::contract_binder::bind_remaining_from_ocsf_contract(
            crate::contract::OcsfContract::global(),
            cluster,
            &mut branch,
        );
        return branch;
    }

    let mut branch = match class_uid {
        4002 => synth_http_4002(
            profile,
            &fl,
            name,
            match_values,
            class_name,
            category_uid,
            category_name,
            time,
            severity_source,
        ),
        1007 => synth_process_1007(
            cluster,
            &fl,
            name,
            match_values,
            class_name,
            category_uid,
            category_name,
            time,
            severity_source,
        ),
        1005 => synth_module_1005(
            &fl,
            name,
            match_values,
            class_name,
            category_uid,
            category_name,
            time,
            severity_source,
        ),
        1001 => synth_file_1001(
            cluster,
            &fl,
            name,
            match_values,
            class_name,
            category_uid,
            category_name,
            time,
            severity_source,
        ),
        2002 => synth_vuln_2002(
            &fl,
            name,
            match_values,
            class_name,
            category_uid,
            category_name,
            time,
            severity_source,
        ),
        2004 => synth_detection_finding_2004(
            &fl,
            name,
            match_values,
            class_name,
            category_uid,
            category_name,
            time,
            severity_source,
        ),
        4001 => synth_network_4001(
            &fl,
            name,
            match_values,
            class_name,
            category_uid,
            category_name,
            time,
            severity_source,
        ),
        4003 => synth_dns_4003(
            &fl,
            name,
            match_values,
            class_name,
            category_uid,
            category_name,
            time,
            severity_source,
        ),
        4009 => synth_email_4009(
            &fl,
            name,
            match_values,
            class_name,
            category_uid,
            category_name,
            time,
            severity_source,
        ),
        3002 => synth_auth_3002(
            cluster,
            &fl,
            name,
            match_values,
            class_name,
            category_uid,
            category_name,
            time,
            severity_source,
        ),
        5001 => synth_device_inventory_5001(
            &fl,
            name,
            match_values,
            class_name,
            category_uid,
            category_name,
            time,
            severity_source,
        ),
        5003 => synth_user_inventory_5003(
            &fl,
            name,
            match_values,
            class_name,
            category_uid,
            category_name,
            time,
            severity_source,
        ),
        5021 => synth_osint_inventory_5021(
            &fl,
            name,
            match_values,
            class_name,
            category_uid,
            category_name,
            time,
            severity_source,
        ),
        5023 => synth_cloud_resources_5023(
            &fl,
            name,
            match_values,
            class_name,
            category_uid,
            category_name,
            time,
            severity_source,
        ),
        6002 => synth_application_lifecycle_6002(
            &fl,
            name,
            match_values,
            class_name,
            category_uid,
            category_name,
            time,
            severity_source,
            source_type,
            vendor_name,
        ),
        6003 => synth_api_6003(
            &fl,
            name,
            match_values,
            class_name,
            category_uid,
            category_name,
            time,
            severity_source,
            source_type,
            vendor_name,
        ),
        6007 => synth_scan_6007(
            &fl,
            name,
            match_values,
            class_name,
            category_uid,
            category_name,
            time,
            severity_source,
        ),
        _ => synth_generic_base(
            &fl,
            name,
            match_values,
            class_uid,
            class_name,
            category_uid,
            category_name,
            time,
            severity_source,
        ),
    };

    // Contract-driven post-class supplemental entity sweep: bind remaining high-signal entities
    // (policy, device OS, HTTP user-agent, cloud context, TLS, metadata envelope, groups, sessions)
    // strictly when the active OcsfContract declares the target attribute on `class_uid`.
    bind_contract_supplemental_entities(class_uid, &fl, &mut branch, source_type, vendor_name);

    // Merge declarative field bindings from any hot-loaded dynamic Forge Profile (NAN-6107)
    // without overwriting bindings already synthesized by built-in rules.
    if let Some(dyn_prof) = crate::profiles::global_profile_registry()
        .match_cluster(&cluster.fields, &profile.unwrapped_samples)
    {
        if dyn_prof.spec.ocsf.class_uid == class_uid && !dyn_prof.spec.ocsf.bindings.is_empty() {
            let existing_targets: std::collections::HashSet<String> = branch
                .bindings
                .iter()
                .map(|b| b.target_path.clone())
                .collect();
            let extra = crate::profiles::ForgeProfileRegistry::build_ir_bindings(
                &dyn_prof,
                &cluster.fields,
                &existing_targets,
            );
            branch.bindings.extend(extra);
        }
    }

    // Layer 2: Full OCSF 1.10.0 Contract-Driven Direct-Match Auto-Binder over all ~1,000+
    // bindable leaf paths and all 16 profiles (`ai_operation`, `trace`, `container`, `cloud`,
    // `osint`, `load_balancer`, `network_proxy`, `data_classification`, `security_control`, etc.).
    crate::contract_binder::bind_remaining_from_ocsf_contract(
        crate::contract::OcsfContract::global(),
        cluster,
        &mut branch,
    );

    // Required-object Base-Event fallback AFTER Layer-2 contract auto-binding (including Tier A10
    // key-stemming & Tier C value-shape fallback) so cryptic abbreviated endpoint/process keys get
    // bound before deciding whether the cluster truly lacks the class's required core entity.
    let missing_required_core = match branch.class_uid {
        4001 => !branch.bindings.iter().any(|b| {
            b.target_path.starts_with("src_endpoint.") || b.target_path.starts_with("dst_endpoint.")
        }),
        1007 => !branch.bindings.iter().any(|b| b.target_path.starts_with("process.")),
        _ => false,
    };
    if missing_required_core {
        let (b_cn, b_cat_uid, b_cat_name) = class_metadata(0);
        let mc = branch.match_conditions;
        branch = synth_generic_base(
            &fl,
            branch.name,
            branch.match_values,
            0,
            b_cn,
            b_cat_uid,
            b_cat_name,
            branch.time,
            branch.severity_source,
        );
        branch.match_conditions = mc;
    }

    prune_reverse_proxy_envelope_duplicates(&mut branch, source_type, vendor_name);
    crate::ir::rewrite_single_scalar_constant_arrays_branch(&mut branch);

    branch
}

fn infer_fallback_cloud_provider(
    fl: &FieldLookup<'_>,
    source_type: &str,
    vendor_name: &str,
) -> String {
    if fl.has_leaf("notificationconfigname")
        || fl.has_leaf("ancestors")
        || fl.find_path_ci("resource.project").is_some()
        || fl
            .find_scalar_leaves_non_sentinel(&["logname"])
            .is_some_and(|f| f.sample_values.iter().any(|v| v.contains("googleapis.com")))
    {
        return "GCP".to_string();
    }
    if fl.has_leaf("awsaccountid")
        || fl.has_leaf("awsregion")
        || fl.has_leaf("bucket")
        || fl.has_leaf("webaclid")
    {
        return "AWS".to_string();
    }
    if fl.has_leaf("workload")
        || fl.has_leaf("tenantid")
        || fl.has_leaf("subscriptionid")
        || fl
            .find_scalar_leaves_non_sentinel(&["resourceid"])
            .is_some_and(|f| {
                f.sample_values
                    .iter()
                    .any(|v| v.to_ascii_lowercase().starts_with("/subscriptions/"))
            })
    {
        return "Azure".to_string();
    }
    if fl.has_leaf("vercelcache")
        || fl.has_leaf("vercel_cache")
        || source_type.eq_ignore_ascii_case("vercel")
    {
        return "Vercel".to_string();
    }
    if fl.has_leaf("rayid")
        || fl.has_leaf("cf_ray_id")
        || fl.has_leaf("edgeresponsestatus")
        || fl.has_leaf("clientrequestpath")
    {
        return "Cloudflare".to_string();
    }
    let is_generic = |s: &str| {
        let t = s.trim();
        t.is_empty()
            || t.eq_ignore_ascii_case("unknown")
            || t.eq_ignore_ascii_case("autoocsf")
            || t.eq_ignore_ascii_case("custom")
            || t.eq_ignore_ascii_case("auto_custom")
            || t.eq_ignore_ascii_case("custom_source")
    };
    if !is_generic(vendor_name) {
        return vendor_name.trim().to_string();
    }
    if !is_generic(source_type) {
        let head = source_type
            .trim()
            .split(['_', '-'])
            .next()
            .unwrap_or("")
            .trim();
        if !head.is_empty() {
            let mut chars = head.chars();
            if let Some(first) = chars.next() {
                return format!("{}{}", first.to_ascii_uppercase(), chars.as_str());
            }
        }
    }
    "Unknown".to_string()
}

/// Bind OCSF 1.10 `security_control` WAF action enums (`action_id`/`action` and
/// `disposition_id`/`disposition`) from `wafAction` / `waf_action`, validating every enum ID
/// against [`crate::contract::OcsfContract::global`]. Uses `default: null` so events without
/// `wafAction` omit these fields cleanly rather than emitting placeholder zeros.
fn bind_waf_action_fields(
    class_uid: u32,
    fl: &FieldLookup<'_>,
    bindings: &mut Vec<FieldBinding>,
    status_emits_disposition: bool,
    used_sources: Option<&mut HashSet<String>>,
) {
    let contract = crate::contract::OcsfContract::global();
    let Some((waf_op, waf_f)) = fl.find_leaves_coalesced_op(&["wafaction", "waf_action"], true)
    else {
        return;
    };
    let leaves = contract.enumerate_bindable_leaf_paths_cached(class_uid, 2);
    let enum_vals_for = |path: &str| -> Option<&[String]> {
        leaves
            .iter()
            .find(|l| l.path == path)
            .map(|l| l.enum_values.as_slice())
    };
    let enum_allows = |allowed: Option<&[String]>, id: i64| -> bool {
        match allowed {
            Some(vals) if !vals.is_empty() => vals.iter().any(|v| v == &id.to_string()),
            _ => true,
        }
    };

    let mut bound_any = false;
    if !bindings.iter().any(|b| b.target_path == "action_id")
        && contract.attribute_exists(class_uid, "action_id")
    {
        let allowed = enum_vals_for("action_id");
        let observed_id = if enum_allows(allowed, 3) { 3 } else { 99 };
        let observed_label = if observed_id == 3 { "Observed" } else { "Other" };
        let mut id_tbl = BTreeMap::new();
        let mut name_tbl = BTreeMap::new();
        for tok in ["allow", "allowed", "permit", "permitted", "pass", "passed", "bypass"] {
            if enum_allows(allowed, 1) {
                id_tbl.insert(tok.to_string(), Value::from(1));
                name_tbl.insert(tok.to_string(), Value::from("Allowed"));
            }
        }
        for tok in [
            "deny",
            "denied",
            "block",
            "blocked",
            "drop",
            "dropped",
            "reject",
            "rejected",
            "rate_limit",
            "ratelimit",
        ] {
            if enum_allows(allowed, 2) {
                id_tbl.insert(tok.to_string(), Value::from(2));
                name_tbl.insert(tok.to_string(), Value::from("Denied"));
            }
        }
        for tok in [
            "log", "logged", "monitor", "observe", "observed", "alert", "count", "detect",
            "detected",
        ] {
            id_tbl.insert(tok.to_string(), Value::from(observed_id));
            name_tbl.insert(tok.to_string(), Value::from(observed_label));
        }
        for tok in ["challenge", "captcha"] {
            if enum_allows(allowed, 99) {
                id_tbl.insert(tok.to_string(), Value::from(99));
                name_tbl.insert(tok.to_string(), Value::from("Other"));
            }
        }
        if !id_tbl.is_empty() {
            bindings.push(bind(
                "action_id",
                TransformOp::EnumMap {
                    input: Box::new(waf_op.clone()),
                    table: id_tbl,
                    default: Value::Null,
                },
            ));
            if !bindings.iter().any(|b| b.target_path == "action")
                && contract.attribute_exists(class_uid, "action")
            {
                bindings.push(bind(
                    "action",
                    TransformOp::EnumMap {
                        input: Box::new(waf_op.clone()),
                        table: name_tbl,
                        default: Value::Null,
                    },
                ));
            }
            bound_any = true;
        }
    }

    if !status_emits_disposition
        && !bindings.iter().any(|b| b.target_path == "disposition_id")
        && contract.attribute_exists(class_uid, "disposition_id")
    {
        let allowed = enum_vals_for("disposition_id");
        let mut id_tbl = BTreeMap::new();
        let mut name_tbl = BTreeMap::new();
        let entries: &[(&[&str], i64, &str)] = &[
            (
                &["allow", "allowed", "permit", "permitted", "pass", "passed", "bypass"],
                1,
                "Allowed",
            ),
            (
                &["deny", "denied", "block", "blocked", "rate_limit", "ratelimit"],
                2,
                "Blocked",
            ),
            (&["drop", "dropped"], 6, "Dropped"),
            (&["detect", "detected"], 15, "Detected"),
            (&["log", "logged", "monitor", "observe", "observed"], 17, "Logged"),
            (&["alert"], 19, "Alert"),
            (&["count"], 20, "Count"),
            (&["captcha"], 22, "Captcha"),
            (&["challenge"], 23, "Challenge"),
            (&["reject", "rejected"], 25, "Rejected"),
        ];
        for &(toks, id, label) in entries {
            if enum_allows(allowed, id) {
                for &tok in toks {
                    id_tbl.insert(tok.to_string(), Value::from(id));
                    name_tbl.insert(tok.to_string(), Value::from(label));
                }
            }
        }
        if !id_tbl.is_empty() {
            bindings.push(bind(
                "disposition_id",
                TransformOp::EnumMap {
                    input: Box::new(waf_op.clone()),
                    table: id_tbl,
                    default: Value::Null,
                },
            ));
            if !bindings.iter().any(|b| b.target_path == "disposition")
                && contract.attribute_exists(class_uid, "disposition")
            {
                bindings.push(bind(
                    "disposition",
                    TransformOp::EnumMap {
                        input: Box::new(waf_op),
                        table: name_tbl,
                        default: Value::Null,
                    },
                ));
            }
            bound_any = true;
        }
    }

    if bound_any {
        if let Some(used) = used_sources {
            used.insert(waf_f.path.to_ascii_lowercase());
        }
    }
}

/// Prevent reverse-proxy HTTP log envelopes (e.g. Vercel's `proxy.{clientIp,method,statusCode,userAgent,host,path,scheme,referer,region}`)
/// from double-mapping client HTTP fields into BOTH `src_endpoint`/`http_request`/`http_response`
/// AND `proxy_endpoint`/`proxy_http_request`/`proxy_http_response`.
fn prune_reverse_proxy_envelope_duplicates(
    branch: &mut BranchSpec,
    source_type: &str,
    vendor_name: &str,
) {
    if branch.class_uid != 4002 && branch.class_uid != 4001 {
        return;
    }

    let is_proxy_target = |tp: &str| {
        tp.starts_with("proxy_endpoint.")
            || tp == "proxy_endpoint"
            || tp.starts_with("proxy_http_request.")
            || tp == "proxy_http_request"
            || tp.starts_with("proxy_http_response.")
            || tp == "proxy_http_response"
            || tp.starts_with("proxy_connection_info.")
            || tp == "proxy_connection_info"
    };

    let mut primary_sources: HashSet<String> = HashSet::new();
    for b in &branch.bindings {
        if !is_proxy_target(&b.target_path) {
            collect_transform_source_paths(&b.transform, &mut primary_sources);
        }
    }
    if let Some(t) = &branch.time {
        collect_transform_source_paths(t, &mut primary_sources);
    }
    if let Some(st) = &branch.status {
        collect_transform_source_paths(&st.source, &mut primary_sources);
    }
    if let Some(sev) = &branch.severity_source {
        collect_transform_source_paths(sev, &mut primary_sources);
    }
    if let ActivityRule::Mapped { source, .. } = &branch.activity {
        collect_transform_source_paths(source, &mut primary_sources);
    }

    let has_reverse_proxy_envelope = primary_sources.iter().any(|s| s.starts_with("proxy."));

    branch.bindings.retain(|b| {
        if !is_proxy_target(&b.target_path) {
            return true;
        }
        let mut srcs = HashSet::new();
        collect_transform_source_paths(&b.transform, &mut srcs);
        if b.target_path == "proxy_endpoint.location.region" {
            return !srcs.iter().any(|s| primary_sources.contains(s));
        }
        // 1. Never duplicate any source field already mapped into primary HTTP/endpoint targets.
        if srcs.iter().any(|s| primary_sources.contains(s)) {
            return false;
        }
        // 2. When `proxy.*` is a reverse-proxy log envelope carrying client HTTP fields, do not
        //    synthesize bogus `proxy_endpoint`/`proxy_http_request` objects from sibling `proxy.*`
        //    keys (unless the leaf explicitly identifies a distinct forward-proxy/NAT hop).
        if has_reverse_proxy_envelope
            && srcs.iter().any(|s| {
                if !s.starts_with("proxy.") {
                    return false;
                }
                let leaf = s.rsplit('.').next().unwrap_or("");
                !matches!(
                    leaf,
                    "proxy_ip"
                        | "proxyip"
                        | "srcpostnat"
                        | "src_post_nat"
                        | "clientpublicip"
                        | "client_public_ip"
                        | "nat_ip"
                        | "natip"
                        | "xlatesrc"
                        | "relay_ip"
                        | "relayip"
                )
            })
        {
            return false;
        }
        true
    });

    // Prefer `cloud.region` over lone `proxy_endpoint.location.region`!
    let has_other_proxy_ep = branch.bindings.iter().any(|b| {
        b.target_path.starts_with("proxy_endpoint.")
            && b.target_path != "proxy_endpoint.location.region"
    });
    if !has_other_proxy_ep {
        let contract = crate::contract::OcsfContract::global();
        let has_cloud_region = branch
            .bindings
            .iter()
            .any(|b| b.target_path == "cloud.region");
        let mut retargeted = false;
        if !has_cloud_region && contract.attribute_exists(branch.class_uid, "cloud.region") {
            for b in &mut branch.bindings {
                if b.target_path == "proxy_endpoint.location.region" {
                    b.target_path = "cloud.region".to_string();
                    retargeted = true;
                    break;
                }
            }
        }
        branch
            .bindings
            .retain(|b| b.target_path != "proxy_endpoint.location.region");
        if retargeted
            && !branch
                .bindings
                .iter()
                .any(|b| b.target_path == "cloud.provider")
            && contract.attribute_exists(branch.class_uid, "cloud.provider")
        {
            let empty_fields = BTreeMap::new();
            let prov = infer_fallback_cloud_provider(
                &FieldLookup::new(&empty_fields),
                source_type,
                vendor_name,
            );
            branch.bindings.push(bind(
                "cloud.provider",
                TransformOp::Constant {
                    value: Value::String(prov),
                },
            ));
        }
    }

    let has_any_proxy_target = branch.bindings.iter().any(|b| is_proxy_target(&b.target_path));
    if !has_any_proxy_target {
        branch.explicit_profiles.retain(|p| p != "network_proxy");
    }
}

/// Insert all lowercased source paths referenced by `op` into `out`.
fn collect_transform_source_paths(op: &TransformOp, out: &mut HashSet<String>) {
    for segs in op.all_source_paths() {
        if !segs.is_empty() {
            out.insert(segs.join(".").to_ascii_lowercase());
        }
    }
}

/// True when at least half of observed samples contain a non-empty value for `f`.
fn is_frequently_populated(f: &FieldShapeProfile) -> bool {
    f.total_seen == 0 || f.non_empty_count * 2 >= f.total_seen
}

/// Contract-driven supplemental entity sweep executed after class-specific synthesis.
/// Only emits bindings whose `target_path` is explicitly declared for `class_uid` in
/// [`crate::contract::OcsfContract::global`] and not yet bound by the class synthesizer.
fn bind_contract_supplemental_entities(
    class_uid: u32,
    fl: &FieldLookup<'_>,
    branch: &mut BranchSpec,
    source_type: &str,
    vendor_name: &str,
) {
    if class_uid == 0 {
        return;
    }
    let contract = crate::contract::OcsfContract::global();
    let mut binding_sources: HashSet<String> = HashSet::new();
    for b in &branch.bindings {
        collect_transform_source_paths(&b.transform, &mut binding_sources);
    }
    let mut used_sources: HashSet<String> = binding_sources.clone();
    if let Some(t) = &branch.time {
        collect_transform_source_paths(t, &mut used_sources);
    }
    if let Some(s) = &branch.severity_source {
        collect_transform_source_paths(s, &mut used_sources);
    }
    if let Some(st) = &branch.status {
        collect_transform_source_paths(&st.source, &mut used_sources);
    }
    let mut activity_sources: HashSet<String> = HashSet::new();
    if let ActivityRule::Mapped { source, .. } = &branch.activity {
        collect_transform_source_paths(source, &mut activity_sources);
        used_sources.extend(activity_sources.iter().cloned());
    }
    let status_emits_disposition = branch
        .status
        .as_ref()
        .is_some_and(|st| st.emit_disposition);
    let bindings = &mut branch.bindings;
    let has_target = |bs: &[FieldBinding], p: &str| bs.iter().any(|b| b.target_path == p);
    let find_unbound = |names: &[&str], used: &HashSet<String>| -> Option<&FieldShapeProfile> {
        fl.find_leaves_filtered(names, |f| {
            !f.is_array
                && !FieldLookup::is_sentinel_only(f)
                && is_frequently_populated(f)
                && !used.contains(&f.path.to_ascii_lowercase())
        })
    };

    // Universal OCSF 1.10 WAF action & rule UID (`security_control` profile).
    bind_waf_action_fields(
        class_uid,
        fl,
        bindings,
        status_emits_disposition,
        Some(&mut used_sources),
    );
    if !has_target(bindings, "firewall_rule.uid")
        && contract.attribute_exists(class_uid, "firewall_rule.uid")
    {
        if let Some(wr) = fl.find_leaves_filtered(&["wafruleid", "waf_rule_id"], |f| {
            !f.is_array
                && !FieldLookup::is_sentinel_only(f)
                && !used_sources.contains(&f.path.to_ascii_lowercase())
        }) {
            used_sources.insert(wr.path.to_ascii_lowercase());
            bindings.push(bind(
                "firewall_rule.uid",
                TransformOp::ToString {
                    input: Box::new(fl.path_op_coalesced(wr)),
                },
            ));
        }
    }

    if !has_target(bindings, "policy.name") && contract.attribute_exists(class_uid, "policy.name") {
        if let Some(pol) = fl.find_scalar_leaves_non_sentinel(&["policy_name", "policyname"]) {
            used_sources.insert(pol.path.to_ascii_lowercase());
            bindings.push(bind("policy.name", fl.path_op_coalesced(pol)));
        }
    }
    if !has_target(bindings, "policy.uid") && contract.attribute_exists(class_uid, "policy.uid") {
        if let Some(pid) = fl.find_scalar_leaves_non_sentinel(&["policy_id", "policyid"]) {
            used_sources.insert(pid.path.to_ascii_lowercase());
            bindings.push(bind(
                "policy.uid",
                TransformOp::ToString {
                    input: Box::new(fl.path_op_coalesced(pid)),
                },
            ));
        }
    }
    if !has_target(bindings, "device.os.name")
        && contract.attribute_exists(class_uid, "device.os.name")
        && bindings.iter().any(|b| b.target_path.starts_with("device."))
    {
        if let Some(os) = fl.find_scalar_leaves_non_sentinel(&[
            "operatingsystem",
            "os_name",
            "endpoint_os_name",
            "os",
        ]) {
            used_sources.insert(os.path.to_ascii_lowercase());
            bindings.push(bind("device.os.name", fl.path_op_coalesced(os)));
            if !has_target(bindings, "device.os.type_id")
                && contract.attribute_exists(class_uid, "device.os.type_id")
            {
                bindings.push(bind(
                    "device.os.type_id",
                    TransformOp::Constant {
                        value: Value::from(0),
                    },
                ));
            }
        }
    }
    if !has_target(bindings, "http_request.user_agent")
        && contract.attribute_exists(class_uid, "http_request.user_agent")
    {
        if let Some(ua) = fl.find_scalar_leaves_non_sentinel(&["user_agent", "useragent"]) {
            used_sources.insert(ua.path.to_ascii_lowercase());
            bindings.push(bind("http_request.user_agent", fl.path_op_coalesced(ua)));
        }
    }
    // Universal HTTP request URL/path binding (6003/3002/4002) when URI path/endpoint is unbound.
    if !has_target(bindings, "http_request.url.url_string")
        && !has_target(bindings, "http_request.url.path")
        && contract.attribute_exists(class_uid, "http_request.url.path")
    {
        if let Some(uri) = fl.find_leaves_filtered(
            &["requesturi", "request_uri", "endpoint", "uri_path", "api_path"],
            |f| {
                !f.is_array
                    && !FieldLookup::is_sentinel_only(f)
                    && is_frequently_populated(f)
                    && !used_sources.contains(&f.path.to_ascii_lowercase())
                    && f.sample_values.iter().any(|v| {
                        let t = v.trim();
                        t.starts_with('/') || t.starts_with("http://") || t.starts_with("https://")
                    })
            },
        ) {
            used_sources.insert(uri.path.to_ascii_lowercase());
            if uri.url_ratio >= 0.5 {
                bindings.push(bind("http_request.url.url_string", fl.path_op_coalesced(uri)));
            } else {
                bindings.push(bind("http_request.url.path", fl.path_op_coalesced(uri)));
            }
        }
    }
    // Universal TLS context (4001/4002/4003)
    if !has_target(bindings, "tls.version") && contract.attribute_exists(class_uid, "tls.version") {
        if let Some(tv) = find_unbound(
            &["tlsversion", "tls_version", "ssl_version", "sslversion", "ssl_protocol"],
            &used_sources,
        ) {
            used_sources.insert(tv.path.to_ascii_lowercase());
            bindings.push(bind(
                "tls.version",
                TransformOp::ToString {
                    input: Box::new(fl.path_op_coalesced(tv)),
                },
            ));
        }
    }
    if !has_target(bindings, "tls.cipher") && contract.attribute_exists(class_uid, "tls.cipher") {
        if let Some(tc) = find_unbound(
            &["ciphersuite", "cipher_suite", "tls_cipher", "ssl_cipher", "cipher"],
            &used_sources,
        ) {
            used_sources.insert(tc.path.to_ascii_lowercase());
            bindings.push(bind("tls.cipher", fl.path_op_coalesced(tc)));
        }
    }
    if !has_target(bindings, "tls.sni") && contract.attribute_exists(class_uid, "tls.sni") {
        if let Some(sni) = find_unbound(&["sni", "tls_sni", "server_name_indication"], &used_sources) {
            used_sources.insert(sni.path.to_ascii_lowercase());
            bindings.push(bind("tls.sni", fl.path_op_coalesced(sni)));
        }
    }

    // Universal Cloud Context (`cloud.provider`, `cloud.region`, `cloud.zone`, `cloud.project_uid`,
    // `cloud.account.{uid,name}`, `cloud.org.{uid,name}`) — gated strictly on real cloud signals so
    // non-cloud `location` fields never fabricate empty/synthetic cloud objects.
    let cloud_prov_field = fl
        .find_path_ci("resource.cloudprovider")
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["cloudprovider", "cloud_provider"]));
    let has_explicit_csp_signals = cloud_prov_field.is_some()
        || bindings.iter().any(|b| b.target_path.starts_with("cloud."))
        || fl.has_leaf("awsaccountid")
        || fl.has_leaf("awsregion")
        || fl.has_leaf("subscriptionid")
        || fl.has_leaf("notificationconfigname")
        || fl.has_leaf("ancestors")
        || fl.find_path_ci("resource.project").is_some()
        || fl.find_path_ci("resource.location").is_some()
        || fl
            .find_scalar_leaves_non_sentinel(&["logname", "resourceid"])
            .is_some_and(|f| {
                f.sample_values.iter().any(|v| {
                    let l = v.to_ascii_lowercase();
                    l.contains("googleapis.com") || l.starts_with("/subscriptions/")
                })
            });
    let has_cloud_signals = has_explicit_csp_signals
        || fl
            .find_scalar_leaves_non_sentinel(&[
                "executionregion",
                "execution_region",
                "projectid",
                "project_id",
                "vercelcache",
                "vercel_cache",
                "deploymentid",
                "deployment_id",
            ])
            .is_some()
        || fl
            .find_path_ci("proxy.region")
            .is_some_and(|f| !f.is_array && !FieldLookup::is_sentinel_only(f));

    let ensure_cloud_provider =
        |bs: &mut Vec<FieldBinding>, used: &mut HashSet<String>| {
            if bs.iter().any(|b| b.target_path == "cloud.provider")
                || !contract.attribute_exists(class_uid, "cloud.provider")
            {
                return;
            }
            if let Some(cp) = cloud_prov_field {
                used.insert(cp.path.to_ascii_lowercase());
                bs.push(bind("cloud.provider", fl.path_op_coalesced(cp)));
            } else {
                let prov = infer_fallback_cloud_provider(fl, source_type, vendor_name);
                bs.push(bind(
                    "cloud.provider",
                    TransformOp::Constant {
                        value: Value::String(prov),
                    },
                ));
            }
        };

    if has_cloud_signals {
        if let Some(cp) = cloud_prov_field {
            if !has_target(bindings, "cloud.provider")
                && contract.attribute_exists(class_uid, "cloud.provider")
            {
                used_sources.insert(cp.path.to_ascii_lowercase());
                bindings.push(bind("cloud.provider", fl.path_op_coalesced(cp)));
            }
        }
        if !has_target(bindings, "cloud.region")
            && contract.attribute_exists(class_uid, "cloud.region")
        {
            let is_non_geo_region = |f: &FieldShapeProfile| -> bool {
                if f.leaf_name != "region" {
                    return true;
                }
                !f.path_segments[..f.path_segments.len().saturating_sub(1)]
                    .iter()
                    .any(|seg| {
                        let sl = seg.to_ascii_lowercase();
                        matches!(
                            sl.as_str(),
                            "geo"
                                | "geoip"
                                | "geographicalcontext"
                                | "location"
                                | "client"
                                | "src"
                                | "source"
                                | "dst"
                                | "dest"
                                | "destination"
                                | "user"
                                | "actor"
                        )
                    })
            };
            let region_op_opt: Option<(TransformOp, Vec<String>)> = if let Some(res_loc) = fl
                .find_path_ci("resource.location")
                .filter(|f| {
                    !f.is_array
                        && !FieldLookup::is_sentinel_only(f)
                        && !used_sources.contains(&f.path.to_ascii_lowercase())
                }) {
                Some((
                    fl.path_op_coalesced(res_loc),
                    vec![res_loc.path.to_ascii_lowercase()],
                ))
            } else {
                let reg_cands: &[&str] = &[
                    "executionregion",
                    "execution_region",
                    "cloud_region",
                    "awsregion",
                    "aws_region",
                    "regionname",
                    "region_name",
                    "region",
                ];
                let mut reg_paths: Vec<Vec<String>> = Vec::new();
                let mut reg_used: Vec<String> = Vec::new();
                for &cand in reg_cands {
                    let mut matches: Vec<&FieldShapeProfile> = fl
                        .fields
                        .values()
                        .filter(|f| {
                            !f.is_array
                                && !FieldLookup::is_sentinel_only(f)
                                && !used_sources.contains(&f.path.to_ascii_lowercase())
                                && is_non_geo_region(f)
                                && FieldLookup::candidate_match_rank(f, cand) > 0
                        })
                        .collect();
                    matches.sort_by(|a, b| {
                        FieldLookup::candidate_match_rank(b, cand)
                            .cmp(&FieldLookup::candidate_match_rank(a, cand))
                            .then_with(|| b.non_empty_count.cmp(&a.non_empty_count))
                            .then_with(|| a.path.cmp(&b.path))
                    });
                    for m in matches {
                        if !reg_paths.contains(&m.path_segments) && reg_paths.len() < 4 {
                            reg_paths.push(m.path_segments.clone());
                            reg_used.push(m.path.to_ascii_lowercase());
                        }
                    }
                }
                if !reg_paths.is_empty() {
                    let op = if reg_paths.len() == 1 {
                        TransformOp::Path {
                            segments: reg_paths.remove(0),
                        }
                    } else {
                        TransformOp::Coalesce { paths: reg_paths }
                    };
                    Some((op, reg_used))
                } else if has_explicit_csp_signals {
                    find_unbound(&["location"], &used_sources)
                        .map(|loc| (fl.path_op_coalesced(loc), vec![loc.path.to_ascii_lowercase()]))
                } else {
                    None
                }
            };
            if let Some((reg_op, reg_used_paths)) = region_op_opt {
                for p in reg_used_paths {
                    used_sources.insert(p);
                }
                bindings.push(bind("cloud.region", reg_op));
                ensure_cloud_provider(bindings, &mut used_sources);
            }
        }
        if !has_target(bindings, "cloud.project_uid")
            && contract.attribute_exists(class_uid, "cloud.project_uid")
        {
            if let Some(prj) = fl
                .find_path_ci("resource.project")
                .filter(|f| {
                    !f.is_array
                        && !FieldLookup::is_sentinel_only(f)
                        && !used_sources.contains(&f.path.to_ascii_lowercase())
                })
                .or_else(|| {
                    fl.find_leaves_filtered(&["project_id", "projectid"], |f| {
                        !f.is_array
                            && !FieldLookup::is_sentinel_only(f)
                            && !used_sources.contains(&f.path.to_ascii_lowercase())
                    })
                })
                .or_else(|| find_unbound(&["project"], &used_sources))
            {
                used_sources.insert(prj.path.to_ascii_lowercase());
                bindings.push(bind(
                    "cloud.project_uid",
                    TransformOp::ToString {
                        input: Box::new(fl.path_op_coalesced(prj)),
                    },
                ));
                ensure_cloud_provider(bindings, &mut used_sources);
            }
        }
        if !has_target(bindings, "cloud.account.name")
            && contract.attribute_exists(class_uid, "cloud.account.name")
        {
            if let Some(pn) = fl
                .find_path_ci("resource.projectdisplayname")
                .filter(|f| !f.is_array && !FieldLookup::is_sentinel_only(f) && !used_sources.contains(&f.path.to_ascii_lowercase()))
                .or_else(|| find_unbound(&["projectdisplayname", "account_name", "accountname"], &used_sources))
            {
                used_sources.insert(pn.path.to_ascii_lowercase());
                bindings.push(bind("cloud.account.name", fl.path_op_coalesced(pn)));
                ensure_cloud_provider(bindings, &mut used_sources);
            }
        }
        if !has_target(bindings, "cloud.org.uid")
            && contract.attribute_exists(class_uid, "cloud.org.uid")
        {
            if let Some(org) = fl
                .find_path_ci("resource.parent")
                .filter(|f| !f.is_array && !FieldLookup::is_sentinel_only(f) && !used_sources.contains(&f.path.to_ascii_lowercase()))
                .or_else(|| find_unbound(&["parent", "org_uid", "organization_uid"], &used_sources))
            {
                used_sources.insert(org.path.to_ascii_lowercase());
                bindings.push(bind(
                    "cloud.org.uid",
                    TransformOp::ToString {
                        input: Box::new(fl.path_op_coalesced(org)),
                    },
                ));
                ensure_cloud_provider(bindings, &mut used_sources);
            }
        }
        if !has_target(bindings, "cloud.org.name")
            && contract.attribute_exists(class_uid, "cloud.org.name")
        {
            if let Some(on) = fl
                .find_path_ci("resource.parentdisplayname")
                .filter(|f| !f.is_array && !FieldLookup::is_sentinel_only(f) && !used_sources.contains(&f.path.to_ascii_lowercase()))
                .or_else(|| find_unbound(&["parentdisplayname", "organization", "org_name"], &used_sources))
            {
                used_sources.insert(on.path.to_ascii_lowercase());
                bindings.push(bind("cloud.org.name", fl.path_op_coalesced(on)));
                ensure_cloud_provider(bindings, &mut used_sources);
            }
        }
    }

    if !has_target(bindings, "cloud.account.uid")
        && contract.attribute_exists(class_uid, "cloud.account.uid")
    {
        if let Some(acct) = fl.find_scalar_leaves_non_sentinel(&[
            "organization_id",
            "organizationid",
            "tenant_id",
            "tenantid",
        ]) {
            used_sources.insert(acct.path.to_ascii_lowercase());
            bindings.push(bind(
                "cloud.account.uid",
                TransformOp::ToString {
                    input: Box::new(fl.path_op_coalesced(acct)),
                },
            ));
            ensure_cloud_provider(bindings, &mut used_sources);
        }
    }

    // Universal scalar role -> `user.groups` (3002) or `actor.user.groups` (6003/4001/2004).
    if let Some(role_f) = find_unbound(&["role", "user_role", "actor_role"], &used_sources) {
        let target_groups = if class_uid == 3002
            && !has_target(bindings, "user.groups")
            && contract.attribute_exists(class_uid, "user.groups")
            && bindings.iter().any(|b| b.target_path.starts_with("user."))
        {
            Some("user.groups")
        } else if !has_target(bindings, "actor.user.groups")
            && contract.attribute_exists(class_uid, "actor.user.groups")
            && bindings.iter().any(|b| b.target_path.starts_with("actor.user."))
        {
            Some("actor.user.groups")
        } else {
            None
        };
        if let Some(tg) = target_groups {
            used_sources.insert(role_f.path.to_ascii_lowercase());
            let mut gf = BTreeMap::new();
            gf.insert("name".to_string(), fl.path_op_coalesced(role_f));
            bindings.push(bind(tg, TransformOp::ObjectArray { fields: gf }));
        }
    }

    // Universal session / connection UID (`session.uid` or `actor.session.uid`).
    if let Some(sid) = find_unbound(
        &["session_id", "sessionid", "connection_id", "connectionid"],
        &used_sources,
    ) {
        if !has_target(bindings, "session.uid")
            && contract.attribute_exists(class_uid, "session.uid")
        {
            used_sources.insert(sid.path.to_ascii_lowercase());
            bindings.push(bind(
                "session.uid",
                TransformOp::ToString {
                    input: Box::new(fl.path_op_coalesced(sid)),
                },
            ));
        } else if !has_target(bindings, "actor.session.uid")
            && contract.attribute_exists(class_uid, "actor.session.uid")
        {
            used_sources.insert(sid.path.to_ascii_lowercase());
            bindings.push(bind(
                "actor.session.uid",
                TransformOp::ToString {
                    input: Box::new(fl.path_op_coalesced(sid)),
                },
            ));
        }
    }

    // Universal `status_detail` fallback for unbound status/state/mute/reason fields.
    if !has_target(bindings, "status_detail")
        && contract.attribute_exists(class_uid, "status_detail")
    {
        if let Some(sd) = find_unbound(
            &["mute", "reason", "status", "state", "errorcode", "error_code", "outcome"],
            &used_sources,
        ) {
            used_sources.insert(sd.path.to_ascii_lowercase());
            bindings.push(bind(
                "status_detail",
                TransformOp::ToString {
                    input: Box::new(fl.path_op_coalesced(sd)),
                },
            ));
        }
    }

    // Universal OCSF 1.10.0 `metadata.*` first-class envelope attributes (merged losslessly into
    // `.metadata` by `vrl_compiler.rs` while preserving `.metadata.version` & `.metadata.product`).
    if !has_target(bindings, "metadata.event_code")
        && contract.attribute_exists(class_uid, "metadata.event_code")
    {
        // Preserve raw event code even if the field also drove `ActivityRule::Mapped`
        // (as long as it wasn't already emitted into another string OCSF binding like `api.operation`).
        let available_for_event_code = |f: &FieldShapeProfile| -> bool {
            let p = f.path.to_ascii_lowercase();
            !used_sources.contains(&p)
                || (activity_sources.contains(&p) && !binding_sources.contains(&p))
        };
        let explicit_ec = fl.find_leaves_filtered(
            &[
                "event_code",
                "eventcode",
                "eventid",
                "event_id",
                "event_type",
                "eventtype",
                "actiontype",
                "action_type",
                "operationname",
                "subtype",
            ],
            |f| {
                !f.is_array
                    && !FieldLookup::is_sentinel_only(f)
                    && is_frequently_populated(f)
                    && available_for_event_code(f)
            },
        );
        // Generic `type`/`kind`/`event` must be top-level or under an event/audit/log/record/meta
        // container — never entity sub-fields like `actor.type` ("user") or `device.type`.
        let generic_ec = if explicit_ec.is_some() {
            None
        } else {
            ["type", "kind", "event"]
                .into_iter()
                .find_map(|k| {
                    fl.fields.get(k).filter(|f| {
                        !f.is_array
                            && !FieldLookup::is_sentinel_only(f)
                            && is_frequently_populated(f)
                            && available_for_event_code(f)
                    })
                })
                .or_else(|| {
                    fl.find_leaves_filtered(&["type", "kind", "event"], |f| {
                        if f.is_array
                            || FieldLookup::is_sentinel_only(f)
                            || !is_frequently_populated(f)
                            || !available_for_event_code(f)
                        {
                            return false;
                        }
                        if f.path_segments.len() <= 1 {
                            return true;
                        }
                        let parent =
                            f.path_segments[f.path_segments.len() - 2].to_ascii_lowercase();
                        matches!(
                            parent.as_str(),
                            "event"
                                | "audit"
                                | "log"
                                | "record"
                                | "meta"
                                | "metadata"
                                | "header"
                                | "envelope"
                        )
                    })
                })
        };
        if let Some(ec) = explicit_ec.or(generic_ec) {
            used_sources.insert(ec.path.to_ascii_lowercase());
            bindings.push(bind(
                "metadata.event_code",
                TransformOp::ToString {
                    input: Box::new(fl.path_op_coalesced(ec)),
                },
            ));
        }
    }
    if !has_target(bindings, "metadata.log_name")
        && contract.attribute_exists(class_uid, "metadata.log_name")
    {
        if let Some(ln) = find_unbound(
            &["logname", "log_name", "notificationconfigname", "category", "log_category", "subcategory"],
            &used_sources,
        ) {
            used_sources.insert(ln.path.to_ascii_lowercase());
            bindings.push(bind(
                "metadata.log_name",
                TransformOp::ToString {
                    input: Box::new(fl.path_op_coalesced(ln)),
                },
            ));
        }
    }
    if !has_target(bindings, "metadata.log_provider")
        && contract.attribute_exists(class_uid, "metadata.log_provider")
    {
        if let Some(lp) = find_unbound(
            &["appname", "module", "source", "provider", "log_provider", "component", "service", "platform"],
            &used_sources,
        ) {
            used_sources.insert(lp.path.to_ascii_lowercase());
            bindings.push(bind(
                "metadata.log_provider",
                TransformOp::ToString {
                    input: Box::new(fl.path_op_coalesced(lp)),
                },
            ));
        }
    }
    if !has_target(bindings, "metadata.log_version")
        && contract.attribute_exists(class_uid, "metadata.log_version")
    {
        if let Some(lv) = find_unbound(
            &["schemaversion", "schema_version", "log_version", "version"],
            &used_sources,
        ) {
            used_sources.insert(lv.path.to_ascii_lowercase());
            bindings.push(bind(
                "metadata.log_version",
                TransformOp::ToString {
                    input: Box::new(fl.path_op_coalesced(lv)),
                },
            ));
        }
    }
    if !has_target(bindings, "metadata.log_level")
        && contract.attribute_exists(class_uid, "metadata.log_level")
    {
        if let Some(ll) = find_unbound(&["level", "log_level", "loglevel"], &used_sources) {
            used_sources.insert(ll.path.to_ascii_lowercase());
            bindings.push(bind(
                "metadata.log_level",
                TransformOp::ToString {
                    input: Box::new(fl.path_op_coalesced(ll)),
                },
            ));
        }
    }
    if !has_target(bindings, "metadata.received_time")
        && contract.attribute_exists(class_uid, "metadata.received_time")
    {
        if let Some(rt) = fl.find_leaves_filtered(
            &["receivetimestamp", "receive_timestamp", "insertiontimestamp", "ingestion_time", "received_at"],
            |f| {
                !f.is_array
                    && !FieldLookup::is_sentinel_only(f)
                    && is_frequently_populated(f)
                    && is_ts_shape(f)
                    && !used_sources.contains(&f.path.to_ascii_lowercase())
            },
        ) {
            used_sources.insert(rt.path.to_ascii_lowercase());
            bindings.push(bind(
                "metadata.received_time",
                TransformOp::ParseTimestamp {
                    format_hint: None,
                    input: Box::new(fl.path_op_coalesced(rt)),
                },
            ));
        }
    }
    if !has_target(bindings, "metadata.original_event_uid")
        && contract.attribute_exists(class_uid, "metadata.original_event_uid")
    {
        let explicit_oid = find_unbound(
            &["trackingid", "tracking_id", "record_id", "recordid", "event_uid"],
            &used_sources,
        );
        // Generic `id`/`uuid` leaves must be top-level or under an event/audit/log/record
        // container — never nested entity IDs like `config.id`, `project.id`, or `actor.id`.
        let generic_oid = if explicit_oid.is_some() {
            None
        } else {
            fl.find_leaves_filtered(&["uuid", "id"], |f| {
                if f.is_array
                    || FieldLookup::is_sentinel_only(f)
                    || !is_frequently_populated(f)
                    || used_sources.contains(&f.path.to_ascii_lowercase())
                {
                    return false;
                }
                if f.path_segments.len() <= 1 {
                    return true;
                }
                let parent = f.path_segments[f.path_segments.len() - 2].to_ascii_lowercase();
                matches!(
                    parent.as_str(),
                    "event" | "audit" | "log" | "record" | "meta" | "metadata" | "header" | "envelope"
                )
            })
        };
        if let Some(oid) = explicit_oid.or(generic_oid) {
            used_sources.insert(oid.path.to_ascii_lowercase());
            bindings.push(bind(
                "metadata.original_event_uid",
                TransformOp::ToString {
                    input: Box::new(fl.path_op_coalesced(oid)),
                },
            ));
        }
    }
    if !has_target(bindings, "metadata.org_uid")
        && contract.attribute_exists(class_uid, "metadata.org_uid")
    {
        if let Some(oid) = fl
            .find_by_parent_and_leaf(
                &["workplace", "workspace", "org", "organization"],
                &["id", "uid"],
            )
            .filter(|f| {
                !f.is_array
                    && !FieldLookup::is_sentinel_only(f)
                    && is_frequently_populated(f)
                    && !used_sources.contains(&f.path.to_ascii_lowercase())
            })
        {
            used_sources.insert(oid.path.to_ascii_lowercase());
            bindings.push(bind(
                "metadata.org_uid",
                TransformOp::ToString {
                    input: Box::new(fl.path_op_coalesced(oid)),
                },
            ));
        }
    }
    if !has_target(bindings, "metadata.tenant_uid")
        && contract.attribute_exists(class_uid, "metadata.tenant_uid")
    {
        if let Some(tid) = find_unbound(
            &["tenant_id", "tenantid", "customer_id", "customerid", "org_id", "organization_id", "organizationid"],
            &used_sources,
        ) {
            used_sources.insert(tid.path.to_ascii_lowercase());
            bindings.push(bind(
                "metadata.tenant_uid",
                TransformOp::ToString {
                    input: Box::new(fl.path_op_coalesced(tid)),
                },
            ));
        }
    }
    if !has_target(bindings, "metadata.labels")
        && contract.attribute_exists(class_uid, "metadata.labels")
    {
        if let Some(lbl) = find_unbound(&["environment", "env", "tier", "namespace"], &used_sources) {
            used_sources.insert(lbl.path.to_ascii_lowercase());
            bindings.push(bind(
                "metadata.labels",
                TransformOp::WrapArray {
                    input: Box::new(fl.path_op_coalesced(lbl)),
                },
            ));
        }
    }
    if !has_target(bindings, "metadata.product.name")
        && contract.attribute_exists(class_uid, "metadata.product.name")
    {
        if let Some(prod) = fl.find_scalar_leaves_non_sentinel(&["deviceproduct"]) {
            bindings.push(bind("metadata.product.name", fl.path_op_coalesced(prod)));
            if let Some(vend) = fl.find_scalar_leaves_non_sentinel(&["devicevendor"]) {
                bindings.push(bind(
                    "metadata.product.vendor_name",
                    fl.path_op_coalesced(vend),
                ));
            }
            if let Some(ver) = fl.find_scalar_leaves_non_sentinel(&["deviceversion"]) {
                bindings.push(bind(
                    "metadata.product.version",
                    TransformOp::ToString {
                        input: Box::new(fl.path_op_coalesced(ver)),
                    },
                ));
            }
        } else if fl.has_leaf("leef_version") {
            if let Some(prod) = fl.find_scalar_leaves_non_sentinel(&["product"]) {
                bindings.push(bind("metadata.product.name", fl.path_op_coalesced(prod)));
                if let Some(vend) = fl.find_scalar_leaves_non_sentinel(&["vendor"]) {
                    bindings.push(bind(
                        "metadata.product.vendor_name",
                        fl.path_op_coalesced(vend),
                    ));
                }
                if let Some(ver) = fl.find_scalar_leaves_non_sentinel(&["product_version"]) {
                    bindings.push(bind(
                        "metadata.product.version",
                        TransformOp::ToString {
                            input: Box::new(fl.path_op_coalesced(ver)),
                        },
                    ));
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn synth_http_4002(
    profile: &FeedProfile,
    fl: &FieldLookup<'_>,
    name: String,
    match_values: Vec<String>,
    class_name: String,
    category_uid: u32,
    category_name: String,
    time: Option<TransformOp>,
    severity_source: Option<TransformOp>,
) -> BranchSpec {
    let mut bindings = Vec::new();
    let is_web_access_log = matches!(
        profile.format,
        DetectedFormat::ApacheCombined
            | DetectedFormat::ApacheCommon
            | DetectedFormat::ApacheError
            | DetectedFormat::NginxCombined
    );

    // HTTP method -> dynamic ActivityRule::Mapped + http_request.http_method
    let method_op = fl
        .find_leaves_coalesced_op(
            &[
                "method",
                "http_method",
                "httpmethod",
                "request_method",
                "requestmethod",
                "reqmethod",
                "ibm_requestmethod",
                "clientrequestmethod",
                "cs_method",
                "csmethod",
            ],
            true,
        )
        .filter(|(_, f)| {
            f.leaf_name != "method"
                || crate::contract_binder::is_http_method_shaped(f)
                || f.http_method_ratio > 0.0
        })
        .map(|(op, _)| op)
        .or_else(|| {
            fl.find_best_by(|f| {
                if !f.is_array && crate::contract_binder::is_http_method_shaped(f) {
                    f.http_method_ratio.max(0.75)
                } else {
                    0.0
                }
            })
            .map(|f| fl.path_op_coalesced(f))
        })
        .or_else(|| {
            // NGINX `parse_nginx_log` exposes unsplit `request` ("GET /path HTTP/1.1"),
            // and S3 Server Access exposes `requesturi` ("PUT /bucket/key HTTP/1.1").
            fl.find_leaves_coalesced_op(&["request", "requesturi"], true)
                .filter(|(_, f)| {
                    f.url_ratio < 0.5
                        && (f.leaf_name == "request"
                            || f.sample_values
                                .iter()
                                .any(|v| v.contains(' ') && v.contains("HTTP/")))
                })
                .map(|(op, _)| TransformOp::SplitIndex {
                    input: Box::new(op),
                    delim: " ".to_string(),
                    index: 0,
                })
        });

    let activity = if let Some(ref mop) = method_op {
        bindings.push(bind(
            "http_request.http_method",
            TransformOp::Uppercase {
                input: Box::new(mop.clone()),
            },
        ));
        http_method_activity_rule(mop.clone())
    } else {
        // Never invent `GET` when the source log does not carry an HTTP method (e.g. WAF/ModSecurity
        // / Coraza / Apache error logs); OCSF 4002 `activity_id=99` ("Other") is honest and avoids
        // `HTTP_METHOD_UNSUPPORTED` hallucinations.
        ActivityRule::Constant {
            activity_id: 99,
            activity_name: "Other".to_string(),
        }
    };

    // Preserve outer shipper/container metadata when present (BP-8) without shadowing inner `host`,
    // and bind syslog/CEF/LEEF appliance device identity (hostname/ip/name) safely on proxy/URL filters.
    let is_syslog_http = matches!(
        profile.format,
        DetectedFormat::Syslog | DetectedFormat::Cef | DetectedFormat::Leef
    ) || fl.has_leaf("appname")
        || fl.has_leaf("facility");
    if let Some(env_host) = fl
        .find_path_ci("_envelope.host.name")
        .filter(|f| f.public_etld1_count < 2)
    {
        bindings.push(bind("device.hostname", path_op(env_host)));
    } else if is_syslog_http {
        if let Some(dev_h) = fl
            .find_scalar_leaves_non_sentinel(&["device_hostname", "dvchost", "devname", "hostname"])
            .filter(|f| is_hostname_guard_compatible(f) && f.public_etld1_count < 2)
        {
            bindings.push(bind(
                "device.hostname",
                TransformOp::HostnameGuard {
                    input: Box::new(path_op(dev_h)),
                },
            ));
        }
    }
    if let Some(dev_ip) = fl
        .find_scalar_leaves_non_sentinel(&["device_ip", "deviceip", "origin"])
        .filter(|f| f.ip_ratio >= 0.5)
    {
        bindings.push(bind(
            "device.ip",
            TransformOp::IpGuard {
                input: Box::new(path_op(dev_ip)),
            },
        ));
    }
    if let Some(dev_name) = fl.find_scalar_leaves_non_sentinel(&[
        "originsicname",
        "origin_sic_name",
        "device_display_name",
    ]) {
        bindings.push(bind("device.name", path_op(dev_name)));
    }
    if let Some(env_cname) = fl.find_path_ci("_envelope.kubernetes.container.name") {
        bindings.push(bind("container.name", path_op(env_cname)));
    }

    // Positional CSV/Unstructured shape helpers (e.g. PAN-OS THREAT/url CSV, AWS ALB, AWS S3)
    let pos_cols = fl.positional_columns();
    let pos_ips: Vec<&FieldShapeProfile> = pos_cols
        .iter()
        .filter(|(_, f)| f.ip_ratio >= 0.5 || f.ip_port_ratio >= 0.5)
        .map(|(_, f)| *f)
        .collect();
    let pos_ip_ports: Vec<&FieldShapeProfile> = pos_cols
        .iter()
        .filter(|(_, f)| f.ip_port_ratio >= 0.5)
        .map(|(_, f)| *f)
        .collect();
    // Positional ELFF/proxy `cs-host` immediately followed by `cs-uri-port` (e.g. 443/80/8080/8443).
    // Computed before `pos_port_pair` so adjacent `(sc-bytes, cs-bytes)` byte columns are never
    // mistaken for `(src_port, dst_port)` on W3C ELFF proxy logs.
    let elff_dst_port: Option<&FieldShapeProfile> = pos_cols
        .windows(2)
        .find(|w| {
            w[1].0 == w[0].0 + 1
                && w[0].1.domain_ratio >= 0.5
                && w[1].1.port_ratio >= 0.8
                && w[1].1.int_ratio >= 0.8
        })
        .map(|w| w[1].1);
    let pos_port_pair = if elff_dst_port.is_some() {
        None
    } else {
        find_positional_port_pair(&pos_cols, pos_ips.first().copied())
    };

    // Client / source endpoint (`host` is client IP ONLY on Apache/Nginx web logs; never on proxy JSON!)
    let client_pair = if is_web_access_log {
        fl.find_leaves_coalesced_op(
            &[
                "client",
                "host",
                "client_ip",
                "remote_addr",
                "src_ip",
                "source_ip",
            ],
            true,
        )
    } else {
        fl.find_leaves_coalesced_op(
            &[
                "client_ip",
                "clientip",
                "cliip",
                "ibm_remotehost",
                "downstream_remote_address",
                "internal_ip",
                "internalip",
                "external_ip",
                "externalip",
                "client_host",
                "clienthost",
                "client_addr",
                "clientaddr",
                "caller_ip",
                "callerip",
                "calleripaddress",
                "originator_ip",
                "user_ip",
                "c_ip",
                "cip",
                "src_ip",
                "srcip",
                "source_ip",
                "sourceip",
                "id.orig_h",
                "id_orig_h",
                "remote_addr",
                "remote_ip",
                "remoteip",
                "actoripaddress",
                "useripaddress",
                "user_ip_address",
                "true_ip",
                "socket_ip",
                "clientpublicip",
                "ip_address",
                "src",
                "client",
            ],
            true,
        )
        .or_else(|| {
            fl.find_path_ci_coalesced("origin.address")
                .or_else(|| fl.find_leaves_coalesced_op(&["ip"], true))
                .filter(|(_, f)| has_valid_ip_sample(f) && !f.path.to_ascii_lowercase().starts_with("page."))
        })
        .or_else(|| pos_ips.first().copied().map(|f| (path_op(f), f)))
    };
    let client_field = client_pair.as_ref().map(|(_, f)| *f);
    let mut src_ip_port_used: Option<&str> = None;
    if let Some((cf_op, cf)) = client_pair {
        bindings.push(bind("src_endpoint.ip", ip_op_for_field(cf_op.clone(), cf)));
        if cf.ip_port_ratio > 0.0 {
            src_ip_port_used = Some(cf.path.as_str());
            bindings.push(bind(
                "src_endpoint.port",
                TransformOp::SplitHostPort {
                    input: Box::new(cf_op.clone()),
                    part: HostPortPart::Port,
                },
            ));
        }
        if is_hostname_guard_compatible(cf) {
            bindings.push(bind(
                "src_endpoint.hostname",
                TransformOp::HostnameGuard {
                    input: Box::new(cf_op),
                },
            ));
        }
    } else if let Some(cip) = pos_ip_ports.first().copied() {
        src_ip_port_used = Some(cip.path.as_str());
        bindings.push(bind(
            "src_endpoint.ip",
            TransformOp::IpGuard {
                input: Box::new(TransformOp::SplitHostPort {
                    input: Box::new(path_op(cip)),
                    part: HostPortPart::Host,
                }),
            },
        ));
        bindings.push(bind(
            "src_endpoint.port",
            TransformOp::SplitHostPort {
                input: Box::new(path_op(cip)),
                part: HostPortPart::Port,
            },
        ));
    }
    let mut src_port_path: Option<&str> = None;
    if src_ip_port_used.is_none() && client_field.is_some() {
        let src_port_cands: &[&str] = if matches!(profile.format, DetectedFormat::ApacheError) {
            &["port", "client_port", "clientport", "clientsrcport", "src_port", "source_port", "srcport", "s_port", "id.orig_p", "id_orig_p"]
        } else {
            &["client_port", "clientport", "clientsrcport", "src_port", "source_port", "srcport", "s_port", "id.orig_p", "id_orig_p"]
        };
        if let Some((sp_op, sp_f)) = fl
            .find_leaves_coalesced_op(src_port_cands, true)
            .or_else(|| pos_port_pair.map(|(s, _)| (path_op(s), s)))
        {
            src_port_path = Some(sp_f.path.as_str());
            bindings.push(bind(
                "src_endpoint.port",
                TransformOp::ToInt {
                    input: Box::new(sp_op),
                },
            ));
        }
    }
    if client_field.is_some() || src_ip_port_used.is_some() {
        if let Some((cc_op, _)) = fl.find_leaves_coalesced_op(&["clientcountry", "country"], true) {
            bindings.push(bind("src_endpoint.location.country", cc_op));
        }
        if let Some((city_op, _)) = fl.find_leaves_coalesced_op(&["clientcity"], true) {
            bindings.push(bind("src_endpoint.location.city", city_op));
        }
        if let Some(site_f) =
            fl.find_scalar_leaves_non_sentinel(&["location", "spriv", "physical_site", "site"])
        {
            bindings.push(bind("src_endpoint.location.region", path_op(site_f)));
        }
        if let Some(s_if) = fl.find_scalar_leaves_non_sentinel(&["ingressinterface", "in_interface", "srcintf", "src_intf", "ifname"]) {
            bindings.push(bind("src_endpoint.interface_name", path_op(s_if)));
        }
        if let Some(s_z) = fl.find_scalar_leaves_non_sentinel(&["ingresszone", "inzone", "srczone", "src_zone", "source_zone"]) {
            bindings.push(bind("src_endpoint.zone", path_op(s_z)));
        }
    }

    // Target host -> dst_endpoint.hostname + http_request.url.hostname (NEVER device.hostname on 4002!)
    let target_host_pair = if !is_web_access_log {
        fl.find_path_ci_coalesced("http.hostname")
            .or_else(|| {
                fl.find_leaves_coalesced_op(
                    &[
                        "clientrequesthost",
                        "request_host",
                        "requesthost",
                        "reqhost",
                        "request_addr",
                        "requestaddr",
                        "origin_host",
                        "originhost",
                        "downstream_host",
                        "cs_host",
                        "cshost",
                        "hostheader",
                        ":authority",
                        "authority",
                        "host",
                        "http_host",
                        "dhost",
                        "dst_host",
                        "dest_host",
                        "destination_host",
                        "domain",
                        "server_hostname",
                        "server_name",
                        "zonename",
                    ],
                    true,
                )
            })
            .or_else(|| {
                fl.find_scalar_leaves_non_sentinel(&["hostname"])
                    .filter(|f| f.public_etld1_count >= 2 && is_hostname_guard_compatible(f))
                    .map(|f| (path_op(f), f))
            })
            .or_else(|| {
                pos_cols
                    .iter()
                    .find(|(_, f)| {
                        f.domain_ratio >= 0.5
                            && f.url_ratio < 0.5
                            && f.ip_port_ratio < 0.5
                            && f.file_path_ratio < 0.5
                    })
                    .map(|(_, f)| (path_op(f), *f))
            })
    } else {
        fl.find_leaves_coalesced_op(&["http_host", "vhost", "server_name", "hostname"], true)
    };
    let target_host_field = target_host_pair.as_ref().map(|(_, f)| *f);
    if let Some((hf_op, _)) = target_host_pair.filter(|(_, f)| f.ip_ratio < 0.5) {
        bindings.push(bind(
            "dst_endpoint.hostname",
            TransformOp::HostnameGuard {
                input: Box::new(hf_op.clone()),
            },
        ));
        bindings.push(bind(
            "http_request.url.hostname",
            TransformOp::HostnameGuard {
                input: Box::new(hf_op),
            },
        ));
    }

    // Upstream / destination endpoint (`ip:port` combined OR separate ip + port)
    let ip_port_field = fl
        .find_leaves_non_sentinel(&["upstream_addr", "dst_addr", "dest_addr", "backend_addr"])
        .filter(|f| f.ip_port_ratio >= 0.5)
        .or_else(|| {
            fl.find_best_by(|f| {
                if f.ip_port_ratio >= 0.5
                    && client_field.is_none_or(|cf| cf.path != f.path)
                    && src_ip_port_used.is_none_or(|sp| sp != f.path)
                {
                    f.ip_port_ratio
                } else {
                    0.0
                }
            })
        });

    let mut dst_port_bound = false;
    let mut dst_id_bound = target_host_field.is_some();
    if let Some(up) = ip_port_field {
        bindings.push(bind(
            "dst_endpoint.ip",
            TransformOp::IpGuard {
                input: Box::new(TransformOp::SplitHostPort {
                    input: Box::new(path_op(up)),
                    part: HostPortPart::Host,
                }),
            },
        ));
        if target_host_field.is_none() {
            bindings.push(bind(
                "dst_endpoint.hostname",
                TransformOp::HostnameGuard {
                    input: Box::new(TransformOp::SplitHostPort {
                        input: Box::new(path_op(up)),
                        part: HostPortPart::Host,
                    }),
                },
            ));
        }
        bindings.push(bind(
            "dst_endpoint.port",
            TransformOp::SplitHostPort {
                input: Box::new(path_op(up)),
                part: HostPortPart::Port,
            },
        ));
        dst_port_bound = true;
        dst_id_bound = true;
    } else if let Some(dip) = fl
        .find_leaves_non_sentinel(&[
            "dst_ip",
            "dest_ip",
            "destination_ip",
            "destinationip",
            "id.resp_h",
            "id_resp_h",
            "originip",
            "edgeip",
            "upstream_ip",
            "server_ip",
            "serverip",
            "s_ip",
            "dst",
        ])
        .or_else(|| pos_ips.get(1).copied())
    {
        bindings.push(bind(
            "dst_endpoint.ip",
            TransformOp::IpGuard {
                input: Box::new(path_op(dip)),
            },
        ));
        dst_id_bound = true;
    }

    // Proxy / NAT egress IP (`network_proxy` profile -> `proxy_endpoint.ip`)
    if let Some(proxy_ip) = fl
        .find_scalar_leaves_non_sentinel(&[
            "clientpublicip",
            "client_public_ip",
            "srcpostnat",
            "src_post_nat",
            "proxy_ip",
            "proxyip",
            "nat_ip",
            "natip",
            "xlatesrc",
            "src_nat_ip",
        ])
        .filter(|f| f.ip_ratio >= 0.5)
        .or_else(|| pos_ips.get(2).copied())
    {
        bindings.push(bind(
            "proxy_endpoint.ip",
            TransformOp::IpGuard {
                input: Box::new(path_op(proxy_ip)),
            },
        ));
    }

    let dst_port_cands: &[&str] = if matches!(profile.format, DetectedFormat::ApacheError) {
        &["dst_port", "dest_port", "destination_port", "server_port", "id.resp_p", "id_resp_p"]
    } else {
        &["dst_port", "dest_port", "destination_port", "server_port", "id.resp_p", "id_resp_p", "port"]
    };
    let mut dst_port_path: Option<&str> = None;
    if let Some(dp) = fl
        .find_leaves_filtered(dst_port_cands, |f| {
            !f.is_array
                && !FieldLookup::is_sentinel_only(f)
                && src_port_path.is_none_or(|sp| sp != f.path)
                && !(f.leaf_name.eq_ignore_ascii_case("port")
                    && f.path_segments.len() >= 2
                    && matches!(
                        crate::profiler::normalize_field_leaf_name(
                            &f.path_segments[f.path_segments.len() - 2]
                        )
                        .as_str(),
                        "client" | "src" | "source"
                    ))
        })
        .or_else(|| {
            fl.find_scalar_leaves_non_sentinel(&["service"])
                .filter(|f| f.int_ratio >= 0.8)
        })
        .or_else(|| elff_dst_port)
        .or_else(|| pos_port_pair.map(|(_, d)| d))
    {
        dst_port_path = Some(dp.path.as_str());
        if !dst_port_bound && dst_id_bound {
            bindings.push(bind(
                "dst_endpoint.port",
                TransformOp::ToInt {
                    input: Box::new(fl.path_op_coalesced(dp)),
                },
            ));
        } else {
            bindings.push(bind(
                "http_request.url.port",
                TransformOp::ToInt {
                    input: Box::new(fl.path_op_coalesced(dp)),
                },
            ));
        }
    }
    if dst_id_bound {
        if let Some(d_z) = fl.find_scalar_leaves_non_sentinel(&["egresszone", "outzone", "dstzone", "dst_zone", "destination_zone"]) {
            bindings.push(bind("dst_endpoint.zone", path_op(d_z)));
        }
        if let Some(dst_ip_idx) = pos_ips
            .get(1)
            .and_then(|f| f.leaf_name.strip_prefix("col_"))
            .and_then(|s| s.parse::<usize>().ok())
        {
            if let Some((_, cc_f)) = pos_cols.iter().find(|(idx, f)| {
                *idx == dst_ip_idx + 1
                    && !f.sample_values.is_empty()
                    && f.sample_values.iter().all(|v| {
                        v.len() == 2 && v.bytes().all(|b| b.is_ascii_uppercase())
                    })
            }) {
                bindings.push(bind("dst_endpoint.location.country", path_op(cc_f)));
            }
        }
    }

    // URL, path, scheme, user agent, referrer, protocol
    let url_pair = fl
        .find_leaves_coalesced_op(
            &[
                "http_target",
                "full_url",
                "url",
                "request_url",
                "requesturl",
                "uri",
                "clientrequesturi",
            ],
            true,
        )
        .or_else(|| {
            let has_w3c = crate::contract_binder::cluster_has_w3c_client_fields(fl.fields);
            let has_local = crate::contract_binder::cluster_has_local_endpoint_fields(fl.fields);
            fl.find_best_by(|f| {
                let is_referer_leaf = matches!(
                    f.leaf_name.as_str(),
                    "referer"
                        | "referrer"
                        | "http_referer"
                        | "http_refer"
                        | "clientrequestreferer"
                        | "request_referer"
                        | "requestreferer"
                ) || crate::contract_binder::canonicalize_telemetry_key(f, has_w3c, has_local)
                    .concept_without_dir
                    == "referrer";
                if !f.is_array
                    && !is_referer_leaf
                    && f.url_ratio >= 0.5
                    && (!f.leaf_name.starts_with("col_") || f.null_rate < 0.5)
                {
                    f.url_ratio
                } else {
                    0.0
                }
            })
            .map(|f| (fl.path_op_coalesced(f), f))
        })
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(_, f)| {
                    f.url_path_ratio >= 0.5 && f.file_path_ratio < 0.5 && f.null_rate < 0.5
                })
                .map(|(_, f)| (path_op(f), *f))
        })
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(_, f)| {
                    f.sample_values
                        .iter()
                        .any(|v| v.contains('/') && v.contains('.') && !v.contains(' '))
                })
                .map(|(_, f)| (path_op(f), *f))
        });
    let url_field = url_pair.as_ref().map(|(_, f)| *f);
    if let Some((uf_op, uf)) = url_pair {
        if uf.url_path_ratio >= 0.5 && uf.url_ratio < 0.5 {
            bindings.push(bind("http_request.url.path", uf_op));
        } else {
            bindings.push(bind("http_request.url.url_string", uf_op));
        }
        if let Some(cat_f) = fl.find_leaves_non_sentinel(&[
            "url_category",
            "urlcategory",
            "web_category",
            "app_category",
            "matched_category",
            "site_category",
            "cat",
        ]) {
            let cat_op = if cat_f.is_array {
                path_op(cat_f)
            } else {
                TransformOp::WrapArray {
                    input: Box::new(path_op(cat_f)),
                }
            };
            bindings.push(bind("http_request.url.categories", cat_op));
        }
    }
    if let Some((pf_op, _)) = fl.find_leaves_coalesced_op(
        &[
            "path",
            "url_path",
            "uri_path",
            "request_path",
            "requestpath",
            "reqpath",
            "ibm_uripath",
            "clientrequestpath",
            "x-envoy-origin-path",
            "x-envoy-original-path",
            "cs_uri_stem",
            "uristem",
        ],
        true,
    ) {
        bindings.push(bind("http_request.url.path", pf_op));
    } else if let Some((req_op, req)) = fl
        .find_leaves_coalesced_op(&["request", "requesturi"], true)
        .filter(|(_, r)| url_field.is_none_or(|uf| uf.path != r.path) && r.url_ratio < 0.5)
    {
        if req
            .sample_values
            .iter()
            .any(|v| v.contains(' '))
        {
            // NGINX unsplit `request` or S3 `requesturi`: `"GET /path HTTP/1.1"`
            bindings.push(bind(
                "http_request.url.path",
                TransformOp::SplitIndex {
                    input: Box::new(req_op),
                    delim: " ".to_string(),
                    index: 1,
                },
            ));
        } else {
            bindings.push(bind("http_request.url.path", req_op));
        }
    }
    if let Some((qs_op, _)) = fl
        .find_leaves_coalesced_op(
            &[
                "args",
                "query_string",
                "querystr",
                "clientrequestquery",
                "requestquery",
                "cs_uri_query",
                "uriquery",
            ],
            true,
        )
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(_, f)| {
                    !f.sample_values.is_empty()
                        && f.sample_values
                            .iter()
                            .all(|v| v.starts_with('?') && v.len() >= 2)
                })
                .map(|(_, f)| (path_op(f), *f))
        })
    {
        bindings.push(bind("http_request.url.query_string", qs_op));
    }
    let is_http_scheme_val = |v: &str| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "http" | "https" | "h2" | "h3" | "ws" | "wss" | "ftp" | "ssl" | "tls" | "http_proxy"
        )
    };
    let mut scheme_bound_path: Option<&str> = None;
    if let Some((sf_op, sf_f)) = fl
        .find_leaves_coalesced_op(
            &[
                "scheme",
                "url_scheme",
                "clientrequestscheme",
                "requestscheme",
                "request_scheme",
            ],
            true,
        )
        .or_else(|| {
            fl.find_scalar_leaves_non_sentinel(&["proto", "protocol", "app"])
                .filter(|f| {
                    !f.sample_values.is_empty()
                        && f.sample_values.iter().all(|v| is_http_scheme_val(v))
                })
                .map(|f| (fl.path_op_coalesced(f), f))
        })
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(_, f)| {
                    f.null_rate < 0.5
                        && !f.sample_values.is_empty()
                        && f.sample_values.iter().all(|v| is_http_scheme_val(v))
                })
                .map(|(_, f)| (path_op(f), *f))
        })
    {
        scheme_bound_path = Some(sf_f.path.as_str());
        bindings.push(bind("http_request.url.scheme", sf_op.clone()));
        bindings.push(bind("app_protocol_name", sf_op));
    }
    if let Some((ua_op, _)) = fl
        .find_leaves_coalesced_op(
            &[
                "user_agent",
                "useragent",
                "user-agent",
                "ua",
                "ibm_useragent",
                "clientrequestuseragent",
                "requestclientapplication",
                "agent",
                "http_user_agent",
            ],
            true,
        )
        .or_else(|| {
            fl.find_leaves_non_sentinel(&[
                "user_agent",
                "useragent",
                "user-agent",
                "http_user_agent",
            ])
            .filter(|f| f.is_array)
            .map(|f| {
                let mut segs = f.path_segments.clone();
                segs.push("0".to_string());
                (TransformOp::Path { segments: segs }, f)
            })
        })
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(_, f)| {
                    f.sample_values.iter().any(|v| {
                        v.starts_with("Mozilla/")
                            || v.starts_with("curl/")
                            || v.starts_with("python-")
                            || v.starts_with("S3Console/")
                            || v.starts_with("aws-cli/")
                            || v.starts_with("aws-sdk-")
                            || v.starts_with("boto3/")
                            || v.starts_with("axios/")
                            || v.starts_with("kube-probe/")
                            || v.starts_with("sqlmap/")
                    })
                })
                .map(|(_, f)| (path_op(f), *f))
        })
    {
        bindings.push(bind("http_request.user_agent", ua_op));
    }
    if let Some(xff) = fl.find_scalar_leaves_non_sentinel(&["x-forwarded-for", "xff"]) {
        bindings.push(bind(
            "http_request.x_forwarded_for",
            TransformOp::IpGuard {
                input: Box::new(TransformOp::SplitIndex {
                    input: Box::new(fl.path_op_coalesced(xff)),
                    delim: ",".to_string(),
                    index: 0,
                }),
            },
        ));
    }
    if let Some((rf_op, _)) = fl
        .find_scalar_or_first_elem(&[
            "referrer",
            "referer",
            "http_referer",
            "http_refer",
            "clientrequestreferer",
            "request_referer",
            "requestreferer",
        ])
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(_, f)| {
                    f.url_ratio >= 0.5 && url_field.is_none_or(|uf| uf.path != f.path)
                })
                .map(|(_, f)| (path_op(f), *f))
        })
    {
        bindings.push(bind("http_request.referrer", rf_op));
    }
    if let Some((ver_op, _)) = fl
        .find_leaves_coalesced_op(
            &[
                "http_version",
                "httpversion",
                "clientrequestprotocol",
                "requestprotocol",
                "request_protocol",
                "cs_version",
                "protocol",
            ],
            true,
        )
        .filter(|(_, f)| scheme_bound_path.is_none_or(|sp| sp != f.path))
    {
        bindings.push(bind("http_request.version", ver_op));
    }

    // HTTP response code, content_type, lengths & traffic bytes
    let status_code_pair = fl
        .find_leaves_coalesced_op(
            &[
                "status_code",
                "edgeresponsestatus",
                "downstreamstatus",
                "originstatus",
                "sc_status",
                "scstatus",
                "httpstatus",
                "http_status_code",
                "status",
                "http_status",
                "response_code",
                "responsecode",
                "ibm_responsecode",
                "respcode",
            ],
            true,
        )
        .filter(|(_, f)| {
            f.int_ratio >= 0.5
                || f.http_status_ratio >= 0.5
                || f.sample_values
                    .iter()
                    .any(|v| v.trim().parse::<u16>().is_ok_and(|c| (100..=599).contains(&c)))
        })
        .or_else(|| {
            let has_w3c = crate::contract_binder::cluster_has_w3c_client_fields(fl.fields);
            let has_local = crate::contract_binder::cluster_has_local_endpoint_fields(fl.fields);
            fl.find_best_by(|f| {
                if f.is_array || FieldLookup::is_sentinel_only(f) {
                    return 0.0;
                }
                let st = crate::contract_binder::canonicalize_telemetry_key(f, has_w3c, has_local);
                if matches!(
                    st.concept_without_dir.as_str(),
                    "http_status_code" | "result_code" | "status_code"
                ) && (f.http_status_ratio >= 0.5
                    || (f.int_ratio >= 0.5
                        && f.sample_values.iter().any(|v| {
                            v.trim()
                                .parse::<u16>()
                                .is_ok_and(|c| (100..=599).contains(&c))
                        })))
                {
                    2.0 + f.http_status_ratio
                } else {
                    0.0
                }
            })
            .map(|f| (fl.path_op_coalesced(f), f))
        })
        .or_else(|| {
            let has_w3c = crate::contract_binder::cluster_has_w3c_client_fields(fl.fields);
            let has_local = crate::contract_binder::cluster_has_local_endpoint_fields(fl.fields);
            fl.find_best_by(|f| {
                if !f.is_array
                    && f.http_status_ratio >= 0.5
                    && !f.leaf_name.starts_with("col_")
                    && src_port_path.is_none_or(|sp| sp != f.path)
                    && dst_port_path.is_none_or(|dp| dp != f.path)
                    && !matches!(f.leaf_name.as_str(), "service" | "port" | "s_port" | "d_port")
                    && !matches!(
                        crate::contract_binder::canonicalize_telemetry_key(f, has_w3c, has_local)
                            .concept_without_dir
                            .as_str(),
                        "port"
                            | "bytes"
                            | "bytes_in"
                            | "bytes_out"
                            | "packets"
                            | "packets_in"
                            | "packets_out"
                            | "duration"
                            | "pid"
                            | "process_pid"
                            | "file_size"
                    )
                {
                    f.http_status_ratio
                } else {
                    0.0
                }
            })
            .map(|f| (fl.path_op_coalesced(f), f))
        })
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(_, f)| {
                    f.http_status_ratio >= 0.8
                        && f.int_ratio >= 0.8
                        && f.sample_values
                            .iter()
                            .all(|v| v.parse::<u16>().is_ok_and(|c| (200..=599).contains(&c)))
                        && pos_port_pair
                            .is_none_or(|(s, d)| s.path != f.path && d.path != f.path)
                })
                .map(|(_, f)| (path_op(f), *f))
        });
    let status_code_field = status_code_pair.as_ref().map(|(_, f)| *f);
    let status_code_op = status_code_pair.as_ref().map(|(op, _)| op.clone());
    if let Some(sc_op) = &status_code_op {
        bindings.push(bind(
            "http_response.code",
            TransformOp::ToInt {
                input: Box::new(sc_op.clone()),
            },
        ));
    }
    if let Some((ct_op, _)) = fl
        .find_leaves_coalesced_op(
            &["content_type", "edgeresponsecontenttype", "http_content_type"],
            true,
        )
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(_, f)| {
                    f.sample_values.iter().any(|v| {
                        v.starts_with("text/")
                            || v.starts_with("application/")
                            || v.starts_with("image/")
                    })
                })
                .map(|(_, f)| (path_op(f), *f))
        })
    {
        bindings.push(bind("http_response.content_type", ct_op));
    }

    let mut bound_bytes_in = false;
    let mut bound_bytes_out = false;
    let mut bound_duration = false;
    // Per OCSF `network_traffic`: `bytes_out` = src -> dst (HTTP request), `bytes_in` = dst -> src (HTTP response).
    if let Some((req_b_op, _)) = fl
        .find_leaves_coalesced_op(
            &[
                "request_bytes",
                "requestsize",
                "requestcontentsize",
                "request_content_size",
                "clientrequestbytes",
                "req_bytes",
                "reqlen",
                "cs_bytes",
                "srcbytes",
                "bytes_out",
                "sent_bytes",
                "bytes_sent",
                "ibm_bytessent",
            ],
            true,
        )
        .or_else(|| {
            fl.find_scalar_leaves_non_sentinel(&["out"])
                .filter(|f| f.int_ratio >= 0.5)
                .map(|f| (fl.path_op_coalesced(f), f))
        })
    {
        bindings.push(bind(
            "traffic.bytes_out",
            TransformOp::ToInt {
                input: Box::new(req_b_op.clone()),
            },
        ));
        bindings.push(bind(
            "http_request.length",
            TransformOp::ToInt {
                input: Box::new(req_b_op),
            },
        ));
        bound_bytes_out = true;
    }
    if let Some((resp_b_op, _)) = fl
        .find_leaves_coalesced_op(
            &[
                "response_bytes",
                "responsesize",
                "downstreamcontentsize",
                "origincontentsize",
                "responsecontentsize",
                "edgeresponsebytes",
                "edgeresponsebodybytes",
                "bytessent",
                "objectsize",
                "resp_bytes",
                "sc_bytes",
                "dstbytes",
                "bytes_in",
                "received_bytes",
                "bytes_received",
                "size",
                "body_bytes_sent",
                "bytes",
                "content_length",
                "length",
            ],
            true,
        )
        .or_else(|| {
            fl.find_scalar_leaves_non_sentinel(&["in"])
                .filter(|f| f.int_ratio >= 0.5)
                .map(|f| (fl.path_op_coalesced(f), f))
        })
    {
        bindings.push(bind(
            "traffic.bytes_in",
            TransformOp::ToInt {
                input: Box::new(resp_b_op.clone()),
            },
        ));
        if status_code_op.is_some() {
            bindings.push(bind(
                "http_response.length",
                TransformOp::ToInt {
                    input: Box::new(resp_b_op),
                },
            ));
        }
        bound_bytes_in = true;
    }
    if let Some(tot_b) = fl.find_scalar_leaves_non_sentinel(&["total_bytes", "bytes"]) {
        if fl.has_leaf("received_bytes") || fl.has_leaf("sent_bytes") || fl.has_leaf("bytes_in") || fl.has_leaf("bytes_out") {
            bindings.push(bind(
                "traffic.bytes",
                TransformOp::ToInt {
                    input: Box::new(path_op(tot_b)),
                },
            ));
        }
    }
    // Network transport connection metadata when proxy/URL filter runs on a firewall appliance
    if let Some(proto) = fl.find_scalar_leaves_non_sentinel(&["proto", "protocol_id"]) {
        if proto.int_ratio >= 0.5 && proto.proto_ratio < 0.5 {
            let mut proto_map = BTreeMap::new();
            proto_map.insert("1".to_string(), Value::from("icmp"));
            proto_map.insert("6".to_string(), Value::from("tcp"));
            proto_map.insert("17".to_string(), Value::from("udp"));
            bindings.push(bind(
                "connection_info.protocol_name",
                TransformOp::EnumMap {
                    input: Box::new(path_op(proto)),
                    table: proto_map,
                    default: Value::from("unknown"),
                },
            ));
            bindings.push(bind(
                "connection_info.protocol_num",
                TransformOp::ToInt {
                    input: Box::new(path_op(proto)),
                },
            ));
        }
    }
    if let Some(dir_f) = fl.find_scalar_leaves_non_sentinel(&["ifdir", "flowdirection", "traffic_direction"]) {
        let mut tbl = BTreeMap::new();
        tbl.insert("egress".to_string(), Value::from(2));
        tbl.insert("outbound".to_string(), Value::from(2));
        tbl.insert("ingress".to_string(), Value::from(1));
        tbl.insert("inbound".to_string(), Value::from(1));
        bindings.push(bind(
            "connection_info.direction_id",
            TransformOp::EnumMap {
                input: Box::new(path_op(dir_f)),
                table: tbl,
                default: Value::from(0),
            },
        ));
    }

    if let Some((dur_op, _)) = fl
        .find_leaves_coalesced_op(
            &[
                "duration_ms",
                "duration",
                "latency_ms",
                "totaltime",
                "turnaroundtime",
                "edgetimetofirstbytems",
            ],
            true,
        )
        .or_else(|| {
            // W3C ELFF `date time time-taken` (`col_0 = YYYY-MM-DD`, `col_1 = HH:MM:SS`, `col_2 = duration_ms`)
            let has_elff_date = pos_cols.iter().any(|(idx, f)| {
                *idx == 0
                    && !f.sample_values.is_empty()
                    && f.sample_values
                        .iter()
                        .all(|v| v.len() == 10 && v.as_bytes().get(4) == Some(&b'-') && v.as_bytes().get(7) == Some(&b'-'))
            });
            let has_elff_time = pos_cols.iter().any(|(idx, f)| {
                *idx == 1
                    && !f.sample_values.is_empty()
                    && f.sample_values
                        .iter()
                        .all(|v| v.len() >= 8 && v.as_bytes().get(2) == Some(&b':') && v.as_bytes().get(5) == Some(&b':'))
            });
            if has_elff_date && has_elff_time {
                pos_cols
                    .iter()
                    .find(|(idx, f)| {
                        *idx == 2
                            && f.int_ratio >= 0.8
                            && f.sample_values
                                .iter()
                                .all(|v| v.parse::<i64>().is_ok_and(|n| n >= 0))
                    })
                    .map(|(_, f)| (path_op(f), *f))
            } else {
                None
            }
        })
    {
        bindings.push(bind(
            "duration",
            TransformOp::ToInt {
                input: Box::new(dur_op),
            },
        ));
        bound_duration = true;
    }

    // Positional HTTP telemetry after status code (e.g. AWS ALB received/sent bytes, AWS S3 bytes_sent/object_size/total_time_ms)
    if (!bound_bytes_in || !bound_bytes_out || !bound_duration) && !pos_cols.is_empty() {
        if let Some(sc_idx) = status_code_field
            .and_then(|f| f.leaf_name.strip_prefix("col_"))
            .and_then(|s| s.parse::<usize>().ok())
        {
            let post_status_ints: Vec<(usize, &FieldShapeProfile)> = pos_cols
                .iter()
                .copied()
                .filter(|(idx, f)| {
                    *idx > sc_idx
                        && *idx <= sc_idx + 5
                        && f.int_ratio >= 0.8
                        && f.sample_values
                            .iter()
                            .all(|v| v.parse::<i64>().is_ok_and(|n| n >= 0))
                        && !(*idx == sc_idx + 1 && f.http_status_ratio >= 0.8)
                })
                .collect();
            if !bound_bytes_in && !bound_bytes_out && post_status_ints.len() >= 2 {
                let (_, b1) = post_status_ints[0];
                let (_, b2) = post_status_ints[1];
                bindings.push(bind(
                    "traffic.bytes_in",
                    TransformOp::ToInt {
                        input: Box::new(path_op(b1)),
                    },
                ));
                bindings.push(bind(
                    "http_request.length",
                    TransformOp::ToInt {
                        input: Box::new(path_op(b1)),
                    },
                ));
                bindings.push(bind(
                    "traffic.bytes_out",
                    TransformOp::ToInt {
                        input: Box::new(path_op(b2)),
                    },
                ));
                bindings.push(bind(
                    "http_response.length",
                    TransformOp::ToInt {
                        input: Box::new(path_op(b2)),
                    },
                ));
                if !bound_duration {
                    if let Some((_, d)) = post_status_ints.get(2) {
                        bindings.push(bind(
                            "duration",
                            TransformOp::ToInt {
                                input: Box::new(path_op(d)),
                            },
                        ));
                    }
                }
                bound_bytes_in = true;
                bound_bytes_out = true;
            }
            // Optional error code column directly after HTTP status code (e.g. S3 AccessDenied / NoSuchKey)
            if let Some((_, err_col)) = pos_cols.iter().find(|(idx, f)| {
                *idx == sc_idx + 1
                    && f.int_ratio < 0.5
                    && f.sample_values.iter().any(|v| {
                        v.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                            && v.chars().any(|c| c.is_ascii_alphabetic())
                    })
            }) {
                bindings.push(bind("status_code", path_op(err_col)));
            }
        }
        // Pre-status adjacent byte-count pair fallback for positional proxy TSV/CSV logs
        // (e.g. Zscaler NSS default TSV where req_size/resp_size precede IPs and HTTP status).
        if !bound_bytes_in && !bound_bytes_out {
            let is_byte_col = |f: &FieldShapeProfile| {
                f.int_ratio >= 0.8
                    && f.http_status_ratio < 0.8
                    && !f.sample_values.is_empty()
                    && f.sample_values
                        .iter()
                        .all(|v| v.parse::<i64>().is_ok_and(|n| n >= 0))
                    && f.sample_values
                        .iter()
                        .any(|v| v.parse::<i64>().is_ok_and(|n| n >= 128))
                    && pos_port_pair
                        .is_none_or(|(s, d)| s.path != f.path && d.path != f.path)
                    && status_code_field.is_none_or(|sc| sc.path != f.path)
            };
            if let Some(pair) = pos_cols.windows(2).find(|w| {
                w[1].0 == w[0].0 + 1 && is_byte_col(w[0].1) && is_byte_col(w[1].1)
            }) {
                let b_req = pair[0].1;
                let b_resp = pair[1].1;
                bindings.push(bind(
                    "traffic.bytes_out",
                    TransformOp::ToInt {
                        input: Box::new(path_op(b_req)),
                    },
                ));
                bindings.push(bind(
                    "http_request.length",
                    TransformOp::ToInt {
                        input: Box::new(path_op(b_req)),
                    },
                ));
                bindings.push(bind(
                    "traffic.bytes_in",
                    TransformOp::ToInt {
                        input: Box::new(path_op(b_resp)),
                    },
                ));
                if status_code_op.is_some() {
                    bindings.push(bind(
                        "http_response.length",
                        TransformOp::ToInt {
                            input: Box::new(path_op(b_resp)),
                        },
                    ));
                }
            }
        }
    }

    // TLS cipher & version (named or positional cloud HTTP logs like ALB / S3)
    if let Some((tls_ver_op, _)) = fl
        .find_leaves_coalesced_op(
            &["tls_version", "tlsversion", "ssl_protocol", "clientsslprotocol"],
            true,
        )
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(_, f)| {
                    f.sample_values
                        .iter()
                        .any(|v| v.starts_with("TLSv1") || v.starts_with("SSLv"))
                })
                .map(|(_, f)| (path_op(f), *f))
        })
    {
        bindings.push(bind("tls.version", tls_ver_op));
    }
    if let Some((tls_ciph_op, _)) = fl
        .find_leaves_coalesced_op(
            &["tls_cipher", "ciphersuite", "ssl_cipher", "clientsslcipher"],
            true,
        )
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(_, f)| {
                    f.sample_values.iter().any(|v| {
                        v.starts_with("TLS_")
                            || v.starts_with("ECDHE-")
                            || v.starts_with("DHE-")
                            || v.starts_with("AES128-")
                            || v.starts_with("AES256-")
                    })
                })
                .map(|(_, f)| (path_op(f), *f))
        })
    {
        bindings.push(bind("tls.cipher", tls_ciph_op));
    }

    let cid_cands: &[&str] = if matches!(profile.format, DetectedFormat::Leef) {
        &["rayid", "cf_ray_id", "requestid", "insertid", "unique_id"]
    } else {
        &["rayid", "cf_ray_id", "requestid", "insertid", "unique_id", "event_id"]
    };
    if let Some((cid_op, _)) = fl
        .find_leaves_coalesced_op(cid_cands, true)
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(_, f)| {
                    f.sample_values.iter().any(|v| v.starts_with("Root="))
                        || (f.sample_values.len() >= 2
                            && f.int_ratio < 0.5
                            && f.sha256_ratio < 0.5
                            && f.sample_values.iter().all(|v| {
                                ((12..=24).contains(&v.len())
                                    && v.bytes()
                                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                                    && v.bytes().any(|b| b.is_ascii_digit())
                                    && v.bytes().any(|b| b.is_ascii_uppercase()))
                                    || (v.len() >= 24
                                        && v.contains('-')
                                        && v.bytes()
                                            .all(|b| b.is_ascii_hexdigit() || b == b'-')
                                        && v.bytes().any(|b| b.is_ascii_digit()))
                            }))
                })
                .map(|(_, f)| (path_op(f), *f))
        })
    {
        bindings.push(bind("metadata.correlation_uid", cid_op));
    }
    if let Some((rule_op, _)) = fl
        .find_leaves_coalesced_op(
            &["terminatingruleid", "statusdetails", "errorcode", "reason"],
            true,
        )
        .or_else(|| {
            if matches!(profile.format, DetectedFormat::Cef) {
                fl.find_leaves_coalesced_op(&["name", "deviceeventclassid"], true)
            } else if matches!(profile.format, DetectedFormat::Leef) {
                fl.find_leaves_coalesced_op(&["event_id"], true)
            } else {
                None
            }
        })
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(_, f)| {
                    f.sample_values.iter().any(|v| {
                        matches!(
                            v.as_str(),
                            "forward" | "redirect" | "waf" | "waf,forward" | "fixed-response"
                        )
                    })
                })
                .map(|(_, f)| (path_op(f), *f))
        })
    {
        bindings.push(bind("status_detail", rule_op));
    }
    let rule_uid_pair = fl
        .find_leaves_coalesced_op(
            &[
                "wafruleid",
                "waf_rule_id",
                "ruleid",
                "rule_uid",
                "terminatingruleid",
                "firewall_rule_id",
            ],
            true,
        )
        .or_else(|| {
            if matches!(profile.format, DetectedFormat::ApacheError) {
                fl.find_leaves_coalesced_op(&["id"], true)
            } else {
                fl.find_leaves_filtered(&["id"], |f| {
                    !f.is_array
                        && !FieldLookup::is_sentinel_only(f)
                        && f.path_segments.len() >= 2
                        && f.path_segments[..f.path_segments.len() - 1]
                            .iter()
                            .any(|seg| {
                                let sl = seg.to_ascii_lowercase();
                                sl.contains("rule")
                                    || sl.contains("firewall")
                                    || sl.contains("waf")
                                    || sl.contains("policy")
                            })
                })
                .map(|f| (fl.path_op_coalesced(f), f))
            }
        });
    if let Some((rule_uid_op, _)) = rule_uid_pair {
        bindings.push(bind(
            "firewall_rule.uid",
            TransformOp::ToString {
                input: Box::new(rule_uid_op),
            },
        ));
    }
    if let Some((rule_name_op, _)) = fl
        .find_path_ci_coalesced("jsonpayload.enforcedsecuritypolicy.name")
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &[
                    "waf_rule",
                    "rule_name",
                    "rulename",
                    "firewall_rule",
                    "rule",
                    "policy_name",
                ],
                true,
            )
        })
        .or_else(|| {
            if matches!(profile.format, DetectedFormat::ApacheError) {
                fl.find_leaves_coalesced_op(&["msg"], true)
            } else {
                None
            }
        })
    {
        bindings.push(bind("firewall_rule.name", rule_name_op));
    }
    if let Some((app_op, _)) = fl
        .find_leaves_coalesced_op(
            &[
                "app_name",
                "appname",
                "application",
                "app",
                "module",
                "logger",
                "httpsourcename",
            ],
            true,
        )
        .filter(|(_, f)| scheme_bound_path.is_none_or(|sp| sp != f.path))
    {
        bindings.push(bind("app_name", app_op));
    }
    if let Some(rs_f) = fl
        .find_scalar_leaves_non_sentinel(&["riskscore", "risk_score", "threat_score", "threatscore"])
        .filter(|f| f.int_ratio >= 0.5 && has_positive_numeric_sample(f))
    {
        bindings.push(bind(
            "risk_score",
            TransformOp::ToInt {
                input: Box::new(path_op(rs_f)),
            },
        ));
    }
    if let Some(mal_f) = fl.find_scalar_leaves_non_sentinel(&[
        "threatname",
        "threat_name",
        "malware_family",
        "malware_name",
        "virus_name",
    ]) {
        let mut mfields = BTreeMap::new();
        mfields.insert("name".to_string(), path_op(mal_f));
        mfields.insert(
            "classification_ids".to_string(),
            TransformOp::WrapArray {
                input: Box::new(TransformOp::Constant {
                    value: Value::from(0),
                }),
            },
        );
        bindings.push(bind("malware", TransformOp::ObjectArray { fields: mfields }));
    }
    if let Some((msg_op, _)) = fl.find_leaves_coalesced_op(&["message", "operation", "description", "msg"], true) {
        bindings.push(bind("message", msg_op));
    }
    if let Some((proj_op, _)) = fl
        .find_path_ci_coalesced("resource.labels.project_id")
        .or_else(|| fl.find_leaves_coalesced_op(&["accountid", "bucket"], true))
    {
        bindings.push(bind("cloud.account.uid", proj_op));
        let prov = if fl.has_leaf("bucket") || fl.has_leaf("webaclid") {
            "AWS"
        } else if fl.find_path_ci("resource.labels.project_id").is_some() {
            "GCP"
        } else {
            "Cloudflare"
        };
        bindings.push(bind(
            "cloud.provider",
            TransformOp::Constant {
                value: Value::String(prov.to_string()),
            },
        ));
    }
    if let Some((z_op, _)) = fl.find_path_ci_coalesced("resource.labels.zone") {
        bindings.push(bind("cloud.zone", z_op));
    }

    // Bracketed WAF JSON `msg` extraction (e.g. Caddy/Coraza `[client "..."] [uri "..."] [hostname "..."] [id "..."] [msg "..."]`)
    if client_field.is_none() {
        if let Some(m_f) = fl.find_scalar_leaves_non_sentinel(&["msg", "message"]).filter(|f| {
            f.sample_values
                .iter()
                .any(|v| v.contains("[client \"") && (v.contains("[uri \"") || v.contains("Coraza:") || v.contains("ModSecurity:")))
        }) {
            let mop = path_op(m_f);
            bindings.push(bind(
                "src_endpoint.ip",
                TransformOp::IpGuard {
                    input: Box::new(TransformOp::RegexExtract {
                        input: Box::new(mop.clone()),
                        pattern: r#"\[client\s+"(?P<ip>[^"]+)"\]"#.to_string(),
                        group: "ip".to_string(),
                    }),
                },
            ));
            bindings.push(bind(
                "http_request.url.path",
                TransformOp::RegexExtract {
                    input: Box::new(mop.clone()),
                    pattern: r#"\[uri\s+"(?P<u>[^"]+)"\]"#.to_string(),
                    group: "u".to_string(),
                },
            ));
            bindings.push(bind(
                "dst_endpoint.hostname",
                TransformOp::HostnameGuard {
                    input: Box::new(TransformOp::RegexExtract {
                        input: Box::new(mop.clone()),
                        pattern: r#"\[hostname\s+"(?P<h>[^"]+)"\]"#.to_string(),
                        group: "h".to_string(),
                    }),
                },
            ));
            bindings.push(bind(
                "http_request.url.hostname",
                TransformOp::HostnameGuard {
                    input: Box::new(TransformOp::RegexExtract {
                        input: Box::new(mop.clone()),
                        pattern: r#"\[hostname\s+"(?P<h>[^"]+)"\]"#.to_string(),
                        group: "h".to_string(),
                    }),
                },
            ));
            bindings.push(bind(
                "firewall_rule.uid",
                TransformOp::RegexExtract {
                    input: Box::new(mop.clone()),
                    pattern: r#"\[id\s+"(?P<id>[^"]+)"\]"#.to_string(),
                    group: "id".to_string(),
                },
            ));
            bindings.push(bind(
                "firewall_rule.name",
                TransformOp::RegexExtract {
                    input: Box::new(mop),
                    pattern: r#"\[msg\s+"(?P<m>[^"]+)"\]"#.to_string(),
                    group: "m".to_string(),
                },
            ));
        }
    }
    if let Some(op_col) = pos_cols
        .iter()
        .find(|(_, f)| {
            f.sample_values
                .iter()
                .any(|v| v.starts_with("REST.") || v.starts_with("WEBSITE.") || v.starts_with("SOAP."))
        })
        .map(|(_, f)| *f)
    {
        bindings.push(bind("message", path_op(op_col)));
    }
    if let Some(lb_col) = pos_cols
        .iter()
        .find(|(_, f)| {
            f.sample_values
                .iter()
                .any(|v| v.starts_with("app/") || v.starts_with("net/"))
        })
        .map(|(_, f)| *f)
    {
        bindings.push(bind("app_name", path_op(lb_col)));
    }
    if let Some(fw_rule) = pos_cols
        .iter()
        .find(|(idx, f)| {
            *idx >= 8
                && *idx <= 20
                && f.url_ratio < 0.5
                && f.sample_values
                    .iter()
                    .any(|v| v.contains(' ') && v.len() >= 6 && v.len() <= 48)
        })
        .map(|(_, f)| *f)
    {
        bindings.push(bind("firewall_rule.name", path_op(fw_rule)));
    }
    bind_positional_firewall_context(
        &pos_cols,
        &pos_ips,
        pos_port_pair,
        "",
        true,
        false,
        &mut bindings,
    );

    // Authenticated user -> actor.user.name (if field exists in schema; omitted at runtime if null/"-")
    if let Some(uf) = fl
        .find_leaves(&[
            "username",
            "user",
            "user_name",
            "suser",
            "usrname",
            "usr_name",
            "remote_user",
            "auth_user",
            "actor_email",
            "actoremail",
            "user_email",
        ])
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(_, f)| f.email_ratio >= 0.5 || f.domain_user_ratio >= 0.5)
                .map(|(_, f)| *f)
        })
    {
        let u_op = fl.path_op_coalesced(uf);
        bindings.push(bind("actor.user.name", u_op.clone()));
        if uf.email_ratio >= 0.5 {
            bindings.push(bind("actor.user.email_addr", u_op));
        }
        if let Some(dept_f) = fl.find_scalar_leaves_non_sentinel(&[
            "department",
            "dept",
            "user_department",
            "org_name",
            "division",
        ]) {
            bindings.push(bind("actor.user.org.name", path_op(dept_f)));
        }
    } else if let Some(req_u) = fl.find_scalar_leaves_non_sentinel(&["requester", "bucketowner"]) {
        bindings.push(bind("actor.user.uid", fl.path_op_coalesced(req_u)));
    } else if let Some(arn_u) = pos_cols
        .iter()
        .find(|(_, f)| {
            f.sample_values
                .iter()
                .any(|v| v.starts_with("arn:aws:iam::") || v.starts_with("arn:aws:sts::"))
        })
        .map(|(_, f)| *f)
    {
        bindings.push(bind("actor.user.uid", path_op(arn_u)));
    }

    // StatusRule: explicit proxy/WAF action (with disposition_id!) else HTTP status code
    let status = if let Some((act_op, _)) = fl
        .find_path_ci_coalesced("jsonpayload.enforcedsecuritypolicy.outcome")
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &[
                    "action",
                    "act",
                    "securityaction",
                    "disposition",
                    "decision",
                    "verdict",
                    "actionresult",
                ],
                true,
            )
        })
        .or_else(|| {
            fl.find_leaves_coalesced_op(&["outcome"], true).filter(|(_, f)| {
                f.http_status_ratio < 0.5
                    && status_code_field.is_none_or(|sc| sc.path != f.path)
            })
        })
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(_, f)| {
                    f.outcome_ratio >= 0.5
                        || f.sample_values.iter().any(|v| {
                            let vl = v.to_ascii_lowercase();
                            vl.contains("block")
                                || vl.contains("allow")
                                || vl == "alert"
                                || vl == "observed"
                                || vl == "denied"
                        })
                })
                .map(|(_, f)| (path_op(f), *f))
        })
    {
        Some(action_status_rule(act_op, true))
    } else {
        status_code_op.map(http_code_status_rule)
    };

    let eff_severity = severity_source.or_else(|| {
        pos_cols
            .iter()
            .find(|(_, f)| {
                f.sample_values.iter().any(|v| {
                    matches!(
                        v.to_ascii_lowercase().as_str(),
                        "low" | "medium" | "high" | "critical"
                    )
                })
            })
            .map(|(_, f)| path_op(f))
    });

    // Extra high-signal HTTP/CDN/WAF/Bot/Proxy fields (ASN, geo, TLS, traffic bytes, browser/bot context).
    // Guard `src_endpoint.*` enrichments on `src_endpoint` having an `at_least_one` anchor so OCSF's
    // `network_endpoint` constraint never silently drops `src_endpoint` (`SEM006_SILENT_NULL`).
    let has_src_anchor = bindings.iter().any(|b| {
        matches!(
            b.target_path.as_str(),
            "src_endpoint.ip" | "src_endpoint.hostname" | "src_endpoint.domain" | "src_endpoint.uid"
        )
    });
    let has_dst_anchor = bindings.iter().any(|b| {
        matches!(
            b.target_path.as_str(),
            "dst_endpoint.ip" | "dst_endpoint.hostname" | "dst_endpoint.domain" | "dst_endpoint.uid"
        )
    });
    if has_src_anchor {
        if let Some((asn_op, _)) = fl
            .find_leaves_coalesced_op(&["clientasn", "asn"], true)
            .filter(|(_, f)| f.int_ratio >= 0.5 && !f.path.to_ascii_lowercase().starts_with("page."))
        {
            bindings.push(bind(
                "src_endpoint.autonomous_system.number",
                TransformOp::ToInt {
                    input: Box::new(asn_op),
                },
            ));
        }
        if !bindings.iter().any(|b| b.target_path == "src_endpoint.location.country") {
            if let Some((cc_op, _)) = fl
                .find_path_ci_coalesced("iplocation.country.code")
                .or_else(|| fl.find_leaves_coalesced_op(&["clientcountry", "country_code", "country"], true))
                .filter(|(_, f)| !f.path.to_ascii_lowercase().starts_with("page."))
            {
                bindings.push(bind("src_endpoint.location.country", cc_op));
            }
        }
        if !bindings.iter().any(|b| b.target_path == "src_endpoint.location.city") {
            if let Some((city_op, _)) = fl
                .find_path_ci_coalesced("iplocation.city.name")
                .or_else(|| fl.find_leaves_coalesced_op(&["clientcity", "city"], true))
            {
                bindings.push(bind("src_endpoint.location.city", city_op));
            }
        }
        if !bindings.iter().any(|b| b.target_path == "src_endpoint.location.region") {
            if let Some((reg_op, _)) = fl.find_leaves_coalesced_op(&["regioncode", "region_code"], true) {
                bindings.push(bind("src_endpoint.location.region", reg_op));
            }
        }
        if bindings.iter().any(|b| b.target_path.starts_with("src_endpoint.location.")) {
            if let Some((cont_op, _)) = fl.find_leaves_coalesced_op(&["continent"], true) {
                bindings.push(bind("src_endpoint.location.continent", cont_op));
            }
        }
        if !bindings.iter().any(|b| b.target_path == "src_endpoint.os.name") {
            if let Some((os_op, _)) = fl.find_path_ci_coalesced("browserdetails.os") {
                bindings.push(bind("src_endpoint.os.name", os_op));
                bindings.push(bind(
                    "src_endpoint.os.type_id",
                    TransformOp::Constant { value: Value::from(0) },
                ));
            }
        }
        if !bindings.iter().any(|b| b.target_path == "src_endpoint.uid") {
            if let Some((vid_op, _)) = fl.find_leaves_coalesced_op(&["visitorid", "visitor_id"], true) {
                bindings.push(bind("src_endpoint.uid", vid_op));
            }
        }
    }
    if has_dst_anchor {
        if let Some((pcc_op, _)) = fl.find_path_ci_coalesced("page.country") {
            bindings.push(bind("dst_endpoint.location.country", pcc_op));
        }
        if let Some((pasn_op, _)) = fl
            .find_path_ci_coalesced("page.asn")
            .filter(|(_, f)| f.int_ratio >= 0.5)
        {
            bindings.push(bind(
                "dst_endpoint.autonomous_system.number",
                TransformOp::ToInt {
                    input: Box::new(pasn_op),
                },
            ));
        }
        if let Some((psrv_op, _)) = fl.find_path_ci_coalesced("page.server") {
            bindings.push(bind("dst_endpoint.svc_name", psrv_op));
        }
    } else if let Some((pip_op, pip_f)) = fl
        .find_path_ci_coalesced("page.ip")
        .filter(|(_, f)| has_valid_ip_sample(f))
    {
        bindings.push(bind("dst_endpoint.ip", ip_op_for_field(pip_op, pip_f)));
        if let Some((pdom_op, _)) = fl.find_path_ci_coalesced("page.domain") {
            bindings.push(bind("dst_endpoint.domain", pdom_op));
        }
        if let Some((pcc_op, _)) = fl.find_path_ci_coalesced("page.country") {
            bindings.push(bind("dst_endpoint.location.country", pcc_op));
        }
        if let Some((psrv_op, _)) = fl.find_path_ci_coalesced("page.server") {
            bindings.push(bind("dst_endpoint.svc_name", psrv_op));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "http_request.url.query_string") {
        if let Some((q_op, _)) = fl
            .find_path_ci_coalesced("httpmessage.query")
            .or_else(|| fl.find_leaves_coalesced_op(&["query_string", "querystring"], true))
        {
            bindings.push(bind("http_request.url.query_string", q_op));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "http_request.user_agent") {
        if let Some((ua_op, _)) = fl.find_path_ci_coalesced("browserdetails.browsername") {
            bindings.push(bind("http_request.user_agent", ua_op));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "http_request.uid") {
        if let Some((rid_op, _)) = fl.find_leaves_coalesced_op(&["requestid", "request_id", "uuid"], true) {
            bindings.push(bind("http_request.uid", rid_op));
        }
    }
    if let Some((ciph_op, _)) = fl.find_leaves_coalesced_op(&["clientsslcipher"], true) {
        bindings.push(bind("tls.cipher", ciph_op));
    }
    if let Some((tver_op, _)) = fl
        .find_path_ci_coalesced("httpmessage.tls")
        .or_else(|| fl.find_leaves_coalesced_op(&["clientsslprotocol"], true))
    {
        bindings.push(bind("tls.version", tver_op));
    }
    if let Some((ja3_op, _)) = fl.find_leaves_coalesced_op(&["ja3", "tlsfingerprintv3"], true) {
        bindings.push(bind("tls.ja3_hash.value", ja3_op));
        bindings.push(bind(
            "tls.ja3_hash.algorithm_id",
            TransformOp::Constant { value: Value::from(1) },
        ));
    }
    if !bindings.iter().any(|b| b.target_path == "traffic.bytes_in") {
        if let Some((reqb_op, _)) = fl
            .find_leaves_coalesced_op(&["clientrequestbytes", "requestsize"], true)
            .filter(|(_, f)| f.int_ratio >= 0.5)
        {
            bindings.push(bind(
                "traffic.bytes_in",
                TransformOp::ToInt {
                    input: Box::new(reqb_op),
                },
            ));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "traffic.bytes_out") {
        if let Some((respb_op, _)) = fl
            .find_leaves_coalesced_op(&["edgeresponsebytes", "responsesize"], true)
            .filter(|(_, f)| f.int_ratio >= 0.5)
        {
            bindings.push(bind(
                "traffic.bytes_out",
                TransformOp::ToInt {
                    input: Box::new(respb_op),
                },
            ));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "app_name") {
        if let Some((app_op, _)) = fl.find_leaves_coalesced_op(&["appname", "app_id", "urlcategory"], true) {
            bindings.push(bind("app_name", app_op));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "status_detail") {
        if let Some((sd_op, _)) = fl
            .find_path_ci_coalesced("attackdata.appliedaction")
            .or_else(|| fl.find_path_ci_coalesced("tokenproperties.invalidreason"))
            .or_else(|| fl.find_path_ci_coalesced("bot.type"))
            .or_else(|| fl.find_path_ci_coalesced("bot.result"))
            .or_else(|| {
                fl.find_leaves_coalesced_op(&["block_reason", "bot_type", "threatcategory", "urlcategory"], true)
            })
        {
            bindings.push(bind("status_detail", sd_op));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "message") {
        if let Some((msg_op, _)) = fl
            .find_path_ci_coalesced("page.title")
            .or_else(|| fl.find_path_ci_coalesced("firewallpolicyassessment.firewallpolicy.name"))
            .or_else(|| fl.find_path_ci_coalesced("attackdata.rules"))
            .or_else(|| fl.find_leaves_coalesced_op(&["tampering.result", "node.name"], true))
        {
            bindings.push(bind("message", msg_op));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "device.hostname") {
        if let Some((dn_op, _)) = fl
            .find_path_ci_coalesced("node.name")
            .filter(|(_, f)| is_hostname_guard_compatible(f))
        {
            bindings.push(bind(
                "device.hostname",
                TransformOp::HostnameGuard {
                    input: Box::new(dn_op),
                },
            ));
        }
    }
    if let Some((rs_op, _)) = fl
        .find_path_ci_coalesced("riskanalysis.score")
        .or_else(|| fl.find_path_ci_coalesced("confidence.score"))
        .or_else(|| fl.find_path_ci_coalesced("verdicts.overall.score"))
        .or_else(|| fl.find_leaves_coalesced_op(&["suspectscore", "block_score"], true))
        .filter(|(_, f)| (f.int_ratio >= 0.5 || f.float_ratio >= 0.5) && has_positive_numeric_sample(f))
    {
        bindings.push(bind(
            "risk_score",
            TransformOp::ToInt {
                input: Box::new(rs_op),
            },
        ));
    }

    // Class 4002 requires `at_least_one: [http_request, http_response]`.
    // When a WAF/edge sub-cluster lacks all HTTP request/response fields (e.g. clientIp + rule/action only),
    // cleanly delegate to `synth_network_4001` instead of emitting an invalid empty-HTTP 4002 event.
    let has_http_obj = bindings
        .iter()
        .any(|b| b.target_path.starts_with("http_request.") || b.target_path.starts_with("http_response."));
    if !has_http_obj {
        let (n_cn, n_cat_uid, n_cat_name) = class_metadata(4001);
        return synth_network_4001(
            fl,
            name,
            match_values,
            n_cn,
            n_cat_uid,
            n_cat_name,
            time,
            eff_severity,
        );
    }

    BranchSpec {
        name,
        match_values,
        match_conditions: Vec::new(),
        class_uid: 4002,
        class_name,
        category_uid,
        category_name,
        activity,
        time,
        status,
        severity_source: eff_severity,
        bindings,
        explicit_profiles: Vec::new(),
    }
}

fn is_network_iface_token(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    (l.starts_with("ethernet")
        || l.starts_with("eth")
        || l.starts_with("ens")
        || l.starts_with("enp")
        || l.starts_with("ge-")
        || l.starts_with("xe-")
        || l.starts_with("ae")
        || l.starts_with("vlan")
        || l.starts_with("tun")
        || l.starts_with("bond")
        || l.starts_with("port"))
        && l.chars().any(|c| c.is_ascii_digit())
        && l.len() <= 24
}

fn is_zone_token(s: &str) -> bool {
    matches!(
        s.to_ascii_lowercase().as_str(),
        "trust"
            | "untrust"
            | "dmz"
            | "inside"
            | "outside"
            | "internal"
            | "external"
            | "lan"
            | "wan"
            | "guest"
            | "mgmt"
    )
}

fn is_country_or_ip_range(s: &str) -> bool {
    (s.len() == 2 && s.bytes().all(|b| b.is_ascii_uppercase()))
        || (s.contains('-') && s.split('-').count() == 2 && s.split('-').all(|p| p.parse::<std::net::IpAddr>().is_ok()))
}

fn bind_positional_firewall_context(
    pos_cols: &[(usize, &FieldShapeProfile)],
    pos_ips: &[&FieldShapeProfile],
    pos_port_pair: Option<(&FieldShapeProfile, &FieldShapeProfile)>,
    endpoint_prefix: &str,
    bind_app_and_flow_extras: bool,
    has_device_uid: bool,
    bindings: &mut Vec<FieldBinding>,
) {
    if pos_cols.len() < 12 {
        return;
    }
    let has_eni = pos_cols
        .iter()
        .any(|(_, f)| f.sample_values.iter().any(|v| v.starts_with("eni-")));

    // Hardware serial / device UID in early positional column (e.g. PAN-OS col_2)
    if !has_device_uid && !has_eni {
        if let Some((_, serial)) = pos_cols.iter().find(|(idx, f)| {
            *idx <= 4
                && f.sample_values.iter().all(|v| {
                    (10..=16).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_digit())
                })
        }) {
            bindings.push(bind("device.uid", path_op(serial)));
        }
    }

    // NAT / translated intermediate IPs (adjacent 3rd & 4th IP columns right after src/dst IP)
    if pos_ips.len() >= 4 {
        let i0 = pos_ips[0]
            .leaf_name
            .strip_prefix("col_")
            .and_then(|s| s.parse::<usize>().ok());
        let i2 = pos_ips[2]
            .leaf_name
            .strip_prefix("col_")
            .and_then(|s| s.parse::<usize>().ok());
        let i3 = pos_ips[3]
            .leaf_name
            .strip_prefix("col_")
            .and_then(|s| s.parse::<usize>().ok());
        if let (Some(a), Some(c), Some(d)) = (i0, i2, i3) {
            if c == a + 2 && d == a + 3 {
                bindings.push(bind(
                    &format!("{endpoint_prefix}src_endpoint.intermediate_ips"),
                    TransformOp::IpGuard {
                        input: Box::new(path_op(pos_ips[2])),
                    },
                ));
                bindings.push(bind(
                    &format!("{endpoint_prefix}dst_endpoint.intermediate_ips"),
                    TransformOp::IpGuard {
                        input: Box::new(path_op(pos_ips[3])),
                    },
                ));
            }
        }
    }

    // Adjacent interface pair (`ethernet1/2`, `ethernet1/1`, etc.) and adjacent zone pair (`trust`, `untrust`)
    for win in pos_cols.windows(2) {
        let (i1, f1) = win[0];
        let (i2, f2) = win[1];
        if i2 == i1 + 1
            && f1.sample_values.iter().any(|v| is_network_iface_token(v))
            && f2.sample_values.iter().any(|v| is_network_iface_token(v))
        {
            bindings.push(bind(
                &format!("{endpoint_prefix}src_endpoint.interface_name"),
                path_op(f1),
            ));
            bindings.push(bind(
                &format!("{endpoint_prefix}dst_endpoint.interface_name"),
                path_op(f2),
            ));
            break;
        }
    }
    for win in pos_cols.windows(2) {
        let (i1, f1) = win[0];
        let (i2, f2) = win[1];
        if i2 == i1 + 1
            && f1.sample_values.iter().any(|v| is_zone_token(v))
            && f2.sample_values.iter().any(|v| is_zone_token(v))
        {
            bindings.push(bind(
                &format!("{endpoint_prefix}src_endpoint.zone"),
                path_op(f1),
            ));
            bindings.push(bind(
                &format!("{endpoint_prefix}dst_endpoint.zone"),
                path_op(f2),
            ));
            break;
        }
    }

    // Adjacent country / geo-location pair (e.g. `US` / `10.0.0.0-10.255.255.255`)
    for win in pos_cols.windows(2) {
        let (i1, f1) = win[0];
        let (i2, f2) = win[1];
        if i2 == i1 + 1
            && i1 >= 25
            && f1.sample_values.iter().all(|v| is_country_or_ip_range(v))
            && f2.sample_values.iter().all(|v| is_country_or_ip_range(v))
            && (f1
                .sample_values
                .iter()
                .any(|v| v.len() == 2 && v.bytes().all(|b| b.is_ascii_uppercase()))
                || f2
                    .sample_values
                    .iter()
                    .any(|v| v.len() == 2 && v.bytes().all(|b| b.is_ascii_uppercase())))
        {
            bindings.push(bind(
                &format!("{endpoint_prefix}src_endpoint.location.country"),
                path_op(f1),
            ));
            bindings.push(bind(
                &format!("{endpoint_prefix}dst_endpoint.location.country"),
                path_op(f2),
            ));
            break;
        }
    }

    // Connection / session UID (2 columns before src_port when integer)
    if let Some((sp, _)) = pos_port_pair {
        if let Some(sp_idx) = sp.leaf_name.strip_prefix("col_").and_then(|s| s.parse::<usize>().ok()) {
            if sp_idx >= 2 {
                if let Some((_, sess)) = pos_cols
                    .iter()
                    .find(|(idx, f)| *idx == sp_idx - 2 && f.int_ratio >= 0.8)
                {
                    bindings.push(bind(
                        &format!("{endpoint_prefix}connection_info.uid"),
                        TransformOp::ToString {
                            input: Box::new(path_op(sess)),
                        },
                    ));
                }
            }
        }
    }

    // Sequence / correlation UID (9..=12 digit integer column past col 30)
    if let Some((_, seq_col)) = pos_cols.iter().find(|(idx, f)| {
        *idx >= 30
            && f.int_ratio >= 0.8
            && f.sample_values
                .iter()
                .all(|v| (9..=12).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_digit()))
    }) {
        bindings.push(bind(
            "metadata.correlation_uid",
            TransformOp::ToString {
                input: Box::new(path_op(seq_col)),
            },
        ));
    }

    if bind_app_and_flow_extras {
        // L7 application name (e.g. `ssl`, `dns`, `web-browsing`, `ms-rpc`)
        if let Some((_, app_col)) = pos_cols.iter().find(|(idx, f)| {
            (10..=20).contains(idx)
                && f.sample_values.iter().any(|v| {
                    matches!(
                        v.to_ascii_lowercase().as_str(),
                        "ssl"
                            | "dns"
                            | "web-browsing"
                            | "ms-rpc"
                            | "smb"
                            | "ssh"
                            | "http"
                            | "https"
                            | "rdp"
                            | "ldap"
                            | "ftp"
                            | "smtp"
                            | "not-applicable"
                    )
                })
        }) {
            bindings.push(bind("app_name", path_op(app_col)));
        }

        // Elapsed duration directly after a trailing timestamp column
        if let Some((ts_idx, _)) = pos_cols
            .iter()
            .rev()
            .find(|(idx, f)| *idx >= 25 && (f.utc_space_ts_ratio >= 0.8 || f.rfc3339_ratio >= 0.8))
        {
            if let Some((_, dur_col)) = pos_cols
                .iter()
                .find(|(idx, f)| *idx == ts_idx + 1 && f.int_ratio >= 0.8)
            {
                bindings.push(bind(
                    "duration",
                    TransformOp::ToInt {
                        input: Box::new(path_op(dur_col)),
                    },
                ));
            }
        }

        // Trailing packets_out / packets_in & session-end reason on network flow rows
        if endpoint_prefix.is_empty() && pos_cols.len() >= 40 {
            if let Some((last_idx, last_col)) = pos_cols.last() {
                if last_col.int_ratio < 0.5
                    && last_col
                        .sample_values
                        .iter()
                        .all(|v| v.contains('-') && !v.contains(' ') && v.len() <= 32)
                {
                    bindings.push(bind("status_detail", path_op(last_col)));
                    if *last_idx >= 2 {
                        let po = pos_cols
                            .iter()
                            .find(|(i, f)| *i == last_idx - 2 && f.int_ratio >= 0.8);
                        let pi = pos_cols
                            .iter()
                            .find(|(i, f)| *i == last_idx - 1 && f.int_ratio >= 0.8);
                        if let (Some((_, po_f)), Some((_, pi_f))) = (po, pi) {
                            bindings.push(bind(
                                "traffic.packets_out",
                                TransformOp::ToInt {
                                    input: Box::new(path_op(po_f)),
                                },
                            ));
                            bindings.push(bind(
                                "traffic.packets_in",
                                TransformOp::ToInt {
                                    input: Box::new(path_op(pi_f)),
                                },
                            ));
                        }
                    }
                }
            }
        }
    }
}

fn find_positional_port_pair<'a>(
    pos_cols: &[(usize, &'a FieldShapeProfile)],
    first_ip: Option<&'a FieldShapeProfile>,
) -> Option<(&'a FieldShapeProfile, &'a FieldShapeProfile)> {
    let min_col = first_ip
        .and_then(|f| f.leaf_name.strip_prefix("col_")?.parse::<usize>().ok())
        .unwrap_or(0);
    // 1. Interleaved `(src_ip, src_port, dst_ip, dst_port)` layout (e.g. Radware DefensePro,
    //    firewall/IPS positional syslog where each IP is immediately followed by its port).
    if first_ip.is_some() {
        let p1 = pos_cols
            .iter()
            .find(|(i, f)| *i == min_col + 1 && f.port_ratio >= 0.5)
            .map(|(_, f)| *f);
        let ip2 = pos_cols
            .iter()
            .find(|(i, f)| *i == min_col + 2 && f.ip_ratio >= 0.5);
        let p2 = pos_cols
            .iter()
            .find(|(i, f)| *i == min_col + 3 && f.port_ratio >= 0.5)
            .map(|(_, f)| *f);
        if let (Some(f1), Some(_), Some(f2)) = (p1, ip2, p2) {
            return Some((f1, f2));
        }
    }
    // 2. Adjacent `(col_k, col_{k+1})` pair after the IP columns where both have
    //    `port_ratio >= 0.5` and `col_k` contains ephemeral/high ports (`>= 1024`).
    for win in pos_cols.windows(2) {
        let (i1, f1) = win[0];
        let (i2, f2) = win[1];
        if i1 > min_col
            && i2 == i1 + 1
            && f1.port_ratio >= 0.5
            && f2.port_ratio >= 0.5
            && f1
                .sample_values
                .iter()
                .any(|v| v.parse::<u16>().is_ok_and(|p| p >= 1024))
        {
            return Some((f1, f2));
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn synth_process_1007(
    cluster: &SubClusterProfile,
    fl: &FieldLookup<'_>,
    name: String,
    match_values: Vec<String>,
    class_name: String,
    category_uid: u32,
    category_name: String,
    time: Option<TransformOp>,
    severity_source: Option<TransformOp>,
) -> BranchSpec {
    let mut bindings = Vec::new();

    // Reporting host -> device.hostname (+ CrowdStrike `aid` / Defender `DeviceId` / Kunai `info.host.uuid` -> device.uid)
    if let Some((dev_op, _)) = fl
        .find_path_ci_coalesced("info.host.name")
        .or_else(|| fl.find_path_ci_coalesced("decorations.hostname"))
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &[
                    "computer",
                    "computername",
                    "devicename",
                    "device_hostname",
                    "device_host",
                    "node_name",
                    "hostidentifier",
                    "fqdn",
                    "hostname",
                    "hostnamefield",
                    "host",
                    "node",
                    "device_name",
                ],
                true,
            )
        })
    {
        bindings.push(bind("device.hostname", dev_op));
    }
    if let Some((aid_op, _)) = fl
        .find_path_ci_coalesced("info.host.uuid")
        .or_else(|| fl.find_path_ci_coalesced("decorations.host_uuid"))
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &[
                    "aid",
                    "agentidstring",
                    "sensorid",
                    "deviceid",
                    "device_uid",
                    "agent_id",
                    "clientid",
                ],
                true,
            )
        })
    {
        bindings.push(bind("device.uid", aid_op));
    }
    // Helper: coalesce multiple explicit dotted paths when a single cluster mixes sibling event
    // wrappers (e.g. Tetragon/Isovalent `process_exec.*` + `process_kprobe.*` + `process_exit.*`).
    let coalesce_explicit_paths = |cands: &[&str]| -> Option<TransformOp> {
        let mut paths: Vec<Vec<String>> = Vec::new();
        for &cand in cands {
            if let Some(f) = fl.find_path_ci(cand) {
                if !paths.contains(&f.path_segments) {
                    paths.push(f.path_segments.clone());
                }
            }
        }
        match paths.len() {
            0 => None,
            1 => Some(TransformOp::Path {
                segments: paths.remove(0),
            }),
            _ => Some(TransformOp::Coalesce { paths }),
        }
    };

    // OCSF 1.10.0 `container` profile attaches under `process.container.*` on 1007 (not top-level `container.*`).
    if let Some(cname_op) = coalesce_explicit_paths(&[
        "process_exec.process.pod.container.name",
        "process_kprobe.process.pod.container.name",
        "process_exit.process.pod.container.name",
        "info.host.container.name",
    ]) {
        bindings.push(bind("process.container.name", cname_op));
    }
    if let Some(cuid_op) = coalesce_explicit_paths(&[
        "process_exec.process.pod.container.id",
        "process_kprobe.process.pod.container.id",
        "process_exit.process.pod.container.id",
        "process_exec.process.docker",
        "process_kprobe.process.docker",
        "process_exit.process.docker",
    ]) {
        bindings.push(bind("process.container.uid", cuid_op));
    }
    if let Some(img_op) = coalesce_explicit_paths(&[
        "process_exec.process.pod.container.image.name",
        "process_kprobe.process.pod.container.image.name",
        "process_exit.process.pod.container.image.name",
    ]) {
        bindings.push(bind("process.container.image.name", img_op.clone()));
        let img_uid_op = coalesce_explicit_paths(&[
            "process_exec.process.pod.container.image.id",
            "process_kprobe.process.pod.container.image.id",
            "process_exit.process.pod.container.image.id",
        ])
        .unwrap_or(img_op);
        bindings.push(bind("process.container.image.uid", img_uid_op));
    }

    let is_process_access = cluster.discriminator_value.as_deref() == Some("10")
        || (fl.has_leaf("targetimage") && fl.has_leaf("sourceimage"));
    let is_process_terminate = cluster.discriminator_value.as_deref() == Some("5")
        || (!is_process_access
            && !fl.has_leaf("commandline")
            && !fl.has_leaf("parentimage")
            && fl
                .find_leaves_non_sentinel(&["task_name"])
                .is_some_and(|t| {
                    t.sample_values
                        .iter()
                        .any(|s| s.to_ascii_lowercase().contains("terminat"))
                }));

    let activity = if is_process_access {
        // Sysmon EID 10: Process Access (Target -> process, Source -> actor.process)
        if let Some(ti) = fl.find_leaves_non_sentinel(&["targetimage"]) {
            bindings.push(bind(
                "process.name",
                TransformOp::Basename {
                    input: Box::new(path_op(ti)),
                },
            ));
            bindings.push(bind("process.file.path", path_op(ti)));
            bindings.push(bind(
                "process.file.name",
                TransformOp::Basename {
                    input: Box::new(path_op(ti)),
                },
            ));
        }
        if let Some(tpid) = fl.find_leaves_non_sentinel(&["targetprocessid"]) {
            bindings.push(bind(
                "process.pid",
                TransformOp::ToInt {
                    input: Box::new(path_op(tpid)),
                },
            ));
        }
        if let Some(tguid) = fl.find_leaves_non_sentinel(&["targetprocessguid"]) {
            bindings.push(bind("process.uid", path_op(tguid)));
        }
        if let Some(tuser) = fl.find_leaves_non_sentinel(&["targetuser"]) {
            bindings.push(bind("process.user.name", path_op(tuser)));
        }
        if let Some(si) = fl.find_leaves_non_sentinel(&["sourceimage"]) {
            bindings.push(bind(
                "actor.process.name",
                TransformOp::Basename {
                    input: Box::new(path_op(si)),
                },
            ));
            bindings.push(bind("actor.process.file.path", path_op(si)));
            bindings.push(bind(
                "actor.process.file.name",
                TransformOp::Basename {
                    input: Box::new(path_op(si)),
                },
            ));
        }
        if let Some(spid) = fl.find_leaves_non_sentinel(&["sourceprocessid"]) {
            bindings.push(bind(
                "actor.process.pid",
                TransformOp::ToInt {
                    input: Box::new(path_op(spid)),
                },
            ));
        }
        if let Some(sguid) = fl.find_leaves_non_sentinel(&["sourceprocessguid"]) {
            bindings.push(bind("actor.process.uid", path_op(sguid)));
        }
        if let Some(su) = fl.find_leaves_non_sentinel(&["sourceuser", "user", "username"]) {
            bindings.push(bind("actor.user.name", path_op(su)));
        }
        ActivityRule::Constant {
            activity_id: 3,
            activity_name: "Open".to_string(),
        }
    } else {
        // Process Launch (EID 1 / 4688 / 4104 / Defender / Tetragon / Kunai / Laurel / Auditd / FDR / Osquery) or Terminate (EID 5)
        if let Some(cmd_op) = coalesce_explicit_paths(&[
            "process_exec.process.arguments",
            "process_kprobe.process.arguments",
            "process_exit.process.arguments",
            "snapshot.0.cmdline",
        ])
        .or_else(|| fl.find_path_ci_coalesced("data.command_line").map(|(o, _)| o))
        .or_else(|| fl.find_path_ci_coalesced("columns.command").map(|(o, _)| o))
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &[
                    "commandline",
                    "processcommandline",
                    "processcmdline",
                    "process_cmdline",
                    "scriptblocktext",
                    "cmd_line",
                    "cmdline",
                    "process_command_line",
                    "proctitle",
                ],
                true,
            )
            .map(|(o, _)| o)
        }) {
            bindings.push(bind("process.cmd_line", cmd_op));
        }
        if let Some(img_op) = coalesce_explicit_paths(&[
            "process_exec.process.binary",
            "process_kprobe.process.binary",
            "process_exit.process.binary",
            "snapshot.0.path",
        ])
        .or_else(|| fl.find_path_ci_coalesced("data.exe.path").map(|(o, _)| o))
        .or_else(|| fl.find_path_ci_coalesced("syscall.exe").map(|(o, _)| o))
        .or_else(|| fl.find_path_ci_coalesced("anom_abend.0.exe").map(|(o, _)| o))
        .or_else(|| fl.find_path_ci_coalesced("columns.path").map(|(o, _)| o))
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &[
                    "image",
                    "imagefilename",
                    "newprocessname",
                    "new_process_name",
                    "folderpath",
                    "process_path",
                    "processpath",
                    "exe",
                    "executable",
                    "apppath",
                    "faultmodule",
                ],
                true,
            )
            .map(|(o, _)| o)
        })
        .or_else(|| {
            fl.find_scalar_leaves_non_sentinel(&["path"])
                .filter(|f| {
                    (f.file_path_ratio >= 0.5 || f.win_path_ratio >= 0.5)
                        && !f.path_segments.iter().any(|s| s.eq_ignore_ascii_case("args"))
                })
                .map(|f| fl.path_op_coalesced(f))
        }) {
            if let Some((fn_op, _)) = fl
                .find_path_ci_coalesced("info.task.name")
                .or_else(|| fl.find_path_ci_coalesced("syscall.comm"))
                .or_else(|| fl.find_path_ci_coalesced("snapshot.0.name"))
                .or_else(|| {
                    fl.find_leaves_filtered(&["filename", "file_name"], |f| {
                        !f.is_array
                            && !FieldLookup::is_sentinel_only(f)
                            && !f.path_segments.iter().any(|s| {
                                s.eq_ignore_ascii_case("args")
                                    || s.eq_ignore_ascii_case("file_arg")
                            })
                    })
                    .map(|f| (fl.path_op_coalesced(f), f))
                })
            {
                bindings.push(bind("process.name", fn_op.clone()));
                bindings.push(bind("process.file.name", fn_op));
            } else {
                bindings.push(bind(
                    "process.name",
                    TransformOp::Basename {
                        input: Box::new(img_op.clone()),
                    },
                ));
                bindings.push(bind(
                    "process.file.name",
                    TransformOp::Basename {
                        input: Box::new(img_op.clone()),
                    },
                ));
            }
            bindings.push(bind("process.file.path", img_op));
        } else if let Some((pn_op, _)) = fl
            .find_path_ci_coalesced("info.task.name")
            .or_else(|| fl.find_path_ci_coalesced("columns.name"))
            .or_else(|| fl.find_path_ci_coalesced("snapshot.0.name"))
            .or_else(|| {
                fl.find_leaves_coalesced_op(
                    &[
                        "process_name",
                        "proc_name",
                        "filename",
                        "comm",
                        "taskname",
                        "appname",
                        "syscall",
                        "name",
                    ],
                    true,
                )
            })
        {
            bindings.push(bind("process.name", pn_op));
        } else if let Some(pt) = fl.find_scalar_leaves_non_sentinel(&["proctitle"]) {
            bindings.push(bind(
                "process.name",
                TransformOp::SplitIndex {
                    input: Box::new(path_op(pt)),
                    delim: " ".to_string(),
                    index: 0,
                },
            ));
        }
        if let Some(pid_op) = coalesce_explicit_paths(&[
            "process_exec.process.pid",
            "process_kprobe.process.pid",
            "process_exit.process.pid",
            "snapshot.0.pid",
        ])
        .or_else(|| fl.find_path_ci_coalesced("info.task.pid").map(|(o, _)| o))
        .or_else(|| fl.find_path_ci_coalesced("syscall.pid").map(|(o, _)| o))
        .or_else(|| fl.find_path_ci_coalesced("anom_abend.0.pid").map(|(o, _)| o))
        .or_else(|| fl.find_path_ci_coalesced("columns.pid").map(|(o, _)| o))
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &[
                    "new_process_id",
                    "newprocessid",
                    "processid",
                    "rawprocessid",
                    "targetprocessid_decimal",
                    "pid",
                    "process_id",
                ],
                true,
            )
            .map(|(o, _)| o)
        }) {
            bindings.push(bind(
                "process.pid",
                TransformOp::ToInt {
                    input: Box::new(pid_op),
                },
            ));
        }
        if let Some(pguid_op) = coalesce_explicit_paths(&[
            "process_exec.process.exec_id",
            "process_kprobe.process.exec_id",
            "process_exit.process.exec_id",
        ])
        .or_else(|| fl.find_path_ci_coalesced("info.task.guuid").map(|(o, _)| o))
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &[
                    "processguid",
                    "process_guid",
                    "scriptblockid",
                    "targetprocessid",
                    "contextprocessid",
                ],
                true,
            )
            .map(|(o, _)| o)
        }) {
            bindings.push(bind("process.uid", pguid_op));
        }
        if let Some(cwd_op) = coalesce_explicit_paths(&[
            "process_exec.process.cwd",
            "process_kprobe.process.cwd",
            "process_exit.process.cwd",
        ])
        .or_else(|| fl.find_path_ci_coalesced("columns.directory").map(|(o, _)| o))
        .or_else(|| {
            fl.find_leaves_coalesced_op(&["currentdirectory", "working_directory", "cwd"], true)
                .map(|(o, _)| o)
        }) {
            bindings.push(bind("process.working_directory", cwd_op));
        }
        if let Some(il) = fl.find_scalar_leaves_non_sentinel(&["integritylevel"]) {
            bindings.push(bind("process.integrity", path_op(il)));
        }
        if let Some((hashes_op, _)) = fl
            .find_path_ci_coalesced("data.exe.sha256")
            .or_else(|| {
                fl.find_leaves_coalesced_op(
                    &[
                        "hashes",
                        "sha256hashdata",
                        "sha256string",
                        "sha256",
                        "file_hash",
                        "hash",
                    ],
                    true,
                )
            })
        {
            bindings.push(bind(
                "process.file.hashes",
                TransformOp::HashEntryArray {
                    input: Box::new(TransformOp::KvHashExtract {
                        input: Box::new(hashes_op),
                        algo: HashAlgo::Sha256,
                    }),
                    algo: HashAlgo::Sha256,
                },
            ));
        }

        // Parent process -> BOTH process.parent_process.* AND actor.process.*
        if let Some(pimg_op) = coalesce_explicit_paths(&[
            "process_exec.parent.binary",
            "process_kprobe.parent.binary",
        ])
        .or_else(|| fl.find_path_ci_coalesced("data.parent_exe").map(|(o, _)| o))
        .or_else(|| fl.find_path_ci_coalesced("syscall.ppid.exe").map(|(o, _)| o))
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &[
                    "parentimage",
                    "parentimagefilename",
                    "parentprocessname",
                    "creator_process_name",
                    "creatorprocessname",
                    "initiatingprocessfilename",
                    "parent_image",
                    "parent_exe",
                    "parent_process",
                    "parentbasefilename",
                ],
                true,
            )
            .map(|(o, _)| o)
        }) {
            bindings.push(bind(
                "process.parent_process.name",
                TransformOp::Basename {
                    input: Box::new(pimg_op.clone()),
                },
            ));
            bindings.push(bind("process.parent_process.file.path", pimg_op.clone()));
            bindings.push(bind(
                "process.parent_process.file.name",
                TransformOp::Basename {
                    input: Box::new(pimg_op.clone()),
                },
            ));
            bindings.push(bind(
                "actor.process.name",
                TransformOp::Basename {
                    input: Box::new(pimg_op.clone()),
                },
            ));
            bindings.push(bind("actor.process.file.path", pimg_op.clone()));
            bindings.push(bind(
                "actor.process.file.name",
                TransformOp::Basename {
                    input: Box::new(pimg_op),
                },
            ));
        } else if let Some((pname_op, _)) = fl
            .find_path_ci_coalesced("info.parent_task.name")
            .or_else(|| fl.find_path_ci_coalesced("syscall.ppid.comm"))
        {
            bindings.push(bind("process.parent_process.name", pname_op.clone()));
            bindings.push(bind("actor.process.name", pname_op));
        }
        if let Some(pcmd_op) = coalesce_explicit_paths(&[
            "process_exec.parent.arguments",
            "process_kprobe.parent.arguments",
        ])
        .or_else(|| fl.find_path_ci_coalesced("data.parent_command_line").map(|(o, _)| o))
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &[
                    "parentcommandline",
                    "parent_command_line",
                    "initiatingprocesscommandline",
                    "parent_cmd_line",
                ],
                true,
            )
            .map(|(o, _)| o)
        }) {
            bindings.push(bind("process.parent_process.cmd_line", pcmd_op.clone()));
            bindings.push(bind("actor.process.cmd_line", pcmd_op));
        }
        if let Some(ppid_op) = coalesce_explicit_paths(&[
            "process_exec.parent.pid",
            "process_kprobe.parent.pid",
        ])
        .or_else(|| fl.find_path_ci_coalesced("info.parent_task.pid").map(|(o, _)| o))
        .or_else(|| fl.find_path_ci_coalesced("syscall.ppid").map(|(o, _)| o))
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &[
                    "parentprocessid",
                    "parentpid",
                    "creator_process_id",
                    "creatorprocessid",
                    "initiatingprocessid",
                    "parent_pid",
                    "ppid",
                ],
                true,
            )
            .map(|(o, _)| o)
        }) {
            bindings.push(bind(
                "process.parent_process.pid",
                TransformOp::ToInt {
                    input: Box::new(ppid_op.clone()),
                },
            ));
            bindings.push(bind(
                "actor.process.pid",
                TransformOp::ToInt {
                    input: Box::new(ppid_op),
                },
            ));
        }
        if let Some(ppguid_op) = coalesce_explicit_paths(&[
            "process_exec.parent.exec_id",
            "process_kprobe.parent.exec_id",
        ])
        .or_else(|| fl.find_path_ci_coalesced("info.parent_task.guuid").map(|(o, _)| o))
        .or_else(|| {
            fl.find_leaves_coalesced_op(&["parentprocessguid", "parent_process_guid"], true)
                .map(|(o, _)| o)
        }) {
            bindings.push(bind("process.parent_process.uid", ppguid_op.clone()));
            bindings.push(bind("actor.process.uid", ppguid_op));
        }

        // User -> actor.user.name (strictly preferring event_data.User over top-level SYSTEM user_name,
        // and never binding numeric Linux `auid`/`ouid` like `4294967295` as a username!)
    let mut actor_user_from_eventdata = false;
    if let Some((u_op, uf)) = fl
        .find_path_ci_coalesced("info.task.creds.effective.user")
        .or_else(|| fl.find_path_ci_coalesced("columns.username"))
        .or_else(|| {
            fl.fields
                .get("SYSCALL.UID")
                .or_else(|| fl.fields.get("AUID"))
                .or_else(|| fl.fields.get("UID"))
                .or_else(|| fl.fields.get("OUID"))
                .filter(|f| !FieldLookup::is_sentinel_only(f) && f.int_ratio < 0.5)
                .map(|f| (path_op(f), f))
        })
        .or_else(|| {
            fl.find_leaves_filtered(
                &[
                    "user",
                    "parentuser",
                    "initiatingprocessaccountname",
                    "account_name",
                    "accountname",
                    "subjectusername",
                    "usercontext",
                    "username",
                    "user_name",
                ],
                |f| !f.is_array && !FieldLookup::is_sentinel_only(f) && f.int_ratio < 0.5,
            )
            .map(|f| (fl.path_op_coalesced(f), f))
        })
    {
        actor_user_from_eventdata = uf
            .path_segments
            .iter()
            .any(|s| s.eq_ignore_ascii_case("eventdata"));
        bindings.push(bind("actor.user.name", u_op));
    }
    if let Some(sid_op) = coalesce_explicit_paths(&[
        "process_exec.process.uid",
        "process_kprobe.process.uid",
    ])
    .or_else(|| fl.find_path_ci_coalesced("info.task.creds.effective.uid").map(|(o, _)| o))
    .or_else(|| fl.find_path_ci_coalesced("columns.uid").map(|(o, _)| o))
    .or_else(|| {
        fl.find_leaves_filtered(
            &[
                "usersid_readable",
                "usersid",
                "user_sid",
                "security_id",
                "subjectusersid",
                "userid",
                "uid",
            ],
            |f| {
                !f.is_array
                    && !FieldLookup::is_sentinel_only(f)
                    // On Windows Event XML (e.g. Sysmon), `Event.System.Security.@UserID` is
                    // the logging service SID (`S-1-5-18`), NOT `EventData.User`'s SID.
                    && !(actor_user_from_eventdata
                        && f.path.to_ascii_lowercase().contains("system.security"))
            },
        )
        .map(|f| fl.path_op_coalesced(f))
    }) {
        bindings.push(bind(
            "actor.user.uid",
            TransformOp::ToString {
                input: Box::new(sid_op),
            },
        ));
    }
    if let Some(pst_op) = coalesce_explicit_paths(&[
        "process_exec.process.start_time",
        "process_kprobe.process.start_time",
    ]) {
        bindings.push(bind(
            "process.created_time",
            TransformOp::ParseTimestamp {
                input: Box::new(pst_op),
                format_hint: None,
            },
        ));
    }
    if let Some(pcwd_op) = coalesce_explicit_paths(&[
        "process_exec.parent.cwd",
        "process_kprobe.parent.cwd",
    ]) {
        bindings.push(bind("process.parent_process.working_directory", pcwd_op));
    }
    if let Some((grp_op, _)) = fl.find_path_ci_coalesced("info.task.creds.effective.group") {
        bindings.push(bind("actor.user.org.name", grp_op));
    }
    if let Some(puid_op) = coalesce_explicit_paths(&[
        "process_exec.process.uid",
        "process_kprobe.process.uid",
    ]) {
        bindings.push(bind(
            "process.user.uid",
            TransformOp::ToString {
                input: Box::new(puid_op),
            },
        ));
    }
    if let Some((sd_op, _)) = fl.find_leaves_coalesced_op(
        &["subjectdomainname", "account_domain", "accountdomain", "domainname"],
        true,
    ) {
        bindings.push(bind("actor.user.domain", sd_op));
    }
    if let Some((slid_op, _)) =
        fl.find_leaves_coalesced_op(&["subjectlogonid", "logonid", "sessionid"], true)
    {
        bindings.push(bind("actor.session.uid", slid_op));
    }
    if let Some((msg_op, _)) = fl
        .find_path_ci_coalesced("info.event.name")
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &["description", "message", "taskname", "syscall", "eventname", "eventtype"],
                true,
            )
        })
    {
        bindings.push(bind("message", msg_op));
    }

    // Universal EDR process-telemetry aliases (`srcProc*`/`tgtProc*`/`endpoint*`/`agent*`/`processCmd`/`processFilePath`)
    if !bindings.iter().any(|b| b.target_path == "device.hostname") {
        if let Some((dh, _)) = fl
            .find_leaves_coalesced_op(&["endpointhostname", "agentname"], true)
            .filter(|(_, f)| is_hostname_guard_compatible(f))
        {
            bindings.push(bind("device.hostname", dh));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "device.uid") {
        if let Some((du, _)) = fl.find_leaves_coalesced_op(&["endpointguid", "agentuuid"], true) {
            bindings.push(bind("device.uid", du));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "device.ip") {
        if let Some((dip, dip_f)) = fl
            .find_leaves_coalesced_op(&["endpointip", "agentip", "host_ip"], true)
            .filter(|(_, f)| has_valid_ip_sample(f))
        {
            bindings.push(bind("device.ip", ip_op_for_field(dip, dip_f)));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "device.os.name") {
        if let Some((dos, _)) = fl.find_leaves_coalesced_op(&["agentos", "os_name"], true) {
            bindings.push(bind("device.os.name", dos));
            bindings.push(bind(
                "device.os.type_id",
                TransformOp::Constant { value: Value::from(0) },
            ));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "process.name") {
        if let Some((pn, _)) = fl.find_leaves_coalesced_op(&["tgtprocname", "srcprocname"], true) {
            bindings.push(bind("process.name", pn));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "process.file.path") {
        if let Some((pp, _)) = fl.find_leaves_coalesced_op(&["processfilepath", "srcprocimagepath"], true) {
            bindings.push(bind("process.file.path", pp.clone()));
            if !bindings.iter().any(|b| b.target_path == "process.file.name") {
                bindings.push(bind(
                    "process.file.name",
                    TransformOp::Basename { input: Box::new(pp) },
                ));
            }
        }
    }
    if !bindings.iter().any(|b| b.target_path == "process.cmd_line") {
        if let Some((pc, _)) = fl.find_leaves_coalesced_op(&["tgtproccmdline", "srcproccmdline", "processcmd"], true) {
            bindings.push(bind("process.cmd_line", pc));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "process.pid") {
        if let Some((pid, _)) = fl
            .find_leaves_coalesced_op(&["srcprocpid", "tgtprocpid"], true)
            .filter(|(_, f)| f.int_ratio >= 0.5)
        {
            bindings.push(bind("process.pid", TransformOp::ToInt { input: Box::new(pid) }));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "process.parent_process.name") {
        if let Some((ppn, _)) = fl.find_leaves_coalesced_op(&["srcprocparentname", "parentname"], true) {
            bindings.push(bind("process.parent_process.name", ppn));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "process.user.name") {
        if let Some((pu, _)) = fl.find_leaves_coalesced_op(&["srcprocuser", "objectuser"], true) {
            bindings.push(bind("process.user.name", pu));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "process.file.hashes") {
        if let Some((sha, _)) = fl
            .find_leaves_coalesced_op(&["srcprocimagesha256", "objectfilehashsha256"], true)
            .filter(|(_, f)| f.sha256_ratio >= 0.5)
        {
            bindings.push(bind(
                "process.file.hashes",
                TransformOp::HashEntryArray {
                    input: Box::new(sha),
                    algo: HashAlgo::Sha256,
                },
            ));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "policy.name") {
        if let Some((rn, _)) = fl.find_leaves_coalesced_op(&["rulename", "rule_name"], true) {
            bindings.push(bind("policy.name", rn));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "risk_level") {
        if let Some((rl, _)) = fl.find_leaves_coalesced_op(&["filterrisklevel", "risk_level"], true) {
            bindings.push(bind("risk_level", rl));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "status_detail") {
        if let Some((sd, _)) = fl.find_leaves_coalesced_op(&["act", "sitename", "indicatorcategory"], true) {
            bindings.push(bind("status_detail", sd));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "metadata.correlation_uid") {
        if let Some((cid, _)) = fl.find_leaves_coalesced_op(&["storylineid", "uuid"], true) {
            bindings.push(bind("metadata.correlation_uid", cid));
        }
    }

    if is_process_terminate {
        ActivityRule::Constant {
            activity_id: 2,
            activity_name: "Terminate".to_string(),
        }
    } else {
        ActivityRule::Constant {
            activity_id: 1,
            activity_name: "Launch".to_string(),
        }
    }
    };

    // Note: required `process.*` presence is checked in `synthesize_branch` AFTER Layer-2 contract
    // auto-binding (Tier A10 stemming) so abbreviated process fields (`proc_pth`, `prc_cmd`) can bind first.
    BranchSpec {
        name,
        match_values,
        match_conditions: Vec::new(),
        class_uid: 1007,
        class_name,
        category_uid,
        category_name,
        activity,
        time,
        status: None,
        severity_source,
        bindings,
        explicit_profiles: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn synth_module_1005(
    fl: &FieldLookup<'_>,
    name: String,
    match_values: Vec<String>,
    class_name: String,
    category_uid: u32,
    category_name: String,
    time: Option<TransformOp>,
    severity_source: Option<TransformOp>,
) -> BranchSpec {
    let mut bindings = Vec::new();

    if let Some(dev) = fl.find_leaves_non_sentinel(&["computer", "hostname", "host"]) {
        bindings.push(bind("device.hostname", path_op(dev)));
    }
    if let Some(il) = fl.find_leaves_non_sentinel(&["imageloaded", "module_path", "dll_path"]) {
        bindings.push(bind("module.file.path", path_op(il)));
        bindings.push(bind(
            "module.file.name",
            TransformOp::Basename {
                input: Box::new(path_op(il)),
            },
        ));
    }
    if let Some(hashes) = fl.find_leaves_non_sentinel(&["hashes", "sha256", "file_hash"]) {
        bindings.push(bind(
            "module.file.hashes",
            TransformOp::HashEntryArray {
                input: Box::new(TransformOp::KvHashExtract {
                    input: Box::new(path_op(hashes)),
                    algo: HashAlgo::Sha256,
                }),
                algo: HashAlgo::Sha256,
            },
        ));
    }
    if let Some(img) = fl.find_leaves_non_sentinel(&["image", "process_path"]) {
        bindings.push(bind(
            "actor.process.name",
            TransformOp::Basename {
                input: Box::new(path_op(img)),
            },
        ));
        bindings.push(bind("actor.process.file.path", path_op(img)));
        bindings.push(bind(
            "actor.process.file.name",
            TransformOp::Basename {
                input: Box::new(path_op(img)),
            },
        ));
    }
    if let Some(pid) = fl.find_leaves_non_sentinel(&["processid", "pid", "process_id"]) {
        bindings.push(bind(
            "actor.process.pid",
            TransformOp::ToInt {
                input: Box::new(path_op(pid)),
            },
        ));
    }
    if let Some(pguid) = fl.find_leaves_non_sentinel(&["processguid"]) {
        bindings.push(bind("actor.process.uid", path_op(pguid)));
    }
    if let Some(u) = fl.find_leaves_non_sentinel(&["user", "username", "user_name"]) {
        bindings.push(bind("actor.user.name", path_op(u)));
    }

    BranchSpec {
        name,
        match_values,
        match_conditions: Vec::new(),
        class_uid: 1005,
        class_name,
        category_uid,
        category_name,
        activity: ActivityRule::Constant {
            activity_id: 1,
            activity_name: "Load".to_string(),
        },
        time,
        status: None,
        severity_source,
        bindings,
        explicit_profiles: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn synth_file_1001(
    cluster: &SubClusterProfile,
    fl: &FieldLookup<'_>,
    name: String,
    match_values: Vec<String>,
    class_name: String,
    category_uid: u32,
    category_name: String,
    time: Option<TransformOp>,
    severity_source: Option<TransformOp>,
) -> BranchSpec {
    let mut bindings = Vec::new();

    if let Some(dev) = fl.find_leaves_non_sentinel(&[
        "computer",
        "computername",
        "devicename",
        "device_name",
        "device_hostname",
        "device_host",
        "servername",
        "server_name",
        "appliance",
        "host_name",
        "hostname",
        "hostidentifier",
        "host_identifier",
        "host",
    ]) {
        bindings.push(bind("device.hostname", path_op(dev)));
    }
    if let Some(aid) = fl.find_leaves_non_sentinel(&["aid", "deviceid", "device_uid", "agent_id", "host_id"]) {
        bindings.push(bind("device.uid", path_op(aid)));
    }
    if let Some(fp) = fl
        .find_scalar_leaves_non_sentinel(&[
            "targetfilename",
            "target_filename",
            "target_path",
            "targetpath",
            "file_path",
            "filepath",
            "object_path",
            "folderpath",
            "folder_path",
            "objectname",
            "path",
        ])
        .or_else(|| {
            fl.find_scalar_leaves_non_sentinel(&["name"])
                .filter(|f| f.file_path_ratio >= 0.5 || f.win_path_ratio >= 0.5)
        })
    {
        bindings.push(bind("file.path", fl.path_op_coalesced(fp)));
        if let Some(pf) = fl.find_scalar_leaves_non_sentinel(&["folder_path", "parent_folder", "sharename", "share_name", "volume"]) {
            if pf.path != fp.path {
                bindings.push(bind("file.parent_folder", fl.path_op_coalesced(pf)));
            }
        }
        if let Some(fn_f) =
            fl.find_scalar_leaves_non_sentinel(&["filename", "file_name", "filedisplayname"])
        {
            bindings.push(bind("file.name", fl.path_op_coalesced(fn_f)));
        } else {
            bindings.push(bind(
                "file.name",
                TransformOp::Basename {
                    input: Box::new(fl.path_op_coalesced(fp)),
                },
            ));
        }
    } else if let Some(fn_f) =
        fl.find_scalar_leaves_non_sentinel(&["filename", "file_name", "filedisplayname"])
    {
        bindings.push(bind("file.name", fl.path_op_coalesced(fn_f)));
    }
    if let Some(fsz) = fl
        .find_scalar_leaves_non_sentinel(&["filesize", "file_size", "size", "bytes"])
        .filter(|f| f.int_ratio >= 0.5)
    {
        bindings.push(bind(
            "file.size",
            TransformOp::ToInt {
                input: Box::new(path_op(fsz)),
            },
        ));
    }
    if let Some(hashes) = fl.find_scalar_leaves_non_sentinel(&[
        "hashes",
        "sha256hashdata",
        "filecontenthash",
        "sha256",
        "file_hash",
    ]) {
        bindings.push(bind(
            "file.hashes",
            TransformOp::HashEntryArray {
                input: Box::new(TransformOp::KvHashExtract {
                    input: Box::new(path_op(hashes)),
                    algo: HashAlgo::Sha256,
                }),
                algo: HashAlgo::Sha256,
            },
        ));
    }
    if let Some(ouid) = fl.find_scalar_leaves_non_sentinel(&["ouid"]) {
        bindings.push(bind(
            "actor.user.uid",
            TransformOp::ToString {
                input: Box::new(path_op(ouid)),
            },
        ));
    }
    if let Some(img) = fl.find_leaves_non_sentinel(&[
        "image",
        "initiatingprocessfilename",
        "imagefilename",
        "process_path",
        "processname",
        "process_name",
    ]) {
        bindings.push(bind(
            "actor.process.name",
            TransformOp::Basename {
                input: Box::new(path_op(img)),
            },
        ));
        bindings.push(bind("actor.process.file.path", path_op(img)));
        bindings.push(bind(
            "actor.process.file.name",
            TransformOp::Basename {
                input: Box::new(path_op(img)),
            },
        ));
    }
    if let Some(pid) = fl.find_leaves_non_sentinel(&[
        "processid",
        "initiatingprocessid",
        "pid",
        "process_id",
    ]) {
        bindings.push(bind(
            "actor.process.pid",
            TransformOp::ToInt {
                input: Box::new(path_op(pid)),
            },
        ));
    }
    if let Some(pguid) = fl.find_leaves_non_sentinel(&[
        "processguid",
        "contextprocessid",
        "targetprocessid",
    ]) {
        bindings.push(bind("actor.process.uid", path_op(pguid)));
    }
    if let Some(u) = fl.find_leaves_non_sentinel(&[
        "user",
        "actor_user",
        "actoraccount",
        "initiatingprocessaccountname",
        "username",
        "user_name",
        "user_email",
        "accountname",
        "subjectusername",
    ]) {
        bindings.push(bind("actor.user.name", fl.path_op_coalesced(u)));
    }
    if let Some(ue) = fl
        .find_scalar_leaves_non_sentinel(&["user_email", "email"])
        .filter(|f| f.email_ratio >= 0.5)
    {
        bindings.push(bind("actor.user.email_addr", path_op(ue)));
    }
    if let Some(dip) = fl
        .find_scalar_leaves_non_sentinel(&["src_ip", "client_ip", "clientip", "device_ip", "ip"])
        .filter(|f| has_valid_ip_sample(f))
    {
        bindings.push(bind(
            "device.ip",
            TransformOp::IpGuard {
                input: Box::new(path_op(dip)),
            },
        ));
    }
    if let Some(msg) = fl.find_scalar_leaves_non_sentinel(&["message", "rule_name", "accessmask", "action"]) {
        bindings.push(bind("message", path_op(msg)));
    }

    let (activity_id, activity_name) = if cluster.discriminator_value.as_deref() == Some("23") {
        (4, "Delete")
    } else {
        (1, "Create")
    };

    BranchSpec {
        name,
        match_values,
        match_conditions: Vec::new(),
        class_uid: 1001,
        class_name,
        category_uid,
        category_name,
        activity: ActivityRule::Constant {
            activity_id,
            activity_name: activity_name.to_string(),
        },
        time,
        status: None,
        severity_source,
        bindings,
        explicit_profiles: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn synth_detection_finding_2004(
    fl: &FieldLookup<'_>,
    name: String,
    match_values: Vec<String>,
    class_name: String,
    category_uid: u32,
    category_name: String,
    time: Option<TransformOp>,
    severity_source: Option<TransformOp>,
) -> BranchSpec {
    let mut bindings = Vec::new();
    let pos_cols = fl.positional_columns();
    let pos_ips: Vec<&FieldShapeProfile> = pos_cols
        .iter()
        .filter(|(_, f)| f.ip_ratio >= 0.5 || f.ip_port_ratio >= 0.5)
        .map(|(_, f)| *f)
        .collect();
    let pos_port_pair = find_positional_port_pair(&pos_cols, pos_ips.first().copied());

    // Finding info (`finding_info.uid` is required in OCSF 1.10.0; compiler also ensures UUID fallback)
    if let Some(uid) = fl
        .find_path_ci("finding.name")
        .or_else(|| fl.find_path_ci("incident.incident_id"))
        .or_else(|| {
            fl.find_scalar_leaves_non_sentinel(&[
                "alertid",
                "alert_id",
                "incidentid",
                "incident_id",
                "caseid",
                "case_id",
                "malopguid",
                "document_id",
                "incident_report_id",
                "issueid",
                "issue_id",
                "finding_id",
                "finding_uid",
                "detection_id",
                "protection_id",
                "protectionid",
                "ips_id",
                "threatid",
                "threat_id",
                "threateventid",
                "jobid",
                "activityuuid",
                "event_id",
                "eventid",
                "id",
                "uid",
                "arn",
                "signature_id",
                "signatureid",
                "rule_uid",
            ])
        })
    {
        bindings.push(bind(
            "finding_info.uid",
            TransformOp::ToString {
                input: Box::new(fl.path_op_coalesced(uid)),
            },
        ));
    }
    if let Some(title_op) = fl
        .find_path_ci_coalesced("finding.category")
        .or_else(|| fl.find_path_ci_coalesced("sourcerule.name"))
        .or_else(|| fl.find_path_ci_coalesced("plugin.name"))
        .or_else(|| fl.find_path_ci_coalesced("infotype.name"))
        .or_else(|| fl.find_path_ci_coalesced("additional_details.shield_alert.rule_category"))
        .map(|(o, _)| o)
        .or_else(|| {
            fl.find_scalar_leaves_coalesced(&[
                "title",
                "caption",
                "displayname",
                "finding_title",
                "alert_title",
                "alert_name",
                "alert_type",
                "detection_name",
                "detection_type",
                "issuetype",
                "violation_type",
                "risk_name",
                "situation",
                "protection_name",
                "protectionname",
                "signature_name",
                "signaturename",
                "attack_name",
                "attackname",
                "event_name",
                "eventname",
                "rule_category",
                "policy_name",
                "policyname",
                "policy",
                "matched_rule",
                "matchedrule",
                "detector_name",
                "detectorname",
                "primarydescription",
                "threatname",
                "threat_name",
                "threat",
                "sig",
                "rulename",
                "rule_name",
                "rule",
                "signature",
                "casetype",
                "projectname",
                "project_name",
                "packagename",
                "package_name",
                "event",
                "type",
            ])
        })
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(idx, f)| {
                    *idx >= 25
                        && f.sample_values
                            .iter()
                            .any(|v| v.contains(' ') && v.len() >= 12)
                })
                .map(|(_, f)| fl.path_op_coalesced(f))
        })
    {
        bindings.push(bind("finding_info.title", title_op));
    }
    if let Some(desc) = fl.find_scalar_leaves_non_sentinel(&[
        "description",
        "desc",
        "secondarydescription",
        "ruledescription",
        "alert_summary",
        "summary",
        "output",
        "attack",
        "message_info",
        "reason",
        "message",
        "msg",
    ]) {
        bindings.push(bind("finding_info.desc", fl.path_op_coalesced(desc)));
        bindings.push(bind("message", fl.path_op_coalesced(desc)));
    }
    if let Some(ft) = fl
        .find_path_ci("plugin.family")
        .or_else(|| fl.find_path_ci("finding.findingclass"))
        .or_else(|| {
            fl.find_leaves_filtered(
                &[
                    "findingclass",
                    "finding_class",
                    "detection_category",
                    "casetype",
                    "alert_group",
                    "type",
                    "threatclassification",
                    "threatname",
                    "event_model",
                    "rule_category",
                    "mitre_tactics",
                    "category",
                    "types",
                ],
                |f| !FieldLookup::is_sentinel_only(f) && f.bool_ratio < 0.5,
            )
        })
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(_, f)| {
                    f.sample_values.iter().any(|v| {
                        matches!(
                            v.to_ascii_lowercase().as_str(),
                            "malware"
                                | "phishing"
                                | "code-execution"
                                | "spyware"
                                | "ransomware"
                                | "command-and-control"
                                | "brute-force"
                                | "exploit"
                        )
                    })
                })
                .map(|(_, f)| *f)
        })
    {
        let ft_op = if ft.is_array {
            path_op(ft)
        } else {
            TransformOp::WrapArray {
                input: Box::new(path_op(ft)),
            }
        };
        bindings.push(bind("finding_info.types", ft_op));
    }
    if let Some(ct) = fl
        .find_path_ci("finding.createtime")
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["createdat", "created_at", "createtime", "create_time", "created_time"]))
        .filter(|f| is_ts_shape(f))
    {
        bindings.push(bind(
            "finding_info.created_time",
            TransformOp::ParseTimestamp {
                input: Box::new(path_op(ct)),
                format_hint: None,
            },
        ));
    }
    if let Some(ut) = fl
        .find_path_ci("finding.eventtime")
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["updatedat", "updated_at", "updatetime", "update_time", "modified_time"]))
        .filter(|f| is_ts_shape(f))
    {
        bindings.push(bind(
            "finding_info.modified_time",
            TransformOp::ParseTimestamp {
                input: Box::new(path_op(ut)),
                format_hint: None,
            },
        ));
    }
    if let Some(alt_uid) = fl
        .find_path_ci("finding.canonicalname")
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["canonicalname", "canonical_name"]))
    {
        bindings.push(bind("finding_info.uid_alt", fl.path_op_coalesced(alt_uid)));
    }
    if let Some(furl) = fl
        .find_path_ci("finding.externaluri")
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["externaluri", "external_uri", "console_url"]))
        .filter(|f| f.url_ratio >= 0.5)
    {
        bindings.push(bind("finding_info.src_url", fl.path_op_coalesced(furl)));
    }
    if let Some(fs) = fl.find_scalar_leaves_non_sentinel(&["eventfirstseen", "detectedat"]) {
        bindings.push(bind(
            "finding_info.first_seen_time",
            TransformOp::ParseTimestamp {
                input: Box::new(path_op(fs)),
                format_hint: None,
            },
        ));
    }
    if let Some(ls) = fl.find_scalar_leaves_non_sentinel(&["eventlastseen"]) {
        bindings.push(bind(
            "finding_info.last_seen_time",
            TransformOp::ParseTimestamp {
                input: Box::new(path_op(ls)),
                format_hint: None,
            },
        ));
    }
    if let Some(an) = fl.find_scalar_leaves_non_sentinel(&[
        "detector_name",
        "detectorname",
        "productname",
        "product",
        "generatorid",
        "featurename",
        "rulename",
        "datasourcename",
        "servicename",
    ]) {
        bindings.push(bind("finding_info.analytic.name", path_op(an)));
    }
    if let Some(auid) = fl.find_scalar_leaves_non_sentinel(&["detector_id", "detectorid", "ruleid", "productarn"]) {
        bindings.push(bind(
            "finding_info.analytic.uid",
            TransformOp::ToString {
                input: Box::new(path_op(auid)),
            },
        ));
    }
    if let Some(pol_name) = fl.find_scalar_leaves_non_sentinel(&["policy_name", "policyname"]) {
        bindings.push(bind("policy.name", fl.path_op_coalesced(pol_name)));
    }
    if let Some(pol_uid) = fl.find_scalar_leaves_non_sentinel(&["policy_id", "policyid"]) {
        bindings.push(bind(
            "policy.uid",
            TransformOp::ToString {
                input: Box::new(fl.path_op_coalesced(pol_uid)),
            },
        ));
    }
    if let Some(cnt) = fl.find_scalar_leaves_non_sentinel(&["count"]) {
        bindings.push(bind(
            "count",
            TransformOp::ToInt {
                input: Box::new(path_op(cnt)),
            },
        ));
    }
    let mut bound_confidence_score = false;
    if let Some(conf) = fl
        .find_scalar_leaves_non_sentinel(&["confidence_level", "confidence_score", "confidence"])
        .filter(|f| f.int_ratio >= 0.5)
    {
        bindings.push(bind(
            "confidence_score",
            TransformOp::ToInt {
                input: Box::new(path_op(conf)),
            },
        ));
        bound_confidence_score = true;
    }
    if let Some(mal) = fl.find_scalar_leaves_non_sentinel(&["malware_family", "malwarefamily", "virus_name", "bot_name"]) {
        let mut mfields = BTreeMap::new();
        mfields.insert("name".to_string(), path_op(mal));
        mfields.insert(
            "classification_ids".to_string(),
            TransformOp::WrapArray {
                input: Box::new(TransformOp::Constant {
                    value: Value::from(0),
                }),
            },
        );
        bindings.push(bind("malware", TransformOp::ObjectArray { fields: mfields }));
    }
    if let Some(cve) = fl
        .find_leaves_non_sentinel(&["industry_reference", "cve", "cve_id"])
        .filter(|f| {
            f.sample_values
                .iter()
                .any(|v| v.to_ascii_uppercase().starts_with("CVE-"))
        })
    {
        let cve_op = if cve.is_array {
            let mut segs = cve.path_segments.clone();
            segs.push("0".to_string());
            TransformOp::Path { segments: segs }
        } else {
            path_op(cve)
        };
        let mut cve_obj = BTreeMap::new();
        cve_obj.insert("uid".to_string(), cve_op);
        let mut vfields = BTreeMap::new();
        vfields.insert("cve".to_string(), TransformOp::Object { fields: cve_obj });
        bindings.push(bind(
            "vulnerabilities",
            TransformOp::ObjectArray { fields: vfields },
        ));
    }
    if let Some(wf) = fl
        .find_path_ci("workflow.status")
        .or_else(|| {
            if bound_confidence_score {
                fl.find_scalar_leaves_non_sentinel(&["workflowstate", "recordstate", "state", "status", "exploitability"])
            } else {
                fl.find_scalar_leaves_non_sentinel(&["workflowstate", "recordstate", "confidencelevel", "state", "status", "exploitability"])
            }
        })
    {
        bindings.push(bind("status_detail", path_op(wf)));
    }

    // Device & Cloud context (never let `file.destination.deviceName` USB target shadow `actor.hostname`!)
    if let Some(dev_op) = fl
        .find_by_ancestor_role(
            ROLE_ACTOR,
            ROLE_DST | ROLE_FILE,
            &["hostname", "host", "devicename", "device_name", "computername"],
            true,
        )
        .map(|f| fl.path_op_coalesced(f))
        .or_else(|| {
            fl.find_leaves_filtered(
                &[
                    "device_hostname",
                    "devicename",
                    "machinename",
                    "computername",
                    "computer",
                    "endpoint_name",
                    "node_id",
                    "hostname",
                    "host",
                    "ep",
                ],
                |f| {
                    is_hostname_guard_compatible(f)
                        && (FieldLookup::ancestor_roles(f) & (ROLE_DST | ROLE_FILE)) == 0
                },
            )
            .map(|f| fl.path_op_coalesced(f))
        })
        .or_else(|| fl.find_path_ci_coalesced("entitysnapshot.name").map(|(o, _)| o))
        .or_else(|| {
            fl.find_scalar_leaves_coalesced(&[
                "devicename",
                "computername",
                "computer",
                "device_hostname",
                "endpoint_name",
                "hostname",
                "host",
                "ep",
            ])
        })
    {
        bindings.push(bind("device.hostname", dev_op));
    }
    if let Some((dev_ip_op, _)) = fl
        .find_leaves_coalesced_op(
            &[
                "endpoint_ip",
                "device_ip",
                "host_ip",
                "hostip",
                "ipv4",
                "publicip",
                "external_ip",
                "origin",
                "ip_address",
                "ip",
            ],
            true,
        )
        .filter(|(_, f)| has_valid_ip_sample(f))
    {
        bindings.push(bind(
            "device.ip",
            TransformOp::IpGuard {
                input: Box::new(dev_ip_op),
            },
        ));
    }
    if let Some(dev_name) = fl
        .find_scalar_leaves_non_sentinel(&[
            "originsicname",
            "origin_sic_name",
            "device_display_name",
        ])
        .or_else(|| {
            fl.find_scalar_leaves_non_sentinel(&["device"])
                .filter(|f| f.ip_ratio < 0.5)
        })
    {
        bindings.push(bind("device.name", path_op(dev_name)));
    }
    if let Some(dev_uid) = fl
        .find_path_ci("asset.uuid")
        .or_else(|| fl.find_path_ci("entitysnapshot.id"))
        .or_else(|| {
            fl.find_scalar_leaves_non_sentinel(&[
                "deviceid",
                "agentid",
                "agentguid",
                "instanceid",
                "aid",
                "agentidstring",
                "host_uuid",
            ])
        })
    {
        bindings.push(bind("device.uid", path_op(dev_uid)));
    }
    if bindings.iter().any(|b| {
        matches!(
            b.target_path.as_str(),
            "device.hostname" | "device.ip" | "device.uid" | "device.name" | "device.mac"
        )
    }) {
        if let Some((dev_os_op, _)) =
            fl.find_scalar_or_first_elem(&["operating_system", "os", "os_name", "osname", "device_os"])
        {
            bindings.push(bind("device.os.name", dev_os_op));
        }
    }
    let mut has_cloud = false;
    if let Some(acct) = fl.find_scalar_leaves_non_sentinel(&[
        "accountid",
        "awsaccountid",
        "account_id",
        "recipientaccountid",
        "subscriptionid",
        "subscription_id",
        "tenant_id",
        "tenantid",
        "organization_id",
        "organizationid",
        "orgid",
        "org_id",
        "account",
    ]) {
        bindings.push(bind("cloud.account.uid", path_op(acct)));
        has_cloud = true;
    }
    if let Some(reg) = fl.find_scalar_leaves_non_sentinel(&["region", "awsregion"]) {
        bindings.push(bind("cloud.region", path_op(reg)));
        has_cloud = true;
    }
    if has_cloud {
        let is_aws = fl.has_leaf("partition")
            || fl.has_leaf("awsregion")
            || fl.has_leaf("awsaccountid")
            || fl
                .find_leaves_non_sentinel(&["arn", "productarn"])
                .is_some_and(|a| a.sample_values.iter().any(|v| v.starts_with("arn:aws:")));
        let is_azure = fl.has_leaf("tenantid")
            || fl.has_leaf("tenant_id")
            || fl.has_leaf("subscriptionid")
            || fl.has_leaf("subscription_id")
            || fl
                .find_leaves_non_sentinel(&["servicesource", "alertweburl"])
                .is_some_and(|f| {
                    f.sample_values
                        .iter()
                        .any(|v| v.to_ascii_lowercase().contains("microsoft"))
                });
        let is_gcp = fl.has_leaf("project_id")
            || fl.has_leaf("gcp_project_id")
            || fl.has_leaf("gcp_region");
        let prov = if is_aws {
            "AWS"
        } else if is_azure {
            "Azure"
        } else if is_gcp {
            "GCP"
        } else {
            "Unknown"
        };
        bindings.push(bind(
            "cloud.provider",
            TransformOp::Constant {
                value: Value::String(prov.to_string()),
            },
        ));
    }
    if let Some(rem_op) = fl.find_scalar_leaves_coalesced(&[
        "enforcement_action",
        "enforcementaction",
        "remediationaction",
        "remediation_action",
        "threatactiontaken",
        "disposition",
        "matched_rule",
        "matchedrule",
        "action",
        "outcome",
    ]) {
        bindings.push(bind("remediation.desc", rem_op));
    }

    // Affected resources (GuardDuty EC2/IAM/S3 resource or SecurityHub ASFF `Resources[0]`)
    if let Some(res_uid) = fl
        .find_path_ci("resources.0.id")
        .or_else(|| fl.find_path_ci("finding.resourcename"))
        .or_else(|| fl.find_path_ci("resource.name"))
        .or_else(|| fl.find_path_ci("entity.id"))
        .or_else(|| {
            fl.find_scalar_leaves_non_sentinel(&[
                "resourcename",
                "resource_id",
                "instanceid",
                "arn",
                "container",
                "containername",
                "podname",
                "clusterid",
            ])
        })
    {
        let mut res_fields = BTreeMap::new();
        res_fields.insert("uid".to_string(), path_op(res_uid));
        if let Some(rn) = fl
            .find_path_ci("resource.displayname")
            .or_else(|| fl.find_path_ci("entity.name"))
            .or_else(|| {
                fl.find_scalar_leaves_non_sentinel(&[
                    "resourcedisplayname",
                    "containername",
                    "podname",
                    "clustername",
                    "container",
                    "image",
                    "imagename",
                ])
            })
        {
            res_fields.insert("name".to_string(), path_op(rn));
        }
        if let Some(rt) = fl
            .find_path_ci("resources.0.type")
            .or_else(|| fl.find_path_ci("resource.type"))
            .or_else(|| fl.find_path_ci("entity.type"))
            .or_else(|| fl.find_scalar_leaves_non_sentinel(&["resourcetype", "resource_type", "instancetype"]))
        {
            res_fields.insert("type".to_string(), path_op(rt));
        }
        bindings.push(bind(
            "resources",
            TransformOp::ObjectArray { fields: res_fields },
        ));
    }

    // GuardDuty / SecurityHub API call evidence
    if let Some(api_op) = fl
        .find_path_ci("service.action.awsapicallaction.api")
        .or_else(|| fl.find_path_ci("action.awsapicallaction.api"))
    {
        bindings.push(bind("evidences.api.operation", path_op(api_op)));
        if let Some(api_svc) = fl
            .find_path_ci("service.action.awsapicallaction.servicename")
            .or_else(|| fl.find_path_ci("action.awsapicallaction.servicename"))
        {
            bindings.push(bind("evidences.api.service.name", path_op(api_svc)));
        }
    }
    if let Some(dom) = fl
        .find_path_ci("service.action.awsapicallaction.domaindetails.domain")
        .or_else(|| fl.find_path_ci("action.awsapicallaction.domaindetails.domain"))
    {
        bindings.push(bind(
            "evidences.dst_endpoint.hostname",
            TransformOp::HostnameGuard {
                input: Box::new(path_op(dom)),
            },
        ));
    }

    // Evidences (auto-wrapped into `evidences: [{...}]` by VRL compiler!)
    let mut has_ev_src = false;
    if let Some(sip) = fl
        .find_path_ci("content.fields.fd.lip")
        .or_else(|| {
            fl.find_leaves_filtered(
                &[
                    "privateipaddress",
                    "localip",
                    "agentipv4",
                    "sourceip",
                    "sourceipv4",
                    "source_ip_address",
                    "source_address",
                    "sourceaddress",
                    "src_ip",
                    "srcip",
                    "src_host",
                    "src",
                    "publicip",
                    "aip",
                    "ip_address",
                ],
                |f| !f.is_array && !FieldLookup::is_sentinel_only(f) && has_valid_ip_sample(f),
            )
        })
        .or_else(|| {
            fl.find_leaves_filtered(&["ip_addresses", "source_ips"], |f| {
                f.is_array && has_valid_ip_sample(f)
            })
        })
        .or_else(|| pos_ips.first().copied())
    {
        let sip_op = if sip.is_array {
            let mut segs = sip.path_segments.clone();
            segs.push("0".to_string());
            TransformOp::Path { segments: segs }
        } else {
            path_op(sip)
        };
        bindings.push(bind(
            "evidences.src_endpoint.ip",
            TransformOp::IpGuard {
                input: Box::new(sip_op),
            },
        ));
        has_ev_src = true;
    }
    if has_ev_src {
        if let Some(sp) = fl
            .find_by_parent_and_leaf(&["localportdetails"], &["port"])
            .or_else(|| {
                fl.find_leaves_non_sentinel(&[
                    "localport",
                    "src_port",
                    "source_port",
                    "sourceport",
                    "srcport",
                    "s_port",
                ])
            })
            .or_else(|| pos_port_pair.map(|(s, _)| s))
            .filter(|f| has_non_zero_port_sample(f))
        {
            bindings.push(bind(
                "evidences.src_endpoint.port",
                TransformOp::ToInt {
                    input: Box::new(path_op(sp)),
                },
            ));
        }
        if let Some(s_if) = fl.find_scalar_leaves_non_sentinel(&["ifname", "srcintf", "src_intf", "in_interface"]) {
            bindings.push(bind("evidences.src_endpoint.interface_name", path_op(s_if)));
        }
        if let Some(s_z) = fl.find_scalar_leaves_non_sentinel(&["inzone", "src_zone", "srczone", "ingresszone"]) {
            bindings.push(bind("evidences.src_endpoint.zone", path_op(s_z)));
        }
    }
    let mut has_ev_dst = false;
    if let Some(dip) = fl
        .find_path_ci("content.fields.fd.rip")
        .or_else(|| fl.find_path_ci("entity_map.ipaddress.0.ip_address"))
        .or_else(|| {
            fl.find_leaves_filtered(
                &[
                    "ipaddressv4",
                    "remoteip",
                    "destinationip",
                    "destination_ip_address",
                    "destination_address",
                    "destinationaddress",
                    "dst_ip",
                    "dstip",
                    "dst_host",
                    "dst",
                ],
                |f| !FieldLookup::is_sentinel_only(f) && has_valid_ip_sample(f),
            )
        })
        .or_else(|| pos_ips.get(1).copied())
    {
        bindings.push(bind(
            "evidences.dst_endpoint.ip",
            TransformOp::IpGuard {
                input: Box::new(path_op(dip)),
            },
        ));
        has_ev_dst = true;
    } else if let Some(remote_hp) = fl.find_scalar_leaves_coalesced(&["c2", "remote_dst", "net"]) {
        bindings.push(bind(
            "evidences.dst_endpoint.ip",
            TransformOp::IpGuard {
                input: Box::new(TransformOp::SplitHostPort {
                    input: Box::new(remote_hp.clone()),
                    part: HostPortPart::Host,
                }),
            },
        ));
        bindings.push(bind(
            "evidences.dst_endpoint.port",
            TransformOp::SplitHostPort {
                input: Box::new(remote_hp),
                part: HostPortPart::Port,
            },
        ));
        has_ev_dst = true;
    }
    if has_ev_dst {
        if let Some(dp) = fl
            .find_path_ci("content.fields.fd.rport")
            .or_else(|| fl.find_by_parent_and_leaf(&["remoteportdetails", "port"], &["port"]))
            .or_else(|| {
                fl.find_leaves_non_sentinel(&[
                    "remoteport",
                    "dst_port",
                    "dest_port",
                    "dstport",
                    "destination_port",
                    "destinationport",
                ])
            })
            .or_else(|| {
                fl.find_scalar_leaves_non_sentinel(&["service"])
                    .filter(|f| f.int_ratio >= 0.8)
            })
            .or_else(|| pos_port_pair.map(|(_, d)| d))
            .filter(|f| has_non_zero_port_sample(f))
        {
            bindings.push(bind(
                "evidences.dst_endpoint.port",
                TransformOp::ToInt {
                    input: Box::new(path_op(dp)),
                },
            ));
        }
        if let Some(d_z) = fl.find_scalar_leaves_non_sentinel(&["outzone", "dst_zone", "dstzone", "egresszone"]) {
            bindings.push(bind("evidences.dst_endpoint.zone", path_op(d_z)));
        }
    } else if let Some(dp) = fl.find_path_ci("port.port").filter(|f| f.port_ratio >= 0.5 || f.int_ratio >= 0.5) {
        bindings.push(bind(
            "evidences.dst_endpoint.port",
            TransformOp::ToInt {
                input: Box::new(path_op(dp)),
            },
        ));
    }
    if let Some(proto) = fl
        .find_leaves_non_sentinel(&["protocol", "protocol_name", "protocol_id", "proto"])
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(_, f)| f.proto_ratio >= 0.5)
                .map(|(_, f)| *f)
        })
    {
        if proto.int_ratio >= 0.5 && proto.proto_ratio < 0.5 {
            let mut proto_map = BTreeMap::new();
            proto_map.insert("1".to_string(), Value::from("icmp"));
            proto_map.insert("6".to_string(), Value::from("tcp"));
            proto_map.insert("17".to_string(), Value::from("udp"));
            proto_map.insert("47".to_string(), Value::from("gre"));
            proto_map.insert("50".to_string(), Value::from("esp"));
            proto_map.insert("58".to_string(), Value::from("icmpv6"));
            bindings.push(bind(
                "evidences.connection_info.protocol_name",
                TransformOp::EnumMap {
                    input: Box::new(path_op(proto)),
                    table: proto_map,
                    default: Value::from("unknown"),
                },
            ));
            bindings.push(bind(
                "evidences.connection_info.protocol_num",
                TransformOp::ToInt {
                    input: Box::new(path_op(proto)),
                },
            ));
        } else {
            bindings.push(bind(
                "evidences.connection_info.protocol_name",
                TransformOp::Lowercase {
                    input: Box::new(path_op(proto)),
                },
            ));
        }
    }
    if let Some(dir_f) = fl.find_scalar_leaves_non_sentinel(&["ifdir", "flowdirection", "traffic_direction"]) {
        let mut tbl = BTreeMap::new();
        tbl.insert("egress".to_string(), Value::from(2));
        tbl.insert("outbound".to_string(), Value::from(2));
        tbl.insert("ingress".to_string(), Value::from(1));
        tbl.insert("inbound".to_string(), Value::from(1));
        bindings.push(bind(
            "evidences.connection_info.direction_id",
            TransformOp::EnumMap {
                input: Box::new(path_op(dir_f)),
                table: tbl,
                default: Value::from(0),
            },
        ));
    }
    if let Some(fp_op) = fl.find_scalar_leaves_coalesced(&[
        "folderpath",
        "file_path",
        "filepath",
        "targetfilename",
        "target_path",
        "file",
        "path",
    ]) {
        bindings.push(bind("evidences.file.path", fp_op.clone()));
        if let Some(fn_f) = fl.find_scalar_leaves_non_sentinel(&["filename", "file_name", "filedisplayname"]) {
            bindings.push(bind("evidences.file.name", path_op(fn_f)));
        } else {
            bindings.push(bind(
                "evidences.file.name",
                TransformOp::Basename {
                    input: Box::new(fp_op),
                },
            ));
        }
        if let Some(fsz) = fl.find_scalar_leaves_non_sentinel(&["file_size", "filesize", "size"]) {
            bindings.push(bind(
                "evidences.file.size",
                TransformOp::ToInt {
                    input: Box::new(path_op(fsz)),
                },
            ));
        }
    } else if let Some(fn_f) =
        fl.find_scalar_leaves_non_sentinel(&["filename", "file_name", "filedisplayname"])
    {
        bindings.push(bind("evidences.file.name", fl.path_op_coalesced(fn_f)));
        if let Some(fsz) = fl.find_scalar_leaves_non_sentinel(&["file_size", "filesize", "size"]) {
            bindings.push(bind(
                "evidences.file.size",
                TransformOp::ToInt {
                    input: Box::new(path_op(fsz)),
                },
            ));
        }
    }
    if bindings.iter().any(|b| b.target_path == "evidences.file.name" || b.target_path == "evidences.file.path") {
        if let Some(fh_op) = fl
            .find_leaves_filtered(
                &[
                    "filecontenthash",
                    "file_hash",
                    "filehash",
                    "sha256string",
                    "sha256",
                    "hash_sha256",
                ],
                |f| {
                    !f.is_array
                        && !FieldLookup::is_sentinel_only(f)
                        && (f.sample_values.is_empty()
                            || f.sample_values
                                .iter()
                                .any(|v| v.trim().len() >= 32 && v.trim().bytes().all(|b| b.is_ascii_hexdigit())))
                },
            )
            .map(|f| fl.path_op_coalesced(f))
        {
            bindings.push(bind(
                "evidences.file.hashes",
                TransformOp::HashEntryArray {
                    input: Box::new(fh_op),
                    algo: HashAlgo::Sha256,
                },
            ));
        }
    }
    if let Some(src_url) = fl
        .find_scalar_leaves_non_sentinel(&["externaluri", "external_uri", "threaturl", "threat_url", "deeplink", "url", "uri"])
        .filter(|f| f.url_ratio >= 0.5)
    {
        bindings.push(bind("finding_info.src_url", path_op(src_url)));
    }
    if let Some(dst_url) = fl
        .find_by_ancestor_role(ROLE_DST, 0, &["url", "uri"], true)
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["target_url"]))
    {
        bindings.push(bind("evidences.http_request.url.url_string", path_op(dst_url)));
    }
    if let Some(dst_dom) = fl
        .find_by_ancestor_role(ROLE_DST, 0, &["domain", "hostname", "host"], true)
        .or_else(|| {
            fl.find_scalar_leaves_non_sentinel(&["domain"])
                .filter(|f| f.domain_ratio >= 0.5)
        })
    {
        bindings.push(bind(
            "evidences.dst_endpoint.hostname",
            TransformOp::HostnameGuard {
                input: Box::new(path_op(dst_dom)),
            },
        ));
    }
    if let Some(proc_op) = fl
        .find_path_ci_coalesced("content.fields.proc.name")
        .or_else(|| fl.find_path_ci_coalesced("output_fields.proc.name"))
        .or_else(|| fl.find_path_ci_coalesced("output_fields.proc.pname"))
        .map(|(o, _)| o)
        .or_else(|| {
            fl.find_scalar_leaves_coalesced(&[
                "rootcauseelementname",
                "initiatingprocessfilename",
                "sourceprocessname",
                "process",
                "image",
                "proc",
                "parent_proc",
            ])
        })
    {
        bindings.push(bind(
            "evidences.process.name",
            TransformOp::Basename {
                input: Box::new(proc_op),
            },
        ));
    }
    if let Some(cmd_op) = fl
        .find_path_ci_coalesced("output_fields.proc.cmdline")
        .or_else(|| fl.find_path_ci_coalesced("content.fields.proc.cmdline"))
        .or_else(|| fl.find_path_ci_coalesced("footholds.0.command"))
        .map(|(o, _)| o)
        .or_else(|| fl.find_scalar_leaves_coalesced(&["cmdline", "cmd_line", "commandline"]))
    {
        bindings.push(bind("evidences.process.cmd_line", cmd_op));
    }
    if let Some(pid) = fl.find_leaves_non_sentinel(&["initiatingprocessid", "processid", "pid"]) {
        bindings.push(bind(
            "evidences.process.pid",
            TransformOp::ToInt {
                input: Box::new(path_op(pid)),
            },
        ));
    }
    if let Some(u_op) = fl
        .find_path_ci_coalesced("output_fields.user.name")
        .or_else(|| fl.find_path_ci_coalesced("content.fields.user.name"))
        .or_else(|| fl.find_path_ci_coalesced("created_by.login"))
        .map(|(o, _)| o)
        .or_else(|| {
            fl.find_scalar_leaves_coalesced(&[
                "initiatingprocessaccountname",
                "event_actor",
                "username",
                "accountname",
                "user",
                "userid",
                "user_id",
                "account",
                "usr",
            ])
        })
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(_, f)| f.domain_user_ratio >= 0.5)
                .map(|(_, f)| path_op(f))
        })
    {
        bindings.push(bind("evidences.actor.user.name", u_op));
    }
    if let Some(u_email) = fl
        .find_by_ancestor_role(ROLE_ACTOR, ROLE_DST, &["email", "email_addr", "user_id", "userid"], true)
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["email", "user_email"]))
        .filter(|f| f.email_ratio >= 0.5)
    {
        bindings.push(bind("evidences.actor.user.email_addr", path_op(u_email)));
    }
    if let Some(rs) = fl
        .find_path_ci("risk.score")
        .filter(|f| f.int_ratio >= 0.5 && has_positive_numeric_sample(f))
        .or_else(|| {
            fl.find_leaves_filtered(
                &[
                    "risk_score",
                    "riskscore",
                    "threat_score",
                    "threatscore",
                    "cvss_score",
                    "malware_score",
                    "urgency_score",
                ],
                |f| {
                    !f.is_array
                        && !FieldLookup::is_sentinel_only(f)
                        && f.int_ratio >= 0.5
                        && has_positive_numeric_sample(f)
                },
            )
        })
    {
        bindings.push(bind(
            "risk_score",
            TransformOp::ToInt {
                input: Box::new(path_op(rs)),
            },
        ));
    }
    if let Some(u_dom) = fl.find_by_ancestor_role(ROLE_ACTOR, ROLE_DST, &["domain"], true) {
        bindings.push(bind("evidences.actor.user.domain", path_op(u_dom)));
    }
    if let Some(fw_rule) = fl
        .find_scalar_leaves_non_sentinel(&["rule_name", "firewall_rule", "firewallrule"])
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(idx, f)| {
                    *idx >= 8
                        && *idx <= 20
                        && f.sample_values
                            .iter()
                            .any(|v| v.contains(' ') && v.len() >= 6 && v.len() <= 48)
                })
                .map(|(_, f)| *f)
        })
    {
        bindings.push(bind("firewall_rule.name", path_op(fw_rule)));
        if let Some(fw_uid) = fl.find_scalar_leaves_non_sentinel(&["rule_uid", "firewallruleid"]) {
            bindings.push(bind(
                "firewall_rule.uid",
                TransformOp::ToString {
                    input: Box::new(path_op(fw_uid)),
                },
            ));
        }
        if let Some(layer) = fl.find_scalar_leaves_non_sentinel(&["layer_name", "layername", "policy_layer"]) {
            bindings.push(bind("firewall_rule.category", path_op(layer)));
        }
    }
    bind_positional_firewall_context(
        &pos_cols,
        &pos_ips,
        pos_port_pair,
        "evidences.",
        false,
        fl.find_leaves_non_sentinel(&["deviceid", "instanceid", "aid"])
            .is_some(),
        &mut bindings,
    );
    let status = fl
        .find_scalar_leaves_non_sentinel(&[
            "enforcement_action",
            "enforcementaction",
            "remediation_action",
            "remediationaction",
            "disposition",
            "action",
            "rule_action",
        ])
        .map(|f| {
            let mut rule = action_status_rule(fl.path_op_coalesced(f), true);
            for extra in ["quarantine", "quarantined", "alert", "alerted", "isolated"] {
                if !rule.failure_values.iter().any(|v| v == extra) {
                    rule.failure_values.push(extra.to_string());
                }
            }
            rule
        })
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(_, f)| {
                    f.outcome_ratio >= 0.5
                        || f.sample_values
                            .iter()
                            .any(|v| v.contains("reset") || v.contains("block") || v == "alert")
                })
                .map(|(_, f)| action_status_rule(path_op(f), true))
        });
    if let Some(sha) = pos_cols
        .iter()
        .find(|(_, f)| f.sha256_ratio >= 0.5)
        .map(|(_, f)| *f)
    {
        bindings.push(bind(
            "evidences.file.hashes",
            TransformOp::HashEntryArray {
                input: Box::new(path_op(sha)),
                algo: HashAlgo::Sha256,
            },
        ));
    }

    // Universal Detection Finding (2004) cross-standard enrichment (EDR/XDR, CTI/IOC, CSPM, WAF/WIPS,
    // Firewall Assurance, NMS, Sandbox, CASB, RFC5424 SD, and SEP comma-colon KV).
    if !bindings.iter().any(|b| b.target_path == "finding_info.title") {
        if let Some((ft, _)) = fl
            .find_path_ci_coalesced("matched_source_alerts.0.meta.threat_name")
            .or_else(|| fl.find_path_ci_coalesced("detections.0.name"))
            .or_else(|| fl.find_path_ci_coalesced("input.match.facts.0.name"))
            .or_else(|| fl.find_path_ci_coalesced("matchedrules.0.name"))
            .or_else(|| fl.find_path_ci_coalesced("data.threat.data.family"))
            .or_else(|| fl.find_path_ci_coalesced("condition.name"))
            .or_else(|| fl.find_path_ci_coalesced("indicator.name"))
            .or_else(|| {
                fl.find_leaves_coalesced_op(
                    &[
                        "etdn",
                        "risk_name",
                        "signature",
                        "rule_name",
                        "alert_name",
                        "indicator",
                        "model",
                        "finding_category",
                        "category",
                        "msgid",
                    ],
                    true,
                )
            })
        {
            bindings.push(bind("finding_info.title", ft));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "finding_info.uid") {
        if let Some((fuid, _)) = fl
            .find_path_ci_coalesced("input.match.uuid")
            .or_else(|| {
                fl.find_leaves_coalesced_op(&["jobid", "caseid", "alertid", "msgid", "modelid", "_id"], true)
            })
        {
            bindings.push(bind(
                "finding_info.uid",
                TransformOp::ToString { input: Box::new(fuid) },
            ));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "finding_info.analytic.name") {
        if let Some((an, _)) = fl
            .find_path_ci_coalesced("matched_source_alerts.0.meta.engine")
            .or_else(|| fl.find_path_ci_coalesced("detections.0.engine"))
            .or_else(|| fl.find_path_ci_coalesced("watchlistsmatchedbytype.0.name"))
            .or_else(|| fl.find_leaves_coalesced_op(&["alertprovider", "dlppolicyname", "source", "policy"], true))
        {
            bindings.push(bind("finding_info.analytic.name", an));
            bindings.push(bind(
                "finding_info.analytic.type_id",
                TransformOp::Constant { value: Value::from(1) },
            ));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "finding_info.src_url") {
        if let Some((su, _)) = fl
            .find_leaves_coalesced_op(&["expandalerturl", "externaluri", "alertweburl"], true)
            .filter(|(_, f)| f.url_ratio >= 0.5)
        {
            bindings.push(bind("finding_info.src_url", su));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "finding_info.desc") {
        if let Some((fd, _)) = fl
            .find_leaves_coalesced_op(&["subheadlines", "caption", "description", "msg", "resolution"], true)
        {
            bindings.push(bind("finding_info.desc", fd));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "finding_info.types") {
        if let Some((ft, _)) = fl
            .find_path_ci_coalesced("alerttype.name")
            .or_else(|| fl.find_path_ci_coalesced("categories.0.name"))
            .or_else(|| {
                fl.find_leaves_coalesced_op(
                    &[
                        "threatcategories",
                        "threat_types",
                        "malware_families",
                        "attackvector",
                        "categoryofapp",
                        "modeltype",
                        "data_indicator_type",
                        "indicator_type",
                        "findingclass",
                        "category",
                    ],
                    false,
                )
            })
            .filter(|(_, f)| f.bool_ratio < 0.5)
        {
            bindings.push(bind(
                "finding_info.types",
                TransformOp::WrapArray { input: Box::new(ft) },
            ));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "device.hostname") {
        if let Some((dh, _)) = fl
            .find_path_ci_coalesced("input.host.hostname")
            .or_else(|| fl.find_path_ci_coalesced("impactscope.entities.0.entityvalue.name"))
            .or_else(|| fl.find_path_ci_coalesced("agent.hostname"))
            .or_else(|| fl.find_path_ci_coalesced("host.hostname"))
            .or_else(|| {
                fl.find_leaves_coalesced_op(
                    &["computer_name", "ap_name", "firewall", "device", "devicename", "server"],
                    true,
                )
            })
            .or_else(|| {
                fl.fields
                    .values()
                    .find(|f| {
                        f.leaf_name.starts_with('p')
                            && f.leaf_name.len() == 2
                            && f.leaf_name.as_bytes()[1].is_ascii_digit()
                            && f.domain_ratio >= 0.5
                            && is_hostname_guard_compatible(f)
                    })
                    .map(|f| (path_op(f), f))
            })
            .filter(|(_, f)| is_hostname_guard_compatible(f))
        {
            bindings.push(bind(
                "device.hostname",
                TransformOp::HostnameGuard { input: Box::new(dh) },
            ));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "device.ip") {
        if let Some((dip, dip_f)) = fl
            .find_path_ci_coalesced("agent.primary_ip_address")
            .or_else(|| fl.find_path_ci_coalesced("host.primary_ip_address"))
            .or_else(|| fl.find_path_ci_coalesced("input.host.ips.0"))
            .or_else(|| fl.find_path_ci_coalesced("impactscope.entities.0.entityvalue.ips.0"))
            .or_else(|| fl.find_leaves_coalesced_op(&["ap_ip", "ip_address", "hostip", "ip"], true))
            .or_else(|| {
                fl.fields
                    .values()
                    .find(|f| {
                        f.leaf_name.starts_with('p')
                            && f.leaf_name.len() == 2
                            && f.leaf_name.as_bytes()[1].is_ascii_digit()
                            && f.ip_ratio >= 0.5
                    })
                    .map(|f| (path_op(f), f))
            })
            .filter(|(_, f)| has_valid_ip_sample(f))
        {
            bindings.push(bind("device.ip", ip_op_for_field(dip, dip_f)));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "device.uid") {
        if let Some((du, _)) = fl
            .find_path_ci_coalesced("agent._id")
            .or_else(|| fl.find_path_ci_coalesced("host._id"))
            .or_else(|| fl.find_path_ci_coalesced("impactscope.entities.0.entityvalue.guid"))
            .or_else(|| fl.find_path_ci_coalesced("input.host.serial"))
        {
            bindings.push(bind("device.uid", du));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "device.os.name") {
        if let Some((dos, _)) = fl
            .find_path_ci_coalesced("input.host.os")
            .or_else(|| fl.find_path_ci_coalesced("agent.os"))
            .or_else(|| fl.find_path_ci_coalesced("host.os"))
        {
            bindings.push(bind("device.os.name", dos));
            bindings.push(bind(
                "device.os.type_id",
                TransformOp::Constant { value: Value::from(0) },
            ));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "evidences.src_endpoint.ip") {
        if let Some((sip, sip_f)) = fl
            .find_path_ci_coalesced("iocs.ips.0")
            .or_else(|| fl.find_leaves_coalesced_op(&["hostip", "externalip"], true))
            .filter(|(_, f)| has_valid_ip_sample(f))
        {
            bindings.push(bind("evidences.src_endpoint.ip", ip_op_for_field(sip, sip_f)));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "evidences.dst_endpoint.ip") {
        if let Some((dip, dip_f)) = fl
            .find_path_ci_coalesced("data.indicator_data.address")
            .or_else(|| fl.find_path_ci_coalesced("finding.connections.0.destinationip"))
            .filter(|(_, f)| has_valid_ip_sample(f))
        {
            bindings.push(bind("evidences.dst_endpoint.ip", ip_op_for_field(dip, dip_f)));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "evidences.dst_endpoint.port") {
        if let Some((dp, _)) = fl
            .find_path_ci_coalesced("data.indicator_data.port")
            .or_else(|| fl.find_path_ci_coalesced("finding.connections.0.destinationport"))
            .or_else(|| fl.find_leaves_coalesced_op(&["exposedport"], true))
            .filter(|(_, f)| f.port_ratio >= 0.5 && has_non_zero_port_sample(f))
        {
            bindings.push(bind(
                "evidences.dst_endpoint.port",
                TransformOp::ToInt { input: Box::new(dp) },
            ));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "evidences.dst_endpoint.hostname") {
        if let Some((dh, _)) = fl
            .find_leaves_coalesced_op(&["maliciousdomain"], true)
            .filter(|(_, f)| is_hostname_guard_compatible(f))
        {
            bindings.push(bind("evidences.dst_endpoint.hostname", dh));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "evidences.src_endpoint.mac") {
        if let Some(m) = fl
            .find_scalar_leaves_non_sentinel(&["attacker_mac"])
            .filter(|f| has_valid_mac_sample(f))
        {
            bindings.push(bind("evidences.src_endpoint.mac", path_op(m)));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "evidences.dst_endpoint.mac") {
        if let Some(m) = fl
            .find_scalar_leaves_non_sentinel(&["target_mac"])
            .filter(|f| has_valid_mac_sample(f))
        {
            bindings.push(bind("evidences.dst_endpoint.mac", path_op(m)));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "evidences.actor.user.name") {
        if let Some((au, _)) = fl
            .find_path_ci_coalesced("input.related.users.0.name")
            .or_else(|| {
                fl.find_leaves_coalesced_op(
                    &["sourceuser", "actor_name", "submitter", "username"],
                    true,
                )
            })
            .or_else(|| {
                fl.fields
                    .values()
                    .find(|f| {
                        f.leaf_name.starts_with('p')
                            && f.leaf_name.len() == 2
                            && f.leaf_name.as_bytes()[1].is_ascii_digit()
                            && f.domain_user_ratio >= 0.5
                    })
                    .map(|f| (path_op(f), f))
            })
        {
            bindings.push(bind("evidences.actor.user.name", au));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "evidences.actor.user.email_addr") {
        if let Some((ae, _)) = fl
            .find_leaves_coalesced_op(&["actor_email"], true)
            .filter(|(_, f)| f.email_ratio >= 0.5)
        {
            bindings.push(bind("evidences.actor.user.email_addr", ae));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "evidences.file.path") {
        if let Some((fp, _)) = fl
            .find_path_ci_coalesced("input.match.event.path")
            .or_else(|| fl.find_leaves_coalesced_op(&["full_path", "fullpath", "file_path", "process_path"], true))
            .or_else(|| {
                fl.fields
                    .values()
                    .find(|f| {
                        f.leaf_name.starts_with('p')
                            && f.leaf_name.len() == 2
                            && f.leaf_name.as_bytes()[1].is_ascii_digit()
                            && (f.win_path_ratio >= 0.5 || f.file_path_ratio >= 0.5)
                    })
                    .map(|f| (path_op(f), f))
            })
        {
            bindings.push(bind("evidences.file.path", fp.clone()));
            if !bindings.iter().any(|b| b.target_path == "evidences.file.name") {
                bindings.push(bind(
                    "evidences.file.name",
                    TransformOp::Basename { input: Box::new(fp) },
                ));
            }
        }
    }
    if !bindings.iter().any(|b| b.target_path == "evidences.file.hashes") {
        if let Some((sha, _)) = fl
            .find_path_ci_coalesced("data.context.sha256")
            .or_else(|| fl.find_leaves_coalesced_op(&["sha256", "hash"], true))
            .filter(|(_, f)| f.sha256_ratio >= 0.5)
        {
            bindings.push(bind(
                "evidences.file.hashes",
                TransformOp::HashEntryArray {
                    input: Box::new(sha),
                    algo: HashAlgo::Sha256,
                },
            ));
            if !bindings.iter().any(|b| b.target_path == "evidences.file.name") {
                bindings.push(bind(
                    "evidences.file.name",
                    TransformOp::Constant {
                        value: Value::String("unknown".to_string()),
                    },
                ));
            }
        }
    }
    if !bindings.iter().any(|b| b.target_path == "evidences.process.name") {
        if let Some((pn, _)) = fl.find_leaves_coalesced_op(&["process"], true) {
            bindings.push(bind("evidences.process.name", pn));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "evidences.process.cmd_line") {
        if let Some((pc, _)) = fl.find_leaves_coalesced_op(&["process_cmd_line", "processcmdline"], true) {
            bindings.push(bind("evidences.process.cmd_line", pc));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "evidences.process.pid") {
        if let Some((pid, _)) = fl
            .find_leaves_coalesced_op(&["pid"], true)
            .filter(|(_, f)| f.int_ratio >= 0.5)
        {
            bindings.push(bind(
                "evidences.process.pid",
                TransformOp::ToInt { input: Box::new(pid) },
            ));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "evidences.http_request.url.url_string") {
        if let Some((u, _)) = fl
            .find_leaves_coalesced_op(&["page_url", "targetedurl", "finalurl", "target"], true)
            .filter(|(_, f)| f.url_ratio >= 0.5)
        {
            bindings.push(bind("evidences.http_request.url.url_string", u));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "evidences.http_request.user_agent") {
        if let Some((ua, _)) = fl.find_leaves_coalesced_op(&["user_agent"], true) {
            bindings.push(bind("evidences.http_request.user_agent", ua));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "resources") {
        if let Some((rn, _)) = fl
            .find_path_ci_coalesced("resource.displayname")
            .or_else(|| fl.find_path_ci_coalesced("resource.name"))
            .or_else(|| fl.find_path_ci_coalesced("finding.resourcename"))
            .or_else(|| {
                fl.find_leaves_coalesced_op(
                    &[
                        "resourcename",
                        "resource_name",
                        "target_resource",
                        "zone_name",
                        "saasapplication",
                        "saas_service",
                        "application",
                        "brand",
                        "site",
                    ],
                    true,
                )
            })
        {
            let mut rf = BTreeMap::new();
            rf.insert("name".to_string(), rn);
            if let Some((ru, _)) = fl
                .find_path_ci_coalesced("resource.name")
                .or_else(|| fl.find_path_ci_coalesced("finding.resourcename"))
                .or_else(|| fl.find_leaves_coalesced_op(&["zone_id", "service_instance", "registrar", "jobname"], true))
            {
                rf.insert("uid".to_string(), ru);
            }
            if let Some((rt, _)) = fl
                .find_path_ci_coalesced("resource.type")
                .or_else(|| fl.find_leaves_coalesced_op(&["resource_type", "resourcetype"], true))
            {
                rf.insert("type".to_string(), rt);
            }
            if let Some((rl, _)) = fl.find_path_ci_coalesced("resource.location") {
                rf.insert("region".to_string(), rl);
            }
            bindings.push(bind("resources", TransformOp::ObjectArray { fields: rf }));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "risk_score") {
        let valid_pos_score = |(_, f): &(TransformOp, &FieldShapeProfile)| {
            (f.int_ratio >= 0.5 || f.float_ratio >= 0.5) && has_positive_numeric_sample(f)
        };
        if let Some((rs, _)) = fl
            .find_path_ci_coalesced("finding.attackexposure.score")
            .filter(valid_pos_score)
            .or_else(|| {
                fl.find_path_ci_coalesced("security_advisory.cvss.score")
                    .filter(valid_pos_score)
            })
            .or_else(|| {
                const SCORE_LEAVES: &[&str] = &[
                    "risk_score",
                    "riskscore",
                    "threat_score",
                    "threatscore",
                    "cvss_score",
                    "malware_score",
                    "urgency_score",
                    "js_integrity_score",
                ];
                SCORE_LEAVES
                    .iter()
                    .find_map(|&leaf| {
                        fl.find_leaves_coalesced_op(&[leaf], true)
                            .filter(valid_pos_score)
                    })
            })
        {
            bindings.push(bind("risk_score", TransformOp::ToInt { input: Box::new(rs) }));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "confidence") {
        if let Some((cf, _)) = fl.find_leaves_coalesced_op(&["malicious_confidence", "confidence"], true) {
            bindings.push(bind("confidence", TransformOp::ToString { input: Box::new(cf) }));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "status_detail") {
        if let Some((sd, _)) = fl.find_leaves_coalesced_op(
            &[
                "verdict",
                "investigationstatus",
                "mitigationstatus",
                "casestatus",
                "outcome",
                "resolution",
                "subtype",
            ],
            true,
        ) {
            bindings.push(bind("status_detail", sd));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "policy.name") {
        if let Some((pn, _)) = fl.find_leaves_coalesced_op(&["dlppolicyname", "rule_name", "policy"], true) {
            bindings.push(bind("policy.name", pn));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "start_time") {
        if let Some((st, _)) = fl
            .find_path_ci_coalesced("activity.first")
            .or_else(|| fl.find_leaves_coalesced_op(&["first_seen_at", "submittedat", "published_date"], true))
            .filter(|(_, f)| is_ts_shape(f))
        {
            bindings.push(bind(
                "start_time",
                TransformOp::ParseTimestamp { format_hint: None, input: Box::new(st) },
            ));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "end_time") {
        if let Some((et, _)) = fl
            .find_path_ci_coalesced("activity.last")
            .or_else(|| fl.find_leaves_coalesced_op(&["last_seen_at", "completedat", "datemodified"], true))
            .filter(|(_, f)| is_ts_shape(f))
        {
            bindings.push(bind(
                "end_time",
                TransformOp::ParseTimestamp { format_hint: None, input: Box::new(et) },
            ));
        }
    }

    let eff_severity = severity_source
        .or_else(|| {
            fl.find_path_ci("severity.label")
                .or_else(|| fl.find_path_ci("findingproviderfields.severity.label"))
                .or_else(|| fl.find_scalar_leaves_non_sentinel(&["severityname"]))
                .map(path_op)
        })
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(_, f)| {
                    f.sample_values.iter().any(|v| {
                        matches!(
                            v.to_ascii_lowercase().as_str(),
                            "low" | "medium" | "high" | "critical"
                        )
                    })
                })
                .map(|(_, f)| path_op(f))
        });

    BranchSpec {
        name,
        match_values,
        match_conditions: Vec::new(),
        class_uid: 2004,
        class_name,
        category_uid,
        category_name,
        activity: ActivityRule::Constant {
            activity_id: 1,
            activity_name: "Create".to_string(),
        },
        time,
        status,
        severity_source: eff_severity,
        bindings,
        explicit_profiles: Vec::new(),
    }
}

/// Returns true when a field's profiled values are compatible with VRL `HostnameGuard`
/// (i.e. not mostly IPs, not multi-domain public eTLD+1 external FQDNs, and at least one
/// non-empty sample value is valid hostname characters — excluding X.509 DNs like `CN=...,O=...`,
/// spaces, slashes, or freeform labels that `HostnameGuard` would silently null out).
fn is_hostname_guard_compatible(f: &FieldShapeProfile) -> bool {
    if f.is_array || FieldLookup::is_sentinel_only(f) || f.ip_ratio >= 0.5 || f.public_etld1_count >= 2 {
        return false;
    }
    if f.sample_values.is_empty() {
        return true;
    }
    f.sample_values.iter().any(|raw| {
        let t = raw.trim();
        !t.is_empty()
            && t.len() <= 253
            && t.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            && t.bytes().any(|b| b.is_ascii_alphabetic())
    })
}

/// True when `f` has at least one parseable IP/ip:port sample (or no recorded samples in unit tests),
/// preventing `SEM006_SILENT_NULL` on redacted/masked placeholder IPs like `"00.00.00.00"`.
fn has_valid_ip_sample(f: &FieldShapeProfile) -> bool {
    f.sample_values.is_empty()
        || f.ip_ratio > 0.0
        || f.ip_port_ratio > 0.0
        || f.sample_values.iter().any(|raw| {
            let t = raw.trim().trim_matches(|c| c == '[' || c == ']');
            t.parse::<std::net::IpAddr>().is_ok()
                || t.rsplit_once(':')
                    .is_some_and(|(h, p)| h.parse::<std::net::IpAddr>().is_ok() && p.parse::<u16>().is_ok())
        })
}

/// True when `f` has at least one non-zero port value (avoiding `SEM006_SILENT_NULL` when
/// OCSF port sanitization drops port `0`).
fn has_non_zero_port_sample(f: &FieldShapeProfile) -> bool {
    f.sample_values.is_empty()
        || f.sample_values.iter().any(|raw| {
            let t = raw.trim();
            !t.is_empty() && t != "0" && t != "0.0" && t != "-"
        })
}

/// True when `f` has at least one strictly positive (`>= 1`) numeric value so deterministic
/// synthesis never binds all-zero score fields onto `risk_score` (and avoids `SEM006_SILENT_NULL`
/// when the compiler's positive-only `risk_score` guard omits `<= 0`).
fn has_positive_numeric_sample(f: &FieldShapeProfile) -> bool {
    f.sample_values.is_empty()
        || f.sample_values.iter().any(|raw| {
            raw.trim()
                .parse::<f64>()
                .ok()
                .is_some_and(|v| v.is_finite() && (v as i64) > 0)
        })
}

/// True when `f` has at least one MAC-shaped value (colon/hyphen 6-octet, Cisco dotted, 12-hex,
/// or 14-byte Netfilter header), avoiding `SEM006_SILENT_NULL` on placeholder strings like `"orig_l2_addr_0"`.
fn has_valid_mac_sample(f: &FieldShapeProfile) -> bool {
    f.sample_values.is_empty()
        || f.sample_values.iter().any(|raw| {
            let t = raw.trim();
            (t.len() == 17 && (t.matches(':').count() == 5 || t.matches('-').count() == 5))
                || (t.len() == 14 && t.matches('.').count() == 2)
                || (t.len() == 12 && t.bytes().all(|b| b.is_ascii_hexdigit()))
                || t.len() >= 35
        })
}

#[allow(clippy::too_many_arguments)]
fn synth_network_4001(
    fl: &FieldLookup<'_>,
    name: String,
    match_values: Vec<String>,
    class_name: String,
    category_uid: u32,
    category_name: String,
    time: Option<TransformOp>,
    severity_source: Option<TransformOp>,
) -> BranchSpec {
    let mut bindings = Vec::new();
    let pos_cols = fl.positional_columns();
    let pos_ips: Vec<&FieldShapeProfile> = pos_cols
        .iter()
        .filter(|(_, f)| f.ip_ratio >= 0.5 || f.ip_port_ratio >= 0.5)
        .map(|(_, f)| *f)
        .collect();
    let pos_port_pair = find_positional_port_pair(&pos_cols, pos_ips.first().copied());

    // Only map reporting host (`computer`, `devname`, `ComputerName`, `fw:Device.@host`, or Syslog `hostname`)
    // to `device.hostname` if values are valid hostnames (never X.509 DNs or external FQDNs).
    let is_syslog_fields = fl.has_leaf("appname") || fl.has_leaf("facility");
    if let Some(dev) = fl
        .find_by_parent_and_leaf(&["device"], &["hostname", "host"])
        .filter(|f| is_hostname_guard_compatible(f))
        .or_else(|| {
            fl.find_leaves_filtered(
                &[
                    "device_hostname",
                    "device_host",
                    "computer",
                    "computername",
                    "devname",
                    "dvchost",
                    "dvchostname",
                    "devicename",
                    "device_name",
                    "sensor",
                    "_system_name",
                    "system_name",
                    "hostname",
                    "host",
                ],
                |f| {
                    is_hostname_guard_compatible(f)
                        && (f.leaf_name != "hostname"
                            || is_syslog_fields
                            || fl.has_leaf("deviceip")
                            || fl.has_leaf("deviceuuid"))
                        && (f.leaf_name != "host" || !fl.has_leaf("http_method"))
                },
            )
        })
        .or_else(|| {
            fl.find_by_parent_and_leaf(&["device"], &["name"])
                .filter(|f| is_hostname_guard_compatible(f))
        })
    {
        bindings.push(bind(
            "device.hostname",
            TransformOp::HostnameGuard {
                input: Box::new(path_op(dev)),
            },
        ));
    }
    if let Some(dev_ip) = fl
        .find_scalar_leaves_non_sentinel(&["deviceip", "device_ip", "origin", "device"])
        .filter(|f| f.ip_ratio >= 0.5)
    {
        bindings.push(bind(
            "device.ip",
            TransformOp::IpGuard {
                input: Box::new(path_op(dev_ip)),
            },
        ));
    }
    if let Some(dev_name) = fl.find_scalar_leaves_non_sentinel(&[
        "originsicname",
        "origin_sic_name",
        "device_display_name",
    ]) {
        bindings.push(bind("device.name", path_op(dev_name)));
    }
    if let Some(dev_uid) = fl
        .find_scalar_leaves_non_sentinel(&[
            "devid",
            "deviceid",
            "deviceuuid",
            "deviceserialnumber",
            "systemid",
            "aid",
        ])
        .or_else(|| fl.find_by_parent_and_leaf(&["device"], &["serial", "id"]))
    {
        bindings.push(bind("device.uid", path_op(dev_uid)));
    }

    // Cloud network interface & account (e.g. AWS VPC Flow JSON or positional `eni-*` + 12-digit account ID,
    // or Azure Resource Manager `resourceId` starting with `/SUBSCRIPTIONS/`)
    if let Some(rid) = fl.find_scalar_leaves_non_sentinel(&["resourceid"]).filter(|f| {
        f.sample_values
            .iter()
            .any(|v| v.to_ascii_uppercase().starts_with("/SUBSCRIPTIONS/"))
    }) {
        bindings.push(bind("cloud.account.uid", path_op(rid)));
        bindings.push(bind(
            "cloud.provider",
            TransformOp::Constant {
                value: Value::String("Azure".to_string()),
            },
        ));
    }
    if let Some(vpc) = fl.find_scalar_leaves_non_sentinel(&["vpcid", "vpc_id"]) {
        bindings.push(bind("src_endpoint.vpc_uid", path_op(vpc)));
    }
    if let Some(sub) = fl.find_scalar_leaves_non_sentinel(&["subnetid", "subnet_id"]) {
        bindings.push(bind("src_endpoint.subnet_uid", path_op(sub)));
    }
    if let Some(inst) = fl.find_scalar_leaves_non_sentinel(&["instanceid", "instance_id"]) {
        bindings.push(bind("src_endpoint.instance_uid", path_op(inst)));
    }
    if let Some(reg) = fl.find_scalar_leaves_non_sentinel(&["region", "awsregion"]) {
        let is_aws_cloud = fl.has_leaf("vpcid")
            || fl.has_leaf("subnetid")
            || fl.has_leaf("instanceid")
            || fl.has_leaf("awsregion");
        let is_cloud_scoped = is_aws_cloud
            || reg
                .path_segments
                .first()
                .is_some_and(|s| s.eq_ignore_ascii_case("cloud"));
        if is_cloud_scoped {
            bindings.push(bind("cloud.region", path_op(reg)));
            bindings.push(bind(
                "cloud.provider",
                TransformOp::Constant {
                    value: Value::String(if is_aws_cloud { "AWS" } else { "Unknown" }.to_string()),
                },
            ));
        } else {
            bindings.push(bind("src_endpoint.location.region", path_op(reg)));
        }
    }
    if let Some(eni) = pos_cols
        .iter()
        .find(|(_, f)| f.sample_values.iter().any(|v| v.starts_with("eni-")))
        .map(|(_, f)| *f)
    {
        bindings.push(bind("src_endpoint.interface_uid", path_op(eni)));
        if let Some(acct) = pos_cols
            .iter()
            .find(|(_, f)| {
                f.int_ratio >= 0.5
                    && f.sample_values
                        .iter()
                        .all(|v| v.len() == 12 && v.bytes().all(|b| b.is_ascii_digit()))
            })
            .map(|(_, f)| *f)
        {
            bindings.push(bind("cloud.account.uid", path_op(acct)));
            bindings.push(bind(
                "cloud.provider",
                TransformOp::Constant {
                    value: Value::String("AWS".to_string()),
                },
            ));
        }
    }

    let mut has_src_ep_id = false;
    let mut src_ip_port_op: Option<TransformOp> = None;
    // On host EDR outbound connection logs (Defender `LocalIP`->`RemoteIP`, CrowdStrike
    // `LocalAddressIP4`->`RemoteAddressIP4`), the endpoint is the initiator (`local` -> `src`,
    // `remote` -> `dst`). On server/firewall/VPN network telemetry without host-EDR context,
    // `remote_ip`/`remote_port` is the remote client (`src_endpoint`) and `local_ip`/`local_port`
    // is the local service (`dst_endpoint`), aligned with `contract_binder.rs` and `prose_inducer.rs`.
    let is_host_edr_outbound = fl.has_leaf("initiatingprocessid")
        || fl.has_leaf("initiatingprocessfilename")
        || fl.has_leaf("imagefilename")
        || fl.has_leaf("processid")
        || fl.has_leaf("localaddressip4")
        || fl.has_leaf("remoteaddressip4")
        || fl.has_leaf("deviceid");

    let src_ip_aliases: &[&str] = if is_host_edr_outbound {
        &[
            "sourceip",
            "source_address",
            "srcipaddr",
            "src_ip",
            "srcip",
            "srcaddr",
            "src_addr",
            "id.orig_h",
            "id_orig_h",
            "orig_h",
            "initiatorip",
            "src",
            "src_host",
            "client_ip",
            "clientip",
            "csip",
            "sourceipv4address",
            "clientpublicip",
            "clientprivateip",
            "localip",
            "locip",
            "localaddressip4",
            "localaddressip6",
            "ip_address",
            "who_ip",
            "tx",
        ]
    } else {
        &[
            "sourceip",
            "source_address",
            "srcipaddr",
            "src_ip",
            "srcip",
            "srcaddr",
            "src_addr",
            "id.orig_h",
            "id_orig_h",
            "orig_h",
            "initiatorip",
            "src",
            "src_host",
            "client_ip",
            "clientip",
            "csip",
            "sourceipv4address",
            "clientpublicip",
            "clientprivateip",
            "remoteip",
            "remip",
            "remoteaddressip4",
            "remoteaddressip6",
            "ip_address",
            "who_ip",
            "tx",
        ]
    };
    let src_port_aliases: &[&str] = if is_host_edr_outbound {
        &[
            "sourceport",
            "source_port",
            "srcportnumber",
            "src_port",
            "srcport",
            "s_port",
            "id.orig_p",
            "id_orig_p",
            "orig_p",
            "initiatorport",
            "spt",
            "localport",
            "locport",
            "csport",
            "clientport",
            "sourcetransportport",
        ]
    } else {
        &[
            "sourceport",
            "source_port",
            "srcportnumber",
            "src_port",
            "srcport",
            "s_port",
            "id.orig_p",
            "id_orig_p",
            "orig_p",
            "initiatorport",
            "spt",
            "remoteport",
            "remport",
            "csport",
            "clientport",
            "sourcetransportport",
        ]
    };
    let dst_ip_aliases: &[&str] = if is_host_edr_outbound {
        &[
            "destinationip",
            "destination_address",
            "dstipaddr",
            "dst_ip",
            "dest_ip",
            "dstip",
            "dstaddr",
            "dst_addr",
            "id.resp_h",
            "id_resp_h",
            "resp_h",
            "responderip",
            "dst",
            "dst_host",
            "server_ip",
            "remoteip",
            "remip",
            "cdip",
            "destinationipv4address",
            "remoteaddressip4",
            "remoteaddressip6",
            "switch_ip",
            "switchip",
            "rx",
        ]
    } else {
        &[
            "destinationip",
            "destination_address",
            "dstipaddr",
            "dst_ip",
            "dest_ip",
            "dstip",
            "dstaddr",
            "dst_addr",
            "id.resp_h",
            "id_resp_h",
            "resp_h",
            "responderip",
            "dst",
            "dst_host",
            "server_ip",
            "localip",
            "locip",
            "cdip",
            "destinationipv4address",
            "localaddressip4",
            "localaddressip6",
            "switch_ip",
            "switchip",
            "rx",
        ]
    };
    let dst_port_aliases: &[&str] = if is_host_edr_outbound {
        &[
            "destinationport",
            "destination_port",
            "dstportnumber",
            "dst_port",
            "dest_port",
            "dstport",
            "d_port",
            "id.resp_p",
            "id_resp_p",
            "resp_p",
            "responderport",
            "dpt",
            "remoteport",
            "remport",
            "cdport",
            "serverport",
            "destinationtransportport",
            "targetport",
        ]
    } else {
        &[
            "destinationport",
            "destination_port",
            "dstportnumber",
            "dst_port",
            "dest_port",
            "dstport",
            "d_port",
            "id.resp_p",
            "id_resp_p",
            "resp_p",
            "responderport",
            "dpt",
            "localport",
            "locport",
            "cdport",
            "serverport",
            "destinationtransportport",
            "targetport",
        ]
    };

    if let Some((sip_op, sip)) = fl
        .find_leaves_coalesced_op(src_ip_aliases, true)
        .filter(|(_, f)| has_valid_ip_sample(f))
        .or_else(|| {
            fl.find_leaves_coalesced_op(&["source", "ip"], true)
                .filter(|(_, f)| f.ip_ratio >= 0.5 || f.ip_port_ratio >= 0.5)
        })
        .or_else(|| fl.find_by_parent_and_leaf(&["source", "src"], &["ip"]).map(|f| (path_op(f), f)))
        .or_else(|| fl.find_path_ci("src.ip.address").map(|f| (path_op(f), f)))
        .or_else(|| pos_ips.first().copied().map(|f| (path_op(f), f)))
    {
        if sip.ip_port_ratio >= 0.5 {
            src_ip_port_op = Some(sip_op.clone());
        }
        bindings.push(bind("src_endpoint.ip", ip_op_for_field(sip_op, sip)));
        has_src_ep_id = true;
    }
    if let Some(sh) = fl
        .find_scalar_leaves_non_sentinel(&["sourcehostname", "src_host", "srchost"])
        .filter(|f| f.ip_ratio < 0.5)
        .or_else(|| {
            if fl.has_leaf("hostname") {
                fl.find_scalar_leaves_non_sentinel(&["host"])
                    .filter(|f| is_hostname_guard_compatible(f))
            } else {
                None
            }
        })
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(_, f)| {
                    f.domain_ratio >= 0.5
                        && f.ip_ratio < 0.5
                        && f.url_ratio < 0.5
                        && f.email_ratio < 0.5
                        && is_hostname_guard_compatible(f)
                })
                .map(|(_, f)| *f)
        })
    {
        bindings.push(bind(
            "src_endpoint.hostname",
            TransformOp::HostnameGuard {
                input: Box::new(path_op(sh)),
            },
        ));
        has_src_ep_id = true;
    }
    if let Some(s_if) = fl
        .find_scalar_leaves_non_sentinel(&["ingressinterface", "in_iface", "in_interface", "srcintf", "src_intf", "ifname"])
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["in"]).filter(|f| f.int_ratio < 0.5))
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(_, f)| !f.sample_values.is_empty() && f.sample_values.iter().all(|v| is_network_iface_token(v)))
                .map(|(_, f)| *f)
        })
    {
        bindings.push(bind("src_endpoint.interface_name", path_op(s_if)));
        has_src_ep_id = true;
    }
    if let Some(smac) = fl
        .find_scalar_leaves_non_sentinel(&["orig_l2_addr", "src_mac", "client_mac", "mac"])
        .filter(|f| has_valid_mac_sample(f))
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(_, f)| {
                    !f.sample_values.is_empty()
                        && f.sample_values.iter().all(|v| {
                            let t = v.trim();
                            (t.len() == 17 && (t.matches(':').count() == 5 || t.matches('-').count() == 5))
                                || (t.len() == 12 && t.bytes().all(|b| b.is_ascii_hexdigit()))
                        })
                })
                .map(|(_, f)| *f)
        })
    {
        bindings.push(bind("src_endpoint.mac", path_op(smac)));
        has_src_ep_id = true;
    }
    if has_src_ep_id {
        if let Some(vlan) = fl.find_scalar_leaves_non_sentinel(&["vlan", "vlan_id", "vlanid", "host_vlan", "id_vlan"]) {
            bindings.push(bind(
                "src_endpoint.vlan_uid",
                TransformOp::ToString {
                    input: Box::new(path_op(vlan)),
                },
            ));
        }
        if let Some((sp_op, _)) = fl
            .find_leaves_coalesced_op(src_port_aliases, true)
            .or_else(|| fl.find_by_parent_and_leaf(&["source", "src"], &["port"]).map(|f| (path_op(f), f)))
            .or_else(|| fl.find_path_ci("src.port.number").map(|f| (path_op(f), f)))
            .or_else(|| pos_port_pair.map(|(s, _)| (path_op(s), s)))
            .filter(|(_, f)| has_non_zero_port_sample(f))
        {
            bindings.push(bind(
                "src_endpoint.port",
                TransformOp::ToInt {
                    input: Box::new(sp_op),
                },
            ));
        } else if let Some(sip_port_src) = src_ip_port_op {
            bindings.push(bind(
                "src_endpoint.port",
                TransformOp::SplitHostPort {
                    input: Box::new(sip_port_src),
                    part: HostPortPart::Port,
                },
            ));
        }
        if let Some(s_z) = fl.find_scalar_leaves_non_sentinel(&[
            "ingresszone",
            "inzone",
            "srczone",
            "src_zone",
            "source_zone",
            "from_zone",
        ]) {
            bindings.push(bind("src_endpoint.zone", path_op(s_z)));
        }
        if let Some(scc) = fl.find_scalar_leaves_non_sentinel(&["initiatorcountrycode", "initiatorcountry", "country_code"]) {
            bindings.push(bind("src_endpoint.location.country", path_op(scc)));
        }
    }

    let mut has_dst_ep_id = false;
    let mut dst_ip_port_op: Option<TransformOp> = None;
    if let Some((dip_op, dip)) = fl
        .find_leaves_coalesced_op(dst_ip_aliases, true)
        .filter(|(_, f)| has_valid_ip_sample(f))
        .or_else(|| {
            fl.find_leaves_coalesced_op(&["target"], true)
                .filter(|(_, f)| f.ip_ratio >= 0.5 || f.ip_port_ratio >= 0.5)
        })
        .or_else(|| fl.find_by_parent_and_leaf(&["destination", "dst"], &["ip"]).map(|f| (path_op(f), f)))
        .or_else(|| fl.find_path_ci("dst.ip.address").map(|f| (path_op(f), f)))
        .or_else(|| pos_ips.get(1).copied().map(|f| (path_op(f), f)))
    {
        if dip.ip_port_ratio >= 0.5 {
            dst_ip_port_op = Some(dip_op.clone());
        }
        bindings.push(bind("dst_endpoint.ip", ip_op_for_field(dip_op, dip)));
        has_dst_ep_id = true;
    }
    if let Some(dh) = fl
        .find_scalar_leaves_non_sentinel(&[
            "destinationhostname",
            "dst_host",
            "dest_host",
            "dsthost",
            "server_name",
            "sni",
        ])
        .filter(|f| f.ip_ratio < 0.5)
    {
        bindings.push(bind(
            "dst_endpoint.hostname",
            TransformOp::HostnameGuard {
                input: Box::new(path_op(dh)),
            },
        ));
        has_dst_ep_id = true;
    }
    if let Some(d_if) = fl
        .find_scalar_leaves_non_sentinel(&[
            "egressinterface",
            "out_interface",
            "dstintf",
            "dst_intf",
            "switch_port",
            "switchport",
        ])
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["out"]).filter(|f| f.int_ratio < 0.5))
    {
        bindings.push(bind("dst_endpoint.interface_name", path_op(d_if)));
        has_dst_ep_id = true;
    }
    if let Some(dmac) = fl
        .find_scalar_leaves_non_sentinel(&["resp_l2_addr", "dst_mac"])
        .or_else(|| {
            // Only extract `dst_endpoint.mac` from bare `mac` when it holds 14-byte Netfilter
            // Ethernet headers (`dst(6):src(6):ethertype(2)`, len >= 35), never duplicating a
            // 6-byte client MAC into `dst_endpoint.mac`.
            fl.find_scalar_leaves_non_sentinel(&["mac"])
                .filter(|f| f.sample_values.iter().any(|v| v.len() >= 35))
        })
        .filter(|f| has_valid_mac_sample(f))
    {
        bindings.push(bind("dst_endpoint.mac", path_op(dmac)));
        has_dst_ep_id = true;
    }
    if has_dst_ep_id {
        if let Some((dp_op, _)) = fl
            .find_leaves_coalesced_op(dst_port_aliases, true)
            .or_else(|| fl.find_by_parent_and_leaf(&["destination", "dst"], &["port"]).map(|f| (path_op(f), f)))
            .or_else(|| fl.find_path_ci("dst.port.number").map(|f| (path_op(f), f)))
            .or_else(|| {
                fl.find_scalar_leaves_non_sentinel(&["service"])
                    .filter(|f| f.int_ratio >= 0.8)
                    .map(|f| (path_op(f), f))
            })
            .or_else(|| pos_port_pair.map(|(_, d)| (path_op(d), d)))
            .filter(|(_, f)| has_non_zero_port_sample(f))
        {
            bindings.push(bind(
                "dst_endpoint.port",
                TransformOp::ToInt {
                    input: Box::new(dp_op),
                },
            ));
        } else if let Some(dip_port_src) = dst_ip_port_op {
            bindings.push(bind(
                "dst_endpoint.port",
                TransformOp::SplitHostPort {
                    input: Box::new(dip_port_src),
                    part: HostPortPart::Port,
                },
            ));
        }
        if let Some(d_z) = fl.find_scalar_leaves_non_sentinel(&[
            "egresszone",
            "outzone",
            "dstzone",
            "dst_zone",
            "dest_zone",
            "destination_zone",
            "to_zone",
        ]) {
            bindings.push(bind("dst_endpoint.zone", path_op(d_z)));
        }
        if let Some(svc) = fl
            .find_scalar_leaves_non_sentinel(&["service_id", "serviceid", "svc_name"])
            .filter(|f| f.int_ratio < 0.5)
        {
            bindings.push(bind("dst_endpoint.svc_name", path_op(svc)));
        }
        if let Some(dcc) = fl.find_scalar_leaves_non_sentinel(&["resp_cc"]) {
            bindings.push(bind("dst_endpoint.location.country", path_op(dcc)));
        }
    }

    let pos_proto_num = pos_port_pair
        .and_then(|(_, d)| {
            let d_idx = d.leaf_name.strip_prefix("col_")?.parse::<usize>().ok()?;
            pos_cols.iter().find_map(|(i, f)| {
                if *i == d_idx + 1
                    && f.int_ratio >= 0.5
                    && f.sample_values
                        .iter()
                        .all(|v| matches!(v.as_str(), "1" | "6" | "17" | "47" | "50" | "58"))
                {
                    Some(*f)
                } else {
                    None
                }
            })
        })
        .or_else(|| {
            // Standalone positional IP protocol number column (e.g. Cisco Cloud Firewall col_5 = "6")
            pos_cols.iter().find_map(|(i, f)| {
                if (3..=10).contains(i)
                    && f.int_ratio >= 0.8
                    && pos_port_pair.is_none_or(|(s, d)| s.path != f.path && d.path != f.path)
                    && f.sample_values
                        .iter()
                        .all(|v| matches!(v.as_str(), "1" | "6" | "17" | "47" | "50" | "58"))
                {
                    Some(*f)
                } else {
                    None
                }
            })
        });
    if let Some(proto) = fl
        .find_scalar_leaves_non_sentinel(&["protocol", "proto", "protocol_id", "protocolid", "transport"])
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(_, f)| f.proto_ratio >= 0.5)
                .map(|(_, f)| *f)
        })
        .or(pos_proto_num)
    {
        if proto.int_ratio >= 0.5 && proto.proto_ratio < 0.5 {
            let mut proto_map = BTreeMap::new();
            proto_map.insert("1".to_string(), Value::from("icmp"));
            proto_map.insert("6".to_string(), Value::from("tcp"));
            proto_map.insert("17".to_string(), Value::from("udp"));
            proto_map.insert("47".to_string(), Value::from("gre"));
            proto_map.insert("50".to_string(), Value::from("esp"));
            proto_map.insert("58".to_string(), Value::from("icmpv6"));
            bindings.push(bind(
                "connection_info.protocol_name",
                TransformOp::EnumMap {
                    input: Box::new(path_op(proto)),
                    table: proto_map,
                    default: Value::from("unknown"),
                },
            ));
            bindings.push(bind(
                "connection_info.protocol_num",
                TransformOp::ToInt {
                    input: Box::new(path_op(proto)),
                },
            ));
        } else {
            bindings.push(bind(
                "connection_info.protocol_name",
                TransformOp::Lowercase {
                    input: Box::new(path_op(proto)),
                },
            ));
        }
    }
    if let Some(conn_uid) = fl.find_scalar_leaves_non_sentinel(&[
        "community_id",
        "connectionid",
        "connection_id",
        "flow_id",
        "uid",
    ]) {
        bindings.push(bind(
            "connection_info.uid",
            TransformOp::ToString {
                input: Box::new(path_op(conn_uid)),
            },
        ));
    }
    if let Some(init) = fl.find_scalar_leaves_non_sentinel(&["initiated"]) {
        let mut tbl = BTreeMap::new();
        tbl.insert("true".to_string(), Value::from(2));
        tbl.insert("false".to_string(), Value::from(1));
        bindings.push(bind(
            "connection_info.direction_id",
            TransformOp::EnumMap {
                input: Box::new(path_op(init)),
                table: tbl,
                default: Value::from(0),
            },
        ));
        let mut dir_names = BTreeMap::new();
        dir_names.insert("true".to_string(), Value::from("Outbound"));
        dir_names.insert("false".to_string(), Value::from("Inbound"));
        bindings.push(bind(
            "connection_info.direction",
            TransformOp::EnumMap {
                input: Box::new(path_op(init)),
                table: dir_names,
                default: Value::from("Unknown"),
            },
        ));
    } else if let Some(dir_f) = fl
        .find_scalar_leaves_non_sentinel(&["flowdirection", "direction", "ifdir", "traffic_direction"])
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(_, f)| {
                    f.sample_values
                        .iter()
                        .any(|v| matches!(v.as_str(), "C2S" | "S2C" | "inbound" | "outbound" | "ingress" | "egress"))
                })
                .map(|(_, f)| *f)
        })
    {
        let mut tbl = BTreeMap::new();
        tbl.insert("egress".to_string(), Value::from(2));
        tbl.insert("outbound".to_string(), Value::from(2));
        tbl.insert("to_server".to_string(), Value::from(2));
        tbl.insert("c2s".to_string(), Value::from(2));
        tbl.insert("ingress".to_string(), Value::from(1));
        tbl.insert("inbound".to_string(), Value::from(1));
        tbl.insert("to_client".to_string(), Value::from(1));
        tbl.insert("s2c".to_string(), Value::from(1));
        bindings.push(bind(
            "connection_info.direction_id",
            TransformOp::EnumMap {
                input: Box::new(path_op(dir_f)),
                table: tbl,
                default: Value::from(0),
            },
        ));
    }
    if let Some(is_v6) = fl.find_leaves_non_sentinel(&["destinationisipv6", "sourceisipv6"]) {
        let mut ver_ids = BTreeMap::new();
        ver_ids.insert("true".to_string(), Value::from(6));
        ver_ids.insert("false".to_string(), Value::from(4));
        bindings.push(bind(
            "connection_info.protocol_ver_id",
            TransformOp::EnumMap {
                input: Box::new(path_op(is_v6)),
                table: ver_ids,
                default: Value::from(0),
            },
        ));
        let mut ver_names = BTreeMap::new();
        ver_names.insert("true".to_string(), Value::from("IPv6"));
        ver_names.insert("false".to_string(), Value::from("IPv4"));
        bindings.push(bind(
            "connection_info.protocol_ver",
            TransformOp::EnumMap {
                input: Box::new(path_op(is_v6)),
                table: ver_names,
                default: Value::from("Unknown"),
            },
        ));
    }
    if let Some(msg) = fl.find_scalar_leaves_non_sentinel(&[
        "message",
        "intrusionrulemessage",
        "logdesc",
        "msg",
        "notes",
        "signature",
        "task_name",
        "rulename",
        "reply_msg",
        "name",
    ]) {
        bindings.push(bind("message", path_op(msg)));
    }
    if let Some(sd) = fl.find_scalar_leaves_non_sentinel(&[
        "inlineresult",
        "conn_state",
        "validation_status",
        "message_info",
        "reason",
        "status_detail",
        "status_msg",
        "opcode",
        "op_code",
    ]) {
        bindings.push(bind("status_detail", path_op(sd)));
    }
    if let Some(ec) = fl.find_scalar_leaves_non_sentinel(&["error_code", "errorcode"]) {
        bindings.push(bind(
            "status_code",
            TransformOp::ToString {
                input: Box::new(path_op(ec)),
            },
        ));
    }
    if let Some(nc) = fl
        .find_scalar_leaves_non_sentinel(&["num_conns", "connection_count", "eventcount", "event_count"])
        .filter(|f| f.int_ratio >= 0.5)
    {
        bindings.push(bind(
            "count",
            TransformOp::ToInt {
                input: Box::new(path_op(nc)),
            },
        ));
    }
    if let Some(url_f) = fl
        .find_scalar_leaves_non_sentinel(&["url", "resource", "request_url", "full_url"])
        .filter(|f| f.url_ratio >= 0.5)
    {
        bindings.push(bind("url.url_string", path_op(url_f)));
        if let Some(cat_f) = fl.find_leaves_non_sentinel(&[
            "url_category",
            "web_category",
            "app_category",
            "matched_category",
        ]) {
            let cat_op = if cat_f.is_array {
                path_op(cat_f)
            } else {
                TransformOp::WrapArray {
                    input: Box::new(path_op(cat_f)),
                }
            };
            bindings.push(bind("url.categories", cat_op));
        }
    }
    if let Some(app) = fl
        .find_scalar_leaves_non_sentinel(&[
            "app_name",
            "app",
            "application",
            "service_name",
            "app_proto",
            "next_protocol",
        ])
        .or_else(|| {
            fl.find_scalar_leaves_non_sentinel(&["service"])
                .filter(|f| f.int_ratio < 0.5)
        })
    {
        bindings.push(bind("app_name", path_op(app)));
    }
    // TLS object (OCSF requires `tls.version`; do NOT gate on `cipher` alone so Suricata TLS / Zeek SSL
    // events carrying `tls.version`, `tls.sni`, `tls.ja3.hash`, and `tls.certificate` map cleanly).
    let tls_ciph = fl.find_scalar_leaves_non_sentinel(&["cipher", "cipher_alg"]);
    let tls_sni = fl
        .find_path_ci("tls.sni")
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["sni", "server_name"]));
    let tls_ja3 = fl
        .find_path_ci("tls.ja3.hash")
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["ja3", "ja3_hash"]));
    let tls_ja3s = fl
        .find_path_ci("tls.ja3s.hash")
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["ja3s", "ja3s_hash"]));
    let tls_ver = fl
        .find_path_ci("tls.version")
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["tls_version", "ssl_version"]))
        .or_else(|| {
            fl.find_scalar_leaves_non_sentinel(&["version"]).filter(|v| {
                tls_ciph.is_some()
                    || tls_sni.is_some()
                    || tls_ja3.is_some()
                    || tls_ja3s.is_some()
                    || v.sample_values.iter().any(|s| {
                        let u = s.to_ascii_uppercase();
                        u.contains("TLS") || u.contains("SSL")
                    })
            })
        });
    if let Some(ver) = tls_ver {
        bindings.push(bind("tls.version", path_op(ver)));
        if let Some(ciph) = tls_ciph {
            bindings.push(bind("tls.cipher", path_op(ciph)));
        }
        if let Some(sn) = tls_sni {
            bindings.push(bind("tls.sni", path_op(sn)));
        }
        if let Some(ja3) = tls_ja3 {
            bindings.push(bind("tls.ja3_hash.value", path_op(ja3)));
        }
        if let Some(ja3s) = tls_ja3s {
            bindings.push(bind("tls.ja3s_hash.value", path_op(ja3s)));
        }
        // OCSF `certificate` requires BOTH `issuer` and `serial_number`.
        if let (Some(issuer), Some(serial)) = (
            fl.find_path_ci("tls.issuerdn")
                .or_else(|| fl.find_scalar_leaves_non_sentinel(&["issuerdn", "cert_issuer", "issuer"])),
            fl.find_path_ci("tls.serial")
                .or_else(|| fl.find_scalar_leaves_non_sentinel(&["cert_serial", "serial_number", "serial"])),
        ) {
            bindings.push(bind("tls.certificate.issuer", path_op(issuer)));
            bindings.push(bind("tls.certificate.serial_number", path_op(serial)));
            if let Some(subj) = fl
                .find_path_ci("tls.subject")
                .or_else(|| fl.find_scalar_leaves_non_sentinel(&["cert_subject", "subject"]))
            {
                bindings.push(bind("tls.certificate.subject", path_op(subj)));
            }
        }
    }
    if let Some(pid) = fl
        .find_scalar_leaves_non_sentinel(&[
            "policyid",
            "firewallruleid",
            "signatureid",
            "rule_uid",
            "deviceeventclassid",
        ])
        .or_else(|| {
            // Positional numeric rule ID right before ALLOW/DENY outcome (e.g. Cisco Cloud FW col_12)
            pos_cols.iter().find(|(_, f)| f.outcome_ratio >= 0.5).and_then(|(act_idx, _)| {
                if *act_idx >= 1 {
                    pos_cols
                        .iter()
                        .find(|(i, f)| *i == act_idx - 1 && f.int_ratio >= 0.8)
                        .map(|(_, f)| *f)
                } else {
                    None
                }
            })
        })
    {
        bindings.push(bind(
            "firewall_rule.uid",
            TransformOp::ToString {
                input: Box::new(path_op(pid)),
            },
        ));
    }
    if let Some(pname) = fl
        .find_scalar_leaves_non_sentinel(&[
            "policyname",
            "policy_name",
            "firewallrule",
            "firewallpolicy",
            "rule_name",
            "rule",
        ])
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(idx, f)| {
                    *idx >= 8
                        && *idx <= 20
                        && f.sample_values
                            .iter()
                            .any(|v| v.contains(' ') && v.len() >= 6 && v.len() <= 48)
                })
                .map(|(_, f)| *f)
        })
        .or_else(|| {
            // Positional policy/rule slug 2 columns before ALLOW/DENY (e.g. `prod_aws_us-west-2_1_0`)
            pos_cols.iter().find(|(_, f)| f.outcome_ratio >= 0.5).and_then(|(act_idx, _)| {
                if *act_idx >= 2 {
                    pos_cols
                        .iter()
                        .find(|(i, f)| {
                            *i == act_idx - 2
                                && f.int_ratio < 0.5
                                && f.ip_ratio < 0.5
                                && f.sample_values.iter().any(|v| v.contains('_') || v.contains('-'))
                        })
                        .map(|(_, f)| *f)
                } else {
                    None
                }
            })
        })
    {
        bindings.push(bind("firewall_rule.name", path_op(pname)));
        if let Some(layer) = fl.find_scalar_leaves_non_sentinel(&[
            "layer_name",
            "layername",
            "policy_layer",
            "rule_category",
            "rule_layer",
        ]) {
            bindings.push(bind("firewall_rule.category", path_op(layer)));
        }
    }
    if let Some(dur) = fl.find_scalar_leaves_non_sentinel(&["elapsed_time", "duration"]) {
        bindings.push(bind(
            "duration",
            TransformOp::ToInt {
                input: Box::new(path_op(dur)),
            },
        ));
    }
    if let Some(tot_bytes) = fl.find_scalar_leaves_non_sentinel(&["len", "bytes", "total_bytes"]) {
        bindings.push(bind(
            "traffic.bytes",
            TransformOp::ToInt {
                input: Box::new(path_op(tot_bytes)),
            },
        ));
    }
    if let Some(tot_pkts) = fl
        .find_scalar_leaves_non_sentinel(&["packets", "total_packets", "pkt_count", "packet_num"])
        .filter(|f| f.int_ratio > 0.0 || f.float_ratio > 0.0)
    {
        bindings.push(bind(
            "traffic.packets",
            TransformOp::ToInt {
                input: Box::new(path_op(tot_pkts)),
            },
        ));
    }

    // Per OCSF `network_traffic`: `bytes_in`/`packets_in` = dst -> src (Zeek `resp_*`),
    // `bytes_out`/`packets_out` = src -> dst (Zeek `orig_*`).
    if let Some(bi) = fl
        .find_leaves_non_sentinel(&[
            "bytes_in",
            "bytesin",
            "bytes_recv",
            "bytes_received",
            "received_bytes",
            "recv_bytes",
            "bytes_from_server",
            "rcvdbyte",
            "bytes_toclient",
            "resp_bytes",
            "resp_ip_bytes",
            "server_bytes",
            "in_bytes",
            "rx_bytes",
        ])
        .filter(|f| f.int_ratio > 0.0 || f.float_ratio > 0.0)
        .or_else(|| fl.find_leaves_non_sentinel(&["in"]).filter(|f| f.int_ratio >= 0.5))
    {
        bindings.push(bind(
            "traffic.bytes_in",
            TransformOp::ToInt {
                input: Box::new(path_op(bi)),
            },
        ));
    }
    if let Some(bo) = fl
        .find_leaves_non_sentinel(&[
            "bytes_out",
            "bytesout",
            "bytes_sent",
            "sent_bytes",
            "send_bytes",
            "bytes_from_client",
            "sentbyte",
            "bytes_toserver",
            "orig_bytes",
            "orig_ip_bytes",
            "client_bytes",
            "out_bytes",
            "tx_bytes",
        ])
        .filter(|f| f.int_ratio > 0.0 || f.float_ratio > 0.0)
        .or_else(|| fl.find_leaves_non_sentinel(&["out"]).filter(|f| f.int_ratio >= 0.5))
    {
        bindings.push(bind(
            "traffic.bytes_out",
            TransformOp::ToInt {
                input: Box::new(path_op(bo)),
            },
        ));
    }
    if let Some(pi) = fl.find_leaves_non_sentinel(&[
        "rcvdpkt",
        "pkts_toclient",
        "packets_in",
        "packets_from_server",
        "resp_pkts",
    ]) {
        bindings.push(bind(
            "traffic.packets_in",
            TransformOp::ToInt {
                input: Box::new(path_op(pi)),
            },
        ));
    }
    if let Some(po) = fl.find_leaves_non_sentinel(&[
        "sentpkt",
        "pkts_toserver",
        "packets_out",
        "packets_from_client",
        "orig_pkts",
    ]) {
        bindings.push(bind(
            "traffic.packets_out",
            TransformOp::ToInt {
                input: Box::new(path_op(po)),
            },
        ));
    }
    // Positional VPC Flow packets + bytes columns right after numeric protocol column, OR
    // positional firewall CSV bytes/bytes_out/bytes_in/packets columns right after action column
    if let Some(pproto) = pos_proto_num {
        if let Some(p_idx) = pproto.leaf_name.strip_prefix("col_").and_then(|s| s.parse::<usize>().ok()) {
            if let Some((_, pkts)) = pos_cols.iter().find(|(i, f)| *i == p_idx + 1 && f.int_ratio >= 0.5) {
                bindings.push(bind(
                    "traffic.packets",
                    TransformOp::ToInt {
                        input: Box::new(path_op(pkts)),
                    },
                ));
            }
            if let Some((_, byts)) = pos_cols.iter().find(|(i, f)| *i == p_idx + 2 && f.int_ratio >= 0.5) {
                bindings.push(bind(
                    "traffic.bytes",
                    TransformOp::ToInt {
                        input: Box::new(path_op(byts)),
                    },
                ));
            }
        }
    } else if !pos_cols.is_empty() {
        if let Some((act_idx, _)) = pos_cols.iter().find(|(_, f)| f.outcome_ratio >= 0.5) {
            let ints: Vec<&FieldShapeProfile> = (1..=4)
                .filter_map(|offset| {
                    pos_cols
                        .iter()
                        .find(|(i, f)| *i == act_idx + offset && f.int_ratio >= 0.8 && f.epoch_sec_ratio < 0.5)
                        .map(|(_, f)| *f)
                })
                .collect();
            if ints.len() == 4 {
                bindings.push(bind(
                    "traffic.bytes",
                    TransformOp::ToInt {
                        input: Box::new(path_op(ints[0])),
                    },
                ));
                bindings.push(bind(
                    "traffic.bytes_out",
                    TransformOp::ToInt {
                        input: Box::new(path_op(ints[1])),
                    },
                ));
                bindings.push(bind(
                    "traffic.bytes_in",
                    TransformOp::ToInt {
                        input: Box::new(path_op(ints[2])),
                    },
                ));
                bindings.push(bind(
                    "traffic.packets",
                    TransformOp::ToInt {
                        input: Box::new(path_op(ints[3])),
                    },
                ));
            } else {
                // Skip optional empty/bracket/epoch start+end timestamp columns after `outcome`
                // to find trailing `(packets_in, packets_out, bytes_in, bytes_out)` 4-int tuple.
                let trailing_ints: Vec<&FieldShapeProfile> = pos_cols
                    .iter()
                    .filter(|(i, f)| {
                        *i > *act_idx
                            && *i <= *act_idx + 10
                            && f.int_ratio >= 0.8
                            && f.epoch_sec_ratio < 0.5
                            && f.epoch_ms_ratio < 0.5
                    })
                    .map(|(_, f)| *f)
                    .collect();
                if trailing_ints.len() >= 4 {
                    bindings.push(bind(
                        "traffic.packets_in",
                        TransformOp::ToInt {
                            input: Box::new(path_op(trailing_ints[0])),
                        },
                    ));
                    bindings.push(bind(
                        "traffic.packets_out",
                        TransformOp::ToInt {
                            input: Box::new(path_op(trailing_ints[1])),
                        },
                    ));
                    bindings.push(bind(
                        "traffic.bytes_in",
                        TransformOp::ToInt {
                            input: Box::new(path_op(trailing_ints[2])),
                        },
                    ));
                    bindings.push(bind(
                        "traffic.bytes_out",
                        TransformOp::ToInt {
                            input: Box::new(path_op(trailing_ints[3])),
                        },
                    ));
                }
            }
        }
    }

    // Initiating process & user (Sysmon EID 3)
    if let Some(img) = fl.find_leaves_non_sentinel(&["image", "process_path"]) {
        bindings.push(bind(
            "actor.process.name",
            TransformOp::Basename {
                input: Box::new(path_op(img)),
            },
        ));
        bindings.push(bind("actor.process.file.path", path_op(img)));
        bindings.push(bind(
            "actor.process.file.name",
            TransformOp::Basename {
                input: Box::new(path_op(img)),
            },
        ));
    }
    if let Some(pid) = fl.find_leaves_non_sentinel(&["processid", "pid", "process_id"]) {
        bindings.push(bind(
            "actor.process.pid",
            TransformOp::ToInt {
                input: Box::new(path_op(pid)),
            },
        ));
    }
    if let Some(pguid) = fl.find_leaves_non_sentinel(&["processguid"]) {
        bindings.push(bind("actor.process.uid", path_op(pguid)));
    }
    let mut net_user_paths: Vec<Vec<String>> = Vec::new();
    for cand in ["user", "username", "user_name", "usrname", "suser", "duser"] {
        if let Some(u) = fl.find_leaves_non_sentinel(&[cand]) {
            if !net_user_paths.contains(&u.path_segments) {
                net_user_paths.push(u.path_segments.clone());
            }
        }
    }
    if net_user_paths.len() == 1 {
        if let Some(u) = fl.find_leaves_non_sentinel(&["user", "username", "user_name", "usrname", "suser", "duser"]) {
            bindings.push(bind("actor.user.name", path_op(u)));
        }
    } else if net_user_paths.len() > 1 {
        bindings.push(bind(
            "actor.user.name",
            TransformOp::Coalesce {
                paths: net_user_paths,
            },
        ));
    } else if let Some(u) = pos_cols
        .iter()
        .find(|(_, f)| {
            f.domain_user_ratio >= 0.5
                || f.email_ratio >= 0.5
                || f.sample_values
                    .iter()
                    .any(|v| v.contains('@') && v.contains('(') && v.contains(')'))
        })
        .map(|(_, f)| *f)
    {
        bindings.push(bind("actor.user.name", path_op(u)));
    }

    let status = fl
        .find_leaves_non_sentinel(&[
            "action",
            "dvcaction",
            "deviceaction",
            "simplifieddeviceaction",
            "act",
            "verdict",
            "disposition",
            "outcome",
        ])
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(_, f)| f.outcome_ratio >= 0.5)
                .map(|(_, f)| *f)
        })
        .map(|a| action_status_rule(path_op(a), true))
        .or_else(|| {
            fl.find_leaves_non_sentinel(&["msgid"])
                .filter(|m| {
                    m.sample_values
                        .iter()
                        .any(|v| v.contains("SESSION_DENY") || v.contains("SESSION_CREATE"))
                })
                .map(|m| StatusRule {
                    source: path_op(m),
                    failure_values: vec!["rt_flow_session_deny".to_string()],
                    success_values: vec![
                        "rt_flow_session_create".to_string(),
                        "rt_flow_session_close".to_string(),
                    ],
                    emit_disposition: true,
                })
        });

    let has_dev_uid = fl
        .find_leaves_non_sentinel(&["devid", "deviceid", "aid"])
        .or_else(|| fl.find_by_parent_and_leaf(&["device"], &["serial", "id"]))
        .is_some();
    bind_positional_firewall_context(
        &pos_cols,
        &pos_ips,
        pos_port_pair,
        "",
        true,
        has_dev_uid,
        &mut bindings,
    );

    // Additional firewall / IPS / Zeek / Suricata / eStreamer / Cloud FW domain context
    if let Some(reason_f) = fl.find_scalar_leaves_non_sentinel(&["reason", "status_detail"]) {
        bindings.push(bind("status_detail", path_op(reason_f)));
    }
    if !bindings.iter().any(|b| b.target_path == "firewall_rule.name") {
        if let Some(pol_f) = fl.find_scalar_leaves_non_sentinel(&["policy", "policy_name", "rule_name"]) {
            bindings.push(bind("firewall_rule.name", path_op(pol_f)));
        }
    }
    if let Some((cc_op, _)) = fl.find_leaves_coalesced_op(&["initiatorcountry", "orig_cc"], true) {
        bindings.push(bind("src_endpoint.location.country", cc_op));
    }
    if let Some((duid_op, _)) = fl.find_leaves_coalesced_op(&["deviceserialnumber", "deviceuuid"], true) {
        bindings.push(bind("device.uid", duid_op));
    }
    if let Some((dip_op, dip_f)) = fl.find_leaves_coalesced_op(&["deviceip"], true) {
        bindings.push(bind("device.ip", ip_op_for_field(dip_op, dip_f)));
    }
    if let Some((ivrf_op, _)) = fl.find_leaves_coalesced_op(&["ingressvrf"], true) {
        bindings.push(bind("src_endpoint.vpc_uid", ivrf_op));
    }
    if let Some((evrf_op, _)) = fl.find_leaves_coalesced_op(&["egressvrf"], true) {
        bindings.push(bind("dst_endpoint.vpc_uid", evrf_op));
    }
    if let Some((rname_op, _)) = fl.find_leaves_coalesced_op(&["realmname"], true) {
        bindings.push(bind("actor.user.domain", rname_op));
    }
    if let Some((uid_op, _)) = fl.find_leaves_coalesced_op(&["userid"], true) {
        bindings.push(bind(
            "actor.user.uid",
            TransformOp::ToString {
                input: Box::new(uid_op),
            },
        ));
    }
    if let Some((http_h, _)) = fl.find_path_ci_coalesced("http.hostname") {
        bindings.push(bind("dst_endpoint.hostname", http_h));
    }
    if let Some((fstart, _)) = fl.find_path_ci_coalesced("flow.start") {
        bindings.push(bind(
            "start_time",
            TransformOp::ParseTimestamp {
                input: Box::new(fstart),
                format_hint: None,
            },
        ));
    } else if !pos_cols.is_empty() {
        // Positional epoch-sec start/end timestamps right after action/outcome (e.g. Cloud FW CSV)
        if let Some((act_idx, act_f)) = pos_cols.iter().find(|(_, f)| f.outcome_ratio >= 0.5) {
            if !bindings.iter().any(|b| b.target_path == "disposition") {
                bindings.push(bind("disposition", path_op(act_f)));
            }
            let epochs: Vec<&FieldShapeProfile> = pos_cols
                .iter()
                .filter(|(i, f)| *i > *act_idx && *i <= *act_idx + 6 && f.epoch_sec_ratio >= 0.5)
                .map(|(_, f)| *f)
                .collect();
            if let Some(st) = epochs.first() {
                bindings.push(bind(
                    "start_time",
                    TransformOp::ParseTimestamp {
                        input: Box::new(path_op(st)),
                        format_hint: None,
                    },
                ));
            }
            if let Some(et) = epochs.get(1) {
                bindings.push(bind(
                    "end_time",
                    TransformOp::ParseTimestamp {
                        input: Box::new(path_op(et)),
                        format_hint: None,
                    },
                ));
            }
        }
    }
    if let Some((creg, _)) = pos_cols
        .iter()
        .find(|(_, f)| {
            f.sample_values
                .iter()
                .any(|v| v.starts_with("aws-") || v.starts_with("us-") || v.starts_with("eu-") || v.starts_with("ap-"))
        })
        .map(|(_, f)| (path_op(f), *f))
    {
        bindings.push(bind("cloud.region", creg));
        bindings.push(bind(
            "cloud.provider",
            TransformOp::Constant {
                value: Value::String("AWS".to_string()),
            },
        ));
    }

    // Class 4001 requires `at_least_one: [src_endpoint, dst_endpoint]`.
    let has_any_ep = bindings
        .iter()
        .any(|b| b.target_path.starts_with("src_endpoint.") || b.target_path.starts_with("dst_endpoint."));
    if !has_any_ep {
        // Check Go/net error strings like `close tcp 172.21.0.30:2121->198.51.100.42:7843`
        // (require actual `ip:port->ip:port` syntax, never prose arrows like `up -> down`!)
        static RE_GO_NET_ARROW: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        let re_gonet = RE_GO_NET_ARROW.get_or_init(|| {
            regex::Regex::new(r"(?:\d{1,3}\.){3}\d{1,3}:\d+->(?:\d{1,3}\.){3}\d{1,3}:\d+")
                .expect("valid go net arrow regex")
        });
        if let Some(err_f) = fl.find_scalar_leaves_non_sentinel(&["err", "error", "message"]).filter(|f| {
            f.sample_values.iter().any(|v| re_gonet.is_match(v))
        }) {
            bindings.push(bind(
                "src_endpoint.ip",
                TransformOp::IpGuard {
                    input: Box::new(TransformOp::RegexExtract {
                        input: Box::new(path_op(err_f)),
                        pattern: r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3}):\d+->".to_string(),
                        group: "ip".to_string(),
                    }),
                },
            ));
            bindings.push(bind(
                "src_endpoint.port",
                TransformOp::ToInt {
                    input: Box::new(TransformOp::RegexExtract {
                        input: Box::new(path_op(err_f)),
                        pattern: r"(?:\d{1,3}\.){3}\d{1,3}:(?P<port>\d+)->".to_string(),
                        group: "port".to_string(),
                    }),
                },
            ));
            bindings.push(bind(
                "dst_endpoint.ip",
                TransformOp::IpGuard {
                    input: Box::new(TransformOp::RegexExtract {
                        input: Box::new(path_op(err_f)),
                        pattern: r"->(?P<ip>(?:\d{1,3}\.){3}\d{1,3}):\d+".to_string(),
                        group: "ip".to_string(),
                    }),
                },
            ));
            bindings.push(bind(
                "dst_endpoint.port",
                TransformOp::ToInt {
                    input: Box::new(TransformOp::RegexExtract {
                        input: Box::new(path_op(err_f)),
                        pattern: r"->(?:\d{1,3}\.){3}\d{1,3}:(?P<port>\d+)".to_string(),
                        group: "port".to_string(),
                    }),
                },
            ));
        } else if let Some(h_f) = fl.find_scalar_leaves_non_sentinel(&[
            "hostname",
            "server_hostname",
            "system_name",
            "cluster_name",
            "computer",
            "devicename",
            "server_id",
            "aid",
        ]) {
            bindings.push(bind("src_endpoint.hostname", path_op(h_f)));
        } else if let Some(d_f) = fl.find_scalar_leaves_non_sentinel(&[
            "domain",
            "as_domain",
            "host",
        ]) {
            bindings.push(bind("src_endpoint.domain", path_op(d_f)));
        } else if let Some(u_f) = fl.find_scalar_leaves_non_sentinel(&[
            "ip_range",
            "range",
            "network",
            "route",
            "asn",
            "whois_id",
            "org_id",
            "name",
            "company_name",
        ]) {
            bindings.push(bind(
                "src_endpoint.uid",
                TransformOp::ToString {
                    input: Box::new(path_op(u_f)),
                },
            ));
        }
        // Note: if no endpoint was bound by Layer-1 literal names, `synthesize_branch` lets
        // Layer-2 contract auto-binding (Tier A10 key stemming + Tier C IP fallback) run first
        // before falling back to Base Event (`0`).
    }

    let (activity_id, activity_name) = if fl.has_leaf("initiated") {
        (1, "Open")
    } else {
        (6, "Traffic")
    };

    // Universal Network Activity (4001) cross-standard enrichment (AWS VPC/TGW/VPN, GCP NAT/Compute,
    // Zscaler Tunnel, Nagios/Hadoop/CA/SecureLink/Snare/Recordia, positional CSV HSM/SFTP).
    if !bindings.iter().any(|b| b.target_path == "traffic.bytes_in") {
        if let Some((bi, _)) = fl
            .find_leaves_coalesced_op(&["ingress_bytes", "rxbytes"], true)
            .filter(|(_, f)| f.int_ratio >= 0.5)
        {
            bindings.push(bind("traffic.bytes_in", TransformOp::ToInt { input: Box::new(bi) }));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "traffic.bytes_out") {
        if let Some((bo, _)) = fl
            .find_leaves_coalesced_op(&["egress_bytes", "txbytes"], true)
            .filter(|(_, f)| f.int_ratio >= 0.5)
        {
            bindings.push(bind("traffic.bytes_out", TransformOp::ToInt { input: Box::new(bo) }));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "traffic.packets_in") {
        if let Some((pi, _)) = fl
            .find_leaves_coalesced_op(&["ingress_packets"], true)
            .filter(|(_, f)| f.int_ratio >= 0.5)
        {
            bindings.push(bind("traffic.packets_in", TransformOp::ToInt { input: Box::new(pi) }));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "traffic.packets_out") {
        if let Some((po, _)) = fl
            .find_leaves_coalesced_op(&["egress_packets"], true)
            .filter(|(_, f)| f.int_ratio >= 0.5)
        {
            bindings.push(bind("traffic.packets_out", TransformOp::ToInt { input: Box::new(po) }));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "connection_info.protocol_name") {
        if let Some((pr, _)) = fl.find_leaves_coalesced_op(&["transport_protocol", "tunneltype", "ikeversion"], true) {
            bindings.push(bind("connection_info.protocol_name", pr));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "start_time") {
        if let Some((st, _)) = fl
            .find_leaves_coalesced_op(&["connection_start_time", "start"], true)
            .filter(|(_, f)| is_ts_shape(f) || f.int_ratio >= 0.5)
        {
            bindings.push(bind(
                "start_time",
                TransformOp::ParseTimestamp { format_hint: None, input: Box::new(st) },
            ));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "end_time") {
        if let Some((et, _)) = fl
            .find_leaves_coalesced_op(&["connection_end_time", "end"], true)
            .filter(|(_, f)| is_ts_shape(f) || f.int_ratio >= 0.5)
        {
            bindings.push(bind(
                "end_time",
                TransformOp::ParseTimestamp { format_hint: None, input: Box::new(et) },
            ));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "cloud.account.uid") {
        if let Some((ac, _)) = fl
            .find_path_ci_coalesced("resource.labels.project_id")
            .or_else(|| fl.find_leaves_coalesced_op(&["account_id", "tgw_src_vpc_account_id"], true))
        {
            bindings.push(bind("cloud.account.uid", TransformOp::ToString { input: Box::new(ac) }));
            if !bindings.iter().any(|b| b.target_path == "cloud.provider") {
                let prov = if fl.find_path_ci("resource.labels.project_id").is_some() {
                    "GCP"
                } else {
                    "AWS"
                };
                bindings.push(bind(
                    "cloud.provider",
                    TransformOp::Constant { value: Value::String(prov.to_string()) },
                ));
            }
        }
    }
    if !bindings.iter().any(|b| b.target_path == "cloud.region") {
        if let Some((rg, _)) = fl
            .find_path_ci_coalesced("resource.labels.region")
            .or_else(|| fl.find_leaves_coalesced_op(&["client_vpn_endpoint_region"], true))
        {
            bindings.push(bind("cloud.region", rg));
            if !bindings.iter().any(|b| b.target_path == "cloud.provider") {
                let prov = if fl.find_path_ci("resource.labels.region").is_some() { "GCP" } else { "AWS" };
                bindings.push(bind(
                    "cloud.provider",
                    TransformOp::Constant { value: Value::String(prov.to_string()) },
                ));
            }
        }
    }
    if !bindings.iter().any(|b| b.target_path == "cloud.zone") {
        if let Some((zn, _)) = fl
            .find_path_ci_coalesced("jsonpayload.endpoint.vm_zone")
            .or_else(|| fl.find_path_ci_coalesced("jsonpayload.instance.zone"))
            .or_else(|| fl.find_leaves_coalesced_op(&["tgw_src_az_id"], true))
        {
            bindings.push(bind("cloud.zone", zn));
            if !bindings.iter().any(|b| b.target_path == "cloud.provider") {
                bindings.push(bind(
                    "cloud.provider",
                    TransformOp::Constant { value: Value::String("Unknown".to_string()) },
                ));
            }
        }
    }
    let has_src_4001 = bindings.iter().any(|b| {
        matches!(
            b.target_path.as_str(),
            "src_endpoint.ip" | "src_endpoint.hostname" | "src_endpoint.domain" | "src_endpoint.uid"
        )
    });
    let has_dst_4001 = bindings.iter().any(|b| {
        matches!(
            b.target_path.as_str(),
            "dst_endpoint.ip" | "dst_endpoint.hostname" | "dst_endpoint.domain" | "dst_endpoint.uid"
        )
    });
    if has_src_4001 {
        if !bindings.iter().any(|b| b.target_path == "src_endpoint.vpc_uid") {
            if let Some((v, _)) = fl.find_leaves_coalesced_op(&["tgw_src_vpc_id", "vpc_name"], true) {
                bindings.push(bind("src_endpoint.vpc_uid", v));
            }
        }
        if !bindings.iter().any(|b| b.target_path == "src_endpoint.subnet_uid") {
            if let Some((s, _)) = fl.find_leaves_coalesced_op(&["tgw_src_subnet_id", "subnetwork_name"], true) {
                bindings.push(bind("src_endpoint.subnet_uid", s));
            }
        }
        if !bindings.iter().any(|b| b.target_path == "src_endpoint.interface_uid") {
            if let Some((i, _)) = fl.find_leaves_coalesced_op(&["interface_id", "tgw_attachment_id"], true) {
                bindings.push(bind("src_endpoint.interface_uid", i));
            }
        }
        if !bindings.iter().any(|b| b.target_path == "src_endpoint.instance_uid") {
            if let Some((vm, _)) = fl
                .find_path_ci_coalesced("jsonpayload.endpoint.vm_name")
                .or_else(|| fl.find_path_ci_coalesced("jsonpayload.instance.vm_name"))
                .or_else(|| fl.find_leaves_coalesced_op(&["client_vpn_endpoint_id"], true))
            {
                bindings.push(bind("src_endpoint.instance_uid", vm));
            }
        }
    }
    if has_dst_4001 {
        if !bindings.iter().any(|b| b.target_path == "dst_endpoint.vpc_uid") {
            if let Some((v, _)) = fl.find_leaves_coalesced_op(&["tgw_dst_vpc_id"], true) {
                bindings.push(bind("dst_endpoint.vpc_uid", v));
            }
        }
        if !bindings.iter().any(|b| b.target_path == "dst_endpoint.subnet_uid") {
            if let Some((s, _)) = fl.find_leaves_coalesced_op(&["tgw_dst_subnet_id"], true) {
                bindings.push(bind("dst_endpoint.subnet_uid", s));
            }
        }
        if !bindings.iter().any(|b| b.target_path == "dst_endpoint.location.country") {
            if let Some((cc, _)) = fl
                .find_path_ci_coalesced("jsonpayload.destination.geo.country")
                .or_else(|| fl.find_path_ci_coalesced("jsonpayload.remote_location.country"))
            {
                bindings.push(bind("dst_endpoint.location.country", cc));
            }
        }
        if !bindings.iter().any(|b| b.target_path == "dst_endpoint.location.city") {
            if let Some((ct, _)) = fl
                .find_path_ci_coalesced("jsonpayload.destination.geo.city")
                .or_else(|| fl.find_path_ci_coalesced("jsonpayload.remote_location.city"))
            {
                bindings.push(bind("dst_endpoint.location.city", ct));
            }
        }
        if !bindings.iter().any(|b| b.target_path == "dst_endpoint.location.region") {
            if let Some((rg, _)) = fl
                .find_path_ci_coalesced("jsonpayload.destination.geo.region")
                .or_else(|| fl.find_path_ci_coalesced("jsonpayload.remote_location.region"))
            {
                bindings.push(bind("dst_endpoint.location.region", rg));
            }
        }
    } else if let Some((th, th_f)) = fl
        .find_leaves_coalesced_op(&["target_host", "host_address", "destination"], true)
        .filter(|(_, f)| has_valid_ip_sample(f))
    {
        bindings.push(bind("dst_endpoint.ip", ip_op_for_field(th, th_f)));
    }
    if !bindings.iter().any(|b| b.target_path == "device.hostname") {
        if let Some((dh, _)) = fl
            .find_leaves_coalesced_op(&["gateway_name", "hostname", "host_name"], true)
            .filter(|(_, f)| is_hostname_guard_compatible(f))
        {
            bindings.push(bind("device.hostname", TransformOp::HostnameGuard { input: Box::new(dh) }));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "device.ip") {
        if let Some((di, di_f)) = fl
            .find_leaves_coalesced_op(&["host_address"], true)
            .filter(|(_, f)| has_valid_ip_sample(f))
        {
            bindings.push(bind("device.ip", ip_op_for_field(di, di_f)));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "actor.user.name") {
        if let Some((au, _)) = fl.find_leaves_coalesced_op(
            &["ugi", "vpncredential", "rep", "common_name", "approved_by", "actor_email"],
            true,
        ) {
            bindings.push(bind("actor.user.name", au));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "app_name") {
        if let Some((ap, _)) = fl.find_leaves_coalesced_op(
            &[
                "service_description",
                "program",
                "cmd",
                "vendor",
                "event_type",
                "event",
                "class",
                "agent_version",
            ],
            true,
        ) {
            bindings.push(bind("app_name", ap));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "status_detail") {
        if let Some((sd, _)) = fl.find_leaves_coalesced_op(
            &[
                "connection_attempt_failure_reason",
                "connection_attempt_status",
                "allocation_status",
                "disposition",
                "log_status",
                "state",
                "access",
                "locationname",
                "recordtype",
            ],
            true,
        ) {
            bindings.push(bind("status_detail", sd));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "message") {
        if let Some((mg, _)) = fl.find_leaves_coalesced_op(
            &["plugin_output", "resource", "src", "details", "call_id", "tgw_id"],
            true,
        ) {
            bindings.push(bind("message", mg));
        }
    }
    // Positional CSV enrichment for 4001 (e.g. HSM/SFTP syslog-CSV with `col_0..col_N`)
    let mut pos_4001: Vec<(usize, &FieldShapeProfile)> = fl
        .fields
        .values()
        .filter_map(|f| {
            f.leaf_name
                .strip_prefix("col_")
                .and_then(|n| n.parse::<usize>().ok())
                .filter(|_| !FieldLookup::is_sentinel_only(f))
                .map(|i| (i, f))
        })
        .collect();
    if pos_4001.len() >= 5 {
        pos_4001.sort_by_key(|(i, _)| *i);
        let bound_paths: HashSet<String> = bindings
            .iter()
            .filter_map(|b| match &b.transform {
                TransformOp::Path { segments } => Some(segments.join(".")),
                _ => None,
            })
            .collect();
        if !bindings.iter().any(|b| b.target_path == "src_endpoint.port") {
            if let Some((_, pf)) = pos_4001.iter().find(|(_, f)| {
                !bound_paths.contains(&f.path) && f.port_ratio >= 0.5 && has_non_zero_port_sample(f)
            }) {
                bindings.push(bind(
                    "src_endpoint.port",
                    TransformOp::ToInt { input: Box::new(path_op(pf)) },
                ));
            }
        }
        if !bindings.iter().any(|b| b.target_path == "actor.user.name") {
            if let Some((_, uf)) = pos_4001.iter().find(|(_, f)| {
                !bound_paths.contains(&f.path)
                    && !is_ts_shape(f)
                    && f.ip_ratio < 0.5
                    && f.int_ratio < 0.5
                    && f.sample_values.iter().any(|v| {
                        let t = v.trim();
                        !t.is_empty()
                            && !t.contains(' ')
                            && !t.contains('=')
                            && (t.contains('.') || t.contains('@') || t.contains('\\'))
                            && t.len() <= 48
                    })
            }) {
                bindings.push(bind("actor.user.name", path_op(uf)));
            }
        }
        if !bindings.iter().any(|b| b.target_path == "message") {
            if let Some((_, mf)) = pos_4001.iter().rev().find(|(_, f)| {
                !bound_paths.contains(&f.path)
                    && !is_ts_shape(f)
                    && f.ip_ratio < 0.5
                    && f.sample_values.iter().any(|v| v.contains(' ') || v.contains('='))
            }) {
                bindings.push(bind("message", path_op(mf)));
            }
        }
        if !bindings.iter().any(|b| b.target_path == "app_name") {
            if let Some((_, af)) = pos_4001.iter().find(|(_, f)| {
                !bound_paths.contains(&f.path)
                    && !is_ts_shape(f)
                    && f.ip_ratio < 0.5
                    && f.int_ratio < 0.5
                    && f.sample_values.iter().any(|v| {
                        let t = v.trim();
                        !t.is_empty() && !t.contains(' ') && !t.contains('.') && !t.contains('=') && t.len() <= 32
                    })
            }) {
                bindings.push(bind("app_name", path_op(af)));
            }
        }
    }

    BranchSpec {
        name,
        match_values,
        match_conditions: Vec::new(),
        class_uid: 4001,
        class_name,
        category_uid,
        category_name,
        activity: ActivityRule::Constant {
            activity_id,
            activity_name: activity_name.to_string(),
        },
        time,
        status,
        severity_source,
        bindings,
        explicit_profiles: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn synth_dns_4003(
    fl: &FieldLookup<'_>,
    name: String,
    match_values: Vec<String>,
    class_name: String,
    category_uid: u32,
    category_name: String,
    time: Option<TransformOp>,
    severity_source: Option<TransformOp>,
) -> BranchSpec {
    let mut bindings = Vec::new();

    let comp = fl
        .find_scalar_leaves_non_sentinel(&[
            "computer",
            "computername",
            "hostname",
            "devname",
            "device_hostname",
            "_system_name",
            "host",
        ])
        .or_else(|| fl.find_by_parent_and_leaf(&["endpoint", "device"], &["name", "hostname"]))
        .filter(|f| f.public_etld1_count < 2);
    if let Some(dev) = comp {
        bindings.push(bind("device.hostname", path_op(dev)));
    }

    if let Some(q) = fl
        .find_scalar_leaves_non_sentinel(&[
            "queryname",
            "query_name",
            "qname",
            "rrname",
            "fqdn",
            "domainname",
            "domain_name",
            "dns_query",
            "dns_req",
            "question",
            "query",
        ])
        .or_else(|| fl.find_path_ci("event.dns.request"))
        .or_else(|| {
            fl.find_scalar_leaves_non_sentinel(&["domain"])
                .filter(|f| f.domain_ratio >= 0.5)
        })
    {
        bindings.push(bind(
            "query.hostname",
            TransformOp::Lowercase {
                input: Box::new(fl.path_op_coalesced(q)),
            },
        ));
    }
    let qtype_field = fl.find_scalar_leaves_non_sentinel(&[
        "qtype_name",
        "qtype",
        "query_type",
        "querytype",
        "record_type",
        "recordtype",
        "dns_reqtype",
        "rrtype",
        "requesttype",
    ]);
    if let Some(qt) = qtype_field {
        bindings.push(bind(
            "query.type",
            TransformOp::Uppercase {
                input: Box::new(path_op(qt)),
            },
        ));
    }
    if let Some(qc) = fl.find_scalar_leaves_non_sentinel(&["query_class", "qclass_name"]) {
        bindings.push(bind(
            "query.class",
            TransformOp::Uppercase {
                input: Box::new(path_op(qc)),
            },
        ));
    }
    if let Some(rc) = fl.find_scalar_leaves_non_sentinel(&[
        "rcode_name",
        "rcode",
        "response_code",
        "responsecode",
    ]) {
        bindings.push(bind(
            "rcode",
            TransformOp::Uppercase {
                input: Box::new(path_op(rc)),
            },
        ));
        let mut rcode_ids = BTreeMap::new();
        for (k, id) in [
            ("noerror", 0),
            ("0", 0),
            ("formerr", 1),
            ("1", 1),
            ("servfail", 2),
            ("2", 2),
            ("nxdomain", 3),
            ("3", 3),
            ("notimp", 4),
            ("4", 4),
            ("refused", 5),
            ("5", 5),
            ("yxdomain", 6),
            ("yxrrset", 7),
            ("nxrrset", 8),
            ("notauth", 9),
            ("notzone", 10),
        ] {
            rcode_ids.insert(k.to_string(), Value::from(id));
        }
        bindings.push(bind(
            "rcode_id",
            TransformOp::EnumMap {
                input: Box::new(path_op(rc)),
                table: rcode_ids,
                default: Value::from(99),
            },
        ));
    } else if let Some(qs) = fl.find_scalar_leaves_non_sentinel(&["querystatus", "query_status"]) {
        let mut rcode_ids = BTreeMap::new();
        rcode_ids.insert("0".to_string(), Value::from(0));
        rcode_ids.insert("9003".to_string(), Value::from(3));
        rcode_ids.insert("9002".to_string(), Value::from(2));
        rcode_ids.insert("9005".to_string(), Value::from(5));
        bindings.push(bind(
            "rcode_id",
            TransformOp::EnumMap {
                input: Box::new(path_op(qs)),
                table: rcode_ids,
                default: Value::from(99),
            },
        ));
        let mut rcode_names = BTreeMap::new();
        rcode_names.insert("0".to_string(), Value::from("NoError"));
        rcode_names.insert("9003".to_string(), Value::from("NXDomain"));
        rcode_names.insert("9002".to_string(), Value::from("ServFail"));
        rcode_names.insert("9005".to_string(), Value::from("Refused"));
        bindings.push(bind(
            "rcode",
            TransformOp::EnumMap {
                input: Box::new(path_op(qs)),
                table: rcode_names,
                default: Value::from("Other"),
            },
        ));
    }
    if let Some(opc) = fl.find_scalar_leaves_non_sentinel(&["opcode", "dns_opcode"]) {
        if opc.int_ratio >= 0.5 {
            bindings.push(bind(
                "opcode_id",
                TransformOp::ToInt {
                    input: Box::new(path_op(opc)),
                },
            ));
            let mut opc_names = BTreeMap::new();
            for (k, v) in [
                ("0", "Query"),
                ("1", "Inverse Query"),
                ("2", "Status"),
                ("4", "Notify"),
                ("5", "Update"),
                ("6", "DSO Message"),
            ] {
                opc_names.insert(k.to_string(), Value::from(v));
            }
            bindings.push(bind(
                "opcode",
                TransformOp::EnumMap {
                    input: Box::new(path_op(opc)),
                    table: opc_names,
                    default: Value::from("Other"),
                },
            ));
        }
    }
    if let Some(qid) = fl
        .find_path_ci("dns.id")
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["trans_id", "txid"]))
        .filter(|f| f.int_ratio >= 0.5)
    {
        bindings.push(bind(
            "query.packet_uid",
            TransformOp::ToInt {
                input: Box::new(path_op(qid)),
            },
        ));
    }
    if let Some(fid) = fl.find_scalar_leaves_non_sentinel(&["flow_id", "uid"]) {
        bindings.push(bind(
            "connection_info.uid",
            TransformOp::ToString {
                input: Box::new(path_op(fid)),
            },
        ));
    }
    if let Some(rdata) = fl
        .find_path_ci("dns.answers.0.rdata")
        .or_else(|| fl.find_path_ci("dns.answers.*.rdata"))
        .or_else(|| fl.find_path_ci("answers.0.rdata"))
        .or_else(|| fl.find_path_ci("answers.*.rdata"))
        .or_else(|| fl.find_path_ci("answers.rdata"))
        .or_else(|| fl.find_path_ci("event.dns.response"))
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["rdata", "dns_resp", "ip4records", "ipaddr"]))
    {
        let mut ans_fields = BTreeMap::new();
        ans_fields.insert("rdata".to_string(), path_op(rdata));
        let same_elem_type = (rdata.path_segments.len() >= 2).then(|| {
            let pref = &rdata.path_segments[..rdata.path_segments.len() - 1];
            ["rrtype", "type"].into_iter().find_map(|cand| {
                let mut target = pref.to_vec();
                target.push(cand.to_string());
                fl.find_path_ci(&target.join("."))
            })
        }).flatten();
        if let Some(qt) = same_elem_type
            .or_else(|| fl.find_path_ci("answers.0.type"))
            .or_else(|| fl.find_path_ci("answers.type"))
            .or(qtype_field)
        {
            ans_fields.insert(
                "type".to_string(),
                TransformOp::Uppercase {
                    input: Box::new(path_op(qt)),
                },
            );
        }
        bindings.push(bind(
            "answers",
            TransformOp::ObjectArray { fields: ans_fields },
        ));
    } else if let Some(ans_arr) = fl
        .find_leaves_non_sentinel(&["answers"])
        .filter(|f| f.is_array && !f.sample_values.is_empty())
    {
        let mut segs = ans_arr.path_segments.clone();
        segs.push("0".to_string());
        let mut ans_fields = BTreeMap::new();
        ans_fields.insert("rdata".to_string(), TransformOp::Path { segments: segs });
        bindings.push(bind(
            "answers",
            TransformOp::ObjectArray { fields: ans_fields },
        ));
    } else if let Some(qr) = fl.find_scalar_leaves_non_sentinel(&["queryresults", "query_results"]) {
        bindings.push(bind("status_detail", path_op(qr)));
    }
    if let Some(proto) = fl.find_scalar_leaves_non_sentinel(&["transport", "proto", "protocol"]) {
        bindings.push(bind(
            "connection_info.protocol_name",
            TransformOp::Lowercase {
                input: Box::new(path_op(proto)),
            },
        ));
    }
    if let Some(msg) = fl.find_scalar_leaves_non_sentinel(&["message", "msg", "task_name"]) {
        bindings.push(bind("message", path_op(msg)));
    }
    if let Some(acct) = fl.find_scalar_leaves_non_sentinel(&["account_id", "accountid"]) {
        bindings.push(bind("cloud.account.uid", path_op(acct)));
        if fl.has_leaf("vpc_id") || fl.has_leaf("region") {
            bindings.push(bind(
                "cloud.provider",
                TransformOp::Constant {
                    value: Value::String("AWS".to_string()),
                },
            ));
        }
    }
    if let Some(reg) = fl.find_scalar_leaves_non_sentinel(&["region", "awsregion"]) {
        bindings.push(bind("cloud.region", path_op(reg)));
    }
    if let Some(vpc) = fl.find_scalar_leaves_non_sentinel(&["vpc_id", "vpcid"]) {
        bindings.push(bind("src_endpoint.vpc_uid", path_op(vpc)));
    }
    if let Some(inst) = fl
        .find_path_ci("srcids.instance")
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["instance_id", "instanceid"]))
    {
        bindings.push(bind("src_endpoint.instance_uid", path_op(inst)));
    }

    let mut has_endpoint = false;
    if let Some((sip_op, sip)) = fl.find_leaves_coalesced_op(
        &[
            "sourceip",
            "src_ip",
            "srcip",
            "srcaddr",
            "cip",
            "id.orig_h",
            "id_orig_h",
            "orig_h",
            "internalip",
            "local_ip",
            "client_ip",
            "externalip",
            "public_ip",
            "aip",
        ],
        true,
    ) {
        bindings.push(bind("src_endpoint.ip", ip_op_for_field(sip_op, sip)));
        has_endpoint = true;
    }
    if let Some(ext_ip) = fl
        .find_scalar_leaves_non_sentinel(&["externalip"])
        .filter(|_| fl.has_leaf("internalip"))
    {
        bindings.push(bind(
            "src_endpoint.intermediate_ips",
            TransformOp::IpGuard {
                input: Box::new(path_op(ext_ip)),
            },
        ));
    }
    if let Some((sp_op, _)) = fl.find_leaves_coalesced_op(
        &["sourceport", "src_port", "srcport", "id.orig_p", "id_orig_p", "orig_p"],
        true,
    ) {
        bindings.push(bind(
            "src_endpoint.port",
            TransformOp::ToInt {
                input: Box::new(sp_op),
            },
        ));
    }
    if let Some((dip_op, dip)) = fl.find_leaves_coalesced_op(
        &[
            "destinationip",
            "dst_ip",
            "dest_ip",
            "dstip",
            "dstaddr",
            "sip",
            "id.resp_h",
            "id_resp_h",
            "resp_h",
            "server_ip",
        ],
        true,
    ) {
        bindings.push(bind("dst_endpoint.ip", ip_op_for_field(dip_op, dip)));
        has_endpoint = true;
    }
    if let Some((dp_op, _)) = fl.find_leaves_coalesced_op(
        &[
            "destinationport",
            "dst_port",
            "dest_port",
            "dstport",
            "id.resp_p",
            "id_resp_p",
            "resp_p",
        ],
        true,
    ) {
        bindings.push(bind(
            "dst_endpoint.port",
            TransformOp::ToInt {
                input: Box::new(dp_op),
            },
        ));
    }
    // Class 4003 requires `at_least_one: [dst_endpoint, src_endpoint]`: on endpoint DNS logs (Sysmon EID 22)
    // where IPs are absent, the reporting host IS the querying `src_endpoint.hostname`!
    if !has_endpoint {
        if let Some(dev) = comp {
            bindings.push(bind(
                "src_endpoint.hostname",
                TransformOp::HostnameGuard {
                    input: Box::new(path_op(dev)),
                },
            ));
        } else if let Some(aid) = fl.find_scalar_leaves_non_sentinel(&["aid", "agentidstring", "deviceid"]) {
            bindings.push(bind("src_endpoint.uid", path_op(aid)));
        }
    }

    let mut status = fl
        .find_scalar_leaves_non_sentinel(&["action", "firewall_rule_action"])
        .map(|a| action_status_rule(path_op(a), true));
    if let Some(fw_gid) = fl.find_scalar_leaves_non_sentinel(&["firewall_rule_group_id"]) {
        bindings.push(bind("firewall_rule.uid", path_op(fw_gid)));
    }

    // Positional DNS CSV enrichment (e.g. Umbrella/DNS-proxy positional CSV:
    // `ts, identity, identities, internal_ip, external_ip, action, qtype, rcode, fqdn., categories`)
    let pos_4003 = fl.positional_columns();
    if pos_4003.len() >= 6 {
        let mut used_cols: HashSet<usize> = HashSet::new();
        if !bindings.iter().any(|b| b.target_path == "rcode") {
            if let Some(&(ci, rcf)) = pos_4003.iter().find(|(_, f)| {
                f.sample_values.iter().any(|v| {
                    matches!(
                        v.trim().to_ascii_uppercase().as_str(),
                        "NOERROR" | "NXDOMAIN" | "SERVFAIL" | "REFUSED" | "FORMERR" | "NOTIMP"
                    )
                })
            }) {
                used_cols.insert(ci);
                bindings.push(bind(
                    "rcode",
                    TransformOp::Uppercase {
                        input: Box::new(path_op(rcf)),
                    },
                ));
            }
        }
        if !bindings.iter().any(|b| b.target_path == "query.type") {
            if let Some(&(ci, qtf)) = pos_4003.iter().find(|(i, f)| {
                !used_cols.contains(i)
                    && f.sample_values.iter().any(|v| {
                        let u = v.trim().to_ascii_uppercase();
                        matches!(
                            u.as_str(),
                            "A" | "AAAA" | "CNAME" | "MX" | "TXT" | "PTR" | "NS" | "SRV" | "SOA" | "HTTPS"
                        ) || u.ends_with("(A)")
                            || u.ends_with("(AAAA)")
                            || u.ends_with("(CNAME)")
                            || u.ends_with("(TXT)")
                            || u.ends_with("(MX)")
                            || u.ends_with("(PTR)")
                            || u.ends_with("(SRV)")
                    })
            }) {
                used_cols.insert(ci);
                bindings.push(bind("query.type", path_op(qtf)));
            }
        }
        if !bindings.iter().any(|b| b.target_path == "query.hostname") {
            if let Some(&(ci, qf)) = pos_4003.iter().find(|(i, f)| {
                !used_cols.contains(i)
                    && !is_ts_shape(f)
                    && f.ip_ratio < 0.5
                    && f.email_ratio < 0.5
                    && (f.domain_ratio >= 0.5
                        || f.sample_values.iter().any(|v| {
                            let t = v.trim();
                            t.ends_with('.') && t.len() >= 4 && !t.contains(' ')
                        }))
            }) {
                used_cols.insert(ci);
                bindings.push(bind(
                    "query.hostname",
                    TransformOp::Lowercase {
                        input: Box::new(path_op(qf)),
                    },
                ));
            }
        }
        let pos_ips: Vec<(usize, &FieldShapeProfile)> = pos_4003
            .iter()
            .copied()
            .filter(|(i, f)| !used_cols.contains(i) && f.ip_ratio >= 0.5 && has_valid_ip_sample(f))
            .collect();
        if !bindings.iter().any(|b| b.target_path == "src_endpoint.ip") {
            if let Some(&(ci, sip)) = pos_ips.first() {
                used_cols.insert(ci);
                bindings.push(bind("src_endpoint.ip", ip_op_for_field(path_op(sip), sip)));
                has_endpoint = true;
            }
        }
        if !bindings.iter().any(|b| b.target_path == "dst_endpoint.ip") {
            if let Some(&(ci, dip)) = pos_ips.get(1) {
                used_cols.insert(ci);
                bindings.push(bind("dst_endpoint.ip", ip_op_for_field(path_op(dip), dip)));
                has_endpoint = true;
            }
        }
        if status.is_none() {
            if let Some(&(ci, af)) = pos_4003.iter().find(|(i, f)| {
                !used_cols.contains(i) && f.outcome_ratio >= 0.5
            }) {
                used_cols.insert(ci);
                status = Some(action_status_rule(path_op(af), true));
            }
        }
        if !bindings.iter().any(|b| b.target_path == "actor.user.email_addr") {
            if let Some(&(ci, ef)) = pos_4003.iter().find(|(i, f)| {
                !used_cols.contains(i) && f.email_ratio >= 0.5
            }) {
                used_cols.insert(ci);
                bindings.push(bind("actor.user.email_addr", path_op(ef)));
                if !bindings.iter().any(|b| b.target_path == "actor.user.name") {
                    bindings.push(bind("actor.user.name", path_op(ef)));
                }
            }
        }
        if !bindings.iter().any(|b| b.target_path == "message") {
            if let Some(&(_, mf)) = pos_4003.iter().rev().find(|(i, f)| {
                !used_cols.contains(i) && !is_ts_shape(f) && f.ip_ratio < 0.5 && f.email_ratio < 0.5
            }) {
                bindings.push(bind("message", path_op(mf)));
            }
        }
    }
    let _ = has_endpoint;

    if let Some(img) = fl.find_leaves_non_sentinel(&["image", "process_path"]) {
        bindings.push(bind(
            "actor.process.name",
            TransformOp::Basename {
                input: Box::new(path_op(img)),
            },
        ));
        bindings.push(bind("actor.process.file.path", path_op(img)));
        bindings.push(bind(
            "actor.process.file.name",
            TransformOp::Basename {
                input: Box::new(path_op(img)),
            },
        ));
    }
    if let Some(pid) = fl.find_leaves_non_sentinel(&["processid", "pid", "process_id"]) {
        bindings.push(bind(
            "actor.process.pid",
            TransformOp::ToInt {
                input: Box::new(path_op(pid)),
            },
        ));
    }
    if let Some(pguid) = fl.find_leaves_non_sentinel(&["processguid"]) {
        bindings.push(bind("actor.process.uid", path_op(pguid)));
    }
    if let Some(u) = fl.find_leaves_non_sentinel(&["user", "username", "user_name"]) {
        bindings.push(bind("actor.user.name", path_op(u)));
    }

    BranchSpec {
        name,
        match_values,
        match_conditions: Vec::new(),
        class_uid: 4003,
        class_name,
        category_uid,
        category_name,
        activity: ActivityRule::Constant {
            activity_id: 1,
            activity_name: "Query".to_string(),
        },
        time,
        status,
        severity_source,
        bindings,
        explicit_profiles: Vec::new(),
    }
}

/// Prose account extraction for auth lines (`for user X`, `invalid user X`, `user=X`,
/// `username input 'X'`, ...). The account may sit in quotes or brackets: pure-ftpd logs
/// `for user [root]` (Wave 6C).
pub(crate) const AUTH_PROSE_USER_RE_STR: &str = r#"(?i)(?:username\s+input\s+|by\s+user\s+|for\s+(?:invalid\s+user\s+|username\s+|user\s+(?:with\s+username\s+input\s+)?)?|invalid\s+user\s+|authenticating\s+user\s+|administrator\s+|by\s+admin\s+|user(?:name)?[=:\s]+)['"\[(<]?(?P<user>[A-Za-z0-9_.@-]+)['"\])>]?"#;

#[allow(clippy::too_many_arguments)]
fn synth_auth_3002(
    cluster: &SubClusterProfile,
    fl: &FieldLookup<'_>,
    name: String,
    match_values: Vec<String>,
    class_name: String,
    category_uid: u32,
    category_name: String,
    time: Option<TransformOp>,
    severity_source: Option<TransformOp>,
) -> BranchSpec {
    let mut bindings = Vec::new();
    let pos_cols = fl.positional_columns();
    if let Some((comp_op, _)) = fl
        .find_leaves_coalesced_op(
            &[
                "computer",
                "computername",
                "computer_name",
                "server_hostname",
                "cluster_name",
                "devname",
                "devicename",
                "hostname",
                "host",
            ],
            true,
        )
        .filter(|(_, f)| is_hostname_guard_compatible(f))
        .or_else(|| fl.find_path_ci_coalesced("properties.devicedetail.displayname"))
        .or_else(|| fl.find_path_ci_coalesced("auth_device.name"))
        .or_else(|| {
            fl.find_path_ci("_envelope.host.name")
                .filter(|f| f.public_etld1_count < 2)
                .map(|f| (path_op(f), f))
        })
    {
        bindings.push(bind("device.hostname", comp_op.clone()));
        bindings.push(bind(
            "dst_endpoint.hostname",
            TransformOp::HostnameGuard {
                input: Box::new(comp_op),
            },
        ));
    }
    if let Some((duid_op, _)) = fl.find_leaves_coalesced_op(&["deviceid", "devid", "server_id"], true) {
        bindings.push(bind("device.uid", duid_op));
    }
    if !bindings.iter().any(|b| b.target_path.starts_with("device.")) {
        if let Some(dname) = fl
            .find_scalar_leaves_non_sentinel(&["device", "device_name"])
            .filter(|f| f.ip_ratio < 0.5)
        {
            bindings.push(bind("device.name", path_op(dname)));
        }
    }
    if bindings.iter().any(|b| {
        matches!(
            b.target_path.as_str(),
            "device.hostname" | "device.ip" | "device.uid" | "device.name" | "device.mac"
        )
    }) {
        if let Some(os) = fl.find_scalar_leaves_non_sentinel(&["operatingsystem", "os_name", "endpoint_os_name", "os"]) {
            bindings.push(bind("device.os.name", path_op(os)));
        }
    }
    if let Some(env_cname) = fl.find_path_ci("_envelope.kubernetes.container.name") {
        bindings.push(bind("container.name", path_op(env_cname)));
    }
    let svc_paths: Vec<Vec<String>> = ["target.0.displayname", "target.0.alternateid"]
        .into_iter()
        .filter_map(|p| fl.find_path_ci(p).map(|f| f.path_segments.clone()))
        .collect();
    if !svc_paths.is_empty() {
        let op = if svc_paths.len() == 1 {
            TransformOp::Path {
                segments: svc_paths[0].clone(),
            }
        } else {
            TransformOp::Coalesce { paths: svc_paths }
        };
        bindings.push(bind("service.name", op));
    } else if let Some((svc_op, _)) = fl
        .find_path_ci_coalesced("application.name")
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &[
                    "appdisplayname",
                    "logonprocessname",
                    "logon_process",
                    "target_app",
                    "auth_target_app",
                    "workload",
                    "service",
                    "appname",
                    "app_name",
                    "sender",
                    "logger",
                    "program",
                    "eventsource",
                ],
                true,
            )
        })
    {
        bindings.push(bind("service.name", svc_op));
    }
    if let Some((svc_uid_op, _)) = fl
        .find_path_ci_coalesced("target.0.id")
        .or_else(|| fl.find_path_ci_coalesced("application.key"))
        .or_else(|| fl.find_leaves_coalesced_op(&["appid", "server_id"], true))
    {
        bindings.push(bind("service.uid", svc_uid_op));
    }

    // Principal: STRICTLY prefer target-role account (`new_logon.account_name`,
    // `account_for_which_logon_failed.account_name`, `TargetUserName`) over SubjectUserName (SEM002!),
    // plus Entra `userPrincipalName`, O365 `UserId`, Duo `user.name`, Okta `actor.alternateId`,
    // CloudTrail `userIdentity.userName`, LEEF `usrName`, OneLogin, Teleport, Grafana, UserData.
    let target_user_pair = fl
        .find_by_ancestor_role(
            ROLE_TARGET,
            ROLE_ACTOR,
            &["account_name", "user_name", "username", "user"],
            true,
        )
        .map(|f| (fl.path_op_coalesced(f), f))
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &[
                    "targetusername",
                    "target_user",
                    "targetuser",
                    "userprincipalname",
                    "duser",
                ],
                true,
            )
        })
        .or_else(|| fl.find_path_ci_coalesced("user.name"))
        .or_else(|| fl.find_path_ci_coalesced("useridentity.username"))
        .or_else(|| fl.find_path_ci_coalesced("actor.alternateid"))
        .or_else(|| fl.find_path_ci_coalesced("actor.displayname"))
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &[
                    "usrname",
                    "xauthuser",
                    "suser",
                    "admin_name",
                    "account_name",
                    "client_username",
                    "username",
                    "user_name",
                    "user",
                    "who",
                    "dn",
                    "uname",
                    "login",
                    "login_name",
                    "account",
                    "principal",
                    "identity",
                    "actor_user_name",
                    "actor_username",
                    "actor_name",
                    "actor_email",
                    "actor",
                    "principal_email",
                    "user_email",
                    "email",
                    "userid",
                    "user_id",
                ],
                true,
            )
        })
        .or_else(|| {
            if fl
                .find_leaves_non_sentinel(&["param3"])
                .is_some_and(|p3| p3.ip_ratio >= 0.5)
            {
                fl.find_leaves_non_sentinel(&["param1"]).map(|f| (path_op(f), f))
            } else {
                None
            }
        })
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(_, f)| f.email_ratio >= 0.5 || f.domain_user_ratio >= 0.5)
                .map(|(_, f)| (path_op(f), *f))
        });
    let target_user = target_user_pair.as_ref().map(|(_, f)| *f);
    if let Some((tu_op, tu)) = target_user_pair {
        if tu.null_rate > 0.0 && matches!(tu_op, TransformOp::Path { .. }) {
            if let Some(fallback_id) = fl
                .find_scalar_leaves_non_sentinel(&["identity", "userdisplayname", "actor_user_name", "login", "uname"])
                .filter(|f| f.path != tu.path)
            {
                bindings.push(bind(
                    "user.name",
                    TransformOp::Coalesce {
                        paths: vec![tu.path_segments.clone(), fallback_id.path_segments.clone()],
                    },
                ));
            } else {
                bindings.push(bind("user.name", tu_op.clone()));
            }
        } else {
            bindings.push(bind("user.name", tu_op.clone()));
        }
        if tu.email_ratio >= 0.5 {
            bindings.push(bind("user.email_addr", tu_op));
        }
    }
    if let Some(uemail) = fl
        .find_scalar_leaves_non_sentinel(&["email"])
        .filter(|e| e.email_ratio >= 0.5 && target_user.is_none_or(|tu| tu.path != e.path))
    {
        bindings.push(bind("user.email_addr", path_op(uemail)));
    }
    if let Some(full_name) = fl
        .find_path_ci("actor.displayname")
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["userdisplayname"]))
        .filter(|dn| target_user.is_none_or(|tu| tu.path != dn.path))
    {
        bindings.push(bind("user.full_name", path_op(full_name)));
    }
    if let Some(td) = fl
        .find_by_ancestor_role(ROLE_TARGET, ROLE_ACTOR, &["account_domain", "domain"], true)
        .or_else(|| {
            fl.find_scalar_leaves_non_sentinel(&[
                "targetdomainname",
                "target_domain",
                "domainname",
                "domain",
                "realm",
            ])
        })
        .or_else(|| {
            if fl
                .find_leaves_non_sentinel(&["param3"])
                .is_some_and(|p3| p3.ip_ratio >= 0.5)
            {
                fl.find_leaves_non_sentinel(&["param2"])
            } else {
                None
            }
        })
    {
        bindings.push(bind("user.domain", path_op(td)));
    }
    if let Some((tsid_op, _)) = fl
        .find_by_ancestor_role(ROLE_TARGET, ROLE_ACTOR, &["security_id", "user_sid", "sid"], true)
        .map(|f| (fl.path_op_coalesced(f), f))
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &[
                    "targetusersid",
                    "user_sid",
                    "user_uid",
                    "userkey",
                    "userid",
                    "user_id",
                    "actor_user_id",
                    "actor_id",
                ],
                true,
            )
        })
        .or_else(|| fl.find_path_ci_coalesced("user.key"))
        .or_else(|| fl.find_path_ci_coalesced("useridentity.arn"))
        .or_else(|| fl.find_path_ci_coalesced("actor.id"))
    {
        bindings.push(bind(
            "user.uid",
            TransformOp::ToString {
                input: Box::new(tsid_op),
            },
        ));
    }
    // Subject user -> actor.user.name ONLY if non-sentinel and distinct from target user
    if let Some(su) = fl
        .find_by_ancestor_role(ROLE_ACTOR, ROLE_TARGET, &["account_name", "user_name"], true)
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["subjectusername", "actor_user", "actor_user_name"]))
        .filter(|su| target_user.is_none_or(|tu| tu.path != su.path))
    {
        bindings.push(bind("actor.user.name", path_op(su)));
    }

    // Source endpoint (prefer Duo `access_device.ip` over `auth_device.ip`, handle mixed IP + `ip:port` cleanly)
    let mut has_src_ip = false;
    let mut src_port_from_ip = false;
    if let Some((ip_op, ip)) = fl
        .find_path_ci_coalesced("access_device.ip")
        .or_else(|| fl.find_path_ci_coalesced("client.ipaddress"))
        .or_else(|| fl.find_path_ci_coalesced("addr.remote"))
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &[
                    "source_network_address",
                    "ipaddress",
                    "ip_address",
                    "who_ip",
                    "http_remoteaddress",
                    "calleripaddress",
                    "sourceipaddress",
                    "actor_ip",
                    "actoripaddress",
                    "originator_ip",
                    "user_ip",
                    "login_ip",
                    "rip",
                    "remip",
                    "ipaddr",
                    "addr_remote",
                    "src_ip",
                    "srcip",
                    "src_addr",
                    "src",
                    "id.orig_h",
                    "id_orig_h",
                    "source_ip",
                    "client_ip",
                    "client_ip_address",
                    "nas_ip_address",
                    "clientip",
                    "client_address",
                    "remote_addr",
                    "remote_address",
                    "remote_ip",
                    "host_ip",
                    "ip",
                    "localaddressip4",
                    "destinationtranslatedaddress",
                ],
                true,
            )
            .filter(|(_, f)| has_valid_ip_sample(f))
        })
        .or_else(|| {
            fl.find_leaves_non_sentinel(&["param3"])
                .filter(|p| p.ip_ratio >= 0.5)
                .map(|f| (path_op(f), f))
        })
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(_, f)| f.ip_ratio >= 0.5 || f.ip_port_ratio >= 0.5)
                .map(|(_, f)| (path_op(f), *f))
        })
    {
        bindings.push(bind("src_endpoint.ip", ip_op_for_field(ip_op.clone(), ip)));
        if ip.ip_port_ratio > 0.0 {
            bindings.push(bind(
                "src_endpoint.port",
                TransformOp::SplitHostPort {
                    input: Box::new(ip_op),
                    part: HostPortPart::Port,
                },
            ));
            src_port_from_ip = true;
        }
        has_src_ip = true;
    }
    if let Some(city) = fl
        .find_path_ci("access_device.location.city")
        .or_else(|| fl.find_path_ci("client.geographicalcontext.city"))
        .or_else(|| fl.find_path_ci("properties.location.city"))
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["geo_city", "client_geo_city"]))
    {
        bindings.push(bind("src_endpoint.location.city", path_op(city)));
    }
    if let Some(country) = fl
        .find_path_ci("access_device.location.country")
        .or_else(|| fl.find_path_ci("client.geographicalcontext.country"))
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["countryorregion", "geo_country", "client_geo_country"]))
    {
        bindings.push(bind("src_endpoint.location.country", path_op(country)));
    }
    if let Some(ua) = fl
        .find_path_ci("client.useragent.rawuseragent")
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["user_agent", "useragent"]))
    {
        bindings.push(bind("http_request.user_agent", fl.path_op_coalesced(ua)));
    }
    if let Some(ws) = fl.find_scalar_leaves_non_sentinel(&[
        "workstationname",
        "workstation",
        "src_host",
        "source_host",
        "client_host",
    ]) {
        bindings.push(bind(
            "src_endpoint.hostname",
            TransformOp::HostnameGuard {
                input: Box::new(path_op(ws)),
            },
        ));
        has_src_ip = true;
    }
    if !src_port_from_ip && has_src_ip {
        if let Some(port) = fl
            .find_scalar_leaves_non_sentinel(&[
                "ipport",
                "src_port",
                "source_port",
                "srcport",
                "client_port",
                "id.orig_p",
                "id_orig_p",
            ])
            .filter(|f| has_non_zero_port_sample(f))
        {
            bindings.push(bind(
                "src_endpoint.port",
                TransformOp::ToInt {
                    input: Box::new(path_op(port)),
                },
            ));
        }
    }
    let mut has_dst_ep = false;
    if let Some((dip_op, dip)) = fl
        .find_leaves_coalesced_op(
            &[
                "lip",
                "dst_ip",
                "dest_ip",
                "destination_ip",
                "destinationip",
                "dst",
                "id.resp_h",
                "id_resp_h",
            ],
            true,
        )
        .filter(|(_, f)| f.ip_ratio >= 0.5)
        .or_else(|| {
            pos_cols
                .iter()
                .filter(|(_, f)| f.ip_ratio >= 0.5 || f.ip_port_ratio >= 0.5)
                .nth(1)
                .map(|(_, f)| (path_op(f), *f))
        })
    {
        bindings.push(bind("dst_endpoint.ip", ip_op_for_field(dip_op, dip)));
        has_dst_ep = true;
    }
    if let Some(dh) = fl
        .find_scalar_leaves_non_sentinel(&[
            "server_dns_computer_name",
            "server_nb_computer_name",
            "destinationhostname",
            "dst_host",
        ])
        .filter(|f| is_hostname_guard_compatible(f))
    {
        bindings.push(bind(
            "dst_endpoint.hostname",
            TransformOp::HostnameGuard {
                input: Box::new(path_op(dh)),
            },
        ));
        has_dst_ep = true;
    }
    if has_dst_ep {
        if let Some(dp) = fl
            .find_scalar_leaves_non_sentinel(&[
                "dst_port",
                "dest_port",
                "destination_port",
                "destinationport",
                "id.resp_p",
                "id_resp_p",
            ])
            .filter(|f| has_non_zero_port_sample(f))
        {
            bindings.push(bind(
                "dst_endpoint.port",
                TransformOp::ToInt {
                    input: Box::new(path_op(dp)),
                },
            ));
        }
    }
    let pos_out_field = pos_cols
        .iter()
        .find(|(_, f)| f.outcome_ratio >= 0.5)
        .map(|(_, f)| *f);
    if let Some(pos_out) = pos_out_field {
        bindings.push(bind("status", path_op(pos_out)));
    }
    if let Some(smac) = fl
        .find_scalar_leaves_non_sentinel(&["src_mac", "client_mac", "mac"])
        .filter(|f| has_valid_mac_sample(f))
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(_, f)| {
                    !f.sample_values.is_empty()
                        && f.sample_values.iter().all(|v| {
                            let t = v.trim();
                            (t.len() == 17 && (t.matches(':').count() == 5 || t.matches('-').count() == 5))
                                || (t.len() == 12 && t.bytes().all(|b| b.is_ascii_hexdigit()))
                        })
                })
                .map(|(_, f)| *f)
        })
    {
        bindings.push(bind("src_endpoint.mac", path_op(smac)));
    }
    // Positional CSV/Pipe auth enrichment (e.g. PAN-OS GlobalProtect/System CSV, PingFederate pipe):
    // bind URL, auth protocol, OS (+ version), 2-letter country code, prose message/detail, and hostnames by value shape.
    let mut pos_msg_field: Option<&FieldShapeProfile> = None;
    if !pos_cols.is_empty() {
        if let Some(pos_url) = pos_cols.iter().find(|(_, f)| f.url_ratio >= 0.5).map(|(_, f)| *f) {
            bindings.push(bind("http_request.url.url_string", path_op(pos_url)));
        }
        if let Some(pos_proto) = pos_cols
            .iter()
            .find(|(_, f)| {
                !f.sample_values.is_empty()
                    && f.sample_values.iter().any(|v| {
                        matches!(
                            v.to_ascii_uppercase().as_str(),
                            "SAML" | "SAML20" | "LDAP" | "LDAPS" | "OIDC" | "OAUTH" | "OAUTH2"
                                | "KERBEROS" | "RADIUS" | "CERTIFICATE" | "NTLM" | "MFA"
                        )
                    })
            })
            .map(|(_, f)| *f)
        {
            bindings.push(bind("auth_protocol", path_op(pos_proto)));
        }
        if let Some((os_idx, pos_os)) = pos_cols
            .iter()
            .find(|(_, f)| {
                f.sample_values.iter().any(|v| {
                    let vl = v.to_ascii_lowercase();
                    vl.starts_with("macos")
                        || vl.starts_with("windows ")
                        || vl.starts_with("linux")
                        || vl.starts_with("ubuntu")
                        || vl.starts_with("ios ")
                        || vl.starts_with("android")
                })
            })
            .copied()
        {
            bindings.push(bind("device.os.name", path_op(pos_os)));
            // If immediately preceded by a short OS family column (e.g. `Mac`, `Windows`, `Linux`),
            // or followed by a version string (e.g. `macOS 15.1`, `Windows 11`), bind `device.os.version`.
            if let Some((_, pos_os_v)) = pos_cols.iter().find(|(i, f)| {
                *i == os_idx + 1
                    && f.ip_ratio < 0.5
                    && f.sample_values.iter().any(|v| {
                        let vl = v.to_ascii_lowercase();
                        (vl.contains("macos") || vl.contains("windows") || vl.contains("ubuntu") || vl.contains("linux"))
                            && v.bytes().any(|b| b.is_ascii_digit())
                    })
            }) {
                bindings.push(bind("device.os.version", path_op(pos_os_v)));
            }
        }
        if let Some(pos_cc) = pos_cols
            .iter()
            .find(|(_, f)| {
                !f.sample_values.is_empty()
                    && f.sample_values.iter().all(|v| {
                        v.len() == 2 && v.bytes().all(|b| b.is_ascii_uppercase())
                    })
                    && f.sample_values
                        .iter()
                        .any(|v| matches!(v.as_str(), "US" | "GB" | "CA" | "DE" | "FR" | "JP" | "AU" | "NL" | "SG" | "IN" | "IE" | "CH"))
            })
            .map(|(_, f)| *f)
        {
            bindings.push(bind("src_endpoint.location.country", path_op(pos_cc)));
        }
        let pos_prose: Vec<&FieldShapeProfile> = pos_cols
            .iter()
            .filter(|(_, f)| {
                f.ip_ratio < 0.5
                    && f.email_ratio < 0.5
                    && f.url_ratio < 0.5
                    && f.sample_values
                        .iter()
                        .any(|v| v.len() >= 12 && v.contains(' ') && !v.starts_with("20"))
            })
            .map(|(_, f)| *f)
            .collect();
        if let Some(&pos_msg) = pos_prose.last() {
            pos_msg_field = Some(pos_msg);
            bindings.push(bind("message", path_op(pos_msg)));
            if pos_prose.len() >= 2 {
                if let Some(&pos_det) = pos_prose.iter().rev().nth(1) {
                    if pos_det.path != pos_msg.path {
                        bindings.push(bind("status_detail", path_op(pos_det)));
                    }
                }
            }
        }
        let pos_hosts: Vec<&FieldShapeProfile> = pos_cols
            .iter()
            .filter(|(_, f)| {
                f.ip_ratio < 0.5
                    && f.email_ratio < 0.5
                    && f.domain_user_ratio < 0.5
                    && f.url_ratio < 0.5
                    && f.outcome_ratio < 0.5
                    && !f.sample_values.is_empty()
                    && f.sample_values.iter().all(|v| {
                        v.len() >= 5
                            && v.len() <= 32
                            && v.contains('-')
                            && !v.contains(' ')
                            && !v.contains('/')
                            && !v.contains(':')
                            && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
                    })
            })
            .map(|(_, f)| *f)
            .collect();
        if let Some(&src_h) = pos_hosts.first() {
            bindings.push(bind(
                "src_endpoint.hostname",
                TransformOp::HostnameGuard {
                    input: Box::new(path_op(src_h)),
                },
            ));
            let dev_h = pos_hosts.last().copied().unwrap_or(src_h);
            if !bindings.iter().any(|b| b.target_path == "device.hostname") {
                bindings.push(bind(
                    "device.hostname",
                    TransformOp::HostnameGuard {
                        input: Box::new(path_op(dev_h)),
                    },
                ));
            }
            if pos_hosts.len() >= 3 && !bindings.iter().any(|b| b.target_path == "service.name") {
                let svc_h = pos_hosts[pos_hosts.len() - 2];
                if svc_h.path != src_h.path && svc_h.path != dev_h.path {
                    bindings.push(bind("service.name", path_op(svc_h)));
                }
            }
        }
        if !bindings.iter().any(|b| b.target_path == "metadata.uid") {
            if let Some(pos_seq) = pos_cols
                .iter()
                .rev()
                .find(|(idx, f)| {
                    *idx >= 10
                        && f.int_ratio >= 0.8
                        && f.epoch_sec_ratio < 0.5
                        && f.epoch_ms_ratio < 0.5
                        && f.sample_values
                            .iter()
                            .all(|v| v.len() >= 6 && v.len() <= 9 && v.bytes().all(|b| b.is_ascii_digit()))
                })
                .map(|(_, f)| *f)
            {
                bindings.push(bind(
                    "metadata.uid",
                    TransformOp::ToString {
                        input: Box::new(path_op(pos_seq)),
                    },
                ));
            }
        }
    }

    if let Some((ap_op, _)) = fl
        .find_leaves_coalesced_op(
            &[
                "authenticationpackagename",
                "authentication_package",
                "authenticationprovider",
                "authentication_factor_description",
                "otp_device_name",
                "mfa_device_type",
                "mfa_device_name",
                "login_challenge_method",
                "second_factor_type",
                "security_event",
                "login_type",
                "credentialtype",
                "auth_protocol",
                "auth_method",
                "authtype",
                "auth_type",
                "entries_info_moduleclass",
                "moduleclass",
                "requesttype",
                "factor",
                "method",
                "protocol",
                "proto",
            ],
            true,
        )
        .or_else(|| fl.find_by_parent_and_leaf(&["auth"], &["method"]).map(|f| (path_op(f), f)))
    {
        bindings.push(bind("auth_protocol", ap_op.clone()));
        let mut ap_ids = BTreeMap::new();
        ap_ids.insert("ntlm".to_string(), Value::from(1));
        ap_ids.insert("kerberos".to_string(), Value::from(2));
        ap_ids.insert("negotiate".to_string(), Value::from(99));
        ap_ids.insert("openid".to_string(), Value::from(4));
        ap_ids.insert("openid-connect".to_string(), Value::from(4));
        ap_ids.insert("openid_connect".to_string(), Value::from(4));
        ap_ids.insert("oauth".to_string(), Value::from(5));
        ap_ids.insert("saml".to_string(), Value::from(6));
        ap_ids.insert("oidc".to_string(), Value::from(4));
        ap_ids.insert("okta_authentication_provider".to_string(), Value::from(99));
        bindings.push(bind(
            "auth_protocol_id",
            TransformOp::EnumMap {
                input: Box::new(ap_op),
                table: ap_ids,
                default: Value::from(99),
            },
        ));
    }
    if let Some(mfa) = fl.find_leaves_non_sentinel(&[
        "mfaused",
        "mfa_used",
        "mfaauthenticated",
        "is_mfa",
        "is_second_factor",
        "mfa_verified",
        "auth_mfa_verified",
    ]) {
        bindings.push(bind(
            "is_mfa",
            TransformOp::ToBool {
                input: Box::new(path_op(mfa)),
            },
        ));
    }
    if let Some(lt) = fl.find_leaves_non_sentinel(&["logontype", "logon_type"]) {
        bindings.push(bind(
            "logon_type_id",
            TransformOp::ToInt {
                input: Box::new(path_op(lt)),
            },
        ));
        let mut lt_names = BTreeMap::new();
        lt_names.insert("2".to_string(), Value::from("Interactive"));
        lt_names.insert("3".to_string(), Value::from("Network"));
        lt_names.insert("4".to_string(), Value::from("Batch"));
        lt_names.insert("5".to_string(), Value::from("Service"));
        lt_names.insert("7".to_string(), Value::from("Unlock"));
        lt_names.insert("8".to_string(), Value::from("Network Cleartext"));
        lt_names.insert("9".to_string(), Value::from("New Credentials"));
        lt_names.insert("10".to_string(), Value::from("Remote Interactive"));
        lt_names.insert("11".to_string(), Value::from("Cached Interactive"));
        bindings.push(bind(
            "logon_type",
            TransformOp::EnumMap {
                input: Box::new(path_op(lt)),
                table: lt_names,
                default: Value::from("Other"),
            },
        ));
    }
    if let Some((tlid_op, _)) = fl
        .find_by_ancestor_role(ROLE_TARGET, ROLE_ACTOR, &["logon_id"], true)
        .map(|f| (fl.path_op_coalesced(f), f))
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &[
                    "targetlogonid",
                    "externalsessionid",
                    "txid",
                    "session_id",
                    "session_uid",
                    "connection_id",
                    "sid",
                ],
                true,
            )
        })
    {
        bindings.push(bind("session.uid", tlid_op));
    }
    if let Some(lguid) = fl.find_scalar_leaves_non_sentinel(&["logonguid", "logon_guid", "session_uuid"]) {
        let looks_uuid = lguid.sample_values.is_empty()
            || lguid.sample_values.iter().any(|s| {
                let t = s.trim().trim_matches(|c| c == '{' || c == '}');
                (t.len() == 36
                    && t.as_bytes()[8] == b'-'
                    && t.as_bytes()[13] == b'-'
                    && t.as_bytes()[18] == b'-'
                    && t.as_bytes()[23] == b'-'
                    && t.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'))
                    || (t.len() == 32 && t.bytes().all(|b| b.is_ascii_hexdigit()))
            });
        if looks_uuid {
            bindings.push(bind("session.uuid", path_op(lguid)));
        } else if !bindings.iter().any(|b| b.target_path == "session.uid") {
            bindings.push(bind(
                "session.uid",
                TransformOp::ToString {
                    input: Box::new(path_op(lguid)),
                },
            ));
        }
    }
    if let Some(ssid) = fl
        .find_by_ancestor_role(ROLE_ACTOR, ROLE_TARGET, &["security_id", "user_sid"], true)
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["subjectusersid"]))
    {
        bindings.push(bind("actor.user.uid", path_op(ssid)));
    }
    if let Some(sd) = fl
        .find_by_ancestor_role(ROLE_ACTOR, ROLE_TARGET, &["account_domain", "domain"], true)
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["subjectdomainname"]))
    {
        bindings.push(bind("actor.user.domain", path_op(sd)));
    }
    if let Some(slid) = fl
        .find_by_ancestor_role(ROLE_ACTOR, ROLE_TARGET, &["logon_id"], true)
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["subjectlogonid"]))
    {
        bindings.push(bind("actor.session.uid", path_op(slid)));
    }
    if let Some(pname) = fl.find_scalar_leaves_non_sentinel(&["processname", "process_name"]) {
        bindings.push(bind(
            "actor.process.name",
            TransformOp::Basename {
                input: Box::new(path_op(pname)),
            },
        ));
        bindings.push(bind("actor.process.file.path", path_op(pname)));
        bindings.push(bind(
            "actor.process.file.name",
            TransformOp::Basename {
                input: Box::new(path_op(pname)),
            },
        ));
    }
    if let Some(pid) = fl.find_scalar_leaves_non_sentinel(&["process_id", "processid", "procid", "pid"]) {
        bindings.push(bind(
            "actor.process.pid",
            TransformOp::ToInt {
                input: Box::new(path_op(pid)),
            },
        ));
    }
    if let Some(sc) = fl.find_scalar_leaves_non_sentinel(&[
        "substatus",
        "sub_status",
        "statuscode",
        "resultcode",
        "result_code",
        "errorcode",
        "resulttype",
        "code",
        "event_type_id",
        "failure_information_status",
    ]) {
        bindings.push(bind(
            "status_code",
            TransformOp::ToString {
                input: Box::new(path_op(sc)),
            },
        ));
    }
    if let Some(dur) = fl
        .find_scalar_leaves_non_sentinel(&["etime", "duration_ms", "responsetime", "duration"])
        .filter(|f| f.int_ratio >= 0.5 || f.float_ratio >= 0.5)
    {
        bindings.push(bind(
            "duration",
            TransformOp::ToInt {
                input: Box::new(path_op(dur)),
            },
        ));
    }
    if let Some((reason_op, _)) = fl
        .find_path_ci_coalesced("outcome.reason")
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &[
                    "failurereason",
                    "failure_reason",
                    "resultcodename",
                    "result_code_name",
                    "errormessage",
                    "error_message",
                    "error_description",
                    "failure_message",
                    "resultstatusdetail",
                    "resultdescription",
                    "additionaldetails",
                    "error",
                    "err",
                    "reason",
                ],
                true,
            )
        })
    {
        bindings.push(bind("status_detail", reason_op));
    }
    if let Some((msg_op, _)) = fl.find_leaves_coalesced_op(
        &[
            "displaymessage",
            "message",
            "logdesc",
            "msg",
            "resultdescription",
            "failurereason",
            "operation",
            "event",
        ],
        true,
    ) {
        bindings.push(bind("message", msg_op));
    }
    if let Some(acct) = fl.find_scalar_leaves_non_sentinel(&[
        "tenantid",
        "tenant_id",
        "subscription_id",
        "organizationid",
        "organization_id",
        "recipientaccountid",
        "accountid",
        "account_id",
    ]) {
        bindings.push(bind("cloud.account.uid", path_op(acct)));
        let provider = if fl.has_leaf("tenantid")
            || fl.has_leaf("tenant_id")
            || fl.has_leaf("subscription_id")
            || fl.has_leaf("organizationid")
            || fl.has_leaf("workload")
        {
            "Azure"
        } else if fl.has_leaf("awsregion") || fl.has_leaf("recipientaccountid") {
            "AWS"
        } else {
            "Unknown"
        };
        bindings.push(bind(
            "cloud.provider",
            TransformOp::Constant {
                value: Value::String(provider.to_string()),
            },
        ));
    }
    if let Some(reg) = fl.find_scalar_leaves_non_sentinel(&[
        "awsregion",
        "aws_region",
        "cloud_region",
        "region",
    ]) {
        bindings.push(bind("cloud.region", path_op(reg)));
    }
    if let Some(ev_uid) = fl
        .find_scalar_leaves_non_sentinel(&[
            "event_uuid",
            "event_uid",
            "uuid",
            "correlationid",
            "correlation_id",
        ])
        .or_else(|| {
            if fl.has_leaf("awsregion") || fl.has_leaf("recipientaccountid") {
                fl.find_scalar_leaves_non_sentinel(&["eventid"])
            } else {
                None
            }
        })
    {
        bindings.push(bind(
            "metadata.uid",
            TransformOp::ToString {
                input: Box::new(path_op(ev_uid)),
            },
        ));
    }

    // StatusRule: Windows Security / SectionKv EventCode / LEEF event_id OR Entra resultType / O365 ResultStatus / Okta outcome.result
    let eid_is_auth_status = fl
        .find_scalar_leaves_non_sentinel(&["event_id", "eventid", "event_code", "eventcode"])
        .filter(|f| {
            f.sample_values.iter().any(|v| {
                let l = v.to_ascii_lowercase();
                matches!(
                    l.as_str(),
                    "4624" | "4625" | "4634" | "4647" | "4648" | "4771" | "4776" | "authsuccess" | "authfail"
                )
            })
        });
    let mut status = if let Some(eid) = eid_is_auth_status {
        Some(StatusRule {
            source: path_op(eid),
            success_values: vec!["4624", "4634", "4647", "4648", "authsuccess"]
                .into_iter()
                .map(String::from)
                .collect(),
            failure_values: vec!["4625", "4771", "4776", "authfail"]
                .into_iter()
                .map(String::from)
                .collect(),
            emit_disposition: false,
        })
    } else if let Some(cl) = fl.find_path_ci("responseelements.consolelogin") {
        Some(action_status_rule(path_op(cl), false))
    } else if let Some(succ) = fl
        .find_scalar_leaves_non_sentinel(&["success"])
        .filter(|f| f.bool_ratio >= 0.5)
    {
        Some(StatusRule {
            source: path_op(succ),
            success_values: vec!["true".to_string()],
            failure_values: vec!["false".to_string()],
            emit_disposition: false,
        })
    } else if let Some(rt) = fl
        .find_scalar_leaves_non_sentinel(&["resulttype"])
        .filter(|f| f.sample_values.iter().any(|v| v == "0"))
    {
        let mut fail_vals: Vec<String> = rt
            .sample_values
            .iter()
            .filter(|v| v.as_str() != "0")
            .cloned()
            .collect();
        for common in ["50126", "50053", "50074", "50076", "53003", "failure", "failed"] {
            if !fail_vals.iter().any(|v| v == common) {
                fail_vals.push(common.to_string());
            }
        }
        Some(StatusRule {
            source: path_op(rt),
            success_values: vec!["0".to_string(), "success".to_string()],
            failure_values: fail_vals,
            emit_disposition: false,
        })
    } else {
        fl.find_path_ci("outcome.result")
            .or_else(|| {
                fl.find_scalar_leaves_non_sentinel(&[
                    "resultstatus",
                    "result_status",
                    "conditionalaccessstatus",
                    "outcome",
                    "result",
                    "status",
                    "action",
                ])
            })
            .or(pos_out_field)
            .map(|o| action_status_rule(fl.path_op_coalesced(o), false))
    };

    // BP-10b: Named-capture prose extraction for structured Syslog/CSV/JSON auth streams (e.g.
    // OpenSSH sshd, PAM/Proxmox, Authelia, PAN-OS SYSTEM CSV) when structured `user` /
    // `src_endpoint.ip` fields are absent and `message`/`msg` or a positional prose column carries auth text.
    const IP_RE_STR: &str =
        r"(?i)(?:from\s+(?:ip\s+)?|user\s+\S+\s+|(?:rhost|host|src|addr|ip[- ]?address)[:=\s]+)(?P<ip>(?:::ffff:)?(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]+:[0-9a-fA-F:]+)";
    static IP_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let prose_msg_f = fl
        .find_leaves_non_sentinel(&["message", "msg"])
        .or(pos_msg_field);
    if target_user.is_none() {
        if let Some(msg_f) = prose_msg_f {
            // Wave 6C: the account may be bracketed (pure-ftpd "for user [root]"). Without `[` here
            // the optional `user\s+` backtracked and the word "user" itself was captured.
            const USER_RE_STR: &str = AUTH_PROSE_USER_RE_STR;
            const PORT_RE_STR: &str = r"\bport\s+(?P<port>\d{1,5})\b";
            const METHOD_RE_STR: &str =
                r"(?i)(?:Accepted|Failed)\s+(?P<method>[A-Za-z0-9_./-]+)\s+for\b";
            const STATUS_RE_STR: &str =
                r"(?i)\b(?P<res>Accepted|Failed|Invalid|Disconnected|Rejected|Succeeded)\b";
            static USER_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
            static PORT_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
            static METHOD_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
            static STATUS_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();

            let user_re = USER_RE
                .get_or_init(|| regex::Regex::new(USER_RE_STR).expect("valid auth user regex"));
            if msg_f.sample_values.iter().any(|s| user_re.is_match(s)) {
                bindings.push(bind(
                    "user.name",
                    TransformOp::RegexExtract {
                        input: Box::new(path_op(msg_f)),
                        pattern: USER_RE_STR.to_string(),
                        group: "user".to_string(),
                    },
                ));
                if !has_src_ip {
                    let ip_re = IP_RE
                        .get_or_init(|| regex::Regex::new(IP_RE_STR).expect("valid auth ip regex"));
                    if msg_f.sample_values.iter().any(|s| ip_re.is_match(s)) {
                        bindings.push(bind(
                            "src_endpoint.ip",
                            TransformOp::IpGuard {
                                input: Box::new(TransformOp::RegexExtract {
                                    input: Box::new(path_op(msg_f)),
                                    pattern: IP_RE_STR.to_string(),
                                    group: "ip".to_string(),
                                }),
                            },
                        ));
                        has_src_ip = true;
                    }
                }
                let port_re = PORT_RE
                    .get_or_init(|| regex::Regex::new(PORT_RE_STR).expect("valid auth port regex"));
                if msg_f.sample_values.iter().any(|s| port_re.is_match(s)) {
                    bindings.push(bind(
                        "src_endpoint.port",
                        TransformOp::ToInt {
                            input: Box::new(TransformOp::RegexExtract {
                                input: Box::new(path_op(msg_f)),
                                pattern: PORT_RE_STR.to_string(),
                                group: "port".to_string(),
                            }),
                        },
                    ));
                }
                let method_re = METHOD_RE.get_or_init(|| {
                    regex::Regex::new(METHOD_RE_STR).expect("valid auth method regex")
                });
                if msg_f.sample_values.iter().any(|s| method_re.is_match(s)) {
                    bindings.push(bind(
                        "auth_protocol",
                        TransformOp::RegexExtract {
                            input: Box::new(path_op(msg_f)),
                            pattern: METHOD_RE_STR.to_string(),
                            group: "method".to_string(),
                        },
                    ));
                }
                if status.is_none() {
                    let status_re = STATUS_RE.get_or_init(|| {
                        regex::Regex::new(STATUS_RE_STR).expect("valid auth status regex")
                    });
                    if msg_f.sample_values.iter().any(|s| status_re.is_match(s)) {
                        status = Some(StatusRule {
                            source: TransformOp::RegexExtract {
                                input: Box::new(path_op(msg_f)),
                                pattern: STATUS_RE_STR.to_string(),
                                group: "res".to_string(),
                            },
                            success_values: vec!["accepted".to_string(), "succeeded".to_string()],
                            failure_values: vec![
                                "failed".to_string(),
                                "invalid".to_string(),
                                "disconnected".to_string(),
                                "rejected".to_string(),
                            ],
                            emit_disposition: false,
                        });
                    }
                }
            }
        }
    }
    // Even when `user` was already bound structurally (e.g. inline KV `user=root@pam`), extract
    // `rhost=` / `from <ip>` from `message`/`msg` if no source IP has been mapped yet.
    if !has_src_ip {
        if let Some(msg_f) = prose_msg_f {
            let ip_re =
                IP_RE.get_or_init(|| regex::Regex::new(IP_RE_STR).expect("valid auth ip regex"));
            if msg_f.sample_values.iter().any(|s| ip_re.is_match(s)) {
                bindings.push(bind(
                    "src_endpoint.ip",
                    TransformOp::IpGuard {
                        input: Box::new(TransformOp::RegexExtract {
                            input: Box::new(path_op(msg_f)),
                            pattern: IP_RE_STR.to_string(),
                            group: "ip".to_string(),
                        }),
                    },
                ));
            }
        }
    }

    let (activity_id, activity_name) = match cluster.discriminator_value.as_deref() {
        Some("4634" | "4647" | "user.session.end") => (2, "Logoff"),
        _ => (1, "Logon"),
    };

    // Universal Authentication (3002) cross-standard enrichment (Redshift/PG pipe CSV, physical badge
    // access control, SAP SAL/SM20 logon, SSO/TACACS+).
    if !bindings.iter().any(|b| b.target_path == "user.name") {
        if let Some((u, _)) = fl.find_leaves_coalesced_op(&["cardholder_name", "slguser", "user", "username"], true) {
            bindings.push(bind("user.name", u));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "user.uid") {
        if let Some((uid, _)) = fl.find_leaves_coalesced_op(&["badge_id", "iamauthguid"], true) {
            bindings.push(bind("user.uid", TransformOp::ToString { input: Box::new(uid) }));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "user.domain") {
        if let Some((ud, _)) = fl.find_leaves_coalesced_op(&["sysid", "slgclient", "mandt"], true) {
            bindings.push(bind("user.domain", TransformOp::ToString { input: Box::new(ud) }));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "src_endpoint.ip") {
        if let Some((sip, sip_f)) = fl
            .find_leaves_coalesced_op(&["remotehost", "peer_address", "peer_ip"], true)
            .filter(|(_, f)| has_valid_ip_sample(f))
        {
            bindings.push(bind("src_endpoint.ip", ip_op_for_field(sip, sip_f)));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "src_endpoint.hostname") {
        if let Some((sh, _)) = fl
            .find_leaves_coalesced_op(&["slgterm"], true)
            .filter(|(_, f)| is_hostname_guard_compatible(f))
        {
            bindings.push(bind("src_endpoint.hostname", sh));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "src_endpoint.port") {
        if let Some((sp, _)) = fl
            .find_leaves_coalesced_op(&["remoteport"], true)
            .filter(|(_, f)| f.port_ratio >= 0.5 && has_non_zero_port_sample(f))
        {
            bindings.push(bind(
                "src_endpoint.port",
                TransformOp::ToInt { input: Box::new(sp) },
            ));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "device.hostname") {
        if let Some((dh, _)) = fl
            .find_leaves_coalesced_op(&["panel_name", "slghost", "instance", "sysid"], true)
            .filter(|(_, f)| is_hostname_guard_compatible(f))
        {
            bindings.push(bind("device.hostname", dh));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "dst_endpoint.name") {
        if let Some((dn, _)) = fl.find_leaves_coalesced_op(&["reader_name", "terminal"], true) {
            bindings.push(bind("dst_endpoint.name", dn));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "service.name") {
        if let Some((sn, _)) = fl.find_leaves_coalesced_op(&["dbname", "slgtcode", "slgrepna", "program", "tcode", "url"], true) {
            bindings.push(bind("service.name", sn));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "auth_protocol") {
        if let Some((ap, _)) = fl.find_leaves_coalesced_op(&["authmethod", "audit_class", "event_class"], true) {
            bindings.push(bind("auth_protocol", ap));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "status_detail") {
        if let Some((sd, _)) = fl.find_leaves_coalesced_op(
            &["event_subtype", "slgltrm2", "sslcipher", "sslversion", "cmd_line", "event_type"],
            true,
        ) {
            bindings.push(bind("status_detail", sd));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "message") {
        if let Some((mg, _)) = fl.find_leaves_coalesced_op(&["slgdata"], true) {
            bindings.push(bind("message", mg));
        }
    }
    let status = status.or_else(|| {
        fl.find_scalar_leaves_non_sentinel(&["event_type"])
            .filter(|f| {
                f.sample_values.iter().any(|v| {
                    let l = v.to_ascii_lowercase();
                    l.contains("granted") || l.contains("denied") || l.contains("accept") || l.contains("reject")
                })
            })
            .map(|f| StatusRule {
                source: path_op(f),
                success_values: vec![
                    "accessgranted".to_string(),
                    "authaccept".to_string(),
                    "azaccept".to_string(),
                    "validateaccept".to_string(),
                ],
                failure_values: vec![
                    "accessdenied".to_string(),
                    "authreject".to_string(),
                    "azreject".to_string(),
                    "validatereject".to_string(),
                ],
                emit_disposition: false,
            })
    });

    let activity = infer_auth_3002_activity_from_field(fl).unwrap_or(ActivityRule::Constant {
        activity_id,
        activity_name: activity_name.to_string(),
    });

    BranchSpec {
        name,
        match_values,
        match_conditions: Vec::new(),
        class_uid: 3002,
        class_name,
        category_uid,
        category_name,
        activity,
        time,
        status,
        severity_source,
        bindings,
        explicit_profiles: Vec::new(),
    }
}

fn classify_auth_3002_action(val: &str) -> Option<(u32, &'static str)> {
    let lower = val.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    if lower.contains("logout")
        || lower.contains("logoff")
        || lower.contains("signout")
        || lower.contains("sign_out")
        || lower.contains("sign-out")
        || lower.contains("signed_out")
        || lower.contains("disconnect")
    {
        return Some((2, "Logoff"));
    }
    if lower.contains("ticket")
        || lower.contains("token_refresh")
        || lower.contains("refresh_token")
        || lower.contains("tgt")
        || lower.contains("tgs")
    {
        return Some((3, "Authentication Ticket"));
    }
    if lower.contains("login")
        || lower.contains("logon")
        || lower.contains("signin")
        || lower.contains("sign_in")
        || lower.contains("sign-in")
        || lower.contains("signed_in")
        || lower.contains("authenticate")
        || lower.contains("sso_")
    {
        return Some((1, "Logon"));
    }
    None
}

fn infer_auth_3002_activity_from_field(fl: &FieldLookup<'_>) -> Option<ActivityRule> {
    let f = fl
        .find_scalar_leaves_non_sentinel(&[
            "auth_action",
            "action",
            "event_action",
            "event_type",
            "eventtype",
            "eventname",
            "activity",
        ])
        .or_else(|| {
            fl.fields
                .get("type")
                .filter(|f| !f.is_array && !FieldLookup::is_sentinel_only(f))
        })?;
    let mut cases: BTreeMap<String, (u32, String)> = BTreeMap::new();
    let mut distinct_ids: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    for raw in &f.sample_values {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "-" {
            continue;
        }
        if let Some((id, name)) = classify_auth_3002_action(trimmed) {
            cases.insert(trimmed.to_ascii_lowercase(), (id, name.to_string()));
            distinct_ids.insert(id);
        }
    }
    if distinct_ids.len() >= 2 {
        Some(ActivityRule::Mapped {
            source: fl.path_op_coalesced(f),
            cases,
            default_id: 99,
            default_name: "Other".to_string(),
        })
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn synth_application_lifecycle_6002(
    fl: &FieldLookup<'_>,
    name: String,
    match_values: Vec<String>,
    class_name: String,
    category_uid: u32,
    category_name: String,
    time: Option<TransformOp>,
    severity_source: Option<TransformOp>,
    source_type: &str,
    vendor_name: &str,
) -> BranchSpec {
    let mut bindings = Vec::new();
    let mut explicit_profiles = Vec::new();

    // Primary application identity (`application.name` — non-deprecated OCSF 1.9/1.10 attribute).
    if let Some((app_name_op, _)) = fl
        .find_path_ci_coalesced("resource.labels.container_name")
        .or_else(|| fl.find_path_ci_coalesced("resource.labels.service_name"))
        .or_else(|| fl.find_path_ci_coalesced("resource.labels.function_name"))
        .or_else(|| fl.find_path_ci_coalesced("resource.labels.pod_name"))
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &[
                    "scriptname",
                    "script_name",
                    "container_name",
                    "containername",
                    "service_name",
                    "service",
                    "function_name",
                    "functionname",
                    "app_name",
                    "appname",
                    "app",
                    "worker",
                    "component",
                    "logger",
                    "job_name",
                    "pod_name",
                    "podname",
                    "logname",
                    "entrypoint",
                ],
                true,
            )
        })
    {
        bindings.push(bind("application.name", app_name_op));
    }

    if let Some((app_uid_op, _)) = fl
        .find_path_ci_coalesced("resource.labels.pod_name")
        .or_else(|| fl.find_path_ci_coalesced("resource.labels.namespace_name"))
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &[
                    "insertid",
                    "invocation_id",
                    "execution_id",
                    "deployment_id",
                    "container_id",
                    "trace_id",
                    "dispatchnamespace",
                    "entrypoint",
                ],
                true,
            )
        })
    {
        bindings.push(bind(
            "application.uid",
            TransformOp::ToString {
                input: Box::new(app_uid_op),
            },
        ));
    }

    if let Some((app_type_op, _)) = fl
        .find_path_ci_coalesced("resource.type")
        .or_else(|| {
            fl.find_leaves_coalesced_op(&["eventtype", "event_type", "runtime", "stream", "kind"], true)
        })
    {
        bindings.push(bind("application.type", app_type_op));
    }

    if let Some((host_op, hf)) = fl
        .find_path_ci_coalesced("resource.labels.pod_name")
        .or_else(|| fl.find_path_ci_coalesced("resource.labels.cluster_name"))
        .or_else(|| fl.find_leaves_coalesced_op(&["hostname", "host", "node_name", "pod_name", "cluster_name"], true))
    {
        if is_hostname_guard_compatible(hf) {
            bindings.push(bind(
                "application.hostname",
                TransformOp::HostnameGuard {
                    input: Box::new(host_op.clone()),
                },
            ));
            bindings.push(bind(
                "device.hostname",
                TransformOp::HostnameGuard {
                    input: Box::new(host_op),
                },
            ));
        }
    }

    if let Some((region_op, _)) = fl
        .find_path_ci_coalesced("resource.labels.location")
        .or_else(|| fl.find_leaves_coalesced_op(&["region", "location", "zone", "datacenter"], true))
    {
        bindings.push(bind("application.region", region_op.clone()));
        bindings.push(bind("cloud.region", region_op));
    }

    if let Some((proj_op, _)) = fl
        .find_path_ci_coalesced("resource.labels.project_id")
        .or_else(|| fl.find_leaves_coalesced_op(&["project_id", "projectid", "account_id"], true))
    {
        bindings.push(bind("cloud.account.uid", proj_op));
    }

    if bindings.iter().any(|b| b.target_path.starts_with("cloud.")) {
        let provider = infer_fallback_cloud_provider(fl, source_type, vendor_name);
        bindings.push(bind(
            "cloud.provider",
            TransformOp::Constant {
                value: Value::String(provider),
            },
        ));
        explicit_profiles.push("cloud".to_string());
    }

    if let Some((dur_op, _)) = fl
        .find_leaves_coalesced_op(
            &[
                "walltimems",
                "wall_time_ms",
                "duration_ms",
                "duration",
                "cputimems",
                "cpu_time_ms",
                "elapsed_ms",
                "latency_ms",
            ],
            true,
        )
        .filter(|(_, f)| f.int_ratio >= 0.5 || f.float_ratio >= 0.5)
    {
        bindings.push(bind(
            "duration",
            TransformOp::ToInt {
                input: Box::new(dur_op),
            },
        ));
    }

    if let Some((msg_op, _)) = fl.find_leaves_coalesced_op(
        &[
            "textpayload",
            "message",
            "msg",
            "log",
            "summary",
            "description",
            "detail",
            "body",
        ],
        true,
    ) {
        bindings.push(bind("message", msg_op));
    } else if let Some((entry_op, _)) = fl.find_leaves_coalesced_op(&["entrypoint", "logname"], true) {
        bindings.push(bind("message", entry_op));
    }

    if let Some((detail_op, _)) = fl.find_leaves_coalesced_op(&["outcome", "reason", "error", "errormessage", "stream"], true) {
        bindings.push(bind("status_detail", detail_op));
    }

    let activity = if let Some((act_op, _)) = fl.find_leaves_coalesced_op(
        &["eventtype", "event_type", "action", "lifecycle_event", "operation", "phase"],
        true,
    ) {
        let mut cases = BTreeMap::new();
        cases.insert("install".to_string(), (1, "Install".to_string()));
        cases.insert("deploy".to_string(), (1, "Install".to_string()));
        cases.insert("remove".to_string(), (2, "Remove".to_string()));
        cases.insert("delete".to_string(), (2, "Remove".to_string()));
        cases.insert("uninstall".to_string(), (2, "Remove".to_string()));
        cases.insert("start".to_string(), (3, "Start".to_string()));
        cases.insert("started".to_string(), (3, "Start".to_string()));
        cases.insert("run".to_string(), (3, "Start".to_string()));
        cases.insert("scheduled".to_string(), (3, "Start".to_string()));
        cases.insert("fetch".to_string(), (3, "Start".to_string()));
        cases.insert("cron".to_string(), (3, "Start".to_string()));
        cases.insert("queue".to_string(), (3, "Start".to_string()));
        cases.insert("invoke".to_string(), (3, "Start".to_string()));
        cases.insert("stop".to_string(), (4, "Stop".to_string()));
        cases.insert("stopped".to_string(), (4, "Stop".to_string()));
        cases.insert("exit".to_string(), (4, "Stop".to_string()));
        cases.insert("terminate".to_string(), (4, "Stop".to_string()));
        cases.insert("restart".to_string(), (5, "Restart".to_string()));
        cases.insert("enable".to_string(), (6, "Enable".to_string()));
        cases.insert("disable".to_string(), (7, "Disable".to_string()));
        cases.insert("update".to_string(), (8, "Update".to_string()));
        cases.insert("upgrade".to_string(), (8, "Update".to_string()));
        ActivityRule::Mapped {
            source: act_op,
            cases,
            default_id: 99,
            default_name: "Other".to_string(),
        }
    } else {
        ActivityRule::Constant {
            activity_id: 99,
            activity_name: "Other".to_string(),
        }
    };

    let status = fl
        .find_leaves_coalesced_op(&["outcome", "status", "result", "state"], true)
        .map(|(src, _)| StatusRule {
            source: src,
            success_values: vec![
                "ok".to_string(),
                "success".to_string(),
                "succeeded".to_string(),
                "healthy".to_string(),
                "running".to_string(),
                "pass".to_string(),
                "passed".to_string(),
                "true".to_string(),
            ],
            failure_values: vec![
                "exception".to_string(),
                "error".to_string(),
                "fail".to_string(),
                "failed".to_string(),
                "failure".to_string(),
                "exceededcpu".to_string(),
                "exceededmemory".to_string(),
                "canceled".to_string(),
                "cancelled".to_string(),
                "timeout".to_string(),
                "false".to_string(),
            ],
            emit_disposition: false,
        });

    BranchSpec {
        name,
        match_values,
        match_conditions: Vec::new(),
        class_uid: 6002,
        class_name,
        category_uid,
        category_name,
        activity,
        time,
        status,
        severity_source,
        bindings,
        explicit_profiles,
    }
}

#[allow(clippy::too_many_arguments)]
fn synth_api_6003(
    fl: &FieldLookup<'_>,
    name: String,
    match_values: Vec<String>,
    class_name: String,
    category_uid: u32,
    category_name: String,
    time: Option<TransformOp>,
    severity_source: Option<TransformOp>,
    source_type: &str,
    vendor_name: &str,
) -> BranchSpec {
    let mut bindings = Vec::new();

    // API operation (coalescing mixed-case variants & nested SaaS/Cloud/OTel operation paths)
    let op_candidates: Vec<Vec<String>> = [
        "event_type._tag",
        "operationname.value",
        "attributes.event.name",
        "attributes.tool_name",
        "metric.name",
        "action.type",
    ]
    .into_iter()
    .filter_map(|p| fl.find_path_ci(p).map(|f| f.path_segments.clone()))
    .collect();
    if let Some((op_tr, _)) = fl
        .find_leaves_coalesced_op(
            &[
                "eventname",
                "eventtypename",
                "actionname",
                "action_name",
                "methodname",
                "method_name",
                "operationname",
                "operation_name",
                "api_operation",
                "operation",
                "joentt",
                "query_kind",
                "call_type",
                "calltype",
                "audit_log_event",
                "audit_action",
                "auditaction",
                "audittype",
                "audit_type",
                "audit_name",
                "auditname",
                "audit_code",
                "auditcode",
                "command_name",
                "commandname",
                "command",
                "subcommand",
                "jobname",
                "trigger",
                "deviceeventclassid",
                "event_action",
                "activityname",
                "activity_name",
                "activity",
                "verb",
                "action",
                "actiontype",
                "eventtype",
                "event_type",
                "event",
                "action_label",
                "actiondescription",
                "metrickind",
                "params_type",
                "eventid",
            ],
            true,
        )
        .or_else(|| fl.find_by_parent_and_leaf(&["operation"], &["name"]).map(|f| (fl.path_op_coalesced(f), f)))
    {
        // When `operationName` mixes scalar strings (7/8) and object `operationName.value` (1/8)
        // (e.g. Azure MonitorActivity), coalesce both paths so 100% of rows emit `api.operation`!
        let final_op = if !op_candidates.is_empty() {
            let mut merged: Vec<Vec<String>> = match op_tr {
                TransformOp::Coalesce { paths } => paths,
                TransformOp::Path { segments } => vec![segments],
                other => {
                    bindings.push(bind("api.operation", other));
                    Vec::new()
                }
            };
            if !merged.is_empty() {
                for cand in &op_candidates {
                    if !merged.contains(cand) && merged.len() < 6 {
                        merged.push(cand.clone());
                    }
                }
                if merged.len() > 1 {
                    Some(TransformOp::Coalesce { paths: merged })
                } else {
                    Some(TransformOp::Path {
                        segments: merged.remove(0),
                    })
                }
            } else {
                None
            }
        } else {
            Some(op_tr)
        };
        if let Some(op_final) = final_op {
            bindings.push(bind("api.operation", op_final));
        }
    } else if !op_candidates.is_empty() {
        let op_final = if op_candidates.len() == 1 {
            TransformOp::Path {
                segments: op_candidates[0].clone(),
            }
        } else {
            TransformOp::Coalesce {
                paths: op_candidates,
            }
        };
        bindings.push(bind("api.operation", op_final));
    } else if let Some(top_type_or_name) = fl
        .fields
        .get("type")
        .or_else(|| fl.fields.get("name"))
        .filter(|f| !f.is_array && !FieldLookup::is_sentinel_only(f))
    {
        let mut paths = vec![top_type_or_name.path_segments.clone()];
        if top_type_or_name.null_rate > 0.0 {
            for alt in ["name", "type"] {
                if let Some(af) = fl
                    .fields
                    .get(alt)
                    .filter(|f| f.path != top_type_or_name.path && !f.is_array && !FieldLookup::is_sentinel_only(f))
                {
                    if !paths.contains(&af.path_segments) {
                        paths.push(af.path_segments.clone());
                    }
                }
            }
        }
        let op_final = if paths.len() > 1 {
            TransformOp::Coalesce { paths }
        } else {
            path_op(top_type_or_name)
        };
        bindings.push(bind("api.operation", op_final));
    } else if fl.fields.values().any(|f| {
        f.path_segments
            .iter()
            .any(|s| s.eq_ignore_ascii_case("LogFileCleared"))
    }) {
        bindings.push(bind(
            "api.operation",
            TransformOp::Constant {
                value: Value::String("LogFileCleared".to_string()),
            },
        ));
    } else if let Some(fallback_f) = fl.find_leaves_filtered(&["name", "type"], |f| {
        if f.is_array || FieldLookup::is_sentinel_only(f) {
            return false;
        }
        if f.path_segments.len() >= 2 {
            let parent = f.path_segments[f.path_segments.len() - 2].to_ascii_lowercase();
            if matches!(
                parent.as_str(),
                "actor"
                    | "user"
                    | "device"
                    | "source"
                    | "src"
                    | "dst"
                    | "destination"
                    | "target"
                    | "target_user"
                    | "resource"
                    | "principal"
                    | "identity"
                    | "token"
                    | "credential"
                    | "project"
                    | "workplace"
                    | "config"
            ) {
                return false;
            }
        }
        true
    }) {
        bindings.push(bind("api.operation", fl.path_op_coalesced(fallback_f)));
    }

    if let Some((svc_op, _)) = fl
        .find_path_ci_coalesced("resource.attributes.service.name")
        .or_else(|| fl.find_path_ci_coalesced("id.applicationname"))
        .or_else(|| fl.find_path_ci_coalesced("properties.servicetype"))
        .or_else(|| fl.find_path_ci_coalesced("event_category._tag"))
        .or_else(|| fl.find_path_ci_coalesced("scope.name"))
        .or_else(|| {
            fl.find_leaves_filtered(
                &[
                    "eventsource",
                    "workload",
                    "servicename",
                    "gateway_id",
                    "gatewayid",
                    "api_service",
                    "service",
                    "datasource",
                    "monitoringplan",
                    "jopgm",
                    "jojob",
                    "modelid",
                    "category_type",
                    "source_type",
                    "event_category",
                    "resourceproduct",
                    "org",
                    "object",
                    "channel",
                ],
                |f| {
                    !f.is_array
                        && !FieldLookup::is_sentinel_only(f)
                        && !f.path_segments.first().is_some_and(|s| {
                            matches!(
                                s.to_ascii_lowercase().as_str(),
                                "ai_capability" | "ai_model" | "ai_agent" | "mcp"
                            )
                        })
                },
            )
            .map(|f| (fl.path_op_coalesced(f), f))
        })
        .or_else(|| fl.find_by_parent_and_leaf(&["operation"], &["service"]).map(|f| (fl.path_op_coalesced(f), f)))
    {
        bindings.push(bind("api.service.name", svc_op));
    }
    if let Some((dev_op, _)) = fl
        .find_path_ci_coalesced("resource.attributes.host.name")
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &["computer", "computername", "devicename", "system_name", "hostname"],
                true,
            )
        })
        .filter(|(_, f)| f.public_etld1_count < 2)
    {
        bindings.push(bind("device.hostname", dev_op));
    }

    // Cloud / Organization context (AWS / GCP / Azure / SaaS Tenant / Org)
    let mut has_cloud = false;
    if let Some((acct_op, _)) = fl
        .find_path_ci_coalesced("properties.accountname")
        .or_else(|| fl.find_path_ci_coalesced("id.customerid"))
        .or_else(|| fl.find_path_ci_coalesced("context.location.id"))
        .or_else(|| fl.find_path_ci_coalesced("account.id"))
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &[
                    "recipientaccountid",
                    "accountid",
                    "project_id",
                    "tenant",
                    "tenantid",
                    "organization_id",
                    "organizationid",
                    "orgid",
                    "cloud_account",
                    "account_id",
                    "configurationid",
                ],
                true,
            )
        })
    {
        bindings.push(bind("cloud.account.uid", acct_op));
        has_cloud = true;
    }
    if let Some((reg_op, _)) = fl
        .find_path_ci_coalesced("origin.geo_location.region")
        .or_else(|| fl.find_leaves_coalesced_op(&["awsregion", "region", "cloud_region", "location"], true))
        .or_else(|| fl.find_by_parent_and_leaf(&["target"], &["region"]).map(|f| (fl.path_op_coalesced(f), f)))
    {
        bindings.push(bind("cloud.region", reg_op));
        has_cloud = true;
    }
    if let Some(z) = fl.find_scalar_leaves_non_sentinel(&["zone"]) {
        bindings.push(bind("cloud.zone", path_op(z)));
        has_cloud = true;
    }
    if has_cloud {
        let is_aws = fl.has_leaf("awsregion")
            || fl.has_leaf("recipientaccountid")
            || fl.has_leaf("modelid")
            || fl
                .find_leaves_non_sentinel(&["eventsource"])
                .is_some_and(|s| {
                    s.sample_values
                        .iter()
                        .any(|v| v.to_ascii_lowercase().contains("amazonaws"))
                });
        // Require genuine GCP markers rather than bare `project.id`/`project_id` so
        // non-GCP SaaS apps (e.g. Doppler, GitLab, Sentry, Supabase) aren't mislabeled GCP.
        let is_gcp = fl.find_path_ci("resource.labels.project_id").is_some()
            || fl.find_path_ci("resource.project").is_some()
            || fl.has_leaf("protopayload")
            || fl.has_leaf("notificationconfigname")
            || fl.has_leaf("ancestors")
            || fl
                .find_leaves_non_sentinel(&["servicename", "logname"])
                .is_some_and(|s| {
                    s.sample_values
                        .iter()
                        .any(|v| v.to_ascii_lowercase().contains("googleapis"))
                });
        let is_azure = fl.has_leaf("tenantid")
            || fl.has_leaf("organizationid")
            || fl.has_leaf("workload")
            || fl
                .find_leaves_non_sentinel(&["resourceid"])
                .is_some_and(|s| {
                    s.sample_values
                        .iter()
                        .any(|v| v.to_ascii_lowercase().contains("/subscriptions/") || v.contains("/providers/Microsoft."))
                });
        let prov = if is_aws {
            "AWS".to_string()
        } else if is_gcp {
            "GCP".to_string()
        } else if is_azure {
            "Azure".to_string()
        } else {
            infer_fallback_cloud_provider(fl, source_type, vendor_name)
        };
        bindings.push(bind(
            "cloud.provider",
            TransformOp::Constant {
                value: Value::String(prov),
            },
        ));
    }

    // Source endpoint (required on 6003; handles IP, hostname, ip:port mixed, and K8s `sourceIPs[]`)
    if let Some((sip_op_raw, sip)) = fl
        .find_path_ci_coalesced("client.ipaddress")
        .or_else(|| fl.find_path_ci_coalesced("context.client_ip_address"))
        .or_else(|| fl.find_path_ci_coalesced("context.ip_address"))
        .or_else(|| fl.find_path_ci_coalesced("origin.geo_location.ip_address"))
        .or_else(|| fl.find_path_ci_coalesced("actor.session.ip_address"))
        .or_else(|| fl.find_path_ci_coalesced("actor.ip_address"))
        .or_else(|| fl.find_path_ci_coalesced("receiver.peer_ip"))
        .or_else(|| fl.find_path_ci_coalesced("attributes.server.address"))
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &[
                    "sourceipaddress",
                    "calleripaddress",
                    "callerip",
                    "requester_ip_address",
                    "requester_ip",
                    "sourceips",
                    "actor_ip",
                    "actoripaddress",
                    "originator_ip",
                    "user_ip",
                    "sourceip",
                    "remoteaddress",
                    "remote_addr",
                    "client_address",
                    "ip_address",
                    "ipaddress",
                    "jormtadr",
                    "who_ip",
                    "src_ip",
                    "srcaddr",
                    "src",
                    "source_ip",
                    "client_ip",
                    "client_ip_address",
                    "nas_ip_address",
                    "clientip",
                    "remote_ip",
                    "ip",
                ],
                false,
            )
        })
        .or_else(|| {
            fl.find_leaves_coalesced_op(&["address"], true)
                .filter(|(_, f)| f.ip_ratio >= 0.5 || f.ip_port_ratio >= 0.5)
        })
        .or_else(|| {
            // Shape-based IP fallback for vendor-specific client IP names (e.g. `context.location`).
            fl.find_best_by(|f| {
                if f.is_array || FieldLookup::is_sentinel_only(f) {
                    return 0.0;
                }
                if f.ip_ratio < 0.8 && f.ip_port_ratio < 0.8 {
                    return 0.0;
                }
                let p = f.path.to_ascii_lowercase();
                if p.contains("dst") || p.contains("dest") || p.contains("target") || p.contains("server") {
                    return 0.0;
                }
                10.0 + f.ip_ratio
            })
            .map(|f| (fl.path_op_coalesced(f), f))
        })
    {
        let sip_op = if sip.is_array {
            let mut segs = sip.path_segments.clone();
            segs.push("0".to_string());
            TransformOp::Path { segments: segs }
        } else {
            sip_op_raw
        };
        bindings.push(bind("src_endpoint.ip", ip_op_for_field(sip_op.clone(), sip)));
        if sip.ip_port_ratio > 0.0 {
            bindings.push(bind(
                "src_endpoint.port",
                TransformOp::SplitHostPort {
                    input: Box::new(sip_op.clone()),
                    part: HostPortPart::Port,
                },
            ));
        } else if let Some(sp) = fl
            .find_scalar_leaves_non_sentinel(&["client_port", "src_port", "port"])
            .filter(|f| f.port_ratio >= 0.5 || f.int_ratio >= 0.5)
        {
            bindings.push(bind(
                "src_endpoint.port",
                TransformOp::ToInt {
                    input: Box::new(path_op(sp)),
                },
            ));
        }
        if let Some(ch) = fl
            .find_scalar_leaves_non_sentinel(&["client_hostname", "clienthostname"])
            .filter(|f| is_hostname_guard_compatible(f))
        {
            bindings.push(bind(
                "src_endpoint.hostname",
                TransformOp::HostnameGuard {
                    input: Box::new(path_op(ch)),
                },
            ));
        } else if sip.ip_ratio < 0.5 {
            bindings.push(bind(
                "src_endpoint.hostname",
                TransformOp::HostnameGuard {
                    input: Box::new(sip_op),
                },
            ));
        }
    } else if let Some((svc_src, _)) = fl.find_leaves_coalesced_op(
        &[
            "application_name",
            "client_app",
            "clientapp",
            "client_name",
            "origin_service",
        ],
        true,
    ) {
        bindings.push(bind("src_endpoint.svc_name", svc_src));
    }

    if let Some(city) = fl
        .find_path_ci("client.geographicalcontext.city")
        .or_else(|| fl.find_path_ci("origin.geo_location.city"))
        .or_else(|| fl.find_path_ci("actor.session.ip_address_details.city"))
    {
        bindings.push(bind("src_endpoint.location.city", path_op(city)));
    }
    if let Some(country) = fl
        .find_path_ci("client.geographicalcontext.country")
        .or_else(|| fl.find_path_ci("origin.geo_location.country"))
        .or_else(|| fl.find_path_ci("actor.session.ip_address_details.country"))
    {
        bindings.push(bind("src_endpoint.location.country", path_op(country)));
    }
    if let Some((ua_op, _)) = fl
        .find_path_ci_coalesced("client.useragent.rawuseragent")
        .or_else(|| fl.find_path_ci_coalesced("context.user_agent"))
        .or_else(|| fl.find_path_ci_coalesced("context.ua"))
        .or_else(|| fl.find_path_ci_coalesced("actor.session.user_agent"))
        .or_else(|| fl.find_path_ci_coalesced("actor.user_agent"))
        .or_else(|| fl.find_path_ci_coalesced("properties.useragentheader"))
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &["useragent", "user_agent", "callersupplieduseragent"],
                true,
            )
        })
    {
        bindings.push(bind("http_request.user_agent", ua_op));
    }
    if let Some((url_op, uf)) = fl
        .find_path_ci_coalesced("links.0.href")
        .or_else(|| {
            fl.find_leaves_filtered(&["siteurl", "site_url", "url", "uri"], |f| {
                !f.is_array
                    && !FieldLookup::is_sentinel_only(f)
                    && !f.path_segments.first().is_some_and(|s| {
                        matches!(
                            s.to_ascii_lowercase().as_str(),
                            "ai_capability" | "mcp"
                        )
                    })
            })
            .map(|f| (fl.path_op_coalesced(f), f))
        })
    {
        if uf.url_path_ratio >= 0.5 && uf.url_ratio < 0.5 {
            bindings.push(bind("http_request.url.path", url_op));
        } else {
            bindings.push(bind("http_request.url.url_string", url_op));
        }
    }
    if let Some((rid_op, _)) = fl
        .find_path_ci_coalesced("attributes.call_id")
        .or_else(|| fl.find_path_ci_coalesced("attributes.tool_use_id"))
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &[
                    "requestid",
                    "query_id",
                    "clientrequestid",
                    "auditid",
                    "auditlogid",
                    "insertid",
                    "correlationid",
                    "servicerequestid",
                    "eventid",
                    "request_uid",
                    "envelopeid",
                    "gid",
                ],
                true,
            )
        })
        .or_else(|| {
            // Only bind bare `id`/`_id` to `api.request.uid` when top-level or under request/event/audit/header
            // (NEVER steal `gen_ai.agent.id`, `gen_ai.tool.call.id`, `gen_ai.task.id`, `user.id`, etc.!).
            fl.find_leaves_filtered(&["id", "_id"], |f| {
                !f.is_array
                    && !FieldLookup::is_sentinel_only(f)
                    && (f.path_segments.len() == 1
                        || f.path_segments
                            .get(f.path_segments.len().saturating_sub(2))
                            .is_some_and(|parent| {
                                matches!(
                                    parent.to_ascii_lowercase().as_str(),
                                    "request" | "event" | "audit" | "envelope" | "header" | "record" | "api"
                                )
                            }))
            })
            .map(|f| (fl.path_op_coalesced(f), f))
        })
    {
        bindings.push(bind(
            "api.request.uid",
            TransformOp::ToString {
                input: Box::new(rid_op),
            },
        ));
    }
    if let Some((ev_ver_op, _)) = fl
        .find_path_ci_coalesced("resource.attributes.service.version")
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &["eventversion", "apiversion", "api_version", "operationversion"],
                true,
            )
        })
    {
        bindings.push(bind("api.version", ev_ver_op));
    }
    if let Some((rc_op, _)) = fl
        .find_path_ci_coalesced("responsestatus.code")
        .or_else(|| fl.find_path_ci_coalesced("attributes.http.response.status_code"))
        .or_else(|| fl.find_leaves_coalesced_op(&["statuscode"], true).filter(|(_, f)| f.int_ratio >= 0.5))
    {
        bindings.push(bind(
            "api.response.code",
            TransformOp::ToInt {
                input: Box::new(rc_op),
            },
        ));
    }
    if let Some(sc) = fl.find_scalar_leaves_non_sentinel(&["statuscode", "errorcode", "exception_code"]) {
        bindings.push(bind(
            "status_code",
            TransformOp::ToString {
                input: Box::new(fl.path_op_coalesced(sc)),
            },
        ));
    }
    if let Some(dur) = fl
        .find_scalar_leaves_non_sentinel(&["query_duration_ms", "duration_ms", "elapsed_ms"])
        .filter(|f| f.int_ratio >= 0.5)
    {
        bindings.push(bind(
            "duration",
            TransformOp::ToInt {
                input: Box::new(path_op(dur)),
            },
        ));
    }
    if let Some((err_op, _)) = fl.find_leaves_coalesced_op(&["errorcode", "error_code"], true) {
        bindings.push(bind("api.response.error", err_op));
    }
    if let Some((emsg_op, _)) =
        fl.find_leaves_coalesced_op(&["errormessage", "error_message", "error_str"], true)
    {
        bindings.push(bind("api.response.message", emsg_op));
    }
    if let Some((alias_op, _)) = fl
        .find_path_ci_coalesced("account.name")
        .or_else(|| fl.find_leaves_coalesced_op(&["accountalias", "account_name"], true))
    {
        bindings.push(bind("cloud.account.name", alias_op));
    }
    if let Some((akid_op, _)) = fl.find_leaves_coalesced_op(&["accesskeyid", "credential_uid"], true) {
        bindings.push(bind("actor.user.credential_uid", akid_op));
    }
    if let Some(ct) = fl.find_scalar_leaves_non_sentinel(&["callertype", "actor_type"]) {
        bindings.push(bind("actor.user.type", path_op(ct)));
    }
    if let Some(mfa) = fl.find_scalar_leaves_non_sentinel(&["mfaauthenticated"]) {
        bindings.push(bind(
            "actor.session.is_mfa",
            TransformOp::ToBool {
                input: Box::new(path_op(mfa)),
            },
        ));
    }
    if let Some((slid_op, _)) = fl
        .find_path_ci_coalesced("origin.access_method.end_user.session_id")
        .or_else(|| fl.find_path_ci_coalesced("attributes.session.id"))
        .or_else(|| fl.find_leaves_coalesced_op(&["subjectlogonid"], true))
    {
        bindings.push(bind("actor.session.uid", slid_op));
    }
    if let Some(sd) = fl.find_scalar_leaves_non_sentinel(&["subjectdomainname"]) {
        bindings.push(bind("actor.user.domain", path_op(sd)));
    }
    if let Some((cat_op, _)) = fl.find_leaves_coalesced_op(&["eventcategory", "api_group", "apigroup", "category"], true) {
        bindings.push(bind("api.group.name", cat_op));
    }
    if let Some((uacct_op, _)) = fl.find_leaves_coalesced_op(&["accountid"], true) {
        bindings.push(bind("actor.user.account.uid", uacct_op));
    }

    // Actor user (required on 6003): CloudTrail userIdentity.*, Okta actor.alternateId, GitHub actor,
    // GCP principalEmail, Azure caller/identity.claims.name, K8s user.username, Slack/Dropbox/Asana/
    // GSuite/OpenAI/Anthropic/Wiz/Zoom/MongoDB/Netskope/DocuSign/Bedrock!
    let mut user_paths: Vec<Vec<String>> = Vec::new();
    for path in [
        "useridentity.username",
        "useridentity.principalid",
        "useridentity.type",
        "actor.alternateid",
        "actor.displayname",
        "actor.email",
        "actor.email_address",
        "actor.name",
        "actor.user.name",
        "actor.user.email",
        "actor.admin.email",
        "actor.session.user.email",
        "actor.session.user.id",
        "actor.token.name",
        "identity.claims.name",
        "identity.arn",
        "user.username",
        "user.name",
        "performedby.name",
        "created_by.login",
        "created_by.name",
        "serviceaccount.name",
        "data.name",
        "data.email",
        "data.senderemail",
        "attributes.user.email",
        "attributes.user.id",
        "attributes.agent.name",
    ] {
        for f in fl.fields.values().filter(|f| {
            !f.is_array && !FieldLookup::is_sentinel_only(f) && f.path.to_ascii_lowercase() == path
        }) {
            if !user_paths.contains(&f.path_segments) && user_paths.len() < 8 {
                user_paths.push(f.path_segments.clone());
            }
        }
    }
    if !user_paths.is_empty() {
        let transform = if user_paths.len() == 1 {
            TransformOp::Path {
                segments: user_paths.remove(0),
            }
        } else {
            TransformOp::Coalesce { paths: user_paths }
        };
        bindings.push(bind("actor.user.name", transform));
    } else if let Some((u_op, u)) = fl.find_leaves_coalesced_op(
        &[
            "actor_user",
            "actor_name",
            "actor_display_name",
            "actordisplayname",
            "actoremail",
            "actor_email",
            "end_user",
            "enduser",
            "action_by_login",
            "action_by_name",
            "triggered_by",
            "admin_name",
            "operator",
            "actor",
            "principalemail",
            "caller",
            "subjectusername",
            "suser",
            "duser",
            "username",
            "ur_normalized",
            "user",
            "user_email",
            "who",
            "jouser",
            "userid",
            "user_id",
            "callername",
        ],
        true,
    ) {
        bindings.push(bind("actor.user.name", u_op.clone()));
        if u.email_ratio >= 0.5 {
            bindings.push(bind("actor.user.email_addr", u_op));
        }
    }
    if let Some((email_op, _)) = fl
        .find_path_ci_coalesced("actor.alternateid")
        .or_else(|| fl.find_path_ci_coalesced("actor.email"))
        .or_else(|| fl.find_path_ci_coalesced("actor.email_address"))
        .or_else(|| fl.find_path_ci_coalesced("actor.user.email"))
        .or_else(|| fl.find_path_ci_coalesced("actor.session.user.email"))
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &["email", "actoremail", "actor_email", "end_user", "enduser", "operator", "ur_normalized"],
                true,
            )
        })
        .filter(|(_, f)| f.email_ratio >= 0.5)
    {
        bindings.push(bind("actor.user.email_addr", email_op));
    }
    if let Some(full_name) = fl
        .find_path_ci("actor.displayname")
        .or_else(|| fl.find_path_ci("actor.user.display_name"))
        .or_else(|| fl.find_path_ci("created_by.name"))
    {
        bindings.push(bind("actor.user.full_name", path_op(full_name)));
    }

    if let Some((arn_op, _)) = fl
        .find_path_ci_coalesced("useridentity.arn")
        .or_else(|| fl.find_path_ci_coalesced("identity.arn"))
        .or_else(|| fl.find_path_ci_coalesced("user.uid"))
        .or_else(|| fl.find_path_ci_coalesced("user.id"))
        .or_else(|| fl.find_path_ci_coalesced("performedby.id"))
        .or_else(|| fl.find_path_ci_coalesced("created_by.id"))
        .or_else(|| fl.find_path_ci_coalesced("actor.id"))
        .or_else(|| fl.find_path_ci_coalesced("actor.gid"))
        .or_else(|| fl.find_path_ci_coalesced("actor.user_id"))
        .or_else(|| fl.find_path_ci_coalesced("actor.user.id"))
        .or_else(|| fl.find_path_ci_coalesced("actor.session.user.id"))
        .or_else(|| fl.find_path_ci_coalesced("serviceaccount.id"))
        .or_else(|| fl.find_path_ci_coalesced("data.userid"))
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &[
                    "arn",
                    "actor_id",
                    "actorid",
                    "subjectusersid",
                    "principalsubject",
                    "userkey",
                    "user_uid",
                    "userid",
                ],
                true,
            )
        })
    {
        bindings.push(bind(
            "actor.user.uid",
            TransformOp::ToString {
                input: Box::new(arn_op),
            },
        ));
    }

    // Ensure OCSF 6003 required `actor` is bound even on service-only OTel/API telemetry
    // (where no human user is logged — the service/scope itself is `actor.app_name`).
    if !bindings.iter().any(|b| b.target_path.starts_with("actor.")) {
        if let Some((app_op, _)) = fl
            .find_path_ci_coalesced("resource.attributes.service.name")
            .or_else(|| fl.find_path_ci_coalesced("scope.name"))
            .or_else(|| {
                fl.find_leaves_coalesced_op(
                    &["eventsource", "servicename", "applicationname", "service", "object"],
                    true,
                )
            })
        {
            bindings.push(bind("actor.app_name", app_op));
        }
    }

    let res_name_op = fl
        .find_path_ci_coalesced("resource.name")
        .or_else(|| fl.find_path_ci_coalesced("source.name"))
        .or_else(|| fl.find_path_ci_coalesced("objectref.name"))
        .or_else(|| fl.find_path_ci_coalesced("entity.app.name"))
        .or_else(|| fl.find_path_ci_coalesced("entity.workspace.name"))
        .or_else(|| fl.find_path_ci_coalesced("assets.0.display_name"))
        .or_else(|| fl.find_path_ci_coalesced("assets.0.path.contextual"))
        .or_else(|| fl.find_path_ci_coalesced("parameters.doc_title"))
        .or_else(|| fl.find_path_ci_coalesced("properties.objectkey"))
        .or_else(|| fl.find_scalar_or_first_elem(&["tables", "databases"]))
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &[
                    "repo",
                    "repository",
                    "resourcename",
                    "resource_name",
                    "source_label",
                    "modelid",
                    "zonename",
                    "sourcefilename",
                    "source_file_name",
                    "file_name",
                    "folder_path",
                    "what",
                    "joobj",
                    "resource",
                    "objectid",
                    "entity",
                ],
                true,
            )
        })
        .map(|(op, _)| op)
        .or_else(|| fl.find_by_parent_and_leaf(&["target"], &["resource"]).map(path_op))
        .or_else(|| {
            let paths: Vec<Vec<String>> = ["target.0.displayname", "target.0.alternateid", "target.0.id"]
                .into_iter()
                .filter_map(|p| fl.find_path_ci(p).map(|f| f.path_segments.clone()))
                .collect();
            match paths.len() {
                0 => None,
                1 => Some(TransformOp::Path {
                    segments: paths[0].clone(),
                }),
                _ => Some(TransformOp::Coalesce { paths }),
            }
        });
    if let Some(res_name) = res_name_op {
        let mut res_fields = BTreeMap::new();
        res_fields.insert("name".to_string(), res_name);
        if let Some((res_uid_op, _)) = fl
            .find_path_ci_coalesced("resource.gid")
            .or_else(|| fl.find_path_ci_coalesced("resource.id"))
            .or_else(|| fl.find_path_ci_coalesced("source.id"))
            .or_else(|| fl.find_path_ci_coalesced("target.0.id"))
            .or_else(|| fl.find_path_ci_coalesced("parameters.doc_id"))
            .or_else(|| {
                fl.find_leaves_coalesced_op(
                    &[
                        "repo_id",
                        "repository_id",
                        "resourceid",
                        "resource_uid",
                        "source_id",
                        "envelopeid",
                    ],
                    true,
                )
            })
        {
            res_fields.insert(
                "uid".to_string(),
                TransformOp::ToString {
                    input: Box::new(res_uid_op),
                },
            );
        }
        if let Some((res_type_op, _)) = fl
            .find_path_ci_coalesced("resource.resource_type")
            .or_else(|| fl.find_path_ci_coalesced("resource.type"))
            .or_else(|| fl.find_path_ci_coalesced("source.type"))
            .or_else(|| fl.find_path_ci_coalesced("target.0.type"))
            .or_else(|| fl.find_path_ci_coalesced("objectref.resource"))
            .or_else(|| fl.find_path_ci_coalesced("parameters.doc_type"))
            .or_else(|| fl.find_leaves_coalesced_op(&["source_type", "resourcetype", "objecttype"], true))
        {
            res_fields.insert("type".to_string(), res_type_op);
        }
        bindings.push(bind(
            "resources",
            TransformOp::ObjectArray { fields: res_fields },
        ));
    }

    if let Some((reason_op, _)) = fl
        .find_path_ci_coalesced("outcome.reason")
        .or_else(|| fl.find_leaves_coalesced_op(&["statustext", "errorreason", "terminationreason", "joesd"], true))
    {
        bindings.push(bind("status_detail", reason_op));
    }

    if let Some((em_op, _)) = fl
        .find_path_ci_coalesced("event_type.description")
        .or_else(|| fl.find_path_ci_coalesced("action.description"))
        .or_else(|| fl.find_path_ci_coalesced("metric.description"))
        .or_else(|| fl.find_path_ci_coalesced("attributes.full_command"))
        .or_else(|| fl.find_path_ci_coalesced("additional_details.summary"))
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &[
                    "errormessage",
                    "displaymessage",
                    "operation_detail",
                    "change_description",
                    "audit_log_event",
                    "action_description",
                    "actiondescription",
                    "eventdescription",
                    "auditdetails",
                    "slgdata",
                    "details",
                    "detail",
                    "note",
                    "query",
                    "message",
                    "eventtype",
                ],
                true,
            )
        })
    {
        bindings.push(bind("message", em_op));
    }

    // Universal API Activity (6003) cross-standard enrichment: OASIS CADF, OCI Audit, SAP SM20/CDHDR/SAL,
    // IBM z/OS RACF, Sonatype Nexus, Box, Druva, SWIFT AMH, Aware, Cloudian S3, IBM DS8000,
    // Automation Anywhere, Cisco UCM/Unity, NetDocuments, Snipe-IT, WebLogic, AWS Lambda, and
    // Positional CSV hypervisor/enterprise audit (`vmware_vsphere`).
    if !bindings.iter().any(|b| b.target_path == "api.operation") {
        if let Some((op, _)) = fl.find_leaves_coalesced_op(
            &[
                "racf_event",
                "slgtcode",
                "tcode",
                "audit_class",
                "event_class",
                "change_ind",
                "activitytype",
                "auditcategory",
                "action_type",
                "cmd",
                "operation",
                "event_code",
            ],
            true,
        ) {
            bindings.push(bind("api.operation", op));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "api.service.name") {
        if let Some((svc, _)) = fl
            .find_path_ci_coalesced("observer.name")
            .or_else(|| fl.find_path_ci_coalesced("attributes.component.name"))
            .or_else(|| {
                fl.find_leaves_coalesced_op(
                    &[
                        "platform",
                        "component",
                        "componentid",
                        "clientapp",
                        "bucket",
                        "hmc",
                        "source",
                        "sysid",
                        "appname",
                        "server_name",
                        "program",
                    ],
                    true,
                )
            })
        {
            bindings.push(bind("api.service.name", svc));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "actor.user.name") {
        if let Some((au, _)) = fl
            .find_path_ci_coalesced("initiator.name")
            .or_else(|| fl.find_path_ci_coalesced("data.identity.principalname"))
            .or_else(|| fl.find_path_ci_coalesced("admin.username"))
            .or_else(|| {
                fl.find_leaves_coalesced_op(
                    &[
                        "slguser",
                        "insyncusername",
                        "operatorid",
                        "requester",
                        "initiator",
                        "actoremail",
                        "actor_email",
                        "userid",
                    ],
                    true,
                )
            })
        {
            bindings.push(bind("actor.user.name", au));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "actor.user.uid") {
        if let Some((auid, _)) = fl
            .find_path_ci_coalesced("initiator.id")
            .or_else(|| fl.find_path_ci_coalesced("data.identity.principalid"))
            .or_else(|| fl.find_path_ci_coalesced("admin.id"))
        {
            bindings.push(bind(
                "actor.user.uid",
                TransformOp::ToString { input: Box::new(auid) },
            ));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "actor.user.email_addr") {
        if let Some((ae, _)) = fl
            .find_leaves_coalesced_op(&["actoremail", "actor_email", "insyncuseremail", "useremail"], true)
            .filter(|(_, f)| f.email_ratio >= 0.5)
        {
            bindings.push(bind("actor.user.email_addr", ae));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "src_endpoint.ip") {
        if let Some((sip, sip_f)) = fl
            .find_path_ci_coalesced("initiator.host.address")
            .or_else(|| {
                fl.find_leaves_coalesced_op(
                    &["actorip", "actor_ip", "peer_ip", "peer_address", "clientaddress", "remote_ip", "ip"],
                    true,
                )
            })
            .filter(|(_, f)| has_valid_ip_sample(f))
        {
            bindings.push(bind("src_endpoint.ip", ip_op_for_field(sip, sip_f)));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "http_request.user_agent") {
        if let Some((ua, _)) = fl
            .find_path_ci_coalesced("initiator.host.agent")
            .or_else(|| fl.find_leaves_coalesced_op(&["user_agent"], true))
        {
            bindings.push(bind("http_request.user_agent", ua));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "device.hostname") {
        if let Some((dh, _)) = fl
            .find_leaves_coalesced_op(
                &["slghost", "sysname", "lpar", "nodeid", "hostname", "host", "device_hostname"],
                true,
            )
            .filter(|(_, f)| is_hostname_guard_compatible(f))
        {
            bindings.push(bind("device.hostname", TransformOp::HostnameGuard { input: Box::new(dh) }));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "device.os.name") {
        if let Some((dos, _)) = fl.find_leaves_coalesced_op(&["clientos"], true) {
            bindings.push(bind("device.os.name", dos));
            bindings.push(bind(
                "device.os.type_id",
                TransformOp::Constant { value: Value::from(0) },
            ));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "cloud.account.uid") {
        if let Some((ca, _)) = fl
            .find_path_ci_coalesced("data.compartmentid")
            .or_else(|| fl.find_leaves_coalesced_op(&["account", "orgname", "repositoryid", "mandt", "mandant"], true))
        {
            bindings.push(bind(
                "cloud.account.uid",
                TransformOp::ToString { input: Box::new(ca) },
            ));
            if !bindings.iter().any(|b| b.target_path == "cloud.provider") {
                let prov = infer_fallback_cloud_provider(fl, source_type, vendor_name);
                bindings.push(bind(
                    "cloud.provider",
                    TransformOp::Constant { value: Value::String(prov) },
                ));
            }
        }
    }
    if !bindings.iter().any(|b| b.target_path == "cloud.zone") {
        if let Some((cz, _)) = fl
            .find_path_ci_coalesced("data.availabilitydomain")
            .or_else(|| fl.find_leaves_coalesced_op(&["environmentname"], true))
        {
            bindings.push(bind("cloud.zone", cz));
            if !bindings.iter().any(|b| b.target_path == "cloud.provider") {
                let prov = infer_fallback_cloud_provider(fl, source_type, vendor_name);
                bindings.push(bind(
                    "cloud.provider",
                    TransformOp::Constant { value: Value::String(prov) },
                ));
            }
        }
    }
    if !bindings.iter().any(|b| b.target_path == "resources") {
        if let Some((rn, _)) = fl
            .find_path_ci_coalesced("target.name")
            .or_else(|| fl.find_path_ci_coalesced("source.item_name"))
            .or_else(|| fl.find_path_ci_coalesced("attributes.repository.name"))
            .or_else(|| fl.find_path_ci_coalesced("item.name"))
            .or_else(|| fl.find_path_ci_coalesced("target.id"))
            .or_else(|| {
                fl.find_leaves_coalesced_op(
                    &[
                        "targetresource",
                        "target_resource",
                        "resourceaccessed",
                        "documentname",
                        "objectname",
                        "key",
                        "target",
                        "profilename",
                        "bicsender",
                        "tabname",
                        "scanned_object",
                    ],
                    true,
                )
            })
        {
            let mut rf = BTreeMap::new();
            rf.insert("name".to_string(), rn);
            if let Some((ru, _)) = fl
                .find_path_ci_coalesced("target.id")
                .or_else(|| fl.find_path_ci_coalesced("source.item_id"))
                .or_else(|| fl.find_path_ci_coalesced("item.id"))
                .or_else(|| fl.find_leaves_coalesced_op(&["documentid", "objectid", "changenr", "cabinetid"], true))
            {
                rf.insert("uid".to_string(), TransformOp::ToString { input: Box::new(ru) });
            }
            if let Some((rt, _)) = fl
                .find_path_ci_coalesced("target.typeuri")
                .or_else(|| fl.find_path_ci_coalesced("source.item_type"))
                .or_else(|| fl.find_path_ci_coalesced("item.type"))
                .or_else(|| {
                    fl.find_leaves_coalesced_op(
                        &["resource_class", "objectclas", "messagetype", "attributes.format"],
                        true,
                    )
                })
            {
                rf.insert("type".to_string(), rt);
            }
            bindings.push(bind("resources", TransformOp::ObjectArray { fields: rf }));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "api.request.uid") {
        if let Some((rid, _)) = fl
            .find_path_ci_coalesced("data.eventgroupingid")
            .or_else(|| fl.find_leaves_coalesced_op(&["request_id", "requestid", "uetr", "changenr"], true))
        {
            bindings.push(bind("api.request.uid", TransformOp::ToString { input: Box::new(rid) }));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "api.response.code") {
        if let Some((rc, _)) = fl
            .find_path_ci_coalesced("reason.reasoncode")
            .or_else(|| fl.find_leaves_coalesced_op(&["http_status"], true))
            .filter(|(_, f)| f.int_ratio >= 0.5)
        {
            bindings.push(bind(
                "api.response.code",
                TransformOp::ToInt { input: Box::new(rc) },
            ));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "status_detail") {
        if let Some((sd, _)) = fl
            .find_path_ci_coalesced("reason.reasontype")
            .or_else(|| {
                fl.find_leaves_coalesced_op(
                    &[
                        "access_requested",
                        "eventstate",
                        "eventstatus",
                        "context",
                        "verdict",
                        "fname",
                        "bicreceiver",
                    ],
                    true,
                )
            })
        {
            bindings.push(bind("status_detail", sd));
        }
    }
    // Positional CSV bindings for 6003 (e.g. VMware vCenter `vpxd-audit` CSV:
    // `ts,EventType,severity,domain\user,ip,datacenter,esxi_host,vm_name,message`)
    let mut pos_6003: Vec<(usize, &FieldShapeProfile)> = fl
        .fields
        .values()
        .filter_map(|f| {
            f.leaf_name
                .strip_prefix("col_")
                .and_then(|n| n.parse::<usize>().ok())
                .filter(|_| !FieldLookup::is_sentinel_only(f))
                .map(|i| (i, f))
        })
        .collect();
    if pos_6003.len() >= 4 {
        pos_6003.sort_by_key(|(i, _)| *i);
        let mut used_cols: HashSet<usize> = HashSet::new();
        if !bindings.iter().any(|b| b.target_path == "actor.user.name") {
            if let Some(&(ci, uf)) = pos_6003
                .iter()
                .find(|(_, f)| f.domain_user_ratio >= 0.5 || f.email_ratio >= 0.5)
            {
                used_cols.insert(ci);
                bindings.push(bind("actor.user.name", path_op(uf)));
            }
        }
        if !bindings.iter().any(|b| b.target_path == "src_endpoint.ip") {
            if let Some(&(ci, ipf)) = pos_6003
                .iter()
                .find(|(i, f)| !used_cols.contains(i) && f.ip_ratio >= 0.5)
            {
                used_cols.insert(ci);
                bindings.push(bind("src_endpoint.ip", ip_op_for_field(path_op(ipf), ipf)));
            }
        }
        if !bindings.iter().any(|b| b.target_path == "api.operation") {
            if let Some(&(ci, opf)) = pos_6003.iter().find(|(i, f)| {
                !used_cols.contains(i)
                    && !is_ts_shape(f)
                    && f.ip_ratio < 0.5
                    && f.int_ratio < 0.5
                    && f.domain_ratio < 0.5
                    && f.sample_values.iter().any(|v| {
                        let t = v.trim();
                        !t.is_empty()
                            && !t.contains(' ')
                            && !matches!(t.to_ascii_lowercase().as_str(), "info" | "warn" | "warning" | "error" | "critical" | "debug")
                    })
            }) {
                used_cols.insert(ci);
                bindings.push(bind("api.operation", path_op(opf)));
            }
        }
        if !bindings.iter().any(|b| b.target_path == "device.hostname") {
            if let Some(&(ci, hf)) = pos_6003.iter().find(|(i, f)| {
                !used_cols.contains(i)
                    && f.domain_ratio >= 0.5
                    && is_hostname_guard_compatible(f)
            }) {
                used_cols.insert(ci);
                bindings.push(bind(
                    "device.hostname",
                    TransformOp::HostnameGuard { input: Box::new(path_op(hf)) },
                ));
            }
        }
        if !bindings.iter().any(|b| b.target_path == "message") {
            if let Some(&(ci, mf)) = pos_6003.iter().rev().find(|(i, f)| {
                !used_cols.contains(i) && !is_ts_shape(f) && f.sample_values.iter().any(|v| v.contains(' '))
            }) {
                used_cols.insert(ci);
                bindings.push(bind("message", path_op(mf)));
            }
        }
        if !bindings.iter().any(|b| b.target_path == "resources") {
            if let Some(&(_, rf_p)) = pos_6003.iter().rev().find(|(i, f)| {
                !used_cols.contains(i)
                    && !is_ts_shape(f)
                    && f.ip_ratio < 0.5
                    && f.sample_values.iter().any(|v| {
                        !matches!(v.to_ascii_lowercase().as_str(), "info" | "warn" | "warning" | "error" | "critical" | "debug")
                    })
            }) {
                let mut rf = BTreeMap::new();
                rf.insert("name".to_string(), path_op(rf_p));
                bindings.push(bind("resources", TransformOp::ObjectArray { fields: rf }));
            }
        }
    }

    // Dynamic activity on `readOnly` (true -> Read(2), false -> Update(3)), `operation_type`,
    // K8s `verb`, or CRUD verbs inferred from the bound `api.operation` field samples.
    let activity = if let Some((ro_op, _)) = fl.find_leaves_coalesced_op(&["readonly"], true) {
        let mut cases = BTreeMap::new();
        cases.insert("true".to_string(), (2, "Read".to_string()));
        cases.insert("false".to_string(), (3, "Update".to_string()));
        ActivityRule::Mapped {
            source: ro_op,
            cases,
            default_id: 99,
            default_name: "Other".to_string(),
        }
    } else if let Some((op_type_op, _)) = fl.find_leaves_coalesced_op(&["operation_type", "verb", "actiontype"], true) {
        let mut cases = BTreeMap::new();
        cases.insert("create".to_string(), (1, "Create".to_string()));
        cases.insert("access".to_string(), (2, "Read".to_string()));
        cases.insert("read".to_string(), (2, "Read".to_string()));
        cases.insert("get".to_string(), (2, "Read".to_string()));
        cases.insert("list".to_string(), (2, "Read".to_string()));
        cases.insert("watch".to_string(), (2, "Read".to_string()));
        cases.insert("modify".to_string(), (3, "Update".to_string()));
        cases.insert("update".to_string(), (3, "Update".to_string()));
        cases.insert("patch".to_string(), (3, "Update".to_string()));
        cases.insert("remove".to_string(), (4, "Delete".to_string()));
        cases.insert("delete".to_string(), (4, "Delete".to_string()));
        ActivityRule::Mapped {
            source: op_type_op,
            cases,
            default_id: 99,
            default_name: "Other".to_string(),
        }
    } else if let Some(inferred) = infer_api_6003_activity_from_operation(fl, &bindings, &match_values) {
        inferred
    } else {
        ActivityRule::Constant {
            activity_id: 2,
            activity_name: "Read".to_string(),
        }
    };

    let status = fl
        .find_path_ci_coalesced("outcome.result")
        .or_else(|| fl.find_path_ci_coalesced("responsestatus.status"))
        .or_else(|| fl.find_path_ci_coalesced("status.value"))
        .or_else(|| fl.find_path_ci_coalesced("properties.metricresponsetype"))
        .or_else(|| fl.find_path_ci_coalesced("action.result"))
        .or_else(|| fl.find_path_ci_coalesced("data.authenticationstatus"))
        .or_else(|| fl.find_path_ci_coalesced("attributes.decision"))
        .or_else(|| fl.find_by_parent_and_leaf(&["operation"], &["status"]).map(|f| (fl.path_op_coalesced(f), f)))
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &["resultstatus", "result_status", "resulttype", "actionresult", "status", "outcome", "result"],
                true,
            )
            .filter(|(_, f)| f.outcome_ratio >= 0.5)
        })
        .map(|(op, _)| action_status_rule(op, false))
        .or_else(|| {
            fl.find_path_ci("attributes.success")
                .filter(|f| f.bool_ratio >= 0.5)
                .map(|f| StatusRule {
                    source: path_op(f),
                    success_values: vec!["true".to_string()],
                    failure_values: vec!["false".to_string()],
                    emit_disposition: false,
                })
        });

    BranchSpec {
        name,
        match_values,
        match_conditions: Vec::new(),
        class_uid: 6003,
        class_name,
        category_uid,
        category_name,
        activity,
        time,
        status,
        severity_source,
        bindings,
        explicit_profiles: Vec::new(),
    }
}

fn tokenize_crud_operation(op: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = op.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if !c.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
            continue;
        }
        if c.is_ascii_uppercase() && !cur.is_empty() {
            let prev = chars[i - 1];
            let next_lower = chars.get(i + 1).is_some_and(|n| n.is_ascii_lowercase());
            if prev.is_ascii_lowercase() || prev.is_ascii_digit() || next_lower {
                tokens.push(std::mem::take(&mut cur));
            }
        }
        cur.push(c.to_ascii_lowercase());
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn classify_crud_token(tok: &str) -> Option<(u32, &'static str)> {
    match tok {
        "create" | "created" | "add" | "added" | "insert" | "inserted" | "provision"
        | "provisioned" | "issue" | "issued" | "generate" | "generated" | "register"
        | "registered" | "invite" | "invited" | "enable" | "enabled" | "grant" | "granted"
        | "deploy" | "deployed" | "publish" | "published" | "upload" | "uploaded" | "attach"
        | "attached" | "mint" | "minted" | "post" | "new" => Some((1, "Create")),
        "read" | "get" | "list" | "describe" | "fetch" | "view" | "viewed" | "search"
        | "query" | "select" | "export" | "exported" | "download" | "downloaded" | "inspect"
        | "lookup" | "show" | "head" | "watch" | "poll" | "pull" | "pulled" | "access"
        | "accessed" => Some((2, "Read")),
        "update" | "updated" | "modify" | "modified" | "patch" | "patched" | "edit" | "edited"
        | "set" | "change" | "changed" | "rotate" | "rotated" | "put" | "replace" | "replaced"
        | "rename" | "renamed" | "move" | "moved" | "assign" | "assigned" | "promote"
        | "promoted" | "upgrade" | "upgraded" | "reset" | "write" | "written" | "save"
        | "saved" | "configure" | "configured" | "sync" | "synced" | "rollback" | "restore"
        | "restored" => Some((3, "Update")),
        "delete" | "deleted" | "remove" | "removed" | "revoke" | "revoked" | "destroy"
        | "destroyed" | "drop" | "dropped" | "purge" | "purged" | "disable" | "disabled"
        | "deactivate" | "deactivated" | "terminate" | "terminated" | "cancel" | "canceled"
        | "cancelled" | "unbind" | "unregister" | "unassign" | "archive" | "archived"
        | "expire" | "expired" | "clear" | "cleared" | "detach" | "detached" => {
            Some((4, "Delete"))
        }
        _ => None,
    }
}

pub(crate) fn classify_api_crud_operation(op: &str) -> Option<(u32, &'static str)> {
    let tokens = tokenize_crud_operation(op);
    if tokens.is_empty() {
        return None;
    }
    // Carbon-09 P1-6: single-identifier CamelCase/PascalCase operations (`RevokeGrant`,
    // `DeletePermissionSet`, `DeleteIssue`, `RevokeAccess`) are verb-first, whereas delimited
    // names (`service_token.revoked`, `config.secrets.update`) are resource.verb.
    let trimmed = op.trim();
    let is_single_camelcase_ident = tokens.len() >= 2
        && !trimmed
            .bytes()
            .any(|b| matches!(b, b'.' | b'_' | b'-' | b'/' | b':' | b' ' | b'\t'));
    if is_single_camelcase_ident {
        if let Some(hit) = classify_crud_token(&tokens[0]) {
            return Some(hit);
        }
        if let Some(hit) = classify_crud_token(tokens.last().unwrap()) {
            return Some(hit);
        }
    } else {
        if let Some(hit) = classify_crud_token(tokens.last().unwrap()) {
            return Some(hit);
        }
        if tokens.len() > 1 {
            if let Some(hit) = classify_crud_token(&tokens[0]) {
                return Some(hit);
            }
        }
    }
    if tokens.len() > 2 {
        for tok in tokens[1..tokens.len() - 1].iter().rev() {
            if let Some(hit) = classify_crud_token(tok) {
                return Some(hit);
            }
        }
    }
    None
}

fn infer_api_6003_activity_from_operation(
    fl: &FieldLookup<'_>,
    bindings: &[FieldBinding],
    match_values: &[String],
) -> Option<ActivityRule> {
    let op_binding = bindings.iter().find(|b| b.target_path == "api.operation")?;
    let mut seg_lists: Vec<&[String]> = Vec::new();
    let mut cur_op = &op_binding.transform;
    if let TransformOp::ToString { input } = cur_op {
        cur_op = input.as_ref();
    }
    match cur_op {
        TransformOp::Path { segments } => seg_lists.push(segments.as_slice()),
        TransformOp::Coalesce { paths } => {
            for p in paths {
                seg_lists.push(p.as_slice());
            }
        }
        _ => return None,
    }

    let mut distinct_ops: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for segs in seg_lists {
        for f in fl.fields.values() {
            if f.path_segments.len() == segs.len()
                && f.path_segments
                    .iter()
                    .zip(segs.iter())
                    .all(|(a, b)| a.eq_ignore_ascii_case(b))
            {
                for v in &f.sample_values {
                    let t = v.trim();
                    if !t.is_empty() && t != "-" {
                        distinct_ops.insert(t.to_string());
                    }
                }
            }
        }
    }
    for mv in match_values {
        let t = mv.trim();
        if !t.is_empty() && t != "-" {
            distinct_ops.insert(t.to_string());
        }
    }
    if distinct_ops.is_empty() {
        return None;
    }

    let mut cases: BTreeMap<String, (u32, String)> = BTreeMap::new();
    for op in &distinct_ops {
        if let Some((id, name)) = classify_api_crud_operation(op) {
            cases.insert(op.to_ascii_lowercase(), (id, name.to_string()));
        }
    }
    if cases.is_empty() {
        return None;
    }

    Some(ActivityRule::Mapped {
        source: cur_op.clone(),
        cases,
        default_id: 99,
        default_name: "Other".to_string(),
    })
}

#[allow(clippy::too_many_arguments)]
fn synth_email_4009(
    fl: &FieldLookup<'_>,
    name: String,
    match_values: Vec<String>,
    class_name: String,
    category_uid: u32,
    category_name: String,
    time: Option<TransformOp>,
    severity_source: Option<TransformOp>,
) -> BranchSpec {
    let mut bindings = Vec::new();

    let pos_cols = fl.positional_columns();
    let pos_emails: Vec<&FieldShapeProfile> = pos_cols
        .iter()
        .filter(|(_, f)| f.email_ratio >= 0.5)
        .map(|(_, f)| *f)
        .collect();

    // Sender (`email.from` is scalar `email_t` in OCSF 1.10.0; normalized/envelope preferred over raw RFC-5322 header)
    if let Some((sender_op, _)) = fl
        .find_path_ci_coalesced("data.canonical_message.sender.email")
        .or_else(|| {
            fl.find_by_parent_and_leaf(&["sender"], &["email"])
                .map(|f| (fl.path_op_coalesced(f), f))
        })
        .or_else(|| {
            fl.find_by_ancestor_role(ROLE_TARGET, 0, &["from"], true)
                .map(|f| (fl.path_op_coalesced(f), f))
        })
        .or_else(|| {
            fl.find_scalar_or_first_elem(&[
                "sender",
                "senderaddress",
                "sender_address",
                "sendermailfromaddress",
                "senderfromaddress",
                "env_from",
                "hdr_from",
                "mailfrom",
                "mail_from",
                "smtp_from",
                "envelope_from",
                "fromaddress",
                "from",
                "owner",
            ])
        })
        .or_else(|| {
            fl.find_scalar_leaves_non_sentinel(&["userid"])
                .filter(|f| f.email_ratio >= 0.5)
                .map(|f| (fl.path_op_coalesced(f), f))
        })
        .or_else(|| pos_emails.first().copied().map(|f| (path_op(f), f)))
    {
        bindings.push(bind("email.from", sender_op));
    } else if let Some(hf) = fl.find_scalar_leaves_non_sentinel(&["headerfrom"]) {
        bindings.push(bind(
            "email.from",
            TransformOp::RegexExtract {
                input: Box::new(path_op(hf)),
                pattern: r"(?P<e>[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})".to_string(),
                group: "e".to_string(),
            },
        ));
    }

    // Recipients (`email.to` is array of `email_t` in OCSF 1.10.0)
    let has_email_like = |f: &FieldShapeProfile| -> bool {
        f.email_ratio > 0.0
            || (!f.sample_values.is_empty() && f.sample_values.iter().any(|v| v.contains('@')))
    };
    if let Some(to_f) = fl
        .find_path_ci("data.canonical_message.recipients.0.email")
        .or_else(|| fl.find_path_ci("canonical_message.recipients.0.email"))
        .or_else(|| fl.find_path_ci("recipients.0.email"))
        .or_else(|| fl.find_path_ci("message_info.destination.0.address"))
        .or_else(|| {
            fl.find_leaves_filtered(
                &[
                    "rcpt",
                    "rcpts",
                    "toaddresses",
                    "recipientaddress",
                    "recipient_address",
                    "recipientemailaddress",
                    "env_rcpt",
                    "recipient",
                    "recipients",
                    "rcptto",
                    "rcpt_to",
                    "smtp_to",
                    "envelope_to",
                    "to",
                ],
                |f| !FieldLookup::is_sentinel_only(f) && has_email_like(f),
            )
        })
        .or_else(|| {
            fl.find_scalar_leaves_non_sentinel(&["identity", "arg1"])
                .filter(|f| f.email_ratio >= 0.5)
        })
        .or_else(|| pos_emails.get(1).copied())
    {
        bindings.push(bind("email.to", path_op(to_f)));
    }

    if let Some((subj_op, _)) =
        fl.find_scalar_or_first_elem(&["subject", "message_subject", "messagesubject"])
    {
        bindings.push(bind("email.subject", subj_op));
    }
    let mut mid_path: Option<String> = None;
    if let Some((mid_op, mid_f)) = fl.find_scalar_or_first_elem(&[
        "internetmessageid",
        "networkmessageid",
        "message_id",
        "messageid",
        "msgid",
        "guid",
        "id",
    ]) {
        mid_path = Some(mid_f.path.clone());
        bindings.push(bind(
            "email.message_uid",
            TransformOp::ToString {
                input: Box::new(mid_op),
            },
        ));
    }
    if let Some(guid) = fl
        .find_scalar_leaves_non_sentinel(&["guid", "sid", "aggregateid", "processingid"])
        .filter(|g| mid_path.as_deref() != Some(g.path.as_str()))
    {
        bindings.push(bind("metadata.correlation_uid", path_op(guid)));
    }
    if let Some(sz) = fl
        .find_scalar_leaves_non_sentinel(&[
            "size_bytes",
            "sizebytes",
            "messagesize",
            "message_size",
            "total_bytes",
            "totalbytes",
            "size",
        ])
        .or_else(|| {
            // Positional MTA size column (e.g. Barracuda ESG `col_6 = 18420`, integers >= 256 after email columns)
            if !pos_emails.is_empty() {
                pos_cols
                    .iter()
                    .find(|(idx, f)| {
                        *idx >= 4
                            && f.int_ratio >= 0.8
                            && f.epoch_sec_ratio < 0.5
                            && f.sample_values
                                .iter()
                                .any(|v| v.parse::<u64>().is_ok_and(|n| n >= 256 && n < 1_000_000_000))
                    })
                    .map(|(_, f)| *f)
            } else {
                None
            }
        })
    {
        bindings.push(bind(
            "email.size",
            TransformOp::ToInt {
                input: Box::new(path_op(sz)),
            },
        ));
    }
    if let Some(dev_h) = fl
        .find_scalar_leaves_non_sentinel(&["hostname", "device_hostname"])
        .filter(|f| is_hostname_guard_compatible(f))
    {
        bindings.push(bind(
            "device.hostname",
            TransformOp::HostnameGuard {
                input: Box::new(path_op(dev_h)),
            },
        ));
    }
    if let Some(sip) = fl
        .find_by_ancestor_role(ROLE_SRC, ROLE_DST, &["ip", "ip_address"], true)
        .filter(|f| has_valid_ip_sample(f))
        .or_else(|| {
            fl.find_leaves_filtered(
                &[
                    "senderip",
                    "senderipv4",
                    "original_client_ip",
                    "originalclientip",
                    "clientip",
                    "client_ip",
                    "x_originating_ip",
                    "src_ip",
                    "source_ip",
                    "ip_address",
                ],
                |f| !f.is_array && !FieldLookup::is_sentinel_only(f) && has_valid_ip_sample(f),
            )
        })
        .or_else(|| {
            fl.find_scalar_leaves_non_sentinel(&["ip"])
                .filter(|f| f.ip_ratio >= 0.5 || f.ip_port_ratio >= 0.5)
        })
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(_, f)| f.ip_ratio >= 0.5 || f.ip_port_ratio >= 0.5)
                .map(|(_, f)| *f)
        })
    {
        let sip_op = fl.path_op_coalesced(sip);
        bindings.push(bind("src_endpoint.ip", ip_op_for_field(sip_op.clone(), sip)));
        if sip.ip_port_ratio > 0.0 {
            bindings.push(bind(
                "src_endpoint.port",
                TransformOp::SplitHostPort {
                    input: Box::new(sip_op),
                    part: HostPortPart::Port,
                },
            ));
        }
    }
    if let Some(helo) = fl.find_scalar_leaves_non_sentinel(&["helo", "ehlo"]) {
        bindings.push(bind("smtp_hello", path_op(helo)));
    }
    if let Some(sh) = fl
        .find_by_ancestor_role(ROLE_SRC, ROLE_DST, &["host", "hostname"], true)
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["helo", "ehlo", "originatingserver"]))
    {
        let host_op = if sh.sample_values.iter().any(|v| v.contains(' ')) {
            TransformOp::SplitIndex {
                input: Box::new(path_op(sh)),
                delim: " ".to_string(),
                index: 0,
            }
        } else {
            path_op(sh)
        };
        bindings.push(bind(
            "src_endpoint.hostname",
            TransformOp::HostnameGuard {
                input: Box::new(host_op),
            },
        ));
    }
    if let Some(country) = fl.find_by_ancestor_role(ROLE_SRC, ROLE_DST, &["country"], true) {
        bindings.push(bind("src_endpoint.location.country", path_op(country)));
    }
    if let Some(proto) = fl.find_by_ancestor_role(ROLE_SRC, ROLE_DST, &["protocol", "proto"], true) {
        bindings.push(bind(
            "connection_info.protocol_name",
            TransformOp::Lowercase {
                input: Box::new(path_op(proto)),
            },
        ));
    }
    if let Some(dh) = fl.find_scalar_leaves_non_sentinel(&["organizationname"]) {
        bindings.push(bind(
            "dst_endpoint.hostname",
            TransformOp::HostnameGuard {
                input: Box::new(path_op(dh)),
            },
        ));
    }

    // Email Authentication (SPF / DKIM / DMARC)
    if let Some(spf) = fl
        .find_by_parent_and_leaf(&["spf"], &["result", "status", "disposition"])
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["spf_result", "spf"]))
    {
        bindings.push(bind("email_auth.spf", path_op(spf)));
    }
    if let Some(dkim) = fl
        .find_by_parent_and_leaf(&["dkim", "dkimv"], &["result", "status", "disposition"])
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["dkim_result", "dkim"]))
    {
        bindings.push(bind("email_auth.dkim", path_op(dkim)));
    }
    if let Some(dmarc) = fl
        .find_by_parent_and_leaf(
            &["dmarc"],
            &["filterdresult", "filterd_result", "result", "status", "disposition"],
        )
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["dmarc_result", "dmarc"]))
    {
        bindings.push(bind("email_auth.dmarc", path_op(dmarc)));
    }

    // Email Attachments / MIME Parts (`email.files` + `email.urls`):
    // Only bind real attachment filenames (NEVER fall back to MIME types like `text/html` as a filename),
    // and keep `mime_type`, `size`, and `hashes` strictly pinned to the SAME array element prefix
    // as the chosen filename so hashes from `msgParts[0]` never corrupt `msgParts[1]`!
    let file_name_field = [
        "labeledname",
        "detectedname",
        "filename",
        "file_name",
        "attachment_name",
        "attachmentname",
    ]
    .into_iter()
    .find_map(|cand| fl.find_by_ancestor_role(ROLE_FILE, 0, &[cand], false));
    if let Some(fn_f) = file_name_field {
        let elem_prefix: Option<Vec<String>> = (fn_f.path_segments.len() >= 2)
            .then(|| fn_f.path_segments[..fn_f.path_segments.len() - 1].to_vec());
        let find_same_element = |cands: &[&str]| -> Option<&FieldShapeProfile> {
            if let Some(ref pref) = elem_prefix {
                for &cand in cands {
                    let mut target = pref.clone();
                    target.push(cand.to_string());
                    let dotted = target.join(".");
                    if let Some(f) = fl.find_path_ci(&dotted) {
                        return Some(f);
                    }
                    // Also match normalized leaf under exact same prefix
                    if let Some(f) = fl.fields.values().find(|f| {
                        !f.is_array
                            && !FieldLookup::is_sentinel_only(f)
                            && f.path_segments.len() == pref.len() + 1
                            && f.path_segments[..pref.len()]
                                .iter()
                                .zip(pref.iter())
                                .all(|(a, b)| a.eq_ignore_ascii_case(b))
                            && f.leaf_name == cand
                    }) {
                        return Some(f);
                    }
                }
                None
            } else {
                fl.find_by_ancestor_role(ROLE_FILE, 0, cands, false)
            }
        };

        bindings.push(bind("email.files.name", path_op(fn_f)));
        if let Some(mime) =
            find_same_element(&["labeledmime", "detectedmime", "mime_type", "content_type"])
        {
            bindings.push(bind("email.files.mime_type", path_op(mime)));
        }
        if let Some(fsize) = find_same_element(&[
            "sizedecodedbytes",
            "size_decoded_bytes",
            "sizebytes",
            "file_size",
            "size",
        ]) {
            bindings.push(bind(
                "email.files.size",
                TransformOp::ToInt {
                    input: Box::new(path_op(fsize)),
                },
            ));
        }
        if let Some(sha) = find_same_element(&["sha256", "sha_256"]) {
            bindings.push(bind(
                "email.files.hashes",
                TransformOp::HashEntryArray {
                    input: Box::new(path_op(sha)),
                    algo: HashAlgo::Sha256,
                },
            ));
        } else if let Some(md5) = find_same_element(&["md5"]) {
            bindings.push(bind(
                "email.files.hashes",
                TransformOp::HashEntryArray {
                    input: Box::new(path_op(md5)),
                    algo: HashAlgo::Md5,
                },
            ));
        }
    }
    if let Some(url_f) = fl
        .find_by_ancestor_role(ROLE_FILE, 0, &["url", "uri"], false)
        .filter(|f| f.url_ratio >= 0.5)
        .or_else(|| {
            fl.find_scalar_leaves_non_sentinel(&["threaturl", "threat_url", "url", "uri"])
                .filter(|f| f.url_ratio >= 0.5)
        })
    {
        bindings.push(bind("email.urls.url_string", path_op(url_f)));
    } else if let Some((lnk_op, _)) = fl.find_scalar_or_first_elem(&["links", "urls"]) {
        bindings.push(bind("email.urls.url_string", lnk_op));
    }

    if let Some(org_id) = fl.find_scalar_leaves_non_sentinel(&["organizationid", "tenantid"]) {
        bindings.push(bind("cloud.account.uid", path_op(org_id)));
        bindings.push(bind(
            "cloud.provider",
            TransformOp::Constant {
                value: Value::String(
                    if fl.has_leaf("workload") {
                        "Microsoft"
                    } else {
                        "Unknown"
                    }
                    .to_string(),
                ),
            },
        ));
    }
    if let Some(actor_u) = fl.find_scalar_leaves_non_sentinel(&["userid", "objectid"]) {
        bindings.push(bind("actor.user.name", path_op(actor_u)));
    }
    if let Some(actor_uid) = fl.find_scalar_leaves_non_sentinel(&["userkey"]) {
        bindings.push(bind(
            "actor.user.uid",
            TransformOp::ToString {
                input: Box::new(path_op(actor_uid)),
            },
        ));
    }
    let sd_paths: Vec<Vec<String>> = [
        "filter.quarantine.folder",
        "filter.quarantine.rule",
        "filter.modules.phish.triggeredrule",
        "filter.modules.av.virus",
        "filter.disposition",
    ]
    .into_iter()
    .filter_map(|p| fl.find_path_ci(p).map(|f| f.path_segments.clone()))
    .collect();
    if !sd_paths.is_empty() {
        let sd_op = if sd_paths.len() == 1 {
            TransformOp::Path {
                segments: sd_paths[0].clone(),
            }
        } else {
            TransformOp::Coalesce { paths: sd_paths }
        };
        bindings.push(bind("status_detail", sd_op));
    } else if let Some(sd) = fl
        .find_scalar_leaves_non_sentinel(&[
            "quarantinefolder",
            "quarantinerule",
            "classification",
            "threatstatus",
            "forwardingsmtpaddress",
        ])
        .or_else(|| fl.find_path_ci("threatsinfomap.0.classification"))
        .or_else(|| fl.find_path_ci("data.flagged_rules.0.name"))
    {
        bindings.push(bind("status_detail", path_op(sd)));
    }
    if let Some((msg_op, _)) = fl
        .find_path_ci_coalesced("message_info.description")
        .or_else(|| fl.find_scalar_or_first_elem(&["operation", "message", "subject"]))
    {
        bindings.push(bind("message", msg_op));
    }
    // Universal Workspace/Gmail nested `message_info.*` / `event_info.*` email telemetry enrichment
    if !bindings.iter().any(|b| b.target_path == "email.to") {
        if let Some((dst_op, _)) = fl.find_path_ci_coalesced("message_info.destination.0.address") {
            bindings.push(bind(
                "email.to",
                TransformOp::WrapArray { input: Box::new(dst_op) },
            ));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "email.size") {
        if let Some((sz, _)) = fl
            .find_path_ci_coalesced("message_info.payload_size")
            .filter(|(_, f)| f.int_ratio >= 0.5)
        {
            bindings.push(bind("email.size", TransformOp::ToInt { input: Box::new(sz) }));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "email.files") {
        if let Some((afn, _)) = fl.find_path_ci_coalesced("message_info.attachment.0.file_name") {
            let mut ff = BTreeMap::new();
            ff.insert("name".to_string(), afn);
            ff.insert("type_id".to_string(), TransformOp::Constant { value: Value::from(1) });
            if let Some((asha, _)) = fl
                .find_path_ci_coalesced("message_info.attachment.0.sha256")
                .filter(|(_, f)| f.sha256_ratio >= 0.5)
            {
                ff.insert(
                    "hashes".to_string(),
                    TransformOp::HashEntryArray {
                        input: Box::new(asha),
                        algo: HashAlgo::Sha256,
                    },
                );
            }
            bindings.push(bind("email.files", TransformOp::ObjectArray { fields: ff }));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "protocol_name") {
        if let Some((prot, _)) = fl
            .find_path_ci_coalesced("message_info.connection_info.smtp_tls_cipher")
            .or_else(|| fl.find_path_ci_coalesced("message_info.connection_info.smtp_tls_state"))
        {
            bindings.push(bind("protocol_name", prot));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "status_detail") {
        if let Some((sd, _)) = fl
            .find_path_ci_coalesced("message_info.action_type")
            .or_else(|| fl.find_path_ci_coalesced("event_info.mail_event_type"))
        {
            bindings.push(bind("status_detail", sd));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "duration") {
        if let Some((dur, _)) = fl
            .find_path_ci_coalesced("event_info.elapsed_time_usec")
            .filter(|(_, f)| f.int_ratio >= 0.5)
        {
            bindings.push(bind("duration", TransformOp::ToInt { input: Box::new(dur) }));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "email_auth.dkim_domain") {
        if let Some((ad, _)) = fl.find_path_ci_coalesced("message_info.connection_info.authenticated_domain") {
            bindings.push(bind("email_auth.dkim_domain", ad));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "banner") {
        if let Some((bn, _)) = fl.find_path_ci_coalesced("message_info.source.service") {
            bindings.push(bind("banner", bn));
        }
    }
    if !bindings.iter().any(|b| b.target_path == "is_alert") {
        if let Some((sp, _)) = fl
            .find_path_ci_coalesced("message_info.is_spam")
            .filter(|(_, f)| f.bool_ratio >= 0.5)
        {
            bindings.push(bind("is_alert", TransformOp::ToBool { input: Box::new(sp) }));
        }
    }

    let status = if let Some(rs) = fl.find_scalar_leaves_non_sentinel(&["resultstatus"]) {
        Some(StatusRule {
            source: path_op(rs),
            success_values: vec!["true".to_string(), "succeeded".to_string(), "success".to_string()],
            failure_values: vec!["false".to_string(), "failed".to_string(), "failure".to_string()],
            emit_disposition: false,
        })
    } else if let Some((disp_op, _)) = fl
        .find_path_ci_coalesced("filter.disposition")
        .or_else(|| {
            fl.find_scalar_leaves_non_sentinel(&["disposition", "quarantinerule", "action", "act"])
                .map(|f| (path_op(f), f))
        })
        .or_else(|| fl.find_scalar_or_first_elem(&["actions_taken"]))
        .or_else(|| {
            pos_cols
                .iter()
                .find(|(_, f)| {
                    f.sample_values.iter().any(|v| {
                        matches!(
                            v.to_ascii_lowercase().as_str(),
                            "quarantine" | "blocked" | "reject" | "rejected" | "recv" | "send" | "delivered"
                        )
                    })
                })
                .map(|(_, f)| (path_op(f), *f))
        })
    {
        Some(StatusRule {
            source: disp_op,
            success_values: vec![
                "continue".to_string(),
                "allow".to_string(),
                "delivered".to_string(),
                "pass".to_string(),
                "acc".to_string(),
                "accept".to_string(),
                "accepted".to_string(),
                "recv".to_string(),
                "send".to_string(),
            ],
            failure_values: vec![
                "phish".to_string(),
                "spam".to_string(),
                "malware".to_string(),
                "quarantine".to_string(),
                "discard".to_string(),
                "block".to_string(),
                "reject".to_string(),
                "rej".to_string(),
                "bnc".to_string(),
                "bounce".to_string(),
                "hld".to_string(),
                "hold".to_string(),
            ],
            emit_disposition: true,
        })
    } else {
        None
    };

    let (activity_id, activity_name) = if fl.has_leaf("phishscore")
        || fl.has_leaf("quarantinerule")
        || fl.find_path_ci("filter.disposition").is_some()
    {
        (3, "Scan")
    } else {
        (2, "Receive")
    };

    BranchSpec {
        name,
        match_values,
        match_conditions: Vec::new(),
        class_uid: 4009,
        class_name,
        category_uid,
        category_name,
        activity: ActivityRule::Constant {
            activity_id,
            activity_name: activity_name.to_string(),
        },
        time,
        status,
        severity_source,
        bindings,
        explicit_profiles: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn synth_device_inventory_5001(
    fl: &FieldLookup<'_>,
    name: String,
    match_values: Vec<String>,
    class_name: String,
    category_uid: u32,
    category_name: String,
    time: Option<TransformOp>,
    severity_source: Option<TransformOp>,
) -> BranchSpec {
    let mut bindings = Vec::new();
    bindings.push(bind(
        "device.type_id",
        TransformOp::Constant {
            value: Value::from(0),
        },
    ));
    if let Some((duid_op, _)) = fl.find_leaves_coalesced_op(
        &[
            "udid",
            "deviceid",
            "device_id",
            "endpoint_id",
            "instanceid",
            "hostid",
            "asset_id",
            "sys_id",
            "resourceid",
            "id",
        ],
        true,
    ) {
        bindings.push(bind(
            "device.uid",
            TransformOp::ToString {
                input: Box::new(duid_op),
            },
        ));
    }
    if let Some((dname_op, _)) = fl.find_leaves_coalesced_op(
        &[
            "devicename",
            "device_name",
            "asset_name",
            "node_name",
            "computer_name",
            "computername",
            "machinename",
            "name",
        ],
        true,
    ) {
        bindings.push(bind("device.name", dname_op));
    }
    if let Some((dh_op, _)) = fl
        .find_leaves_coalesced_op(
            &[
                "fqdn",
                "hostname",
                "privatednsname",
                "publicdnsname",
                "node_name",
                "devicename",
                "device_name",
                "computer_name",
                "host",
            ],
            true,
        )
        .filter(|(_, f)| is_hostname_guard_compatible(f))
    {
        bindings.push(bind(
            "device.hostname",
            TransformOp::HostnameGuard {
                input: Box::new(dh_op),
            },
        ));
    }
    if let Some((dip_op, dip_f)) = fl
        .find_path_ci_coalesced("lastknownnetwork.0.ipaddress")
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &[
                    "primary_ip_address",
                    "ip_address",
                    "ipaddress",
                    "privateipaddress",
                    "publicipaddress",
                    "node_ip",
                    "device_ip",
                    "ip",
                ],
                false,
            )
        })
        .filter(|(_, f)| has_valid_ip_sample(f))
    {
        let op = if dip_f.is_array {
            let mut segs = dip_f.path_segments.clone();
            segs.push("0".to_string());
            TransformOp::Path { segments: segs }
        } else {
            dip_op
        };
        bindings.push(bind(
            "device.ip",
            TransformOp::IpGuard {
                input: Box::new(op),
            },
        ));
    }
    if let Some(mac) = fl
        .find_scalar_leaves_non_sentinel(&["primary_mac", "mac_address", "macaddress", "mac", "wifi_mac_address"])
        .filter(|f| has_valid_mac_sample(f))
    {
        bindings.push(bind("device.mac", path_op(mac)));
    }
    let mut os_name_bound = false;
    if let Some((os_op, _)) = fl
        .find_path_ci_coalesced("os.product_name")
        .or_else(|| fl.find_path_ci_coalesced("os.platform"))
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &[
                    "operating_system_name",
                    "operatingsystem",
                    "os_family",
                    "os_name",
                    "osname",
                    "os",
                    "devicetype",
                ],
                true,
            )
        })
    {
        bindings.push(bind("device.os.name", os_op));
        bindings.push(bind(
            "device.os.type_id",
            TransformOp::Constant { value: Value::from(0) },
        ));
        os_name_bound = true;
    }
    let os_ver_f = fl
        .find_scalar_leaves_non_sentinel(&["os_version", "osversion", "patch_level"])
        .or_else(|| fl.find_path_ci("os.patch_level"));
    let os_kern_f = fl
        .find_path_ci("os.kernel_version")
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["kernel_version", "platformversion"]));
    let os_bits_f = fl.find_path_ci("os.bitness");
    if os_ver_f.is_some() || os_kern_f.is_some() || os_bits_f.is_some() {
        // OCSF 1.10.0 `os` requires `name` and `type_id` whenever any `device.os.*` child is set
        // (prevents silent-null dropping of `device.os.version` on ChromeOS/MDM snapshots!).
        if !os_name_bound {
            bindings.push(bind(
                "device.os.name",
                TransformOp::Constant {
                    value: Value::String(
                        if fl.has_leaf("bootmode") || fl.has_leaf("platformversion") {
                            "ChromeOS"
                        } else {
                            "Unknown"
                        }
                        .to_string(),
                    ),
                },
            ));
            bindings.push(bind(
                "device.os.type_id",
                TransformOp::Constant { value: Value::from(0) },
            ));
        }
        if let Some(osv) = os_ver_f {
            bindings.push(bind("device.os.version", path_op(osv)));
        }
        if let Some(osk) = os_kern_f {
            bindings.push(bind("device.os.kernel_release", path_op(osk)));
        }
        if let Some(osb) = os_bits_f.filter(|f| f.int_ratio >= 0.5) {
            bindings.push(bind(
                "device.os.cpu_bits",
                TransformOp::ToInt { input: Box::new(path_op(osb)) },
            ));
        }
    }
    if let Some(sn) = fl.find_scalar_leaves_non_sentinel(&["serial_number", "serialnumber", "asset_tag", "assettag", "annotatedassetid"]) {
        bindings.push(bind("device.hw_info.serial_number", path_op(sn)));
    }
    if let Some(bv) = fl.find_scalar_leaves_non_sentinel(&["firmwareversion", "bios_version"]) {
        bindings.push(bind("device.hw_info.bios_ver", path_op(bv)));
    }
    if let Some(arch) = fl
        .find_path_ci("sysinfo.machine")
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["architecture"]))
    {
        bindings.push(bind("device.hw_info.cpu_architecture", path_op(arch)));
    }
    if let Some(cores) = fl
        .find_path_ci("hostproperties.cores")
        .filter(|f| f.int_ratio >= 0.5)
    {
        bindings.push(bind(
            "device.hw_info.cpu_cores",
            TransformOp::ToInt { input: Box::new(path_op(cores)) },
        ));
    }
    if let Some(vcpus) = fl
        .find_path_ci("hostproperties.totalvcpus")
        .filter(|f| f.int_ratio >= 0.5)
    {
        bindings.push(bind(
            "device.hw_info.cpu_count",
            TransformOp::ToInt { input: Box::new(path_op(vcpus)) },
        ));
    }
    if let Some(cores) = fl
        .find_path_ci("hostproperties.cores")
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["cores", "cpu_cores"]))
        .filter(|f| f.int_ratio >= 0.5)
    {
        bindings.push(bind(
            "device.hw_info.cpu_cores",
            TransformOp::ToInt { input: Box::new(path_op(cores)) },
        ));
    }
    if let Some(sock) = fl
        .find_path_ci("hostproperties.sockets")
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["sockets", "cpu_sockets"]))
        .filter(|f| f.int_ratio >= 0.5)
    {
        bindings.push(bind(
            "device.hw_info.cpu_sockets",
            TransformOp::ToInt { input: Box::new(path_op(sock)) },
        ));
    }
    if !bindings.iter().any(|b| b.target_path == "device.uid") {
        if let Some(uid) = fl.find_scalar_leaves_non_sentinel(&["hostid", "arn", "device_id", "id"]) {
            bindings.push(bind(
                "device.uid",
                TransformOp::ToString { input: Box::new(path_op(uid)) },
            ));
        }
    }
    if let Some(model) = fl
        .find_path_ci("hostproperties.instancefamily")
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["model", "instancetype", "sys_class_name"]))
    {
        bindings.push(bind("device.model", path_op(model)));
    }
    if let Some(mfg) = fl.find_scalar_leaves_non_sentinel(&["manufacturer", "vendor"]) {
        bindings.push(bind("device.vendor_name", path_op(mfg)));
    }
    if let Some(dom) = fl.find_scalar_leaves_non_sentinel(&["domain"]) {
        bindings.push(bind("device.domain", path_op(dom)));
    }
    if let Some((inst, _)) = fl
        .find_path_ci_coalesced("instances.0.instanceid")
        .or_else(|| fl.find_leaves_coalesced_op(&["instanceid", "instance_id"], true))
    {
        bindings.push(bind("device.instance_uid", inst));
    }
    if let Some(img) = fl.find_scalar_leaves_non_sentinel(&["imageid", "image_id"]) {
        bindings.push(bind("device.image.uid", path_op(img)));
    }
    if let Some(vpc) = fl.find_scalar_leaves_non_sentinel(&["vpcid", "vpc_id"]) {
        bindings.push(bind("device.vpc_uid", path_op(vpc)));
    }
    if let Some(sub) = fl.find_scalar_leaves_non_sentinel(&["subnetid", "subnet_id"]) {
        bindings.push(bind("device.subnet", path_op(sub)));
    }
    if let Some(agv) = fl.find_scalar_leaves_non_sentinel(&["agent_version", "agentversion"]) {
        let mut af = BTreeMap::new();
        af.insert(
            "name".to_string(),
            TransformOp::Constant { value: Value::String("endpoint_agent".to_string()) },
        );
        af.insert("version".to_string(), path_op(agv));
        bindings.push(bind("device.agent_list", TransformOp::ObjectArray { fields: af }));
    }
    if let Some(managed) = fl
        .find_scalar_leaves_non_sentinel(&["managed", "is_managed", "supervised"])
        .filter(|f| f.bool_ratio >= 0.5)
    {
        bindings.push(bind(
            "device.is_managed",
            TransformOp::ToBool {
                input: Box::new(path_op(managed)),
            },
        ));
    }
    if let Some((owner_op, _)) = fl.find_scalar_or_first_elem(&["username", "userprincipalname", "annotateduser", "owner", "userid"]) {
        bindings.push(bind("device.owner.name", owner_op));
    }
    if let Some((oemail_op, _)) = fl
        .find_scalar_or_first_elem(&["email", "user_email", "mail", "userprincipalname", "annotateduser"])
        .filter(|(_, f)| f.email_ratio >= 0.5)
    {
        bindings.push(bind("device.owner.email_addr", oemail_op));
    }
    if let Some(ou) = fl.find_scalar_leaves_non_sentinel(&["orgunitpath"]) {
        bindings.push(bind("device.org.name", path_op(ou)));
    }
    if let Some(reg) = fl
        .find_path_ci("placement.availabilityzone")
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["availabilityzone", "region", "awsregion", "annotatedlocation", "location", "cluster_name"]))
    {
        bindings.push(bind("device.region", path_op(reg)));
    }
    if let Some(acct) = fl.find_scalar_leaves_non_sentinel(&["ownerid", "awsaccountid", "accountid"]) {
        bindings.push(bind(
            "cloud.account.uid",
            TransformOp::ToString { input: Box::new(path_op(acct)) },
        ));
        bindings.push(bind(
            "cloud.provider",
            TransformOp::Constant { value: Value::String("AWS".to_string()) },
        ));
        if let Some(az) = fl
            .find_path_ci("placement.availabilityzone")
            .or_else(|| fl.find_scalar_leaves_non_sentinel(&["availabilityzone", "availabilityzoneid"]))
        {
            bindings.push(bind("cloud.zone", path_op(az)));
        }
    }
    if let Some(ct) = fl
        .find_scalar_leaves_non_sentinel(&["allocationtime", "launchtime", "lastenrollmenttime"])
        .filter(|f| is_ts_shape(f))
    {
        bindings.push(bind(
            "device.created_time",
            TransformOp::ParseTimestamp { format_hint: None, input: Box::new(path_op(ct)) },
        ));
    }
    if let Some(ls) = fl
        .find_scalar_leaves_non_sentinel(&["last_poll_timestamp", "lastsync"])
        .filter(|f| is_ts_shape(f))
    {
        bindings.push(bind(
            "device.last_seen_time",
            TransformOp::ParseTimestamp { format_hint: None, input: Box::new(path_op(ls)) },
        ));
    }
    if let Some((st, _)) = fl
        .find_path_ci_coalesced("state.name")
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &[
                    "compliancestate",
                    "containment_state",
                    "bootmode",
                    "status",
                    "state",
                    "manageddeviceownertype",
                    "component",
                ],
                true,
            )
        })
    {
        bindings.push(bind("status_detail", st));
    }
    if let Some(msg) = fl
        .find_path_ci("securitygroups.0.groupname")
        .or_else(|| fl.find_scalar_leaves_non_sentinel(&["message", "description", "event_type", "kind", "hostreservationid"]))
    {
        bindings.push(bind("message", path_op(msg)));
    }

    BranchSpec {
        name,
        match_values,
        match_conditions: Vec::new(),
        class_uid: 5001,
        class_name,
        category_uid,
        category_name,
        activity: ActivityRule::Constant {
            activity_id: 1,
            activity_name: "Log".to_string(),
        },
        time,
        status: None,
        severity_source,
        bindings,
        explicit_profiles: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn synth_user_inventory_5003(
    fl: &FieldLookup<'_>,
    name: String,
    match_values: Vec<String>,
    class_name: String,
    category_uid: u32,
    category_name: String,
    time: Option<TransformOp>,
    severity_source: Option<TransformOp>,
) -> BranchSpec {
    let mut bindings = Vec::new();
    if let Some((uid_op, _)) = fl.find_leaves_coalesced_op(
        &[
            "user_id",
            "userid",
            "roleassignmentid",
            "assignedto",
            "id",
            "name",
        ],
        true,
    ) {
        bindings.push(bind(
            "user.uid",
            TransformOp::ToString {
                input: Box::new(uid_op),
            },
        ));
    }
    if let Some((uname_op, _)) = fl
        .find_path_ci_coalesced("profile.login")
        .or_else(|| fl.find_path_ci_coalesced("groupkey.id"))
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &[
                    "username",
                    "user_name",
                    "userprincipalname",
                    "primaryemail",
                    "assignedtoemail",
                    "email",
                    "mail",
                    "displayname",
                ],
                true,
            )
        })
    {
        bindings.push(bind("user.name", uname_op));
    }
    if let Some((fn_op, _)) = fl
        .find_path_ci_coalesced("name.fullname")
        .or_else(|| {
            fl.find_leaves_coalesced_op(&["realname", "displayname", "fullname", "full_name", "givenname"], true)
        })
    {
        bindings.push(bind("user.full_name", fn_op));
    }
    if let Some((em_op, _)) = fl
        .find_path_ci_coalesced("profile.email")
        .or_else(|| fl.find_path_ci_coalesced("groupkey.id"))
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &["primaryemail", "email", "mail", "userprincipalname", "assignedtoemail"],
                true,
            )
        })
        .filter(|(_, f)| f.email_ratio >= 0.5)
    {
        bindings.push(bind("user.email_addr", em_op));
    }
    if let Some(mfa) = fl
        .find_scalar_leaves_non_sentinel(&["is_enrolled", "isenrolledin2sv", "mfa_enabled", "isadmin"])
        .filter(|f| f.bool_ratio >= 0.5)
    {
        bindings.push(bind(
            "user.has_mfa",
            TransformOp::ToBool {
                input: Box::new(path_op(mfa)),
            },
        ));
    }
    if let Some(ut) = fl.find_scalar_leaves_non_sentinel(&["rolename", "usertype", "kind", "jobtitle", "department"]) {
        bindings.push(bind("user.type", path_op(ut)));
    }
    if let Some(org) = fl.find_scalar_leaves_non_sentinel(&["companyname", "parent", "orgunitpath", "department"]) {
        bindings.push(bind("user.org.name", path_op(org)));
    }
    if let Some(dom) = fl.find_scalar_leaves_non_sentinel(&["onpremisesdomainname", "domain"]) {
        bindings.push(bind("user.domain", path_op(dom)));
    }
    if let Some(ualt) = fl.find_scalar_leaves_non_sentinel(&["onpremisessamaccountname", "mailnickname"]) {
        bindings.push(bind("user.uid_alt", path_op(ualt)));
    }
    if let Some(dn) = fl.find_scalar_leaves_non_sentinel(&["displayname"]) {
        bindings.push(bind("user.display_name", path_op(dn)));
    }
    // OCSF 1.10.0 `user.ldap_person` directory attributes (Entra ID / AD / Workspace / Okta profiles)
    if let Some(gn) = fl.find_scalar_leaves_non_sentinel(&["givenname", "given_name", "firstname"]) {
        bindings.push(bind("user.ldap_person.given_name", path_op(gn)));
    }
    if let Some(sn) = fl.find_scalar_leaves_non_sentinel(&["surname", "lastname", "last_name"]) {
        bindings.push(bind("user.ldap_person.surname", path_op(sn)));
    }
    if let Some(jt) = fl.find_scalar_leaves_non_sentinel(&["jobtitle", "job_title", "title"]) {
        bindings.push(bind("user.ldap_person.job_title", path_op(jt)));
    }
    if let Some(dept) = fl.find_scalar_leaves_non_sentinel(&["department"]) {
        bindings.push(bind("user.ldap_person.department", path_op(dept)));
    }
    if let Some(ol) = fl.find_scalar_leaves_non_sentinel(&["officelocation", "office_location"]) {
        bindings.push(bind("user.ldap_person.office_location", path_op(ol)));
    }
    if let Some(eid) = fl.find_scalar_leaves_non_sentinel(&["employeeid", "employee_id"]) {
        bindings.push(bind("user.ldap_person.employee_uid", TransformOp::ToString { input: Box::new(path_op(eid)) }));
    }
    if let Some(ldn) = fl.find_scalar_leaves_non_sentinel(&["onpremisesdistinguishedname", "distinguishedname"]) {
        bindings.push(bind("user.ldap_person.ldap_dn", path_op(ldn)));
    }
    if let Some(st) = fl.find_scalar_leaves_non_sentinel(&["status", "state", "accountenabled"]) {
        bindings.push(bind("status_detail", TransformOp::ToString { input: Box::new(path_op(st)) }));
    }
    if let Some(msg) = fl.find_scalar_leaves_non_sentinel(&["description", "message", "rolename", "kind", "odata.type"]) {
        bindings.push(bind("message", path_op(msg)));
    }

    BranchSpec {
        name,
        match_values,
        match_conditions: Vec::new(),
        class_uid: 5003,
        class_name,
        category_uid,
        category_name,
        activity: ActivityRule::Constant {
            activity_id: 1,
            activity_name: "Log".to_string(),
        },
        time,
        status: None,
        severity_source,
        bindings,
        explicit_profiles: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn synth_osint_inventory_5021(
    fl: &FieldLookup<'_>,
    name: String,
    match_values: Vec<String>,
    class_name: String,
    category_uid: u32,
    category_name: String,
    time: Option<TransformOp>,
    severity_source: Option<TransformOp>,
) -> BranchSpec {
    let mut bindings = Vec::new();
    if let Some((val_op, val_f)) = fl.find_leaves_coalesced_op(
        &[
            "value",
            "indicator",
            "ioc",
            "summary",
            "ip",
            "domain",
            "url",
            "hash",
            "sha256",
            "id",
        ],
        true,
    ) {
        let mut ofields = BTreeMap::new();
        ofields.insert(
            "value".to_string(),
            TransformOp::ToString {
                input: Box::new(val_op),
            },
        );
        let default_tid = if val_f.ip_ratio >= 0.5 {
            1
        } else if val_f.domain_ratio >= 0.5 {
            2
        } else if val_f.url_ratio >= 0.5 {
            7
        } else if val_f.sha256_ratio >= 0.5 {
            8
        } else {
            99
        };
        if let Some(tf) = fl.find_scalar_leaves_non_sentinel(&["type", "indicator_type", "category"]) {
            let mut tbl = BTreeMap::new();
            for (k, v) in [
                ("ip", 1),
                ("ipv4", 1),
                ("ipv6", 1),
                ("ip_address", 1),
                ("ip-src", 1),
                ("ip-dst", 1),
                ("address", 1),
                ("domain", 2),
                ("fqdn", 2),
                ("hostname", 3),
                ("url", 7),
                ("sha256", 8),
                ("md5", 8),
                ("sha1", 8),
                ("file", 8),
                ("email", 10),
            ] {
                tbl.insert(k.to_string(), Value::from(v));
            }
            ofields.insert(
                "type_id".to_string(),
                TransformOp::EnumMap {
                    input: Box::new(path_op(tf)),
                    table: tbl,
                    default: Value::from(default_tid),
                },
            );
            ofields.insert("category".to_string(), path_op(tf));
        } else {
            ofields.insert(
                "type_id".to_string(),
                TransformOp::Constant {
                    value: Value::from(default_tid),
                },
            );
        }
        if let Some(nm) = fl.find_scalar_leaves_non_sentinel(&["ownername", "as_name", "organization", "name", "source", "category"]) {
            ofields.insert("name".to_string(), path_op(nm));
        }
        if let Some((conf_op, _)) = fl
            .find_path_ci_coalesced("attributes.gti_assessment.verdict.value")
            .or_else(|| {
                fl.find_leaves_coalesced_op(
                    &["overall_rating", "confidence", "mscore", "rating", "threatassessrating"],
                    true,
                )
            })
        {
            ofields.insert(
                "confidence".to_string(),
                TransformOp::ToString {
                    input: Box::new(conf_op),
                },
            );
        }
        if let Some((sev_op, _)) = fl.find_path_ci_coalesced("attributes.gti_assessment.severity.value") {
            ofields.insert("severity".to_string(), sev_op);
        }
        if let Some((rs_op, _)) = fl
            .find_path_ci_coalesced("attributes.gti_assessment.threat_score.value")
            .or_else(|| fl.find_leaves_coalesced_op(&["reputation"], true))
            .filter(|(_, f)| {
                (f.int_ratio >= 0.5 || f.float_ratio >= 0.5) && has_positive_numeric_sample(f)
            })
        {
            ofields.insert("risk_score".to_string(), TransformOp::ToInt { input: Box::new(rs_op) });
        }
        if let Some((lbl_op, _)) = fl
            .find_path_ci_coalesced("attributes.tags")
            .or_else(|| fl.find_leaves_coalesced_op(&["risks", "tags", "malware_families", "threat_actors"], false))
        {
            ofields.insert("labels".to_string(), TransformOp::WrapArray { input: Box::new(lbl_op) });
        }
        let mut as_fields = BTreeMap::new();
        if let Some((asn_op, _)) = fl
            .find_path_ci_coalesced("as.number")
            .filter(|(_, f)| f.int_ratio >= 0.5)
        {
            as_fields.insert("number".to_string(), TransformOp::ToInt { input: Box::new(asn_op) });
        }
        if let Some((aso_op, _)) = fl.find_path_ci_coalesced("as.organization") {
            as_fields.insert("name".to_string(), aso_op);
        }
        if !as_fields.is_empty() {
            ofields.insert("autonomous_system".to_string(), TransformOp::Object { fields: as_fields });
        }
        let mut loc_fields = BTreeMap::new();
        if let Some((lcc, _)) = fl.find_path_ci_coalesced("location.country") {
            loc_fields.insert("country".to_string(), lcc);
        }
        if let Some((lct, _)) = fl.find_path_ci_coalesced("location.city") {
            loc_fields.insert("city".to_string(), lct);
        }
        if !loc_fields.is_empty() {
            ofields.insert("location".to_string(), TransformOp::Object { fields: loc_fields });
        }
        if let Some(desc) = fl
            .find_path_ci("tunnels.0.operator")
            .or_else(|| fl.find_scalar_leaves_non_sentinel(&["comment", "description", "summary", "infrastructure", "overall_rating"]))
        {
            ofields.insert("desc".to_string(), path_op(desc));
        }
        if let Some(u) = fl
            .find_scalar_leaves_non_sentinel(&["self", "weblink", "url"])
            .filter(|f| f.url_ratio >= 0.5)
        {
            ofields.insert("src_url".to_string(), path_op(u));
        }
        bindings.push(bind("osint", TransformOp::ObjectArray { fields: ofields }));
    }
    if let Some((rs_top, _)) = fl
        .find_path_ci_coalesced("attributes.gti_assessment.threat_score.value")
        .or_else(|| fl.find_leaves_coalesced_op(&["reputation"], true))
        .filter(|(_, f)| {
            (f.int_ratio >= 0.5 || f.float_ratio >= 0.5) && has_positive_numeric_sample(f)
        })
    {
        bindings.push(bind("risk_score", TransformOp::ToInt { input: Box::new(rs_top) }));
    }
    if let Some((st, _)) = fl
        .find_path_ci_coalesced("attributes.gti_assessment.verdict.value")
        .or_else(|| {
            fl.find_leaves_coalesced_op(&["overall_rating", "infrastructure", "category", "type", "ownername"], true)
        })
    {
        bindings.push(bind("status_detail", st));
    }
    if let Some((msg, _)) = fl
        .find_path_ci_coalesced("attributes.malware_families")
        .or_else(|| fl.find_leaves_coalesced_op(&["comment", "description", "summary", "organization", "as_name"], false))
    {
        bindings.push(bind("message", TransformOp::ToString { input: Box::new(msg) }));
    }

    BranchSpec {
        name,
        match_values,
        match_conditions: Vec::new(),
        class_uid: 5021,
        class_name,
        category_uid,
        category_name,
        activity: ActivityRule::Constant {
            activity_id: 1,
            activity_name: "Log".to_string(),
        },
        time,
        status: None,
        severity_source,
        bindings,
        explicit_profiles: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn synth_cloud_resources_5023(
    fl: &FieldLookup<'_>,
    name: String,
    match_values: Vec<String>,
    class_name: String,
    category_uid: u32,
    category_name: String,
    time: Option<TransformOp>,
    severity_source: Option<TransformOp>,
) -> BranchSpec {
    let mut bindings = Vec::new();
    let is_gcp = fl.has_leaf("assettype")
        || fl.has_leaf("ancestors")
        || fl
            .find_scalar_leaves_non_sentinel(&["assettype", "name"])
            .is_some_and(|f| f.sample_values.iter().any(|v| v.contains("googleapis.com")));
    let is_aws = fl.has_leaf("awsaccountid")
        || fl.has_leaf("vpcid")
        || fl.has_leaf("ownerid")
        || fl.has_leaf("configurationitemversion");
    let is_azure = fl
        .find_scalar_leaves_non_sentinel(&["resourceid"])
        .is_some_and(|f| f.sample_values.iter().any(|v| v.to_ascii_lowercase().starts_with("/subscriptions/")));
    let prov = if is_gcp {
        "GCP"
    } else if is_aws {
        "AWS"
    } else if is_azure {
        "Azure"
    } else {
        "Unknown"
    };
    bindings.push(bind(
        "cloud.provider",
        TransformOp::Constant {
            value: Value::String(prov.to_string()),
        },
    ));
    if let Some((acct_op, _)) = fl.find_leaves_coalesced_op(
        &[
            "awsaccountid",
            "ownerid",
            "accountid",
            "account_id",
            "project_id",
            "project",
            "subscriptionid",
        ],
        true,
    ) {
        bindings.push(bind(
            "cloud.account.uid",
            TransformOp::ToString {
                input: Box::new(acct_op),
            },
        ));
    }
    if let Some((reg_op, _)) = fl.find_leaves_coalesced_op(
        &["awsregion", "region", "location", "zone", "availabilityzone"],
        true,
    ) {
        bindings.push(bind("cloud.region", reg_op));
    }
    if let Some((org_op, _)) = fl
        .find_path_ci_coalesced("resource.parent")
        .or_else(|| fl.find_path_ci_coalesced("asset.ancestors.0"))
        .or_else(|| fl.find_path_ci_coalesced("ancestors.0"))
        .or_else(|| fl.find_leaves_coalesced_op(&["parent"], true))
    {
        bindings.push(bind("cloud.org.uid", org_op));
    }
    if let Some((zone_op, _)) = fl.find_leaves_coalesced_op(&["zone", "availabilityzone"], true) {
        bindings.push(bind("cloud.zone", zone_op));
    }
    if let Some((ruid_op, _)) = fl
        .find_path_ci_coalesced("asset.name")
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &[
                    "vpcid",
                    "resourceid",
                    "arn",
                    "configurationstateid",
                    "name",
                    "id",
                ],
                true,
            )
        })
    {
        let mut rfields = BTreeMap::new();
        rfields.insert(
            "uid".to_string(),
            TransformOp::ToString {
                input: Box::new(ruid_op.clone()),
            },
        );
        if let Some((rn_op, _)) = fl
            .find_path_ci_coalesced("resource.data.name")
            .or_else(|| fl.find_path_ci_coalesced("asset.resource.data.name"))
            .or_else(|| fl.find_leaves_coalesced_op(&["resourcename", "displayname", "name"], true))
        {
            rfields.insert("name".to_string(), rn_op);
        } else {
            rfields.insert("name".to_string(), ruid_op);
        }
        if let Some((rt_op, _)) = fl
            .find_path_ci_coalesced("asset.assettype")
            .or_else(|| fl.find_path_ci_coalesced("resource.discoveryname"))
            .or_else(|| fl.find_leaves_coalesced_op(&["assettype", "resourcetype", "resource_type", "discoveryname", "messagetype"], true))
        {
            rfields.insert("type".to_string(), rt_op);
        }
        if let Some((rver_op, _)) = fl
            .find_path_ci_coalesced("resource.version")
            .or_else(|| fl.find_leaves_coalesced_op(&["configurationitemversion", "version"], true))
        {
            rfields.insert(
                "version".to_string(),
                TransformOp::ToString { input: Box::new(rver_op) },
            );
        }
        if let Some((ralt_op, _)) = fl
            .find_path_ci_coalesced("resource.discoverydocumenturi")
            .or_else(|| fl.find_leaves_coalesced_op(&["arn", "discoverydocumenturi"], true))
        {
            rfields.insert("uid_alt".to_string(), ralt_op);
        }
        if let Some((rreg_op, _)) = fl
            .find_path_ci_coalesced("resource.location")
            .or_else(|| fl.find_leaves_coalesced_op(&["location", "region", "awsregion", "zone"], true))
        {
            rfields.insert("region".to_string(), rreg_op);
        }
        if let Some((rrole_op, _)) = fl
            .find_path_ci_coalesced("iampolicy.bindings.0.role")
            .or_else(|| fl.find_leaves_coalesced_op(&["role"], true))
        {
            rfields.insert("role".to_string(), rrole_op);
        }
        if let Some((rlbl_op, _)) = fl.find_leaves_coalesced_op(&["tier", "environment", "runtime"], true) {
            rfields.insert(
                "labels".to_string(),
                TransformOp::WrapArray { input: Box::new(rlbl_op) },
            );
        }
        if let Some((rmod_op, _)) = fl
            .find_leaves_coalesced_op(&["updatetime", "configurationitemcapturetime"], true)
            .filter(|(_, f)| is_ts_shape(f))
        {
            rfields.insert(
                "modified_time".to_string(),
                TransformOp::ParseTimestamp { format_hint: None, input: Box::new(rmod_op) },
            );
        }
        if let Some((rcre_op, _)) = fl
            .find_leaves_coalesced_op(&["createtime", "resourcecreationtime"], true)
            .filter(|(_, f)| is_ts_shape(f))
        {
            rfields.insert(
                "created_time".to_string(),
                TransformOp::ParseTimestamp { format_hint: None, input: Box::new(rcre_op) },
            );
        }
        bindings.push(bind("resources", TransformOp::ObjectArray { fields: rfields }));
    }
    if let Some(st) = fl.find_scalar_leaves_non_sentinel(&["state", "status", "origin", "messagetype"]) {
        bindings.push(bind("status_detail", path_op(st)));
    }
    if let Some(msg) = fl.find_scalar_leaves_non_sentinel(&["description", "cidrblock", "assettype", "messagetype"]) {
        bindings.push(bind("message", path_op(msg)));
    }

    BranchSpec {
        name,
        match_values,
        match_conditions: Vec::new(),
        class_uid: 5023,
        class_name,
        category_uid,
        category_name,
        activity: ActivityRule::Constant {
            activity_id: 1,
            activity_name: "Log".to_string(),
        },
        time,
        status: None,
        severity_source,
        bindings,
        explicit_profiles: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn synth_vuln_2002(
    fl: &FieldLookup<'_>,
    name: String,
    match_values: Vec<String>,
    class_name: String,
    category_uid: u32,
    category_name: String,
    time: Option<TransformOp>,
    severity_source: Option<TransformOp>,
) -> BranchSpec {
    let mut bindings = Vec::new();

    // `finding_info` (required on 2002: `title` + `uid`)
    let fi_uid = fl
        .find_path_ci_coalesced("finding.name")
        .or_else(|| fl.find_leaves_coalesced_op(&["findingid", "finding_id", "qid", "pluginid", "cveid", "cve_id", "cve", "id"], true))
        .map(|(op, _)| TransformOp::ToString { input: Box::new(op) })
        .unwrap_or_else(|| TransformOp::Constant {
            value: Value::String("unknown".to_string()),
        });
    bindings.push(bind("finding_info.uid", fi_uid));

    if let Some((alt_uid, _)) = fl
        .find_path_ci_coalesced("finding.canonicalname")
        .or_else(|| fl.find_leaves_coalesced_op(&["canonicalname", "scanid", "scanref", "scan_ref"], true))
    {
        bindings.push(bind(
            "finding_info.uid_alt",
            TransformOp::ToString { input: Box::new(alt_uid) },
        ));
    }

    let fi_title = fl
        .find_path_ci_coalesced("attributes.title")
        .or_else(|| fl.find_path_ci_coalesced("finding.category"))
        .or_else(|| fl.find_leaves_coalesced_op(&["pluginname", "weakness_name", "title", "cveid", "cve"], true))
        .map(|(op, _)| op)
        .unwrap_or_else(|| TransformOp::Constant {
            value: Value::String("Vulnerability Finding".to_string()),
        });
    bindings.push(bind("finding_info.title", fi_title));

    if let Some((fdesc, _)) = fl
        .find_path_ci_coalesced("finding.description")
        .or_else(|| fl.find_leaves_coalesced_op(&["synopsis", "remediation", "solution", "description"], true))
    {
        bindings.push(bind("finding_info.desc", fdesc));
    }
    if let Some((furl, _)) = fl
        .find_path_ci_coalesced("finding.externaluri")
        .or_else(|| fl.find_leaves_coalesced_op(&["externaluri", "src_url"], true))
        .filter(|(_, f)| f.url_ratio >= 0.5)
    {
        bindings.push(bind("finding_info.src_url", furl));
    }
    if let Some((ftypes, _)) = fl
        .find_path_ci_coalesced("attributes.type")
        .or_else(|| fl.find_path_ci_coalesced("family.name"))
        .or_else(|| fl.find_path_ci_coalesced("finding.findingclass"))
        .or_else(|| fl.find_leaves_coalesced_op(&["weakness_name", "packagetype"], true))
    {
        bindings.push(bind(
            "finding_info.types",
            TransformOp::WrapArray { input: Box::new(ftypes) },
        ));
    }
    if let Some((fct, _)) = fl
        .find_path_ci_coalesced("finding.createtime")
        .or_else(|| fl.find_path_ci_coalesced("attributes.created_at"))
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &["firstfounddatetime", "firstseen", "detecteddatetime", "firstdetecteddatetime"],
                true,
            )
        })
        .filter(|(_, f)| is_ts_shape(f))
    {
        bindings.push(bind(
            "finding_info.created_time",
            TransformOp::ParseTimestamp { format_hint: None, input: Box::new(fct) },
        ));
    }
    if let Some((fmt, _)) = fl
        .find_path_ci_coalesced("attributes.updated_at")
        .or_else(|| fl.find_path_ci_coalesced("attributes.triaged_at"))
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &["lastfounddatetime", "lastseen", "lastscandatetime", "lastdetecteddatetime"],
                true,
            )
        })
        .filter(|(_, f)| is_ts_shape(f))
    {
        bindings.push(bind(
            "finding_info.modified_time",
            TransformOp::ParseTimestamp { format_hint: None, input: Box::new(fmt) },
        ));
    }

    // `vulnerabilities` (required array on 2002; each item MUST satisfy `just_one: [advisory, cve, cwe]`)
    let mut vfields = BTreeMap::new();
    let cve_pair = fl
        .find_path_ci_coalesced("finding.vulnerability.cve.id")
        .or_else(|| fl.find_path_ci_coalesced("attributes.problems.0.id"))
        .or_else(|| fl.find_leaves_coalesced_op(&["cveid", "cve_id", "cve"], true));
    let cwe_pair = fl
        .find_path_ci_coalesced("attributes.cwe_id")
        .or_else(|| fl.find_leaves_coalesced_op(&["cwe_id", "cweid"], true));
    let cvss_score = fl
        .find_path_ci_coalesced("finding.vulnerability.cve.cvssv3.basescore")
        .or_else(|| fl.find_path_ci_coalesced("attributes.severities.0.score"))
        .or_else(|| fl.find_path_ci_coalesced("attributes.cvss_score"))
        .or_else(|| {
            fl.find_leaves_coalesced_op(&["cvssv3basescore", "cvssscore", "cvss_score", "vprscore"], true)
        })
        .filter(|(_, f)| f.float_ratio >= 0.5 || f.int_ratio >= 0.5);
    let cvss_vec = fl
        .find_path_ci_coalesced("finding.vulnerability.cve.cvssv3.attackvector")
        .or_else(|| fl.find_path_ci_coalesced("attributes.severities.0.vector"))
        .or_else(|| fl.find_leaves_coalesced_op(&["cvssvector", "cvss_vector"], true));

    if let Some((cve_op, _)) = cve_pair {
        let mut cve_obj = BTreeMap::new();
        cve_obj.insert("uid".to_string(), TransformOp::ToString { input: Box::new(cve_op) });
        if let Some((sc_op, _)) = cvss_score.as_ref() {
            let mut cvss_obj = BTreeMap::new();
            cvss_obj.insert("base_score".to_string(), sc_op.clone());
            cvss_obj.insert(
                "version".to_string(),
                TransformOp::Constant {
                    value: Value::String("3.1".to_string()),
                },
            );
            if let Some((vec_op, _)) = cvss_vec {
                cvss_obj.insert("vector_string".to_string(), vec_op);
            }
            cve_obj.insert("cvss".to_string(), TransformOp::ObjectArray { fields: cvss_obj });
        }
        vfields.insert("cve".to_string(), TransformOp::Object { fields: cve_obj });
    } else if let Some((cwe_op, _)) = cwe_pair {
        let mut cwe_obj = BTreeMap::new();
        cwe_obj.insert("uid".to_string(), TransformOp::ToString { input: Box::new(cwe_op) });
        if let Some((wn_op, _)) = fl.find_leaves_coalesced_op(&["weakness_name"], true) {
            cwe_obj.insert("caption".to_string(), wn_op);
        }
        vfields.insert("cwe".to_string(), TransformOp::Object { fields: cwe_obj });
    } else {
        let adv_uid = fl
            .find_leaves_coalesced_op(&["pluginid", "id"], true)
            .map(|(op, _)| TransformOp::ToString { input: Box::new(op) })
            .unwrap_or_else(|| TransformOp::Constant {
                value: Value::String("unknown".to_string()),
            });
        let mut adv_obj = BTreeMap::new();
        adv_obj.insert("uid".to_string(), adv_uid);
        vfields.insert("advisory".to_string(), TransformOp::Object { fields: adv_obj });
    }

    if let Some((vt, _)) = fl
        .find_path_ci_coalesced("attributes.title")
        .or_else(|| fl.find_leaves_coalesced_op(&["pluginname", "weakness_name", "title"], true))
    {
        vfields.insert("title".to_string(), vt);
    }
    if let Some((vd, _)) = fl
        .find_path_ci_coalesced("finding.description")
        .or_else(|| fl.find_leaves_coalesced_op(&["synopsis", "description"], true))
    {
        vfields.insert("desc".to_string(), vd);
    }
    if let Some((vsev, _)) = fl
        .find_path_ci_coalesced("attributes.effective_severity_level")
        .or_else(|| fl.find_path_ci_coalesced("attributes.severity_rating"))
        .or_else(|| fl.find_path_ci_coalesced("severity.name"))
        .or_else(|| fl.find_path_ci_coalesced("finding.severity"))
        .or_else(|| fl.find_leaves_coalesced_op(&["severity", "exploitability"], true))
    {
        vfields.insert("severity".to_string(), TransformOp::ToString { input: Box::new(vsev) });
    }
    if let Some((exp_op, _)) = fl
        .find_leaves_coalesced_op(&["exploitavailable", "is_exploit_available"], true)
        .filter(|(_, f)| f.bool_ratio >= 0.5)
    {
        vfields.insert(
            "is_exploit_available".to_string(),
            TransformOp::ToBool { input: Box::new(exp_op) },
        );
    }
    if let Some((fix_op, _)) = fl
        .find_path_ci_coalesced("finding.vulnerability.cve.upstreamfixavailable")
        .or_else(|| fl.find_leaves_coalesced_op(&["patchavailable", "patch_available", "is_fix_available"], true))
        .filter(|(_, f)| f.bool_ratio >= 0.5)
    {
        vfields.insert(
            "is_fix_available".to_string(),
            TransformOp::ToBool { input: Box::new(fix_op) },
        );
    }
    if let Some((pkg_name, _)) = fl
        .find_path_ci_coalesced("finding.vulnerability.offendingpackage.packagename")
        .or_else(|| fl.find_path_ci_coalesced("attributes.coordinates.0.representations.0.dependency.package_name"))
        .or_else(|| fl.find_leaves_coalesced_op(&["packagename", "package_name", "affectedproduct", "affected_product"], true))
    {
        let mut pfields = BTreeMap::new();
        pfields.insert("name".to_string(), pkg_name);
        let pkg_ver = fl
            .find_path_ci_coalesced("finding.vulnerability.offendingpackage.packageversion")
            .or_else(|| {
                fl.find_path_ci_coalesced("attributes.coordinates.0.representations.0.dependency.package_version")
            })
            .or_else(|| {
                fl.find_leaves_coalesced_op(
                    &["packageversion", "package_version", "affectedversion", "affected_version"],
                    true,
                )
            })
            .map(|(op, _)| TransformOp::ToString { input: Box::new(op) })
            .unwrap_or_else(|| TransformOp::Constant {
                value: Value::String("unknown".to_string()),
            });
        pfields.insert("version".to_string(), pkg_ver);
        if let Some((fix_v, _)) = fl
            .find_path_ci_coalesced("finding.vulnerability.fixedpackage.packageversion")
            .or_else(|| fl.find_leaves_coalesced_op(&["fixedversion", "fixed_version"], true))
        {
            pfields.insert("fixed_in_version".to_string(), fix_v);
        }
        if let Some((pt, _)) = fl
            .find_path_ci_coalesced("finding.vulnerability.offendingpackage.packagetype")
            .or_else(|| fl.find_leaves_coalesced_op(&["packagetype", "package_type"], true))
        {
            pfields.insert("type".to_string(), pt);
        }
        vfields.insert(
            "affected_packages".to_string(),
            TransformOp::ObjectArray { fields: pfields },
        );
    }
    if let Some((vn, _)) = fl
        .find_path_ci_coalesced("attributes.severities.0.source")
        .or_else(|| fl.find_path_ci_coalesced("attributes.program_handle"))
        .or_else(|| fl.find_leaves_coalesced_op(&["registry", "repository.name"], true))
    {
        vfields.insert("vendor_name".to_string(), vn);
    }
    bindings.push(bind("vulnerabilities", TransformOp::ObjectArray { fields: vfields }));

    // Affected resource / host / container / cloud context
    if let Some((rname, _)) = fl
        .find_path_ci_coalesced("resource.displayname")
        .or_else(|| fl.find_path_ci_coalesced("attributes.structured_scope"))
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &["imagename", "podname", "dnsname", "netbiosname", "resourcename", "clustername"],
                true,
            )
        })
    {
        bindings.push(bind("resource.name", rname));
        if let Some((ruid, _)) = fl
            .find_path_ci_coalesced("resource.name")
            .or_else(|| fl.find_leaves_coalesced_op(&["imagedigest", "clusterid", "repository.id"], true))
        {
            bindings.push(bind("resource.uid", TransformOp::ToString { input: Box::new(ruid) }));
        }
        if let Some((rtype, _)) = fl
            .find_path_ci_coalesced("resource.type")
            .or_else(|| fl.find_leaves_coalesced_op(&["namespace", "containername"], true))
        {
            bindings.push(bind("resource.type", rtype));
        }
        if let Some((rip, rip_f)) = fl
            .find_leaves_coalesced_op(&["ip"], true)
            .filter(|(_, f)| has_valid_ip_sample(f))
        {
            bindings.push(bind("resource.ip", ip_op_for_field(rip, rip_f)));
        }
    }
    if let Some((dip, dip_f)) = fl
        .find_path_ci_coalesced("endpoint.ips.0")
        .or_else(|| fl.find_leaves_coalesced_op(&["ip"], true))
        .filter(|(_, f)| has_valid_ip_sample(f))
    {
        bindings.push(bind("device.ip", ip_op_for_field(dip, dip_f)));
        if let Some((dh, _)) = fl
            .find_path_ci_coalesced("endpoint.endpointname")
            .or_else(|| fl.find_leaves_coalesced_op(&["dns", "dnsname", "netbiosname", "clustername", "endpointname"], true))
            .filter(|(_, f)| is_hostname_guard_compatible(f))
        {
            bindings.push(bind("device.hostname", dh));
        }
        if let Some((du, _)) = fl
            .find_path_ci_coalesced("endpoint.agentguid")
            .or_else(|| fl.find_leaves_coalesced_op(&["agentguid", "hostid", "host_id"], true))
        {
            bindings.push(bind(
                "device.uid",
                TransformOp::ToString { input: Box::new(du) },
            ));
        }
        if let Some((dos, _)) = fl
            .find_path_ci_coalesced("endpoint.osname")
            .or_else(|| fl.find_leaves_coalesced_op(&["osname", "os"], true))
        {
            bindings.push(bind("device.os.name", dos));
            bindings.push(bind(
                "device.os.type_id",
                TransformOp::Constant { value: Value::from(0) },
            ));
        }
        if let Some(mac) = fl
            .find_scalar_leaves_non_sentinel(&["macaddress", "mac_address"])
            .filter(|f| has_valid_mac_sample(f))
        {
            bindings.push(bind("device.mac", path_op(mac)));
        }
    } else if let Some((cn, _)) = fl.find_leaves_coalesced_op(&["containername", "podname"], true) {
        bindings.push(bind("device.hostname", cn));
        if let Some((img, _)) = fl.find_leaves_coalesced_op(&["imagedigest", "imagename"], true) {
            bindings.push(bind("device.image.uid", img));
        }
    }
    if let Some((au, _)) = fl
        .find_path_ci_coalesced("attributes.reporter_username")
        .or_else(|| fl.find_leaves_coalesced_op(&["reporter_username"], true))
    {
        bindings.push(bind("actor.user.name", au));
    }
    if let Some((acct, _)) = fl
        .find_path_ci_coalesced("resource.project")
        .or_else(|| fl.find_path_ci_coalesced("relationships.organization.data.id"))
        .or_else(|| fl.find_leaves_coalesced_op(&["clusterid", "namespace"], true))
    {
        bindings.push(bind("cloud.account.uid", acct));
        bindings.push(bind(
            "cloud.provider",
            TransformOp::Constant {
                value: Value::String(
                    if fl.find_path_ci("resource.project").is_some() {
                        "GCP"
                    } else {
                        "Unknown"
                    }
                    .to_string(),
                ),
            },
        ));
    }
    if let Some((an, _)) = fl
        .find_path_ci_coalesced("resource.displayname")
        .or_else(|| fl.find_path_ci_coalesced("resource.name"))
        .or_else(|| fl.find_leaves_coalesced_op(&["applicationname", "application_name", "host"], true))
    {
        let mut rf = BTreeMap::new();
        rf.insert("name".to_string(), an);
        if let Some((aid, _)) = fl
            .find_path_ci_coalesced("resource.name")
            .or_else(|| fl.find_leaves_coalesced_op(&["applicationid", "application_id"], true))
        {
            rf.insert("uid".to_string(), TransformOp::ToString { input: Box::new(aid) });
        }
        bindings.push(bind("resources", TransformOp::ObjectArray { fields: rf }));
    }
    if let Some((sc_op, sc_f)) = cvss_score {
        if has_positive_numeric_sample(sc_f) {
            bindings.push(bind("risk_score", TransformOp::ToInt { input: Box::new(sc_op) }));
        }
    }
    if let Some((sd, _)) = fl
        .find_path_ci_coalesced("attributes.state")
        .or_else(|| fl.find_path_ci_coalesced("attributes.status"))
        .or_else(|| fl.find_path_ci_coalesced("finding.state"))
        .or_else(|| {
            fl.find_leaves_coalesced_op(
                &["status", "exploitability", "globalexploitactivity", "solution"],
                true,
            )
        })
    {
        bindings.push(bind("status_detail", sd));
    }
    if let Some((msg, _)) = fl
        .find_leaves_coalesced_op(&["remediation", "solution", "synopsis", "description", "title"], true)
    {
        bindings.push(bind("message", msg));
    }
    let eff_sev = severity_source.or_else(|| {
        fl.find_path_ci_coalesced("attributes.effective_severity_level")
            .or_else(|| fl.find_path_ci_coalesced("attributes.severity_rating"))
            .or_else(|| fl.find_path_ci_coalesced("severity.name"))
            .or_else(|| fl.find_path_ci_coalesced("finding.severity"))
            .map(|(op, _)| op)
    });

    BranchSpec {
        name,
        match_values,
        match_conditions: Vec::new(),
        class_uid: 2002,
        class_name,
        category_uid,
        category_name,
        activity: ActivityRule::Constant {
            activity_id: 1,
            activity_name: "Create".to_string(),
        },
        time,
        status: None,
        severity_source: eff_sev,
        bindings,
        explicit_profiles: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn synth_scan_6007(
    fl: &FieldLookup<'_>,
    name: String,
    match_values: Vec<String>,
    class_name: String,
    category_uid: u32,
    category_name: String,
    time: Option<TransformOp>,
    severity_source: Option<TransformOp>,
) -> BranchSpec {
    let mut bindings = Vec::new();
    bindings.push(bind(
        "scan.type_id",
        TransformOp::Constant { value: Value::from(0) },
    ));
    if let Some((sn, _)) = fl.find_leaves_coalesced_op(&["scantitle", "scan_title", "scan_name", "eventtype"], true) {
        bindings.push(bind("scan.name", sn));
    }
    if let Some((su, _)) = fl.find_leaves_coalesced_op(&["scanref", "scan_ref", "scan_id", "scan_uid"], true) {
        bindings.push(bind("scan.uid", TransformOp::ToString { input: Box::new(su) }));
    }
    if let Some((dh, _)) = fl
        .find_leaves_coalesced_op(&["scannername", "scanner_name", "hostname"], true)
        .filter(|(_, f)| is_hostname_guard_compatible(f))
    {
        bindings.push(bind("device.hostname", dh));
    }
    if let Some((du, _)) = fl.find_leaves_coalesced_op(&["scannerid", "scanner_id"], true) {
        bindings.push(bind("device.uid", TransformOp::ToString { input: Box::new(du) }));
    }
    if let Some((dip, dip_f)) = fl
        .find_leaves_coalesced_op(&["scannerip", "scanner_ip", "ip"], true)
        .filter(|(_, f)| has_valid_ip_sample(f))
    {
        bindings.push(bind("device.ip", ip_op_for_field(dip, dip_f)));
    }
    if let Some((nd, _)) = fl
        .find_leaves_coalesced_op(&["vulnsfound", "vulns_found", "num_detections"], true)
        .filter(|(_, f)| f.int_ratio >= 0.5)
    {
        bindings.push(bind("num_detections", TransformOp::ToInt { input: Box::new(nd) }));
    }
    if let Some((nh, _)) = fl
        .find_leaves_coalesced_op(&["hostsscanned", "hosts_scanned", "num_network_items"], true)
        .filter(|(_, f)| f.int_ratio >= 0.5)
    {
        bindings.push(bind("num_network_items", TransformOp::ToInt { input: Box::new(nh) }));
    }
    if let Some((dur, _)) = fl
        .find_leaves_coalesced_op(&["durationseconds", "scan_duration", "duration"], true)
        .filter(|(_, f)| f.int_ratio >= 0.5)
    {
        bindings.push(bind("duration", TransformOp::ToInt { input: Box::new(dur) }));
    }
    if let Some((sd, _)) = fl.find_leaves_coalesced_op(&["status", "applianceversion", "signaturesversion"], true) {
        bindings.push(bind("status_detail", sd));
    }
    if let Some((msg, _)) = fl.find_leaves_coalesced_op(&["targetrange", "target_range", "scantitle", "message"], true) {
        bindings.push(bind("message", msg));
    }
    let activity = if let Some((et, _)) = fl.find_leaves_coalesced_op(&["eventtype", "event_type", "status"], true) {
        let mut cases = BTreeMap::new();
        cases.insert("scan_started".to_string(), (1, "Started".to_string()));
        cases.insert("started".to_string(), (1, "Started".to_string()));
        cases.insert("scan_completed".to_string(), (2, "Completed".to_string()));
        cases.insert("completed".to_string(), (2, "Completed".to_string()));
        cases.insert("finished".to_string(), (2, "Completed".to_string()));
        cases.insert("cancelled".to_string(), (3, "Cancelled".to_string()));
        ActivityRule::Mapped {
            source: et,
            cases,
            default_id: 2,
            default_name: "Completed".to_string(),
        }
    } else {
        ActivityRule::Constant {
            activity_id: 2,
            activity_name: "Completed".to_string(),
        }
    };

    BranchSpec {
        name,
        match_values,
        match_conditions: Vec::new(),
        class_uid: 6007,
        class_name,
        category_uid,
        category_name,
        activity,
        time,
        status: None,
        severity_source,
        bindings,
        explicit_profiles: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn synth_generic_base(
    fl: &FieldLookup<'_>,
    name: String,
    match_values: Vec<String>,
    class_uid: u32,
    class_name: String,
    category_uid: u32,
    category_name: String,
    time: Option<TransformOp>,
    severity_source: Option<TransformOp>,
) -> BranchSpec {
    let mut bindings = Vec::new();
    if let Some(msg) = fl.find_leaves_non_sentinel(&["message", "msg", "body", "text"]) {
        bindings.push(bind("message", path_op(msg)));
    }
    if let Some(host) = fl.find_leaves_non_sentinel(&["computer", "hostname", "host"]) {
        bindings.push(bind("device.hostname", path_op(host)));
    }
    if let Some(user) = fl.find_leaves_non_sentinel(&["user", "username", "user_name"]) {
        bindings.push(bind("actor.user.name", path_op(user)));
    }
    BranchSpec {
        name,
        match_values,
        match_conditions: Vec::new(),
        class_uid,
        class_name,
        category_uid,
        category_name,
        activity: ActivityRule::Constant {
            activity_id: 0,
            activity_name: "Unknown".to_string(),
        },
        time,
        status: None,
        severity_source,
        bindings,
        explicit_profiles: Vec::new(),
    }
}

/// Emit dynamic Forge Profile `strip_prefixes` as named-capture regex rules (`kv_strip_prefix_*`)
/// so custom KV framing prefixes loaded remotely compile into the emitted VRL without binary upgrades.
fn synthesize_kv_strip_prefix_templates(profile: &FeedProfile) -> Vec<NamedRegexRule> {
    let reg = crate::profiles::global_profile_registry();
    let mut rules = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for cluster in &profile.sub_clusters {
        if let Some(dyn_prof) = reg.match_cluster(&cluster.fields, &profile.unwrapped_samples) {
            for pat in &dyn_prof.spec.framing.strip_prefixes {
                let inner = pat.trim().trim_start_matches('^');
                if inner.is_empty() {
                    continue;
                }
                let wrapped = format!(r"^(?:{inner})\s*(?P<rest>.*)$");
                if wrapped.len() <= 1024
                    && seen.insert(wrapped.clone())
                    && regex::Regex::new(&wrapped).is_ok()
                {
                    let idx = rules.len();
                    rules.push(NamedRegexRule {
                        name: format!("kv_strip_prefix_{idx}"),
                        pattern: wrapped,
                    });
                }
            }
        }
    }
    rules
}

/// Convert Drain-mined `<*>` text templates (or Stage-1 quote/bracket-aware positional regex hints)
/// into safe linear-time named-capture regexes when `format == DetectedFormat::UnstructuredText`.
fn synthesize_unstructured_regex_templates(profile: &FeedProfile) -> Vec<NamedRegexRule> {
    let mut rules = Vec::new();
    for (cidx, cluster) in profile.sub_clusters.iter().enumerate() {
        for hint in &cluster.profile_hints {
            if hint == "app_security_prose" {
                rules.push(NamedRegexRule {
                    name: "app_security_prose".to_string(),
                    pattern: "(?P<message>.+)".to_string(),
                });
            } else if let Some(pat) = hint.strip_prefix("positional_regex:") {
                if pat.len() <= 2048 && regex::Regex::new(pat).is_ok() {
                    rules.push(NamedRegexRule {
                        name: format!("positional_{cidx}"),
                        pattern: pat.to_string(),
                    });
                }
            }
        }
    }
    if !rules.is_empty() {
        return rules;
    }
    for cluster in &profile.sub_clusters {
        for tmpl in &cluster.templates {
            let mut pattern = String::from("^");
            let mut slot_idx = 0usize;
            for (tok_idx, tok) in tmpl.template.split_whitespace().enumerate() {
                if tok_idx > 0 {
                    pattern.push_str(r"\s+");
                }
                if tok == "<*>" {
                    slot_idx += 1;
                    pattern.push_str(&format!(r"(?P<slot_{slot_idx}>\S+)"));
                } else {
                    pattern.push_str(&regex::escape(tok));
                }
            }
            pattern.push('$');
            if slot_idx > 0 && pattern.len() <= 1024 && regex::Regex::new(&pattern).is_ok() {
                rules.push(NamedRegexRule {
                    name: format!("template_{}", tmpl.template_id),
                    pattern,
                });
            }
        }
    }
    rules
}

// -----------------------------------------------------------------------------
// Deterministic CEGIS Counterexample Repair (Round > 1)
// -----------------------------------------------------------------------------

fn repair_ir_from_diagnostics(
    prior_ir: &OcsfParserIr,
    profile: &FeedProfile,
    diagnostics: &[Diagnostic],
) -> OcsfParserIr {
    let mut ir = prior_ir.clone();

    for diag in diagnostics {
        let code = diag.code.as_str();
        let attr = diag.attribute_path.as_str();

        // 1. SEM001: External FQDN mapped to `device.hostname` on network/HTTP/DNS class
        if code.starts_with("SEM001") {
            for branch in &mut ir.router.branches {
                if !matches!(branch.class_uid, 4001..=4003) {
                    continue;
                }
                let mut moved: Vec<TransformOp> = Vec::new();
                branch.bindings.retain(|b| {
                    if b.target_path == "device.hostname" {
                        moved.push(b.transform.clone());
                        false
                    } else {
                        true
                    }
                });
                for op in moved {
                    let guarded = match op {
                        TransformOp::HostnameGuard { .. } => op,
                        other => TransformOp::HostnameGuard {
                            input: Box::new(other),
                        },
                    };
                    if !branch
                        .bindings
                        .iter()
                        .any(|b| b.target_path == "dst_endpoint.hostname")
                    {
                        branch.bindings.push(bind("dst_endpoint.hostname", guarded.clone()));
                    }
                    if branch.class_uid == 4002
                        && !branch
                            .bindings
                            .iter()
                            .any(|b| b.target_path == "http_request.url.hostname")
                    {
                        branch
                            .bindings
                            .push(bind("http_request.url.hostname", guarded));
                    }
                }
            }
        }

        // 2. SEM002: Auth principal direction on 3002 (`user.name` must prefer TargetUserName)
        if code.starts_with("SEM002") {
            for branch in &mut ir.router.branches {
                if branch.class_uid != 3002 {
                    continue;
                }
                if let Some(cluster) = matching_cluster(profile, branch) {
                    let fl = FieldLookup::new(&cluster.fields);
                    if let Some(tu) = fl.find_leaves_non_sentinel(&[
                        "targetusername",
                        "target_user",
                        "account_name",
                        "username",
                        "user",
                    ]) {
                        upsert_binding(&mut branch.bindings, "user.name", path_op(tu));
                    }
                    if let Some(td) = fl.find_leaves_non_sentinel(&["targetdomainname", "target_domain"]) {
                        upsert_binding(&mut branch.bindings, "user.domain", path_op(td));
                    }
                    if let Some(tsid) = fl.find_leaves_non_sentinel(&["targetusersid", "user_sid"]) {
                        upsert_binding(&mut branch.bindings, "user.uid", path_op(tsid));
                    }
                }
            }
        }

        // 3. SEM003: Process lineage direction on 1007 (child -> process, parent -> parent_process + actor.process)
        if code.starts_with("SEM003") {
            for branch in &mut ir.router.branches {
                if branch.class_uid != 1007 {
                    continue;
                }
                if let Some(cluster) = matching_cluster(profile, branch) {
                    let fl = FieldLookup::new(&cluster.fields);
                    if let Some(img) = fl.find_leaves_non_sentinel(&["image", "newprocessname", "targetimage"]) {
                        upsert_binding(
                            &mut branch.bindings,
                            "process.name",
                            TransformOp::Basename {
                                input: Box::new(path_op(img)),
                            },
                        );
                        upsert_binding(&mut branch.bindings, "process.file.path", path_op(img));
                        upsert_binding(
                            &mut branch.bindings,
                            "process.file.name",
                            TransformOp::Basename {
                                input: Box::new(path_op(img)),
                            },
                        );
                    }
                    if let Some(pimg) = fl.find_leaves_non_sentinel(&["parentimage", "parentprocessname", "sourceimage"]) {
                        upsert_binding(
                            &mut branch.bindings,
                            "process.parent_process.name",
                            TransformOp::Basename {
                                input: Box::new(path_op(pimg)),
                            },
                        );
                        upsert_binding(
                            &mut branch.bindings,
                            "actor.process.name",
                            TransformOp::Basename {
                                input: Box::new(path_op(pimg)),
                            },
                        );
                    }
                }
            }
        }

        // 4. SEM004: Constant activity_id where dynamic HTTP method or readOnly exists
        if code.starts_with("SEM004") {
            for branch in &mut ir.router.branches {
                if !matches!(branch.activity, ActivityRule::Constant { .. }) {
                    continue;
                }
                if let Some(cluster) = matching_cluster(profile, branch) {
                    let fl = FieldLookup::new(&cluster.fields);
                    if branch.class_uid == 4002 {
                        if let Some(mf) = fl
                            .find_leaves_non_sentinel(&["method", "http_method", "request_method"])
                            .or_else(|| {
                                fl.find_best_by(|f| {
                                    if f.http_method_ratio >= 0.5 {
                                        f.http_method_ratio
                                    } else {
                                        0.0
                                    }
                                })
                            })
                        {
                            branch.activity = http_method_activity_rule(path_op(mf));
                        }
                    } else if branch.class_uid == 6003 {
                        if let Some(ro) = fl.find_leaves_non_sentinel(&["readonly"]) {
                            let mut cases = BTreeMap::new();
                            cases.insert("true".to_string(), (2, "Read".to_string()));
                            cases.insert("false".to_string(), (3, "Update".to_string()));
                            branch.activity = ActivityRule::Mapped {
                                source: path_op(ro),
                                cases,
                                default_id: 99,
                                default_name: "Other".to_string(),
                            };
                        }
                    }
                }
            }
        }

        // 5. SEM006_SILENT_NULL: Case-mismatch or wrong path on a binding -> rewrite to exact casing in FeedProfile
        if code.starts_with("SEM006") && !attr.is_empty() {
            for branch in &mut ir.router.branches {
                let Some(cluster) = matching_cluster(profile, branch) else {
                    continue;
                };
                for binding in &mut branch.bindings {
                    if binding.target_path != attr {
                        continue;
                    }
                    if let Some(segs) = binding.transform.primary_source_path() {
                        let dotted_lc = segs.join(".").to_ascii_lowercase();
                        let leaf_lc = segs
                            .last()
                            .map(|s| s.to_ascii_lowercase())
                            .unwrap_or_default();
                        let replacement = cluster
                            .fields
                            .values()
                            .find(|f| f.path.to_ascii_lowercase() == dotted_lc && !FieldLookup::is_sentinel_only(f))
                            .or_else(|| {
                                FieldLookup::new(&cluster.fields)
                                    .find_leaves_non_sentinel(&[leaf_lc.as_str()])
                            });
                        if let Some(exact_field) = replacement {
                            rewrite_primary_path(&mut binding.transform, &exact_field.path_segments);
                        }
                    }
                }
            }
        }

        // 6. Gate 3 contract errors: regex failure on `*.ip`, unknown attribute, missing constraint
        if code == "attribute_regex_failed" && attr.ends_with(".ip") {
            for branch in &mut ir.router.branches {
                for binding in &mut branch.bindings {
                    if binding.target_path == attr && !matches!(binding.transform, TransformOp::IpGuard { .. }) {
                        let orig = binding.transform.clone();
                        binding.transform = TransformOp::IpGuard {
                            input: Box::new(orig),
                        };
                    }
                }
            }
        }

        if code == "attribute_unknown" && !attr.is_empty() {
            for branch in &mut ir.router.branches {
                branch.bindings.retain(|b| b.target_path != attr);
            }
        }

        if code == "constraint_failed" {
            for branch in &mut ir.router.branches {
                let Some(cluster) = matching_cluster(profile, branch) else {
                    continue;
                };
                let fl = FieldLookup::new(&cluster.fields);
                if branch.class_uid == 3002
                    && !branch
                        .bindings
                        .iter()
                        .any(|b| b.target_path.starts_with("dst_endpoint.") || b.target_path.starts_with("service."))
                {
                    if let Some(comp) = fl.find_leaves_non_sentinel(&["computer", "hostname", "host"]) {
                        branch.bindings.push(bind(
                            "dst_endpoint.hostname",
                            TransformOp::HostnameGuard {
                                input: Box::new(path_op(comp)),
                            },
                        ));
                    }
                } else if branch.class_uid == 4003
                    && !branch
                        .bindings
                        .iter()
                        .any(|b| b.target_path.starts_with("src_endpoint.") || b.target_path.starts_with("dst_endpoint."))
                {
                    if let Some(comp) = fl.find_leaves_non_sentinel(&["computer", "hostname", "host"]) {
                        branch.bindings.push(bind(
                            "src_endpoint.hostname",
                            TransformOp::HostnameGuard {
                                input: Box::new(path_op(comp)),
                            },
                        ));
                    }
                }
            }
        }

        // 7. HTTP_METHOD_UNSUPPORTED: Never invent a constant HTTP verb (`Get`/`Post`/...) on 4002
        //    when `http_request.http_method` is unmapped; switch to OCSF 99 ("Other").
        if code == "HTTP_METHOD_UNSUPPORTED" {
            for branch in &mut ir.router.branches {
                if branch.class_uid == 4002
                    && matches!(branch.activity, ActivityRule::Constant { activity_id: 1..=9, .. })
                    && !branch
                        .bindings
                        .iter()
                        .any(|b| b.target_path == "http_request.http_method")
                {
                    branch.activity = ActivityRule::Constant {
                        activity_id: 99,
                        activity_name: "Other".to_string(),
                    };
                }
            }
        }

        // 8. SEM-008: Authentication/login branch misclassified as Network Activity (4001) ->
        //    re-synthesize that branch cleanly as Authentication (3002).
        if code == "SEM-008" {
            for idx in 0..ir.router.branches.len() {
                if ir.router.branches[idx].class_uid != 4001 {
                    continue;
                }
                let Some(cluster) = matching_cluster(profile, &ir.router.branches[idx]) else {
                    continue;
                };
                if !cluster_is_auth_misclassified_as_network(cluster) {
                    continue;
                }
                let fl = FieldLookup::new(&cluster.fields);
                let (cn, cat_uid, cat_name) = class_metadata(3002);
                let match_values = ir.router.branches[idx].match_values.clone();
                let match_conditions = ir.router.branches[idx].match_conditions.clone();
                let time = ir.router.branches[idx].time.clone();
                let sev = ir.router.branches[idx].severity_source.clone();
                let mut rebuilt = synth_auth_3002(
                    cluster,
                    &fl,
                    format!("repaired_auth_{idx}_3002"),
                    match_values,
                    cn,
                    cat_uid,
                    cat_name,
                    time,
                    sev,
                );
                rebuilt.match_conditions = match_conditions;
                crate::contract_binder::bind_remaining_from_ocsf_contract(
                    crate::contract::OcsfContract::global(),
                    cluster,
                    &mut rebuilt,
                );
                ir.router.branches[idx] = rebuilt;
            }
        }

        // 9. SEM-009: All parsed events collapsed to a single constant `time` despite distinct raw
        //    timestamps -> coalesce alternate explicit event-time fields ahead of the collapsed
        //    primary, strictly excluding entity/lifecycle date keys (`account_created_at`, etc.).
        if code == "SEM-009" {
            let mut feed_ts_fields: Vec<&FieldShapeProfile> = profile
                .sub_clusters
                .iter()
                .flat_map(|c| c.fields.values())
                .filter(|f| {
                    crate::contract_binder::is_valid_timestamp_shaped(f)
                        && !is_entity_lifecycle_date_key(f, false)
                })
                .collect();
            feed_ts_fields.sort_by(|a, b| {
                b.distinct_count
                    .cmp(&a.distinct_count)
                    .then_with(|| b.non_empty_count.cmp(&a.non_empty_count))
                    .then_with(|| a.path.cmp(&b.path))
            });
            for branch in &mut ir.router.branches {
                if branch.class_uid == 0 {
                    continue;
                }
                let existing_paths: Vec<Vec<String>> = branch
                    .time
                    .as_ref()
                    .map(TransformOp::all_source_paths)
                    .unwrap_or_default();
                let primary_vals: HashSet<String> = profile
                    .sub_clusters
                    .iter()
                    .flat_map(|c| c.fields.values())
                    .filter(|f| existing_paths.contains(&f.path_segments))
                    .flat_map(|f| f.sample_values.iter().cloned())
                    .collect();
                let mut new_paths: Vec<Vec<String>> = Vec::new();
                for f in &feed_ts_fields {
                    if existing_paths.contains(&f.path_segments)
                        || new_paths.contains(&f.path_segments)
                    {
                        continue;
                    }
                    let has_distinct_val = f.distinct_count > 1
                        || f.sample_values.iter().any(|v| !primary_vals.contains(v));
                    if has_distinct_val {
                        new_paths.push(f.path_segments.clone());
                    }
                }
                if !new_paths.is_empty() {
                    for p in existing_paths {
                        if !new_paths.contains(&p) {
                            new_paths.push(p);
                        }
                    }
                    branch.time = Some(TransformOp::ParseTimestamp {
                        input: Box::new(if new_paths.len() > 1 {
                            TransformOp::Coalesce { paths: new_paths }
                        } else {
                            TransformOp::Path {
                                segments: new_paths.remove(0),
                            }
                        }),
                        format_hint: None,
                    });
                }
            }
        }
    }

    ir
}

fn matching_cluster<'a>(
    profile: &'a FeedProfile,
    branch: &BranchSpec,
) -> Option<&'a SubClusterProfile> {
    if branch.has_match_criteria() {
        if let Some(c) = profile.sub_clusters.iter().find(|c| {
            c.discriminator_value.as_ref().is_some_and(|dv| {
                branch.match_values.contains(dv)
                    || branch
                        .match_conditions
                        .iter()
                        .any(|cond| cond.field_path().is_none() && cond.matches_value(dv))
            })
        }) {
            return Some(c);
        }
    }
    profile
        .sub_clusters
        .iter()
        .find(|c| c.candidate_classes.first().is_some_and(|cc| cc.class_uid == branch.class_uid))
        .or_else(|| profile.sub_clusters.first())
}

fn upsert_binding(bindings: &mut Vec<FieldBinding>, target_path: &str, transform: TransformOp) {
    if let Some(existing) = bindings.iter_mut().find(|b| b.target_path == target_path) {
        existing.transform = transform;
    } else {
        bindings.push(bind(target_path, transform));
    }
}

fn rewrite_primary_path(op: &mut TransformOp, new_segments: &[String]) {
    match op {
        TransformOp::Path { segments } => {
            *segments = new_segments.to_vec();
        }
        TransformOp::Coalesce { paths } => {
            if let Some(first) = paths.first_mut() {
                *first = new_segments.to_vec();
            }
        }
        TransformOp::KvArrayLookup { array_path, .. } => {
            *array_path = new_segments.to_vec();
        }
        TransformOp::Constant { .. } => {}
        TransformOp::Concat { parts, .. } => {
            if let Some(first) = parts.first_mut() {
                rewrite_primary_path(first, new_segments);
            }
        }
        TransformOp::Object { fields } | TransformOp::ObjectArray { fields } => {
            if let Some((_, first)) = fields.iter_mut().next() {
                rewrite_primary_path(first, new_segments);
            }
        }
        TransformOp::Lowercase { input }
        | TransformOp::Uppercase { input }
        | TransformOp::ToInt { input }
        | TransformOp::ToFloat { input }
        | TransformOp::ToBool { input }
        | TransformOp::ToString { input }
        | TransformOp::WrapArray { input }
        | TransformOp::SplitHostPort { input, .. }
        | TransformOp::SplitIndex { input, .. }
        | TransformOp::Basename { input }
        | TransformOp::RegexExtract { input, .. }
        | TransformOp::ParseTimestamp { input, .. }
        | TransformOp::KvHashExtract { input, .. }
        | TransformOp::EnumMap { input, .. }
        | TransformOp::IpGuard { input }
        | TransformOp::HostnameGuard { input }
        | TransformOp::HashEntryArray { input, .. } => rewrite_primary_path(input, new_segments),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Wave 6C: pure-ftpd writes `Authentication failed for user [root]`; the account is "root",
    /// not the word "user" (the deterministic parser set user.name = "user" on every such line).
    #[test]
    fn w6c_auth_prose_user_regex_reads_bracketed_accounts() {
        let re = regex::Regex::new(AUTH_PROSE_USER_RE_STR).unwrap();
        let user = |s: &str| re.captures(s).and_then(|c| c.name("user")).map(|m| m.as_str().to_string());
        assert_eq!(user("pure-ftpd: (?@172.21.10.2) [WARNING] Authentication failed for user [root]").as_deref(), Some("root"));
        assert_eq!(user("Failed password for invalid user admin from 10.0.0.9 port 22 ssh2").as_deref(), Some("admin"));
        assert_eq!(user("Accepted publickey for alice from 10.0.0.5 port 50022 ssh2").as_deref(), Some("alice"));
        assert_eq!(user("login failed for user 'bob'").as_deref(), Some("bob"));
        assert_eq!(user("user=carol action=login").as_deref(), Some("carol"));
        assert_eq!(user("authentication failure for user <dave>").as_deref(), Some("dave"));
    }
    use crate::types::{ClassCandidate, EnvelopeKind};
    use crate::vrl_compiler::compile_ir_to_vrl;
    use std::collections::BTreeSet;
    use vrl::compiler::runtime::Runtime as VrlRuntime;
    use vrl::compiler::{TargetValue, TimeZone};
    use vrl::value::{KeyString, Secrets, Value as VrlValue};

    fn load_real_feeds() -> BTreeMap<String, Vec<String>> {
        let raw = include_str!("../tests/fixtures/real_feeds.json");
        serde_json::from_str(raw).expect("parse real_feeds.json")
    }

    /// Lightweight local profiler helper for standalone unit tests (mirrors Worker 2's FeedProfile output).
    fn test_profile_json_samples(
        samples: &[String],
        discriminator: Option<&str>,
    ) -> FeedProfile {
        let parsed: Vec<Value> = samples
            .iter()
            .filter_map(|s| serde_json::from_str(s).ok())
            .collect();

        let mut grouped: BTreeMap<Option<String>, Vec<(usize, &Value)>> = BTreeMap::new();
        for (i, v) in parsed.iter().enumerate() {
            let key = discriminator.and_then(|d| {
                v.get(d).map(|dv| match dv {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
            });
            grouped.entry(key).or_default().push((i, v));
        }

        let mut sub_clusters = Vec::new();
        for (dv, items) in grouped {
            let mut fields: BTreeMap<String, FieldShapeProfile> = BTreeMap::new();
            for (_, v) in &items {
                flatten_into(v, &mut Vec::new(), &mut fields);
            }
            let total = items.len();
            for f in fields.values_mut() {
                f.total_seen = total;
                finalize_ratios(f);
            }
            sub_clusters.push(SubClusterProfile {
                cluster_id: dv.clone().unwrap_or_else(|| "all".to_string()),
                discriminator_value: dv,
                sample_indices: items.iter().map(|(i, _)| *i).collect(),
                sample_count: total,
                fields,
                candidate_classes: Vec::new(),
                representative_samples: items
                    .iter()
                    .take(2)
                    .map(|(i, _)| samples[*i].clone())
                    .collect(),
                templates: Vec::new(),
                profile_hints: Vec::new(),
            });
        }

        FeedProfile {
            envelope: EnvelopeKind::None,
            format: DetectedFormat::Json,
            total_samples: samples.len(),
            discriminator_path: discriminator.map(|d| vec![d.to_string()]),
            discriminator_normalize: None,
            discriminator_mutual_info: if discriminator.is_some() { 0.85 } else { 0.0 },
            sub_clusters,
            unwrapped_samples: samples.to_vec(),
            raw_samples: samples.to_vec(),
        }
    }

    fn flatten_into(
        val: &Value,
        prefix: &mut Vec<String>,
        out: &mut BTreeMap<String, FieldShapeProfile>,
    ) {
        match val {
            Value::Object(map) => {
                for (k, v) in map {
                    prefix.push(k.clone());
                    flatten_into(v, prefix, out);
                    prefix.pop();
                }
            }
            Value::Array(_) => {
                if !prefix.is_empty() {
                    let path = prefix.join(".");
                    let entry = out.entry(path.clone()).or_insert_with(|| FieldShapeProfile {
                        path,
                        path_segments: prefix.clone(),
                        leaf_name: prefix.last().unwrap().to_ascii_lowercase(),
                        is_array: true,
                        ..Default::default()
                    });
                    entry.is_array = true;
                }
            }
            _ => {
                if prefix.is_empty() {
                    return;
                }
                let path = prefix.join(".");
                let entry = out.entry(path.clone()).or_insert_with(|| FieldShapeProfile {
                    path,
                    path_segments: prefix.clone(),
                    leaf_name: prefix.last().unwrap().to_ascii_lowercase(),
                    ..Default::default()
                });
                let s = match val {
                    Value::Null => return,
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                if !s.is_empty() && s != "-" {
                    entry.non_empty_count += 1;
                }
                if entry.sample_values.len() < 8 {
                    entry.sample_values.push(s);
                }
            }
        }
    }

    fn finalize_ratios(f: &mut FieldShapeProfile) {
        if f.sample_values.is_empty() {
            return;
        }
        let n = f.sample_values.len() as f64;
        let ip_port_re = regex::Regex::new(r"^(?:\[[^\]]+\]|(?:\d+\.){3}\d+):\d+$").unwrap();
        let ip_port_cnt = f
            .sample_values
            .iter()
            .filter(|v| ip_port_re.is_match(v))
            .count();
        f.ip_port_ratio = ip_port_cnt as f64 / n;

        let http_methods = ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "CONNECT", "PATCH"];
        let hm_cnt = f
            .sample_values
            .iter()
            .filter(|v| http_methods.contains(&v.to_ascii_uppercase().as_str()))
            .count();
        f.http_method_ratio = hm_cnt as f64 / n;

        let outcomes = ["allow", "block", "deny", "success", "failure", "ok"];
        let out_cnt = f
            .sample_values
            .iter()
            .filter(|v| outcomes.contains(&v.to_ascii_lowercase().as_str()))
            .count();
        f.outcome_ratio = out_cnt as f64 / n;

        let mut etlds = BTreeSet::new();
        for v in &f.sample_values {
            let parts: Vec<&str> = v.split('.').collect();
            if parts.len() >= 2 && !v.ends_with(".local") && !v.ends_with(".corp") {
                etlds.insert(format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]));
            }
        }
        f.public_etld1_count = etlds.len();
    }

    struct CompiledVrl {
        program: vrl::compiler::Program,
    }

    impl CompiledVrl {
        fn compile(vrl_src: &str) -> Self {
            let fns: Vec<_> = vrl::stdlib::all()
                .into_iter()
                .filter(|f| f.identifier() != "get_env_var")
                .collect();
            let compiled = vrl::compiler::compile(vrl_src, &fns).unwrap_or_else(|diags| {
                panic!(
                    "VRL compile failed:\n{}\n--- VRL ---\n{vrl_src}",
                    vrl::diagnostic::Formatter::new(vrl_src, diags)
                );
            });
            assert!(
                compiled.warnings.is_empty(),
                "VRL emitted warnings:\n{}",
                vrl::diagnostic::Formatter::new(vrl_src, compiled.warnings)
            );
            Self {
                program: compiled.program,
            }
        }

        fn run(&self, raw: &str) -> Value {
            let mut obj = BTreeMap::new();
            obj.insert(
                KeyString::from("message"),
                VrlValue::Bytes(raw.as_bytes().to_vec().into()),
            );
            let mut target = TargetValue {
                value: VrlValue::Object(obj),
                metadata: VrlValue::Object(BTreeMap::new()),
                secrets: Secrets::default(),
            };
            let mut runtime = VrlRuntime::default();
            let utc = TimeZone::parse("UTC").expect("UTC timezone");
            runtime
                .resolve(&mut target, &self.program, &utc)
                .expect("VRL runtime");
            serde_json::to_value(&target.value).expect("to json")
        }
    }

    #[test]
    fn blind_conduit_proxy_synthesizes_and_executes_accurately() {
        let feeds = load_real_feeds();
        let samples = &feeds["conduit_proxy"];
        let profile = test_profile_json_samples(samples, None);
        let ir = synthesize_ir_deterministic(&profile, Some("conduit_proxy"), None, &[])
            .expect("synth conduit_proxy");
        assert!(ir.validate_static().is_ok());

        let vrl = compile_ir_to_vrl(&ir).expect("compile conduit_proxy");
        let prog = CompiledVrl::compile(&vrl);
        for (i, s) in samples.iter().enumerate() {
            let out = prog.run(s);
            assert_eq!(out["class_uid"], 4002);
            assert!(out.get("device").is_none(), "SEM001: NEVER emit device on HTTP proxy!");
            assert_eq!(out["http_request"]["url"]["hostname"], out["dst_endpoint"]["hostname"]);
            assert!(out["src_endpoint"]["ip"].as_str().unwrap().starts_with("10.1."));
            assert!(out["dst_endpoint"]["ip"].as_str().is_some());
            assert_eq!(out["dst_endpoint"]["port"], 443);
            assert!(out["traffic"]["bytes_in"].as_i64().unwrap() > 0);
            assert!(out["traffic"]["bytes_out"].as_i64().unwrap() > 0);
            assert_eq!(out["disposition_id"], 1);
            assert_eq!(out["status_id"], 1);
            assert!(out["time"].as_i64().unwrap() > 1_700_000_000_000);
            let profiles = out["metadata"]["profiles"].as_array().unwrap();
            assert!(profiles.iter().any(|p| p == "security_control"));
            if i == 3 {
                // Sample 4 is DELETE -> activity_id 2!
                assert_eq!(out["activity_id"], 2);
                assert_eq!(out["activity_name"], "Delete");
                assert_eq!(out["type_uid"], 400202);
                assert_eq!(out["http_response"]["code"], 301);
            } else {
                assert_eq!(out["activity_id"], 3);
                assert_eq!(out["activity_name"], "Get");
                assert_eq!(out["type_uid"], 400203);
            }
        }
        let garbage = prog.run("<<<GARBAGE>>>");
        assert_eq!(garbage["class_uid"], 0);
    }

    #[test]
    fn blind_mixed_sysmon_routes_eid_1_3_5_7_10_22_correctly() {
        let feeds = load_real_feeds();
        let mut combined = Vec::new();
        combined.extend(feeds["sysmon_eid1_proc_create"].iter().take(2).cloned());
        combined.extend(feeds["sysmon_eid3_network"].iter().take(2).cloned());
        combined.extend(feeds["sysmon_eid22_dns"].iter().take(2).cloned());
        combined.extend(feeds["sysmon_mixed"].iter().take(4).cloned());
        // Synthetic Sysmon EID 7 (Module Activity)
        combined.push(r#"{"channel":"Microsoft-Windows-Sysmon/Operational","computer":"WS-ENG-01.corp.local","event_data":{"Hashes":"SHA256=1CD644B750884906B707419C8F40598C04F1402E4E93CBF4A33F3254846DC870","Image":"C:\\Windows\\System32\\rundll32.exe","ImageLoaded":"C:\\Windows\\System32\\amsi.dll","ProcessGuid":"{11111111-1111-1111-1111-111111111111}","ProcessId":"4242","User":"CORP.LOCAL\\jdoe","UtcTime":"2026-11-26 23:35:42.375"},"event_id":7,"timestamp":"2026-11-26T23:35:42.375766Z"}"#.to_string());

        let profile = test_profile_json_samples(&combined, Some("event_id"));
        let ir = synthesize_ir_deterministic(&profile, Some("windows_sysmon"), None, &[])
            .expect("synth sysmon");
        assert!(ir.validate_static().is_ok());
        assert_eq!(ir.router.branches.len(), 6, "expected EIDs 1, 3, 5, 7, 10, 22");

        let vrl = compile_ir_to_vrl(&ir).expect("compile sysmon");
        let prog = CompiledVrl::compile(&vrl);

        // EID 1: Process Launch
        let o1 = prog.run(&feeds["sysmon_eid1_proc_create"][0]);
        assert_eq!(o1["class_uid"], 1007);
        assert_eq!(o1["activity_id"], 1);
        assert_eq!(o1["device"]["hostname"], "WS-ENG-102.corp.local");
        assert_eq!(o1["process"]["name"], "MpCmdRun.exe");
        assert_eq!(o1["process"]["pid"], 6674);
        assert_eq!(o1["process"]["parent_process"]["name"], "explorer.exe");
        assert_eq!(o1["process"]["parent_process"]["pid"], 4037);
        assert_eq!(o1["actor"]["process"]["name"], "explorer.exe");
        assert_eq!(o1["actor"]["user"]["name"], "CORP.LOCAL\\wlee");
        assert_eq!(o1["process"]["file"]["hashes"][0]["algorithm_id"], 3);
        assert_eq!(
            o1["process"]["file"]["hashes"][0]["value"],
            "1cd644b750884906b707419c8f40598c04f1402e4e93cbf4a33f3254846dc870"
        );

        // EID 3: Network Activity
        let o3 = prog.run(&feeds["sysmon_eid3_network"][0]);
        assert_eq!(o3["class_uid"], 4001);
        assert_eq!(o3["device"]["hostname"], "LT-EXEC-018.corp.local");
        assert_eq!(o3["src_endpoint"]["ip"], "10.1.7.55");
        assert_eq!(o3["src_endpoint"]["port"], 53324);
        assert_eq!(o3["dst_endpoint"]["ip"], "159.35.247.20");
        assert_eq!(o3["dst_endpoint"]["port"], 3389);
        assert_eq!(o3["connection_info"]["protocol_name"], "tcp");
        assert_eq!(o3["connection_info"]["direction_id"], 2);
        assert_eq!(o3["actor"]["process"]["name"], "svchost.exe");
        assert_eq!(o3["actor"]["user"]["name"], "CORP.LOCAL\\myoung");

        // EID 22: DNS Activity
        let o22 = prog.run(&feeds["sysmon_eid22_dns"][0]);
        assert_eq!(o22["class_uid"], 4003);
        assert_eq!(o22["query"]["hostname"], "cdn.jsdelivr.net");
        assert_eq!(o22["device"]["hostname"], "SRV-PROXY02.corp.local");
        assert_eq!(o22["src_endpoint"]["hostname"], "SRV-PROXY02.corp.local");
        assert_eq!(o22["actor"]["process"]["name"], "svchost.exe");

        // EID 10: Process Access
        let o10 = prog.run(&feeds["sysmon_mixed"][0]);
        assert_eq!(o10["class_uid"], 1007);
        assert_eq!(o10["activity_id"], 3);
        assert_eq!(o10["process"]["name"], "msedge.exe");
        assert_eq!(o10["process"]["pid"], 20751);
        assert_eq!(o10["actor"]["process"]["name"], "svchost.exe");
        assert_eq!(o10["actor"]["process"]["pid"], 14921);
        assert_eq!(o10["actor"]["user"]["name"], "CORP.LOCAL\\rgonzalez");

        // EID 5: Process Terminate
        let o5 = prog.run(&feeds["sysmon_mixed"][2]);
        assert_eq!(o5["class_uid"], 1007);
        assert_eq!(o5["activity_id"], 2);
        assert_eq!(o5["process"]["name"], "MicrosoftEdgeUpdate.exe");
        assert_eq!(o5["actor"]["user"]["name"], "CORP.LOCAL\\sanderson");

        // EID 7: Module Load
        let o7 = prog.run(combined.last().unwrap());
        assert_eq!(o7["class_uid"], 1005);
        assert_eq!(o7["module"]["file"]["name"], "amsi.dll");
        assert_eq!(o7["module"]["file"]["path"], r"C:\Windows\System32\amsi.dll");
        assert_eq!(o7["module"]["load_type_id"], 0);
        assert_eq!(o7["module"]["file"]["hashes"][0]["algorithm_id"], 3);
        assert_eq!(o7["actor"]["process"]["name"], "rundll32.exe");
        assert_eq!(o7["actor"]["user"]["name"], "CORP.LOCAL\\jdoe");

        let garbage = prog.run("<<<GARBAGE>>>");
        assert_eq!(garbage["class_uid"], 0);
    }

    #[test]
    fn blind_windows_event_4624_apache_access_and_aws_cloudtrail() {
        let feeds = load_real_feeds();

        // 1. Windows Event 4624 / 4625
        let win_samples = &feeds["windows_event_4624"];
        let win_profile = test_profile_json_samples(win_samples, None);
        let win_ir = synthesize_ir_deterministic(&win_profile, Some("windows_security"), None, &[])
            .expect("synth win 4624");
        let win_vrl = compile_ir_to_vrl(&win_ir).expect("compile win 4624");
        let win_prog = CompiledVrl::compile(&win_vrl);
        let w0 = win_prog.run(&win_samples[0]);
        assert_eq!(w0["class_uid"], 3002);
        assert_eq!(w0["user"]["name"], "mhernandez");
        assert_eq!(w0["user"]["domain"], "CORP.LOCAL");
        assert!(w0["user"]["uid"].as_str().unwrap().starts_with("S-1-5-21-"));
        assert_eq!(w0["src_endpoint"]["ip"], "10.1.5.178");
        assert_eq!(w0["src_endpoint"]["port"], 52758);
        assert_eq!(w0["src_endpoint"]["hostname"], "WS-FIN-120");
        assert_eq!(w0["dst_endpoint"]["hostname"], "WS-OPS-053.corp.local");
        assert_eq!(w0["device"]["hostname"], "WS-OPS-053.corp.local");
        assert_eq!(w0["auth_protocol"], "Negotiate");
        assert_eq!(w0["status_id"], 1);
        // Sample 5 is 4625 failure
        let w4 = win_prog.run(&win_samples[4]);
        assert_eq!(w4["class_uid"], 3002);
        assert_eq!(w4["user"]["name"], "ewhite");
        assert_eq!(w4["status_id"], 2);

        // 2. Apache Combined Access
        let apache_samples = &feeds["apache_access"];
        let mut apache_fields = BTreeMap::new();
        for (k, samples_v) in [
            ("host", vec!["29.15.180.247", "189.81.34.239"]),
            ("user", vec!["-", "-"]),
            ("timestamp", vec!["2026-11-26T23:35:42Z"]),
            ("method", vec!["GET", "HEAD", "POST", "PUT"]),
            ("path", vec!["/admin", "/api/v1/events"]),
            ("protocol", vec!["HTTP/1.1"]),
            ("status", vec!["502", "200", "503"]),
            ("size", vec!["1327", "31240"]),
            ("referrer", vec!["-", "https://app.example.com/dashboard"]),
            ("agent", vec!["curl/8.5.0"]),
        ] {
            let mut fp = FieldShapeProfile {
                path: k.to_string(),
                path_segments: vec![k.to_string()],
                leaf_name: k.to_string(),
                total_seen: 5,
                non_empty_count: if k == "user" { 0 } else { 5 },
                sample_values: samples_v.into_iter().map(String::from).collect(),
                ..Default::default()
            };
            finalize_ratios(&mut fp);
            apache_fields.insert(k.to_string(), fp);
        }
        let apache_profile = FeedProfile {
            envelope: EnvelopeKind::None,
            format: DetectedFormat::ApacheCombined,
            total_samples: apache_samples.len(),
            sub_clusters: vec![SubClusterProfile {
                cluster_id: "all".to_string(),
                sample_count: apache_samples.len(),
                fields: apache_fields,
                candidate_classes: vec![ClassCandidate {
                    class_uid: 4002,
                    class_name: "HTTP Activity".to_string(),
                    score: 10.0,
                    rationale: "ApacheCombined".to_string(),
                }],
                ..Default::default()
            }],
            raw_samples: apache_samples.clone(),
            unwrapped_samples: apache_samples.clone(),
            ..Default::default()
        };
        let apache_ir = synthesize_ir_deterministic(&apache_profile, Some("apache_access"), None, &[])
            .expect("synth apache");
        let apache_vrl = compile_ir_to_vrl(&apache_ir).expect("compile apache");
        let apache_prog = CompiledVrl::compile(&apache_vrl);
        let a0 = apache_prog.run(&apache_samples[0]);
        assert_eq!(a0["class_uid"], 4002);
        assert_eq!(a0["activity_id"], 3); // GET
        assert_eq!(a0["src_endpoint"]["ip"], "29.15.180.247");
        assert_eq!(a0["http_request"]["url"]["path"], "/admin");
        assert_eq!(a0["http_request"]["user_agent"], "curl/8.5.0");
        assert_eq!(a0["http_response"]["code"], 502);
        assert_eq!(a0["http_response"]["length"], 1327);
        assert_eq!(a0["status_id"], 2); // 502 Failure
        assert!(a0["time"].as_i64().unwrap() > 1_700_000_000_000);
        assert!(a0.get("actor").is_none()); // user is "-"

        let a3 = apache_prog.run(&apache_samples[3]);
        assert_eq!(a3["activity_id"], 6); // POST
        assert_eq!(a3["http_request"]["referrer"], "https://app.example.com/dashboard");
        assert_eq!(apache_prog.run("<<<GARBAGE>>>")["class_uid"], 0);

        // 3. AWS CloudTrail
        let ct_samples = &feeds["aws_cloudtrail"];
        let ct_profile = test_profile_json_samples(ct_samples, None);
        let ct_ir = synthesize_ir_deterministic(&ct_profile, Some("aws_cloudtrail"), None, &[])
            .expect("synth cloudtrail");
        let ct_vrl = compile_ir_to_vrl(&ct_ir).expect("compile cloudtrail");
        let ct_prog = CompiledVrl::compile(&ct_vrl);
        let c0 = ct_prog.run(&ct_samples[0]);
        assert_eq!(c0["class_uid"], 6003);
        assert_eq!(c0["activity_id"], 2); // readOnly: true -> Read
        assert_eq!(c0["api"]["operation"], "DescribeLoadBalancers");
        assert_eq!(c0["api"]["service"]["name"], "elasticloadbalancing.amazonaws.com");
        assert_eq!(c0["cloud"]["provider"], "AWS");
        assert_eq!(c0["cloud"]["account"]["uid"], "345678901234");
        assert_eq!(c0["cloud"]["region"], "us-east-2");
        assert_eq!(c0["src_endpoint"]["ip"], "198.51.100.10");
        assert_eq!(c0["actor"]["user"]["name"], "alice.johnson");
        assert_eq!(c0["actor"]["user"]["uid"], "arn:aws:iam::345678901234:user/alice.johnson");
        assert!(c0["metadata"]["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p == "cloud"));

        let c1 = ct_prog.run(&ct_samples[1]);
        assert_eq!(c1["activity_id"], 3); // readOnly: false -> Update
        assert_eq!(ct_prog.run("<<<GARBAGE>>>")["class_uid"], 0);
    }

    #[test]
    fn cegis_counterexample_repair_fixes_sem001_sem002_sem004_and_sem006() {
        let feeds = load_real_feeds();

        // Broken conduit_proxy IR: device.hostname + constant activity + wrong casing on client_ip
        let proxy_profile = test_profile_json_samples(&feeds["conduit_proxy"], None);
        let mut broken_proxy = synthesize_ir_deterministic(&proxy_profile, Some("proxy"), None, &[]).unwrap();
        broken_proxy.router.branches[0].activity = ActivityRule::Constant {
            activity_id: 3,
            activity_name: "Get".to_string(),
        };
        broken_proxy.router.branches[0].bindings.retain(|b| {
            b.target_path != "dst_endpoint.hostname" && b.target_path != "http_request.url.hostname"
        });
        broken_proxy.router.branches[0].bindings.push(bind(
            "device.hostname",
            TransformOp::Path {
                segments: vec!["host".to_string()],
            },
        ));
        upsert_binding(
            &mut broken_proxy.router.branches[0].bindings,
            "src_endpoint.ip",
            TransformOp::IpGuard {
                input: Box::new(TransformOp::Path {
                    segments: vec!["Client_IP".to_string()], // wrong casing!
                }),
            },
        );

        let diags = vec![
            Diagnostic {
                gate: "gate4_linter".to_string(),
                code: "SEM001".to_string(),
                attribute_path: "device.hostname".to_string(),
                message: "external FQDN on device.hostname".to_string(),
                suggestion: None,
            },
            Diagnostic {
                gate: "gate4_linter".to_string(),
                code: "SEM004".to_string(),
                attribute_path: "activity_id".to_string(),
                message: "constant activity_id on HTTP".to_string(),
                suggestion: None,
            },
            Diagnostic {
                gate: "gate4_linter".to_string(),
                code: "SEM006_SILENT_NULL".to_string(),
                attribute_path: "src_endpoint.ip".to_string(),
                message: "silent null due to casing".to_string(),
                suggestion: None,
            },
        ];

        let repaired = synthesize_ir_deterministic(
            &proxy_profile,
            Some("proxy"),
            Some(&broken_proxy),
            &diags,
        )
        .expect("repair proxy");
        let b = &repaired.router.branches[0];
        assert!(!b.bindings.iter().any(|x| x.target_path == "device.hostname"));
        assert!(b.bindings.iter().any(|x| x.target_path == "dst_endpoint.hostname"));
        assert!(b.bindings.iter().any(|x| x.target_path == "http_request.url.hostname"));
        assert!(matches!(b.activity, ActivityRule::Mapped { .. }));
        let src_ip_bind = b.bindings.iter().find(|x| x.target_path == "src_endpoint.ip").unwrap();
        assert_eq!(src_ip_bind.transform.primary_source_path().unwrap(), &["client_ip"]);

        // Broken 3002 IR: user.name mapped to SubjectUserName -> repaired to event_data.TargetUserName
        let win_profile = test_profile_json_samples(&feeds["windows_event_4624"], None);
        let mut broken_win = synthesize_ir_deterministic(&win_profile, Some("win"), None, &[]).unwrap();
        upsert_binding(
            &mut broken_win.router.branches[0].bindings,
            "user.name",
            TransformOp::Path {
                segments: vec!["event_data".to_string(), "SubjectUserName".to_string()],
            },
        );
        let win_diags = vec![Diagnostic {
            gate: "gate4_linter".to_string(),
            code: "SEM002".to_string(),
            attribute_path: "user.name".to_string(),
            message: "SubjectUserName mapped to user.name".to_string(),
            suggestion: None,
        }];
        let repaired_win = synthesize_ir_deterministic(
            &win_profile,
            Some("win"),
            Some(&broken_win),
            &win_diags,
        )
        .expect("repair win");
        let user_bind = repaired_win.router.branches[0]
            .bindings
            .iter()
            .find(|x| x.target_path == "user.name")
            .unwrap();
        assert_eq!(
            user_bind.transform.primary_source_path().unwrap(),
            &["event_data", "TargetUserName"]
        );
    }

    #[test]
    fn blind_nginx_combined_splits_unsplit_request_and_maps_client_referer() {
        let sample = r#"192.0.2.44 - alice [26/Nov/2026:23:35:42 +0000] "POST /api/v2/items HTTP/1.1" 201 512 "https://portal.example.com/" "curl/8.5.0""#;
        let mut fields = BTreeMap::new();
        for (k, val) in [
            ("client", "192.0.2.44"),
            ("user", "alice"),
            ("timestamp", "2026-11-26T23:35:42Z"),
            ("request", "POST /api/v2/items HTTP/1.1"),
            ("status", "201"),
            ("size", "512"),
            ("referer", "https://portal.example.com/"),
            ("agent", "curl/8.5.0"),
        ] {
            fields.insert(
                k.to_string(),
                FieldShapeProfile {
                    path: k.to_string(),
                    path_segments: vec![k.to_string()],
                    leaf_name: k.to_string(),
                    total_seen: 1,
                    non_empty_count: 1,
                    sample_values: vec![val.to_string()],
                    ..Default::default()
                },
            );
        }
        let profile = FeedProfile {
            envelope: EnvelopeKind::None,
            format: DetectedFormat::NginxCombined,
            total_samples: 1,
            sub_clusters: vec![SubClusterProfile {
                cluster_id: "all".to_string(),
                sample_count: 1,
                fields,
                ..Default::default()
            }],
            raw_samples: vec![sample.to_string()],
            unwrapped_samples: vec![sample.to_string()],
            ..Default::default()
        };

        let ir = synthesize_ir_deterministic(&profile, Some("nginx_access"), None, &[])
            .expect("synth nginx");
        let vrl = compile_ir_to_vrl(&ir).expect("compile nginx");
        let prog = CompiledVrl::compile(&vrl);
        let out = prog.run(sample);
        assert_eq!(out["class_uid"], 4002);
        assert_eq!(out["activity_id"], 6); // POST
        assert_eq!(out["http_request"]["http_method"], "POST");
        assert_eq!(out["http_request"]["url"]["path"], "/api/v2/items");
        assert_eq!(out["http_request"]["referrer"], "https://portal.example.com/");
        assert_eq!(out["http_request"]["user_agent"], "curl/8.5.0");
        assert_eq!(out["src_endpoint"]["ip"], "192.0.2.44");
        assert_eq!(out["actor"]["user"]["name"], "alice");
        assert_eq!(out["http_response"]["code"], 201);
        assert_eq!(out["status_id"], 1);
        assert_eq!(prog.run("<<<OCSF_FORGE_GARBAGE_LINE_9f8a7b>>>")["class_uid"], 0);
    }

    #[test]
    fn bp3_drift_repair_preserves_prior_unconditional_branch_as_fallback_and_coalesces() {
        let v1_samples = vec![
            r#"{"ts":"2026-11-27T12:00:00Z","client_ip":"198.51.100.1","method":"GET","path":"/v1/a","status_code":200}"#.to_string(),
            r#"{"ts":"2026-11-27T12:00:05Z","client_ip":"198.51.100.2","method":"POST","path":"/v1/b","status_code":201}"#.to_string(),
        ];
        let v2_samples = vec![
            r#"{"event_type":"http","event_time":"2026-11-27T12:01:00Z","src_ip":"198.51.100.3","http_method":"GET","uri":"/v2/a","http_status":200}"#.to_string(),
            r#"{"event_type":"http","event_time":"2026-11-27T12:01:05Z","src_ip":"198.51.100.4","http_method":"DELETE","uri":"/v2/b","http_status":204}"#.to_string(),
            r#"{"event_type":"auth","event_time":"2026-11-27T12:01:10Z","src_ip":"198.51.100.5","user":"alice","auth_result":"success","auth_protocol":"oidc","mfa_method":"totp"}"#.to_string(),
            r#"{"event_type":"auth","event_time":"2026-11-27T12:01:15Z","src_ip":"198.51.100.6","user":"bob","auth_result":"failure","auth_protocol":"oidc","mfa_method":"totp"}"#.to_string(),
        ];
        let p_v1 = crate::profiler::profile_samples(&v1_samples);
        let ir_v1 = synthesize_ir_deterministic(&p_v1, Some("vendor_http"), None, &[]).expect("v1 IR");

        let p_v2 = crate::profiler::profile_samples(&v2_samples);
        let ir_repaired = synthesize_ir_deterministic(&p_v2, Some("vendor_http"), Some(&ir_v1), &[])
            .expect("repaired v1+v2 IR");

        assert!(
            ir_repaired.router.branches.iter().any(|b| !b.has_match_criteria()),
            "prior unconditional v1 branch must be preserved as explicit default fallback"
        );
        let vrl = compile_ir_to_vrl(&ir_repaired).expect("compile repaired IR");
        let prog = CompiledVrl::compile(&vrl);
        let out_v1 = prog.run(&v1_samples[0]);
        assert_eq!(out_v1["class_uid"], 4002);
        assert_eq!(out_v1["src_endpoint"]["ip"], "198.51.100.1");
        assert_eq!(out_v1["http_request"]["http_method"], "GET");
        let out_v2 = prog.run(&v2_samples[0]);
        assert_eq!(out_v2["class_uid"], 4002);
        assert_eq!(out_v2["src_endpoint"]["ip"], "198.51.100.3");
        assert_eq!(out_v2["http_request"]["http_method"], "GET");
        let out_v2_auth = prog.run(&v2_samples[2]);
        assert_eq!(out_v2_auth["class_uid"], 3002);
        assert_eq!(out_v2_auth["user"]["name"], "alice");
    }

    #[test]
    fn bp9_synthesizes_first_class_2004_detection_finding() {
        let samples = vec![
            r#"{"schemaVersion":"2.0","accountId":"000011112222","region":"us-east-1","partition":"aws","id":"gd-001","arn":"arn:aws:guardduty:us-east-1:000011112222:detector/abc/finding/gd-001","type":"Recon:EC2/PortProbeUnprotectedPort","title":"Unprotected port probed","description":"Host probed on port 22","severity":5.0,"createdAt":"2026-11-27T12:00:00Z","updatedAt":"2026-11-27T12:00:05Z","service":{"detectorId":"abc","action":{"actionType":"PORT_PROBE","portProbeAction":{"portProbeDetails":[{"localPortDetails":{"port":22},"remoteIpDetails":{"ipAddressV4":"203.0.113.55"}}]}}}}"#.to_string(),
            r#"{"schemaVersion":"2.0","accountId":"000011112222","region":"us-east-1","partition":"aws","id":"gd-002","arn":"arn:aws:guardduty:us-east-1:000011112222:detector/abc/finding/gd-002","type":"UnauthorizedAccess:EC2/SSHBruteForce","title":"SSH brute force","description":"Brute force attempt","severity":8.0,"createdAt":"2026-11-27T12:01:00Z","updatedAt":"2026-11-27T12:01:05Z","service":{"detectorId":"abc","action":{"actionType":"NETWORK_CONNECTION","networkConnectionAction":{"protocol":"TCP","localPortDetails":{"port":22},"remoteIpDetails":{"ipAddressV4":"203.0.113.77"}}}}}"#.to_string(),
        ];
        let profile = crate::profiler::profile_samples(&samples);
        assert_eq!(profile.sub_clusters[0].candidate_classes[0].class_uid, 2004);
        let ir = synthesize_ir_deterministic(&profile, Some("guardduty"), None, &[]).expect("2004 IR");
        let vrl = compile_ir_to_vrl(&ir).expect("compile 2004 VRL");
        let prog = CompiledVrl::compile(&vrl);
        let out = prog.run(&samples[0]);
        assert_eq!(out["class_uid"], 2004);
        assert_eq!(out["finding_info"]["uid"], "gd-001");
        assert_eq!(out["finding_info"]["title"], "Unprotected port probed");
        assert_eq!(out["cloud"]["provider"], "AWS");
    }

    #[test]
    fn w14_unhinted_parser_names_namespace_with_fp8_and_preserve_explicit_hints() {
        // 1. Explicit `source_hint` preserves exact `<hint>_ocsf` naming
        let ct_samples = vec![
            r#"{"eventVersion":"1.08","eventTime":"2026-05-01T12:00:00Z","eventSource":"s3.amazonaws.com","eventName":"GetObject","awsRegion":"us-east-1","sourceIPAddress":"198.51.100.1","userIdentity":{"type":"IAMUser","userName":"alice"}}"#.to_string(),
        ];
        let ct_profile = crate::profiler::profile_samples(&ct_samples);
        let hinted = synthesize_ir_deterministic(&ct_profile, Some("aws_cloudtrail"), None, &[])
            .expect("hinted synth");
        assert_eq!(hinted.source_type, "aws_cloudtrail");
        assert_eq!(hinted.parser_name, "aws_cloudtrail_ocsf");

        // 2. Unhinted CloudTrail namespaces as `aws_cloudtrail_forged_<8hex>_ocsf` (never collides with built-in!)
        let unhinted = synthesize_ir_deterministic(&ct_profile, None, None, &[])
            .expect("unhinted synth");
        assert_ne!(unhinted.parser_name, "aws_cloudtrail_ocsf");
        assert!(
            unhinted.parser_name.starts_with("aws_cloudtrail_forged_")
                && unhinted.parser_name.ends_with("_ocsf")
                && is_already_forged_namespaced(&unhinted.parser_name),
            "expected aws_cloudtrail_forged_<fp8>_ocsf, got {}",
            unhinted.parser_name
        );

        // 3. Two distinct unrecognized unhinted feeds never collide on `auto_custom_ocsf`
        let feed_a = crate::profiler::profile_samples(&[
            r#"{"ts":"2026-05-01T12:00:00Z","alpha_client":"10.0.0.1","alpha_verb":"GET"}"#.to_string(),
        ]);
        let feed_b = crate::profiler::profile_samples(&[
            r#"{"ts":"2026-05-01T12:00:00Z","beta_host":"db-01","beta_query":"SELECT 1"}"#.to_string(),
        ]);
        let ir_a = synthesize_ir_deterministic(&feed_a, None, None, &[]).expect("ir_a");
        let ir_b = synthesize_ir_deterministic(&feed_b, None, None, &[]).expect("ir_b");
        assert!(ir_a.parser_name.starts_with("auto_custom_forged_") && ir_a.parser_name.ends_with("_ocsf"));
        assert!(ir_b.parser_name.starts_with("auto_custom_forged_") && ir_b.parser_name.ends_with("_ocsf"));
        assert_ne!(
            ir_a.parser_name, ir_b.parser_name,
            "distinct unhinted custom feeds must produce distinct fp8-namespaced parser names"
        );
    }

    #[test]
    fn w16_synth_email_4009_compiles_and_validates_against_ocsf_contract() {
        let samples = vec![
            r#"{"messageTime":"2026-11-27T12:00:00Z","sender":"phish@bad.example","recipient":"alice@corp.example.com","subject":"Urgent wire transfer","messageID":"<msg-1@bad.example>","senderIP":"203.0.113.55","phishScore":98,"spamScore":95,"quarantineRule":"phish_block"}"#.to_string(),
            r#"{"messageTime":"2026-11-27T12:01:00Z","sender":"spoof@evil.example","recipient":["bob@corp.example.com"],"subject":"Invoice attached","messageID":"<msg-2@evil.example>","senderIP":"203.0.113.56","phishScore":90,"spamScore":80,"quarantineRule":"malware_block"}"#.to_string(),
        ];
        let profile = crate::profiler::profile_samples(&samples);
        assert_eq!(profile.sub_clusters[0].candidate_classes[0].class_uid, 4009);
        let ir = synthesize_ir_deterministic(&profile, Some("email_gateway"), None, &[])
            .expect("email 4009 IR");
        assert_eq!(ir.router.branches[0].class_uid, 4009);
        let vrl = compile_ir_to_vrl(&ir).expect("compile 4009 VRL");
        let rep = crate::verifier::verify_parser(&profile, &ir, &vrl, &samples);
        assert!(
            rep.gate1_compile_ok && rep.gate2_runtime_ok && rep.gate3_contract_ok,
            "4009 parser must pass Gates 1-3 cleanly: errors={:?}",
            rep.errors
        );
        let prog = CompiledVrl::compile(&vrl);
        let out0 = prog.run(&samples[0]);
        assert_eq!(out0["class_uid"], 4009);
        assert_eq!(out0["email"]["from"], "phish@bad.example");
        assert_eq!(out0["email"]["to"], serde_json::json!(["alice@corp.example.com"]));
        assert_eq!(out0["email"]["subject"], "Urgent wire transfer");
        assert_eq!(out0["src_endpoint"]["ip"], "203.0.113.55");
    }

    #[test]
    fn w16_zeek_tetragon_saas_and_drain_slot_generalizations() {
        // 1. Zeek JSON (`_path`, `id.orig_h`, `id.resp_h`, `id.orig_p`, `id.resp_p`) -> 4001 + 4003
        let zeek = vec![
            r#"{"_path":"conn","ts":1730281800.1,"id.orig_h":"10.0.0.1","id.orig_p":51234,"id.resp_h":"198.51.100.10","id.resp_p":443,"proto":"tcp","orig_bytes":512,"resp_bytes":1024,"conn_state":"SF"}"#.to_string(),
            r#"{"_path":"dns","ts":1730281801.2,"id.orig_h":"10.0.0.2","id.orig_p":53111,"id.resp_h":"10.0.0.53","id.resp_p":53,"proto":"udp","query":"api.example.com","qtype_name":"A","rcode_name":"NOERROR","answers":["198.51.100.10"]}"#.to_string(),
        ];
        let p_zeek = crate::profiler::profile_samples(&zeek);
        let ir_zeek = synthesize_ir_deterministic(&p_zeek, Some("zeek_net"), None, &[]).expect("zeek IR");
        let vrl_zeek = compile_ir_to_vrl(&ir_zeek).expect("compile zeek VRL");
        let prog_zeek = CompiledVrl::compile(&vrl_zeek);
        let z_conn = prog_zeek.run(&zeek[0]);
        assert_eq!(z_conn["class_uid"], 4001);
        assert_eq!(z_conn["src_endpoint"]["ip"], "10.0.0.1");
        assert_eq!(z_conn["dst_endpoint"]["port"], 443);
        let z_dns = prog_zeek.run(&zeek[1]);
        assert_eq!(z_dns["class_uid"], 4003);
        assert_eq!(z_dns["query"]["hostname"], "api.example.com");

        // 2. Tetragon / Isovalent (`process_exec.process.*`, `process_exec.parent.*`) -> 1007
        let tetragon = vec![
            r#"{"time":"2026-11-27T12:00:00Z","node_name":"k8s-node-01","process_exec":{"process":{"exec_id":"exec-1","pid":4242,"uid":0,"binary":"/usr/bin/curl","arguments":"https://example.com","cwd":"/tmp","pod":{"name":"web-0","container":{"id":"ctr-1","name":"app"}}},"parent":{"exec_id":"exec-0","pid":1001,"binary":"/bin/sh","arguments":"-c run"}}}"#.to_string(),
        ];
        let p_tet = crate::profiler::profile_samples(&tetragon);
        let ir_tet = synthesize_ir_deterministic(&p_tet, Some("tetragon"), None, &[]).expect("tetragon IR");
        let vrl_tet = compile_ir_to_vrl(&ir_tet).expect("compile tetragon VRL");
        let prog_tet = CompiledVrl::compile(&vrl_tet);
        let out_tet = prog_tet.run(&tetragon[0]);
        assert_eq!(out_tet["class_uid"], 1007);
        assert_eq!(out_tet["device"]["hostname"], "k8s-node-01");
        assert_eq!(out_tet["process"]["file"]["path"], "/usr/bin/curl");
        assert_eq!(out_tet["process"]["pid"], 4242);
        assert_eq!(out_tet["process"]["uid"], "exec-1");
        assert_eq!(out_tet["process"]["parent_process"]["file"]["path"], "/bin/sh");

        // 3. SaaS Audit JSON with mixed-case keys -> 6003 (coalesces sourceIP/sourceip + requestId/requestid)
        let saas = vec![
            r#"{"action":"CreateUser","requestId":"req-1","sourceIP":"203.0.113.10","status":"SUCCESS","timestamp":"2026-11-27T12:00:00Z","user":{"id":"u1","name":"alice@corp.example.com"}}"#.to_string(),
            r#"{"action":"DeletePolicy","requestid":"req-2","sourceip":"203.0.113.11","status":"SUCCESS","timestamp":"2026-11-27T12:01:00Z","user":{"id":"u2","name":"bob@corp.example.com"}}"#.to_string(),
        ];
        let p_saas = crate::profiler::profile_samples(&saas);
        let ir_saas = synthesize_ir_deterministic(&p_saas, Some("saas_audit"), None, &[]).expect("saas IR");
        let vrl_saas = compile_ir_to_vrl(&ir_saas).expect("compile saas VRL");
        let prog_saas = CompiledVrl::compile(&vrl_saas);
        let s0 = prog_saas.run(&saas[0]);
        let s1 = prog_saas.run(&saas[1]);
        assert_eq!(s0["class_uid"], 6003);
        assert_eq!(s1["class_uid"], 6003);
        assert_eq!(s0["src_endpoint"]["ip"], "203.0.113.10");
        assert_eq!(s1["src_endpoint"]["ip"], "203.0.113.11");
        assert_eq!(s0["api"]["request"]["uid"], "req-1");
        assert_eq!(s1["api"]["request"]["uid"], "req-2");

        // 4. Unstructured Drain capture-slot synthesis -> non-Base OCSF event (3002)
        let unstructured = vec![
            "[AUTH_EVT] 2026-11-27T12:00:01Z sshd failed password for alice@corp.example.com from 198.51.100.20".to_string(),
            "[AUTH_EVT] 2026-11-27T12:00:02Z sshd failed password for bob@corp.example.com from 198.51.100.21".to_string(),
            "[AUTH_EVT] 2026-11-27T12:00:03Z sshd failed password for carol@corp.example.com from 198.51.100.22 extra".to_string(),
        ];
        let p_un = crate::profiler::profile_samples(&unstructured);
        assert_eq!(p_un.format, DetectedFormat::UnstructuredText);
        let ir_un = synthesize_ir_deterministic(&p_un, Some("custom_unstructured"), None, &[])
            .expect("drain-slot unstructured IR");
        let vrl_un = compile_ir_to_vrl(&ir_un).expect("compile unstructured VRL");
        let prog_un = CompiledVrl::compile(&vrl_un);
        let u0 = prog_un.run(&unstructured[0]);
        assert_eq!(u0["class_uid"], 3002);
        assert_eq!(u0["src_endpoint"]["ip"], "198.51.100.20");
    }

    #[test]
    fn deterministic_synth_handles_mixed_dialect_windows_av_syslog_kv() {
        let samples = vec![
            r#"<130>Nov 28 16:05:18 wkstn-fin-042.corp.local sentinelfang-av[4120]: [CRITICAL][MALWARE] id=SF-200000 sig="Trojan.GenericKD.7140291" action=QUARANTINED host=wkstn-fin-042.corp.local ip=10.24.18.42 os="Windows 11 Pro" user="CORP\jsmith" file="C:\Users\jsmith\Downloads\Q4_Invoice_Final.pdf.exe" sha256=6ec237fe43f1a3ad6cb17b9f128877d1c5103a1e3f7e4228c7165fa7bd61704d proc=explorer.exe pid=4120 c2=185.220.101.44:443"#.to_string(),
            r#"<131>1 2026-11-28T16:05:14Z mbp-eng-118.corp.local SentinelFangAV 5541 SF-200025 - category=SPYWARE severity=HIGH threat="Spyware.KeyLogger.AgentTesla" disposition=QUARANTINED endpoint_ip=10.24.31.118 endpoint_name=mbp-eng-118.corp.local account="CORP\kpatel" target_path="C:\Users\kpatel\AppData\Roaming\WinUpdate\klsvc.exe" hash_sha256=289af165d8a087a36599714bd76f8887a5866874c36d198ec0d54a61bdc0dde5 parent_proc=cmd.exe remote_dst=103.149.86.112:587"#.to_string(),
            r#"<130>Nov 28 16:05:16 srv-app-09.prod.internal sf-engine: ALERT | type=SPYWARE | sev=CRITICAL | rule=Infostealer.RedLine.Clip | outcome=BLOCKED | ep=srv-app-09.prod.internal | usr=svc_deploy | path="\\filesrv01\finance\Budget_2026.docm" | sha256=7a36783126b48d150d369bef2b91c6304853883f8a15713cdd9d12876f8df54d | proc=msedge.exe | net=77.91.124.51:443"#.to_string(),
        ];

        let profile = crate::profiler::profile_samples(&samples);
        assert_eq!(profile.envelope, crate::types::EnvelopeKind::SyslogPrefix);
        assert_eq!(profile.format, DetectedFormat::KeyValue);

        let ir = synthesize_ir_deterministic(&profile, Some("ratchetnade"), None, &[])
            .expect("deterministic AV IR");
        let vrl = compile_ir_to_vrl(&ir).expect("compile AV VRL");
        let report = crate::verifier::verify_parser(&profile, &ir, &vrl, &samples);
        assert!(
            report.passed,
            "expected 5-Gate PASS for mixed Windows AV syslog KV, got errors: {:?} (parsed={}/{}, cov={:.2}, unmapped={:.2})",
            report.errors,
            report.samples_parsed_ok,
            report.samples_tested,
            report.entity_coverage_score,
            report.unmapped_ratio
        );
        assert_eq!(report.samples_parsed_ok, 3);
        assert_eq!(report.class_uid_distribution.get(&2004), Some(&3));
    }

    #[test]
    fn broad_structural_upgrades_cover_typed_keys_cef_kv_guards_tls_and_asa() {
        // 1. Typed suffixes (`_s`, `_d`, `_t`) + `[UTC]` + US & EU comma-slash timestamps
        let typed_samples = vec![
            r#"{"TimeGenerated [UTC]":"7/22/2024, 6:49:03 AM","ClientIP_s":"198.51.100.24","SourcePort_d":52341,"DestinationIP_s":"203.0.113.10","DestinationPort_d":443,"Protocol_s":"TCP","Action_s":"ALLOW"}"#.to_string(),
            r#"{"TimeGenerated [UTC]":"26/03/2026, 15:39:18.175","ClientIP_s":"198.51.100.25","SourcePort_d":52342,"DestinationIP_s":"203.0.113.11","DestinationPort_d":80,"Protocol_s":"TCP","Action_s":"DENY"}"#.to_string(),
        ];
        let p_typed = crate::profiler::profile_samples(&typed_samples);
        let ir_typed = synthesize_ir_deterministic(&p_typed, Some("typed_schema"), None, &[])
            .expect("typed schema IR");
        let vrl_typed = compile_ir_to_vrl(&ir_typed).expect("typed schema VRL");
        let r_typed = crate::verifier::verify_parser(&p_typed, &ir_typed, &vrl_typed, &typed_samples);
        assert!(r_typed.passed, "typed schema failed: {:?}", r_typed.errors);
        assert_eq!(r_typed.class_uid_distribution.get(&4001), Some(&2));
        let prog_typed = CompiledVrl::compile(&vrl_typed);
        let t0 = prog_typed.run(&typed_samples[0]);
        assert_eq!(t0["src_endpoint"]["ip"], "198.51.100.24");
        assert_eq!(t0["dst_endpoint"]["port"], 443);
        assert!(t0["time"].as_i64().unwrap_or(0) > 1_700_000_000_000);

        // 2. CEF `Mon DD YYYY HH:MM:SS` (`rt`) + syslog-prefixed CEF lacking `rt`/`dvchost`
        let cef_samples = vec![
            r#"<131>Sep 19 13:53:34 waf-edge-01 ASM:CEF:0|Vendor|WAF|1.0|SQLI|SQL Injection Attempt|8|src=198.51.100.30 dst=10.0.0.15 spt=50123 dpt=443 act=blocked rt=Nov 11 2020 18:07:10"#.to_string(),
            r#"<131>Sep 19 13:54:01 waf-edge-01 ASM:CEF:0|Vendor|WAF|1.0|XSS|Cross Site Scripting|7|src=198.51.100.31 dst=10.0.0.15 spt=50124 dpt=443 act=blocked"#.to_string(),
        ];
        let p_cef = crate::profiler::profile_samples(&cef_samples);
        let ir_cef = synthesize_ir_deterministic(&p_cef, Some("cef_prefix"), None, &[])
            .expect("cef prefix IR");
        let vrl_cef = compile_ir_to_vrl(&ir_cef).expect("cef prefix VRL");
        let prog_cef = CompiledVrl::compile(&vrl_cef);
        let c0 = prog_cef.run(&cef_samples[0]);
        let c1 = prog_cef.run(&cef_samples[1]);
        assert!(c0["time"].as_i64().unwrap_or(0) > 1_600_000_000_000, "c0 time={}", c0["time"]);
        assert!(c1["time"].as_i64().unwrap_or(0) > 1_600_000_000_000, "c1 time={}", c1["time"]);

        // 3a. Comma-separated KV + comma-decimal ISO timestamp prefix (Keycloak-style)
        let comma_kv = vec![
            r#"2023-05-25 22:24:19,357 WARN  [org.keycloak.events] (executor-thread-1) type=LOGIN_ERROR, realmId=master, clientId=admin-cli, user=<alice@example.com>, ipAddress=192.0.2.5, error=invalid_user_credentials"#.to_string(),
            r#"2023-05-25 22:25:01,104 INFO  [org.keycloak.events] (executor-thread-2) type=LOGIN, realmId=master, clientId=admin-cli, user=<bob@example.com>, ipAddress=192.0.2.6, error=none"#.to_string(),
        ];
        let p_ckv = crate::profiler::profile_samples(&comma_kv);
        assert_eq!(p_ckv.format, DetectedFormat::KeyValue);
        let ir_ckv = synthesize_ir_deterministic(&p_ckv, Some("comma_kv_auth"), None, &[])
            .expect("comma KV IR");
        let vrl_ckv = compile_ir_to_vrl(&ir_ckv).expect("comma KV VRL");
        let r_ckv = crate::verifier::verify_parser(&p_ckv, &ir_ckv, &vrl_ckv, &comma_kv);
        assert!(r_ckv.passed, "comma KV failed: {:?}", r_ckv.errors);
        let k0 = CompiledVrl::compile(&vrl_ckv).run(&comma_kv[0]);
        assert_eq!(k0["class_uid"], 3002);
        assert_eq!(k0["src_endpoint"]["ip"], "192.0.2.5");
        assert_eq!(k0["user"]["email_addr"], "alice@example.com");

        // 3b. Syslog inline KV extraction (Dovecot-style)
        let syslog_kv = vec![
            r#"2024-12-31T06:56:17+01:00 mail01 dovecot: imap-login: Disconnected: user=<alice@example.com>, method=PLAIN, rip=198.51.100.5, lip=10.0.0.1, session=<abc123>"#.to_string(),
            r#"2024-12-31T06:57:02+01:00 mail01 dovecot: imap-login: Login: user=<bob@example.com>, method=PLAIN, rip=198.51.100.6, lip=10.0.0.1, session=<def456>"#.to_string(),
        ];
        let p_skv = crate::profiler::profile_samples(&syslog_kv);
        assert_eq!(p_skv.format, DetectedFormat::Syslog);
        let ir_skv = synthesize_ir_deterministic(&p_skv, Some("dovecot_inline_kv"), None, &[])
            .expect("syslog inline KV IR");
        let vrl_skv = compile_ir_to_vrl(&ir_skv).expect("syslog inline KV VRL");
        let s0 = CompiledVrl::compile(&vrl_skv).run(&syslog_kv[0]);
        assert_eq!(s0["class_uid"], 3002);
        assert_eq!(s0["src_endpoint"]["ip"], "198.51.100.5");
        assert_eq!(s0["dst_endpoint"]["ip"], "10.0.0.1");
        assert_eq!(s0["user"]["email_addr"], "alice@example.com");

        // 4. Proxy HTTP JSON (`ClientHost`, `ClientPort`, `RequestHost:port`, `DownstreamStatus`)
        let proxy_http = vec![
            r#"{"time":"2026-11-28T10:00:00Z","ClientHost":"198.51.100.40:49576","ClientPort":"49576","RequestHost":"api.example.com:8443","RequestMethod":"GET","RequestPath":"/v1/health","RequestScheme":"https","RequestProtocol":"HTTP/2.0","DownstreamStatus":200,"DownstreamContentSize":512}"#.to_string(),
            r#"{"time":"2026-11-28T10:00:01Z","ClientHost":"[2001:db8::42]:51000","ClientPort":"51000","RequestHost":"api.example.com:8443","RequestMethod":"POST","RequestPath":"/v1/events","RequestScheme":"https","RequestProtocol":"HTTP/2.0","DownstreamStatus":201,"DownstreamContentSize":128}"#.to_string(),
        ];
        let p_http = crate::profiler::profile_samples(&proxy_http);
        let ir_http = synthesize_ir_deterministic(&p_http, Some("proxy_http"), None, &[])
            .expect("proxy HTTP IR");
        let vrl_http = compile_ir_to_vrl(&ir_http).expect("proxy HTTP VRL");
        let r_http = crate::verifier::verify_parser(&p_http, &ir_http, &vrl_http, &proxy_http);
        assert!(r_http.passed, "proxy HTTP failed: {:?}", r_http.errors);
        let prog_http = CompiledVrl::compile(&vrl_http);
        let h0 = prog_http.run(&proxy_http[0]);
        let h1 = prog_http.run(&proxy_http[1]);
        assert_eq!(h0["class_uid"], 4002);
        assert_eq!(h0["src_endpoint"]["ip"], "198.51.100.40");
        assert_eq!(h0["src_endpoint"]["port"], 49576);
        assert_eq!(h0["dst_endpoint"]["hostname"], "api.example.com");
        assert_eq!(h0["http_response"]["code"], 200);
        assert_eq!(h1["src_endpoint"]["ip"], "2001:db8::42");

        // 5. Corelight underscore tuples + Suricata TLS without `cipher`
        let corelight_tls = vec![
            r#"{"ts":1730281800.5,"uid":"C123abc","id_orig_h":"10.0.0.10","id_orig_p":54321,"id_resp_h":"198.51.100.77","id_resp_p":443,"proto":"tcp","orig_pkts":12,"resp_pkts":14,"orig_ip_bytes":1400,"resp_ip_bytes":4200,"system_name":"sensor-core-01","tls":{"version":"TLS 1.3","sni":"secure.example.com","issuerdn":"CN=Example CA","serial":"01:AB:CD","subject":"CN=secure.example.com","ja3":{"hash":"d41d8cd98f00b204e9800998ecf8427e"}}}"#.to_string(),
        ];
        let p_tls = crate::profiler::profile_samples(&corelight_tls);
        let ir_tls = synthesize_ir_deterministic(&p_tls, Some("corelight_tls"), None, &[])
            .expect("corelight TLS IR");
        let vrl_tls = compile_ir_to_vrl(&ir_tls).expect("corelight TLS VRL");
        let r_tls = crate::verifier::verify_parser(&p_tls, &ir_tls, &vrl_tls, &corelight_tls);
        assert!(r_tls.passed, "corelight TLS failed: {:?}", r_tls.errors);
        let tl0 = CompiledVrl::compile(&vrl_tls).run(&corelight_tls[0]);
        assert_eq!(tl0["class_uid"], 4001);
        assert_eq!(tl0["src_endpoint"]["ip"], "10.0.0.10");
        assert_eq!(tl0["dst_endpoint"]["port"], 443);
        assert_eq!(tl0["connection_info"]["uid"], "C123abc");
        assert_eq!(tl0["device"]["hostname"], "sensor-core-01");
        assert_eq!(tl0["tls"]["version"], "TLS 1.3");
        assert_eq!(tl0["tls"]["sni"], "secure.example.com");
        assert_eq!(tl0["tls"]["ja3_hash"]["value"], "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(tl0["tls"]["ja3_hash"]["algorithm_id"], 1);
        assert_eq!(tl0["tls"]["certificate"]["issuer"], "CN=Example CA");
        assert_eq!(tl0["tls"]["certificate"]["serial_number"], "01:AB:CD");

        // 6. Cisco ASA 111008 `executed the '...' command.`
        let asa_samples = vec![
            "<165>Nov 27 09:54:30 fw-asa-01 %ASA-5-111008: User 'ops-admin' executed the 'configure terminal' command.".to_string(),
            "<166>Nov 27 09:54:31 fw-asa-01 %ASA-6-302013: Built outbound TCP connection 9001 for outside:198.51.100.10/443 (198.51.100.10/443) to inside:10.0.0.5/54321 (10.0.0.5/54321)".to_string(),
        ];
        let p_asa = crate::profiler::profile_samples(&asa_samples);
        let ir_asa = synthesize_ir_deterministic(&p_asa, Some("asa_cli"), None, &[])
            .expect("ASA IR");
        let vrl_asa = compile_ir_to_vrl(&ir_asa).expect("ASA VRL");
        let a0 = CompiledVrl::compile(&vrl_asa).run(&asa_samples[0]);
        assert_eq!(a0["class_uid"], 6003);
        assert_eq!(a0["actor"]["user"]["name"], "ops-admin");
        assert_eq!(a0["api"]["operation"], "configure terminal");
    }

    #[test]
    fn proxy_cef_leef_kv_and_syslog_tsv_pass_five_gates() {
        // 1. CEF over RFC5424 syslog with unescaped `=` inside URL query strings + ThreatName="None" vs threat
        let cef_samples = vec![
            "<134>1 2026-11-28T23:55:01Z proxy-01.corp.example.com WebProxy - - - CEF:0|ExampleVendor|WebProxy|5.7|Allowed|Allowed|2|act=Allowed app=HTTPS cat=Information Technology dhost=api.github.example.net dst=198.51.100.200 src=10.24.10.42 in=48210 out=1840 outcome=200 request=https://api.github.example.net/repos?page=2&state=open requestMethod=GET requestClientApplication=Mozilla/5.0 Chrome/126.0.0.0 suser=alice@corp.example.com spriv=HQ-NewYork cs1=Engineering cs1Label=Department cs2=GitHub cs2Label=AppName cs3=None cs3Label=ThreatName cs4=Allow-Dev-SaaS cs4Label=RuleName cn1=0 cn1Label=RiskScore".to_string(),
            "<134>1 2026-11-28T23:55:06Z proxy-01.corp.example.com WebProxy - - - CEF:0|ExampleVendor|WebProxy|5.7|Blocked|URL Filtering Policy|7|act=Blocked app=HTTPS cat=Phishing dhost=login.evil.example.net dst=203.0.113.88 src=10.24.14.66 in=1420 out=920 outcome=403 request=https://login.evil.example.net/oauth2/signin?id=991a requestMethod=POST requestClientApplication=Mozilla/5.0 Edg/126.0.0.0 suser=bob@corp.example.com spriv=HQ-NewYork cs1=Finance cs1Label=Department cs2=Web Browsing cs2Label=AppName cs3=Phishing.CredentialHarvest cs3Label=ThreatName cs4=Block-Phishing cs4Label=RuleName cn1=85 cn1Label=RiskScore".to_string(),
        ];
        let p_cef = crate::profiler::profile_samples(&cef_samples);
        let ir_cef =
            synthesize_ir_deterministic(&p_cef, Some("proxy_cef"), None, &[]).expect("CEF IR");
        let vrl_cef = compile_ir_to_vrl(&ir_cef).expect("CEF VRL");
        let r_cef = crate::verifier::verify_parser(&p_cef, &ir_cef, &vrl_cef, &cef_samples);
        assert!(r_cef.passed, "proxy CEF failed: {:?}", r_cef.errors);
        assert_eq!(r_cef.samples_parsed_ok, 2);
        let cprog = CompiledVrl::compile(&vrl_cef);
        let c0 = cprog.run(&cef_samples[0]);
        let c1 = cprog.run(&cef_samples[1]);
        assert_eq!(c0["class_uid"], 4002);
        assert_eq!(c0["device"]["hostname"], "proxy-01.corp.example.com");
        assert_eq!(
            c0["http_request"]["url"]["url_string"],
            "https://api.github.example.net/repos?page=2&state=open"
        );
        assert!(
            c0.get("malware").is_none(),
            "sentinel ThreatName=None must omit malware on clean traffic: {c0}"
        );
        assert_eq!(c1["malware"][0]["name"], "Phishing.CredentialHarvest");
        assert_eq!(c1["risk_score"], 85);
        assert_eq!(c1["actor"]["user"]["org"]["name"], "Finance");
        assert_eq!(c1["metadata"]["product"]["vendor_name"], "ExampleVendor");

        // 2. LEEF 1.0 over RFC3164 syslog
        let leef_samples = vec![
            "<134>Nov 28 23:55:01 proxy-01.corp.example.com webproxy: LEEF:1.0|ExampleVendor|WebProxy|5.7|Allowed|devTime=Nov 28 2026 23:55:01 GMT\tdevTimeFormat=MMM dd yyyy HH:mm:ss z\tcat=Information Technology\tusrName=alice@corp.example.com\tsrc=10.24.10.42\tdst=198.51.100.200\tsrcPostNAT=198.51.100.2\tproto=HTTPS\turl=https://api.github.example.net/repos\treqmethod=GET\trespcode=200\tsrcBytes=1840\tdstBytes=48210\taction=Allowed\treason=Allowed\tappname=GitHub\tdept=Engineering\tlocation=HQ-NewYork\tuseragent=Mozilla/5.0\tthreatname=None\triskscore=0\trule=Allow-Dev-SaaS".to_string(),
            "<134>Nov 28 23:55:06 proxy-01.corp.example.com webproxy: LEEF:1.0|ExampleVendor|WebProxy|5.7|URL Filtering Policy|devTime=Nov 28 2026 23:55:06 GMT\tdevTimeFormat=MMM dd yyyy HH:mm:ss z\tcat=Phishing\tusrName=bob@corp.example.com\tsrc=10.24.14.66\tdst=203.0.113.88\tsrcPostNAT=198.51.100.2\tproto=HTTPS\turl=https://login.evil.example.net/oauth2\treqmethod=POST\trespcode=403\tsrcBytes=920\tdstBytes=1420\taction=Blocked\treason=URL Filtering Policy\tappname=Web Browsing\tdept=Finance\tlocation=HQ-NewYork\tuseragent=Mozilla/5.0\tthreatname=Phishing.CredentialHarvest\triskscore=85\trule=Block-Phishing".to_string(),
        ];
        let p_leef = crate::profiler::profile_samples(&leef_samples);
        let ir_leef =
            synthesize_ir_deterministic(&p_leef, Some("proxy_leef"), None, &[]).expect("LEEF IR");
        let vrl_leef = compile_ir_to_vrl(&ir_leef).expect("LEEF VRL");
        let r_leef = crate::verifier::verify_parser(&p_leef, &ir_leef, &vrl_leef, &leef_samples);
        assert!(r_leef.passed, "proxy LEEF failed: {:?}", r_leef.errors);
        let l0 = CompiledVrl::compile(&vrl_leef).run(&leef_samples[0]);
        assert_eq!(l0["class_uid"], 4002);
        assert_eq!(l0["proxy_endpoint"]["ip"], "198.51.100.2");
        assert_eq!(l0["device"]["hostname"], "proxy-01.corp.example.com");

        // 3. Syslog-wrapped positional TSV web proxy log
        let tsv_samples = vec![
            "<134>Nov 28 23:55:01 proxy-01.corp.example.com webproxy: Sat Nov 28 23:55:01 2026\talice@corp.example.com\tHTTPS\thttps://api.github.example.net/repos\tAllowed\tGitHub\tCollaboration\t1840\t48210\t0\t0\tBusiness\tIT\tIT\tNone\tNone\t0\tNone\tNone\tHQ-NewYork\tEngineering\t10.24.10.42\t198.51.100.200\tGET\t200\tMozilla/5.0\tNone\tWebFilter\tAllow-Dev-SaaS\tAllowed\t198.51.100.2".to_string(),
            "<134>Nov 28 23:55:06 proxy-01.corp.example.com webproxy: Sat Nov 28 23:55:06 2026\tbob@corp.example.com\tHTTPS\thttps://login.evil.example.net/oauth2\tBlocked\tWeb Browsing\tGeneral\t920\t1420\t0\t0\tSecurity\tPhishing\tPhishing\tPhishing\tPhishing.CredentialHarvest\t85\tNone\tNone\tHQ-NewYork\tFinance\t10.24.14.66\t203.0.113.88\tPOST\t403\tMozilla/5.0\tNone\tWebFilter\tBlock-Phishing\tURL Filtering Policy\t198.51.100.2".to_string(),
        ];
        let p_tsv = crate::profiler::profile_samples(&tsv_samples);
        let ir_tsv =
            synthesize_ir_deterministic(&p_tsv, Some("proxy_tsv"), None, &[]).expect("TSV IR");
        let vrl_tsv = compile_ir_to_vrl(&ir_tsv).expect("TSV VRL");
        let r_tsv = crate::verifier::verify_parser(&p_tsv, &ir_tsv, &vrl_tsv, &tsv_samples);
        assert!(r_tsv.passed, "proxy TSV failed: {:?}", r_tsv.errors);
        let t0 = CompiledVrl::compile(&vrl_tsv).run(&tsv_samples[0]);
        assert_eq!(t0["class_uid"], 4002);
        assert_eq!(t0["actor"]["user"]["email_addr"], "alice@corp.example.com");
        assert_eq!(t0["src_endpoint"]["ip"], "10.24.10.42");
        assert_eq!(t0["dst_endpoint"]["ip"], "198.51.100.200");
        assert_eq!(t0["proxy_endpoint"]["ip"], "198.51.100.2");
        assert_eq!(t0["http_response"]["code"], 200);
        assert_eq!(t0["traffic"]["bytes_out"], 1840);
        assert_eq!(t0["traffic"]["bytes_in"], 48210);

        // 4. Syslog-wrapped space-delimited quoted W3C ELFF web proxy log (e.g. Broadcom Edge SWG / ProxySG)
        let elff_samples = vec![
            "<134>1 2026-11-29T01:29:58Z swg-edge-01.corp.example.com bcreportermain_v1 - - - 2026-11-29 01:29:58 142 10.24.10.42 alice@corp.example.com Engineering api.github.example.net 198.51.100.200 US - - OBSERVED \"Technology/Internet\" https://intranet.corp.example.com/ 200 TCP_NC_MISS GET application/json https api.github.example.net 443 /repos/acme/siem/pulls - - \"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Chrome/126.0.0.0\" 192.168.10.5 48210 1840 \"none\" \"GitHub\" \"Read\" \"Software Development\" 1 9a1f0889f8d22eda-000000000002b701-000000006748a101".to_string(),
            "<134>1 2026-11-29T01:30:01Z swg-edge-01.corp.example.com bcreportermain_v1 - - - 2026-11-29 01:30:01 38 10.24.14.66 bob@corp.example.com Finance login.evil.example.net 203.0.113.88 RU - policy_denied DENIED \"Phishing\" - 403 TCP_DENIED POST text/html https login.evil.example.net 443 /oauth2/signin ?id=991a - \"Mozilla/5.0 (Windows NT 10.0) Edg/126.0.0.0\" 192.168.10.5 1420 920 \"Phishing.CredentialHarvest\" \"Web Browsing\" \"Login\" \"Suspicious\" 9 9a1f0889f8d22eda-000000000002b702-000000006748a106".to_string(),
        ];
        let p_elff = crate::profiler::profile_samples(&elff_samples);
        let ir_elff =
            synthesize_ir_deterministic(&p_elff, Some("proxy_elff"), None, &[]).expect("ELFF IR");
        let vrl_elff = compile_ir_to_vrl(&ir_elff).expect("ELFF VRL");
        let r_elff = crate::verifier::verify_parser(&p_elff, &ir_elff, &vrl_elff, &elff_samples);
        assert!(r_elff.passed, "proxy ELFF failed: {:?}", r_elff.errors);
        let eprog = CompiledVrl::compile(&vrl_elff);
        let e0 = eprog.run(&elff_samples[0]);
        let e1 = eprog.run(&elff_samples[1]);
        assert_eq!(e0["class_uid"], 4002);
        assert_eq!(e0["device"]["hostname"], "swg-edge-01.corp.example.com");
        assert_eq!(e0["src_endpoint"]["ip"], "10.24.10.42");
        assert_eq!(e0["dst_endpoint"]["ip"], "198.51.100.200");
        assert_eq!(e0["dst_endpoint"]["port"], 443);
        assert_eq!(e0["dst_endpoint"]["location"]["country"], "US");
        assert_eq!(e0["proxy_endpoint"]["ip"], "192.168.10.5");
        assert_eq!(e0["http_request"]["http_method"], "GET");
        assert_eq!(e0["http_request"]["url"]["path"], "/repos/acme/siem/pulls");
        assert_eq!(e0["http_request"]["referrer"], "https://intranet.corp.example.com/");
        assert_eq!(e0["http_response"]["code"], 200);
        assert_eq!(e0["duration"], 142);
        assert_eq!(e0["disposition"], "Allowed");
        assert_eq!(e1["disposition"], "Blocked");
        assert_eq!(e1["http_request"]["url"]["query_string"], "?id=991a");
    }

    #[test]
    fn google_secops_parity_discovery_vuln_scan_and_guards() {
        // 1. 5001 Device Inventory Info: `osVersion` without `osName` must auto-populate `device.os.name` + `type_id` (no SEM006!)
        let chromeos = vec![
            r#"{"kind":"admin#directory#chromeosdevice","deviceId":"dev-001","serialNumber":"CROS01","status":"ACTIVE","lastSync":"2026-11-12T08:14:22.142Z","annotatedUser":"alice@acme.example","annotatedLocation":"NYC","model":"Pixelbook","osVersion":"131.0.6778.96","platformVersion":"16063.51.0","firmwareVersion":"Brya.14505","macAddress":"a4b1c2d3e401","bootMode":"Verified","orgUnitPath":"/Corp","lastKnownNetwork":[{"ipAddress":"10.20.1.5"}]}"#.to_string(),
            r#"{"kind":"admin#directory#chromeosdevice","deviceId":"dev-002","serialNumber":"CROS02","status":"ACTIVE","lastSync":"2026-11-12T09:14:22.142Z","annotatedUser":"bob@acme.example","annotatedLocation":"SFO","model":"Pixelbook","osVersion":"131.0.6778.96","platformVersion":"16063.51.0","firmwareVersion":"Brya.14505","macAddress":"a4b1c2d3e402","bootMode":"Verified","orgUnitPath":"/Corp","lastKnownNetwork":[{"ipAddress":"10.20.1.6"}]}"#.to_string(),
        ];
        let p_dev = crate::profiler::profile_samples(&chromeos);
        let ir_dev = synthesize_ir_deterministic(&p_dev, Some("chromeos"), None, &[]).expect("5001 IR");
        let vrl_dev = compile_ir_to_vrl(&ir_dev).expect("5001 VRL");
        let r_dev = crate::verifier::verify_parser(&p_dev, &ir_dev, &vrl_dev, &chromeos);
        assert!(r_dev.passed, "5001 ChromeOS failed: {:?}", r_dev.errors);
        let d0 = CompiledVrl::compile(&vrl_dev).run(&chromeos[0]);
        assert_eq!(d0["class_uid"], 5001);
        assert_eq!(d0["device"]["os"]["version"], "131.0.6778.96");
        assert_eq!(d0["device"]["os"]["name"], "ChromeOS");

        // 2. 2002 Vulnerability Finding: CVE + CVSS + affected_packages + remediation
        let vulns = vec![
            r#"{"id":"v1-001","cveId":"CVE-2026-20815","cvssScore":9.1,"severity":"critical","globalExploitActivity":"high","firstDetectedDateTime":"2026-11-10T03:00:00Z","lastDetectedDateTime":"2026-11-16T22:40:00Z","endpoint":{"agentGuid":"ag-1","endpointName":"srv-01.corp.internal","ips":["10.12.2.12"],"osName":"Ubuntu 24.04"},"affectedProduct":"OpenSSL","affectedVersion":"3.0.1","patchAvailable":true,"remediation":"Upgrade OpenSSL","riskScore":94}"#.to_string(),
            r#"{"id":"v1-002","cveId":"CVE-2026-21890","cvssScore":9.8,"severity":"critical","globalExploitActivity":"high","firstDetectedDateTime":"2026-11-10T04:00:00Z","lastDetectedDateTime":"2026-11-16T22:45:00Z","endpoint":{"agentGuid":"ag-2","endpointName":"srv-02.corp.internal","ips":["10.12.2.13"],"osName":"Ubuntu 24.04"},"affectedProduct":"Nginx","affectedVersion":"1.24.0","patchAvailable":true,"remediation":"Upgrade Nginx","riskScore":98}"#.to_string(),
        ];
        let p_v = crate::profiler::profile_samples(&vulns);
        let ir_v = synthesize_ir_deterministic(&p_v, Some("vuln_2002"), None, &[]).expect("2002 IR");
        let vrl_v = compile_ir_to_vrl(&ir_v).expect("2002 VRL");
        let r_v = crate::verifier::verify_parser(&p_v, &ir_v, &vrl_v, &vulns);
        assert!(r_v.passed, "2002 Vuln failed: {:?}", r_v.errors);
        let v0 = CompiledVrl::compile(&vrl_v).run(&vulns[0]);
        assert_eq!(v0["class_uid"], 2002);
        assert_eq!(v0["vulnerabilities"][0]["cve"]["uid"], "CVE-2026-20815");
        assert_eq!(v0["vulnerabilities"][0]["affected_packages"][0]["name"], "OpenSSL");

        // 3. 6007 Scan Activity: scanner lifecycle + counts + duration
        let scans = vec![
            r#"{"scannerId":"qvs-01","scannerName":"qvs-01.corp.internal","scannerIp":"10.10.9.21","timestamp":"2026-11-16T14:15:00Z","eventType":"SCAN_COMPLETED","scanRef":"scan/100","scanTitle":"Weekly Prod Scan","targetRange":"10.30.0.0/24","status":"Finished","hostsScanned":128,"vulnsFound":42,"durationSeconds":1842}"#.to_string(),
            r#"{"scannerId":"qvs-02","scannerName":"qvs-02.corp.internal","scannerIp":"10.10.9.22","timestamp":"2026-11-16T14:25:00Z","eventType":"SCAN_STARTED","scanRef":"scan/101","scanTitle":"Quarterly Scan","targetRange":"10.32.0.0/24","status":"Running","hostsScanned":64,"vulnsFound":0,"durationSeconds":120}"#.to_string(),
        ];
        let p_sc = crate::profiler::profile_samples(&scans);
        let ir_sc = synthesize_ir_deterministic(&p_sc, Some("scan_6007"), None, &[]).expect("6007 IR");
        let vrl_sc = compile_ir_to_vrl(&ir_sc).expect("6007 VRL");
        let r_sc = crate::verifier::verify_parser(&p_sc, &ir_sc, &vrl_sc, &scans);
        assert!(r_sc.passed, "6007 Scan failed: {:?}", r_sc.errors);
        let s0 = CompiledVrl::compile(&vrl_sc).run(&scans[0]);
        assert_eq!(s0["class_uid"], 6007);
        assert_eq!(s0["scan"]["uid"], "scan/100");
        assert_eq!(s0["num_detections"], 42);

        // 4. Slash-keyed EDR `event_values["processEvent/processPath"]` + `4002` unanchored `page.country` SEM006 guard
        let urlscan = vec![
            r#"{"task":{"uuid":"u-1","time":"2026-11-17T00:05:19.120Z","url":"https://phish.example/sso","domain":"phish.example","method":"api"},"page":{"url":"https://phish.example/sso","domain":"phish.example","ip":"203.0.113.221","asn":"AS64515","country":"RU","server":"nginx","status":"200","title":"SSO"},"verdicts":{"overall":{"score":100,"malicious":true}}}"#.to_string(),
            r#"{"task":{"uuid":"u-2","time":"2026-11-17T00:12:44.501Z","url":"https://bad.example/doc","domain":"bad.example","method":"api"},"page":{"url":"https://bad.example/doc","domain":"bad.example","ip":"203.0.113.222","asn":"AS64516","country":"DE","server":"apache","status":"200","title":"Doc"},"verdicts":{"overall":{"score":80,"malicious":true}}}"#.to_string(),
        ];
        let p_us = crate::profiler::profile_samples(&urlscan);
        let ir_us = synthesize_ir_deterministic(&p_us, Some("urlscan_guard"), None, &[]).expect("urlscan IR");
        let vrl_us = compile_ir_to_vrl(&ir_us).expect("urlscan VRL");
        let r_us = crate::verifier::verify_parser(&p_us, &ir_us, &vrl_us, &urlscan);
        // The SEM006 guard under test: an unanchored `page.country` raises no SEM006.
        // With generic method-less `Other` (99) HTTP handling and Tier A10/C IP binding,
        // `page.ip` is mapped cleanly and no unsupported HTTP verb is fabricated, so all 5 Gates pass.
        assert!(
            !r_us.errors.iter().any(|d| d.code.starts_with("SEM006")),
            "urlscan 4002 SEM006 guard failed: {:?}",
            r_us.errors
        );
        assert!(
            r_us.passed,
            "urlscan 4002 must pass all 5 Gates with page.ip mapped and Other(99) activity: {:?}",
            r_us.errors
        );
        let u0 = CompiledVrl::compile(&vrl_us).run(&urlscan[0]);
        assert_eq!(u0["class_uid"], 4002);
        assert_eq!(u0["activity_id"], 99);
        assert_eq!(u0["dst_endpoint"]["location"]["country"], "RU");
        assert!(
            u0["dst_endpoint"]["ip"] == "203.0.113.221" || u0["src_endpoint"]["ip"] == "203.0.113.221",
            "page.ip must be bound cleanly to an endpoint ip: {u0}"
        );
    }

    #[test]
    fn b_unmapped_vercel_http_maps_id_to_original_event_uid_no_proxy_duplication_and_clean_unmapped()
    {
        let vercel_samples = vec![
            r#"{"id":"vcl_post_001","message":"POST /api/login 200","timestamp":1732800000000,"type":"request","source":"edge","projectId":"prj_abc","deploymentId":"dpl_001","host":"app.example.com","path":"/api/login","level":"info","proxy":{"timestamp":1732800000000,"method":"POST","scheme":"https","host":"app.example.com","path":"/api/login","userAgent":["Mozilla/5.0 Chrome/126.0"],"statusCode":200,"clientIp":"203.0.113.10","region":"iad1","vercelCache":"MISS","wafAction":"log","wafRuleId":"waf_r1"}}"#.to_string(),
            r#"{"id":"vcl_get_002","message":"GET /api/health 200","timestamp":1732800005000,"type":"request","source":"edge","projectId":"prj_abc","deploymentId":"dpl_001","host":"app.example.com","path":"/api/health","level":"info","proxy":{"timestamp":1732800005000,"method":"GET","scheme":"https","host":"app.example.com","path":"/api/health","userAgent":["curl/8.7.1"],"statusCode":200,"clientIp":"198.51.100.22","region":"sfo1","vercelCache":"HIT","wafAction":"allow","wafRuleId":"waf_r2"}}"#.to_string(),
        ];
        let profile = crate::profiler::profile_samples(&vercel_samples);
        let ir = synthesize_ir_deterministic(&profile, Some("vercel"), None, &[])
            .expect("synth vercel");
        assert!(ir.validate_static().is_ok(), "vercel IR must pass validate_static");
        let vrl = compile_ir_to_vrl(&ir).expect("compile vercel VRL");
        let rep = crate::verifier::verify_parser(&profile, &ir, &vrl, &vercel_samples);
        assert!(rep.passed, "vercel must pass all 5 Gates: {:?}", rep.errors);

        let prog = CompiledVrl::compile(&vrl);
        let out = prog.run(&vercel_samples[0]);
        assert_eq!(out["class_uid"], 4002);
        // 1. Top-level `id` -> `metadata.original_event_uid`, while `proxy.wafRuleId` -> `firewall_rule.uid`!
        assert_eq!(out["metadata"]["original_event_uid"], "vcl_post_001");
        assert_eq!(
            out["firewall_rule"]["uid"], "waf_r1",
            "proxy.wafRuleId must map to firewall_rule.uid (NEVER top-level id): {out}"
        );
        // 2. OCSF 1.10 WAF action & Cloud context mapped cleanly!
        assert_eq!(out["action_id"], 3);
        assert_eq!(out["action"], "Observed");
        assert_eq!(out["disposition_id"], 17);
        assert_eq!(out["disposition"], "Logged");
        assert_eq!(out["cloud"]["project_uid"], "prj_abc");
        assert_eq!(out["cloud"]["region"], "iad1");
        assert_eq!(out["cloud"]["provider"], "Vercel");
        // 3. Client HTTP fields mapped cleanly without proxy_endpoint/proxy_http_request duplication!
        assert_eq!(out["src_endpoint"]["ip"], "203.0.113.10");
        assert_eq!(out["http_request"]["http_method"], "POST");
        assert_eq!(out["http_response"]["code"], 200);
        assert_eq!(out["http_request"]["user_agent"], "Mozilla/5.0 Chrome/126.0");
        assert!(
            out.get("proxy_endpoint").is_none(),
            "reverse-proxy envelope must NOT fabricate proxy_endpoint: {out}"
        );
        assert!(
            out.get("proxy_http_request").is_none(),
            "reverse-proxy envelope must NOT fabricate proxy_http_request: {out}"
        );
        assert!(
            out.get("proxy_http_response").is_none(),
            "reverse-proxy envelope must NOT fabricate proxy_http_response: {out}"
        );
        // 4. Consumed & identical sibling raw fields stripped from `.unmapped`; only genuinely unmapped vendor fields kept!
        let unmapped = out["unmapped"].as_object().expect("unmapped vendor fields kept");
        assert_eq!(unmapped.get("deploymentId").and_then(Value::as_str), Some("dpl_001"));
        assert!(unmapped.get("projectId").is_none(), "`projectId` mapped to cloud.project_uid must be stripped");
        assert!(unmapped.get("id").is_none(), "`id` must be stripped from .unmapped");
        assert!(unmapped.get("host").is_none(), "`host` must be stripped from .unmapped");
        assert!(unmapped.get("timestamp").is_none(), "`timestamp` must be stripped from .unmapped");
        assert!(unmapped.get("level").is_none(), "`level` must be stripped from .unmapped");
        assert!(unmapped.get("message").is_none(), "`message` must be stripped from .unmapped");
        let u_proxy = unmapped["proxy"].as_object().expect("vendor proxy fields kept");
        assert_eq!(u_proxy.get("vercelCache").and_then(Value::as_str), Some("MISS"));
        assert!(u_proxy.get("host").is_none(), "duplicate `proxy.host` must be stripped");
        assert!(u_proxy.get("path").is_none(), "duplicate `proxy.path` must be stripped");
        assert!(u_proxy.get("timestamp").is_none(), "duplicate `proxy.timestamp` must be stripped");
        assert!(u_proxy.get("region").is_none(), "`proxy.region` mapped to cloud.region must be stripped");
        assert!(u_proxy.get("wafAction").is_none(), "`proxy.wafAction` mapped to action/disposition must be stripped");
        assert!(u_proxy.get("wafRuleId").is_none(), "`proxy.wafRuleId` mapped to firewall_rule.uid must be stripped");
        assert!(u_proxy.get("clientIp").is_none(), "`proxy.clientIp` must be stripped");
        assert!(u_proxy.get("method").is_none(), "`proxy.method` must be stripped");
        assert!(u_proxy.get("statusCode").is_none(), "`proxy.statusCode` must be stripped");
        assert!(u_proxy.get("userAgent").is_none(), "`proxy.userAgent` must be stripped");
    }

    #[test]
    fn vercel_16_event_edge_and_lambda_deterministic_and_llm_ir_dedup_waf_cloud_and_zero_data_loss() {
        let vercel_16: Vec<String> = vec![
            r#"{"id":"vcl_01","message":"GET / 200","timestamp":1732800001000,"type":"request","source":"edge","projectId":"prj_prod01","deploymentId":"dpl_100","host":"app.example.com","path":"/","level":"info","proxy":{"timestamp":1732800001000,"method":"GET","scheme":"https","host":"app.example.com","path":"/","userAgent":["Mozilla/5.0 Chrome/126.0"],"referer":"https://www.google.com/","statusCode":200,"clientIp":"203.0.113.10","region":"iad1","vercelCache":"HIT","wafAction":"allow","wafRuleId":"waf_allow_01"}}"#.into(),
            r#"{"id":"vcl_02","message":"POST /api/login 403","timestamp":1732800002000,"type":"request","source":"edge","projectId":"prj_prod01","deploymentId":"dpl_100","host":"app.example.com","path":"/api/login","level":"error","proxy":{"timestamp":1732800002000,"method":"POST","scheme":"https","host":"app.example.com","path":"/api/login","userAgent":["sqlmap/1.8"],"referer":"https://app.example.com/login","statusCode":403,"clientIp":"198.51.100.77","region":"iad1","vercelCache":"MISS","wafAction":"deny","wafRuleId":"waf_sqli_42"}}"#.into(),
            r#"{"id":"vcl_03","message":"GET /admin/.env 403","timestamp":1732800003000,"type":"request","source":"edge","projectId":"prj_prod01","deploymentId":"dpl_100","host":"app.example.com","path":"/admin/.env","level":"warn","proxy":{"timestamp":1732800003000,"method":"GET","scheme":"https","host":"app.example.com","path":"/admin/.env","userAgent":["curl/8.7.1"],"statusCode":403,"clientIp":"198.51.100.78","region":"sfo1","vercelCache":"MISS","wafAction":"block","wafRuleId":"waf_lfi_09"}}"#.into(),
            r#"{"id":"vcl_04","message":"POST /api/checkout 429","timestamp":1732800004000,"type":"request","source":"edge","projectId":"prj_prod01","deploymentId":"dpl_100","host":"app.example.com","path":"/api/checkout","level":"warn","proxy":{"timestamp":1732800004000,"method":"POST","scheme":"https","host":"app.example.com","path":"/api/checkout","userAgent":["python-requests/2.31"],"referer":"https://app.example.com/cart","statusCode":429,"clientIp":"198.51.100.79","region":"fra1","vercelCache":"MISS","wafAction":"challenge","wafRuleId":"waf_bot_12"}}"#.into(),
            r#"{"id":"vcl_05","message":"POST /api/webhook 200","timestamp":1732800005000,"type":"request","source":"edge","projectId":"prj_prod01","deploymentId":"dpl_100","host":"app.example.com","path":"/api/webhook","level":"info","proxy":{"timestamp":1732800005000,"method":"POST","scheme":"https","host":"app.example.com","path":"/api/webhook","userAgent":["Stripe/1.0"],"statusCode":200,"clientIp":"203.0.113.15","region":"iad1","vercelCache":"MISS","wafAction":"log","wafRuleId":"waf_audit_03"}}"#.into(),
            r#"{"id":"vcl_06","message":"GET /api/users 200","timestamp":1732800006000,"type":"request","source":"lambda","projectId":"prj_prod01","deploymentId":"dpl_100","executionRegion":"iad1","host":"app.example.com","path":"/api/users","level":"info","proxy":{"timestamp":1732800006000,"method":"GET","scheme":"https","host":"app.example.com","path":"/api/users","userAgent":["Mozilla/5.0 Safari/17.5"],"referer":"https://app.example.com/dashboard","statusCode":200,"clientIp":"203.0.113.20","region":"iad1","vercelCache":"MISS"}}"#.into(),
            r#"{"id":"vcl_07","message":"PUT /api/profile 200","timestamp":1732800007000,"type":"request","source":"lambda","projectId":"prj_prod01","deploymentId":"dpl_100","executionRegion":"iad1","host":"app.example.com","path":"/api/profile","level":"info","proxy":{"timestamp":1732800007000,"method":"PUT","scheme":"https","host":"app.example.com","path":"/api/profile","userAgent":["Mozilla/5.0 Chrome/126.0"],"referer":"https://app.example.com/settings","statusCode":200,"clientIp":"203.0.113.21","region":"iad1","vercelCache":"MISS","wafAction":"allow","wafRuleId":"waf_allow_02"}}"#.into(),
            r#"{"id":"vcl_08","message":"DELETE /api/session 200","timestamp":1732800008000,"type":"request","source":"lambda","projectId":"prj_prod01","deploymentId":"dpl_100","executionRegion":"sfo1","host":"app.example.com","path":"/api/session","level":"info","proxy":{"timestamp":1732800008000,"method":"DELETE","scheme":"https","host":"app.example.com","path":"/api/session","userAgent":["Mozilla/5.0 Firefox/128.0"],"statusCode":200,"clientIp":"203.0.113.22","region":"sfo1","vercelCache":"MISS"}}"#.into(),
            r#"{"id":"vcl_09","message":"GET /api/orders 500","timestamp":1732800009000,"type":"request","source":"lambda","projectId":"prj_prod01","deploymentId":"dpl_100","executionRegion":"iad1","host":"app.example.com","path":"/api/orders","level":"error","proxy":{"timestamp":1732800009000,"method":"GET","scheme":"https","host":"app.example.com","path":"/api/orders","userAgent":["Mozilla/5.0 Chrome/126.0"],"statusCode":500,"clientIp":"203.0.113.23","region":"iad1","vercelCache":"MISS"}}"#.into(),
            r#"{"id":"vcl_10","message":"OPTIONS /api/cors 204","timestamp":1732800010000,"type":"request","source":"edge","projectId":"prj_prod01","deploymentId":"dpl_100","host":"app.example.com","path":"/api/cors","level":"info","proxy":{"timestamp":1732800010000,"method":"OPTIONS","scheme":"https","host":"app.example.com","path":"/api/cors","userAgent":["Mozilla/5.0 Chrome/126.0"],"referer":"https://portal.example.com/","statusCode":204,"clientIp":"203.0.113.24","region":"lhr1","vercelCache":"HIT"}}"#.into(),
            r#"{"id":"vcl_11","message":"GET /static/app.js 304","timestamp":1732800011000,"type":"request","source":"edge","projectId":"prj_prod01","deploymentId":"dpl_100","host":"app.example.com","path":"/static/app.js","level":"info","proxy":{"timestamp":1732800011000,"method":"GET","scheme":"https","host":"app.example.com","path":"/static/app.js","userAgent":["Mozilla/5.0 Chrome/126.0"],"referer":"https://app.example.com/","statusCode":304,"clientIp":"203.0.113.25","region":"iad1","vercelCache":"HIT"}}"#.into(),
            r#"{"id":"vcl_12","message":"POST /api/search 200","timestamp":1732800012000,"type":"request","source":"lambda","projectId":"prj_prod01","deploymentId":"dpl_100","executionRegion":"fra1","host":"app.example.com","path":"/api/search","level":"info","proxy":{"timestamp":1732800012000,"method":"POST","scheme":"https","host":"app.example.com","path":"/api/search","userAgent":["Mozilla/5.0 Chrome/126.0"],"statusCode":200,"clientIp":"203.0.113.26","region":"fra1","vercelCache":"MISS","wafAction":"log","wafRuleId":"waf_audit_07"}}"#.into(),
            r#"{"id":"vcl_13","message":"GET /api/health 200","timestamp":1732800013000,"type":"request","source":"edge","projectId":"prj_prod01","deploymentId":"dpl_100","host":"app.example.com","path":"/api/health","level":"info","proxy":{"timestamp":1732800013000,"method":"GET","scheme":"https","host":"app.example.com","path":"/api/health","userAgent":["kube-probe/1.30"],"statusCode":200,"clientIp":"203.0.113.27","region":"iad1","vercelCache":"BYPASS"}}"#.into(),
            r#"{"id":"vcl_14","message":"POST /api/token 403","timestamp":1732800014000,"type":"request","source":"edge","projectId":"prj_prod01","deploymentId":"dpl_100","host":"app.example.com","path":"/api/token","level":"error","proxy":{"timestamp":1732800014000,"method":"POST","scheme":"https","host":"app.example.com","path":"/api/token","userAgent":["curl/8.7.1"],"statusCode":403,"clientIp":"198.51.100.80","region":"sfo1","vercelCache":"MISS","wafAction":"deny","wafRuleId":"waf_auth_11"}}"#.into(),
            r#"{"id":"vcl_15","message":"GET /api/metrics 200","timestamp":1732800015000,"type":"request","source":"lambda","projectId":"prj_prod01","deploymentId":"dpl_100","executionRegion":"iad1","host":"app.example.com","path":"/api/metrics","level":"info","proxy":{"timestamp":1732800015000,"method":"GET","scheme":"https","host":"app.example.com","path":"/api/metrics","userAgent":["Prometheus/2.53"],"statusCode":200,"clientIp":"203.0.113.28","region":"iad1","vercelCache":"MISS"}}"#.into(),
            r#"{"id":"vcl_16","message":"POST /api/upload 201","timestamp":1732800016000,"type":"request","source":"lambda","projectId":"prj_prod01","deploymentId":"dpl_100","executionRegion":"lhr1","host":"app.example.com","path":"/api/upload","level":"info","proxy":{"timestamp":1732800016000,"method":"POST","scheme":"https","host":"app.example.com","path":"/api/upload","userAgent":["axios/1.7.2"],"referer":"https://app.example.com/upload","statusCode":201,"clientIp":"203.0.113.29","region":"lhr1","vercelCache":"MISS","wafAction":"allow","wafRuleId":"waf_up_04"}}"#.into(),
        ];

        // (A) Deterministic synthesis -> normalize_ir -> VRL compile -> 5-Gate verification
        let profile = crate::profiler::profile_samples(&vercel_16);
        let mut ir = synthesize_ir_deterministic(&profile, Some("vercel"), None, &[])
            .expect("synth vercel 16");
        crate::ir_normalize::normalize_ir(&mut ir, crate::contract::OcsfContract::global(), Some("vercel"));
        assert!(ir.validate_static().is_ok(), "vercel 16 IR invalid: {:?}", ir.validate_static());
        let vrl = compile_ir_to_vrl(&ir).expect("compile vercel 16 VRL");
        let rep = crate::verifier::verify_parser(&profile, &ir, &vrl, &vercel_16);
        assert!(rep.passed, "vercel 16 deterministic must pass all 5 Gates: {:?}", rep.errors);
        assert!(
            rep.entity_coverage_score >= 0.85,
            "expected high Vercel entity coverage, got {:.3} (unmapped={:.3})",
            rep.entity_coverage_score,
            rep.unmapped_ratio
        );
        assert!(
            rep.unmapped_ratio <= 0.20,
            "expected low Vercel unmapped ratio, got {:.3} (coverage={:.3})",
            rep.unmapped_ratio,
            rep.entity_coverage_score
        );

        let prog = CompiledVrl::compile(&vrl);
        // Verify all 5 wafAction variants + absent wafAction + referer + cloud + zero unmapped duplicates!
        let o0 = prog.run(&vercel_16[0]); // allow + referer
        assert_eq!(o0["action_id"], 1);
        assert_eq!(o0["action"], "Allowed");
        assert_eq!(o0["disposition_id"], 1);
        assert_eq!(o0["disposition"], "Allowed");
        assert_eq!(o0["firewall_rule"]["uid"], "waf_allow_01");
        assert_eq!(o0["metadata"]["original_event_uid"], "vcl_01");
        assert_eq!(o0["http_request"]["referrer"], "https://www.google.com/");
        assert!(
            o0["http_request"]["url"].get("url_string").is_none(),
            "proxy.referer must NEVER pollute http_request.url.url_string: {o0}"
        );
        assert_eq!(o0["cloud"]["project_uid"], "prj_prod01");
        assert_eq!(o0["cloud"]["region"], "iad1");
        assert_eq!(o0["cloud"]["provider"], "Vercel");

        let o1 = prog.run(&vercel_16[1]); // deny
        assert_eq!(o1["action_id"], 2);
        assert_eq!(o1["action"], "Denied");
        assert_eq!(o1["disposition_id"], 2);
        assert_eq!(o1["disposition"], "Blocked");
        assert_eq!(o1["firewall_rule"]["uid"], "waf_sqli_42");

        let o2 = prog.run(&vercel_16[2]); // block
        assert_eq!(o2["action_id"], 2);
        assert_eq!(o2["action"], "Denied");
        assert_eq!(o2["disposition_id"], 2);
        assert_eq!(o2["disposition"], "Blocked");
        assert_eq!(o2["firewall_rule"]["uid"], "waf_lfi_09");

        let o3 = prog.run(&vercel_16[3]); // challenge
        assert_eq!(o3["action_id"], 99);
        assert_eq!(o3["action"], "Other");
        assert_eq!(o3["disposition_id"], 23);
        assert_eq!(o3["disposition"], "Challenge");
        assert_eq!(o3["firewall_rule"]["uid"], "waf_bot_12");

        let o4 = prog.run(&vercel_16[4]); // log
        assert_eq!(o4["action_id"], 3);
        assert_eq!(o4["action"], "Observed");
        assert_eq!(o4["disposition_id"], 17);
        assert_eq!(o4["disposition"], "Logged");
        assert_eq!(o4["firewall_rule"]["uid"], "waf_audit_03");

        let o5 = prog.run(&vercel_16[5]); // lambda row WITHOUT wafAction/wafRuleId, WITH executionRegion == proxy.region
        assert!(o5.get("action_id").is_none(), "absent wafAction must omit action_id: {o5}");
        assert!(o5.get("disposition_id").is_none(), "absent wafAction must omit disposition_id: {o5}");
        assert!(o5.get("firewall_rule").is_none(), "absent wafRuleId must omit firewall_rule: {o5}");
        assert_eq!(o5["cloud"]["region"], "iad1");
        assert_eq!(o5["cloud"]["project_uid"], "prj_prod01");
        assert_eq!(o5["http_request"]["referrer"], "https://app.example.com/dashboard");

        // Zero duplicate sibling keys across ALL 16 rows while keeping `unmapped.proxy.vercelCache`!
        for (idx, line) in vercel_16.iter().enumerate() {
            let out = prog.run(line);
            assert!(out.get("proxy_endpoint").is_none(), "row {idx} leaked proxy_endpoint: {out}");
            assert!(out.get("proxy_http_request").is_none(), "row {idx} leaked proxy_http_request: {out}");
            assert!(out.get("proxy_http_response").is_none(), "row {idx} leaked proxy_http_response: {out}");
            let u = out["unmapped"].as_object().expect("vercelCache + deploymentId kept");
            assert!(u.get("timestamp").is_none(), "row {idx} leaked unmapped.timestamp: {u:?}");
            assert!(u.get("executionRegion").is_none(), "row {idx} leaked unmapped.executionRegion: {u:?}");
            assert!(u.get("host").is_none(), "row {idx} leaked unmapped.host: {u:?}");
            assert!(u.get("path").is_none(), "row {idx} leaked unmapped.path: {u:?}");
            assert!(u.get("projectId").is_none(), "row {idx} leaked unmapped.projectId: {u:?}");
            let up = u["proxy"].as_object().expect("unmapped.proxy.vercelCache kept");
            assert!(up.get("vercelCache").is_some(), "row {idx} dropped proxy.vercelCache: {up:?}");
            assert!(up.get("host").is_none(), "row {idx} leaked unmapped.proxy.host: {up:?}");
            assert!(up.get("path").is_none(), "row {idx} leaked unmapped.proxy.path: {up:?}");
            assert!(up.get("timestamp").is_none(), "row {idx} leaked unmapped.proxy.timestamp: {up:?}");
            assert!(up.get("region").is_none(), "row {idx} leaked unmapped.proxy.region: {up:?}");
        }

        // Zero data loss invariant: if `proxy.host != host` or `proxy.region != executionRegion`, preserve them!
        let diff_event = r#"{"id":"vcl_diff","message":"GET /edge 200","timestamp":1732800099000,"type":"request","source":"lambda","projectId":"prj_prod01","deploymentId":"dpl_100","executionRegion":"iad1","host":"app.example.com","path":"/edge","level":"info","proxy":{"timestamp":1732800099000,"method":"GET","scheme":"https","host":"upstream-origin.example.com","path":"/edge","userAgent":["Mozilla/5.0"],"statusCode":200,"clientIp":"203.0.113.99","region":"sfo1","vercelCache":"MISS"}}"#;
        let o_diff = prog.run(diff_event);
        assert_eq!(o_diff["dst_endpoint"]["hostname"], "app.example.com");
        assert_eq!(o_diff["cloud"]["region"], "iad1");
        assert_eq!(
            o_diff["unmapped"]["proxy"]["host"], "upstream-origin.example.com",
            "differing proxy.host MUST be preserved in .unmapped: {o_diff}"
        );
        assert_eq!(
            o_diff["unmapped"]["proxy"]["region"], "sfo1",
            "differing proxy.region MUST be preserved in .unmapped: {o_diff}"
        );
        assert_eq!(o_diff["unmapped"]["proxy"]["vercelCache"], "MISS");

        // (B) LLM-style Haiku IR with duplicated proxy_* + proxy_endpoint.location.region -> normalize_ir -> VRL -> 5 Gates!
        let mut llm_ir = ir.clone();
        for br in &mut llm_ir.router.branches {
            if br.class_uid == 4002 {
                br.bindings.retain(|b| !b.target_path.starts_with("cloud."));
                br.bindings.push(bind(
                    "proxy_endpoint.ip",
                    TransformOp::IpGuard {
                        input: Box::new(TransformOp::Path {
                            segments: vec!["proxy".into(), "clientIp".into()],
                        }),
                    },
                ));
                br.bindings.push(bind(
                    "proxy_endpoint.location.region",
                    TransformOp::Path {
                        segments: vec!["proxy".into(), "region".into()],
                    },
                ));
                br.bindings.push(bind(
                    "proxy_http_request.http_method",
                    TransformOp::Path {
                        segments: vec!["proxy".into(), "method".into()],
                    },
                ));
                br.bindings.push(bind(
                    "proxy_http_request.url.path",
                    TransformOp::Path {
                        segments: vec!["proxy".into(), "path".into()],
                    },
                ));
                br.bindings.push(bind(
                    "proxy_http_response.code",
                    TransformOp::ToInt {
                        input: Box::new(TransformOp::Path {
                            segments: vec!["proxy".into(), "statusCode".into()],
                        }),
                    },
                ));
                br.explicit_profiles.push("network_proxy".to_string());
            }
        }
        crate::ir_normalize::normalize_ir(&mut llm_ir, crate::contract::OcsfContract::global(), Some("vercel"));
        let llm_vrl = compile_ir_to_vrl(&llm_ir).expect("compile normalized LLM IR");
        let llm_rep = crate::verifier::verify_parser(&profile, &llm_ir, &llm_vrl, &vercel_16);
        assert!(llm_rep.passed, "normalized LLM Vercel IR must pass all 5 Gates: {:?}", llm_rep.errors);
        let llm_prog = CompiledVrl::compile(&llm_vrl);
        let llm_o5 = llm_prog.run(&vercel_16[5]);
        assert!(llm_o5.get("proxy_endpoint").is_none(), "LLM proxy_endpoint must be pruned: {llm_o5}");
        assert!(llm_o5.get("proxy_http_request").is_none(), "LLM proxy_http_request must be pruned: {llm_o5}");
        assert!(llm_o5.get("proxy_http_response").is_none(), "LLM proxy_http_response must be pruned: {llm_o5}");
        assert_eq!(llm_o5["cloud"]["region"], "iad1", "LLM proxy_endpoint.location.region must re-target to cloud.region: {llm_o5}");
        assert!(llm_o5["unmapped"].get("executionRegion").is_none(), "LLM identical executionRegion must be stripped: {llm_o5}");
        assert!(llm_o5["unmapped"]["proxy"].get("host").is_none(), "LLM identical proxy.host must be stripped: {llm_o5}");
        assert!(llm_o5["unmapped"]["proxy"].get("path").is_none(), "LLM identical proxy.path must be stripped: {llm_o5}");
        assert_eq!(llm_o5["unmapped"]["proxy"]["vercelCache"], "MISS");
        let llm_diff = llm_prog.run(diff_event);
        assert_eq!(
            llm_diff["unmapped"]["proxy"]["host"], "upstream-origin.example.com",
            "LLM IR must also preserve differing proxy.host: {llm_diff}"
        );
    }

    #[test]
    fn non_gcp_saas_6003_avoids_gcp_label_actor_type_operation_and_config_id_event_uid() {
        // 1) Mixed-CRUD single-cluster 6003 feed (mirrors Shard 3 fallback with multiple CRUD ops)
        let api_samples = vec![
            r#"{"id":"evt_01","type":"config.secrets.update","timestamp":"2026-11-30T21:50:24.914Z","actor":{"id":"usr_1","type":"user","name":"Alice","email":"alice@example.com"},"project":{"id":"proj_app","name":"app"},"config":{"id":"cfg_prd","name":"prd","environment":"production"},"source":{"ip":"203.0.113.18","user_agent":"Mozilla/5.0"}}"#.to_string(),
            r#"{"id":"evt_02","type":"security.secret_read","timestamp":"2026-11-30T21:50:25.914Z","actor":{"id":"usr_1","type":"user","name":"Alice","email":"alice@example.com"},"project":{"id":"proj_app","name":"app"},"config":{"id":"cfg_prd","name":"prd","environment":"production"},"source":{"ip":"198.51.100.45","user_agent":"doppler-cli/3.70"}}"#.to_string(),
            r#"{"id":"evt_03","type":"service_token.created","timestamp":"2026-11-30T21:50:26.914Z","actor":{"id":"usr_2","type":"user","name":"Bob","email":"bob@example.com"},"project":{"id":"proj_app","name":"app"},"config":{"id":"cfg_prd","name":"prd","environment":"production"},"source":{"ip":"198.51.100.46","user_agent":"doppler-cli/3.70"}}"#.to_string(),
            r#"{"id":"evt_04","type":"service_token.revoked","timestamp":"2026-11-30T21:50:27.914Z","actor":{"id":"usr_1","type":"user","name":"Alice","email":"alice@example.com"},"project":{"id":"proj_app","name":"app"},"config":{"id":"cfg_prd","name":"prd","environment":"production"},"source":{"ip":"203.0.113.18","user_agent":"Mozilla/5.0"}}"#.to_string(),
        ];
        let api_profile = crate::profiler::profile_samples(&api_samples);
        let api_ir = synthesize_ir_deterministic(&api_profile, Some("doppler"), None, &[])
            .expect("synth SaaS 6003 IR");
        let api_vrl = compile_ir_to_vrl(&api_ir).expect("compile SaaS 6003 IR");
        let api_rep = crate::verifier::verify_parser(&api_profile, &api_ir, &api_vrl, &api_samples);
        assert!(api_rep.passed, "SaaS 6003 IR must pass all 5 Gates: {:?}", api_rep.errors);
        assert!(
            !api_rep.warnings.iter().any(|w| w.code == "FAB-001"),
            "must not emit FAB-001 Unknown cloud.provider: {:?}",
            api_rep.warnings
        );
        assert!(
            !api_rep.warnings.iter().any(|w| w.code == "SEM004"),
            "must not emit SEM004 constant activity across CRUD ops: {:?}",
            api_rep.warnings
        );
        let prog = CompiledVrl::compile(&api_vrl);
        let o_upd = prog.run(&api_samples[0]);
        let o_read = prog.run(&api_samples[1]);
        let o_cre = prog.run(&api_samples[2]);
        let o_rev = prog.run(&api_samples[3]);
        assert_eq!(o_upd["class_uid"], 6003);
        assert_eq!(o_upd["api"]["operation"], "config.secrets.update");
        assert_eq!(o_upd["activity_id"], 3, "update -> Update (3): {o_upd}");
        assert_eq!(o_read["activity_id"], 2, "secret_read -> Read (2): {o_read}");
        assert_eq!(o_cre["activity_id"], 1, "created -> Create (1): {o_cre}");
        assert_eq!(o_rev["activity_id"], 4, "revoked -> Delete (4): {o_rev}");
        assert_eq!(o_upd["cloud"]["provider"], "Doppler");
        assert_ne!(
            o_upd["metadata"].get("original_event_uid").and_then(|v| v.as_str()),
            Some("cfg_prd")
        );

        // 2) Auth 3002 branch with nested `actor.type = "user"` + top-level `type = "auth.login"`
        let auth_samples = vec![
            r#"{"id":"evt_05","type":"auth.login","timestamp":"2026-11-30T21:50:28.914Z","actor":{"id":"usr_1","type":"user","name":"Alice","email":"alice@example.com"},"source":{"ip":"203.0.113.18","user_agent":"Mozilla/5.0"},"auth":{"provider":"okta_saml","mfa_verified":true,"outcome":"success"}}"#.to_string(),
            r#"{"id":"evt_06","type":"auth.logout","timestamp":"2026-11-30T21:50:29.914Z","actor":{"id":"usr_1","type":"user","name":"Alice","email":"alice@example.com"},"source":{"ip":"203.0.113.18","user_agent":"Mozilla/5.0"},"auth":{"provider":"okta_saml","mfa_verified":true,"outcome":"success"}}"#.to_string(),
        ];
        let auth_profile = crate::profiler::profile_samples(&auth_samples);
        let auth_ir = synthesize_ir_deterministic(&auth_profile, Some("doppler"), None, &[])
            .expect("synth SaaS 3002 IR");
        let auth_vrl = compile_ir_to_vrl(&auth_ir).expect("compile SaaS 3002 IR");
        let auth_prog = CompiledVrl::compile(&auth_vrl);
        let o_auth = auth_prog.run(&auth_samples[0]);
        assert_eq!(o_auth["class_uid"], 3002);
        assert_eq!(
            o_auth["metadata"].get("event_code").and_then(|v| v.as_str()),
            Some("auth.login"),
            "metadata.event_code must pick top-level type over actor.type: {o_auth}"
        );
    }

    #[test]
    fn linux_auditd_nested_msg_kv_passes_all_five_gates_and_maps_acct_and_addr() {
        let samples = vec![
            r#"type=USER_AUTH msg=audit(1797897001.112:41001): pid=1482 uid=0 auid=4294967295 ses=4294967295 subj=system_u:system_r:sshd_t:s0-s0:c0.c1023 msg='op=PAM:authentication grantors=? acct="root" exe="/usr/sbin/sshd" hostname=185.220.101.47 addr=185.220.101.47 terminal=ssh res=failed'"#.to_string(),
            r#"type=USER_AUTH msg=audit(1797897015.442:41002): pid=1489 uid=0 auid=4294967295 ses=4294967295 subj=system_u:system_r:sshd_t:s0-s0:c0.c1023 msg='op=PAM:authentication grantors=pam_unix acct="deploy" exe="/usr/sbin/sshd" hostname=10.20.4.55 addr=10.20.4.55 terminal=ssh res=success' UID="root" AUID="unset""#.to_string(),
            r#"type=USER_LOGIN msg=audit(1797897016.204:41003): pid=1489 uid=0 auid=1000 ses=14 msg='op=login acct="deploy" exe="/usr/sbin/sshd" hostname=10.20.4.55 addr=10.20.4.55 terminal=/dev/pts/0 res=success'"#.to_string(),
            r#"type=USER_ACCT msg=audit(1797897015.610:41004): pid=1489 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:accounting grantors=pam_unix acct="deploy" exe="/usr/sbin/sshd" hostname=10.20.4.55 addr=10.20.4.55 terminal=ssh res=success'"#.to_string(),
            r#"type=USER_AUTH msg=audit(1797897022.881:41005): pid=1512 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:authentication grantors=? acct="admin" exe="/usr/sbin/sshd" hostname=198.51.100.24 addr=198.51.100.24 terminal=ssh res=failed'"#.to_string(),
        ];
        let profile = crate::profiler::profile_samples(&samples);
        let ir = synthesize_ir_deterministic(&profile, Some("linux_audit"), None, &[])
            .expect("synth linux auditd IR");
        let vrl = compile_ir_to_vrl(&ir).expect("compile linux auditd IR");
        let rep = crate::verifier::verify_parser(&profile, &ir, &vrl, &samples);
        assert!(
            rep.passed,
            "Linux auditd nested msg='...' must pass all 5 Gates (errors: {:?})",
            rep.errors
        );
        let prog = CompiledVrl::compile(&vrl);
        let failed = prog.run(&samples[0]);
        let enriched = prog.run(&samples[1]);
        assert_eq!(failed["class_uid"], 3002, "USER_AUTH -> Authentication (3002): {failed}");
        assert_eq!(
            failed["user"]["name"].as_str().or_else(|| failed["actor"]["user"]["name"].as_str()),
            Some("root"),
            "nested msg='... acct=\"root\" ...' must map to user.name: {failed}"
        );
        assert_eq!(
            failed["src_endpoint"]["ip"].as_str(),
            Some("185.220.101.47"),
            "nested msg='... addr=185.220.101.47 ...' must map to src_endpoint.ip: {failed}"
        );
        assert_eq!(
            enriched["user"]["name"].as_str().or_else(|| enriched["actor"]["user"]["name"].as_str()),
            Some("deploy"),
            "ENRICHED auditd record must still unwrap nested acct=\"deploy\": {enriched}"
        );
        assert_eq!(
            enriched["src_endpoint"]["ip"].as_str(),
            Some("10.20.4.55"),
            "ENRICHED auditd record must map addr=10.20.4.55: {enriched}"
        );

        // Mixed real-world Linux auditd stream (USER_AUTH + USER_LOGIN + USER_CMD + ADD_USER + SYSCALL + EXECVE + PATH)
        let mixed_samples = vec![
            samples[0].clone(),
            samples[1].clone(),
            samples[2].clone(),
            r#"type=USER_CMD msg=audit(1797897125.712:41010): pid=3812 uid=1000 auid=1000 ses=14 subj=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023 msg='cwd="/home/deploy" cmd=2F7573722F62696E2F636174202F6574632F736861646F77 exe="/usr/bin/sudo" terminal=pts0 res=success'"#.to_string(),
            r#"type=ADD_USER msg=audit(1797897210.445:41016): pid=3905 uid=0 auid=1000 ses=14 msg='op=add-user id=1099 acct="backdoor" exe="/usr/sbin/useradd" hostname=web-prod-01 addr=? terminal=pts/0 res=success'"#.to_string(),
            r#"type=SYSCALL msg=audit(1797897125.701:41009): arch=c000003e syscall=59 success=yes exit=0 a0=55b2c1a0f120 a1=55b2c1a0f150 a2=55b2c1a0f190 a3=8 items=2 ppid=3810 pid=3812 auid=1000 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=14 comm="sudo" exe="/usr/bin/sudo" key="priv_esc""#.to_string(),
            r#"type=EXECVE msg=audit(1797897125.701:41009): argc=2 a0="cat" a1="/etc/shadow""#.to_string(),
            r#"type=PATH msg=audit(1797897125.701:41009): item=0 name="/etc/shadow" inode=262148 dev=fc:01 mode=0100640 ouid=0 ogid=42 rdev=00:00 nametype=NORMAL"#.to_string(),
        ];
        let mixed_profile = crate::profiler::profile_samples(&mixed_samples);
        let mixed_ir = synthesize_ir_deterministic(&mixed_profile, Some("linux_audit"), None, &[])
            .expect("synth mixed linux auditd IR");
        let mixed_vrl = compile_ir_to_vrl(&mixed_ir).expect("compile mixed linux auditd IR");
        let mixed_rep = crate::verifier::verify_parser(&mixed_profile, &mixed_ir, &mixed_vrl, &mixed_samples);
        assert!(
            mixed_rep.passed,
            "Mixed Linux auditd batch must pass all 5 Gates (errors: {:?})",
            mixed_rep.errors
        );
    }

    #[test]
    fn nan_6256_operational_gcp_and_generic_sig_score_logs_avoid_2004_and_risk_score_zero() {
        // 1) GCP Cloud Logging operational container error log with generic `sig` and `score: 0`
        let gcp_ops_samples = vec![
            r#"{"insertId":"ops-01","timestamp":"2026-12-27T18:01:00Z","severity":"ERROR","logName":"projects/prod-kestrel/logs/nano-spool","resource":{"type":"gce_instance","labels":{"instance_id":"12345","zone":"us-central1-a"}},"jsonPayload":{"message":"Phase 1e Continuous Behavior Ledger cycle failed: transient spool lock timeout","component":"nano-spool","sig":"SIGTERM","score":0,"attempt":1}}"#.to_string(),
            r#"{"insertId":"ops-02","timestamp":"2026-12-27T18:02:00Z","severity":"WARNING","logName":"projects/prod-kestrel/logs/GCEGuestAgent","resource":{"type":"gce_instance","labels":{"instance_id":"12345","zone":"us-central1-a"}},"jsonPayload":{"message":"Phase 1e Continuous Behavior Ledger cycle failed: metadata server retry","component":"GCEGuestAgent","sig":"SIGHUP","score":0,"attempt":2}}"#.to_string(),
            r#"{"insertId":"ops-03","timestamp":"2026-12-27T18:03:00Z","severity":"ERROR","logName":"projects/prod-kestrel/logs/nano-spool","resource":{"type":"gce_instance","labels":{"instance_id":"12345","zone":"us-central1-a"}},"jsonPayload":{"message":"Phase 1e Continuous Behavior Ledger cycle failed: disk flush retry","component":"nano-spool","sig":"SIGINT","score":0,"attempt":3}}"#.to_string(),
        ];
        let gcp_profile = crate::profiler::profile_samples(&gcp_ops_samples);
        let gcp_ir = synthesize_ir_deterministic(&gcp_profile, Some("gcp_logging"), None, &[])
            .expect("synth gcp_logging ops IR");
        let gcp_vrl = compile_ir_to_vrl(&gcp_ir).expect("compile gcp_logging ops IR");
        let gcp_rep =
            crate::verifier::verify_parser(&gcp_profile, &gcp_ir, &gcp_vrl, &gcp_ops_samples);
        assert!(
            gcp_rep.passed,
            "gcp_logging ops IR must pass all 5 Gates: {:?}",
            gcp_rep.errors
        );
        let gcp_prog = CompiledVrl::compile(&gcp_vrl);
        for (i, sample) in gcp_ops_samples.iter().enumerate() {
            let out = gcp_prog.run(sample);
            assert_ne!(
                out["class_uid"], 2004,
                "operational GCP container error sample {i} must NEVER be classified as 2004: {out}"
            );
            assert!(
                out.get("risk_score").is_none(),
                "operational GCP sample {i} must NOT emit risk_score=0: {out}"
            );
        }

        // 2) Generic service/runtime JSON log with bare `sig` and `score: 0` (no security finding)
        let generic_ops_samples = vec![
            r#"{"timestamp":"2026-12-27T18:10:00Z","service":"nano-spool","level":"error","sig":"SIGTERM","score":0,"message":"Phase 1e Continuous Behavior Ledger cycle failed: backoff scheduled","host":"kestrel-vm-01"}"#.to_string(),
            r#"{"timestamp":"2026-12-27T18:11:00Z","service":"nano-spool","level":"error","sig":"SIGKILL","score":0,"message":"Phase 1e Continuous Behavior Ledger cycle failed: worker restarted","host":"kestrel-vm-01"}"#.to_string(),
        ];
        let gen_profile = crate::profiler::profile_samples(&generic_ops_samples);
        let gen_ir = synthesize_ir_deterministic(&gen_profile, Some("custom_runtime"), None, &[])
            .expect("synth generic ops IR");
        let gen_vrl = compile_ir_to_vrl(&gen_ir).expect("compile generic ops IR");
        let gen_prog = CompiledVrl::compile(&gen_vrl);
        for (i, sample) in generic_ops_samples.iter().enumerate() {
            let out = gen_prog.run(sample);
            assert_ne!(
                out["class_uid"], 2004,
                "generic operational error sample {i} with bare `sig` must NOT classify as 2004: {out}"
            );
            assert!(
                out.get("risk_score").is_none(),
                "generic operational sample {i} with bare `score: 0` must NOT emit risk_score: {out}"
            );
        }
    }

    #[test]
    fn nan_6256_legitimate_2004_finding_omits_zero_risk_score_and_preserves_positive() {
        let samples = vec![
            r#"{"timestamp":"2026-12-27T19:00:00Z","alert_id":"det-001","finding_title":"Suspicious PowerShell EncodedCommand","detection_name":"PS_Encoded","severity":"high","risk_score":85,"src_ip":"198.51.100.44","hostname":"win-eng-01","username":"alice"}"#.to_string(),
            r#"{"timestamp":"2026-12-27T19:01:00Z","alert_id":"det-002","finding_title":"Informational Baseline Telemetry","detection_name":"Info_Check","severity":"low","risk_score":0,"src_ip":"198.51.100.45","hostname":"win-eng-02","username":"bob"}"#.to_string(),
            r#"{"timestamp":"2026-12-27T19:02:00Z","alert_id":"det-003","finding_title":"Malformed Negative Score Finding","detection_name":"Neg_Check","severity":"low","risk_score":-5,"src_ip":"198.51.100.46","hostname":"win-eng-03","username":"carol"}"#.to_string(),
        ];
        let profile = crate::profiler::profile_samples(&samples);
        let ir = synthesize_ir_deterministic(&profile, Some("vendor_edr"), None, &[])
            .expect("synth vendor_edr 2004 IR");
        let vrl = compile_ir_to_vrl(&ir).expect("compile vendor_edr 2004 IR");
        let rep = crate::verifier::verify_parser(&profile, &ir, &vrl, &samples);
        assert!(
            rep.passed,
            "legitimate 2004 vendor finding IR must pass all 5 Gates: {:?}",
            rep.errors
        );

        let prog = CompiledVrl::compile(&vrl);
        let out_pos = prog.run(&samples[0]);
        let out_zero = prog.run(&samples[1]);
        let out_neg = prog.run(&samples[2]);

        assert_eq!(out_pos["class_uid"], 2004, "expected 2004: {out_pos}");
        assert_eq!(out_zero["class_uid"], 2004, "expected 2004: {out_zero}");
        assert_eq!(out_neg["class_uid"], 2004, "expected 2004: {out_neg}");

        assert_eq!(
            out_pos.get("risk_score").and_then(|v| v.as_i64()),
            Some(85),
            "positive risk_score=85 must be preserved: {out_pos}"
        );
        assert!(
            out_zero.get("risk_score").is_none(),
            "raw risk_score=0 MUST be omitted in VRL output (never goose-egg 0): {out_zero}"
        );
        assert!(
            out_neg.get("risk_score").is_none(),
            "raw risk_score=-5 MUST be omitted in VRL output: {out_neg}"
        );

        // P0-1: All-zero vendor `risk_score: 0` batch must omit top-level `risk_score`,
        // preserve `unmapped.risk_score == 0`, AND pass Gate 4 (`SEM-010` must not inspect `.unmapped`).
        let all_zero_samples = vec![
            r#"{"timestamp":"2026-12-27T19:10:00Z","alert_id":"det-z1","finding_title":"Zero Score Informational 1","detection_name":"Info_1","severity":"low","risk_score":0,"src_ip":"198.51.100.51","hostname":"win-eng-11","username":"dave"}"#.to_string(),
            r#"{"timestamp":"2026-12-27T19:11:00Z","alert_id":"det-z2","finding_title":"Zero Score Informational 2","detection_name":"Info_2","severity":"low","risk_score":0,"src_ip":"198.51.100.52","hostname":"win-eng-12","username":"erin"}"#.to_string(),
        ];
        let az_profile = crate::profiler::profile_samples(&all_zero_samples);
        let az_ir = synthesize_ir_deterministic(&az_profile, Some("vendor_edr_zero"), None, &[])
            .expect("synth all-zero vendor_edr IR");
        let az_vrl = compile_ir_to_vrl(&az_ir).expect("compile all-zero vendor_edr IR");
        let az_rep =
            crate::verifier::verify_parser(&az_profile, &az_ir, &az_vrl, &all_zero_samples);
        assert!(
            az_rep.passed,
            "all-zero vendor risk_score batch must pass Gate 4 (SEM-010 must skip .unmapped): {:?}",
            az_rep.errors
        );
        let az_prog = CompiledVrl::compile(&az_vrl);
        let az_out = az_prog.run(&all_zero_samples[0]);
        assert!(
            az_out.get("risk_score").is_none(),
            "top-level risk_score must be omitted for all-zero batch: {az_out}"
        );
        assert_eq!(
            az_out["unmapped"].get("risk_score").and_then(|v| v.as_i64()),
            Some(0),
            "unmapped.risk_score=0 must be preserved for zero-data-loss: {az_out}"
        );

        // P3-10: An all-zero `risk.score: 0` candidate must fall through to a positive `threat_score: 85`.
        let fallthrough_samples = vec![
            r#"{"timestamp":"2026-12-27T19:20:00Z","alert_id":"det-ft1","finding_title":"Fallthrough Risk Score","detection_name":"FT_Rule","severity":"high","risk":{"score":0},"threat_score":85,"src_ip":"198.51.100.61","hostname":"win-eng-21","username":"frank"}"#.to_string(),
            r#"{"timestamp":"2026-12-27T19:21:00Z","alert_id":"det-ft2","finding_title":"Fallthrough Risk Score 2","detection_name":"FT_Rule","severity":"high","risk":{"score":0},"threat_score":92,"src_ip":"198.51.100.62","hostname":"win-eng-22","username":"grace"}"#.to_string(),
        ];
        let ft_profile = crate::profiler::profile_samples(&fallthrough_samples);
        let ft_ir =
            synthesize_ir_deterministic(&ft_profile, Some("vendor_edr_fallthrough"), None, &[])
                .expect("synth fallthrough IR");
        let ft_vrl = compile_ir_to_vrl(&ft_ir).expect("compile fallthrough IR");
        let ft_rep =
            crate::verifier::verify_parser(&ft_profile, &ft_ir, &ft_vrl, &fallthrough_samples);
        assert!(
            ft_rep.passed,
            "fallthrough risk_score IR must pass all 5 Gates: {:?}",
            ft_rep.errors
        );
        let ft_prog = CompiledVrl::compile(&ft_vrl);
        let ft_out = ft_prog.run(&fallthrough_samples[0]);
        assert_eq!(
            ft_out.get("risk_score").and_then(|v| v.as_i64()),
            Some(85),
            "all-zero risk.score must fall through to positive threat_score=85: {ft_out}"
        );
    }
}

// SPDX-License-Identifier: AGPL-3.0-or-later

//! Human-friendly Recipe YAML codec for [`OcsfParserIr`].
//!
//! Translates between the verbose LLM JSON-Schema AST (`OcsfParserIr`) and a concise, readable
//! YAML recipe that analysts can read, edit, and version in Easy Mode without touching raw VRL:
//!
//! ```yaml
//! parser: acme_vpn_ocsf
//! source_type: acme_vpn
//! vendor: Acme
//! product: VPN
//! ocsf_version: 1.10.0
//! framing:
//!   envelope: syslog_prefix
//!   format: key_value
//! branches:
//!   - name: auth_events
//!     class_uid: 3002
//!     activity: 1
//!     time: timestamp(ts)
//!     map:
//!       user.name: src_user
//!       src_endpoint.ip: ip(client_ip)
//!       src_endpoint.port: int(client_port)
//! ```
//!
//! Every [`TransformOp`] — including nested `object`, `object_array`, `enum_map`, `concat`, and
//! `kv_array_lookup` — round-trips losslessly (simple transforms render as compact expressions,
//! complex transforms fall back to structured YAML mappings).

use crate::contract::OcsfContract;
use crate::ir::{
    ActivityRule, BranchMatch, BranchSpec, DiscriminatorNormalize, FieldBinding, FramingSpec,
    GoldenSample, HashAlgo, HostPortPart, NamedRegexRule, OcsfParserIr, RouterSpec, StatusRule,
    TransformOp,
};
use crate::types::{DetectedFormat, EnvelopeKind};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RecipeDoc {
    parser: String,
    source_type: String,
    #[serde(default)]
    vendor: String,
    #[serde(default)]
    product: String,
    #[serde(default = "default_ocsf_version")]
    ocsf_version: String,
    #[serde(default)]
    framing: RecipeFraming,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    discriminator: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    discriminator_normalize: Option<DiscriminatorNormalize>,
    branches: Vec<RecipeBranch>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    golden_samples: Vec<GoldenSample>,
}

fn default_ocsf_version() -> String {
    "1.10.0".to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct RecipeFraming {
    #[serde(default)]
    envelope: EnvelopeKind,
    #[serde(default = "default_format_str")]
    format: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    csv_headers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    regex_templates: Vec<NamedRegexRule>,
}

fn default_format_str() -> String {
    "json".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RecipeBranch {
    name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty", rename = "match")]
    match_values: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    match_conditions: Vec<BranchMatch>,
    class_uid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    activity: Option<RecipeActivity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    time: Option<serde_yaml::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    status: Option<RecipeStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    severity: Option<serde_yaml::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    profiles: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    map: BTreeMap<String, serde_yaml::Value>,
    /// Preserves bindings where `omit_if_empty == false` without cluttering the common `map:` case.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    keep_empty: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
enum RecipeActivity {
    ConstantId(u32),
    Mapped {
        from: serde_yaml::Value,
        cases: BTreeMap<String, u32>,
        #[serde(default)]
        default: u32,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RecipeStatus {
    from: serde_yaml::Value,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    success: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    failure: Vec<String>,
    #[serde(default)]
    emit_disposition: bool,
}

/// Render an [`OcsfParserIr`] into concise, analyst-friendly Recipe YAML.
pub fn ir_to_recipe_yaml(ir: &OcsfParserIr) -> Result<String> {
    let (format_name, csv_headers) = format_to_recipe(&ir.framing.format);
    let doc = RecipeDoc {
        parser: ir.parser_name.clone(),
        source_type: ir.source_type.clone(),
        vendor: ir.vendor_name.clone(),
        product: ir.product_name.clone(),
        ocsf_version: ir.ocsf_version.clone(),
        framing: RecipeFraming {
            envelope: ir.framing.envelope,
            format: format_name,
            csv_headers,
            regex_templates: ir.framing.regex_templates.clone(),
        },
        discriminator: ir
            .router
            .discriminator_path
            .as_ref()
            .filter(|segs| !segs.is_empty())
            .map(|segs| join_path_segments(segs)),
        discriminator_normalize: ir.router.discriminator_normalize.clone(),
        branches: ir
            .router
            .branches
            .iter()
            .map(branch_to_recipe)
            .collect::<Result<Vec<_>>>()?,
        golden_samples: ir.golden_samples.clone(),
    };
    serde_yaml::to_string(&doc).context("serializing OcsfParserIr to recipe YAML")
}

/// Parse analyst-friendly Recipe YAML back into a strictly typed [`OcsfParserIr`], filling
/// OCSF class/category/activity captions automatically from `contract`.
pub fn recipe_yaml_to_ir(yaml: &str, contract: &OcsfContract) -> Result<OcsfParserIr> {
    let doc: RecipeDoc =
        serde_yaml::from_str(yaml).context("failed to parse easy-mode recipe YAML")?;
    if doc.parser.trim().is_empty() {
        bail!("recipe YAML `parser` name must not be empty");
    }
    if doc.source_type.trim().is_empty() {
        bail!("recipe YAML `source_type` must not be empty");
    }
    if doc.branches.is_empty() {
        bail!("recipe YAML must define at least one branch");
    }

    let format = recipe_to_format(&doc.framing.format, doc.framing.csv_headers)?;
    let discriminator_path = doc
        .discriminator
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(split_path_segments);

    let mut branches = Vec::with_capacity(doc.branches.len());
    for rb in doc.branches {
        branches.push(recipe_to_branch(rb, contract)?);
    }

    let mut ir = OcsfParserIr {
        parser_name: doc.parser.trim().to_string(),
        source_type: doc.source_type.trim().to_string(),
        vendor_name: doc.vendor.trim().to_string(),
        product_name: doc.product.trim().to_string(),
        ocsf_version: if doc.ocsf_version.trim().is_empty() {
            contract.version().to_string()
        } else {
            doc.ocsf_version.trim().to_string()
        },
        framing: FramingSpec {
            envelope: doc.framing.envelope,
            format,
            regex_templates: doc.framing.regex_templates,
        },
        router: RouterSpec {
            discriminator_path,
            discriminator_normalize: doc.discriminator_normalize,
            branches,
        },
        golden_samples: doc.golden_samples,
    };
    ir.normalize_weak_model_transforms();
    Ok(ir)
}

fn format_to_recipe(fmt: &DetectedFormat) -> (String, Vec<String>) {
    match fmt {
        DetectedFormat::Json => ("json".to_string(), Vec::new()),
        DetectedFormat::NativeOcsf => ("native_ocsf".to_string(), Vec::new()),
        DetectedFormat::Xml => ("xml".to_string(), Vec::new()),
        DetectedFormat::ApacheCombined => ("apache_combined".to_string(), Vec::new()),
        DetectedFormat::ApacheCommon => ("apache_common".to_string(), Vec::new()),
        DetectedFormat::ApacheError => ("apache_error".to_string(), Vec::new()),
        DetectedFormat::NginxCombined => ("nginx_combined".to_string(), Vec::new()),
        DetectedFormat::Syslog => ("syslog".to_string(), Vec::new()),
        DetectedFormat::Cef => ("cef".to_string(), Vec::new()),
        DetectedFormat::Leef => ("leef".to_string(), Vec::new()),
        DetectedFormat::KeyValue => ("key_value".to_string(), Vec::new()),
        DetectedFormat::JsonOrKv => ("json_or_kv".to_string(), Vec::new()),
        DetectedFormat::SectionKv => ("section_kv".to_string(), Vec::new()),
        DetectedFormat::Csv { headers } => ("csv".to_string(), headers.clone()),
        DetectedFormat::UnstructuredText => ("unstructured_text".to_string(), Vec::new()),
    }
}

fn recipe_to_format(name: &str, csv_headers: Vec<String>) -> Result<DetectedFormat> {
    match name.trim().to_ascii_lowercase().as_str() {
        "" | "json" => Ok(DetectedFormat::Json),
        "native_ocsf" => Ok(DetectedFormat::NativeOcsf),
        "xml" => Ok(DetectedFormat::Xml),
        "apache_combined" | "apache" => Ok(DetectedFormat::ApacheCombined),
        "apache_common" => Ok(DetectedFormat::ApacheCommon),
        "apache_error" => Ok(DetectedFormat::ApacheError),
        "nginx_combined" | "nginx" => Ok(DetectedFormat::NginxCombined),
        "syslog" => Ok(DetectedFormat::Syslog),
        "cef" => Ok(DetectedFormat::Cef),
        "leef" => Ok(DetectedFormat::Leef),
        "key_value" | "kv" => Ok(DetectedFormat::KeyValue),
        "json_or_kv" => Ok(DetectedFormat::JsonOrKv),
        "section_kv" => Ok(DetectedFormat::SectionKv),
        "csv" => Ok(DetectedFormat::Csv { headers: csv_headers }),
        "unstructured_text" | "text" | "regex" => Ok(DetectedFormat::UnstructuredText),
        other => bail!("unsupported framing format `{other}` in recipe YAML"),
    }
}

fn branch_to_recipe(b: &BranchSpec) -> Result<RecipeBranch> {
    let activity = match &b.activity {
        ActivityRule::Constant { activity_id, .. } => Some(RecipeActivity::ConstantId(*activity_id)),
        ActivityRule::Mapped {
            source,
            cases,
            default_id,
            ..
        } => Some(RecipeActivity::Mapped {
            from: transform_to_yaml(source)?,
            cases: cases.iter().map(|(k, (id, _))| (k.clone(), *id)).collect(),
            default: *default_id,
        }),
    };

    let status = match &b.status {
        Some(st) => Some(RecipeStatus {
            from: transform_to_yaml(&st.source)?,
            success: st.success_values.clone(),
            failure: st.failure_values.clone(),
            emit_disposition: st.emit_disposition,
        }),
        None => None,
    };

    let mut map = BTreeMap::new();
    let mut keep_empty = Vec::new();
    for binding in &b.bindings {
        map.insert(
            binding.target_path.clone(),
            transform_to_yaml(&binding.transform)?,
        );
        if !binding.omit_if_empty {
            keep_empty.push(binding.target_path.clone());
        }
    }

    Ok(RecipeBranch {
        name: b.name.clone(),
        match_values: b.match_values.clone(),
        match_conditions: b.match_conditions.clone(),
        class_uid: b.class_uid,
        activity,
        time: b.time.as_ref().map(transform_to_yaml).transpose()?,
        status,
        severity: b.severity_source.as_ref().map(transform_to_yaml).transpose()?,
        profiles: b.explicit_profiles.clone(),
        map,
        keep_empty,
    })
}

fn recipe_to_branch(rb: RecipeBranch, contract: &OcsfContract) -> Result<BranchSpec> {
    let (class_name, category_uid, category_name) = contract
        .class_metadata(rb.class_uid)
        .unwrap_or_else(|| ("Base Event".to_string(), 0, "Uncategorized".to_string()));

    let activity = match rb.activity {
        None => ActivityRule::Constant {
            activity_id: 99,
            activity_name: contract
                .activity_enum_name(rb.class_uid, 99)
                .unwrap_or_else(|| "Other".to_string()),
        },
        Some(RecipeActivity::ConstantId(id)) => ActivityRule::Constant {
            activity_id: id,
            activity_name: contract
                .activity_enum_name(rb.class_uid, id)
                .unwrap_or_else(|| "Other".to_string()),
        },
        Some(RecipeActivity::Mapped {
            from,
            cases,
            default,
        }) => {
            let source = yaml_to_transform(&from)
                .with_context(|| format!("parsing activity.from in branch `{}`", rb.name))?;
            let mapped_cases = cases
                .into_iter()
                .map(|(k, id)| {
                    let cap = contract
                        .activity_enum_name(rb.class_uid, id)
                        .unwrap_or_else(|| "Other".to_string());
                    (k.to_ascii_lowercase(), (id, cap))
                })
                .collect();
            let default_name = contract
                .activity_enum_name(rb.class_uid, default)
                .unwrap_or_else(|| "Other".to_string());
            ActivityRule::Mapped {
                source,
                cases: mapped_cases,
                default_id: default,
                default_name,
            }
        }
    };

    let status = match rb.status {
        Some(st) => Some(StatusRule {
            source: yaml_to_transform(&st.from)
                .with_context(|| format!("parsing status.from in branch `{}`", rb.name))?,
            success_values: st
                .success
                .into_iter()
                .map(|s| s.to_ascii_lowercase())
                .collect(),
            failure_values: st
                .failure
                .into_iter()
                .map(|s| s.to_ascii_lowercase())
                .collect(),
            emit_disposition: st.emit_disposition,
        }),
        None => None,
    };

    let keep_empty_set: std::collections::HashSet<&str> =
        rb.keep_empty.iter().map(String::as_str).collect();
    let mut bindings = Vec::with_capacity(rb.map.len());
    for (target_path, expr) in rb.map {
        let transform = yaml_to_transform(&expr).with_context(|| {
            format!(
                "parsing mapping for `{target_path}` in branch `{}`",
                rb.name
            )
        })?;
        let omit_if_empty = !keep_empty_set.contains(target_path.as_str());
        bindings.push(FieldBinding {
            target_path,
            transform,
            omit_if_empty,
        });
    }

    Ok(BranchSpec {
        name: rb.name,
        match_values: rb.match_values,
        match_conditions: rb.match_conditions,
        class_uid: rb.class_uid,
        class_name,
        category_uid,
        category_name,
        activity,
        time: rb
            .time
            .as_ref()
            .map(yaml_to_transform)
            .transpose()
            .context("parsing branch `time` transform")?,
        status,
        severity_source: rb
            .severity
            .as_ref()
            .map(yaml_to_transform)
            .transpose()
            .context("parsing branch `severity` transform")?,
        bindings,
        explicit_profiles: rb.profiles,
    })
}

fn transform_to_yaml(op: &TransformOp) -> Result<serde_yaml::Value> {
    if let Some(expr) = try_format_compact_expr(op) {
        return Ok(serde_yaml::Value::String(expr));
    }
    serde_yaml::to_value(op).context("serializing complex TransformOp to YAML")
}

fn try_format_compact_expr(op: &TransformOp) -> Option<String> {
    match op {
        TransformOp::Path { segments } => {
            if segments.is_empty()
                || segments
                    .iter()
                    .any(|s| s.is_empty() || s.contains(['.', '(', ')', ',', '"', '\'', ' ']))
            {
                return None;
            }
            Some(segments.join("."))
        }
        TransformOp::Coalesce { paths } => {
            if paths.is_empty() {
                return None;
            }
            let mut rendered = Vec::with_capacity(paths.len());
            for segs in paths {
                rendered.push(try_format_compact_expr(&TransformOp::Path {
                    segments: segs.clone(),
                })?);
            }
            Some(format!("coalesce({})", rendered.join(", ")))
        }
        TransformOp::Constant { value } => match value {
            JsonValue::String(s) => Some(format!("const({})", serde_json::to_string(s).ok()?)),
            JsonValue::Number(n) => Some(format!("const({n})")),
            JsonValue::Bool(b) => Some(format!("const({b})")),
            _ => None,
        },
        TransformOp::Lowercase { input } => Some(format!("lower({})", try_format_compact_expr(input)?)),
        TransformOp::Uppercase { input } => Some(format!("upper({})", try_format_compact_expr(input)?)),
        TransformOp::ToInt { input } => Some(format!("int({})", try_format_compact_expr(input)?)),
        TransformOp::ToFloat { input } => Some(format!("float({})", try_format_compact_expr(input)?)),
        TransformOp::ToBool { input } => Some(format!("bool({})", try_format_compact_expr(input)?)),
        TransformOp::ToString { input } => Some(format!("str({})", try_format_compact_expr(input)?)),
        TransformOp::WrapArray { input } => {
            Some(format!("wrap_array({})", try_format_compact_expr(input)?))
        }
        TransformOp::Basename { input } => {
            Some(format!("basename({})", try_format_compact_expr(input)?))
        }
        TransformOp::IpGuard { input } => Some(format!("ip({})", try_format_compact_expr(input)?)),
        TransformOp::HostnameGuard { input } => {
            Some(format!("host({})", try_format_compact_expr(input)?))
        }
        TransformOp::SplitHostPort { input, part } => {
            let fname = match part {
                HostPortPart::Host => "host_part",
                HostPortPart::Port => "port_part",
            };
            Some(format!("{fname}({})", try_format_compact_expr(input)?))
        }
        TransformOp::ParseTimestamp { input, format_hint } => {
            let inner = try_format_compact_expr(input)?;
            match format_hint {
                Some(fmt) if !fmt.is_empty() => {
                    Some(format!("timestamp({inner}, {})", serde_json::to_string(fmt).ok()?))
                }
                _ => Some(format!("timestamp({inner})")),
            }
        }
        TransformOp::SplitIndex {
            input,
            delim,
            index,
        } => {
            let inner = try_format_compact_expr(input)?;
            Some(format!(
                "split({inner}, {}, {index})",
                serde_json::to_string(delim).ok()?
            ))
        }
        TransformOp::RegexExtract {
            input,
            pattern,
            group,
        } => {
            let inner = try_format_compact_expr(input)?;
            Some(format!(
                "regex({inner}, {}, {})",
                serde_json::to_string(pattern).ok()?,
                serde_json::to_string(group).ok()?
            ))
        }
        TransformOp::KvHashExtract { input, algo } => {
            Some(format!("kv_hash({}, {})", try_format_compact_expr(input)?, algo_name(algo)))
        }
        TransformOp::HashEntryArray { input, algo } => Some(format!(
            "hash_entry({}, {})",
            try_format_compact_expr(input)?,
            algo_name(algo)
        )),
        TransformOp::EnumMap { .. }
        | TransformOp::Concat { .. }
        | TransformOp::Object { .. }
        | TransformOp::ObjectArray { .. }
        | TransformOp::KvArrayLookup { .. } => None,
    }
}

fn algo_name(a: &HashAlgo) -> &'static str {
    match a {
        HashAlgo::Md5 => "md5",
        HashAlgo::Sha1 => "sha1",
        HashAlgo::Sha256 => "sha256",
        HashAlgo::Sha512 => "sha512",
    }
}

fn parse_algo(s: &str) -> Result<HashAlgo> {
    match s.trim().trim_matches('"').to_ascii_lowercase().as_str() {
        "md5" => Ok(HashAlgo::Md5),
        "sha1" | "sha-1" => Ok(HashAlgo::Sha1),
        "sha256" | "sha-256" => Ok(HashAlgo::Sha256),
        "sha512" | "sha-512" => Ok(HashAlgo::Sha512),
        other => bail!("unknown hash algorithm `{other}`"),
    }
}

fn yaml_to_transform(val: &serde_yaml::Value) -> Result<TransformOp> {
    match val {
        serde_yaml::Value::String(s) => parse_compact_expr(s.trim()),
        serde_yaml::Value::Mapping(_) => {
            serde_yaml::from_value(val.clone()).context("deserializing structured TransformOp")
        }
        serde_yaml::Value::Number(n) => {
            let jv = serde_json::to_value(n).context("converting YAML number to JSON")?;
            Ok(TransformOp::Constant { value: jv })
        }
        serde_yaml::Value::Bool(b) => Ok(TransformOp::Constant {
            value: JsonValue::Bool(*b),
        }),
        other => bail!("unsupported transform value in recipe YAML: {other:?}"),
    }
}

/// Maximum recursive nesting depth for compact transform expressions (matches `ir::MAX_TRANSFORM_DEPTH`).
const MAX_COMPACT_EXPR_DEPTH: usize = 16;

/// Parse a compact expression string like `lower(src.user)` or `timestamp(ts, "%Y-%m-%d %H:%M:%S")`.
pub fn parse_compact_expr(expr: &str) -> Result<TransformOp> {
    parse_compact_expr_depth(expr, 0)
}

fn parse_compact_expr_depth(expr: &str, depth: usize) -> Result<TransformOp> {
    if depth > MAX_COMPACT_EXPR_DEPTH {
        bail!("transform expression exceeds maximum nesting depth of {MAX_COMPACT_EXPR_DEPTH}");
    }
    let s = expr.trim();
    if s.is_empty() {
        bail!("transform expression must not be empty");
    }

    if let Some(open) = s.find('(') {
        if !s.ends_with(')') {
            bail!("unclosed `(` in transform expression `{s}`");
        }
        let fname = s[..open].trim();
        let inner = &s[open + 1..s.len() - 1];
        let args = split_top_level_args(inner)?;
        return match fname {
            "lower" | "lowercase" => Ok(TransformOp::Lowercase {
                input: Box::new(parse_single_arg(fname, &args, depth + 1)?),
            }),
            "upper" | "uppercase" => Ok(TransformOp::Uppercase {
                input: Box::new(parse_single_arg(fname, &args, depth + 1)?),
            }),
            "int" | "to_int" => Ok(TransformOp::ToInt {
                input: Box::new(parse_single_arg(fname, &args, depth + 1)?),
            }),
            "float" | "to_float" => Ok(TransformOp::ToFloat {
                input: Box::new(parse_single_arg(fname, &args, depth + 1)?),
            }),
            "bool" | "to_bool" => Ok(TransformOp::ToBool {
                input: Box::new(parse_single_arg(fname, &args, depth + 1)?),
            }),
            "str" | "to_string" => Ok(TransformOp::ToString {
                input: Box::new(parse_single_arg(fname, &args, depth + 1)?),
            }),
            "wrap_array" => Ok(TransformOp::WrapArray {
                input: Box::new(parse_single_arg(fname, &args, depth + 1)?),
            }),
            "basename" => Ok(TransformOp::Basename {
                input: Box::new(parse_single_arg(fname, &args, depth + 1)?),
            }),
            "ip" | "ip_guard" => Ok(TransformOp::IpGuard {
                input: Box::new(parse_single_arg(fname, &args, depth + 1)?),
            }),
            "host" | "hostname_guard" => Ok(TransformOp::HostnameGuard {
                input: Box::new(parse_single_arg(fname, &args, depth + 1)?),
            }),
            "host_part" => Ok(TransformOp::SplitHostPort {
                input: Box::new(parse_single_arg(fname, &args, depth + 1)?),
                part: HostPortPart::Host,
            }),
            "port_part" => Ok(TransformOp::SplitHostPort {
                input: Box::new(parse_single_arg(fname, &args, depth + 1)?),
                part: HostPortPart::Port,
            }),
            "const" | "constant" => {
                if args.len() != 1 {
                    bail!("`const(...)` expects 1 argument");
                }
                let raw_lit = args[0].trim();
                let value: JsonValue = serde_json::from_str(raw_lit)
                    .unwrap_or_else(|_| JsonValue::String(raw_lit.to_string()));
                Ok(TransformOp::Constant { value })
            }
            "coalesce" => {
                if args.is_empty() {
                    bail!("`coalesce(...)` requires at least 1 path");
                }
                let paths = args.iter().map(|a| split_path_segments(a)).collect();
                Ok(TransformOp::Coalesce { paths })
            }
            "timestamp" | "parse_timestamp" => match args.len() {
                1 => Ok(TransformOp::ParseTimestamp {
                    input: Box::new(parse_compact_expr_depth(&args[0], depth + 1)?),
                    format_hint: None,
                }),
                2 => Ok(TransformOp::ParseTimestamp {
                    input: Box::new(parse_compact_expr_depth(&args[0], depth + 1)?),
                    format_hint: Some(parse_string_arg(&args[1])?),
                }),
                _ => bail!("`timestamp(...)` expects 1 or 2 arguments"),
            },
            "split" => {
                if args.len() != 3 {
                    bail!("`split(input, delim, index)` expects 3 arguments");
                }
                Ok(TransformOp::SplitIndex {
                    input: Box::new(parse_compact_expr_depth(&args[0], depth + 1)?),
                    delim: parse_string_arg(&args[1])?,
                    index: args[2]
                        .trim()
                        .parse::<i32>()
                        .with_context(|| format!("invalid split index `{}`", args[2]))?,
                })
            }
            "regex" => {
                if args.len() != 3 {
                    bail!("`regex(input, pattern, group)` expects 3 arguments");
                }
                Ok(TransformOp::RegexExtract {
                    input: Box::new(parse_compact_expr_depth(&args[0], depth + 1)?),
                    pattern: parse_string_arg(&args[1])?,
                    group: parse_string_arg(&args[2])?,
                })
            }
            "kv_hash" => {
                if args.len() != 2 {
                    bail!("`kv_hash(input, algo)` expects 2 arguments");
                }
                Ok(TransformOp::KvHashExtract {
                    input: Box::new(parse_compact_expr_depth(&args[0], depth + 1)?),
                    algo: parse_algo(&args[1])?,
                })
            }
            "hash_entry" => {
                if args.len() != 2 {
                    bail!("`hash_entry(input, algo)` expects 2 arguments");
                }
                Ok(TransformOp::HashEntryArray {
                    input: Box::new(parse_compact_expr_depth(&args[0], depth + 1)?),
                    algo: parse_algo(&args[1])?,
                })
            }
            other => bail!("unknown recipe transform function `{other}`"),
        };
    }

    Ok(TransformOp::Path {
        segments: split_path_segments(s),
    })
}

fn parse_single_arg(fname: &str, args: &[String], depth: usize) -> Result<TransformOp> {
    if args.len() != 1 {
        bail!("`{fname}(...)` expects exactly 1 argument, got {}", args.len());
    }
    parse_compact_expr_depth(&args[0], depth)
}

fn parse_string_arg(raw: &str) -> Result<String> {
    let t = raw.trim();
    if t.starts_with('"') && t.ends_with('"') {
        serde_json::from_str(t).map_err(|e| anyhow!("invalid quoted string `{t}`: {e}"))
    } else if t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2 {
        Ok(t[1..t.len() - 1].to_string())
    } else {
        Ok(t.to_string())
    }
}

fn split_top_level_args(s: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0usize;
    let mut in_quote: Option<char> = None;
    let mut escaped = false;

    for ch in s.chars() {
        if let Some(q) = in_quote {
            cur.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' && q == '"' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                in_quote = Some(ch);
                cur.push(ch);
            }
            '(' => {
                depth += 1;
                cur.push(ch);
            }
            ')' => {
                depth = depth.checked_sub(1).ok_or_else(|| anyhow!("unexpected `)`"))?;
                cur.push(ch);
            }
            ',' if depth == 0 => {
                out.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    if in_quote.is_some() || depth != 0 {
        bail!("unterminated quote or parenthesis in `{s}`");
    }
    if !cur.trim().is_empty() || !out.is_empty() {
        out.push(cur.trim().to_string());
    }
    Ok(out)
}

fn join_path_segments(segs: &[String]) -> String {
    segs.join(".")
}

fn split_path_segments(s: &str) -> Vec<String> {
    s.trim()
        .split('.')
        .map(str::trim)
        .filter(|seg| !seg.is_empty())
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recipe_yaml_roundtrips_cleanly() {
        let contract = OcsfContract::v1_10_0();
        let recipe = r#"
parser: acme_vpn_ocsf
source_type: acme_vpn
vendor: Acme
product: VPN
ocsf_version: "1.10.0"
framing:
  envelope: none
  format: json
branches:
  - name: auth
    class_uid: 3002
    activity:
      from: action
      cases:
        login: 1
        logout: 2
      default: 99
    status:
      from: result
      success: [ok]
      failure: [deny]
      emit_disposition: true
    time: timestamp(ts)
    map:
      user.name: lower(username)
      src_endpoint.ip: ip(client_ip)
      src_endpoint.port: int(client_port)
      device.hostname: coalesce(host, device_name)
"#;
        let ir = recipe_yaml_to_ir(recipe, contract).expect("recipe parses to IR");
        assert_eq!(ir.parser_name, "acme_vpn_ocsf");
        assert_eq!(ir.router.branches.len(), 1);
        assert_eq!(ir.router.branches[0].class_name, "Authentication");
        assert_eq!(ir.router.branches[0].category_uid, 3);
        assert_eq!(ir.router.branches[0].bindings.len(), 4);

        let rendered = ir_to_recipe_yaml(&ir).expect("IR renders back to recipe YAML");
        let ir2 = recipe_yaml_to_ir(&rendered, contract).expect("rendered recipe parses back");
        assert_eq!(ir, ir2);
    }

    #[test]
    fn complex_transform_roundtrips_via_structured_yaml() {
        let contract = OcsfContract::v1_10_0();
        let mut tbl = BTreeMap::new();
        tbl.insert("tcp".to_string(), JsonValue::from(6));
        let ir = OcsfParserIr {
            parser_name: "fw_ocsf".to_string(),
            source_type: "fw".to_string(),
            vendor_name: "Acme".to_string(),
            product_name: "FW".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::SyslogPrefix,
                format: DetectedFormat::KeyValue,
                regex_templates: vec![],
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "net".to_string(),
                    match_values: vec![],
                    match_conditions: vec![],
                    class_uid: 4001,
                    class_name: "Network Activity".to_string(),
                    category_uid: 4,
                    category_name: "Network Activity".to_string(),
                    activity: ActivityRule::Constant {
                        activity_id: 1,
                        activity_name: "Open".to_string(),
                    },
                    time: None,
                    status: None,
                    severity_source: None,
                    bindings: vec![FieldBinding {
                        target_path: "connection_info.protocol_num".to_string(),
                        transform: TransformOp::EnumMap {
                            input: Box::new(TransformOp::Path {
                                segments: vec!["proto".to_string()],
                            }),
                            table: tbl,
                            default: JsonValue::from(0),
                        },
                        omit_if_empty: true,
                    }],
                    explicit_profiles: vec![],
                }],
            },
            golden_samples: vec![],
        };

        let yaml = ir_to_recipe_yaml(&ir).unwrap();
        let back = recipe_yaml_to_ir(&yaml, contract).unwrap();
        assert_eq!(ir, back);
    }

    #[test]
    fn rejects_excessively_nested_compact_expr() {
        let mut expr = "x".to_string();
        for _ in 0..24 {
            expr = format!("lower({expr})");
        }
        let err = parse_compact_expr(&expr).expect_err("deeply nested expr must fail");
        assert!(err.to_string().contains("maximum nesting depth"));
    }
}

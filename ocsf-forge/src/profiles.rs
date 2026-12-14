// SPDX-License-Identifier: AGPL-3.0-or-later

//! Hot-reloadable dynamic Forge Profiles (`NAN-6107`).
//!
//! Allows Nano deployments to pick up new vendor log framing rules, OCSF 1.10.0
//! class-scoring hints, and declarative field-mapping bindings remotely (from a
//! GitHub repository like `https://github.com/nano-rs/forge-profiles`, a signed
//! `app.nano.rs` JSON/YAML bundle, or a local air-gapped drop-in directory)
//! without upgrading the SIEM binary.
//!
//! Strictly declarative: profiles contain NO executable VRL, all regexes are
//! compiled with a strict ReDoS size cap (`256 KiB`), and every synthesized
//! parser still runs through all 5 OCSF 1.10.0 verification gates.

use crate::ir::{FieldBinding, HashAlgo, HostPortPart, TransformOp};
use crate::types::FieldShapeProfile;
use anyhow::{anyhow, bail, Context, Result};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonValue};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};
use xxhash_rust::xxh3::xxh3_64;

/// Maximum byte size of a single YAML profile document.
pub const MAX_PROFILE_BYTES: usize = 64 * 1024;
/// Maximum number of active profiles held in a registry.
pub const MAX_PROFILES_TOTAL: usize = 256;
/// Compiled regex size cap (prevents ReDoS / memory blowups from remote profiles).
pub const REGEX_SIZE_LIMIT: usize = 256 * 1024;
/// Environment variable pointing to an optional drop-in / cached profiles directory.
pub const ENV_FORGE_PROFILES_DIR: &str = "NANO_FORGE_PROFILES_DIR";
/// Default upstream GitHub repository for community / first-party forge profiles.
pub const DEFAULT_FORGE_PROFILES_URL: &str = "https://github.com/nano-rs/forge-profiles";

const BUILTIN_PROFILES: &[(&str, &str)] = &[
    (
        "av_edr_syslog_kv.yaml",
        include_str!("../profiles/av_edr_syslog_kv.yaml"),
    ),
    (
        "custom_vpn_json.yaml",
        include_str!("../profiles/custom_vpn_json.yaml"),
    ),
];

/// Provenance of a loaded profile (precedence: `LocalFile > RemoteSync > Builtin`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForgeProfileSource {
    Builtin = 0,
    RemoteSync = 1,
    LocalFile = 2,
}

/// Declarative transform applied to a matched leaf field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ForgeBindingTransform {
    #[default]
    Identity,
    ToString,
    ToInt,
    Lowercase,
    Uppercase,
    IpGuard,
    HostnameGuard,
    Basename,
    WrapArray,
    ParseTimestamp,
    HashSha256,
    HashMd5,
    SplitHostPortIp,
    SplitHostPortPort,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ForgeProfileMatch {
    #[serde(default)]
    pub any_regex: Vec<String>,
    #[serde(default)]
    pub any_leaves: Vec<String>,
    #[serde(default = "default_min_sample_ratio")]
    pub min_sample_ratio: f64,
}

fn default_min_sample_ratio() -> f64 {
    0.4
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ForgeProfileFraming {
    #[serde(default)]
    pub strip_prefixes: Vec<String>,
    #[serde(default)]
    pub kv_pipe_separator: bool,
    #[serde(default)]
    pub escape_windows_backslashes: bool,
    #[serde(default)]
    pub extract_regex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForgeProfileBinding {
    pub target: String,
    pub leaves: Vec<String>,
    #[serde(default)]
    pub transform: ForgeBindingTransform,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForgeProfileOcsf {
    pub class_uid: u32,
    #[serde(default = "default_score_boost")]
    pub score_boost: f64,
    #[serde(default)]
    pub bindings: Vec<ForgeProfileBinding>,
}

fn default_score_boost() -> f64 {
    16.0
}

/// One declarative YAML profile specification (`schema_version: 1`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForgeProfileSpec {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub id: String,
    pub display_name: String,
    #[serde(default)]
    pub vendor: Option<String>,
    #[serde(default)]
    pub product: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(rename = "match", default)]
    pub match_rule: ForgeProfileMatch,
    #[serde(default)]
    pub framing: ForgeProfileFraming,
    pub ocsf: ForgeProfileOcsf,
}

fn default_schema_version() -> u32 {
    1
}

/// Multi-profile bundle format used by `app.nano.rs` or HTTP mirrors.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForgeProfileBundle {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub revision: Option<String>,
    pub profiles: Vec<ForgeProfileSpec>,
}

/// Public summary metadata exposed by `GET /api/parsers/forge/profiles`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForgeProfileSummary {
    pub id: String,
    pub display_name: String,
    pub vendor: Option<String>,
    pub product: Option<String>,
    pub description: Option<String>,
    pub class_uid: u32,
    pub bindings_count: usize,
    pub has_extract_regex: bool,
    pub source: ForgeProfileSource,
    pub digest: String,
}

/// Snapshot of the currently active registry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForgeProfilesSnapshot {
    pub revision: String,
    pub loaded_at_ms: i64,
    pub total: usize,
    pub source_url: Option<String>,
    pub profiles: Vec<ForgeProfileSummary>,
}

/// A validated, regex-compiled forge profile ready for zero-allocation matching.
#[derive(Debug)]
pub struct CompiledForgeProfile {
    pub spec: ForgeProfileSpec,
    pub source: ForgeProfileSource,
    pub digest: String,
    pub match_regexes: Vec<Regex>,
    pub strip_prefix_regexes: Vec<Regex>,
    pub extract_regex: Option<Regex>,
    pub lower_leaves: HashSet<String>,
}

fn compile_safe_regex(pattern: &str) -> Result<Regex> {
    RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|e| anyhow!("invalid or oversized regex `{pattern}`: {e}"))
}

pub fn validate_profile_id(id: &str) -> Result<()> {
    if id.len() < 2 || id.len() > 64 {
        bail!("profile id `{id}` must be 2..=64 characters");
    }
    let bytes = id.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        bail!("profile id `{id}` must start with a lowercase letter or digit");
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
    {
        bail!("profile id `{id}` may contain only [a-z0-9_-]");
    }
    Ok(())
}

fn validate_ocsf_target_path(target: &str) -> Result<()> {
    if target.is_empty() || target.len() > 128 {
        bail!("binding target `{target}` must be 1..=128 characters");
    }
    if target.starts_with('.') || target.ends_with('.') || target.contains("..") {
        bail!("binding target `{target}` has invalid dot placement");
    }
    if !target
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.')
    {
        bail!("binding target `{target}` may contain only [a-z0-9_.]");
    }
    Ok(())
}

/// Validate and compile a [`ForgeProfileSpec`].
pub fn compile_profile(
    mut spec: ForgeProfileSpec,
    source: ForgeProfileSource,
) -> Result<CompiledForgeProfile> {
    if spec.schema_version != 1 {
        bail!(
            "unsupported forge profile schema_version {} (expected 1)",
            spec.schema_version
        );
    }
    validate_profile_id(&spec.id)?;
    if spec.display_name.trim().is_empty() {
        bail!("profile `{}` display_name cannot be empty", spec.id);
    }
    if spec.ocsf.class_uid == 0 {
        bail!("profile `{}` ocsf.class_uid must be non-zero", spec.id);
    }
    spec.ocsf.score_boost = spec.ocsf.score_boost.clamp(0.0, 40.0);
    spec.match_rule.min_sample_ratio = spec.match_rule.min_sample_ratio.clamp(0.1, 1.0);

    if spec.match_rule.any_regex.is_empty()
        && spec.match_rule.any_leaves.is_empty()
        && spec.framing.extract_regex.is_none()
    {
        bail!(
            "profile `{}` must specify at least one match regex, match leaf, or extract_regex",
            spec.id
        );
    }

    let mut match_regexes = Vec::with_capacity(spec.match_rule.any_regex.len());
    for pat in &spec.match_rule.any_regex {
        match_regexes.push(compile_safe_regex(pat)?);
    }

    let mut strip_prefix_regexes = Vec::with_capacity(spec.framing.strip_prefixes.len());
    for pat in &spec.framing.strip_prefixes {
        strip_prefix_regexes.push(compile_safe_regex(pat)?);
    }

    let extract_regex = match spec.framing.extract_regex.as_deref() {
        Some(pat) if !pat.trim().is_empty() => {
            let re = compile_safe_regex(pat)?;
            let named_count = re.capture_names().flatten().count();
            if named_count < 2 {
                bail!(
                    "profile `{}` extract_regex must declare at least 2 named capture groups (?P<name>...)",
                    spec.id
                );
            }
            Some(re)
        }
        _ => None,
    };

    for binding in &spec.ocsf.bindings {
        validate_ocsf_target_path(&binding.target)?;
        if binding.leaves.is_empty() {
            bail!(
                "profile `{}` binding `{}` must list at least one source leaf",
                spec.id,
                binding.target
            );
        }
    }

    let lower_leaves: HashSet<String> = spec
        .match_rule
        .any_leaves
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    let canonical = serde_json::to_vec(&spec).unwrap_or_default();
    let digest = format!("{:016x}", xxh3_64(&canonical));

    Ok(CompiledForgeProfile {
        spec,
        source,
        digest,
        match_regexes,
        strip_prefix_regexes,
        extract_regex,
        lower_leaves,
    })
}

/// Parse a YAML document into one [`ForgeProfileSpec`].
pub fn parse_profile_yaml(raw: &str) -> Result<ForgeProfileSpec> {
    if raw.len() > MAX_PROFILE_BYTES {
        bail!(
            "profile YAML exceeds maximum allowed size ({} > {} bytes)",
            raw.len(),
            MAX_PROFILE_BYTES
        );
    }
    serde_yaml::from_str(raw).context("failed to parse forge profile YAML")
}

/// Parse either a JSON/YAML [`ForgeProfileBundle`] or a single [`ForgeProfileSpec`].
pub fn parse_profiles_bundle_or_single(raw: &str) -> Result<Vec<ForgeProfileSpec>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('{') {
        if let Ok(bundle) = serde_json::from_str::<ForgeProfileBundle>(trimmed) {
            return Ok(bundle.profiles);
        }
        if let Ok(single) = serde_json::from_str::<ForgeProfileSpec>(trimmed) {
            return Ok(vec![single]);
        }
    }
    if let Ok(bundle) = serde_yaml::from_str::<ForgeProfileBundle>(trimmed) {
        return Ok(bundle.profiles);
    }
    let single = parse_profile_yaml(trimmed)?;
    Ok(vec![single])
}

/// Immutable snapshot of all active dynamic Forge Profiles.
#[derive(Debug)]
pub struct ForgeProfileRegistry {
    profiles: Vec<Arc<CompiledForgeProfile>>,
    revision: String,
    loaded_at_ms: i64,
    source_url: Option<String>,
}

impl ForgeProfileRegistry {
    /// Build a registry from built-in profiles, optional remote synced profiles, and optional
    /// local directory drop-ins. Precedence on duplicate `id`: `LocalFile > RemoteSync > Builtin`.
    pub fn build(
        dir: Option<&Path>,
        remote_specs: Vec<ForgeProfileSpec>,
        source_url: Option<String>,
    ) -> Result<Self> {
        let mut by_id: BTreeMap<String, CompiledForgeProfile> = BTreeMap::new();

        // 1. Built-in baseline profiles
        for (filename, raw) in BUILTIN_PROFILES {
            let spec = parse_profile_yaml(raw)
                .with_context(|| format!("invalid built-in profile `{filename}`"))?;
            let compiled = compile_profile(spec, ForgeProfileSource::Builtin)?;
            by_id.insert(compiled.spec.id.clone(), compiled);
        }

        // 2. Cached remote profiles from `<dir>/remote/*.{yaml,yml,json}` if no fresh remote list passed
        if remote_specs.is_empty() {
            if let Some(base_dir) = dir {
                let remote_dir = base_dir.join("remote");
                for spec in load_specs_from_dir(&remote_dir) {
                    if let Ok(compiled) = compile_profile(spec, ForgeProfileSource::RemoteSync) {
                        by_id.insert(compiled.spec.id.clone(), compiled);
                    }
                }
            }
        } else {
            for spec in remote_specs {
                let compiled = compile_profile(spec, ForgeProfileSource::RemoteSync)?;
                by_id.insert(compiled.spec.id.clone(), compiled);
            }
        }

        // 3. Local drop-in profiles from `<dir>/*.{yaml,yml}` (highest precedence)
        if let Some(base_dir) = dir {
            for spec in load_specs_from_dir(base_dir) {
                match compile_profile(spec, ForgeProfileSource::LocalFile) {
                    Ok(compiled) => {
                        by_id.insert(compiled.spec.id.clone(), compiled);
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "skipping invalid local forge profile");
                    }
                }
            }
        }

        if by_id.len() > MAX_PROFILES_TOTAL {
            bail!(
                "loaded forge profiles ({}) exceed maximum ({})",
                by_id.len(),
                MAX_PROFILES_TOTAL
            );
        }

        let mut profiles: Vec<Arc<CompiledForgeProfile>> =
            by_id.into_values().map(Arc::new).collect();
        // Deterministic ordering: highest provenance first, then id ascending.
        profiles.sort_by(|a, b| {
            b.source
                .cmp(&a.source)
                .then_with(|| a.spec.id.cmp(&b.spec.id))
        });

        let mut rev_input = String::new();
        for p in &profiles {
            rev_input.push_str(&p.spec.id);
            rev_input.push(':');
            rev_input.push_str(&p.digest);
            rev_input.push(';');
        }
        let revision = format!("fp-{:016x}", xxh3_64(rev_input.as_bytes()));
        let loaded_at_ms = chrono::Utc::now().timestamp_millis();

        Ok(Self {
            profiles,
            revision,
            loaded_at_ms,
            source_url,
        })
    }

    pub fn revision(&self) -> &str {
        &self.revision
    }

    pub fn total(&self) -> usize {
        self.profiles.len()
    }

    pub fn snapshot(&self) -> ForgeProfilesSnapshot {
        ForgeProfilesSnapshot {
            revision: self.revision.clone(),
            loaded_at_ms: self.loaded_at_ms,
            total: self.profiles.len(),
            source_url: self.source_url.clone(),
            profiles: self
                .profiles
                .iter()
                .map(|p| ForgeProfileSummary {
                    id: p.spec.id.clone(),
                    display_name: p.spec.display_name.clone(),
                    vendor: p.spec.vendor.clone(),
                    product: p.spec.product.clone(),
                    description: p.spec.description.clone(),
                    class_uid: p.spec.ocsf.class_uid,
                    bindings_count: p.spec.ocsf.bindings.len(),
                    has_extract_regex: p.extract_regex.is_some(),
                    source: p.source,
                    digest: p.digest.clone(),
                })
                .collect(),
        }
    }

    /// Try every active profile's `strip_prefixes` regex against `line`; returns the stripped tail
    /// if a prefix matches at offset 0 and leaves a KV-bearing tail.
    pub fn apply_strip_prefixes(&self, line: &str) -> Option<String> {
        let trimmed = line.trim();
        for p in &self.profiles {
            for re in &p.strip_prefix_regexes {
                if let Some(m) = re.find(trimmed) {
                    if m.start() == 0 && m.end() > 0 && m.end() < trimmed.len() {
                        let tail = trimmed[m.end()..].trim_start();
                        if tail.contains('=') {
                            return Some(tail.to_string());
                        }
                    }
                }
            }
        }
        None
    }

    /// Try dynamic profiles that declare `framing.extract_regex` against unstructured raw lines.
    /// Returns the best-matching profile plus extracted JSON objects & matching line indices.
    pub fn extract_with_regex_profile(
        &self,
        samples: &[String],
    ) -> Option<(Arc<CompiledForgeProfile>, Vec<JsonMap<String, JsonValue>>, Vec<usize>)> {
        let non_empty: Vec<(usize, &str)> = samples
            .iter()
            .enumerate()
            .filter_map(|(i, s)| {
                let t = s.trim();
                (!t.is_empty()).then_some((i, t))
            })
            .collect();
        if non_empty.is_empty() {
            return None;
        }

        for p in &self.profiles {
            let Some(re) = p.extract_regex.as_ref() else {
                continue;
            };
            let cap_names: Vec<&str> = re.capture_names().flatten().collect();
            let mut objs = Vec::new();
            let mut idxs = Vec::new();
            for &(idx, line) in &non_empty {
                if let Some(caps) = re.captures(line) {
                    let mut map = JsonMap::new();
                    for &name in &cap_names {
                        if let Some(m) = caps.name(name) {
                            let val = m.as_str().trim();
                            if !val.is_empty() {
                                map.insert(name.to_string(), JsonValue::String(val.to_string()));
                            }
                        }
                    }
                    if map.len() >= 2 {
                        objs.push(map);
                        idxs.push(idx);
                    }
                }
            }
            let ratio = objs.len() as f64 / non_empty.len() as f64;
            if ratio >= p.spec.match_rule.min_sample_ratio && !objs.is_empty() {
                return Some((Arc::clone(p), objs, idxs));
            }
        }
        None
    }

    /// Match the strongest dynamic profile against a profiled cluster's fields and samples.
    pub fn match_cluster(
        &self,
        fields: &BTreeMap<String, FieldShapeProfile>,
        raw_samples: &[String],
    ) -> Option<Arc<CompiledForgeProfile>> {
        let non_empty: Vec<&str> = raw_samples
            .iter()
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();

        let cluster_leaves: HashSet<String> = fields
            .values()
            .map(|f| f.leaf_name.to_ascii_lowercase())
            .collect();

        let mut best: Option<(f64, Arc<CompiledForgeProfile>)> = None;

        for p in &self.profiles {
            let mut score = 0.0f64;

            // 1. Leaf overlap match
            if !p.lower_leaves.is_empty() {
                let leaf_hits = p
                    .lower_leaves
                    .iter()
                    .filter(|l| cluster_leaves.contains(*l))
                    .count();
                if leaf_hits >= 2 {
                    score += (leaf_hits as f64) * 3.0;
                }
            }

            // 2. Regex match against samples
            if !p.match_regexes.is_empty() && !non_empty.is_empty() {
                let matched_lines = non_empty
                    .iter()
                    .filter(|line| p.match_regexes.iter().any(|re| re.is_match(line)))
                    .count();
                let ratio = matched_lines as f64 / non_empty.len() as f64;
                if ratio >= p.spec.match_rule.min_sample_ratio {
                    score += 8.0 * ratio;
                }
            }

            // 3. Extract-regex match
            if let Some(re) = p.extract_regex.as_ref() {
                if !non_empty.is_empty() {
                    let matched_lines = non_empty.iter().filter(|line| re.is_match(line)).count();
                    let ratio = matched_lines as f64 / non_empty.len() as f64;
                    if ratio >= p.spec.match_rule.min_sample_ratio {
                        score += 12.0 * ratio;
                    }
                }
            }

            if score >= 6.0 {
                // Provenance preference tie-break
                let weighted = score + (p.source as u8 as f64) * 0.25;
                if best.as_ref().is_none_or(|(b, _)| weighted > *b) {
                    best = Some((weighted, Arc::clone(p)));
                }
            }
        }

        best.map(|(_, p)| p)
    }

    /// Convert a matched profile's declarative bindings into [`FieldBinding`] entries for any
    /// OCSF target paths not already present in `existing_targets`.
    pub fn build_ir_bindings(
        profile: &CompiledForgeProfile,
        fields: &BTreeMap<String, FieldShapeProfile>,
        existing_targets: &HashSet<String>,
    ) -> Vec<FieldBinding> {
        let mut out = Vec::new();
        let mut bound_targets = existing_targets.clone();

        for b in &profile.spec.ocsf.bindings {
            if bound_targets.contains(&b.target) {
                continue;
            }
            let mut matched_paths: Vec<Vec<String>> = Vec::new();
            for leaf in &b.leaves {
                let leaf_lc = leaf.trim().to_ascii_lowercase();
                for f in fields.values() {
                    if !f.is_array
                        && f.non_empty_count > 0
                        && f.leaf_name.eq_ignore_ascii_case(&leaf_lc)
                        && !matched_paths.contains(&f.path_segments)
                    {
                        matched_paths.push(f.path_segments.clone());
                    }
                }
            }
            if matched_paths.is_empty() {
                continue;
            }
            let base_op = if matched_paths.len() == 1 {
                TransformOp::Path {
                    segments: matched_paths.remove(0),
                }
            } else {
                TransformOp::Coalesce {
                    paths: matched_paths,
                }
            };
            let op = match b.transform {
                ForgeBindingTransform::Identity => base_op,
                ForgeBindingTransform::ToString => TransformOp::ToString {
                    input: Box::new(base_op),
                },
                ForgeBindingTransform::ToInt => TransformOp::ToInt {
                    input: Box::new(base_op),
                },
                ForgeBindingTransform::Lowercase => TransformOp::Lowercase {
                    input: Box::new(base_op),
                },
                ForgeBindingTransform::Uppercase => TransformOp::Uppercase {
                    input: Box::new(base_op),
                },
                ForgeBindingTransform::IpGuard => TransformOp::IpGuard {
                    input: Box::new(base_op),
                },
                ForgeBindingTransform::HostnameGuard => TransformOp::HostnameGuard {
                    input: Box::new(base_op),
                },
                ForgeBindingTransform::Basename => TransformOp::Basename {
                    input: Box::new(base_op),
                },
                ForgeBindingTransform::WrapArray => TransformOp::WrapArray {
                    input: Box::new(base_op),
                },
                ForgeBindingTransform::ParseTimestamp => TransformOp::ParseTimestamp {
                    input: Box::new(base_op),
                    format_hint: None,
                },
                ForgeBindingTransform::HashSha256 => TransformOp::HashEntryArray {
                    input: Box::new(base_op),
                    algo: HashAlgo::Sha256,
                },
                ForgeBindingTransform::HashMd5 => TransformOp::HashEntryArray {
                    input: Box::new(base_op),
                    algo: HashAlgo::Md5,
                },
                ForgeBindingTransform::SplitHostPortIp => TransformOp::IpGuard {
                    input: Box::new(TransformOp::SplitHostPort {
                        input: Box::new(base_op),
                        part: HostPortPart::Host,
                    }),
                },
                ForgeBindingTransform::SplitHostPortPort => TransformOp::SplitHostPort {
                    input: Box::new(base_op),
                    part: HostPortPart::Port,
                },
            };
            bound_targets.insert(b.target.clone());
            out.push(FieldBinding {
                target_path: b.target.clone(),
                transform: op,
                omit_if_empty: true,
            });
        }
        out
    }
}

fn load_specs_from_dir(dir: &Path) -> Vec<ForgeProfileSpec> {
    let mut specs = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return specs;
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && matches!(
                    p.extension().and_then(|e| e.to_str()).map(|s| s.to_ascii_lowercase()).as_deref(),
                    Some("yaml" | "yml" | "json")
                )
        })
        .collect();
    files.sort();
    for path in files.into_iter().take(MAX_PROFILES_TOTAL) {
        let Ok(meta) = std::fs::metadata(&path) else {
            continue;
        };
        if meta.len() as usize > MAX_PROFILE_BYTES * 8 {
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(&path) else {
            continue;
        };
        match parse_profiles_bundle_or_single(&raw) {
            Ok(parsed) => specs.extend(parsed),
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "ignoring invalid forge profile file");
            }
        }
    }
    specs
}

/// Atomically persist remote-synced profiles into `<dir>/remote/bundle.json` so they survive restarts.
pub fn persist_remote_profiles_atomic(
    dir: &Path,
    profiles: &[ForgeProfileSpec],
    revision: &str,
) -> Result<PathBuf> {
    let remote_dir = dir.join("remote");
    std::fs::create_dir_all(&remote_dir)
        .with_context(|| format!("failed to create {}", remote_dir.display()))?;
    let bundle = ForgeProfileBundle {
        schema_version: 1,
        revision: Some(revision.to_string()),
        profiles: profiles.to_vec(),
    };
    let bytes = serde_json::to_vec_pretty(&bundle)?;
    let target = remote_dir.join("bundle.json");
    let tmp = remote_dir.join(format!(".bundle.json.tmp.{}", uuid::Uuid::now_v7()));
    std::fs::write(&tmp, &bytes)?;
    std::fs::rename(&tmp, &target)?;
    Ok(target)
}

static GLOBAL_PROFILES: OnceLock<RwLock<Arc<ForgeProfileRegistry>>> = OnceLock::new();

fn global_lock() -> &'static RwLock<Arc<ForgeProfileRegistry>> {
    GLOBAL_PROFILES.get_or_init(|| {
        let dir = std::env::var(ENV_FORGE_PROFILES_DIR)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let reg = ForgeProfileRegistry::build(dir.as_deref(), Vec::new(), None)
            .unwrap_or_else(|e| {
                tracing::error!(error = %e, "falling back to empty ForgeProfileRegistry");
                ForgeProfileRegistry {
                    profiles: Vec::new(),
                    revision: "fp-empty".to_string(),
                    loaded_at_ms: 0,
                    source_url: None,
                }
            });
        RwLock::new(Arc::new(reg))
    })
}

/// Read the active global [`ForgeProfileRegistry`] snapshot.
pub fn global_profile_registry() -> Arc<ForgeProfileRegistry> {
    match global_lock().read() {
        Ok(guard) => Arc::clone(&guard),
        Err(poisoned) => Arc::clone(&poisoned.into_inner()),
    }
}

/// Atomically hot-reload the global [`ForgeProfileRegistry`] from an optional local directory
/// and optional remote-synced profile specs.
pub fn reload_global_profiles(
    dir: Option<&Path>,
    remote_specs: Vec<ForgeProfileSpec>,
    source_url: Option<String>,
) -> Result<ForgeProfilesSnapshot> {
    let next = Arc::new(ForgeProfileRegistry::build(dir, remote_specs, source_url)?);
    let snap = next.snapshot();
    match global_lock().write() {
        Ok(mut guard) => *guard = next,
        Err(poisoned) => *poisoned.into_inner() = next,
    }
    Ok(snap)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_profiles_load_and_validate_cleanly() {
        let reg = ForgeProfileRegistry::build(None, Vec::new(), None).expect("build builtins");
        assert!(reg.total() >= 2);
        let snap = reg.snapshot();
        assert!(snap.profiles.iter().any(|p| p.id == "av_edr_syslog_kv"));
        assert!(snap.profiles.iter().any(|p| p.id == "custom_vpn_gateway_session"));
    }

    #[test]
    fn rejects_invalid_ids_and_unsafe_targets() {
        let bad_yaml = r#"
schema_version: 1
id: "../escape"
display_name: "Bad"
match:
  any_leaves: ["foo"]
ocsf:
  class_uid: 4001
  bindings: []
"#;
        let spec = parse_profile_yaml(bad_yaml).expect("yaml parses");
        assert!(compile_profile(spec, ForgeProfileSource::RemoteSync).is_err());

        let bad_target = r#"
schema_version: 1
id: "valid_id"
display_name: "Bad Target"
match:
  any_leaves: ["foo"]
ocsf:
  class_uid: 4001
  bindings:
    - target: "src_endpoint..ip"
      leaves: ["foo"]
"#;
        let spec2 = parse_profile_yaml(bad_target).expect("yaml parses");
        assert!(compile_profile(spec2, ForgeProfileSource::RemoteSync).is_err());
    }

    #[test]
    fn hot_reload_drop_in_extract_regex_profile_parses_custom_proprietary_format_without_code_change() {
        let dir = tempfile::tempdir().expect("tempdir");
        let custom_yaml = r#"
schema_version: 1
id: acme_zap_99
display_name: "Acme ZAP-99 Proprietary Firewall"
vendor: "Acme Corp"
product: "ZAP-99"
match:
  any_regex:
    - '^ZAP99\|'
  min_sample_ratio: 0.5
framing:
  extract_regex: '^ZAP99\|(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)\|(?P<verdict>[A-Z]+)\|(?P<src_ip>[0-9.]+):(?P<src_port>\d+)->(?P<dst_ip>[0-9.]+):(?P<dst_port>\d+)\|(?P<proto>[A-Z]+)\|(?P<usr>\S+)$'
ocsf:
  class_uid: 4001
  score_boost: 20.0
  bindings:
    - target: "src_endpoint.ip"
      leaves: ["src_ip"]
      transform: "ip_guard"
    - target: "src_endpoint.port"
      leaves: ["src_port"]
      transform: "to_int"
    - target: "dst_endpoint.ip"
      leaves: ["dst_ip"]
      transform: "ip_guard"
    - target: "dst_endpoint.port"
      leaves: ["dst_port"]
      transform: "to_int"
    - target: "connection_info.protocol_name"
      leaves: ["proto"]
      transform: "lowercase"
    - target: "actor.user.name"
      leaves: ["usr"]
"#;
        std::fs::write(dir.path().join("acme_zap_99.yaml"), custom_yaml).expect("write yaml");

        let reg = ForgeProfileRegistry::build(Some(dir.path()), Vec::new(), None)
            .expect("build with drop-in");
        let samples = vec![
            "ZAP99|2026-11-28T16:00:00Z|ALLOW|10.1.2.3:54321->198.51.100.9:443|TCP|alice".to_string(),
            "ZAP99|2026-11-28T16:00:01Z|DENY|10.1.2.4:54322->198.51.100.9:443|TCP|bob".to_string(),
        ];
        let (matched, objs, idxs) = reg
            .extract_with_regex_profile(&samples)
            .expect("extract_regex matched");
        assert_eq!(matched.spec.id, "acme_zap_99");
        assert_eq!(matched.source, ForgeProfileSource::LocalFile);
        assert_eq!(objs.len(), 2);
        assert_eq!(idxs, vec![0, 1]);
        assert_eq!(objs[0]["src_ip"], "10.1.2.3");
        assert_eq!(objs[1]["usr"], "bob");

        // Test persistence roundtrip for app.nano.rs / GitHub remote sync bundle
        let bundle_path = persist_remote_profiles_atomic(
            dir.path(),
            &[matched.spec.clone()],
            "rev-test-1",
        )
        .expect("persist bundle");
        assert!(bundle_path.exists());
        let raw_bundle = std::fs::read_to_string(&bundle_path).expect("read bundle");
        let parsed = parse_profiles_bundle_or_single(&raw_bundle).expect("parse bundle");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].id, "acme_zap_99");

        // End-to-end 5-Gate synthesis test via live global hot-reload (no binary upgrade)
        let snap = reload_global_profiles(Some(dir.path()), Vec::new(), None)
            .expect("hot-reload global profiles");
        assert!(snap.profiles.iter().any(|p| p.id == "acme_zap_99"));
        let feed_profile = crate::profiler::profile_samples(&samples);
        assert!(
            feed_profile.sub_clusters[0]
                .profile_hints
                .iter()
                .any(|h| h == "dynamic_forge_profile:acme_zap_99"),
            "expected dynamic_forge_profile hint, got {:?}",
            feed_profile.sub_clusters[0].profile_hints
        );
        let ir = crate::deterministic_synth::synthesize_ir_deterministic(
            &feed_profile,
            Some("acme_zap_99"),
            None,
            &[],
        )
        .expect("synth ir");
        let vrl = crate::vrl_compiler::compile_ir_to_vrl(&ir).expect("compile VRL");
        let report = crate::verifier::verify_parser(&feed_profile, &ir, &vrl, &samples);
        // Restore default builtins before asserting so other parallel tests stay clean
        let _ = reload_global_profiles(None, Vec::new(), None);
        assert!(
            report.passed,
            "hot-reloaded proprietary regex profile must pass all 5 gates: errors={:?}",
            report.errors
        );
        assert_eq!(report.class_uid_distribution.get(&4001), Some(&2));
    }
}

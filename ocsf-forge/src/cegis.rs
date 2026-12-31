// SPDX-License-Identifier: AGPL-3.0-or-later

//! Multi-Round CEGIS Orchestrator & Golden-Sample Schema-Drift Auto-Repair.
//! Owned by Worker 4 (`NAN-6006`).

use crate::backend::{DeterministicBackend, SynthesisRequest, SynthesizerBackend};
use crate::contract::OcsfContract;
use crate::ir::{
    merge_additive_ir, merge_delta_rules_into_prior_ir, merge_sharded_irs, AdditiveMergeSummary,
    BranchMatch, BranchSpec, GoldenSample, OcsfParserIr,
};
use crate::types::{
    ClassGroundingCard, Diagnostic, FeedProfile, FieldShapeProfile, ForgeArtifact,
    SubClusterProfile, TokenUsage, VerificationReport,
};
use crate::verifier::{
    build_counterexample_diff, compile_vrl_checked, compile_vrl_safe, compile_vrl_shared,
    execute_vrl_on_sample,
    failed_compile_verification_report, verify_compiled_parser_with_contract_and_outputs,
    verify_compiled_parser_with_contract_holdout_and_outputs,
    verify_parser_with_contract_and_outputs, verify_parser_with_contract_holdout_and_outputs,
    CompileError, CompiledVrl,
};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

fn default_max_rounds() -> usize {
    4
}

fn default_min_entity_coverage() -> f64 {
    0.55
}

fn default_shard_subcluster_threshold() -> usize {
    4
}

fn default_shard_batch_size() -> usize {
    3
}

fn default_shard_concurrency() -> usize {
    4
}

fn default_seed_with_offline() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForgeConfig {
    #[serde(default = "default_max_rounds")]
    pub max_rounds: usize,
    #[serde(default = "default_min_entity_coverage")]
    pub min_entity_coverage: f64,
    /// Single-shot synthesis when `sub_clusters.len() <= threshold`; automatic sharded
    /// per-discriminator synthesis when `sub_clusters.len() > threshold` (default `4`).
    #[serde(default = "default_shard_subcluster_threshold")]
    pub shard_subcluster_threshold: usize,
    /// Number of discriminator sub-clusters synthesized per shard (default `3`).
    #[serde(default = "default_shard_batch_size")]
    pub shard_batch_size: usize,
    /// Maximum concurrent shard synthesis workers via Tokio `Semaphore` (default `4`).
    #[serde(default = "default_shard_concurrency")]
    pub shard_concurrency: usize,
    /// When `true` (default) and running an LLM backend with no caller-supplied `prior_ir`,
    /// run the `$0` offline deterministic pass first to seed Round 1 with a verified baseline IR,
    /// apply Layer-2 contract auto-binding as a post-pass on LLM candidates, and guarantee the
    /// final output never regresses below a passing offline baseline.
    #[serde(default = "default_seed_with_offline")]
    pub seed_with_offline: bool,
}

impl Default for ForgeConfig {
    fn default() -> Self {
        Self {
            max_rounds: default_max_rounds(),
            min_entity_coverage: default_min_entity_coverage(),
            shard_subcluster_threshold: default_shard_subcluster_threshold(),
            shard_batch_size: default_shard_batch_size(),
            shard_concurrency: default_shard_concurrency(),
            seed_with_offline: default_seed_with_offline(),
        }
    }
}

fn default_retention_ratio() -> f64 {
    1.0
}

/// Maximum fraction of v1 mapped OCSF fields that a drift-repaired v2 parser is allowed to drop
/// across historical golden samples before promotion is blocked (`10%`).
pub const MAX_V1_FIELD_DROP_RATIO: f64 = 0.10;

/// Critical SIEM identity & endpoint OCSF paths whose values MUST NOT silently flip, swap, or
/// drop across historical golden samples during schema-drift repair.
pub const CRITICAL_GOLDEN_STABILITY_PATHS: &[&str] = &[
    "src_endpoint.ip",
    "dst_endpoint.ip",
    "src_endpoint.hostname",
    "dst_endpoint.hostname",
    "actor.user.name",
    "user.name",
    "device.hostname",
    "process.name",
    "query.hostname",
];

/// Outcome of [`ForgeEngine::repair_on_drift`] including the hard golden-sample and
/// field-coverage regression gates.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftRepairResult {
    pub artifact: ForgeArtifact,
    pub golden_total: usize,
    pub golden_passed: usize,
    pub promotion_allowed: bool,
    pub regression_errors: Vec<String>,
    /// Fraction of v1 mapped OCSF leaf paths preserved by candidate v2 (`0.0..=1.0`).
    #[serde(default = "default_retention_ratio")]
    pub v1_field_retention_ratio: f64,
    /// Non-envelope mapped OCSF leaf paths emitted by v1 that were dropped by v2.
    #[serde(default)]
    pub dropped_v1_fields: Vec<String>,
    /// Number of router branches in the prior IR before additive evolution (`0` if prior had no IR).
    #[serde(default)]
    pub branches_before: usize,
    /// Number of router branches in the merged v2 IR after evolution.
    #[serde(default)]
    pub branches_after: usize,
    /// Number of newly added router branches.
    #[serde(default)]
    pub branches_added: usize,
    /// Number of existing prior router branches additively updated.
    #[serde(default)]
    pub branches_updated: usize,
    /// Number of newly added field bindings across updated and newly added branches.
    #[serde(default)]
    pub fields_added: usize,
}

/// Extracted metadata, VRL source, optional persisted IR, and golden regression samples from an existing `parser.yaml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedParserYaml {
    pub name: String,
    pub source_type: Option<String>,
    pub ocsf_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    pub parser_vrl: String,
    pub golden_samples: Vec<GoldenSample>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ir: Option<OcsfParserIr>,
    #[serde(default)]
    pub ocsf_auto_normalize: bool,
}

/// Function pointer type for lowering an [`OcsfParserIr`] to VRL 0.38 source.
pub type VrlCompilerFn = fn(&OcsfParserIr) -> Result<String>;

#[derive(Clone)]
pub struct ForgeEngine {
    config: ForgeConfig,
    backend: Arc<dyn SynthesizerBackend>,
    custom_compiler: Option<VrlCompilerFn>,
    contract: Option<Arc<OcsfContract>>,
}

#[derive(Debug, Clone)]
struct CandidateAttempt {
    ir: OcsfParserIr,
    parser_vrl: String,
    verification: VerificationReport,
    sample_outputs: Vec<JsonValue>,
}

#[derive(Debug, Clone)]
struct ShardPlan {
    shard_idx: usize,
    profile: FeedProfile,
    samples: Vec<String>,
    orig_sample_indices: Vec<usize>,
    disc_values: Vec<String>,
}

struct ShardSynthesisOutput {
    shard_idx: usize,
    ir: OcsfParserIr,
    rounds: usize,
    backend_label: String,
    usage: TokenUsage,
}

impl ForgeEngine {
    pub fn offline(config: ForgeConfig) -> Self {
        Self {
            config,
            backend: Arc::new(DeterministicBackend),
            custom_compiler: None,
            contract: None,
        }
    }

    pub fn with_backend(config: ForgeConfig, backend: Arc<dyn SynthesizerBackend>) -> Self {
        Self {
            config,
            backend,
            custom_compiler: None,
            contract: None,
        }
    }

    /// Attach a custom [`OcsfContract`] (e.g. loaded via `--schema ocsf-2.0.0-contract.json.gz`),
    /// overriding the default embedded OCSF contract.
    pub fn with_contract(mut self, contract: Arc<OcsfContract>) -> Self {
        self.contract = Some(contract);
        self
    }

    /// Override the IR→VRL compiler function (used by isolated tests and harnesses).
    #[doc(hidden)]
    pub fn with_compiler(mut self, compiler: VrlCompilerFn) -> Self {
        self.custom_compiler = Some(compiler);
        self
    }

    fn compile_ir(&self, ir: &OcsfParserIr, contract: &OcsfContract) -> Result<String> {
        if let Some(custom) = self.custom_compiler {
            custom(ir)
        } else {
            crate::vrl_compiler::compile_own_ir(ir, contract)
        }
    }

    pub fn config(&self) -> &ForgeConfig {
        &self.config
    }

    pub fn backend_name(&self) -> &str {
        self.backend.name()
    }

    pub fn active_contract(&self) -> &OcsfContract {
        match &self.contract {
            Some(c) => c.as_ref(),
            None => OcsfContract::global(),
        }
    }

    /// Profile `samples`, run multi-round CEGIS synthesis + 5-Gate verification, attach
    /// stratified `golden_samples`, and render final `parser.yaml`.
    ///
    /// When the configured backend provides a two-tier [`SynthesizerBackend::escalation_pair`]
    /// (e.g., [`crate::backend::EscalatingBackend`]), runs full 5-Gate CEGIS verification on the
    /// primary backend first and escalates to the fallback backend ONLY if the primary fails
    /// 5-Gate verification or errors out across all rounds.
    pub async fn forge(&self, samples: &[String], source_hint: Option<&str>) -> Result<ForgeArtifact> {
        self.forge_with_prior_ir(samples, source_hint, None, &[])
            .await
    }

    /// Variant of [`Self::forge`] seeding Round 1 with an optional `initial_prior_ir` and
    /// `initial_diagnostics` (used by schema-drift repair so v2 preserves v1's mapped fields).
    pub async fn forge_with_prior_ir(
        &self,
        samples: &[String],
        source_hint: Option<&str>,
        initial_prior_ir: Option<&OcsfParserIr>,
        initial_diagnostics: &[Diagnostic],
    ) -> Result<ForgeArtifact> {
        let contract = self.active_contract();
        let active_version = contract.version().to_string();
        let full_profile = crate::profiler::profile_samples(samples);

        // Native already-OCSF payload detection (NAN-6222): when >= 80% of valid JSON samples
        // already carry a valid OCSF envelope (class_uid > 0, category_uid > 0, type_uid > 0,
        // time, metadata object), deterministically compile a native-OCSF pass-through normalizer
        // instead of letting the LLM invent brittle hardcoded `_disc_routes`.
        if crate::native_ocsf::detect_native_ocsf_samples(samples)
            && initial_prior_ir.is_none_or(|pir| {
                matches!(pir.framing.format, crate::types::DetectedFormat::NativeOcsf)
            })
        {
            return self.forge_native_ocsf_passthrough(
                samples,
                &full_profile,
                source_hint,
                &active_version,
                contract,
                initial_prior_ir,
                None,
            );
        }

        // B1/B14: Deterministic 80/20 holdout split for feeds with >= 10 samples so profiling
        // and synthesis never overfit to the held-out 20% slice. Small-sample (< 10) synthesis
        // remains 100% unchanged.
        let (train_samples, holdout_samples) =
            split_train_holdout_samples(&full_profile, samples);
        let train_profile_owned = if holdout_samples.is_empty() {
            None
        } else {
            Some(crate::profiler::profile_samples(&train_samples))
        };
        let synth_profile: &FeedProfile = train_profile_owned.as_ref().unwrap_or(&full_profile);
        let synth_samples: &[String] = if holdout_samples.is_empty() {
            samples
        } else {
            &train_samples
        };

        let can_shard_upgrade = initial_prior_ir
            .is_none_or(|pir| pir.router.discriminator_path.is_none());
        if can_shard_upgrade && should_use_sharded_synthesis(synth_profile, &self.config) {
            return self
                .forge_sharded(
                    synth_profile,
                    synth_samples,
                    &full_profile,
                    samples,
                    &holdout_samples,
                    source_hint,
                    &active_version,
                    contract,
                    initial_prior_ir,
                )
                .await;
        }

        let grounding_cards = collect_top_grounding_cards(synth_profile, contract);
        let (winner_opt, last_synth_error, rounds_attempted, backend_used, total_usage) = self
            .run_scope_with_escalation(
                synth_profile,
                &full_profile,
                &grounding_cards,
                samples,
                &holdout_samples,
                source_hint,
                &active_version,
                contract,
                initial_prior_ir,
                initial_diagnostics,
            )
            .await;

        let max_rounds = self.config.max_rounds.max(1);
        let mut winner = match winner_opt {
            Some(c) => c,
            None => {
                return Err(last_synth_error.unwrap_or_else(|| {
                    anyhow!("synthesis backend failed across all {max_rounds} CEGIS rounds")
                }));
            }
        };

        // Attach deterministically sanitized, re-validated, bounded stratified golden samples
        // (preserving any `initial_prior_ir` goldens within 256-count / 256 KiB caps, P1-2).
        if !winner.parser_vrl.is_empty() {
            let stratified = if winner.sample_outputs.len() == samples.len() {
                extract_stratified_golden_samples_from_outputs(
                    &full_profile,
                    samples,
                    &winner.sample_outputs,
                    &winner.ir,
                    &winner.parser_vrl,
                    contract,
                )
            } else {
                extract_stratified_golden_samples(
                    &full_profile,
                    samples,
                    &winner.ir,
                    &winner.parser_vrl,
                    contract,
                )
            };
            let prior_goldens = initial_prior_ir
                .map(|p| p.golden_samples.as_slice())
                .unwrap_or(&[]);
            winner.ir.golden_samples = finalize_bounded_golden_samples(
                &winner.ir,
                &winner.parser_vrl,
                contract,
                prior_goldens,
                stratified,
            );
        }

        let distinct_ocsf_paths_mapped =
            count_distinct_ocsf_paths_mapped(&winner.ir, &winner.sample_outputs);
        normalize_forged_identity(&mut winner.ir, source_hint);
        let parser_yaml =
            crate::vrl_compiler::render_parser_yaml(&winner.ir, &winner.parser_vrl)?;
        let additive_summary = initial_prior_ir
            .map(|pir| compute_additive_evolution_summary(Some(pir), &winner.ir));

        Ok(ForgeArtifact {
            parser_name: winner.ir.parser_name.clone(),
            source_type: winner.ir.source_type.clone(),
            ocsf_version: active_version,
            ir: winner.ir,
            parser_vrl: winner.parser_vrl,
            parser_yaml,
            verification: winner.verification,
            rounds_used: rounds_attempted,
            backend_used,
            profile: full_profile,
            token_usage: total_usage,
            shards_synthesized: 1,
            distinct_ocsf_paths_mapped,
            additive_summary,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn forge_native_ocsf_passthrough(
        &self,
        samples: &[String],
        full_profile: &FeedProfile,
        source_hint: Option<&str>,
        active_version: &str,
        contract: &OcsfContract,
        initial_prior_ir: Option<&OcsfParserIr>,
        override_parser_name: Option<&str>,
    ) -> Result<ForgeArtifact> {
        let mut ir =
            crate::native_ocsf::build_native_ocsf_passthrough_ir(samples, source_hint, contract);
        ir.ocsf_version = active_version.to_string();
        if let Some(pir) = initial_prior_ir {
            if !pir.parser_name.trim().is_empty() {
                ir.parser_name = pir.parser_name.clone();
            }
            if !pir.source_type.trim().is_empty() {
                ir.source_type = pir.source_type.clone();
            }
            if !pir.vendor_name.trim().is_empty() {
                ir.vendor_name = pir.vendor_name.clone();
            }
            if !pir.product_name.trim().is_empty() {
                ir.product_name = pir.product_name.clone();
            }
        }
        if let Some(name) = override_parser_name.filter(|s| !s.trim().is_empty()) {
            ir.parser_name = name.trim().to_string();
        }
        normalize_forged_identity(&mut ir, source_hint);
        if let Some(name) = override_parser_name.filter(|s| !s.trim().is_empty()) {
            ir.parser_name = name.trim().to_string();
        }
        let parser_vrl = self.compile_ir(&ir, contract)?;
        let (verification, sample_outputs) = verify_parser_with_contract_and_outputs(
            full_profile,
            &ir,
            &parser_vrl,
            samples,
            self.config.min_entity_coverage,
            contract,
        );
        let stratified = if sample_outputs.len() == samples.len() {
            extract_stratified_golden_samples_from_outputs(
                full_profile,
                samples,
                &sample_outputs,
                &ir,
                &parser_vrl,
                contract,
            )
        } else {
            extract_stratified_golden_samples(full_profile, samples, &ir, &parser_vrl, contract)
        };
        let prior_goldens = initial_prior_ir
            .map(|p| p.golden_samples.as_slice())
            .unwrap_or(&[]);
        ir.golden_samples =
            finalize_bounded_golden_samples(&ir, &parser_vrl, contract, prior_goldens, stratified);
        let distinct_ocsf_paths_mapped = count_distinct_ocsf_paths_mapped(&ir, &sample_outputs);
        let parser_yaml = crate::vrl_compiler::render_parser_yaml(&ir, &parser_vrl)?;
        let additive_summary =
            initial_prior_ir.map(|pir| compute_additive_evolution_summary(Some(pir), &ir));

        Ok(ForgeArtifact {
            parser_name: ir.parser_name.clone(),
            source_type: ir.source_type.clone(),
            ocsf_version: active_version.to_string(),
            ir,
            parser_vrl,
            parser_yaml,
            verification,
            rounds_used: 1,
            backend_used: "deterministic-native-ocsf".to_string(),
            profile: full_profile.clone(),
            token_usage: TokenUsage::default(),
            shards_synthesized: 1,
            distinct_ocsf_paths_mapped,
            additive_summary,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_scope_with_escalation(
        &self,
        synth_profile: &FeedProfile,
        verify_profile: &FeedProfile,
        grounding_cards: &[ClassGroundingCard],
        samples: &[String],
        holdout_samples: &[String],
        source_hint: Option<&str>,
        active_version: &str,
        contract: &OcsfContract,
        initial_prior_ir: Option<&OcsfParserIr>,
        initial_diagnostics: &[Diagnostic],
    ) -> (
        Option<CandidateAttempt>,
        Option<anyhow::Error>,
        usize,
        String,
        TokenUsage,
    ) {
        if let Some((primary, fallback)) = self.backend.escalation_pair() {
            let (primary_best, primary_err, primary_rounds, primary_usage, primary_offline_win) =
                self.run_cegis_rounds(
                    primary.as_ref(),
                    synth_profile,
                    verify_profile,
                    grounding_cards,
                    samples,
                    holdout_samples,
                    source_hint,
                    active_version,
                    contract,
                    initial_prior_ir,
                    initial_diagnostics,
                )
                .await;

            let primary_label = if primary_offline_win {
                "deterministic-offline".to_string()
            } else {
                primary.name().to_string()
            };

            if primary_best
                .as_ref()
                .is_some_and(|attempt| attempt.verification.passed)
            {
                (
                    primary_best,
                    primary_err,
                    primary_rounds,
                    primary_label,
                    primary_usage,
                )
            } else {
                tracing::info!(
                    primary = primary.name(),
                    fallback = fallback.name(),
                    primary_rounds = primary_rounds,
                    "primary backend failed 5-Gate verification; escalating to fallback backend"
                );
                let (
                    fallback_best,
                    fallback_err,
                    fallback_rounds,
                    fallback_usage,
                    fallback_offline_win,
                ) = self
                    .run_cegis_rounds(
                        fallback.as_ref(),
                        synth_profile,
                        verify_profile,
                        grounding_cards,
                        samples,
                        holdout_samples,
                        source_hint,
                        active_version,
                        contract,
                        initial_prior_ir,
                        initial_diagnostics,
                    )
                    .await;
                let mut combined_usage = primary_usage;
                combined_usage.add_assign(&fallback_usage);
                let total_rounds = primary_rounds.saturating_add(fallback_rounds);
                let escalated_label = if fallback_offline_win {
                    "deterministic-offline".to_string()
                } else {
                    format!("{}->{}", primary.name(), fallback.name())
                };
                match (primary_best, fallback_best) {
                    (Some(pb), Some(fb)) => {
                        if candidate_rank(&fb.verification) >= candidate_rank(&pb.verification) {
                            (
                                Some(fb),
                                fallback_err,
                                total_rounds,
                                escalated_label,
                                combined_usage,
                            )
                        } else {
                            (
                                Some(pb),
                                primary_err,
                                total_rounds,
                                primary_label,
                                combined_usage,
                            )
                        }
                    }
                    (None, Some(fb)) => (
                        Some(fb),
                        fallback_err,
                        total_rounds,
                        escalated_label,
                        combined_usage,
                    ),
                    (Some(pb), None) => (
                        Some(pb),
                        fallback_err.or(primary_err),
                        total_rounds,
                        primary_label,
                        combined_usage,
                    ),
                    (None, None) => (
                        None,
                        fallback_err.or(primary_err),
                        total_rounds,
                        escalated_label,
                        combined_usage,
                    ),
                }
            }
        } else {
            let (best, err, rounds, usage, offline_win) = self
                .run_cegis_rounds(
                    self.backend.as_ref(),
                    synth_profile,
                    verify_profile,
                    grounding_cards,
                    samples,
                    holdout_samples,
                    source_hint,
                    active_version,
                    contract,
                    initial_prior_ir,
                    initial_diagnostics,
                )
                .await;
            let label = if offline_win {
                "deterministic-offline".to_string()
            } else {
                self.backend.name().to_string()
            };
            (best, err, rounds, label, usage)
        }
    }

    /// Sharded per-discriminator synthesis + deterministic Rust IR merge + global 5-Gate verification.
    #[allow(clippy::too_many_arguments)]
    async fn forge_sharded(
        &self,
        synth_profile: &FeedProfile,
        synth_samples: &[String],
        full_profile: &FeedProfile,
        samples: &[String],
        holdout_samples: &[String],
        source_hint: Option<&str>,
        active_version: &str,
        contract: &OcsfContract,
        initial_prior_ir: Option<&OcsfParserIr>,
    ) -> Result<ForgeArtifact> {
        let (
            mut merged_ir,
            shard_plans,
            mut shard_irs,
            mut rounds_used,
            mut backend_used,
            mut total_usage,
        ) = self
            .synthesize_sharded_ir_only(synth_profile, synth_samples, source_hint, active_version)
            .await?;
        let shards_synthesized = shard_plans.len();
        let disc_path = synth_profile.discriminator_path.clone().unwrap_or_default();
        let disc_norm = synth_profile.discriminator_normalize.clone();

        merged_ir.ocsf_version = active_version.to_string();
        if source_hint.is_none() && initial_prior_ir.is_none() && self.custom_compiler.is_none() {
            ensure_unhinted_forged_identity(&mut merged_ir, full_profile);
        }
        crate::ir_normalize::normalize_ir_with_profile(&mut merged_ir, contract, source_hint, full_profile);
        // Hard post-synthesis invariant on sharded path when upgrading an existing prior IR
        // (fail-closed per Fable R1 P1-4: never silently discard `prior_ir`).
        if let Some(pir) = initial_prior_ir {
            let mut additively_merged = merge_additive_ir(pir, &merged_ir)?;
            additively_merged.ocsf_version = active_version.to_string();
            crate::ir_normalize::normalize_ir_with_profile(
                &mut additively_merged,
                contract,
                source_hint,
                full_profile,
            );
            merged_ir = additively_merged;
        }
        let merged_vrl = self.compile_ir(&merged_ir, contract)?;
        let (merged_compiled, mut merged_verif, merged_outputs) = match compile_vrl_shared(&merged_vrl) {
            Ok(c) => {
                let (verif, outputs) = verify_compiled_parser_with_contract_holdout_and_outputs(
                    &c,
                    full_profile,
                    &merged_ir,
                    samples,
                    holdout_samples,
                    self.config.min_entity_coverage,
                    contract,
                );
                (Some(c), verif, outputs)
            }
            Err(formatted) => (
                None,
                failed_compile_verification_report(samples.len(), &formatted),
                Vec::new(),
            ),
        };
        if let Some(pir) = initial_prior_ir {
            crate::verifier::exempt_inherited_branches(
                &mut merged_verif,
                &merged_ir,
                pir,
                contract,
                samples,
            );
        }

        let mut winner = CandidateAttempt {
            ir: merged_ir,
            parser_vrl: merged_vrl,
            verification: merged_verif,
            sample_outputs: merged_outputs,
        };

        // F-05: When global cross-shard 5-Gate verification fails, map failing sample indices
        // back to their owning ShardPlan(s) and run bounded per-shard repair ONLY on failing
        // shard(s) instead of falling back to one monolithic global LLM call across all branches.
        if !winner.verification.passed && self.config.max_rounds > 1 && !shard_plans.is_empty() {
            let failing_shard_diags = identify_failing_shards(
                &shard_plans,
                &shard_irs,
                merged_compiled.as_deref(),
                &winner.sample_outputs,
                &winner.verification,
                self.config.min_entity_coverage,
                contract,
            );

            if !failing_shard_diags.is_empty() {
                let concurrency = self.config.shard_concurrency.max(1);
                let sem = Arc::new(Semaphore::new(concurrency));
                let mut join_set: JoinSet<Result<ShardSynthesisOutput>> = JoinSet::new();

                for (s_idx, shard_diags) in failing_shard_diags {
                    let Some(plan) = shard_plans.get(s_idx).cloned() else {
                        continue;
                    };
                    let Some(prior_shard_ir) = shard_irs.get(s_idx).cloned() else {
                        continue;
                    };
                    let mut repair_engine = self.clone();
                    repair_engine.config.max_rounds = 1;
                    let permit_sem = Arc::clone(&sem);
                    let hint_owned = source_hint.map(ToOwned::to_owned);
                    let ver_owned = active_version.to_string();
                    let disc_path_owned = disc_path.clone();
                    let disc_norm_owned = disc_norm.clone();

                    join_set.spawn(async move {
                        let _permit = permit_sem
                            .acquire_owned()
                            .await
                            .map_err(|_| anyhow!("shard repair concurrency semaphore closed"))?;
                        let active_contract = repair_engine.active_contract();
                        let shard_cards =
                            collect_top_grounding_cards(&plan.profile, active_contract);
                        let (repair_opt, _err, repair_rounds, repair_backend, repair_usage) =
                            repair_engine
                                .run_scope_with_escalation(
                                    &plan.profile,
                                    &plan.profile,
                                    &shard_cards,
                                    &plan.samples,
                                    &[],
                                    hint_owned.as_deref(),
                                    &ver_owned,
                                    active_contract,
                                    Some(&prior_shard_ir),
                                    &shard_diags,
                                )
                                .await;
                        let mut repaired_ir = match repair_opt {
                            Some(attempt) => attempt.ir,
                            None => prior_shard_ir,
                        };
                        if !disc_path_owned.is_empty() && !plan.disc_values.is_empty() {
                            anchor_shard_ir_to_discriminator_values(
                                &mut repaired_ir,
                                &disc_path_owned,
                                disc_norm_owned.as_ref(),
                                &plan.disc_values,
                            );
                        }
                        Ok(ShardSynthesisOutput {
                            shard_idx: s_idx,
                            ir: repaired_ir,
                            rounds: repair_rounds,
                            backend_label: repair_backend,
                            usage: repair_usage,
                        })
                    });
                }

                let mut max_repair_rounds = 0usize;
                let mut repair_backends: BTreeSet<String> = BTreeSet::new();
                let mut any_shard_changed = false;
                while let Some(joined) = join_set.join_next().await {
                    match joined {
                        Ok(Ok(out)) => {
                            total_usage.add_assign(&out.usage);
                            max_repair_rounds = max_repair_rounds.max(out.rounds);
                            if !out.backend_label.is_empty() {
                                repair_backends.insert(out.backend_label);
                            }
                            if let Some(slot) = shard_irs.get_mut(out.shard_idx) {
                                if *slot != out.ir {
                                    *slot = out.ir;
                                    any_shard_changed = true;
                                }
                            }
                        }
                        Ok(Err(err)) => {
                            tracing::warn!(error = %err, "per-shard repair task failed");
                        }
                        Err(join_err) => {
                            tracing::warn!(error = %join_err, "per-shard repair task panicked");
                        }
                    }
                }
                rounds_used = rounds_used.saturating_add(max_repair_rounds);

                if any_shard_changed {
                    if let Ok(mut repaired_merged) = merge_sharded_irs(&shard_irs) {
                        repaired_merged.ocsf_version = active_version.to_string();
                        if source_hint.is_none()
                            && initial_prior_ir.is_none()
                            && self.custom_compiler.is_none()
                        {
                            ensure_unhinted_forged_identity(&mut repaired_merged, full_profile);
                        }
                        crate::ir_normalize::normalize_ir_with_profile(&mut repaired_merged, contract, source_hint, full_profile);
                        let merge_ok = if let Some(pir) = initial_prior_ir {
                            match merge_additive_ir(pir, &repaired_merged) {
                                Ok(mut add_rep) => {
                                    add_rep.ocsf_version = active_version.to_string();
                                    crate::ir_normalize::normalize_ir_with_profile(
                                        &mut add_rep,
                                        contract,
                                        source_hint,
                                        full_profile,
                                    );
                                    repaired_merged = add_rep;
                                    true
                                }
                                Err(err) => {
                                    tracing::warn!(
                                        error = %format!("{err:#}"),
                                        "per-shard repair additive merge failed; keeping prior merged winner (fail-closed)"
                                    );
                                    false
                                }
                            }
                        } else {
                            true
                        };
                        if merge_ok {
                            if let Ok(repaired_vrl) = self.compile_ir(&repaired_merged, contract) {
                                let (mut repaired_verif, repaired_outputs) =
                                    verify_parser_with_contract_holdout_and_outputs(
                                        full_profile,
                                        &repaired_merged,
                                        &repaired_vrl,
                                        samples,
                                        holdout_samples,
                                        self.config.min_entity_coverage,
                                        contract,
                                    );
                                if let Some(pir) = initial_prior_ir {
                                    crate::verifier::exempt_inherited_branches(
                                        &mut repaired_verif,
                                        &repaired_merged,
                                        pir,
                                        contract,
                                        samples,
                                    );
                                }
                                if candidate_rank(&repaired_verif) > candidate_rank(&winner.verification) {
                                    winner = CandidateAttempt {
                                        ir: repaired_merged,
                                        parser_vrl: repaired_vrl,
                                        verification: repaired_verif,
                                        sample_outputs: repaired_outputs,
                                    };
                                    if repair_backends.len() == 1 {
                                        let rb = repair_backends.into_iter().next().unwrap_or_default();
                                        if !rb.is_empty() && rb != backend_used {
                                            backend_used = rb;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        if !winner.verification.passed {
            if let Some(pruned) = self.try_prune_dead_optional_bindings(
                &winner,
                full_profile,
                samples,
                holdout_samples,
                contract,
                initial_prior_ir,
            ) {
                winner = pruned;
            }
        }

        if !winner.parser_vrl.is_empty() {
            let stratified = if winner.sample_outputs.len() == samples.len() {
                extract_stratified_golden_samples_from_outputs(
                    full_profile,
                    samples,
                    &winner.sample_outputs,
                    &winner.ir,
                    &winner.parser_vrl,
                    contract,
                )
            } else {
                extract_stratified_golden_samples(
                    full_profile,
                    samples,
                    &winner.ir,
                    &winner.parser_vrl,
                    contract,
                )
            };
            let prior_goldens = initial_prior_ir
                .map(|p| p.golden_samples.as_slice())
                .unwrap_or(&[]);
            winner.ir.golden_samples = finalize_bounded_golden_samples(
                &winner.ir,
                &winner.parser_vrl,
                contract,
                prior_goldens,
                stratified,
            );
        }

        let distinct_ocsf_paths_mapped =
            count_distinct_ocsf_paths_mapped(&winner.ir, &winner.sample_outputs);
        normalize_forged_identity(&mut winner.ir, source_hint);
        let parser_yaml =
            crate::vrl_compiler::render_parser_yaml(&winner.ir, &winner.parser_vrl)?;
        let additive_summary = initial_prior_ir
            .map(|pir| compute_additive_evolution_summary(Some(pir), &winner.ir));

        Ok(ForgeArtifact {
            parser_name: winner.ir.parser_name.clone(),
            source_type: winner.ir.source_type.clone(),
            ocsf_version: active_version.to_string(),
            ir: winner.ir,
            parser_vrl: winner.parser_vrl,
            parser_yaml,
            verification: winner.verification,
            rounds_used,
            backend_used,
            profile: full_profile.clone(),
            token_usage: total_usage,
            shards_synthesized,
            distinct_ocsf_paths_mapped,
            additive_summary,
        })
    }

    /// Partition `profile` into discriminator batches of `config.shard_batch_size`, run bounded
    /// parallel local CEGIS per shard via Tokio `Semaphore` + `JoinSet`, anchor each shard IR
    /// to its owned discriminator values, and deterministically merge into ONE [`OcsfParserIr`].
    async fn synthesize_sharded_ir_only(
        &self,
        profile: &FeedProfile,
        samples: &[String],
        source_hint: Option<&str>,
        active_version: &str,
    ) -> Result<(
        OcsfParserIr,
        Vec<ShardPlan>,
        Vec<OcsfParserIr>,
        usize,
        String,
        TokenUsage,
    )> {
        let batch_size = self.config.shard_batch_size.max(1);
        let concurrency = self.config.shard_concurrency.max(1);
        let disc_path = profile.discriminator_path.clone().unwrap_or_default();
        let disc_norm = profile.discriminator_normalize.clone();
        let shard_plans = partition_profile_into_shards(profile, samples, batch_size);
        let num_shards = shard_plans.len();
        if num_shards == 0 {
            bail!("sharded synthesis found zero non-empty shards");
        }

        let sem = Arc::new(Semaphore::new(concurrency));
        let mut join_set: JoinSet<Result<ShardSynthesisOutput>> = JoinSet::new();

        for plan in shard_plans.iter().cloned() {
            let shard_idx = plan.shard_idx;
            let eng = self.clone();
            let permit_sem = Arc::clone(&sem);
            let hint_owned = source_hint.map(ToOwned::to_owned);
            let ver_owned = active_version.to_string();
            let disc_path_owned = disc_path.clone();
            let disc_norm_owned = disc_norm.clone();

            join_set.spawn(async move {
                let _permit = permit_sem
                    .acquire_owned()
                    .await
                    .map_err(|_| anyhow!("shard concurrency semaphore closed"))?;
                let contract = eng.active_contract();
                let grounding_cards = collect_top_grounding_cards(&plan.profile, contract);
                let (winner_opt, last_err, rounds, backend_label, usage) = eng
                    .run_scope_with_escalation(
                        &plan.profile,
                        &plan.profile,
                        &grounding_cards,
                        &plan.samples,
                        &[],
                        hint_owned.as_deref(),
                        &ver_owned,
                        contract,
                        None,
                        &[],
                    )
                    .await;
                let mut shard_ir = match winner_opt {
                    Some(c) => c.ir,
                    None => {
                        return Err(last_err.unwrap_or_else(|| {
                            anyhow!("shard {shard_idx} failed across all CEGIS rounds")
                        }));
                    }
                };
                if !disc_path_owned.is_empty() && !plan.disc_values.is_empty() {
                    anchor_shard_ir_to_discriminator_values(
                        &mut shard_ir,
                        &disc_path_owned,
                        disc_norm_owned.as_ref(),
                        &plan.disc_values,
                    );
                }
                Ok(ShardSynthesisOutput {
                    shard_idx,
                    ir: shard_ir,
                    rounds,
                    backend_label,
                    usage,
                })
            });
        }

        let mut results: Vec<ShardSynthesisOutput> = Vec::with_capacity(num_shards);
        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok(Ok(res)) => results.push(res),
                Ok(Err(e)) => {
                    join_set.abort_all();
                    return Err(e);
                }
                Err(join_err) => {
                    join_set.abort_all();
                    return Err(anyhow!("shard synthesis task panicked: {join_err}"));
                }
            }
        }

        // Reassemble strictly in deterministic `shard_idx` order regardless of async completion order.
        results.sort_by_key(|out| out.shard_idx);

        let mut total_usage = TokenUsage::default();
        let mut max_rounds_used = 1usize;
        let mut backend_labels: BTreeSet<String> = BTreeSet::new();
        let mut shard_irs = Vec::with_capacity(results.len());
        for out in results {
            total_usage.add_assign(&out.usage);
            max_rounds_used = max_rounds_used.max(out.rounds);
            backend_labels.insert(out.backend_label);
            shard_irs.push(out.ir);
        }

        let merged_ir = merge_sharded_irs(&shard_irs)?;
        let backend_used = if backend_labels.len() == 1 {
            backend_labels
                .into_iter()
                .next()
                .unwrap_or_else(|| self.backend.name().to_string())
        } else {
            backend_labels.into_iter().collect::<Vec<_>>().join("+")
        };

        Ok((
            merged_ir,
            shard_plans,
            shard_irs,
            max_rounds_used,
            backend_used,
            total_usage,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_cegis_rounds(
        &self,
        backend: &dyn SynthesizerBackend,
        synth_profile: &FeedProfile,
        verify_profile: &FeedProfile,
        grounding_cards: &[ClassGroundingCard],
        samples: &[String],
        holdout_samples: &[String],
        source_hint: Option<&str>,
        active_version: &str,
        contract: &OcsfContract,
        initial_prior_ir: Option<&OcsfParserIr>,
        initial_diagnostics: &[Diagnostic],
    ) -> (Option<CandidateAttempt>, Option<anyhow::Error>, usize, TokenUsage, bool) {
        let max_rounds = self.config.max_rounds.max(1);
        let mut effective_max_rounds = max_rounds;
        let mut prior_ir: Option<OcsfParserIr> = initial_prior_ir.cloned();
        let mut prior_diagnostics: Vec<Diagnostic> = initial_diagnostics.to_vec();
        let mut counterexample_diff = String::new();
        let mut best: Option<CandidateAttempt> = None;
        let mut last_synth_error: Option<anyhow::Error> = None;
        let mut rounds_attempted = 0usize;
        let mut total_usage = TokenUsage::default();
        let mut offline_seed_ir: Option<OcsfParserIr> = None;
        let mut offline_floor_cov: Option<f64> = None;
        let mut won_by_offline_seed = false;

        // Structure-preserving LLM prompt compaction (NAN-6222): when any training sample is
        // oversized (e.g. 15-40 KB GitHub webhook payloads with hypermedia `*_url` bloat),
        // compact ONLY the profile handed to LLM synthesis prompts; NEVER mutate raw `samples`,
        // `holdout_samples`, `verify_profile`, or golden samples used for VRL verification.
        let llm_compacted_profile_owned: Option<FeedProfile> = if backend.is_llm_backend()
            && synth_profile.raw_samples.iter().any(|s| s.len() > 2_500)
        {
            let compacted =
                crate::backend::compact_samples_for_llm_prompt(&synth_profile.raw_samples);
            (!compacted.is_empty()).then(|| crate::profiler::profile_samples(&compacted))
        } else {
            None
        };
        let llm_synth_profile: &FeedProfile = llm_compacted_profile_owned
            .as_ref()
            .unwrap_or(synth_profile);

        // Stand on the deterministic engine's shoulders: when running a real LLM backend with no
        // caller-supplied `prior_ir`, run the `$0` offline deterministic pass first (<1s, 0 tokens).
        // If offline classifies cleanly into a non-Base OCSF class (>= 30% coverage, G1-G3 OK),
        // seed Round 1 with that verified IR + exact unmapped fields so the LLM refines and
        // extends it instead of starting from a blank slate and regressing.
        if self.config.seed_with_offline && backend.is_llm_backend() && initial_prior_ir.is_none()
        {
            if let Some(seed) = self.run_offline_seed_pass(
                synth_profile,
                verify_profile,
                samples,
                holdout_samples,
                source_hint,
                active_version,
                contract,
            ) {
                let seed_cov = seed.verification.entity_coverage_score;
                let seed_unmapped_ratio = seed.verification.unmapped_ratio;
                let seed_paths =
                    count_distinct_ocsf_paths_mapped(&seed.ir, &seed.sample_outputs);
                let remaining_unmapped =
                    collect_remaining_unmapped_fields(&seed.sample_outputs, 20);
                offline_seed_ir = Some(seed.ir.clone());
                prior_ir = Some(seed.ir.clone());

                if seed.verification.passed {
                    offline_floor_cov = Some(seed_cov);
                    best = Some(seed.clone());
                    won_by_offline_seed = true;
                    // With a verified offline baseline already in hand, cap refinement to <= 2
                    // targeted rounds so we avoid 3-4 slow cold-start iterations.
                    effective_max_rounds = max_rounds.min(2);
                    let unmapped_list = if remaining_unmapped.is_empty() {
                        "none detected".to_string()
                    } else {
                        remaining_unmapped.join(", ")
                    };
                    prior_diagnostics = vec![Diagnostic {
                        gate: "offline_baseline".to_string(),
                        code: "OFFLINE_BASELINE_REFINE".to_string(),
                        attribute_path: "$coverage".to_string(),
                        message: format!(
                            "Offline deterministic baseline ALREADY passed all 5 Gates at {:.1}% coverage ({} distinct OCSF paths, {:.1}% unmapped). Improve strictly beyond {:.1}% coverage WITHOUT dropping existing mapped fields.",
                            seed_cov * 100.0,
                            seed_paths,
                            seed_unmapped_ratio * 100.0,
                            seed_cov * 100.0
                        ),
                        suggestion: Some(format!(
                            "KEEP all valid bindings in Prior Baseline IR and map remaining unmapped source fields: [{}]. If samples contain distinct security event families (e.g. genuine Threat/IPS/EDR security alerts -> 2004, URL/Web -> 4002, Auth -> 3002 alongside Network -> 4001), split them into dedicated branches on a true event-type discriminator. NEVER classify operational/container/infrastructure error logs (e.g. gcp_logging, GCEGuestAgent) as 2004 (use 6002/6003), and NEVER emit risk_score = 0 (omit risk_score unless > 0).",
                            unmapped_list
                        )),
                    }];
                    counterexample_diff = format!(
                        "Baseline status: 5/5 Gates PASS at {:.1}% coverage ({} OCSF paths, {:.1}% unmapped).\nRemaining high-signal unmapped source fields to map: [{}]",
                        seed_cov * 100.0,
                        seed_paths,
                        seed_unmapped_ratio * 100.0,
                        unmapped_list
                    );
                } else {
                    // Partial non-Base offline draft (30-54% coverage, G1-G3 OK): hand the LLM the
                    // working framing/class + exact verifier diagnostics so Round 1 repairs only
                    // the missing vendor fields instead of starting from scratch.
                    prior_diagnostics = seed.verification.errors.clone();
                    counterexample_diff = seed.verification.counterexample_diff.clone();
                }
            }
        }

        for round in 1..=effective_max_rounds {
            rounds_attempted = round;
            // F-04: Dynamically union any non-zero OCSF class_uid chosen in `prior_ir.router.branches`
            // into `grounding_cards` so ALL 88 OCSF 1.10.0 classes get exact contract grounding on
            // repair rounds (`r >= 2` or drift repair seeded with `prior_ir`).
            let dynamic_cards_owned: Option<Vec<ClassGroundingCard>> = prior_ir.as_ref().map(|pir| {
                let mut merged_cards = grounding_cards.to_vec();
                let mut existing_uids: BTreeSet<u32> =
                    merged_cards.iter().map(|c| c.class_uid).collect();
                for branch in &pir.router.branches {
                    if branch.class_uid != 0 && existing_uids.insert(branch.class_uid) {
                        let class_fields =
                            collect_feed_fields_for_class(synth_profile, branch.class_uid);
                        let card = if class_fields.is_empty() {
                            contract.grounding_card(branch.class_uid)
                        } else {
                            contract.grounding_card_for_profile(branch.class_uid, &class_fields)
                        };
                        if let Some(card) = card {
                            merged_cards.push(card);
                        }
                    }
                }
                merged_cards
            });
            let active_cards: &[ClassGroundingCard] = dynamic_cards_owned
                .as_deref()
                .unwrap_or(grounding_cards);

            let req = SynthesisRequest {
                profile: if backend.is_llm_backend() {
                    llm_synth_profile
                } else {
                    synth_profile
                },
                source_hint,
                grounding_cards: active_cards,
                round,
                prior_ir: prior_ir.as_ref(),
                prior_diagnostics: &prior_diagnostics,
                counterexample_diff: &counterexample_diff,
            };

            let (mut ir, call_usage) = match backend.synthesize_with_usage(&req).await {
                Ok(pair) => pair,
                Err(err) => {
                    // F-06: Preserve billed tokens and llm_calls from truncated/invalid LLM rounds.
                    total_usage.add_assign(&backend.drain_failed_usage());
                    let diag = Diagnostic {
                        gate: "gate0_synthesis".to_string(),
                        code: "BACKEND_SYNTHESIS_ERROR".to_string(),
                        attribute_path: "$backend".to_string(),
                        message: format!("{err:#}"),
                        suggestion: Some(
                            "Emit valid JSON conforming strictly to the OcsfParserIr schema (fix the exact field/variant error reported above)."
                                .to_string(),
                        ),
                    };
                    let failed_report = failed_pre_verify_report(samples.len(), vec![diag.clone()]);
                    prior_diagnostics = vec![diag];
                    counterexample_diff = failed_report.counterexample_diff;
                    last_synth_error = Some(err);
                    continue;
                }
            };
            total_usage.add_assign(&call_usage);

            // Keep OcsfParserIr version-agnostic: align `ocsf_version` with the active contract.
            ir.ocsf_version = active_version.to_string();

            // Prevent unhinted forged parsers from colliding with built-in parsers or overwriting
            // a shared `auto_custom_ocsf` slot.
            if source_hint.is_none() && initial_prior_ir.is_none() && self.custom_compiler.is_none()
            {
                ensure_unhinted_forged_identity(&mut ir, verify_profile);
            }

            // Deterministic IR normalization & desugaring pass BEFORE static validation:
            // slugifies identity, canonicalizes contract metadata, strips `[0]` indices,
            // auto-fixes single unnamed RegexExtract groups, and flattens single-element
            // Object / ObjectArray trees into flat FieldBindings.
            crate::ir_normalize::normalize_ir_with_profile(&mut ir, contract, source_hint, verify_profile);

            // HARD POST-SYNTHESIS INVARIANT (NAN-6206):
            // Whenever evolving a verified `initial_prior_ir`, deterministically apply
            // `merge_additive_ir` BEFORE static validation, VRL compilation, and 5-Gate
            // verification so NO backend (offline OR LLM, even under prompt truncation at
            // `backend.rs:1953-1961`) can ever drop prior branches or regress prior bindings.
            if let Some(pir) = initial_prior_ir {
                let custom_test_name = self
                    .custom_compiler
                    .is_some()
                    .then(|| ir.parser_name.clone());
                match merge_additive_ir(pir, &ir) {
                    Ok(mut merged) => {
                        merged.ocsf_version = active_version.to_string();
                        if let Some(test_name) = custom_test_name {
                            merged.parser_name = test_name;
                        }
                        crate::ir_normalize::normalize_ir_with_profile(
                            &mut merged,
                            contract,
                            source_hint,
                            verify_profile,
                        );
                        ir = merged;
                    }
                    Err(err) => {
                        tracing::warn!(
                            error = %format!("{err:#}"),
                            "post-synthesis additive IR merge failed; rejecting unmerged candidate (fail-closed)"
                        );
                        let diag = Diagnostic {
                            gate: "gate0_ir_static".to_string(),
                            code: "IR_ADDITIVE_MERGE_FAILED".to_string(),
                            attribute_path: "$ir".to_string(),
                            message: format!("Additive IR merge failed: {err:#}"),
                            suggestion: Some(
                                "Preserve all prior router branches and fix invalid candidate branch definitions."
                                    .to_string(),
                            ),
                        };
                        let verification =
                            failed_pre_verify_report(samples.len(), vec![diag.clone()]);
                        counterexample_diff = verification.counterexample_diff.clone();
                        prior_diagnostics = vec![diag];
                        prior_ir = Some(pir.clone());
                        continue;
                    }
                }
            }

            // Short-circuit deterministic backends when repair produced the exact same IR as the
            // previous round — re-compiling identical VRL wastes 3x CPU before the post-CEGIS
            // optional-binding pruner runs.
            if !backend.is_llm_backend() && round > 1 && prior_ir.as_ref() == Some(&ir) {
                break;
            }

            // Static IR validation before VRL lowering
            if let Err(static_errors) = ir.validate_static() {
                let diags: Vec<Diagnostic> = static_errors
                    .into_iter()
                    .map(|msg| Diagnostic {
                        gate: "gate0_ir_static".to_string(),
                        code: "IR_STATIC_INVALID".to_string(),
                        attribute_path: "$ir".to_string(),
                        message: msg,
                        suggestion: Some(
                            "Fix IR branch definitions, OCSF target paths, and regex syntax."
                                .to_string(),
                        ),
                    })
                    .collect();
                let verification = failed_pre_verify_report(samples.len(), diags.clone());
                let attempt = CandidateAttempt {
                    ir: ir.clone(),
                    parser_vrl: String::new(),
                    verification,
                    sample_outputs: Vec::new(),
                };
                counterexample_diff = attempt.verification.counterexample_diff.clone();
                prior_diagnostics = diags;
                prior_ir = Some(ir);
                if update_best_candidate_tracked(&mut best, attempt) {
                    won_by_offline_seed = false;
                }
                continue;
            }

            // Deterministic IR -> VRL 0.38 lowering against active OCSF contract
            let parser_vrl = match self.compile_ir(&ir, contract) {
                Ok(vrl) => vrl,
                Err(err) => {
                    let diag = Diagnostic {
                        gate: "gate1_compile".to_string(),
                        code: "IR_LOWERING_ERROR".to_string(),
                        attribute_path: "$ir".to_string(),
                        message: err.to_string(),
                        suggestion: Some(
                            "Fix invalid transforms or framing rules so VRL 0.38 lowering succeeds."
                                .to_string(),
                        ),
                    };
                    let verification = failed_pre_verify_report(samples.len(), vec![diag.clone()]);
                    let attempt = CandidateAttempt {
                        ir: ir.clone(),
                        parser_vrl: String::new(),
                        verification,
                        sample_outputs: Vec::new(),
                    };
                    counterexample_diff = attempt.verification.counterexample_diff.clone();
                    prior_diagnostics = vec![diag];
                    prior_ir = Some(ir);
                    if update_best_candidate_tracked(&mut best, attempt) {
                        won_by_offline_seed = false;
                    }
                    continue;
                }
            };

            // Full 5-Gate Verification Harness against active OCSF contract + 20% holdout verification
            let (mut verification, sample_outputs) = verify_parser_with_contract_holdout_and_outputs(
                verify_profile,
                &ir,
                &parser_vrl,
                samples,
                holdout_samples,
                self.config.min_entity_coverage,
                contract,
            );
            if let Some(pir) = initial_prior_ir {
                crate::verifier::exempt_inherited_branches(
                    &mut verification,
                    &ir,
                    pir,
                    contract,
                    samples,
                );
            }
            let raw_attempt = CandidateAttempt {
                ir,
                parser_vrl,
                verification,
                sample_outputs,
            };

            // Free monotonic post-pass for real LLM backends: backfill any same-class offline
            // baseline bindings the LLM forgot + apply Layer-2 OCSF 1.10.0 contract auto-binding,
            // keeping the augmented candidate ONLY when it strictly improves `candidate_rank`.
            let attempt = if backend.is_llm_backend() {
                self.try_augment_llm_candidate(
                    raw_attempt,
                    offline_seed_ir.as_ref(),
                    synth_profile,
                    verify_profile,
                    samples,
                    holdout_samples,
                    source_hint,
                    contract,
                    initial_prior_ir,
                )
            } else {
                raw_attempt
            };

            let passed = attempt.verification.passed;
            let attempt_cov = attempt.verification.entity_coverage_score;
            let next_diags = attempt.verification.errors.clone();
            let next_diff = attempt.verification.counterexample_diff.clone();
            let attempt_ir = attempt.ir.clone();
            let attempt_unmapped = if passed && offline_floor_cov.is_some() {
                collect_remaining_unmapped_fields(&attempt.sample_outputs, 20)
            } else {
                Vec::new()
            };

            if update_best_candidate_tracked(&mut best, attempt) {
                won_by_offline_seed = false;
            }

            if passed {
                if let Some(floor) = offline_floor_cov {
                    if attempt_cov <= floor + 0.005 && round < effective_max_rounds {
                        let unmapped_list = if attempt_unmapped.is_empty() {
                            "none".to_string()
                        } else {
                            attempt_unmapped.join(", ")
                        };
                        prior_diagnostics = vec![Diagnostic {
                            gate: "offline_baseline".to_string(),
                            code: "OFFLINE_BASELINE_NOT_BEATEN".to_string(),
                            attribute_path: "$coverage".to_string(),
                            message: format!(
                                "Round {} candidate passed 5 Gates at {:.1}% coverage, which does NOT beat the {:.1}% offline deterministic baseline.",
                                round,
                                attempt_cov * 100.0,
                                floor * 100.0
                            ),
                            suggestion: Some(format!(
                                "Start from the higher-coverage Prior Baseline IR, preserve ALL its mapped OCSF bindings, and add mappings for remaining unmapped fields: [{}].",
                                unmapped_list
                            )),
                        }];
                        counterexample_diff = format!(
                            "Round {} scored {:.1}% vs {:.1}% offline baseline (must exceed {:.1}%). Remaining unmapped fields: [{}]",
                            round,
                            attempt_cov * 100.0,
                            floor * 100.0,
                            floor * 100.0,
                            unmapped_list
                        );
                        prior_ir = if attempt_cov > floor {
                            Some(attempt_ir)
                        } else {
                            offline_seed_ir.clone().or(Some(attempt_ir))
                        };
                        continue;
                    }
                }
                break;
            }

            prior_ir = Some(attempt_ir);
            prior_diagnostics = next_diags;
            counterexample_diff = next_diff;
        }

        // Post-CEGIS dead-optional-binding pruner: if the best candidate failed ONLY
        // `SEM006_SILENT_NULL` on non-required optional bindings, deterministically prune those
        // 100%-null optional bindings, recompile, and re-verify before failing.
        if let Some(ref cand) = best {
            if !cand.verification.passed {
                if let Some(pruned) = self.try_prune_dead_optional_bindings(
                    cand,
                    verify_profile,
                    samples,
                    holdout_samples,
                    contract,
                    initial_prior_ir,
                ) {
                    best = Some(pruned);
                }
            }
        }

        (
            best,
            last_synth_error,
            rounds_attempted,
            total_usage,
            won_by_offline_seed,
        )
    }

    /// Run a `$0` offline deterministic pass to produce a verified baseline seed IR for LLM
    /// refinement. Returns `Some(seed)` only when offline classifies cleanly into at least one
    /// non-Base OCSF class with G1-G3 passing and `>= 30%` entity coverage.
    #[allow(clippy::too_many_arguments)]
    fn run_offline_seed_pass(
        &self,
        synth_profile: &FeedProfile,
        verify_profile: &FeedProfile,
        samples: &[String],
        holdout_samples: &[String],
        source_hint: Option<&str>,
        active_version: &str,
        contract: &OcsfContract,
    ) -> Option<CandidateAttempt> {
        let mut ir = crate::deterministic_synth::synthesize_ir_deterministic(
            synth_profile,
            source_hint,
            None,
            &[],
        )
        .ok()?;
        ir.ocsf_version = active_version.to_string();
        if source_hint.is_none() && self.custom_compiler.is_none() {
            ensure_unhinted_forged_identity(&mut ir, verify_profile);
        }
        crate::ir_normalize::normalize_ir_with_profile(&mut ir, contract, source_hint, verify_profile);
        if ir.validate_static().is_err() {
            return None;
        }
        if !ir.router.branches.iter().any(|b| b.class_uid != 0) {
            return None;
        }
        let parser_vrl = self.compile_ir(&ir, contract).ok()?;
        let (verification, sample_outputs) = verify_parser_with_contract_holdout_and_outputs(
            verify_profile,
            &ir,
            &parser_vrl,
            samples,
            holdout_samples,
            self.config.min_entity_coverage,
            contract,
        );
        if verification.gate1_compile_ok
            && verification.gate2_runtime_ok
            && verification.gate3_contract_ok
            && verification.entity_coverage_score >= 0.30
        {
            Some(CandidateAttempt {
                ir,
                parser_vrl,
                verification,
                sample_outputs,
            })
        } else {
            None
        }
    }

    /// Monotonic post-pass for LLM candidates: backfills any valid same-class bindings from the
    /// offline seed that the LLM dropped AND applies the Layer-2 OCSF 1.10.0 contract auto-binder.
    /// Keeps the augmented candidate strictly if and only if it improves `candidate_rank`.
    #[allow(clippy::too_many_arguments)]
    fn try_augment_llm_candidate(
        &self,
        raw: CandidateAttempt,
        offline_seed_ir: Option<&OcsfParserIr>,
        synth_profile: &FeedProfile,
        verify_profile: &FeedProfile,
        samples: &[String],
        holdout_samples: &[String],
        source_hint: Option<&str>,
        contract: &OcsfContract,
        initial_prior_ir: Option<&OcsfParserIr>,
    ) -> CandidateAttempt {
        let mut aug_ir = raw.ir.clone();
        let mut added = 0usize;
        if let Some(seed_ir) = offline_seed_ir {
            added = added.saturating_add(backfill_same_class_bindings_from_seed(
                &mut aug_ir,
                seed_ir,
                synth_profile,
            ));
        }
        added = added.saturating_add(
            crate::contract_binder::augment_ir_with_contract_binder(
                &mut aug_ir,
                synth_profile,
                contract,
            ),
        );
        if added == 0 {
            return raw;
        }
        for b in &mut aug_ir.router.branches {
            crate::ir::rewrite_single_scalar_constant_arrays_branch(b);
        }
        crate::ir_normalize::normalize_ir_with_profile(&mut aug_ir, contract, source_hint, verify_profile);
        if aug_ir.validate_static().is_err() {
            return raw;
        }
        let Ok(aug_vrl) = self.compile_ir(&aug_ir, contract) else {
            return raw;
        };
        let (mut aug_verif, aug_outputs) = verify_parser_with_contract_holdout_and_outputs(
            verify_profile,
            &aug_ir,
            &aug_vrl,
            samples,
            holdout_samples,
            self.config.min_entity_coverage,
            contract,
        );
        if let Some(pir) = initial_prior_ir {
            crate::verifier::exempt_inherited_branches(
                &mut aug_verif,
                &aug_ir,
                pir,
                contract,
                samples,
            );
        }
        if candidate_rank(&aug_verif) > candidate_rank(&raw.verification) {
            CandidateAttempt {
                ir: aug_ir,
                parser_vrl: aug_vrl,
                verification: aug_verif,
                sample_outputs: aug_outputs,
            }
        } else {
            raw
        }
    }

    /// Deterministically prune 100%-null optional bindings when `candidate` failed ONLY
    /// `SEM006_SILENT_NULL` on non-required OCSF attributes, then recompile and re-verify.
    /// Never prunes any binding inherited from `initial_prior_ir`.
    fn try_prune_dead_optional_bindings(
        &self,
        candidate: &CandidateAttempt,
        profile: &FeedProfile,
        samples: &[String],
        holdout_samples: &[String],
        contract: &OcsfContract,
        initial_prior_ir: Option<&OcsfParserIr>,
    ) -> Option<CandidateAttempt> {
        let verif = &candidate.verification;
        if verif.passed
            || !verif.gate1_compile_ok
            || !verif.gate2_runtime_ok
            || !verif.gate3_contract_ok
            || !verif.gate5_coverage_ok
            || verif.errors.is_empty()
            || !verif.errors.iter().all(|d| d.code == "SEM006_SILENT_NULL")
        {
            return None;
        }

        let mut targets: Vec<(Option<String>, String)> = Vec::new();
        for diag in &verif.errors {
            let attr = diag.attribute_path.trim();
            if attr.is_empty() {
                continue;
            }
            let branch_name = parse_sem006_branch_name(&diag.message);
            targets.push((branch_name, attr.to_string()));
        }
        if targets.is_empty() {
            return None;
        }

        let mut pruned_ir = candidate.ir.clone();
        let mut removed = 0usize;
        for branch in &mut pruned_ir.router.branches {
            let before = branch.bindings.len();
            branch.bindings.retain(|b| {
                let flagged = targets.iter().any(|(bname, attr)| {
                    attr == &b.target_path
                        && bname.as_deref().is_none_or(|bn| bn == branch.name)
                });
                if !flagged {
                    return true;
                }
                // Additive invariant: never prune a binding inherited from `initial_prior_ir`.
                if let Some(pir) = initial_prior_ir {
                    let inherited_binding = pir.router.branches.iter().any(|pb| {
                        (pb.name == branch.name || pb.class_uid == branch.class_uid)
                            && pb.bindings.iter().any(|pbind| pbind.target_path == b.target_path)
                    });
                    if inherited_binding {
                        return true;
                    }
                }
                let canon = crate::vrl_compiler::canonicalize_target_path(
                    contract,
                    branch.class_uid,
                    &b.target_path,
                )
                .unwrap_or(b.target_path.as_str());
                // Never prune bindings required by the OCSF contract for this branch's class_uid.
                contract.is_path_required(branch.class_uid, &b.target_path)
                    || contract.is_path_required(branch.class_uid, canon)
            });
            removed += before.saturating_sub(branch.bindings.len());
        }

        if removed == 0 {
            return None;
        }

        let pruned_vrl = self.compile_ir(&pruned_ir, contract).ok()?;
        let (mut pruned_verif, pruned_outputs) = verify_parser_with_contract_holdout_and_outputs(
            profile,
            &pruned_ir,
            &pruned_vrl,
            samples,
            holdout_samples,
            self.config.min_entity_coverage,
            contract,
        );
        if let Some(pir) = initial_prior_ir {
            crate::verifier::exempt_inherited_branches(
                &mut pruned_verif,
                &pruned_ir,
                pir,
                contract,
                samples,
            );
        }

        if pruned_verif.passed || candidate_rank(&pruned_verif) > candidate_rank(verif) {
            Some(CandidateAttempt {
                ir: pruned_ir,
                parser_vrl: pruned_vrl,
                verification: pruned_verif,
                sample_outputs: pruned_outputs,
            })
        } else {
            None
        }
    }

    /// Golden-Sample Schema-Drift Auto-Repair:
    /// 1. Parses `existing_yaml` to extract historical golden `samples:` + `expect.class_uid`.
    /// 2. Synthesizes candidate `v2` over `[historical_golden_raws ∪ drifted_samples]`.
    /// 3. **HARD REGRESSION GATES**:
    ///    - 100% `expect.class_uid` + `expect.activity_id` + active OCSF contract match on every golden sample.
    ///    - Field-coverage retention gate: v2 must retain >= 90% of v1's mapped OCSF leaf fields
    ///      (dropping > 10% blocks promotion!).
    pub async fn repair_on_drift(
        &self,
        existing_yaml: &str,
        drifted_samples: &[String],
    ) -> Result<DriftRepairResult> {
        self.repair_on_drift_with_prior_ir(existing_yaml, drifted_samples, None)
            .await
    }

    /// Variant of [`Self::repair_on_drift`] passing `prior_ir` into Round-1 synthesis so v2
    /// extends v1's mappings instead of starting blind and dropping fields.
    /// Remove conditional branches with new routing that no sample or golden reaches (never ones
    /// whose routing the verified prior IR already had),
    /// recompile and re-verify; keep the result only if verification does not get worse.
    fn prune_dead_synthesized_branches(
        &self,
        artifact: &mut ForgeArtifact,
        prior: &OcsfParserIr,
        samples: &[String],
        contract: &OcsfContract,
    ) {
        if !artifact.verification.errors.iter().any(|d| d.code == "IR_BRANCH_UNEXERCISED") {
            return;
        }
        let Some((_, dead)) = crate::verifier::unexercised_branch_indices(
            &artifact.ir,
            contract,
            samples,
            |b| crate::verifier::branch_originates_from_prior(b, &artifact.ir, prior),
        ) else {
            return;
        };
        if dead.is_empty() || dead.len() >= artifact.ir.router.branches.len() {
            return;
        }
        let mut ir = artifact.ir.clone();
        for &i in dead.iter().rev() {
            ir.router.branches.remove(i);
        }
        let Ok(vrl) = crate::vrl_compiler::compile_own_ir(&ir, contract) else {
            return;
        };
        let (mut verif, _) = verify_parser_with_contract_and_outputs(
            &artifact.profile,
            &ir,
            &vrl,
            samples,
            self.config.min_entity_coverage,
            contract,
        );
        crate::verifier::exempt_inherited_branches(&mut verif, &ir, prior, contract, samples);
        if verif.errors.len() > artifact.verification.errors.len() {
            return;
        }
        let Ok(yaml) = crate::vrl_compiler::render_parser_yaml(&ir, &vrl) else {
            return;
        };
        tracing::info!(pruned = dead.len(), "drift repair dropped shadowed synthesized branches");
        artifact.ir = ir;
        artifact.parser_vrl = vrl;
        artifact.parser_yaml = yaml;
        artifact.verification = verif;
    }

    pub async fn repair_on_drift_with_prior_ir(
        &self,
        existing_yaml: &str,
        drifted_samples: &[String],
        prior_ir: Option<&OcsfParserIr>,
    ) -> Result<DriftRepairResult> {
        let parsed = parse_parser_yaml(existing_yaml)?;
        let effective_prior_ir = prior_ir.or(parsed.ir.as_ref());
        // Union golden samples from `existing_yaml` (`samples:`) AND `effective_prior_ir.golden_samples`
        // (deduplicated by `raw`, preserving YAML goldens first) so every historical golden is gated.
        let mut golden = parsed.golden_samples;
        if let Some(pir) = effective_prior_ir {
            let mut seen_g: BTreeSet<String> = golden.iter().map(|g| g.raw.clone()).collect();
            for g in &pir.golden_samples {
                if !g.raw.trim().is_empty() && seen_g.insert(g.raw.clone()) {
                    golden.push(g.clone());
                }
            }
        }
        let golden_total = golden.len();

        // Guard against blind offline from-scratch synthesis replacing a hand-written built-in or
        // custom parser that lacks declarative `ir:`. Deterministic offline synthesis cannot inspect
        // hand-written VRL semantics (e.g. API Activity 6003 vs HTTP Activity 4002) and reliably
        // causes severe v1 field-retention regressions while burning ingest/jobs CPU. Require either
        // a declarative `ir:` (for incremental/structured repair) or an AI-assisted backend (meloD).
        let backend_lc = self.backend.name().trim().to_ascii_lowercase();
        let is_offline_only = backend_lc == "deterministic-offline" || backend_lc == "offline";
        if effective_prior_ir.is_none() && is_offline_only {
            let mut regression_errors = Vec::new();
            if golden.is_empty() {
                regression_errors.push(
                    "existing parser defines 0 golden regression samples; refusing blind drift repair promotion (fail-closed)"
                        .to_string(),
                );
            }
            let block_msg = "blind offline from-scratch drift repair is blocked for hand-written parsers lacking declarative `ir:`; enable AI (meloD) or supply declarative IR for structured incremental repair".to_string();
            regression_errors.push(block_msg.clone());
            let contract = self.active_contract();
            let ocsf_version = parsed
                .ocsf_version
                .clone()
                .unwrap_or_else(|| contract.version().to_string());
            let source_type = parsed
                .source_type
                .clone()
                .unwrap_or_else(|| parsed.name.strip_suffix("_ocsf").unwrap_or(&parsed.name).to_string());
            let mut verification = VerificationReport::default();
            verification.errors.push(Diagnostic {
                gate: "gate0_guard".to_string(),
                code: "OFFLINE_BLIND_BUILTIN_REPAIR_BLOCKED".to_string(),
                attribute_path: "$ir".to_string(),
                message: block_msg,
                suggestion: Some(
                    "Enable AI-assisted auto-heal (meloD) or repair via a parser carrying declarative `ir:`."
                        .to_string(),
                ),
            });
            let profile = crate::profiler::profile_samples(drifted_samples);
            let empty_ir = OcsfParserIr {
                parser_name: parsed.name.clone(),
                source_type: source_type.clone(),
                vendor_name: String::new(),
                product_name: String::new(),
                ocsf_version: ocsf_version.clone(),
                framing: crate::ir::FramingSpec {
                    envelope: profile.envelope.clone(),
                    format: profile.format.clone(),
                    regex_templates: Vec::new(),
                },
                router: crate::ir::RouterSpec {
                    discriminator_path: None,
                    discriminator_normalize: None,
                    branches: Vec::new(),
                },
                golden_samples: golden,
            };
            return Ok(DriftRepairResult {
                artifact: ForgeArtifact {
                    parser_name: parsed.name,
                    source_type,
                    ocsf_version,
                    ir: empty_ir,
                    parser_vrl: parsed.parser_vrl,
                    parser_yaml: existing_yaml.to_string(),
                    verification,
                    rounds_used: 0,
                    backend_used: self.backend.name().to_string(),
                    profile,
                    token_usage: crate::types::TokenUsage::default(),
                    shards_synthesized: 0,
                    distinct_ocsf_paths_mapped: 0,
                    additive_summary: None,
                },
                golden_total,
                golden_passed: 0,
                promotion_allowed: false,
                regression_errors,
                v1_field_retention_ratio: 1.0,
                dropped_v1_fields: Vec::new(),
                branches_before: 0,
                branches_after: 0,
                branches_added: 0,
                branches_updated: 0,
                fields_added: 0,
            });
        }

        // Deterministically build, compile, 5-Gate verify, and render a native-OCSF pass-through
        // normalizer when >= 80% of valid JSON samples are already native OCSF events.
        let _ = ();
        let mut v1_mapped_fields: BTreeSet<String> = BTreeSet::new();
        let mut v1_critical_values: Vec<BTreeMap<String, String>> = vec![BTreeMap::new(); golden_total];
        // Wave 6C (B5): every mapped leaf value v1 produced on each golden, not only the
        // critical identity paths, so a silent value change anywhere is caught.
        let mut v1_leaf_values: Vec<BTreeMap<String, Vec<String>>> = vec![BTreeMap::new(); golden_total];
        let mut v1_drift_parsed_ok = 0usize;
        let mut v1_drift_total = 0usize;
        // Set when a limit kept v1 from running on some sample: then nobody can say what v2 lost.
        let mut v1_not_checked: Option<String> = None;
        match compile_vrl_checked(&parsed.parser_vrl) {
            Err(CompileError::Rejected(_)) => {}
            Err(CompileError::NotChecked(error)) => v1_not_checked = Some(error),
            Ok(v1_compiled) => {
                for (idx, g) in golden.iter().enumerate() {
                    if let Ok(v1_out) = execute_vrl_on_sample(&v1_compiled, &g.raw) {
                        collect_mapped_ocsf_leaf_paths(&v1_out, "", &mut v1_mapped_fields);
                        v1_critical_values[idx] = extract_critical_golden_values(&v1_out);
                        v1_leaf_values[idx] = collect_mapped_ocsf_leaf_values(&v1_out);
                    }
                }
                for s in drifted_samples {
                    if s.trim().is_empty() {
                        continue;
                    }
                    v1_drift_total += 1;
                    if let Ok(v1_out) = execute_vrl_on_sample(&v1_compiled, s) {
                        let uid = extract_u32(&v1_out, "class_uid").unwrap_or(0);
                        if uid > 0 && !crate::verifier::has_truthy_parse_fallback(&v1_out) {
                            v1_drift_parsed_ok += 1;
                        }
                    }
                }
                v1_not_checked = v1_compiled.stopped();
            }
        }
        let v1_drift_parsed_ratio = if v1_drift_total == 0 {
            1.0
        } else {
            v1_drift_parsed_ok as f64 / v1_drift_total as f64
        };
        if v1_mapped_fields.is_empty() {
            if let Some(pir) = effective_prior_ir {
                for branch in &pir.router.branches {
                    for b in &branch.bindings {
                        if !b.target_path.starts_with("unmapped.") {
                            v1_mapped_fields.insert(b.target_path.clone());
                        }
                    }
                }
            }
        }

        // Combine historical golden raws + newly drifted samples (deduplicated, order-preserving).
        let mut combined = Vec::with_capacity(golden.len() + drifted_samples.len());
        let mut seen = BTreeSet::new();
        for g in &golden {
            if seen.insert(g.raw.clone()) {
                combined.push(g.raw.clone());
            }
        }
        for s in drifted_samples {
            if !s.trim().is_empty() && seen.insert(s.clone()) {
                combined.push(s.clone());
            }
        }

        let contract = self.active_contract();
        let active_version = contract.version().to_string();

        // NAN-6222: When a degraded (< 80% parsed) existing non-NativeOcsf parser (e.g.
        // `ops_platform_audit_ocsf` with hardcoded `_disc_routes`) is receiving native OCSF
        // payloads, replace the broken hardcoded route table deterministically with the
        // native-OCSF pass-through normalizer (bypassing `merge_additive_ir` preservation of the
        // broken hardcoded routes while still gating all golden samples on `class_uid > 0` and
        // valid OCSF contract compliance).
        //
        // P2-5: Gate on BOTH the combined (golden + drifted) corpus AND all existing goldens
        // being native OCSF so a mixed non-OCSF + native-OCSF feed NEVER discards its non-OCSF
        // golden branches and instead runs normal split-path additive repair.
        let goldens_are_native_ocsf = golden.is_empty()
            || golden
                .iter()
                .all(|g| crate::native_ocsf::is_native_ocsf_sample_str(&g.raw));
        let is_native_ocsf_drift = goldens_are_native_ocsf
            && crate::native_ocsf::detect_native_ocsf_samples(&combined);
        let native_ocsf_upgrade = is_native_ocsf_drift
            && effective_prior_ir.is_none_or(|pir| {
                !matches!(pir.framing.format, crate::types::DetectedFormat::NativeOcsf)
            })
            && v1_drift_parsed_ratio < 0.80;

        let prior_all_base = effective_prior_ir.is_some_and(|pir| {
            !pir.router.branches.is_empty() && pir.router.branches.iter().all(|b| b.class_uid == 0)
        });
        let base_upgrade_diags: Vec<Diagnostic> = if prior_all_base {
            vec![Diagnostic {
                gate: "gate5_coverage".to_string(),
                code: "STRUCTURED_APP_MAPPED_TO_BASE".to_string(),
                attribute_path: "class_uid".to_string(),
                message: "Existing parser routes events to Base Event (class_uid=0); upgrade to a concrete non-zero OCSF class.".to_string(),
                suggestion: Some(
                    "Do not map structured application/worker/container events to class_uid 0 (Base Event); choose the closest concrete OCSF class such as 6002 Application Lifecycle, 6003 API Activity, or 4002 HTTP Activity."
                        .to_string(),
                ),
            }]
        } else {
            Vec::new()
        };

        // Split-Path Incremental Additive Evolution (NAN-6206):
        // When `effective_prior_ir` has >= 1 branch and an explicit `discriminator_path`, partition
        // incoming `drifted_samples` into:
        //   1. `unseen_shape_samples` (matching NO explicit branch or hitting router fallback) ->
        //      synthesized in shards of `shard_batch_size` and merged additively into `prior_ir`.
        //   2. `drifted_existing_by_branch[b_i]` (matching an existing branch `b_i` that failed
        //      OCSF or gained novel vendor fields) -> each affected branch synthesized in isolation
        //      (tiny prompt, zero exposure of unrelated branches) and merged via `merge_additive_ir`.
        // Mixed batches execute both paths seamlessly; single-branch (`discriminator_path == None`)
        // upgrades fall through to `forge_with_prior_ir` with the hard post-synthesis invariant.
        let mut artifact = if native_ocsf_upgrade {
            let combined_profile = crate::profiler::profile_samples(&combined);
            self.forge_native_ocsf_passthrough(
                &combined,
                &combined_profile,
                parsed.source_type.as_deref(),
                &active_version,
                contract,
                None,
                Some(&parsed.name),
            )?
        } else if let Some(pir) = effective_prior_ir {
            if !prior_all_base {
                if let Some(partition) = partition_drift_samples_against_prior_ir(
                    pir,
                    &parsed.parser_vrl,
                    &golden,
                    drifted_samples,
                    contract,
                ) {
                    self.forge_split_path_drift(
                        pir,
                        &partition,
                        &combined,
                        parsed.source_type.as_deref(),
                        contract,
                    )
                    .await?
                } else {
                    self.forge_with_prior_ir(
                        &combined,
                        parsed.source_type.as_deref(),
                        effective_prior_ir,
                        &base_upgrade_diags,
                    )
                    .await?
                }
            } else {
                self.forge_with_prior_ir(
                    &combined,
                    parsed.source_type.as_deref(),
                    effective_prior_ir,
                    &base_upgrade_diags,
                )
                .await?
            }
        } else {
            self.forge_with_prior_ir(&combined, parsed.source_type.as_deref(), None, &[])
                .await?
        };

        // Round 3 #5: v1 branches kept unchanged were verified with v1; only new or changed
        // branches need drift-sample coverage. A new branch no drift sample reaches is shadowed
        // by an earlier one (dead code from the synthesizer): drop it and re-verify.
        if !native_ocsf_upgrade {
            if let Some(pir) = effective_prior_ir {
                crate::verifier::exempt_inherited_branches(
                    &mut artifact.verification,
                    &artifact.ir,
                    pir,
                    contract,
                    &combined,
                );
                self.prune_dead_synthesized_branches(&mut artifact, pir, &combined, contract);
            }
        }

        // HARD REGRESSION GATE over every historical golden sample + v1 field-coverage retention
        let mut golden_passed = 0usize;
        let mut regression_errors = Vec::new();
        let mut v2_mapped_fields: BTreeSet<String> = BTreeSet::new();

        // Fail closed when repairing an existing parser with 0 goldens (Wave 6C, B5: also when it
        // has no stored IR; without goldens nothing proves v2 still parses what v1 parsed).
        if golden_total == 0 {
            regression_errors.push(
                "drift repair refused: existing parser has 0 golden regression samples (fail-closed; supply golden samples before promoting repair)"
                    .to_string(),
            );
        }

        if let Some(error) = v1_not_checked {
            regression_errors.push(format!(
                "drift repair refused: the existing parser did not run on every sample ({error}); retry"
            ));
        }

        let mut golden_upgraded_from_base = 0usize;
        let mut upgraded_golden_indices: BTreeSet<usize> = BTreeSet::new();
        let mut upgraded_goldens: Vec<GoldenSample> = Vec::new();
        match compile_vrl_shared(&artifact.parser_vrl) {
            Err(compile_err) => {
                regression_errors.push(format!(
                    "repaired v2 VRL failed safe compilation during golden regression gate: {compile_err}"
                ));
            }
            Ok(compiled) => {
                for (idx, g) in golden.iter().enumerate() {
                    match execute_vrl_on_sample(&compiled, &g.raw) {
                        Err(run_err) => {
                            regression_errors.push(format!(
                                "golden[{idx}] runtime error (expected class_uid={}): {run_err}",
                                g.expect_class_uid
                            ));
                        }
                        Ok(out) => {
                            collect_mapped_ocsf_leaf_paths(&out, "", &mut v2_mapped_fields);
                            let actual_uid = extract_u32(&out, "class_uid");
                            let validation = contract.validate_event(&out);
                            let contract_ok = validation.valid && validation.errors.is_empty();
                            let golden_is_native_ocsf = native_ocsf_upgrade
                                && serde_json::from_str::<JsonValue>(g.raw.trim())
                                    .ok()
                                    .and_then(|v| v.as_object().cloned())
                                    .is_some_and(|obj| {
                                        crate::native_ocsf::is_native_ocsf_json_object(&obj)
                                    });
                            let upgraded_from_base = g.expect_class_uid == 0
                                && actual_uid.is_some_and(|u| u > 0)
                                && contract_ok;
                            let actual_activity = extract_u32(&out, "activity_id");
                            if upgraded_from_base {
                                golden_upgraded_from_base += 1;
                                upgraded_golden_indices.insert(idx);
                                if let Some(new_uid) = actual_uid {
                                    upgraded_goldens.push(GoldenSample {
                                        raw: g.raw.clone(),
                                        expect_class_uid: new_uid,
                                        expect_activity_id: actual_activity,
                                    });
                                }
                            }
                            let class_ok = if golden_is_native_ocsf {
                                actual_uid.is_some_and(|u| u > 0)
                            } else if upgraded_from_base {
                                true
                            } else {
                                actual_uid == Some(g.expect_class_uid)
                            };
                            let activity_ok = if golden_is_native_ocsf || upgraded_from_base {
                                true
                            } else {
                                match g.expect_activity_id {
                                    Some(expected_act) => actual_activity == Some(expected_act),
                                    None => true,
                                }
                            };

                            // Critical field-value stability check (e.g. src_endpoint.ip,
                            // dst_endpoint.ip, actor.user.name, user.name must not swap or drop).
                            let mut value_diffs = Vec::new();
                            if !golden_is_native_ocsf && !upgraded_from_base {
                                let v2_critical = extract_critical_golden_values(&out);
                                if let Some(v1_vals) = v1_critical_values.get(idx) {
                                    for (path, expected_val) in v1_vals {
                                        match v2_critical.get(path) {
                                            Some(actual_val)
                                                if actual_val.eq_ignore_ascii_case(expected_val) =>
                                            {
                                            }
                                            actual => {
                                                value_diffs.push(format!(
                                                    "critical field `{path}` drifted: v1={expected_val:?}, v2={actual:?}"
                                                ));
                                            }
                                        }
                                    }
                                }
                                // Wave 6C (B5): any other mapped leaf whose v1 value is evidence from
                                // the raw golden line must keep that value in v2 (a path v2 drops is
                                // judged by the field-coverage gate below). A value v1 computed (a
                                // parsed time, an enum, a constant) may change: the repair can fix it.
                                if let Some(v1_vals) = v1_leaf_values.get(idx) {
                                    let v2_vals = collect_mapped_ocsf_leaf_values(&out);
                                    let raw_lc = g.raw.to_ascii_lowercase();
                                    for (path, before) in v1_vals {
                                        if CRITICAL_GOLDEN_STABILITY_PATHS.contains(&path.as_str()) {
                                            continue; // already compared above
                                        }
                                        if !golden_values_have_raw_evidence(&raw_lc, before) {
                                            continue;
                                        }
                                        if let Some(after) = v2_vals.get(path) {
                                            if before != after {
                                                value_diffs.push(format!(
                                                    "field `{path}` changed: v1={before:?}, v2={after:?}"
                                                ));
                                            }
                                        }
                                    }
                                }
                            }
                            let critical_values_ok = value_diffs.is_empty();

                            if class_ok && activity_ok && contract_ok && critical_values_ok {
                                golden_passed += 1;
                            } else {
                                let mut reasons = Vec::new();
                                if !class_ok {
                                    reasons.push(format!(
                                        "expected class_uid={}, got {:?}",
                                        g.expect_class_uid, actual_uid
                                    ));
                                }
                                if !activity_ok {
                                    reasons.push(format!(
                                        "expected activity_id={:?}, got {:?}",
                                        g.expect_activity_id, actual_activity
                                    ));
                                }
                                if !contract_ok {
                                    let errs: Vec<String> = validation
                                        .errors
                                        .iter()
                                        .take(3)
                                        .map(|e| format!("{}:{}", e.code, e.attribute_path))
                                        .collect();
                                    reasons.push(format!(
                                        "OCSF {} contract failed ({})",
                                        contract.version(),
                                        errs.join(", ")
                                    ));
                                }
                                reasons.extend(value_diffs);
                                regression_errors.push(format!(
                                    "golden[{idx}] regression: {}",
                                    reasons.join("; ")
                                ));
                            }
                        }
                    }
                }
            }
        }

        // Fallback static binding comparison if there were no golden samples to execute.
        if golden.is_empty() && v2_mapped_fields.is_empty() {
            for branch in &artifact.ir.router.branches {
                for b in &branch.bindings {
                    if !b.target_path.starts_with("unmapped.") {
                        v2_mapped_fields.insert(b.target_path.clone());
                    }
                }
            }
        }

        // Field-coverage regression gate: block promotion if v2 drops > 10% of v1 mapped fields.
        let dropped_v1_fields: Vec<String> = v1_mapped_fields
            .difference(&v2_mapped_fields)
            .cloned()
            .collect();
        let v1_field_retention_ratio = if v1_mapped_fields.is_empty() {
            1.0
        } else {
            let retained = v1_mapped_fields
                .len()
                .saturating_sub(dropped_v1_fields.len());
            retained as f64 / v1_mapped_fields.len() as f64
        };
        let all_goldens_upgraded_from_base =
            golden_total > 0 && golden_upgraded_from_base == golden_total;
        let skip_v1_retention_gate = native_ocsf_upgrade || all_goldens_upgraded_from_base;
        let drop_ratio = 1.0 - v1_field_retention_ratio;
        if !skip_v1_retention_gate
            && !v1_mapped_fields.is_empty()
            && drop_ratio > MAX_V1_FIELD_DROP_RATIO + 1e-9
        {
            let preview: Vec<&str> = dropped_v1_fields
                .iter()
                .take(12)
                .map(String::as_str)
                .collect();
            regression_errors.push(format!(
                "field-coverage regression: v2 retained {:.1}% ({}/{}) of v1 mapped OCSF fields (dropped {:.1}% > {:.1}% max); dropped: [{}]",
                v1_field_retention_ratio * 100.0,
                v1_mapped_fields
                    .len()
                    .saturating_sub(dropped_v1_fields.len()),
                v1_mapped_fields.len(),
                drop_ratio * 100.0,
                MAX_V1_FIELD_DROP_RATIO * 100.0,
                preview.join(", ")
            ));
        }

        // Preserve historical golden samples alongside newly stratified drifted golden samples,
        // sanitizing, re-validating, and bounding to MAX_EMBEDDED_GOLDEN_CAP (256) / 256 KiB
        // via branch-stratified selection (Fable R1 P1-2).
        let mut existing_goldens = std::mem::take(&mut artifact.ir.golden_samples);
        if !upgraded_goldens.is_empty() {
            // Ensure every prior `expect_class_uid == 0` golden that cleanly upgraded to a
            // concrete OCSF class (`class_uid > 0`) is preserved with its verified new class &
            // activity expectation, even when stratified clustering picked a sibling sample first.
            let mut seen_existing: BTreeSet<String> =
                existing_goldens.iter().map(|g| g.raw.clone()).collect();
            for ug in upgraded_goldens {
                if seen_existing.insert(ug.raw.clone()) {
                    existing_goldens.push(ug);
                }
            }
        }
        let retained_prior_goldens: Vec<GoldenSample> =
            if native_ocsf_upgrade || all_goldens_upgraded_from_base {
                Vec::new()
            } else {
                golden
                    .iter()
                    .enumerate()
                    .filter(|(idx, _)| !upgraded_golden_indices.contains(idx))
                    .map(|(_, g)| g.clone())
                    .collect()
            };
        artifact.ir.golden_samples = finalize_bounded_golden_samples(
            &artifact.ir,
            &artifact.parser_vrl,
            contract,
            &retained_prior_goldens,
            existing_goldens,
        );
        if let Ok(rendered) =
            crate::vrl_compiler::render_parser_yaml(&artifact.ir, &artifact.parser_vrl)
        {
            artifact.parser_yaml = rendered;
        }

        let evolution_summary = compute_additive_evolution_summary(effective_prior_ir, &artifact.ir);
        artifact.additive_summary = Some(evolution_summary.clone());

        let promotion_allowed = golden_passed == golden_total
            && artifact.verification.passed
            && regression_errors.is_empty();

        Ok(DriftRepairResult {
            artifact,
            golden_total,
            golden_passed,
            promotion_allowed,
            regression_errors,
            v1_field_retention_ratio,
            dropped_v1_fields,
            branches_before: evolution_summary.branches_before,
            branches_after: evolution_summary.branches_after,
            branches_added: evolution_summary.branches_added,
            branches_updated: evolution_summary.branches_updated,
            fields_added: evolution_summary.fields_added,
        })
    }

    /// Synthesize ONLY the newly unseen discriminator sub-clusters (sharded if `> shard_batch_size`)
    /// into a standalone delta IR anchored to its owned discriminator values.
    async fn synthesize_unseen_delta_ir(
        &self,
        prior_ir: &OcsfParserIr,
        disc_path: &[String],
        unseen_samples: &[String],
        source_hint: Option<&str>,
        contract: &OcsfContract,
    ) -> Result<(OcsfParserIr, usize, usize, String, TokenUsage)> {
        let active_version = contract.version().to_string();
        let delta_profile = build_discriminator_partitioned_profile(
            unseen_samples,
            disc_path,
            prior_ir.router.discriminator_normalize.as_ref(),
            Some(&prior_ir.framing.format),
        );
        let batch_size = self.config.shard_batch_size.max(1);

        if delta_profile.sub_clusters.len() > batch_size {
            let (ir, plans, _shard_irs, rounds, backend_label, usage) = self
                .synthesize_sharded_ir_only(
                    &delta_profile,
                    unseen_samples,
                    source_hint,
                    &active_version,
                )
                .await?;
            Ok((ir, plans.len(), rounds, backend_label, usage))
        } else {
            let grounding_cards = collect_top_grounding_cards(&delta_profile, contract);
            let (winner_opt, last_err, rounds, backend_label, usage) = self
                .run_scope_with_escalation(
                    &delta_profile,
                    &delta_profile,
                    &grounding_cards,
                    unseen_samples,
                    &[],
                    source_hint,
                    &active_version,
                    contract,
                    None,
                    &[],
                )
                .await;
            let mut ir = match winner_opt {
                Some(c) => c.ir,
                None => {
                    return Err(last_err.unwrap_or_else(|| {
                        anyhow!("delta drift synthesis failed across all CEGIS rounds")
                    }));
                }
            };
            let delta_vals: Vec<String> = delta_profile
                .sub_clusters
                .iter()
                .filter_map(|c| c.discriminator_value.clone())
                .collect();
            anchor_shard_ir_to_discriminator_values(
                &mut ir,
                disc_path,
                prior_ir.router.discriminator_normalize.as_ref(),
                &delta_vals,
            );
            Ok((ir, 1usize, rounds, backend_label, usage))
        }
    }

    /// Synthesize ONLY a single affected existing branch `b_idx` in isolation (passing ONLY `b_i`
    /// + `b_i`'s prior goldens + `branch_drift_samples`) so unrelated branches are never exposed
    /// or risked, then anchor its routing and augment newly added vendor fields cleanly.
    #[allow(clippy::too_many_arguments)]
    async fn synthesize_single_existing_branch_evolution(
        &self,
        working_ir: &OcsfParserIr,
        b_idx: usize,
        disc_path: &[String],
        prior_branch_goldens: &[String],
        branch_drift_samples: &[String],
        source_hint: Option<&str>,
        contract: &OcsfContract,
    ) -> Result<(OcsfParserIr, bool, usize, String, TokenUsage)> {
        let active_version = contract.version().to_string();
        let target_branch = working_ir.router.branches[b_idx].clone();

        // Focused single-branch prior IR (tiny prompt, zero exposure of unrelated branches).
        let mut mini_prior_ir = working_ir.clone();
        mini_prior_ir.router.branches = vec![target_branch.clone()];
        let golden_set: BTreeSet<&str> = prior_branch_goldens.iter().map(String::as_str).collect();
        mini_prior_ir
            .golden_samples
            .retain(|g| golden_set.contains(g.raw.as_str()));

        let mut branch_combined = Vec::with_capacity(prior_branch_goldens.len() + branch_drift_samples.len());
        let mut seen = BTreeSet::new();
        for g in prior_branch_goldens {
            if seen.insert(g.clone()) {
                branch_combined.push(g.clone());
            }
        }
        for s in branch_drift_samples {
            if !s.trim().is_empty() && seen.insert(s.clone()) {
                branch_combined.push(s.clone());
            }
        }

        // Profile ONLY `branch_drift_samples` for synthesis so newly added vendor fields have 0%
        // null rate, while verifying over `branch_combined` (prior goldens ∪ drift samples).
        let synth_profile = build_discriminator_partitioned_profile(
            branch_drift_samples,
            disc_path,
            working_ir.router.discriminator_normalize.as_ref(),
            Some(&working_ir.framing.format),
        );
        let verify_profile = build_discriminator_partitioned_profile(
            &branch_combined,
            disc_path,
            working_ir.router.discriminator_normalize.as_ref(),
            Some(&working_ir.framing.format),
        );

        let mut grounding_cards = Vec::new();
        if target_branch.class_uid != 0 {
            let class_fields = collect_feed_fields_for_class(&synth_profile, target_branch.class_uid);
            let card = if class_fields.is_empty() {
                contract.grounding_card(target_branch.class_uid)
            } else {
                contract.grounding_card_for_profile(target_branch.class_uid, &class_fields)
            };
            if let Some(c) = card {
                grounding_cards.push(c);
            }
        }
        for card in collect_top_grounding_cards(&synth_profile, contract) {
            if !grounding_cards.iter().any(|c| c.class_uid == card.class_uid) {
                grounding_cards.push(card);
            }
        }

        let branch_initial_diags: Vec<Diagnostic> = if target_branch.class_uid == 0 {
            vec![Diagnostic {
                gate: "gate5_coverage".to_string(),
                code: "STRUCTURED_APP_MAPPED_TO_BASE".to_string(),
                attribute_path: "class_uid".to_string(),
                message: format!(
                    "Existing branch {:?} routes structured events to Base Event (class_uid=0); upgrade this branch to a concrete non-zero OCSF class.",
                    target_branch.name
                ),
                suggestion: Some(
                    "Do not map structured application/worker/container/agent events to class_uid 0 (Base Event); choose the closest concrete OCSF class such as 6002 Application Lifecycle, 6003 API Activity, or 4002 HTTP Activity."
                        .to_string(),
                ),
            }]
        } else {
            Vec::new()
        };

        let (winner_opt, _last_err, rounds, backend_label, usage) = self
            .run_scope_with_escalation(
                &synth_profile,
                &verify_profile,
                &grounding_cards,
                &branch_combined,
                &[],
                source_hint,
                &active_version,
                contract,
                Some(&mini_prior_ir),
                &branch_initial_diags,
            )
            .await;

        let (mut branch_ir, mut branch_passed, attempt_branches_orig) = match winner_opt {
            Some(attempt) => {
                let orig_branches = attempt.ir.router.branches.clone();
                let passed = attempt.verification.passed;
                (attempt.ir, passed, Some(orig_branches))
            }
            None => (mini_prior_ir.clone(), false, None),
        };

        // Ensure the evolved branch IR remains strictly scoped to `target_branch` so a single-branch
        // evolution can never inject stray branches or mutate another branch's routing.
        // When `target_branch.class_uid == 0` (NAN-6226), prefer an upgraded concrete non-zero
        // OCSF branch (`class_uid > 0`) instead of discarding the upgrade back to class 0!
        branch_ir.router.discriminator_path = working_ir.router.discriminator_path.clone();
        branch_ir.router.discriminator_normalize = working_ir.router.discriminator_normalize.clone();
        let matched_branch = if target_branch.class_uid == 0 {
            branch_ir
                .router
                .branches
                .iter()
                .find(|b| b.class_uid > 0 && b.name == target_branch.name)
                .or_else(|| branch_ir.router.branches.iter().find(|b| b.class_uid > 0))
                .or_else(|| {
                    branch_ir
                        .router
                        .branches
                        .iter()
                        .find(|b| b.class_uid == 0 && b.name == target_branch.name)
                })
                .or_else(|| branch_ir.router.branches.first())
                .cloned()
        } else {
            branch_ir
                .router
                .branches
                .iter()
                .find(|b| b.class_uid == target_branch.class_uid && b.name == target_branch.name)
                .or_else(|| {
                    branch_ir
                        .router
                        .branches
                        .iter()
                        .find(|b| b.class_uid == target_branch.class_uid)
                })
                .cloned()
        };
        let mut scoped_changed = false;
        if let Some(matched) = matched_branch {
            let mut scoped = matched;
            scoped.name = target_branch.name.clone();
            scoped.match_values = target_branch.match_values.clone();
            scoped.match_conditions = target_branch.match_conditions.clone();
            branch_ir.router.branches = vec![scoped];
            scoped_changed = attempt_branches_orig.as_ref() != Some(&branch_ir.router.branches);
        } else {
            branch_ir = mini_prior_ir.clone();
            branch_passed = false;
        }

        // NAN-6230 Fable R1 P1-2: If scoping rewrote branches/routing after the winning attempt,
        // re-verify the exact scoped `branch_ir` over `branch_combined` so `branch_passed` is
        // true iff the returned scoped `branch_ir` actually passes 5-Gate verification.
        if branch_passed && scoped_changed {
            branch_passed = self
                .compile_ir(&branch_ir, contract)
                .ok()
                .map(|vrl| {
                    let (mut verif, _) = verify_parser_with_contract_and_outputs(
                        &verify_profile,
                        &branch_ir,
                        &vrl,
                        &branch_combined,
                        self.config.min_entity_coverage,
                        contract,
                    );
                    crate::verifier::exempt_inherited_branches(
                        &mut verif,
                        &branch_ir,
                        &mini_prior_ir,
                        contract,
                        &branch_combined,
                    );
                    verif.passed
                })
                .unwrap_or(false);
        }

        // Layer-2 contract auto-binding pass on `synth_profile`: catches newly added vendor fields
        // on existing branches even when the synthesizer didn't emit a manual binding for them,
        // accepting the augmentation ONLY when all 5 Gates pass on `branch_combined`.
        let mut aug_ir = branch_ir.clone();
        let aug_added = crate::contract_binder::augment_ir_with_contract_binder(
            &mut aug_ir,
            &synth_profile,
            contract,
        );
        if aug_added > 0 {
            for b in &mut aug_ir.router.branches {
                crate::ir::rewrite_single_scalar_constant_arrays_branch(b);
            }
            crate::ir_normalize::normalize_ir_with_profile(
                &mut aug_ir,
                contract,
                source_hint,
                &verify_profile,
            );
            if let Ok(aug_merged) = merge_additive_ir(&mini_prior_ir, &aug_ir) {
                if let Ok(aug_vrl) = self.compile_ir(&aug_merged, contract) {
                    let (mut aug_verif, _) = verify_parser_with_contract_and_outputs(
                        &verify_profile,
                        &aug_merged,
                        &aug_vrl,
                        &branch_combined,
                        self.config.min_entity_coverage,
                        contract,
                    );
                    crate::verifier::exempt_inherited_branches(
                        &mut aug_verif,
                        &aug_merged,
                        &mini_prior_ir,
                        contract,
                        &branch_combined,
                    );
                    if aug_verif.passed {
                        branch_ir = aug_merged;
                        branch_passed = true;
                    }
                }
            }
        }

        Ok((branch_ir, branch_passed, rounds, backend_label, usage))
    }

    /// Execute Split-Path Incremental Additive Evolution over partitioned `unseen_shape_samples`
    /// and/or `drifted_existing_by_branch`, merging deterministically onto `prior_ir` via
    /// [`merge_additive_ir`] and verifying the unified parser over `combined_samples`.
    async fn forge_split_path_drift(
        &self,
        prior_ir: &OcsfParserIr,
        partition: &SplitDriftPartition,
        combined_samples: &[String],
        source_hint: Option<&str>,
        contract: &OcsfContract,
    ) -> Result<ForgeArtifact> {
        self.forge_split_path_drift_with_branch_cap(
            prior_ir,
            partition,
            combined_samples,
            source_hint,
            contract,
            crate::ir::MAX_FORGE_IR_BRANCHES,
        )
        .await
    }

    async fn forge_split_path_drift_with_branch_cap(
        &self,
        prior_ir: &OcsfParserIr,
        partition: &SplitDriftPartition,
        combined_samples: &[String],
        source_hint: Option<&str>,
        contract: &OcsfContract,
        max_ir_branches: usize,
    ) -> Result<ForgeArtifact> {
        let active_version = contract.version().to_string();
        let mut working_ir = prior_ir.clone();
        let mut total_shards = 0usize;
        let mut max_rounds = 0usize;
        let mut total_usage = TokenUsage::default();
        let mut backend_labels: BTreeSet<String> = BTreeSet::new();

        // Path B first: Drifted existing branches -> isolated per-branch synthesis + additive merge.
        // Running Path B before Path A (and resolving by branch name) keeps branch indices stable
        // even if `prior_ir` contains non-trailing default branches that Path A reorders.
        for (&b_idx, branch_drift_samples) in &partition.drifted_existing_by_branch {
            if branch_drift_samples.is_empty() {
                continue;
            }
            let Some(orig_branch) = prior_ir.router.branches.get(b_idx) else {
                continue;
            };
            let Some(current_idx) = working_ir
                .router
                .branches
                .iter()
                .position(|b| b.name == orig_branch.name && b.class_uid == orig_branch.class_uid)
                .or_else(|| (b_idx < working_ir.router.branches.len()).then_some(b_idx))
            else {
                continue;
            };
            let prior_goldens = partition
                .prior_goldens_by_branch
                .get(&b_idx)
                .map(Vec::as_slice)
                .unwrap_or(&[]);

            // NAN-6230: When a shared pure-exact Base Event (`class_uid == 0`) branch covers
            // multiple discriminator values (e.g. `[postgres.log, stdout]`), split out each
            // drifted discriminator value into its own isolated branch evolution so upgrading
            // `stdout` -> `6002` NEVER breaks or mutates untouched sibling `postgres.log` goldens!
            // Capacity (`max_ir_branches`) is checked per-value after resolving `remnant_idx` so
            // replacing the final remnant value at net +0 branches succeeds even at the branch cap.
            let disc_norm_cloned = working_ir.router.discriminator_normalize.clone();
            let orig_exact_vals = crate::ir::branch_exact_discriminator_values_normalized(
                orig_branch,
                disc_norm_cloned.as_ref(),
            );
            let orig_exact_set: BTreeSet<String> = orig_exact_vals.iter().cloned().collect();
            let can_split_shared_base = orig_branch.class_uid == 0
                && crate::ir::is_pure_exact_discriminator_branch(orig_branch)
                && orig_exact_set.len() > 1;

            if can_split_shared_base {
                let parsed_drift_objs = crate::profiler::extract_parsed_objects_for_samples(
                    branch_drift_samples,
                    Some(&working_ir.framing.format),
                );
                let (_, unwrapped_drift) = crate::profiler::unwrap_envelopes(branch_drift_samples);
                let mut drifted_by_val: BTreeMap<String, Vec<String>> = BTreeMap::new();
                for (i, (raw, unw)) in branch_drift_samples
                    .iter()
                    .zip(unwrapped_drift.iter())
                    .enumerate()
                {
                    let disc_val = parsed_drift_objs
                        .get(&i)
                        .and_then(|obj| extract_obj_discriminator_value(obj, &partition.disc_path))
                        .or_else(|| extract_sample_discriminator_value(unw, &partition.disc_path))
                        .map(|raw_v| match disc_norm_cloned.as_ref() {
                            Some(n) => n.apply(&raw_v),
                            None => raw_v,
                        });
                    if let Some(val) = disc_val.filter(|v| orig_exact_set.contains(v)) {
                        drifted_by_val.entry(val).or_default().push(raw.clone());
                    }
                }

                if !drifted_by_val.is_empty() {
                    let parsed_gold_objs = crate::profiler::extract_parsed_objects_for_samples(
                        prior_goldens,
                        Some(&working_ir.framing.format),
                    );
                    let (_, unwrapped_gold) = crate::profiler::unwrap_envelopes(prior_goldens);
                    let mut goldens_by_val: BTreeMap<String, Vec<String>> = BTreeMap::new();
                    for (i, (raw, unw)) in
                        prior_goldens.iter().zip(unwrapped_gold.iter()).enumerate()
                    {
                        let disc_val = parsed_gold_objs
                            .get(&i)
                            .and_then(|obj| {
                                extract_obj_discriminator_value(obj, &partition.disc_path)
                            })
                            .or_else(|| {
                                extract_sample_discriminator_value(unw, &partition.disc_path)
                            })
                            .map(|raw_v| match disc_norm_cloned.as_ref() {
                                Some(n) => n.apply(&raw_v),
                                None => raw_v,
                            });
                        if let Some(val) = disc_val {
                            goldens_by_val.entry(val).or_default().push(raw.clone());
                        }
                    }

                    let mut handled_split = false;
                    for (val, val_drift_samples) in drifted_by_val {
                        let Some(remnant_idx) = working_ir.router.branches.iter().position(|b| {
                            b.name == orig_branch.name
                                && b.class_uid == 0
                                && crate::ir::branch_exact_discriminator_values_normalized(
                                    b,
                                    disc_norm_cloned.as_ref(),
                                )
                                .iter()
                                .any(|v| v == &val)
                        }) else {
                            continue;
                        };
                        let remnant_exact_count =
                            crate::ir::branch_exact_discriminator_values_normalized(
                                &working_ir.router.branches[remnant_idx],
                                disc_norm_cloned.as_ref(),
                            )
                            .into_iter()
                            .collect::<BTreeSet<_>>()
                            .len();
                        if remnant_exact_count > 1
                            && working_ir.router.branches.len() >= max_ir_branches
                        {
                            tracing::warn!(
                                branch = %orig_branch.name,
                                discriminator_value = %val,
                                remnant_exact_count,
                                branch_count = working_ir.router.branches.len(),
                                max_branches = max_ir_branches,
                                "skipping shared-base drift split: IR reached branch cap while remnant still holds multiple values"
                            );
                            continue;
                        }
                        let mut used_names: BTreeSet<String> = working_ir
                            .router
                            .branches
                            .iter()
                            .map(|b| b.name.clone())
                            .collect();
                        let slug_tail: String = val
                            .rsplit('/')
                            .next()
                            .unwrap_or(&val)
                            .chars()
                            .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '_' })
                            .take(32)
                            .collect();
                        let slug_clean = slug_tail.trim_matches('_');
                        let slug_part = if slug_clean.is_empty() { "split" } else { slug_clean };
                        let mut split_name = format!("{}_{}", orig_branch.name, slug_part);
                        crate::ir::ensure_unique_branch_name(
                            &mut split_name,
                            &mut used_names,
                            working_ir.router.branches.len(),
                        );

                        let mut scoped_base = orig_branch.clone();
                        scoped_base.name = split_name;
                        scoped_base.match_values = vec![val.clone()];
                        scoped_base.match_conditions.clear();
                        let mut split_working_ir = working_ir.clone();
                        split_working_ir.router.branches[remnant_idx] = scoped_base;

                        let val_goldens = goldens_by_val
                            .get(&val)
                            .map(Vec::as_slice)
                            .unwrap_or(&[]);
                        let (branch_ir, branch_passed, b_rounds, b_backend, b_usage) = self
                            .synthesize_single_existing_branch_evolution(
                                &split_working_ir,
                                remnant_idx,
                                &partition.disc_path,
                                val_goldens,
                                &val_drift_samples,
                                source_hint,
                                contract,
                            )
                            .await?;
                        total_shards = total_shards.saturating_add(1);
                        max_rounds = max_rounds.max(b_rounds);
                        total_usage.add_assign(&b_usage);
                        if !b_backend.is_empty() {
                            backend_labels.insert(b_backend);
                        }
                        handled_split = true;

                        // NAN-6230 Fable R1 P1-2: Require `branch_passed` AND commit transactionally
                        // on a cloned `candidate_working` only when `merge_additive_ir_with_summary`
                        // actually adds or updates a branch so a failing split attempt leaves `val`
                        // intact on its `class_uid == 0` remnant.
                        let improved = branch_passed
                            && branch_ir.router.branches.first().is_some_and(|b| {
                                b.class_uid > 0 || b.bindings != orig_branch.bindings
                            });
                        if improved {
                            let mut candidate_working = working_ir.clone();
                            let claimed_val = BTreeSet::from([val.clone()]);
                            let keep_remnant = crate::ir::strip_claimed_discriminator_values(
                                &mut candidate_working.router.branches[remnant_idx],
                                &claimed_val,
                                disc_norm_cloned.as_ref(),
                            );
                            if !keep_remnant {
                                candidate_working.router.branches.remove(remnant_idx);
                            } else {
                                crate::ir::normalize_branch_match_literals(
                                    &mut candidate_working.router.branches[remnant_idx],
                                    disc_norm_cloned.as_ref(),
                                );
                            }
                            if candidate_working.router.branches.is_empty() {
                                if !branch_ir.router.branches.is_empty() {
                                    candidate_working.router.branches = branch_ir.router.branches;
                                    working_ir = candidate_working;
                                }
                            } else {
                                match crate::ir::merge_additive_ir_with_summary(
                                    &candidate_working,
                                    &branch_ir,
                                ) {
                                    Ok((merged, summary))
                                        if summary.branches_added > 0
                                            || summary.branches_updated > 0 =>
                                    {
                                        working_ir = merged;
                                    }
                                    Ok((_, summary)) => {
                                        tracing::warn!(
                                            branch = %orig_branch.name,
                                            discriminator_value = %val,
                                            branches_added = summary.branches_added,
                                            branches_updated = summary.branches_updated,
                                            "discarding shared-base split candidate with no branch change; keeping value on remnant"
                                        );
                                    }
                                    Err(err) => {
                                        tracing::warn!(
                                            branch = %orig_branch.name,
                                            discriminator_value = %val,
                                            error = %err,
                                            "discarding shared-base split candidate after merge failure; keeping value on remnant"
                                        );
                                    }
                                }
                            }
                        }
                    }

                    if handled_split {
                        continue;
                    }
                }
            }

            let (branch_ir, _branch_passed, b_rounds, b_backend, b_usage) = self
                .synthesize_single_existing_branch_evolution(
                    &working_ir,
                    current_idx,
                    &partition.disc_path,
                    prior_goldens,
                    branch_drift_samples,
                    source_hint,
                    contract,
                )
                .await?;
            working_ir = merge_additive_ir(&working_ir, &branch_ir)?;
            total_shards = total_shards.saturating_add(1);
            max_rounds = max_rounds.max(b_rounds);
            total_usage.add_assign(&b_usage);
            if !b_backend.is_empty() {
                backend_labels.insert(b_backend);
            }
        }

        // Path A second: Unseen discriminator shapes -> auto-sharded delta synthesis + additive merge.
        if !partition.unseen_shape_samples.is_empty() {
            let (delta_ir, delta_shards, delta_rounds, delta_backend, delta_usage) = self
                .synthesize_unseen_delta_ir(
                    &working_ir,
                    &partition.disc_path,
                    &partition.unseen_shape_samples,
                    source_hint,
                    contract,
                )
                .await?;
            working_ir = merge_delta_rules_into_prior_ir(&working_ir, &delta_ir)?;
            total_shards = total_shards.saturating_add(delta_shards);
            max_rounds = max_rounds.max(delta_rounds);
            total_usage.add_assign(&delta_usage);
            if !delta_backend.is_empty() {
                backend_labels.insert(delta_backend);
            }
        }

        working_ir.ocsf_version = active_version.clone();
        let parser_vrl = self.compile_ir(&working_ir, contract)?;
        let combined_profile = build_discriminator_partitioned_profile(
            combined_samples,
            &partition.disc_path,
            working_ir.router.discriminator_normalize.as_ref(),
            Some(&prior_ir.framing.format),
        );
        let (mut verification, sample_outputs) = verify_parser_with_contract_and_outputs(
            &combined_profile,
            &working_ir,
            &parser_vrl,
            combined_samples,
            self.config.min_entity_coverage,
            contract,
        );
        crate::verifier::exempt_inherited_branches(
            &mut verification,
            &working_ir,
            prior_ir,
            contract,
            combined_samples,
        );

        let stratified = if sample_outputs.len() == combined_samples.len() {
            extract_stratified_golden_samples_from_outputs(
                &combined_profile,
                combined_samples,
                &sample_outputs,
                &working_ir,
                &parser_vrl,
                contract,
            )
        } else {
            extract_stratified_golden_samples(
                &combined_profile,
                combined_samples,
                &working_ir,
                &parser_vrl,
                contract,
            )
        };
        // P2-3 (`NAN-6226`): Drop stale prior goldens whose `expect_class_uid == 0` now parses
        // to a concrete non-zero OCSF class (`class_uid > 0`) under the upgraded `working_ir`,
        // so `stratified`'s upgraded `expect_class_uid > 0` golden wins deduplication instead of
        // being discarded in favor of a stale `class_uid == 0` prior golden!
        let compiled_working = compile_vrl_shared(&parser_vrl).ok();
        let retained_prior_goldens: Vec<GoldenSample> = prior_ir
            .golden_samples
            .iter()
            .filter(|g| {
                if g.expect_class_uid != 0 {
                    return true;
                }
                let upgraded_to_concrete = compiled_working.as_ref().is_some_and(|c| {
                    execute_vrl_on_sample(&c, &g.raw)
                        .ok()
                        .is_some_and(|out| {
                            let uid_ok = extract_u32(&out, "class_uid").is_some_and(|uid| uid > 0);
                            if !uid_ok {
                                return false;
                            }
                            let val = contract.validate_event(&out);
                            val.valid && val.errors.is_empty()
                        })
                });
                !upgraded_to_concrete
            })
            .cloned()
            .collect();
        working_ir.golden_samples = finalize_bounded_golden_samples(
            &working_ir,
            &parser_vrl,
            contract,
            &retained_prior_goldens,
            stratified,
        );

        let distinct_ocsf_paths_mapped =
            count_distinct_ocsf_paths_mapped(&working_ir, &sample_outputs);
        normalize_forged_identity(&mut working_ir, None);
        let parser_yaml = crate::vrl_compiler::render_parser_yaml(&working_ir, &parser_vrl)?;
        let backend_used = if backend_labels.len() == 1 {
            backend_labels
                .into_iter()
                .next()
                .unwrap_or_else(|| self.backend.name().to_string())
        } else if backend_labels.is_empty() {
            self.backend.name().to_string()
        } else {
            backend_labels.into_iter().collect::<Vec<_>>().join("+")
        };
        let additive_summary = Some(compute_additive_evolution_summary(Some(prior_ir), &working_ir));

        Ok(ForgeArtifact {
            parser_name: working_ir.parser_name.clone(),
            source_type: working_ir.source_type.clone(),
            ocsf_version: active_version,
            ir: working_ir,
            parser_vrl,
            parser_yaml,
            verification,
            rounds_used: max_rounds.max(1),
            backend_used,
            profile: combined_profile,
            token_usage: total_usage,
            shards_synthesized: total_shards.max(1),
            distinct_ocsf_paths_mapped,
            additive_summary,
        })
    }
}

/// Delegate forged parser/source slug normalization to `crate::ir_normalize`.
fn normalize_forged_identity(ir: &mut OcsfParserIr, source_hint: Option<&str>) {
    crate::ir_normalize::normalize_forged_identity(ir, source_hint);
}

fn ensure_unhinted_forged_identity(ir: &mut OcsfParserIr, profile: &FeedProfile) {
    let parser_namespaced =
        crate::deterministic_synth::is_already_forged_namespaced(&ir.parser_name);
    let source_namespaced =
        crate::deterministic_synth::is_already_forged_namespaced(&ir.source_type);
    if parser_namespaced && source_namespaced {
        return;
    }
    let raw_stem = if !ir.source_type.trim().is_empty() {
        ir.source_type.as_str()
    } else if !ir.parser_name.trim().is_empty() {
        ir.parser_name
            .trim()
            .strip_suffix("_ocsf")
            .unwrap_or(&ir.parser_name)
    } else {
        "auto_custom"
    };
    // Strip any existing `_forged_<8hex>` suffix from the stem so we never double-namespace
    // when one of `(parser_name, source_type)` is already namespaced and the other is not.
    let stem = if crate::deterministic_synth::is_already_forged_namespaced(raw_stem) {
        let core = raw_stem
            .trim()
            .strip_suffix("_ocsf")
            .unwrap_or(raw_stem.trim());
        core.rsplit_once("_forged_")
            .map(|(prefix, _)| prefix)
            .filter(|p| !p.is_empty())
            .unwrap_or("auto_custom")
    } else {
        raw_stem
    };
    let (ns_source, ns_parser) =
        crate::deterministic_synth::namespace_unhinted_parser_identity(profile, stem);
    if !source_namespaced {
        ir.source_type = ns_source;
    }
    if !parser_namespaced {
        ir.parser_name = ns_parser;
    }
}

/// Extract the quoted branch name from a `SEM006_SILENT_NULL` diagnostic message
/// (e.g. `Silent null on "branch_a": ...` -> `Some("branch_a")`).
fn parse_sem006_branch_name(message: &str) -> Option<String> {
    let idx = message.find(" on \"")?;
    let rest = &message[idx + 5..];
    let end = rest.find("\":")?;
    let name = &rest[..end];
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

fn should_use_sharded_synthesis(profile: &FeedProfile, config: &ForgeConfig) -> bool {
    let threshold = config.shard_subcluster_threshold.max(1);
    if profile.discriminator_path.is_none() || profile.sub_clusters.len() <= threshold {
        return false;
    }
    let disc_clusters = profile
        .sub_clusters
        .iter()
        .filter(|c| c.discriminator_value.is_some())
        .count();
    disc_clusters > threshold
}

/// Partition a profiled multi-event feed into deterministic shards of `<= batch_size`
/// discriminator sub-clusters, grouping clusters by their top candidate OCSF class so each shard
/// needs fewer grounding cards and compacts equivalent branches cleanly.
fn partition_profile_into_shards(
    profile: &FeedProfile,
    samples: &[String],
    batch_size: usize,
) -> Vec<ShardPlan> {
    let batch_size = batch_size.max(1);
    let mut disc_clusters: Vec<&SubClusterProfile> = profile
        .sub_clusters
        .iter()
        .filter(|c| c.discriminator_value.is_some())
        .collect();
    let other_clusters: Vec<&SubClusterProfile> = profile
        .sub_clusters
        .iter()
        .filter(|c| c.discriminator_value.is_none())
        .collect();

    disc_clusters.sort_by(|a, b| {
        let ca = a.candidate_classes.first().map(|c| c.class_uid).unwrap_or(0);
        let cb = b.candidate_classes.first().map(|c| c.class_uid).unwrap_or(0);
        ca.cmp(&cb)
            .then_with(|| a.discriminator_value.cmp(&b.discriminator_value))
            .then_with(|| a.cluster_id.cmp(&b.cluster_id))
    });

    let mut shards = Vec::new();
    for chunk in disc_clusters.chunks(batch_size) {
        let mut shard_samples: Vec<String> = Vec::new();
        let mut shard_unwrapped: Vec<String> = Vec::new();
        let mut orig_sample_indices: Vec<usize> = Vec::new();
        let mut idx_map: BTreeMap<usize, usize> = BTreeMap::new();
        let mut shard_clusters: Vec<SubClusterProfile> = Vec::with_capacity(chunk.len());
        let mut shard_disc_vals: Vec<String> = Vec::with_capacity(chunk.len());

        for cluster in chunk {
            let mut remapped = (*cluster).clone();
            let mut new_indices = Vec::with_capacity(cluster.sample_indices.len());
            for &orig_idx in &cluster.sample_indices {
                let Some(raw) = samples.get(orig_idx) else {
                    continue;
                };
                let mapped_idx = *idx_map.entry(orig_idx).or_insert_with(|| {
                    let next = shard_samples.len();
                    shard_samples.push(raw.clone());
                    shard_unwrapped.push(
                        profile
                            .unwrapped_samples
                            .get(orig_idx)
                            .cloned()
                            .unwrap_or_else(|| raw.clone()),
                    );
                    orig_sample_indices.push(orig_idx);
                    next
                });
                new_indices.push(mapped_idx);
            }
            if new_indices.is_empty() {
                for rep in &cluster.representative_samples {
                    let next = shard_samples.len();
                    shard_samples.push(rep.clone());
                    shard_unwrapped.push(rep.clone());
                    new_indices.push(next);
                }
            }
            remapped.sample_count = new_indices.len();
            remapped.sample_indices = new_indices;
            if let Some(dv) = &remapped.discriminator_value {
                shard_disc_vals.push(dv.clone());
            }
            shard_clusters.push(remapped);
        }

        if shard_samples.is_empty() {
            continue;
        }

        let shard_idx = shards.len();
        let shard_profile = FeedProfile {
            envelope: profile.envelope,
            format: profile.format.clone(),
            total_samples: shard_samples.len(),
            discriminator_path: profile.discriminator_path.clone(),
            discriminator_normalize: profile.discriminator_normalize.clone(),
            discriminator_mutual_info: profile.discriminator_mutual_info,
            sub_clusters: shard_clusters,
            unwrapped_samples: shard_unwrapped,
            raw_samples: shard_samples.clone(),
        };
        shards.push(ShardPlan {
            shard_idx,
            profile: shard_profile,
            samples: shard_samples,
            orig_sample_indices,
            disc_values: shard_disc_vals,
        });
    }

    // Preserve any unkeyed cluster alongside the last shard if no discriminator shards were formed.
    if shards.is_empty() && !other_clusters.is_empty() {
        shards.push(ShardPlan {
            shard_idx: 0,
            profile: profile.clone(),
            samples: samples.to_vec(),
            orig_sample_indices: (0..samples.len()).collect(),
            disc_values: Vec::new(),
        });
    }

    shards
}

/// Map failing global sample outputs / shard verification diagnostics back to their owning
/// [`ShardPlan`] indices so sharded repair only re-synthesizes failing shard(s).
#[allow(clippy::too_many_arguments)]
fn identify_failing_shards(
    shard_plans: &[ShardPlan],
    shard_irs: &[OcsfParserIr],
    merged_compiled: Option<&CompiledVrl>,
    merged_outputs: &[JsonValue],
    global_verification: &VerificationReport,
    min_entity_coverage: f64,
    contract: &OcsfContract,
) -> Vec<(usize, Vec<Diagnostic>)> {
    let Some(compiled) = merged_compiled else {
        // Gate 1 compile failure on merged VRL: propagate compile diagnostics to every shard
        // directly without redundantly recompiling the failing VRL per shard.
        return shard_plans
            .iter()
            .filter(|plan| shard_irs.get(plan.shard_idx).is_some())
            .map(|plan| (plan.shard_idx, global_verification.errors.clone()))
            .collect();
    };

    let mut sample_to_shard: BTreeMap<usize, usize> = BTreeMap::new();
    for plan in shard_plans {
        for &orig_idx in &plan.orig_sample_indices {
            sample_to_shard.insert(orig_idx, plan.shard_idx);
        }
    }

    let mut failing_shards: BTreeSet<usize> = BTreeSet::new();
    for (orig_idx, out) in merged_outputs.iter().enumerate() {
        let Some(&s_idx) = sample_to_shard.get(&orig_idx) else {
            continue;
        };
        let is_obj = out.is_object();
        let class_uid = extract_u32(out, "class_uid").unwrap_or(0);
        let contract_ok = is_obj && contract.validate_event(out).valid;
        if !is_obj || class_uid == 0 || !contract_ok {
            failing_shards.insert(s_idx);
        }
    }

    let check_all_shards = failing_shards.is_empty();
    let mut per_shard_diags: BTreeMap<usize, Vec<Diagnostic>> = BTreeMap::new();
    for plan in shard_plans {
        let Some(shard_ir) = shard_irs.get(plan.shard_idx) else {
            continue;
        };
        if !check_all_shards && !failing_shards.contains(&plan.shard_idx) {
            continue;
        }
        let (verif, _) = verify_compiled_parser_with_contract_and_outputs(
            compiled,
            &plan.profile,
            shard_ir,
            &plan.samples,
            min_entity_coverage,
            contract,
        );
        if !verif.passed || failing_shards.contains(&plan.shard_idx) {
            let diags = if !verif.errors.is_empty() {
                verif.errors
            } else {
                global_verification.errors.clone()
            };
            per_shard_diags.insert(plan.shard_idx, diags);
        }
    }

    per_shard_diags.into_iter().collect()
}

/// Strictly anchor a shard's synthesized IR branches to exact `match_values` / `EqualsAny`
/// subsets of `shard_disc_vals`:
/// - Rewrites any broad discriminator `StartsWith`/`RegexMatch` to the exact subset of
///   `shard_disc_vals` it matches so Shard `i` can never hijack Shard `j > i` and VRL O(1)
///   route-table dispatch stays intact.
/// - Drops explicit branches that match zero discriminator values owned by this shard.
/// - Anchors any uncovered `shard_disc_vals` onto an unguarded non-Base-Event branch.
fn anchor_shard_ir_to_discriminator_values(
    ir: &mut OcsfParserIr,
    disc_path: &[String],
    disc_norm: Option<&crate::ir::DiscriminatorNormalize>,
    shard_disc_vals: &[String],
) {
    if disc_path.is_empty() || shard_disc_vals.is_empty() {
        return;
    }
    ir.router.discriminator_path = Some(disc_path.to_vec());
    ir.router.discriminator_normalize = disc_norm.cloned();

    let has_other_bucket = shard_disc_vals.iter().any(|v| v == "__other__");
    let owned: BTreeSet<&str> = shard_disc_vals
        .iter()
        .map(String::as_str)
        .filter(|v| *v != "__other__")
        .collect();
    let original_branches = std::mem::take(&mut ir.router.branches);
    let fallback_first = original_branches.first().cloned();
    let mut explicit_branches: Vec<BranchSpec> = Vec::with_capacity(original_branches.len());
    let mut default_branches: Vec<BranchSpec> = Vec::new();
    let mut covered: BTreeSet<String> = BTreeSet::new();

    for mut branch in original_branches {
        if !branch.has_match_criteria() {
            default_branches.push(branch);
            continue;
        }

        let mut matched_owned: BTreeSet<String> = BTreeSet::new();
        for v in &branch.match_values {
            let eff = disc_norm.map(|n| n.apply_to_match_literal(v));
            let key = eff.as_deref().unwrap_or(v.as_str());
            if owned.contains(key) {
                matched_owned.insert(key.to_string());
            }
        }

        let mut secondary_conds: Vec<BranchMatch> = Vec::new();
        for cond in branch.match_conditions.drain(..) {
            if cond.field_path().is_some() {
                secondary_conds.push(cond);
                continue;
            }
            match &cond {
                BranchMatch::Equals { value, .. } => {
                    let eff = disc_norm.map(|n| n.apply_to_match_literal(value));
                    let key = eff.as_deref().unwrap_or(value.as_str());
                    if owned.contains(key) {
                        matched_owned.insert(key.to_string());
                    }
                }
                BranchMatch::EqualsAny { values, .. } => {
                    for v in values {
                        let eff = disc_norm.map(|n| n.apply_to_match_literal(v));
                        let key = eff.as_deref().unwrap_or(v.as_str());
                        if owned.contains(key) {
                            matched_owned.insert(key.to_string());
                        }
                    }
                }
                BranchMatch::StartsWith { .. }
                | BranchMatch::EndsWith { .. }
                | BranchMatch::RegexMatch { .. } => {
                    for &val in &owned {
                        if cond.matches_value(val) {
                            matched_owned.insert(val.to_string());
                        }
                    }
                }
            }
        }

        if secondary_conds.is_empty() {
            matched_owned.retain(|v| !covered.contains(v));
        }

        if matched_owned.is_empty() {
            // Drop branches targeting foreign discriminator values or broad regex/prefix rules
            // that match zero values owned by this shard.
            continue;
        }

        let exact_vals: Vec<String> = matched_owned.into_iter().collect();
        for v in &exact_vals {
            covered.insert(v.clone());
        }
        branch.match_values = exact_vals.clone();
        if secondary_conds.is_empty() {
            if exact_vals.len() >= 2 {
                branch.match_conditions = vec![BranchMatch::EqualsAny {
                    values: exact_vals,
                    field_path: None,
                }];
            } else {
                branch.match_conditions.clear();
            }
        } else {
            branch.match_conditions = secondary_conds;
        }
        explicit_branches.push(branch);
    }

    let uncovered: Vec<String> = shard_disc_vals
        .iter()
        .filter(|v| v.as_str() != "__other__" && !covered.contains(*v))
        .cloned()
        .collect();

    if !uncovered.is_empty() {
        let target_idx = default_branches
            .iter()
            .position(|b| b.class_uid != 0)
            .or_else(|| (explicit_branches.is_empty() && !default_branches.is_empty()).then_some(0));
        if let Some(idx) = target_idx {
            let mut branch = if has_other_bucket {
                // Keep the original unguarded non-base default branch intact for the `__other__`
                // fallback bucket below instead of consuming it with explicit match_values.
                default_branches[idx].clone()
            } else {
                default_branches.remove(idx)
            };
            branch.match_values = uncovered.clone();
            if uncovered.len() >= 2 {
                branch.match_conditions = vec![BranchMatch::EqualsAny {
                    values: uncovered,
                    field_path: None,
                }];
            } else {
                branch.match_conditions.clear();
            }
            explicit_branches.push(branch);
        }
    }

    // When this shard owns the synthetic `__other__` bucket, preserve its unguarded non-base
    // default branch (`match_values = []`) as the catch-all `else` branch BEFORE Base Event (0).
    if has_other_bucket {
        if let Some(idx) = default_branches.iter().position(|b| b.class_uid != 0) {
            let mut other_fallback = default_branches.remove(idx);
            other_fallback.match_values.clear();
            other_fallback.match_conditions.clear();
            explicit_branches.push(other_fallback);
        }
    }

    // Retain at most one Base Event (`class_uid=0`) fallback strictly last.
    if let Some(base) = default_branches.into_iter().find(|b| b.class_uid == 0) {
        explicit_branches.push(base);
    }

    // Safety guard: never leave a shard IR with zero branches.
    if explicit_branches.is_empty() {
        if let Some(mut first) = fallback_first {
            let mut all_owned: Vec<String> = shard_disc_vals.to_vec();
            all_owned.sort();
            all_owned.dedup();
            first.match_values = all_owned.clone();
            if all_owned.len() >= 2 {
                first.match_conditions = vec![BranchMatch::EqualsAny {
                    values: all_owned,
                    field_path: None,
                }];
            } else {
                first.match_conditions.clear();
            }
            explicit_branches.push(first);
        }
    }

    ir.router.branches = explicit_branches;
}

fn extract_json_scalar_at_path(val: &JsonValue, path: &[String]) -> Option<String> {
    let mut cur = val;
    for seg in path {
        cur = match cur {
            JsonValue::Object(map) => map.get(seg)?,
            JsonValue::Array(arr) => {
                let idx = seg.parse::<usize>().ok()?;
                arr.get(idx)?
            }
            _ => return None,
        };
    }
    match cur {
        JsonValue::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        JsonValue::Number(n) => Some(n.to_string()),
        JsonValue::Bool(b) => Some(if *b { "true" } else { "false" }.to_string()),
        _ => None,
    }
}

fn extract_sample_discriminator_value(unwrapped: &str, disc_path: &[String]) -> Option<String> {
    let trimmed = unwrapped.trim();
    if trimmed.is_empty() || disc_path.is_empty() {
        return None;
    }
    if trimmed.starts_with('{') {
        if let Ok(val) = serde_json::from_str::<JsonValue>(trimmed) {
            if let Some(found) = extract_json_scalar_at_path(&val, disc_path) {
                return Some(found);
            }
            // Fallback for literal dotted keys on flat JSON objects
            let joined = disc_path.join(".");
            if let Some(found) = val.as_object().and_then(|m| m.get(&joined)) {
                return extract_json_scalar_at_path(found, &[]);
            }
        }
    }
    // Lightweight single-segment KV fallback (e.g. `subtype=traffic`)
    if disc_path.len() == 1 {
        let key = &disc_path[0];
        for tok in trimmed.split_whitespace() {
            if let Some((k, v)) = tok.split_once('=') {
                if k == key {
                    let clean = v.trim_matches('"').trim();
                    if !clean.is_empty() {
                        return Some(clean.to_string());
                    }
                }
            }
        }
    }
    None
}

/// Return the index of the first explicit branch in `prior_ir` matching either the already-normalized
/// discriminator value `disc_val` OR a `field_path: Some(...)` override condition evaluated against
/// `sample_obj` / `sample_unwrapped` (mirroring VRL compiler semantics, Fable R1 P1-6).
fn find_matching_prior_branch_index_with_sample(
    prior_ir: &OcsfParserIr,
    disc_val: Option<&str>,
    sample_obj: Option<&serde_json::Map<String, JsonValue>>,
    sample_unwrapped: Option<&str>,
) -> Option<usize> {
    let norm = prior_ir.router.discriminator_normalize.as_ref();
    let is_text_or_syslog = matches!(
        prior_ir.framing.format,
        crate::types::DetectedFormat::Syslog | crate::types::DetectedFormat::UnstructuredText
    );
    for (idx, branch) in prior_ir.router.branches.iter().enumerate() {
        if !branch.has_match_criteria() {
            continue;
        }
        if let Some(candidate) = disc_val {
            if branch.match_values.iter().any(|v| match norm {
                Some(n) => n.apply_to_match_literal(v) == candidate,
                None => v == candidate,
            }) {
                return Some(idx);
            }
        }
        for cond in &branch.match_conditions {
            match cond.field_path() {
                None => {
                    if let Some(candidate) = disc_val {
                        if cond.matches_value_normalized(candidate, norm) {
                            return Some(idx);
                        }
                    }
                }
                Some(fp) => {
                    if fp.len() == 1 && matches!(fp[0].as_str(), "_raw" | "raw_log") {
                        if let Some(unw) = sample_unwrapped {
                            if cond.matches_value(unw) {
                                return Some(idx);
                            }
                        }
                        continue;
                    }
                    let extracted = sample_obj
                        .and_then(|obj| extract_obj_discriminator_value(obj, fp))
                        .or_else(|| {
                            sample_unwrapped.and_then(|u| extract_sample_discriminator_value(u, fp))
                        });
                    if let Some(ref val) = extracted {
                        if cond.matches_value(val) {
                            return Some(idx);
                        }
                    }
                    if is_text_or_syslog
                        && fp.len() == 1
                        && fp[0] == "message"
                        && matches!(cond, BranchMatch::RegexMatch { .. })
                    {
                        if let Some(unw) = sample_unwrapped {
                            if cond.matches_value(unw) {
                                return Some(idx);
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

fn prior_ir_matches_discriminator_value(prior_ir: &OcsfParserIr, candidate: &str) -> bool {
    find_matching_prior_branch_index_with_sample(prior_ir, Some(candidate), None, None).is_some()
}

fn extract_obj_discriminator_value(
    obj: &serde_json::Map<String, JsonValue>,
    disc_path: &[String],
) -> Option<String> {
    if disc_path.is_empty() {
        return None;
    }
    let val = JsonValue::Object(obj.clone());
    if let Some(found) = extract_json_scalar_at_path(&val, disc_path) {
        return Some(found);
    }
    let joined = disc_path.join(".");
    obj.get(&joined)
        .and_then(|v| extract_json_scalar_at_path(v, &[]))
}

struct SplitDriftPartition {
    disc_path: Vec<String>,
    /// Samples matching NO explicit branch in `prior_ir` OR hitting router fallback (`parse_fallback`).
    unseen_shape_samples: Vec<String>,
    /// Samples matching an existing explicit branch `b_idx` that failed OCSF/runtime checks or
    /// introduced novel unmapped vendor fields not bound by `b_idx`.
    drifted_existing_by_branch: BTreeMap<usize, Vec<String>>,
    /// Historical golden raw samples grouped by their matched explicit branch index in `prior_ir`.
    prior_goldens_by_branch: BTreeMap<usize, Vec<String>>,
}

fn collect_json_leaf_keys_recursive(
    val: &JsonValue,
    prefix: &str,
    depth: usize,
    skip_internal_root: bool,
    out: &mut BTreeSet<String>,
) {
    if depth > 8 {
        return;
    }
    match val {
        JsonValue::Object(map) => {
            for (k, v) in map {
                if prefix.is_empty()
                    && skip_internal_root
                    && (k.starts_with('_') || k == "parse_fallback")
                {
                    continue;
                }
                let next = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                collect_json_leaf_keys_recursive(v, &next, depth + 1, false, out);
            }
        }
        JsonValue::Array(items) => {
            for item in items.iter().take(4) {
                collect_json_leaf_keys_recursive(item, prefix, depth + 1, false, out);
            }
        }
        JsonValue::Null => {}
        JsonValue::String(s) => {
            let t = s.trim();
            if !prefix.is_empty() && !t.is_empty() && t != "-" {
                out.insert(prefix.to_string());
            }
        }
        JsonValue::Number(_) | JsonValue::Bool(_) => {
            if !prefix.is_empty() {
                out.insert(prefix.to_string());
            }
        }
    }
}

fn collect_unmapped_leaf_keys(out: &JsonValue) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    if let Some(unmapped) = out.get("unmapped") {
        collect_json_leaf_keys_recursive(unmapped, "", 0, true, &mut keys);
    }
    keys
}

fn collect_branch_bound_source_paths(branch: &BranchSpec, disc_path: &[String]) -> BTreeSet<String> {
    let mut paths = BTreeSet::new();
    if !disc_path.is_empty() {
        paths.insert(disc_path.join("."));
    }
    let mut push_op = |op: &crate::ir::TransformOp| {
        for segs in op.all_source_paths() {
            if !segs.is_empty() {
                paths.insert(segs.join("."));
            }
        }
    };
    for b in &branch.bindings {
        push_op(&b.transform);
    }
    if let Some(t) = &branch.time {
        push_op(t);
    }
    if let Some(s) = &branch.status {
        push_op(&s.source);
    }
    if let Some(sev) = &branch.severity_source {
        push_op(sev);
    }
    if let crate::ir::ActivityRule::Mapped { source, .. } = &branch.activity {
        push_op(source);
    }
    paths
}

/// Split-Path Drift Partitioner (`NAN-6206`):
/// Works for ANY `prior_ir` with `>= 1` branch and an explicit `discriminator_path` (removing the
/// old `< 4` branch cliff!). Partitions `drifted_samples` into:
/// - `unseen_shape_samples` (matching NO explicit branch in `prior_ir` OR hitting `parse_fallback`)
/// - `drifted_existing_by_branch[b_idx]` (matching an existing branch `b_idx` that failed OCSF or
///   received novel unmapped vendor fields).
fn partition_drift_samples_against_prior_ir(
    prior_ir: &OcsfParserIr,
    v1_vrl: &str,
    prior_goldens: &[GoldenSample],
    drifted_samples: &[String],
    contract: &OcsfContract,
) -> Option<SplitDriftPartition> {
    if prior_ir.router.branches.is_empty() {
        return None;
    }
    let disc_path = prior_ir.router.discriminator_path.as_ref()?;
    if disc_path.is_empty() || drifted_samples.is_empty() {
        return None;
    }
    if !prior_ir
        .router
        .branches
        .iter()
        .any(BranchSpec::has_match_criteria)
    {
        return None;
    }

    let v1_compiled = if v1_vrl.trim().is_empty() {
        None
    } else {
        compile_vrl_safe(v1_vrl).ok()
    };

    // Index historical goldens by matched branch index so we know each branch's prior baseline
    // unmapped/source keys and can pass ONLY affected branch goldens into focused branch repair.
    let mut prior_goldens_by_branch: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    let mut golden_unmapped_by_branch: BTreeMap<usize, BTreeSet<String>> = BTreeMap::new();
    let mut golden_raw_keys_by_branch: BTreeMap<usize, BTreeSet<String>> = BTreeMap::new();
    if !prior_goldens.is_empty() {
        let g_raws: Vec<String> = prior_goldens.iter().map(|g| g.raw.clone()).collect();
        let g_objs = crate::profiler::extract_parsed_objects_for_samples(
            &g_raws,
            Some(&prior_ir.framing.format),
        );
        let (_, g_unwrapped) = crate::profiler::unwrap_envelopes(&g_raws);
        for (idx, (raw, unw)) in g_raws.iter().zip(g_unwrapped.iter()).enumerate() {
            let disc_val = g_objs
                .get(&idx)
                .and_then(|obj| extract_obj_discriminator_value(obj, disc_path))
                .or_else(|| extract_sample_discriminator_value(unw, disc_path))
                .map(|r| match &prior_ir.router.discriminator_normalize {
                    Some(norm) => norm.apply(&r),
                    None => r,
                });
            let Some(b_idx) = find_matching_prior_branch_index_with_sample(
                prior_ir,
                disc_val.as_deref(),
                g_objs.get(&idx),
                Some(unw),
            ) else {
                continue;
            };
            prior_goldens_by_branch
                .entry(b_idx)
                .or_default()
                .push(raw.clone());
            if let Some(obj) = g_objs.get(&idx) {
                let entry = golden_raw_keys_by_branch.entry(b_idx).or_default();
                collect_json_leaf_keys_recursive(
                    &JsonValue::Object(obj.clone()),
                    "",
                    0,
                    false,
                    entry,
                );
            }
            if let Some(ref c) = v1_compiled {
                if let Ok(out) = execute_vrl_on_sample(&c, raw) {
                    golden_unmapped_by_branch
                        .entry(b_idx)
                        .or_default()
                        .extend(collect_unmapped_leaf_keys(&out));
                }
            }
        }
    }

    let bound_paths_by_branch: Vec<BTreeSet<String>> = prior_ir
        .router
        .branches
        .iter()
        .map(|b| collect_branch_bound_source_paths(b, disc_path))
        .collect();

    let parsed_objs = crate::profiler::extract_parsed_objects_for_samples(
        drifted_samples,
        Some(&prior_ir.framing.format),
    );
    let (_, unwrapped) = crate::profiler::unwrap_envelopes(drifted_samples);

    let mut unseen_shape_samples = Vec::new();
    let mut drifted_existing_by_branch: BTreeMap<usize, Vec<String>> = BTreeMap::new();

    for (idx, (raw, unw)) in drifted_samples.iter().zip(unwrapped.iter()).enumerate() {
        if raw.trim().is_empty() {
            continue;
        }
        let disc_val = parsed_objs
            .get(&idx)
            .and_then(|obj| extract_obj_discriminator_value(obj, disc_path))
            .or_else(|| extract_sample_discriminator_value(unw, disc_path))
            .map(|r| match &prior_ir.router.discriminator_normalize {
                Some(norm) => norm.apply(&r),
                None => r,
            });
        let matched_branch = find_matching_prior_branch_index_with_sample(
            prior_ir,
            disc_val.as_deref(),
            parsed_objs.get(&idx),
            Some(unw),
        );
        if disc_val.is_none() && matched_branch.is_none() {
            // Fable R1 P1-6: if a valid structured drift sample lacks `disc_path` (not a corrupt
            // unparseable line), fall back to full `forge_with_prior_ir` so zero valid drift
            // samples are silently dropped.
            if parsed_objs.get(&idx).is_some_and(|m| !m.is_empty()) {
                return None;
            }
            continue;
        }

        let v1_out = v1_compiled
            .as_ref()
            .and_then(|c| execute_vrl_on_sample(&c, raw).ok());
        let hit_fallback = v1_out
            .as_ref()
            .is_some_and(crate::verifier::has_truthy_parse_fallback);

        let Some(b_idx) = matched_branch else {
            unseen_shape_samples.push(raw.clone());
            continue;
        };

        let target_branch = &prior_ir.router.branches[b_idx];

        let ocsf_failed = if v1_compiled.is_some() {
            match &v1_out {
                None => true,
                Some(out) => {
                    let uid = extract_u32(out, "class_uid").unwrap_or(0);
                    let unexpected_base = target_branch.class_uid != 0 && uid == 0;
                    let val_res = contract.validate_event(out);
                    unexpected_base || !val_res.valid || !val_res.errors.is_empty()
                }
            }
        } else {
            false
        };

        let bound_paths = &bound_paths_by_branch[b_idx];
        let sample_unmapped = v1_out
            .as_ref()
            .map(collect_unmapped_leaf_keys)
            .unwrap_or_default();
        let has_novel_unmapped = sample_unmapped.iter().any(|k| {
            !bound_paths.contains(k)
                && golden_unmapped_by_branch
                    .get(&b_idx)
                    .is_none_or(|gu| !gu.contains(k))
        });

        let has_novel_parsed = if !has_novel_unmapped {
            parsed_objs.get(&idx).is_some_and(|obj| {
                let mut sample_keys = BTreeSet::new();
                collect_json_leaf_keys_recursive(
                    &JsonValue::Object(obj.clone()),
                    "",
                    0,
                    false,
                    &mut sample_keys,
                );
                sample_keys.iter().any(|k| {
                    !bound_paths.contains(k)
                        && golden_raw_keys_by_branch
                            .get(&b_idx)
                            .is_some_and(|gk| !gk.contains(k))
                })
            })
        } else {
            false
        };

        // NAN-6226: Classify existing Base Event (`class_uid == 0`) branches (such as `stdout`,
        // `GCEGuestAgent`, `postgres.log` in `gcp_logging_ocsf`) as `drifted_existing_by_branch`
        // whenever structured payloads arrive on them, so split-path drift upgrades ONLY those
        // `class_uid == 0` branches to concrete non-zero OCSF classes without ever touching or
        // risking already-passing branches (`events 6003`, `nat_flows 4001`, `requests 4002`).
        let degraded_base_branch = target_branch.class_uid == 0
            && (parsed_objs.get(&idx).is_some_and(|m| !m.is_empty())
                || crate::verifier::is_structured_app_worker_container_sample(raw));

        if hit_fallback
            || ocsf_failed
            || degraded_base_branch
            || has_novel_unmapped
            || has_novel_parsed
        {
            drifted_existing_by_branch
                .entry(b_idx)
                .or_default()
                .push(raw.clone());
        }
    }

    if unseen_shape_samples.is_empty() && drifted_existing_by_branch.is_empty() {
        return None;
    }

    Some(SplitDriftPartition {
        disc_path: disc_path.clone(),
        unseen_shape_samples,
        drifted_existing_by_branch,
        prior_goldens_by_branch,
    })
}

/// Compute additive evolution metrics comparing an optional `prior_ir` against the final `final_ir`.
fn compute_additive_evolution_summary(
    prior_ir: Option<&OcsfParserIr>,
    final_ir: &OcsfParserIr,
) -> AdditiveMergeSummary {
    let branches_after = final_ir.router.branches.len();
    let Some(pir) = prior_ir else {
        let total_bindings: usize = final_ir
            .router
            .branches
            .iter()
            .map(|b| b.bindings.len())
            .sum();
        return AdditiveMergeSummary {
            branches_before: 0,
            branches_after,
            branches_added: branches_after,
            branches_updated: 0,
            fields_added: total_bindings,
        };
    };

    let branches_before = pir.router.branches.len();
    let norm = final_ir.router.discriminator_normalize.as_ref();
    let mut matched_final_indices: BTreeSet<usize> = BTreeSet::new();
    let mut branches_updated = 0usize;
    let mut fields_added = 0usize;

    for pb in &pir.router.branches {
        let p_vals: BTreeSet<String> =
            crate::ir::branch_exact_discriminator_values_normalized(pb, norm)
                .into_iter()
                .collect();
        let found = final_ir
            .router
            .branches
            .iter()
            .enumerate()
            .find(|(idx, fb)| {
                if matched_final_indices.contains(idx) || fb.class_uid != pb.class_uid {
                    return false;
                }
                if fb.name == pb.name {
                    return true;
                }
                if !p_vals.is_empty() {
                    let f_vals: BTreeSet<String> =
                        crate::ir::branch_exact_discriminator_values_normalized(fb, norm)
                            .into_iter()
                            .collect();
                    if !p_vals.is_disjoint(&f_vals) {
                        return true;
                    }
                }
                !pb.has_match_criteria() && !fb.has_match_criteria()
            });
        if let Some((f_idx, fb)) = found {
            matched_final_indices.insert(f_idx);
            let prior_paths: BTreeSet<&str> =
                pb.bindings.iter().map(|b| b.target_path.as_str()).collect();
            let added_on_branch = fb
                .bindings
                .iter()
                .filter(|b| !prior_paths.contains(b.target_path.as_str()))
                .count();
            fields_added += added_on_branch;
            if fb != pb {
                branches_updated += 1;
            }
        }
    }

    let mut branches_added = 0usize;
    for (f_idx, fb) in final_ir.router.branches.iter().enumerate() {
        if !matched_final_indices.contains(&f_idx) {
            branches_added += 1;
            fields_added += fb.bindings.len();
        }
    }

    AdditiveMergeSummary {
        branches_before,
        branches_after,
        branches_added,
        branches_updated,
        fields_added,
    }
}

/// Detect whether `drifted_samples` qualify for pure-unseen Incremental Delta Drift Repair:
/// - `prior_ir` already has `>= 1` branch and an explicit `discriminator_path` (no `< 4` cliff),
/// - `drifted_samples` contain newly unseen discriminator values NOT matched by any v1 rule, AND
/// - any already-seen discriminator samples in `drifted_samples` still pass v1 cleanly.
#[cfg_attr(not(test), allow(dead_code))]
fn try_prepare_delta_drift_samples(
    prior_ir: &OcsfParserIr,
    v1_vrl: &str,
    drifted_samples: &[String],
    contract: &OcsfContract,
) -> Option<(Vec<String>, Vec<String>)> {
    if prior_ir.router.branches.is_empty() {
        return None;
    }
    let disc_path = prior_ir.router.discriminator_path.as_ref()?;
    if disc_path.is_empty() || drifted_samples.is_empty() {
        return None;
    }

    let parsed_objs = crate::profiler::extract_parsed_objects_for_samples(
        drifted_samples,
        Some(&prior_ir.framing.format),
    );
    let (_, unwrapped) = crate::profiler::unwrap_envelopes(drifted_samples);
    let mut unseen_samples = Vec::new();
    let mut seen_samples = Vec::new();

    for (idx, (raw, unw)) in drifted_samples.iter().zip(unwrapped.iter()).enumerate() {
        if raw.trim().is_empty() {
            continue;
        }
        let disc_val = parsed_objs
            .get(&idx)
            .and_then(|obj| extract_obj_discriminator_value(obj, disc_path))
            .or_else(|| extract_sample_discriminator_value(unw, disc_path))
            .map(|raw| match &prior_ir.router.discriminator_normalize {
                Some(norm) => norm.apply(&raw),
                None => raw,
            });
        match disc_val {
            Some(val) if !prior_ir_matches_discriminator_value(prior_ir, &val) => {
                unseen_samples.push(raw.clone());
            }
            Some(_) => seen_samples.push(raw.clone()),
            None => continue,
        }
    }

    if unseen_samples.is_empty() {
        return None;
    }

    if !seen_samples.is_empty() {
        let compiled = compile_vrl_safe(v1_vrl).ok()?;
        for sample in &seen_samples {
            let out = execute_vrl_on_sample(&compiled, sample).ok()?;
            let uid = extract_u32(&out, "class_uid").unwrap_or(0);
            if uid == 0 {
                return None;
            }
            let val = contract.validate_event(&out);
            if !val.valid || !val.errors.is_empty() {
                return None;
            }
        }
    }

    Some((disc_path.clone(), unseen_samples))
}

/// Profile `samples` while ensuring sub-clusters are cleanly partitioned by `disc_path`
/// even when all samples belong to 1 unseen event type or share identical schema keys.
fn build_discriminator_partitioned_profile(
    samples: &[String],
    disc_path: &[String],
    disc_norm: Option<&crate::ir::DiscriminatorNormalize>,
    format_hint: Option<&crate::types::DetectedFormat>,
) -> FeedProfile {
    let mut base = crate::profiler::profile_samples(samples);
    if base.discriminator_path.as_deref() == Some(disc_path)
        && base.discriminator_normalize.as_ref() == disc_norm
        && !base.sub_clusters.is_empty()
        && base
            .sub_clusters
            .iter()
            .all(|c| c.discriminator_value.is_some())
    {
        return base;
    }

    let parsed_objs = crate::profiler::extract_parsed_objects_for_samples(
        samples,
        format_hint.or(Some(&base.format)),
    );
    let mut groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, unw) in base.unwrapped_samples.iter().enumerate() {
        let disc_val = parsed_objs
            .get(&idx)
            .and_then(|obj| extract_obj_discriminator_value(obj, disc_path))
            .or_else(|| extract_sample_discriminator_value(unw, disc_path))
            .map(|raw| match disc_norm {
                Some(norm) => norm.apply(&raw),
                None => raw,
            });
        if let Some(val) = disc_val {
            groups.entry(val).or_default().push(idx);
        }
    }
    if groups.is_empty() {
        return base;
    }

    let mut sub_clusters = Vec::with_capacity(groups.len());
    for (disc_val, indices) in groups {
        let subset: Vec<String> = indices
            .iter()
            .filter_map(|&i| samples.get(i).cloned())
            .collect();
        let sub_prof = crate::profiler::profile_samples(&subset);
        let first_cluster = sub_prof.sub_clusters.into_iter().next().unwrap_or_default();
        sub_clusters.push(SubClusterProfile {
            cluster_id: format!("disc_{disc_val}"),
            discriminator_value: Some(disc_val),
            sample_indices: indices.clone(),
            sample_count: indices.len(),
            fields: first_cluster.fields,
            candidate_classes: first_cluster.candidate_classes,
            representative_samples: first_cluster.representative_samples,
            templates: first_cluster.templates,
            profile_hints: first_cluster.profile_hints,
        });
    }

    base.discriminator_path = Some(disc_path.to_vec());
    base.discriminator_normalize = disc_norm.cloned();
    base.sub_clusters = sub_clusters;
    base
}

/// Count distinct canonical non-envelope OCSF leaf paths populated across verified outputs
/// (falling back to non-`unmapped` IR bindings when outputs are unavailable).
fn count_distinct_ocsf_paths_mapped(ir: &OcsfParserIr, outputs: &[JsonValue]) -> usize {
    let mut paths: BTreeSet<String> = BTreeSet::new();
    for out in outputs {
        if out.get("class_uid").and_then(JsonValue::as_u64) == Some(0) {
            continue;
        }
        collect_mapped_ocsf_leaf_paths(out, "", &mut paths);
    }
    if paths.is_empty() {
        for branch in &ir.router.branches {
            for b in &branch.bindings {
                if !b.target_path.starts_with("unmapped.") && b.target_path != "unmapped" {
                    paths.insert(b.target_path.clone());
                }
            }
        }
    }
    paths.len()
}

/// Collect populated non-envelope, non-`unmapped`, non-`raw_data` OCSF leaf paths from a JSON event.
fn extract_critical_golden_values(val: &JsonValue) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for &path in CRITICAL_GOLDEN_STABILITY_PATHS {
        let mut cur = val;
        let mut found = true;
        for seg in path.split('.') {
            match cur.get(seg) {
                Some(next) => cur = next,
                None => {
                    found = false;
                    break;
                }
            }
        }
        if !found {
            continue;
        }
        let extracted = match cur {
            JsonValue::String(s) => {
                let t = s.trim();
                if t.is_empty() || t == "-" || t.eq_ignore_ascii_case("unknown") {
                    None
                } else {
                    Some(t.to_string())
                }
            }
            JsonValue::Number(n) => Some(n.to_string()),
            JsonValue::Bool(b) => Some(b.to_string()),
            _ => None,
        };
        if let Some(v) = extracted {
            out.insert(path.to_string(), v);
        }
    }
    out
}

/// Top-level keys that are classification or envelope, not mapped fields.
const MAPPED_LEAF_ENVELOPE_ROOTS: &[&str] = &[
    "class_uid",
    "class_name",
    "category_uid",
    "category_name",
    "type_uid",
    "type_name",
    "activity_id",
    "activity_name",
    "severity_id",
    "severity",
    "metadata",
    "unmapped",
    "raw_data",
];

fn collect_mapped_ocsf_leaf_paths(val: &JsonValue, prefix: &str, out: &mut BTreeSet<String>) {
    const ENVELOPE_ROOTS: &[&str] = MAPPED_LEAF_ENVELOPE_ROOTS;
    match val {
        JsonValue::Object(map) => {
            for (k, v) in map {
                if prefix.is_empty() && ENVELOPE_ROOTS.contains(&k.as_str()) {
                    continue;
                }
                let next = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                collect_mapped_ocsf_leaf_paths(v, &next, out);
            }
        }
        JsonValue::Array(items) => {
            for item in items {
                collect_mapped_ocsf_leaf_paths(item, prefix, out);
            }
        }
        JsonValue::Null => {}
        JsonValue::String(s) => {
            let t = s.trim();
            if !prefix.is_empty() && !t.is_empty() && t != "-" {
                out.insert(prefix.to_string());
            }
        }
        JsonValue::Number(_) | JsonValue::Bool(_) => {
            if !prefix.is_empty() {
                out.insert(prefix.to_string());
            }
        }
    }
}

/// Wave 6C (B5): mapped OCSF leaf values of an event, keyed by path (same exclusions as
/// [`collect_mapped_ocsf_leaf_paths`]); array items under one path are collected and sorted.
fn collect_mapped_ocsf_leaf_values(val: &JsonValue) -> BTreeMap<String, Vec<String>> {
    fn walk(val: &JsonValue, prefix: &str, out: &mut BTreeMap<String, Vec<String>>) {
        match val {
            JsonValue::Object(map) => {
                for (k, v) in map {
                    if prefix.is_empty() && MAPPED_LEAF_ENVELOPE_ROOTS.contains(&k.as_str()) {
                        continue;
                    }
                    let next = if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") };
                    walk(v, &next, out);
                }
            }
            JsonValue::Array(items) => {
                for item in items {
                    walk(item, prefix, out);
                }
            }
            JsonValue::Null => {}
            JsonValue::String(s) => {
                let t = s.trim();
                if !prefix.is_empty() && !t.is_empty() && t != "-" {
                    out.entry(prefix.to_string()).or_default().push(t.to_ascii_lowercase());
                }
            }
            JsonValue::Number(n) => {
                if !prefix.is_empty() {
                    let canon = n.as_f64().map(|f| f.to_string()).unwrap_or_else(|| n.to_string());
                    out.entry(prefix.to_string()).or_default().push(canon);
                }
            }
            JsonValue::Bool(b) => {
                if !prefix.is_empty() {
                    out.entry(prefix.to_string()).or_default().push(b.to_string());
                }
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(val, "", &mut out);
    for v in out.values_mut() {
        v.sort();
    }
    out
}

/// Wave 6C (B5): v1's values for a path are evidence from the raw golden line when every one
/// of them (3+ characters, lowercased) appears in it literally. Only such values are held fixed.
fn golden_values_have_raw_evidence(raw_lc: &str, values: &[String]) -> bool {
    !values.is_empty() && values.iter().all(|v| v.chars().count() >= 3 && raw_lc.contains(v.as_str()))
}

/// Parse an existing `parser.yaml` document and extract its VRL source and golden regression
/// assertions (`samples:` with `expect.class_uid` / `expect.activity_id`).
pub fn parse_parser_yaml(yaml: &str) -> Result<ParsedParserYaml> {
    let doc: serde_yaml::Value =
        serde_yaml::from_str(yaml).context("failed to parse parser.yaml as YAML")?;
    let map = doc
        .as_mapping()
        .ok_or_else(|| anyhow!("parser.yaml root must be a YAML mapping"))?;

    let get_str = |key: &str| -> Option<String> {
        map.get(serde_yaml::Value::String(key.to_string()))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
    };

    // P1-01: Enforce strict typed schema parity with `nano_spool::ingest::ParserYaml` so
    // non-sequence `match_values` (e.g. scalar string), non-sequence `samples`, or wrong-typed
    // metadata fields can NEVER pass API parsing only to fail cold ingest YAML deserialization.
    let match_values_key = serde_yaml::Value::String("match_values".to_string());
    let mut match_values_first: Option<String> = None;
    if let Some(mv_val) = map.get(&match_values_key) {
        let Some(seq) = mv_val.as_sequence() else {
            bail!("parser.yaml `match_values` must be a YAML sequence of strings");
        };
        for (idx, item) in seq.iter().enumerate() {
            let Some(s) = item.as_str() else {
                bail!("parser.yaml `match_values[{idx}]` must be a string");
            };
            if match_values_first.is_none() && !s.trim().is_empty() {
                match_values_first = Some(s.to_string());
            }
        }
    }
    if let Some(samples_val) = map.get(serde_yaml::Value::String("samples".to_string())) {
        if !samples_val.is_sequence() {
            bail!("parser.yaml `samples` must be a YAML sequence");
        }
    }
    if let Some(allow_val) = map.get(serde_yaml::Value::String("allow_base_event".to_string())) {
        if !allow_val.is_bool() {
            bail!("parser.yaml `allow_base_event` must be a boolean");
        }
    }
    let ocsf_auto_normalize = if let Some(norm_val) =
        map.get(serde_yaml::Value::String("ocsf_auto_normalize".to_string()))
    {
        let Some(b) = norm_val.as_bool() else {
            bail!("parser.yaml `ocsf_auto_normalize` must be a boolean");
        };
        b
    } else {
        false
    };
    for opt_str_key in [
        "display_name",
        "version",
        "category",
        "vendor",
        "product",
        "default_timezone",
    ] {
        if let Some(v) = map.get(serde_yaml::Value::String(opt_str_key.to_string())) {
            if !v.is_null() && !v.is_string() {
                bail!("parser.yaml `{opt_str_key}` must be a string or null");
            }
        }
    }
    if let Some(v) = map.get(serde_yaml::Value::String("ocsf_version".to_string())) {
        if !v.is_string() {
            bail!("parser.yaml `ocsf_version` must be a string");
        }
    }
    if let Some(v) = map.get(serde_yaml::Value::String("name".to_string())) {
        if !v.is_string() {
            bail!("parser.yaml `name` must be a string");
        }
    }

    let parser_vrl = get_str("parser_vrl")
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow!("parser.yaml is missing non-empty `parser_vrl` field"))?;

    let name = get_str("name").unwrap_or_else(|| "unknown_parser".to_string());
    let ocsf_version = get_str("ocsf_version");
    let vendor = get_str("vendor");
    let product = get_str("product");

    let source_type = get_str("source_type")
        .or(match_values_first)
        .or_else(|| get_str("product"))
        .or_else(|| Some(name.trim_end_matches("_ocsf").to_string()));

    let mut golden_samples = Vec::new();
    if let Some(samples_seq) = map
        .get(serde_yaml::Value::String("samples".to_string()))
        .and_then(|v| v.as_sequence())
    {
        for (idx, item) in samples_seq.iter().enumerate() {
            let Some(item_map) = item.as_mapping() else {
                continue;
            };
            let raw = item_map
                .get(serde_yaml::Value::String("raw".to_string()))
                .or_else(|| item_map.get(serde_yaml::Value::String("input".to_string())))
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty());
            let Some(raw) = raw else {
                bail!("parser.yaml samples[{idx}] is missing non-empty string `raw` field");
            };

            let expect_map = item_map
                .get(serde_yaml::Value::String("expect".to_string()))
                .and_then(|v| v.as_mapping());

            let expect_class_uid = expect_map
                .and_then(|em| yaml_u32(em, "class_uid"))
                .or_else(|| yaml_u32(item_map, "expect_class_uid"));

            let expect_activity_id = expect_map
                .and_then(|em| yaml_u32(em, "activity_id"))
                .or_else(|| yaml_u32(item_map, "expect_activity_id"));

            if let Some(uid) = expect_class_uid {
                golden_samples.push(GoldenSample {
                    raw: raw.to_string(),
                    expect_class_uid: uid,
                    expect_activity_id,
                });
            }
        }
    }

    let ir = map
        .get(serde_yaml::Value::String("ir".to_string()))
        .and_then(|v| serde_yaml::from_value::<OcsfParserIr>(v.clone()).ok());

    Ok(ParsedParserYaml {
        name,
        source_type,
        ocsf_version,
        vendor,
        product,
        parser_vrl,
        golden_samples,
        ir,
        ocsf_auto_normalize,
    })
}

fn yaml_u32(map: &serde_yaml::Mapping, key: &str) -> Option<u32> {
    let v = map.get(serde_yaml::Value::String(key.to_string()))?;
    if let Some(n) = v.as_u64() {
        return u32::try_from(n).ok();
    }
    if let Some(i) = v.as_i64() {
        return u32::try_from(i).ok();
    }
    if let Some(s) = v.as_str() {
        return s.trim().parse::<u32>().ok();
    }
    None
}

fn collect_top_grounding_cards(
    profile: &FeedProfile,
    contract: &OcsfContract,
) -> Vec<ClassGroundingCard> {

    // Prioritize each sub-cluster's #1 candidate first so multi-event feeds get cards for
    // distinct clusters before runner-up classes of a single cluster.
    let mut primary_scores: BTreeMap<u32, f64> = BTreeMap::new();
    let mut secondary_scores: BTreeMap<u32, f64> = BTreeMap::new();
    for cluster in &profile.sub_clusters {
        for (rank, cand) in cluster.candidate_classes.iter().enumerate() {
            let map = if rank == 0 {
                &mut primary_scores
            } else {
                &mut secondary_scores
            };
            map.entry(cand.class_uid)
                .and_modify(|s| {
                    if cand.score > *s {
                        *s = cand.score;
                    }
                })
                .or_insert(cand.score);
        }
    }

    let sort_desc = |m: BTreeMap<u32, f64>| -> Vec<u32> {
        let mut items: Vec<(u32, f64)> = m.into_iter().collect();
        items.sort_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.0.cmp(&b.0))
        });
        items.into_iter().map(|(uid, _)| uid).collect()
    };

    let mut ordered_uids = sort_desc(primary_scores);
    for uid in sort_desc(secondary_scores) {
        if !ordered_uids.contains(&uid) {
            ordered_uids.push(uid);
        }
    }

    let mut cards = Vec::new();
    for uid in ordered_uids {
        if cards.len() >= 5 {
            break;
        }
        let class_fields = collect_feed_fields_for_class(profile, uid);
        let card = if class_fields.is_empty() {
            contract.grounding_card(uid)
        } else {
            contract.grounding_card_for_profile(uid, &class_fields)
        };
        if let Some(card) = card {
            cards.push(card);
        }
    }
    cards
}

fn collect_feed_fields_for_class(profile: &FeedProfile, class_uid: u32) -> Vec<FieldShapeProfile> {
    let mut by_path: BTreeMap<String, FieldShapeProfile> = BTreeMap::new();
    let mut matched_any_cluster = false;

    for cluster in &profile.sub_clusters {
        if cluster
            .candidate_classes
            .iter()
            .take(3)
            .any(|c| c.class_uid == class_uid)
        {
            matched_any_cluster = true;
            for (path, fp) in &cluster.fields {
                by_path
                    .entry(path.clone())
                    .and_modify(|existing| {
                        if fp.non_empty_count > existing.non_empty_count {
                            *existing = fp.clone();
                        }
                    })
                    .or_insert_with(|| fp.clone());
            }
        }
    }

    if !matched_any_cluster {
        for cluster in &profile.sub_clusters {
            for (path, fp) in &cluster.fields {
                by_path
                    .entry(path.clone())
                    .and_modify(|existing| {
                        if fp.non_empty_count > existing.non_empty_count {
                            *existing = fp.clone();
                        }
                    })
                    .or_insert_with(|| fp.clone());
            }
        }
    }

    by_path.into_values().collect()
}

fn extract_stratified_golden_samples_from_outputs(
    profile: &FeedProfile,
    samples: &[String],
    outputs: &[JsonValue],
    ir: &OcsfParserIr,
    parser_vrl: &str,
    contract: &OcsfContract,
) -> Vec<GoldenSample> {
    let mut selected_indices: Vec<usize> = Vec::new();
    let mut seen_raws = BTreeSet::new();

    if !profile.sub_clusters.is_empty() {
        for cluster in &profile.sub_clusters {
            if let Some(&idx) = cluster.sample_indices.first() {
                if let Some(raw) = samples.get(idx) {
                    if seen_raws.insert(raw.as_str()) {
                        selected_indices.push(idx);
                    }
                }
            }
        }
    } else {
        for (idx, raw) in samples.iter().enumerate().take(3) {
            if seen_raws.insert(raw.as_str()) {
                selected_indices.push(idx);
            }
        }
    }

    let mut raw_goldens = Vec::new();
    for idx in selected_indices {
        if let (Some(raw), Some(out)) = (samples.get(idx), outputs.get(idx)) {
            if crate::verifier::has_truthy_parse_fallback(out) {
                continue;
            }
            if let Some(class_uid) = extract_u32(out, "class_uid") {
                raw_goldens.push(GoldenSample {
                    raw: raw.clone(),
                    expect_class_uid: class_uid,
                    expect_activity_id: extract_u32(out, "activity_id"),
                });
            }
        }
    }
    // P0-09 Part A: deterministically sanitize PII literals and re-execute the compiled VRL
    // on the sanitized goldens before storing them in IR or YAML.
    crate::vrl_compiler::sanitize_and_revalidate_golden_samples(
        &raw_goldens,
        Some(ir),
        parser_vrl,
        contract,
    )
}

fn extract_stratified_golden_samples(
    profile: &FeedProfile,
    samples: &[String],
    ir: &OcsfParserIr,
    parser_vrl: &str,
    contract: &OcsfContract,
) -> Vec<GoldenSample> {
    let Ok(compiled) = compile_vrl_shared(parser_vrl) else {
        return Vec::new();
    };

    let mut selected_raws: Vec<String> = Vec::new();
    let mut seen = BTreeSet::new();

    if !profile.sub_clusters.is_empty() {
        for cluster in &profile.sub_clusters {
            let candidate = cluster
                .sample_indices
                .first()
                .and_then(|&idx| samples.get(idx))
                .or_else(|| cluster.representative_samples.first());
            if let Some(raw) = candidate {
                if seen.insert(raw.clone()) {
                    selected_raws.push(raw.clone());
                }
            }
        }
    } else {
        for raw in samples.iter().take(3) {
            if seen.insert(raw.clone()) {
                selected_raws.push(raw.clone());
            }
        }
    }

    let mut raw_goldens = Vec::new();
    for raw in selected_raws {
        if let Ok(out) = execute_vrl_on_sample(&compiled, &raw) {
            if crate::verifier::has_truthy_parse_fallback(&out) {
                continue;
            }
            if let Some(class_uid) = extract_u32(&out, "class_uid") {
                raw_goldens.push(GoldenSample {
                    raw,
                    expect_class_uid: class_uid,
                    expect_activity_id: extract_u32(&out, "activity_id"),
                });
            }
        }
    }
    crate::vrl_compiler::sanitize_and_revalidate_golden_samples(
        &raw_goldens,
        Some(ir),
        parser_vrl,
        contract,
    )
}

fn merge_golden_samples(target: &mut Vec<GoldenSample>, historical: &[GoldenSample]) {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut merged = Vec::with_capacity(historical.len() + target.len());
    for g in historical {
        if !g.raw.trim().is_empty() && seen.insert(g.raw.clone()) {
            merged.push(g.clone());
        }
    }
    for g in target.drain(..) {
        if !g.raw.trim().is_empty() && seen.insert(g.raw.clone()) {
            merged.push(g);
        }
    }
    *target = merged;
}

/// Merge prior + newly stratified goldens, deterministically sanitize & revalidate (dropping empty
/// strings and `parse_fallback` outputs), and bound to `MAX_EMBEDDED_GOLDEN_CAP` (256) and
/// `MAX_EMBEDDED_GOLDEN_TOTAL_BYTES` (256 KiB) via branch-stratified round-robin selection
/// (`Fable R1 P1-2`).
fn finalize_bounded_golden_samples(
    ir: &OcsfParserIr,
    parser_vrl: &str,
    contract: &OcsfContract,
    prior_goldens: &[GoldenSample],
    mut new_goldens: Vec<GoldenSample>,
) -> Vec<GoldenSample> {
    if !prior_goldens.is_empty() {
        merge_golden_samples(&mut new_goldens, prior_goldens);
    } else {
        new_goldens.retain(|g| !g.raw.trim().is_empty());
    }
    let validated = crate::vrl_compiler::sanitize_and_revalidate_golden_samples(
        &new_goldens,
        Some(ir),
        parser_vrl,
        contract,
    );
    crate::vrl_compiler::stratify_goldens_by_ir_branch(
        ir,
        contract,
        validated,
        crate::vrl_compiler::MAX_EMBEDDED_GOLDEN_CAP,
        crate::vrl_compiler::MAX_EMBEDDED_GOLDEN_TOTAL_BYTES,
    )
}

fn failed_pre_verify_report(samples_tested: usize, errors: Vec<Diagnostic>) -> VerificationReport {
    let mut report = VerificationReport {
        passed: false,
        samples_tested,
        errors,
        ..VerificationReport::default()
    };
    report.counterexample_diff = build_counterexample_diff(&report, &[]);
    report
}

fn candidate_rank(v: &VerificationReport) -> (bool, bool, u8, usize, usize, i64) {
    let has_non_base_events = v
        .class_uid_distribution
        .iter()
        .any(|(&uid, &cnt)| uid != 0 && cnt > 0);
    let gates_passed = u8::from(v.gate1_compile_ok)
        + u8::from(v.gate2_runtime_ok)
        + u8::from(v.gate3_contract_ok)
        + u8::from(v.gate4_linter_ok)
        + u8::from(v.gate5_coverage_ok);
    let inverse_errors = usize::MAX.saturating_sub(v.errors.len());
    let coverage_milli = (v.entity_coverage_score * 1000.0).round() as i64;
    (
        v.passed,
        has_non_base_events,
        gates_passed,
        inverse_errors,
        v.samples_parsed_ok,
        coverage_milli,
    )
}

fn update_best_candidate_tracked(
    best: &mut Option<CandidateAttempt>,
    candidate: CandidateAttempt,
) -> bool {
    let replace = match best {
        None => true,
        Some(prev) => candidate_rank(&candidate.verification) > candidate_rank(&prev.verification),
    };
    if replace {
        *best = Some(candidate);
        true
    } else {
        false
    }
}

/// Extract top unmapped source keys (with short example values) still sitting in `unmapped.*`
/// across sample outputs, skipping empty placeholders and pure syslog/SIEM envelope boilerplate.
fn collect_remaining_unmapped_fields(sample_outputs: &[JsonValue], limit: usize) -> Vec<String> {
    let mut counts: BTreeMap<String, (usize, String)> = BTreeMap::new();
    for out in sample_outputs {
        let Some(unmapped) = out.get("unmapped").and_then(JsonValue::as_object) else {
            continue;
        };
        for (k, v) in unmapped {
            let kl = k.to_ascii_lowercase();
            if matches!(
                kl.as_str(),
                "message"
                    | "raw_data"
                    | "facility"
                    | "version"
                    | "timestamp"
                    | "time"
                    | "timegenerated"
                    | "sourcesystem"
                    | "procid"
                    | "hostname"
            ) {
                continue;
            }
            let val_preview = match v {
                JsonValue::String(s) => {
                    let t = s.trim();
                    if t.is_empty() {
                        continue;
                    }
                    let mut p: String = t.chars().take(36).collect();
                    if t.chars().count() > 36 {
                        p.push('…');
                    }
                    p
                }
                JsonValue::Number(n) => n.to_string(),
                JsonValue::Bool(b) => b.to_string(),
                _ => continue,
            };
            let entry = counts.entry(k.clone()).or_insert_with(|| (0, val_preview));
            entry.0 += 1;
        }
    }
    let mut items: Vec<(String, usize, String)> = counts
        .into_iter()
        .map(|(k, (cnt, ex))| (k, cnt, ex))
        .collect();
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    items
        .into_iter()
        .take(limit)
        .map(|(k, _, ex)| format!("{k}=\"{ex}\""))
        .collect()
}

/// When an LLM emits a branch with the same `class_uid` and compatible framing format as an
/// offline deterministic seed branch, backfill any valid offline bindings whose target path and
/// source path were not already mapped by the LLM.
fn backfill_same_class_bindings_from_seed(
    ir: &mut OcsfParserIr,
    seed: &OcsfParserIr,
    profile: &FeedProfile,
) -> usize {
    if ir.framing.format != seed.framing.format || ir.framing.format != profile.format {
        return 0;
    }
    let mut added = 0usize;
    for branch in &mut ir.router.branches {
        if branch.class_uid == 0 {
            continue;
        }
        let matching_seed = seed
            .router
            .branches
            .iter()
            .find(|sb| {
                sb.class_uid == branch.class_uid
                    && !branch.match_values.is_empty()
                    && sb.match_values.iter().any(|smv| {
                        branch
                            .match_values
                            .iter()
                            .any(|mv| mv.eq_ignore_ascii_case(smv))
                    })
            })
            .or_else(|| {
                seed.router
                    .branches
                    .iter()
                    .find(|sb| sb.class_uid == branch.class_uid)
            });
        let Some(sb) = matching_seed else {
            continue;
        };
        let mut existing_targets: BTreeSet<String> = branch
            .bindings
            .iter()
            .map(|b| b.target_path.clone())
            .collect();
        let mut existing_sources: BTreeSet<String> = branch
            .bindings
            .iter()
            .filter_map(|b| b.transform.primary_source_path())
            .map(|segs| segs.join(".").to_ascii_lowercase())
            .collect();
        for s_bind in &sb.bindings {
            if s_bind.target_path.starts_with("unmapped.")
                || existing_targets.contains(&s_bind.target_path)
            {
                continue;
            }
            if let Some(src_segs) = s_bind.transform.primary_source_path() {
                let src_key = src_segs.join(".").to_ascii_lowercase();
                if existing_sources.contains(&src_key) {
                    continue;
                }
                existing_sources.insert(src_key);
            }
            existing_targets.insert(s_bind.target_path.clone());
            branch.bindings.push(s_bind.clone());
            added += 1;
        }
    }
    added
}

/// Deterministic 80/20 train/holdout split (`B1`/`B14`) for feeds with `>= 10` samples.
/// - Small-sample feeds (`< 10` samples) return `(all_samples, [])` unchanged.
/// - Single-cluster feeds deterministically hold out every 5th sample (`idx % 5 == 4`, min 2, 20%).
/// - Multiplexed feeds (`sub_clusters.len() > 1`) stratify holdout across sub-clusters with
///   `>= 2` samples so every discriminator value retains at least one training sample.
pub(crate) fn split_train_holdout_samples(
    full_profile: &FeedProfile,
    samples: &[String],
) -> (Vec<String>, Vec<String>) {
    if samples.len() < 10 {
        return (samples.to_vec(), Vec::new());
    }

    let target_holdout = (samples.len() / 5).max(2);
    let mut holdout_indices: BTreeSet<usize> = BTreeSet::new();

    if full_profile.sub_clusters.len() <= 1 {
        for idx in 0..samples.len() {
            if idx % 5 == 4 {
                holdout_indices.insert(idx);
            }
        }
    } else {
        let mut eligible: Vec<usize> = Vec::new();
        for sc in &full_profile.sub_clusters {
            if sc.sample_indices.len() >= 2 {
                for &idx in &sc.sample_indices[1..] {
                    if idx < samples.len() {
                        eligible.push(idx);
                    }
                }
            }
        }
        eligible.sort_unstable();
        eligible.dedup();
        if eligible.len() < 2 {
            return (samples.to_vec(), Vec::new());
        }
        for &idx in &eligible {
            if idx % 5 == 4 {
                holdout_indices.insert(idx);
            }
        }
        let goal = target_holdout.min(eligible.len());
        if holdout_indices.len() < goal {
            let remaining: Vec<usize> = eligible
                .into_iter()
                .filter(|idx| !holdout_indices.contains(idx))
                .collect();
            let need = goal - holdout_indices.len();
            if need > 0 && !remaining.is_empty() {
                let step = (remaining.len() / need).max(1);
                let mut pos = 0usize;
                while holdout_indices.len() < goal && pos < remaining.len() {
                    holdout_indices.insert(remaining[pos]);
                    pos += step;
                }
                for idx in remaining {
                    if holdout_indices.len() >= goal {
                        break;
                    }
                    holdout_indices.insert(idx);
                }
            }
        }
    }

    if holdout_indices.is_empty() {
        return (samples.to_vec(), Vec::new());
    }

    let mut train = Vec::with_capacity(samples.len().saturating_sub(holdout_indices.len()));
    let mut holdout = Vec::with_capacity(holdout_indices.len());
    for (idx, s) in samples.iter().enumerate() {
        if holdout_indices.contains(&idx) {
            holdout.push(s.clone());
        } else {
            train.push(s.clone());
        }
    }
    (train, holdout)
}

fn extract_u32(val: &JsonValue, key: &str) -> Option<u32> {
    val.get(key)
        .and_then(|v| v.as_u64().or_else(|| v.as_i64().and_then(|i| u64::try_from(i).ok())))
        .and_then(|n| u32::try_from(n).ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{ActivityRule, BranchSpec, FramingSpec, RouterSpec};
    use crate::types::{DetectedFormat, EnvelopeKind};
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    fn make_branch_ir(parser_name: &str, class_uid: u32, empty_branches: bool) -> OcsfParserIr {
        OcsfParserIr {
            parser_name: parser_name.to_string(),
            source_type: "mock_http".to_string(),
            vendor_name: "MockVendor".to_string(),
            product_name: "MockProxy".to_string(),
            ocsf_version: "1.9.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: if empty_branches {
                    Vec::new()
                } else {
                    vec![BranchSpec {
                        name: "default".to_string(),
                        match_values: Vec::new(),
                        match_conditions: Vec::new(),
                        class_uid,
                        class_name: "HTTP Activity".to_string(),
                        category_uid: 4,
                        category_name: "Network Activity".to_string(),
                        activity: ActivityRule::Mapped {
                            source: crate::ir::TransformOp::Path {
                                segments: vec!["method".to_string()],
                            },
                            cases: std::collections::BTreeMap::from([
                                ("get".to_string(), (3, "Get".to_string())),
                                ("post".to_string(), (6, "Post".to_string())),
                                ("delete".to_string(), (2, "Delete".to_string())),
                            ]),
                            default_id: 3,
                            default_name: "Get".to_string(),
                        },
                        time: None,
                        status: None,
                        severity_source: None,
                        bindings: Vec::new(),
                        explicit_profiles: Vec::new(),
                    }]
                },
            },
            golden_samples: Vec::new(),
        }
    }

    /// Test-only IR->VRL compiler emitting real VRL 0.38 matching `ir.parser_name` mode.
    fn mock_vrl_compiler(ir: &OcsfParserIr) -> Result<String> {
        if ir.parser_name == "broken_vrl_round1" {
            // Triggers Gate 1 compile failure (blocked function `get_env_var`).
            return Ok(
                "secret = get_env_var!(\"SECRET\")\n. = { \"class_uid\": 0, \"raw_data\": secret }\n"
                    .to_string(),
            );
        }
        if ir.parser_name == "broken_garbage_round1" {
            // Compiles cleanly, but fails Gate 2 garbage routing.
            return Ok(
                "raw = string!(.message)\n. = { \"class_uid\": 4002, \"raw_data\": raw }\n"
                    .to_string(),
            );
        }
        let class_uid = ir.router.branches.first().map(|b| b.class_uid).unwrap_or(0);
        let ver = if ir.ocsf_version.is_empty() {
            "1.10.0"
        } else {
            ir.ocsf_version.as_str()
        };
        Ok(format!(
            r#"
raw_log = string!(.message)
parsed, err = parse_json(raw_log)
if err != null || !is_object(parsed) {{
    . = {{ "class_uid": 0, "raw_data": raw_log, "time": 0 }}
}} else {{
    p = object!(parsed)
    m = upcase(to_string(p.method) ?? "GET")
    sc = to_int(p.status_code) ?? 200
    cip = to_string(p.client_ip) ?? "10.0.0.1"
    aid = if m == "POST" {{ 6 }} else if m == "DELETE" {{ 2 }} else {{ 3 }}
    . = {{
        "class_uid": {class_uid},
        "category_uid": 4,
        "activity_id": aid,
        "type_uid": {class_uid} * 100 + aid,
        "severity_id": 1,
        "time": 1732664142375,
        "metadata": {{ "version": "{ver}", "product": {{ "name": "MockProxy", "vendor_name": "Test" }} }},
        "src_endpoint": {{ "ip": cip }},
        "http_request": {{ "http_method": m }},
        "http_response": {{ "code": sc }},
        "raw_data": raw_log
    }}
}}
"#
        ))
    }

    struct ScriptedRepairBackend {
        calls: AtomicUsize,
        seen_diffs: Mutex<Vec<String>>,
        round1_name: String,
        round2_uid: u32,
    }

    #[async_trait]
    impl SynthesizerBackend for ScriptedRepairBackend {
        fn name(&self) -> &str {
            "scripted-mock"
        }

        async fn synthesize(&self, req: &SynthesisRequest<'_>) -> Result<OcsfParserIr> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            self.seen_diffs
                .lock()
                .unwrap()
                .push(req.counterexample_diff.to_string());
            if n == 1 {
                Ok(make_branch_ir(&self.round1_name, 4002, false))
            } else {
                assert!(
                    !req.counterexample_diff.is_empty(),
                    "Round 2 must receive non-empty CounterexampleDiff"
                );
                assert!(req.prior_ir.is_some(), "Round 2 must receive prior_ir");
                Ok(make_branch_ir("repaired_round2", self.round2_uid, false))
            }
        }
    }

    struct ConstantBackend {
        class_uid: u32,
    }

    #[async_trait]
    impl SynthesizerBackend for ConstantBackend {
        fn name(&self) -> &str {
            "constant-mock"
        }

        async fn synthesize(&self, _req: &SynthesisRequest<'_>) -> Result<OcsfParserIr> {
            Ok(make_branch_ir("v2_candidate", self.class_uid, false))
        }
    }

    #[tokio::test]
    async fn cegis_multi_round_repairs_gate1_and_gate2_failures_in_two_rounds() {
        let samples = vec![
            r#"{"client_ip":"10.1.4.55","method":"GET","status_code":200}"#.to_string(),
            r#"{"client_ip":"10.1.6.173","method":"POST","status_code":201}"#.to_string(),
        ];

        // Case 1: Round 1 fails Gate 1 (get_env_var) -> CounterexampleDiff -> Round 2 passes!
        let backend = Arc::new(ScriptedRepairBackend {
            calls: AtomicUsize::new(0),
            seen_diffs: Mutex::new(Vec::new()),
            round1_name: "broken_vrl_round1".to_string(),
            round2_uid: 4002,
        });
        let engine = ForgeEngine::with_backend(ForgeConfig::default(), backend.clone())
            .with_compiler(mock_vrl_compiler);

        let artifact = engine.forge(&samples, Some("mock_http")).await.unwrap();
        assert!(artifact.verification.passed);
        assert_eq!(artifact.rounds_used, 2);
        assert_eq!(backend.calls.load(Ordering::SeqCst), 2);
        {
            let diffs = backend.seen_diffs.lock().unwrap();
            assert!(diffs[0].is_empty());
            assert!(diffs[1].contains("gate1_compile"));
            assert!(diffs[1].contains("VRL_COMPILE_ERROR"));
        }
        assert!(!artifact.ir.golden_samples.is_empty());
        assert_eq!(artifact.ir.golden_samples[0].expect_class_uid, 4002);

        // Case 2: Round 1 fails Gate 2 (garbage not routed to Base Event) -> Round 2 passes!
        let backend2 = Arc::new(ScriptedRepairBackend {
            calls: AtomicUsize::new(0),
            seen_diffs: Mutex::new(Vec::new()),
            round1_name: "broken_garbage_round1".to_string(),
            round2_uid: 4002,
        });
        let engine2 = ForgeEngine::with_backend(ForgeConfig::default(), backend2.clone())
            .with_compiler(mock_vrl_compiler);
        let artifact2 = engine2.forge(&samples, Some("mock_http")).await.unwrap();
        assert!(artifact2.verification.passed);
        assert_eq!(artifact2.rounds_used, 2);
        let diffs2 = backend2.seen_diffs.lock().unwrap();
        assert!(diffs2[1].contains("GARBAGE_NOT_ROUTED_TO_BASE"));
    }

    #[tokio::test]
    async fn cegis_static_ir_invalid_feeds_next_round() {
        struct StaticThenValidBackend(AtomicUsize);
        #[async_trait]
        impl SynthesizerBackend for StaticThenValidBackend {
            fn name(&self) -> &str {
                "static-then-valid"
            }
            async fn synthesize(&self, req: &SynthesisRequest<'_>) -> Result<OcsfParserIr> {
                let n = self.0.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 1 {
                    Ok(make_branch_ir("empty_branches", 4002, true))
                } else {
                    assert!(req
                        .prior_diagnostics
                        .iter()
                        .any(|d| d.code == "IR_STATIC_INVALID"));
                    Ok(make_branch_ir("valid_round2", 4002, false))
                }
            }
        }

        let engine = ForgeEngine::with_backend(
            ForgeConfig::default(),
            Arc::new(StaticThenValidBackend(AtomicUsize::new(0))),
        )
        .with_compiler(mock_vrl_compiler);
        let samples = vec![
            r#"{"client_ip":"10.1.4.55","method":"GET","status_code":200}"#.to_string(),
        ];
        let artifact = engine.forge(&samples, Some("mock_http")).await.unwrap();
        assert!(artifact.verification.passed);
        assert_eq!(artifact.rounds_used, 2);
    }

    #[tokio::test]
    async fn repair_on_drift_enforces_hard_golden_regression_gate() {
        let existing_yaml = r#"
name: mock_http_ocsf
ocsf_version: "1.9.0"
match_values:
  - mock_http
parser_vrl: |
  raw_log = string!(.message)
  . = { "class_uid": 4002, "raw_data": raw_log, "time": 1732664142375 }
samples:
  - raw: '{"client_ip":"10.1.4.55","method":"GET","status_code":200}'
    expect:
      class_uid: 4002
      activity_id: 3
  - raw: '{"client_ip":"10.1.6.173","method":"POST","status_code":201}'
    expect:
      class_uid: 4002
"#;
        let drifted = vec![
            r#"{"client_ip":"10.1.9.10","method":"DELETE","status_code":204,"new_field":"v2"}"#
                .to_string(),
        ];

        // Passing drift repair: v2 preserves class_uid == 4002 for 100% of historical golden samples
        let good_engine = ForgeEngine::with_backend(
            ForgeConfig::default(),
            Arc::new(ConstantBackend { class_uid: 4002 }),
        )
        .with_compiler(mock_vrl_compiler);
        let ok_res = good_engine
            .repair_on_drift(existing_yaml, &drifted)
            .await
            .unwrap();
        assert_eq!(ok_res.golden_total, 2);
        assert_eq!(ok_res.golden_passed, 2);
        assert!(ok_res.promotion_allowed);
        assert!(ok_res.regression_errors.is_empty());

        // Failing drift repair: v2 misclassifies historical golden samples as 4001 -> BLOCKED!
        let bad_engine = ForgeEngine::with_backend(
            ForgeConfig::default(),
            Arc::new(ConstantBackend { class_uid: 4001 }),
        )
        .with_compiler(mock_vrl_compiler);
        let bad_res = bad_engine
            .repair_on_drift(existing_yaml, &drifted)
            .await
            .unwrap();
        assert_eq!(bad_res.golden_total, 2);
        assert_eq!(bad_res.golden_passed, 0);
        assert!(!bad_res.promotion_allowed);
        assert_eq!(bad_res.regression_errors.len(), 2);
        assert!(bad_res.regression_errors[0].contains("expected class_uid=4002, got Some(4001)"));
    }

    #[tokio::test]
    async fn cegis_escalating_backend_skips_fallback_on_pass_and_escalates_on_5gate_failure() {
        use crate::backend::EscalatingBackend;

        struct CountingBackend {
            label: &'static str,
            ir_name: &'static str,
            calls: AtomicUsize,
        }

        #[async_trait]
        impl SynthesizerBackend for CountingBackend {
            fn name(&self) -> &str {
                self.label
            }

            async fn synthesize(&self, _req: &SynthesisRequest<'_>) -> Result<OcsfParserIr> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(make_branch_ir(self.ir_name, 4002, false))
            }
        }

        let samples = vec![
            r#"{"client_ip":"10.1.4.55","method":"GET","status_code":200}"#.to_string(),
            r#"{"client_ip":"10.1.6.173","method":"POST","status_code":201}"#.to_string(),
        ];

        // 1. Primary passes 5-Gate -> fallback must NOT be called at all.
        let good_primary = Arc::new(CountingBackend {
            label: "primary-local",
            ir_name: "good_primary",
            calls: AtomicUsize::new(0),
        });
        let unused_fallback = Arc::new(CountingBackend {
            label: "fallback-remote",
            ir_name: "good_fallback",
            calls: AtomicUsize::new(0),
        });
        let esc_pass = Arc::new(EscalatingBackend::new(
            good_primary.clone(),
            Some(unused_fallback.clone()),
        ));
        let engine_pass = ForgeEngine::with_backend(
            ForgeConfig {
                max_rounds: 2,
                min_entity_coverage: 0.0,
                ..ForgeConfig::default()
            },
            esc_pass,
        )
        .with_compiler(mock_vrl_compiler);

        let art_pass = engine_pass.forge(&samples, Some("mock_http")).await.unwrap();
        assert!(art_pass.verification.passed);
        assert_eq!(art_pass.backend_used, "primary-local");
        assert_eq!(good_primary.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            unused_fallback.calls.load(Ordering::SeqCst),
            0,
            "fallback must never be called when primary passes 5-Gate verification"
        );

        // 2. Primary fails 5-Gate across all rounds -> escalates cleanly to fallback and passes!
        let bad_primary = Arc::new(CountingBackend {
            label: "primary-small",
            ir_name: "broken_garbage_round1",
            calls: AtomicUsize::new(0),
        });
        let rescue_fallback = Arc::new(CountingBackend {
            label: "fallback-strong",
            ir_name: "good_fallback",
            calls: AtomicUsize::new(0),
        });
        let esc_fail = Arc::new(EscalatingBackend::new(
            bad_primary.clone(),
            Some(rescue_fallback.clone()),
        ));
        let engine_fail = ForgeEngine::with_backend(
            ForgeConfig {
                max_rounds: 2,
                min_entity_coverage: 0.0,
                ..ForgeConfig::default()
            },
            esc_fail,
        )
        .with_compiler(mock_vrl_compiler);

        let art_esc = engine_fail.forge(&samples, Some("mock_http")).await.unwrap();
        assert!(art_esc.verification.passed);
        assert_eq!(art_esc.backend_used, "primary-small->fallback-strong");
        assert_eq!(bad_primary.calls.load(Ordering::SeqCst), 2);
        assert_eq!(rescue_fallback.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn repair_on_drift_blocks_when_golden_expect_activity_id_regresses() {
        // Sample expects class_uid=4002 AND activity_id=9 (Connect), but mock_vrl_compiler emits
        // activity_id=3 (Get) for GET requests -> MUST be blocked by the golden regression gate!
        let existing_yaml = r#"
name: mock_http_ocsf
ocsf_version: "1.10.0"
match_values:
  - mock_http
parser_vrl: |
  raw_log = string!(.message)
  . = { "class_uid": 4002, "activity_id": 9, "raw_data": raw_log, "time": 1732664142375 }
samples:
  - raw: '{"client_ip":"10.1.4.55","method":"GET","status_code":200}'
    expect:
      class_uid: 4002
      activity_id: 9
"#;
        let drifted = vec![
            r#"{"client_ip":"10.1.9.10","method":"POST","status_code":201,"new_field":"v2"}"#
                .to_string(),
        ];

        let engine = ForgeEngine::with_backend(
            ForgeConfig::default(),
            Arc::new(ConstantBackend { class_uid: 4002 }),
        )
        .with_compiler(mock_vrl_compiler);
        let res = engine.repair_on_drift(existing_yaml, &drifted).await.unwrap();
        assert_eq!(res.golden_total, 1);
        assert_eq!(res.golden_passed, 0);
        assert!(
            !res.promotion_allowed,
            "activity_id mismatch on golden sample MUST block drift repair promotion"
        );
        assert!(
            res.regression_errors
                .iter()
                .any(|e| e.contains("expected activity_id=Some(9), got Some(3)")),
            "expected activity_id regression error, got: {:?}",
            res.regression_errors
        );
    }

    #[tokio::test]
    async fn repair_on_drift_with_prior_ir_passes_prior_ir_on_round1_and_blocks_over_10pct_field_drop()
    {
        struct PriorIrCheckingBackend {
            saw_prior_ir_round1: std::sync::atomic::AtomicBool,
            drop_fields: bool,
        }

        #[async_trait]
        impl SynthesizerBackend for PriorIrCheckingBackend {
            fn name(&self) -> &str {
                "prior-ir-check"
            }

            async fn synthesize(&self, req: &SynthesisRequest<'_>) -> Result<OcsfParserIr> {
                if req.round == 1 && req.prior_ir.is_some() {
                    self.saw_prior_ir_round1.store(true, Ordering::SeqCst);
                }
                let mut ir = make_branch_ir(
                    if self.drop_fields {
                        "v2_drops_fields"
                    } else {
                        "v2_preserves_fields"
                    },
                    4002,
                    false,
                );
                ir.ocsf_version = "1.10.0".to_string();
                Ok(ir)
            }
        }

        fn v2_compiler_mode(ir: &OcsfParserIr) -> Result<String> {
            if ir.parser_name == "v2_drops_fields" {
                // Emits same class_uid=4002 + activity_id=3, but silently drops src_endpoint.ip,
                // http_request.user_agent, http_response.code, dst_endpoint.hostname (>10% drop!).
                return Ok(r#"
raw_log = string!(.message)
parsed, err = parse_json(raw_log)
if err != null || !is_object(parsed) {
    . = { "class_uid": 0, "raw_data": raw_log, "time": 0 }
} else {
    . = {
        "class_uid": 4002,
        "category_uid": 4,
        "activity_id": 3,
        "type_uid": 400203,
        "severity_id": 1,
        "time": 1732664142375,
        "metadata": { "version": "1.10.0", "product": { "name": "MockProxy", "vendor_name": "Test" } },
        "http_request": { "http_method": "GET" },
        "raw_data": raw_log
    }
}
"#
                .to_string());
            }
            // Preserves all v1 fields AND maps drifted `pop_region`
            Ok(r#"
raw_log = string!(.message)
parsed, err = parse_json(raw_log)
if err != null || !is_object(parsed) {
    . = { "class_uid": 0, "raw_data": raw_log, "time": 0 }
} else {
    p = object!(parsed)
    . = {
        "class_uid": 4002,
        "category_uid": 4,
        "activity_id": 3,
        "type_uid": 400203,
        "severity_id": 1,
        "time": 1732664142375,
        "metadata": { "version": "1.10.0", "product": { "name": "MockProxy", "vendor_name": "Test" } },
        "src_endpoint": { "ip": to_string(p.client_ip) ?? "10.0.0.1" },
        "dst_endpoint": { "hostname": to_string(p.host) ?? "edge.example" },
        "http_request": { "http_method": upcase(to_string(p.method) ?? "GET"), "user_agent": to_string(p.ua) ?? "curl/8.0" },
        "http_response": { "code": to_int(p.status_code) ?? 200 },
        "raw_data": raw_log
    }
}
"#
            .to_string())
        }

        let existing_yaml = r#"
name: mock_http_ocsf
ocsf_version: "1.10.0"
match_values:
  - mock_http
parser_vrl: |
  raw_log = string!(.message)
  parsed, err = parse_json(raw_log)
  if err != null || !is_object(parsed) {
      . = { "class_uid": 0, "raw_data": raw_log, "time": 0 }
  } else {
      p = object!(parsed)
      . = {
          "class_uid": 4002,
          "category_uid": 4,
          "activity_id": 3,
          "type_uid": 400203,
          "severity_id": 1,
          "time": 1732664142375,
          "metadata": { "version": "1.10.0", "product": { "name": "MockProxy", "vendor_name": "Test" } },
          "src_endpoint": { "ip": to_string(p.client_ip) ?? "10.0.0.1" },
          "dst_endpoint": { "hostname": to_string(p.host) ?? "edge.example" },
          "http_request": { "http_method": upcase(to_string(p.method) ?? "GET"), "user_agent": to_string(p.ua) ?? "curl/8.0" },
          "http_response": { "code": to_int(p.status_code) ?? 200 },
          "raw_data": raw_log
      }
  }
samples:
  - raw: '{"client_ip":"10.1.4.55","host":"api.acme.example","method":"GET","ua":"curl/8.0","status_code":200}'
    expect:
      class_uid: 4002
      activity_id: 3
"#;
        let drifted = vec![
            r#"{"client_ip":"10.1.9.10","host":"api.acme.example","method":"GET","ua":"curl/8.0","status_code":200,"pop_region":"us-east-1"}"#
                .to_string(),
        ];
        let prior_ir = make_branch_ir("mock_http_ocsf", 4002, false);

        // 1. v2 drops >10% of v1 mapped OCSF fields -> BLOCKED by field-coverage regression gate!
        let bad_backend = Arc::new(PriorIrCheckingBackend {
            saw_prior_ir_round1: std::sync::atomic::AtomicBool::new(false),
            drop_fields: true,
        });
        let bad_engine = ForgeEngine::with_backend(
            ForgeConfig {
                max_rounds: 1,
                min_entity_coverage: 0.0,
                ..ForgeConfig::default()
            },
            Arc::clone(&bad_backend) as Arc<dyn SynthesizerBackend>,
        )
        .with_compiler(v2_compiler_mode);

        let blocked = bad_engine
            .repair_on_drift_with_prior_ir(existing_yaml, &drifted, Some(&prior_ir))
            .await
            .unwrap();
        assert!(
            bad_backend.saw_prior_ir_round1.load(Ordering::SeqCst),
            "repair_on_drift_with_prior_ir MUST pass prior_ir on Round 1"
        );
        assert!(
            !blocked.promotion_allowed,
            "v2 dropping >10% of v1 mapped fields MUST be blocked from promotion"
        );
        assert!(
            blocked.v1_field_retention_ratio < 0.90,
            "expected retention < 0.90, got {}",
            blocked.v1_field_retention_ratio
        );
        assert!(!blocked.dropped_v1_fields.is_empty());

        // 2. v2 preserves v1 fields -> ALLOWED!
        let good_backend = Arc::new(PriorIrCheckingBackend {
            saw_prior_ir_round1: std::sync::atomic::AtomicBool::new(false),
            drop_fields: false,
        });
        let good_engine = ForgeEngine::with_backend(
            ForgeConfig {
                max_rounds: 1,
                min_entity_coverage: 0.0,
                ..ForgeConfig::default()
            },
            Arc::clone(&good_backend) as Arc<dyn SynthesizerBackend>,
        )
        .with_compiler(v2_compiler_mode);

        let ok = good_engine
            .repair_on_drift_with_prior_ir(existing_yaml, &drifted, Some(&prior_ir))
            .await
            .unwrap();
        assert!(good_backend.saw_prior_ir_round1.load(Ordering::SeqCst));
        assert!(
            ok.promotion_allowed,
            "preserving v1 fields should allow promotion; errors={:?}",
            ok.regression_errors
        );
        assert!((ok.v1_field_retention_ratio - 1.0).abs() < 1e-9);
        assert!(ok.dropped_v1_fields.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sharded_synthesis_aggregates_token_usage_and_merges_14_event_types() {
        /// Wraps `DeterministicBackend` while reporting synthetic per-call `TokenUsage` and
        /// recording the max sub-cluster count ever sent in a single synthesis request.
        struct UsageTrackingDetBackend {
            calls: AtomicUsize,
            max_clusters_seen: AtomicUsize,
        }

        #[async_trait]
        impl SynthesizerBackend for UsageTrackingDetBackend {
            fn name(&self) -> &str {
                "usage-tracking-det"
            }

            async fn synthesize(&self, req: &SynthesisRequest<'_>) -> Result<OcsfParserIr> {
                Ok(self.synthesize_with_usage(req).await?.0)
            }

            async fn synthesize_with_usage(
                &self,
                req: &SynthesisRequest<'_>,
            ) -> Result<(OcsfParserIr, TokenUsage)> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let n_clusters = req.profile.sub_clusters.len();
                self.max_clusters_seen.fetch_max(n_clusters, Ordering::SeqCst);
                let ir = DeterministicBackend.synthesize(req).await?;
                Ok((
                    ir,
                    TokenUsage {
                        input_tokens: 500,
                        output_tokens: 200,
                        cache_read_tokens: 150,
                        cache_creation_tokens: 50,
                        llm_calls: 1,
                    },
                ))
            }
        }

        // Build 14 distinct event types (7 auth + 7 network), 2 samples each = 28 samples.
        let mut samples = Vec::new();
        for i in 0..7usize {
            for r in 0..2usize {
                samples.push(format!(
                    r#"{{"timestamp":"2026-11-27T12:00:{:02}Z","event_type":"auth_kind_{i:02}","username":"alice_{r}","src_ip":"198.51.100.{}","auth_method":"sso","outcome":"success","service":"idp"}}"#,
                    i * 2 + r,
                    10 + i
                ));
            }
        }
        for i in 0..7usize {
            for r in 0..2usize {
                samples.push(format!(
                    r#"{{"timestamp":"2026-11-27T12:01:{:02}Z","event_type":"net_kind_{i:02}","src_ip":"10.1.0.{}","src_port":{},"dst_ip":"198.51.100.{}","dst_port":443,"protocol":"TCP","action":"allow","bytes_out":{}}}"#,
                    i * 2 + r,
                    10 + i,
                    40000 + i * 10 + r,
                    50 + i,
                    1024 + r * 256
                ));
            }
        }

        let backend = Arc::new(UsageTrackingDetBackend {
            calls: AtomicUsize::new(0),
            max_clusters_seen: AtomicUsize::new(0),
        });
        let engine = ForgeEngine::with_backend(
            ForgeConfig {
                max_rounds: 3,
                shard_subcluster_threshold: 8,
                shard_batch_size: 5,
                shard_concurrency: 3,
                ..ForgeConfig::default()
            },
            Arc::clone(&backend) as Arc<dyn SynthesizerBackend>,
        );

        let artifact = engine.forge(&samples, Some("sharded_demo")).await.unwrap();
        assert!(
            artifact.verification.passed,
            "sharded synthesis must pass all 5 gates; errors={:?}",
            artifact.verification.errors
        );
        // 14 sub-clusters / batch_size 5 -> 3 shards!
        assert_eq!(artifact.shards_synthesized, 3);
        assert!(
            backend.max_clusters_seen.load(Ordering::SeqCst) <= 5,
            "each shard call must see <= shard_batch_size (5) clusters, saw {}",
            backend.max_clusters_seen.load(Ordering::SeqCst)
        );
        let calls = backend.calls.load(Ordering::SeqCst) as u64;
        assert!(calls >= 3);
        assert_eq!(artifact.token_usage.llm_calls, calls);
        assert_eq!(artifact.token_usage.input_tokens, calls * 500);
        assert_eq!(artifact.token_usage.output_tokens, calls * 200);
        assert_eq!(artifact.token_usage.cache_read_tokens, calls * 150);
        assert_eq!(artifact.token_usage.cache_creation_tokens, calls * 50);
        assert!(artifact.distinct_ocsf_paths_mapped >= 5);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn incremental_delta_drift_repair_adds_10_new_types_onto_25_rule_ir_with_o_delta_context() {
        /// Tracks every discriminator value ever sent to the backend during delta repair so we can
        /// prove O(delta) synthesis input (none of the 25 v1 event types are re-synthesized!).
        struct DeltaSpyBackend {
            seen_disc_values: Mutex<BTreeSet<String>>,
            calls: AtomicUsize,
        }

        #[async_trait]
        impl SynthesizerBackend for DeltaSpyBackend {
            fn name(&self) -> &str {
                "delta-spy-det"
            }

            async fn synthesize(&self, req: &SynthesisRequest<'_>) -> Result<OcsfParserIr> {
                Ok(self.synthesize_with_usage(req).await?.0)
            }

            async fn synthesize_with_usage(
                &self,
                req: &SynthesisRequest<'_>,
            ) -> Result<(OcsfParserIr, TokenUsage)> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                {
                    let mut guard = self.seen_disc_values.lock().unwrap();
                    for c in &req.profile.sub_clusters {
                        if let Some(dv) = &c.discriminator_value {
                            guard.insert(dv.clone());
                        }
                    }
                }
                let ir = DeterministicBackend.synthesize(req).await?;
                Ok((
                    ir,
                    TokenUsage {
                        input_tokens: 300,
                        output_tokens: 120,
                        cache_read_tokens: 0,
                        cache_creation_tokens: 0,
                        llm_calls: 1,
                    },
                ))
            }
        }

        // 1. Forge v1 parser covering 25 distinct event types (spanning 4001, 3002, 4002, 6003, 4003).
        let mut v1_samples = Vec::new();
        for i in 0..25usize {
            let line = match i % 5 {
                0 => format!(
                    r#"{{"timestamp":"2026-11-27T10:00:{:02}Z","event_type":"v1_net_{i:02}","src_ip":"10.1.0.{}","src_port":{},"dst_ip":"198.51.100.{}","dst_port":443,"protocol":"TCP","action":"allow","bytes_out":1024}}"#,
                    i,
                    10 + i,
                    40000 + i,
                    10 + i
                ),
                1 => format!(
                    r#"{{"timestamp":"2026-11-27T10:00:{:02}Z","event_type":"v1_auth_{i:02}","username":"u_{i}","src_ip":"198.51.100.{}","auth_method":"sso","outcome":"success","service":"acme-idp"}}"#,
                    i,
                    20 + i
                ),
                2 => format!(
                    r#"{{"timestamp":"2026-11-27T10:00:{:02}Z","event_type":"v1_http_{i:02}","client_ip":"203.0.113.{}","http_method":"GET","host":"api.acme.example","url_path":"/v1/{i}","http_status":200}}"#,
                    i,
                    10 + i
                ),
                3 => format!(
                    r#"{{"timestamp":"2026-11-27T10:00:{:02}Z","event_type":"v1_api_{i:02}","actor_user":"admin_{i}","src_ip":"192.0.2.{}","api_operation":"UpdatePolicy","resource_name":"res/{i}","status":"success"}}"#,
                    i,
                    10 + i
                ),
                _ => format!(
                    r#"{{"timestamp":"2026-11-27T10:00:{:02}Z","event_type":"v1_dns_{i:02}","src_ip":"10.2.0.{}","query_name":"svc-{i}.acme.example","query_type":"A","rcode":"NOERROR","rdata":"198.51.100.99"}}"#,
                    i,
                    10 + i
                ),
            };
            v1_samples.push(line);
        }

        let v1_engine = ForgeEngine::offline(ForgeConfig {
            shard_subcluster_threshold: 8,
            shard_batch_size: 5,
            shard_concurrency: 4,
            ..ForgeConfig::default()
        });
        let v1_art = v1_engine
            .forge(&v1_samples, Some("corp_telemetry"))
            .await
            .expect("forge v1 25-type parser");
        assert!(
            v1_art.verification.passed,
            "v1 25-type parser must pass 5-Gate; errors={:?}",
            v1_art.verification.errors
        );
        assert!(v1_art.ir.router.branches.len() >= 4);

        // 2. Introduce 10 brand-new unseen event types (process + file activity) in drifted_samples!
        let mut drift_new_samples = Vec::new();
        for i in 0..5usize {
            drift_new_samples.push(format!(
                r#"{{"timestamp":"2026-11-27T11:00:{:02}Z","event_type":"v2_proc_new_{i:02}","hostname":"wkstn-{i}","user":"dev_{i}","image":"/usr/bin/python3","parent_image":"/bin/bash","command_line":"python3 job_{i}.py","pid":{}}}"#,
                i,
                2000 + i
            ));
        }
        for i in 0..5usize {
            drift_new_samples.push(format!(
                r#"{{"timestamp":"2026-11-27T11:01:{:02}Z","event_type":"v2_file_new_{i:02}","hostname":"wkstn-{i}","actor_user":"dev_{i}","file_path":"/var/tmp/drop_{i}.bin","file_name":"drop_{i}.bin","file_size":4096,"file_action":"create"}}"#,
                i
            ));
        }

        let spy = Arc::new(DeltaSpyBackend {
            seen_disc_values: Mutex::new(BTreeSet::new()),
            calls: AtomicUsize::new(0),
        });
        let v2_engine = ForgeEngine::with_backend(
            ForgeConfig {
                shard_subcluster_threshold: 8,
                shard_batch_size: 5,
                shard_concurrency: 4,
                ..ForgeConfig::default()
            },
            Arc::clone(&spy) as Arc<dyn SynthesizerBackend>,
        );

        let repair = v2_engine
            .repair_on_drift_with_prior_ir(
                &v1_art.parser_yaml,
                &drift_new_samples,
                Some(&v1_art.ir),
            )
            .await
            .expect("delta drift repair");

        assert!(
            repair.promotion_allowed,
            "delta drift repair must pass promotion gate; regressions={:?}, errs={:?}",
            repair.regression_errors, repair.artifact.verification.errors
        );
        assert_eq!(repair.golden_passed, repair.golden_total);
        assert!(repair.golden_total >= 25);
        assert!(
            (repair.v1_field_retention_ratio - 1.0).abs() < 1e-9,
            "v1 field retention must be 100%, got {}",
            repair.v1_field_retention_ratio
        );
        // 10 new event types / batch_size 5 -> 2 delta shards!
        assert_eq!(repair.artifact.shards_synthesized, 2);
        assert_eq!(repair.artifact.token_usage.llm_calls, 2);

        // Verify O(delta) synthesis input: NONE of the 25 v1 event types were sent to the backend!
        let seen = spy.seen_disc_values.lock().unwrap().clone();
        assert_eq!(seen.len(), 10, "backend should only see the 10 new event types: {seen:?}");
        assert!(
            seen.iter().all(|v| v.starts_with("v2_")),
            "backend must NEVER re-synthesize v1 event types: {seen:?}"
        );
    }

    #[tokio::test]
    async fn f01_cli_yaml_persists_ir_and_delta_drift_skips_malformed_and_parses_xml() {
        // 1. Persisted `ir:` in `parser.yaml` triggers O(1) delta drift repair via `parse_parser_yaml`
        //    even when caller passes `prior_ir = None` or `parsed.ir.as_ref()` (CLI `repair` path),
        //    AND skips malformed drift lines (`None => continue`) instead of aborting!
        let mut v1_samples = Vec::new();
        for i in 0..2usize {
            v1_samples.push(format!(
                r#"{{"timestamp":"2026-11-27T10:00:{:02}Z","event_type":"v1_net_{i}","src_ip":"10.0.0.{}","dst_ip":"198.51.100.{}","src_port":50000,"dst_port":443,"protocol":"tcp","bytes_in":120,"bytes_out":64}}"#,
                i, i + 1, i + 1
            ));
            v1_samples.push(format!(
                r#"{{"timestamp":"2026-11-27T10:01:{:02}Z","event_type":"v1_http_{i}","src_ip":"10.0.1.{}","http_method":"GET","url":"https://app.example.com/v1/{i}","status_code":200,"user_agent":"curl/8.5"}}"#,
                i, i + 1
            ));
            v1_samples.push(format!(
                r#"{{"timestamp":"2026-11-27T10:02:{:02}Z","event_type":"v1_auth_{i}","src_ip":"10.0.2.{}","user":"alice_{i}","auth_protocol":"oidc","auth_result":"success"}}"#,
                i, i + 1
            ));
            v1_samples.push(format!(
                r#"{{"timestamp":"2026-11-27T10:03:{:02}Z","event_type":"v1_proc_{i}","hostname":"wkstn-{i}","user":"dev_{i}","image":"/usr/bin/bash","parent_image":"/sbin/init","command_line":"bash -c id","pid":{}}}"#,
                i, 1000 + i
            ));
        }
        let v1_engine = ForgeEngine::offline(ForgeConfig {
            shard_subcluster_threshold: 4,
            shard_batch_size: 4,
            ..ForgeConfig::default()
        });
        let v1_art = v1_engine
            .forge(&v1_samples, Some("cli_delta"))
            .await
            .expect("forge v1");
        assert!(
            v1_art.ir.router.branches.len() >= 4,
            "v1 polymorphic parser must have >= 4 branches for delta drift, got {}",
            v1_art.ir.router.branches.len()
        );
        let parsed_yaml = parse_parser_yaml(&v1_art.parser_yaml).expect("parse persisted parser.yaml");
        assert!(
            parsed_yaml.ir.is_some(),
            "generated parser.yaml must embed `ir:` for CLI O(1) delta drift repair"
        );

        let drifted_with_malformed = vec![
            "<<<CORRUPT TRUNCATED LINE>>>".to_string(),
            r#"{"timestamp":"2026-11-27T11:00:01Z","event_type":"v2_dns_new","src_ip":"10.0.0.9","qname":"new.example.com","qtype":"A","rcode":"NOERROR"}"#.to_string(),
        ];

        struct SeenSpy {
            seen_vals: Mutex<BTreeSet<String>>,
        }
        #[async_trait]
        impl SynthesizerBackend for SeenSpy {
            fn name(&self) -> &'static str {
                "seen-spy"
            }
            async fn synthesize(&self, req: &SynthesisRequest<'_>) -> Result<OcsfParserIr> {
                {
                    let mut g = self.seen_vals.lock().unwrap();
                    for c in &req.profile.sub_clusters {
                        if let Some(dv) = &c.discriminator_value {
                            g.insert(dv.clone());
                        }
                    }
                }
                DeterministicBackend.synthesize(req).await
            }
        }

        let spy = Arc::new(SeenSpy {
            seen_vals: Mutex::new(BTreeSet::new()),
        });
        let repair_engine = ForgeEngine::with_backend(ForgeConfig::default(), Arc::clone(&spy) as Arc<dyn SynthesizerBackend>);
        let rep = repair_engine
            .repair_on_drift_with_prior_ir(
                &v1_art.parser_yaml,
                &drifted_with_malformed,
                parsed_yaml.ir.as_ref(),
            )
            .await
            .expect("CLI delta repair with malformed line");
        let seen = spy.seen_vals.lock().unwrap().clone();
        assert_eq!(
            seen,
            BTreeSet::from(["v2_dns_new".to_string()]),
            "O(1) delta repair must only synthesize unseen event types and skip malformed lines: {seen:?}"
        );
        assert!(rep.promotion_allowed, "regressions={:?}, errs={:?}", rep.regression_errors, rep.artifact.verification.errors);

        // 2. Non-JSON (XML) delta drift framing extraction skips malformed lines
        let mut xml_prior = make_branch_ir("xml_v1", 1007, true);
        xml_prior.framing.format = DetectedFormat::Xml;
        xml_prior.router.discriminator_path = Some(vec!["Event".into(), "System".into(), "EventID".into()]);
        for eid in ["1", "3", "7", "11"] {
            xml_prior.router.branches.push(BranchSpec {
                name: format!("eid_{eid}"),
                match_values: vec![eid.to_string()],
                match_conditions: Vec::new(),
                class_uid: 1007,
                class_name: "Process Activity".to_string(),
                category_uid: 1,
                category_name: "System Activity".to_string(),
                activity: ActivityRule::Constant {
                    activity_id: 1,
                    activity_name: "Launch".to_string(),
                },
                time: Some(crate::ir::TransformOp::ParseTimestamp {
                    input: Box::new(crate::ir::TransformOp::Path {
                        segments: vec!["Event".into(), "System".into(), "TimeCreated".into()],
                    }),
                    format_hint: None,
                }),
                status: None,
                severity_source: None,
                bindings: Vec::new(),
                explicit_profiles: Vec::new(),
            });
        }
        let xml_drifted = vec![
            "<<<MALFORMED XML>>>".to_string(),
            "<Event><System><EventID>22</EventID><TimeCreated>2026-11-27T12:00:00Z</TimeCreated></System></Event>".to_string(),
        ];
        let prep = try_prepare_delta_drift_samples(&xml_prior, "", &xml_drifted, OcsfContract::v1_10_0());
        let (disc_path, unseen) = prep.expect("XML delta drift must extract EventID=22 and skip malformed line");
        assert_eq!(disc_path, vec!["Event", "System", "EventID"]);
        assert_eq!(unseen.len(), 1);
    }

    #[test]
    fn f02_candidate_rank_prefers_non_base_candidate_over_base_event_stub() {
        let mut base_stub = VerificationReport {
            passed: false,
            gate1_compile_ok: true,
            gate2_runtime_ok: false,
            gate3_contract_ok: true,
            gate4_linter_ok: true,
            gate5_coverage_ok: true,
            samples_tested: 10,
            samples_parsed_ok: 0,
            entity_coverage_score: 0.0,
            ..VerificationReport::default()
        };
        base_stub.class_uid_distribution.insert(0, 10);

        let mut llm_real = VerificationReport {
            passed: false,
            gate1_compile_ok: true,
            gate2_runtime_ok: true,
            gate3_contract_ok: false,
            gate4_linter_ok: false,
            gate5_coverage_ok: false,
            samples_tested: 10,
            samples_parsed_ok: 8,
            entity_coverage_score: 0.4,
            errors: vec![
                Diagnostic {
                    gate: "gate3_contract".into(),
                    code: "missing_required".into(),
                    attribute_path: "user".into(),
                    message: "missing user".into(),
                    suggestion: None,
                },
                Diagnostic {
                    gate: "gate5_coverage".into(),
                    code: "LOW_COV".into(),
                    attribute_path: "$coverage".into(),
                    message: "low".into(),
                    suggestion: None,
                },
            ],
            ..VerificationReport::default()
        };
        llm_real.class_uid_distribution.insert(3002, 8);
        llm_real.class_uid_distribution.insert(0, 2);

        assert!(
            candidate_rank(&llm_real) > candidate_rank(&base_stub),
            "failing candidate mapping real OCSF classes MUST outrank 100%-class_uid=0 stub"
        );
    }

    #[tokio::test]
    async fn f04_round2_dynamically_unions_prior_ir_classes_into_grounding_cards() {
        struct Round2ClassSpy {
            round2_card_uids: Mutex<BTreeSet<u32>>,
        }
        #[async_trait]
        impl SynthesizerBackend for Round2ClassSpy {
            fn name(&self) -> &'static str {
                "round2-class-spy"
            }
            async fn synthesize(&self, req: &SynthesisRequest<'_>) -> Result<OcsfParserIr> {
                if req.round >= 2 {
                    let mut g = self.round2_card_uids.lock().unwrap();
                    for card in req.grounding_cards {
                        g.insert(card.class_uid);
                    }
                }
                // Round 1 picks 4013 (NTP Activity — unlikely to be in Round 1 cards for a generic JSON sample)
                // with an intentionally missing required field so Round 2 triggers.
                if req.round == 1 {
                    let mut ir = make_branch_ir("ntp_probe", 4013, true);
                    ir.ocsf_version = "1.10.0".to_string();
                    ir.router.branches.push(BranchSpec {
                        name: "ntp".into(),
                        match_values: Vec::new(),
                        match_conditions: Vec::new(),
                        class_uid: 4013,
                        class_name: "NTP Activity".to_string(),
                        category_uid: 4,
                        category_name: "Network Activity".to_string(),
                        activity: ActivityRule::Constant {
                            activity_id: 1,
                            activity_name: "Symmetric Active Exchange".to_string(),
                        },
                        time: Some(crate::ir::TransformOp::ParseTimestamp {
                            input: Box::new(crate::ir::TransformOp::Path {
                                segments: vec!["nonexistent_ts".into()],
                            }),
                            format_hint: None,
                        }),
                        status: None,
                        severity_source: None,
                        bindings: Vec::new(),
                        explicit_profiles: Vec::new(),
                    });
                    return Ok(ir);
                }
                DeterministicBackend.synthesize(req).await
            }
        }

        let spy = Arc::new(Round2ClassSpy {
            round2_card_uids: Mutex::new(BTreeSet::new()),
        });
        let engine = ForgeEngine::with_backend(
            ForgeConfig {
                max_rounds: 2,
                ..ForgeConfig::default()
            },
            Arc::clone(&spy) as Arc<dyn SynthesizerBackend>,
        );
        let samples = vec![
            r#"{"ts":"2026-11-27T12:00:00Z","src_ip":"10.0.0.1","dst_ip":"10.0.0.2","proto":"udp"}"#.to_string(),
        ];
        let _ = engine.forge(&samples, Some("ntp_test")).await.expect("forge");
        let r2_uids = spy.round2_card_uids.lock().unwrap().clone();
        assert!(
            r2_uids.contains(&4013),
            "Round 2 must dynamically union prior_ir class 4013 into grounding_cards, got {r2_uids:?}"
        );
    }

    #[tokio::test]
    async fn f05_strict_anchoring_and_per_shard_repair_without_monolithic_fallback() {
        // 1. Strict discriminator anchoring rewrites broad StartsWith/RegexMatch to exact owned subset
        let mut shard_ir = make_branch_ir("shard0", 4001, true);
        shard_ir.router.branches = vec![
            BranchSpec {
                name: "broad_prefix".into(),
                match_values: Vec::new(),
                match_conditions: vec![BranchMatch::StartsWith {
                    prefix: "auth_".into(),
                    field_path: None,
                }],
                class_uid: 3002,
                class_name: "Authentication".to_string(),
                category_uid: 3,
                category_name: "Identity & Access Management".to_string(),
                activity: ActivityRule::Constant {
                    activity_id: 1,
                    activity_name: "Logon".to_string(),
                },
                time: Some(crate::ir::TransformOp::ParseTimestamp {
                    input: Box::new(crate::ir::TransformOp::Path {
                        segments: vec!["ts".into()],
                    }),
                    format_hint: None,
                }),
                status: None,
                severity_source: None,
                bindings: Vec::new(),
                explicit_profiles: Vec::new(),
            },
            BranchSpec {
                name: "foreign_regex".into(),
                match_values: Vec::new(),
                match_conditions: vec![BranchMatch::RegexMatch {
                    pattern: "^dns_.*".into(),
                    field_path: None,
                }],
                class_uid: 4003,
                class_name: "DNS Activity".to_string(),
                category_uid: 4,
                category_name: "Network Activity".to_string(),
                activity: ActivityRule::Constant {
                    activity_id: 1,
                    activity_name: "Query".to_string(),
                },
                time: Some(crate::ir::TransformOp::ParseTimestamp {
                    input: Box::new(crate::ir::TransformOp::Path {
                        segments: vec!["ts".into()],
                    }),
                    format_hint: None,
                }),
                status: None,
                severity_source: None,
                bindings: Vec::new(),
                explicit_profiles: Vec::new(),
            },
        ];
        let owned = vec!["auth_login".to_string(), "auth_logout".to_string()];
        anchor_shard_ir_to_discriminator_values(
            &mut shard_ir,
            &["event_type".to_string()],
            None,
            &owned,
        );
        assert_eq!(shard_ir.router.branches.len(), 1, "foreign regex branch must be dropped");
        let b0 = &shard_ir.router.branches[0];
        assert_eq!(b0.match_values, vec!["auth_login", "auth_logout"]);
        assert!(
            matches!(
                b0.match_conditions.as_slice(),
                [BranchMatch::EqualsAny { values, field_path: None }]
                    if values == &vec!["auth_login".to_string(), "auth_logout".to_string()]
            ),
            "broad StartsWith must be rewritten to exact EqualsAny over owned values: {:?}",
            b0.match_conditions
        );

        // 1b. P1-1 + P2-2: Non-idempotent AfterDelimiter{"/"} preserves "auth/login" without double-stripping,
        //     disc_norm=None clears LLM-hallucinated normalizer, and "__other__" is never matched by broad RegexMatch.
        let mut slash_shard = shard_ir.clone();
        slash_shard.router.discriminator_normalize =
            Some(crate::ir::DiscriminatorNormalize::AfterDelimiter {
                delimiter: "/".to_string(),
            });
        slash_shard.router.branches[0].match_values = vec!["auth/login".to_string()];
        slash_shard.router.branches[0].match_conditions.clear();
        let norm_slash = crate::ir::DiscriminatorNormalize::AfterDelimiter {
            delimiter: "/".to_string(),
        };
        anchor_shard_ir_to_discriminator_values(
            &mut slash_shard,
            &["topic".to_string()],
            Some(&norm_slash),
            &["auth/login".to_string()],
        );
        assert_eq!(slash_shard.router.branches.len(), 1);
        assert_eq!(
            slash_shard.router.branches[0].match_values,
            vec!["auth/login"],
            "AfterDelimiter('/') must NOT double-strip already-normalized 'auth/login' to 'login'"
        );

        let mut hallucinated = slash_shard.clone();
        hallucinated.router.branches[0].match_values.clear();
        hallucinated.router.branches[0].match_conditions = vec![BranchMatch::RegexMatch {
            pattern: ".*".to_string(),
            field_path: None,
        }];
        anchor_shard_ir_to_discriminator_values(
            &mut hallucinated,
            &["topic".to_string()],
            None,
            &["real_evt".to_string(), "__other__".to_string()],
        );
        assert_eq!(
            hallucinated.router.discriminator_normalize, None,
            "disc_norm=None must clear any LLM-hallucinated shard normalizer"
        );
        assert_eq!(
            hallucinated.router.branches[0].match_values,
            vec!["real_evt"],
            "sentinel '__other__' must never be absorbed into exact match_values"
        );

        // 2. Per-shard repair in forge_sharded ONLY re-invokes failing shard (never monolithic global call)
        struct PerShardRepairSpy {
            repair_call_cluster_counts: Mutex<Vec<usize>>,
        }
        #[async_trait]
        impl SynthesizerBackend for PerShardRepairSpy {
            fn name(&self) -> &'static str {
                "per-shard-repair-spy"
            }
            async fn synthesize(&self, req: &SynthesisRequest<'_>) -> Result<OcsfParserIr> {
                if req.prior_ir.is_some() {
                    self.repair_call_cluster_counts
                        .lock()
                        .unwrap()
                        .push(req.profile.sub_clusters.len());
                }
                let mut ir = DeterministicBackend.synthesize(req).await?;
                // Sabotage shard containing "evt_05" on initial (non-repair) synthesis so global verification fails!
                let is_bad_shard = req
                    .profile
                    .sub_clusters
                    .iter()
                    .any(|c| c.discriminator_value.as_deref() == Some("evt_05"));
                if is_bad_shard && req.prior_ir.is_none() && req.round == 1 {
                    for b in &mut ir.router.branches {
                        b.time = Some(crate::ir::TransformOp::ParseTimestamp {
                            input: Box::new(crate::ir::TransformOp::Path {
                                segments: vec!["missing_ts_field".into()],
                            }),
                            format_hint: None,
                        });
                    }
                }
                Ok(ir)
            }
        }

        let mut samples = Vec::new();
        for i in 0..8usize {
            samples.push(format!(
                r#"{{"timestamp":"2026-11-27T12:00:{:02}Z","event_type":"evt_{i:02}","src_ip":"10.0.0.{}","dst_ip":"198.51.100.{}","src_port":50000,"dst_port":443,"protocol":"tcp","bytes_in":100,"bytes_out":50}}"#,
                i, i + 1, i + 1
            ));
        }

        let spy = Arc::new(PerShardRepairSpy {
            repair_call_cluster_counts: Mutex::new(Vec::new()),
        });
        let engine = ForgeEngine::with_backend(
            ForgeConfig {
                max_rounds: 2,
                shard_subcluster_threshold: 4,
                shard_batch_size: 4,
                shard_concurrency: 2,
                ..ForgeConfig::default()
            },
            Arc::clone(&spy) as Arc<dyn SynthesizerBackend>,
        );
        let art = engine
            .forge(&samples, Some("sharded_repair_test"))
            .await
            .expect("forge sharded with per-shard repair");
        assert!(
            art.verification.passed,
            "sharded parser must pass after per-shard repair: {:?}",
            art.verification.errors
        );
        let repair_counts = spy.repair_call_cluster_counts.lock().unwrap().clone();
        assert!(
            repair_counts.iter().all(|&cnt| cnt <= 4),
            "per-shard repair must NEVER issue a monolithic global call over all 8 clusters: {repair_counts:?}"
        );
    }

    #[tokio::test]
    async fn w14_weak_model_regex_autofix_unhinted_collision_guard_and_sem006_optional_pruner() {
        use crate::ir::{FieldBinding, TransformOp};

        // 1. Weak-model backend returning:
        //    (a) colliding built-in name `"aws_cloudtrail_ocsf"` when `source_hint` is `None`
        //    (b) single unnamed capture group `(...)` inside `RegexExtract`
        //    (c) one 100%-null OPTIONAL binding (`firewall_rule.type`) triggering `SEM006_SILENT_NULL`
        struct WeakModelBackend;
        #[async_trait]
        impl SynthesizerBackend for WeakModelBackend {
            fn name(&self) -> &'static str {
                "weak-model-mock"
            }
            async fn synthesize(&self, _req: &SynthesisRequest<'_>) -> Result<OcsfParserIr> {
                Ok(OcsfParserIr {
                    parser_name: "aws_cloudtrail_ocsf".into(),
                    source_type: "aws_cloudtrail".into(),
                    vendor_name: "Acme".into(),
                    product_name: "Firewall".into(),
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
                            name: "net_flow".into(),
                            match_values: Vec::new(),
                            match_conditions: Vec::new(),
                            class_uid: 4001,
                            class_name: "Network Activity".into(),
                            category_uid: 4,
                            category_name: "Network Activity".into(),
                            activity: ActivityRule::Constant {
                                activity_id: 6,
                                activity_name: "Traffic".into(),
                            },
                            time: Some(TransformOp::ParseTimestamp {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["ts".into()],
                                }),
                                format_hint: None,
                            }),
                            status: None,
                            severity_source: None,
                            bindings: vec![
                                FieldBinding {
                                    target_path: "src_endpoint.ip".into(),
                                    transform: TransformOp::RegexExtract {
                                        input: Box::new(TransformOp::Path {
                                            segments: vec!["src_text".into()],
                                        }),
                                        // Unnamed capture group -> auto-rewritten to `(?P<sip>...)`!
                                        pattern: r"src=([0-9.]+)".into(),
                                        group: "sip".into(),
                                    },
                                    omit_if_empty: true,
                                },
                                FieldBinding {
                                    target_path: "dst_endpoint.ip".into(),
                                    transform: TransformOp::Path {
                                        segments: vec!["dst_ip".into()],
                                    },
                                    omit_if_empty: true,
                                },
                                // Optional binding whose parent `firewall_rule` gets wiped because
                                // neither `name` nor `uid` is bound -> 100%-null SEM006_SILENT_NULL!
                                FieldBinding {
                                    target_path: "firewall_rule.type".into(),
                                    transform: TransformOp::Path {
                                        segments: vec!["rule_kind".into()],
                                    },
                                    omit_if_empty: true,
                                },
                            ],
                            explicit_profiles: Vec::new(),
                        }],
                    },
                    golden_samples: Vec::new(),
                })
            }
        }

        let samples = vec![
            r#"{"ts":"2026-05-01T12:00:00Z","src_text":"src=10.0.0.1","dst_ip":"198.51.100.1","rule_kind":"ingress"}"#.to_string(),
            r#"{"ts":"2026-05-01T12:00:01Z","src_text":"src=10.0.0.2","dst_ip":"198.51.100.2","rule_kind":"egress"}"#.to_string(),
        ];
        let engine = ForgeEngine::with_backend(
            ForgeConfig {
                max_rounds: 1,
                ..ForgeConfig::default()
            },
            Arc::new(WeakModelBackend),
        );
        let art = engine.forge(&samples, None).await.expect("weak model forge");

        // Unhinted parser name must be safely namespaced with `_forged_<fp8>_ocsf`
        assert!(
            art.parser_name.starts_with("aws_cloudtrail_forged_")
                && art.parser_name.ends_with("_ocsf")
                && crate::deterministic_synth::is_already_forged_namespaced(&art.parser_name),
            "unhinted LLM parser_name must be fp8-namespaced: {}",
            art.parser_name
        );
        // Post-CEGIS pruner stripped 100%-null optional `firewall_rule.type` and passed all 5 gates!
        assert!(
            art.verification.passed,
            "expected weak-model auto-fix + optional SEM006 pruner to pass all 5 gates: {:?}",
            art.verification.errors
        );
        assert!(
            art.ir.router.branches[0]
                .bindings
                .iter()
                .all(|b| b.target_path != "firewall_rule.type"),
            "dead optional firewall_rule.type binding should have been pruned"
        );

        // 2. Pruner MUST NOT strip required/constrained bindings (e.g. `src_endpoint.ip` on 4001)
        struct BrokenRequiredBackend;
        #[async_trait]
        impl SynthesizerBackend for BrokenRequiredBackend {
            fn name(&self) -> &'static str {
                "broken-req-mock"
            }
            async fn synthesize(&self, _req: &SynthesisRequest<'_>) -> Result<OcsfParserIr> {
                Ok(OcsfParserIr {
                    parser_name: "req_test_ocsf".into(),
                    source_type: "req_test".into(),
                    vendor_name: "Acme".into(),
                    product_name: "Net".into(),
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
                            name: "net".into(),
                            match_values: Vec::new(),
                            match_conditions: Vec::new(),
                            class_uid: 4001,
                            class_name: "Network Activity".into(),
                            category_uid: 4,
                            category_name: "Network Activity".into(),
                            activity: ActivityRule::Constant {
                                activity_id: 6,
                                activity_name: "Traffic".into(),
                            },
                            time: Some(TransformOp::ParseTimestamp {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["ts".into()],
                                }),
                                format_hint: None,
                            }),
                            status: None,
                            severity_source: None,
                            bindings: vec![
                                FieldBinding {
                                    target_path: "src_endpoint.ip".into(),
                                    // Wrong casing -> 100%-null SEM006 on contract-required/constrained `src_endpoint.ip`
                                    transform: TransformOp::Path {
                                        segments: vec!["src_ip".into()],
                                    },
                                    omit_if_empty: true,
                                },
                                FieldBinding {
                                    target_path: "dst_endpoint.ip".into(),
                                    transform: TransformOp::Path {
                                        segments: vec!["dst_ip".into()],
                                    },
                                    omit_if_empty: true,
                                },
                            ],
                            explicit_profiles: Vec::new(),
                        }],
                    },
                    golden_samples: Vec::new(),
                })
            }
        }
        let req_samples = vec![
            r#"{"ts":"2026-05-01T12:00:00Z","SRC_IP":"10.0.0.1","dst_ip":"198.51.100.1"}"#.to_string(),
            r#"{"ts":"2026-05-01T12:00:01Z","SRC_IP":"10.0.0.2","dst_ip":"198.51.100.2"}"#.to_string(),
        ];
        let req_engine = ForgeEngine::with_backend(
            ForgeConfig {
                max_rounds: 1,
                ..ForgeConfig::default()
            },
            Arc::new(BrokenRequiredBackend),
        );
        let req_art = req_engine
            .forge(&req_samples, Some("req_test"))
            .await
            .expect("req_test forge");
        assert!(
            !req_art.verification.passed,
            "required/constrained src_endpoint.ip SEM006 must NOT be silently pruned to pass"
        );
        assert!(
            req_art
                .verification
                .errors
                .iter()
                .any(|e| e.code == "SEM006_SILENT_NULL" && e.attribute_path == "src_endpoint.ip"),
            "expected SEM006_SILENT_NULL on src_endpoint.ip: {:?}",
            req_art.verification.errors
        );
        assert!(
            req_art.ir.router.branches[0]
                .bindings
                .iter()
                .any(|b| b.target_path == "src_endpoint.ip"),
            "required/constrained src_endpoint.ip binding must remain intact"
        );
    }

    #[test]
    fn normalize_forged_identity_sanitizes_llm_title_names_to_safe_slugs() {
        let mut ir = make_branch_ir("SentinelFang Detection Finding Parser", 2004, false);
        ir.source_type = "SentinelFang AV".to_string();
        normalize_forged_identity(&mut ir, Some("toesarenice"));
        assert_eq!(ir.parser_name, "toesarenice_ocsf");
        assert_eq!(ir.source_type, "toesarenice");

        let mut ir2 = make_branch_ir("Custom EDR Alert!", 2004, false);
        ir2.source_type = "Custom EDR".to_string();
        normalize_forged_identity(&mut ir2, None);
        assert_eq!(ir2.parser_name, "custom_edr_alert_ocsf");
        assert_eq!(ir2.source_type, "custom_edr");

        // Regression: LLM emitting a valid built-in slug like `"syslog"` MUST still anchor
        // `source_type` to explicit `source_hint` so promotion cannot collide with `syslog_ocsf`.
        let mut ir3 = make_branch_ir("broad_ocsf", 4002, false);
        ir3.source_type = "syslog".to_string();
        normalize_forged_identity(&mut ir3, Some("broad"));
        assert_eq!(ir3.parser_name, "broad_ocsf");
        assert_eq!(ir3.source_type, "broad");
    }

    #[test]
    fn ensure_unhinted_forged_identity_namespaces_source_type_when_parser_name_already_namespaced() {
        let samples = vec![
            r#"<134>Nov 28 16:40:00 fw-01 custom-app[101]: action=ALLOW src=10.0.0.1 dst=198.51.100.1"#
                .to_string(),
        ];
        let profile = crate::profiler::profile_samples(&samples);
        let (expected_source, expected_parser) =
            crate::deterministic_synth::namespace_unhinted_parser_identity(&profile, "syslog");

        // Regression: LLM keeps a namespaced `parser_name` (`syslog_forged_12345678`) while
        // emitting a raw built-in alias (`source_type = "syslog"`). `source_type` MUST also be
        // namespaced so `render_parser_yaml` can never emit `match_values: [syslog]`.
        let mut ir = make_branch_ir("syslog_forged_12345678", 4001, false);
        ir.source_type = "syslog".to_string();
        ensure_unhinted_forged_identity(&mut ir, &profile);
        assert_eq!(ir.parser_name, "syslog_forged_12345678");
        assert_eq!(ir.source_type, expected_source);
        assert!(
            crate::deterministic_synth::is_already_forged_namespaced(&ir.source_type),
            "source_type must be forged-namespaced: {}",
            ir.source_type
        );
        assert_ne!(ir.source_type, "syslog");

        let rendered = crate::vrl_compiler::render_parser_yaml(&ir, ".class_uid = 4001")
            .expect("render parser yaml");
        let parsed: serde_yaml::Value =
            serde_yaml::from_str(&rendered).expect("parse rendered parser yaml");
        let match_values: Vec<&str> = parsed
            .as_mapping()
            .and_then(|m| m.get(serde_yaml::Value::String("match_values".to_string())))
            .and_then(|v| v.as_sequence())
            .expect("match_values sequence")
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(match_values, vec![expected_source.as_str()]);

        // Symmetric case: `source_type` is already namespaced, `parser_name` is not -> must
        // namespace `parser_name` cleanly without double-applying `_forged_`.
        let mut ir2 = make_branch_ir("syslog_ocsf", 4001, false);
        ir2.source_type = "syslog_forged_12345678".to_string();
        ensure_unhinted_forged_identity(&mut ir2, &profile);
        assert_eq!(ir2.source_type, "syslog_forged_12345678");
        assert_eq!(ir2.parser_name, expected_parser);
        assert_eq!(ir2.parser_name.matches("_forged_").count(), 1);

        // Both already namespaced -> preserved untouched.
        let mut ir3 = make_branch_ir("syslog_forged_12345678_ocsf", 4001, false);
        ir3.source_type = "syslog_forged_12345678".to_string();
        ensure_unhinted_forged_identity(&mut ir3, &profile);
        assert_eq!(ir3.parser_name, "syslog_forged_12345678_ocsf");
        assert_eq!(ir3.source_type, "syslog_forged_12345678");
    }

    #[tokio::test]
    async fn offline_seeded_llm_refinement_preserves_floor_and_backfills_dropped_fields() {
        use std::sync::Mutex;

        struct SpyLlmRefiner {
            saw_prior_ir: Mutex<bool>,
            saw_refine_diag: Mutex<bool>,
            mode_degrade: bool,
        }

        #[async_trait::async_trait]
        impl SynthesizerBackend for SpyLlmRefiner {
            fn name(&self) -> &str {
                "spy-llm-refiner"
            }
            fn is_llm_backend(&self) -> bool {
                true
            }
            async fn synthesize(&self, req: &SynthesisRequest<'_>) -> Result<OcsfParserIr> {
                if req.round == 1 {
                    *self.saw_prior_ir.lock().unwrap() = req.prior_ir.is_some();
                    *self.saw_refine_diag.lock().unwrap() = req
                        .prior_diagnostics
                        .iter()
                        .any(|d| d.code == "OFFLINE_BASELINE_REFINE");
                }
                if self.mode_degrade {
                    // Emit a broken/empty IR that fails all gates — engine MUST preserve offline floor!
                    return Ok(make_branch_ir("degraded", 0, false));
                }
                // Simulate an LLM that only emitted 3 basic bindings + 1 NEW bespoke binding
                // (`firewall_rule.desc` from `vendor_policy_note`), forgetting 15+ fields that
                // offline already mapped!
                let mut ir = req.prior_ir.expect("seeded prior_ir").clone();
                let b = &mut ir.router.branches[0];
                b.bindings.retain(|binding| {
                    matches!(
                        binding.target_path.as_str(),
                        "src_endpoint.ip" | "dst_endpoint.ip" | "traffic.bytes"
                    )
                });
                b.bindings.push(crate::ir::FieldBinding {
                    target_path: "firewall_rule.desc".to_string(),
                    transform: crate::ir::TransformOp::Path {
                        segments: vec!["vendor_policy_note".to_string()],
                    },
                    omit_if_empty: true,
                });
                Ok(ir)
            }
        }

        let cp_samples = vec![
            r#"<132>1 2026-11-28T23:21:21Z fw-edge-01.corp.example.com CheckPoint 24182 - [time:"1795908081"; action:"Drop"; ifdir:"inbound"; ifname:"eth0"; origin:"198.51.100.1"; originsicname:"CN=fw-edge-01,O=corp-mgmt.example.com"; product:"VPN-1 & FireWall-1"; inzone:"External"; outzone:"DMZ"; rule_name:"Block-External-SSH"; rule_uid:"11111111-aaaa-4000-8000-000000000001"; vendor_policy_note:"Perimeter SSH deny list"; src:"198.51.100.77"; s_port:"54321"; dst:"203.0.113.14"; service:"22"; service_id:"ssh"; proto:"6"; bytes:"1840"; sent_bytes:"640"; received_bytes:"1200"; packets:"12"]"#.to_string(),
            r#"<134>1 2026-11-28T23:21:26Z fw-edge-01.corp.example.com CheckPoint 24182 - [time:"1795908086"; action:"Accept"; ifdir:"outbound"; ifname:"eth1"; origin:"198.51.100.1"; originsicname:"CN=fw-edge-01,O=corp-mgmt.example.com"; product:"VPN-1 & FireWall-1"; inzone:"Internal"; outzone:"External"; rule_name:"Allow-Outbound-HTTPS"; rule_uid:"11111111-aaaa-4000-8000-000000000002"; vendor_policy_note:"Corporate web egress"; src:"10.24.10.42"; s_port:"49812"; dst:"198.51.100.200"; service:"443"; service_id:"https"; proto:"6"; bytes:"48210"; sent_bytes:"6120"; received_bytes:"42090"; packets:"44"]"#.to_string(),
        ];

        // 1. Offline baseline reference
        let offline_art = ForgeEngine::offline(ForgeConfig::default())
            .forge(&cp_samples, Some("cp_seed_test"))
            .await
            .expect("offline forge");
        assert!(offline_art.verification.passed);
        let offline_cov = offline_art.verification.entity_coverage_score;

        // 2. LLM refiner seeded with offline IR + backfill strictly beats offline in 1 round!
        let spy = Arc::new(SpyLlmRefiner {
            saw_prior_ir: Mutex::new(false),
            saw_refine_diag: Mutex::new(false),
            mode_degrade: false,
        });
        let llm_art = ForgeEngine::with_backend(ForgeConfig::default(), spy.clone())
            .forge(&cp_samples, Some("cp_seed_test"))
            .await
            .expect("seeded llm forge");
        assert!(*spy.saw_prior_ir.lock().unwrap(), "Round 1 must receive offline prior_ir");
        assert!(
            *spy.saw_refine_diag.lock().unwrap(),
            "Round 1 must receive OFFLINE_BASELINE_REFINE diagnostic"
        );
        assert!(llm_art.verification.passed, "augmented LLM candidate must pass all 5 gates");
        assert!(
            llm_art.verification.entity_coverage_score > offline_cov,
            "augmented LLM ({:.3}) must strictly beat offline baseline ({:.3})",
            llm_art.verification.entity_coverage_score,
            offline_cov
        );
        assert_eq!(llm_art.backend_used, "spy-llm-refiner");
        assert!(
            llm_art.ir.router.branches[0]
                .bindings
                .iter()
                .any(|b| b.target_path == "firewall_rule.desc"),
            "new LLM binding firewall_rule.desc must be preserved"
        );
        assert!(
            llm_art.ir.router.branches[0]
                .bindings
                .iter()
                .any(|b| b.target_path == "src_endpoint.port"),
            "dropped offline binding src_endpoint.port must be backfilled"
        );

        // 3. Degraded LLM never regresses below passing offline floor!
        let bad_spy = Arc::new(SpyLlmRefiner {
            saw_prior_ir: Mutex::new(false),
            saw_refine_diag: Mutex::new(false),
            mode_degrade: true,
        });
        let safe_art = ForgeEngine::with_backend(ForgeConfig::default(), bad_spy)
            .forge(&cp_samples, Some("cp_seed_test"))
            .await
            .expect("monotonic floor forge");
        assert!(safe_art.verification.passed, "offline floor must keep 5-Gate PASS");
        assert_eq!(safe_art.backend_used, "deterministic-offline");
        assert!(
            (safe_art.verification.entity_coverage_score - offline_cov).abs() < 1e-6,
            "must preserve exact offline floor coverage"
        );

        // 4. Unstructured 0% prose does NOT anchor LLM to a useless Base Event seed!
        let prose_spy = Arc::new(SpyLlmRefiner {
            saw_prior_ir: Mutex::new(true),
            saw_refine_diag: Mutex::new(true),
            mode_degrade: true,
        });
        let prose_samples = vec![
            "weird custom daemon bloop fizz widget started ok".to_string(),
            "weird custom daemon bloop fizz widget finished ok".to_string(),
        ];
        let _ = ForgeEngine::with_backend(
            ForgeConfig {
                max_rounds: 1,
                ..ForgeConfig::default()
            },
            prose_spy.clone(),
        )
        .forge(&prose_samples, Some("prose_test"))
        .await;
        assert!(
            !*prose_spy.saw_prior_ir.lock().unwrap(),
            "0% unstructured prose must NOT seed LLM with a Base Event prior_ir"
        );
    }

    #[tokio::test]
    async fn b5_drift_repair_fails_closed_on_zero_goldens_and_blocks_critical_field_swaps() {
        use crate::backend::SynthesisRequest;
        use crate::ir::{ActivityRule, FieldBinding, FramingSpec, RouterSpec, TransformOp};
        use crate::types::{DetectedFormat, EnvelopeKind};
        use async_trait::async_trait;

        let sample_v1 = r#"{"ts":"2026-11-28T10:00:00Z","src_ip":"10.1.2.3","dst_ip":"198.51.100.44","src_port":51000,"dst_port":443,"proto":"TCP","user":"alice","action":"allow"}"#;
        let sample_drift = r#"{"ts":"2026-11-28T10:05:00Z","src_ip":"10.1.2.4","dst_ip":"198.51.100.45","src_port":51001,"dst_port":443,"proto":"TCP","user":"bob","action":"allow","new_field":"v2"}"#;

        let make_ir = |swapped: bool| OcsfParserIr {
            parser_name: "b5_net_ocsf".to_string(),
            source_type: "b5_net".to_string(),
            vendor_name: "Acme".to_string(),
            product_name: "Firewall".to_string(),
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
                    name: "net".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 4001,
                    class_name: "Network Activity".to_string(),
                    category_uid: 4,
                    category_name: "Network Activity".to_string(),
                    activity: ActivityRule::Constant {
                        activity_id: 6,
                        activity_name: "Traffic".to_string(),
                    },
                    time: Some(TransformOp::ParseTimestamp {
                        input: Box::new(TransformOp::Path {
                            segments: vec!["ts".into()],
                        }),
                        format_hint: None,
                    }),
                    status: None,
                    severity_source: None,
                    bindings: vec![
                        FieldBinding {
                            target_path: "src_endpoint.ip".into(),
                            transform: TransformOp::IpGuard {
                                input: Box::new(TransformOp::Path {
                                    segments: vec![if swapped { "dst_ip" } else { "src_ip" }.into()],
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "dst_endpoint.ip".into(),
                            transform: TransformOp::IpGuard {
                                input: Box::new(TransformOp::Path {
                                    segments: vec![if swapped { "src_ip" } else { "dst_ip" }.into()],
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "src_endpoint.port".into(),
                            transform: TransformOp::ToInt {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["src_port".into()],
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "dst_endpoint.port".into(),
                            transform: TransformOp::ToInt {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["dst_port".into()],
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "connection_info.protocol_name".into(),
                            transform: TransformOp::Path {
                                segments: vec!["proto".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "actor.user.name".into(),
                            transform: TransformOp::Path {
                                segments: vec!["user".into()],
                            },
                            omit_if_empty: true,
                        },
                    ],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: Vec::new(),
        };

        // 1. Existing parser with 0 golden samples MUST fail closed!
        let v1_no_goldens = make_ir(false);
        let v1_vrl = crate::vrl_compiler::compile_ir_to_vrl(&v1_no_goldens).unwrap();
        let yaml_no_goldens =
            crate::vrl_compiler::render_parser_yaml(&v1_no_goldens, &v1_vrl).unwrap();
        let zero_res = ForgeEngine::offline(ForgeConfig::default())
            .repair_on_drift(&yaml_no_goldens, &[sample_drift.to_string()])
            .await
            .expect("repair returns structured DriftRepairResult");
        assert_eq!(zero_res.golden_total, 0);
        assert!(
            !zero_res.promotion_allowed,
            "repair of existing parser with 0 goldens MUST fail closed"
        );
        assert!(
            zero_res
                .regression_errors
                .iter()
                .any(|e| e.contains("0 golden regression samples")),
            "expected fail-closed 0-golden error, got: {:?}",
            zero_res.regression_errors
        );

        // 2. Candidate v2 that silently swaps `src_endpoint.ip` <-> `dst_endpoint.ip` MUST be blocked!
        struct SwappingBackend(OcsfParserIr);
        #[async_trait]
        impl crate::backend::SynthesizerBackend for SwappingBackend {
            fn name(&self) -> &str {
                "swapping-test"
            }
            async fn synthesize(&self, _req: &SynthesisRequest<'_>) -> Result<OcsfParserIr> {
                Ok(self.0.clone())
            }
        }

        let mut v1_with_golden = make_ir(false);
        v1_with_golden.golden_samples.push(GoldenSample {
            raw: sample_v1.to_string(),
            expect_class_uid: 4001,
            expect_activity_id: Some(6),
        });
        let yaml_with_golden =
            crate::vrl_compiler::render_parser_yaml(&v1_with_golden, &v1_vrl).unwrap();

        let swap_cfg = ForgeConfig {
            max_rounds: 1,
            seed_with_offline: false,
            ..ForgeConfig::default()
        };
        let swap_res = ForgeEngine::with_backend(swap_cfg, Arc::new(SwappingBackend(make_ir(true))))
            .repair_on_drift(&yaml_with_golden, &[sample_drift.to_string()])
            .await
            .expect("swapping repair result");
        assert_eq!(swap_res.golden_total, 1);
        assert_eq!(swap_res.golden_passed, 0);
        assert!(
            !swap_res.promotion_allowed,
            "silent src_endpoint.ip/dst_endpoint.ip swap MUST block drift promotion!"
        );
        assert!(
            swap_res
                .regression_errors
                .iter()
                .any(|e| e.contains("src_endpoint.ip") && e.contains("drifted")),
            "expected critical field drift error, got: {:?}",
            swap_res.regression_errors
        );

        // 3. Wave 6C (B5): value-level goldens. A v2 that keeps the identity fields but swaps
        //    the two ports (not on the critical list) is also a silent flip and is blocked.
        let mut port_swap = make_ir(false);
        for b in &mut port_swap.router.branches[0].bindings {
            if b.target_path == "src_endpoint.port" {
                b.transform = TransformOp::ToInt {
                    input: Box::new(TransformOp::Path { segments: vec!["dst_port".into()] }),
                };
            } else if b.target_path == "dst_endpoint.port" {
                b.transform = TransformOp::ToInt {
                    input: Box::new(TransformOp::Path { segments: vec!["src_port".into()] }),
                };
            }
        }
        let port_res = ForgeEngine::with_backend(
            ForgeConfig { max_rounds: 1, seed_with_offline: false, ..ForgeConfig::default() },
            Arc::new(SwappingBackend(port_swap)),
        )
        .repair_on_drift(&yaml_with_golden, &[sample_drift.to_string()])
        .await
        .expect("port swap repair result");
        assert!(!port_res.promotion_allowed, "a non-critical value flip MUST block promotion");
        assert!(
            port_res
                .regression_errors
                .iter()
                .any(|e| e.contains("src_endpoint.port") && e.contains("changed")),
            "expected a value-level golden error, got: {:?}",
            port_res.regression_errors
        );
        // The same v2 as v1 raises no value-level error.
        let same_res = ForgeEngine::with_backend(
            ForgeConfig { max_rounds: 1, seed_with_offline: false, ..ForgeConfig::default() },
            Arc::new(SwappingBackend(make_ir(false))),
        )
        .repair_on_drift(&yaml_with_golden, &[sample_drift.to_string()])
        .await
        .expect("identical repair result");
        assert!(
            !same_res.regression_errors.iter().any(|e| e.contains("changed") || e.contains("drifted")),
            "identical v2 must not trip the value check: {:?}",
            same_res.regression_errors
        );

        // 4. Wave 6C (B5): zero goldens fail closed even when the YAML carries no stored IR.
        let mut doc: serde_yaml::Value = serde_yaml::from_str(&yaml_no_goldens).unwrap();
        doc.as_mapping_mut().unwrap().remove(serde_yaml::Value::String("ir".to_string()));
        let yaml_no_ir = serde_yaml::to_string(&doc).unwrap();
        assert!(parse_parser_yaml(&yaml_no_ir).unwrap().ir.is_none(), "test needs a YAML without IR");
        let no_ir_res = ForgeEngine::offline(ForgeConfig::default())
            .repair_on_drift(&yaml_no_ir, &[sample_drift.to_string()])
            .await
            .expect("repair without IR returns a result");
        assert!(!no_ir_res.promotion_allowed, "0 goldens and no IR MUST fail closed");
        assert!(no_ir_res.regression_errors.iter().any(|e| e.contains("0 golden regression samples")));
    }

    #[tokio::test]
    async fn b1_b14_holdout_verification_splits_80_20_passes_generalized_and_rejects_overfitted_or_crashing() {
        // 0. Backwards-compatible serde: old VerificationReport JSON without holdout fields defaults to 0.
        let legacy_json = serde_json::json!({
            "passed": true,
            "gate1_compile_ok": true,
            "gate2_runtime_ok": true,
            "gate3_contract_ok": true,
            "gate4_linter_ok": true,
            "gate5_coverage_ok": true,
            "samples_tested": 5,
            "samples_parsed_ok": 5,
            "garbage_routed_to_base": true,
            "compile_us": 42,
            "entity_coverage_score": 0.9,
            "unmapped_ratio": 0.1,
            "class_uid_distribution": {"4001": 5},
            "errors": [],
            "warnings": [],
            "counterexample_diff": ""
        });
        let decoded: VerificationReport =
            serde_json::from_value(legacy_json).expect("legacy report JSON must deserialize");
        assert_eq!(decoded.holdout_tested, 0);
        assert_eq!(decoded.holdout_parsed_ok, 0);

        // Build 10 network activity samples (indices 4 & 9 are the deterministic 20% holdout slice).
        let samples: Vec<String> = (0..10usize)
            .map(|i| {
                format!(
                    r#"{{"timestamp":"2026-11-27T12:00:{:02}Z","seq":"s{i}","src_ip":"10.1.0.{}","src_port":{},"dst_ip":"198.51.100.{}","dst_port":443,"protocol":"TCP","action":"allow","bytes_in":{},"bytes_out":{}}}"#,
                    i,
                    10 + i,
                    40000 + i,
                    20 + i,
                    500 + i * 10,
                    1200 + i * 25
                )
            })
            .collect();

        // 1. Small-sample (< 10) synthesis remains 100% unchanged with holdout_tested == 0.
        let small_art = ForgeEngine::offline(ForgeConfig::default())
            .forge(&samples[..5], Some("small_net"))
            .await
            .expect("small-sample forge");
        assert!(small_art.verification.passed, "errors={:?}", small_art.verification.errors);
        assert_eq!(small_art.verification.samples_tested, 5);
        assert_eq!(small_art.verification.holdout_tested, 0);
        assert_eq!(small_art.verification.holdout_parsed_ok, 0);

        // 2. >= 10 samples: spy verifies synthesis only sees 80% training split (8 samples),
        //    while Gates 2-5 verify all 10 samples AND holdout slice (2/2 parsed OK).
        struct TrainCountSpy {
            seen_train_samples: AtomicUsize,
        }
        #[async_trait]
        impl SynthesizerBackend for TrainCountSpy {
            fn name(&self) -> &str {
                "train-count-spy"
            }
            async fn synthesize(&self, req: &SynthesisRequest<'_>) -> Result<OcsfParserIr> {
                self.seen_train_samples
                    .store(req.profile.total_samples, Ordering::SeqCst);
                DeterministicBackend.synthesize(req).await
            }
        }
        let spy = Arc::new(TrainCountSpy {
            seen_train_samples: AtomicUsize::new(0),
        });
        let gen_art = ForgeEngine::with_backend(
            ForgeConfig::default(),
            Arc::clone(&spy) as Arc<dyn SynthesizerBackend>,
        )
        .forge(&samples, Some("generalized_net"))
        .await
        .expect("generalized 10-sample forge");
        assert_eq!(
            spy.seen_train_samples.load(Ordering::SeqCst),
            8,
            "synthesizer must only profile/see the 80% training split (8/10 samples)"
        );
        assert!(
            gen_art.verification.passed,
            "generalized parser must pass full + holdout verification: {:?}",
            gen_art.verification.errors
        );
        assert_eq!(gen_art.verification.samples_tested, 10);
        assert_eq!(gen_art.verification.samples_parsed_ok, 10);
        assert_eq!(gen_art.verification.holdout_tested, 2);
        assert_eq!(gen_art.verification.holdout_parsed_ok, 2);

        // 3. Overfitted parser that drops both held-out samples (s4, s9) to Base Event (0/2 -> 100% > 50%)
        //    MUST be rejected even though 8/10 (80% >= 50%) of the full batch parsed!
        fn overfit_compiler(ir: &OcsfParserIr) -> Result<String> {
            let crash_holdout = ir.parser_name == "crash_on_holdout";
            let holdout_branch = if crash_holdout {
                // Force a VRL runtime error only on held-out seq s4/s9 (parse_json! on invalid JSON).
                r#"if p.seq == "s4" || p.seq == "s9" { _boom = parse_json!("{not_json") }"#
            } else {
                r#"if p.seq == "s4" || p.seq == "s9" {
                    . = {
                        "class_uid": 0, "class_name": "Base Event",
                        "category_uid": 0, "category_name": "Uncategorized",
                        "activity_id": 0, "activity_name": "Unknown",
                        "type_uid": 0, "severity_id": 1, "severity": "Informational",
                        "status_id": 0, "status": "Unknown", "time": 0,
                        "raw_data": raw_log,
                        "metadata": {"version": "1.10.0", "uid": uuid_v4(), "product": {"name": "Overfit", "vendor_name": "Test"}}
                    }
                    return .
                }"#
            };
            Ok(format!(
                r#"
raw_log = string!(.message)
parsed, err = parse_json(raw_log)
if err != null || !is_object(parsed) {{
    . = {{
        "class_uid": 0, "class_name": "Base Event",
        "category_uid": 0, "category_name": "Uncategorized",
        "activity_id": 0, "activity_name": "Unknown",
        "type_uid": 0, "severity_id": 1, "severity": "Informational",
        "status_id": 0, "status": "Unknown", "time": 0,
        "raw_data": raw_log,
        "metadata": {{"version": "1.10.0", "uid": uuid_v4(), "product": {{"name": "Overfit", "vendor_name": "Test"}}}}
    }}
    return .
}}
p = object!(parsed)
{holdout_branch}
ts, _ = parse_timestamp(string!(p.timestamp), "%+")
t_ms = to_unix_timestamp(ts, unit: "milliseconds")
. = {{
    "class_uid": 4001, "class_name": "Network Activity",
    "category_uid": 4, "category_name": "Network Activity",
    "activity_id": 6, "activity_name": "Traffic",
    "type_uid": 400106, "severity_id": 1, "severity": "Informational",
    "status_id": 1, "status": "Success", "time": t_ms,
    "raw_data": raw_log,
    "src_endpoint": {{"ip": string!(p.src_ip), "port": int!(p.src_port)}},
    "dst_endpoint": {{"ip": string!(p.dst_ip), "port": int!(p.dst_port)}},
    "connection_info": {{"protocol_name": downcase(string!(p.protocol))}},
    "traffic": {{"bytes_in": int!(p.bytes_in), "bytes_out": int!(p.bytes_out)}},
    "metadata": {{"version": "1.10.0", "uid": uuid_v4(), "product": {{"name": "Overfit", "vendor_name": "Test"}}}}
}}
"#
            ))
        }

        struct NamedMockBackend(&'static str);
        #[async_trait]
        impl SynthesizerBackend for NamedMockBackend {
            fn name(&self) -> &str {
                self.0
            }
            async fn synthesize(&self, _req: &SynthesisRequest<'_>) -> Result<OcsfParserIr> {
                Ok(make_branch_ir(self.0, 4001, false))
            }
        }

        let overfit_art = ForgeEngine::with_backend(
            ForgeConfig {
                max_rounds: 1,
                seed_with_offline: false,
                ..ForgeConfig::default()
            },
            Arc::new(NamedMockBackend("overfit_base_drop")),
        )
        .with_compiler(overfit_compiler)
        .forge(&samples, Some("overfit_test"))
        .await
        .expect("overfit forge returns unverified report");
        assert!(!overfit_art.verification.passed, "overfitted holdout base-drop must FAIL");
        assert_eq!(overfit_art.verification.holdout_tested, 2);
        assert_eq!(overfit_art.verification.holdout_parsed_ok, 0);
        assert!(
            overfit_art
                .verification
                .errors
                .iter()
                .any(|e| e.code == "HOLDOUT_BASE_FALLBACK_EXCESSIVE"),
            "expected HOLDOUT_BASE_FALLBACK_EXCESSIVE, got {:?}",
            overfit_art.verification.errors
        );

        let crash_art = ForgeEngine::with_backend(
            ForgeConfig {
                max_rounds: 1,
                seed_with_offline: false,
                ..ForgeConfig::default()
            },
            Arc::new(NamedMockBackend("crash_on_holdout")),
        )
        .with_compiler(overfit_compiler)
        .forge(&samples, Some("crash_test"))
        .await
        .expect("crash forge returns unverified report");
        assert!(!crash_art.verification.passed, "holdout runtime crash must FAIL");
        assert_eq!(crash_art.verification.holdout_tested, 2);
        assert_eq!(crash_art.verification.holdout_parsed_ok, 0);
        assert!(
            crash_art
                .verification
                .errors
                .iter()
                .any(|e| e.code == "HOLDOUT_RUNTIME_ERROR"),
            "expected HOLDOUT_RUNTIME_ERROR, got {:?}",
            crash_art.verification.errors
        );
    }

    #[tokio::test]
    async fn ws2_offline_blind_repair_of_handwritten_builtin_without_ir_is_blocked() {
        let handwritten_builtin_yaml = r#"name: handwritten_builtin_ocsf
ocsf_version: "1.10.0"
match_values: ["handwritten_builtin"]
samples:
  - raw: '{"ts":"2026-11-27T12:00:00Z","src_ip":"10.0.0.1","action":"allow"}'
    expect_class_uid: 4001
parser_vrl: |
  p = parse_json!(string!(.message))
  . = {
    "class_uid": 4001, "class_name": "Network Activity",
    "category_uid": 4, "category_name": "Network Activity",
    "activity_id": 1, "activity_name": "Open",
    "type_uid": 400101, "severity_id": 1, "severity": "Informational",
    "status_id": 1, "status": "Success", "time": 1780000000000,
    "message": string!(.message),
    "src_endpoint": { "ip": string!(p.src_ip) },
    "metadata": { "version": "1.10.0", "uid": uuid_v4(), "product": { "name": "Builtin", "vendor_name": "Nano" } }
  }
"#;
        let drifted = vec![
            r#"{"ts":"2026-11-27T12:01:00Z","src_ip":"10.0.0.2","action":"deny","new_field":"v2"}"#
                .to_string(),
        ];
        let rep = ForgeEngine::offline(ForgeConfig::default())
            .repair_on_drift(handwritten_builtin_yaml, &drifted)
            .await
            .expect("offline guard returns clean blocked repair report");
        assert!(
            !rep.promotion_allowed,
            "blind offline from-scratch repair on a hand-written built-in parser without `ir:` must be blocked"
        );
        assert!(
            rep.artifact
                .verification
                .errors
                .iter()
                .any(|e| e.code == "OFFLINE_BLIND_BUILTIN_REPAIR_BLOCKED"),
            "expected OFFLINE_BLIND_BUILTIN_REPAIR_BLOCKED diagnostic, got {:?}",
            rep.artifact.verification.errors
        );
        assert!(
            rep.regression_errors
                .iter()
                .any(|e| e.contains("blind offline from-scratch drift repair is blocked")),
            "expected human-readable blocked regression error, got {:?}",
            rep.regression_errors
        );
        assert_eq!(
            rep.artifact.parser_yaml, handwritten_builtin_yaml,
            "blocked repair must preserve original hand-written YAML unchanged"
        );
    }

    #[tokio::test]
    async fn astra_p0_09_forged_and_repaired_yaml_sanitizes_pii_goldens_and_revalidates_ocsf() {
        let pii_email = "alice.victim@customer-bank.internal";
        let pii_ip_1 = "203.0.113.42";
        let pii_ip_2 = "10.99.88.77";
        let pii_uuid = "550e8400-e29b-41d4-a716-446655440000";
        let pii_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSJ9.secretSigXYZ123456";

        let raw_samples = vec![
            format!(
                r#"{{"timestamp":"2026-11-28T12:00:01Z","client_ip":"{pii_ip_1}","server_ip":"{pii_ip_2}","user":"{pii_email}","session_id":"{pii_uuid}","auth_token":"{pii_jwt}","method":"GET","host":"api.customer-bank.internal","path":"/v1/accounts","full_url":"https://api.customer-bank.internal/v1/accounts","status_code":200,"user_agent":"curl/8.5","bytes_out":512}}"#
            ),
            format!(
                r#"{{"timestamp":"2026-11-28T12:00:02Z","client_ip":"203.0.113.43","server_ip":"10.99.88.78","user":"bob.victim@customer-bank.internal","session_id":"660e8400-e29b-41d4-a716-446655440001","auth_token":"{pii_jwt}","method":"POST","host":"auth.customer-bank.internal","path":"/v1/login","full_url":"https://auth.customer-bank.internal/v1/login","status_code":403,"user_agent":"Mozilla/5.0","bytes_out":128}}"#
            ),
            r#"{"timestamp":"2026-11-28T12:00:03Z","client_ip":"203.0.113.44","server_ip":"10.99.88.79","user":"carol.victim@customer-bank.internal","session_id":"770e8400-e29b-41d4-a716-446655440002","auth_token":"tok_1234567890abcdefghijklmnopqrstuvwxyz12","method":"DELETE","host":"files.customer-bank.internal","path":"/v1/doc/9","full_url":"https://files.customer-bank.internal/v1/doc/9","status_code":204,"user_agent":"Edge/130","bytes_out":64}"#.to_string(),
        ];

        let engine = ForgeEngine::offline(ForgeConfig::default());
        let artifact = engine
            .forge(&raw_samples, Some("bank_edge_http"))
            .await
            .expect("offline forge must succeed with sanitized goldens");
        assert!(artifact.verification.passed, "{:?}", artifact.verification.errors);
        assert!(
            !artifact.ir.golden_samples.is_empty(),
            "sanitized golden samples must be retained for cold replay"
        );

        // Zero raw PII / secret literals may survive in persisted YAML or IR goldens!
        for forbidden in [
            pii_email,
            "bob.victim@customer-bank.internal",
            "carol.victim@customer-bank.internal",
            pii_ip_1,
            pii_ip_2,
            pii_uuid,
            pii_jwt,
            "tok_1234567890abcdefghijklmnopqrstuvwxyz12",
        ] {
            assert!(
                !artifact.parser_yaml.contains(forbidden),
                "raw PII/secret `{forbidden}` leaked into persisted parser_yaml:\n{}",
                artifact.parser_yaml
            );
            for g in &artifact.ir.golden_samples {
                assert!(
                    !g.raw.contains(forbidden),
                    "raw PII/secret `{forbidden}` leaked into IR golden_sample: {}",
                    g.raw
                );
            }
        }

        // Verify persisted YAML parses back and every sanitized golden still executes cleanly
        // with matching class_uid and activity_id!
        let parsed = parse_parser_yaml(&artifact.parser_yaml).expect("parse persisted yaml");
        assert!(!parsed.golden_samples.is_empty());
        let compiled =
            crate::verifier::compile_vrl_safe(&parsed.parser_vrl).expect("compile persisted vrl");
        for g in &parsed.golden_samples {
            let out = crate::verifier::execute_vrl_on_sample(&compiled, &g.raw)
                .expect("sanitized golden must execute cleanly");
            assert_eq!(
                out.get("class_uid").and_then(serde_json::Value::as_u64),
                Some(u64::from(g.expect_class_uid))
            );
            if let Some(exp_act) = g.expect_activity_id {
                assert_eq!(
                    out.get("activity_id").and_then(serde_json::Value::as_u64),
                    Some(u64::from(exp_act))
                );
            }
        }

        // Repair on drifted samples containing fresh customer PII must ALSO sanitize all goldens!
        let drifted_pii = "dave.drifted@customer-bank.internal";
        let drifted = vec![format!(
            r#"{{"timestamp":"2026-11-28T13:00:00Z","client_ip":"198.51.100.77","server_ip":"10.88.77.66","user":"{drifted_pii}","session_id":"880e8400-e29b-41d4-a716-446655440003","auth_token":"{pii_jwt}","method":"GET","host":"cdn.customer-bank.internal","path":"/v2/ping","full_url":"https://cdn.customer-bank.internal/v2/ping","status_code":200,"user_agent":"Edge/131","bytes_out":256,"edge_pop":"iad-01"}}"#
        )];
        let rep = engine
            .repair_on_drift(&artifact.parser_yaml, &drifted)
            .await
            .expect("drift repair must succeed");
        assert!(rep.promotion_allowed, "{:?}", rep.regression_errors);
        assert!(
            !rep.artifact.parser_yaml.contains(drifted_pii)
                && !rep.artifact.parser_yaml.contains("198.51.100.77")
                && !rep.artifact.parser_yaml.contains(pii_jwt),
            "repaired YAML leaked drifted customer PII:\n{}",
            rep.artifact.parser_yaml
        );
    }

    #[test]
    fn astra_r2_p1_01_parse_parser_yaml_rejects_scalar_match_values_and_wrong_typed_fields() {
        let scalar_match_yaml = r#"
name: scalar_mv_ocsf
match_values: my_scalar_source
ocsf_version: "1.10.0"
parser_vrl: |
  . = { "class_uid": 4001 }
"#;
        let err = parse_parser_yaml(scalar_match_yaml)
            .expect_err("scalar match_values must fail strict cold schema check");
        assert!(
            err.to_string().contains("match_values"),
            "expected error mentioning match_values, got: {err}"
        );

        let non_seq_samples_yaml = r#"
name: scalar_samples_ocsf
match_values: ["my_source"]
samples: "not_a_list"
parser_vrl: |
  . = { "class_uid": 4001 }
"#;
        let err_samples = parse_parser_yaml(non_seq_samples_yaml)
            .expect_err("scalar samples must fail strict cold schema check");
        assert!(
            err_samples.to_string().contains("samples"),
            "expected error mentioning samples, got: {err_samples}"
        );

        let valid_yaml = r#"
name: valid_mv_ocsf
match_values: ["my_source"]
ocsf_version: "1.10.0"
allow_base_event: false
parser_vrl: |
  . = { "class_uid": 4001 }
"#;
        let parsed = parse_parser_yaml(valid_yaml).expect("valid sequence match_values must parse");
        assert_eq!(parsed.name, "valid_mv_ocsf");

        // P1-01 residual: whitespace-only golden `raw` MUST fail strict schema parsing so it
        // cannot pass presence check or historical rollback only to fail cold replay!
        let ws_golden_yaml = r#"
name: ws_golden_ocsf
match_values: ["ws_source"]
ocsf_version: "1.10.0"
samples:
  - raw: "   \t\n  "
    expect:
      class_uid: 4001
parser_vrl: |
  . = { "class_uid": 4001 }
"#;
        let err_ws = parse_parser_yaml(ws_golden_yaml)
            .expect_err("whitespace-only golden raw must fail parse_parser_yaml");
        assert!(
            err_ws.to_string().contains("non-empty string `raw`"),
            "expected non-empty raw error, got: {err_ws}"
        );
    }

    /// NAN-6180: verification, golden extraction, golden re-validation and branch coverage share
    /// one compile per program. Compiling is most of a synthesis.
    #[tokio::test]
    async fn a_synthesis_compiles_no_program_twice() {
        let samples: Vec<String> = (0..12)
            .map(|i| {
                let (kind, status) = [("login", "success"), ("api_call", "failure")][i % 2];
                format!(
                    r#"{{"ts":"2026-11-28T23:21:{:02}Z","event_kind":"{kind}","status":"{status}","username":"user{i}","src_ip":"198.51.100.{}","nan_6180":true}}"#,
                    i + 10,
                    i + 1
                )
            })
            .collect();
        crate::verifier::COMPILED_SOURCES.take();
        ForgeEngine::offline(ForgeConfig::default())
            .forge(&samples, Some("nan_6180_compiles"))
            .await
            .expect("offline forge");
        let sources = crate::verifier::COMPILED_SOURCES.take();
        let distinct: BTreeSet<&String> = sources.iter().collect();
        assert!(!sources.is_empty());
        assert_eq!(sources.len(), distinct.len(), "a program was compiled more than once");
    }

    #[tokio::test]
    async fn fable_r1_p1_3_p1_4_p1_6_cegis_regressions() {
        let contract = OcsfContract::global();

        // 1. P1-3: UnstructuredText additive `framing.regex_templates` union + un-golden'd prior
        //    branch with added binding survives `prune_dead_synthesized_branches` intact!
        let mut prior_text_ir = OcsfParserIr {
            parser_name: "text_p13_ocsf".to_string(),
            source_type: "text_p13".to_string(),
            vendor_name: "Acme".to_string(),
            product_name: "TextLog".to_string(),
            ocsf_version: contract.version().to_string(),
            framing: crate::ir::FramingSpec {
                envelope: crate::types::EnvelopeKind::None,
                format: crate::types::DetectedFormat::UnstructuredText,
                regex_templates: vec![crate::ir::NamedRegexRule {
                    name: "tpl_v1".to_string(),
                    pattern: r"^V1 (?P<kind>\w+) ip=(?P<ip>\S+)$".to_string(),
                }],
            },
            router: crate::ir::RouterSpec {
                discriminator_path: Some(vec!["kind".to_string()]),
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "v1_login".to_string(),
                    match_values: vec!["login".to_string()],
                    match_conditions: Vec::new(),
                    class_uid: 3002,
                    class_name: "Authentication".to_string(),
                    category_uid: 3,
                    category_name: "Identity & Access Management".to_string(),
                    activity: crate::ir::ActivityRule::Constant {
                        activity_id: 1,
                        activity_name: "Logon".to_string(),
                    },
                    time: None,
                    status: None,
                    severity_source: None,
                    explicit_profiles: Vec::new(),
                    bindings: vec![crate::ir::FieldBinding {
                        target_path: "src_endpoint.ip".to_string(),
                        transform: crate::ir::TransformOp::Path {
                            segments: vec!["ip".to_string()],
                        },
                        omit_if_empty: true,
                    }],
                }],
            },
            golden_samples: Vec::new(),
        };
        let mut evolved_text_ir = prior_text_ir.clone();
        evolved_text_ir
            .framing
            .regex_templates
            .push(crate::ir::NamedRegexRule {
                name: "tpl_v2".to_string(),
                pattern: r"^V2 (?P<kind>\w+) ip=(?P<ip>\S+)$".to_string(),
            });
        evolved_text_ir.router.branches[0]
            .bindings
            .push(crate::ir::FieldBinding {
                target_path: "user.name".to_string(),
                transform: crate::ir::TransformOp::Path {
                    segments: vec!["user".to_string()],
                },
                omit_if_empty: true,
            });
        evolved_text_ir.router.branches.push(BranchSpec {
            name: "v2_net".to_string(),
            match_values: vec!["net".to_string()],
            match_conditions: Vec::new(),
            class_uid: 4001,
            class_name: "Network Activity".to_string(),
            category_uid: 4,
            category_name: "Network Activity".to_string(),
            activity: crate::ir::ActivityRule::Constant {
                activity_id: 1,
                activity_name: "Open".to_string(),
            },
            time: None,
            status: None,
            severity_source: None,
            explicit_profiles: Vec::new(),
            bindings: vec![crate::ir::FieldBinding {
                target_path: "src_endpoint.ip".to_string(),
                transform: crate::ir::TransformOp::Path {
                    segments: vec!["ip".to_string()],
                },
                omit_if_empty: true,
            }],
        });
        // Add a genuinely dead brand-new branch to ensure pruning still drops ONLY non-prior dead branches.
        evolved_text_ir.router.branches.push(BranchSpec {
            name: "dead_new_branch".to_string(),
            match_values: vec!["never_seen".to_string()],
            match_conditions: Vec::new(),
            class_uid: 4001,
            class_name: "Network Activity".to_string(),
            category_uid: 4,
            category_name: "Network Activity".to_string(),
            activity: crate::ir::ActivityRule::Constant {
                activity_id: 1,
                activity_name: "Open".to_string(),
            },
            time: None,
            status: None,
            severity_source: None,
            explicit_profiles: Vec::new(),
            bindings: Vec::new(),
        });

        let drift_only_v2 = vec!["V2 net ip=10.0.0.1".to_string()];
        let vrl = crate::vrl_compiler::compile_ir_to_vrl_with_contract(&evolved_text_ir, contract)
            .expect("compile text v2");
        let yaml = crate::vrl_compiler::render_parser_yaml(&evolved_text_ir, &vrl).expect("yaml");
        let prof = crate::profiler::profile_samples(&drift_only_v2);
        let (verif, _) = verify_parser_with_contract_and_outputs(
            &prof,
            &evolved_text_ir,
            &vrl,
            &drift_only_v2,
            0.0,
            contract,
        );
        let mut art = ForgeArtifact {
            parser_name: evolved_text_ir.parser_name.clone(),
            source_type: evolved_text_ir.source_type.clone(),
            ocsf_version: contract.version().to_string(),
            ir: evolved_text_ir,
            parser_vrl: vrl,
            parser_yaml: yaml,
            verification: verif,
            rounds_used: 1,
            backend_used: "test".to_string(),
            profile: prof,
            token_usage: TokenUsage::default(),
            shards_synthesized: 1,
            distinct_ocsf_paths_mapped: 1,
            additive_summary: None,
        };
        let engine = ForgeEngine::offline(ForgeConfig::default());
        engine.prune_dead_synthesized_branches(&mut art, &prior_text_ir, &drift_only_v2, contract);
        assert!(
            art.ir.router.branches.iter().any(|b| b.name == "v1_login"),
            "P1-3: prior branch with additive regex_templates + added binding MUST survive pruning"
        );
        assert!(
            !art.ir.router.branches.iter().any(|b| b.name == "dead_new_branch"),
            "P1-3: genuinely dead newly synthesized branch should still be pruned"
        );

        // 2. P1-4: Fail-closed when `merge_additive_ir` returns `Err` inside `run_cegis_rounds`
        //    (never verifies or accepts an unmerged candidate!).
        struct CorruptMergeBackend;
        #[async_trait]
        impl SynthesizerBackend for CorruptMergeBackend {
            fn name(&self) -> &'static str {
                "corrupt-merge-mock"
            }
            async fn synthesize(&self, req: &SynthesisRequest<'_>) -> Result<OcsfParserIr> {
                let mut ir = DeterministicBackend.synthesize(req).await?;
                // Inject an invalid regex template so `merge_additive_ir`'s `validate_static()` fails.
                ir.framing.regex_templates.push(crate::ir::NamedRegexRule {
                    name: "broken_re".to_string(),
                    pattern: "[unclosed".to_string(),
                });
                Ok(ir)
            }
        }
        prior_text_ir.framing.format = crate::types::DetectedFormat::Json;
        prior_text_ir.framing.regex_templates.clear();
        let corrupt_engine = ForgeEngine::with_backend(
            ForgeConfig {
                max_rounds: 1,
                ..ForgeConfig::default()
            },
            Arc::new(CorruptMergeBackend),
        );
        let p14_samples = vec![
            r#"{"ts":"2026-12-26T00:00:00Z","kind":"login","ip":"10.0.0.1","user":"alice"}"#.to_string(),
        ];
        let p14_res = corrupt_engine
            .forge_with_prior_ir(&p14_samples, Some("p14_test"), Some(&prior_text_ir), &[])
            .await;
        assert!(
            p14_res.is_err(),
            "P1-4: failed merge_additive_ir MUST fail-closed instead of returning an unmerged candidate"
        );

        // 3. P1-6: `partition_drift_samples_against_prior_ir` matches `field_path: Some(...)`
        //    conditions AND returns `None` when a valid structured sample lacks `disc_path`.
        let mut fp_ir = prior_text_ir.clone();
        fp_ir.router.branches.push(BranchSpec {
            name: "env_override_branch".to_string(),
            match_values: Vec::new(),
            match_conditions: vec![BranchMatch::Equals {
                value: "prod_special".to_string(),
                field_path: Some(vec!["env".to_string()]),
            }],
            class_uid: 4001,
            class_name: "Network Activity".to_string(),
            category_uid: 4,
            category_name: "Network Activity".to_string(),
            activity: crate::ir::ActivityRule::Constant {
                activity_id: 1,
                activity_name: "Open".to_string(),
            },
            time: None,
            status: None,
            severity_source: None,
            explicit_profiles: Vec::new(),
            bindings: vec![crate::ir::FieldBinding {
                target_path: "src_endpoint.ip".to_string(),
                transform: crate::ir::TransformOp::Path {
                    segments: vec!["ip".to_string()],
                },
                omit_if_empty: true,
            }],
        });
        let fp_vrl = crate::vrl_compiler::compile_ir_to_vrl_with_contract(&fp_ir, contract)
            .expect("compile fp_ir");
        let fp_drifted = vec![
            r#"{"ts":"2026-12-26T00:00:01Z","env":"prod_special","ip":"10.0.0.2","new_vendor_field":"xyz"}"#.to_string(),
        ];
        let fp_part = partition_drift_samples_against_prior_ir(&fp_ir, &fp_vrl, &[], &fp_drifted, contract)
            .expect("P1-6: field_path override sample must match branch index 1");
        assert!(
            fp_part.drifted_existing_by_branch.contains_key(&1),
            "P1-6: sample matching field_path override must route to branch 1, got {:?}",
            fp_part.drifted_existing_by_branch.keys().collect::<Vec<_>>()
        );
        let missing_disc_valid = vec![
            r#"{"ts":"2026-12-26T00:00:02Z","other_key":"no_kind_here","ip":"10.0.0.3"}"#.to_string(),
        ];
        assert!(
            partition_drift_samples_against_prior_ir(&fp_ir, &fp_vrl, &[], &missing_disc_valid, contract)
                .is_none(),
            "P1-6: valid structured drift sample lacking disc_path must fall back to full forge instead of being silently dropped"
        );
    }

    #[tokio::test]
    async fn nan6226_gcp_logging_split_path_upgrades_base_branch_and_preserves_golden_hostname() {
        use crate::ir::{ActivityRule, DiscriminatorNormalize, FieldBinding, TransformOp};

        let contract = OcsfContract::global();

        // Exact gcp_logging_ocsf shape from kestrel:
        // - passing `nat_flows` (4001)
        // - passing `events` (6003) with `src_endpoint.hostname = "host-23e4c2.example.invalid"` on golden[1]
        // - degraded `stdout` (0) Base Event branch receiving structured container/worker logs
        let nat_golden = serde_json::json!({
            "logName": "projects/nano-rs/logs/compute.googleapis.com%2Fnat_flows",
            "timestamp": "2026-12-27T10:00:00Z",
            "jsonPayload": {
                "connection": {"src_ip": "192.0.2.10", "dest_ip": "198.51.100.20", "src_port": 51234, "dest_port": 443}
            }
        })
        .to_string();
        let events_golden = serde_json::json!({
            "logName": "projects/nano-rs/logs/events",
            "timestamp": "2026-12-27T10:01:00Z",
            "resource": {"type": "k8s_cluster", "labels": {"cluster_name": "prod / bad hostname"}},
            "jsonPayload": {
                "reason": "RedirectService",
                "message": "RedirectService updated ingress",
                "reportingComponent": "ingress-controller",
                "reportingInstance": "host-23e4c2.example.invalid",
                "source": {"host": "host-23e4c2.example.invalid"}
            }
        })
        .to_string();
        let stdout_sample_1 = serde_json::json!({
            "logName": "projects/nano-rs/logs/stdout",
            "timestamp": "2026-12-27T10:02:00Z",
            "resource": {"type": "k8s_container", "labels": {"container_name": "nano-api", "pod_name": "nano-api-0"}},
            "jsonPayload": {"level": "INFO", "service": "nano-api", "msg": "worker cycle completed", "event_type": "startup"}
        })
        .to_string();
        let stdout_sample_2 = serde_json::json!({
            "logName": "projects/nano-rs/logs/stdout",
            "timestamp": "2026-12-27T10:03:00Z",
            "resource": {"type": "k8s_container", "labels": {"container_name": "nano-jobs", "pod_name": "nano-jobs-0"}},
            "jsonPayload": {"level": "INFO", "service": "nano-jobs", "msg": "scheduler heartbeat", "event_type": "running"}
        })
        .to_string();

        let prior_ir = OcsfParserIr {
            parser_name: "gcp_logging_ocsf".to_string(),
            source_type: "gcp_logging".to_string(),
            vendor_name: "Google".to_string(),
            product_name: "Cloud Logging".to_string(),
            ocsf_version: contract.version().to_string(),
            framing: crate::ir::FramingSpec {
                envelope: crate::types::EnvelopeKind::None,
                format: crate::types::DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: crate::ir::RouterSpec {
                discriminator_path: Some(vec!["logName".to_string()]),
                discriminator_normalize: Some(DiscriminatorNormalize::AfterDelimiter {
                    delimiter: "/logs/".to_string(),
                }),
                branches: vec![
                    BranchSpec {
                        name: "nat_flows".to_string(),
                        match_values: vec!["compute.googleapis.com%2Fnat_flows".to_string()],
                        match_conditions: Vec::new(),
                        class_uid: 4001,
                        class_name: "Network Activity".to_string(),
                        category_uid: 4,
                        category_name: "Network Activity".to_string(),
                        activity: ActivityRule::Constant {
                            activity_id: 6,
                            activity_name: "Traffic".to_string(),
                        },
                        time: Some(TransformOp::ParseTimestamp {
                            input: Box::new(TransformOp::Path {
                                segments: vec!["timestamp".to_string()],
                            }),
                            format_hint: None,
                        }),
                        status: None,
                        severity_source: None,
                        explicit_profiles: Vec::new(),
                        bindings: vec![
                            FieldBinding {
                                target_path: "src_endpoint.ip".to_string(),
                                transform: TransformOp::IpGuard {
                                    input: Box::new(TransformOp::Path {
                                        segments: vec![
                                            "jsonPayload".to_string(),
                                            "connection".to_string(),
                                            "src_ip".to_string(),
                                        ],
                                    }),
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "dst_endpoint.ip".to_string(),
                                transform: TransformOp::IpGuard {
                                    input: Box::new(TransformOp::Path {
                                        segments: vec![
                                            "jsonPayload".to_string(),
                                            "connection".to_string(),
                                            "dest_ip".to_string(),
                                        ],
                                    }),
                                },
                                omit_if_empty: true,
                            },
                        ],
                    },
                    BranchSpec {
                        name: "events".to_string(),
                        match_values: vec!["events".to_string()],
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
                                segments: vec!["timestamp".to_string()],
                            }),
                            format_hint: None,
                        }),
                        status: None,
                        severity_source: None,
                        explicit_profiles: Vec::new(),
                        bindings: vec![
                            FieldBinding {
                                target_path: "api.operation".to_string(),
                                transform: TransformOp::Path {
                                    segments: vec!["jsonPayload".to_string(), "reason".to_string()],
                                },
                                omit_if_empty: false,
                            },
                            FieldBinding {
                                target_path: "src_endpoint.hostname".to_string(),
                                transform: TransformOp::HostnameGuard {
                                    input: Box::new(TransformOp::Path {
                                        segments: vec![
                                            "jsonPayload".to_string(),
                                            "source".to_string(),
                                            "host".to_string(),
                                        ],
                                    }),
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "actor.app_name".to_string(),
                                transform: TransformOp::Path {
                                    segments: vec![
                                        "jsonPayload".to_string(),
                                        "reportingComponent".to_string(),
                                    ],
                                },
                                omit_if_empty: true,
                            },
                        ],
                    },
                    BranchSpec {
                        name: "stdout".to_string(),
                        match_values: vec!["stdout".to_string()],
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
                                segments: vec!["timestamp".to_string()],
                            }),
                            format_hint: None,
                        }),
                        status: None,
                        severity_source: None,
                        explicit_profiles: Vec::new(),
                        bindings: vec![FieldBinding {
                            target_path: "message".to_string(),
                            transform: TransformOp::Path {
                                segments: vec!["jsonPayload".to_string(), "msg".to_string()],
                            },
                            omit_if_empty: true,
                        }],
                    },
                ],
            },
            golden_samples: vec![
                GoldenSample {
                    raw: nat_golden.clone(),
                    expect_class_uid: 4001,
                    expect_activity_id: Some(6),
                },
                GoldenSample {
                    raw: events_golden.clone(),
                    expect_class_uid: 6003,
                    expect_activity_id: Some(99),
                },
                GoldenSample {
                    raw: stdout_sample_1.clone(),
                    expect_class_uid: 0,
                    expect_activity_id: Some(0),
                },
            ],
        };

        let prior_vrl = crate::vrl_compiler::compile_ir_to_vrl_with_contract(&prior_ir, contract)
            .expect("compile prior gcp_logging");
        let prior_yaml = crate::vrl_compiler::render_parser_yaml(&prior_ir, &prior_vrl)
            .expect("render prior gcp_logging yaml");

        // 1. Verify partitioner routes ONLY `stdout` (branch 2, class_uid=0) into drifted_existing_by_branch
        //    and NEVER touches passing `events` (branch 1) or `nat_flows` (branch 0).
        let part = partition_drift_samples_against_prior_ir(
            &prior_ir,
            &prior_vrl,
            &prior_ir.golden_samples,
            &[stdout_sample_1.clone(), stdout_sample_2.clone()],
            contract,
        )
        .expect("split-path partition must detect degraded class_uid=0 branch");
        assert!(part.drifted_existing_by_branch.contains_key(&2));
        assert!(!part.drifted_existing_by_branch.contains_key(&0));
        assert!(!part.drifted_existing_by_branch.contains_key(&1));

        // 2. Mock backend that upgrades `stdout` to 6002 Application Lifecycle.
        struct UpgradeStdout6002Backend;
        #[async_trait]
        impl SynthesizerBackend for UpgradeStdout6002Backend {
            fn name(&self) -> &'static str {
                "upgrade-stdout-6002-mock"
            }
            async fn synthesize(&self, req: &SynthesisRequest<'_>) -> Result<OcsfParserIr> {
                let mut ir = req.prior_ir.cloned().expect("mini prior ir");
                let b = &mut ir.router.branches[0];
                b.class_uid = 6002;
                b.class_name = "Application Lifecycle".to_string();
                b.category_uid = 6;
                b.category_name = "Application Activity".to_string();
                b.activity = ActivityRule::Constant {
                    activity_id: 99,
                    activity_name: "Other".to_string(),
                };
                b.bindings = vec![
                    FieldBinding {
                        target_path: "app.name".to_string(),
                        transform: TransformOp::Path {
                            segments: vec!["jsonPayload".to_string(), "service".to_string()],
                        },
                        omit_if_empty: false,
                    },
                    FieldBinding {
                        target_path: "message".to_string(),
                        transform: TransformOp::Path {
                            segments: vec!["jsonPayload".to_string(), "msg".to_string()],
                        },
                        omit_if_empty: true,
                    },
                ];
                Ok(ir)
            }
        }

        let engine = ForgeEngine::with_backend(
            ForgeConfig {
                max_rounds: 2,
                ..ForgeConfig::default()
            },
            Arc::new(UpgradeStdout6002Backend),
        );
        let repair = engine
            .repair_on_drift_with_prior_ir(
                &prior_yaml,
                &[stdout_sample_1.clone(), stdout_sample_2.clone()],
                Some(&prior_ir),
            )
            .await
            .expect("split-path repair gcp_logging");

        assert!(
            repair.promotion_allowed,
            "gcp_logging split-path repair MUST promote! regressions={:?}, verif_errors={:?}",
            repair.regression_errors,
            repair.artifact.verification.errors
        );
        let compiled = compile_vrl_safe(&repair.artifact.parser_vrl).expect("compile v2");
        let ev_out = execute_vrl_on_sample(&compiled, &events_golden).expect("exec golden[1]");
        assert_eq!(ev_out["class_uid"], serde_json::json!(6003));
        assert_eq!(
            ev_out["src_endpoint"]["hostname"],
            serde_json::json!("host-23e4c2.example.invalid"),
            "golden[1] src_endpoint.hostname MUST remain 100% intact!"
        );
        let stdout_out =
            execute_vrl_on_sample(&compiled, &stdout_sample_2).expect("exec stdout");
        assert_eq!(
            stdout_out["class_uid"],
            serde_json::json!(6002),
            "stdout branch MUST upgrade from class_uid=0 -> 6002"
        );
        // P2-3: When the drift sample (`stdout_sample_1`) is identical to the prior `class_uid == 0`
        // golden, the finalized embedded golden list MUST record `expect_class_uid == 6002` (not 0).
        assert!(
            repair
                .artifact
                .ir
                .golden_samples
                .iter()
                .any(|g| g.expect_class_uid == 6002),
            "upgraded stdout golden must retain expect_class_uid=6002, got {:?}",
            repair
                .artifact
                .ir
                .golden_samples
                .iter()
                .map(|g| g.expect_class_uid)
                .collect::<Vec<_>>()
        );
        assert!(
            repair
                .artifact
                .ir
                .golden_samples
                .iter()
                .all(|g| g.expect_class_uid != 0),
            "stale class_uid=0 prior golden must be replaced by upgraded 6002 golden"
        );

        // 3. Also verify HostnameGuard(Coalesce([bad_new, good_old])) and additive merge on `events`
        //    NEVER drop `src_endpoint.hostname` to None even if candidate proposes an invalid hostname path!
        let mut cand_bad_host = prior_ir.clone();
        cand_bad_host.router.branches[1].bindings[1].transform = TransformOp::HostnameGuard {
            input: Box::new(TransformOp::Path {
                segments: vec![
                    "resource".to_string(),
                    "labels".to_string(),
                    "cluster_name".to_string(),
                ],
            }),
        };
        let merged_ev = merge_additive_ir(&prior_ir, &cand_bad_host).expect("merge events");
        let merged_ev_vrl =
            crate::vrl_compiler::compile_ir_to_vrl_with_contract(&merged_ev, contract)
                .expect("compile merged events");
        let merged_compiled = compile_vrl_safe(&merged_ev_vrl).expect("compile merged");
        let merged_ev_out =
            execute_vrl_on_sample(&merged_compiled, &events_golden).expect("exec merged");
        assert_eq!(
            merged_ev_out["src_endpoint"]["hostname"],
            serde_json::json!("host-23e4c2.example.invalid"),
            "HostnameGuard over coalesced paths MUST preserve golden[1] src_endpoint.hostname"
        );
    }

    /// NAN-6230: When a shared `class_uid == 0` branch covers multiple discriminator values
    /// (e.g. `[postgres.log, stdout]`) and drift samples contain ONLY `stdout`, split-path drift
    /// MUST split `stdout` into its own upgraded `6002` branch while leaving `postgres.log`
    /// untouched on its `class_uid == 0` branch with `expect_class_uid: 0` intact, AND pass
    /// full cold-replay 5-Gate + golden validation (`verify_parser_with_contract_and_compiled`).
    #[tokio::test]
    async fn nan6230_shared_base_branch_partial_drift_splits_upgraded_value_and_preserves_sibling_golden() {
        use crate::ir::{FieldBinding, TransformOp};
        let contract = OcsfContract::global();

        let requests_golden = r#"{"httpRequest":{"protocol":"h2","remoteIp":"198.51.100.21","requestMethod":"GET","requestUrl":"https://api.example.invalid/health","serverIp":"192.0.2.18","status":200,"userAgent":"curl/8.0"},"insertId":"req-1","logName":"projects/demo-proj/logs/requests","resource":{"labels":{"project_id":"demo-proj","zone":"global"},"type":"http_load_balancer"},"severity":"INFO","timestamp":"2026-12-02T00:00:01.335Z"}"#.to_string();
        let postgres_golden = r#"{"insertId":"pg-1","logName":"projects/demo-proj/logs/cloudsql.googleapis.com%2Fpostgres.log","resource":{"labels":{"database_id":"demo-proj:db-prod","project_id":"demo-proj","region":"us-central"},"type":"cloudsql_database"},"severity":"INFO","textPayload":"2026-12-07 13:16:25 UTC LOG: automatic vacuum complete","timestamp":"2026-12-07T13:16:25.180Z"}"#.to_string();
        let stdout_golden = r#"{"insertId":"out-1","labels":{"k8s-pod/app":"status","k8s-pod/topology_kubernetes_io/zone":"us-central1-c"},"logName":"projects/demo-proj/logs/stdout","resource":{"labels":{"container_name":"gatus","location":"us-central1","pod_name":"status-756c6c44-f8twr","project_id":"demo-proj"},"type":"k8s_container"},"severity":"INFO","textPayload":"merging hourly uptime entries","timestamp":"2026-12-02T00:00:47.063Z"}"#.to_string();
        let stdout_drift = r#"{"insertId":"out-2","labels":{"k8s-pod/app":"status","k8s-pod/topology_kubernetes_io/zone":"us-central1-c"},"logName":"projects/demo-proj/logs/stdout","resource":{"labels":{"container_name":"gatus","location":"us-central1","pod_name":"status-756c6c44-99zzq","project_id":"demo-proj"},"type":"k8s_container"},"severity":"INFO","textPayload":"worker tick ok","timestamp":"2026-12-07T14:39:22.000Z"}"#.to_string();

        let ts = || {
            Some(TransformOp::ParseTimestamp {
                input: Box::new(TransformOp::Path {
                    segments: vec!["timestamp".to_string()],
                }),
                format_hint: None,
            })
        };
        let bind = |target: &str, segs: &[&str]| FieldBinding {
            target_path: target.to_string(),
            transform: TransformOp::Path {
                segments: segs.iter().map(|s| (*s).to_string()).collect(),
            },
            omit_if_empty: true,
        };

        let prior_ir = OcsfParserIr {
            parser_name: "gcp_logging_shared_ocsf".to_string(),
            source_type: "gcp_logging_shared".to_string(),
            vendor_name: "AutoOCSF".to_string(),
            product_name: "gcp_logging_shared".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: Some(vec!["logName".to_string()]),
                discriminator_normalize: None,
                branches: vec![
                    BranchSpec {
                        name: "branch_requests_4002".to_string(),
                        match_values: vec!["projects/demo-proj/logs/requests".to_string()],
                        match_conditions: Vec::new(),
                        class_uid: 4002,
                        class_name: "HTTP Activity".to_string(),
                        category_uid: 4,
                        category_name: "Network Activity".to_string(),
                        activity: ActivityRule::Constant {
                            activity_id: 3,
                            activity_name: "Get".to_string(),
                        },
                        time: ts(),
                        status: None,
                        severity_source: Some(TransformOp::Path {
                            segments: vec!["severity".to_string()],
                        }),
                        bindings: vec![
                            bind("http_request.http_method", &["httpRequest", "requestMethod"]),
                            bind("http_request.url.url_string", &["httpRequest", "requestUrl"]),
                            FieldBinding {
                                target_path: "src_endpoint.ip".to_string(),
                                transform: TransformOp::IpGuard {
                                    input: Box::new(TransformOp::Path {
                                        segments: vec![
                                            "httpRequest".to_string(),
                                            "remoteIp".to_string(),
                                        ],
                                    }),
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "dst_endpoint.ip".to_string(),
                                transform: TransformOp::IpGuard {
                                    input: Box::new(TransformOp::Path {
                                        segments: vec![
                                            "httpRequest".to_string(),
                                            "serverIp".to_string(),
                                        ],
                                    }),
                                },
                                omit_if_empty: true,
                            },
                        ],
                        explicit_profiles: Vec::new(),
                    },
                    // SHARED multi-value Base Event branch covering BOTH postgres.log AND stdout!
                    BranchSpec {
                        name: "branch_shared_base_0".to_string(),
                        match_values: vec![
                            "projects/demo-proj/logs/cloudsql.googleapis.com%2Fpostgres.log"
                                .to_string(),
                            "projects/demo-proj/logs/stdout".to_string(),
                        ],
                        match_conditions: Vec::new(),
                        class_uid: 0,
                        class_name: "Base Event".to_string(),
                        category_uid: 0,
                        category_name: "Uncategorized".to_string(),
                        activity: ActivityRule::Constant {
                            activity_id: 0,
                            activity_name: "Unknown".to_string(),
                        },
                        time: ts(),
                        status: None,
                        severity_source: Some(TransformOp::Path {
                            segments: vec!["severity".to_string()],
                        }),
                        bindings: Vec::new(),
                        explicit_profiles: Vec::new(),
                    },
                ],
            },
            golden_samples: vec![
                GoldenSample {
                    raw: requests_golden.clone(),
                    expect_class_uid: 4002,
                    expect_activity_id: Some(3),
                },
                GoldenSample {
                    raw: postgres_golden.clone(),
                    expect_class_uid: 0,
                    expect_activity_id: Some(0),
                },
                GoldenSample {
                    raw: stdout_golden.clone(),
                    expect_class_uid: 0,
                    expect_activity_id: Some(0),
                },
            ],
        };

        let prior_vrl =
            crate::vrl_compiler::compile_ir_to_vrl_with_contract(&prior_ir, contract)
                .expect("compile prior IR");
        let prior_yaml =
            crate::vrl_compiler::render_parser_yaml(&prior_ir, &prior_vrl).expect("render prior");

        let engine = ForgeEngine::with_backend(
            ForgeConfig {
                max_rounds: 3,
                ..ForgeConfig::default()
            },
            Arc::new(crate::backend::DeterministicBackend),
        );
        let repair = engine
            .repair_on_drift_with_prior_ir(
                &prior_yaml,
                &[stdout_golden.clone(), stdout_drift.clone()],
                Some(&prior_ir),
            )
            .await
            .expect("shared-branch split drift repair");

        assert!(
            repair.promotion_allowed,
            "shared-branch partial drift repair MUST promote cleanly! regressions={:?}, errors={:?}",
            repair.regression_errors,
            repair.artifact.verification.errors
        );

        // Verify cold replay over the finalized parser_yaml (&[] external samples).
        let parsed_v2 = parse_parser_yaml(&repair.artifact.parser_yaml).expect("parse v2 yaml");
        let v2_ir = parsed_v2.ir.as_ref().expect("v2 ir");
        let cold_samples: Vec<String> = parsed_v2
            .golden_samples
            .iter()
            .map(|g| g.raw.clone())
            .collect();
        let cold_profile = crate::profiler::profile_samples(&cold_samples);
        let (cold_verif, cold_compiled) =
            crate::verifier::verify_parser_with_contract_and_compiled(
                &cold_profile,
                v2_ir,
                &parsed_v2.parser_vrl,
                &cold_samples,
                crate::verifier::DEFAULT_MIN_ENTITY_COVERAGE,
                contract,
                false,
            );
        assert!(
            cold_verif.passed,
            "repaired shared-branch parser MUST pass cold replay 5-Gate verification: {:?}",
            cold_verif.errors
        );

        // Verify ALL embedded goldens pass exact expect_class_uid AND contract validation.
        let compiled = cold_compiled.expect("compiled v2");
        for (idx, g) in parsed_v2.golden_samples.iter().enumerate() {
            let out = execute_vrl_on_sample(&compiled, &g.raw).expect("exec golden");
            assert_eq!(
                extract_u32(&out, "class_uid"),
                Some(g.expect_class_uid),
                "golden[{idx}] class_uid mismatch on cold replay"
            );
            let val = contract.validate_event(&out);
            assert!(val.valid && val.errors.is_empty(), "golden[{idx}] contract failed: {:?}", val.errors);
        }

        // Verify postgres.log stayed untouched at class_uid=0 while stdout upgraded to class_uid=6002!
        let pg_out = execute_vrl_on_sample(&compiled, &postgres_golden).expect("exec pg");
        assert_eq!(pg_out["class_uid"], serde_json::json!(0));
        let stdout_out =
            execute_vrl_on_sample(&compiled, &stdout_drift).expect("exec stdout");
        assert_eq!(stdout_out["class_uid"], serde_json::json!(6002));
        assert!(
            parsed_v2.golden_samples.iter().any(|g| g.raw.contains("postgres.log") && g.expect_class_uid == 0),
            "untouched postgres.log sibling golden must stay expect_class_uid=0"
        );
        assert!(
            parsed_v2.golden_samples.iter().any(|g| g.raw.contains("stdout") && g.expect_class_uid == 6002),
            "upgraded stdout golden must have expect_class_uid=6002"
        );
    }

    /// NAN-6230: When ALL match_values of a shared `class_uid == 0` branch (`[stdout, stderr]`)
    /// upgrade cleanly to concrete OCSF `6002`, the emptied `class_uid == 0` remnant is removed,
    /// all goldens update cleanly to `expect_class_uid == 6002`, and cold replay passes 100%.
    #[tokio::test]
    async fn nan6230_shared_base_branch_full_drift_upgrades_all_values_and_passes_cold_replay() {
        use crate::ir::{FieldBinding, TransformOp};
        let contract = OcsfContract::global();

        let requests_golden = r#"{"httpRequest":{"protocol":"h2","remoteIp":"198.51.100.21","requestMethod":"GET","requestUrl":"https://api.example.invalid/health","serverIp":"192.0.2.18","status":200,"userAgent":"curl/8.0"},"insertId":"req-1","logName":"projects/demo-proj/logs/requests","resource":{"labels":{"project_id":"demo-proj","zone":"global"},"type":"http_load_balancer"},"severity":"INFO","timestamp":"2026-12-02T00:00:01.335Z"}"#.to_string();
        let stdout_golden = r#"{"insertId":"out-1","labels":{"k8s-pod/app":"status","k8s-pod/topology_kubernetes_io/zone":"us-central1-c"},"logName":"projects/demo-proj/logs/stdout","resource":{"labels":{"container_name":"gatus","location":"us-central1","pod_name":"status-756c6c44-f8twr","project_id":"demo-proj"},"type":"k8s_container"},"severity":"INFO","textPayload":"merging hourly uptime entries","timestamp":"2026-12-02T00:00:47.063Z"}"#.to_string();
        let stderr_golden = r#"{"insertId":"err-1","labels":{"k8s-pod/app":"status","k8s-pod/topology_kubernetes_io/zone":"us-central1-c"},"logName":"projects/demo-proj/logs/stderr","resource":{"labels":{"container_name":"gatus","location":"us-central1","pod_name":"status-756c6c44-f8twr","project_id":"demo-proj"},"type":"k8s_container"},"severity":"ERROR","textPayload":"upstream probe timeout","timestamp":"2026-12-02T00:01:47.063Z"}"#.to_string();
        let stderr_drift = r#"{"insertId":"err-2","labels":{"k8s-pod/app":"status","k8s-pod/topology_kubernetes_io/zone":"us-central1-c"},"logName":"projects/demo-proj/logs/stderr","resource":{"labels":{"container_name":"gatus","location":"us-central1","pod_name":"status-756c6c44-99zzq","project_id":"demo-proj"},"type":"k8s_container"},"severity":"ERROR","textPayload":"retry backoff exceeded","timestamp":"2026-12-07T14:40:00.000Z"}"#.to_string();

        let ts = || {
            Some(TransformOp::ParseTimestamp {
                input: Box::new(TransformOp::Path {
                    segments: vec!["timestamp".to_string()],
                }),
                format_hint: None,
            })
        };
        let bind = |target: &str, segs: &[&str]| FieldBinding {
            target_path: target.to_string(),
            transform: TransformOp::Path {
                segments: segs.iter().map(|s| (*s).to_string()).collect(),
            },
            omit_if_empty: true,
        };

        let prior_ir = OcsfParserIr {
            parser_name: "gcp_logging_shared_full_ocsf".to_string(),
            source_type: "gcp_logging_shared_full".to_string(),
            vendor_name: "AutoOCSF".to_string(),
            product_name: "gcp_logging_shared_full".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: Some(vec!["logName".to_string()]),
                discriminator_normalize: None,
                branches: vec![
                    BranchSpec {
                        name: "branch_requests_4002".to_string(),
                        match_values: vec!["projects/demo-proj/logs/requests".to_string()],
                        match_conditions: Vec::new(),
                        class_uid: 4002,
                        class_name: "HTTP Activity".to_string(),
                        category_uid: 4,
                        category_name: "Network Activity".to_string(),
                        activity: ActivityRule::Constant {
                            activity_id: 3,
                            activity_name: "Get".to_string(),
                        },
                        time: ts(),
                        status: None,
                        severity_source: Some(TransformOp::Path {
                            segments: vec!["severity".to_string()],
                        }),
                        bindings: vec![
                            bind("http_request.http_method", &["httpRequest", "requestMethod"]),
                            bind("http_request.url.url_string", &["httpRequest", "requestUrl"]),
                            FieldBinding {
                                target_path: "src_endpoint.ip".to_string(),
                                transform: TransformOp::IpGuard {
                                    input: Box::new(TransformOp::Path {
                                        segments: vec![
                                            "httpRequest".to_string(),
                                            "remoteIp".to_string(),
                                        ],
                                    }),
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "dst_endpoint.ip".to_string(),
                                transform: TransformOp::IpGuard {
                                    input: Box::new(TransformOp::Path {
                                        segments: vec![
                                            "httpRequest".to_string(),
                                            "serverIp".to_string(),
                                        ],
                                    }),
                                },
                                omit_if_empty: true,
                            },
                        ],
                        explicit_profiles: Vec::new(),
                    },
                    BranchSpec {
                        name: "branch_shared_streams_0".to_string(),
                        match_values: vec![
                            "projects/demo-proj/logs/stdout".to_string(),
                            "projects/demo-proj/logs/stderr".to_string(),
                        ],
                        match_conditions: Vec::new(),
                        class_uid: 0,
                        class_name: "Base Event".to_string(),
                        category_uid: 0,
                        category_name: "Uncategorized".to_string(),
                        activity: ActivityRule::Constant {
                            activity_id: 0,
                            activity_name: "Unknown".to_string(),
                        },
                        time: ts(),
                        status: None,
                        severity_source: Some(TransformOp::Path {
                            segments: vec!["severity".to_string()],
                        }),
                        bindings: Vec::new(),
                        explicit_profiles: Vec::new(),
                    },
                ],
            },
            golden_samples: vec![
                GoldenSample {
                    raw: requests_golden.clone(),
                    expect_class_uid: 4002,
                    expect_activity_id: Some(3),
                },
                GoldenSample {
                    raw: stdout_golden.clone(),
                    expect_class_uid: 0,
                    expect_activity_id: Some(0),
                },
                GoldenSample {
                    raw: stderr_golden.clone(),
                    expect_class_uid: 0,
                    expect_activity_id: Some(0),
                },
            ],
        };

        let prior_vrl =
            crate::vrl_compiler::compile_ir_to_vrl_with_contract(&prior_ir, contract)
                .expect("compile prior IR");
        let prior_yaml =
            crate::vrl_compiler::render_parser_yaml(&prior_ir, &prior_vrl).expect("render prior");

        let engine = ForgeEngine::with_backend(
            ForgeConfig {
                max_rounds: 3,
                ..ForgeConfig::default()
            },
            Arc::new(crate::backend::DeterministicBackend),
        );
        let repair = engine
            .repair_on_drift_with_prior_ir(
                &prior_yaml,
                &[stdout_golden.clone(), stderr_drift.clone()],
                Some(&prior_ir),
            )
            .await
            .expect("shared-branch full drift repair");

        assert!(
            repair.promotion_allowed,
            "shared-branch full drift repair MUST promote cleanly! regressions={:?}, errors={:?}",
            repair.regression_errors,
            repair.artifact.verification.errors
        );

        let parsed_v2 = parse_parser_yaml(&repair.artifact.parser_yaml).expect("parse v2 yaml");
        let v2_ir = parsed_v2.ir.as_ref().expect("v2 ir");
        assert!(
            v2_ir.router.branches.iter().all(|b| b.class_uid != 0),
            "emptied class_uid=0 remnant must be removed once all values upgrade: {:?}",
            v2_ir.router.branches.iter().map(|b| (&b.name, b.class_uid)).collect::<Vec<_>>()
        );
        let cold_samples: Vec<String> = parsed_v2
            .golden_samples
            .iter()
            .map(|g| g.raw.clone())
            .collect();
        let cold_profile = crate::profiler::profile_samples(&cold_samples);
        let (cold_verif, cold_compiled) =
            crate::verifier::verify_parser_with_contract_and_compiled(
                &cold_profile,
                v2_ir,
                &parsed_v2.parser_vrl,
                &cold_samples,
                crate::verifier::DEFAULT_MIN_ENTITY_COVERAGE,
                contract,
                false,
            );
        assert!(
            cold_verif.passed,
            "full-upgraded shared-branch parser MUST pass cold replay 5-Gate verification: {:?}",
            cold_verif.errors
        );
        let compiled = cold_compiled.expect("compiled v2");
        for (idx, g) in parsed_v2.golden_samples.iter().enumerate() {
            let out = execute_vrl_on_sample(&compiled, &g.raw).expect("exec golden");
            assert_eq!(extract_u32(&out, "class_uid"), Some(g.expect_class_uid), "golden[{idx}]");
            let val = contract.validate_event(&out);
            assert!(val.valid && val.errors.is_empty(), "golden[{idx}] contract failed");
        }
        assert!(
            parsed_v2.golden_samples.iter().all(|g| g.expect_class_uid > 0),
            "all goldens must now have concrete non-zero class_uid"
        );
    }

    #[tokio::test]
    async fn nan6230_fable_r1_p1_2_failing_split_leaves_value_on_remnant_without_poisoning_upgraded_sibling() {
        use crate::ir::{ActivityRule, BranchSpec, FieldBinding, GoldenSample, TransformOp};

        /// Backend that delegates `stdout` cleanly to `DeterministicBackend` (passes 5-Gate as 6002)
        /// but returns an INVALID `class_uid: 6002` branch (missing required `application` object
        /// + bogus activity_id=777 so Gate 3 fails!) for `stderr`.
        struct PartialFailSplitBackend;

        #[async_trait]
        impl SynthesizerBackend for PartialFailSplitBackend {
            fn name(&self) -> &str {
                "partial-fail-split-mock"
            }

            async fn synthesize(&self, req: &SynthesisRequest<'_>) -> Result<OcsfParserIr> {
                let is_stderr = req.prior_ir.is_some_and(|ir| {
                    ir.router.branches.iter().any(|b| {
                        b.match_values
                            .iter()
                            .any(|v| v.ends_with("/stderr"))
                    })
                });
                if is_stderr {
                    let mut bad_ir = req
                        .prior_ir
                        .cloned()
                        .expect("split synthesis provides mini prior IR");
                    if let Some(b) = bad_ir.router.branches.first_mut() {
                        b.class_uid = 6002;
                        b.class_name = "Application Lifecycle".to_string();
                        b.category_uid = 6;
                        b.category_name = "Application Activity".to_string();
                        b.activity = ActivityRule::Constant {
                            activity_id: 777,
                            activity_name: "InvalidActivity".to_string(),
                        };
                        b.bindings.clear();
                    }
                    return Ok(bad_ir);
                }
                crate::backend::DeterministicBackend.synthesize(req).await
            }
        }

        let contract = OcsfContract::global();
        let requests_golden = r#"{"insertId":"req-p12-1","logName":"projects/demo-proj/logs/requests","timestamp":"2026-12-27T14:00:00Z","severity":"INFO","httpRequest":{"requestMethod":"GET","requestUrl":"https://api.example.test/v1/health","status":200,"remoteIp":"198.51.100.10","serverIp":"192.0.2.10"},"textPayload":"GET /v1/health 200"}"#.to_string();
        let stdout_golden = r#"{"insertId":"std-p12-1","logName":"projects/demo-proj/logs/stdout","timestamp":"2026-12-27T14:01:00Z","severity":"INFO","resource":{"type":"k8s_container","labels":{"cluster_name":"demo","container_name":"api","location":"us-east1","namespace_name":"default","pod_name":"api-0","project_id":"demo-proj"}},"textPayload":"api server listening on 8080"}"#.to_string();
        let stderr_golden = r#"{"insertId":"err-p12-1","logName":"projects/demo-proj/logs/stderr","timestamp":"2026-12-27T14:02:00Z","severity":"ERROR","resource":{"type":"k8s_container","labels":{"cluster_name":"demo","container_name":"worker","location":"us-east1","namespace_name":"default","pod_name":"worker-0","project_id":"demo-proj"}},"textPayload":"worker retrying queue poll"}"#.to_string();
        let stderr_drift = r#"{"insertId":"err-p12-2","logName":"projects/demo-proj/logs/stderr","timestamp":"2026-12-27T14:03:00Z","severity":"ERROR","resource":{"type":"k8s_container","labels":{"cluster_name":"demo","container_name":"worker","location":"us-east1","namespace_name":"default","pod_name":"worker-1","project_id":"demo-proj"}},"textPayload":"worker backoff 5s"}"#.to_string();

        let ts = || {
            Some(TransformOp::ParseTimestamp {
                input: Box::new(TransformOp::Path {
                    segments: vec!["timestamp".to_string()],
                }),
                format_hint: None,
            })
        };

        let prior_ir = OcsfParserIr {
            parser_name: "gcp_logging_p12_ocsf".to_string(),
            source_type: "gcp_logging_p12".to_string(),
            vendor_name: "Google Cloud".to_string(),
            product_name: "Cloud Logging".to_string(),
            ocsf_version: contract.version().to_string(),
            framing: crate::ir::FramingSpec {
                format: crate::types::DetectedFormat::Json,
                envelope: crate::types::EnvelopeKind::None,
                regex_templates: Vec::new(),
            },
            router: crate::ir::RouterSpec {
                discriminator_path: Some(vec!["logName".to_string()]),
                discriminator_normalize: None,
                branches: vec![
                    BranchSpec {
                        name: "branch_requests_4002".to_string(),
                        match_values: vec!["projects/demo-proj/logs/requests".to_string()],
                        match_conditions: Vec::new(),
                        class_uid: 4002,
                        class_name: "HTTP Activity".to_string(),
                        category_uid: 4,
                        category_name: "Network Activity".to_string(),
                        activity: ActivityRule::Constant {
                            activity_id: 3,
                            activity_name: "Get".to_string(),
                        },
                        time: ts(),
                        status: None,
                        severity_source: Some(TransformOp::Path {
                            segments: vec!["severity".to_string()],
                        }),
                        bindings: vec![
                            FieldBinding {
                                target_path: "http_request.http_method".to_string(),
                                transform: TransformOp::Path {
                                    segments: vec![
                                        "httpRequest".to_string(),
                                        "requestMethod".to_string(),
                                    ],
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "src_endpoint.ip".to_string(),
                                transform: TransformOp::IpGuard {
                                    input: Box::new(TransformOp::Path {
                                        segments: vec![
                                            "httpRequest".to_string(),
                                            "remoteIp".to_string(),
                                        ],
                                    }),
                                },
                                omit_if_empty: true,
                            },
                        ],
                        explicit_profiles: Vec::new(),
                    },
                    BranchSpec {
                        name: "branch_shared_streams_0".to_string(),
                        match_values: vec![
                            "projects/demo-proj/logs/stdout".to_string(),
                            "projects/demo-proj/logs/stderr".to_string(),
                        ],
                        match_conditions: Vec::new(),
                        class_uid: 0,
                        class_name: "Base Event".to_string(),
                        category_uid: 0,
                        category_name: "Uncategorized".to_string(),
                        activity: ActivityRule::Constant {
                            activity_id: 0,
                            activity_name: "Unknown".to_string(),
                        },
                        time: ts(),
                        status: None,
                        severity_source: Some(TransformOp::Path {
                            segments: vec!["severity".to_string()],
                        }),
                        bindings: Vec::new(),
                        explicit_profiles: Vec::new(),
                    },
                ],
            },
            golden_samples: vec![
                GoldenSample {
                    raw: requests_golden.clone(),
                    expect_class_uid: 4002,
                    expect_activity_id: Some(3),
                },
                GoldenSample {
                    raw: stdout_golden.clone(),
                    expect_class_uid: 0,
                    expect_activity_id: Some(0),
                },
                GoldenSample {
                    raw: stderr_golden.clone(),
                    expect_class_uid: 0,
                    expect_activity_id: Some(0),
                },
            ],
        };

        let prior_vrl =
            crate::vrl_compiler::compile_ir_to_vrl_with_contract(&prior_ir, contract)
                .expect("compile prior IR");
        let partition = partition_drift_samples_against_prior_ir(
            &prior_ir,
            &prior_vrl,
            &prior_ir.golden_samples,
            &[stdout_golden.clone(), stderr_drift.clone()],
            contract,
        )
        .expect("split partition");
        let combined = vec![
            requests_golden.clone(),
            stdout_golden.clone(),
            stderr_golden.clone(),
            stderr_drift.clone(),
        ];

        let engine = ForgeEngine::with_backend(
            ForgeConfig {
                max_rounds: 2,
                ..ForgeConfig::default()
            },
            Arc::new(PartialFailSplitBackend),
        );
        let artifact = engine
            .forge_split_path_drift(&prior_ir, &partition, &combined, Some("gcp_logging_p12"), contract)
            .await
            .expect("split-path drift returns artifact");

        // `stdout` MUST be upgraded to a non-zero concrete class without being poisoned by `stderr`.
        let stdout_branch = artifact
            .ir
            .router
            .branches
            .iter()
            .find(|b| b.match_values.iter().any(|v| v == "projects/demo-proj/logs/stdout"))
            .expect("stdout must have an upgraded branch");
        assert!(
            stdout_branch.class_uid > 0,
            "passing stdout split must upgrade to class_uid > 0, got {}",
            stdout_branch.class_uid
        );

        // `stderr` FAILED 5-Gate verification so it MUST remain intact on `branch_shared_streams_0`
        // (`class_uid == 0`) instead of being stripped into an invalid 6002/777 branch!
        let remnant = artifact
            .ir
            .router
            .branches
            .iter()
            .find(|b| b.name == "branch_shared_streams_0")
            .expect("failing stderr split must leave branch_shared_streams_0 remnant intact");
        assert_eq!(remnant.class_uid, 0, "remnant must stay class_uid=0");
        assert_eq!(
            remnant.match_values,
            vec!["projects/demo-proj/logs/stderr".to_string()],
            "remnant must retain ONLY the failing stderr value after stdout split cleanly"
        );
        assert!(
            artifact
                .ir
                .router
                .branches
                .iter()
                .all(|b| b.activity != ActivityRule::Constant {
                    activity_id: 777,
                    activity_name: "InvalidActivity".to_string(),
                }),
            "unverified failing split candidate must NEVER be committed to working_ir"
        );
    }

    #[tokio::test]
    async fn nan6230_fable_r1_p2_2_shared_base_split_at_branch_cap_replaces_final_remnant_at_net_zero() {
        use crate::ir::{ActivityRule, BranchSpec, FieldBinding, GoldenSample, TransformOp};

        let contract = OcsfContract::global();
        let requests_golden = r#"{"insertId":"req-p22-1","logName":"projects/demo-proj/logs/requests","timestamp":"2026-12-27T14:00:00Z","severity":"INFO","httpRequest":{"requestMethod":"GET","requestUrl":"https://api.example.test/v1/health","status":200,"remoteIp":"198.51.100.10","serverIp":"192.0.2.10"},"textPayload":"GET /v1/health 200"}"#.to_string();
        let stdout_golden = r#"{"insertId":"std-p22-1","logName":"projects/demo-proj/logs/stdout","timestamp":"2026-12-27T14:01:00Z","severity":"INFO","resource":{"type":"k8s_container","labels":{"cluster_name":"demo","container_name":"api","location":"us-east1","namespace_name":"default","pod_name":"api-0","project_id":"demo-proj"}},"textPayload":"api server listening on 8080"}"#.to_string();
        let stderr_golden = r#"{"insertId":"err-p22-1","logName":"projects/demo-proj/logs/stderr","timestamp":"2026-12-27T14:02:00Z","severity":"ERROR","resource":{"type":"k8s_container","labels":{"cluster_name":"demo","container_name":"worker","location":"us-east1","namespace_name":"default","pod_name":"worker-0","project_id":"demo-proj"}},"textPayload":"worker retrying queue poll"}"#.to_string();
        let stderr_drift = r#"{"insertId":"err-p22-2","logName":"projects/demo-proj/logs/stderr","timestamp":"2026-12-27T14:03:00Z","severity":"ERROR","resource":{"type":"k8s_container","labels":{"cluster_name":"demo","container_name":"worker","location":"us-east1","namespace_name":"default","pod_name":"worker-1","project_id":"demo-proj"}},"textPayload":"worker recovered"}"#.to_string();

        let ts = || {
            Some(TransformOp::ParseTimestamp {
                input: Box::new(TransformOp::Path {
                    segments: vec!["timestamp".to_string()],
                }),
                format_hint: None,
            })
        };

        let prior_ir = OcsfParserIr {
            parser_name: "gcp_logging_p22_ocsf".to_string(),
            source_type: "gcp_logging_p22".to_string(),
            vendor_name: "Google Cloud".to_string(),
            product_name: "Cloud Logging".to_string(),
            ocsf_version: contract.version().to_string(),
            framing: crate::ir::FramingSpec {
                format: crate::types::DetectedFormat::Json,
                envelope: crate::types::EnvelopeKind::None,
                regex_templates: Vec::new(),
            },
            router: crate::ir::RouterSpec {
                discriminator_path: Some(vec!["logName".to_string()]),
                discriminator_normalize: None,
                branches: vec![
                    BranchSpec {
                        name: "branch_requests_4002".to_string(),
                        match_values: vec!["projects/demo-proj/logs/requests".to_string()],
                        match_conditions: Vec::new(),
                        class_uid: 4002,
                        class_name: "HTTP Activity".to_string(),
                        category_uid: 4,
                        category_name: "Network Activity".to_string(),
                        activity: ActivityRule::Constant {
                            activity_id: 3,
                            activity_name: "Get".to_string(),
                        },
                        time: ts(),
                        status: None,
                        severity_source: Some(TransformOp::Path {
                            segments: vec!["severity".to_string()],
                        }),
                        bindings: vec![
                            FieldBinding {
                                target_path: "http_request.http_method".to_string(),
                                transform: TransformOp::Path {
                                    segments: vec![
                                        "httpRequest".to_string(),
                                        "requestMethod".to_string(),
                                    ],
                                },
                                omit_if_empty: true,
                            },
                            FieldBinding {
                                target_path: "src_endpoint.ip".to_string(),
                                transform: TransformOp::IpGuard {
                                    input: Box::new(TransformOp::Path {
                                        segments: vec![
                                            "httpRequest".to_string(),
                                            "remoteIp".to_string(),
                                        ],
                                    }),
                                },
                                omit_if_empty: true,
                            },
                        ],
                        explicit_profiles: Vec::new(),
                    },
                    BranchSpec {
                        name: "branch_shared_streams_0".to_string(),
                        match_values: vec![
                            "projects/demo-proj/logs/stdout".to_string(),
                            "projects/demo-proj/logs/stderr".to_string(),
                        ],
                        match_conditions: Vec::new(),
                        class_uid: 0,
                        class_name: "Base Event".to_string(),
                        category_uid: 0,
                        category_name: "Uncategorized".to_string(),
                        activity: ActivityRule::Constant {
                            activity_id: 0,
                            activity_name: "Unknown".to_string(),
                        },
                        time: ts(),
                        status: None,
                        severity_source: Some(TransformOp::Path {
                            segments: vec!["severity".to_string()],
                        }),
                        bindings: Vec::new(),
                        explicit_profiles: Vec::new(),
                    },
                ],
            },
            golden_samples: vec![
                GoldenSample {
                    raw: requests_golden.clone(),
                    expect_class_uid: 4002,
                    expect_activity_id: Some(3),
                },
                GoldenSample {
                    raw: stdout_golden.clone(),
                    expect_class_uid: 0,
                    expect_activity_id: Some(0),
                },
                GoldenSample {
                    raw: stderr_golden.clone(),
                    expect_class_uid: 0,
                    expect_activity_id: Some(0),
                },
            ],
        };

        let prior_vrl =
            crate::vrl_compiler::compile_ir_to_vrl_with_contract(&prior_ir, contract)
                .expect("compile prior IR");
        let partition = partition_drift_samples_against_prior_ir(
            &prior_ir,
            &prior_vrl,
            &prior_ir.golden_samples,
            &[stdout_golden.clone(), stderr_drift.clone()],
            contract,
        )
        .expect("split partition");
        let combined = vec![
            requests_golden.clone(),
            stdout_golden.clone(),
            stderr_golden.clone(),
            stderr_drift.clone(),
        ];

        let engine = ForgeEngine::with_backend(
            ForgeConfig {
                max_rounds: 3,
                ..ForgeConfig::default()
            },
            Arc::new(crate::backend::DeterministicBackend),
        );

        // Prior IR starts at 2 branches with cap = 3 (MAX - 1):
        // - Iter 1 (`stderr`) splits out -> 3 branches (reaches cap!), remnant holds 1 value (`stdout`).
        // - Iter 2 (`stdout`) replaces the final 1-value remnant at net +0 branches -> 3 branches total!
        let artifact = engine
            .forge_split_path_drift_with_branch_cap(
                &prior_ir,
                &partition,
                &combined,
                Some("gcp_logging_p22"),
                contract,
                3,
            )
            .await
            .expect("split at cap-1 must upgrade both values");

        assert_eq!(
            artifact.ir.router.branches.len(),
            3,
            "final remnant replacement at net +0 must stay at cap=3"
        );
        assert!(
            artifact.ir.router.branches.iter().all(|b| b.class_uid > 0),
            "both stdout and stderr must upgrade cleanly with emptied remnant removed: {:?}",
            artifact
                .ir
                .router
                .branches
                .iter()
                .map(|b| (&b.name, b.class_uid, &b.match_values))
                .collect::<Vec<_>>()
        );
        assert!(
            artifact.verification.passed,
            "resulting 3-branch IR must pass 5-Gate verification: {:?}",
            artifact.verification.errors
        );
    }
}

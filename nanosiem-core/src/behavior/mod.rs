// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pure-Rust engine-agnostic continuous behavioral modeling, canonicalization,
//! statistical scoring, static Day-0 priors, and rank-blind triage evidence
//! packets (`2.7.3-rc.1`).
//!
//! # Architectural Invariant
//!
//! Deterministic Rust establishes the statistical facts ([`canon`], [`scorers`],
//! [`static_priors`]); AI investigates meaning on compact rank-blind evidence
//! packets ([`packet::BaselineEvidencePacket`]); and deterministic server policy
//! governs closures ([`packet::verify_benign_closure`]).
//!
//! Zero external ML crates, zero tenant data in static priors, zero `NaN`/`Inf`
//! outputs, and panic-free on arbitrary or adversarial UTF-8 inputs.

pub mod canon;
pub mod client;
pub mod definitions;
pub mod episodes;
pub mod packet;
pub mod scorers;
pub mod static_priors;
pub mod web_edr_chain;

/// Current semantic version of the behavioral canonicalizers and scoring formulas.
/// Persisted on every `deviations` row so behavioral rules pin and safely migrate
/// across formula/parser upgrades.
pub const BEHAVIOR_BASELINE_VERSION: u32 = 1;

/// Hard upper clamp on every information-theoretic surprise score (bits).
/// Matches the non-NaN / non-Inf invariant across all scorers.
pub const MAX_SURPRISE_BITS: f64 = 40.0;

/// Minimum active days for a subject before single-edge Bernoulli surprise can
/// stand alone (`BaselineCoverage::Sufficient`).
pub const MIN_SUBJECT_ACTIVE_DAYS: u32 = 3;

/// Minimum active days required for a peer group member before it contributes
/// any mass to peer priors (anti-peer-poisoning control).
pub const MIN_PEER_ACTIVE_DAYS: u32 = 14;

pub use canon::{
    canonical_subject, canonicalize_hostname_shape, derive_subject_cohort,
    is_privileged_k8s_pod_create, is_privileged_operation, normalize_privileged_group_name,
    normalize_registry_persistence_key, normalize_sensitive_file_path, operation_family,
    route_template, skeletonize_cmdline, ua_family, RouteCardinalityLimiter, RouteTemplateResult,
    MAX_ROUTES_PER_HOST, MAX_TRACKED_HOSTS, OVERFLOW_ROUTE,
};
pub use client::{
    episode_visible_to_denied_sources, filter_entity_baseline_profile_for_scope,
    format_denied_sources_csv, list_scoped_episodes_for_subject,
    list_scoped_episodes_for_subject_with_status, list_scoped_open_episodes,
    normalize_denied_sources, resolve_effective_baseline_tenant, resolve_episode_status_filter,
    resolve_spool_baseline_base_urls, resolve_spool_baseline_base_urls_from_lookup,
    sanitize_episode_title_for_scope, BaselineClientError, BehaviorEdgeSummary,
    EntityBaselineProfile, ScopedBaselineEpisodeSummary, SpoolBaselineClient, SpoolBaselineStatus,
    SpoolBaselineStatusState, DEFAULT_BASELINE_CLIENT_TIMEOUT_SECS, MAX_ENTITY_BASELINE_LIMIT,
    MAX_SCOPED_EPISODES_LIMIT,
};
pub use definitions::{
    build_spool_push_payload_from_records, is_builtin_slug, is_valid_field_expr,
    is_valid_ocsf_dot_path, is_yaml_pack_path, parse_baseline_definition_yaml,
    validate_baseline_definition_spec, validate_baseline_definition_spec_for,
    validate_custom_slug, validate_definition_metadata, BaselineDefinitionError,
    BaselineDefinitionMode, BaselineDefinitionOrigin, BaselineDefinitionRecord,
    BaselineDefinitionRepository, BaselineDefinitionSpec, BaselineDefinitionsFilter,
    BaselineDefinitionsListResult, BaselineLimitsSpec, BaselineMatchSpec, BaselineMetricSpec,
    BaselineNormalizer, BaselineObjectSpec, BaselineSubjectSpec, BaselineThresholdsSpec,
    BaselineWhereClause, BaselineWhereOp, BuiltinBaselineEntry, ChannelApplyStats,
    ChannelBaselineYamlDefinition, CreateBaselineDefinitionInput, SpoolBaselineDefinitionsPayload,
    SpoolBuiltinOverride, SpoolCustomBaselineDefinition, SpoolTenantBaselineDefinitions,
    UpdateBaselineDefinitionInput, ALLOWED_BASELINE_FAMILIES, BASELINES_CONTENT_CHANNEL_ID,
    BUILTIN_BASELINE_CATALOG, BUNDLED_STARTER_PACK_FILES, FORBIDDEN_BASELINE_CLASS_UIDS,
    MAX_CUSTOM_OR_CHANNEL_DEFINITIONS_PER_TENANT,
};
pub use episodes::{
    build_episode_title, build_recommended_rule_query, classify_deviation_relation,
    compute_episode_fingerprint, compute_episode_priority_score, evaluate_server_benign_checks,
    evaluate_server_benign_checks_for_measurements, evaluate_server_benign_checks_with_ruling_scope,
    format_behavior_scope_token, format_npl_quoted_literal, is_privileged_or_sensitive_relation,
    match_prior_ruling_behaviors, normalize_coverage_label, AnchorKey, BaselineBenignCheckRecord,
    BaselineMeasurementRecord, BenignCheckInputs, CorrelateOutcome, CorrelatedEpisode,
    DeviationInput, DimScope, EpisodeCorrelator, FusedRuleSignal, HubDegreeTracker,
    DEFAULT_HUB_DEGREE_THRESHOLD, EPISODE_IDLE_WINDOW_SECS, EPISODE_MAX_WINDOW_SECS,
    HUB_HISTORY_DAYS, LATE_ARRIVAL_OVERLAP_SECS, MAX_EXEMPLARS_PER_EPISODE,
    MAX_MEASUREMENTS_PER_EPISODE, MAX_OPEN_EPISODES, MIN_HUB_PRIOR_DAYS,
};
pub use packet::{
    fence_untrusted, fence_untrusted_inline, neutralize_untrusted,
    redaction_stability_escalates, verify_benign_closure, AiClosureProposal,
    BaselineEvidencePacket, BenignCheckKind, BenignCheckOutcome, BenignClosureRejection,
    DeviationMeasurement, EvidenceExemplar, FeatureSummary, ServerBenignCheck,
    DEFAULT_MAX_PACKET_CHARS, MAX_DISCONFIRMING_PIVOTS, MAX_PACKET_EXEMPLARS,
};
pub use scorers::{
    bernoulli_occurrence_score, beta_binomial_ratio_bits, beta_binomial_upper_tail_bits,
    clamp_bits, compute_peer_prior, gamma_poisson_upper_tail_bits, lexical_perplexity_bits,
    ln_gamma, log2_sum_exp, log_dequantize, log_quantize, novelty_propensity_bits,
    shannon_entropy_bits, ActorSequenceState, BernoulliScore, KillChainMarkov, LaggedCusum,
    MinHashSignature, NoveltyPropensityTracker, PeerObservation, PrivilegedNoveltyBudget,
    PrivilegedObservationOutcome, PrivilegedTriple, SeasonalEwma, ShadowIForestScore,
    ShadowIsolationForest, ShadowPeerCluster, ShadowSequenceScore, UnreviewedEdgeMaturity,
    VolumeFloor, VolumeRing28, VolumeScore, DEFAULT_BERNOULLI_ALPHA, DEFAULT_EWMA_Z_THRESHOLD,
    DEFAULT_NOVELTY_BETA, DEFAULT_NOVELTY_M_MAX, DEFAULT_SURPRISE_FLOOR_BITS,
    DEFAULT_VOLUME_SIGMA_FLOOR, MAX_PRIVILEGED_NOVELTY_TRIPLES, MIN_LAGGED_ANCHOR_DAYS,
    NOVELTY_BURN_IN_DAYS, NOVELTY_WINDOW_DAYS, SHADOW_FEATURE_ONLY,
};
pub use static_priors::{
    operation_family_prior, process_pair_prior, DEFAULT_OPERATION_PRIOR,
    DEFAULT_PROCESS_PAIR_PRIOR,
};
pub use web_edr_chain::{
    analyze_edr_process_chain, analyze_web_ssrf_callbacks, attribute_web_front_door,
    extract_public_ipv4s_from_cmdline, infer_vhost_hints, EdrBreachKind, EdrDnsQueryEvent,
    EdrOutboundNetEvent, EdrProcessChainAnalysis, EdrProcessEvent, FrontDoorAttribution,
    FrontDoorCandidate, FrontDoorStatus, FrontDoorTier, LbHopEvent, ProcessChainStep,
    ShellSpawnPoint, WebFrontDoorEvent, MAX_EDGE_CLOCK_SKEW_MS, MAX_FRONT_DOOR_CANDIDATES,
    MAX_FRONT_DOOR_EVENT_UIDS, MAX_FRONT_DOOR_IPS, MAX_FRONT_DOOR_PROCESS_CHAIN,
    MAX_FRONT_DOOR_SOURCES,
};

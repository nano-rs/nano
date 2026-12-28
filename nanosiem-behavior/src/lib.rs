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

pub mod baseline_findings;
pub mod calibration;
pub mod canon;
pub mod client;
pub mod definitions;
mod episode_index;
pub mod episodes;
pub mod ocsf_outcome;
pub mod packet;
pub mod peer_groups;
pub mod scorers;
pub mod sequence_signals;
pub mod static_priors;
pub mod temporal;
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

pub use calibration::{
    build_reliability_buckets, calibration_measurement_for_mode, calibration_unit_for_mode,
    confidence_band, infer_hash_algorithm_from_hex, is_source_denied_or_unresolved,
    verify_case_citations, wilson_lower_bound, wilson_lower_bound_opt, CadenceBand,
    CalibrationConfig, CalibrationQuantiles, CalibrationReadiness, CalibrationTargetKind,
    CalibrationUnit, CitationVerificationReport, ConfidenceBand, EntityTier, EvidenceCitation,
    EvidenceLedger, ReliabilityBucket, StratumCalibrationSnapshot, StratumCalibrator,
    StratumFallbackLevel, StratumKey, StratumSnapshotEntry, UnverifiedCitation, WeightedSample,
    CALIBRATION_SNAPSHOT_VERSION, DEFAULT_HALF_LIFE_SECS, DEFAULT_MAX_CALIBRATION_TENANTS,
    DEFAULT_MAX_PROMOTION_FP_RATE, DEFAULT_MAX_SAMPLES_PER_STRATUM,
    DEFAULT_MAX_STRATA_PER_TENANT, DEFAULT_MIN_EFFECTIVE_WEIGHT, DEFAULT_MIN_SAMPLES_REQUIRED,
    DEFAULT_TARGET_FP_RATE, DEFAULT_TRIMMED_FRACTION, MAX_LEDGER_BASELINE_DEVIATIONS,
    MAX_LEDGER_ENTITY_ARTIFACTS, MAX_LEDGER_EVENT_IDS, MAX_LEDGER_FILE_HASHES,
    MAX_LEDGER_SOAR_ARTIFACTS, MAX_VERIFIED_CITATIONS, WILDCARD_STRATUM, WILSON_Z_95,
};
pub use ocsf_outcome::{
    canonicalize_strict_source_name, classify_ocsf_op_outcome, is_reserved_source_name,
    normalize_op_token_bounded, truncate_utf8_bytes, OcsfOpOutcome, MAX_OP_NAME_BYTES,
    MAX_SOURCE_NAME_BYTES,
};
pub use canon::{
    canonical_subject, canonicalize_hostname_shape, derive_subject_cohort,
    is_privileged_k8s_pod_create, is_privileged_operation, is_privileged_operation_ascii,
    normalize_cloud_principal, normalize_email_domain, normalize_file_path, normalize_ip_subnet,
    normalize_privileged_group_name, normalize_registry_persistence_key,
    normalize_sensitive_file_path, operation_family, route_template, skeletonize_cmdline,
    ua_family, RouteCardinalityLimiter, RouteTemplateResult, MAX_ROUTES_PER_HOST,
    MAX_TRACKED_HOSTS, OVERFLOW_ROUTE, PRIVILEGED_OP_EXACT, PRIVILEGED_OP_FULL_EXACT,
    PRIVILEGED_OP_TAIL,
};
pub use client::{
    denied_sources_contain_comma, episode_visible_to_denied_sources,
    filter_entity_baseline_profile_for_scope, format_denied_sources_csv,
    format_denied_sources_json, list_scoped_episodes_for_subject,
    list_scoped_episodes_for_subject_with_status, list_scoped_open_episodes,
    normalize_denied_sources, resolve_effective_baseline_tenant, resolve_episode_status_filter,
    resolve_spool_baseline_base_urls, resolve_spool_baseline_base_urls_from_lookup,
    response_acked_denied_sources_json, sanitize_episode_title_for_scope, BaselineClientError,
    BehaviorEdgeSummary, EntityBaselineProfile, ScopedBaselineEpisodeSummary, SpoolBaselineClient,
    SpoolBaselineStatus, SpoolBaselineStatusState, DEFAULT_BASELINE_CLIENT_TIMEOUT_SECS,
    DENIED_SOURCES_JSON_ACK_HEADER, MAX_ENTITY_BASELINE_LIMIT, MAX_SCOPED_EPISODES_LIMIT,
};
pub use definitions::{
    baselines_v2_api_fleet_ready_env, baselines_v2_n_minus_1_compat_env_override,
    baselines_v2_n_minus_1_compat_mode, build_spool_push_payload_from_records,
    build_spool_push_payload_from_records_with_tier0, compile_bounded_baseline_regex,
    filter_spool_payload_for_n_minus_1, has_live_pre_v274_engine_version, is_builtin_slug,
    is_n_minus_1_compat_required, is_n_minus_1_incompatible_definition, is_valid_field_expr,
    is_valid_ocsf_dot_path, is_yaml_pack_path, parse_baseline_definition_yaml,
    parse_engine_version, validate_baseline_definition_spec, validate_baseline_definition_spec_for,
    validate_custom_slug, validate_definition_metadata, BaselineDefinitionError,
    BaselineDefinitionMode, BaselineDefinitionOrigin, BaselineDefinitionRecord,
    BaselineDefinitionRepository, BaselineDefinitionSpec, BaselineDefinitionsFilter,
    BaselineDefinitionsListResult, BaselineLimitsSpec, BaselineMatchSpec, BaselineMetricSpec,
    BaselineNormalizer, BaselineObjectSpec, BaselineRatioSpec, BaselineSubjectSpec,
    BaselineThresholdsSpec, BaselineWhereClause, BaselineWhereOp, BuiltinBaselineEntry,
    ChannelApplyStats, ChannelBaselineYamlDefinition, CreateBaselineDefinitionInput,
    IngestNodeEngineCapability, SpoolBaselineDefinitionsPayload, SpoolBuiltinOverride,
    SpoolCustomBaselineDefinition, SpoolTenantBaselineDefinitions, UpdateBaselineDefinitionInput,
    ALLOWED_BASELINE_FAMILIES, BASELINES_CONTENT_CHANNEL_ID, BASELINE_ENGINE_VERSION,
    BASELINE_ENGINE_VERSION_STR, BASELINE_SPEC_SCHEMA_VERSION_V1, BASELINE_SPEC_SCHEMA_VERSION_V2,
    BUILTIN_BASELINE_CATALOG, BUNDLED_STARTER_PACK_FILES, DEFAULT_OBJECT_FAN_OUT,
    FORBIDDEN_BASELINE_CLASS_UIDS, MAX_CUSTOM_OR_CHANNEL_DEFINITIONS_PER_TENANT,
    MAX_OBJECT_FAN_OUT_CAP, MAX_REGEX_CLAUSES_PER_DEFINITION, MAX_REGEX_COMPILED_SIZE_BYTES,
    MAX_REGEX_DFA_SIZE_BYTES, MAX_REGEX_PATTERN_LEN, MAX_SUPPORTED_BASELINE_SCHEMA_VERSION,
    MAX_TIER0_SUBJECTS_PER_TENANT, MAX_WHERE_DEPTH,
};
pub use episodes::{
    build_cross_source_evidence_from_measurements, build_episode_title,
    build_recommended_rule_query, classify_deviation_relation, compute_episode_fingerprint,
    compute_episode_priority_score, evaluate_server_benign_checks,
    evaluate_server_benign_checks_for_measurements, evaluate_server_benign_checks_with_ruling_scope,
    format_behavior_scope_token, format_npl_quoted_literal, is_privileged_or_sensitive_relation,
    match_prior_ruling_behaviors, measurements_to_cross_source_steps, normalize_coverage_label,
    AnchorKey, BaselineBenignCheckRecord,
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
pub use peer_groups::{
    BehavioralPeerDamping, BehavioralPeerIndex, MinHash64Signature, DEFAULT_MIN_PEER_JACCARD,
    MAX_FEATURES_PER_SUBJECT, MAX_LSH_CANDIDATES, MAX_MINHASH_SUBJECTS,
    MAX_SUBJECTS_PER_LSH_BUCKET, MINHASH64_LSH_BANDS, MINHASH64_LSH_ROWS, MINHASH64_NUM_HASHES,
    MIN_FEATURES_FOR_PEER_ELIGIBILITY, MIN_PRIOR_DAY_BEHAVIORAL_PEERS,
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
pub use sequence_signals::{
    collect_episode_sequence_explanations, format_sequence_deviation_explanation,
    is_denied_sequence_event, is_privileged_sequence_operation, is_probe_to_priv_relation,
    is_rare_op_transition_relation, is_successful_sequence_event, normalize_operation_token,
    DeniedOpEvidence, MarkovOpTransitionTracker, MarkovTransitionConfig, ProbeToPrivConfig,
    ProbeToPrivDeviation, ProbeToPrivSuccessTracker, RareOpTransitionDeviation,
    SequenceEventInput, SequenceSignalEngine, SequenceSignalsOutput,
    DEFAULT_MARKOV_LAPLACE_ALPHA, DEFAULT_MARKOV_VOCAB_FLOOR, DEFAULT_MAX_BIGRAMS_PER_ENTITY,
    DEFAULT_MAX_BIGRAMS_PER_TENANT, DEFAULT_MAX_ENTITIES_PER_TENANT,
    DEFAULT_MAX_SEQUENCE_TENANTS, DEFAULT_MAX_TRACKED_DENIED_OPS_PER_ENTITY,
    DEFAULT_MIN_DISTINCT_DENIED_OPS, DEFAULT_MIN_ENTITY_BURN_IN,
    DEFAULT_MIN_PREV_OP_OBSERVATIONS, DEFAULT_MIN_TENANT_BURN_IN,
    DEFAULT_PRIV_RARE_TRANSITION_BITS, DEFAULT_RARE_TRANSITION_BITS,
    MARKOV_MAX_TRANSITION_GAP_MS, PROBE_WINDOW_MS, RELATION_ACCESS_DENIED_THEN_PRIV_SUCCESS,
    RELATION_RARE_OP_TRANSITION, SIGNAL_ACCESS_DENIED_THEN_PRIV_SUCCESS,
    SIGNAL_RARE_OP_TRANSITION,
};
pub use static_priors::{
    operation_family_prior, process_pair_prior, DEFAULT_OPERATION_PRIOR,
    DEFAULT_PROCESS_PAIR_PRIOR,
};
pub use temporal::{
    build_cross_source_evidence, build_cross_source_evidence_with_warmup, classify_security_plane,
    filter_cross_source_evidence_for_denied_sources, utc_day_from_secs,
    utc_hour_of_week_from_secs, AbsenceAlert, AbsenceMonitor, BeaconScore, BeaconStore,
    BeaconTracker, CircadianProfile, CircadianProfileStore, CircadianScore, CrossSourceCorrelator,
    CrossSourceEvidence, CrossSourceObservation, CrossSourceStep, DormantAccountTracker,
    DormantReactivationOutcome, DormantSubjectState, GlobalSubjectTenure,
    GlobalSubjectTenureTracker, PersistedCrossSourceDecision, RatioBaselineStore, RatioBaselineTracker, RatioScore,
    RollingWindow30d, RollingWindowScore, RollingWindowStore, SourceCadenceHeartbeat,
    ABSENCE_MIN_GAP_SAMPLES, ABSENCE_MIN_GRACE_SECS, ABSENCE_MIN_WARMUP_DAYS,
    BEACON_BENIGN_CHRONIC_DAYS, BEACON_MAX_CV, BEACON_MAX_IQR_JITTER,
    BEACON_MAX_MEAN_INTERVAL_SECS, BEACON_MIN_INTERVALS, BEACON_MIN_MEAN_INTERVAL_SECS,
    BEACON_MIN_SPAN_SECS, BEACON_RING_LEN, CIRCADIAN_ALWAYS_ON_EXEMPT_SLOTS,
    CIRCADIAN_HALF_LIFE_DAYS, CIRCADIAN_MIN_ACTIVE_DAYS, CIRCADIAN_MIN_OBSERVATIONS,
    CROSS_SOURCE_MIN_WARMUP_DAYS, DEFAULT_CROSS_SOURCE_WINDOW_SECS,
    DEFAULT_DORMANT_MIN_PRIOR_ACTIVE_DAYS, DEFAULT_GLOBAL_TENURE_WARMUP_DAYS,
    DEFAULT_RATIO_LAPLACE_ALPHA, DEFAULT_RATIO_MIN_DENOMINATOR, HOURS_PER_WEEK,
    MAX_ABSENCE_SOURCES, MAX_BEACON_PAIRS, MAX_CIRCADIAN_PROFILES, MAX_CROSS_SOURCE_ENTITIES,
    MAX_CROSS_SOURCE_STEPS_PER_ENTITY, MAX_DORMANT_TRACKER_SUBJECTS, MAX_GLOBAL_TENURE_SUBJECTS,
    MAX_RATIO_KEYS, MAX_ROLLING_WINDOW_KEYS, MIN_DORMANT_IDLE_DAYS, RATIO_MIN_WARMUP_DAYS,
    RATIO_MIN_WARMUP_WINDOWS, ROLLING_30D_MIN_WARMUP_DAYS, ROLLING_7D_MIN_WARMUP_DAYS,
    ROLLING_WINDOW_SLOTS, SECS_PER_DAY, SECS_PER_HOUR,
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

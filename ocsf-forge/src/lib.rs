// SPDX-License-Identifier: AGPL-3.0-or-later

//! `ocsf-forge` — Autonomous OCSF 1.10.0 (and 1.9.0 / 2.0+ via `--schema`) → VRL 0.38 Parser Compiler.
//!
//! Takes unlabeled raw security telemetry (flat JSON, nested multi-event-ID JSON like
//! Sysmon/Windows Event/CloudTrail/Okta, CEF/LEEF/KV/CSV, or raw unstructured syslog/Apache),
//! clusters & sub-splits multiplexed feeds via conditional key mutual information and Drain
//! template mining, synthesizes a strictly typed [`ir::OcsfParserIr`], compiles it
//! deterministically to injection-safe **VRL 0.38**, and verifies it through a **5-Gate
//! CEGIS loop** backed by the embedded official **OCSF 1.10.0** schema contract and adversarial
//! SIEM semantic lints.

pub mod backend;
pub mod cegis;
pub mod contract;
pub mod contract_binder;
pub mod deterministic_synth;
pub mod egress_scrub;
pub mod ir;
pub mod ir_normalize;
pub mod linter;
pub mod ocsf_normalize;
pub mod profiler;
pub mod profiles;
pub mod prose_inducer;
pub mod recipe_yaml;
pub mod types;
pub mod verifier;
pub mod vrl_compiler;
pub mod vrl_tz;

pub use backend::{EscalatingBackend, SynthesisBackend, SynthesizerBackend};
pub use cegis::{ForgeConfig, ForgeEngine};
pub use contract::OcsfContract;
pub use ir::{merge_delta_rules_into_prior_ir, merge_sharded_irs, OcsfParserIr};
pub use ocsf_normalize::{
    normalize_ocsf_event, normalize_ocsf_event_in_place, normalize_ocsf_event_in_place_with_hints,
    normalize_ocsf_event_with_hints, OcsfNormalizeHints, OcsfNormalizeOptions, OcsfNormalizeReport,
};
pub use profiles::{
    global_profile_registry, reload_global_profiles, ForgeProfileBundle, ForgeProfileRegistry,
    ForgeProfileSource, ForgeProfileSpec, ForgeProfileSummary, ForgeProfilesSnapshot,
};
pub use recipe_yaml::{ir_to_recipe_yaml, recipe_yaml_to_ir};
pub use types::{
    ClassCandidate, ClassGroundingCard, DetectedFormat, Diagnostic, DiagnosticSeverity,
    EnvelopeKind, FeedProfile, FieldShapeProfile, ForgeArtifact, OcsfValidationResult,
    SubClusterProfile, TextTemplate, TokenUsage, VerificationReport,
};
pub use verifier::safe_vrl_functions;

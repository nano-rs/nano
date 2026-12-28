// SPDX-License-Identifier: AGPL-3.0-or-later

//! OCSF sample validation and the hash-bound publish receipt (NAN-5079).
//!
//! A parser generation (parser VRL plus its enabled extension) that becomes
//! live through publish or deploy on an OCSF deployment must have passed VRL
//! execution followed by [`crate::parsers::validate_ocsf_event`] on at least
//! one representative raw event. The receipt stores only hashes, never
//! sample content, and binds the contract version, so editing either stage
//! or embedding a newer contract invalidates it without cleanup code.
//!
//! Decisions (Dan, 11-08):
//! - D1: sources already live are exempt until their parser changes. A
//!   generation identical to what is live needs no receipt; `deploy_all`,
//!   boot and the publication reconciler never enforce.
//! - D2: a source's FIRST publish may go live without a sample when the
//!   operator explicitly acknowledges it (audited by the caller); the receipt
//!   stays empty, so the next parser change needs a passing sample.
//!
//! Since NAN-5132 publish and deploy run as background jobs. Deploy runs the
//! gate BEFORE enqueueing ([`LogSourceService::ocsf_deploy_precheck`]) so a
//! refusal is a 422 on both `wait=true` and `wait=false` and creates no job.
//!
//! Publish (NAN-5889) splits the gate in two. The checks that need no VRL
//! compile run before the job ([`LogSourceService::ocsf_publish_admission`]):
//! a missing source (404), a stale revision (409) and a generation that has
//! no receipt, no sample and no acknowledgement (422) still answer before any
//! job exists. Compiling the parser and running its samples
//! ([`LogSourceService::ocsf_publish_precheck`]) is the job's first step: a
//! 99 KB parser compiled three times there (validate, safety check, sample
//! run), about 24 s before the job even existed, so `wait=false` could not
//! answer quickly. A sample that fails in the job fails it with
//! `error_status: 422` (and `wait=true` still answers 422).

use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::helpers::truncate;
use super::{LogSourceService, LogSourceServiceError};
use crate::log_sources::types::{
    LogSource, OcsfAttestationState, OcsfAttestationStatus, ParserTestResult,
};

pub const OCSF_MAX_SAMPLES: usize = 50;
pub(crate) const OCSF_MAX_SAMPLE_BYTES: usize = 256 * 1024;
pub(crate) const OCSF_MAX_TOTAL_SAMPLE_BYTES: usize = 2 * 1024 * 1024;

/// What the publish/deploy caller supplied for the OCSF gate.
#[derive(Debug, Clone, Default)]
pub struct OcsfGateInput {
    /// Representative raw events; each must pass VRL then OCSF validation.
    pub samples: Vec<String>,
    /// D2: explicit "go live unattested" for a source's first publish.
    pub acknowledge_unattested: bool,
}

/// What the pre-enqueue OCSF check passed (NAN-5079 x NAN-5132).
#[derive(Debug, Clone)]
pub struct OcsfPrecheck {
    pub outcome: OcsfGateOutcome,
    /// Working-copy revision the gate checked (publish pins to it).
    pub revision: chrono::DateTime<chrono::Utc>,
    /// Fingerprint of the generation the gate checked.
    pub parser_sha256: String,
}

/// How the gate let a generation through (the caller audits `Unattested`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OcsfGateOutcome {
    /// Not an OCSF deployment, not a log source, or the generation is
    /// already live (D1).
    NotRequired,
    /// An existing receipt matches this generation.
    Reused,
    /// Samples passed and a new receipt was written.
    Attested { samples: usize },
    /// D2: first publish acknowledged without a sample.
    Unattested,
}

/// Whether `parser_vrl` is a stored Nano Pipe plan, valid or not, from its
/// marker alone (no VRL is compiled; NAN-5889 review).
pub(crate) fn is_stored_pipe_plan(parser_vrl: &str) -> bool {
    parser_vrl.starts_with(crate::parsers::pipe::HEADER)
}

/// The gate's decision before anything is compiled (see
/// [`LogSourceService::plan_ocsf_gate`]).
enum GatePlan {
    Done(OcsfGateOutcome),
    Run(Vec<String>),
}

fn hash_part(digest: &mut Sha256, value: &[u8]) {
    digest.update((value.len() as u64).to_be_bytes());
    digest.update(value);
}

/// Fingerprint of a parser generation: contract version, parser VRL, the
/// extension-enabled flag and (when enabled) the extension VRL.
pub(crate) fn ocsf_parser_sha256(
    schema_version: &str,
    parser_vrl: &str,
    extension_enabled: bool,
    extension_vrl: Option<&str>,
) -> String {
    let mut digest = Sha256::new();
    hash_part(&mut digest, b"nano.log-source.ocsf-parser-attestation.v1");
    hash_part(&mut digest, schema_version.as_bytes());
    hash_part(&mut digest, parser_vrl.as_bytes());
    hash_part(&mut digest, &[u8::from(extension_enabled)]);
    if extension_enabled {
        hash_part(&mut digest, extension_vrl.unwrap_or("").as_bytes());
    }
    hex::encode(digest.finalize())
}

pub fn source_parser_sha256(log_source: &LogSource) -> String {
    ocsf_parser_sha256(
        crate::parsers::ocsf_validation_version(),
        &log_source.parser_vrl,
        log_source.extension_enabled,
        log_source.extension_vrl.as_deref(),
    )
}

/// Framed, order-sensitive receipt over the validated raw samples.
pub fn ocsf_samples_sha256(samples: &[String]) -> String {
    let mut digest = Sha256::new();
    hash_part(&mut digest, b"nano.log-source.ocsf-samples.v1");
    for sample in samples {
        hash_part(&mut digest, sample.as_bytes());
    }
    hex::encode(digest.finalize())
}

pub(crate) fn effective_extension(log_source: &LogSource) -> Option<&str> {
    log_source
        .extension_enabled
        .then_some(log_source.extension_vrl.as_deref())
        .flatten()
        .filter(|value| !value.trim().is_empty())
}

/// Bound a slice of validated raw samples to the OCSF attestation receipt limits
/// (`OCSF_MAX_SAMPLES`, `OCSF_MAX_SAMPLE_BYTES`, `OCSF_MAX_TOTAL_SAMPLE_BYTES`).
///
/// Blank and individually oversized samples are skipped, and accumulation stops
/// cleanly before exceeding the count or total-byte cap so stamping a receipt
/// after a large Etch verification batch never fails an otherwise successful
/// promotion (`NAN-6201`).
pub fn bound_ocsf_samples_for_attestation(samples: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut total_bytes = 0usize;
    for sample in samples {
        if sample.trim().is_empty() || sample.len() > OCSF_MAX_SAMPLE_BYTES {
            continue;
        }
        if out.len() >= OCSF_MAX_SAMPLES {
            break;
        }
        let next_total = total_bytes.saturating_add(sample.len());
        if next_total > OCSF_MAX_TOTAL_SAMPLE_BYTES {
            break;
        }
        total_bytes = next_total;
        out.push(sample.clone());
    }
    out
}

/// Computed OCSF attestation receipt fields for an Etch-verified `LogSource`
/// (`NAN-6201`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComputedOcsfAttestation {
    pub schema_version: &'static str,
    pub parser_sha256: String,
    pub sample_sha256: String,
    pub sample_count: i32,
}

/// Compute the hash-bound OCSF sample-validation receipt for an Etch-verified
/// `LogSource`, returning `None` (fail-closed) whenever stamping would be unsound:
/// - non-log sources (`kind != "log"`)
/// - empty `parser_vrl`
/// - an active `extension_vrl` (`effective_extension(source).is_some()`), because
///   Etch's 5-Gate check verifies `parser_vrl` alone and does not execute `extension_vrl`
/// - zero bounded non-empty samples remaining after applying attestation limits.
pub fn compute_forged_ocsf_attestation(
    log_source: &LogSource,
    validated_samples: &[String],
) -> Option<ComputedOcsfAttestation> {
    if log_source.kind != "log"
        || log_source.parser_vrl.trim().is_empty()
        || log_source.parser_vrl.contains("SECRET[")
    {
        return None;
    }
    if effective_extension(log_source).is_some() {
        return None;
    }
    let bounded = bound_ocsf_samples_for_attestation(validated_samples);
    if bounded.is_empty() {
        return None;
    }
    debug_assert!(check_sample_limits(&bounded).is_ok());
    Some(ComputedOcsfAttestation {
        schema_version: crate::parsers::ocsf_validation_version(),
        parser_sha256: source_parser_sha256(log_source),
        sample_sha256: ocsf_samples_sha256(&bounded),
        sample_count: bounded.len() as i32,
    })
}

/// Compute the hash-bound OCSF sample-validation receipt for an Etch-verified
/// `LogSource` about to be atomically activated or published (`NAN-6239`),
/// returning `None` (fail-closed, non-fatal) whenever:
/// - the active schema profile is not OCSF (or cannot be read, logged as a warning)
/// - `parser_vrl` is omitted or blank (never attest a pre-existing untested VRL
///   retained by `COALESCE`)
/// - `current` is ineligible (`kind != "log"`, active `extension_vrl`, `SECRET[`,
///   or zero bounded samples).
pub(crate) fn prepare_forged_ocsf_attestation(
    current: &LogSource,
    parser_vrl: Option<&str>,
    validated_samples: &[String],
) -> Option<ComputedOcsfAttestation> {
    let is_ocsf = match is_ocsf_deployment() {
        Ok(flag) => flag,
        Err(err) => {
            tracing::warn!(
                log_source_id = %current.id,
                error = ?err,
                "skipping forged OCSF validation attestation because active schema profile could not be read (non-fatal)"
            );
            return None;
        }
    };
    if !is_ocsf || validated_samples.is_empty() {
        return None;
    }
    let vrl = parser_vrl.filter(|v| !v.trim().is_empty())?;
    let mut projected = current.clone();
    projected.parser_vrl = vrl.to_string();
    compute_forged_ocsf_attestation(&projected, validated_samples)
}

/// Apply the OCSF contract to one VRL result, only after VRL succeeded.
pub(crate) fn apply_ocsf_validation(mut result: ParserTestResult) -> ParserTestResult {
    if !result.success {
        return result;
    }
    let Some(output) = result.output.as_ref() else {
        return result;
    };
    let validation = crate::parsers::validate_ocsf_event(output);
    if !validation.valid {
        let summary = validation
            .errors
            .iter()
            .take(5)
            .map(|error| format!("{}: {}", error.attribute_path, error.message))
            .collect::<Vec<_>>()
            .join("; ");
        result.success = false;
        result.error = Some(format!("OCSF validation failed: {summary}"));
    }
    result.schema_validation = Some(validation);
    result
}

pub fn attestation_status(
    receipt: Option<(String, String, i32, chrono::DateTime<chrono::Utc>)>,
    schema_version: &str,
    parser_sha256: &str,
) -> OcsfAttestationStatus {
    match receipt {
        None => OcsfAttestationStatus {
            status: OcsfAttestationState::None,
            schema_version: None,
            sample_count: None,
            validated_at: None,
        },
        Some((version, parser, count, at)) => OcsfAttestationStatus {
            status: if version == schema_version && parser == parser_sha256 {
                OcsfAttestationState::Current
            } else {
                OcsfAttestationState::Stale
            },
            schema_version: Some(version),
            sample_count: Some(count),
            validated_at: Some(at),
        },
    }
}

fn check_sample_limits(samples: &[String]) -> Result<(), LogSourceServiceError> {
    if samples.len() > OCSF_MAX_SAMPLES {
        return Err(LogSourceServiceError::OcsfValidationFailed(format!(
            "at most {OCSF_MAX_SAMPLES} samples may be validated per publish"
        )));
    }
    let mut total = 0usize;
    for sample in samples {
        if sample.len() > OCSF_MAX_SAMPLE_BYTES {
            return Err(LogSourceServiceError::OcsfValidationFailed(format!(
                "a sample exceeds the {OCSF_MAX_SAMPLE_BYTES} byte limit"
            )));
        }
        total = total.saturating_add(sample.len());
    }
    if total > OCSF_MAX_TOTAL_SAMPLE_BYTES {
        return Err(LogSourceServiceError::OcsfValidationFailed(format!(
            "sample payload exceeds the {OCSF_MAX_TOTAL_SAMPLE_BYTES} byte limit"
        )));
    }
    Ok(())
}

fn is_ocsf_deployment() -> Result<bool, LogSourceServiceError> {
    let profile = nanosiem_core::schema::active_profile_from_env()
        .map_err(LogSourceServiceError::OcsfValidationFailed)?;
    Ok(profile.id() == nanosiem_core::schema::SchemaId::Ocsf)
}

/// Run `parser_vrl` (and optional `extension_vrl`) over `samples`, compiling
/// each stage ONCE for the whole batch. Optionally validates each passing
/// output against the embedded OCSF contract when `validate_ocsf` is true.
async fn run_vrl_chain_batch_inner(
    validator: &crate::parsers::VrlValidator,
    parser_vrl: &str,
    extension_vrl: Option<&str>,
    samples: &[String],
    validate_ocsf: bool,
    for_deploy_gate: bool,
) -> Result<Vec<ParserTestResult>, LogSourceServiceError> {
    if samples.is_empty() {
        return Ok(Vec::new());
    }
    let inputs: Vec<String> = samples
        .iter()
        .map(|sample| serde_json::json!({ "message": sample }).to_string())
        .collect();
    let parsed = batch_vrl_stage(validator, parser_vrl, &inputs, for_deploy_gate).await?;
    let finish = |sample: &String, result: crate::parsers::ParserTestResult| {
        let live = super::validation::live_parser_result(sample, result);
        if validate_ocsf {
            apply_ocsf_validation(live)
        } else {
            live
        }
    };
    let Some(extension) = extension_vrl.filter(|ext| !ext.trim().is_empty()) else {
        return Ok(samples
            .iter()
            .zip(parsed)
            .map(|(sample, result)| finish(sample, result))
            .collect());
    };
    // Stage 2 only for samples the parser handled; a parser failure keeps
    // its stage-0 error, as the interactive chain test reports it.
    let mut stage_inputs = Vec::new();
    let mut stage_index = Vec::new();
    for (index, result) in parsed.iter().enumerate() {
        if let (true, Some(output)) = (result.success, result.output.as_ref()) {
            stage_index.push(index);
            stage_inputs.push(output.to_string());
        }
    }
    let mut finals: Vec<crate::parsers::ParserTestResult> = parsed
        .into_iter()
        .map(|mut result| {
            if !result.success {
                result.error = Some(format!(
                    "stage 0: {}",
                    result.error.unwrap_or_else(|| "parser failed".into())
                ));
            }
            result
        })
        .collect();
    if !stage_inputs.is_empty() {
        let extended =
            batch_vrl_stage(validator, extension, &stage_inputs, for_deploy_gate).await?;
        for (index, mut result) in stage_index.into_iter().zip(extended) {
            result.input = finals[index].input.clone();
            if !result.success {
                result.error = Some(format!(
                    "stage 1: {}",
                    result.error.unwrap_or_else(|| "extension failed".into())
                ));
            }
            finals[index] = result;
        }
    }
    Ok(samples
        .iter()
        .zip(finals)
        .map(|(sample, result)| finish(sample, result))
        .collect())
}

/// Interactive single-compile batch execution of `parser_vrl` (+ optional
/// `extension_vrl`) over `samples` using the caller's interactive validator
/// budget.
pub async fn run_vrl_chain_batch(
    validator: &crate::parsers::VrlValidator,
    parser_vrl: &str,
    extension_vrl: Option<&str>,
    samples: &[String],
    validate_ocsf: bool,
) -> Result<Vec<ParserTestResult>, LogSourceServiceError> {
    run_vrl_chain_batch_inner(
        validator,
        parser_vrl,
        extension_vrl,
        samples,
        validate_ocsf,
        false,
    )
    .await
}

/// Run the parser (+ extension) over `samples` with OCSF validation.
/// Results are index-aligned with `samples`. Each stage is compiled ONCE
/// for every sample (a 1k-line OCSF parser costs seconds per compile, so
/// per-sample compiles made a 38-sample bundled set take minutes): the
/// parser runs as one batch, then the extension runs as one batch over
/// the parser outputs, which is the order Vector applies them in.
///
/// This is the publish/deploy gate, so its worker jobs run under the deploy
/// gate budget (NAN-5406): more compile CPU and wall clock than an
/// interactive test, and they wait for a worker slot rather than answering
/// 429 while someone is testing a parser.
pub async fn run_ocsf_samples(
    validator: &crate::parsers::VrlValidator,
    parser_vrl: &str,
    extension_vrl: Option<&str>,
    samples: &[String],
) -> Result<Vec<ParserTestResult>, LogSourceServiceError> {
    let validator = validator.clone().for_deploy_gate();
    run_vrl_chain_batch_inner(&validator, parser_vrl, extension_vrl, samples, true, true).await
}

/// One compile of `vrl` over every input (see [`run_ocsf_samples`] and
/// [`run_vrl_chain_batch`]).
async fn batch_vrl_stage(
    validator: &crate::parsers::VrlValidator,
    vrl: &str,
    inputs: &[String],
    for_deploy_gate: bool,
) -> Result<Vec<crate::parsers::ParserTestResult>, LogSourceServiceError> {
    validator
        .test_vrl_batch(vrl, inputs)
        .await
        .map_err(|error| match error {
            crate::parsers::VrlValidatorError::Busy(message) => {
                LogSourceServiceError::ParserTestBusy(message)
            }
            other if for_deploy_gate => {
                LogSourceServiceError::OcsfValidationFailed(other.to_string())
            }
            other => LogSourceServiceError::InvalidVrl(format!("VRL execution error: {other}")),
        })
}

fn missing_receipt_error_message(first_publish: bool) -> String {
    if first_publish {
        "this parser has no OCSF sample-validation receipt; supply at least one representative raw event in `ocsf_sample_logs`, or acknowledge an unattested first publish".to_string()
    } else {
        "this parser change has no OCSF sample-validation receipt; supply at least one representative raw event in `ocsf_sample_logs`".to_string()
    }
}

impl LogSourceService {
    /// Run the parser (+ extension) over `samples` with OCSF validation; see
    /// [`run_ocsf_samples`].
    pub(crate) async fn test_ocsf_samples(
        &self,
        parser_vrl: &str,
        extension_vrl: Option<&str>,
        samples: &[String],
    ) -> Result<Vec<ParserTestResult>, LogSourceServiceError> {
        run_ocsf_samples(&self.vrl_validator, parser_vrl, extension_vrl, samples).await
    }

    /// `POST /api/log-sources/test-vrl` with `validate_ocsf`: one sample,
    /// validated after VRL succeeded. Off an OCSF deployment the flag is a
    /// no-op, so clients may always send it.
    pub async fn test_vrl_chain_ocsf(
        &self,
        parser_vrl: &str,
        extension_vrl: Option<&str>,
        sample_log: &str,
    ) -> Result<ParserTestResult, LogSourceServiceError> {
        let result = self.test_vrl_chain(parser_vrl, extension_vrl, sample_log).await?;
        if !is_ocsf_deployment()? {
            return Ok(result);
        }
        Ok(apply_ocsf_validation(result))
    }

    /// `POST /api/log-sources/test-vrl-batch`: test `parser_vrl` (plus
    /// optional `extension_vrl`) against multiple raw sample logs with ONE
    /// VRL compile per stage under the interactive worker budget. When
    /// `validate_ocsf` is true on an OCSF deployment, each passing sample is
    /// validated against the embedded OCSF contract; off an OCSF deployment
    /// the flag is a no-op.
    pub async fn test_vrl_chain_batch(
        &self,
        parser_vrl: &str,
        extension_vrl: Option<&str>,
        samples: &[String],
        validate_ocsf: bool,
    ) -> Result<Vec<ParserTestResult>, LogSourceServiceError> {
        let apply_ocsf = validate_ocsf && is_ocsf_deployment()?;
        run_vrl_chain_batch(
            &self.vrl_validator,
            parser_vrl,
            extension_vrl,
            samples,
            apply_ocsf,
        )
        .await
    }

    /// Write a 1-sample receipt after an interactive test passed, but only
    /// when the tested VRL is the STORED generation of `id` (an unsaved
    /// editor buffer is validated but never attested) and that generation does
    /// not already carry a current matching receipt. Returns whether a new
    /// receipt was written.
    pub async fn record_ocsf_test_attestation(
        &self,
        id: Uuid,
        parser_vrl: &str,
        extension_vrl: Option<&str>,
        sample: &str,
    ) -> Result<bool, LogSourceServiceError> {
        if !is_ocsf_deployment()? {
            return Ok(false);
        }
        let log_source = self.repository().find_by_id(id).await?;
        if log_source.kind != "log" || log_source.parser_vrl != parser_vrl {
            return Ok(false);
        }
        let tested_extension = extension_vrl.filter(|value| !value.trim().is_empty());
        if effective_extension(&log_source) != tested_extension {
            return Ok(false);
        }
        check_sample_limits(std::slice::from_ref(&sample.to_string()))?;
        let version = crate::parsers::ocsf_validation_version();
        let parser_sha256 = source_parser_sha256(&log_source);
        // NAN-6239: skip redundant writes when the stored generation already
        // carries a current OCSF receipt so interactive "Test VRL" clicks
        // neither downgrade a multi-sample Etch/publish receipt to 1 sample
        // nor bump `updated_at` / `deployed_at` / `active_parser_published_at`.
        if self
            .repository()
            .has_ocsf_validation_attestation(id, version, &parser_sha256)
            .await?
        {
            return Ok(false);
        }
        match self
            .repository()
            .set_ocsf_validation_attestation(
                id,
                version,
                &parser_sha256,
                &ocsf_samples_sha256(&[sample.to_string()]),
                1,
                Some(log_source.updated_at),
            )
            .await
        {
            Ok(_) => Ok(true),
            // Edited since it was read: the tested VRL may no longer be the
            // stored generation, so no receipt (the test result still stands).
            Err(crate::log_sources::LogSourceRepositoryError::StaleVersion(_)) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    /// Stamp a hash-bound OCSF sample-validation receipt on `log_source` after
    /// Etch 5-Gate OCSF verification passed on `validated_samples` (`NAN-6201`).
    ///
    /// Fail-closed: returns `Ok(false)` (no receipt written) off OCSF deployments,
    /// for non-log sources, when an active `extension_vrl` is enabled (untested by
    /// Etch), when no bounded samples remain, or when a concurrent edit bumped
    /// `log_source.updated_at` (CAS mismatch).
    pub async fn record_forged_ocsf_attestation(
        &self,
        log_source: &LogSource,
        validated_samples: &[String],
    ) -> Result<bool, LogSourceServiceError> {
        if !is_ocsf_deployment()? {
            return Ok(false);
        }
        let Some(receipt) = compute_forged_ocsf_attestation(log_source, validated_samples) else {
            return Ok(false);
        };
        match self
            .repository()
            .set_ocsf_validation_attestation(
                log_source.id,
                receipt.schema_version,
                &receipt.parser_sha256,
                &receipt.sample_sha256,
                receipt.sample_count,
                Some(log_source.updated_at),
            )
            .await
        {
            Ok(_) => Ok(true),
            Err(crate::log_sources::LogSourceRepositoryError::StaleVersion(_)) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    /// The receipt state of `log_source`'s working-copy generation, for the
    /// Log Sources UI. `None` off OCSF or for non-log sources.
    pub(crate) async fn ocsf_attestation_status(
        &self,
        log_source: &LogSource,
    ) -> Result<Option<OcsfAttestationStatus>, LogSourceServiceError> {
        // Informational only: an unreadable profile must not fail the GET.
        if !is_ocsf_deployment().unwrap_or(false) || log_source.kind != "log" {
            return Ok(None);
        }
        let receipt = self
            .repository()
            .ocsf_validation_attestation(log_source.id)
            .await?;
        Ok(Some(attestation_status(
            receipt,
            crate::parsers::ocsf_validation_version(),
            &source_parser_sha256(log_source),
        )))
    }

    /// The raw events a first-party library parser shipped with, matched by
    /// EXACT `parser_vrl` against a validated repository row. Editing the VRL
    /// stops the match, so a hand-modified parser must bring its own sample.
    /// Best effort: any failure returns empty.
    async fn library_parser_samples(&self, log_source: &LogSource) -> Vec<String> {
        if log_source.parser_vrl.trim().is_empty() {
            return Vec::new();
        }
        let rows: Vec<(String,)> = match sqlx::query_as(
            "SELECT raw_content FROM repository_parsers \
             WHERE parser_vrl = $1 AND raw_content IS NOT NULL \
             ORDER BY updated_at DESC LIMIT 4",
        )
        .bind(&log_source.parser_vrl)
        .fetch_all(&self.pool)
        .await
        {
            Ok(rows) => rows,
            Err(error) => {
                tracing::warn!(log_source_id = %log_source.id, %error, "could not look up bundled parser samples");
                return Vec::new();
            }
        };
        for (raw_content,) in rows {
            let Ok(parsed) = crate::parser_repository::parse_parser_yaml(&raw_content) else {
                continue;
            };
            let samples: Vec<String> = parsed
                .samples
                .unwrap_or_default()
                .into_iter()
                .map(|sample| sample.raw)
                .filter(|raw| !raw.trim().is_empty() && raw.len() <= OCSF_MAX_SAMPLE_BYTES)
                .take(OCSF_MAX_SAMPLES)
                .collect();
            if !samples.is_empty() {
                return samples;
            }
        }
        Vec::new()
    }

    /// Publish's pre-job check (NAN-5889): everything the gate can decide
    /// without compiling VRL. 404 for a missing source, 409 for a stale
    /// `expected_updated_at`, and 422 for a generation the gate would refuse
    /// before running anything (no receipt, no sample, no bundled sample, no
    /// acknowledgement) or for samples over the size limits. Returns the
    /// working-copy revision read here: the job must publish AT it, so an edit
    /// in between is a 409. Database reads only; no VRL is compiled.
    pub async fn ocsf_publish_admission(
        &self,
        id: Uuid,
        expected_updated_at: Option<chrono::DateTime<chrono::Utc>>,
        input: &OcsfGateInput,
    ) -> Result<chrono::DateTime<chrono::Utc>, LogSourceServiceError> {
        let log_source = self.repository().find_by_id(id).await?;
        super::versioning::ensure_unchanged(id, log_source.updated_at, expected_updated_at)?;
        let active = self.version_repository().get_active_version(id).await?;
        let live = active.as_ref().map(|version| {
            (
                version.parser_vrl.as_str(),
                version.extension_enabled,
                version.extension_vrl.as_deref(),
            )
        });
        if let GatePlan::Run(samples) = self.plan_ocsf_gate(&log_source, live, input).await? {
            check_sample_limits(&samples)?;
        }
        Ok(log_source.updated_at)
    }

    /// Publish's full OCSF gate (NAN-5079 x NAN-5132). Since NAN-5889 it runs
    /// as the publish job's first step, after [`Self::ocsf_publish_admission`]
    /// answered the refusals that need no compile before the job.
    ///
    /// The returned `revision` is the working-copy revision the gate checked;
    /// the caller must publish AT that revision (`expected_updated_at`), so an
    /// edit landing between this check and the job is a 409, never an
    /// unvalidated publish. A working copy whose VRL does not validate skips
    /// the gate: the publish job refuses it with its structured result.
    pub async fn ocsf_publish_precheck(
        &self,
        id: Uuid,
        expected_updated_at: Option<chrono::DateTime<chrono::Utc>>,
        input: &OcsfGateInput,
    ) -> Result<OcsfPrecheck, LogSourceServiceError> {
        let log_source = self.repository().find_by_id(id).await?;
        super::versioning::ensure_unchanged(id, log_source.updated_at, expected_updated_at)?;
        let checked = OcsfPrecheck {
            outcome: OcsfGateOutcome::NotRequired,
            revision: log_source.updated_at,
            parser_sha256: source_parser_sha256(&log_source),
        };
        if !self.validate_vrl(&log_source.parser_vrl).await?.valid {
            return Ok(checked);
        }
        if let Some(extension) = effective_extension(&log_source) {
            if !self.validate_vrl(extension).await?.valid {
                return Ok(checked);
            }
        }
        let active = self.version_repository().get_active_version(id).await?;
        let live = active.as_ref().map(|version| {
            (
                version.parser_vrl.as_str(),
                version.extension_enabled,
                version.extension_vrl.as_deref(),
            )
        });
        let (outcome, revision) = self.enforce_ocsf_gate(&log_source, live, input).await?;
        // NAN-5297: a new receipt bumped `updated_at`; publish continues at the
        // revision the receipt was written at (the receipt write was itself a
        // CAS against the revision checked above, so nothing slipped in).
        Ok(OcsfPrecheck { outcome, revision, ..checked })
    }

    /// Deploy's pre-job check (NAN-5889 review, as for publish): database
    /// reads only. 404 for a missing source; on a first go-live, 422 for a
    /// generation the gate would refuse before running anything, or samples
    /// over the size limits. The full gate ([`Self::ocsf_deploy_precheck`])
    /// is the deploy job's first step.
    pub async fn ocsf_deploy_admission(
        &self,
        id: Uuid,
        input: &OcsfGateInput,
    ) -> Result<(), LogSourceServiceError> {
        let log_source = self.repository().find_by_id(id).await?;
        if !log_source.deployed
            && self.version_repository().get_active_version(id).await?.is_none()
        {
            if let GatePlan::Run(samples) = self.plan_ocsf_gate(&log_source, None, input).await? {
                check_sample_limits(&samples)?;
            }
        }
        Ok(())
    }

    /// Deploy's full OCSF gate. Since NAN-5889 it runs as the deploy job's
    /// first step, after [`Self::ocsf_deploy_admission`]. It applies only when a source that is not deployed and has no
    /// published version goes live: then the working copy is what Vector
    /// renders (the Add data flow's create + deploy). A source with an active
    /// version renders that version, which already passed the publish gate
    /// (or predates it, D1). Internal redeploys never call this.
    pub async fn ocsf_deploy_precheck(
        &self,
        id: Uuid,
        input: &OcsfGateInput,
    ) -> Result<OcsfPrecheck, LogSourceServiceError> {
        let log_source = self.repository().find_by_id(id).await?;
        let mut checked = OcsfPrecheck {
            outcome: OcsfGateOutcome::NotRequired,
            revision: log_source.updated_at,
            parser_sha256: source_parser_sha256(&log_source),
        };
        if !log_source.deployed
            && self.version_repository().get_active_version(id).await?.is_none()
        {
            let (outcome, revision) = self.enforce_ocsf_gate(&log_source, None, input).await?;
            checked.outcome = outcome;
            checked.revision = revision;
        }
        Ok(checked)
    }

    /// Inside the deploy job: the working copy must still be the generation
    /// the precheck passed. A save in between fails the job with the same
    /// 422 error class the precheck would have returned.
    pub async fn ensure_ocsf_generation_unchanged(
        &self,
        id: Uuid,
        checked: &OcsfPrecheck,
    ) -> Result<(), LogSourceServiceError> {
        if checked.outcome == OcsfGateOutcome::NotRequired {
            return Ok(());
        }
        let log_source = self.repository().find_by_id(id).await?;
        if source_parser_sha256(&log_source) != checked.parser_sha256 {
            return Err(LogSourceServiceError::OcsfValidationFailed(
                "the parser changed after its OCSF check; deploy again to validate the new version"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// What the gate must do for `log_source`'s working copy, decided from
    /// database state alone (NAN-5889: nothing here compiles VRL, so publish
    /// can run it before its job). `Done` is the outcome; `Run` is the
    /// samples that must pass (supplied, or the library parser's bundled
    /// ones). `Err` is the refusal for a generation with no receipt, no
    /// sample and no acknowledgement.
    async fn plan_ocsf_gate(
        &self,
        log_source: &LogSource,
        live: Option<(&str, bool, Option<&str>)>,
        input: &OcsfGateInput,
    ) -> Result<GatePlan, LogSourceServiceError> {
        if !is_ocsf_deployment()? || log_source.kind != "log" {
            return Ok(GatePlan::Done(OcsfGateOutcome::NotRequired));
        }
        let version = crate::parsers::ocsf_validation_version();
        let parser_sha256 = source_parser_sha256(log_source);
        if let Some((parser_vrl, extension_enabled, extension_vrl)) = live {
            if ocsf_parser_sha256(version, parser_vrl, extension_enabled, extension_vrl) == parser_sha256 {
                return Ok(GatePlan::Done(OcsfGateOutcome::NotRequired));
            }
        }
        // A Nano Pipe plan routes/filters/masks events that a parser already
        // shaped; its output is not a parser's, so the parser gate does not
        // apply (and the plan is not VRL the sample runner can execute).
        // NAN-5889 review: decided from the stored text alone. Validating
        // the plan here compiled its VRL steps on the async thread before
        // the 202, and a broken plan fell through to "no OCSF receipt". A
        // broken plan is still a plan: the publish job validates it in the
        // bounded worker and reports what is wrong with it.
        if is_stored_pipe_plan(&log_source.parser_vrl) {
            return Ok(GatePlan::Done(OcsfGateOutcome::NotRequired));
        }
        // D1 for rollback: a generation that was published before (a revert)
        // already went live once; never block going back to it.
        if live.is_some() {
            let history = self
                .version_repository()
                .get_version_history(log_source.id, 200)
                .await?;
            if history.iter().any(|v| {
                ocsf_parser_sha256(
                    version,
                    &v.parser_vrl,
                    v.extension_enabled,
                    v.extension_vrl.as_deref(),
                ) == parser_sha256
            }) {
                return Ok(GatePlan::Done(OcsfGateOutcome::NotRequired));
            }
        }

        if input.samples.is_empty() {
            if self
                .repository()
                .has_ocsf_validation_attestation(log_source.id, version, &parser_sha256)
                .await?
            {
                return Ok(GatePlan::Done(OcsfGateOutcome::Reused));
            }
            let bundled = self.library_parser_samples(log_source).await;
            if bundled.is_empty() {
                if input.acknowledge_unattested && live.is_none() {
                    return Ok(GatePlan::Done(OcsfGateOutcome::Unattested));
                }
                return Err(LogSourceServiceError::OcsfValidationFailed(
                    missing_receipt_error_message(live.is_none()),
                ));
            }
            Ok(GatePlan::Run(bundled))
        } else {
            Ok(GatePlan::Run(input.samples.clone()))
        }
    }

    /// The OCSF gate for a generation about to go live.
    ///
    /// `live` is the generation currently live for this source, as
    /// `(parser_vrl, extension_enabled, extension_vrl)`, or `None` when
    /// nothing has been published yet. An identical generation is exempt
    /// (D1). Otherwise: supplied samples win; with none, a matching receipt
    /// passes, then the library parser's bundled samples are tried; a first
    /// publish may be acknowledged as unattested (D2); else it is refused.
    ///
    /// Returns the outcome and the source's revision after the gate: unchanged
    /// unless a new receipt was written, which bumps `updated_at` (NAN-5297).
    pub(crate) async fn enforce_ocsf_gate(
        &self,
        log_source: &LogSource,
        live: Option<(&str, bool, Option<&str>)>,
        input: &OcsfGateInput,
    ) -> Result<(OcsfGateOutcome, chrono::DateTime<chrono::Utc>), LogSourceServiceError> {
        let unchanged = log_source.updated_at;
        let samples = match self.plan_ocsf_gate(log_source, live, input).await? {
            GatePlan::Done(outcome) => return Ok((outcome, unchanged)),
            GatePlan::Run(samples) => samples,
        };
        let samples = samples.as_slice();
        let version = crate::parsers::ocsf_validation_version();
        let parser_sha256 = source_parser_sha256(log_source);

        check_sample_limits(samples)?;
        // Safety before conformance: a program the VRL safety layer would
        // quarantine at render never earns an OCSF receipt. The check compiles
        // in this process (memoized with the render's own check), so it runs
        // off the async workers.
        let parser_vrl = log_source.parser_vrl.clone();
        let extension = effective_extension(log_source).map(str::to_owned);
        tokio::task::spawn_blocking(move || -> Result<(), String> {
            crate::parsers::vrl_safety::check_program("parser_vrl", &parser_vrl)?;
            if let Some(extension) = extension {
                crate::parsers::vrl_safety::check_program("extension_vrl", &extension)?;
            }
            Ok(())
        })
        .await
        .map_err(|e| LogSourceServiceError::OcsfValidationFailed(format!("VRL safety check stopped: {e}")))?
        .map_err(LogSourceServiceError::OcsfValidationFailed)?;
        let results = self
            .test_ocsf_samples(&log_source.parser_vrl, effective_extension(log_source), samples)
            .await?;
        for (index, result) in results.iter().enumerate() {
            if !result.success {
                return Err(LogSourceServiceError::OcsfValidationFailed(format!(
                    "sample event {} ({}) did not pass: {}",
                    index + 1,
                    truncate(&samples[index], 80),
                    result.error.as_deref().unwrap_or("unknown validation error")
                )));
            }
        }
        let revision = self
            .repository()
            .set_ocsf_validation_attestation(
                log_source.id,
                version,
                &parser_sha256,
                &ocsf_samples_sha256(samples),
                samples.len() as i32,
                Some(unchanged),
            )
            .await?;
        Ok((OcsfGateOutcome::Attested { samples: samples.len() }, revision))
    }
}

#[cfg(test)]
#[path = "ocsf_attestation_tests.rs"]
mod tests;

// SPDX-License-Identifier: AGPL-3.0-or-later

//! Canonical Decision AI domain types shared across open-core and enterprise
//! surfaces (Baselines, Hunts, Cases, and pivt Settings — NAN-6284).
//!
//! Pure data types with zero enterprise or runtime LLM dependencies so
//! open-core layers (`nanosiem-core`, `nanosiem-behavior`, `nanosiem-api`
//! open build) can deserialize, store, and serve Decision AI provenance
//! alongside enterprise pipelines.

use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::nanostore_control_plane::is_undefined_table_error;

fn is_false(value: &bool) -> bool {
    !*value
}

/// Supported provider protocols for the Tier-1 Decision AI tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DecisionAiProviderKind {
    /// Native Cloudflare Workers AI / Cloudflare AI Gateway `/workers-ai/run/{model}`
    /// protocol (`POST {"state", "questions"}` returning `answers.{decision, prompt_injection}`).
    CloudflareWorkersAi,
    /// Native Google Gemini Decisions API (`/v1beta/decisions`, e.g. `gemini-decision-2`)
    /// protocol (`POST {"model", "input", "questions"}` returning `answers.{decision, prompt_injection}`).
    GoogleGemini,
    /// Generic Perplexity Decisions API / Clef / OpenRouter / self-hosted JSON decision
    /// endpoint accepting `{"state", "questions"}`.
    DecisionsApi,
    /// OpenAI-compatible `/chat/completions` endpoint with structured JSON decision prompt.
    OpenaiCompatible,
    /// Anthropic Messages API (`/v1/messages`) with structured JSON decision prompt.
    Anthropic,
    /// Azure OpenAI deployment chat-completions endpoint with structured JSON decision prompt.
    Azure,
    /// Self-hosted OpenAI-compatible server (Ollama, vLLM, LM Studio, llama.cpp).
    SelfHosted,
}

impl Default for DecisionAiProviderKind {
    fn default() -> Self {
        Self::CloudflareWorkersAi
    }
}

impl DecisionAiProviderKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CloudflareWorkersAi => "cloudflare_workers_ai",
            Self::GoogleGemini => "google_gemini",
            Self::DecisionsApi => "decisions_api",
            Self::OpenaiCompatible => "openai_compatible",
            Self::Anthropic => "anthropic",
            Self::Azure => "azure",
            Self::SelfHosted => "self_hosted",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::CloudflareWorkersAi => "Cloudflare Workers AI",
            Self::GoogleGemini => "Google Gemini Decisions",
            Self::DecisionsApi => "Decisions API",
            Self::OpenaiCompatible => "OpenAI-Compatible",
            Self::Anthropic => "Anthropic",
            Self::Azure => "Azure OpenAI",
            Self::SelfHosted => "Self-Hosted",
        }
    }

    pub const fn default_model(self) -> &'static str {
        match self {
            Self::CloudflareWorkersAi => "@cf/cloudflare/clef",
            Self::GoogleGemini => "gemini-decision-2",
            Self::DecisionsApi => "perplexity/guardian-1-decider",
            Self::OpenaiCompatible => "gpt-4o-mini",
            Self::Anthropic => "claude-haiku-4-5-20251001",
            Self::Azure => "gpt-4o-mini",
            Self::SelfHosted => "qwen2.5:7b",
        }
    }

    pub fn suggested_models(self) -> Vec<String> {
        match self {
            Self::CloudflareWorkersAi => vec![
                "@cf/cloudflare/clef".to_string(),
                "@cf/cloudflare/clef-flash".to_string(),
            ],
            Self::GoogleGemini => vec![
                "gemini-decision-2".to_string(),
                "gemini-decision-1".to_string(),
            ],
            Self::DecisionsApi => vec![
                "perplexity/guardian-1-decider".to_string(),
                "perplexity/pplx-decider-v1.3".to_string(),
                "clef".to_string(),
                "clef-flash".to_string(),
            ],
            Self::OpenaiCompatible => vec![
                "gpt-4o-mini".to_string(),
                "gpt-5-nano".to_string(),
            ],
            Self::Anthropic => vec![
                "claude-haiku-4-5-20251001".to_string(),
            ],
            Self::Azure => vec![
                "gpt-4o-mini".to_string(),
                "gpt-5-nano".to_string(),
            ],
            Self::SelfHosted => vec![
                "qwen2.5:7b".to_string(),
                "llama3.1:8b".to_string(),
            ],
        }
    }
}

impl fmt::Display for DecisionAiProviderKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DecisionAiProviderKind {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "cloudflare_workers_ai" | "workers_ai" | "cloudflare" | "cf_workers_ai" => {
                Ok(Self::CloudflareWorkersAi)
            }
            "google_gemini" | "google" | "gemini" | "google_decisions" => Ok(Self::GoogleGemini),
            "decisions_api" | "decisions" | "clef" => Ok(Self::DecisionsApi),
            "openai_compatible" | "openai" => Ok(Self::OpenaiCompatible),
            "anthropic" => Ok(Self::Anthropic),
            "azure" | "azure_openai" => Ok(Self::Azure),
            "self_hosted" | "selfhosted" | "local" | "ollama" => Ok(Self::SelfHosted),
            other => Err(format!(
                "unsupported Decision AI provider `{other}` (expected cloudflare_workers_ai, google_gemini, decisions_api, openai_compatible, anthropic, azure, or self_hosted)"
            )),
        }
    }
}

/// Calibrated Tier-1 triage verdict emitted by a Decision AI model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DecisionAiVerdict {
    /// Clean, high-confidence benign noise eligible for Tier-1 auto-deflection
    /// when confidence >= threshold and zero safety guardrails trip.
    Suppress,
    /// Ambiguous, low-confidence, or guardrail-overridden item — ALWAYS hands
    /// off to Main AI (`handed_off_to_main_ai = true`).
    Watch,
    /// High-risk or likely malicious signal — ALWAYS hands off to Main AI
    /// (`handed_off_to_main_ai = true`).
    Escalate,
}

impl DecisionAiVerdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Suppress => "suppress",
            Self::Watch => "watch",
            Self::Escalate => "escalate",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "suppress" | "benign" | "dismiss" | "noise" | "false_positive" => Some(Self::Suppress),
            "watch" | "review" | "uncertain" | "needs_review" | "investigate" => Some(Self::Watch),
            "escalate" | "malicious" | "suspicious" | "alert" | "true_positive" => {
                Some(Self::Escalate)
            }
            _ => None,
        }
    }
}

impl fmt::Display for DecisionAiVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Per-class probability distribution returned by the Decision AI model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct DecisionAiProbabilities {
    pub suppress: f64,
    pub watch: f64,
    pub escalate: f64,
}

impl DecisionAiProbabilities {
    /// Probability for the given verdict class, clamped to `[0.0, 1.0]`.
    pub fn for_verdict(&self, verdict: DecisionAiVerdict) -> f64 {
        let raw = match verdict {
            DecisionAiVerdict::Suppress => self.suppress,
            DecisionAiVerdict::Watch => self.watch,
            DecisionAiVerdict::Escalate => self.escalate,
        };
        if raw.is_finite() {
            raw.clamp(0.0, 1.0)
        } else {
            0.0
        }
    }
}

/// Canonical provenance record persisted in `decision_ai_provenance JSONB`
/// across Hunts (`hunt_leads`), Cases (`cases`, `shadow_investigations`), and
/// Baselines (`baseline_episodes`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct DecisionAiProvenance {
    /// Model identifier invoked (e.g. `@cf/cloudflare/clef` or `@cf/cloudflare/clef-flash`).
    pub model: String,
    /// Provider kind string (e.g. `cloudflare_workers_ai`, `decisions_api`, `openai_compatible`).
    pub provider: String,
    /// Effective verdict after all hard-coded safety guardrails ran.
    pub verdict: DecisionAiVerdict,
    /// Calibrated confidence score in `[0.0, 1.0]`.
    pub confidence: f64,
    /// Optional per-class probability distribution when provided by the model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probabilities: Option<DecisionAiProbabilities>,
    /// Prompt-injection / verdict-spoofing score in `[0.0, 1.0]`, when evaluated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_injection_score: Option<f64>,
    /// End-to-end decision request latency in milliseconds.
    pub latency_ms: u64,
    /// `false` ONLY when `verdict == suppress`, `confidence >= threshold`, and
    /// zero safety guardrails tripped; `true` whenever handed off to Main AI.
    pub handed_off_to_main_ai: bool,
    /// Non-null whenever a hard-coded guardrail overrode a raw `suppress`
    /// verdict (e.g. Tier-0 lock, prompt-injection score >= 0.50, below threshold).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guardrail_override: Option<String>,
    /// True when Tier-1 returned a clean `suppress` verdict that was held back
    /// by the deterministic blind audit sampler (default 5%) for an independent
    /// Tier-2 `pivt` second look (NAN-6445).
    #[serde(default, skip_serializing_if = "is_false")]
    pub blind_audit_sample: bool,
    /// Original Tier-1 verdict prior to blind-audit holdback (e.g. `"suppress"`),
    /// stamped whenever `blind_audit_sample == true` (NAN-6445).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_tier1_verdict: Option<DecisionAiVerdict>,
    /// UTC timestamp when the Tier-1 Decision AI verdict was recorded.
    pub decided_at: DateTime<Utc>,
}

impl DecisionAiProvenance {
    /// Convert a clean Tier-1 `suppress` verdict into a blind-audit holdback
    /// handoff so Tier-2 (`pivt`) runs a genuine blind second look (NAN-6445).
    ///
    /// Preserves the original Tier-1 verdict in `original_tier1_verdict`, sets
    /// `blind_audit_sample = true`, forces `handed_off_to_main_ai = true`, and
    /// sets effective `verdict = DecisionAiVerdict::Watch` so downstream auto-
    /// deflection / graduation readers never treat a held-back sample as an
    /// auto-closed suppression.
    pub fn mark_blind_audit_holdback(&mut self) {
        if self.original_tier1_verdict.is_none() {
            self.original_tier1_verdict = Some(self.verdict);
        }
        self.verdict = DecisionAiVerdict::Watch;
        self.handed_off_to_main_ai = true;
        self.blind_audit_sample = true;
    }
}

// ============================================================================
// Deterministic Blind Audit Sampling & Audit Ledger (NAN-6445)
// ============================================================================

/// Environment variable controlling the deterministic blind audit holdback rate
/// (`0..=25`, default `5`).
pub const BLIND_AUDIT_SAMPLE_PCT_ENV: &str = "NANO_DECISION_AI_BLIND_AUDIT_PCT";
/// Default deterministic blind audit sample percentage (5.0%).
pub const DEFAULT_BLIND_AUDIT_SAMPLE_PCT: u8 = 5;
/// Hard ceiling for blind audit sampling so misconfiguration cannot starve Tier-1.
pub const MAX_BLIND_AUDIT_SAMPLE_PCT: u8 = 25;

/// Surface identifier stored in `decision_ai_audit_samples.surface`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BlindAuditSurface {
    Case,
    HuntLead,
    Baseline,
}

impl BlindAuditSurface {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Case => "case",
            Self::HuntLead => "hunt_lead",
            Self::Baseline => "baseline",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Case => "Cases",
            Self::HuntLead => "Hunts",
            Self::Baseline => "Baselines",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "case" | "cases" => Some(Self::Case),
            "hunt_lead" | "hunt" | "hunts" => Some(Self::HuntLead),
            "baseline" | "baselines" => Some(Self::Baseline),
            _ => None,
        }
    }
}

impl fmt::Display for BlindAuditSurface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Resolution outcome stored in `decision_ai_audit_samples.outcome`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BlindAuditOutcome {
    Pending,
    AgreedFp,
    OverturnedTp,
    Inconclusive,
}

impl BlindAuditOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::AgreedFp => "agreed_fp",
            Self::OverturnedTp => "overturned_tp",
            Self::Inconclusive => "inconclusive",
        }
    }
}

/// Reviewer category stored in `decision_ai_audit_samples.reviewed_by_kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BlindAuditReviewerKind {
    Tier2Ai,
    Human,
}

impl BlindAuditReviewerKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tier2Ai => "tier2_ai",
            Self::Human => "human",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "tier2_ai" => Some(Self::Tier2Ai),
            "human" => Some(Self::Human),
            _ => None,
        }
    }
}

/// Parse `NANO_DECISION_AI_BLIND_AUDIT_PCT` into `0..=25` (default `5`).
/// Invalid or negative values fail closed to [`DEFAULT_BLIND_AUDIT_SAMPLE_PCT`].
pub fn parse_blind_audit_sample_pct(raw: Option<&str>) -> u8 {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return DEFAULT_BLIND_AUDIT_SAMPLE_PCT;
    };
    match trimmed.parse::<u32>() {
        Ok(val) => val.min(u32::from(MAX_BLIND_AUDIT_SAMPLE_PCT)) as u8,
        Err(_) => DEFAULT_BLIND_AUDIT_SAMPLE_PCT,
    }
}

/// Read the effective blind audit holdback percentage from the environment
/// (`NANO_DECISION_AI_BLIND_AUDIT_PCT`, clamped `0..=25`, default `5`).
pub fn configured_blind_audit_sample_pct() -> u8 {
    parse_blind_audit_sample_pct(std::env::var(BLIND_AUDIT_SAMPLE_PCT_ENV).ok().as_deref())
}

/// Pure deterministic SHA-256 blind audit holdback predicate at an explicit rate.
///
/// Computes `sha256(b"nano:blind_audit_v1:" || surface || ":" || entity_id.as_bytes())`,
/// interprets the first 8 bytes as big-endian `u64`, and returns `true` iff
/// `(bucket % 100) < clamped_pct`.
pub fn is_blind_audit_sampled_with_pct(
    surface: BlindAuditSurface,
    entity_id: Uuid,
    sample_pct: u8,
) -> bool {
    let pct = sample_pct.min(MAX_BLIND_AUDIT_SAMPLE_PCT);
    if pct == 0 {
        return false;
    }
    let mut hasher = Sha256::new();
    hasher.update(b"nano:blind_audit_v1:");
    hasher.update(surface.as_str().as_bytes());
    hasher.update(b":");
    hasher.update(entity_id.as_bytes());
    let digest = hasher.finalize();
    let bucket = u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    (bucket % 100) < u64::from(pct)
}

/// Deterministic blind audit holdback selector using the configured
/// `NANO_DECISION_AI_BLIND_AUDIT_PCT` rate (`0..=25`, default `5%`).
pub fn is_blind_audit_sampled(surface: BlindAuditSurface, entity_id: Uuid) -> bool {
    is_blind_audit_sampled_with_pct(surface, entity_id, configured_blind_audit_sample_pct())
}

/// Map a Tier-2 Case `ai_disposition` string to a blind audit outcome + non-PII reason token.
pub fn classify_tier2_case_disposition(
    disposition: &str,
) -> (BlindAuditOutcome, Option<&'static str>) {
    match disposition.trim().to_ascii_lowercase().as_str() {
        "false_positive" | "benign" => (BlindAuditOutcome::AgreedFp, None),
        "true_positive" => (
            BlindAuditOutcome::OverturnedTp,
            Some("tier2_ai:true_positive"),
        ),
        _ => (BlindAuditOutcome::Inconclusive, None),
    }
}

/// Map a Tier-2 Hunt reviewer outcome `(class, has_escalation)` to a blind audit outcome.
/// Returns `None` when the review failed (`class == None && !has_escalation`) so the
/// sample stays `pending` for retry or human triage.
pub fn classify_tier2_hunt_outcome(
    class: Option<&str>,
    has_escalation: bool,
) -> Option<(BlindAuditOutcome, Option<&'static str>)> {
    if has_escalation {
        return Some((BlindAuditOutcome::OverturnedTp, Some("tier2_ai:escalated")));
    }
    match class.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("escalated") => Some((BlindAuditOutcome::OverturnedTp, Some("tier2_ai:escalated"))),
        Some("benign") => Some((BlindAuditOutcome::AgreedFp, None)),
        Some("lead") | Some("duplicate") => Some((BlindAuditOutcome::Inconclusive, None)),
        _ => None,
    }
}

/// Map a Tier-2 Baseline triage `persisted_verdict` string to a blind audit outcome.
pub fn classify_tier2_baseline_verdict(verdict: &str) -> (BlindAuditOutcome, Option<&'static str>) {
    match verdict.trim().to_ascii_lowercase().as_str() {
        "benign" | "auto_suppressed" => (BlindAuditOutcome::AgreedFp, None),
        "escalated" => (BlindAuditOutcome::OverturnedTp, Some("tier2_ai:escalated")),
        _ => (BlindAuditOutcome::Inconclusive, None),
    }
}

/// Map a human disposition string (`true_positive`, `false_positive`, `benign`, `benign_true_positive`, `inconclusive`)
/// to an authoritative blind audit outcome. Returns `None` for non-verdict values like `merged`.
pub fn classify_human_disposition(
    disposition: &str,
) -> Option<(BlindAuditOutcome, Option<&'static str>)> {
    match disposition.trim().to_ascii_lowercase().as_str() {
        "false_positive" | "benign" | "benign_true_positive" => {
            Some((BlindAuditOutcome::AgreedFp, None))
        }
        "true_positive" => Some((
            BlindAuditOutcome::OverturnedTp,
            Some("human:true_positive"),
        )),
        "inconclusive" | "needs_review" | "needs_more" => {
            Some((BlindAuditOutcome::Inconclusive, None))
        }
        _ => None,
    }
}

/// Map a human Case `close_reason` (`tp`, `esc`, `fp`, `btp`, `inconc`) to an
/// authoritative blind audit outcome. Returns `None` for administrative reasons (`dup`, `info`).
pub fn classify_human_close_reason(
    close_reason: &str,
) -> Option<(BlindAuditOutcome, Option<&'static str>)> {
    match close_reason.trim().to_ascii_lowercase().as_str() {
        "fp" | "btp" => Some((BlindAuditOutcome::AgreedFp, None)),
        "tp" | "esc" => Some((
            BlindAuditOutcome::OverturnedTp,
            Some("human:true_positive"),
        )),
        "inconc" => Some((BlindAuditOutcome::Inconclusive, None)),
        _ => None,
    }
}

/// Sanitize a stored `overturn_reason` to a short, non-PII structured token for API display.
pub fn sanitize_overturn_reason(raw: Option<&str>) -> Option<String> {
    let token = raw?.trim();
    if token.is_empty() {
        return None;
    }
    let clean: String = token
        .chars()
        .take(64)
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':' | '-'))
        .collect();
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

/// Payload for inserting a new blind audit sample row on holdback.
#[derive(Debug, Clone)]
pub struct NewBlindAuditSample {
    pub surface: BlindAuditSurface,
    pub entity_id: Uuid,
    pub rule_id: Option<Uuid>,
    pub tier1_verdict: String,
    pub tier1_confidence: Option<f64>,
    pub tier1_provider: Option<String>,
    pub tier1_model: Option<String>,
}

/// Idempotently record a blind audit holdback sample in `decision_ai_audit_samples`.
///
/// N-1 safe: silently degrades on pre-462 databases (`undefined_table`).
/// Must NEVER be called with a `&PgPool` while holding an open transaction on
/// the same task — call after `tx.commit()` or outside transactions.
pub async fn record_blind_audit_sample(pool: &PgPool, sample: &NewBlindAuditSample) {
    let res = sqlx::query(
        "INSERT INTO decision_ai_audit_samples \
             (surface, entity_id, rule_id, tier1_verdict, tier1_confidence, tier1_provider, tier1_model, outcome) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending') \
         ON CONFLICT (surface, entity_id) DO NOTHING",
    )
    .bind(sample.surface.as_str())
    .bind(sample.entity_id)
    .bind(sample.rule_id)
    .bind(&sample.tier1_verdict)
    .bind(sample.tier1_confidence)
    .bind(sample.tier1_provider.as_deref())
    .bind(sample.tier1_model.as_deref())
    .execute(pool)
    .await;

    if let Err(err) = res {
        if !is_undefined_table_error(&err) {
            tracing::warn!(
                surface = sample.surface.as_str(),
                entity_id = %sample.entity_id,
                error = ?err,
                "decision_ai blind_audit: failed recording blind audit sample"
            );
        }
    }
}

/// Record a Tier-2 AI agreement/overturn outcome for a blind-sampled entity.
///
/// Never overwrites an authoritative human adjudication (`reviewed_by_kind = 'human'`),
/// and silently no-ops if `(surface, entity_id)` was not blind-sampled or if
/// migration 462 has not yet been applied.
pub async fn resolve_blind_audit_sample_by_tier2(
    pool: &PgPool,
    surface: BlindAuditSurface,
    entity_id: Uuid,
    outcome: BlindAuditOutcome,
    overturn_reason: Option<&str>,
) {
    let reason = if outcome == BlindAuditOutcome::OverturnedTp {
        sanitize_overturn_reason(overturn_reason)
    } else {
        None
    };
    let res = sqlx::query(
        "UPDATE decision_ai_audit_samples \
            SET outcome = $3, \
                reviewed_by_kind = 'tier2_ai', \
                overturn_reason = $4, \
                resolved_at = NOW() \
          WHERE surface = $1 \
            AND entity_id = $2 \
            AND (reviewed_by_kind IS NULL OR reviewed_by_kind <> 'human')",
    )
    .bind(surface.as_str())
    .bind(entity_id)
    .bind(outcome.as_str())
    .bind(reason.as_deref())
    .execute(pool)
    .await;

    if let Err(err) = res {
        if !is_undefined_table_error(&err) {
            tracing::warn!(
                surface = surface.as_str(),
                entity_id = %entity_id,
                outcome = outcome.as_str(),
                error = ?err,
                "decision_ai blind_audit: failed resolving sample by tier2_ai"
            );
        }
    }
}

/// Mark a still-`pending` blind audit sample as `'inconclusive'` when the
/// underlying entity mutated mid-triage (e.g., Baselines `StaleMutatedMidTriage`)
/// so a subsequent mutated revision never falsely attributes an escalation to
/// an earlier revision's Tier-1 verdict (NAN-6445 Fable R1 P2 #5).
///
/// Only updates rows where `outcome = 'pending' AND reviewed_by_kind IS NULL`
/// and silently degrades on pre-462 databases (`undefined_table`).
pub async fn mark_pending_blind_audit_sample_inconclusive(
    pool: &PgPool,
    surface: BlindAuditSurface,
    entity_id: Uuid,
) {
    let res = sqlx::query(
        "UPDATE decision_ai_audit_samples \
            SET outcome = 'inconclusive', \
                reviewed_by_kind = 'tier2_ai', \
                overturn_reason = NULL, \
                resolved_at = NOW() \
          WHERE surface = $1 \
            AND entity_id = $2 \
            AND outcome = 'pending' \
            AND reviewed_by_kind IS NULL",
    )
    .bind(surface.as_str())
    .bind(entity_id)
    .execute(pool)
    .await;

    if let Err(err) = res {
        if !is_undefined_table_error(&err) {
            tracing::warn!(
                surface = surface.as_str(),
                entity_id = %entity_id,
                error = ?err,
                "decision_ai blind_audit: failed marking stale pending sample inconclusive"
            );
        }
    }
}

/// Record an authoritative human adjudication for a blind-sampled entity.
///
/// Always overwrites any prior `tier2_ai` resolution if the human disagrees.
/// Silently no-ops if `(surface, entity_id)` was not blind-sampled or if
/// migration 462 has not yet been applied.
pub async fn resolve_blind_audit_sample_by_human(
    pool: &PgPool,
    surface: BlindAuditSurface,
    entity_id: Uuid,
    reviewer_user_id: Uuid,
    outcome: BlindAuditOutcome,
    overturn_reason: Option<&str>,
) {
    let reason = if outcome == BlindAuditOutcome::OverturnedTp {
        sanitize_overturn_reason(overturn_reason)
    } else {
        None
    };
    let res = sqlx::query(
        "UPDATE decision_ai_audit_samples \
            SET outcome = $3, \
                reviewed_by_kind = 'human', \
                reviewed_by_user_id = $4, \
                overturn_reason = $5, \
                resolved_at = NOW() \
          WHERE surface = $1 \
            AND entity_id = $2",
    )
    .bind(surface.as_str())
    .bind(entity_id)
    .bind(outcome.as_str())
    .bind(reviewer_user_id)
    .bind(reason.as_deref())
    .execute(pool)
    .await;

    if let Err(err) = res {
        if !is_undefined_table_error(&err) {
            tracing::warn!(
                surface = surface.as_str(),
                entity_id = %entity_id,
                outcome = outcome.as_str(),
                error = ?err,
                "decision_ai blind_audit: failed resolving sample by human"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn google_gemini_provider_metadata_serde_and_aliases() {
        let kind = DecisionAiProviderKind::GoogleGemini;
        assert_eq!(kind.as_str(), "google_gemini");
        assert_eq!(kind.to_string(), "google_gemini");
        assert_eq!(kind.display_name(), "Google Gemini Decisions");
        assert_eq!(kind.default_model(), "gemini-decision-2");
        assert_eq!(
            kind.suggested_models(),
            vec![
                "gemini-decision-2".to_string(),
                "gemini-decision-1".to_string(),
            ]
        );

        let json = serde_json::to_string(&kind).unwrap();
        assert_eq!(json, "\"google_gemini\"");
        let parsed: DecisionAiProviderKind = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, DecisionAiProviderKind::GoogleGemini);

        for alias in [
            "google_gemini",
            "google-gemini",
            "google",
            "gemini",
            "google_decisions",
            "GOOGLE_DECISIONS",
        ] {
            assert_eq!(
                DecisionAiProviderKind::from_str(alias).unwrap(),
                DecisionAiProviderKind::GoogleGemini,
                "alias `{alias}` should parse to GoogleGemini"
            );
        }

        let err = DecisionAiProviderKind::from_str("unknown_provider").unwrap_err();
        assert!(err.contains("google_gemini"), "error should mention google_gemini: {err}");
    }

    #[test]
    fn decisions_api_prioritizes_perplexity_guardian_while_keeping_clef_models() {
        let kind = DecisionAiProviderKind::DecisionsApi;
        assert_eq!(kind.default_model(), "perplexity/guardian-1-decider");
        assert_eq!(
            kind.suggested_models(),
            vec![
                "perplexity/guardian-1-decider".to_string(),
                "perplexity/pplx-decider-v1.3".to_string(),
                "clef".to_string(),
                "clef-flash".to_string(),
            ]
        );
        assert_eq!(
            DecisionAiProviderKind::from_str("clef").unwrap(),
            DecisionAiProviderKind::DecisionsApi
        );
    }

    #[test]
    fn blind_audit_sample_pct_parses_and_clamps_safely() {
        assert_eq!(parse_blind_audit_sample_pct(None), 5);
        assert_eq!(parse_blind_audit_sample_pct(Some("")), 5);
        assert_eq!(parse_blind_audit_sample_pct(Some("  ")), 5);
        assert_eq!(parse_blind_audit_sample_pct(Some("0")), 0);
        assert_eq!(parse_blind_audit_sample_pct(Some("5")), 5);
        assert_eq!(parse_blind_audit_sample_pct(Some("12")), 12);
        assert_eq!(parse_blind_audit_sample_pct(Some("25")), 25);
        assert_eq!(parse_blind_audit_sample_pct(Some("99")), 25);
        assert_eq!(parse_blind_audit_sample_pct(Some("-5")), 5);
        assert_eq!(parse_blind_audit_sample_pct(Some("not-a-number")), 5);
    }

    #[test]
    fn blind_audit_sampler_is_deterministic_domain_separated_and_calibrated() {
        let id = Uuid::from_u128(0x0123_4567_89ab_cdef_fedc_ba98_7654_3210);
        let first = is_blind_audit_sampled_with_pct(BlindAuditSurface::Case, id, 5);
        let second = is_blind_audit_sampled_with_pct(BlindAuditSurface::Case, id, 5);
        assert_eq!(first, second, "sampler must be strictly deterministic");

        // 0% never samples any entity
        for n in 0..500u128 {
            assert!(!is_blind_audit_sampled_with_pct(
                BlindAuditSurface::Case,
                Uuid::from_u128(n),
                0
            ));
        }

        // Verify empirical distribution at 5% across 10,000 entities per surface
        let total = 10_000u128;
        let case_hits = (0..total)
            .filter(|&n| {
                is_blind_audit_sampled_with_pct(BlindAuditSurface::Case, Uuid::from_u128(n), 5)
            })
            .count();
        let hunt_hits = (0..total)
            .filter(|&n| {
                is_blind_audit_sampled_with_pct(BlindAuditSurface::HuntLead, Uuid::from_u128(n), 5)
            })
            .count();
        let baseline_hits = (0..total)
            .filter(|&n| {
                is_blind_audit_sampled_with_pct(BlindAuditSurface::Baseline, Uuid::from_u128(n), 5)
            })
            .count();
        assert!(
            (430..=570).contains(&case_hits),
            "case 5% sample count {case_hits}/10000 out of expected range"
        );
        assert!(
            (430..=570).contains(&hunt_hits),
            "hunt_lead 5% sample count {hunt_hits}/10000 out of expected range"
        );
        assert!(
            (430..=570).contains(&baseline_hits),
            "baseline 5% sample count {baseline_hits}/10000 out of expected range"
        );

        // Domain separation: Case vs HuntLead vs Baseline do not select identical IDs
        let overlap = (0..total)
            .filter(|&n| {
                let uid = Uuid::from_u128(n);
                is_blind_audit_sampled_with_pct(BlindAuditSurface::Case, uid, 5)
                    && is_blind_audit_sampled_with_pct(BlindAuditSurface::HuntLead, uid, 5)
            })
            .count();
        assert!(
            overlap < 60,
            "case and hunt_lead samplers must be independent (overlap={overlap})"
        );

        // Clamped max 25% works even when caller passes > 25
        let max_hits = (0..total)
            .filter(|&n| {
                is_blind_audit_sampled_with_pct(BlindAuditSurface::Case, Uuid::from_u128(n), 80)
            })
            .count();
        assert!(
            (2350..=2650).contains(&max_hits),
            "clamped 25% sample count {max_hits}/10000 out of expected range"
        );
    }

    #[test]
    fn provenance_blind_audit_holdback_stamps_fields_and_keeps_legacy_serde_compatible() {
        let mut prov = DecisionAiProvenance {
            model: "@cf/cloudflare/clef".to_string(),
            provider: "cloudflare_workers_ai".to_string(),
            verdict: DecisionAiVerdict::Suppress,
            confidence: 0.94,
            probabilities: None,
            prompt_injection_score: Some(0.02),
            latency_ms: 41,
            handed_off_to_main_ai: false,
            guardrail_override: None,
            blind_audit_sample: false,
            original_tier1_verdict: None,
            decided_at: Utc::now(),
        };

        // Non-sampled JSON omits blind_audit_sample and original_tier1_verdict
        let plain_json = serde_json::to_value(&prov).unwrap();
        assert!(plain_json.get("blind_audit_sample").is_none());
        assert!(plain_json.get("original_tier1_verdict").is_none());

        // Legacy JSON without those fields deserializes cleanly with defaults
        let parsed_legacy: DecisionAiProvenance = serde_json::from_value(plain_json).unwrap();
        assert!(!parsed_legacy.blind_audit_sample);
        assert_eq!(parsed_legacy.original_tier1_verdict, None);

        // Applying blind audit holdback flips verdict to Watch, hands off to Main AI,
        // and records original_tier1_verdict = Suppress.
        prov.mark_blind_audit_holdback();
        assert!(prov.blind_audit_sample);
        assert_eq!(prov.original_tier1_verdict, Some(DecisionAiVerdict::Suppress));
        assert!(prov.handed_off_to_main_ai);
        assert_eq!(prov.verdict, DecisionAiVerdict::Watch);

        // Calling mark_blind_audit_holdback() a second time is idempotent and preserves
        // original_tier1_verdict = Suppress (never overwrites with Watch).
        prov.mark_blind_audit_holdback();
        assert_eq!(prov.original_tier1_verdict, Some(DecisionAiVerdict::Suppress));
        assert_eq!(prov.verdict, DecisionAiVerdict::Watch);

        let sampled_json = serde_json::to_value(&prov).unwrap();
        assert_eq!(sampled_json["blind_audit_sample"], serde_json::json!(true));
        assert_eq!(
            sampled_json["original_tier1_verdict"],
            serde_json::json!("suppress")
        );
    }

    #[test]
    fn outcome_classifiers_cover_cases_hunts_baselines_and_human_overrides() {
        assert_eq!(
            classify_tier2_case_disposition("false_positive"),
            (BlindAuditOutcome::AgreedFp, None)
        );
        assert_eq!(
            classify_tier2_case_disposition("benign"),
            (BlindAuditOutcome::AgreedFp, None)
        );
        assert_eq!(
            classify_tier2_case_disposition("true_positive"),
            (BlindAuditOutcome::OverturnedTp, Some("tier2_ai:true_positive"))
        );
        assert_eq!(
            classify_tier2_case_disposition("needs_investigation"),
            (BlindAuditOutcome::Inconclusive, None)
        );

        assert_eq!(
            classify_tier2_hunt_outcome(Some("benign"), false),
            Some((BlindAuditOutcome::AgreedFp, None))
        );
        assert_eq!(
            classify_tier2_hunt_outcome(Some("escalated"), false),
            Some((BlindAuditOutcome::OverturnedTp, Some("tier2_ai:escalated")))
        );
        // Held escalations keep class="lead" while setting escalation=Some(...)
        assert_eq!(
            classify_tier2_hunt_outcome(Some("lead"), true),
            Some((BlindAuditOutcome::OverturnedTp, Some("tier2_ai:escalated")))
        );
        assert_eq!(
            classify_tier2_hunt_outcome(Some("lead"), false),
            Some((BlindAuditOutcome::Inconclusive, None))
        );
        assert_eq!(classify_tier2_hunt_outcome(None, false), None);

        assert_eq!(
            classify_tier2_baseline_verdict("benign"),
            (BlindAuditOutcome::AgreedFp, None)
        );
        assert_eq!(
            classify_tier2_baseline_verdict("escalated"),
            (BlindAuditOutcome::OverturnedTp, Some("tier2_ai:escalated"))
        );
        assert_eq!(
            classify_tier2_baseline_verdict("needs_review"),
            (BlindAuditOutcome::Inconclusive, None)
        );

        assert_eq!(
            classify_human_disposition("false_positive"),
            Some((BlindAuditOutcome::AgreedFp, None))
        );
        assert_eq!(
            classify_human_disposition("benign"),
            Some((BlindAuditOutcome::AgreedFp, None))
        );
        assert_eq!(
            classify_human_disposition("benign_true_positive"),
            Some((BlindAuditOutcome::AgreedFp, None))
        );
        assert_eq!(
            classify_human_disposition("true_positive"),
            Some((BlindAuditOutcome::OverturnedTp, Some("human:true_positive")))
        );
        assert_eq!(
            classify_human_disposition("needs_more"),
            Some((BlindAuditOutcome::Inconclusive, None))
        );
        assert_eq!(classify_human_disposition("merged"), None);

        assert_eq!(
            classify_human_close_reason("fp"),
            Some((BlindAuditOutcome::AgreedFp, None))
        );
        assert_eq!(
            classify_human_close_reason("btp"),
            Some((BlindAuditOutcome::AgreedFp, None))
        );
        assert_eq!(
            classify_human_close_reason("tp"),
            Some((BlindAuditOutcome::OverturnedTp, Some("human:true_positive")))
        );
        assert_eq!(classify_human_close_reason("dup"), None);
    }
}

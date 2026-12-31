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
use utoipa::ToSchema;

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
    /// UTC timestamp when the Tier-1 Decision AI verdict was recorded.
    pub decided_at: DateTime<Utc>,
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
}

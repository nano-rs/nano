// SPDX-License-Identifier: AGPL-3.0-or-later

export type DecisionAiVerdict = 'suppress' | 'watch' | 'escalate';

export interface DecisionAiProbabilities {
  suppress: number;
  watch: number;
  escalate: number;
}

export interface DecisionAiProvenance {
  model: string;
  provider: string;
  verdict: DecisionAiVerdict;
  confidence: number;
  probabilities?: DecisionAiProbabilities | null;
  prompt_injection_score?: number | null;
  latency_ms: number;
  handed_off_to_main_ai: boolean;
  guardrail_override?: string | null;
  /** True when Tier-1 suppress was held back by deterministic blind audit sampling (NAN-6445). */
  blind_audit_sample?: boolean;
  /** Original Tier-1 verdict before blind audit holdback (e.g. 'suppress'). */
  original_tier1_verdict?: DecisionAiVerdict | null;
  decided_at: string;
}

const PROVIDER_DISPLAY: Record<string, string> = {
  cloudflare_workers_ai: 'Cloudflare Workers AI',
  google_gemini: 'Google Gemini Decisions',
  decisions_api: 'Decisions API',
  openai_compatible: 'OpenAI-Compatible',
  anthropic: 'Anthropic',
  azure: 'Azure OpenAI',
  self_hosted: 'Self-Hosted',
};

export function decisionAiVerdictLabel(verdict: DecisionAiVerdict): string {
  switch (verdict) {
    case 'suppress':
      return 'Suppressed';
    case 'watch':
      return 'Watch';
    case 'escalate':
      return 'Escalated';
  }
}

export function decisionAiHandoffLabel(handedOffToMainAi: boolean): string {
  return handedOffToMainAi ? 'Handed off to pivt' : 'Auto-resolved';
}

export function decisionAiProviderLabel(provider: string): string {
  return PROVIDER_DISPLAY[provider] ?? provider;
}

export function formatDecisionAiConfidence(confidence: number): string {
  const pct = Number.isFinite(confidence)
    ? Math.round(Math.min(1, Math.max(0, confidence)) * 100)
    : 0;
  return `${pct}%`;
}

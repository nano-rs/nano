// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import { DecisionAiBadge } from './decision-ai-badge';
import {
  decisionAiHandoffLabel,
  decisionAiProviderLabel,
  decisionAiVerdictLabel,
  formatDecisionAiConfidence,
  type DecisionAiProvenance,
} from './decision-ai-badge-helpers';

afterEach(() => {
  cleanup();
});

const suppressedProvenance: DecisionAiProvenance = {
  model: '@cf/cloudflare/clef-flash',
  provider: 'cloudflare_workers_ai',
  verdict: 'suppress',
  confidence: 0.93,
  probabilities: { suppress: 0.93, watch: 0.05, escalate: 0.02 },
  prompt_injection_score: 0.01,
  latency_ms: 42,
  handed_off_to_main_ai: false,
  guardrail_override: null,
  decided_at: '2026-12-28T19:00:00Z',
};

const handedOffWatchProvenance: DecisionAiProvenance = {
  model: '@cf/cloudflare/clef',
  provider: 'cloudflare_workers_ai',
  verdict: 'watch',
  confidence: 0.88,
  probabilities: { suppress: 0.88, watch: 0.1, escalate: 0.02 },
  prompt_injection_score: 0.72,
  latency_ms: 85,
  handed_off_to_main_ai: true,
  guardrail_override: 'prompt_injection_guard:0.72',
  decided_at: '2026-12-28T19:05:00Z',
};

const escalatedProvenance: DecisionAiProvenance = {
  model: 'gpt-4o-mini',
  provider: 'openai_compatible',
  verdict: 'escalate',
  confidence: 0.96,
  latency_ms: 118,
  handed_off_to_main_ai: true,
  decided_at: '2026-12-28T19:10:00Z',
};

describe('DecisionAiBadge', () => {
  it('renders nothing when provenance is null or undefined', () => {
    const { container } = render(<DecisionAiBadge provenance={null} />);
    expect(container.firstChild).toBeNull();
  });

  it('renders Suppressed auto-resolved badge with Geist sans label and mono confidence, zero sparkle icons or pulsing dots', () => {
    render(<DecisionAiBadge provenance={suppressedProvenance} />);
    const badge = screen.getByTestId('decision-ai-badge');
    expect(badge.textContent).toContain('Decision pivt');
    expect(badge.textContent).not.toContain('Decision AI');
    expect(badge.textContent).toContain('Suppressed');
    expect(badge.textContent).toContain('93%');
    expect(badge.getAttribute('aria-label')).toContain('Decision pivt:');
    expect(badge.getAttribute('aria-label')).toContain('Auto-resolved');
    expect(badge.innerHTML).not.toContain('animate-ping');
    expect(badge.innerHTML).not.toContain('animate-pulse');
    expect(badge.querySelector('svg')).toBeNull();
  });

  it('renders Watch and Escalated badges with Handed off to pivt accessibility label', () => {
    render(
      <div>
        <DecisionAiBadge provenance={handedOffWatchProvenance} testId="watch-badge" />
        <DecisionAiBadge provenance={escalatedProvenance} testId="escalate-badge" />
      </div>,
    );

    const watch = screen.getByTestId('watch-badge');
    expect(watch.textContent).toContain('Watch');
    expect(watch.getAttribute('aria-label')).toContain('Handed off to pivt');

    const escalate = screen.getByTestId('escalate-badge');
    expect(escalate.textContent).toContain('Decision pivt');
    expect(escalate.textContent).toContain('Escalated');
    expect(escalate.textContent).toContain('96%');
    expect(escalate.getAttribute('aria-label')).toContain('Decision pivt: Escalated');
    expect(escalate.getAttribute('aria-label')).toContain('Handed off to pivt');
  });

  it('opens tooltip showing model, provider, latency, guardrail override, and handoff status', async () => {
    render(<DecisionAiBadge provenance={handedOffWatchProvenance} />);
    const badge = screen.getByTestId('decision-ai-badge');
    fireEvent.focus(badge);

    const tooltip = await screen.findByTestId('decision-ai-badge-tooltip');
    expect(tooltip.textContent).toContain('Decision pivt');
    expect(tooltip.textContent).toContain('@cf/cloudflare/clef');
    expect(tooltip.textContent).toContain('Cloudflare Workers AI');
    expect(tooltip.textContent).toContain('85ms');
    expect(tooltip.textContent).toContain('Handed off to pivt');
    expect(tooltip.textContent).toContain('prompt_injection_guard:0.72');
  });

  it('renders Google Gemini Decisions and Perplexity Decisions API provenance cleanly', async () => {
    const geminiProvenance: DecisionAiProvenance = {
      model: 'gemini-decision-2',
      provider: 'google_gemini',
      verdict: 'suppress',
      confidence: 0.92,
      prompt_injection_score: 0.01,
      latency_ms: 54,
      handed_off_to_main_ai: false,
      decided_at: '2026-12-28T20:00:00Z',
    };
    const perplexityProvenance: DecisionAiProvenance = {
      model: 'perplexity/guardian-1-decider',
      provider: 'decisions_api',
      verdict: 'escalate',
      confidence: 0.89,
      prompt_injection_score: 0.02,
      latency_ms: 71,
      handed_off_to_main_ai: true,
      decided_at: '2026-12-28T20:05:00Z',
    };

    render(
      <div>
        <DecisionAiBadge provenance={geminiProvenance} testId="gemini-badge" />
        <DecisionAiBadge provenance={perplexityProvenance} testId="pplx-badge" />
      </div>,
    );

    const geminiBadge = screen.getByTestId('gemini-badge');
    fireEvent.focus(geminiBadge);
    const geminiTooltip = await screen.findByTestId('gemini-badge-tooltip');
    expect(geminiTooltip.textContent).toContain('gemini-decision-2');
    expect(geminiTooltip.textContent).toContain('Google Gemini Decisions');
    expect(geminiTooltip.textContent).toContain('54ms');

    const pplxBadge = screen.getByTestId('pplx-badge');
    fireEvent.focus(pplxBadge);
    const pplxTooltip = await screen.findByTestId('pplx-badge-tooltip');
    expect(pplxTooltip.textContent).toContain('perplexity/guardian-1-decider');
    expect(pplxTooltip.textContent).toContain('Decisions API');
    expect(pplxTooltip.textContent).toContain('71ms');
  });

  it('shows blind audit holdback provenance and original Tier-1 verdict in tooltip (NAN-6445)', async () => {
    const blindSampled: DecisionAiProvenance = {
      model: '@cf/cloudflare/clef',
      provider: 'cloudflare_workers_ai',
      verdict: 'watch',
      confidence: 0.94,
      latency_ms: 48,
      handed_off_to_main_ai: true,
      blind_audit_sample: true,
      original_tier1_verdict: 'suppress',
      decided_at: '2026-12-30T21:00:00Z',
    };
    render(<DecisionAiBadge provenance={blindSampled} testId="blind-badge" />);
    const badge = screen.getByTestId('blind-badge');
    fireEvent.focus(badge);
    const tooltip = await screen.findByTestId('blind-badge-tooltip');
    expect(tooltip.textContent).toContain('Blind audit');
    expect(tooltip.textContent).toContain('independent pivt verification');
    expect(tooltip.textContent).toContain('orig: suppress');
  });

  it('formats verdict, handoff, provider, and confidence helpers accurately', () => {
    expect(decisionAiVerdictLabel('suppress')).toBe('Suppressed');
    expect(decisionAiVerdictLabel('watch')).toBe('Watch');
    expect(decisionAiVerdictLabel('escalate')).toBe('Escalated');
    expect(decisionAiHandoffLabel(false)).toBe('Auto-resolved');
    expect(decisionAiHandoffLabel(true)).toBe('Handed off to pivt');
    expect(decisionAiProviderLabel('cloudflare_workers_ai')).toBe('Cloudflare Workers AI');
    expect(decisionAiProviderLabel('google_gemini')).toBe('Google Gemini Decisions');
    expect(decisionAiProviderLabel('decisions_api')).toBe('Decisions API');
    expect(formatDecisionAiConfidence(0.754)).toBe('75%');
  });
});

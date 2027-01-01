// SPDX-License-Identifier: AGPL-3.0-or-later

import * as React from 'react';
import { Badge } from '@/components/ui/badge';
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from '@/components/ui/tooltip';
import { cn } from '@/lib/utils';
import {
  decisionAiHandoffLabel,
  decisionAiProviderLabel,
  decisionAiVerdictLabel,
  formatDecisionAiConfidence,
  type DecisionAiProvenance,
  type DecisionAiVerdict,
} from './decision-ai-badge-helpers';

export type {
  DecisionAiProbabilities,
  DecisionAiProvenance,
  DecisionAiVerdict,
} from './decision-ai-badge-helpers';

function dotToneClass(verdict: DecisionAiVerdict): string {
  switch (verdict) {
    case 'suppress':
      return 'bg-success';
    case 'watch':
      return 'bg-warning';
    case 'escalate':
      return 'bg-destructive';
  }
}

function badgeVariantFor(
  verdict: DecisionAiVerdict,
): 'outline' | 'warning' | 'destructive' | 'success' {
  switch (verdict) {
    case 'suppress':
      return 'success';
    case 'watch':
      return 'warning';
    case 'escalate':
      return 'destructive';
  }
}

export interface DecisionAiBadgeProps {
  provenance?: DecisionAiProvenance | null;
  /** Compact mode omits inline confidence % and shows details in the tooltip. */
  compact?: boolean;
  className?: string;
  testId?: string;
}

/**
 * Reusable pure presentational provenance badge for Tier-1 Decision AI verdicts
 * across Baselines (open-core), Hunts, and Cases (enterprise).
 *
 * Strictly follows nano UI conventions: Geist sans for UI labels, Geist Mono
 * exclusively for literal model IDs, confidence %, and latency ms; static tone
 * dot (zero sparkle icons, zero pulsing dots).
 */
export function DecisionAiBadge({
  provenance,
  compact = false,
  className,
  testId = 'decision-ai-badge',
}: DecisionAiBadgeProps): React.ReactElement | null {
  if (!provenance) return null;

  const verdictText = decisionAiVerdictLabel(provenance.verdict);
  const handoffText = decisionAiHandoffLabel(provenance.handed_off_to_main_ai);
  const confText = formatDecisionAiConfidence(provenance.confidence);
  const latencyText = `${Math.max(0, Math.round(provenance.latency_ms))}ms`;
  const providerText = decisionAiProviderLabel(provenance.provider);

  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <Badge
          variant={badgeVariantFor(provenance.verdict)}
          tabIndex={0}
          data-testid={testId}
          aria-label={`Decision pivt: ${verdictText}, ${confText}, ${handoffText}`}
          className={cn(
            'cursor-default select-none gap-1.5 font-sans text-[11px] font-medium whitespace-nowrap',
            className,
          )}
        >
          <span
            className={cn('h-1.5 w-1.5 shrink-0 rounded-full', dotToneClass(provenance.verdict))}
            aria-hidden="true"
          />
          <span>Decision pivt</span>
          <span className="opacity-85">{verdictText}</span>
          {!compact && (
            <span className="font-mono text-[10.5px] tabular-nums opacity-90">
              {confText}
            </span>
          )}
        </Badge>
      </TooltipTrigger>
      <TooltipContent
        side="bottom"
        align="start"
        data-testid={`${testId}-tooltip`}
        className="max-w-[300px] p-2.5 text-[11.5px]"
      >
        <div className="flex items-center justify-between gap-3">
          <span className="font-medium text-foreground">Decision pivt</span>
          <span className="text-[11px] text-muted-foreground">{handoffText}</span>
        </div>
        <dl className="mt-1.5 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-[11px]">
          <dt className="text-muted-foreground">Verdict</dt>
          <dd className="flex items-center gap-2 text-foreground">
            <span>{verdictText}</span>
            <span className="font-mono tabular-nums text-muted-foreground">{confText}</span>
          </dd>
          <dt className="text-muted-foreground">Model</dt>
          <dd className="break-all font-mono text-[10.5px] text-foreground">
            {provenance.model}
          </dd>
          <dt className="text-muted-foreground">Provider</dt>
          <dd className="text-foreground">{providerText}</dd>
          <dt className="text-muted-foreground">Latency</dt>
          <dd className="font-mono tabular-nums text-foreground">{latencyText}</dd>
          {provenance.blind_audit_sample && (
            <>
              <dt className="text-muted-foreground">Blind audit</dt>
              <dd className="text-foreground">
                Held back for independent pivt verification
                {provenance.original_tier1_verdict && (
                  <span className="ml-1 font-mono text-[10.5px] text-muted-foreground">
                    (orig: {provenance.original_tier1_verdict})
                  </span>
                )}
              </dd>
            </>
          )}
          {provenance.guardrail_override && (
            <>
              <dt className="text-muted-foreground">Guardrail</dt>
              <dd className="break-all font-mono text-[10.5px] text-warning">
                {provenance.guardrail_override}
              </dd>
            </>
          )}
        </dl>
      </TooltipContent>
    </Tooltip>
  );
}

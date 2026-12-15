// SPDX-License-Identifier: AGPL-3.0-or-later

import { useState } from 'react';
import { AlertTriangle, ChevronDown, ChevronRight } from 'lucide-react';
import { cn } from '@/lib/utils';
import type { IdentityCandidateDto } from '@/lib/api/types';
import {
  IDENTITY_CONFIDENCE_STYLES,
  candidateTooltipSummary,
  formatGapSecs,
  formatIdentitySource,
  isReassignmentWarning,
  type IdentityGuardSummary,
} from './identity-confidence';

interface IdentityCandidatesListProps {
  candidates: IdentityCandidateDto[];
  defaultExpanded?: boolean;
  compact?: boolean;
}

/** Expandable list of competing `identity_candidates` inside the ±20m non-DHCP window. */
export function IdentityCandidatesDisclosure({
  candidates,
  defaultExpanded = false,
  compact = false,
}: IdentityCandidatesListProps) {
  const [expanded, setExpanded] = useState(defaultExpanded);

  if (!candidates || candidates.length === 0) return null;

  return (
    <div className={cn('space-y-1', compact ? 'mt-1' : 'mt-1.5')} data-testid="identity-candidates-section">
      <button
        type="button"
        data-testid="identity-candidates-toggle"
        title={candidateTooltipSummary(candidates)}
        aria-expanded={expanded}
        onClick={(e) => {
          e.stopPropagation();
          setExpanded((v) => !v);
        }}
        className="inline-flex items-center gap-1 rounded-sm border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[10px] text-amber-700 dark:text-amber-300 hover:bg-amber-500/20 transition-colors"
      >
        {expanded ? (
          <ChevronDown className="w-3 h-3 shrink-0" strokeWidth={1.75} />
        ) : (
          <ChevronRight className="w-3 h-3 shrink-0" strokeWidth={1.75} />
        )}
        <span>Competing candidates ({candidates.length})</span>
      </button>

      {expanded && (
        <ul
          data-testid="identity-candidates-list"
          className="rounded-sm border border-border bg-background/80 divide-y divide-border/60 font-mono text-[10.5px]"
        >
          {candidates.map((cand, idx) => (
            <li
              key={`${cand.hostname ?? ''}:${cand.user ?? ''}:${cand.identity_source}:${idx}`}
              className="px-2 py-1.5 flex items-start justify-between gap-2"
            >
              <div className="min-w-0">
                <div className="text-foreground truncate">
                  {cand.hostname || '—'}
                  {cand.user && <span className="text-muted-foreground"> · {cand.user}</span>}
                </div>
                <div className="text-[10px] text-muted-foreground truncate">
                  {formatIdentitySource(cand.identity_source)}
                  <span className="opacity-70"> ({cand.identity_source})</span>
                  {cand.source && cand.source !== cand.identity_source && (
                    <span className="opacity-70"> · {cand.source}</span>
                  )}
                </div>
              </div>
              <div className="shrink-0 text-right text-[10px] text-muted-foreground tabular-nums">
                {cand.gap_secs > 0 ? `±${cand.gap_secs}s` : '0s'}
              </div>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

interface IdentityConfidenceGuardProps {
  guard: IdentityGuardSummary;
  compact?: boolean;
  defaultExpandCandidates?: boolean;
  className?: string;
}

/**
 * Surfaces the non-DHCP IP reassignment confidence guard:
 * - Confidence badge (`high | medium | low | ambiguous | stale | none`)
 * - Amber warning badge when `reassignment_suspected` or `identity_confidence === 'ambiguous'`
 * - Source provenance (`dhcp` vs `fdr_aidmaster` / `edr_observed` / `auth_observed`)
 * - Non-zero gap duration
 * - Expandable/tooltip list of competing `identity_candidates`
 */
export function IdentityConfidenceGuard({
  guard,
  compact = false,
  defaultExpandCandidates = false,
  className,
}: IdentityConfidenceGuardProps) {
  const confidence = guard.identity_confidence ?? guard.confidence ?? null;
  const warned = isReassignmentWarning(guard);
  const provenance = guard.identity_source ?? null;
  const gapLabel = formatGapSecs(guard.identity_gap_secs);
  const candidates = guard.identity_candidates ?? [];

  if (!confidence && !warned && !provenance && !gapLabel && candidates.length === 0) {
    return null;
  }

  return (
    <div
      data-testid="identity-confidence-guard"
      className={cn(
        warned
          ? 'rounded-md border border-amber-500/40 bg-amber-500/10 px-2.5 py-2'
          : compact
            ? 'space-y-1'
            : 'rounded-md border border-border/70 bg-muted/20 px-2.5 py-1.5',
        className,
      )}
    >
      {warned && (
        <div
          data-testid="identity-reassignment-badge"
          title={
            candidates.length > 0
              ? `Competing hosts observed on this IP inside ±20m: ${candidateTooltipSummary(candidates)}`
              : 'Multiple non-DHCP hosts were observed on this IP inside the ±20m confidence window.'
          }
          className="flex items-center gap-1.5 text-[11px] font-medium text-amber-700 dark:text-amber-300"
        >
          <AlertTriangle className="w-3.5 h-3.5 shrink-0 text-amber-500" strokeWidth={1.75} />
          <span>IP reassignment suspected (±20m)</span>
        </div>
      )}

      <div className={cn('flex items-center gap-1.5 flex-wrap font-mono text-[10px]', warned && 'mt-1.5')}>
        {confidence && (
          <span
            data-testid="identity-confidence-pill"
            className={cn(
              'inline-flex items-center rounded-sm border px-1.5 py-px font-medium',
              IDENTITY_CONFIDENCE_STYLES[confidence] ?? IDENTITY_CONFIDENCE_STYLES.none,
            )}
          >
            {confidence}
          </span>
        )}
        {provenance && (
          <span
            data-testid="identity-source-provenance"
            title={`Identity provenance: ${provenance}`}
            className={cn(
              'inline-flex items-center rounded-sm border px-1.5 py-px',
              provenance === 'dhcp'
                ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400'
                : 'border-border bg-background/70 text-foreground/80',
            )}
          >
            {formatIdentitySource(provenance)}
            {formatIdentitySource(provenance).toLowerCase() !== provenance.toLowerCase() && (
              <span className="ml-1 text-muted-foreground">({provenance})</span>
            )}
          </span>
        )}
        {!provenance && guard.source && (
          <span className="text-muted-foreground truncate">{guard.source}</span>
        )}
        {gapLabel && (
          <span
            data-testid="identity-gap-badge"
            className="inline-flex items-center rounded-sm border border-border bg-background/70 px-1.5 py-px text-muted-foreground tabular-nums"
          >
            gap {gapLabel}
          </span>
        )}
      </div>

      {candidates.length > 0 && (
        <IdentityCandidatesDisclosure
          candidates={candidates}
          defaultExpanded={defaultExpandCandidates}
          compact={compact}
        />
      )}
    </div>
  );
}

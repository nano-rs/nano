// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  AlertTriangle,
  CheckCircle2,
  Circle,
  MinusCircle,
} from 'lucide-react';
import { cn } from '@/lib/utils';
import type {
  BaselineBenignCheck,
  BaselineTriageStatus,
  BenignCheckOutcome,
} from '@/lib/api/baselines';
import {
  benignCheckLabel,
  familyLabel,
  normalizeCoverage,
} from './helpers';

/**
 * Calm baseline coverage indicator:
 * - Established / warming are normal quiet defaults (monochrome text, zero green boxes).
 * - Only `none` / `thin` get subtle amber emphasis so missing history genuinely stands out.
 */
export function CoverageBadge({
  coverage,
  activeDays,
}: {
  coverage: string;
  activeDays?: number;
}) {
  const normalized = normalizeCoverage(coverage, activeDays);
  const isCaveat = normalized === 'none' || normalized === 'thin';

  const label =
    normalized === 'none'
      ? 'no history'
      : normalized === 'thin'
        ? activeDays != null
          ? `thin (${activeDays}d)`
          : 'thin'
        : normalized === 'warming'
          ? activeDays != null
            ? `warming (${activeDays}d)`
            : 'warming'
          : activeDays != null
            ? `${activeDays}d baseline`
            : 'established';

  if (isCaveat) {
    return (
      <span
        data-testid={`coverage-badge-${normalized}`}
        className="inline-flex h-5 items-center gap-1 whitespace-nowrap rounded-sm border border-amber-500/35 bg-amber-500/[0.08] px-1.5 font-mono text-[10px] font-medium text-amber-700 dark:text-amber-300"
      >
        <AlertTriangle className="h-2.5 w-2.5 shrink-0" strokeWidth={1.5} aria-hidden="true" />
        {label}
      </span>
    );
  }

  return (
    <span
      data-testid={`coverage-badge-${normalized}`}
      className="inline-flex items-center whitespace-nowrap font-mono text-[10.5px] tabular-nums text-muted-foreground"
    >
      {label}
    </span>
  );
}

/**
 * Honest coverage caveat banner — rendered ONLY when baseline history is `none` or `thin`.
 */
export function CoverageBanner({
  coverage,
  activeDays,
  subject,
  compact = false,
}: {
  coverage: string;
  activeDays?: number;
  subject?: string;
  compact?: boolean;
}) {
  const normalized = normalizeCoverage(coverage, activeDays);
  if (normalized !== 'none' && normalized !== 'thin') return null;

  return (
    <div
      role="status"
      data-testid={`coverage-banner-${normalized}`}
      className={cn(
        'flex items-start gap-2 rounded-md border border-amber-500/35 bg-amber-500/[0.07] text-foreground',
        compact ? 'px-2.5 py-1.5 text-[11px]' : 'px-3 py-2 text-[11.5px]',
      )}
    >
      <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-600 dark:text-amber-400" strokeWidth={1.5} />
      <div className="min-w-0 leading-relaxed">
        {normalized === 'none' ? (
          <>
            <span className="font-semibold text-amber-800 dark:text-amber-300">No baseline history</span>
            {subject ? (
              <>
                {' '}
                for <span className="font-mono text-foreground">{subject}</span>
              </>
            ) : null}
            . Absence of prior history is unknown — not confirmed anomaly evidence.
          </>
        ) : (
          <>
            <span className="font-semibold text-amber-800 dark:text-amber-300">Thin baseline history</span>
            {activeDays != null ? (
              <>
                {' '}
                (<span className="font-mono tabular-nums">{activeDays}</span> active{' '}
                {activeDays === 1 ? 'day' : 'days'})
              </>
            ) : null}
            . Novelty is weak evidence on its own until habitual activity matures.
          </>
        )}
      </div>
    </div>
  );
}

/** Minimal status dot + calm monochrome label (zero loud boxed pills). */
export function StatusBadge({ status }: { status: BaselineTriageStatus | string }) {
  const dotColor =
    status === 'escalated'
      ? 'bg-red-500'
      : status === 'open'
        ? 'bg-primary'
        : status === 'triaging' || status === 'annotated'
          ? 'bg-amber-500'
          : 'bg-muted-foreground/45';

  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap font-mono text-[10.5px] text-foreground/85">
      <span className={cn('h-1.5 w-1.5 shrink-0 rounded-full', dotColor)} aria-hidden="true" />
      {status}
    </span>
  );
}

/** Subtle monochrome marker for privileged operations (no screaming red box). */
export function PrivilegedBadge() {
  return (
    <span
      title="Privileged / sensitive operation lane (never discounted by novelty propensity)"
      className="inline-flex h-4 items-center whitespace-nowrap rounded-sm border border-border bg-muted/50 px-1 font-mono text-[9px] font-medium uppercase tracking-[0.06em] text-muted-foreground"
    >
      priv
    </span>
  );
}

export function ShadowBadge() {
  return (
    <span
      title="Shadow soak lane — hidden by default until calibration replay passes"
      className="inline-flex h-4 items-center whitespace-nowrap rounded-sm border border-border/70 bg-muted/30 px-1 font-mono text-[9px] uppercase tracking-[0.06em] text-muted-foreground/80"
    >
      shadow
    </span>
  );
}

export function FamilyBadge({ family }: { family: string }) {
  return (
    <span className="inline-flex items-center whitespace-nowrap font-mono text-[10.5px] text-muted-foreground">
      {familyLabel(family)}
    </span>
  );
}

export function BenignCheckOutcomePill({ outcome }: { outcome: BenignCheckOutcome | string }) {
  if (outcome === 'confirmed') {
    return (
      <span className="inline-flex items-center gap-1 whitespace-nowrap font-mono text-[10.5px] text-emerald-600 dark:text-emerald-400">
        <CheckCircle2 className="h-3 w-3 shrink-0" strokeWidth={1.5} aria-hidden="true" />
        confirmed
      </span>
    );
  }
  if (outcome === 'refuted') {
    return (
      <span className="inline-flex items-center gap-1 whitespace-nowrap font-mono text-[10.5px] text-foreground/75">
        <MinusCircle className="h-3 w-3 shrink-0 text-muted-foreground" strokeWidth={1.5} aria-hidden="true" />
        not matched
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 whitespace-nowrap font-mono text-[10.5px] text-muted-foreground/75">
      <Circle className="h-2.5 w-2.5 shrink-0 opacity-50" strokeWidth={1.5} aria-hidden="true" />
      no data
    </span>
  );
}

/** Calm text summary of server-verified benign checks for dense table rows (no red pills). */
export function BenignChecksSummaryPill({ checks }: { checks: BaselineBenignCheck[] }) {
  if (!checks || checks.length === 0) {
    return <span className="font-mono text-[10.5px] text-muted-foreground/50">—</span>;
  }
  const confirmed = checks.filter((c) => c.outcome === 'confirmed').length;
  const refuted = checks.filter((c) => c.outcome === 'refuted').length;
  const tooltip = checks
    .map((c) => `${benignCheckLabel(c.checkType)}: ${c.outcome} — ${c.summary}`)
    .join('\n');

  if (confirmed > 0) {
    return (
      <span
        title={tooltip}
        className="inline-flex items-center gap-1 whitespace-nowrap font-mono text-[10.5px] text-emerald-600 dark:text-emerald-400"
      >
        <CheckCircle2 className="h-3 w-3 shrink-0" strokeWidth={1.5} aria-hidden="true" />
        {confirmed} benign
      </span>
    );
  }
  if (refuted > 0) {
    return (
      <span title={tooltip} className="whitespace-nowrap font-mono text-[10.5px] text-muted-foreground">
        unexplained
      </span>
    );
  }
  return (
    <span title={tooltip} className="whitespace-nowrap font-mono text-[10.5px] text-muted-foreground/60">
      —
    </span>
  );
}

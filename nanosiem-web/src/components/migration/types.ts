// SPDX-License-Identifier: AGPL-3.0-or-later

import type {
  ConversionClassification,
  ConvertedRuleRecordResponse,
  Gate1CompileProof,
  SourceOnboardingItem,
  SyntheticFixtureCase,
  TelemetryFlowState,
} from '@/lib/api';

export interface FidelityPresentation {
  label: string;
  shortLabel: string;
  badgeClass: string;
  description: string;
}

export const FIDELITY_META: Readonly<Record<ConversionClassification, FidelityPresentation>> = {
  verified_exact: {
    label: 'Verified Exact',
    shortLabel: 'Verified Exact',
    badgeClass:
      'border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400',
    description: '1:1 semantic parity with original vendor rule; Gates 1–3 passed cleanly.',
  },
  adapted_with_notes: {
    label: 'Adapted',
    shortLabel: 'Adapted',
    badgeClass:
      'border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-400',
    description: 'Passed Gates 1–3 with documented OCSF 1.10 / nPL translation notes.',
  },
  needs_review: {
    label: 'Needs Review',
    shortLabel: 'Needs Review',
    badgeClass:
      'border-red-500/30 bg-red-500/10 text-red-600 dark:text-red-400',
    description: 'Requires analyst review or nPL edit before importing into nano.',
  },
  pending: {
    label: 'Pending',
    shortLabel: 'Pending',
    badgeClass: 'border-border bg-muted/40 text-muted-foreground',
    description: 'Awaiting conversion and synthetic proof execution.',
  },
};

export function fidelityMeta(classification: ConversionClassification): FidelityPresentation {
  return FIDELITY_META[classification] ?? FIDELITY_META.needs_review;
}

export interface TelemetryStatusPresentation {
  label: string;
  shortLabel: string;
  dotClass: string;
  badgeClass: string;
}

export const TELEMETRY_STATUS_META: Readonly<Record<TelemetryFlowState, TelemetryStatusPresentation>> = {
  flowing: {
    label: 'Flowing',
    shortLabel: 'Flowing',
    dotClass: 'bg-emerald-500',
    badgeClass:
      'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400',
  },
  receiving_unparsed: {
    label: 'Receiving — Not Parsed',
    shortLabel: 'Unparsed',
    dotClass: 'bg-amber-500',
    badgeClass:
      'border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-400',
  },
  stale: {
    label: 'Stale / Quiet',
    shortLabel: 'Stale',
    dotClass: 'bg-orange-500',
    badgeClass:
      'border-orange-500/30 bg-orange-500/10 text-orange-700 dark:text-orange-400',
  },
  missing: {
    label: 'Missing',
    shortLabel: 'Missing',
    dotClass: 'bg-red-500',
    badgeClass:
      'border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-400',
  },
};

export function telemetryStatusMeta(state: TelemetryFlowState): TelemetryStatusPresentation {
  return TELEMETRY_STATUS_META[state] ?? TELEMETRY_STATUS_META.missing;
}

export function severityBadgeClass(severity: string | null | undefined): string {
  switch ((severity ?? '').toLowerCase()) {
    case 'critical':
      return 'border-red-500/30 bg-red-500/10 text-red-600 dark:text-red-400';
    case 'high':
      return 'border-orange-500/30 bg-orange-500/10 text-orange-600 dark:text-orange-400';
    case 'medium':
      return 'border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-400';
    case 'low':
      return 'border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-400';
    default:
      return 'border-border bg-muted/40 text-muted-foreground';
  }
}

export interface SyntheticGateSummary {
  passed: number;
  total: number;
  allPassed: boolean;
}

export function summarizeFixtures(
  fixtures: readonly SyntheticFixtureCase[],
  gatePassed: boolean,
): SyntheticGateSummary {
  const total = fixtures.length;
  const passed = fixtures.filter((f) => f.actualMatch === f.expectedMatch).length;
  return {
    passed,
    total,
    allPassed: gatePassed && (total === 0 ? gatePassed : passed === total),
  };
}

/** Collect all Gate 1 compile/schema diagnostics into human-readable lines. */
export function collectGate1Errors(g1: Gate1CompileProof): string[] {
  const out: string[] = [];
  if (g1.parseError) out.push(`Parse error: ${g1.parseError}`);
  for (const v of g1.legacyUdmViolations) out.push(v);
  for (const s of g1.semanticErrors) out.push(s);
  for (const uid of g1.invalidClassUids) {
    out.push(`Invalid OCSF 1.10 class_uid: ${uid}`);
  }
  for (const u of g1.unknownFields) {
    const sug = u.suggestions.length > 0 ? ` (did you mean: ${u.suggestions.join(', ')})` : '';
    out.push(`Unknown OCSF 1.10 field \`${u.field}\`${sug}`);
  }
  return out;
}

/** True when all deterministic proof gates (1, 2, 3) passed. */
export function allProofGatesPassed(record: ConvertedRuleRecordResponse): boolean {
  const b = record.outcome.proofBundle;
  return b.gate1Compile.passed && b.gate2Positive.passed && b.gate3Negative.passed;
}

/**
 * Rules that pass all gates and aren't flagged `needs_review` are directly
 * importable; rules flagged `needs_review` or failing a gate require explicit
 * operator acknowledgment (sent as `allowNeedsReview: true` on import).
 */
export function needsOperatorAcknowledgment(record: ConvertedRuleRecordResponse): boolean {
  return (
    !allProofGatesPassed(record) ||
    record.outcome.classification === 'needs_review' ||
    record.outcome.classification === 'pending'
  );
}

export function isRuleImportEligible(
  record: ConvertedRuleRecordResponse,
  acknowledgedConversionIds: ReadonlySet<string>,
): boolean {
  if (!needsOperatorAcknowledgment(record)) return true;
  return acknowledgedConversionIds.has(record.conversionId);
}

/** Build a case-insensitive lookup map from `sourceKey` → onboarding item. */
export function buildSourceTelemetryIndex(
  items: readonly SourceOnboardingItem[] | undefined,
): Map<string, SourceOnboardingItem> {
  const index = new Map<string, SourceOnboardingItem>();
  for (const item of items ?? []) {
    index.set(item.sourceKey.toLowerCase(), item);
  }
  return index;
}

export function resolveRequiredSourceState(
  sourceKey: string,
  index: ReadonlyMap<string, SourceOnboardingItem>,
): TelemetryFlowState {
  return index.get(sourceKey.toLowerCase())?.telemetry.state ?? 'missing';
}

// SPDX-License-Identifier: AGPL-3.0-or-later

import type { StatusTone } from '@/components/ui/status-text';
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
  tone: StatusTone;
  badgeClass: string;
  description: string;
}

export const FIDELITY_META: Readonly<Record<ConversionClassification, FidelityPresentation>> = {
  verified_exact: {
    label: 'Verified Exact',
    shortLabel: 'Verified Exact',
    tone: 'success',
    badgeClass: 'border-success/30 bg-success/10 text-success',
    description: '1:1 semantic parity with original vendor rule; all checks passed cleanly.',
  },
  adapted_with_notes: {
    label: 'Adapted',
    shortLabel: 'Adapted',
    tone: 'warning',
    badgeClass: 'border-warning/30 bg-warning/10 text-warning',
    description: 'Passed verification checks with documented OCSF 1.10 / nPL translation notes.',
  },
  needs_review: {
    label: 'Needs Review',
    shortLabel: 'Needs Review',
    tone: 'danger',
    badgeClass: 'border-destructive/30 bg-destructive/10 text-destructive',
    description: 'Requires analyst review or nPL edit before importing into nano.',
  },
  pending: {
    label: 'Pending',
    shortLabel: 'Pending',
    tone: 'neutral',
    badgeClass: 'border-border bg-muted/40 text-muted-foreground',
    description: 'Awaiting conversion and verification checks.',
  },
};

export function fidelityMeta(classification: ConversionClassification): FidelityPresentation {
  return FIDELITY_META[classification] ?? FIDELITY_META.needs_review;
}

export interface TelemetryStatusPresentation {
  label: string;
  shortLabel: string;
  tone: StatusTone;
  dotClass: string;
  badgeClass: string;
}

export const TELEMETRY_STATUS_META: Readonly<Record<TelemetryFlowState, TelemetryStatusPresentation>> = {
  flowing: {
    label: 'Flowing',
    shortLabel: 'Flowing',
    tone: 'success',
    dotClass: 'bg-success',
    badgeClass: 'border-success/30 bg-success/10 text-success',
  },
  receiving_unparsed: {
    label: 'Unparsed',
    shortLabel: 'Unparsed',
    tone: 'warning',
    dotClass: 'bg-warning',
    badgeClass: 'border-warning/30 bg-warning/10 text-warning',
  },
  stale: {
    label: 'Stale / Quiet',
    shortLabel: 'Stale',
    tone: 'warning',
    dotClass: 'bg-warning',
    badgeClass: 'border-warning/30 bg-warning/10 text-warning',
  },
  missing: {
    label: 'Missing',
    shortLabel: 'Missing',
    tone: 'danger',
    dotClass: 'bg-destructive',
    badgeClass: 'border-destructive/30 bg-destructive/10 text-destructive',
  },
};

export function telemetryStatusMeta(state: TelemetryFlowState): TelemetryStatusPresentation {
  return TELEMETRY_STATUS_META[state] ?? TELEMETRY_STATUS_META.missing;
}

export function severityBadgeClass(severity: string | null | undefined): string {
  switch ((severity ?? '').toLowerCase()) {
    case 'critical':
      return 'border-destructive/30 bg-destructive/10 text-destructive';
    case 'high':
      return 'border-warning/30 bg-warning/10 text-warning';
    case 'medium':
      return 'border-warning/25 bg-warning/10 text-warning';
    case 'low':
      return 'border-primary/30 bg-primary/10 text-primary';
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

export type WizardStep = 'vendor' | 'connect' | 'rules' | 'review' | 'tracker';

export const WIZARD_STEP_ORDER: readonly WizardStep[] = [
  'vendor',
  'connect',
  'rules',
  'review',
  'tracker',
];

export type ReviewBucket = 'check' | 'ready' | 'failed';

export function classifyReviewBucket(
  record: ConvertedRuleRecordResponse,
  acceptedIds: ReadonlySet<string>,
  nplOverrides: Readonly<Record<string, string>>,
): ReviewBucket {
  const { outcome } = record;
  const g1Passed = outcome.proofBundle.gate1Compile.passed;
  const hasOverride = Boolean(nplOverrides[record.conversionId]?.trim());

  if (!g1Passed && !hasOverride) {
    return 'failed';
  }
  if (outcome.classification === 'verified_exact' && allProofGatesPassed(record)) {
    return 'ready';
  }
  if (acceptedIds.has(record.conversionId)) {
    return 'ready';
  }
  return 'check';
}

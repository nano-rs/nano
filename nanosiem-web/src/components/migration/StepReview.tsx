// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useMemo, useState, type RefObject } from 'react';
import { Link } from 'react-router-dom';
import { ChevronDown, Eye, RefreshCw } from 'lucide-react';
import type {
  ConvertedRuleRecordResponse,
  PulledRuleItem,
  VendorKind,
} from '@/lib/api';
import { allProofGatesPassed, collectGate1Errors, summarizeFixtures } from './types';
import { getVendorUiMeta, pluralize } from './vendor-catalog';
import { Button } from '@/components/ui/button';
import { Term } from '@/components/ui/term';
import { cn } from '@/lib/utils';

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

export interface StepReviewProps {
  vendor: VendorKind;
  selectedPulledRules: readonly PulledRuleItem[];
  pulledByConversionId: ReadonlyMap<string, PulledRuleItem>;
  conversionResults: readonly ConvertedRuleRecordResponse[];
  converting: boolean;
  converted: boolean;
  convertError: string | null;
  byoAiRequired: boolean;
  canConfigureAiSettings: boolean;
  acceptedIds: ReadonlySet<string>;
  nplOverrides: Readonly<Record<string, string>>;
  importError: string | null;
  headingRef: RefObject<HTMLHeadingElement | null>;
  motionClass: string;
  onAcceptRule: (conversionId: string, nextOpenId: string | null) => void;
  onInspectRule: (conversionId: string) => void;
  onRetryConvert: (overrideUseAi?: boolean) => void;
}

function buildPlainLanguageNote(record: ConvertedRuleRecordResponse): string {
  const { outcome } = record;
  if (outcome.adaptationNotes.length > 0) {
    return outcome.adaptationNotes.join(' ');
  }
  const g1Errors = collectGate1Errors(outcome.proofBundle.gate1Compile);
  if (g1Errors.length > 0) {
    return g1Errors.join('. ');
  }
  if (outcome.proofBundle.gate2Positive.failureReason) {
    return outcome.proofBundle.gate2Positive.failureReason;
  }
  if (outcome.proofBundle.gate3Negative.failureReason) {
    return outcome.proofBundle.gate3Negative.failureReason;
  }
  return '';
}

function buildCheckSummaryLine(record: ConvertedRuleRecordResponse): {
  text: string;
  toneClass: string;
} {
  const { proofBundle } = record.outcome;
  if (!proofBundle.gate1Compile.passed) {
    return {
      text: 'Could not compile into valid OCSF 1.10 nPL. You can inspect and edit it before importing.',
      toneClass: 'text-destructive',
    };
  }
  const pos = summarizeFixtures(
    proofBundle.gate2Positive.fixtures,
    proofBundle.gate2Positive.passed,
  );
  const neg = summarizeFixtures(
    proofBundle.gate3Negative.fixtures,
    proofBundle.gate3Negative.passed,
  );
  if (allProofGatesPassed(record)) {
    const benignCount = neg.total > 0 ? neg.total : 1;
    return {
      text: `It compiles, caught the test attack, and ignored ${benignCount} harmless ${benignCount === 1 ? 'sample' : 'samples'}.`,
      toneClass: 'text-success',
    };
  }
  return {
    text: `It compiles. Attack checks: ${pos.passed}/${pos.total} matched. Benign checks: ${neg.passed}/${neg.total} quiet.`,
    toneClass: 'text-warning',
  };
}

export function StepReview({
  vendor,
  selectedPulledRules,
  pulledByConversionId,
  conversionResults,
  converting,
  converted,
  convertError,
  byoAiRequired,
  canConfigureAiSettings,
  acceptedIds,
  nplOverrides,
  importError,
  headingRef,
  motionClass,
  onAcceptRule,
  onInspectRule,
  onRetryConvert,
}: StepReviewProps) {
  const vendorMeta = getVendorUiMeta(vendor);

  const [openId, setOpenId] = useState<string | null>(null);
  const [progressIdx, setProgressIdx] = useState(0);

  // Animate step-by-step progress across rule names while real conversion API runs.
  useEffect(() => {
    if (!converting) {
      setProgressIdx(0);
      return;
    }
    const total = Math.max(1, selectedPulledRules.length);
    setProgressIdx(1);
    const id = window.setInterval(() => {
      setProgressIdx((prev) => (prev < total ? prev + 1 : prev));
    }, 320);
    return () => window.clearInterval(id);
  }, [converting, selectedPulledRules.length]);

  const { checkItems, readyItems, failedItems } = useMemo(() => {
    const check: ConvertedRuleRecordResponse[] = [];
    const ready: ConvertedRuleRecordResponse[] = [];
    const failed: ConvertedRuleRecordResponse[] = [];
    for (const rec of conversionResults) {
      const bucket = classifyReviewBucket(rec, acceptedIds, nplOverrides);
      if (bucket === 'check') check.push(rec);
      else if (bucket === 'ready') ready.push(rec);
      else failed.push(rec);
    }
    return { checkItems: check, readyItems: ready, failedItems: failed };
  }, [conversionResults, acceptedIds, nplOverrides]);

  // Auto-open the first rule in "Check these" when conversion results arrive.
  useEffect(() => {
    if (!converted) {
      setOpenId(null);
      return;
    }
    setOpenId((prev) => {
      if (prev && conversionResults.some((r) => r.conversionId === prev)) {
        return prev;
      }
      return checkItems[0]?.conversionId ?? null;
    });
  }, [converted, conversionResults, checkItems]);

  const reviewTitle = converting
    ? 'Converting your rules'
    : byoAiRequired
      ? 'Choose how to convert'
      : convertError
        ? 'Conversion could not finish'
        : checkItems.length === 1
          ? 'One rule needs your eye'
          : checkItems.length > 1
            ? `${checkItems.length} rules need your eye`
            : readyItems.length > 0
              ? 'Ready to import'
              : 'Nothing to import yet';

  const reviewSub = converting
    ? "Each one is translated to nPL, then tested. You'll see anything that changed."
    : converted
      ? 'We tested each rule against a sample attack and normal activity.'
      : 'You can switch to the built-in translator or retry below.';

  const groups = [
    {
      key: 'check' as const,
      title: checkItems.length === 1 ? 'Check this one' : `Check these ${checkItems.length}`,
      colorClass: 'text-warning',
      items: checkItems,
    },
    {
      key: 'ready' as const,
      title: `${readyItems.length} ready to import`,
      colorClass: 'text-success',
      items: readyItems,
    },
    {
      key: 'failed' as const,
      title: `${pluralize(failedItems.length, 'rule')} we couldn't convert`,
      colorClass: 'text-destructive',
      items: failedItems,
    },
  ].filter((g) => g.items.length > 0);

  const totalCount = Math.max(1, selectedPulledRules.length);
  const progressPct = Math.min(95, Math.round((100 * Math.max(1, progressIdx)) / totalCount));
  const activeRuleName =
    selectedPulledRules[Math.max(0, Math.min(progressIdx - 1, selectedPulledRules.length - 1))]
      ?.name ?? 'Translating rules';

  return (
    <section
      className={cn(
        'w-full max-w-[1008px] mx-auto px-4 sm:px-6 pt-8 sm:pt-12 pb-12 flex-1',
        motionClass,
      )}
      data-testid="wizard-step-review"
    >
      <h1
        ref={headingRef}
        tabIndex={-1}
        className="text-[26px] sm:text-[32px] font-semibold tracking-tight leading-[1.2] text-foreground focus:outline-none"
      >
        {reviewTitle}
      </h1>
      <p className="mt-2 mb-7 text-[14px] text-muted-foreground">{reviewSub}</p>

      {converting && (
        <div role="status" data-testid="conversion-progress" className="space-y-3">
          <div className="h-2 rounded-full bg-muted overflow-hidden">
            <div
              className="h-2 rounded-full bg-primary transition-[width] duration-300"
              style={{ width: `${progressPct}%` }}
            />
          </div>
          <div className="flex items-center justify-between gap-4 text-[13px]">
            <span className="text-foreground truncate">{activeRuleName}</span>
            <span className="text-muted-foreground font-mono text-[12px] tabular-nums shrink-0">
              {Math.min(progressIdx, totalCount)} of {totalCount}
            </span>
          </div>
        </div>
      )}

      {!converting && byoAiRequired && (
        <div
          role="alert"
          data-testid="byo-ai-required-banner"
          className="rounded-lg border border-warning/40 bg-warning/10 p-4 text-[13px] flex flex-wrap items-center justify-between gap-3"
        >
          <div className="space-y-1 max-w-[60ch]">
            <div className="font-medium text-foreground">
              AI-assisted rule migration requires a BYO AI provider
            </div>
            <p className="text-[12.5px] text-muted-foreground">
              Included pivt (AI) covers query and parser assistance only. Configure a BYO AI provider
              {canConfigureAiSettings ? (
                <>
                  {' '}
                  in{' '}
                  <Link to="/settings/ai" className="text-primary underline">
                    Settings → AI &amp; pivt
                  </Link>
                </>
              ) : null}{' '}
              or run the built-in deterministic <Term id="ocsf">OCSF</Term> 1.10 translator now.
            </p>
          </div>
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={() => onRetryConvert(false)}
            data-testid="fallback-deterministic-convert-btn"
          >
            Convert deterministically
          </Button>
        </div>
      )}

      {!converting && !byoAiRequired && convertError && (
        <div
          role="alert"
          data-testid="convert-error-banner"
          className="rounded-lg border border-destructive/40 bg-destructive/5 p-4 flex flex-wrap items-center justify-between gap-3"
        >
          <div className="text-[13px] text-destructive">{convertError}</div>
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={() => onRetryConvert()}
          >
            <RefreshCw className="w-3.5 h-3.5" strokeWidth={1.5} />
            Try again
          </Button>
        </div>
      )}

      {importError && (
        <div
          role="alert"
          data-testid="import-error-banner"
          className="mb-5 rounded-md border border-destructive/40 bg-destructive/5 px-3.5 py-2.5 text-[12.5px] text-destructive"
        >
          {importError}
        </div>
      )}

      {!converting && converted && (
        <div className="space-y-8" data-testid="review-groups">
          {groups.map((group) => (
            <div key={group.key} data-testid={`review-group-${group.key}`}>
              <h2 className={cn('text-[14px] font-semibold mb-3', group.colorClass)}>
                {group.title}
              </h2>

              <div className="rounded-lg border border-border bg-card overflow-hidden divide-y divide-border">
                {group.items.map((record) => {
                  const { outcome } = record;
                  const isOpen = openId === record.conversionId;
                  const pulled = pulledByConversionId.get(record.conversionId);
                  const effectiveNpl = nplOverrides[record.conversionId] ?? outcome.convertedNpl;
                  const hasOverride = Boolean(nplOverrides[record.conversionId]);
                  const note = buildPlainLanguageNote(record);
                  const checkSummary = buildCheckSummaryLine(record);

                  const statusLabel =
                    group.key === 'failed'
                      ? 'Will be left out'
                      : group.key === 'ready'
                        ? 'Passed all checks'
                        : outcome.classification === 'adapted_with_notes'
                          ? 'Slightly different'
                          : 'Needs review';

                  return (
                    <div
                      key={record.conversionId}
                      data-testid={`review-row-${outcome.vendorRuleId}`}
                    >
                      <button
                        type="button"
                        aria-expanded={isOpen}
                        onClick={() =>
                          setOpenId((prev) =>
                            prev === record.conversionId ? null : record.conversionId,
                          )
                        }
                        className="w-full min-h-[52px] px-5 py-2.5 flex items-center gap-4 text-left hover:bg-muted/25 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
                      >
                        <span className="flex-1 text-[13.5px] font-medium text-foreground">
                          {outcome.title}
                          {hasOverride && (
                            <span className="ml-2 text-[11px] font-normal text-primary">
                              Edited nPL
                            </span>
                          )}
                        </span>
                        <span className="text-[12.5px] text-muted-foreground shrink-0">
                          {statusLabel}
                        </span>
                        <ChevronDown
                          className={cn(
                            'w-4 h-4 text-muted-foreground shrink-0 transition-transform duration-200',
                            isOpen && 'rotate-180',
                          )}
                          strokeWidth={1.5}
                          aria-hidden="true"
                        />
                      </button>

                      {isOpen && (
                        <div className="px-5 pt-1 pb-5 space-y-4">
                          {note && (
                            <p className="text-[13px] leading-relaxed text-foreground max-w-[68ch]">
                              {note}
                            </p>
                          )}

                          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3.5">
                            <div>
                              <div className="text-[12px] text-muted-foreground mb-1.5">
                                In {vendorMeta.shortName} ({vendorMeta.langLabel})
                              </div>
                              <pre className="m-0 p-3.5 min-h-[104px] rounded-md border border-border bg-background font-mono text-[12px] leading-relaxed whitespace-pre-wrap break-words text-muted-foreground">
                                {pulled?.rawRule ?? '(original rule unavailable)'}
                              </pre>
                            </div>

                            {effectiveNpl && group.key !== 'failed' && (
                              <div>
                                <div className="text-[12px] text-muted-foreground mb-1.5">
                                  In nano (<Term id="npl">nPL</Term>)
                                </div>
                                <pre className="m-0 p-3.5 min-h-[104px] rounded-md border border-border bg-background font-mono text-[12px] leading-relaxed whitespace-pre-wrap break-words text-foreground">
                                  {effectiveNpl}
                                </pre>
                              </div>
                            )}
                          </div>

                          <p className={cn('text-[12.5px]', checkSummary.toneClass)}>
                            {checkSummary.text}
                          </p>

                          <div className="flex flex-wrap items-center gap-2.5 pt-1">
                            {group.key === 'check' && (
                              <Button
                                type="button"
                                variant="outline"
                                className="min-h-[40px] px-4 text-[13px] font-medium"
                                data-testid={`accept-rule-btn-${outcome.vendorRuleId}`}
                                onClick={() => {
                                  const nextCheck = checkItems.find(
                                    (x) => x.conversionId !== record.conversionId,
                                  );
                                  onAcceptRule(
                                    record.conversionId,
                                    nextCheck ? nextCheck.conversionId : null,
                                  );
                                  setOpenId(nextCheck ? nextCheck.conversionId : null);
                                }}
                              >
                                Looks right, include it
                              </Button>
                            )}

                            <Button
                              type="button"
                              variant={group.key === 'check' ? 'ghost' : 'outline'}
                              size="sm"
                              className="min-h-[38px] px-3 text-[12.5px]"
                              data-testid={`inspect-proof-btn-${outcome.vendorRuleId}`}
                              onClick={() => onInspectRule(record.conversionId)}
                            >
                              <Eye className="w-3.5 h-3.5" strokeWidth={1.5} aria-hidden="true" />
                              {group.key === 'check'
                                ? 'Inspect proof & edit nPL'
                                : group.key === 'failed'
                                  ? 'Inspect & repair'
                                  : 'Inspect proof'}
                            </Button>
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}

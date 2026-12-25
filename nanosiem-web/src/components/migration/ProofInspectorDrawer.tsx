// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Check,
  ChevronDown,
  ChevronRight,
  RefreshCw,
  RotateCcw,
  X,
} from 'lucide-react';
import {
  formatOcsfClass,
  type ConvertedRuleRecordResponse,
  type PulledRuleItem,
  type SourceOnboardingItem,
  type SyntheticFixtureCase,
} from '@/lib/api';
import {
  allProofGatesPassed,
  collectGate1Errors,
  fidelityMeta,
  needsOperatorAcknowledgment,
  resolveRequiredSourceState,
  summarizeFixtures,
  telemetryStatusMeta,
} from './types';
import { DetailSheet, useDetailSheet } from '@/components/ui/detail-sheet';
import { CodeBlock, type CodeBlockLanguage } from '@/components/ui/code-block';
import { detectCodeLanguage } from '@/lib/code-highlight';
import { SectionLabel } from '@/components/ui/section-label';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Term } from '@/components/ui/term';
import { Textarea } from '@/components/ui/textarea';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { cn } from '@/lib/utils';

export interface ProofInspectorDrawerProps {
  record: ConvertedRuleRecordResponse | null;
  pulledRule: PulledRuleItem | null;
  nplOverride: string | undefined;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  sourceTelemetryIndex: ReadonlyMap<string, SourceOnboardingItem>;
  acknowledged: boolean;
  onToggleAcknowledge: (conversionId: string) => void;
  onSaveNplOverride: (conversionId: string, npl: string | undefined) => void;
  onRerunConversion: (conversionId: string) => void;
  rerunning: boolean;
}

function DrawerDoneButton() {
  const { requestClose } = useDetailSheet();
  return (
    <Button
      type="button"
      size="sm"
      variant="outline"
      className="h-8 px-3 text-[12px]"
      onClick={requestClose}
    >
      Done
    </Button>
  );
}

function SyntheticFixtureRow({
  fixture,
  index,
  kind,
}: {
  fixture: SyntheticFixtureCase;
  index: number;
  kind: 'attack' | 'benign';
}) {
  const [expanded, setExpanded] = useState(false);
  const passed = fixture.actualMatch === fixture.expectedMatch;
  const caseKey = `${kind}_${index + 1}`;

  return (
    <div
      data-testid={`synthetic-case-${caseKey}`}
      className="border-t border-border/60 first:border-t-0"
    >
      <button
        type="button"
        aria-expanded={expanded}
        onClick={() => setExpanded((prev) => !prev)}
        className="w-full flex items-center gap-2.5 px-3 py-2 text-left hover:bg-muted/30 transition-colors"
      >
        {expanded ? (
          <ChevronDown className="w-3.5 h-3.5 text-muted-foreground shrink-0" strokeWidth={1.5} />
        ) : (
          <ChevronRight className="w-3.5 h-3.5 text-muted-foreground shrink-0" strokeWidth={1.5} />
        )}
        <span className="font-mono text-[11px] text-muted-foreground shrink-0">
          {fixture.label}
        </span>
        <span className="text-[12px] text-foreground/90 flex-1 truncate">
          {fixture.rationale}
        </span>
        <span
          className={cn(
            'shrink-0 font-mono text-[11px]',
            passed ? 'text-muted-foreground' : 'text-destructive font-medium',
          )}
        >
          {kind === 'attack'
            ? fixture.actualMatch
              ? 'Matched'
              : 'Missed'
            : fixture.actualMatch
              ? 'False positive'
              : 'Ignored'}
        </span>
      </button>

      {expanded && (
        <div
          data-testid={`synthetic-case-payload-${caseKey}`}
          className="px-3 pb-3 pt-1 space-y-2 bg-muted/15"
        >
          <div className="flex flex-wrap gap-x-4 gap-y-1 font-mono text-[10.5px] text-muted-foreground">
            <span>expected: {String(fixture.expectedMatch)}</span>
            <span>actual: {String(fixture.actualMatch)}</span>
            <span>
              {fixture.events.length} {fixture.events.length === 1 ? 'event' : 'events'}
            </span>
          </div>
          <CodeBlock language="json" value={fixture.events} copyable maxHeightClassName="max-h-56" />
        </div>
      )}
    </div>
  );
}

export function ProofInspectorDrawer({
  record,
  pulledRule,
  nplOverride,
  open,
  onOpenChange,
  sourceTelemetryIndex,
  acknowledged,
  onToggleAcknowledge,
  onSaveNplOverride,
  onRerunConversion,
  rerunning,
}: ProofInspectorDrawerProps) {
  const outcome = record?.outcome ?? null;
  const baselineNpl = nplOverride ?? outcome?.convertedNpl ?? '';
  const [editedNpl, setEditedNpl] = useState(baselineNpl);
  const [openGate, setOpenGate] = useState<'g2' | 'g3' | null>(null);
  const [detailsOpen, setDetailsOpen] = useState(false);

  useEffect(() => {
    setEditedNpl(nplOverride ?? outcome?.convertedNpl ?? '');
    if (outcome) {
      if (!outcome.proofBundle.gate2Positive.passed) {
        setOpenGate('g2');
      } else if (!outcome.proofBundle.gate3Negative.passed) {
        setOpenGate('g3');
      } else {
        setOpenGate(null);
      }
    } else {
      setOpenGate(null);
    }
    setDetailsOpen(false);
  }, [record?.conversionId, nplOverride, outcome]);

  const unsavedEdit = Boolean(record && editedNpl !== baselineNpl);
  const fid = outcome ? fidelityMeta(outcome.classification) : null;
  const g1Errors = outcome ? collectGate1Errors(outcome.proofBundle.gate1Compile) : [];
  const posSummary = outcome
    ? summarizeFixtures(
        outcome.proofBundle.gate2Positive.fixtures,
        outcome.proofBundle.gate2Positive.passed,
      )
    : null;
  const negSummary = outcome
    ? summarizeFixtures(
        outcome.proofBundle.gate3Negative.fixtures,
        outcome.proofBundle.gate3Negative.passed,
      )
    : null;
  const gatesPassed = record ? allProofGatesPassed(record) : false;
  const requiresAck = record ? needsOperatorAcknowledgment(record) : false;

  const missingSources = (outcome?.requiredLogSources ?? []).filter(
    (src) => resolveRequiredSourceState(src, sourceTelemetryIndex) !== 'flowing',
  );

  return (
    <DetailSheet
      open={open && record !== null}
      onOpenChange={onOpenChange}
      size="xl"
      data-testid="proof-inspector-drawer"
      breadcrumb={['Ingestion', 'Migration', 'Inspect rule']}
      title={outcome?.title ?? 'Rule check'}
      meta={
        outcome ? (
          <>
            <span>{pulledRule?.format ?? outcome.vendor} to <Term id="npl">nPL</Term></span>
            <span>{outcome.detectionMode}</span>
            <span className="capitalize">{outcome.severity}</span>
          </>
        ) : undefined
      }
      actions={
        fid ? (
          <span
            data-testid="drawer-fidelity-badge"
            className={cn(
              'inline-flex items-center gap-1.5 text-[11.5px] font-medium',
              gatesPassed ? 'text-muted-foreground' : 'text-destructive',
            )}
          >
            <span
              className={cn(
                'h-1.5 w-1.5 rounded-full',
                gatesPassed ? 'bg-success' : 'bg-destructive',
              )}
              aria-hidden="true"
            />
            {fid.label}
          </span>
        ) : undefined
      }
      guardDirty={unsavedEdit}
      footer={
        record ? (
          <div className="flex w-full flex-wrap items-center justify-between gap-3">
            {requiresAck ? (
              <label className="inline-flex items-center gap-2 text-[12px] text-foreground cursor-pointer">
                <Checkbox
                  checked={acknowledged}
                  onCheckedChange={() => onToggleAcknowledge(record.conversionId)}
                />
                <span>Include this rule in staging import</span>
              </label>
            ) : (
              <span className="text-[12px] text-muted-foreground">
                Ready for staging import
              </span>
            )}
            <DrawerDoneButton />
          </div>
        ) : undefined
      }
    >
      {record && outcome && posSummary && negSummary && (
        <div className="space-y-6">
          {/* Plain-English Adaptation Notes (calm single-border card, only when present) */}
          {outcome.adaptationNotes.length > 0 && (
            <div className="rounded-md border border-border bg-muted/20 px-3.5 py-2.5 space-y-1">
              <div className="text-[11.5px] font-medium text-foreground">
                What changed during conversion
              </div>
              <ul className="space-y-1 text-[12px] text-muted-foreground leading-relaxed">
                {outcome.adaptationNotes.map((note, idx) => (
                  <li key={idx}>{note}</li>
                ))}
              </ul>
            </div>
          )}

          {/* Side-by-side Code: Original vs Editable nano nPL */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3.5">
            <div className="border border-border rounded-md bg-background flex flex-col overflow-hidden">
              <div className="flex items-center justify-between border-b border-border px-3 py-2 bg-muted/20">
                <SectionLabel as="div">Original ({pulledRule?.format ?? outcome.vendor})</SectionLabel>
              </div>
              <CodeBlock
                language={(() => {
                  const raw = pulledRule?.rawRule;
                  if (!raw) return 'text' as CodeBlockLanguage;
                  const fmt = (pulledRule?.format ?? '').toLowerCase();
                  if (fmt.includes('yaml') || fmt.includes('sigma')) return 'yaml';
                  if (fmt.includes('json')) return 'json';
                  if (fmt.includes('sql')) return 'sql';
                  return detectCodeLanguage(raw);
                })()}
                code={pulledRule?.rawRule ?? '(original rule unavailable)'}
                copyable={Boolean(pulledRule?.rawRule)}
                borderless
                maxHeightClassName="max-h-72"
                className="flex-1 min-h-[150px]"
                preClassName="h-full p-3 leading-relaxed"
                data-testid="drawer-original-query"
              />
            </div>

            <div className="border border-border rounded-md bg-background flex flex-col overflow-hidden">
              <div className="flex items-center justify-between gap-2 border-b border-border px-3 py-1.5 bg-muted/20">
                <SectionLabel as="div">nano (nPL)</SectionLabel>
                <div className="flex items-center gap-1.5">
                  {(unsavedEdit || nplOverride !== undefined) && (
                    <Button
                      type="button"
                      size="sm"
                      variant="ghost"
                      className="h-6 px-2 text-[11px] text-muted-foreground"
                      disabled={rerunning}
                      onClick={() => {
                        setEditedNpl(outcome.convertedNpl);
                        onSaveNplOverride(record.conversionId, undefined);
                      }}
                    >
                      <RotateCcw className="w-3 h-3 mr-1" strokeWidth={1.5} />
                      Reset
                    </Button>
                  )}
                  {unsavedEdit && (
                    <Button
                      type="button"
                      size="sm"
                      variant="secondary"
                      className="h-6 px-2 text-[11px]"
                      disabled={!editedNpl.trim()}
                      onClick={() =>
                        onSaveNplOverride(
                          record.conversionId,
                          editedNpl.trim() === outcome.convertedNpl.trim()
                            ? undefined
                            : editedNpl.trim(),
                        )
                      }
                      data-testid="apply-npl-override-btn"
                    >
                      Save edit
                    </Button>
                  )}
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    className="h-6 px-2 text-[11px]"
                    disabled={rerunning}
                    onClick={() => onRerunConversion(record.conversionId)}
                    data-testid="reverify-npl-btn"
                  >
                    {rerunning ? (
                      <LoadingIcon className="w-3 h-3 mr-1" />
                    ) : (
                      <RefreshCw className="w-3 h-3 mr-1" strokeWidth={1.5} />
                    )}
                    Re-check
                  </Button>
                </div>
              </div>
              <Textarea
                aria-label="Converted nano nPL"
                data-testid="drawer-converted-npl"
                spellCheck={false}
                value={editedNpl}
                onChange={(e) => setEditedNpl(e.target.value)}
                rows={7}
                className="flex-1 border-0 rounded-none focus-visible:ring-0 font-mono text-[11.5px] leading-relaxed min-h-[150px] resize-y bg-transparent"
              />
              {nplOverride !== undefined && (
                <div className="border-t border-border px-3 py-1.5 font-mono text-[10.5px] text-muted-foreground bg-muted/20">
                  Using your edited nPL on import.
                </div>
              )}
            </div>
          </div>

          {/* Calm, Unified Verification Checks List */}
          <section aria-labelledby="four-gate-proof-heading" className="space-y-2">
            <div className="flex items-center justify-between gap-2">
              <SectionLabel as="h3" id="four-gate-proof-heading">
                Checks
              </SectionLabel>
              <span className="font-mono text-[10.5px] text-muted-foreground">
                <Term id="ocsf">OCSF</Term> {outcome.proofBundle.ocsfVersion}
              </span>
            </div>

            <div className="border border-border rounded-md bg-card divide-y divide-border overflow-hidden">
              {/* Check 1: Compile & Schema */}
              <div data-testid="proof-gate-1" className="px-3.5 py-2.5 space-y-2">
                <div className="flex items-center justify-between gap-3">
                  <div className="flex items-center gap-2.5 text-[12.5px] text-foreground">
                    {outcome.proofBundle.gate1Compile.passed ? (
                      <Check className="w-3.5 h-3.5 text-success shrink-0" strokeWidth={2} aria-hidden="true" />
                    ) : (
                      <X className="w-3.5 h-3.5 text-destructive shrink-0" strokeWidth={2} aria-hidden="true" />
                    )}
                    <span>Compiles and matches OCSF schema</span>
                  </div>
                  <span
                    className={cn(
                      'font-mono text-[11px]',
                      outcome.proofBundle.gate1Compile.passed
                        ? 'text-muted-foreground'
                        : 'text-destructive font-medium',
                    )}
                  >
                    {outcome.proofBundle.gate1Compile.passed
                      ? outcome.proofBundle.gate1Compile.tier0Eligible
                        ? 'Passed · real-time'
                        : 'Passed · scheduled'
                      : 'Failed'}
                  </span>
                </div>
                {g1Errors.length > 0 && (
                  <ul className="pl-6 space-y-1 font-mono text-[11px] text-destructive">
                    {g1Errors.map((err, idx) => (
                      <li key={idx}>{err}</li>
                    ))}
                  </ul>
                )}
              </div>

              {/* Check 2: Test attack */}
              <div data-testid="proof-gate-2">
                <button
                  type="button"
                  aria-expanded={openGate === 'g2'}
                  onClick={() => setOpenGate((prev) => (prev === 'g2' ? null : 'g2'))}
                  className="w-full flex items-center justify-between gap-3 px-3.5 py-2.5 text-left hover:bg-muted/25 transition-colors"
                >
                  <div className="flex items-center gap-2.5 text-[12.5px] text-foreground">
                    {outcome.proofBundle.gate2Positive.passed ? (
                      <Check className="w-3.5 h-3.5 text-success shrink-0" strokeWidth={2} aria-hidden="true" />
                    ) : (
                      <X className="w-3.5 h-3.5 text-destructive shrink-0" strokeWidth={2} aria-hidden="true" />
                    )}
                    <span>Catches sample attack</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <span
                      className={cn(
                        'font-mono text-[11px] tabular-nums',
                        outcome.proofBundle.gate2Positive.passed
                          ? 'text-muted-foreground'
                          : 'text-destructive font-medium',
                      )}
                    >
                      {posSummary.passed}/{posSummary.total} matched
                    </span>
                    {openGate === 'g2' ? (
                      <ChevronDown className="w-3.5 h-3.5 text-muted-foreground" strokeWidth={1.5} />
                    ) : (
                      <ChevronRight className="w-3.5 h-3.5 text-muted-foreground" strokeWidth={1.5} />
                    )}
                  </div>
                </button>
                {openGate === 'g2' && (
                  <div className="border-t border-border/70 bg-background/60 px-2.5 py-1.5 space-y-1.5">
                    {outcome.proofBundle.gate2Positive.failureReason && (
                      <p className="px-2 py-1 font-mono text-[11px] text-destructive">
                        {outcome.proofBundle.gate2Positive.failureReason}
                      </p>
                    )}
                    {outcome.proofBundle.gate2Positive.fixtures.length > 0 ? (
                      <div>
                        {outcome.proofBundle.gate2Positive.fixtures.map((fx, idx) => (
                          <SyntheticFixtureRow
                            key={`${fx.label}-${idx}`}
                            fixture={fx}
                            index={idx}
                            kind="attack"
                          />
                        ))}
                      </div>
                    ) : (
                      <p className="px-2 py-1.5 font-mono text-[11px] text-muted-foreground">
                        No sample attack events generated.
                      </p>
                    )}
                  </div>
                )}
              </div>

              {/* Check 3: Harmless samples */}
              <div data-testid="proof-gate-3">
                <button
                  type="button"
                  aria-expanded={openGate === 'g3'}
                  onClick={() => setOpenGate((prev) => (prev === 'g3' ? null : 'g3'))}
                  className="w-full flex items-center justify-between gap-3 px-3.5 py-2.5 text-left hover:bg-muted/25 transition-colors"
                >
                  <div className="flex items-center gap-2.5 text-[12.5px] text-foreground">
                    {outcome.proofBundle.gate3Negative.passed ? (
                      <Check className="w-3.5 h-3.5 text-success shrink-0" strokeWidth={2} aria-hidden="true" />
                    ) : (
                      <X className="w-3.5 h-3.5 text-destructive shrink-0" strokeWidth={2} aria-hidden="true" />
                    )}
                    <span>Ignores harmless activity</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <span
                      className={cn(
                        'font-mono text-[11px] tabular-nums',
                        outcome.proofBundle.gate3Negative.passed
                          ? 'text-muted-foreground'
                          : 'text-destructive font-medium',
                      )}
                    >
                      {negSummary.passed}/{negSummary.total} ignored
                    </span>
                    {openGate === 'g3' ? (
                      <ChevronDown className="w-3.5 h-3.5 text-muted-foreground" strokeWidth={1.5} />
                    ) : (
                      <ChevronRight className="w-3.5 h-3.5 text-muted-foreground" strokeWidth={1.5} />
                    )}
                  </div>
                </button>
                {openGate === 'g3' && (
                  <div className="border-t border-border/70 bg-background/60 px-2.5 py-1.5 space-y-1.5">
                    {outcome.proofBundle.gate3Negative.failureReason && (
                      <p className="px-2 py-1 font-mono text-[11px] text-destructive">
                        {outcome.proofBundle.gate3Negative.failureReason}
                      </p>
                    )}
                    {outcome.proofBundle.gate3Negative.fixtures.length > 0 ? (
                      <div>
                        {outcome.proofBundle.gate3Negative.fixtures.map((fx, idx) => (
                          <SyntheticFixtureRow
                            key={`${fx.label}-${idx}`}
                            fixture={fx}
                            index={idx}
                            kind="benign"
                          />
                        ))}
                      </div>
                    ) : (
                      <p className="px-2 py-1.5 font-mono text-[11px] text-muted-foreground">
                        No harmless samples generated.
                      </p>
                    )}
                  </div>
                )}
              </div>
            </div>
          </section>

          {/* Compact Collapsible Metadata, Log Sources & Repair History */}
          <div data-testid="proof-gate-4" className="border border-border rounded-md bg-card/50">
            <button
              type="button"
              aria-expanded={detailsOpen}
              onClick={() => setDetailsOpen((prev) => !prev)}
              className="w-full flex items-center justify-between gap-3 px-3.5 py-2.5 text-left hover:bg-muted/25 transition-colors"
            >
              <div className="flex items-center gap-2 text-[12px] text-muted-foreground">
                {detailsOpen ? (
                  <ChevronDown className="w-3.5 h-3.5 shrink-0" strokeWidth={1.5} />
                ) : (
                  <ChevronRight className="w-3.5 h-3.5 shrink-0" strokeWidth={1.5} />
                )}
                <span>Log sources and technical details</span>
              </div>
              <span className="font-mono text-[11px] text-muted-foreground">
                {missingSources.length > 0
                  ? `${missingSources.length} source${missingSources.length === 1 ? '' : 's'} not connected`
                  : outcome.requiredLogSources.length > 0
                    ? `${outcome.requiredLogSources.length} source${outcome.requiredLogSources.length === 1 ? '' : 's'} flowing`
                    : `${outcome.proofBundle.gate4Cegis.roundsExecuted} repair pass${outcome.proofBundle.gate4Cegis.roundsExecuted === 1 ? '' : 'es'}`}
              </span>
            </button>

            {detailsOpen && (
              <div className="border-t border-border px-3.5 py-3 space-y-3 text-[11.5px]">
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <div className="space-y-1">
                    <SectionLabel as="div">Log sources</SectionLabel>
                    <div className="flex flex-wrap gap-x-3 gap-y-1.5">
                      {outcome.requiredLogSources.length > 0 ? (
                        outcome.requiredLogSources.map((srcKey) => {
                          const state = resolveRequiredSourceState(srcKey, sourceTelemetryIndex);
                          const meta = telemetryStatusMeta(state);
                          return (
                            <span key={srcKey} className="inline-flex items-center gap-1.5">
                              <span className="font-mono text-[11px] text-foreground">{srcKey}</span>
                              <span className="text-[11px] text-muted-foreground">
                                ({meta.label.toLowerCase()})
                              </span>
                              {state !== 'flowing' && (
                                <Link
                                  to={`/ingestion/log-sources/new?source=${encodeURIComponent(srcKey)}`}
                                  className="text-primary hover:underline text-[11px]"
                                >
                                  Connect
                                </Link>
                              )}
                            </span>
                          );
                        })
                      ) : (
                        <span className="font-mono text-[11px] text-muted-foreground">-</span>
                      )}
                    </div>
                  </div>

                  <div className="space-y-1">
                    <SectionLabel as="div">OCSF classes</SectionLabel>
                    <div className="flex flex-wrap gap-x-2.5 gap-y-1 font-mono text-[11px] text-muted-foreground">
                      {outcome.requiredOcsfClasses.length > 0 ? (
                        outcome.requiredOcsfClasses.map((cls) => (
                          <span key={cls}>{formatOcsfClass(cls)}</span>
                        ))
                      ) : (
                        <span>-</span>
                      )}
                    </div>
                  </div>
                </div>

                <div className="border-t border-border/70 pt-2.5 flex flex-wrap items-center justify-between gap-2 font-mono text-[10.5px] text-muted-foreground">
                  <span>
                    Rule ID: {outcome.vendorRuleId} · Engine: {outcome.proofBundle.converterEngine}
                  </span>
                  <span>
                    {outcome.proofBundle.gate4Cegis.roundsExecuted} /{' '}
                    {outcome.proofBundle.gate4Cegis.maxRounds} pass
                    {outcome.proofBundle.gate4Cegis.roundsExecuted === 1 ? '' : 'es'}
                    {outcome.proofBundle.gate4Cegis.repaired ? ' (auto-repaired)' : ''}
                  </span>
                </div>

                {outcome.proofBundle.gate4Cegis.history.length > 0 && (
                  <div className="space-y-1 font-mono text-[10.5px] text-muted-foreground">
                    {outcome.proofBundle.gate4Cegis.history.map((round) => (
                      <div key={round.round} className="flex flex-wrap items-center gap-2">
                        <span className="text-foreground">Pass {round.round}</span>
                        <span>({round.repairSource})</span>
                        <span>
                          Compile:{round.gate1Passed ? 'ok' : 'fail'} · Attack:
                          {round.gate2Passed ? 'ok' : 'fail'} · Harmless:
                          {round.gate3Passed ? 'ok' : 'fail'}
                        </span>
                        {round.errors.length > 0 && (
                          <span className="text-destructive truncate max-w-[420px]">
                            {round.errors[0]}
                          </span>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </DetailSheet>
  );
}

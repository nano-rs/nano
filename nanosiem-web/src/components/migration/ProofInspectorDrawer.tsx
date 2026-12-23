// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Plus,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  XCircle,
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
  severityBadgeClass,
  summarizeFixtures,
  telemetryStatusMeta,
} from './types';
import { DetailSheet, useDetailSheet } from '@/components/ui/detail-sheet';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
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
      className="h-7 text-[11.5px]"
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
      className="border border-border rounded-sm bg-background"
    >
      <button
        type="button"
        aria-expanded={expanded}
        onClick={() => setExpanded((prev) => !prev)}
        className="w-full flex items-center gap-2 px-2.5 py-1.5 text-left hover:bg-muted/25 transition-colors"
      >
        {expanded ? (
          <ChevronDown className="w-3.5 h-3.5 text-muted-foreground shrink-0" strokeWidth={1.5} />
        ) : (
          <ChevronRight className="w-3.5 h-3.5 text-muted-foreground shrink-0" strokeWidth={1.5} />
        )}
        {passed ? (
          <CheckCircle2
            className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 shrink-0"
            strokeWidth={1.5}
            aria-hidden="true"
          />
        ) : (
          <XCircle
            className="w-3.5 h-3.5 text-red-600 dark:text-red-400 shrink-0"
            strokeWidth={1.5}
            aria-hidden="true"
          />
        )}
        <span className="font-mono text-[10.5px] text-muted-foreground shrink-0">
          {fixture.label}
        </span>
        <span className="text-[11.5px] text-foreground flex-1 truncate">
          {fixture.rationale}
        </span>
        <span
          className={cn(
            'font-mono text-[10px] shrink-0 px-1.5 py-px rounded-sm border',
            passed
              ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400'
              : 'border-red-500/30 bg-red-500/10 text-red-600 dark:text-red-400',
          )}
        >
          {kind === 'attack'
            ? fixture.actualMatch
              ? 'FIRED'
              : 'MISSED'
            : fixture.actualMatch
              ? 'FALSE POSITIVE'
              : '0 FP'}
        </span>
      </button>

      {expanded && (
        <div
          data-testid={`synthetic-case-payload-${caseKey}`}
          className="border-t border-border px-3 py-2 space-y-2 bg-muted/15"
        >
          <div className="font-mono text-[10px] text-muted-foreground flex flex-wrap gap-x-4 gap-y-1">
            <span>Expected match: {String(fixture.expectedMatch)}</span>
            <span>Actual match: {String(fixture.actualMatch)}</span>
            {fixture.matchedEventIds.length > 0 && (
              <span>Matched event IDs: {fixture.matchedEventIds.join(', ')}</span>
            )}
          </div>

          <div className="space-y-1">
            <div className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
              Synthetic OCSF 1.10 event payload ({fixture.events.length}{' '}
              {fixture.events.length === 1 ? 'event' : 'events'})
            </div>
            <pre className="rounded-sm border border-border bg-card p-2 font-mono text-[10.5px] text-foreground whitespace-pre-wrap break-all overflow-x-auto max-h-60">
              {JSON.stringify(fixture.events, null, 2)}
            </pre>
          </div>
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

  useEffect(() => {
    setEditedNpl(nplOverride ?? outcome?.convertedNpl ?? '');
  }, [record?.conversionId, nplOverride, outcome?.convertedNpl]);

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

  return (
    <DetailSheet
      open={open && record !== null}
      onOpenChange={onOpenChange}
      size="xl"
      data-testid="proof-inspector-drawer"
      breadcrumb={['Ingestion', 'Migration', 'Proof Inspector']}
      title={outcome?.title ?? 'Rule proof'}
      meta={
        outcome ? (
          <>
            <span>{outcome.vendorRuleId}</span>
            <span>{pulledRule?.format ?? outcome.vendor} → nPL</span>
            <span>{outcome.detectionMode}</span>
            <span className={cn('border rounded-sm px-1 uppercase', severityBadgeClass(outcome.severity))}>
              {outcome.severity}
            </span>
            <span>{outcome.proofBundle.converterEngine}</span>
          </>
        ) : undefined
      }
      actions={
        fid ? (
          <span
            data-testid="drawer-fidelity-badge"
            className={cn(
              'inline-flex items-center rounded-sm border px-2 py-0.5 font-mono text-[10.5px]',
              fid.badgeClass,
            )}
          >
            {fid.label}
          </span>
        ) : undefined
      }
      guardDirty={unsavedEdit}
      footer={
        record ? (
          <div className="flex w-full flex-wrap items-center justify-between gap-2">
            {requiresAck ? (
              <label className="inline-flex items-center gap-2 text-[11.5px] text-amber-700 dark:text-amber-400 cursor-pointer">
                <Checkbox
                  checked={acknowledged}
                  onCheckedChange={() => onToggleAcknowledge(record.conversionId)}
                />
                <span>Acknowledge review to include in staging import</span>
              </label>
            ) : (
              <span className="font-mono text-[10.5px] text-emerald-700 dark:text-emerald-400 inline-flex items-center gap-1">
                <ShieldCheck className="w-3.5 h-3.5" strokeWidth={1.5} aria-hidden="true" />
                Verified for import
              </span>
            )}
            <DrawerDoneButton />
          </div>
        ) : undefined
      }
    >
      {record && outcome && posSummary && negSummary && (
        <div className="space-y-4">
          {/* Required OCSF classes & Live Log Source Telemetry */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 border border-border rounded-md p-3 bg-muted/15">
            <div className="space-y-1.5">
              <div className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
                Required OCSF 1.10 classes
              </div>
              <div className="flex flex-wrap gap-1">
                {outcome.requiredOcsfClasses.length > 0 ? (
                  outcome.requiredOcsfClasses.map((cls) => (
                    <span
                      key={cls}
                      className="font-mono text-[10.5px] border border-border rounded-sm px-1.5 py-0.5 bg-card"
                    >
                      {formatOcsfClass(cls)}
                    </span>
                  ))
                ) : (
                  <span className="font-mono text-[10.5px] text-muted-foreground">—</span>
                )}
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
                Required log sources (live telemetry)
              </div>
              <div className="flex flex-wrap gap-1.5">
                {outcome.requiredLogSources.length > 0 ? (
                  outcome.requiredLogSources.map((srcKey) => {
                    const state = resolveRequiredSourceState(srcKey, sourceTelemetryIndex);
                    const meta = telemetryStatusMeta(state);
                    return (
                      <span
                        key={srcKey}
                        className={cn(
                          'inline-flex items-center gap-1.5 rounded-sm border px-1.5 py-0.5 font-mono text-[10.5px]',
                          meta.badgeClass,
                        )}
                      >
                        <span className={cn('w-1.5 h-1.5 rounded-full', meta.dotClass)} aria-hidden="true" />
                        <span>{srcKey}</span>
                        <span className="opacity-75">· {meta.label}</span>
                        {state !== 'flowing' && (
                          <Link
                            to={`/ingestion/log-sources/new?source=${encodeURIComponent(srcKey)}`}
                            className="inline-flex items-center gap-0.5 underline ml-0.5"
                          >
                            <Plus className="w-2.5 h-2.5" strokeWidth={1.75} />
                            Onboard
                          </Link>
                        )}
                      </span>
                    );
                  })
                ) : (
                  <span className="font-mono text-[10.5px] text-muted-foreground">—</span>
                )}
              </div>
            </div>
          </div>

          {/* Adaptation Notes */}
          {outcome.adaptationNotes.length > 0 && (
            <div className="border border-amber-500/30 bg-amber-500/10 rounded-md p-3 space-y-1.5">
              <div className="flex items-center gap-1.5 font-mono text-[10.5px] uppercase tracking-wider text-amber-700 dark:text-amber-400">
                <AlertTriangle className="w-3.5 h-3.5 shrink-0" strokeWidth={1.5} aria-hidden="true" />
                Adaptation notes ({outcome.adaptationNotes.length})
              </div>
              <ul className="list-disc pl-5 space-y-1 text-[11.5px] text-foreground">
                {outcome.adaptationNotes.map((note, idx) => (
                  <li key={idx}>{note}</li>
                ))}
              </ul>
            </div>
          )}

          {/* Side-by-side Mono Code View: Original Vendor Rule vs Converted nano nPL */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
            <div className="border border-border rounded-md bg-background flex flex-col overflow-hidden">
              <div className="flex items-center justify-between border-b border-border px-3 py-1.5 bg-muted/30">
                <span className="font-mono text-[10.5px] uppercase tracking-wider text-muted-foreground">
                  Original Vendor Rule
                </span>
                <span className="font-mono text-[10px] border border-border rounded-sm px-1.5 py-px bg-card">
                  {pulledRule?.format ?? outcome.vendor}
                </span>
              </div>
              <pre
                data-testid="drawer-original-query"
                className="flex-1 p-3 font-mono text-[11px] leading-relaxed text-foreground whitespace-pre-wrap break-all overflow-x-auto min-h-[140px]"
              >
                {pulledRule?.rawRule ?? '(original vendor rule unavailable)'}
              </pre>
            </div>

            <div className="border border-border rounded-md bg-background flex flex-col overflow-hidden">
              <div className="flex items-center justify-between gap-2 border-b border-border px-3 py-1.5 bg-muted/30">
                <span className="font-mono text-[10.5px] uppercase tracking-wider text-muted-foreground">
                  Converted nano nPL
                </span>
                <div className="flex items-center gap-1.5">
                  {(unsavedEdit || nplOverride !== undefined) && (
                    <Button
                      type="button"
                      size="sm"
                      variant="ghost"
                      className="h-6 px-1.5 text-[10.5px]"
                      disabled={rerunning}
                      onClick={() => {
                        setEditedNpl(outcome.convertedNpl);
                        onSaveNplOverride(record.conversionId, undefined);
                      }}
                    >
                      <RotateCcw className="w-3 h-3" strokeWidth={1.5} />
                      Reset
                    </Button>
                  )}
                  {unsavedEdit && (
                    <Button
                      type="button"
                      size="sm"
                      variant="secondary"
                      className="h-6 px-2 text-[10.5px]"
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
                      Use edited nPL on import
                    </Button>
                  )}
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    className="h-6 px-2 text-[10.5px]"
                    disabled={rerunning}
                    onClick={() => onRerunConversion(record.conversionId)}
                    data-testid="reverify-npl-btn"
                  >
                    {rerunning ? (
                      <LoadingIcon className="w-3 h-3" />
                    ) : (
                      <RefreshCw className="w-3 h-3" strokeWidth={1.5} />
                    )}
                    Re-run proof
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
                className="flex-1 border-0 rounded-none focus-visible:ring-0 font-mono text-[11px] leading-relaxed min-h-[140px] resize-y"
              />
              {nplOverride !== undefined && (
                <div className="border-t border-border bg-primary/5 px-3 py-1 font-mono text-[10px] text-primary">
                  Custom nPL override saved — Gate 1 compile/schema check runs automatically on import.
                </div>
              )}
            </div>
          </div>

          {/* 4-Gate Proof Checklist */}
          <section aria-labelledby="four-gate-proof-heading" className="space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <h3
                id="four-gate-proof-heading"
                className="font-mono text-[10.5px] uppercase tracking-wider text-muted-foreground"
              >
                4-Gate Synthetic Proof Checklist (OCSF {outcome.proofBundle.ocsfVersion})
              </h3>
              <span
                className={cn(
                  'font-mono text-[10.5px] inline-flex items-center gap-1',
                  gatesPassed
                    ? 'text-emerald-700 dark:text-emerald-400'
                    : 'text-red-600 dark:text-red-400',
                )}
              >
                {gatesPassed ? (
                  <>
                    <ShieldCheck className="w-3.5 h-3.5" strokeWidth={1.5} aria-hidden="true" />
                    All proof gates passed
                  </>
                ) : (
                  <>
                    <ShieldAlert className="w-3.5 h-3.5" strokeWidth={1.5} aria-hidden="true" />
                    One or more gates failed
                  </>
                )}
              </span>
            </div>

            {/* Gate 1: nPL Compile & OCSF 1.10 Schema */}
            <div
              data-testid="proof-gate-1"
              className="border border-border rounded-md p-3 bg-card space-y-2"
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 font-medium text-[12px]">
                  {outcome.proofBundle.gate1Compile.passed ? (
                    <CheckCircle2
                      className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0"
                      strokeWidth={1.5}
                      aria-hidden="true"
                    />
                  ) : (
                    <XCircle
                      className="w-4 h-4 text-red-600 dark:text-red-400 shrink-0"
                      strokeWidth={1.5}
                      aria-hidden="true"
                    />
                  )}
                  <span>Gate 1: nPL Compile &amp; OCSF 1.10 Schema</span>
                </div>
                <span
                  className={cn(
                    'font-mono text-[10.5px]',
                    outcome.proofBundle.gate1Compile.passed
                      ? 'text-emerald-700 dark:text-emerald-400'
                      : 'text-red-600 dark:text-red-400',
                  )}
                >
                  {outcome.proofBundle.gate1Compile.passed
                    ? `PASS ✓ · ${outcome.proofBundle.gate1Compile.tier0Eligible ? 'real-time Tier 0' : 'scheduled'}`
                    : 'FAIL ✗'}
                </span>
              </div>
              {g1Errors.length > 0 && (
                <ul className="space-y-1 font-mono text-[11px] text-red-600 dark:text-red-400 border-t border-border pt-2">
                  {g1Errors.map((err, idx) => (
                    <li key={idx}>{err}</li>
                  ))}
                </ul>
              )}
            </div>

            {/* Gate 2: Synthetic Attack Proof */}
            <div
              data-testid="proof-gate-2"
              className="border border-border rounded-md p-3 bg-card space-y-2"
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 font-medium text-[12px]">
                  {outcome.proofBundle.gate2Positive.passed ? (
                    <CheckCircle2
                      className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0"
                      strokeWidth={1.5}
                      aria-hidden="true"
                    />
                  ) : (
                    <XCircle
                      className="w-4 h-4 text-red-600 dark:text-red-400 shrink-0"
                      strokeWidth={1.5}
                      aria-hidden="true"
                    />
                  )}
                  <span>Gate 2: Synthetic Attack Proof</span>
                </div>
                <span
                  className={cn(
                    'font-mono text-[10.5px] tabular-nums',
                    outcome.proofBundle.gate2Positive.passed
                      ? 'text-emerald-700 dark:text-emerald-400'
                      : 'text-red-600 dark:text-red-400',
                  )}
                >
                  {posSummary.passed}/{posSummary.total} synthetic attack fixtures FIRED{' '}
                  {outcome.proofBundle.gate2Positive.passed ? '✓' : '✗'}
                </span>
              </div>

              {outcome.proofBundle.gate2Positive.failureReason && (
                <p className="font-mono text-[11px] text-red-600 dark:text-red-400">
                  {outcome.proofBundle.gate2Positive.failureReason}
                </p>
              )}

              {outcome.proofBundle.gate2Positive.alertPreview && (
                <div
                  data-testid="proof-alert-preview"
                  className="rounded-sm border border-emerald-500/25 bg-emerald-500/5 px-2.5 py-2 space-y-1 font-mono text-[10.5px]"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-foreground font-medium">
                      Alert preview: {outcome.proofBundle.gate2Positive.alertPreview.title}
                    </span>
                    <span className="text-muted-foreground tabular-nums">
                      {outcome.proofBundle.gate2Positive.alertPreview.matchedRowCount} matched row
                      {outcome.proofBundle.gate2Positive.alertPreview.matchedRowCount === 1 ? '' : 's'}
                      {outcome.proofBundle.gate2Positive.alertPreview.primaryEntity
                        ? ` · entity ${outcome.proofBundle.gate2Positive.alertPreview.primaryEntity}`
                        : ''}
                    </span>
                  </div>
                </div>
              )}

              {outcome.proofBundle.gate2Positive.fixtures.length > 0 ? (
                <div className="space-y-1.5">
                  {outcome.proofBundle.gate2Positive.fixtures.map((fx, idx) => (
                    <SyntheticFixtureRow key={`${fx.label}-${idx}`} fixture={fx} index={idx} kind="attack" />
                  ))}
                </div>
              ) : (
                <p className="font-mono text-[10.5px] text-muted-foreground">
                  No positive synthetic attack fixtures generated.
                </p>
              )}
            </div>

            {/* Gate 3: Synthetic Benign Proof */}
            <div
              data-testid="proof-gate-3"
              className="border border-border rounded-md p-3 bg-card space-y-2"
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 font-medium text-[12px]">
                  {outcome.proofBundle.gate3Negative.passed ? (
                    <CheckCircle2
                      className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0"
                      strokeWidth={1.5}
                      aria-hidden="true"
                    />
                  ) : (
                    <XCircle
                      className="w-4 h-4 text-red-600 dark:text-red-400 shrink-0"
                      strokeWidth={1.5}
                      aria-hidden="true"
                    />
                  )}
                  <span>Gate 3: Synthetic Benign Proof</span>
                </div>
                <span
                  className={cn(
                    'font-mono text-[10.5px] tabular-nums',
                    outcome.proofBundle.gate3Negative.passed
                      ? 'text-emerald-700 dark:text-emerald-400'
                      : 'text-red-600 dark:text-red-400',
                  )}
                >
                  {negSummary.passed}/{negSummary.total} near-miss benign fixtures 0 FP{' '}
                  {outcome.proofBundle.gate3Negative.passed ? '✓' : '✗'}
                </span>
              </div>

              {outcome.proofBundle.gate3Negative.failureReason && (
                <p className="font-mono text-[11px] text-red-600 dark:text-red-400">
                  {outcome.proofBundle.gate3Negative.failureReason}
                </p>
              )}

              {outcome.proofBundle.gate3Negative.fixtures.length > 0 ? (
                <div className="space-y-1.5">
                  {outcome.proofBundle.gate3Negative.fixtures.map((fx, idx) => (
                    <SyntheticFixtureRow key={`${fx.label}-${idx}`} fixture={fx} index={idx} kind="benign" />
                  ))}
                </div>
              ) : (
                <p className="font-mono text-[10.5px] text-muted-foreground">
                  No benign near-miss fixtures generated.
                </p>
              )}
            </div>

            {/* Gate 4: CEGIS Repair Loop & Permanent DaC Fixture Persistence */}
            <div
              data-testid="proof-gate-4"
              className="border border-border rounded-md p-3 bg-card space-y-2"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="space-y-0.5">
                  <div className="font-medium text-[12px]">
                    Gate 4: CEGIS Auto-Repair &amp; DaC Fixture Persistence
                  </div>
                  <div className="font-mono text-[10.5px] text-muted-foreground tabular-nums">
                    {outcome.proofBundle.gate4Cegis.roundsExecuted} /{' '}
                    {outcome.proofBundle.gate4Cegis.maxRounds} CEGIS round
                    {outcome.proofBundle.gate4Cegis.roundsExecuted === 1 ? '' : 's'}
                    {outcome.proofBundle.gate4Cegis.repaired
                      ? ' · auto-repaired'
                      : ' · initial synthesis'}
                  </div>
                </div>
                <span className="font-mono text-[10.5px] text-emerald-700 dark:text-emerald-400 border border-emerald-500/30 bg-emerald-500/10 rounded-sm px-2 py-0.5">
                  Passing fixtures saved as permanent rule tests on import
                </span>
              </div>

              {outcome.proofBundle.gate4Cegis.history.length > 0 && (
                <div className="border-t border-border pt-2 space-y-1 font-mono text-[10.5px]">
                  {outcome.proofBundle.gate4Cegis.history.map((round) => (
                    <div
                      key={round.round}
                      className="flex flex-wrap items-center gap-2 text-muted-foreground"
                    >
                      <span className="text-foreground">Round {round.round}</span>
                      <span>({round.repairSource})</span>
                      <span>
                        G1:{round.gate1Passed ? '✓' : '✗'} G2:{round.gate2Passed ? '✓' : '✗'} G3:
                        {round.gate3Passed ? '✓' : '✗'}
                      </span>
                      {round.errors.length > 0 && (
                        <span className="text-red-500 truncate max-w-[420px]">
                          {round.errors[0]}
                        </span>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </section>
        </div>
      )}
    </DetailSheet>
  );
}

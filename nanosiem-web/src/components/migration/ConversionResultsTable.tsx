// SPDX-License-Identifier: AGPL-3.0-or-later

import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowLeft,
  Check,
  CheckCircle2,
  Eye,
  Import,
  ListChecks,
  X,
} from 'lucide-react';
import type {
  ConversionClassification,
  ConvertedRuleRecordResponse,
  ImportMigrationRulesResponse,
  SourceOnboardingItem,
} from '@/lib/api';
import {
  allProofGatesPassed,
  collectGate1Errors,
  fidelityMeta,
  isRuleImportEligible,
  needsOperatorAcknowledgment,
  resolveRequiredSourceState,
  summarizeFixtures,
  telemetryStatusMeta,
} from './types';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
import { MetaRow } from '@/components/ui/page-header';
import { SeverityBadge, StatusText } from '@/components/ui/status-text';
import { Term } from '@/components/ui/term';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { cn } from '@/lib/utils';

type ResultFilter = 'all' | ConversionClassification | 'failed_gates';

export interface ConversionResultsTableProps {
  results: readonly ConvertedRuleRecordResponse[];
  aiUsed: boolean;
  skillVersion: string;
  selectedForImport: ReadonlySet<string>;
  acknowledgedConversionIds: ReadonlySet<string>;
  nplOverrides: Readonly<Record<string, string>>;
  sourceTelemetryIndex: ReadonlyMap<string, SourceOnboardingItem>;
  canImport: boolean;
  importing: boolean;
  importSummary: ImportMigrationRulesResponse | null;
  error?: string | null;
  onToggleImportRule: (conversionId: string) => void;
  onToggleAcknowledge: (conversionId: string) => void;
  onInspectRule: (conversionId: string) => void;
  onBackToSelection: () => void;
  onImportSelected: () => void;
  onOpenOnboardingTab: () => void;
}

function GateChip({ label, passed, title }: { label: string; passed: boolean; title: string }) {
  return (
    <span
      title={title}
      className={cn(
        'inline-flex items-center gap-0.5 rounded-sm border px-1 py-px font-mono text-[10.5px] tabular-nums',
        passed
          ? 'border-success/30 bg-success/10 text-success'
          : 'border-destructive/30 bg-destructive/10 text-destructive',
      )}
    >
      {passed ? (
        <Check className="w-2.5 h-2.5" strokeWidth={1.75} aria-hidden="true" />
      ) : (
        <X className="w-2.5 h-2.5" strokeWidth={1.75} aria-hidden="true" />
      )}
      {label}
    </span>
  );
}

export function ConversionResultsTable({
  results,
  aiUsed,
  skillVersion,
  selectedForImport,
  acknowledgedConversionIds,
  nplOverrides,
  sourceTelemetryIndex,
  canImport,
  importing,
  importSummary,
  error,
  onToggleImportRule,
  onToggleAcknowledge,
  onInspectRule,
  onBackToSelection,
  onImportSelected,
  onOpenOnboardingTab,
}: ConversionResultsTableProps) {
  const [filter, setFilter] = useState<ResultFilter>('all');
  const [search, setSearch] = useState('');

  const counts = useMemo(() => {
    let verifiedExact = 0;
    let adapted = 0;
    let needsReview = 0;
    let allGates = 0;
    let failedGates = 0;
    for (const r of results) {
      if (r.outcome.classification === 'verified_exact') verifiedExact += 1;
      else if (r.outcome.classification === 'adapted_with_notes') adapted += 1;
      else needsReview += 1;
      if (allProofGatesPassed(r)) allGates += 1;
      else failedGates += 1;
    }
    return { verifiedExact, adapted, needsReview, allGates, failedGates };
  }, [results]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return results.filter((r) => {
      if (filter === 'failed_gates') {
        if (allProofGatesPassed(r)) return false;
      } else if (filter !== 'all' && r.outcome.classification !== filter) {
        return false;
      }
      if (!q) return true;
      const effectiveNpl = nplOverrides[r.conversionId] ?? r.outcome.convertedNpl;
      return (
        r.outcome.title.toLowerCase().includes(q) ||
        r.outcome.vendorRuleName.toLowerCase().includes(q) ||
        r.outcome.vendorRuleId.toLowerCase().includes(q) ||
        effectiveNpl.toLowerCase().includes(q) ||
        r.outcome.requiredLogSources.some((s) => s.toLowerCase().includes(q))
      );
    });
  }, [results, filter, search, nplOverrides]);

  const eligibleSelected = useMemo(
    () =>
      results.filter(
        (r) =>
          selectedForImport.has(r.conversionId) &&
          isRuleImportEligible(r, acknowledgedConversionIds),
      ),
    [results, selectedForImport, acknowledgedConversionIds],
  );

  const missingSourcesAcrossSelection = useMemo(() => {
    const missing = new Set<string>();
    for (const r of eligibleSelected) {
      for (const src of r.outcome.requiredLogSources) {
        if (resolveRequiredSourceState(src, sourceTelemetryIndex) !== 'flowing') {
          missing.add(src);
        }
      }
    }
    return [...missing];
  }, [eligibleSelected, sourceTelemetryIndex]);

  const persistedFixtureTotal = useMemo(
    () =>
      importSummary
        ? importSummary.results.reduce((acc, entry) => acc + entry.fixturesPersisted, 0)
        : 0,
    [importSummary],
  );
  const failedImportEntries = useMemo(
    () =>
      importSummary
        ? importSummary.results.filter((entry) => entry.error != null && entry.status !== 'imported')
        : [],
    [importSummary],
  );

  return (
    <div className="space-y-4" data-testid="conversion-results-panel">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-[13px] font-semibold text-foreground">
            3. Review converted rules
          </h2>
          <MetaRow className="mt-0.5 gap-x-3 text-[11px]">
            <span className="tabular-nums">
              <span className="font-mono text-foreground">{counts.allGates}/{results.length}</span> passed all checks
            </span>
            <span>{aiUsed ? 'AI-assisted conversion' : 'Built-in translator'}</span>
            {skillVersion && <span className="font-mono">v{skillVersion}</span>}
          </MetaRow>
        </div>
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="h-7 px-2.5 text-[11.5px]"
          onClick={onBackToSelection}
          disabled={importing}
        >
          <ArrowLeft className="w-3 h-3" strokeWidth={1.5} />
          Back to pulled rules
        </Button>
      </div>

      {/* Post-import confirmation banner */}
      {importSummary && (
        <div
          role="status"
          data-testid="import-summary-banner"
          className="rounded-md border border-success/30 bg-success/10 px-4 py-3 text-[12px] space-y-2"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="space-y-1">
              <div className="flex items-center gap-1.5 font-medium text-success">
                <CheckCircle2 className="w-4 h-4 shrink-0" strokeWidth={1.5} aria-hidden="true" />
                <span>
                  Imported {importSummary.importedCount} detection{' '}
                  {importSummary.importedCount === 1 ? 'rule' : 'rules'} into nano (staging)
                  {importSummary.skippedCount > 0 ? ` (${importSummary.skippedCount} skipped)` : ''}
                </span>
              </div>
              <MetaRow className="gap-x-3 text-[11px] text-foreground/80">
                <span className="tabular-nums">
                  {persistedFixtureTotal} permanent synthetic{' '}
                  {persistedFixtureTotal === 1 ? 'fixture' : 'fixtures'} persisted
                </span>
                <span className="tabular-nums">
                  {importSummary.linkedOnboardingSources.length} log{' '}
                  {importSummary.linkedOnboardingSources.length === 1 ? 'source' : 'sources'} linked in onboarding
                  {importSummary.linkedOnboardingSources.length > 0 && (
                    <> (<span className="font-mono">{importSummary.linkedOnboardingSources.join(', ')}</span>)</>
                  )}
                </span>
              </MetaRow>
            </div>
            <div className="flex items-center gap-2">
              <Button asChild size="sm" variant="outline" className="h-7 px-2.5 text-[11.5px]">
                <Link to="/rules">View rules</Link>
              </Button>
              <Button
                type="button"
                size="sm"
                className="h-7 px-2.5 text-[11.5px]"
                onClick={onOpenOnboardingTab}
                data-testid="import-summary-onboarding-btn"
              >
                <ListChecks className="w-3 h-3" strokeWidth={1.5} />
                Open Onboarding Tracker
              </Button>
            </div>
          </div>

          {failedImportEntries.length > 0 && (
            <ul className="border-t border-border/60 pt-2 space-y-0.5 font-mono text-[10.5px] text-warning">
              {failedImportEntries.map((entry) => (
                <li key={entry.conversionId}>
                  {entry.ruleName} ({entry.status}): {entry.error}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 text-[11.5px] text-destructive"
        >
          {error}
        </div>
      )}

      {/* Results Table Card */}
      <div className="border border-border rounded-md bg-card overflow-hidden">
        <div className="flex flex-wrap items-center gap-2 px-3 py-2.5 border-b border-border">
          <div className="flex flex-wrap items-center gap-1" role="group" aria-label="Filter conversion results">
            {(
              [
                { id: 'all', label: 'All', count: results.length },
                { id: 'verified_exact', label: 'Verified Exact', count: counts.verifiedExact },
                { id: 'adapted_with_notes', label: 'Adapted', count: counts.adapted },
                { id: 'needs_review', label: 'Needs Review', count: counts.needsReview },
                { id: 'failed_gates', label: 'Failed Checks', count: counts.failedGates },
              ] as const
            ).map((btn) => (
              <Button
                key={btn.id}
                type="button"
                size="sm"
                variant={filter === btn.id ? 'secondary' : 'ghost'}
                className="h-7 px-2 text-[11.5px]"
                aria-pressed={filter === btn.id}
                onClick={() => setFilter(btn.id)}
              >
                {btn.label}
                <span className="font-mono text-[10.5px] text-muted-foreground ml-1 tabular-nums">
                  {btn.count}
                </span>
              </Button>
            ))}
          </div>

          <div role="search" className="ml-auto flex items-center">
            <Input
              type="search"
              className="h-7 w-60 text-[12px]"
              placeholder="Filter converted rules, nPL, sources…"
              aria-label="Filter conversion results"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[1060px] text-left border-collapse text-[12px]">
            <thead className="bg-muted/30 text-[11px] font-medium text-muted-foreground">
              <tr>
                <th className="w-9 px-3 py-2 font-medium">Import</th>
                <th className="px-2 py-2 font-medium">Converted rule</th>
                <th className="px-2 py-2 font-medium">Fidelity</th>
                <th className="px-2 py-2 font-medium">Verification checks</th>
                <th className="px-2 py-2 font-medium">Required log sources</th>
                <th className="px-3 py-2 font-medium text-right">Inspect</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((record) => {
                const { outcome } = record;
                const { proofBundle } = outcome;
                const fid = fidelityMeta(outcome.classification);
                const g1Errors = collectGate1Errors(proofBundle.gate1Compile);
                const pos = summarizeFixtures(
                  proofBundle.gate2Positive.fixtures,
                  proofBundle.gate2Positive.passed,
                );
                const neg = summarizeFixtures(
                  proofBundle.gate3Negative.fixtures,
                  proofBundle.gate3Negative.passed,
                );
                const requiresAck = needsOperatorAcknowledgment(record);
                const acknowledged = acknowledgedConversionIds.has(record.conversionId);
                const eligible = isRuleImportEligible(record, acknowledgedConversionIds);
                const selected = selectedForImport.has(record.conversionId) && eligible;
                const hasNplOverride = Boolean(nplOverrides[record.conversionId]);

                return (
                  <tr
                    key={record.conversionId}
                    data-testid={`conversion-row-${outcome.vendorRuleId}`}
                    className={cn(
                      'border-t border-border transition-colors hover:bg-muted/20',
                      selected && 'bg-primary/[0.03]',
                    )}
                  >
                    <td className="px-3 py-2 align-top">
                      <Checkbox
                        aria-label={`Include ${outcome.title} in import`}
                        checked={selected}
                        disabled={!eligible}
                        onCheckedChange={() => onToggleImportRule(record.conversionId)}
                      />
                    </td>

                    <td className="px-2 py-2 align-top max-w-[300px]">
                      <button
                        type="button"
                        onClick={() => onInspectRule(record.conversionId)}
                        className="text-left group block w-full"
                      >
                        <div className="font-medium text-foreground group-hover:text-primary transition-colors truncate">
                          {outcome.title}
                        </div>
                        <MetaRow className="mt-0.5 gap-x-2.5 text-[10.5px]">
                          <span className="font-mono">{outcome.vendorRuleId}</span>
                          <SeverityBadge severity={outcome.severity} />
                          <span>{outcome.detectionMode}</span>
                          {hasNplOverride && (
                            <span className="text-primary font-medium">Edited <Term id="npl">nPL</Term></span>
                          )}
                        </MetaRow>
                      </button>
                      {requiresAck && (
                        <label className="mt-1.5 inline-flex items-center gap-1.5 text-[11px] text-warning cursor-pointer">
                          <Checkbox
                            aria-label={`Acknowledge review for ${outcome.title}`}
                            checked={acknowledged}
                            onCheckedChange={() => onToggleAcknowledge(record.conversionId)}
                          />
                          <span>Acknowledge review to allow staging import</span>
                        </label>
                      )}
                    </td>

                    <td className="px-2 py-2 align-top">
                      <StatusText
                        data-testid={`fidelity-badge-${outcome.vendorRuleId}`}
                        tone={fid.tone}
                        dot={outcome.classification !== 'verified_exact'}
                      >
                        {fid.label}
                      </StatusText>
                      <MetaRow
                        className="mt-0.5 gap-x-2 text-[10.5px] tabular-nums"
                        items={[
                          `${Math.round(outcome.confidence * 100)}% conf`,
                          outcome.adaptationNotes.length > 0
                            ? `${outcome.adaptationNotes.length} ${outcome.adaptationNotes.length === 1 ? 'note' : 'notes'}`
                            : null,
                        ]}
                      />
                    </td>

                    <td className="px-2 py-2 align-top">
                      <div className="flex flex-wrap items-center gap-1">
                        <GateChip
                          label="Compile"
                          passed={proofBundle.gate1Compile.passed}
                          title={
                            proofBundle.gate1Compile.passed
                              ? 'nPL syntax & OCSF 1.10 schema check passed'
                              : `Compile check failed: ${g1Errors.join('; ')}`
                          }
                        />
                        <GateChip
                          label={`Attack ${pos.passed}/${pos.total}`}
                          passed={proofBundle.gate2Positive.passed}
                          title={`${pos.passed}/${pos.total} simulated attack test cases matched`}
                        />
                        <GateChip
                          label={`Benign ${neg.passed}/${neg.total}`}
                          passed={proofBundle.gate3Negative.passed}
                          title={`${neg.passed}/${neg.total} benign test cases stayed quiet`}
                        />
                        <span
                          title={`${proofBundle.gate4Cegis.roundsExecuted}/${proofBundle.gate4Cegis.maxRounds} verification pass(es)`}
                          className="font-mono text-[10.5px] text-muted-foreground tabular-nums ml-0.5"
                        >
                          {proofBundle.gate4Cegis.roundsExecuted}{' '}
                          {proofBundle.gate4Cegis.roundsExecuted === 1 ? 'pass' : 'passes'}
                        </span>
                      </div>
                    </td>

                    <td className="px-2 py-2 align-top">
                      {outcome.requiredLogSources.length > 0 ? (
                        <div className="flex flex-wrap gap-x-2.5 gap-y-1 max-w-[240px]">
                          {outcome.requiredLogSources.map((srcKey) => {
                            const state = resolveRequiredSourceState(srcKey, sourceTelemetryIndex);
                            const meta = telemetryStatusMeta(state);
                            return (
                              <span
                                key={srcKey}
                                title={`${srcKey}: ${meta.label}`}
                                className="inline-flex items-center gap-1.5 text-[11px]"
                              >
                                <span className="font-mono text-[10.5px] text-foreground">{srcKey}</span>
                                <StatusText
                                  tone={state === 'flowing' ? 'neutral' : meta.tone}
                                  dot={state !== 'flowing'}
                                  className="text-[10.5px]"
                                >
                                  {meta.shortLabel}
                                </StatusText>
                              </span>
                            );
                          })}
                        </div>
                      ) : (
                        <span className="font-mono text-[10.5px] text-muted-foreground">—</span>
                      )}
                    </td>

                    <td className="px-3 py-2 align-top text-right">
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        className="h-7 px-2 text-[11.5px]"
                        onClick={() => onInspectRule(record.conversionId)}
                        data-testid={`inspect-proof-btn-${outcome.vendorRuleId}`}
                      >
                        <Eye className="w-3 h-3" strokeWidth={1.5} />
                        Inspect Proof
                      </Button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>

          {filtered.length === 0 && (
            <div className="p-6 text-center text-muted-foreground">
              No converted rules match this filter.
            </div>
          )}
        </div>

        {/* Bottom Import Action Bar */}
        <div className="border-t border-border bg-muted/20 px-4 py-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[11.5px] text-muted-foreground">
            <span>
              Imported rules start in staging with their passing test cases saved and missing log sources added to the Onboarding Tracker.
            </span>
            {missingSourcesAcrossSelection.length > 0 && (
              <span className="inline-flex items-center gap-1 text-[11px] font-medium text-warning">
                <AlertTriangle className="w-3 h-3 shrink-0" strokeWidth={1.5} aria-hidden="true" />
                {missingSourcesAcrossSelection.length} source
                {missingSourcesAcrossSelection.length === 1 ? '' : 's'} not yet flowing
              </span>
            )}
          </div>

          <div className="flex items-center gap-2">
            {!canImport && (
              <span className="text-[11px] text-muted-foreground">
                Requires <span className="font-mono">detections:create</span>
              </span>
            )}
            <Button
              type="button"
              size="sm"
              className="h-7 px-3 text-[11.5px]"
              disabled={!canImport || importing || eligibleSelected.length === 0}
              onClick={onImportSelected}
              data-testid="import-verified-rules-btn"
            >
              {importing ? (
                <LoadingIcon className="w-3 h-3" />
              ) : (
                <Import className="w-3 h-3" strokeWidth={1.5} />
              )}
              Import Verified Rules ({eligibleSelected.length})
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
}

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
  severityBadgeClass,
  summarizeFixtures,
  telemetryStatusMeta,
} from './types';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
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
        'inline-flex items-center gap-0.5 rounded-sm border px-1 py-px font-mono text-[10px] tabular-nums',
        passed
          ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400'
          : 'border-red-500/30 bg-red-500/10 text-red-600 dark:text-red-400',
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
            3. Conversion &amp; 4-gate synthetic proof results
          </h2>
          <div className="font-mono text-[10.5px] text-muted-foreground tabular-nums mt-0.5">
            {results.length} converted · {counts.allGates} passed all gates · {counts.verifiedExact} exact · {counts.adapted} adapted · {counts.needsReview} needs review · {aiUsed ? 'AI + CEGIS' : 'deterministic'} · skill v{skillVersion}
          </div>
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
          className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-[12px] space-y-2"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="space-y-1">
              <div className="flex items-center gap-1.5 font-medium text-emerald-700 dark:text-emerald-400">
                <CheckCircle2 className="w-4 h-4 shrink-0" strokeWidth={1.5} aria-hidden="true" />
                Imported {importSummary.importedCount} detection{' '}
                {importSummary.importedCount === 1 ? 'rule' : 'rules'} into nano (staging)
                {importSummary.skippedCount > 0 ? ` · ${importSummary.skippedCount} skipped` : ''}
              </div>
              <div className="font-mono text-[11px] text-foreground/80 tabular-nums">
                {persistedFixtureTotal} permanent synthetic{' '}
                {persistedFixtureTotal === 1 ? 'fixture' : 'fixtures'} persisted ·{' '}
                {importSummary.linkedOnboardingSources.length} log{' '}
                {importSummary.linkedOnboardingSources.length === 1 ? 'source' : 'sources'} linked in onboarding
                {importSummary.linkedOnboardingSources.length > 0 &&
                  ` (${importSummary.linkedOnboardingSources.join(', ')})`}
              </div>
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
            <ul className="border-t border-border/60 pt-2 space-y-0.5 font-mono text-[10.5px] text-amber-800 dark:text-amber-300">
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

      {/* Dense KPI strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 border border-border rounded-md bg-card">
        {(
          [
            {
              id: 'all',
              label: 'All gates passed',
              value: `${counts.allGates}/${results.length}`,
              tone: 'text-emerald-600 dark:text-emerald-400',
              hint: 'compile + attack + benign + CEGIS',
            },
            {
              id: 'verified_exact',
              label: 'Verified Exact',
              value: String(counts.verifiedExact),
              tone: 'text-emerald-600 dark:text-emerald-400',
              hint: '1:1 OCSF 1.10 semantic parity',
            },
            {
              id: 'adapted_with_notes',
              label: 'Adapted',
              value: String(counts.adapted),
              tone: 'text-amber-600 dark:text-amber-400',
              hint: 'documented translation notes',
            },
            {
              id: 'needs_review',
              label: 'Needs Review',
              value: String(counts.needsReview),
              tone: 'text-red-600 dark:text-red-400',
              hint: 'inspect & edit nPL or acknowledge',
            },
          ] as const
        ).map((card, idx) => (
          <button
            key={card.id}
            type="button"
            onClick={() => setFilter(card.id)}
            className={cn(
              'p-3 text-left transition-colors hover:bg-muted/30',
              idx > 0 && 'border-l border-border',
              filter === card.id && 'bg-muted/25',
            )}
          >
            <div className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
              {card.label}
            </div>
            <div className={cn('font-mono text-xl tabular-nums', card.tone)}>{card.value}</div>
            <div className="text-[11px] text-muted-foreground">{card.hint}</div>
          </button>
        ))}
      </div>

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
                { id: 'failed_gates', label: 'Failed Gates', count: counts.failedGates },
              ] as const
            ).map((btn) => (
              <Button
                key={btn.id}
                type="button"
                size="sm"
                variant={filter === btn.id ? 'secondary' : 'ghost'}
                className="h-7 px-2 text-[11.5px]"
                onClick={() => setFilter(btn.id)}
              >
                {btn.label}
                <span className="font-mono text-[10px] text-muted-foreground ml-1 tabular-nums">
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
            <thead className="bg-muted/30 font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
              <tr>
                <th className="w-9 px-3 py-2">Import</th>
                <th className="px-2 py-2 font-medium">Converted rule</th>
                <th className="px-2 py-2 font-medium">Fidelity</th>
                <th className="px-2 py-2 font-medium">4-Gate Proof</th>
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
                        <div className="mt-0.5 flex items-center gap-1.5 flex-wrap font-mono text-[10px]">
                          <span className="text-muted-foreground">{outcome.vendorRuleId}</span>
                          <span
                            className={cn(
                              'border rounded-sm px-1 uppercase',
                              severityBadgeClass(outcome.severity),
                            )}
                          >
                            {outcome.severity}
                          </span>
                          <span className="border border-border rounded-sm px-1 text-muted-foreground bg-muted/30">
                            {outcome.detectionMode}
                          </span>
                          {hasNplOverride && (
                            <span className="border border-primary/40 rounded-sm px-1 text-primary bg-primary/10">
                              edited nPL
                            </span>
                          )}
                        </div>
                      </button>
                      {requiresAck && (
                        <label className="mt-1.5 inline-flex items-center gap-1.5 text-[10.5px] text-amber-700 dark:text-amber-400 cursor-pointer">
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
                      <span
                        data-testid={`fidelity-badge-${outcome.vendorRuleId}`}
                        className={cn(
                          'inline-flex items-center rounded-sm border px-1.5 py-0.5 font-mono text-[10.5px]',
                          fid.badgeClass,
                        )}
                      >
                        {fid.label}
                      </span>
                      <div className="font-mono text-[10px] text-muted-foreground mt-1 tabular-nums">
                        {Math.round(outcome.confidence * 100)}% conf
                        {outcome.adaptationNotes.length > 0 &&
                          ` · ${outcome.adaptationNotes.length} ${outcome.adaptationNotes.length === 1 ? 'note' : 'notes'}`}
                      </div>
                    </td>

                    <td className="px-2 py-2 align-top">
                      <div className="flex flex-wrap items-center gap-1">
                        <GateChip
                          label="G1 Compile"
                          passed={proofBundle.gate1Compile.passed}
                          title={
                            proofBundle.gate1Compile.passed
                              ? 'Gate 1: nPL compile & OCSF 1.10 schema passed'
                              : `Gate 1 failed: ${g1Errors.join('; ')}`
                          }
                        />
                        <GateChip
                          label={`G2 Atk ${pos.passed}/${pos.total}`}
                          passed={proofBundle.gate2Positive.passed}
                          title={`Gate 2: ${pos.passed}/${pos.total} synthetic attack fixtures fired`}
                        />
                        <GateChip
                          label={`G3 0FP ${neg.passed}/${neg.total}`}
                          passed={proofBundle.gate3Negative.passed}
                          title={`Gate 3: ${neg.passed}/${neg.total} near-miss benign fixtures stayed quiet`}
                        />
                        <span
                          title={`Gate 4: ${proofBundle.gate4Cegis.roundsExecuted}/${proofBundle.gate4Cegis.maxRounds} CEGIS round(s)`}
                          className="inline-flex items-center rounded-sm border border-border bg-muted/30 px-1 py-px font-mono text-[10px] text-muted-foreground tabular-nums"
                        >
                          R:{proofBundle.gate4Cegis.roundsExecuted}
                        </span>
                      </div>
                    </td>

                    <td className="px-2 py-2 align-top">
                      {outcome.requiredLogSources.length > 0 ? (
                        <div className="flex flex-wrap gap-1 max-w-[240px]">
                          {outcome.requiredLogSources.map((srcKey) => {
                            const state = resolveRequiredSourceState(srcKey, sourceTelemetryIndex);
                            const meta = telemetryStatusMeta(state);
                            return (
                              <span
                                key={srcKey}
                                title={`${srcKey}: ${meta.label}`}
                                className={cn(
                                  'inline-flex items-center gap-1 rounded-sm border px-1.5 py-0.5 font-mono text-[10px]',
                                  meta.badgeClass,
                                )}
                              >
                                <span
                                  className={cn('w-1.5 h-1.5 rounded-full', meta.dotClass)}
                                  aria-hidden="true"
                                />
                                <span>{srcKey}</span>
                                <span className="opacity-75">· {meta.shortLabel}</span>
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
            <span className="font-mono text-[10.5px]">
              Imports into staging · persists passing synthetic fixtures as permanent DaC tests · links missing sources into Onboarding Tracker
            </span>
            {missingSourcesAcrossSelection.length > 0 && (
              <span className="inline-flex items-center gap-1 font-mono text-[10.5px] text-amber-700 dark:text-amber-400">
                <AlertTriangle className="w-3 h-3 shrink-0" strokeWidth={1.5} aria-hidden="true" />
                {missingSourcesAcrossSelection.length} source
                {missingSourcesAcrossSelection.length === 1 ? '' : 's'} not yet flowing
              </span>
            )}
          </div>

          <div className="flex items-center gap-2">
            {!canImport && (
              <span className="font-mono text-[10.5px] text-muted-foreground">
                Requires detections:create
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

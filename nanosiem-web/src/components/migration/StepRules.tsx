// SPDX-License-Identifier: AGPL-3.0-or-later

import { useMemo, useState, type RefObject } from 'react';
import { AlertTriangle } from 'lucide-react';
import type { PulledRuleItem, VendorKind } from '@/lib/api';
import { PivtIcon } from '@/components/icons/PivtIcon';
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
import { SeverityBadge } from '@/components/ui/status-text';
import {
  getVendorUiMeta,
  inferPulledRuleSourceLabel,
  normalizeSeverityLabel,
  pluralize,
} from './vendor-catalog';
import { cn } from '@/lib/utils';

type SeverityFilter = 'All' | 'Critical' | 'High' | 'Medium' | 'Low';
const SEVERITY_OPTIONS: readonly SeverityFilter[] = ['All', 'Critical', 'High', 'Medium', 'Low'];

export interface StepRulesProps {
  vendor: VendorKind;
  rules: readonly PulledRuleItem[];
  warnings: readonly string[];
  pickedIds: ReadonlySet<string>;
  alreadyImportedVendorRuleIds: ReadonlySet<string>;
  aiAvailable: boolean;
  useAi: boolean;
  onUseAiChange: (next: boolean) => void;
  onToggleRule: (conversionId: string) => void;
  onSelectMany: (conversionIds: string[], selected: boolean) => void;
  headingRef: RefObject<HTMLHeadingElement | null>;
  motionClass: string;
}

export function StepRules({
  vendor,
  rules,
  warnings,
  pickedIds,
  alreadyImportedVendorRuleIds,
  aiAvailable,
  useAi,
  onUseAiChange,
  onToggleRule,
  onSelectMany,
  headingRef,
  motionClass,
}: StepRulesProps) {
  const [query, setQuery] = useState('');
  const [severity, setSeverity] = useState<SeverityFilter>('All');
  const vendorName = getVendorUiMeta(vendor).shortName;

  const isAlreadyImported = (rule: PulledRuleItem) =>
    alreadyImportedVendorRuleIds.has(`${vendor}:${rule.vendorRuleId}`);

  const shown = useMemo(() => {
    const q = query.trim().toLowerCase();
    return rules.filter((r) => {
      const normSev = normalizeSeverityLabel(r.severity);
      if (severity !== 'All' && normSev !== severity) return false;
      if (!q) return true;
      return (
        r.name.toLowerCase().includes(q) ||
        r.vendorRuleId.toLowerCase().includes(q) ||
        r.rawRule.toLowerCase().includes(q) ||
        inferPulledRuleSourceLabel(r).toLowerCase().includes(q)
      );
    });
  }, [rules, query, severity]);

  const selectableShown = useMemo(
    () => shown.filter((r) => !alreadyImportedVendorRuleIds.has(`${vendor}:${r.vendorRuleId}`)),
    [shown, alreadyImportedVendorRuleIds, vendor],
  );

  const allShownSelected =
    selectableShown.length > 0 && selectableShown.every((r) => pickedIds.has(r.conversionId));
  const someShownSelected =
    !allShownSelected && selectableShown.some((r) => pickedIds.has(r.conversionId));

  return (
    <section
      className={cn(
        'w-full max-w-[1008px] mx-auto px-4 sm:px-6 pt-8 sm:pt-12 pb-12 flex-1',
        motionClass,
      )}
      data-testid="wizard-step-rules"
    >
      <h1
        ref={headingRef}
        tabIndex={-1}
        className="text-[26px] sm:text-[32px] font-semibold tracking-tight leading-[1.2] text-foreground focus:outline-none"
      >
        We found {pluralize(rules.length, 'rule')}
      </h1>
      <p className="mt-2 mb-6 text-[14px] text-muted-foreground">
        Choose the ones to bring over. We&apos;ve left out rules that were turned off.
      </p>

      {warnings.length > 0 && (
        <div
          role="status"
          className="mb-4 rounded-md border border-warning/30 bg-warning/10 px-3.5 py-2.5 text-[12px] text-warning space-y-1"
        >
          <div className="flex items-center gap-1.5 font-medium">
            <AlertTriangle className="w-3.5 h-3.5 shrink-0" strokeWidth={1.5} aria-hidden="true" />
            <span>Notes from {vendorName}</span>
          </div>
          <ul className="list-disc pl-5 space-y-0.5 text-[11.5px]">
            {warnings.map((w, idx) => (
              <li key={idx}>{w}</li>
            ))}
          </ul>
        </div>
      )}

      <div role="search" className="flex flex-wrap items-center gap-2.5 mb-4">
        <Input
          type="search"
          aria-label="Search rules"
          placeholder="Search rules"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          data-testid="rules-search-input"
          className="flex-1 min-w-[220px] h-10 text-[13px]"
        />

        <div role="group" aria-label="Severity" className="flex flex-wrap items-center gap-1">
          {SEVERITY_OPTIONS.map((sevOpt) => {
            const active = severity === sevOpt;
            return (
              <button
                key={sevOpt}
                type="button"
                aria-pressed={active}
                data-testid={`sev-filter-${sevOpt.toLowerCase()}`}
                onClick={() => setSeverity(sevOpt)}
                className={cn(
                  'h-10 px-3.5 rounded-md text-[12.5px] border transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                  active
                    ? 'bg-card border-foreground/30 text-foreground font-medium'
                    : 'bg-transparent border-transparent text-muted-foreground hover:bg-muted/50 hover:text-foreground',
                )}
              >
                {sevOpt}
              </button>
            );
          })}
        </div>

        {aiAvailable && (
          <label className="inline-flex items-center gap-2 text-[12px] text-muted-foreground cursor-pointer ml-auto">
            <Checkbox
              checked={useAi}
              onCheckedChange={(v) => onUseAiChange(v === true)}
              data-testid="use-ai-conversion-checkbox"
            />
            <PivtIcon className="w-3.5 h-3.5 text-primary" aria-hidden="true" />
            <span>AI-assisted conversion</span>
          </label>
        )}
      </div>

      <div className="overflow-x-auto rounded-lg border border-border bg-card">
        <table className="w-full min-w-[620px] text-left border-collapse">
          <thead>
            <tr className="border-b border-border bg-muted/25 text-[12px] text-muted-foreground">
              <th scope="col" className="w-12 py-3 pl-5 pr-2 font-medium">
                <Checkbox
                  aria-label="Select all shown"
                  data-testid="select-all-shown-checkbox"
                  disabled={selectableShown.length === 0}
                  checked={
                    allShownSelected ? true : someShownSelected ? 'indeterminate' : false
                  }
                  onCheckedChange={(checked) =>
                    onSelectMany(
                      selectableShown.map((r) => r.conversionId),
                      checked === true,
                    )
                  }
                />
              </th>
              <th scope="col" className="py-3 px-4 font-medium">
                Rule
              </th>
              <th scope="col" className="w-32 py-3 px-4 font-medium">
                Severity
              </th>
              <th scope="col" className="w-52 py-3 px-4 font-medium">
                Reads from
              </th>
            </tr>
          </thead>
          <tbody>
            {shown.map((rule) => {
              const done = isAlreadyImported(rule);
              const checked = done || pickedIds.has(rule.conversionId);
              const checkboxId = `rule-pick-${rule.conversionId}`;
              const tag = done
                ? 'Already in nano'
                : !rule.enabled
                  ? `Turned off in ${vendorName}`
                  : '';
              const normSev = normalizeSeverityLabel(rule.severity);

              return (
                <tr
                  key={rule.conversionId}
                  data-testid={`choose-rule-row-${rule.vendorRuleId}`}
                  className={cn(
                    'border-b border-border last:border-b-0 transition-colors hover:bg-muted/25',
                    checked && !done && 'bg-primary/[0.03]',
                  )}
                >
                  <td className="py-3 pl-5 pr-2 align-middle">
                    <Checkbox
                      id={checkboxId}
                      checked={checked}
                      disabled={done}
                      aria-label={`Select ${rule.name}`}
                      onCheckedChange={() => {
                        if (!done) onToggleRule(rule.conversionId);
                      }}
                    />
                  </td>
                  <th scope="row" className="py-0 px-4 font-medium align-middle">
                    <label
                      htmlFor={checkboxId}
                      className={cn(
                        'flex flex-wrap items-center gap-x-2.5 gap-y-0.5 min-h-[46px] py-2',
                        done ? 'cursor-default text-muted-foreground' : 'cursor-pointer text-foreground',
                      )}
                    >
                      <span className="text-[13px] font-medium">{rule.name}</span>
                      {tag && (
                        <span className="text-[12px] font-normal text-muted-foreground">
                          {tag}
                        </span>
                      )}
                    </label>
                  </th>
                  <td className="py-3 px-4 align-middle">
                    <SeverityBadge severity={normSev.toLowerCase()} />
                  </td>
                  <td className="py-3 px-4 align-middle text-[12.5px] text-muted-foreground">
                    {inferPulledRuleSourceLabel(rule)}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {shown.length === 0 && (
        <p
          data-testid="rules-empty-filter"
          className="mt-3 px-1 text-[13px] text-muted-foreground"
        >
          No rules match. Try a different search or severity.
        </p>
      )}
    </section>
  );
}

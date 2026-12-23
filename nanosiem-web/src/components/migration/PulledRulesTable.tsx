// SPDX-License-Identifier: AGPL-3.0-or-later

import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { AlertTriangle, ArrowLeft, Play } from 'lucide-react';
import { PivtIcon } from '@/components/icons/PivtIcon';
import type { PulledRuleItem } from '@/lib/api';
import { severityBadgeClass } from './types';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { cn } from '@/lib/utils';

export interface PulledRulesTableProps {
  vendorName: string;
  sessionId: string;
  redactedEndpoint: string | null;
  rules: readonly PulledRuleItem[];
  warnings: readonly string[];
  selectedConversionIds: ReadonlySet<string>;
  aiAvailable: boolean;
  useAi: boolean;
  canConfigureAiSettings: boolean;
  byoAiRequiredError: boolean;
  onUseAiChange: (useAi: boolean) => void;
  onToggleRule: (conversionId: string) => void;
  onSelectMany: (conversionIds: string[], selected: boolean) => void;
  onBackToConnect: () => void;
  onConvertSelected: (overrideUseAi?: boolean) => void;
  converting: boolean;
  error?: string | null;
}

export function PulledRulesTable({
  vendorName,
  sessionId,
  redactedEndpoint,
  rules,
  warnings,
  selectedConversionIds,
  aiAvailable,
  useAi,
  canConfigureAiSettings,
  byoAiRequiredError,
  onUseAiChange,
  onToggleRule,
  onSelectMany,
  onBackToConnect,
  onConvertSelected,
  converting,
  error,
}: PulledRulesTableProps) {
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [enabledFilter, setEnabledFilter] = useState<'all' | 'enabled' | 'disabled'>('all');

  const severities = useMemo(() => {
    const set = new Set<string>();
    for (const r of rules) {
      if (r.severity) set.add(r.severity.toLowerCase());
    }
    return [...set];
  }, [rules]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return rules.filter((r) => {
      if (severityFilter !== 'all' && (r.severity ?? '').toLowerCase() !== severityFilter) {
        return false;
      }
      if (enabledFilter === 'enabled' && !r.enabled) return false;
      if (enabledFilter === 'disabled' && r.enabled) return false;
      if (!q) return true;
      return (
        r.name.toLowerCase().includes(q) ||
        r.vendorRuleId.toLowerCase().includes(q) ||
        r.rawRule.toLowerCase().includes(q) ||
        (r.description ?? '').toLowerCase().includes(q) ||
        r.mitreTechniques.some((m) => m.toLowerCase().includes(q)) ||
        r.mitreTactics.some((t) => t.toLowerCase().includes(q))
      );
    });
  }, [rules, search, severityFilter, enabledFilter]);

  const filteredIds = useMemo(() => filtered.map((r) => r.conversionId), [filtered]);
  const allFilteredSelected =
    filteredIds.length > 0 && filteredIds.every((id) => selectedConversionIds.has(id));
  const someFilteredSelected =
    !allFilteredSelected && filteredIds.some((id) => selectedConversionIds.has(id));

  return (
    <div className="space-y-3" data-testid="pulled-rules-panel">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-[13px] font-semibold text-foreground">
            2. Select rules to convert &amp; prove
          </h2>
          <div className="font-mono text-[10.5px] text-muted-foreground tabular-nums mt-0.5">
            {vendorName} · {rules.length} pulled · session {sessionId}
            {redactedEndpoint ? ` · ${redactedEndpoint}` : ''}
          </div>
        </div>
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="h-7 px-2.5 text-[11.5px]"
          onClick={onBackToConnect}
          disabled={converting}
        >
          <ArrowLeft className="w-3 h-3" strokeWidth={1.5} />
          Change vendor / source
        </Button>
      </div>

      {warnings.length > 0 && (
        <div
          role="status"
          className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11.5px] text-amber-800 dark:text-amber-300 space-y-1"
        >
          <div className="flex items-center gap-1.5 font-medium">
            <AlertTriangle className="w-3.5 h-3.5 shrink-0" strokeWidth={1.5} aria-hidden="true" />
            Pull notes ({warnings.length})
          </div>
          <ul className="list-disc pl-5 space-y-0.5 font-mono text-[10.5px]">
            {warnings.map((w, idx) => (
              <li key={idx}>{w}</li>
            ))}
          </ul>
        </div>
      )}

      {byoAiRequiredError ? (
        <div
          role="alert"
          data-testid="byo-ai-required-banner"
          className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2.5 text-[11.5px] flex flex-wrap items-center justify-between gap-2"
        >
          <div className="space-y-0.5">
            <div className="font-medium text-foreground">
              AI-assisted rule migration requires a BYO AI provider
            </div>
            <div className="text-muted-foreground">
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
              or run the built-in deterministic OCSF 1.10 translator now.
            </div>
          </div>
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-7 px-2.5 text-[11.5px]"
            disabled={converting || selectedConversionIds.size === 0}
            onClick={() => onConvertSelected(false)}
            data-testid="fallback-deterministic-convert-btn"
          >
            Convert deterministically
          </Button>
        </div>
      ) : error ? (
        <div
          role="alert"
          className="rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 text-[11.5px] text-destructive"
        >
          {error}
        </div>
      ) : null}

      <div className="border border-border rounded-md bg-card overflow-hidden">
        {/* Filter toolbar */}
        <div className="flex flex-wrap items-center gap-2 px-3 py-2.5 border-b border-border">
          <div role="search" className="flex items-center">
            <Input
              type="search"
              className="h-7 w-64 text-[12px]"
              placeholder="Filter rule name, ID, query, MITRE…"
              aria-label="Filter pulled rules"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>

          <Select value={severityFilter} onValueChange={setSeverityFilter}>
            <SelectTrigger aria-label="Filter by severity" className="h-7 w-32 px-2 text-[11.5px]">
              <SelectValue placeholder="Severity" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All severities</SelectItem>
              {severities.map((sev) => (
                <SelectItem key={sev} value={sev} className="capitalize">
                  {sev}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          <Select
            value={enabledFilter}
            onValueChange={(v) => setEnabledFilter(v as 'all' | 'enabled' | 'disabled')}
          >
            <SelectTrigger aria-label="Filter by state" className="h-7 w-32 px-2 text-[11.5px]">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All states</SelectItem>
              <SelectItem value="enabled">Enabled only</SelectItem>
              <SelectItem value="disabled">Disabled only</SelectItem>
            </SelectContent>
          </Select>

          {aiAvailable ? (
            <label className="inline-flex items-center gap-1.5 text-[11.5px] text-muted-foreground cursor-pointer ml-1">
              <Checkbox
                checked={useAi}
                onCheckedChange={(v) => onUseAiChange(v === true)}
                data-testid="use-ai-conversion-checkbox"
              />
              <PivtIcon className="w-3 h-3 text-primary" aria-hidden="true" />
              <span>AI-assisted CEGIS</span>
            </label>
          ) : (
            <span
              data-testid="deterministic-mode-note"
              className="font-mono text-[10.5px] text-muted-foreground ml-1"
            >
              Deterministic OCSF 1.10 engine
            </span>
          )}

          <div className="ml-auto flex items-center gap-2">
            <span className="font-mono text-[10.5px] text-muted-foreground tabular-nums">
              {selectedConversionIds.size} of {rules.length} selected
            </span>
            <Button
              type="button"
              size="sm"
              className="h-7 px-3 text-[11.5px]"
              disabled={converting || selectedConversionIds.size === 0}
              onClick={() => onConvertSelected()}
              data-testid="convert-prove-selected-btn"
            >
              {converting ? (
                <LoadingIcon className="w-3 h-3" />
              ) : (
                <Play className="w-3 h-3" strokeWidth={1.5} />
              )}
              Convert &amp; Prove Selected ({selectedConversionIds.size})
            </Button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[900px] text-left border-collapse text-[12px]">
            <thead className="bg-muted/30 font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
              <tr>
                <th className="w-9 px-3 py-2">
                  <Checkbox
                    aria-label="Select all visible rules"
                    checked={
                      allFilteredSelected ? true : someFilteredSelected ? 'indeterminate' : false
                    }
                    onCheckedChange={(checked) => onSelectMany(filteredIds, checked === true)}
                  />
                </th>
                <th className="px-2 py-2 font-medium">Rule</th>
                <th className="px-2 py-2 font-medium">Severity</th>
                <th className="px-2 py-2 font-medium">State</th>
                <th className="px-2 py-2 font-medium">Format</th>
                <th className="px-3 py-2 font-medium">Vendor rule / query</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((rule) => {
                const checked = selectedConversionIds.has(rule.conversionId);
                return (
                  <tr
                    key={rule.conversionId}
                    data-testid={`pulled-rule-row-${rule.vendorRuleId}`}
                    className={cn(
                      'border-t border-border transition-colors hover:bg-muted/20',
                      checked && 'bg-primary/[0.03]',
                    )}
                  >
                    <td className="px-3 py-2 align-top">
                      <Checkbox
                        aria-label={`Select ${rule.name}`}
                        checked={checked}
                        onCheckedChange={() => onToggleRule(rule.conversionId)}
                      />
                    </td>
                    <td className="px-2 py-2 align-top max-w-[280px]">
                      <div className="font-medium text-foreground truncate">{rule.name}</div>
                      <div className="flex items-center gap-1.5 flex-wrap mt-0.5 font-mono text-[10px] text-muted-foreground">
                        <span>{rule.vendorRuleId}</span>
                        {rule.mitreTechniques.slice(0, 3).map((t) => (
                          <span
                            key={t}
                            className="border border-border rounded-sm px-1 bg-muted/30"
                          >
                            {t}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="px-2 py-2 align-top">
                      <span
                        className={cn(
                          'inline-flex items-center rounded-sm border px-1.5 py-0.5 font-mono text-[10px] uppercase',
                          severityBadgeClass(rule.severity),
                        )}
                      >
                        {rule.severity ?? 'medium'}
                      </span>
                    </td>
                    <td className="px-2 py-2 align-top font-mono text-[10.5px]">
                      <span
                        className={cn(
                          rule.enabled
                            ? 'text-emerald-600 dark:text-emerald-400'
                            : 'text-muted-foreground',
                        )}
                      >
                        {rule.enabled ? 'Enabled' : 'Disabled'}
                      </span>
                    </td>
                    <td className="px-2 py-2 align-top font-mono text-[10.5px] text-muted-foreground">
                      {rule.format}
                    </td>
                    <td className="px-3 py-2 align-top">
                      <code
                        title={rule.rawRule}
                        className="block max-w-[380px] truncate font-mono text-[11px] text-muted-foreground"
                      >
                        {rule.rawRule}
                      </code>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>

          {filtered.length === 0 && (
            <div className="p-6 text-center text-muted-foreground">
              {rules.length > 0
                ? 'No pulled rules match the active filters.'
                : 'No rules were returned by this pull.'}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

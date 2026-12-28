// SPDX-License-Identifier: AGPL-3.0-or-later

import type { RefObject } from 'react';
import { X } from 'lucide-react';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import type { SeverityKey } from './helpers';

export type RulesSevFilter = 'all' | SeverityKey;
export type RulesModeFilter = 'all' | 'scheduled' | 'real-time';

export interface RulesFilterBarProps {
  searchRef: RefObject<HTMLInputElement | null>;
  query: string;
  onQueryChange: (value: string) => void;
  severity: RulesSevFilter;
  onSeverityChange: (value: RulesSevFilter) => void;
  tactic: string;
  tacticOptions: string[];
  onTacticChange: (value: string) => void;
  mode: RulesModeFilter;
  onModeChange: (value: RulesModeFilter) => void;
  hasActiveFilters: boolean;
  onClearFilters: () => void;
  pivtFilterCount: number;
  onClearPivtFilter: () => void;
}

const SEVERITY_OPTIONS: Array<{ value: RulesSevFilter; label: string }> = [
  { value: 'all', label: 'Any severity' },
  { value: 'critical', label: 'Critical' },
  { value: 'high', label: 'High' },
  { value: 'medium', label: 'Medium' },
  { value: 'low', label: 'Low' },
  { value: 'info', label: 'Info' },
];

const MODE_OPTIONS: Array<{ value: RulesModeFilter; label: string }> = [
  { value: 'all', label: 'Any mode' },
  { value: 'scheduled', label: 'Scheduled' },
  { value: 'real-time', label: 'Real-time' },
];

const SELECT_TRIGGER_CLASS =
  'h-8 w-auto rounded-md border-input-border bg-background px-2.5 text-[13px] text-foreground gap-1.5 hover:bg-card/60 focus:ring-2 focus:ring-ring';

/**
 * NAN-6163 — Single-row filter bar for /rules: one search input covering names,
 * nPL logic, tactics, and owners + three Radix Select menus + Clear link.
 */
export function RulesFilterBar({
  searchRef,
  query,
  onQueryChange,
  severity,
  onSeverityChange,
  tactic,
  tacticOptions,
  onTacticChange,
  mode,
  onModeChange,
  hasActiveFilters,
  onClearFilters,
  pivtFilterCount,
  onClearPivtFilter,
}: RulesFilterBarProps) {
  return (
    <div className="mt-6 flex flex-wrap items-center gap-2">
      <input
        ref={searchRef}
        type="search"
        aria-label="Search rules"
        value={query}
        onChange={(e) => onQueryChange(e.target.value)}
        placeholder="Search names, logic or owners"
        className="flex-1 basis-[260px] min-w-[200px] h-8 px-3 rounded-md border border-input-border bg-card text-[13px] text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-2 focus:ring-ring focus:border-primary/60 transition-colors"
      />

      <Select
        value={severity}
        onValueChange={(v) => onSeverityChange(v as RulesSevFilter)}
      >
        <SelectTrigger
          aria-label="Severity"
          className={`${SELECT_TRIGGER_CLASS} min-w-[124px]`}
        >
          <SelectValue placeholder="Any severity" />
        </SelectTrigger>
        <SelectContent>
          {SEVERITY_OPTIONS.map((opt) => (
            <SelectItem key={opt.value} value={opt.value} className="text-[13px]">
              {opt.label}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>

      <Select
        value={tactic}
        onValueChange={(v) => onTacticChange(v)}
      >
        <SelectTrigger
          aria-label="Tactic"
          className={`${SELECT_TRIGGER_CLASS} min-w-[136px]`}
        >
          <SelectValue placeholder="Any tactic" />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value="all" className="text-[13px]">
            Any tactic
          </SelectItem>
          {tacticOptions.map((label) => (
            <SelectItem key={label} value={label} className="text-[13px]">
              {label}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>

      <Select
        value={mode}
        onValueChange={(v) => onModeChange(v as RulesModeFilter)}
      >
        <SelectTrigger
          aria-label="Mode"
          className={`${SELECT_TRIGGER_CLASS} min-w-[116px]`}
        >
          <SelectValue placeholder="Any mode" />
        </SelectTrigger>
        <SelectContent>
          {MODE_OPTIONS.map((opt) => (
            <SelectItem key={opt.value} value={opt.value} className="text-[13px]">
              {opt.label}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>

      {pivtFilterCount > 0 && (
        <span className="h-8 pl-2.5 pr-1.5 rounded-md border border-border bg-card text-[12px] text-foreground inline-flex items-center gap-1.5">
          Only <span className="font-mono tabular-nums">{pivtFilterCount}</span>{' '}
          {pivtFilterCount === 1 ? 'rule' : 'rules'} from pivt
          <button
            type="button"
            onClick={onClearPivtFilter}
            aria-label="Show all rules"
            className="h-5 w-5 inline-flex items-center justify-center rounded text-muted-foreground hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <X className="w-3.5 h-3.5" strokeWidth={1.5} />
          </button>
        </span>
      )}

      {hasActiveFilters && (
        <span className="px-1">
          <button
            type="button"
            onClick={onClearFilters}
            className="min-h-[24px] text-[13px] text-primary hover:underline underline-offset-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm"
          >
            Clear
          </button>
        </span>
      )}
    </div>
  );
}

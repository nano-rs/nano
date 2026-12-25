// SPDX-License-Identifier: AGPL-3.0-or-later

import { useState } from 'react';
import { Link as RouterLink } from 'react-router-dom';
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover';
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from '@/components/ui/tooltip';
import { Layers, ChevronDown } from 'lucide-react';
import { cn } from '@/lib/utils';
import type { SearchDataset } from '@/lib/api/types';
import { useCapabilitiesOptional } from '@/hooks/use-capabilities';
import { Term } from '@/components/ui/term';
import { SectionLabel } from '@/components/ui/section-label';
import { EnterpriseTerm } from '@/enterprise/components/glossary/EnterpriseTerm';

interface DatasetSelectorProps {
  value: SearchDataset;
  onChange: (value: SearchDataset) => void;
  disabled?: boolean;
}

const BASE_OPTIONS: { value: SearchDataset; label: string; description: string }[] = [
  { value: 'logs', label: 'Logs', description: 'events from your sources' },
  { value: 'spans', label: 'Traces', description: 'app requests' },
  { value: 'metrics', label: 'Metrics', description: 'app and host numbers' },
  { value: 'risk', label: 'Risk', description: 'risk per user, host, IP' },
  { value: 'signals', label: 'Signals', description: 'times a rule matched' },
];

const DEVIATIONS_OPTION: { value: SearchDataset; label: string; description: string } = {
  value: 'deviations',
  label: 'Deviations',
  description: 'baseline measurements',
};

/**
 * Compact dropdown-card selector for the observability dataset the nPL pipeline
 * runs against (NAN-1555). Mirrors the `PrevalenceSlider` "Rarity" control —
 * a single chip-button that opens a popover card — so it sits inline in the
 * footer chip row next to Rarity instead of consuming a full segmented row.
 */
export function DatasetSelector({ value, onChange, disabled }: DatasetSelectorProps) {
  const [isOpen, setIsOpen] = useState(false);
  const caps = useCapabilitiesOptional();
  const showDeviations = Boolean(caps?.capabilities?.continuousBaselines) || value === 'deviations';
  const options = showDeviations ? [...BASE_OPTIONS, DEVIATIONS_OPTION] : BASE_OPTIONS;
  const current = options.find((o) => o.value === value) ?? BASE_OPTIONS[0];
  const isNonDefault = value !== 'logs';

  return (
    <TooltipProvider>
      <Tooltip>
        <Popover open={isOpen} onOpenChange={setIsOpen}>
          <TooltipTrigger asChild>
            <PopoverTrigger asChild>
              <button
                type="button"
                disabled={disabled}
                className={cn(
                  'inline-flex items-center gap-1.5 rounded-sm transition-colors whitespace-nowrap shrink-0 text-[11px] leading-4',
                  isNonDefault
                    ? 'px-1.5 py-0.5 border border-primary/30 bg-primary/10 text-primary hover:bg-primary/15'
                    : 'py-0.5 text-muted-foreground hover:text-foreground',
                  disabled && 'opacity-50 cursor-not-allowed'
                )}
              >
                <Layers className="w-3 h-3" strokeWidth={1.5} />
                <span>Dataset</span>
                <span
                  className={cn(
                    'font-medium',
                    isNonDefault ? 'text-primary' : 'text-foreground/85'
                  )}
                >
                  {current.label}
                </span>
                <ChevronDown className="w-3 h-3" strokeWidth={1.5} />
              </button>
            </PopoverTrigger>
          </TooltipTrigger>
          <PopoverContent
            align="end"
            className="w-[260px] p-0 overflow-hidden rounded-md border border-border bg-popover shadow-[0_20px_60px_rgba(0,0,0,0.5)]"
          >
            {/* Header */}
            <div className="px-3 pt-2.5 pb-2 border-b border-border flex items-center justify-between">
              <SectionLabel as="div">
                <Term id="dataset">Dataset</Term>
              </SectionLabel>
              <span
                className={cn(
                  'text-[11px] font-medium',
                  isNonDefault ? 'text-primary' : 'text-muted-foreground'
                )}
              >
                {current.label}
              </span>
            </div>

            {/* Options */}
            <div className="px-1.5 py-1.5">
              <div className="flex flex-col gap-px">
                {options.map((opt) => {
                  const active = value === opt.value;
                  return (
                    <button
                      key={opt.value}
                      onClick={() => {
                        onChange(opt.value);
                        setIsOpen(false);
                      }}
                      disabled={disabled}
                      className={cn(
                        'px-2.5 py-1.5 text-[12px] rounded-sm cursor-pointer flex items-center justify-between transition-colors',
                        active
                          ? 'bg-primary/10 text-primary'
                          : 'text-foreground/80 hover:bg-foreground/[0.04] hover:text-foreground'
                      )}
                    >
                      <span className="font-medium">{opt.label}</span>
                      <span className="flex items-center gap-2 text-[11px] text-muted-foreground">
                        {opt.description}
                        {active && <span className="w-1.5 h-1.5 rounded-full bg-primary" />}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Info — dataset-specific note (replaces the old inline tips) */}
            <div className="border-t border-border px-3 py-2 text-[11px] text-muted-foreground leading-relaxed">
              {value === 'metrics' ? (
                <>
                  Numbers your apps and hosts report over time. The{' '}
                  <RouterLink to="/observability/metrics" className="text-primary hover:underline">
                    Metrics explorer
                  </RouterLink>{' '}
                  charts them best.
                </>
              ) : value === 'spans' ? (
                <>
                  Each row is one <Term id="span">span</Term> of a <Term id="trace">trace</Term>. The{' '}
                  <RouterLink to="/observability/traces" className="text-primary hover:underline">
                    Traces explorer
                  </RouterLink>{' '}
                  shows each trace as a timeline.
                </>
              ) : value === 'risk' ? (
                <>
                  One row per user, host, IP or other entity with a <EnterpriseTerm id="risk-score">risk score</EnterpriseTerm>, for the last 24 hours and 7
                  days.
                </>
              ) : value === 'signals' ? (
                <>
                  One row for each time a detection rule matched an event (a <Term id="signal">signal</Term>), even
                  when it raised no alert.
                </>
              ) : value === 'deviations' ? (
                <>
                  Query behavioral measurements from nano/spool — deviation.observed, deviation.expected, deviation.surprise_bits, deviation.coverage.
                </>
              ) : (
                <>Events from your log sources, in standard <Term id="ocsf">OCSF</Term> fields. This is the default.</>
              )}
            </div>
          </PopoverContent>
          <TooltipContent side="bottom">
            <p>Pick the data to search</p>
            <p className="text-xs text-primary-foreground/70">
              {showDeviations
                ? 'Logs, traces, metrics, risk, signals or deviations'
                : 'Logs, traces, metrics, risk or signals'}
            </p>
          </TooltipContent>
        </Popover>
      </Tooltip>
    </TooltipProvider>
  );
}

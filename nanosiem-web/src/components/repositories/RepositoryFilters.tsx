// SPDX-License-Identifier: AGPL-3.0-or-later

import { ChevronDown } from 'lucide-react';
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { cn } from '@/lib/utils';

export interface SourceTypeFilterMenuProps {
  sourceCounts: Map<string, number>;
  selectedSourceTypes: ReadonlySet<string>;
  onSourceTypesChange: (sources: Set<string>) => void;
  /** Compact bar prefix (`Source type: All`) vs calm standalone label (`Any source`). */
  compactLabel?: boolean;
  triggerClassName?: string;
}

export function SourceTypeFilterMenu({
  sourceCounts,
  selectedSourceTypes,
  onSourceTypesChange,
  compactLabel = false,
  triggerClassName,
}: SourceTypeFilterMenuProps) {
  const summary =
    selectedSourceTypes.size === 0
      ? compactLabel
        ? 'All'
        : 'Any source'
      : selectedSourceTypes.size === 1
        ? [...selectedSourceTypes][0]
        : compactLabel
          ? `${selectedSourceTypes.size} selected`
          : `${selectedSourceTypes.size} sources`;

  return (
    <DropdownMenu>
      <DropdownMenuTrigger
        aria-label="Filter by source type"
        className={cn(
          'h-8 px-2.5 rounded-md border border-input-border bg-background hover:bg-card/60 text-[13px] text-foreground inline-flex items-center gap-1.5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
          triggerClassName,
        )}
      >
        {compactLabel ? (
          <>
            Source type:{' '}
            <span className="font-mono text-foreground max-w-[130px] truncate">{summary}</span>
          </>
        ) : (
          <span
            className={cn(
              'max-w-[150px] truncate',
              selectedSourceTypes.size === 1 && 'font-mono text-[12.5px]',
            )}
          >
            {summary}
          </span>
        )}
        <ChevronDown className="h-3.5 w-3.5 text-muted-foreground shrink-0" strokeWidth={1.5} aria-hidden="true" />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="start" className="max-h-[300px] min-w-[220px] overflow-y-auto">
        {[...sourceCounts]
          .sort(([a], [b]) => a.localeCompare(b))
          .map(([source, count]) => (
            <DropdownMenuCheckboxItem
              key={source}
              checked={selectedSourceTypes.has(source)}
              onSelect={(event) => event.preventDefault()}
              onCheckedChange={(checked) => {
                const next = new Set(selectedSourceTypes);
                if (checked) next.add(source);
                else next.delete(source);
                onSourceTypesChange(next);
              }}
              className="font-mono flex justify-between gap-3"
            >
              <span className="truncate">{source}</span>
              <span className="tabular-nums text-muted-foreground">{count}</span>
            </DropdownMenuCheckboxItem>
          ))}
        {sourceCounts.size === 0 && (
          <div className="px-2 py-1.5 text-[12px] text-muted-foreground">No source types</div>
        )}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

interface Props {
  sourceCounts: Map<string, number>;
  selectedSourceTypes: ReadonlySet<string>;
  onSourceTypesChange: (sources: Set<string>) => void;
  onClear: () => void;
  hasFilters: boolean;
}

export function RepositoryFilters({
  sourceCounts,
  selectedSourceTypes,
  onSourceTypesChange,
  onClear,
  hasFilters,
}: Props) {
  const triggerClass =
    'h-[26px] px-2 rounded-md border border-border bg-card text-[11px] text-foreground/80 hover:bg-muted flex items-center gap-1.5';
  return (
    <div className="px-3.5 py-1.5 border-b border-border bg-card/30 flex items-center gap-2 flex-wrap">
      <SourceTypeFilterMenu
        sourceCounts={sourceCounts}
        selectedSourceTypes={selectedSourceTypes}
        onSourceTypesChange={onSourceTypesChange}
        compactLabel
        triggerClassName={triggerClass}
      />
      {hasFilters && (
        <button
          type="button"
          onClick={onClear}
          className="h-[26px] px-2 text-[11px] text-muted-foreground hover:text-foreground"
        >
          Clear filters
        </button>
      )}
    </div>
  );
}

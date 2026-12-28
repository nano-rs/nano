// SPDX-License-Identifier: AGPL-3.0-or-later

import { cn } from '@/lib/utils';
import { RuleListRow } from './RuleListRow';
import type { BandId, LandingGroupMeta, RuleView } from './helpers';

export interface RuleListGroupItem {
  view: RuleView;
  band: BandId;
  lastMatchLabel: string;
  lastMatchHasMatched: boolean;
}

export interface RuleListGroupProps {
  group: LandingGroupMeta;
  items: RuleListGroupItem[];
  showColumnHeaders: boolean;
  expandedId: string | null;
  modeUpdatingId?: string | null;
  selected: Set<string>;
  selectable: boolean;
  canEdit: boolean;
  canPromote: boolean;
  canSearch: boolean;
  onToggleExpand: (id: string) => void;
  onToggleSelect: (id: string) => void;
  onSetMode: (id: string, mode: 'live' | 'paused') => void;
}

/**
 * NAN-6163 — One status group section on /rules (Firing now, This month,
 * Silent, Staging, Paused). Column headings render once on the first non-empty
 * group header.
 */
export function RuleListGroup({
  group,
  items,
  showColumnHeaders,
  expandedId,
  modeUpdatingId,
  selected,
  selectable,
  canEdit,
  canPromote,
  canSearch,
  onToggleExpand,
  onToggleSelect,
  onSetMode,
}: RuleListGroupProps) {
  if (items.length === 0) return null;

  return (
    <section className="mt-6" data-testid={`rule-group-${group.id}`}>
      <div
        className={cn(
          'grid items-center pb-2 border-b border-input-border text-[12px] text-muted-foreground',
          selectable
            ? 'grid-cols-[32px_minmax(0,1fr)_180px_112px_84px_24px]'
            : 'grid-cols-[minmax(0,1fr)_180px_112px_84px_24px]',
        )}
      >
        <h2
          className={cn(
            'm-0 text-[13.5px] leading-5 font-semibold text-foreground flex items-baseline flex-wrap gap-x-2',
            selectable && 'col-span-2',
          )}
        >
          <span>{group.label}</span>
          <span className="font-mono text-[12px] font-normal tabular-nums text-muted-foreground">
            {items.length}
          </span>
          <span className="ml-1 text-[12px] font-normal text-muted-foreground">
            {group.hint}
          </span>
        </h2>
        <span>{showColumnHeaders ? 'Last 28 days' : ''}</span>
        <span>{showColumnHeaders ? 'Last match' : ''}</span>
        <span>{showColumnHeaders ? 'Severity' : ''}</span>
        <span />
      </div>

      {items.map((item) => (
        <RuleListRow
          key={item.view.id}
          rule={item.view}
          band={item.band}
          lastMatchLabel={item.lastMatchLabel}
          lastMatchHasMatched={item.lastMatchHasMatched}
          expanded={expandedId === item.view.id}
          modeUpdating={modeUpdatingId === item.view.id}
          onToggle={onToggleExpand}
          selected={selected.has(item.view.id)}
          onSelect={onToggleSelect}
          selectable={selectable}
          canEdit={canEdit}
          canPromote={canPromote}
          canSearch={canSearch}
          onSetMode={onSetMode}
        />
      ))}
    </section>
  );
}

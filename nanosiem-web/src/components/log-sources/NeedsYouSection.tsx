// SPDX-License-Identifier: AGPL-3.0-or-later

import { useState } from 'react';
import { Link } from 'react-router-dom';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { cn } from '@/lib/utils';

const DEFAULT_VISIBLE_ITEMS = 5;

export interface NeedsYouAction {
  label: string;
  href?: string;
  onClick?: () => void;
  disabled?: boolean;
  loading?: boolean;
  title?: string;
  testId?: string;
  tone?: 'primary' | 'muted';
}

export interface NeedsYouItem {
  id: string;
  /** Monospace or concise source / token identifier shown in the left column. */
  title: string;
  /** Primary explanation line shown in the middle column. */
  reason: string;
  /** Optional calm secondary context line under the primary explanation. */
  detail?: string;
  /** Optional semantic group for test-selector scoping without visual sub-chrome. */
  group?: 'default' | 'in_progress' | 'unassigned';
  /** Optional row testid override (defaults to `needs-you-item-${id}`). */
  rowTestId?: string;
  /** Optional status note rendered on the right when no interactive action applies. */
  statusNote?: { label: string; tone?: 'warning' | 'muted'; title?: string };
  /** Clean text link/button actions rendered right-aligned. */
  actions?: NeedsYouAction[];
  /** Legacy single-action fields kept for ergonomics. */
  actionLabel?: string;
  actionHref?: string;
  onAction?: () => void;
}

function resolveActions(item: NeedsYouItem): NeedsYouAction[] {
  if (item.actions) return item.actions;
  if (item.actionLabel && (item.actionHref || item.onAction)) {
    return [{ label: item.actionLabel, href: item.actionHref, onClick: item.onAction }];
  }
  return [];
}

function groupTestId(group: NeedsYouItem['group']): string | undefined {
  if (group === 'in_progress') return 'in-progress-setups';
  if (group === 'unassigned') return 'unassigned-sources';
  return undefined;
}

export function NeedsYouSection({ items }: { items: NeedsYouItem[] }) {
  const [expanded, setExpanded] = useState(false);
  if (items.length === 0) return null;

  // Always keep `in_progress` and `unassigned` items visible so urgent unassigned traffic
  // and saved setups are never hidden behind "Show all". Only collapse overflow in default health items.
  const defaultItems = items.filter((item) => (item.group ?? 'default') === 'default');
  const hasOverflow = defaultItems.length > DEFAULT_VISIBLE_ITEMS;
  const visibleItems = (() => {
    if (expanded || !hasOverflow) return items;
    let defaultSeen = 0;
    return items.filter((item) => {
      if ((item.group ?? 'default') !== 'default') return true;
      defaultSeen += 1;
      return defaultSeen <= DEFAULT_VISIBLE_ITEMS;
    });
  })();

  // Partition consecutive items by semantic group so `display: contents` wrappers
  // add zero visual boxes or extra spacing while preserving E2E/unit scopes.
  const runs: Array<{
    group: NeedsYouItem['group'];
    entries: Array<{ item: NeedsYouItem; index: number }>;
  }> = [];
  visibleItems.forEach((item, index) => {
    const grp = item.group ?? 'default';
    const last = runs[runs.length - 1];
    if (last && last.group === grp) {
      last.entries.push({ item, index });
    } else {
      runs.push({ group: grp, entries: [{ item, index }] });
    }
  });

  const renderRow = (item: NeedsYouItem, index: number) => {
    const actions = resolveActions(item);
    return (
      <div
        key={item.id}
        data-testid={item.rowTestId ?? `needs-you-item-${item.id}`}
        className={cn(
          'flex flex-col sm:flex-row sm:items-center gap-x-6 gap-y-2 py-3',
          index > 0 && 'border-t border-border/60',
        )}
      >
        <div
          className="sm:w-[21%] sm:min-w-[160px] sm:max-w-[220px] shrink-0 font-mono text-[12.5px] text-foreground truncate"
          title={item.title}
        >
          {item.title}
        </div>
        <div className="flex-1 min-w-0">
          <div className="text-[13px] text-foreground leading-snug">{item.reason}</div>
          {item.detail && (
            <div className="mt-0.5 text-[12px] text-muted-foreground leading-snug break-words">
              {item.detail}
            </div>
          )}
        </div>
        <div className="shrink-0 flex items-center sm:justify-end gap-4">
          {item.statusNote && (
            <span
              title={item.statusNote.title}
              className={cn(
                'text-[12px]',
                item.statusNote.tone === 'warning' ? 'text-warning' : 'text-muted-foreground',
              )}
            >
              {item.statusNote.label}
            </span>
          )}
          {actions.map((act) =>
            act.href ? (
              <Link
                key={act.label}
                to={act.href}
                title={act.title}
                data-testid={act.testId}
                className={cn(
                  'inline-flex items-center gap-1.5 text-[12.5px] font-medium whitespace-nowrap transition-colors',
                  act.tone === 'muted'
                    ? 'text-muted-foreground hover:text-foreground'
                    : 'text-primary hover:underline',
                )}
              >
                {act.label}
              </Link>
            ) : (
              <button
                key={act.label}
                type="button"
                disabled={act.disabled}
                onClick={act.onClick}
                title={act.title}
                data-testid={act.testId}
                className={cn(
                  'inline-flex items-center gap-1.5 text-[12.5px] font-medium whitespace-nowrap transition-colors disabled:opacity-50 disabled:cursor-not-allowed',
                  act.tone === 'muted'
                    ? 'text-muted-foreground hover:text-foreground'
                    : 'text-primary hover:underline',
                )}
              >
                {act.loading && <LoadingIcon variant="parse" className="h-3 w-3 shrink-0" />}
                {act.label}
              </button>
            ),
          )}
        </div>
      </div>
    );
  };

  return (
    <section
      aria-labelledby="needs-you-heading"
      data-testid="log-sources-needs-you"
      className="rounded-md border border-border bg-card/70 px-5 pt-4 pb-1.5 min-w-0"
    >
      <div className="flex items-center justify-between gap-3 pb-1">
        <h2 id="needs-you-heading" className="text-[14px] font-semibold text-foreground">
          Needs you
        </h2>
        {hasOverflow && (
          <button
            type="button"
            onClick={() => setExpanded((prev) => !prev)}
            data-testid="needs-you-toggle-all"
            className="text-[12px] font-medium text-primary hover:underline"
          >
            {expanded ? 'Show fewer' : `Show all (${items.length})`}
          </button>
        )}
      </div>
      <div>
        {runs.map((run, runIdx) => {
          const tid = groupTestId(run.group);
          if (tid) {
            return (
              <div key={`${run.group}-${runIdx}`} className="contents" data-testid={tid}>
                {run.entries.map(({ item, index }) => renderRow(item, index))}
              </div>
            );
          }
          return run.entries.map(({ item, index }) => renderRow(item, index));
        })}
      </div>
    </section>
  );
}

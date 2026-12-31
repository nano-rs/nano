// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-6288 — Clean right-rail Versions list.
//
// Plain newest-first list with zero inline diff, expander, or Revert button.
// Clicking an older version opens the read-only side-by-side / inline diff in
// the main editor pane; clicking Current (or Draft when dirty) returns to code.

import { useEffect, useMemo, useRef, type KeyboardEvent, type RefObject } from 'react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { Button } from '@/components/ui/button';
import { ScrollArea } from '@/components/ui/scroll-area';
import { useRuleVersions } from '@/hooks/use-api';
import type { RuleVersionResponse } from '@/lib/api/types';
import {
  formatRelativeVersionTime,
  formatVersionChangeReason,
} from '@/lib/npl-condition-diff';
import { cn } from '@/lib/utils';
import { EmptyState } from './InspectorPrimitives';

export interface InspectorVersionsTabProps {
  ruleId: string | undefined;
  /** Externally fetched versions list (when parent coordinates diff pane + BottomTray). */
  versions?: RuleVersionResponse[] | null;
  loading?: boolean;
  error?: { message: string } | null;
  onRetry?: () => void;
  /** Currently compared version ID (`null` when editing code). */
  selectedVersionId?: number | null;
  /** Select a version to compare, or `null` to close comparison and return to editor. */
  onSelectVersion?: (version: RuleVersionResponse | null) => void;
  /** True when the editor has unsaved edits. */
  dirty?: boolean;
  /**
   * Externally requested version selection (e.g. `?version=<id>` deep link).
   * Resolved once versions load; caller clears via `onFocusConsumed`.
   */
  focusVersionId?: number | string | null;
  onFocusConsumed?: () => void;
  /** Ref attached to the active editor row ("Current", or "Draft" when dirty) so Exit returns focus. */
  currentRowRef?: RefObject<HTMLButtonElement | null>;
}

export function InspectorVersionsTab({
  ruleId,
  versions: externalVersions,
  loading: externalLoading,
  error: externalError,
  onRetry,
  selectedVersionId = null,
  onSelectVersion,
  dirty = false,
  focusVersionId,
  onFocusConsumed,
  currentRowRef,
}: InspectorVersionsTabProps) {
  const managedExternally = externalVersions !== undefined;
  const internalQuery = useRuleVersions(managedExternally ? undefined : ruleId);

  const versions = managedExternally ? externalVersions : internalQuery.data;
  const loading = managedExternally ? Boolean(externalLoading) : internalQuery.loading;
  const error = managedExternally ? (externalError ?? null) : internalQuery.error;
  const retry = managedExternally ? onRetry : internalQuery.refetch;

  const listRef = useRef<HTMLOListElement | null>(null);

  const list = useMemo(
    () => [...(versions ?? [])].sort((a, b) => b.version_number - a.version_number),
    [versions],
  );

  const currentVersionId = useMemo(() => {
    const active = list.find((v) => v.is_active);
    return active?.id ?? list[0]?.id ?? null;
  }, [list]);

  // Memoize per-row reason computation so focus/selection/dirty toggles never
  // re-run the condition diff engine across every version in the list.
  const rowReasons = useMemo(() => {
    const reasons = new Map<number, string>();
    for (let idx = 0; idx < list.length; idx++) {
      const v = list[idx];
      const prev = list[idx + 1] ?? null;
      reasons.set(v.id, formatVersionChangeReason(v, prev, list));
    }
    return reasons;
  }, [list]);

  // Resolve external `?version=<id>` deep-link once versions finish loading.
  // Always consume the focus request once loaded, even if the ID is absent, so
  // deleted/unknown deep-link targets never stay stuck pending.
  useEffect(() => {
    if (focusVersionId == null || loading || error) return;
    const match = list.find((v) => String(v.id) === String(focusVersionId));
    if (match) {
      if (match.id === currentVersionId && !dirty) {
        onSelectVersion?.(null);
      } else {
        onSelectVersion?.(match);
      }
    }
    onFocusConsumed?.();
  }, [focusVersionId, loading, error, list, currentVersionId, dirty, onSelectVersion, onFocusConsumed]);

  const handleListKeyDown = (e: KeyboardEvent<HTMLOListElement>) => {
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp' && e.key !== 'Home' && e.key !== 'End') {
      return;
    }
    const buttons = Array.from(
      listRef.current?.querySelectorAll<HTMLButtonElement>('button[data-version-row]') ?? [],
    );
    if (buttons.length === 0) return;
    const currentIdx = buttons.indexOf(document.activeElement as HTMLButtonElement);
    if (currentIdx === -1) return;

    e.preventDefault();
    let nextIdx = currentIdx;
    if (e.key === 'ArrowDown') nextIdx = Math.min(buttons.length - 1, currentIdx + 1);
    else if (e.key === 'ArrowUp') nextIdx = Math.max(0, currentIdx - 1);
    else if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = buttons.length - 1;
    buttons[nextIdx]?.focus();
  };

  if (!ruleId) {
    return (
      <div className="flex-1 min-h-0 p-3 flex flex-col gap-2">
        <EmptyState title="No versions yet">Version history appears after the first save.</EmptyState>
      </div>
    );
  }

  return (
    <ScrollArea className="flex-1 min-h-0">
      <div className="p-3 flex flex-col gap-2.5">
        {loading && (
          <div className="flex items-center gap-2 h-7 text-[11.5px] text-muted-foreground">
            <LoadingIcon className="w-3.5 h-3.5" />
            Loading versions…
          </div>
        )}

        {!loading && error && (
          <div role="alert" className="flex flex-col gap-2 py-2">
            <p className="text-[12px] font-medium text-foreground">Could not load versions</p>
            <p className="text-[11.5px] text-muted-foreground break-words">{error.message}</p>
            {retry && (
              <div>
                <Button type="button" variant="outline" size="xs" onClick={() => retry()}>
                  Retry
                </Button>
              </div>
            )}
          </div>
        )}

        {!loading && !error && list.length === 0 && (
          <EmptyState title="No versions yet">
            Each save records a version you can compare and restore.
          </EmptyState>
        )}

        {!loading && !error && list.length > 0 && (
          <>
            <p className="px-1 text-[11.5px] leading-[16px] text-muted-foreground">
              Select a version to compare it with current.
            </p>

            <ol
              ref={listRef}
              onKeyDown={handleListKeyDown}
              aria-label="Rule versions"
              className="flex flex-col gap-1 list-none m-0 p-0"
            >
              {dirty && (
                <li>
                  {/* deslop-allow: raw-button - version list row */}
                  <button
                    ref={currentRowRef}
                    type="button"
                    data-version-row=""
                    data-testid="rule-version-draft"
                    aria-current={selectedVersionId == null ? 'true' : undefined}
                    aria-pressed={selectedVersionId == null}
                    onClick={() => onSelectVersion?.(null)}
                    className={cn(
                      'w-full px-2.5 py-2 rounded-md text-left flex flex-col gap-0.5 transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring',
                      selectedVersionId == null
                        ? 'bg-foreground/[0.08]'
                        : 'hover:bg-foreground/[0.04]',
                    )}
                  >
                    <span className="flex items-baseline gap-2 w-full">
                      <span className="text-[12.5px] font-semibold text-foreground">
                        Draft (unsaved)
                      </span>
                      <span className="text-[11px] font-medium text-warning">
                        {selectedVersionId == null ? 'Editing' : 'Unsaved'}
                      </span>
                    </span>
                    <span className="text-[11.5px] leading-[16px] text-muted-foreground">
                      Local edits not yet saved
                    </span>
                  </button>
                </li>
              )}

              {list.map((v) => {
                const isCurrent = v.id === currentVersionId;
                const isComparing = selectedVersionId === v.id;
                const isSelected = isComparing || (selectedVersionId == null && !dirty && isCurrent);
                const reasonText = rowReasons.get(v.id) ?? 'Edited';
                const author = v.created_by_name || v.created_by || '';

                return (
                  <li key={v.id}>
                    {/* deslop-allow: raw-button - version list row */}
                    <button
                      ref={!dirty && isCurrent ? currentRowRef : undefined}
                      type="button"
                      data-version-row=""
                      data-testid={`rule-version-v${v.version_number}`}
                      aria-current={isSelected ? 'true' : undefined}
                      aria-pressed={isSelected}
                      onClick={() => {
                        if (isCurrent && !dirty) {
                          onSelectVersion?.(null);
                        } else {
                          onSelectVersion?.(v);
                        }
                      }}
                      className={cn(
                        'w-full px-2.5 py-2 rounded-md text-left flex flex-col gap-0.5 transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring',
                        isSelected
                          ? 'bg-foreground/[0.08]'
                          : 'hover:bg-foreground/[0.04]',
                      )}
                    >
                      <span className="flex items-baseline gap-2 w-full">
                        <span className="font-mono text-[12.5px] font-semibold text-foreground">
                          v{v.version_number}
                        </span>
                        {isComparing ? (
                          <span className="text-[11px] font-medium text-primary">Comparing</span>
                        ) : isCurrent ? (
                          <span className="text-[11px] font-medium text-success">Current</span>
                        ) : null}
                        <span className="ml-auto font-mono text-[11px] text-muted-foreground tabular-nums shrink-0">
                          {formatRelativeVersionTime(v.created_at)}
                        </span>
                      </span>
                      <span className="text-[12px] leading-[17px] text-foreground/90 break-words">
                        {reasonText}
                      </span>
                      {author && (
                        <span className="text-[11px] leading-[15px] text-muted-foreground truncate">
                          {author}
                        </span>
                      )}
                    </button>
                  </li>
                );
              })}
            </ol>

            {list.length === 1 && !dirty && (
              <p
                data-testid="no-earlier-versions"
                className="px-2 pt-1 text-[11.5px] text-muted-foreground"
              >
                No earlier versions to compare.
              </p>
            )}
          </>
        )}
      </div>
    </ScrollArea>
  );
}

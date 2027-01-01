// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-484 PR 4 — TestDrawer.
//
// Bottom-anchored drawer that slides up over the editor content area and
// runs the current rule query against a configurable time window. Mirrors
// `design-ref/shadcn/editor-test-drawer.jsx` — a dimmed backdrop over the
// whole editor row (rail + main + inspector), then a drawer pinned to the
// bottom at 64% of the row height.
//
//   ┌ header: time-range popover | stats strip | live toggle | re-run | close
//   ├ sparkline: matches-by-day histogram with tooltip
//   ├ body: [event stream (left)] | [selected-event detail (right)]
//   └ footer: inline "last run" + hint
//
// Live mode polls `testDetection` / `testQuery` at a fixed interval (20s)
// so authors can watch a fresh rule catch live traffic without babysitting
// the Run button. Esc closes the drawer.

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  X,
  Terminal,
  RefreshCw,
  Database,
  ArrowLeft,
  Check,
  ChevronRight,
  Copy,
  Undo2,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { Button } from '@/components/ui/button';
import { Separator } from '@/components/ui/separator';
import { ScrollArea } from '@/components/ui/scroll-area';
import { DateTimeRangePicker } from '@/components/ui/date-time-range-picker';
import { copyText } from '@/lib/clipboard';
import { cn } from '@/lib/utils';
import type { CanaryEventFixture, TestDetectionResult, TimeRange } from '@/lib/api/types';
import { toApiTimeRange, type TimeRangeValue } from '@/hooks/use-api';
import { QueryEditor } from '@/components/editor';
import { CodeBlock } from '@/components/ui/code-block';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { FieldName } from '@/components/ui/field-label';
import { useSchemaFieldMap } from '@/hooks/useSchemaFieldMap';
import { eventDetailEntries } from '@/components/search/event-row-line';
import {
  buildPreviewKeys,
  expandTestDetailEntries,
  extractTestEventTime,
  formatTestValue,
  formatUtc,
  formatUtcRange,
  getFieldValue,
  groupTestEvents,
  type TestEventGroup,
} from './test-drawer-format';
// Reuse the Matches extractors so rows + detail pane pick the same canonical
// fields (action / entity / src_ip / region / timestamp) as `/rules/:id/matches`.
import {
  extractAction,
  extractEntity,
  extractEventTime,
  extractIp,
  extractRegion,
  topUpPreviewPairs,
} from '@/components/matches/helpers';

// TestDrawer rows pick the first N non-empty preview fields, ordered by the
// active schema profile (OCSF columns first on OCSF) and including risk and
// aggregate columns — see `buildPreviewKeys`.
const PREVIEW_MAX = 5;

// 1h matches Google SecOps' "Run rule against historical data" default and
// keeps drawer-open cheap (NAN-741). The tester now evaluates each cron tick
// independently, so a 24h default with a 5-min cron rule = 288 fanout queries
// just to look at the drawer. Explicit longer ranges are an opt-in click.
const DEFAULT_TIME_RANGE: TimeRangeValue = { type: 'preset', preset: 'Last hour' };

// Hard cap on the test range, mirroring the backend's `MAX_TEST_RANGE_DAYS`.
// Surface inline so the user sees it before they submit; the backend returns
// 400 with an identical message if anything slips through.
const MAX_TEST_RANGE_DAYS = 14;

// Extract a start/end pair to pass to the test endpoint — drives both the
// request payload and the sparkline bucket range.
function resolveRange(value: TimeRangeValue): TimeRange {
  return toApiTimeRange(value);
}

function rangeSpanDays(range: TimeRange): number {
  const start = new Date(range.start).getTime();
  const end = new Date(range.end).getTime();
  if (Number.isNaN(start) || Number.isNaN(end) || end <= start) return 7;
  return Math.max(1, Math.ceil((end - start) / 86400000));
}

/**
 * Derive a stable identity for a sampled event row so unchanged-scope live
 * refreshes can keep selection and detail-pane toggle state anchored to the
 * same event even when new rows are prepended or indices shift.
 */
function stableEventIdentity(event: Record<string, unknown>): string | null {
  for (const field of ['id', '_id', 'metadata.uid'] as const) {
    const v = event[field];
    if (typeof v === 'string' && v.trim().length > 0) return `id:${v.trim()}`;
    if (typeof v === 'number' && Number.isFinite(v)) return `id:${v}`;
  }
  const meta = event.metadata;
  if (meta && typeof meta === 'object' && !Array.isArray(meta)) {
    const uid = (meta as Record<string, unknown>).uid;
    if (typeof uid === 'string' && uid.trim().length > 0) return `id:${uid.trim()}`;
    if (typeof uid === 'number' && Number.isFinite(uid)) return `id:${uid}`;
  }
  return null;
}

interface TestDrawerProps {
  open: boolean;
  onClose: () => void;
  /** The current editor query body (unsaved drafts ok). NAN-5501: while the
   *  analyst hasn't typed in the drawer, the working query FOLLOWS this prop
   *  live — editing the rule in CODE / FORM changes what Run tests. Only a
   *  deliberate edit inside the drawer forks a panel-local copy; `reset`
   *  drops the fork and resumes following the editor. */
  query: string;
  /** If present and the working copy matches `query`, the saved-rule test
   *  endpoint runs (more accurate). Any divergence falls back to the
   *  unsaved `testQuery` path. The parent MUST omit this while the editor
   *  holds unsaved changes — otherwise the persisted rule, not the edited
   *  one, is what gets tested (NAN-5501). */
  ruleId?: string;
  /** `useTestDetection` mutation. Now accepts an explicit `timeRange` —
   *  NAN-741 added stepped per-window evaluation to `/api/rules/{id}/test`,
   *  so the saved-rule endpoint is used whenever the working copy still
   *  matches the persisted rule, regardless of the chosen preset. */
  runSavedTest: (args: {
    id: string;
    days?: number;
    timeRange?: TimeRange;
    canaryEvents?: CanaryEventFixture[];
  }) => Promise<TestDetectionResult>;
  /** `useTestQuery` mutation. Takes an explicit `timeRange` when set, so the
   *  full Search date picker range (incl. custom absolute windows) is honored. */
  runUnsavedTest: (args: {
    query: string;
    days?: number;
    timeRange?: TimeRange;
    dataset?: string;
    scheduleCron?: string;
    lookbackMinutes?: number;
    ruleId?: string;
    canaryEvents?: CanaryEventFixture[];
  }) => Promise<TestDetectionResult>;
  /** Saved rule ID for canary replay even while testing an unsaved edit (NAN-6444). */
  canaryRuleId?: string;
  /** Live editor canary fixtures to replay alongside historical test runs (NAN-6444). */
  canaryEvents?: CanaryEventFixture[];
  /** The editor's parsed `dataset` (logs / spans / metrics / risk). Sent with
   *  unsaved tests so a risk, spans or metrics rule is tested against the
   *  dataset it queries, not logs. */
  dataset?: string;
  /** The editor's parsed `schedule_cron`, for the unsaved stepped test. */
  scheduleCron?: string;
  /** The editor's parsed `lookback_minutes`, for the unsaved stepped test. */
  lookbackMinutes?: number;
  /** Commits the drawer's working-copy query back into the editor's YAML
   *  body. Leaves the drawer open so the analyst can keep iterating. */
  onApplyQuery?: (query: string) => void;
}

export function TestDrawer({
  open,
  onClose,
  query,
  ruleId,
  runSavedTest,
  runUnsavedTest,
  canaryRuleId,
  canaryEvents,
  onApplyQuery,
  dataset,
  scheduleCron,
  lookbackMinutes,
}: TestDrawerProps) {
  const [timeRange, setTimeRange] = useState<TimeRangeValue>(DEFAULT_TIME_RANGE);
  const [run, setRun] = useState<TestDetectionResult | null>(null);
  const [running, setRunning] = useState(false);
  const [selectedIndex, setSelectedIndex] = useState<number | null>(null);
  const [viewMode, setViewMode] = useState<'grouped' | 'events'>('grouped');
  const [expandedGroups, setExpandedGroups] = useState<Set<string>>(() => new Set());
  const [liveMode, setLiveMode] = useState(false);
  const [lastRunAt, setLastRunAt] = useState<Date | null>(null);
  const [runError, setRunError] = useState<string | null>(null);
  // NAN-5501: the editor owns the query. `panelQuery` is null while the drawer
  // follows the editor, and holds the analyst's panel-local copy once they
  // deliberately edit inside the drawer. `forkBase` is the editor query at the
  // moment of that fork, so we can tell when the editor moved on since.
  const [panelQuery, setPanelQuery] = useState<string | null>(null);
  const [forkBase, setForkBase] = useState<string | null>(null);
  const [confirmApplyOpen, setConfirmApplyOpen] = useState(false);
  const workingQuery = panelQuery ?? query;
  const runRef = useRef<(() => Promise<void>) | null>(null);
  const prevEventsRef = useRef<Record<string, unknown>[]>([]);
  const wasOpenRef = useRef(false);
  const lastScopeKeyRef = useRef<string | null>(null);
  const [detailResetSeq, setDetailResetSeq] = useState(0);

  // Drawer height as a percentage of the editor row. Resets to 64% on each
  // open — persistence is a follow-up. Drag handle at the top edge mutates
  // this via pointer events; clamp to 25–90% so the drawer can neither
  // collapse to a sliver nor swallow the editor entirely.
  const [heightPct, setHeightPct] = useState(64);
  const dragRef = useRef<{ startY: number; startPct: number } | null>(null);

  const onResizeDown = (e: React.PointerEvent<HTMLDivElement>) => {
    (e.currentTarget as HTMLElement).setPointerCapture(e.pointerId);
    dragRef.current = { startY: e.clientY, startPct: heightPct };
  };
  const onResizeMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (!dragRef.current) return;
    const parent = e.currentTarget.parentElement as HTMLElement | null;
    const containerH = parent?.clientHeight ?? window.innerHeight;
    const deltaPct = ((dragRef.current.startY - e.clientY) / containerH) * 100;
    const next = Math.max(25, Math.min(90, dragRef.current.startPct + deltaPct));
    setHeightPct(next);
  };
  const onResizeUp = (e: React.PointerEvent<HTMLDivElement>) => {
    (e.currentTarget as HTMLElement).releasePointerCapture(e.pointerId);
    dragRef.current = null;
  };

  // A closed→open transition drops any panel-local fork so the drawer starts
  // out testing exactly what the editor holds.
  useEffect(() => {
    if (open && !wasOpenRef.current) {
      setPanelQuery(null);
      setForkBase(null);
      setConfirmApplyOpen(false);
    }
    wasOpenRef.current = open;
  }, [open]);

  // The editor caught up with the panel copy (e.g. the analyst typed the same
  // thing in CODE) — drop the fork so the panel follows the editor again
  // instead of claiming "synced" while it silently stays pinned.
  useEffect(() => {
    if (panelQuery !== null && panelQuery.trim() === query.trim()) {
      setPanelQuery(null);
      setForkBase(null);
    }
  }, [panelQuery, query]);

  const queryDirty = panelQuery !== null && panelQuery.trim() !== query.trim();
  // The editor changed after the analyst forked the panel copy — applying the
  // panel copy would discard those editor edits.
  const editorChangedSinceFork =
    queryDirty && forkBase !== null && forkBase.trim() !== query.trim();

  const handlePanelChange = useCallback(
    (next: string) => {
      if (next.trim() === query.trim()) {
        // Typed back to the editor's value — resume following the editor.
        setPanelQuery(null);
        setForkBase(null);
        return;
      }
      setPanelQuery(next);
      setForkBase((base) => base ?? query);
    },
    [query],
  );

  const resetToEditor = useCallback(() => {
    setPanelQuery(null);
    setForkBase(null);
  }, []);

  const applyToEditor = useCallback(() => {
    if (!onApplyQuery || panelQuery === null) return;
    onApplyQuery(panelQuery);
    // The editor now holds the panel copy — follow it again.
    setPanelQuery(null);
    setForkBase(null);
  }, [onApplyQuery, panelQuery]);

  // Range exceeds the 14-day backend cap. Block the run client-side so the
  // user sees inline feedback in the drawer instead of a transient toast
  // after a wasted round-trip.
  const apiRange = resolveRange(timeRange);
  const rangeDays =
    (new Date(apiRange.end).getTime() - new Date(apiRange.start).getTime()) / 86400000;
  const rangeTooLong = rangeDays > MAX_TEST_RANGE_DAYS;

  const scopeKey = useMemo(() => {
    const rangePart =
      timeRange.type === 'preset'
        ? `preset:${timeRange.preset ?? ''}`
        : `custom:${timeRange.start?.getTime() ?? ''}:${timeRange.end?.getTime() ?? ''}`;
    return [
      workingQuery.trim(),
      ruleId ?? '',
      dataset ?? '',
      scheduleCron ?? '',
      lookbackMinutes ?? '',
      rangePart,
    ].join('\0');
  }, [workingQuery, ruleId, dataset, scheduleCron, lookbackMinutes, timeRange]);

  const runOnce = useCallback(async () => {
    if (!workingQuery.trim()) return;
    if (rangeTooLong) return;
    setRunning(true);
    setRunError(null);
    try {
      const days = rangeSpanDays(apiRange);
      // The saved-rule endpoint now performs its own stepped per-window
      // evaluation against the saved rule's `schedule_cron` + `lookback_minutes`
      // (NAN-741), so it's safe to use any time the working copy still matches
      // the persisted rule — we don't need to detour through the unsaved path
      // just because the user picked a non-default preset.
      const useSaved = !!ruleId && !queryDirty;
      const result = useSaved
        ? await runSavedTest({
            id: ruleId,
            days,
            timeRange: apiRange,
            ...(canaryEvents ? { canaryEvents } : {}),
          })
        : await runUnsavedTest({
            query: workingQuery,
            timeRange: apiRange,
            dataset,
            scheduleCron,
            lookbackMinutes,
            ruleId: canaryRuleId,
            ...(canaryEvents ? { canaryEvents } : {}),
          });
      const prevEvents = prevEventsRef.current;
      prevEventsRef.current = result.sample_events;
      setRun(result);
      setLastRunAt(new Date());
      const nextGroups = groupTestEvents(result.sample_events);
      const isFirstLoad = lastScopeKeyRef.current === null;
      const scopeChanged = lastScopeKeyRef.current !== scopeKey;
      lastScopeKeyRef.current = scopeKey;

      // Preserve the analyst's open groups, anchored event selection, and detail
      // pane toggles across unchanged-scope refreshes (including 20s live polls);
      // reset cleanly on first load or whenever the rule, query, dataset,
      // schedule, or time range changed (even if picked up by a live poll).
      const shouldResetView = isFirstLoad || scopeChanged;
      if (shouldResetView) {
        setDetailResetSeq((seq) => seq + 1);
      }

      setExpandedGroups((prev) => {
        if (nextGroups.length === 0) return new Set();
        if (shouldResetView) {
          return new Set([nextGroups[0].key]);
        }
        const nextKeys = new Set(nextGroups.map((g) => g.key));
        const kept = new Set(Array.from(prev).filter((k) => nextKeys.has(k)));
        if (kept.size > 0 || prev.size === 0) return kept;
        return new Set([nextGroups[0].key]);
      });

      if (result.sample_events.length === 0) {
        setSelectedIndex(null);
      } else {
        const fallbackIndex = nextGroups[0]?.items[0]?.index ?? 0;
        setSelectedIndex((cur) => {
          if (shouldResetView || cur === null) return fallbackIndex;
          const prevEvent = prevEvents[cur];
          if (prevEvent) {
            const prevId = stableEventIdentity(prevEvent);
            if (prevId !== null) {
              const matchedIdx = result.sample_events.findIndex(
                (ev) => stableEventIdentity(ev) === prevId,
              );
              return matchedIdx >= 0 ? matchedIdx : fallbackIndex;
            }
          }
          return result.sample_events[cur] != null ? cur : fallbackIndex;
        });
      }
    } catch (err) {
      // Keep the drawer chrome intact for a retry, but say what failed —
      // a silent failure reads as "0 matches".
      setRunError(err instanceof Error && err.message ? err.message : 'The test run failed.');
    } finally {
      setRunning(false);
    }
  }, [
    workingQuery,
    ruleId,
    queryDirty,
    apiRange,
    rangeTooLong,
    scopeKey,
    runSavedTest,
    runUnsavedTest,
    dataset,
    scheduleCron,
    lookbackMinutes,
    canaryRuleId,
    canaryEvents,
  ]);

  runRef.current = runOnce;

  // No auto-run: opening the drawer or changing the time range should NOT
  // fire a query. The user picks a window and clicks Run. Live mode below
  // is opt-in. (NAN-781)

  // Live polling — 20s interval.
  useEffect(() => {
    if (!open || !liveMode) return;
    const tick = setInterval(() => {
      if (runRef.current) void runRef.current();
    }, 20000);
    return () => clearInterval(tick);
  }, [open, liveMode]);

  // Esc to close. While the Apply confirm is up, Esc belongs to the dialog —
  // closing the drawer too would throw away the panel edit (NAN-5501).
  useEffect(() => {
    if (!open || confirmApplyOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !e.defaultPrevented) {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, confirmApplyOpen, onClose]);

  const events = useMemo(() => run?.sample_events ?? [], [run]);
  const groups = useMemo(() => groupTestEvents(events), [events]);
  const selected = selectedIndex != null ? events[selectedIndex] : null;
  const selectedIdentity = selected ? stableEventIdentity(selected) : null;

  const toggleGroup = useCallback((group: TestEventGroup, wasExpanded: boolean) => {
    setExpandedGroups((prev) => {
      const next = new Set(prev);
      if (next.has(group.key)) {
        next.delete(group.key);
      } else {
        next.add(group.key);
      }
      return next;
    });
    // Only select the group's first event when expanding it — collapsing a
    // group must never jump the detail pane to a row that was just hidden.
    if (!wasExpanded) {
      setSelectedIndex((cur) => {
        const inGroup = group.items.some((item) => item.index === cur);
        return inGroup ? cur : group.items[0]?.index ?? cur;
      });
    }
  }, []);

  return (
    <>
      {/* No backdrop — the editor row stays fully visible/readable while
          the drawer is open. Esc + the close button in the drawer header
          handle dismissal. */}

      {/* Drawer — slides up from the bottom of the editor row. */}
      <div
        className={cn(
          'absolute left-0 right-0 bottom-0 z-50 flex flex-col bg-[var(--panel)] transition-transform duration-300 ease-out',
          // The border is gated on `open`: it would peek above the
          // BottomTray when offscreen (NAN-621).
          open
            ? 'translate-y-0 border-t border-border'
            : 'translate-y-full pointer-events-none border-t-0',
        )}
        style={{ height: `${heightPct}%` }}
        role="dialog"
        aria-label="Test rule drawer"
        aria-hidden={!open}
      >
      <div
        className="h-1.5 cursor-ns-resize bg-border/50 hover:bg-primary/40 transition-colors shrink-0"
        onPointerDown={onResizeDown}
        onPointerMove={onResizeMove}
        onPointerUp={onResizeUp}
        role="separator"
        aria-orientation="horizontal"
        aria-label="Resize test drawer"
      />
      <TestDrawerHeader
        timeRange={timeRange}
        onTimeRangeChange={setTimeRange}
        run={run}
        lastRunAt={lastRunAt}
        running={running}
        liveMode={liveMode}
        onToggleLive={() => setLiveMode((v) => !v)}
        onRerun={() => {
          void runOnce();
        }}
        onClose={onClose}
        queryDirty={queryDirty}
      />

      <QueryPane
        value={workingQuery}
        onChange={handlePanelChange}
        onRun={() => void runOnce()}
        onApply={
          onApplyQuery && queryDirty
            ? () => setConfirmApplyOpen(true)
            : undefined
        }
        onReset={queryDirty ? resetToEditor : undefined}
        dirty={queryDirty}
        editorChanged={editorChangedSinceFork}
        running={running}
      />

      {/* NAN-5501: Apply replaces the rule's query body, so it never happens
          silently — show both sides and make the analyst confirm. */}
      <ConfirmDialog
        open={confirmApplyOpen}
        onOpenChange={setConfirmApplyOpen}
        title="Replace the rule's query?"
        description={
          editorChangedSinceFork
            ? 'The rule was edited in the editor after you changed the test query. Applying discards those editor changes to the query.'
            : "The editor's query will be replaced with the test panel's query. Frontmatter is kept."
        }
        confirmLabel="Replace editor query"
        variant={editorChangedSinceFork ? 'warning' : 'default'}
        className="max-w-2xl"
        onConfirm={applyToEditor}
      >
        <div className="grid grid-cols-2 gap-2" data-testid="apply-query-diff">
          <div className="min-w-0">
            <div className="text-[11px] text-muted-foreground mb-1">
              Editor (current)
            </div>
            <CodeBlock language="npl" code={query} maxHeightClassName="max-h-48" />
          </div>
          <div className="min-w-0">
            <div className="text-[11px] text-muted-foreground mb-1">
              Test panel (will replace)
            </div>
            <CodeBlock language="npl" code={workingQuery} maxHeightClassName="max-h-48" />
          </div>
        </div>
      </ConfirmDialog>

      {rangeTooLong && (
        <div
          role="alert"
          className="px-4 py-2 border-b border-border bg-[var(--warning)]/10 text-[12px] text-[var(--warning-fg,var(--foreground))]"
        >
          <span className="font-medium">Range too long.</span>{' '}
          The tester is capped at {MAX_TEST_RANGE_DAYS} days. Pick a shorter range.
        </div>
      )}

      {runError && (
        <div
          role="alert"
          data-testid="test-rule-error"
          className="px-4 py-2 border-b border-border bg-[color-mix(in_srgb,var(--destructive)_8%,transparent)] text-[12px] text-[var(--destructive)]"
        >
          <span className="font-medium">Test failed.</span>{' '}
          <span className="font-mono text-[11px] break-all">{runError}</span>
        </div>
      )}

      {!runError && run?.warning && (
        <div
          role="status"
          data-testid="test-rule-warning"
          className="px-4 py-2 border-b border-border bg-[var(--warning)]/10 text-[12px] text-[var(--warning-fg,var(--foreground))]"
        >
          <span className="font-medium">Backtest note.</span>{' '}
          <span>{run.warning}</span>
        </div>
      )}

      {!runError && run?.canary_results && run.canary_results.total > 0 && (
        <div
          role="status"
          data-testid="test-rule-canary-summary"
          data-canary-state={run.canary_results.all_passed ? 'passed' : 'failed'}
          className={cn(
            'px-4 py-1.5 border-b border-border text-[11.5px] flex flex-wrap items-center gap-x-3 gap-y-1',
            run.canary_results.all_passed
              ? 'bg-success/10 text-success'
              : 'bg-destructive/10 text-destructive',
          )}
        >
          <span className="font-medium tabular-nums">
            {run.canary_results.all_passed
              ? `${run.canary_results.passed}/${run.canary_results.total} canaries fired`
              : `Canary regression (${run.canary_results.passed}/${run.canary_results.total} fired)`}
          </span>
          {!run.canary_results.all_passed && (
            <span className="text-foreground/85 truncate">
              Failed:{' '}
              {run.canary_results.results
                .filter((r) => !r.fired)
                .map((r) => (r.reason ? `${r.name} (${r.reason})` : r.name))
                .join('; ')}
            </span>
          )}
        </div>
      )}

      <TestSparkline result={run} />

      <div className="flex-1 min-h-0 flex">
        <div className="flex-1 min-w-0 border-r border-border flex flex-col min-h-0">
          <div className="px-3 py-1.5 border-b border-border flex items-center justify-between gap-2 text-[11px] text-muted-foreground shrink-0">
            <div className="flex items-center gap-2 min-w-0">
              <span className="font-medium text-foreground/90">Matched events</span>
              {events.length > 0 && (
                <span className="tabular-nums">{events.length} shown</span>
              )}
              {viewMode === 'grouped' && groups.length > 0 && (
                <span className="tabular-nums text-muted-foreground/80">
                  {groups.length} {groups.length === 1 ? 'group' : 'groups'}
                </span>
              )}
            </div>
            <div
              className="inline-flex items-center rounded-sm border border-border bg-background p-0.5 shrink-0"
              role="group"
              aria-label="Matched events view"
            >
              <button
                type="button"
                onClick={() => setViewMode('grouped')}
                aria-pressed={viewMode === 'grouped'}
                data-testid="test-view-grouped"
                className={cn(
                  'h-5 px-2 rounded-[2px] text-[11px] font-medium transition-colors',
                  viewMode === 'grouped'
                    ? 'bg-muted text-foreground'
                    : 'text-muted-foreground hover:text-foreground',
                )}
              >
                Grouped
              </button>
              <button
                type="button"
                onClick={() => setViewMode('events')}
                aria-pressed={viewMode === 'events'}
                data-testid="test-view-events"
                className={cn(
                  'h-5 px-2 rounded-[2px] text-[11px] font-medium transition-colors',
                  viewMode === 'events'
                    ? 'bg-muted text-foreground'
                    : 'text-muted-foreground hover:text-foreground',
                )}
              >
                Events
              </button>
            </div>
          </div>
          <ScrollArea className="flex-1 min-h-0">
            {running && !run ? (
              <div className="h-48 flex items-center justify-center text-muted-foreground">
                <LoadingIcon className="w-5 h-5" strokeWidth={1.75} />
              </div>
            ) : events.length === 0 ? (
              <div className="h-48 flex items-center justify-center text-[11.5px] text-muted-foreground px-6 text-center">
                {runError
                  ? 'No results: the last run failed.'
                  : run
                    ? 'No matches in this window.'
                    : 'Run a test to see events.'}
              </div>
            ) : viewMode === 'grouped' ? (
              groups.map((group) => {
                const isExpanded = expandedGroups.has(group.key);
                return (
                  <EventGroupSection
                    key={group.key}
                    group={group}
                    expanded={isExpanded}
                    selectedIndex={selectedIndex}
                    onToggle={() => toggleGroup(group, isExpanded)}
                    onSelectEvent={setSelectedIndex}
                  />
                );
              })
            ) : (
              events.map((e, i) => (
                <EventRow
                  key={i}
                  event={e}
                  selected={i === selectedIndex}
                  onSelect={() => setSelectedIndex(i)}
                  index={i}
                />
              ))
            )}
          </ScrollArea>
        </div>

        <div className="w-[460px] max-w-[50%] shrink-0 flex flex-col min-h-0 bg-background/40">
          <div className="px-3 py-1.5 border-b border-border text-[11px] font-medium text-foreground/90 shrink-0">
            Event detail
          </div>
          <ScrollArea className="flex-1 min-h-0">
            {selected ? (
              <EventDetail
                key={`${detailResetSeq}:${selectedIdentity ?? selectedIndex ?? 'selected'}`}
                event={selected}
              />
            ) : (
              <div className="p-6 text-[11.5px] text-muted-foreground text-center">
                {events.length > 0 ? 'Pick an event on the left.' : 'No event selected.'}
              </div>
            )}
          </ScrollArea>
        </div>
      </div>
      </div>
    </>
  );
}

/* ============ Editable query pane ============ */

function QueryPane({
  value,
  onChange,
  onRun,
  onApply,
  onReset,
  dirty,
  editorChanged,
  running,
}: {
  value: string;
  onChange: (v: string) => void;
  onRun: () => void;
  onApply?: () => void;
  onReset?: () => void;
  dirty: boolean;
  editorChanged: boolean;
  running: boolean;
}) {
  return (
    <div className="border-b border-border bg-background shrink-0">
      <div className="h-7 px-3 flex items-center gap-2 border-b border-border/60 text-[11px] text-muted-foreground">
        <ArrowLeft className="w-3 h-3 rotate-[-90deg]" strokeWidth={1.75} />
        {dirty ? 'Test query' : 'Working query'}
        {dirty ? (
          <span
            data-testid="test-query-status"
            className="normal-case tracking-normal text-[var(--warning)] flex items-center gap-1"
          >
            {editorChanged
              ? 'Edited in this panel: testing this, not the rule (rule changed since)'
              : 'Edited in this panel: testing this, not the rule'}
          </span>
        ) : (
          <span
            data-testid="test-query-status"
            className="normal-case tracking-normal text-muted-foreground/70"
          >
            synced with editor
          </span>
        )}
        <div className="flex-1" />
        <span className="normal-case tracking-normal text-muted-foreground/70">⌘↵ to run</span>
        {onReset && (
          <button
            type="button"
            onClick={onReset}
            className="inline-flex items-center gap-1 h-5 px-1.5 rounded-[3px] text-muted-foreground hover:text-foreground hover:bg-[color-mix(in_srgb,var(--foreground)_5%,transparent)] normal-case tracking-normal"
            title="Discard the panel edit and test the editor's current query"
          >
            <Undo2 className="w-2.5 h-2.5" strokeWidth={1.75} />
            Use rule query
          </button>
        )}
        {onApply && (
          <button
            type="button"
            onClick={onApply}
            disabled={running}
            className={cn(
              'inline-flex items-center gap-1 h-5 px-2 rounded-[3px] text-[11px] font-medium border transition-colors',
              'border-[var(--primary)]/40 bg-[color-mix(in_srgb,var(--primary)_12%,transparent)] text-[var(--primary)] hover:bg-[color-mix(in_srgb,var(--primary)_20%,transparent)]',
              running && 'opacity-60 cursor-not-allowed',
            )}
            title="Write the working copy back into the editor's YAML body"
          >
            <Check className="w-2.5 h-2.5" strokeWidth={2} />
            Apply to editor
          </button>
        )}
      </div>
      <div className="max-h-[160px] overflow-y-auto overflow-x-hidden">
        <QueryEditor
          value={value}
          onChange={onChange}
          onSubmit={onRun}
          minHeight={60}
          maxHeight={160}
          fontSize={11.5}
          lineWrapping
          className="border-0 rounded-none resize-none"
          placeholder="// write or paste a detection query"
        />
      </div>
    </div>
  );
}

/* ============ Header ============ */

function TestDrawerHeader({
  timeRange,
  onTimeRangeChange,
  run,
  lastRunAt,
  running,
  liveMode,
  onToggleLive,
  onRerun,
  onClose,
  queryDirty,
}: {
  timeRange: TimeRangeValue;
  onTimeRangeChange: (v: TimeRangeValue) => void;
  run: TestDetectionResult | null;
  lastRunAt: Date | null;
  running: boolean;
  liveMode: boolean;
  onToggleLive: () => void;
  onRerun: () => void;
  onClose: () => void;
  queryDirty: boolean;
}) {
  const matched = run?.total_matches ?? 0;
  const sampled = run?.sample_events.length ?? 0;
  const ms = run?.execution_time_ms ?? 0;
  // Audit D3b: a stepped backtest can silently swallow per-window query errors
  // as `count: 0`. Surface them so a rule that errors every cycle isn't mistaken
  // for a healthy "0 matches" rule.
  const failedWindows = run?.failed_windows ?? 0;
  const errorSample = run?.error_sample ?? null;

  return (
    <div className="h-10 shrink-0 flex items-center px-4 gap-3 border-b border-border bg-[var(--panel)]">
      <div className="flex items-center gap-2 shrink-0">
        <Terminal className="w-3.5 h-3.5 text-[var(--primary)]" strokeWidth={1.75} />
        <span className="text-[11.5px] font-semibold text-foreground">
          Test rule
        </span>
        {queryDirty && (
          <span
            className="text-[11px] font-medium text-warning"
            title="Testing a query edited in this panel, not the rule in the editor"
          >
            Panel query
          </span>
        )}
      </div>

      <Separator orientation="vertical" className="h-5" />

      <DateTimeRangePicker
        value={timeRange}
        onChange={onTimeRangeChange}
        variant="search"
        align="start"
        labelPrefix="against"
        maxRangeDays={MAX_TEST_RANGE_DAYS}
      />

      <Button
        variant="outline"
        size="sm"
        onClick={onRerun}
        disabled={running}
        data-testid="test-rule-run"
        className="h-7 text-[11.5px] px-2.5 gap-1"
      >
        {running ? (
          <LoadingIcon className="w-3 h-3" strokeWidth={1.75} />
        ) : (
          <RefreshCw className="w-3 h-3" strokeWidth={1.75} />
        )}
        {running ? 'Running' : lastRunAt ? 'Re-run' : 'Run'}
      </Button>

      <button
        type="button"
        onClick={onToggleLive}
        className={cn(
          'inline-flex items-center gap-1.5 h-6 px-2 rounded-[4px] border transition-colors',
          liveMode
            ? 'border-[var(--success)]/40 bg-[color-mix(in_srgb,var(--success)_10%,transparent)] text-[var(--success)]'
            : 'border-border text-muted-foreground hover:text-foreground hover:bg-[color-mix(in_srgb,var(--foreground)_5%,transparent)]',
        )}
        title={liveMode ? 'Live polling on' : 'Click to poll every 20s'}
      >
        <span
          className={cn(
            'w-1.5 h-1.5 rounded-full',
            liveMode ? 'bg-[var(--success)]' : 'bg-muted-foreground',
          )}
        />
        <span className="text-[11px] font-medium">Live</span>
      </button>

      <div className="flex-1 min-w-0" />

      <div className="flex items-center gap-3 text-[11px] tabular-nums text-muted-foreground overflow-hidden min-w-0">
        {failedWindows > 0 && (
          <span
            className="whitespace-nowrap text-[11px] font-medium text-warning"
            title={
              errorSample
                ? `Query errored in ${failedWindows} window(s); counts are too low. e.g. ${errorSample}`
                : `Query errored in ${failedWindows} window(s); counts are too low`
            }
          >
            {failedWindows.toLocaleString()} errored
          </span>
        )}
        <span className="whitespace-nowrap">
          <span className="text-[var(--destructive)] font-semibold" data-testid="test-rule-matched" data-running={running ? 'true' : 'false'}>{matched.toLocaleString()}</span>{' '}
          <span className="text-muted-foreground/80">matched</span>
        </span>
        <Separator orientation="vertical" className="h-3" />
        <span className="whitespace-nowrap">
          <span className="text-foreground">{sampled}</span>{' '}
          <span className="text-muted-foreground/80">sampled</span>
        </span>
        <Separator orientation="vertical" className="h-3" />
        <span className="whitespace-nowrap text-muted-foreground/70">{ms}ms</span>
        {lastRunAt && (
          <>
            <Separator orientation="vertical" className="h-3" />
            <span className="whitespace-nowrap text-muted-foreground/70">
              {formatUtc(lastRunAt)}
            </span>
          </>
        )}
      </div>

      <Separator orientation="vertical" className="h-5" />

      <button
        type="button"
        onClick={onClose}
        className="h-6 w-6 rounded hover:bg-[color-mix(in_srgb,var(--foreground)_5%,transparent)] text-muted-foreground hover:text-foreground inline-flex items-center justify-center"
        title="Close (Esc)"
        aria-label="Close test drawer"
      >
        <X className="w-3.5 h-3.5" strokeWidth={1.75} />
      </button>
    </div>
  );
}

type Bucket = { count: number; ratio: number; label: string };
type SparklineMode = 'empty' | 'day' | 'hour' | 'minute' | 'total';
type SparklineData = {
  buckets: Bucket[];
  mode: SparklineMode;
  startLabel: string;
  endLabel: string;
};

const EMPTY_SPARKLINE: SparklineData = { buckets: [], mode: 'empty', startLabel: '', endLabel: '' };

// Bucket sizes that produce clean axis labels. Pick the smallest interval
// where the window fits in ≤ 30 buckets.
const NICE_BUCKETS_MS = [60_000, 300_000, 900_000, 3_600_000, 21_600_000, 86_400_000]; // 1m,5m,15m,1h,6h,1d

function pickBucketSize(windowMs: number): number {
  for (const b of NICE_BUCKETS_MS) {
    if (windowMs / b <= 30) return b;
  }
  return NICE_BUCKETS_MS[NICE_BUCKETS_MS.length - 1];
}

function bucketModeFor(bucketMs: number): 'minute' | 'hour' | 'day' {
  if (bucketMs >= 86_400_000) return 'day';
  if (bucketMs >= 3_600_000) return 'hour';
  return 'minute';
}

function makeRangeFormatter(bucketMs: number): (ms: number) => string {
  const includeDay = bucketMs >= 86_400_000;
  return (ms: number) => {
    const d = new Date(ms);
    const dayPart = includeDay
      ? d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', timeZone: 'UTC' })
      : '';
    const timePart = d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', hour12: false, timeZone: 'UTC' });
    return dayPart ? `${dayPart} ${timePart} UTC` : `${timePart} UTC`;
  };
}

// Multi-day window: prefer the API's per-day buckets.
function bucketsFromMatchesByDay(byDate: { date: string; count: number }[]): SparklineData {
  const max = Math.max(...byDate.map((b) => b.count), 1);
  return {
    buckets: byDate.map((b) => ({ count: b.count, ratio: b.count / max, label: b.date })),
    mode: 'day',
    startLabel: byDate[0].date,
    endLabel: byDate[byDate.length - 1].date,
  };
}

// Sub-daily window: prefer the API's adaptive buckets when present. The
// backend computes these from the pre-aggregation filter so even aggregated
// rules (`... | stats count by src_ip`) get a real histogram.
function bucketsFromMatchesByBucket(
  byBucket: { bucket_start: string; count: number }[],
  bucketSeconds: number,
): SparklineData {
  const bucketMs = bucketSeconds * 1000;
  const fmt = makeRangeFormatter(bucketMs);
  const max = Math.max(...byBucket.map((b) => b.count), 1);
  const startMs = new Date(byBucket[0].bucket_start).getTime();
  const endMs = new Date(byBucket[byBucket.length - 1].bucket_start).getTime() + bucketMs;
  return {
    buckets: byBucket.map((b) => ({
      count: b.count,
      ratio: b.count / max,
      label: fmt(new Date(b.bucket_start).getTime()),
    })),
    mode: bucketModeFor(bucketMs),
    startLabel: fmt(startMs),
    endLabel: fmt(endMs),
  };
}

// Sub-daily window: bucket sample_events client-side. Falls back to a single
// total-bar when no event has an extractable timestamp (typical of stats
// query results, which don't carry per-event timestamps).
function bucketsFromSampleEvents(result: TestDetectionResult): SparklineData {
  if (result.total_matches === 0) return EMPTY_SPARKLINE;

  const start = new Date(result.time_range.start).getTime();
  const end = new Date(result.time_range.end).getTime();
  const windowMs = end - start;
  if (!Number.isFinite(windowMs) || windowMs <= 0) return EMPTY_SPARKLINE;

  const bucketMs = pickBucketSize(windowMs);
  const numBuckets = Math.max(1, Math.ceil(windowMs / bucketMs));
  const counts = new Array<number>(numBuckets).fill(0);
  let bucketed = 0;
  for (const e of result.sample_events) {
    const t = extractEventTime(e);
    if (!t) continue;
    const offset = t.getTime() - start;
    if (offset < 0 || offset > windowMs) continue;
    counts[Math.min(Math.floor(offset / bucketMs), numBuckets - 1)]++;
    bucketed++;
  }

  const fmt = makeRangeFormatter(bucketMs);

  if (bucketed === 0) {
    return {
      buckets: [{ count: result.total_matches, ratio: 1, label: 'window total' }],
      mode: 'total',
      startLabel: fmt(start),
      endLabel: fmt(end),
    };
  }

  const max = Math.max(...counts, 1);
  return {
    buckets: counts.map((c, i) => ({ count: c, ratio: c / max, label: fmt(start + i * bucketMs) })),
    mode: bucketModeFor(bucketMs),
    startLabel: fmt(start),
    endLabel: fmt(end),
  };
}

function TestSparkline({ result }: { result: TestDetectionResult | null }) {
  const { buckets, mode, startLabel, endLabel } = useMemo<SparklineData>(() => {
    if (!result) return EMPTY_SPARKLINE;
    const byBucket = result.matches_by_bucket ?? [];
    const bucketSecs = result.bucket_size_seconds ?? 0;
    // Prefer adaptive buckets when present and sub-daily — they're computed
    // from the pre-aggregation filter so aggregated rules get a real histogram.
    if (byBucket.length > 0 && bucketSecs > 0 && bucketSecs < 86_400) {
      return bucketsFromMatchesByBucket(byBucket, bucketSecs);
    }
    const byDate = result.matches_by_day || [];
    if (byDate.length > 0) return bucketsFromMatchesByDay(byDate);
    if (byBucket.length > 0 && bucketSecs > 0) {
      // Fall through to bucket-based rendering even at daily granularity if the
      // back-compat matches_by_day field is empty.
      return bucketsFromMatchesByBucket(byBucket, bucketSecs);
    }
    return bucketsFromSampleEvents(result);
  }, [result]);

  const headerLabel = mode === 'day'
    ? 'Matches per day'
    : mode === 'hour'
      ? 'Matches per hour'
      : mode === 'minute'
        ? 'Matches per minute'
        : mode === 'total'
          ? 'Matches in window'
          : 'Matches per day';

  return (
    <div className="border-b border-border px-4 py-2 shrink-0">
      <div className="flex items-center gap-3 mb-1.5">
        <span className="text-[11px] text-muted-foreground">
          {headerLabel}
        </span>
        {buckets.length > 0 && (
          <>
            <span className="text-[10px] font-mono text-muted-foreground/70">{startLabel}</span>
            <div className="flex-1 border-t border-dashed border-border/60" />
            <span className="text-[10px] font-mono text-muted-foreground/70">{endLabel}</span>
          </>
        )}
      </div>
      <div className="relative h-10 flex items-stretch gap-[2px]">
        {buckets.length === 0 ? (
          <div className="w-full flex items-center justify-center text-[10.5px] font-mono text-muted-foreground/70">
            {result ? 'No matches in window' : '-'}
          </div>
        ) : (
          buckets.map((b, i) => (
            <div key={i} className="flex-1 relative group">
              <div
                className="absolute bottom-0 left-0 right-0 rounded-[1px] bg-[var(--destructive)]/80"
                style={{ height: `${Math.max(b.ratio * 100, 2)}%` }}
              />
              <div className="absolute -top-6 left-1/2 -translate-x-1/2 opacity-0 group-hover:opacity-100 pointer-events-none px-1.5 py-0.5 rounded-sm bg-card border border-border text-[10px] font-mono whitespace-nowrap z-10">
                <span className="text-[var(--destructive)]">
                  {b.count} match{b.count === 1 ? '' : 'es'}
                </span>
                <span className="ml-2 text-muted-foreground">{b.label}</span>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}

// Entity glyph mirrors `/rules/:id/matches` so analysts see the same U/H/R/I
// tag when pivoting between list + test harness.
function EventEntityGlyph({ type }: { type: ReturnType<typeof extractEntity>['type'] }) {
  const color =
    type === 'role'
      ? 'var(--warning)'
      : type === 'service'
        ? 'var(--primary)'
        : 'color-mix(in srgb, var(--foreground) 60%, transparent)';
  const letter =
    type === 'role' ? 'R' : type === 'service' ? 'S' : type === 'host' ? 'H' : type === 'ip' ? 'I' : 'U';
  return (
    <div
      className="w-[18px] h-[18px] rounded-[3px] flex items-center justify-center font-mono text-[9.5px] font-bold shrink-0"
      style={{ background: `color-mix(in srgb, ${color} 14%, transparent)`, color }}
    >
      {letter}
    </div>
  );
}

function EventGroupSection({
  group,
  expanded,
  selectedIndex,
  onToggle,
  onSelectEvent,
}: {
  group: TestEventGroup;
  expanded: boolean;
  selectedIndex: number | null;
  onToggle: () => void;
  onSelectEvent: (index: number) => void;
}) {
  const containsSelected = group.items.some((item) => item.index === selectedIndex);
  const timeSpan = formatUtcRange(group.earliestTime, group.latestTime);

  return (
    <div className="border-b border-border/70">
      <button
        type="button"
        onClick={onToggle}
        aria-expanded={expanded}
        data-testid="test-event-group"
        className={cn(
          'w-full text-left px-3 py-2 flex items-center gap-2 min-w-0 transition-colors',
          containsSelected ? 'bg-muted/45 hover:bg-muted/65' : 'hover:bg-card/60',
        )}
      >
        <ChevronRight
          className={cn(
            'w-3.5 h-3.5 text-muted-foreground shrink-0 transition-transform duration-150',
            expanded && 'rotate-90 text-foreground',
          )}
          strokeWidth={1.5}
        />
        <EventEntityGlyph type={group.entity.type} />
        <div className="flex-1 min-w-0 flex items-baseline gap-2 overflow-hidden">
          {group.groupField && (
            <span className="font-mono text-[10.5px] text-muted-foreground shrink-0">
              {group.groupField}:
            </span>
          )}
          <span
            className="font-mono text-[11.5px] font-medium text-foreground truncate max-w-[55%]"
            title={group.entity.raw ?? group.entity.label}
          >
            {group.entity.label}
          </span>
          {group.actionSummary && (
            <span
              className="text-[11px] text-muted-foreground truncate min-w-0"
              title={group.actionSummary}
            >
              {group.actionSummary}
            </span>
          )}
        </div>
        <span className="shrink-0 text-[11px] text-muted-foreground tabular-nums">
          <span className="font-mono text-[10.5px] font-medium text-foreground">
            {group.count}
          </span>{' '}
          {group.count === 1 ? 'event' : 'events'}
        </span>
        {timeSpan && (
          <span className="shrink-0 font-mono text-[10.5px] text-muted-foreground/80 tabular-nums">
            {timeSpan}
          </span>
        )}
      </button>

      {expanded && (
        <div className="bg-background/35 border-t border-border/50">
          {group.items.map((item) => (
            <EventRow
              key={item.index}
              event={item.event}
              selected={item.index === selectedIndex}
              onSelect={() => onSelectEvent(item.index)}
              index={item.index}
              indented
            />
          ))}
        </div>
      )}
    </div>
  );
}

function EventRow({
  event,
  selected,
  onSelect,
  index,
  indented = false,
}: {
  event: Record<string, unknown>;
  selected: boolean;
  onSelect: () => void;
  index: number;
  indented?: boolean;
}) {
  const fieldMap = useSchemaFieldMap();
  const previewKeys = useMemo(() => buildPreviewKeys(fieldMap.isOcsf), [fieldMap.isOcsf]);
  const time = extractTestEventTime(event) ?? extractEventTime(event);
  const entity = extractEntity([event]);

  // Same PREVIEW_KEYS walk the Matches EventViewer does — picks the first N
  // non-empty fields so rows read the same across log sources.
  // Aggregates carry mostly aliased columns: fill the empty slots with those.
  const previewPairs = useMemo(() => {
    const standardPairs: Array<[string, string]> = [];
    for (const k of previewKeys) {
      if (standardPairs.length >= PREVIEW_MAX) break;
      const v = getFieldValue(event, k);
      if (v) standardPairs.push([k, v]);
    }
    return topUpPreviewPairs(event, standardPairs, PREVIEW_MAX);
  }, [event, previewKeys]);

  return (
    <button
      type="button"
      onClick={onSelect}
      className={cn(
        'w-full text-left py-1.5 pr-3 border-b border-border/50 last:border-b-0 transition-colors overflow-hidden',
        indented ? 'pl-8' : 'px-3',
        selected ? 'bg-muted' : 'hover:bg-card/50',
      )}
    >
      <div className={cn('flex items-start gap-2 min-w-0', indented && 'border-l border-border/60 pl-2.5')}>
        <span className="w-[5px] h-[5px] rounded-full bg-[var(--destructive)] shrink-0 mt-[5px]" />
        <span className="font-mono text-[10px] text-muted-foreground/75 tabular-nums w-[26px] shrink-0 pt-[1px]">
          #{index + 1}
        </span>
        <span className="font-mono text-[10.5px] text-muted-foreground tabular-nums w-[156px] shrink-0 pt-[1px] truncate">
          {time ? formatUtc(time) : '-'}
        </span>
        {!indented && (
          <div className="shrink-0 pt-[1px]">
            <EventEntityGlyph type={entity.type} />
          </div>
        )}
        <div className="flex-1 min-w-0 overflow-hidden">
          <div className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5 font-mono text-[10.5px] leading-[1.45] min-w-0">
            {previewPairs.length === 0 ? (
              <span className="text-muted-foreground/60">no key fields</span>
            ) : (
              previewPairs.map(([k, v]) => (
                <span key={k} className="inline-flex items-baseline gap-1 min-w-0 max-w-full">
                  <FieldName
                    name={k}
                    suffix=":"
                    isOcsf={fieldMap.isOcsf}
                    className="text-muted-foreground/80 shrink-0"
                  />
                  <span className="text-foreground truncate max-w-[200px]" title={v}>
                    {v}
                  </span>
                </span>
              ))
            )}
          </div>
        </div>
      </div>
    </button>
  );
}

const UNMAPPED_AUTO_COLLAPSE_THRESHOLD = 6;

function DetailFieldTable({
  section,
  rows,
  isOcsf,
  copiedKey,
  onCopy,
  showHeader = true,
  keyColWidthClass = 'w-[172px]',
}: {
  section: string;
  rows: Array<[string, unknown]>;
  isOcsf: boolean;
  copiedKey: string | null;
  onCopy: (copyId: string, value: string) => void;
  showHeader?: boolean;
  keyColWidthClass?: string;
}) {
  return (
    <table className="table-fixed w-full border-collapse text-[11px]">
      {showHeader && (
        <thead>
          <tr className="border-b border-border/80 bg-panel text-left text-[11px] font-medium text-muted-foreground">
            <th className={cn(keyColWidthClass, 'px-2.5 py-1 font-medium')}>Field</th>
            <th className="px-2.5 py-1 font-medium">Value</th>
          </tr>
        </thead>
      )}
      <tbody className="divide-y divide-border/50">
        {rows.map(([k, v]) => {
          const formatted = formatTestValue(v, k);
          const copyId = `${section}:${k}`;
          return (
            <tr
              key={k}
              className="group/row hover:bg-[color-mix(in_srgb,var(--primary)_6%,transparent)] transition-colors align-top"
            >
              <td className={cn(keyColWidthClass, 'px-2.5 py-1 font-mono text-[10.5px] text-muted-foreground align-top break-words [overflow-wrap:anywhere]')}>
                <FieldName
                  name={k}
                  isOcsf={isOcsf}
                  nameClassName="break-words [overflow-wrap:anywhere] leading-snug"
                  className="min-w-0 max-w-full"
                />
              </td>
              <td className="px-2.5 py-1 font-mono text-[11px] text-foreground align-top min-w-0 break-words [overflow-wrap:anywhere]">
                <div className="flex items-start justify-between gap-1.5 min-w-0">
                  <span className="min-w-0 break-words [overflow-wrap:anywhere] leading-snug">
                    {formatted}
                  </span>
                  <button
                    type="button"
                    onClick={() => onCopy(copyId, formatted)}
                    className="opacity-0 group-hover/row:opacity-100 focus-visible:opacity-100 transition-opacity shrink-0 mt-0.5 text-muted-foreground hover:text-foreground"
                    title={`Copy ${k} value`}
                    aria-label={`Copy ${k} value`}
                  >
                    {copiedKey === copyId ? (
                      <Check className="w-3 h-3 text-[var(--success)]" strokeWidth={1.5} />
                    ) : (
                      <Copy className="w-3 h-3" strokeWidth={1.5} />
                    )}
                  </button>
                </div>
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

function EventDetail({ event }: { event: Record<string, unknown> }) {
  const fieldMap = useSchemaFieldMap();
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const handleCopy = useCallback((key: string, value: string) => {
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
    }
    void copyText(value).then((ok) => {
      if (ok) {
        setCopiedKey(key);
        copyTimerRef.current = window.setTimeout(() => {
          setCopiedKey((prev) => (prev === key ? null : prev));
          copyTimerRef.current = null;
        }, 1500);
      }
    });
  }, []);

  // Canonical match fields — same set the Matches page surfaces on each row.
  const time = extractTestEventTime(event) ?? extractEventTime(event);
  const action = extractAction(event);
  const entity = extractEntity([event]);
  const ip = extractIp(event);
  const region = extractRegion(event);

  // NAN-5326: label each summary value with the active profile's column, not
  // the UDM names (`event_type`, `user`) that read as fields under OCSF.
  const entityLabel = (() => {
    if (entity.type === 'user') return fieldMap.field('user');
    if (entity.type === 'host') return fieldMap.field('host');
    if (entity.type === 'ip') return fieldMap.field('srcIp');
    return entity.type === 'other' ? 'entity' : entity.type;
  })();
  const canonicalCandidates: Array<[string, string | undefined]> = [
    ['timestamp', time ? formatUtc(time) : undefined],
    [fieldMap.isOcsf ? 'activity_name' : 'event_type', action],
    [entityLabel, entity.label !== 'unknown' ? entity.label : undefined],
    [fieldMap.field('srcIp'), ip],
    ['region', region],
  ];
  const canonical: Array<[string, string]> = [];
  const seenCanonicalKeys = new Set<string>();
  for (const [k, v] of canonicalCandidates) {
    if (typeof v !== 'string' || v.length === 0 || seenCanonicalKeys.has(k)) continue;
    seenCanonicalKeys.add(k);
    canonical.push([k, v]);
  }

  // Expand `unmapped` (and `ext` / raw `event` under OCSF) into leaf entries,
  // drop empty containers (`{}` / `"{}"` / `[]`) and internal bookkeeping keys,
  // and cleanly separate OCSF fields from vendor `unmapped.*` fields and nested objects.
  const { ocsfFlat, unmappedFlat, nested } = useMemo(
    () => expandTestDetailEntries(eventDetailEntries(event, fieldMap.isOcsf), fieldMap.isOcsf),
    [event, fieldMap.isOcsf],
  );

  // Collapse large vendor `unmapped.*` walls by default when standard OCSF fields exist;
  // expand by default when compact (<= 6) or when the event has only unmapped fields.
  const [unmappedOpen, setUnmappedOpen] = useState(
    () => unmappedFlat.length <= UNMAPPED_AUTO_COLLAPSE_THRESHOLD || ocsfFlat.length === 0,
  );
  const [rawJsonOpen, setRawJsonOpen] = useState(false);

  return (
    <div className="p-3 space-y-3 min-w-0">
      {canonical.length > 0 && (
        <div className="space-y-1.5 min-w-0">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-foreground/90">
            <Check className="w-3 h-3 text-[var(--primary)]" strokeWidth={1.75} />
            <span>Match fields</span>
          </div>
          <div className="rounded-sm border border-border overflow-hidden bg-card/40">
            <DetailFieldTable
              section="match"
              rows={canonical}
              isOcsf={fieldMap.isOcsf}
              copiedKey={copiedKey}
              onCopy={handleCopy}
              showHeader={false}
              keyColWidthClass="w-[148px]"
            />
          </div>
        </div>
      )}

      {ocsfFlat.length > 0 && (
        <div className="space-y-1.5 min-w-0" data-testid="test-detail-ocsf-section">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-muted-foreground">
            <Database className="w-3 h-3" strokeWidth={1.5} />
            <span>{fieldMap.isOcsf ? 'OCSF fields' : 'Event fields'}</span>
            <span className="tabular-nums font-normal">{ocsfFlat.length}</span>
          </div>
          <div className="rounded-sm border border-border overflow-hidden bg-card/25">
            <DetailFieldTable
              section="ocsf"
              rows={ocsfFlat}
              isOcsf={fieldMap.isOcsf}
              copiedKey={copiedKey}
              onCopy={handleCopy}
            />
          </div>
        </div>
      )}

      {unmappedFlat.length > 0 && (
        <div
          className="rounded-sm border border-border overflow-hidden bg-card/20 min-w-0"
          data-testid="test-detail-unmapped-section"
        >
          <button
            type="button"
            onClick={() => setUnmappedOpen((v) => !v)}
            aria-expanded={unmappedOpen}
            data-testid="test-unmapped-toggle"
            className="w-full px-2.5 py-1.5 flex items-center gap-1.5 text-left text-[11px] text-foreground/90 hover:bg-muted/40 transition-colors"
          >
            <ChevronRight
              className={cn(
                'w-3 h-3 text-muted-foreground shrink-0 transition-transform duration-150',
                unmappedOpen && 'rotate-90 text-foreground',
              )}
              strokeWidth={1.5}
            />
            <span className="font-medium">Unmapped vendor fields</span>
            <span className="tabular-nums text-muted-foreground">{unmappedFlat.length}</span>
            <span className="ml-auto font-mono text-[10px] text-muted-foreground/75 truncate">
              unmapped.*
            </span>
          </button>
          {unmappedOpen && (
            <div className="border-t border-border">
              <DetailFieldTable
                section="unmapped"
                rows={unmappedFlat}
                isOcsf={fieldMap.isOcsf}
                copiedKey={copiedKey}
                onCopy={handleCopy}
              />
            </div>
          )}
        </div>
      )}

      {nested.length > 0 && (
        <div className="space-y-1.5 min-w-0">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-muted-foreground">
            <span>Nested</span>
            <span className="tabular-nums font-normal">{nested.length}</span>
          </div>
          {nested.map(([k, v]) => (
            <div key={k} className="min-w-0">
              <div className="text-[10.5px] font-mono text-muted-foreground mb-1">
                <FieldName name={k} isOcsf={fieldMap.isOcsf} className="text-muted-foreground" />
              </div>
              <CodeBlock language="json" value={v} copyable maxHeightClassName="max-h-[220px]" />
            </div>
          ))}
        </div>
      )}

      <div className="rounded-sm border border-border overflow-hidden bg-card/20 min-w-0">
        <button
          type="button"
          onClick={() => setRawJsonOpen((v) => !v)}
          aria-expanded={rawJsonOpen}
          data-testid="test-raw-json-toggle"
          className="w-full px-2.5 py-1.5 flex items-center gap-1.5 text-left text-[11px] text-muted-foreground hover:text-foreground hover:bg-muted/40 transition-colors"
        >
          <ChevronRight
            className={cn(
              'w-3 h-3 shrink-0 transition-transform duration-150',
              rawJsonOpen && 'rotate-90 text-foreground',
            )}
            strokeWidth={1.5}
          />
          <span className="font-medium">Raw JSON</span>
        </button>
        {rawJsonOpen && (
          <div className="border-t border-border p-2">
            <CodeBlock language="json" value={event} copyable maxHeightClassName="max-h-[260px]" />
          </div>
        )}
      </div>
    </div>
  );
}

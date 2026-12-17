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
  Undo2,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { Button } from '@/components/ui/button';
import { Separator } from '@/components/ui/separator';
import { ScrollArea } from '@/components/ui/scroll-area';
import { DateTimeRangePicker } from '@/components/ui/date-time-range-picker';
import { cn } from '@/lib/utils';
import type { TestDetectionResult, TimeRange } from '@/lib/api/types';
import { toApiTimeRange, type TimeRangeValue } from '@/hooks/use-api';
import { QueryEditor } from '@/components/editor';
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
  getFieldValue,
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
  }) => Promise<TestDetectionResult>;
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
  onApplyQuery,
  dataset,
  scheduleCron,
  lookbackMinutes,
}: TestDrawerProps) {
  const [timeRange, setTimeRange] = useState<TimeRangeValue>(DEFAULT_TIME_RANGE);
  const [run, setRun] = useState<TestDetectionResult | null>(null);
  const [running, setRunning] = useState(false);
  const [selectedIndex, setSelectedIndex] = useState<number | null>(null);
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
  const runRef = useRef<() => Promise<void>>(null);
  const wasOpenRef = useRef(false);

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
        ? await runSavedTest({ id: ruleId, days, timeRange: apiRange })
        : await runUnsavedTest({
            query: workingQuery,
            timeRange: apiRange,
            dataset,
            scheduleCron,
            lookbackMinutes,
          });
      setRun(result);
      setLastRunAt(new Date());
      if (selectedIndex !== null && result.sample_events[selectedIndex] == null) {
        setSelectedIndex(result.sample_events.length > 0 ? 0 : null);
      } else if (selectedIndex === null && result.sample_events.length > 0) {
        setSelectedIndex(0);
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
    runSavedTest,
    runUnsavedTest,
    selectedIndex,
    dataset,
    scheduleCron,
    lookbackMinutes,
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

  const events = run?.sample_events || [];
  const selected = selectedIndex != null ? events[selectedIndex] : null;

  return (
    <>
      {/* No backdrop — the editor row stays fully visible/readable while
          the drawer is open. Esc + the close button in the drawer header
          handle dismissal. */}

      {/* Drawer — slides up from the bottom of the editor row. */}
      <div
        className={cn(
          'absolute left-0 right-0 bottom-0 z-50 flex flex-col bg-[var(--panel)] transition-transform duration-300 ease-out',
          // Border-t and shadow are both gated on `open`: the 2px primary
          // border is the drawer's visual "lip" and would peek above the
          // BottomTray as a random green stripe when offscreen, and the
          // upward shadow on a translated element renders at the translated
          // position — leaking a dark fringe above the editor row in light
          // theme (NAN-621).
          open
            ? 'translate-y-0 border-t-2 border-[var(--primary)]/60 shadow-[0_-2px_8px_-4px_rgba(0,0,0,0.12)]'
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
            <div className="text-[10.5px] font-mono uppercase tracking-[0.12em] text-muted-foreground mb-1">
              Editor (current)
            </div>
            <pre className="max-h-48 overflow-auto rounded-[3px] border border-border bg-background p-2 font-mono text-[11px] whitespace-pre-wrap break-all">
              {query}
            </pre>
          </div>
          <div className="min-w-0">
            <div className="text-[10.5px] font-mono uppercase tracking-[0.12em] text-muted-foreground mb-1">
              Test panel (will replace)
            </div>
            <pre className="max-h-48 overflow-auto rounded-[3px] border border-border bg-background p-2 font-mono text-[11px] whitespace-pre-wrap break-all">
              {workingQuery}
            </pre>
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

      <TestSparkline result={run} />

      <div className="flex-1 min-h-0 flex">
        <div className="flex-1 min-w-0 border-r border-border flex flex-col min-h-0">
          <div className="px-3 py-1.5 border-b border-border text-[10.5px] font-mono uppercase tracking-[0.12em] text-muted-foreground">
            Matched events
            {events.length > 0 && <span className="normal-case tracking-normal ml-2">· {events.length} shown</span>}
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

        <div className="w-[420px] shrink-0 flex flex-col min-h-0 bg-background/40">
          <div className="px-3 py-1.5 border-b border-border text-[10.5px] font-mono uppercase tracking-[0.12em] text-muted-foreground">
            Event detail
          </div>
          <ScrollArea className="flex-1 min-h-0">
            {selected ? <EventDetail event={selected} /> : (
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
      <div className="h-7 px-3 flex items-center gap-2 border-b border-border/60 text-[10px] font-mono uppercase tracking-[0.12em] text-muted-foreground">
        <ArrowLeft className="w-3 h-3 rotate-[-90deg]" strokeWidth={1.75} />
        {dirty ? 'Test query' : 'Working query'}
        {dirty ? (
          <span
            data-testid="test-query-status"
            className="normal-case tracking-normal text-[var(--warning)] flex items-center gap-1"
          >
            {editorChanged
              ? '· edited in this panel — testing this, not the rule (rule changed since)'
              : '· edited in this panel — testing this, not the rule'}
          </span>
        ) : (
          <span
            data-testid="test-query-status"
            className="normal-case tracking-normal text-muted-foreground/70"
          >
            · synced with editor
          </span>
        )}
        <div className="flex-1" />
        <span className="normal-case tracking-normal text-muted-foreground/70">⌘↵ run</span>
        {onReset && (
          <button
            type="button"
            onClick={onReset}
            className="inline-flex items-center gap-1 h-5 px-1.5 rounded-[3px] text-muted-foreground hover:text-foreground hover:bg-[color-mix(in_srgb,var(--foreground)_5%,transparent)] normal-case tracking-normal"
            title="Discard the panel edit and test the editor's current query"
          >
            <Undo2 className="w-2.5 h-2.5" strokeWidth={1.75} />
            use rule query
          </button>
        )}
        {onApply && (
          <button
            type="button"
            onClick={onApply}
            disabled={running}
            className={cn(
              'inline-flex items-center gap-1 h-5 px-2 rounded-[3px] text-[10px] font-mono font-semibold uppercase tracking-[0.08em] border transition-colors',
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
      <div className="max-h-[160px] overflow-auto">
        <QueryEditor
          value={value}
          onChange={onChange}
          onSubmit={onRun}
          minHeight={60}
          maxHeight={160}
          fontSize={11.5}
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
        <span className="text-[11.5px] font-mono font-semibold uppercase tracking-[0.12em] text-foreground">
          Test rule
        </span>
        {queryDirty && (
          <span
            className="inline-flex items-center gap-1 h-5 px-1.5 rounded-[3px] text-[9.5px] font-mono font-semibold tracking-[0.08em] uppercase text-[var(--warning)]"
            style={{ background: 'color-mix(in srgb, var(--warning) 15%, transparent)' }}
            title="Testing a query edited in this panel, not the rule in the editor"
          >
            <span className="w-1 h-1 rounded-full bg-[var(--warning)]" />
            panel query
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
        className="h-6 text-[10.5px] px-2 gap-1 font-mono"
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
            liveMode ? 'bg-[var(--success)] animate-pulse' : 'bg-muted-foreground',
          )}
        />
        <span className="text-[10.5px] font-mono uppercase tracking-[0.08em] font-semibold">Live</span>
      </button>

      <div className="flex-1 min-w-0" />

      <div className="flex items-center gap-3 text-[11px] font-mono text-muted-foreground overflow-hidden min-w-0">
        {failedWindows > 0 && (
          <span
            className="inline-flex items-center gap-1 h-5 px-1.5 rounded-[3px] text-[9.5px] font-mono font-semibold tracking-[0.08em] uppercase text-[var(--warning)] whitespace-nowrap"
            style={{ background: 'color-mix(in srgb, var(--warning) 15%, transparent)' }}
            title={
              errorSample
                ? `Query errored in ${failedWindows} window(s) — counts undercount. e.g. ${errorSample}`
                : `Query errored in ${failedWindows} window(s) — counts undercount`
            }
          >
            <span className="w-1 h-1 rounded-full bg-[var(--warning)]" />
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
        <span className="text-[9.5px] font-mono text-muted-foreground uppercase tracking-[0.12em]">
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
            {result ? 'no matches in window' : '—'}
          </div>
        ) : (
          buckets.map((b, i) => (
            <div key={i} className="flex-1 relative group">
              <div
                className="absolute bottom-0 left-0 right-0 rounded-[1px] bg-[var(--destructive)]/80"
                style={{ height: `${Math.max(b.ratio * 100, 2)}%` }}
              />
              <div className="absolute -top-6 left-1/2 -translate-x-1/2 opacity-0 group-hover:opacity-100 pointer-events-none px-1.5 py-0.5 rounded-sm bg-card border border-border text-[10px] font-mono whitespace-nowrap z-10 shadow-lg">
                <span className="text-[var(--destructive)]">
                  {b.count} match{b.count === 1 ? '' : 'es'}
                </span>
                <span className="text-muted-foreground"> · {b.label}</span>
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

function EventRow({
  event,
  selected,
  onSelect,
  index,
}: {
  event: Record<string, unknown>;
  selected: boolean;
  onSelect: () => void;
  index: number;
}) {
  const fieldMap = useSchemaFieldMap();
  const previewKeys = useMemo(() => buildPreviewKeys(fieldMap.isOcsf), [fieldMap.isOcsf]);
  const time = extractTestEventTime(event) ?? extractEventTime(event);
  const entity = extractEntity([event]);

  // Same PREVIEW_KEYS walk the Matches EventViewer does — picks the first N
  // non-empty UDM fields so rows read the same across log sources.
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
        'w-full text-left px-3 py-2 border-l-2 border-b border-border/60 transition-colors',
        selected
          ? 'bg-[color-mix(in_srgb,var(--primary)_6%,transparent)] border-l-[var(--primary)]'
          : 'border-l-transparent hover:bg-[color-mix(in_srgb,var(--foreground)_2.5%,transparent)]',
      )}
    >
      <div className="flex items-start gap-2">
        <span className="w-[6px] h-[6px] rounded-full bg-[var(--destructive)] shrink-0 mt-[5px]" />
        <span className="font-mono text-[10px] text-muted-foreground/70 tabular-nums w-[28px] shrink-0 pt-[1px]">
          #{index + 1}
        </span>
        <span className="font-mono text-[10.5px] text-muted-foreground tabular-nums w-[200px] shrink-0 pt-[1px]">
          {time ? formatUtc(time) : '—'}
        </span>
        <div className="shrink-0 pt-[1px]">
          <EventEntityGlyph type={entity.type} />
        </div>
        <div className="flex-1 min-w-0">
          <div className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5 font-mono text-[10.5px] leading-[1.45]">
            {previewPairs.length === 0 ? (
              <span className="text-muted-foreground/60">no key fields</span>
            ) : (
              previewPairs.map(([k, v]) => (
                <span key={k} className="inline-flex items-baseline gap-1 min-w-0">
                  <FieldName
                    name={k}
                    suffix=":"
                    isOcsf={fieldMap.isOcsf}
                    className="text-muted-foreground/80 shrink-0"
                  />
                  <span className="text-foreground truncate max-w-[220px]">{v}</span>
                </span>
              ))
            )}
          </div>
        </div>
      </div>
    </button>
  );
}

function EventDetail({ event }: { event: Record<string, unknown> }) {
  const fieldMap = useSchemaFieldMap();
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
  const canonical: Array<[string, string | undefined]> = [
    ['timestamp', time ? formatUtc(time) : undefined],
    [fieldMap.isOcsf ? 'activity_name' : 'event_type', action],
    [entityLabel, entity.label !== 'unknown' ? entity.label : undefined],
    [fieldMap.field('srcIp'), ip],
    ['region', region],
  ].filter((pair): pair is [string, string] => typeof pair[1] === 'string' && pair[1].length > 0);

  // Expand `unmapped` (and `ext` / raw `event` under OCSF) into leaf entries,
  // drop empty containers (`{}` / `"{}"` / `[]`) and internal bookkeeping keys,
  // and split into top-level vs nested lists.
  const { flat, nested } = useMemo(
    () => expandTestDetailEntries(eventDetailEntries(event, fieldMap.isOcsf), fieldMap.isOcsf),
    [event, fieldMap.isOcsf],
  );

  return (
    <div className="p-3 space-y-3">
      {canonical.length > 0 && (
        <>
          <div className="flex items-center gap-1.5 text-[10px] font-mono uppercase tracking-[0.12em] text-[var(--primary)]">
            <Check className="w-3 h-3" strokeWidth={1.75} />
            Match fields
            <span className="ml-auto normal-case tracking-normal text-muted-foreground/70">summary</span>
          </div>
          <dl
            className="space-y-1 font-mono text-[11px] p-2 rounded border"
            style={{
              borderColor: 'color-mix(in srgb, var(--primary) 30%, transparent)',
              background: 'color-mix(in srgb, var(--primary) 6%, transparent)',
            }}
          >
            {canonical.map(([k, v]) => (
              <div key={k} className="flex items-baseline gap-2">
                <dt className="text-muted-foreground shrink-0 min-w-[90px] truncate">{k}</dt>
                <dd className="text-foreground break-all">{v}</dd>
              </div>
            ))}
          </dl>
        </>
      )}

      <div className="flex items-center gap-1.5 text-[10px] font-mono uppercase tracking-[0.12em] text-muted-foreground">
        <Database className="w-3 h-3" strokeWidth={1.75} />
        All top-level fields
        <span className="ml-auto normal-case tracking-normal">{flat.length}</span>
      </div>
      <dl className="space-y-1 font-mono text-[11px]">
        {flat.map(([k, v]) => (
          <div key={k} className="flex items-baseline gap-2">
            <dt className="flex items-center shrink-0 min-w-[120px] max-w-[200px] overflow-hidden">
              <FieldName
                name={k}
                isOcsf={fieldMap.isOcsf}
                truncate
                className="text-muted-foreground min-w-0 max-w-full"
              />
            </dt>
            <dd className="text-foreground break-all">{formatTestValue(v, k)}</dd>
          </div>
        ))}
      </dl>

      {nested.length > 0 && (
        <>
          <Separator />
          <div className="flex items-center gap-1.5 text-[10px] font-mono uppercase tracking-[0.12em] text-muted-foreground">
            Nested
            <span className="ml-auto normal-case tracking-normal">{nested.length}</span>
          </div>
          {nested.map(([k, v]) => (
            <div key={k}>
              <div className="text-[10.5px] font-mono text-muted-foreground mb-1">
                <FieldName name={k} isOcsf={fieldMap.isOcsf} className="text-muted-foreground" />
              </div>
              <pre className="font-mono text-[10.5px] leading-[1.5] bg-[color-mix(in_srgb,var(--foreground)_3%,transparent)] border border-border rounded p-2 whitespace-pre-wrap break-all max-h-[240px] overflow-auto">
                {JSON.stringify(v, null, 2)}
              </pre>
            </div>
          ))}
        </>
      )}

    </div>
  );
}

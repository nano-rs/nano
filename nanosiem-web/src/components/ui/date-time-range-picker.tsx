// SPDX-License-Identifier: AGPL-3.0-or-later

import * as React from 'react';
import { format } from 'date-fns';
import { formatInTimeZone } from 'date-fns-tz';
import { ArrowRight, CalendarDays, ChevronDown, Clock } from 'lucide-react';
import { DayFlag, SelectionState, UI } from 'react-day-picker';
import { Calendar } from '@/components/ui/calendar';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover';
import { TimelineRangeSlider } from '@/components/ui/timeline-range-slider';
import { cn } from '@/lib/utils';
import { useIsMobile } from '@/hooks/use-mobile';
import { useViewPreference } from '@/hooks/use-view-preference';
// Import straight from the source module rather than the hooks barrel: the
// desktop app reuses this picker, and hooks/use-api pulls in the whole API
// client (fetch + localStorage), which a Tauri webview must never load.
import { formatTimeWindowLabel, toApiTimeRange, TIME_RANGE_PRESETS, type TimeRangeValue } from '@/lib/time-range';

interface DateTimeRangePickerProps {
  value: TimeRangeValue;
  onChange: (value: TimeRangeValue) => void;
  className?: string;
  variant?: 'default' | 'search';
  aiMode?: boolean;
  /** Popover alignment (default: "end" on desktop, "center" on mobile) */
  align?: 'start' | 'center' | 'end';
  /** Initial mode when popover opens (default: "custom" on desktop, "presets" on mobile) */
  defaultMode?: 'presets' | 'custom';
  /** Optional uppercase mono label rendered inside the trigger before the
      time value (e.g. "against"). When set, the trigger also shows a
      trailing chevron for popover affordance. Used by surfaces that want
      the label fused into the same pill as the value (rule-test drawer). */
  labelPrefix?: string;
  /** Extra classes for the portalled popover surface. Desktop Studios use this
      to lift the picker above their modal backdrop. */
  popoverClassName?: string;
  /** Optional hard cap on the selectable range, in days (NAN-742). When
      set: presets longer than the cap are hidden, and once the user has
      anchored a date in the custom calendar, dates more than `maxRangeDays`
      from that anchor become disabled. Default `undefined` = unconstrained,
      so existing call sites (Search, Dashboards, etc.) are unaffected.
      Used by the rule-test drawer to mirror the backend's 14-day cap. */
  maxRangeDays?: number;
  /** Trigger text that replaces the formatted `value` while the consumer is
      moving the window itself (Search's live tail rolls it to now, NAN-3263).
      The popover still edits `value`. */
  displayOverride?: string;
  /** Hover text for the trigger (e.g. the exact rolling start–end). */
  displayTitle?: string;
}

// Presets organized by category — mirrors mockup `CalendarPopover` grouping
// (Relative = duration-from-now, Absolute = calendar-boundaried). The list now
// lives in lib/time-range.ts so the desktop app offers the same ranges.
// `short` is the desktop chip-row label; mobile keeps the long form.
const presetCategories = TIME_RANGE_PRESETS;

// Compute a preset's duration in days by running it through the same parser
// the rest of the app uses. Runs on every render of the constrained picker
// (rare — `maxRangeDays` is opt-in, only the rule tester uses it today), and
// the categories list is short, so the work is negligible.
function presetDurationDays(presetValue: string): number {
  try {
    const range = toApiTimeRange(presetValue);
    return (
      (new Date(range.end).getTime() - new Date(range.start).getTime()) / 86_400_000
    );
  } catch {
    return Infinity; // unknown preset → treat as too-long, hide it under any cap
  }
}

export function DateTimeRangePicker({ value, onChange, className, variant = 'default', aiMode = false, align, defaultMode, labelPrefix, popoverClassName, maxRangeDays, displayOverride, displayTitle }: DateTimeRangePickerProps) {
  const [open, setOpen] = React.useState(false);
  const isMobile = useIsMobile();
  // Always show custom picker expanded by default (desktop), presets first on mobile
  const [mode, setMode] = React.useState<'presets' | 'custom'>(defaultMode || 'custom');
  // Mobile custom: which field is being picked
  const [mobileCustomStep, setMobileCustomStep] = React.useState<'start' | 'end'>('start');
  const [startDate, setStartDate] = React.useState<Date | undefined>(value.start);
  const [endDate, setEndDate] = React.useState<Date | undefined>(value.end);
  const [startTime, setStartTime] = React.useState(value.start ? format(value.start, 'HH:mm:ss') : '00:00:00');
  const [endTime, setEndTime] = React.useState(value.end ? format(value.end, 'HH:mm:ss') : '23:59:59');
  // Desktop: show the 2-month calendar grid expanded by default; analysts can
  // still collapse it via the calendar toggle and the choice persists.
  const [calendarPref, setCalendarPref] = useViewPreference<'shown' | 'hidden'>(
    'time-picker-calendar',
    'shown',
  );
  const showCalendar = calendarPref === 'shown';
  // True once the user has staged an edit (slider/calendar/date inputs)
  // this open — suppresses the sidebar's active-preset highlight so a
  // stale preset doesn't stay lit next to a diverged staged range.
  const [staged, setStaged] = React.useState(false);

  // Transient warning shown when a range click exceeds `maxRangeDays`. We
  // reject the click in `onSelect` (keeping the previous valid selection)
  // rather than letting react-day-picker's `max` wipe the whole range, and
  // surface this little message so the user understands why their click
  // didn't take.
  const [capWarning, setCapWarning] = React.useState<string | null>(null);
  React.useEffect(() => {
    if (!capWarning) return;
    const t = setTimeout(() => setCapWarning(null), 3500);
    return () => clearTimeout(t);
  }, [capWarning]);

  // Filter presets that exceed the cap when one is set. Computed inside the
  // component so it picks up `maxRangeDays` reactively. Also drops any whole
  // category that ends up empty after filtering, so the heading doesn't
  // dangle.
  const visiblePresetCategories = React.useMemo(() => {
    if (maxRangeDays === undefined) return presetCategories;
    return presetCategories
      .map((category) => ({
        ...category,
        presets: category.presets.filter(
          (p) => presetDurationDays(p.value) <= maxRangeDays,
        ),
      }))
      .filter((category) => category.presets.length > 0);
  }, [maxRangeDays]);

  // Sync internal state when value prop changes externally (e.g., from chart selection).
  // NAN-2836: never while the popover is open. The staged dates/times ARE the
  // analyst's in-progress edit, and a live-tail tick re-anchors the page's
  // range every interval. Syncing here overwrote the edit with the tail's
  // (old) window, so Apply sent the previous range back. The on-open effect
  // below re-stages from `value` each time the popover opens, and closing
  // re-runs this sync, so a cancelled edit still falls back to `value`.
  React.useEffect(() => {
    if (open) return;
    if (value.type === 'custom' && value.start && value.end) {
      setStartDate(value.start);
      setEndDate(value.end);
      setStartTime(formatInTimeZone(value.start, 'UTC', 'HH:mm:ss'));
      setEndTime(formatInTimeZone(value.end, 'UTC', 'HH:mm:ss'));
    }
  }, [open, value.type, value.start?.getTime(), value.end?.getTime()]);

  // Desktop: open to custom view with presets on the left
  // Mobile: open to presets (simpler, most common use case)
  React.useEffect(() => {
    if (open) {
      setMode(isMobile ? 'presets' : 'custom');
      setMobileCustomStep('start');
    }
  }, [open, isMobile]);

  // On open, reflect the active value — preset or custom — into the staged
  // dates so the timeline slider and calendar show the current range rather
  // than a stale/default one. Presets resolve through the same parser the
  // search path uses. Unbounded presets ("All time") are left unstaged: no
  // pill, Apply disabled until the user picks something concrete.
  React.useEffect(() => {
    if (!open) return;
    setStaged(false);
    const resolved = toApiTimeRange(value);
    const start = new Date(resolved.start);
    const end = new Date(resolved.end);
    if ((end.getTime() - start.getTime()) / 86_400_000 > 366) {
      setStartDate(undefined);
      setEndDate(undefined);
      return;
    }
    // Stage calendar-day Dates built from the UTC components: Apply reads
    // the staged Dates' *local* y/m/d as the UTC day, so staging the raw
    // parsed Date would shift presets by a day for users west of UTC.
    setStartDate(new Date(start.getUTCFullYear(), start.getUTCMonth(), start.getUTCDate()));
    setEndDate(new Date(end.getUTCFullYear(), end.getUTCMonth(), end.getUTCDate()));
    setStartTime(formatInTimeZone(start, 'UTC', 'HH:mm:ss'));
    setEndTime(formatInTimeZone(end, 'UTC', 'HH:mm:ss'));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  const displayValue = React.useMemo(() => {
    if (displayOverride) return displayOverride;
    if (value.type === 'preset' && value.preset) {
      return value.preset;
    }
    if (value.type === 'custom' && value.start && value.end) {
      return `${formatInTimeZone(value.start, 'UTC', 'MMM d, HH:mm')} - ${formatInTimeZone(value.end, 'UTC', 'MMM d, HH:mm')} UTC`;
    }
    return 'Select time range';
  }, [value, displayOverride]);

  // NAN-3884: the trigger keeps a relative pick relative ("Last 7 days"); the
  // window it resolves to right now lives in the hover text, in the viewer's
  // timezone. Re-resolved on each hover so a long-open page never shows a
  // stale window.
  const [titleNow, setTitleNow] = React.useState(() => Date.now());
  const resolvedTitle = React.useMemo(() => {
    if (displayTitle) return displayTitle;
    if (value.type === 'preset' && !value.preset) return undefined;
    if (value.type === 'custom' && !(value.start && value.end)) return undefined;
    try {
      return formatTimeWindowLabel(value, toApiTimeRange(value), undefined, new Date(titleNow));
    } catch {
      return undefined;
    }
    // titleNow re-resolves a relative preset against the hover moment.
  }, [value, displayTitle, titleNow]);
  const refreshTitle = () => setTitleNow(Date.now());

  const handlePresetSelect = (preset: string) => {
    setMode('presets');
    // Include refreshedAt to ensure re-selecting the same preset triggers a fresh search
    onChange({ type: 'preset', preset, refreshedAt: Date.now() });
    setOpen(false);
  };

  const handleCustomClick = () => {
    // Legacy handler kept for the mobile layout. Desktop now always shows the
    // calendar, so this only fires on the mobile "Custom range..." link.
    setMode('custom');
  };

  const parseTime = (timeStr: string): [number, number, number] => {
    const parts = timeStr.split(':').map(Number);
    return [parts[0] || 0, parts[1] || 0, parts[2] || 0];
  };

  const handleApplyCustom = () => {
    if (startDate && endDate) {
      const [startHour, startMin, startSec] = parseTime(startTime);
      const [endHour, endMin, endSec] = parseTime(endTime);
      
      // Create UTC dates from the selected calendar dates and times
      const start = new Date(Date.UTC(
        startDate.getFullYear(),
        startDate.getMonth(),
        startDate.getDate(),
        startHour,
        startMin,
        startSec,
        0
      ));
      
      const end = new Date(Date.UTC(
        endDate.getFullYear(),
        endDate.getMonth(),
        endDate.getDate(),
        endHour,
        endMin,
        endSec,
        999
      ));
      
      // refreshedAt mirrors the preset path: Apply should always re-run the
      // consumer's search, even when the staged range equals the applied one
      // (Search.tsx diffs timeRange by JSON to decide whether to re-query).
      onChange({ type: 'custom', start, end, refreshedAt: Date.now() });
      setOpen(false);
    }
  };

  const isPresetSelected = (preset: string) => {
    // Highlight the applied preset until the user stages a divergent edit
    return !staged && value.type === 'preset' && value.preset === preset;
  };

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <Button
          variant="outline"
          data-testid="time-range-trigger"
          title={resolvedTitle}
          onPointerEnter={refreshTitle}
          onFocus={refreshTitle}
          className={cn(
            variant === 'search'
              ? 'h-[34px] rounded-md border px-3 justify-center text-left font-mono text-[12px] transition-colors'
              : 'h-[44px] rounded-lg border px-3 justify-center text-left font-medium text-sm transition-all duration-500 ease-out',
            aiMode
              ? 'bg-ai-bg-subtle border-ai-border text-ai hover:bg-ai-bg'
              : 'bg-card border-border text-foreground hover:bg-card',
            className
          )}
        >
          <Clock className={cn('', variant === 'search' ? 'w-[13px] h-[13px]' : 'w-4 h-4', aiMode ? 'text-ai' : 'text-muted-foreground')} />
          {labelPrefix && (
            <span className="mr-1.5 font-mono text-[10.5px] uppercase tracking-[0.08em] text-muted-foreground">
              {labelPrefix}
            </span>
          )}
          <span className="truncate">{displayValue}</span>
          {labelPrefix && (
            <ChevronDown className="ml-1.5 w-[11px] h-[11px] text-muted-foreground/70 shrink-0" />
          )}
        </Button>
      </PopoverTrigger>
      <PopoverContent
        className={cn(
          "p-0 bg-popover border-border-2 rounded-xl shadow-[0_40px_100px_rgba(0,0,0,0.6)] overflow-hidden",
          isMobile ? "w-[calc(100vw-2rem)]" : "w-[560px] max-w-[calc(100vw-16px)]",
          popoverClassName,
        )}
        align={align || (isMobile ? "center" : "end")}
        sideOffset={8}
      >
        {isMobile ? (
          /* ── Mobile layout: presets list or single stacked calendar ── */
          <div className="max-h-[70vh] overflow-y-auto">
            {mode === 'presets' ? (
              <div className="p-3 space-y-3">
                {visiblePresetCategories.map((category, idx) => (
                  <div key={category.label}>
                    <div className="text-[10px] font-sans uppercase tracking-[0.08em] text-muted-foreground px-2 mb-1">{category.label}</div>
                    <div className="space-y-0.5">
                      {category.presets.map((preset) => (
                        <button
                          key={preset.value}
                          data-testid="time-preset"
                          data-preset={preset.value}
                          onClick={() => handlePresetSelect(preset.value)}
                          className={cn(
                            'w-full text-left px-3 py-2.5 text-sm rounded-lg transition-colors',
                            isPresetSelected(preset.value)
                              ? 'bg-primary/20 text-primary font-medium'
                              : 'text-foreground hover:bg-accent/50'
                          )}
                        >
                          {preset.label}
                        </button>
                      ))}
                    </div>
                    {idx < presetCategories.length - 1 && (
                      <div className="border-t border-border mt-3" />
                    )}
                  </div>
                ))}
                <div className="border-t border-border pt-2">
                  <button
                    onClick={handleCustomClick}
                    className="w-full text-left px-3 py-2.5 text-sm rounded-lg transition-colors text-foreground hover:bg-accent/50"
                  >
                    Custom range...
                  </button>
                </div>
              </div>
            ) : (
              <div className="p-4 space-y-3">
                <div className="text-xs font-sans text-muted-foreground text-center">All times are in UTC</div>
                {/* Step tabs */}
                <div className="flex rounded-lg bg-muted/30 p-0.5">
                  <button
                    onClick={() => setMobileCustomStep('start')}
                    className={cn('flex-1 py-1.5 text-xs font-sans font-medium rounded-md transition-all', mobileCustomStep === 'start' ? 'bg-accent text-foreground' : 'text-muted-foreground')}
                  >
                    Start {startDate && <span className="text-[10px] opacity-70">({format(startDate, 'MMM d')})</span>}
                  </button>
                  <button
                    onClick={() => setMobileCustomStep('end')}
                    className={cn('flex-1 py-1.5 text-xs font-sans font-medium rounded-md transition-all', mobileCustomStep === 'end' ? 'bg-accent text-foreground' : 'text-muted-foreground')}
                  >
                    End {endDate && <span className="text-[10px] opacity-70">({format(endDate, 'MMM d')})</span>}
                  </button>
                </div>
                {/* Single calendar */}
                <Calendar
                  mode="single"
                  showOutsideDays={false}
                  selected={mobileCustomStep === 'start' ? startDate : endDate}
                  onSelect={(date) => {
                    if (mobileCustomStep === 'start') {
                      // Re-anchoring start: if there's an existing end and
                      // the new start would exceed the cap, reject and warn.
                      // (The disabled predicate already greys the same
                      // dates out — this is the click-time backstop in case
                      // the predicate ever drifts.)
                      if (
                        maxRangeDays !== undefined &&
                        date &&
                        endDate &&
                        (endDate.getTime() - date.getTime()) / 86_400_000 > maxRangeDays
                      ) {
                        setCapWarning(
                          `Range capped at ${maxRangeDays} days — kept your previous selection.`,
                        );
                        return;
                      }
                      setCapWarning(null);
                      setStartDate(date);
                      setMobileCustomStep('end');
                    } else {
                      // Picking end: same backstop in the forward direction.
                      if (
                        maxRangeDays !== undefined &&
                        date &&
                        startDate &&
                        (date.getTime() - startDate.getTime()) / 86_400_000 > maxRangeDays
                      ) {
                        setCapWarning(
                          `Range capped at ${maxRangeDays} days — kept your previous selection.`,
                        );
                        return;
                      }
                      setCapWarning(null);
                      setEndDate(date);
                    }
                  }}
                  disabled={(date) => {
                    const now = new Date();
                    const utcToday = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), 23, 59, 59, 999));
                    if (date > utcToday) return true;
                    // End picker: disable anything before start, AND (when
                    // capped) anything more than `maxRangeDays` after start.
                    if (mobileCustomStep === 'end' && startDate) {
                      if (date < startDate) return true;
                      if (maxRangeDays !== undefined) {
                        const diffDays =
                          (date.getTime() - startDate.getTime()) / 86_400_000;
                        if (diffDays > maxRangeDays) return true;
                      }
                    }
                    // Start picker: when capped and an end is already set,
                    // mirror the constraint backwards so re-anchoring the
                    // start can't widen the range past the cap.
                    if (mobileCustomStep === 'start' && endDate && maxRangeDays !== undefined) {
                      const diffDays =
                        (endDate.getTime() - date.getTime()) / 86_400_000;
                      if (diffDays > maxRangeDays) return true;
                    }
                    return false;
                  }}
                  className="rounded-lg border border-border"
                  classNames={{
                    [UI.CaptionLabel]: 'text-sm font-sans font-medium text-foreground',
                    [UI.PreviousMonthButton]: 'h-7 w-7 bg-transparent p-0 opacity-50 hover:opacity-100 border border-border text-muted-foreground hover:text-primary rounded-md inline-flex items-center justify-center',
                    [UI.NextMonthButton]: 'h-7 w-7 bg-transparent p-0 opacity-50 hover:opacity-100 border border-border text-muted-foreground hover:text-primary rounded-md inline-flex items-center justify-center',
                    [UI.Weekday]: 'text-muted-foreground rounded-md w-8 font-sans font-normal text-[0.8rem]',
                    [UI.DayButton]: 'h-8 w-8 p-0 font-normal text-foreground hover:bg-accent rounded-md inline-flex items-center justify-center',
                    [SelectionState.selected]: '[&>button]:bg-primary [&>button]:text-primary-foreground [&>button]:hover:bg-primary [&>button]:hover:text-primary [&>button]:focus:bg-primary [&>button]:focus:text-foreground',
                    [DayFlag.today]: '[&>button]:bg-accent [&>button]:text-foreground',
                    [DayFlag.outside]: 'text-muted-foreground opacity-50',
                    [DayFlag.disabled]: 'text-muted-foreground opacity-50',
                  }}
                />
                {capWarning && (
                  <div
                    role="status"
                    className="px-2 py-1.5 rounded-sm border border-[var(--warning)]/40 bg-[var(--warning)]/10 text-[11px] font-mono text-foreground/85"
                  >
                    {capWarning}
                  </div>
                )}
                {/* Time input */}
                <div className="flex items-center gap-2">
                  <Clock className="w-4 h-4 text-muted-foreground flex-shrink-0" />
                  <Input
                    type="text"
                    value={mobileCustomStep === 'start' ? startTime : endTime}
                    onChange={(e) => mobileCustomStep === 'start' ? setStartTime(e.target.value) : setEndTime(e.target.value)}
                    placeholder={mobileCustomStep === 'start' ? '00:00:00' : '23:59:59'}
                    className="bg-background border-border text-foreground rounded-lg h-8 text-sm font-mono flex-1"
                  />
                </div>
                <div className="flex justify-between gap-2 pt-2 border-t border-border">
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => setMode('presets')}
                    className="text-muted-foreground hover:text-primary hover:bg-accent/50 rounded-lg"
                  >
                    Back
                  </Button>
                  <div className="flex gap-2">
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => setOpen(false)}
                      className="text-muted-foreground hover:text-primary hover:bg-accent/50 rounded-lg"
                    >
                      Cancel
                    </Button>
                    <Button
                      size="sm"
                      onClick={handleApplyCustom}
                      disabled={!startDate || !endDate}
                      className="bg-primary hover:bg-primary/90 rounded-lg"
                    >
                      Apply
                    </Button>
                  </div>
                </div>
              </div>
            )}
          </div>
        ) : (
          /* ── Desktop layout: slider-first single column — timeline slider,
                preset chip row, collapsible calendar, From/To inputs ── */
          <div className="px-3 py-2.5 min-w-0 flex flex-col">
              {/* Experimental timeline slider (design spike) — the primary
                  custom-range surface, day-granular. Slider picks reset
                  times to whole-day bounds; fine-tune via inputs or the
                  collapsible calendar below. */}
              <TimelineRangeSlider
                startDate={startDate}
                endDate={endDate}
                maxRangeDays={maxRangeDays}
                onChange={(s, e) => {
                  setCapWarning(null);
                  setStaged(true);
                  setStartDate(s);
                  setEndDate(e);
                  setStartTime('00:00:00');
                  setEndTime('23:59:59');
                }}
                className="pb-0.5 mb-2"
              />

              {/* preset chips — same values the old sidebar applied, in one
                  dense mono row; category groups separated by a hairline */}
              <div className="border-t border-border pt-2 flex flex-wrap items-center gap-1">
                {visiblePresetCategories.map((category, ci) => (
                  <React.Fragment key={category.label}>
                    {ci > 0 && <span className="w-px h-4 bg-border mx-1 shrink-0" />}
                    {category.presets.map((preset) => {
                      const active = isPresetSelected(preset.value);
                      return (
                        <button
                          key={preset.value}
                          data-testid="time-preset"
                          data-preset={preset.value}
                          onClick={() => handlePresetSelect(preset.value)}
                          title={preset.label}
                          className={cn(
                            'h-6 px-2 rounded-md font-mono text-[11px] whitespace-nowrap transition-colors',
                            active
                              ? 'bg-primary/10 text-primary'
                              : 'text-muted-foreground hover:text-foreground hover:bg-foreground/5',
                          )}
                        >
                          {preset.short}
                        </button>
                      );
                    })}
                  </React.Fragment>
                ))}
              </div>

              {/* Collapsible calendar — stays mounted so the grid-rows
                  0fr→1fr transition animates the reveal; `inert` keeps the
                  collapsed grid out of the tab order. */}
              <div
                inert={!showCalendar}
                className={cn(
                  'grid transition-[grid-template-rows,opacity] duration-200 ease-out',
                  showCalendar ? 'grid-rows-[1fr] opacity-100' : 'grid-rows-[0fr] opacity-0',
                )}
              >
                <div className="overflow-hidden min-h-0">
                  <div className="border-t border-border pt-2 mt-2 flex justify-center">
              <Calendar
                mode="range"
                numberOfMonths={2}
                navLayout="around"
                showOutsideDays={false}
                selected={startDate && endDate ? { from: startDate, to: endDate } : undefined}
                onSelect={(range) => {
                  // Cap enforcement: if the new range exceeds maxRangeDays,
                  // reject it and keep the previous valid selection.
                  // react-day-picker has a `max` prop, but it wipes the
                  // whole selection on overflow, which feels punitive — the
                  // user just has to start over. We'd rather preserve their
                  // anchor and surface a small "still capped at N days"
                  // hint that auto-dismisses.
                  if (
                    maxRangeDays !== undefined &&
                    range?.from &&
                    range?.to
                  ) {
                    const days =
                      (range.to.getTime() - range.from.getTime()) / 86_400_000;
                    if (days > maxRangeDays) {
                      setCapWarning(
                        `Range capped at ${maxRangeDays} days — kept your previous selection.`,
                      );
                      return;
                    }
                  }
                  setCapWarning(null);
                  setStaged(true);
                  setStartDate(range?.from);
                  setEndDate(range?.to);
                }}
                disabled={(date) => {
                  const now = new Date();
                  const utcToday = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), 23, 59, 59, 999));
                  return date > utcToday;
                }}
                className="p-0"
                classNames={{
                  [UI.Months]: 'flex flex-row gap-5',
                  // `relative` is the positioning anchor for the
                  // PreviousMonthButton/NextMonthButton, which v9 renders as
                  // siblings (not children) of MonthCaption when navLayout="around".
                  [UI.Month]: 'space-y-2 min-w-0 relative',
                  [UI.MonthCaption]: 'flex items-center justify-center px-0.5 pb-1',
                  [UI.CaptionLabel]: 'text-[12px] font-semibold font-mono tracking-wide text-foreground',
                  [UI.Nav]: 'flex items-center',
                  // v9 split nav_button into Previous/Next; merge shared
                  // styling with the position-specific absolute placement.
                  // `top-0` aligns the button vertically with the caption row.
                  [UI.PreviousMonthButton]:
                    'h-5 w-5 p-0 rounded hover:bg-foreground/5 text-muted-foreground inline-flex items-center justify-center opacity-100 absolute top-0 left-0.5',
                  [UI.NextMonthButton]:
                    'h-5 w-5 p-0 rounded hover:bg-foreground/5 text-muted-foreground inline-flex items-center justify-center opacity-100 absolute top-0 right-0.5',
                  [UI.MonthGrid]: 'w-full border-collapse',
                  [UI.Weekdays]: 'flex',
                  [UI.Weekday]:
                    'w-7 text-center text-muted-foreground/60 text-[9px] font-mono font-semibold py-1 uppercase tracking-[0.08em]',
                  [UI.Week]: 'flex w-full mt-0.5',
                  // Day is the cell wrapper in v9 (was `cell` in v8). Range
                  // middle gets the row tint directly via SelectionState below.
                  // NOTE: v9 puts aria-selected on UI.Day (was on the button in
                  // v8), so any aria-selected: variant here would override the
                  // SelectionState.range_middle bg-primary/10 tint.
                  [UI.Day]:
                    'w-7 relative p-0 text-center font-mono text-[11px]',
                  [UI.DayButton]:
                    'h-7 w-7 p-0 font-normal text-foreground hover:bg-foreground/5 rounded-sm inline-flex items-center justify-center transition-colors aria-selected:opacity-100',
                  // SelectionState classes are applied to UI.Day (the cell);
                  // we use [&>button]: to push button-level styling so adjacent
                  // selected days fuse into a single pill.
                  [SelectionState.range_start]:
                    'rounded-l-sm rounded-r-none [&>button]:bg-primary [&>button]:text-primary-foreground [&>button]:font-semibold [&>button]:rounded-l-sm [&>button]:rounded-r-none [&>button]:hover:bg-primary [&>button]:hover:text-primary-foreground',
                  [SelectionState.range_end]:
                    'rounded-r-sm rounded-l-none [&>button]:bg-primary [&>button]:text-primary-foreground [&>button]:font-semibold [&>button]:rounded-r-sm [&>button]:rounded-l-none [&>button]:hover:bg-primary [&>button]:hover:text-primary-foreground',
                  [SelectionState.range_middle]:
                    'bg-primary/10 [&>button]:!bg-transparent [&>button]:!text-primary [&>button]:hover:!bg-primary/15 [&>button]:rounded-none',
                  [SelectionState.selected]:
                    '[&>button]:bg-primary [&>button]:text-primary-foreground [&>button]:hover:bg-primary [&>button]:hover:text-primary-foreground',
                  [DayFlag.today]:
                    '[&>button]:relative [&>button]:after:absolute [&>button]:after:bottom-0.5 [&>button]:after:left-1/2 [&>button]:after:-translate-x-1/2 [&>button]:after:w-[3px] [&>button]:after:h-[3px] [&>button]:after:rounded-full [&>button]:after:bg-primary',
                  [DayFlag.outside]: '[&>button]:text-muted-foreground/30',
                  // Disabled styling has to push through to the button via
                  // [&>button]: — UI.DayButton's base `text-foreground` wins
                  // over a cell-level color and the cursor only matters on
                  // the actual click target.
                  [DayFlag.disabled]:
                    '[&>button]:!text-muted-foreground/30 [&>button]:!cursor-not-allowed [&>button]:hover:!bg-transparent',
                  [DayFlag.hidden]: 'invisible',
                }}
              />
                  </div>
                </div>
              </div>

              {/* inputs row — From / To / calendar toggle */}
              <div className="border-t border-border mt-2 pt-2 grid grid-cols-[1fr_auto_1fr_auto] items-end gap-2">
                <DateTimeField
                  label="From"
                  date={startDate}
                  time={startTime}
                  onDateChange={(d) => {
                    if (
                      maxRangeDays !== undefined &&
                      d &&
                      endDate &&
                      (endDate.getTime() - d.getTime()) / 86_400_000 > maxRangeDays
                    ) {
                      setCapWarning(
                        `Range capped at ${maxRangeDays} days — kept your previous selection.`,
                      );
                      return;
                    }
                    setCapWarning(null);
                    setStaged(true);
                    setStartDate(d);
                  }}
                  onTimeChange={(t) => {
                    setStaged(true);
                    setStartTime(t);
                  }}
                  defaultSeconds="00"
                />
                {/* Arrow sits centered against the input box's vertical
                    middle. The grid row is taller than the input because the
                    DateTimeField stacks a "FROM" label above its input box;
                    matching the input box's ~28px height with `h-7` and
                    `self-end` puts the arrow's center on the input center. */}
                <span className="flex h-7 items-center justify-center text-muted-foreground/50 self-end">
                  <ArrowRight className="w-3.5 h-3.5" strokeWidth={1.75} />
                </span>
                <DateTimeField
                  label="To"
                  date={endDate}
                  time={endTime}
                  onDateChange={(d) => {
                    if (
                      maxRangeDays !== undefined &&
                      d &&
                      startDate &&
                      (d.getTime() - startDate.getTime()) / 86_400_000 > maxRangeDays
                    ) {
                      setCapWarning(
                        `Range capped at ${maxRangeDays} days — kept your previous selection.`,
                      );
                      return;
                    }
                    setCapWarning(null);
                    setStaged(true);
                    setEndDate(d);
                  }}
                  onTimeChange={(t) => {
                    setStaged(true);
                    setEndTime(t);
                  }}
                  defaultSeconds="59"
                />
                <button
                  onClick={() => setCalendarPref(showCalendar ? 'hidden' : 'shown')}
                  title={showCalendar ? 'Hide calendar' : 'Show calendar'}
                  aria-pressed={showCalendar}
                  className={cn(
                    'h-7 w-7 shrink-0 inline-flex items-center justify-center rounded-md border transition-colors',
                    showCalendar
                      ? 'border-border-2 bg-foreground/5 text-foreground'
                      : 'border-transparent text-muted-foreground hover:text-foreground hover:bg-foreground/5',
                  )}
                >
                  <CalendarDays className="w-3.5 h-3.5" strokeWidth={1.5} />
                </button>
              </div>

              {capWarning && (
                <div
                  role="status"
                  className="mt-2 px-2 py-1.5 rounded-sm border border-[var(--warning)]/40 bg-[var(--warning)]/10 text-[11px] font-mono text-foreground/85"
                >
                  {capWarning}
                </div>
              )}

              <div className="mt-2 flex items-center justify-between gap-2">
                <div className="text-[10.5px] font-mono text-muted-foreground/70 uppercase tracking-[0.1em]">UTC</div>
                <div className="flex items-center gap-2">
                  <button
                    onClick={() => setOpen(false)}
                    className="h-8 px-3 rounded-md text-[12px] text-foreground/80 hover:bg-foreground/5"
                  >
                    Cancel
                  </button>
                  <button
                    data-testid="time-range-apply"
                    onClick={handleApplyCustom}
                    disabled={!startDate || !endDate}
                    className={cn(
                      'h-8 px-3 rounded-md text-[12px] font-semibold',
                      startDate && endDate
                        ? 'bg-primary text-primary-foreground hover:bg-primary/90'
                        : 'bg-foreground/5 text-muted-foreground cursor-not-allowed'
                    )}
                  >
                    Apply
                  </button>
                </div>
              </div>
          </div>
        )}
      </PopoverContent>
    </Popover>
  );
}

/* Inline date + time cell used in the custom-range inputs row.
   Shape mirrors mockup `DateTimeInput` (query-block.jsx:177). */
interface DateTimeFieldProps {
  label: string;
  date: Date | undefined;
  time: string;
  onDateChange: (date: Date | undefined) => void;
  onTimeChange: (time: string) => void;
  /** Seconds used when the user enters a new `HH:MM` value without explicit seconds. */
  defaultSeconds?: '00' | '59';
}

function normalizeTimeInput(
  raw: string,
  previousTime: string,
  defaultSeconds: '00' | '59',
): string | null {
  const trimmed = raw.trim();
  let hhStr: string;
  let mmStr: string;
  let ssStr: string | undefined;

  const colonMatch = trimmed.match(/^(\d{1,2}):(\d{1,2})(?::(\d{1,2}))?$/);
  if (colonMatch) {
    hhStr = colonMatch[1];
    mmStr = colonMatch[2];
    ssStr = colonMatch[3];
  } else {
    const bareMatch = trimmed.match(/^(\d{1,2})(?::?(\d{0,2}))$/);
    if (!bareMatch) return null;
    hhStr = bareMatch[1];
    mmStr = bareMatch[2] || '00';
  }

  const hhNum = Number(hhStr);
  const mmNum = Number(mmStr);
  if (!Number.isInteger(hhNum) || hhNum < 0 || hhNum > 23) return null;
  if (!Number.isInteger(mmNum) || mmNum < 0 || mmNum > 59) return null;

  const hh = String(hhNum).padStart(2, '0');
  const mm = String(mmNum).padStart(2, '0');

  let ss: string;
  if (ssStr !== undefined && ssStr !== '') {
    const ssNum = Number(ssStr);
    if (!Number.isInteger(ssNum) || ssNum < 0 || ssNum > 59) return null;
    ss = String(ssNum).padStart(2, '0');
  } else if (`${hh}:${mm}` === previousTime.slice(0, 5) && /^\d{2}:\d{2}:\d{2}$/.test(previousTime)) {
    // Unchanged HH:MM on blur — preserve the existing seconds instead of clobbering `:59` to `:00`.
    ss = previousTime.slice(6, 8);
  } else {
    ss = defaultSeconds;
  }

  return `${hh}:${mm}:${ss}`;
}

function DateTimeField({
  label,
  date,
  time,
  onDateChange,
  onTimeChange,
  defaultSeconds = '00',
}: DateTimeFieldProps) {
  const dateVal = date
    ? `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')}`
    : '';
  const displayTime = /^\d{2}:\d{2}:\d{2}$/.test(time) ? time : `${time.slice(0, 5)}:${defaultSeconds}`;

  // Local draft so partial typing ("2", "23:", "23:4", "23:45:1") doesn't get
  // padded back mid-keystroke. Commit on blur / Enter.
  const [timeDraft, setTimeDraft] = React.useState(displayTime);
  React.useEffect(() => { setTimeDraft(displayTime); }, [displayTime]);

  const commitTime = React.useCallback(() => {
    const next = normalizeTimeInput(timeDraft, displayTime, defaultSeconds);
    if (!next) {
      setTimeDraft(displayTime);
      return;
    }
    if (next !== time) onTimeChange(next);
    setTimeDraft(next);
  }, [timeDraft, displayTime, defaultSeconds, time, onTimeChange]);

  return (
    <div className="flex flex-col gap-1 min-w-0">
      <span className="text-muted-foreground/70 text-[9.5px] uppercase tracking-[0.14em] font-mono font-semibold">
        {label}
      </span>
      <div className="flex items-center gap-1 border border-border-2 rounded-md px-1.5 py-1 bg-background focus-within:border-primary/50 focus-within:ring-1 focus-within:ring-primary/25">
        <input
          type="date"
          data-testid={`time-${label.toLowerCase()}-date`}
          value={dateVal}
          onChange={(e) => {
            const [y, mo, da] = e.target.value.split('-').map(Number);
            if (!y || !mo || !da) { onDateChange(undefined); return; }
            const d = new Date(date ?? new Date());
            d.setFullYear(y, mo - 1, da);
            onDateChange(d);
          }}
          className="bg-transparent outline-none font-mono text-[11.5px] text-foreground flex-1 min-w-0 [&::-webkit-calendar-picker-indicator]:hidden [&::-webkit-calendar-picker-indicator]:appearance-none"
        />
        <span className="w-px h-4 bg-border-2" />
        <input
          type="text"
          data-testid={`time-${label.toLowerCase()}-time`}
          value={timeDraft}
          onChange={(e) => {
            const v = e.target.value;
            if (!/^\d{0,2}(?::\d{0,2}){0,2}$/.test(v) && !/^\d{0,4}$/.test(v)) return;
            setTimeDraft(v);
          }}
          onBlur={commitTime}
          onKeyDown={(e) => {
            if (e.key === 'Enter') {
              e.preventDefault();
              commitTime();
              (e.currentTarget as HTMLInputElement).blur();
            }
          }}
          maxLength={8}
          placeholder="HH:MM:SS"
          className="bg-transparent outline-none font-mono text-[11.5px] text-foreground w-[62px] shrink-0 text-center tabular-nums"
        />
      </div>
    </div>
  );
}

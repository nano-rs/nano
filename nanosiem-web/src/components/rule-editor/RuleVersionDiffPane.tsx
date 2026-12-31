// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-6288 — Main-pane read-only version diff view for the rule editor.
//
// Replaces CodeLens/FlowLens/FormLens when an analyst selects a version from
// the right-rail Versions tab. Shows semantic condition-level diffs for the
// Query plus structured diffs for Triage hints and YAML Settings, in either
// Side by side (default) or Inline layout.

import { useEffect, useMemo, useState } from 'react';
import { Check, Copy, Info } from 'lucide-react';
import { toast } from 'sonner';
import { Button } from '@/components/ui/button';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { useRevertRuleVersion } from '@/hooks/use-api';
import type { RuleVersionResponse } from '@/lib/api/types';
import { copyText } from '@/lib/clipboard';
import {
  diffRuleVersions,
  formatRelativeVersionTime,
  type DiffRow,
  type DiffSection,
  type DiffSegment,
  type RuleVersionDiffSnapshot,
} from '@/lib/npl-condition-diff';
import { cn } from '@/lib/utils';

export type CompareTarget = 'current' | 'prev' | 'draft';
export type DiffLayout = 'split' | 'inline';

export interface RuleVersionDiffPaneProps {
  ruleId: string;
  selectedVersion: RuleVersionResponse;
  /**
   * Whether `selectedVersion` is the active current version (takes precedence
   * over raw `selectedVersion.is_active` so legacy rows without `is_active: true`
   * still behave consistently as current).
   */
  isCurrent?: boolean;
  /** Currently active saved version in PostgreSQL. */
  currentVersion: RuleVersionResponse | null;
  /** Version immediately preceding `selectedVersion` (`v(N-1)`), if one exists. */
  previousVersion: RuleVersionResponse | null;
  /** Live unsaved editor snapshot when `dirty` is true. */
  draftSnapshot?: RuleVersionDiffSnapshot | null;
  dirty: boolean;
  compareTarget: CompareTarget;
  onCompareTargetChange: (target: CompareTarget) => void;
  layout: DiffLayout;
  onLayoutChange: (layout: DiffLayout) => void;
  /** True when the user has permission to restore and the rule is not archived. */
  canRestore: boolean;
  /** Saved rule lifecycle mode (`staging`, `live`, `alerting`, `paused`) for restore warning copy. */
  ruleMode?: string;
  /** 1-based line number of the query body in the YAML document. */
  queryStartLine?: number;
  /** 1-based inclusive line range of the YAML frontmatter. */
  settingsLineRange?: [number, number];
  onClose: () => void;
  /**
   * Invoked after a restore succeeds and before closing comparison. Return
   * `false` if the parent handles closing (e.g. after `apiRule` refreshes) or
   * wants to keep the comparison pane open.
   */
  onRestored?: () => void | boolean | Promise<void | boolean>;
}

// Theme-token tinted surfaces (no fixed Tailwind palette colors).
const ROW_ADDED_BG = 'color-mix(in srgb, var(--success) 13%, var(--background))';
const ROW_REMOVED_BG = 'color-mix(in srgb, var(--destructive) 13%, var(--background))';
const ROW_EMPTY_BG = 'color-mix(in srgb, var(--foreground) 3.5%, var(--background))';
const SPAN_ADDED_BG = 'color-mix(in srgb, var(--success) 32%, var(--background))';
const SPAN_REMOVED_BG = 'color-mix(in srgb, var(--destructive) 32%, var(--background))';

function renderSegments(segments: DiffSegment[], inlineMode: boolean) {
  return segments.map((seg, i) => {
    if (seg.mark === 'added') {
      return (
        <span
          key={i}
          className="rounded-[2px] px-[2px] text-foreground"
          style={{ backgroundColor: SPAN_ADDED_BG }}
        >
          {seg.text}
        </span>
      );
    }
    if (seg.mark === 'removed') {
      return (
        <span
          key={i}
          className={cn(
            'rounded-[2px] px-[2px] text-foreground',
            inlineMode && 'line-through decoration-destructive/80 mr-0.5',
          )}
          style={{ backgroundColor: SPAN_REMOVED_BG }}
        >
          {seg.text}
        </span>
      );
    }
    return <span key={i}>{seg.text}</span>;
  });
}

const MAX_COPY_ARIA_CHARS = 80;

function formatCopyClauseAriaLabel(clause: string): string {
  const singleLine = clause.replace(/\s+/g, ' ').trim();
  const preview =
    singleLine.length > MAX_COPY_ARIA_CHARS
      ? `${singleLine.slice(0, MAX_COPY_ARIA_CHARS - 1)}…`
      : singleLine;
  return `Copy clause: ${preview}`;
}

function CopyClauseButton({
  clause,
  copied,
  onCopy,
}: {
  clause: string;
  copied: boolean;
  onCopy: (text: string) => void;
}) {
  return (
    <Button
      type="button"
      variant="ghost"
      size="xs"
      onClick={() => onCopy(clause)}
      aria-label={formatCopyClauseAriaLabel(clause)}
      className={cn(
        'absolute right-1.5 top-0.5 z-10 h-5 px-1.5 text-[10.5px] font-sans text-muted-foreground hover:text-foreground border border-border/70 bg-background/95 hover:bg-muted/95 shadow-xs transition-opacity',
        copied
          ? 'opacity-100 text-success'
          : 'opacity-0 pointer-events-none group-hover/row:opacity-100 group-hover/row:pointer-events-auto focus-visible:opacity-100 focus-visible:pointer-events-auto',
      )}
    >
      {copied ? (
        <>
          <Check className="w-3 h-3" strokeWidth={1.5} />
          Copied
        </>
      ) : (
        <>
          <Copy className="w-3 h-3" strokeWidth={1.5} />
          Copy clause
        </>
      )}
    </Button>
  );
}

function srRowLabel(kind: DiffRow['kind']): string | null {
  if (kind === 'added') return 'Added: ';
  if (kind === 'removed') return 'Removed: ';
  if (kind === 'changed') return 'Changed: ';
  return null;
}

function DiffSectionBlock({
  section,
  layout,
  copiedKey,
  onCopyClause,
}: {
  section: DiffSection;
  layout: DiffLayout;
  copiedKey: string | null;
  onCopyClause: (key: string, text: string) => void;
}) {
  const isSplit = layout === 'split';
  const showCopy = section.id === 'query';

  return (
    <section
      aria-label={section.title}
      data-testid={`diff-section-${section.id}`}
      className="pt-4"
    >
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5 px-5 pb-2 pl-9">
        <h3 className="text-[12.5px] font-semibold text-foreground">{section.title}</h3>
        <span className="text-[11.5px] text-muted-foreground">{section.note}</span>
      </div>

      {section.fallback && (
        <div
          role="status"
          data-testid="diff-parse-fallback-notice"
          className="mx-5 mb-2 flex items-center gap-2 rounded-md border border-border bg-muted/60 px-3 py-1.5 text-[11.5px] text-muted-foreground"
        >
          <Info className="w-3.5 h-3.5 shrink-0 text-warning" strokeWidth={1.5} />
          <span>
            Could not parse one of the queries — showing wrapped text diff.
            {section.fallbackReason ? ` (${section.fallbackReason})` : ''}
          </span>
        </div>
      )}

      {section.rows.length > 0 && (
        <div
          data-code-block=""
          className="font-mono text-[12.5px] leading-[21px] text-foreground"
        >
          {section.rows.map((row, idx) => {
            const rowKey = `${section.id}-${idx}`;
            const indentPx = row.indent * 20;
            const srLabel = srRowLabel(row.kind);

            if (isSplit) {
              const leftEmpty = row.kind === 'added';
              const rightEmpty = row.kind === 'removed';
              const leftBg = leftEmpty
                ? ROW_EMPTY_BG
                : row.kind === 'removed' || row.kind === 'changed'
                  ? ROW_REMOVED_BG
                  : undefined;
              const rightBg = rightEmpty
                ? ROW_EMPTY_BG
                : row.kind === 'added' || row.kind === 'changed'
                  ? ROW_ADDED_BG
                  : undefined;
              const leftSign = row.kind === 'removed' || row.kind === 'changed' ? '−' : '';
              const rightSign = row.kind === 'added' ? '+' : row.kind === 'changed' ? '~' : '';

              return (
                <div
                  key={rowKey}
                  data-diff-kind={row.kind}
                  className="group/row flex min-w-0"
                >
                  {srLabel && <span className="sr-only">{srLabel}</span>}
                  {/* Left (older) cell */}
                  <div
                    className="relative flex flex-1 min-w-0 items-start py-[3px] pr-3 border-r border-border/60"
                    style={leftBg ? { backgroundColor: leftBg } : undefined}
                  >
                    <span
                      aria-hidden="true"
                      className="w-9 shrink-0 select-none text-center text-[var(--destructive)]"
                    >
                      {leftSign}
                    </span>
                    <span
                      className="flex-1 min-w-0 whitespace-pre-wrap break-words [overflow-wrap:anywhere]"
                      style={indentPx ? { paddingLeft: `${indentPx}px` } : undefined}
                    >
                      {leftEmpty ? '\u00A0' : renderSegments(row.leftSegments, false)}
                    </span>
                    {showCopy && row.copyClause && (
                      <CopyClauseButton
                        clause={row.copyClause}
                        copied={copiedKey === rowKey}
                        onCopy={(text) => onCopyClause(rowKey, text)}
                      />
                    )}
                  </div>

                  {/* Right (newer/current) cell */}
                  <div
                    className="flex flex-1 min-w-0 items-start py-[3px] pr-3"
                    style={rightBg ? { backgroundColor: rightBg } : undefined}
                  >
                    <span
                      aria-hidden="true"
                      className="w-9 shrink-0 select-none text-center text-[var(--success)]"
                    >
                      {rightSign}
                    </span>
                    <span
                      className="flex-1 min-w-0 whitespace-pre-wrap break-words [overflow-wrap:anywhere]"
                      style={indentPx ? { paddingLeft: `${indentPx}px` } : undefined}
                    >
                      {rightEmpty ? '\u00A0' : renderSegments(row.rightSegments, false)}
                    </span>
                  </div>
                </div>
              );
            }

            // Inline layout
            const rowBg =
              row.kind === 'added' || row.kind === 'changed'
                ? ROW_ADDED_BG
                : row.kind === 'removed'
                  ? ROW_REMOVED_BG
                  : undefined;
            const sign =
              row.kind === 'added'
                ? '+'
                : row.kind === 'removed'
                  ? '−'
                  : row.kind === 'changed'
                    ? '~'
                    : '';
            const signColor =
              row.kind === 'removed' ? 'text-[var(--destructive)]' : 'text-[var(--success)]';

            return (
              <div
                key={rowKey}
                data-diff-kind={row.kind}
                className="group/row relative flex min-w-0 items-start py-[3px] pr-4"
                style={rowBg ? { backgroundColor: rowBg } : undefined}
              >
                {srLabel && <span className="sr-only">{srLabel}</span>}
                <span
                  aria-hidden="true"
                  className={cn('w-9 shrink-0 select-none text-center', signColor)}
                >
                  {sign}
                </span>
                <span
                  className="flex-1 min-w-0 whitespace-pre-wrap break-words [overflow-wrap:anywhere]"
                  style={indentPx ? { paddingLeft: `${indentPx}px` } : undefined}
                >
                  {renderSegments(row.inlineSegments, true)}
                </span>
                {showCopy && row.copyClause && (
                  <CopyClauseButton
                    clause={row.copyClause}
                    copied={copiedKey === rowKey}
                    onCopy={(text) => onCopyClause(rowKey, text)}
                  />
                )}
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}

export function RuleVersionDiffPane({
  ruleId,
  selectedVersion,
  isCurrent,
  currentVersion,
  previousVersion,
  draftSnapshot,
  dirty,
  compareTarget,
  onCompareTargetChange,
  layout,
  onLayoutChange,
  canRestore,
  ruleMode,
  queryStartLine,
  settingsLineRange,
  onClose,
  onRestored,
}: RuleVersionDiffPaneProps) {
  const { mutate: revert, loading: reverting } = useRevertRuleVersion();
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [restoring, setRestoring] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const selectedIsCurrent =
    isCurrent ??
    (currentVersion != null
      ? selectedVersion.id === currentVersion.id
      : selectedVersion.is_active);

  useEffect(() => {
    if (!copiedKey) return;
    const timer = window.setTimeout(() => setCopiedKey(null), 1500);
    return () => window.clearTimeout(timer);
  }, [copiedKey]);

  const compareOptions = useMemo(() => {
    const opts: Array<{ value: CompareTarget; label: string }> = [];
    if (!selectedIsCurrent) {
      opts.push({ value: 'current', label: 'With current' });
      if (previousVersion) {
        opts.push({ value: 'prev', label: `With v${previousVersion.version_number}` });
      }
      if (dirty && draftSnapshot) {
        opts.push({ value: 'draft', label: 'With unsaved draft' });
      }
    } else {
      if (dirty && draftSnapshot) {
        opts.push({ value: 'draft', label: 'With unsaved draft' });
      }
      if (previousVersion) {
        opts.push({ value: 'prev', label: `With v${previousVersion.version_number}` });
      }
    }
    return opts;
  }, [selectedIsCurrent, previousVersion, dirty, draftSnapshot]);

  const effectiveTarget: CompareTarget = useMemo(() => {
    if (compareOptions.some((o) => o.value === compareTarget)) {
      return compareTarget;
    }
    return compareOptions[0]?.value ?? 'current';
  }, [compareOptions, compareTarget]);

  const comparison = useMemo(() => {
    // Older version is ALWAYS on the left, newer/current/draft on the right.
    if (effectiveTarget === 'prev' && previousVersion) {
      const leftLabel = `v${previousVersion.version_number}, ${formatRelativeVersionTime(previousVersion.created_at)}`;
      const rightLabel = selectedIsCurrent
        ? `v${selectedVersion.version_number}, current, ${formatRelativeVersionTime(selectedVersion.created_at)}`
        : `v${selectedVersion.version_number}, ${formatRelativeVersionTime(selectedVersion.created_at)}`;
      return {
        title: `v${previousVersion.version_number} and v${selectedVersion.version_number}`,
        leftLabel,
        rightLabel,
        leftSnap: previousVersion as RuleVersionDiffSnapshot,
        rightSnap: selectedVersion as RuleVersionDiffSnapshot,
        noDiffTargetLabel: `v${previousVersion.version_number}`,
      };
    }

    if (effectiveTarget === 'draft' && draftSnapshot) {
      const leftLabel = selectedIsCurrent
        ? `v${selectedVersion.version_number}, current, ${formatRelativeVersionTime(selectedVersion.created_at)}`
        : `v${selectedVersion.version_number}, ${formatRelativeVersionTime(selectedVersion.created_at)}`;
      return {
        title: `v${selectedVersion.version_number} and unsaved draft`,
        leftLabel,
        rightLabel: 'Unsaved draft',
        leftSnap: selectedVersion as RuleVersionDiffSnapshot,
        rightSnap: draftSnapshot,
        noDiffTargetLabel: 'unsaved draft',
      };
    }

    const rightVersion = currentVersion ?? selectedVersion;
    const leftLabel = `v${selectedVersion.version_number}, ${formatRelativeVersionTime(selectedVersion.created_at)}`;
    const rightLabel = `v${rightVersion.version_number}, current, ${formatRelativeVersionTime(rightVersion.created_at)}`;
    return {
      title: `v${selectedVersion.version_number} and current`,
      leftLabel,
      rightLabel,
      leftSnap: selectedVersion as RuleVersionDiffSnapshot,
      rightSnap: rightVersion as RuleVersionDiffSnapshot,
      noDiffTargetLabel: 'current',
    };
  }, [effectiveTarget, previousVersion, selectedVersion, selectedIsCurrent, currentVersion, draftSnapshot]);

  const diff = useMemo(
    () =>
      diffRuleVersions(comparison.leftSnap, comparison.rightSnap, {
        queryStartLine:
          effectiveTarget === 'current' || effectiveTarget === 'draft'
            ? queryStartLine
            : undefined,
        settingsLineRange:
          effectiveTarget === 'current' || effectiveTarget === 'draft'
            ? settingsLineRange
            : undefined,
        noDiffTargetLabel: comparison.noDiffTargetLabel,
      }),
    [comparison, effectiveTarget, queryStartLine, settingsLineRange],
  );

  const handleCopyClause = async (key: string, text: string) => {
    const ok = await copyText(text);
    if (ok) {
      setCopiedKey(key);
      toast.success('Clause copied');
    } else {
      toast.error('Could not copy clause');
    }
  };

  const handleConfirmRestore = async () => {
    setRestoring(true);
    let reverted = false;
    try {
      const res = await revert({ ruleId, versionId: selectedVersion.id });
      reverted = true;
      if (res?.changed === false) {
        toast.info(
          `Query, title, description, and severity already match v${selectedVersion.version_number}. Triage hints, mode, and other YAML settings stay as currently configured.`,
        );
      } else {
        toast.success(`Restored v${selectedVersion.version_number}`);
      }
      setConfirmOpen(false);
      const shouldClose = await onRestored?.();
      if (shouldClose !== false) {
        onClose();
      }
    } catch {
      if (reverted) {
        toast.error(
          `Restored v${selectedVersion.version_number}, but could not refresh the rule. Retry or reload the page.`,
        );
      } else {
        toast.error(`Failed to restore v${selectedVersion.version_number}`);
      }
    } finally {
      setRestoring(false);
    }
  };

  const restorePending = reverting || restoring;
  const showRestore = canRestore && !selectedIsCurrent;
  const activeModeWarning =
    ruleMode === 'alerting' || ruleMode === 'live'
      ? ` This rule is currently ${ruleMode}.`
      : '';
  const unsavedWarning = dirty
    ? ' Your unsaved edits in the editor will be discarded.'
    : '';

  return (
    <section
      aria-label="Compare versions"
      data-testid="rule-version-diff-pane"
      className="flex-1 min-w-0 h-full flex flex-col min-h-0 bg-background"
    >
      {/* Comparison header */}
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b border-border px-5 py-2.5 shrink-0">
        <div className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5 min-w-0">
          <h2
            data-testid="diff-header-title"
            className="text-[13.5px] font-semibold text-foreground"
          >
            {comparison.title}
          </h2>
          <span
            data-testid="diff-header-summary"
            className="text-[12px] text-muted-foreground"
          >
            {diff.summary}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {compareOptions.length > 1 && (
            <Select
              value={effectiveTarget}
              onValueChange={(val) => onCompareTargetChange(val as CompareTarget)}
            >
              <SelectTrigger
                aria-label="Compare with"
                data-testid="diff-compare-select"
                className="h-7 w-auto min-w-[124px] px-2.5 text-[11.5px]"
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent align="end">
                {compareOptions.map((opt) => (
                  <SelectItem key={opt.value} value={opt.value} className="text-[12px]">
                    {opt.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          )}

          <div
            role="group"
            aria-label="Diff layout"
            className="inline-flex items-center rounded-md border border-border p-0.5"
            style={{ background: 'color-mix(in srgb, var(--foreground) 4%, transparent)' }}
          >
            <Button
              type="button"
              variant="ghost"
              size="xs"
              aria-pressed={layout === 'split'}
              onClick={() => onLayoutChange('split')}
              className={cn(
                'h-6 px-2.5 rounded-[3px] text-[11.5px]',
                layout === 'split'
                  ? 'bg-muted text-foreground hover:bg-muted'
                  : 'text-muted-foreground hover:text-foreground hover:bg-transparent',
              )}
            >
              Side by side
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="xs"
              aria-pressed={layout === 'inline'}
              onClick={() => onLayoutChange('inline')}
              className={cn(
                'h-6 px-2.5 rounded-[3px] text-[11.5px]',
                layout === 'inline'
                  ? 'bg-muted text-foreground hover:bg-muted'
                  : 'text-muted-foreground hover:text-foreground hover:bg-transparent',
              )}
            >
              Inline
            </Button>
          </div>

          {showRestore && (
            <Button
              type="button"
              variant="outline"
              size="compact"
              disabled={restorePending}
              onClick={() => setConfirmOpen(true)}
              data-testid="diff-restore-button"
            >
              Restore v{selectedVersion.version_number}
            </Button>
          )}

          <Button
            type="button"
            variant="outline"
            size="compact"
            onClick={onClose}
            data-testid="diff-back-to-editor"
          >
            Back to editor
          </Button>
        </div>
      </div>

      {/* Scrollable comparison body */}
      <div
        tabIndex={0}
        role="region"
        aria-label="Differences"
        className="flex-1 min-h-0 overflow-y-auto overflow-x-hidden pb-6 focus-visible:outline-none"
      >
        {layout === 'split' && (
          <div
            data-testid="diff-column-headers"
            className="sticky top-0 z-10 flex border-b border-border bg-background/95 backdrop-blur-xs text-[11.5px] text-muted-foreground"
          >
            <div className="flex-1 min-w-0 px-9 py-1.5 border-r border-border/60 truncate">
              {comparison.leftLabel}
            </div>
            <div className="flex-1 min-w-0 px-9 py-1.5 truncate">
              {comparison.rightLabel}
            </div>
          </div>
        )}

        {diff.sections.map((section) => (
          <DiffSectionBlock
            key={section.id}
            section={section}
            layout={layout}
            copiedKey={copiedKey}
            onCopyClause={handleCopyClause}
          />
        ))}
      </div>

      <ConfirmDialog
        open={confirmOpen}
        onOpenChange={setConfirmOpen}
        variant="warning"
        title={`Restore v${selectedVersion.version_number}?`}
        description={`Saves a new version restoring only the query, title, description, and severity from v${selectedVersion.version_number} so history is never rewritten. Triage hints, mode, and other YAML settings stay as currently configured.${activeModeWarning}${unsavedWarning}`}
        confirmLabel={`Restore v${selectedVersion.version_number}`}
        loadingLabel="Restoring…"
        loading={restorePending}
        onConfirm={handleConfirmRestore}
      />
    </section>
  );
}

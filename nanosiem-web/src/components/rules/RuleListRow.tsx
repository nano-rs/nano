// SPDX-License-Identifier: AGPL-3.0-or-later

import { memo, useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { ChevronRight } from 'lucide-react';
import { Checkbox } from '@/components/ui/checkbox';
import { Term } from '@/components/ui/term';
import { useDetectionMatches } from '@/hooks/use-api';
import { extractEntity } from '@/components/matches/helpers';
import { cn } from '@/lib/utils';
import type { DetectionMatch } from '@/lib/api/types';
import {
  formatUtcMinute,
  formatUtcTimeHHMM,
  highlightLogic,
  matchSummary,
  ruleEditPath,
  ruleTestPath,
  SEV_META,
  type BandId,
  type RuleView,
  type SeverityKey,
} from './helpers';
import { copyText } from '@/lib/clipboard';

const SEVERITY_TEXT_CLASS: Record<SeverityKey, string> = {
  critical: 'text-destructive',
  high: 'text-warning',
  medium: 'text-fg-2',
  low: 'text-muted-foreground',
  info: 'text-muted-foreground',
};

function Sparkline28d({
  activity,
  firing,
}: {
  activity: number[];
  firing: boolean;
}) {
  const anyMatches = activity.some((x) => x > 0);
  if (!anyMatches) {
    return <span className="text-[12px] text-muted-foreground">No matches</span>;
  }
  const max = Math.max(1, ...activity);
  const activeBarClass = firing ? 'bg-primary' : 'bg-muted-foreground/60';
  return (
    <div
      aria-hidden="true"
      className="w-[152px] h-[20px] flex items-end gap-[2px]"
    >
      {activity.map((count, idx) => (
        <span
          key={idx}
          className={cn(
            'flex-1 rounded-[1px]',
            count > 0 ? activeBarClass : 'bg-input-border',
          )}
          style={{
            height: count > 0 ? `${Math.max(2, Math.round((count / max) * 20))}px` : '1px',
          }}
        />
      ))}
    </div>
  );
}

function HighlightedLogicLine({ lineNumber, text }: { lineNumber: number; text: string }) {
  const parts = highlightLogic(text);
  return (
    <div className="flex gap-3">
      <span className="text-muted-foreground/70 select-none tabular-nums min-w-[1.25rem] text-right shrink-0">
        {lineNumber}
      </span>
      <code className="font-mono text-[12px] leading-[20px] text-foreground whitespace-pre-wrap [overflow-wrap:anywhere]">
        {parts.map((p, idx) => {
          if (p.type === 'str') {
            return (
              <span key={idx} className="text-[var(--str)]">
                {p.v}
              </span>
            );
          }
          if (p.type === 'kw') {
            return (
              <span key={idx} className="text-primary">
                {p.v}
              </span>
            );
          }
          if (p.type === 'cmd') {
            return (
              <span key={idx} className="text-primary font-medium">
                {p.v}
              </span>
            );
          }
          if (p.type === 'num') {
            return (
              <span key={idx} className="text-warning">
                {p.v}
              </span>
            );
          }
          if (p.type === 'op') {
            return (
              <span key={idx} className="text-muted-foreground">
                {p.v}
              </span>
            );
          }
          return <span key={idx}>{p.v}</span>;
        })}
      </code>
    </div>
  );
}

function matchLinkLabel(match: DetectionMatch): string {
  const summary = matchSummary(match.events);
  if (summary.entity) return summary.entity;
  const extracted = extractEntity(match.events);
  if (extracted.id !== 'unknown' && extracted.label) return extracted.label;
  if (summary.label) return summary.label;
  if (match.severity) {
    const cap = match.severity.charAt(0).toUpperCase() + match.severity.slice(1);
    return `${cap} match`;
  }
  return 'Match';
}

interface RuleListRowDetailProps {
  rule: RuleView;
  band: BandId;
  selectable: boolean;
  canEdit: boolean;
  canPromote: boolean;
  canSearch: boolean;
  modeUpdating?: boolean;
  onSetMode: (id: string, mode: 'live' | 'paused') => void;
}

function RuleListRowDetail({
  rule,
  band,
  selectable,
  canEdit,
  canPromote,
  canSearch,
  modeUpdating = false,
  onSetMode,
}: RuleListRowDetailProps) {
  const { data: matchesData, loading: matchesLoading } = useDetectionMatches(rule.id, {
    limit: 5,
  });
  const matches = matchesData?.matches ?? [];
  const totalMatches = matchesData?.total ?? matches.length;

  const [copied, setCopied] = useState(false);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => {
    return () => {
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    };
  }, []);

  const handleCopy = async () => {
    if (!rule.query) return;
    if (!(await copyText(rule.query))) return;
    setCopied(true);
    if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    copyTimerRef.current = setTimeout(() => setCopied(false), 2000);
  };

  const logicLines = rule.query
    ? rule.query.split('\n').map((text, idx) => ({ lineNumber: idx + 1, text }))
    : [];

  const testPath = ruleTestPath(rule, { canEdit, canSearch });
  const isInactive = rule.detectionStatus === 'staging' || rule.detectionStatus === 'paused';
  const showMatchesColumn = matchesLoading || matches.length > 0;

  return (
    <div
      className={cn(
        'pt-1 pb-4 pr-6 flex flex-wrap gap-x-10 gap-y-4',
        selectable ? 'pl-8' : 'pl-0',
      )}
    >
      {/* Left column: syntax-highlighted logic, silent prompt, action links */}
      <div className="flex-[3_1_440px] min-w-0 flex flex-col gap-3">
        {logicLines.length > 0 ? (
          <div className="font-mono text-[12px] leading-[20px] overflow-x-auto">
            {logicLines.map((line) => (
              <HighlightedLogicLine
                key={line.lineNumber}
                lineNumber={line.lineNumber}
                text={line.text}
              />
            ))}
          </div>
        ) : rule.kind === 'retro_hunt' ? (
          <p className="m-0 text-[12.5px] leading-5 text-muted-foreground">
            Automated threat-intel <Term id="retro-hunt">retro-hunt</Term> rule.
          </p>
        ) : null}

        {band === 'silent' && (
          <p className="m-0 text-[13px] leading-5 text-fg-2">
            Either the threat isn&apos;t there, or the rule or its data is broken. Test it on past data to find out.
          </p>
        )}

        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[13px]">
          {canEdit && (
            <Link
              to={ruleEditPath(rule)}
              className="min-h-[24px] inline-flex items-center text-primary hover:underline underline-offset-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm"
            >
              Edit
            </Link>
          )}
          {testPath && (
            <Link
              to={testPath}
              className="min-h-[24px] inline-flex items-center text-primary hover:underline underline-offset-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm"
            >
              Test on past data
            </Link>
          )}
          {rule.query && (
            <button
              type="button"
              onClick={() => void handleCopy()}
              className="min-h-[24px] inline-flex items-center text-primary hover:underline underline-offset-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm"
            >
              {copied ? 'Copied' : 'Copy'}
            </button>
          )}
          {canPromote && (
            <button
              type="button"
              disabled={modeUpdating}
              onClick={() => onSetMode(rule.id, isInactive ? 'live' : 'paused')}
              className="min-h-[24px] inline-flex items-center text-primary hover:underline underline-offset-2 disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm"
            >
              {isInactive ? 'Set live' : 'Pause'}
            </button>
          )}
          {rule.owner && (
            <span className="text-[12px] text-muted-foreground">Owned by {rule.owner}</span>
          )}
        </div>
      </div>

      {/* Right column: recent matches fetched on expand */}
      {showMatchesColumn && (
        <div className="flex-[1_1_240px] min-w-[220px]">
          <div className="text-[12px] leading-5 text-muted-foreground">Recent matches</div>
          {matchesLoading && matches.length === 0 ? (
            <div className="mt-1 text-[12px] leading-5 text-muted-foreground">
              Loading recent matches...
            </div>
          ) : (
            <div className="mt-0.5 flex flex-col">
              {matches.slice(0, 5).map((match) => (
                <div
                  key={match.id}
                  className="flex items-baseline gap-3 leading-[22px] text-[13px]"
                >
                  <span
                    className="font-mono text-[11.5px] text-muted-foreground tabular-nums shrink-0"
                    title={formatUtcMinute(match.detected_at)}
                  >
                    {formatUtcTimeHHMM(match.detected_at)}
                  </span>
                  <Link
                    to={`/rules/${rule.id}/matches?match=${encodeURIComponent(match.id)}`}
                    className="flex-1 min-w-0 truncate text-primary hover:underline underline-offset-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm"
                  >
                    {matchLinkLabel(match)}
                  </Link>
                  <span className="text-[12px] text-muted-foreground tabular-nums shrink-0">
                    {match.event_count.toLocaleString()} {match.event_count === 1 ? 'event' : 'events'}
                  </span>
                </div>
              ))}
              {totalMatches > matches.length && (
                <Link
                  to={`/rules/${rule.id}/matches`}
                  className="mt-1 text-[12px] text-primary hover:underline underline-offset-2 w-fit focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm"
                >
                  All {totalMatches.toLocaleString()} matches
                </Link>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export interface RuleListRowProps {
  rule: RuleView;
  band: BandId;
  lastMatchLabel: string;
  lastMatchHasMatched: boolean;
  expanded: boolean;
  modeUpdating?: boolean;
  onToggle: (id: string) => void;
  selected: boolean;
  onSelect: (id: string) => void;
  selectable: boolean;
  canEdit: boolean;
  canPromote: boolean;
  canSearch: boolean;
  onSetMode: (id: string, mode: 'live' | 'paused') => void;
}

/**
 * NAN-6163 — Spacious 68px+ rule row with inline accordion disclosure.
 * Clicking anywhere on the row summary (outside the checkbox) toggles expansion.
 * Memoized: pass callbacks that keep their identity between renders.
 */
export const RuleListRow = memo(function RuleListRow({
  rule,
  band,
  lastMatchLabel,
  lastMatchHasMatched,
  expanded,
  modeUpdating = false,
  onToggle,
  selected,
  onSelect,
  selectable,
  canEdit,
  canPromote,
  canSearch,
  onSetMode,
}: RuleListRowProps) {
  const modeDisplay = rule.mode === 'real-time' ? 'Real-time' : 'Scheduled';
  const subline = rule.tactic ? `${rule.tactic}, ${modeDisplay.toLowerCase()}` : modeDisplay;
  const sevLabel = SEV_META[rule.severity]?.label ?? 'Info';

  return (
    <div
      data-testid={`rule-row-${rule.id}`}
      data-expanded={expanded ? 'true' : 'false'}
      data-state={selected ? 'selected' : undefined}
      className={cn(
        '-mx-3 px-3 border-b border-border/60 transition-colors',
        expanded
          ? 'bg-card'
          : selected
            ? 'bg-primary/[0.08] hover:bg-primary/[0.10]'
            : 'hover:bg-card/50',
      )}
    >
      <div
        className={cn(
          'grid items-center min-h-[52px]',
          selectable ? 'grid-cols-[32px_minmax(0,1fr)]' : 'grid-cols-1',
        )}
      >
        {selectable && (
          <div className="flex items-center">
            <Checkbox
              checked={selected}
              onCheckedChange={() => onSelect(rule.id)}
              aria-label={`Select ${rule.name}`}
            />
          </div>
        )}

        <button
          type="button"
          onClick={() => onToggle(rule.id)}
          aria-expanded={expanded}
          className="grid grid-cols-[minmax(0,1fr)_180px_112px_84px_24px] items-center min-h-[52px] w-full text-left bg-transparent border-0 p-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset rounded-sm"
        >
          {/* Name + tactic/mode subline */}
          <span className="min-w-0 py-2 pr-5">
            <span className="block font-mono text-[12.5px] leading-[18px] text-foreground [overflow-wrap:anywhere]">
              {rule.name}
            </span>
            <span className="block text-[12px] leading-[17px] text-muted-foreground">
              {subline}
            </span>
          </span>

          {/* Last 28 days sparkline */}
          <span className="flex items-center">
            <Sparkline28d activity={rule.activity} firing={band === 'firing'} />
          </span>

          {/* Last match */}
          <span
            className={cn(
              'text-[13px] tabular-nums',
              lastMatchHasMatched ? 'text-foreground' : 'text-muted-foreground',
            )}
          >
            {lastMatchLabel}
          </span>

          {/* Severity */}
          <span className={cn('text-[13px]', SEVERITY_TEXT_CLASS[rule.severity])}>
            {sevLabel}
          </span>

          {/* Chevron */}
          <ChevronRight
            className={cn(
              'w-3.5 h-3.5 text-muted-foreground justify-self-end transition-transform duration-150',
              expanded && 'rotate-90',
            )}
            strokeWidth={2}
            aria-hidden="true"
          />
        </button>
      </div>

      {expanded && (
        <RuleListRowDetail
          rule={rule}
          band={band}
          selectable={selectable}
          canEdit={canEdit}
          canPromote={canPromote}
          canSearch={canSearch}
          modeUpdating={modeUpdating}
          onSetMode={onSetMode}
        />
      )}
    </div>
  );
});

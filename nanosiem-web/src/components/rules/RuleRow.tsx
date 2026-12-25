// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-482 — single rule row + its expanded body.
// Port of design-ref/shadcn/rules-row.jsx against the real DetectionRule model.

import { Term } from '@/components/ui/term';
import { MetaRow } from '@/components/ui/page-header';
import { SectionLabel } from '@/components/ui/section-label';
import { SeverityBadge, StatusText } from '@/components/ui/status-text';
import { useEffect, useRef } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  ChevronRight,
  Pencil,
  Copy,
  Clock,
  MoreVertical,
  Terminal,
  ListFilter,
  Power,
  CircleCheck,
  Trash2,
} from 'lucide-react';
import { cn } from '@/lib/utils';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip';
import { useDetectionMatches } from '@/hooks/use-api';
import { useAuth } from '@/contexts/AuthContext';
import { DEVIATIONS_ALERTING_DISABLED_REASON, isDeviationsRule } from '@/lib/detection-metadata';
import {
  formatLastMatch,
  formatUtcMinute,
  highlightLogic,
  matchSummary,
  ruleEditPath,
  type RuleView,
} from './helpers';

interface ChkProps {
  checked: boolean;
  indeterminate?: boolean;
  onChange?: () => void;
  onClick?: (e: React.MouseEvent) => void;
  ariaLabel?: string;
}

export function Chk({ checked, indeterminate, onChange, onClick, ariaLabel }: ChkProps) {
  const ref = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (ref.current) ref.current.indeterminate = !!indeterminate;
  }, [indeterminate]);
  return (
    <label className="relative inline-flex items-center justify-center cursor-pointer" onClick={onClick}>
      {/* eslint-disable-next-line no-restricted-syntax -- visually hidden (sr-only) native input keeps native keyboard/form semantics; the styled sibling <span> draws the checkbox, incl. indeterminate */}
      <input
        ref={ref}
        type="checkbox"
        checked={checked || false}
        onChange={onChange || (() => {})}
        aria-label={ariaLabel}
        className="sr-only peer"
      />
      <span
        className={cn(
          'w-[14px] h-[14px] rounded-[3px] border flex items-center justify-center transition-colors shrink-0',
          checked || indeterminate
            ? 'bg-primary border-primary'
            : 'border-muted-foreground/50 hover:border-foreground bg-card',
        )}
      >
        {indeterminate ? (
          <svg
            viewBox="0 0 14 14"
            className="w-[10px] h-[10px]"
            fill="none"
            stroke="var(--brand-ink)"
            strokeWidth="2.5"
            strokeLinecap="round"
          >
            <path d="M3 7h8" />
          </svg>
        ) : checked ? (
          <svg
            viewBox="0 0 14 14"
            className="w-[10px] h-[10px]"
            fill="none"
            stroke="var(--brand-ink)"
            strokeWidth="2.5"
            strokeLinecap="round"
            strokeLinejoin="round"
          >
            <path d="M3 7.5l3 3 5.5-6" />
          </svg>
        ) : null}
      </span>
    </label>
  );
}

// 28-day heat strip — each cell = 1 UTC day, rightmost = today (UTC).
const ACTIVITY_DATE_FORMATTER = new Intl.DateTimeFormat(undefined, {
  weekday: 'short',
  month: 'short',
  day: 'numeric',
  timeZone: 'UTC',
});

function ActivityStrip({ data }: { data: number[] }) {
  const max = Math.max(...data, 1);
  // Anchor "today" in UTC once per render so all bars align with UTC daily buckets.
  const today = new Date();
  today.setUTCHours(0, 0, 0, 0);
  return (
    <TooltipProvider delayDuration={80}>
      <div className="flex items-center gap-[2px]">
        {data.map((v, i) => {
          const intensity = v === 0 ? 0 : 0.25 + (v / max) * 0.75;
          const isToday = i === data.length - 1;
          const daysAgo = data.length - 1 - i;
          const dayDate = new Date(today);
          dayDate.setUTCDate(dayDate.getUTCDate() - daysAgo);
          const dateLabel = `${ACTIVITY_DATE_FORMATTER.format(dayDate)} UTC`;
          return (
            <Tooltip key={i}>
              <TooltipTrigger asChild>
                <div
                  className="w-[5px] h-[14px] rounded-[1px]"
                  style={{
                    background:
                      v === 0
                        ? 'color-mix(in srgb, var(--foreground) 5%, transparent)'
                        : `color-mix(in srgb, var(--primary) ${intensity * 100}%, transparent)`,
                    outline: isToday && v > 0 ? '1px solid var(--primary)' : 'none',
                    outlineOffset: '0.5px',
                  }}
                />
              </TooltipTrigger>
              <TooltipContent className="text-[11px] font-mono leading-snug px-2 py-1">
                <div className="flex items-baseline gap-1.5">
                  <span className="text-foreground">{dateLabel}</span>
                  {isToday ? (
                    <span className="text-muted-foreground">today</span>
                  ) : (
                    <span className="text-muted-foreground">{daysAgo}d ago</span>
                  )}
                </div>
                <div className="text-muted-foreground">
                  {v.toLocaleString()} hit{v === 1 ? '' : 's'}
                </div>
              </TooltipContent>
            </Tooltip>
          );
        })}
      </div>
    </TooltipProvider>
  );
}

function RuleStatusCell({ detectionStatus }: { detectionStatus: string }) {
  // Normal running states stay calm plain text — reserve colored status dots
  // for non-running exceptions (staging, paused, disabled).
  if (detectionStatus === 'live') {
    return <span className="text-[11px] text-muted-foreground">Live</span>;
  }
  if (detectionStatus === 'alerting') {
    return <span className="text-[11px] text-foreground">Alerting</span>;
  }
  if (detectionStatus === 'staging') {
    return <StatusText tone="warning">Staging</StatusText>;
  }
  if (detectionStatus === 'paused' || detectionStatus === 'disabled') {
    const label = detectionStatus === 'paused' ? 'Paused' : 'Disabled';
    return <StatusText tone="neutral">{label}</StatusText>;
  }
  const label = detectionStatus
    ? detectionStatus.charAt(0).toUpperCase() + detectionStatus.slice(1)
    : '—';
  return <span className="text-[11px] text-muted-foreground">{label}</span>;
}

function LogicLine({ n, t }: { n: number; t: string }) {
  const parts = highlightLogic(t);
  return (
    <div className="flex gap-3 leading-[1.55]">
      <span className="text-muted-foreground/60 select-none tabular-nums w-[18px] text-right shrink-0">
        {n}
      </span>
      <span>
        {parts.map((p, i) => {
          if (p.type === 'str') return <span key={i} style={{ color: 'var(--str)' }}>{p.v}</span>;
          if (p.type === 'kw') return <span key={i} className="text-primary">{p.v}</span>;
          if (p.type === 'cmd') return <span key={i} className="text-primary font-medium">{p.v}</span>;
          if (p.type === 'num') return <span key={i} className="text-warning">{p.v}</span>;
          if (p.type === 'op') return <span key={i} className="text-muted-foreground">{p.v}</span>;
          return <span key={i} className="text-foreground">{p.v}</span>;
        })}
      </span>
    </div>
  );
}

function RuleRowExpanded({ rule, canEdit }: { rule: RuleView; canEdit: boolean }) {
  const { data: matchesData } = useDetectionMatches(rule.id, { limit: 5 });
  const matches = matchesData?.matches || [];

  const logicLines = rule.query
    ? rule.query.split('\n').map((line, i) => ({ n: i + 1, t: line }))
    : [
        { n: 1, t: 'metadata.log_source="*" tag=auto' },
        { n: 2, t: '| stats count() as hits by entity' },
        { n: 3, t: '| where hits > threshold' },
      ];

  return (
    <div className="grid grid-cols-[1fr_380px] gap-3.5 px-12 pb-4 pt-1 @max-[1024px]:grid-cols-1">
      {/* Logic */}
      <div className="rounded-md border border-border overflow-hidden bg-[var(--panel)]">
        <div className="h-[28px] px-3 flex items-center gap-2 border-b border-border">
          <Terminal className="w-3 h-3 text-muted-foreground" strokeWidth={1.5} />
          <SectionLabel as="div">Rule logic</SectionLabel>
          <div className="flex-1" />
          <span className="font-mono text-[10.5px] text-muted-foreground/70"><Term id="npl">nPL</Term></span>
        </div>
        <div className="p-3 font-mono text-[11.5px] overflow-x-auto max-h-[240px]">
          {logicLines.map((l) => (
            <LogicLine key={l.n} n={l.n} t={l.t} />
          ))}
        </div>
        <div className="px-3 pb-2.5 pt-1 flex items-center gap-2 border-t border-border">
          {canEdit && (
            <Link
              // NAN-1791: a retro-hunt rule has no nPL query — edit it on its own
              // surface instead of the query editor.
              to={ruleEditPath(rule)}
              className="h-6 px-2 rounded-md text-[11px] flex items-center gap-1.5 text-foreground hover:bg-foreground/5"
            >
              <Pencil className="w-3 h-3" strokeWidth={1.5} />
              Edit
            </Link>
          )}
          <button
            type="button"
            className="h-6 px-2 rounded-md text-[11px] flex items-center gap-1.5 text-foreground hover:bg-foreground/5"
            onClick={(e) => {
              e.stopPropagation();
              void navigator.clipboard?.writeText(rule.query || '');
            }}
            title="Copy query"
          >
            <Copy className="w-3 h-3" strokeWidth={1.5} />
            Copy
          </button>
          <div className="flex-1" />
          <MetaRow
            className="gap-x-3 text-[10.5px]"
            items={[
              <span key="owner">
                Owner <span className="font-mono text-foreground">{rule.author}</span>
              </span>,
              rule.tactic || null,
              rule.tech ? (
                <span key="tech" className="font-mono text-foreground">
                  {rule.tech}
                </span>
              ) : null,
            ]}
          />
        </div>
      </div>

      {/* Recent matches */}
      <div className="rounded-md border border-border overflow-hidden flex flex-col bg-[var(--panel)]">
        <div className="h-[28px] px-3 flex items-center gap-2 border-b border-border">
          <Clock className="w-3 h-3 text-muted-foreground" strokeWidth={1.5} />
          <SectionLabel as="div">Recent matches</SectionLabel>
          <div className="flex-1" />
          {matches.length > 0 && (
            <MetaRow
              className="gap-x-3 text-[10.5px]"
              items={[
                <span key="shown">
                  <span className="font-mono tabular-nums">{matches.length}</span> shown
                </span>,
                <span key="today">
                  <span className="font-mono tabular-nums">{rule.today.toLocaleString()}</span> today
                </span>,
              ]}
            />
          )}
        </div>
        {matches.length === 0 ? (
          <div className="p-6 flex flex-col items-center justify-center text-center gap-1.5">
            <Clock className="w-4 h-4 text-muted-foreground/60" strokeWidth={1.5} />
            <div className="text-[11.5px] text-foreground font-medium">No recent matches</div>
          </div>
        ) : (
          <div className="flex flex-col">
            {matches.slice(0, 5).map((m, i) => {
              const summary = matchSummary(m.events);
              return (
              <Link
                key={i}
                to={`/rules/${rule.id}/matches`}
                className="px-3 py-2 border-b border-border/60 last:border-0 flex items-center gap-3 hover:bg-foreground/5 cursor-pointer group"
                onClick={(e) => e.stopPropagation()}
              >
                <div className="font-mono text-[10.5px] text-foreground tabular-nums shrink-0">
                  {formatUtcMinute(m.detected_at)}
                </div>
                <div className="flex items-center gap-2 text-[11px] text-foreground truncate flex-1 min-w-0">
                  <span className="truncate">{summary.label || m.severity || 'Match'}</span>
                  {summary.entity && (
                    <span className="font-mono text-muted-foreground truncate">{summary.entity}</span>
                  )}
                </div>
                <div className="font-mono text-[10.5px] text-muted-foreground tabular-nums shrink-0">
                  {m.event_count} evt
                </div>
                <ChevronRight className="w-3 h-3 text-muted-foreground/60 group-hover:text-foreground shrink-0" strokeWidth={1.5} />
              </Link>
              );
            })}
            {rule.today > 0 && (
              <Link
                to={`/rules/${rule.id}/matches`}
                className="h-7 px-3 text-[11px] text-primary hover:bg-foreground/5 text-left border-t border-border flex items-center"
                onClick={(e) => e.stopPropagation()}
              >
                See all {rule.today.toLocaleString()} matches →
              </Link>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

interface RuleRowProps {
  rule: RuleView;
  expanded: boolean;
  onToggle: () => void;
  selected: boolean;
  onSelect: () => void;
  onSetMode: (id: string, mode: 'staging' | 'live' | 'alerting' | 'paused') => void;
  onDelete: (id: string) => void;
  /** Show the selection checkbox — only when a bulk action is permitted. */
  selectable?: boolean;
}

export function RuleRow({
  rule,
  expanded,
  onToggle,
  selected,
  onSelect,
  onSetMode,
  onDelete,
  selectable = true,
}: RuleRowProps) {
  const navigate = useNavigate();
  const { hasPermission } = useAuth();
  const canEdit = hasPermission('detections:edit');
  const canCreate = hasPermission('detections:create');
  const canPromote = hasPermission('detections:promote');
  const canDelete = hasPermission('detections:delete');
  const alertingDisabled = isDeviationsRule(rule.raw.dataset, rule.query);
  return (
    <>
      <tr
        className={cn(
          'group transition-colors border-b border-border relative',
          selected
            ? 'bg-primary/5'
            : expanded
              ? 'bg-foreground/5'
              : 'hover:bg-foreground/5',
        )}
      >
        {/* Leading gutter matching BandHeader colSpan={11} (no colored left accent) */}
        <td className="p-0 w-[3px]" />

        {/* Checkbox */}
        <td className="w-[28px] py-1.5 pl-1 pr-0">
          {selectable && (
            <Chk
              checked={selected}
              onChange={onSelect}
              onClick={(e) => e.stopPropagation()}
              ariaLabel={`Select ${rule.name}`}
            />
          )}
        </td>

        {/* Expand */}
        <td className="w-[22px] py-1.5 px-0">
          <button
            type="button"
            onClick={onToggle}
            aria-expanded={expanded}
            aria-label={expanded ? 'Collapse rule details' : 'Expand rule details'}
            className={cn(
              'w-4 h-4 rounded flex items-center justify-center text-muted-foreground hover:text-foreground hover:bg-foreground/5 transition-transform',
              expanded && 'rotate-90',
            )}
          >
            <ChevronRight className="w-3 h-3" strokeWidth={1.5} />
          </button>
        </td>

        {/* Today count — click opens matches page */}
        <td className="w-[70px] py-1.5 pr-2 font-mono text-[11.5px] tabular-nums text-right">
          {rule.today > 0 ? (
            <Link
              to={`/rules/${rule.id}/matches`}
              onClick={(e) => e.stopPropagation()}
              className="text-foreground font-medium hover:text-primary hover:underline underline-offset-2 cursor-pointer"
            >
              {rule.today.toLocaleString()}
            </Link>
          ) : (
            <span className="text-muted-foreground/60">—</span>
          )}
        </td>

        {/* Name + tactic */}
        <td className="py-1.5 pr-3 cursor-pointer" onClick={onToggle}>
          <div className="flex flex-col min-w-0">
            <div className="flex items-center gap-1.5 min-w-0">
              <Link
                to={`/rules/${rule.id}/matches`}
                onClick={(e) => e.stopPropagation()}
                className="font-mono text-[12px] text-foreground truncate hover:text-primary hover:underline underline-offset-2 w-fit max-w-full"
              >
                {rule.name}
              </Link>
              {/* NAN-1791: retro-hunt rules hunt newly-landed intel over history. */}
              {rule.kind === 'retro_hunt' && (
                <span
                  className="shrink-0 rounded-sm border border-border px-1.5 text-[10.5px] leading-4 text-muted-foreground"
                  onClick={(e) => e.stopPropagation()}
                >
                  <Term id="retro-hunt">Retro</Term>
                </span>
              )}
            </div>
            {(rule.tactic || rule.tech) && (
              <div className="flex items-center gap-x-2 text-[10.5px] text-muted-foreground truncate">
                {rule.tactic && <span className="truncate">{rule.tactic}</span>}
                {rule.tech && <span className="font-mono shrink-0">{rule.tech}</span>}
                <span className="hidden @max-[960px]:inline shrink-0 capitalize text-muted-foreground/75">
                  {rule.mode}
                </span>
              </div>
            )}
          </div>
        </td>

        {/* Activity strip */}
        <td className="w-[180px] py-1.5 pr-3 @max-[820px]:hidden">
          <ActivityStrip data={rule.activity} />
        </td>

        {/* Last match */}
        <td className="w-[90px] py-1.5 pr-3 font-mono text-[11px] text-foreground tabular-nums @max-[1100px]:hidden">
          {formatLastMatch(rule.lastMatch)}
        </td>

        {/* Severity */}
        <td className="w-[92px] py-1.5 pr-3">
          <SeverityBadge severity={rule.severity} />
        </td>

        {/* Mode */}
        <td className="w-[92px] py-1.5 pr-3 @max-[960px]:hidden">
          <span className="text-[11px] text-muted-foreground capitalize">{rule.mode}</span>
        </td>

        {/* Status */}
        <td className="w-[82px] py-1.5 pr-3">
          <RuleStatusCell detectionStatus={rule.detectionStatus} />
        </td>

        {/* Row actions */}
        <td className="w-[36px] py-1.5 pr-2">
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <button
                type="button"
                aria-label="Rule actions"
                className="w-6 h-6 rounded hover:bg-foreground/5 text-muted-foreground hover:text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring flex items-center justify-center"
                onClick={(e) => e.stopPropagation()}
              >
                <MoreVertical className="w-3.5 h-3.5" strokeWidth={1.5} />
              </button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-[180px]" onClick={(e) => e.stopPropagation()}>
              <DropdownMenuItem className="text-[11.5px] py-1 gap-2" onSelect={() => navigate(`/rules/${rule.id}/matches`)}>
                <ListFilter className="w-3.5 h-3.5" strokeWidth={1.5} />
                View matches
              </DropdownMenuItem>
              {canEdit && (
                <DropdownMenuItem className="text-[11.5px] py-1 gap-2" onSelect={() => navigate(ruleEditPath(rule))}>
                  <Pencil className="w-3.5 h-3.5" strokeWidth={1.5} />
                  Edit rule
                </DropdownMenuItem>
              )}
              {/* Duplicate creates a rule (detections:create). A retro-hunt
                  rule has no nPL body for the query editor to copy. */}
              {canCreate && rule.kind !== 'retro_hunt' && (
                <DropdownMenuItem className="text-[11.5px] py-1 gap-2" onSelect={() => navigate(`/rules/editor/new?duplicate=${rule.id}`)}>
                  <Copy className="w-3.5 h-3.5" strokeWidth={1.5} />
                  Duplicate
                </DropdownMenuItem>
              )}
              {canPromote && (
                <>
                  <DropdownMenuSeparator />
                  <DropdownMenuSub>
                    <DropdownMenuSubTrigger className="text-[11.5px] py-1 gap-2">
                      <Power className="w-3.5 h-3.5" strokeWidth={1.5} />
                      Set mode
                    </DropdownMenuSubTrigger>
                    <DropdownMenuSubContent className="w-40">
                      <ModeItem label="Staging" target="staging" current={rule.detectionStatus} onSelect={() => onSetMode(rule.id, 'staging')} />
                      <ModeItem label="Live" target="live" current={rule.detectionStatus} onSelect={() => onSetMode(rule.id, 'live')} />
                      <ModeItem
                        label="Alerting"
                        target="alerting"
                        current={rule.detectionStatus}
                        disabledReason={alertingDisabled ? DEVIATIONS_ALERTING_DISABLED_REASON : undefined}
                        onSelect={() => onSetMode(rule.id, 'alerting')}
                      />
                      <DropdownMenuSeparator />
                      <ModeItem label="Paused" target="paused" current={rule.detectionStatus} onSelect={() => onSetMode(rule.id, 'paused')} />
                    </DropdownMenuSubContent>
                  </DropdownMenuSub>
                </>
              )}
              {canDelete && (
                <>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem
                    className="text-[11.5px] py-1 gap-2 text-destructive focus:text-destructive focus:bg-destructive/10"
                    onSelect={() => onDelete(rule.id)}
                  >
                    <Trash2 className="w-3.5 h-3.5" strokeWidth={1.5} />
                    Delete
                  </DropdownMenuItem>
                </>
              )}
            </DropdownMenuContent>
          </DropdownMenu>
        </td>
      </tr>
      {expanded && (
        <tr className="border-b border-border bg-[var(--card-2)]">
          <td colSpan={11} className="p-0">
            <RuleRowExpanded rule={rule} canEdit={canEdit} />
          </td>
        </tr>
      )}
    </>
  );
}

function ModeItem({
  label,
  target,
  current,
  disabledReason,
  onSelect,
}: {
  label: string;
  target: string;
  current: string;
  disabledReason?: string;
  onSelect: () => void;
}) {
  const active = current === target;
  const blocked = !active && Boolean(disabledReason);
  return (
    <DropdownMenuItem
      className="text-[11.5px] py-1"
      onSelect={active || blocked ? undefined : onSelect}
      disabled={active || blocked}
      title={blocked ? disabledReason : undefined}
      aria-description={blocked ? disabledReason : undefined}
    >
      <span>{label}</span>
      {active && <CircleCheck className="w-3 h-3 ml-auto" strokeWidth={1.5} />}
      {blocked && (
        <span className="ml-auto font-mono text-[9.5px] text-muted-foreground">2.7.3 cap</span>
      )}
    </DropdownMenuItem>
  );
}

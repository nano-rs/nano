// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Home page (NAN-6166)
 *
 * Full-width, decluttered v2.7.4 SIEM home:
 *  - Calm 22px greeting header + Catch me up action
 *  - Full-width PIVT intake (or open-core QuickPivotIntake)
 *  - 4 open borderless typographic stats (For you today, Ingest, Detection health, MITRE coverage)
 *  - Two-column hairline-divided workspace: My Work (cases, unassigned, notebooks) +
 *    Platform signal (24h ingest sparkline, noisiest rules, unified recent activity)
 */

import { useState, useRef, useEffect, useMemo, type ComponentType } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  ArrowRight,
  ArrowUpRight,
  Clock,
  Edit3,
  LineChart,
  GitBranch,
  BookOpen,
  ActivitySquare,
  SlidersHorizontal,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { PivtIcon } from '@/components/icons/PivtIcon';
import { Button } from '@/components/ui/button';
import { StatusText, type StatusTone } from '@/components/ui/status-text';
import { useAuth } from '@/contexts/AuthContext';
import { usePivtPage } from '@/contexts/pivt-page';
import { SHELL_READ_PERMISSIONS } from '@/lib/shell-permissions';
import { INBOX_LINKS } from '@/lib/inbox-links';
import { useCapabilities } from '@/hooks/use-capabilities';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { QuickPivotIntake } from '@/components/dashboard/QuickPivotIntake';
import {
  useMelodStatus,
  useMyCases,
  useUnassignedCases,
  useRecentNotebooks,
  useSiemHealthLatest,
  useDetectionHealthSummary,
  useNoisyRules,
  useIngestionHistory,
  useRecentAuditChanges,
} from '@/hooks/use-api';
import { useMitreCoverage } from '@/hooks/useMitreData';
import {
  PIVT_CHAT_MESSAGE_EVENT,
  type PivtChatMessageDetail,
} from '@/enterprise/components/pivt/commands/router';
import type { CaseSummary, NotebookSummary, AuditLogEntry, NoisyRule } from '@/lib/api';
import { HomeDemoHint } from '@/components/DemoHints';
import { cn } from '@/lib/utils';

// ============================================================================
// Helpers
// ============================================================================

function formatCompactAge(dateLike: string | Date): string {
  const date = typeof dateLike === 'string' ? new Date(dateLike) : dateLike;
  const diffMs = Date.now() - date.getTime();
  const diffMins = Math.floor(diffMs / 60000);
  const diffHours = Math.floor(diffMs / 3600000);
  const diffDays = Math.floor(diffMs / 86400000);

  if (diffMins < 1) return 'now';
  if (diffMins < 60) return `${diffMins}m`;
  if (diffHours < 24) return `${diffHours}h`;
  if (diffDays < 30) return `${diffDays}d`;
  return `${Math.floor(diffDays / 30)}mo`;
}

function formatCaseStatus(status?: string | null): string {
  switch ((status ?? '').toLowerCase()) {
    case 'open':
      return 'Open';
    case 'in_progress':
      return 'In progress';
    case 'pending':
      return 'Pending';
    case 'resolved':
      return 'Resolved';
    case 'closed':
      return 'Closed';
    default:
      return 'Open';
  }
}

function caseStatusTone(status?: string | null): StatusTone {
  switch ((status ?? '').toLowerCase()) {
    case 'open':
    case 'in_progress':
      return 'info';
    case 'pending':
      return 'warning';
    case 'resolved':
      return 'success';
    default:
      return 'neutral';
  }
}

function severityDisplay(severity?: string | null): { label: string; cls: string } {
  switch ((severity ?? '').toLowerCase()) {
    case 'critical':
      return { label: 'Critical', cls: 'text-destructive font-medium' };
    case 'high':
      return { label: 'High', cls: 'text-warning font-medium' };
    case 'medium':
      return { label: 'Medium', cls: 'text-fg-2' };
    case 'low':
      return { label: 'Low', cls: 'text-muted-foreground' };
    default:
      return { label: 'Info', cls: 'text-muted-foreground' };
  }
}

function greetingFor() {
  const h = new Date().getHours();
  if (h < 5) return 'Up late';
  if (h < 12) return 'Good morning';
  if (h < 17) return 'Good afternoon';
  return 'Good evening';
}

// ============================================================================
// Open typographic stats strip (borderless, matching /rules & /rules/repositories)
// ============================================================================

interface Pulse {
  id: string;
  label: string;
  value: string | number;
  unit?: React.ReactNode;
  summary?: React.ReactNode;
  toneClass?: string;
  href?: string;
}

function PulseStat({ p }: { p: Pulse }) {
  const content = (
    <>
      <div className="flex items-center gap-1 text-[11.5px] leading-4 text-muted-foreground">
        <span className={cn(p.href && 'transition-colors group-hover:text-foreground')}>
          {p.label}
        </span>
        {p.href && (
          <ArrowUpRight
            aria-hidden="true"
            strokeWidth={1.5}
            className="h-3 w-3 opacity-0 transition-opacity group-hover:opacity-80"
          />
        )}
      </div>
      <div className="mt-0.5 flex items-baseline gap-1.5">
        <span
          className={cn(
            'text-[18px] font-semibold leading-[24px] tracking-tight tabular-nums text-foreground',
            p.toneClass,
          )}
        >
          {p.value}
        </span>
        {p.unit && <span className="text-[12px] leading-4 text-foreground">{p.unit}</span>}
      </div>
      {p.summary && (
        <div className="mt-0.5 text-[11.5px] leading-4 text-muted-foreground">{p.summary}</div>
      )}
    </>
  );

  const baseCls =
    'group flex-1 basis-[180px] min-w-[160px] rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring';

  return p.href ? (
    <Link to={p.href} className={baseCls}>
      {content}
    </Link>
  ) : (
    <div className={baseCls}>{content}</div>
  );
}

// Stable empty CoverageFilters so useMitreCoverage's effect deps don't churn.
const NO_COVERAGE_FILTERS = { severity: [], mode: [] };

/** Home reads: the permission (and capability) each one needs server-side. */
function homeReadAccess(
  hasPermission: (p: string) => boolean,
  capabilities: { cases: boolean; notebooks: boolean; siemHealth: boolean },
) {
  const detections = hasPermission('detections:view');
  return {
    detectionHealth: detections,
    noisyRules: detections,
    // GET /api/mitre/coverage needs mitre:view AND detections:view.
    mitreCoverage: detections && hasPermission('mitre:view'),
    myCases: hasPermission(SHELL_READ_PERMISSIONS.myCases) && capabilities.cases,
    notebooks: hasPermission('notebooks:view') && capabilities.notebooks,
    siemHealth: hasPermission(SHELL_READ_PERMISSIONS.siemHealth) && capabilities.siemHealth,
  };
}

function PulseStrip() {
  // NAN-5325: only read what this role may read (no 403 + audited denial).
  const { hasPermission } = useAuth();
  const { capabilities } = useCapabilities();
  const access = homeReadAccess(hasPermission, capabilities);
  const { data: myCases } = useMyCases(20, { skip: !access.myCases });
  const { data: health } = useDetectionHealthSummary({ skip: !access.detectionHealth });
  const { data: siemHealth } = useSiemHealthLatest({ skip: !access.siemHealth });
  const { data: coverage } = useMitreCoverage(NO_COVERAGE_FILTERS, {
    skip: !access.mitreCoverage,
    view: 'summary',
  });

  const openMyCases = (myCases ?? []).filter((c) => c.status !== 'resolved' && c.status !== 'closed').length;
  const forYouCount = openMyCases + (health?.needs_tuning ?? 0);

  const scoreToTone = (s?: number | null): StatusTone =>
    s == null ? 'neutral' : s >= 80 ? 'success' : s >= 50 ? 'warning' : 'danger';

  const scoreToLabel = (s?: number | null): string =>
    s == null ? 'No data' : s >= 80 ? 'Healthy' : s >= 50 ? 'Degraded' : 'Critical';

  const ingestTone = scoreToTone(siemHealth?.ingestion_score);
  const detTuneCount = (health?.noisy_count ?? 0) + (health?.silent_count ?? 0);

  const uncoveredTactics = useMemo(
    () => (coverage?.tactics ?? []).filter((t) => t.covered_techniques < t.total_techniques),
    [coverage],
  );
  const uncoveredTechniques = useMemo(() => {
    if (!coverage) return 0;
    if (Array.isArray(coverage.techniques) && coverage.techniques.length > 0) {
      return coverage.techniques.filter((t) => t.rule_count === 0).length;
    }
    return Math.max(
      0,
      (coverage.summary?.total_techniques ?? 0) - (coverage.summary?.covered_techniques ?? 0),
    );
  }, [coverage]);

  const coverageSummary = !coverage
    ? undefined
    : uncoveredTechniques === 0
      ? `${coverage.summary.covered_techniques}/${coverage.summary.total_techniques} techniques covered`
      : `${uncoveredTechniques} technique${uncoveredTechniques === 1 ? '' : 's'} with no live rule`;

  const allPulses: (Pulse & { visible: boolean })[] = [
    {
      visible: true,
      id: 'mine',
      label: 'For you today',
      value: forYouCount,
      unit: forYouCount === 1 ? 'item' : 'items',
      summary: `${openMyCases} open cases, ${health?.needs_tuning == null ? 'tuning not shown' : `${health.needs_tuning} tuning`}`,
      href: access.myCases ? INBOX_LINKS.mine : undefined,
    },
    {
      visible: true,
      id: 'ingest',
      label: 'Ingest',
      value: siemHealth ? `${Math.round(siemHealth.ingestion_score)}%` : '-',
      unit: (
        <StatusText tone={ingestTone} dot={ingestTone !== 'neutral'}>
          {scoreToLabel(siemHealth?.ingestion_score)}
        </StatusText>
      ),
      summary: 'Log sources and pipelines',
      href: '/ingestion/log-sources',
    },
    {
      visible: access.detectionHealth,
      id: 'detections',
      label: 'Detection health',
      value: health ? detTuneCount : '-',
      unit: health ? 'need tuning' : undefined,
      toneClass: detTuneCount > 0 ? 'text-warning' : undefined,
      summary: health ? `${health.noisy_count} noisy, ${health.silent_count} silent >7d` : undefined,
      href: '/rules/tuning',
    },
    {
      visible: access.mitreCoverage,
      id: 'coverage',
      label: 'MITRE coverage',
      value: coverage ? uncoveredTactics.length : '-',
      unit: coverage
        ? uncoveredTactics.length === 1
          ? 'tactic uncovered'
          : 'tactics uncovered'
        : undefined,
      summary: coverageSummary,
      href: '/rules/coverage',
    },
  ];

  // Stats a role cannot read are dropped, not shown as permanent blanks.
  const pulses: Pulse[] = allPulses.filter((p) => p.visible);

  return (
    <div className="flex flex-wrap gap-x-10 gap-y-4">
      {pulses.map((p) => (
        <PulseStat key={p.id} p={p} />
      ))}
    </div>
  );
}

// ============================================================================
// Hero intake (focused primary action above the fold)
// ============================================================================

function HeroIntake({
  aiAvailable,
  onSubmitPrompt,
  isProcessing,
}: {
  aiAvailable: boolean;
  onSubmitPrompt: (text: string) => void;
  isProcessing: boolean;
}) {
  const { hasPermission } = useAuth();
  const [input, setInput] = useState('');
  const inputRef = useRef<HTMLTextAreaElement>(null);

  const canViewCases = hasPermission('cases:view');
  const canSearch = hasPermission('search:view');
  const canCreateDetections = hasPermission('detections:create');
  const canUseAi = hasPermission('melod:notebook');

  useEffect(() => {
    const timer = setTimeout(() => inputRef.current?.focus(), 100);
    return () => clearTimeout(timer);
  }, []);

  const submit = () => {
    const text = input.trim();
    if (!text || isProcessing) return;
    onSubmitPrompt(text);
    setInput('');
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      submit();
    }
  };

  const canSubmit = (canUseAi && aiAvailable) || canSearch;
  const chips: (string | null)[] = [
    canViewCases ? 'Catch me up on my open cases' : null,
    canSubmit ? "What's been noisy in the last 24 hours?" : null,
    canSubmit && canCreateDetections ? 'Help me write a new detection' : null,
    canSubmit ? 'Search for suspicious authentication activity' : null,
  ];
  const suggestions = chips.filter((c): c is string => !!c);

  return (
    <div className="flex flex-col gap-2">
      <div className="flex items-center gap-2.5 rounded-md border border-input-border bg-card px-3 py-1.5 transition-colors focus-within:border-primary/60 focus-within:ring-2 focus-within:ring-ring/30">
        <PivtIcon className="h-4 w-4 shrink-0 text-primary" />
        <textarea
          ref={inputRef}
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={handleKeyDown}
          placeholder="Ask pivt or search across events, alerts, cases, or rules..."
          aria-label="Ask pivt or search"
          disabled={isProcessing}
          rows={1}
          className="min-h-[20px] max-h-[120px] flex-1 resize-none bg-transparent text-[12.5px] leading-5 text-foreground placeholder:text-muted-foreground outline-none"
          style={{ fieldSizing: 'content' } as React.CSSProperties}
        />
        <Button
          type="button"
          size="sm"
          onClick={submit}
          disabled={!input.trim() || isProcessing}
          aria-label="Submit prompt"
          className="h-7 shrink-0 px-2.5 text-[12px]"
        >
          {isProcessing ? (
            <LoadingIcon variant="stripes" className="h-3.5 w-3.5" />
          ) : (
            <ArrowRight className="h-3.5 w-3.5" strokeWidth={1.5} />
          )}
          Ask
        </Button>
      </div>

      {suggestions.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5">
          {suggestions.map((s) => (
            <button
              key={s}
              type="button"
              onClick={() => {
                setInput(s);
                inputRef.current?.focus();
              }}
              className="rounded-md bg-muted/50 px-2 py-0.5 text-[11.5px] text-muted-foreground transition-colors hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {s}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

// ============================================================================
// Borderless section header (matching /rules, /alerts, Cases)
// ============================================================================

function SectionHead({
  title,
  count,
  action,
  href,
  rightSlot,
}: {
  title: string;
  count?: number;
  action?: string;
  href?: string;
  rightSlot?: React.ReactNode;
}) {
  return (
    <div className="flex items-baseline justify-between gap-3 border-b border-border pb-1.5">
      <div className="flex items-baseline gap-2">
        <h2 className="m-0 text-[12.5px] font-semibold leading-5 text-foreground">{title}</h2>
        {count != null && (
          <span className="font-mono text-[11px] tabular-nums text-muted-foreground">{count}</span>
        )}
      </div>
      {rightSlot}
      {action && href && (
        <Link
          to={href}
          className="text-[12px] text-primary hover:underline underline-offset-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm"
        >
          {action}
        </Link>
      )}
    </div>
  );
}

// ============================================================================
// My Work column (hairline-divided borderless lists)
// ============================================================================

function CaseRow({ c }: { c: CaseSummary }) {
  const sev = severityDisplay(c.severity);
  return (
    <Link
      to={`/cases/${c.id}`}
      className="group grid grid-cols-[68px_minmax(0,1fr)_auto] items-baseline gap-2.5 py-2 transition-colors hover:bg-card/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset rounded-sm"
    >
      <span className="font-mono text-[11.5px] tabular-nums text-muted-foreground">
        CASE-{c.case_number}
      </span>
      <div className="min-w-0">
        <div className="truncate text-[12.5px] font-medium leading-[18px] text-foreground group-hover:text-primary">
          {c.title}
        </div>
        <div className="mt-0.5 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[11.5px] text-muted-foreground">
          <span className={sev.cls}>{sev.label}</span>
          <StatusText tone={caseStatusTone(c.status)} dot={false}>
            {formatCaseStatus(c.status)}
          </StatusText>
          <span>
            <span className="font-mono tabular-nums">{c.alert_count}</span>{' '}
            {c.alert_count === 1 ? 'alert' : 'alerts'}
          </span>
        </div>
      </div>
      <span className="shrink-0 font-mono text-[11px] tabular-nums text-muted-foreground">
        {formatCompactAge(c.last_activity_at || c.created_at)}
      </span>
    </Link>
  );
}

function NotebookRow({ n }: { n: NotebookSummary }) {
  return (
    <Link
      to={`/notebooks/${n.id}`}
      className="group flex items-baseline gap-2.5 py-2 transition-colors hover:bg-card/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset rounded-sm"
    >
      <BookOpen className="mt-0.5 h-3.5 w-3.5 shrink-0 self-center text-muted-foreground" strokeWidth={1.5} />
      <div className="min-w-0 flex-1">
        <div className="truncate text-[12.5px] font-medium leading-[18px] text-foreground group-hover:text-primary">
          {n.title}
        </div>
        <div className="mt-0.5 text-[11.5px] text-muted-foreground">
          <span className="font-mono tabular-nums">{n.entry_count}</span>{' '}
          {n.entry_count === 1 ? 'entry' : 'entries'}
        </div>
      </div>
      <span className="shrink-0 font-mono text-[11px] tabular-nums text-muted-foreground">
        {formatCompactAge(n.updated_at)}
      </span>
    </Link>
  );
}

function MyWorkColumn() {
  const { hasPermission } = useAuth();
  const { capabilities } = useCapabilities();
  const access = homeReadAccess(hasPermission, capabilities);
  const canViewCases = access.myCases;
  const canViewNotebooks = access.notebooks;

  // The same 20 the page header counts, so Home asks once.
  const { data: myCases } = useMyCases(20, { skip: !canViewCases });
  const { data: unassigned } = useUnassignedCases(5, { skip: !canViewCases });
  const { data: notebooks } = useRecentNotebooks(3, { skip: !canViewNotebooks });

  const myList = (myCases ?? []).slice(0, 5).filter((c) => c.status !== 'resolved' && c.status !== 'closed');
  const unassignedList = unassigned ?? [];

  // Open-core builds with neither capability drop this column so PlatformColumn spans full width.
  if (!canViewCases && !canViewNotebooks) return null;

  return (
    <div className="flex flex-col gap-7">
      {canViewCases && (
        <section>
          <SectionHead title="My cases" count={myList.length} action="View all" href={INBOX_LINKS.mine} />
          {myList.length === 0 ? (
            <p className="mt-2.5 text-[12.5px] text-muted-foreground">No active cases assigned.</p>
          ) : (
            <div className="divide-y divide-border/70">
              {myList.map((c) => (
                <CaseRow key={c.id} c={c} />
              ))}
            </div>
          )}
        </section>
      )}

      {canViewCases && (
        <section>
          <SectionHead
            title="Unassigned"
            count={unassignedList.length}
            action="Triage queue"
            href={INBOX_LINKS.triage}
          />
          {unassignedList.length === 0 ? (
            <p className="mt-2.5 text-[12.5px] text-muted-foreground">No unassigned cases.</p>
          ) : (
            <div className="divide-y divide-border/70">
              {unassignedList.map((c) => (
                <CaseRow key={c.id} c={c} />
              ))}
            </div>
          )}
        </section>
      )}

      {canViewNotebooks && (
        <section>
          <SectionHead
            title="Resume"
            count={notebooks?.length}
            action="All notebooks"
            href="/notebooks"
          />
          {!notebooks || notebooks.length === 0 ? (
            <p className="mt-2.5 text-[12.5px] text-muted-foreground">No recent notebooks.</p>
          ) : (
            <div className="divide-y divide-border/70">
              {notebooks.map((n) => (
                <NotebookRow key={n.id} n={n} />
              ))}
            </div>
          )}
        </section>
      )}
    </div>
  );
}

// ============================================================================
// Platform signal column (ingest chart, noisiest rules, unified recent activity)
// ============================================================================

function activityKindFor(
  a: AuditLogEntry,
): { icon: ComponentType<{ className?: string; strokeWidth?: number }>; tone: string } {
  const action = (a.action ?? '').toLowerCase();
  const source = (a.source ?? '').toLowerCase();
  if (source === 'detection' && action.includes('tuning')) {
    const aiTuning =
      action.includes('proposal') || action.includes('triggered') || action.includes('auto');
    return aiTuning
      ? { icon: PivtIcon, tone: 'text-primary' }
      : { icon: SlidersHorizontal, tone: 'text-muted-foreground' };
  }
  if (action.includes('silenc') || action.includes('paus')) {
    return { icon: Clock, tone: 'text-warning' };
  }
  if (action.includes('edit') || action.includes('update')) {
    return { icon: Edit3, tone: 'text-muted-foreground' };
  }
  if (source === 'coverage' || action.includes('coverage')) {
    return { icon: LineChart, tone: 'text-success' };
  }
  if (source.includes('repo')) {
    return { icon: GitBranch, tone: 'text-muted-foreground' };
  }
  return { icon: ActivitySquare, tone: 'text-muted-foreground' };
}

function IngestSpark() {
  const { data: history } = useIngestionHistory(24);

  const bars = useMemo(() => {
    if (!history || history.length === 0) return [] as { ts: string; count: number }[];
    const byHour = new Map<string, number>();
    for (const p of history) {
      const h = p.timestamp.slice(0, 13); // YYYY-MM-DDTHH
      byHour.set(h, (byHour.get(h) ?? 0) + p.count);
    }
    return Array.from(byHour.entries())
      .map(([ts, count]) => ({ ts, count }))
      .sort((a, b) => a.ts.localeCompare(b.ts))
      .slice(-24);
  }, [history]);

  const max = Math.max(1, ...bars.map((b) => b.count));
  const latest = bars[bars.length - 1]?.count ?? 0;
  const total = bars.reduce((s, b) => s + b.count, 0);

  return (
    <section>
      <SectionHead
        title="Ingest (last 24h)"
        rightSlot={
          <span className="font-mono text-[12px] tabular-nums text-foreground">
            {Math.round(latest / 60).toLocaleString()}/min
          </span>
        }
      />
      <div className="mt-2.5 flex h-[40px] items-end gap-[3px]">
        {bars.length === 0 ? (
          <div className="flex-1 self-center text-[12px] text-muted-foreground">No ingest data yet.</div>
        ) : (
          bars.map((b) => (
            <div
              key={b.ts}
              className={cn(
                'flex-1 rounded-[1px] transition-opacity hover:opacity-100',
                b.count > 0 ? 'bg-primary/75 opacity-85' : 'bg-input-border',
              )}
              style={{
                height: b.count > 0 ? `${Math.max(6, Math.round((b.count / max) * 100))}%` : '2px',
              }}
              title={`${b.ts}: ${b.count.toLocaleString()} events`}
            />
          ))
        )}
      </div>
      <div className="mt-1.5 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11.5px] text-muted-foreground">
        <span>
          <span className="font-mono tabular-nums text-foreground/85">{bars.length}h</span> window
        </span>
        <span>
          <span className="font-mono tabular-nums text-foreground/85">
            {total.toLocaleString()}
          </span>{' '}
          total events
        </span>
      </div>
    </section>
  );
}

function NoisyRuleRow({ r, canEdit }: { r: NoisyRule; canEdit: boolean }) {
  const trendUp = r.trend === 'up';
  return (
    <Link
      // Read-only analysts open the matches page; the editor would deny them.
      to={canEdit ? `/rules/${r.rule_id}` : `/rules/${r.rule_id}/matches`}
      className="group flex items-baseline gap-3 py-1.5 transition-colors hover:bg-card/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset rounded-sm"
    >
      <span className="min-w-0 flex-1 truncate font-mono text-[12px] text-foreground group-hover:text-primary">
        {r.rule_name}
      </span>
      <span className="flex shrink-0 items-center gap-1.5 text-[11.5px] text-muted-foreground">
        <span className="font-mono tabular-nums text-foreground">
          {r.match_count.toLocaleString()}
        </span>{' '}
        matches
        {trendUp && (
          <ArrowUpRight
            aria-label="Trending up"
            strokeWidth={1.75}
            className="h-3 w-3 text-warning"
          />
        )}
      </span>
    </Link>
  );
}

function ActivityRow({ a, canViewParsers }: { a: AuditLogEntry; canViewParsers: boolean }) {
  const { icon: Icon, tone } = activityKindFor(a);
  const resourceName = a.resource_name?.trim() || '';
  const etchHref =
    canViewParsers && a.action?.startsWith('parser_forge_') && resourceName
      ? `/ingestion/log-sources?etch_parser=${encodeURIComponent(resourceName)}`
      : null;

  const content = (
    <>
      <Icon className={cn('mt-0.5 h-3.5 w-3.5 shrink-0', tone)} strokeWidth={1.5} />
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
          <span className="font-medium text-foreground">{a.action || 'Activity'}</span>
          {a.resource_name && (
            <span className="truncate font-mono text-[11.5px] text-muted-foreground">
              {a.resource_name}
            </span>
          )}
          {!a.success && (
            <StatusText tone="danger" className="shrink-0">
              Failed
            </StatusText>
          )}
        </div>
        <div className="mt-0.5 font-mono text-[11px] text-muted-foreground">
          {a.user_name || a.source || 'system'}
        </div>
      </div>
      <span className="shrink-0 font-mono text-[11px] tabular-nums text-muted-foreground">
        {formatCompactAge(a.timestamp)}
      </span>
    </>
  );

  if (etchHref) {
    return (
      <Link
        to={etchHref}
        className="flex items-start gap-2 py-1.5 text-[12px] hover:bg-muted/40 transition-colors rounded-sm px-1 -mx-1"
      >
        {content}
      </Link>
    );
  }

  return <div className="flex items-start gap-2 py-1.5 text-[12px]">{content}</div>;
}

function PlatformSignalColumn({ canSeeIngest }: { canSeeIngest: boolean }) {
  const { hasPermission } = useAuth();
  const { capabilities } = useCapabilities();
  const canReadAudit = hasPermission(SHELL_READ_PERMISSIONS.audit);
  const canViewDetections = hasPermission('detections:view');
  const canEditDetections = hasPermission('detections:edit');
  const canViewParsers = hasPermission('parsers:view');

  const { data: noisy } = useNoisyRules(5, { skip: !canViewDetections });
  const { data: audit } = useRecentAuditChanges({ limit: 8 }, { skip: !canReadAudit });

  const rules = noisy?.rules ?? [];
  const rows = audit?.logs ?? [];

  return (
    <div className="flex flex-col gap-7">
      {canSeeIngest && <IngestSpark />}

      {canViewDetections && (
        <section>
          <SectionHead
            title="Noisiest rules"
            count={rules.length}
            action={capabilities.melod ? 'Tuning queue' : undefined}
            href={capabilities.melod ? '/rules/tuning' : undefined}
          />
          {rules.length === 0 ? (
            <p className="mt-2.5 text-[12.5px] text-muted-foreground">No noisy rules right now.</p>
          ) : (
            <div className="divide-y divide-border/70">
              {rules.map((r) => (
                <NoisyRuleRow key={r.rule_id} r={r} canEdit={canEditDetections} />
              ))}
            </div>
          )}
        </section>
      )}

      {canReadAudit && (
        <section>
          <SectionHead
            title="Recent activity"
            count={rows.length}
            action="Activity log"
            href="/settings/audit"
          />
          {rows.length === 0 ? (
            <p className="mt-2.5 text-[12.5px] text-muted-foreground">No recent activity.</p>
          ) : (
            <div className="divide-y divide-border/70">
              {rows.map((a) => (
                <ActivityRow key={a.id} a={a} canViewParsers={canViewParsers} />
              ))}
            </div>
          )}
        </section>
      )}
    </div>
  );
}

// ============================================================================
// Page
// ============================================================================

export function Dashboard() {
  useDocumentTitle('Home');
  const navigate = useNavigate();
  const { hasPermission, user } = useAuth();
  const { capabilities } = useCapabilities();
  const { data: melodStatus } = useMelodStatus({ skip: !capabilities.melod });
  const [isProcessingPrompt, setIsProcessingPrompt] = useState(false);

  const access = homeReadAccess(hasPermission, capabilities);
  const { data: myCases } = useMyCases(20, { skip: !access.myCases });
  const attentionCount =
    capabilities.cases && myCases
      ? myCases.filter((c) => c.status !== 'resolved' && c.status !== 'closed').length
      : null;

  const canSeeIngest = hasPermission(SHELL_READ_PERMISSIONS.ingestionHistory);
  const showMyWork = access.myCases || access.notebooks;
  const canViewCases = hasPermission('cases:view');
  const canSearch = hasPermission('search:view');
  const canUseAi = hasPermission('melod:notebook');
  const aiAvailable = melodStatus?.connected === true;
  const firstName = user?.name?.split(' ')[0] || '';

  const submitPrompt = (text: string) => {
    const trimmed = text.trim();
    if (!trimmed || isProcessingPrompt) return;
    if (canUseAi && aiAvailable) {
      window.dispatchEvent(
        new CustomEvent<PivtChatMessageDetail>(PIVT_CHAT_MESSAGE_EVENT, {
          detail: { text: trimmed },
        }),
      );
      setIsProcessingPrompt(true);
      setTimeout(() => setIsProcessingPrompt(false), 250);
      return;
    }
    if (canSearch) {
      navigate(`/search#q=${encodeURIComponent(trimmed)}`);
    }
  };

  // NAN-916 F-33: take the user straight to their cases when AI is unavailable.
  const handleCatchMeUp = () => {
    if (canUseAi && aiAvailable) {
      submitPrompt('Catch me up on my open cases');
      return;
    }
    if (canViewCases) {
      navigate(INBOX_LINKS.mine);
    }
  };

  usePivtPage({
    icon: 'Home',
    getContext: () => ({
      pageKey: 'home',
      title: 'Home',
      facts: [
        { label: 'viewing', value: 'SOC home dashboard' },
        ...(attentionCount !== null
          ? [{ label: 'my open cases', value: String(attentionCount) }]
          : []),
      ],
      data: {
        attention_count: attentionCount,
        my_cases: (myCases ?? []).slice(0, 10).map((c) => ({
          id: c.id,
          case_number: c.case_number,
          title: c.title,
          status: c.status,
          severity: c.severity,
        })),
      },
    }),
    suggestions: ['What changed while I was away?', 'Triage my queue'],
  });

  return (
    <div className="h-full overflow-y-auto scrollbar-thin">
      <div className="flex w-full flex-col gap-5 px-6 pt-5 pb-8">
        {/* Header row */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h1 className="m-0 text-[20px] font-semibold leading-[26px] tracking-tight text-foreground">
            {`${greetingFor()}${firstName ? `, ${firstName}` : ''}`}
          </h1>
          {capabilities.melod && canViewCases && (
            <Button
              variant="outline"
              size="sm"
              onClick={handleCatchMeUp}
              disabled={isProcessingPrompt}
              className="h-8 rounded-md px-3 text-[12.5px]"
            >
              Catch me up
            </Button>
          )}
        </div>

        {/* Hero command / pivot bar */}
        {capabilities.melod ? (
          <HeroIntake
            aiAvailable={aiAvailable}
            onSubmitPrompt={submitPrompt}
            isProcessing={isProcessingPrompt}
          />
        ) : (
          <QuickPivotIntake />
        )}

        {/* 4 open borderless typographic stats */}
        <PulseStrip />

        {/* Two-column borderless operational layout */}
        <div
          className={cn(
            'mt-1 grid grid-cols-1 gap-x-10 gap-y-7',
            showMyWork && 'lg:grid-cols-[minmax(0,1.2fr)_minmax(0,1fr)]',
          )}
        >
          {showMyWork && <MyWorkColumn />}
          <PlatformSignalColumn canSeeIngest={canSeeIngest} />
        </div>

        <HomeDemoHint />
      </div>
    </div>
  );
}

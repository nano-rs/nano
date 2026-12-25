// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Home page (NAN-370)
 *
 * Real-data SIEM home built on shared primitives (PageHeader, MetaRow,
 * SectionLabel, StatusText, SeverityBadge):
 *  - PageHeader with greeting + single clear visual anchor (PIVT intake or
 *    open-core QuickPivotIntake)
 *  - 4-card pulse strip (label, number, supporting status/fact, and link;
 *    single 1px border level)
 *  - Two columns: My Work (cases, notebooks) + Fleet signal (audit feed,
 *    noisy rules)
 *  - Ingest sparkline + team activity feed
 */

import { useState, useRef, useEffect, useMemo, type ComponentType } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  ArrowRight,
  ArrowUpRight,
  ChevronRight,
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
import { MetaRow, PageHeader } from '@/components/ui/page-header';
import { SectionLabel } from '@/components/ui/section-label';
import { SeverityBadge, StatusText, type StatusTone } from '@/components/ui/status-text';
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

function greetingFor() {
  const h = new Date().getHours();
  if (h < 5) return 'Up late';
  if (h < 12) return 'Good morning';
  if (h < 17) return 'Good afternoon';
  return 'Good evening';
}

// ============================================================================
// Pulse strip (4 calm single-border summary cards)
// ============================================================================

interface Pulse {
  id: string;
  label: string;
  value: string | number;
  unit?: string;
  summary?: React.ReactNode;
  href?: string;
}

function PulseCard({ p }: { p: Pulse }) {
  const className = cn(
    'group flex flex-col gap-1.5 rounded-md border border-border bg-card px-3.5 py-3 transition-colors',
    p.href && 'hover:border-[var(--border-2)] hover:bg-muted/30 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring',
  );
  const body = (
    <>
      <div className="flex items-center justify-between gap-2">
        <SectionLabel as="div">{p.label}</SectionLabel>
        {p.href && (
          <ArrowUpRight
            aria-hidden="true"
            strokeWidth={1.5}
            className="h-3.5 w-3.5 shrink-0 text-muted-foreground/60 transition-colors group-hover:text-foreground"
          />
        )}
      </div>
      <div className="flex items-baseline gap-1.5">
        <span className="font-mono text-[20px] font-semibold leading-tight tracking-tight tabular-nums text-foreground">
          {p.value}
        </span>
        {p.unit && <span className="text-[11px] text-muted-foreground">{p.unit}</span>}
      </div>
      {p.summary && (
        <div className="text-[11px] leading-4 text-muted-foreground">{p.summary}</div>
      )}
    </>
  );
  return p.href
    ? <Link to={p.href} className={className}>{body}</Link>
    : <div className={className}>{body}</div>;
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
  const { data: coverage } = useMitreCoverage(NO_COVERAGE_FILTERS, { skip: !access.mitreCoverage });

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
  const uncoveredTechniques = useMemo(
    () => (coverage?.techniques ?? []).filter((t) => t.rule_count === 0).length,
    [coverage],
  );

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
      summary: `${openMyCases} open cases, ${health?.needs_tuning ?? 0} tuning`,
      href: access.myCases ? INBOX_LINKS.mine : undefined,
    },
    {
      visible: true,
      id: 'ingest',
      label: 'Ingest',
      value: siemHealth ? `${Math.round(siemHealth.ingestion_score)}%` : '—',
      summary: (
        <StatusText tone={ingestTone} dot={ingestTone !== 'neutral'}>
          {scoreToLabel(siemHealth?.ingestion_score)}
        </StatusText>
      ),
      href: '/ingestion/log-sources',
    },
    {
      visible: access.detectionHealth,
      id: 'detections',
      label: 'Detection health',
      value: health ? detTuneCount : '—',
      unit: health ? 'need tuning' : undefined,
      summary: health ? `${health.noisy_count} noisy, ${health.silent_count} silent >7d` : undefined,
      href: '/rules/tuning',
    },
    {
      visible: access.mitreCoverage,
      id: 'coverage',
      label: 'MITRE coverage',
      value: coverage ? uncoveredTactics.length : '—',
      unit: coverage
        ? uncoveredTactics.length === 1
          ? 'tactic uncovered'
          : 'tactics uncovered'
        : undefined,
      summary: coverageSummary,
      href: '/rules/coverage',
    },
  ];

  // Cards a role cannot read are dropped, not shown as a permanent "—".
  const pulses: Pulse[] = allPulses.filter((p) => p.visible);

  return (
    <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
      {pulses.map((p) => (
        <PulseCard key={p.id} p={p} />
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
      <div className="flex items-center gap-2.5 rounded-md border border-border bg-card px-3 py-2 focus-within:border-primary/50">
        <PivtIcon className="h-4 w-4 shrink-0 text-primary" />
        <textarea
          ref={inputRef}
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={handleKeyDown}
          placeholder="Ask anything — investigate, search, hunt, detect…"
          aria-label="Ask pivt or search"
          disabled={isProcessing}
          rows={1}
          className="min-h-[20px] max-h-[120px] flex-1 resize-none bg-transparent text-[13px] leading-5 text-foreground placeholder:text-muted-foreground/70 outline-none"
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
            <LoadingIcon className="h-3.5 w-3.5" />
          ) : (
            <ArrowRight className="h-3.5 w-3.5" strokeWidth={1.5} />
          )}
          Ask
        </Button>
      </div>

      {suggestions.length > 0 && (
        <div className="flex flex-wrap gap-1.5">
          {suggestions.map((s) => (
            <button
              key={s}
              type="button"
              onClick={() => {
                setInput(s);
                inputRef.current?.focus();
              }}
              className="rounded-md border border-border bg-card px-2.5 py-1 text-[11px] text-muted-foreground transition-colors hover:border-[var(--border-2)] hover:text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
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
// Section header (sentence-case SectionLabel + count + link)
// ============================================================================

function SectionHead({
  title,
  count,
  action,
  href,
}: {
  title: string;
  count?: number;
  action?: string;
  href?: string;
}) {
  return (
    <div className="mb-2 flex items-center justify-between gap-2">
      <div className="flex items-center gap-2">
        <SectionLabel as="h2">{title}</SectionLabel>
        {count != null && (
          <span className="font-mono text-[10.5px] tabular-nums text-muted-foreground">
            {count}
          </span>
        )}
      </div>
      {action && href && (
        <Link
          to={href}
          className="inline-flex items-center gap-0.5 text-[11px] text-muted-foreground transition-colors hover:text-foreground"
        >
          {action}
          <ChevronRight className="h-3 w-3" strokeWidth={1.5} />
        </Link>
      )}
    </div>
  );
}

// ============================================================================
// My Work column
// ============================================================================

function CaseRow({ c, dense }: { c: CaseSummary; dense?: boolean }) {
  return (
    <Link
      to={`/cases/${c.id}`}
      className={cn(
        'group grid grid-cols-[auto_1fr_auto] items-center gap-2.5 px-3 transition-colors hover:bg-muted/40 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring',
        dense ? 'py-1.5' : 'py-2',
      )}
    >
      <span className="font-mono text-[10.5px] tabular-nums text-muted-foreground">
        #{c.case_number}
      </span>
      <div className="min-w-0">
        <div className="truncate text-[12px] font-medium leading-tight text-foreground">
          {c.title}
        </div>
        <div className="mt-0.5 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[11px] text-muted-foreground">
          <SeverityBadge severity={c.severity} />
          <StatusText tone={caseStatusTone(c.status)} dot={false}>
            {formatCaseStatus(c.status)}
          </StatusText>
          <span>
            <span className="font-mono tabular-nums">{c.alert_count}</span> alerts
          </span>
        </div>
      </div>
      <div className="flex items-center gap-1.5">
        <span className="font-mono text-[10.5px] tabular-nums text-muted-foreground">
          {formatCompactAge(c.last_activity_at || c.created_at)}
        </span>
        <ChevronRight
          aria-hidden="true"
          strokeWidth={1.5}
          className="h-3.5 w-3.5 text-muted-foreground/50 transition-colors group-hover:text-foreground"
        />
      </div>
    </Link>
  );
}

function NotebookRow({ n }: { n: NotebookSummary }) {
  return (
    <Link
      to={`/notebooks/${n.id}`}
      className="group flex items-center gap-2.5 px-3 py-2 transition-colors hover:bg-muted/40 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring"
    >
      <BookOpen className="h-3.5 w-3.5 shrink-0 text-muted-foreground" strokeWidth={1.5} />
      <div className="min-w-0 flex-1">
        <div className="truncate text-[12px] font-medium leading-tight text-foreground">
          {n.title}
        </div>
        <div className="mt-0.5 flex items-center gap-x-3 text-[11px] text-muted-foreground">
          <span>
            <span className="font-mono tabular-nums">{n.entry_count}</span> entries
          </span>
          <span className="font-mono text-[10.5px] tabular-nums">
            {formatCompactAge(n.updated_at)}
          </span>
        </div>
      </div>
      <ChevronRight
        aria-hidden="true"
        strokeWidth={1.5}
        className="h-3.5 w-3.5 text-muted-foreground/50 transition-colors group-hover:text-foreground"
      />
    </Link>
  );
}

function MyWorkColumn() {
  const { hasPermission } = useAuth();
  const { capabilities } = useCapabilities();
  const access = homeReadAccess(hasPermission, capabilities);
  const canViewCases = access.myCases;
  const canViewNotebooks = access.notebooks;

  const { data: myCases } = useMyCases(5, { skip: !canViewCases });
  const { data: unassigned } = useUnassignedCases(5, { skip: !canViewCases });
  const { data: notebooks } = useRecentNotebooks(3, { skip: !canViewNotebooks });

  const myList = (myCases ?? []).filter((c) => c.status !== 'resolved' && c.status !== 'closed');
  const unassignedList = unassigned ?? [];

  // Open-core builds with neither capability render nothing — drops the
  // empty column out of the dashboard grid entirely (FleetColumn fills the row).
  if (!canViewCases && !canViewNotebooks) return null;

  return (
    <div className="flex flex-col gap-5">
      {canViewCases && (
        <section>
          <SectionHead title="My cases" count={myList.length} action="View all" href={INBOX_LINKS.mine} />
          {myList.length === 0 ? (
            <div className="text-[12px] text-muted-foreground">No active cases assigned.</div>
          ) : (
            <div className="divide-y divide-border overflow-hidden rounded-md border border-border bg-card">
              {myList.map((c) => <CaseRow key={c.id} c={c} />)}
            </div>
          )}
        </section>
      )}

      {canViewCases && (
        <section>
          <SectionHead title="Unassigned" count={unassignedList.length} action="Triage queue" href={INBOX_LINKS.triage} />
          {unassignedList.length === 0 ? (
            <div className="text-[12px] text-muted-foreground">No unassigned cases.</div>
          ) : (
            <div className="divide-y divide-border overflow-hidden rounded-md border border-border bg-card">
              {unassignedList.map((c) => <CaseRow key={c.id} c={c} dense />)}
            </div>
          )}
        </section>
      )}

      {canViewNotebooks && (
        <section>
          <SectionHead title="Resume" count={notebooks?.length} action="All notebooks" href="/notebooks" />
          {!notebooks || notebooks.length === 0 ? (
            <div className="text-[12px] text-muted-foreground">No recent notebooks.</div>
          ) : (
            <div className="divide-y divide-border overflow-hidden rounded-md border border-border bg-card">
              {notebooks.map((n) => <NotebookRow key={n.id} n={n} />)}
            </div>
          )}
        </section>
      )}
    </div>
  );
}

// ============================================================================
// Fleet signal column
// ============================================================================

function fleetKindFor(a: AuditLogEntry): { icon: ComponentType<{ className?: string; strokeWidth?: number }>; tone: string } {
  const action = (a.action ?? '').toLowerCase();
  const source = (a.source ?? '').toLowerCase();
  if (source === 'detection' && action.includes('tuning')) {
    const aiTuning = action.includes('proposal') || action.includes('triggered') || action.includes('auto');
    return aiTuning
      ? { icon: PivtIcon, tone: 'text-primary' }
      : { icon: SlidersHorizontal, tone: 'text-muted-foreground' };
  }
  if (action.includes('silenc') || action.includes('paus')) return { icon: Clock, tone: 'text-warning' };
  if (action.includes('edit') || action.includes('update')) return { icon: Edit3, tone: 'text-muted-foreground' };
  if (source === 'coverage' || action.includes('coverage')) return { icon: LineChart, tone: 'text-success' };
  if (source.includes('repo')) return { icon: GitBranch, tone: 'text-muted-foreground' };
  return { icon: ActivitySquare, tone: 'text-muted-foreground' };
}

function FleetChangeRow({ a }: { a: AuditLogEntry }) {
  const { icon: Icon, tone } = fleetKindFor(a);
  return (
    <div className="flex items-start gap-2.5 px-3 py-2">
      <Icon className={cn('mt-0.5 h-3.5 w-3.5 shrink-0', tone)} strokeWidth={1.5} />
      <div className="min-w-0 flex-1">
        <div className="flex items-baseline gap-2">
          <span className="truncate text-[12px] leading-tight text-foreground">
            {a.resource_name || a.action || 'Activity'}
          </span>
          <span className="ml-auto shrink-0 font-mono text-[10.5px] tabular-nums text-muted-foreground">
            {formatCompactAge(a.timestamp)}
          </span>
        </div>
        <div className="mt-0.5 flex items-center gap-x-3 truncate text-[11px] text-muted-foreground">
          <span className="font-mono text-[10.5px]">{a.user_name || a.source || 'system'}</span>
          {a.action && <span className="truncate">{a.action}</span>}
        </div>
      </div>
    </div>
  );
}

function NoisyRuleRow({ r, canEdit }: { r: NoisyRule; canEdit: boolean }) {
  const trendUp = r.trend === 'up';
  return (
    <Link
      // Read-only analysts open the matches page; the editor would deny them.
      to={canEdit ? `/rules/${r.rule_id}` : `/rules/${r.rule_id}/matches`}
      className="group flex items-center gap-2.5 px-3 py-1.5 transition-colors hover:bg-muted/40 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring"
    >
      <div className="min-w-0 flex-1">
        <div className="truncate font-mono text-[12px] text-foreground">{r.rule_name}</div>
      </div>
      <div className="flex shrink-0 items-center gap-1.5">
        <span className="text-[11px] text-muted-foreground">
          <span className="font-mono tabular-nums text-foreground">{r.match_count.toLocaleString()}</span> matches
        </span>
        {trendUp && (
          <ArrowUpRight
            aria-label="Trending up"
            strokeWidth={1.5}
            className="h-3 w-3 text-warning"
          />
        )}
      </div>
    </Link>
  );
}

function FleetColumn() {
  const { hasPermission } = useAuth();
  const { capabilities } = useCapabilities();
  const canReadAudit = hasPermission(SHELL_READ_PERMISSIONS.audit);
  const canViewDetections = hasPermission('detections:view');
  const canEditDetections = hasPermission('detections:edit');
  const since = useMemo(() => {
    const d = new Date();
    d.setHours(d.getHours() - 24);
    return d.toISOString();
  }, []);
  const { data: audit } = useRecentAuditChanges({ start_time: since, limit: 6 }, { skip: !canReadAudit });
  const { data: noisy } = useNoisyRules(5, { skip: !canViewDetections });

  const changes = audit?.logs ?? [];
  const rules = noisy?.rules ?? [];

  return (
    <div className="flex flex-col gap-5">
      {canReadAudit && (
        <section>
          <SectionHead title="Fleet (last 24h)" count={changes.length} action="Activity log" href="/settings/audit" />
          {changes.length === 0 ? (
            <div className="text-[12px] text-muted-foreground">No fleet activity in the last 24h.</div>
          ) : (
            <div className="divide-y divide-border overflow-hidden rounded-md border border-border bg-card">
              {changes.map((a) => <FleetChangeRow key={a.id} a={a} />)}
            </div>
          )}
        </section>
      )}

      {canViewDetections && (
        <section>
          <SectionHead
            title="Noisiest rules"
            count={rules.length}
            action={capabilities.melod ? 'Tuning queue' : undefined}
            href={capabilities.melod ? '/rules/tuning' : undefined}
          />
          {rules.length === 0 ? (
            <div className="text-[12px] text-muted-foreground">No noisy rules right now.</div>
          ) : (
            <div className="divide-y divide-border overflow-hidden rounded-md border border-border bg-card">
              {rules.map((r) => <NoisyRuleRow key={r.rule_id} r={r} canEdit={canEditDetections} />)}
            </div>
          )}
        </section>
      )}
    </div>
  );
}

// ============================================================================
// Ingest sparkline
// ============================================================================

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
    <div className="rounded-md border border-border bg-card px-3 py-2.5">
      <div className="flex items-baseline justify-between gap-2">
        <SectionLabel as="h2">Ingest (last 24h)</SectionLabel>
        <span className="font-mono text-[11px] tabular-nums text-foreground">
          {Math.round(latest / 60).toLocaleString()}/min
        </span>
      </div>
      <div className="mt-2 flex h-[28px] items-end gap-[2px]">
        {bars.length === 0 ? (
          <div className="flex-1 text-[11px] text-muted-foreground">No data yet.</div>
        ) : (
          bars.map((b) => (
            <div
              key={b.ts}
              className="min-h-[2px] flex-1 rounded-sm bg-success/70"
              style={{ height: `${(b.count / max) * 100}%` }}
              title={`${b.ts} — ${b.count.toLocaleString()} events`}
            />
          ))
        )}
      </div>
      <MetaRow
        className="mt-2"
        items={[
          <span key="window">
            <span className="font-mono tabular-nums">{bars.length}h</span> window
          </span>,
          <span key="total">
            <span className="font-mono tabular-nums">{total.toLocaleString()}</span> total events
          </span>,
        ]}
      />
    </div>
  );
}

// ============================================================================
// Activity feed
// ============================================================================

function ActivityRow({ a }: { a: AuditLogEntry }) {
  return (
    <div className="flex items-center gap-2.5 py-1.5 text-[12px]">
      <span className="w-[38px] shrink-0 font-mono text-[10.5px] tabular-nums text-muted-foreground">
        {formatCompactAge(a.timestamp)}
      </span>
      <span className="max-w-[120px] shrink-0 truncate font-mono text-[10.5px] text-muted-foreground">
        {a.user_name || 'system'}
      </span>
      <span className="shrink-0 text-foreground">{a.action || '—'}</span>
      <span className="min-w-0 flex-1 truncate text-muted-foreground">{a.resource_name || ''}</span>
      {!a.success && (
        <StatusText tone="danger" className="shrink-0">
          Failed
        </StatusText>
      )}
    </div>
  );
}

function ActivityFeed() {
  const canReadAudit = useAuth().hasPermission(SHELL_READ_PERMISSIONS.audit);
  const { data: audit } = useRecentAuditChanges({ limit: 7 }, { skip: !canReadAudit });
  const rows = audit?.logs ?? [];
  // A role that can't read the audit log gets no card, not "No recent activity".
  if (!canReadAudit) return null;

  return (
    <section>
      <SectionHead title="Team activity" action="Full audit log" href="/settings/audit" />
      {rows.length === 0 ? (
        <div className="text-[12px] text-muted-foreground">No recent activity.</div>
      ) : (
        <div className="divide-y divide-border rounded-md border border-border bg-card px-3 py-1">
          {rows.map((a) => <ActivityRow key={a.id} a={a} />)}
        </div>
      )}
    </section>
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
  const attentionCount = capabilities.cases && myCases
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
        ...(attentionCount !== null ? [{ label: 'my open cases', value: String(attentionCount) }] : []),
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
      <div className="mx-auto flex max-w-[1280px] flex-col gap-5 px-3 py-5 md:px-6">
        <PageHeader
          title={`${greetingFor()}${firstName ? `, ${firstName}` : ''}`}
          description="Security operations overview of active alerts, cases, ingestion volume, and platform status."
          actions={
            capabilities.melod && canViewCases ? (
              <Button
                variant="outline"
                size="sm"
                onClick={handleCatchMeUp}
                disabled={isProcessingPrompt}
                className="h-8 text-[12px]"
              >
                Catch me up
              </Button>
            ) : undefined
          }
        />

        {capabilities.melod
          ? (
            <HeroIntake
              aiAvailable={aiAvailable}
              onSubmitPrompt={submitPrompt}
              isProcessing={isProcessingPrompt}
            />
          )
          : <QuickPivotIntake />}

        <PulseStrip />

        <div className={cn('grid grid-cols-1 gap-6', showMyWork && 'md:grid-cols-2')}>
          {showMyWork && <MyWorkColumn />}
          <FleetColumn />
        </div>

        <div className={cn('grid grid-cols-1 gap-6', canSeeIngest && 'md:grid-cols-[280px_1fr]')}>
          {canSeeIngest && <IngestSpark />}
          <ActivityFeed />
        </div>

        <HomeDemoHint />
        <div className="h-4" />
      </div>
    </div>
  );
}

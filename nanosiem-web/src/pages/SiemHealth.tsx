// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * NAN-568 — SIEM Health page. Ported to Wave 18+ aesthetic.
 *
 * Source of truth: design-ref/siem-health.html.
 *
 * Pipeline-spine model: Ingestion → Parsing → Enrichment → Detection → Alerting.
 * Score dial + status pill in header; clickable spine drives stage-detail panel
 * below; AI narrative + ranked recommendations sit two-up under the spine.
 *
 * Data sources (all from /api/siem-health/reports/latest):
 *   - overall_score / dimension scores → score dial + spine status tones
 *   - metrics.ingestion (silent_sources, source_volumes) → ingestion stage detail
 *   - metrics.parsing (field_coverage, high_ext_sources) → parsing stage detail
 *   - metrics.enrichment (geoip/asn/ioc/identity fill, per_source_coverage) → enrichment stage detail
 *   - metrics.detection (stale_rules, noisy_rules, alerts_24h_by_severity) → detection stage detail
 *   - metrics.alerting (volume + delta, by_status, mtta, webhook health, routing) → alerting stage detail
 *   - metrics.disk (ClickHouse / PostgreSQL / Vector buffer volumes, NAN-5450) → ingestion stage detail
 *   - summary (markdown) → narrative
 *   - dimension_details.{ingestion,parsing,enrichment,detection,alerting} → per-stage analysis prose
 *   - recommendations[] → ranked actions
 *
 * Deferred (need new collector code, future wave): per-stage sparkline series,
 * 24h throughput heatmap, structured anomaly timeline, structured narrative
 * paragraphs with stage citation chips, recommendations with action labels /
 * ETA / target stage. Stages without backing data render with an "n/a — not
 * yet measured" subline (for old reports generated before NAN-569).
 */

import { useMemo, useState } from 'react';
import { useSchemaFieldMap } from '@/hooks/useSchemaFieldMap';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  Bell,
  Clock,
  Download,
  HeartPulse,
  Info,
  Layers,
  RefreshCw,
  RotateCcw,
  Shield,
  ClipboardList,
  X,
  Globe,
  ListChecks,
} from 'lucide-react';
import { PivtIcon } from '@/components/icons/PivtIcon';
import type { LucideIcon } from 'lucide-react';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useBreadcrumbTitle } from '@/hooks/useBreadcrumbTitle';
import { useToast } from '@/hooks/use-toast';
import { Markdown } from '@/components/ui/markdown';
import { SystemHealthEventsPanel } from '@/components/system-health/SystemHealthEventsPanel';
import { LogSourceHealthList } from '@/components/log-sources/LogSourceHealthChart';
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from '@/components/ui/popover';
import { useAuth } from '@/contexts/AuthContext';
import { definePivtAction, usePivtPage } from '@/contexts/pivt-page';
import { useCapabilities } from '@/hooks/use-capabilities';
import { SIEM_HEALTH_LATEST_KEY } from '@/hooks/use-api';
import { isPlaceholderDimensionDetail } from '@/lib/siem-health-placeholders';
import { api } from '@/lib/api';
import type {
  CollectedMetrics,
  DiskHealthReport,
  FindingSuppression,
  Recommendation,
  RemovedSourceMetric,
  SiemHealthReport,
} from '@/lib/api/siem-health';
import { cn } from '@/lib/utils';
import { formatBytes, formatUTCShort } from '@/lib/date-utils';
import { LoadErrorBanner } from '@/components/ui/load-error-banner';
import { MetaRow, PageHeader } from '@/components/ui/page-header';
import { SectionLabel } from '@/components/ui/section-label';
import { SeverityBadge, StatusText, type StatusTone } from '@/components/ui/status-text';
import { isSuppressibleFinding } from '@/lib/siem-health-findings';
import { watchdogReplicaState } from '@/lib/siemHealthWatchdog';
import { Term } from '@/components/ui/term';

/* ============================================================================
   TONE / TOKENS
   ============================================================================ */

type Tone = 'critical' | 'high' | 'medium' | 'good' | 'fg' | 'fg-2' | 'fg-3';
export type StageStatus = 'down' | 'degraded' | 'attention' | 'idle' | 'ok' | 'unknown';
export type OverallStatus = Exclude<StageStatus, 'idle'>;

const TONE_FG: Record<Tone, string> = {
  critical: 'text-destructive',
  high: 'text-warning',
  medium: 'text-warning',
  good: 'text-success',
  fg: 'text-foreground',
  'fg-2': 'text-muted-foreground',
  'fg-3': 'text-muted-foreground/70',
};

const TONE_STROKE: Record<Tone, string> = {
  critical: 'var(--destructive)',
  high: 'var(--warning)',
  medium: 'var(--warning)',
  good: 'var(--success)',
  fg: 'var(--muted-foreground)',
  'fg-2': 'var(--muted-foreground)',
  'fg-3': 'var(--fg-4)',
};

const STATUS_META: Record<
  StageStatus,
  { tone: Tone; statusTone: StatusTone; label: string }
> = {
  down: { tone: 'critical', statusTone: 'danger', label: 'Down' },
  degraded: { tone: 'high', statusTone: 'warning', label: 'Degraded' },
  attention: { tone: 'medium', statusTone: 'warning', label: 'Needs attention' },
  idle: { tone: 'fg-2', statusTone: 'neutral', label: 'Idle' },
  ok: { tone: 'good', statusTone: 'success', label: 'Healthy' },
  unknown: { tone: 'fg-3', statusTone: 'neutral', label: 'N/A' },
};

const OVERALL_SEVERITY: Record<OverallStatus, number> = {
  unknown: 0,
  ok: 1,
  attention: 2,
  degraded: 3,
  down: 4,
};

export function statusFromScore(
  score: number | null | undefined,
  opts?: { zeroTraffic?: boolean },
): StageStatus {
  if (score == null) return 'unknown';
  if (score >= 80) return 'ok';
  if (score >= 50) return opts?.zeroTraffic ? 'idle' : 'attention';
  if (score >= 25) return 'degraded';
  return 'down';
}

export function overallStatusFromReport(
  overallScore: number | null | undefined,
  stageStatuses: StageStatus[],
): OverallStatus {
  let worst: OverallStatus = statusFromScore(overallScore) as OverallStatus;
  for (const st of stageStatuses) {
    if (st === 'idle') continue;
    if (OVERALL_SEVERITY[st] > OVERALL_SEVERITY[worst]) {
      worst = st;
    }
  }
  return worst;
}

/**
 * UI-011: name the affected stage when a non-core stage (Enrichment, Detection,
 * Alerting) drives a down/degraded headline, reserving "Pipeline is down" for
 * Ingestion or Parsing failures (or an overall-score-driven failure).
 */
export function headlineForHealth(
  overallStatus: OverallStatus,
  stages: Array<{ id: StageId; label: string; status: StageStatus }>,
): { prefix: string; label: string } {
  if (overallStatus === 'ok') return { prefix: 'Pipeline is', label: 'healthy' };
  if (overallStatus === 'attention') return { prefix: 'Pipeline', label: 'needs attention' };
  if (overallStatus === 'unknown') return { prefix: 'Pipeline is', label: '-' };

  const affected = stages.filter((s) => s.status === overallStatus);
  const coreAffected = affected.some((s) => s.id === 'ingestion' || s.id === 'parsing');
  if (affected.length === 0 || coreAffected) {
    return { prefix: 'Pipeline is', label: overallStatus };
  }
  const labels = affected.map((s) => s.label);
  return {
    prefix: labels.length === 1 ? `${labels[0]} is` : `${labels.join(' & ')} are`,
    label: overallStatus,
  };
}

export type DisplayRecommendation = Recommendation & { stageId?: StageId };

/**
 * UI-011: when any stage is down or degraded and the report returned no
 * recommendations, synthesize an actionable row per affected stage linking to
 * that stage's section so the alarm always carries a cause and next step.
 */
export function synthesizeStageRecommendations(
  stages: StageView[],
  items: Recommendation[],
): DisplayRecommendation[] {
  if (items.length > 0) return items;
  const affected = stages.filter((s) => s.status === 'down' || s.status === 'degraded');
  return affected.map((stage) => {
    const detail = [stage.headline !== '-' ? stage.headline : null, ...stage.sublines]
      .filter(Boolean)
      .join(', ');
    let description: string;
    switch (stage.id) {
      case 'ingestion':
        description = `Ingestion needs attention (${detail}). Inspect silent sources, collector connectivity, and ingest errors.`;
        break;
      case 'parsing':
        description = `Parsing quality is impacted (${detail}). Inspect field coverage and sources with many unmapped fields.`;
        break;
      case 'enrichment':
        description = `Enrichment coverage is low (${detail}). Inspect GeoIP, ASN, IOC, and identity enrichment dictionaries.`;
        break;
      case 'detection':
        description = `Detection health is impacted (${detail}). Inspect stale, failing, or noisy detection rules.`;
        break;
      case 'alerting':
        description = `Alerting health is impacted (${detail}). Inspect alert volume, routing rules, and webhook delivery.`;
        break;
    }
    return {
      priority: stage.status === 'down' ? 'critical' : 'high',
      title: `${stage.label} is ${stage.status}`,
      description,
      stageId: stage.id,
    };
  });
}

/* ============================================================================
   PRIMITIVES
   ============================================================================ */

function StageStatusText({ status }: { status: StageStatus }) {
  const m = STATUS_META[status];
  return (
    <StatusText tone={m.statusTone} dot={status !== 'ok' && status !== 'unknown'}>
      {m.label}
    </StatusText>
  );
}

function ScoreDial({
  value,
  tone,
  size = 76,
}: {
  value: number;
  tone: Tone;
  size?: number;
}) {
  const r = size / 2 - 6;
  const c = 2 * Math.PI * r;
  const pct = Math.max(0, Math.min(1, value / 100));
  const dash = pct * c;
  const color = TONE_STROKE[tone];
  return (
    <div className="relative shrink-0" style={{ width: size, height: size }}>
      <svg width={size} height={size} className="-rotate-90" aria-hidden="true">
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          stroke="var(--border)"
          strokeWidth="5"
          fill="none"
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          stroke={color}
          strokeWidth="5"
          fill="none"
          strokeDasharray={`${dash} ${c - dash}`}
          strokeLinecap="round"
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span
          className={cn(
            'font-semibold leading-none tabular-nums',
            TONE_FG[tone],
          )}
          style={{ fontSize: '20px' }}
          data-testid="siem-health-overall-score"
        >
          {value}
        </span>
        <span className="mt-0.5 font-mono text-[11px] text-muted-foreground">
          / 100
        </span>
      </div>
    </div>
  );
}

const PROSE_CLASSES =
  'prose prose-sm dark:prose-invert max-w-none text-[12.5px] leading-[1.55] [&_h1]:text-[13px] [&_h2]:text-[12.5px] [&_h3]:text-[12px] [&_p]:my-2 [&_p:first-child]:mt-0 [&_p:last-child]:mb-0 [&_ul]:my-2 [&_li]:my-0.5';

/* ============================================================================
   STAGE MODEL — derived from API report
   ============================================================================ */

type StageId = 'ingestion' | 'parsing' | 'enrichment' | 'detection' | 'alerting';

interface StageView {
  id: StageId;
  label: string;
  icon: LucideIcon;
  status: StageStatus;
  headline: string;
  sublines: string[];
  /** Optional contextual note rendered below stage detail metrics. */
  note?: string;
}

function buildStages(
  report: SiemHealthReport | null | undefined,
): StageView[] {
  const m: CollectedMetrics | null = report?.metrics ?? null;
  const ing = m?.ingestion ?? null;
  const enr = m?.enrichment ?? null;
  const det = m?.detection ?? null;
  const alr = m?.alerting ?? null;

  const ingTotal = ing?.total_events_24h ?? 0;
  const ingPrior = ing?.total_events_prior_24h ?? 0;
  const ingDelta =
    ingPrior > 0
      ? Math.round(((ingTotal - ingPrior) / ingPrior) * 100)
      : null;
  const silentCount = ing?.silent_sources?.length ?? 0;

  const parseFailHigh = (m?.parsing?.high_ext_sources?.length ?? 0) > 0;
  const parsedTotal = ingTotal; // proxy — parsing throughput tracks ingestion in this build

  const ruleCount = det?.total_enabled_rules ?? 0;
  const alertSeverityTotal =
    det?.alerts_24h_by_severity?.reduce((acc, a) => acc + a.count, 0) ?? 0;
  const staleCount = det?.stale_rules?.length ?? 0;

  const alrTotal = alr?.total_alerts_24h ?? 0;
  const alrPrior = alr?.total_alerts_prior_24h ?? 0;
  const alrDelta =
    alrPrior > 0 ? Math.round(((alrTotal - alrPrior) / alrPrior) * 100) : null;

  return [
    {
      id: 'ingestion',
      label: 'Ingestion',
      icon: Download,
      status: report
        ? statusFromScore(report.ingestion_score, { zeroTraffic: ing != null && ingTotal === 0 })
        : 'unknown',
      headline: ing
        ? `${formatCompact(ingTotal)} evt`
        : '-',
      sublines: ing
        ? [
            silentCount > 0
              ? `${silentCount} source${silentCount === 1 ? '' : 's'} silent`
              : `${ing.source_volumes.length} sources active`,
            `24h ${signed(ingDelta)}`,
          ]
        : ['No ingestion metrics'],
    },
    {
      id: 'parsing',
      label: 'Parsing',
      icon: Layers,
      status: report
        ? statusFromScore(report.parsing_score, { zeroTraffic: m?.parsing != null && parsedTotal === 0 })
        : 'unknown',
      headline: m?.parsing
        ? `${formatCompact(parsedTotal)} evt`
        : '-',
      sublines: m?.parsing
        ? [
            parseFailHigh
              ? `${m.parsing.high_ext_sources.length} sources with many unmapped fields`
              : `${m.parsing.field_coverage.length} schemas tracked`,
          ]
        : ['No parsing metrics'],
    },
    {
      id: 'enrichment',
      label: 'Enrichment',
      icon: Globe,
      status: statusFromScore(report?.enrichment_score ?? null, { zeroTraffic: enr != null && ing != null && ingTotal === 0 }),
      headline: enr
        ? `${Math.round(enr.geoip_fill_pct)}% geo`
        : '-',
      sublines: enr
        ? [
            `ASN ${Math.round(enr.asn_fill_pct)}%`,
            `IOC ${Math.round(enr.ioc_hit_pct)}%`,
            `Identity ${Math.round(enr.identity_fill_pct)}%`,
          ]
        : ['Not yet measured'],
    },
    {
      id: 'detection',
      label: 'Detection',
      icon: Shield,
      status: report
        ? statusFromScore(report.detection_score, {
            zeroTraffic: det != null && ing != null && ingTotal === 0 && alertSeverityTotal === 0,
          })
        : 'unknown',
      headline: det ? `${ruleCount} rules` : '-',
      sublines: det
        ? [
            ...(staleCount > 0 ? [`${staleCount} stale`] : []),
            `${alertSeverityTotal} alerts in 24h`,
          ]
        : ['No detection metrics'],
    },
    {
      id: 'alerting',
      label: 'Alerting',
      icon: Bell,
      status: statusFromScore(report?.alerting_score ?? null, { zeroTraffic: alr != null && alrTotal === 0 }),
      headline: alr ? `${alrTotal} alerts` : '-',
      sublines: alr
        ? alr.mean_mtta_minutes != null
          ? [`MTTA ${formatMinutes(alr.mean_mtta_minutes)}`, `24h ${signed(alrDelta)}`]
          : [`24h ${signed(alrDelta)}`, 'No acks yet']
        : ['Not yet measured'],
    },
  ];
}

function formatMinutes(minutes: number): string {
  if (minutes < 1) return `${Math.round(minutes * 60)}s`;
  if (minutes < 60) return `${Math.round(minutes)}m`;
  const hours = minutes / 60;
  if (hours < 24) return `${hours.toFixed(1)}h`;
  return `${(hours / 24).toFixed(1)}d`;
}

function formatCompact(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}k`;
  return String(n);
}

function signed(delta: number | null | undefined): string {
  if (delta == null) return '-';
  if (delta === 0) return '0%';
  return `${delta > 0 ? '+' : ''}${delta}%`;
}

/* ============================================================================
   PIPELINE SPINE
   ============================================================================ */

function PipelineSpine({
  stages,
  activeId,
  onSelect,
}: {
  stages: StageView[];
  activeId: StageId;
  onSelect: (id: StageId) => void;
}) {
  const lgColsClass =
    stages.length === 4
      ? 'lg:grid-cols-4'
      : stages.length === 6
        ? 'lg:grid-cols-6'
        : 'lg:grid-cols-5';
  const smLastRowStart = stages.length - (stages.length % 2 === 0 ? 2 : 1);

  return (
    <div className="overflow-hidden rounded-md border border-border bg-card">
      <div className={cn('grid grid-cols-1 sm:grid-cols-2', lgColsClass)}>
        {stages.map((s, i) => {
          const Icon = s.icon;
          const isActive = activeId === s.id;
          return (
            <button
              key={s.id}
              type="button"
              onClick={() => onSelect(s.id)}
              aria-pressed={isActive}
              className={cn(
                'group relative px-4 pt-3.5 pb-3 text-left transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring',
                isActive
                  ? 'bg-foreground/[.03]'
                  : 'hover:bg-foreground/[.02]',
                i < stages.length - 1 && 'border-b border-border',
                i >= smLastRowStart && 'sm:border-b-0',
                'lg:border-b-0',
                i % 2 === 0 && i < stages.length - 1 && 'sm:border-r sm:border-border',
                i < stages.length - 1 ? 'lg:border-r lg:border-border' : 'lg:border-r-0',
              )}
            >
              {isActive && (
                <div className="absolute bottom-0 left-0 right-0 h-[2px] bg-primary" />
              )}
              <div className="mb-2 flex items-center justify-between gap-2">
                <div className="flex min-w-0 items-center gap-1.5">
                  <Icon className="h-3.5 w-3.5 shrink-0 text-muted-foreground" strokeWidth={1.5} />
                  <span className="truncate text-[12px] font-medium leading-tight text-foreground">
                    {s.label}
                  </span>
                </div>
                <StageStatusText status={s.status} />
              </div>
              <div className="text-[18px] font-semibold leading-none tabular-nums text-foreground">
                {s.headline}
              </div>
              <MetaRow
                className="mt-1.5 gap-x-2.5 text-[11px]"
                items={s.sublines}
              />
            </button>
          );
        })}
      </div>
    </div>
  );
}

/**
 * Did meloD author the prose on this report?
 *
 * The health engine (scheduler, scores, metrics, findings, recommendations) is
 * core and runs in every edition; only the narrative prose is meloD's. Open
 * builds get the deterministic roll-up from `siem_health::analyzer`, which is
 * real content — so the page labels it honestly instead of dressing it as AI
 * output or showing empty "AI unavailable" scaffolding (NAN-2357).
 */
function useAiAuthored(): boolean {
  const { capabilities } = useCapabilities();
  return capabilities.melod;
}

/* ============================================================================
   NARRATIVE
   ============================================================================ */

function Narrative({ summary }: { summary: string }) {
  const aiAuthored = useAiAuthored();
  return (
    <div className="rounded-md border border-border bg-card p-5">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5">
          {aiAuthored ? (
            <PivtIcon className="h-3.5 w-3.5 text-muted-foreground" />
          ) : (
            <ClipboardList className="h-3.5 w-3.5 text-muted-foreground" strokeWidth={1.5} />
          )}
          <SectionLabel>
            {aiAuthored ? 'Health narrative' : 'Health summary'}
          </SectionLabel>
        </div>
        {aiAuthored && <span className="text-[11px] text-muted-foreground">Auto-generated</span>}
      </div>
      {summary ? (
        <div className={PROSE_CLASSES}>
          <Markdown>{summary}</Markdown>
        </div>
      ) : (
        <p className="text-[12.5px] text-muted-foreground">
          {aiAuthored
            ? 'No narrative available yet.'
            : 'No summary yet. The first check runs within 12h, or run one now.'}
        </p>
      )}
    </div>
  );
}

/* ============================================================================
   RECOMMENDATIONS
   ============================================================================ */

function Recommendations({
  items,
  stages,
  onSelectStage,
  suppressedTitles,
  suppressions,
  canManage,
  onSuppress,
  onUndo,
  isMutating,
}: {
  items: Recommendation[];
  stages: StageView[];
  onSelectStage?: (stageId: StageId) => void;
  suppressedTitles: Set<string>;
  suppressions: FindingSuppression[];
  canManage: boolean;
  onSuppress: (title: string, reason: string) => void;
  onUndo: (id: string) => void;
  isMutating: boolean;
}) {
  const effectiveItems = useMemo(
    () => synthesizeStageRecommendations(stages, items),
    [stages, items],
  );
  // NAN-615: filter out suppressed classes optimistically. The backend's
  // prompt injection prevents them on the next run; this hides them now so
  // the UI doesn't lag a report cycle behind the user's action.
  const visibleItems = useMemo(
    () =>
      effectiveItems.filter(
        (r) =>
          r.stageId != null ||
          !suppressedTitles.has(r.title) ||
          !isSuppressibleFinding(r.title)
      ),
    [effectiveItems, suppressedTitles]
  );
  const suppressedHere = effectiveItems.length - visibleItems.length;
  const [showSuppressed, setShowSuppressed] = useState(false);

  return (
    <div className="rounded-md border border-border bg-card">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-3">
        <div className="flex items-center gap-1.5">
          <ListChecks className="h-3.5 w-3.5 text-muted-foreground" strokeWidth={1.5} />
          <SectionLabel>Recommended actions</SectionLabel>
        </div>
        <span className="text-[11px] tabular-nums text-muted-foreground">
          {visibleItems.length} ranked by priority
        </span>
      </div>
      {visibleItems.length === 0 ? (
        <div className="px-4 py-8 text-center">
          <ListChecks className="mx-auto mb-2 h-5 w-5 text-muted-foreground/40" strokeWidth={1.5} />
          <p className="text-[12px] text-muted-foreground">
            No recommendations at this time.
          </p>
        </div>
      ) : (
        <div className="divide-y divide-border">
          {visibleItems.map((rec, i) => (
            <div key={i} className="group p-4 hover:bg-foreground/[.015]">
              <div className="min-w-0">
                <div className="mb-1 flex items-center gap-2">
                  <SeverityBadge severity={rec.priority} />
                  <h4 className="text-[12.5px] font-semibold text-foreground">
                    {rec.title}
                  </h4>
                  {canManage && !rec.stageId && isSuppressibleFinding(rec.title) && (
                    <SuppressFindingButton
                      title={rec.title}
                      onSuppress={onSuppress}
                      isMutating={isMutating}
                    />
                  )}
                </div>
                <p
                  className="text-[11.5px] leading-[1.5] text-muted-foreground"
                  style={{ textWrap: 'pretty' }}
                >
                  {rec.description}
                </p>
                {rec.stageId && onSelectStage && (
                  <button
                    type="button"
                    data-testid={`inspect-stage-${rec.stageId}`}
                    onClick={() => {
                      onSelectStage(rec.stageId!);
                      document
                        .getElementById('siem-health-stage-detail')
                        ?.scrollIntoView({ behavior: 'smooth', block: 'start' });
                    }}
                    className="mt-1.5 inline-flex items-center gap-1 text-[11px] font-medium text-primary hover:underline"
                  >
                    Inspect {stages.find((s) => s.id === rec.stageId)?.label ?? rec.stageId} →
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
      {(suppressedHere > 0 || suppressions.length > 0) && (
        <div className="border-t border-border">
          <button
            type="button"
            onClick={() => setShowSuppressed((s) => !s)}
            className="flex w-full items-center gap-2 px-4 py-2.5 text-left hover:bg-foreground/[.015]"
          >
            <span className="text-[11px] tabular-nums text-muted-foreground">
              {suppressions.length} suppressed
              {suppressedHere > 0 && ` (${suppressedHere} from this report)`}
            </span>
            <span className="flex-1" />
            <span className="text-[11px] text-muted-foreground/70">
              {showSuppressed ? 'Hide' : 'Show'}
            </span>
          </button>
          {showSuppressed && (
            <div className="divide-y divide-border border-t border-border">
              {suppressions.length === 0 ? (
                <div className="px-4 py-3 text-[11.5px] text-muted-foreground">
                  None active.
                </div>
              ) : (
                suppressions.map((s) => (
                  <div key={s.id} className="p-4 hover:bg-foreground/[.015]">
                    <div className="flex items-start gap-3">
                      <div className="min-w-0 flex-1">
                        <h4 className="text-[12px] font-semibold text-foreground/80">
                          {s.title}
                        </h4>
                        <p
                          className="mt-1 text-[11px] leading-[1.5] text-muted-foreground"
                          style={{ textWrap: 'pretty' }}
                        >
                          <span className="text-muted-foreground/60">
                            Reason:
                          </span>{' '}
                          {s.reason}
                        </p>
                      </div>
                      {canManage && (
                        <button
                          type="button"
                          onClick={() => onUndo(s.id)}
                          disabled={isMutating}
                          className="flex items-center gap-1 rounded-md border border-border px-2 py-1 text-[11px] text-muted-foreground hover:bg-foreground/[.04] hover:text-foreground disabled:opacity-50"
                          title="Show this kind of finding again"
                        >
                          <RotateCcw className="h-3 w-3" strokeWidth={1.5} />
                          Undo
                        </button>
                      )}
                    </div>
                  </div>
                ))
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

/** NAN-615: per-finding "Not an issue" affordance — captures a reason that
 * gets fed back into the AI prompt on subsequent runs. Hover-revealed to
 * keep the recommendations list dense; opens a small popover for the reason
 * input rather than a full modal. */
function SuppressFindingButton({
  title,
  onSuppress,
  isMutating,
}: {
  title: string;
  onSuppress: (title: string, reason: string) => void;
  isMutating: boolean;
}) {
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState('');
  const aiAuthored = useAiAuthored();
  const srcIpField = useSchemaFieldMap().field('srcIp');

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <button
          type="button"
          aria-label="Mark as not an issue"
          className="ml-auto flex h-5 w-5 shrink-0 items-center justify-center rounded-md border border-transparent text-muted-foreground/0 hover:border-border hover:text-muted-foreground group-hover:text-muted-foreground/60 group-focus-within:text-muted-foreground/60 focus-visible:text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
          title="Not an issue: stop showing this kind of finding"
        >
          <X className="h-[11px] w-[11px]" />
        </button>
      </PopoverTrigger>
      <PopoverContent align="end" className="w-80 p-3">
        <div className="mb-2 text-[11px] font-semibold text-foreground">
          Mark this as not an issue
        </div>
        <p className="mb-2 text-[11px] leading-[1.4] text-muted-foreground">
          {aiAuthored
            ? 'pivt will stop raising this class of finding. Your reason is fed into the prompt so it can re-raise it later if the metric materially regresses.'
            : 'This finding is hidden from the list while the suppression is active. Your reason is kept with it so the decision stays reviewable.'}
        </p>
        <textarea
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          placeholder={`e.g. windows_sysmon process events legitimately don't have ${srcIpField}`}
          rows={3}
          maxLength={500}
          className="w-full resize-none rounded-md border border-border bg-background p-2 text-[11px] outline-none focus:border-primary/50"
        />
        <div className="mt-2 flex items-center gap-2">
          <span className="font-mono text-[11px] text-muted-foreground/50">
            {reason.length}/500
          </span>
          <span className="flex-1" />
          <button
            type="button"
            onClick={() => setOpen(false)}
            className="rounded-md border border-border px-2 py-1 text-[11px] text-muted-foreground hover:bg-foreground/[.04]"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={reason.trim().length === 0 || isMutating}
            onClick={() => {
              onSuppress(title, reason.trim());
              setReason('');
              setOpen(false);
            }}
            className="rounded-md bg-foreground px-2 py-1 text-[11px] font-medium text-background hover:bg-foreground/90 disabled:opacity-50"
          >
            Suppress
          </button>
        </div>
      </PopoverContent>
    </Popover>
  );
}

/* ============================================================================
   STAGE DETAIL
   ============================================================================ */

function StageDetail({
  stage,
  report,
}: {
  stage: StageView;
  report: SiemHealthReport;
}) {
  const Icon = stage.icon;
  const detail =
    stage.id === 'ingestion'
      ? report.dimension_details?.ingestion
      : stage.id === 'parsing'
        ? report.dimension_details?.parsing
        : stage.id === 'enrichment'
          ? report.dimension_details?.enrichment
          : stage.id === 'detection'
            ? report.dimension_details?.detection
            : stage.id === 'alerting'
              ? report.dimension_details?.alerting
              : null;

  return (
    <div className="overflow-hidden rounded-md border border-border bg-card">
      <div className="flex items-center gap-3 border-b border-border bg-card/40 px-5 py-3.5">
        <Icon className="h-4 w-4 shrink-0 text-muted-foreground" strokeWidth={1.5} />
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2.5">
            <h3 className="text-[13px] font-semibold text-foreground">
              {stage.label}
            </h3>
            <StageStatusText status={stage.status} />
          </div>
          <MetaRow className="mt-0.5 gap-x-3 text-[11px]" items={stage.sublines} />
        </div>
      </div>

      {/* Stage-specific content */}
      {stage.id === 'ingestion' && (
        <IngestionDetail
          metrics={report.metrics?.ingestion}
          audit={report.metrics?.audit_durability}
          disk={report.metrics?.disk}
        />
      )}
      {stage.id === 'parsing' && (
        <ParsingDetail metrics={report.metrics?.parsing} />
      )}
      {stage.id === 'enrichment' && (
        <EnrichmentDetail metrics={report.metrics?.enrichment} />
      )}
      {stage.id === 'detection' && (
        <DetectionDetail metrics={report.metrics?.detection} />
      )}
      {stage.id === 'alerting' && (
        <AlertingDetail metrics={report.metrics?.alerting} />
      )}

      {/* Per-dimension narrative. Hidden when the field is a sentinel rather
          than prose — an "Analysis" heading over "Scored from live metrics"
          reads as a broken section instead of an absent one (NAN-2357).
          Deliberately keyed on the VALUE, not on the meloD capability: Fresh and
          Stalled reports fill these with real deterministic explanations ("No
          events in the last 48h…") that open builds should still see. */}
      {detail && !isPlaceholderDimensionDetail(detail) && (
        <div className="border-t border-border px-5 py-4">
          <SectionLabel as="h3" className="mb-2">Analysis</SectionLabel>
          <div className={PROSE_CLASSES}>
            <Markdown>{detail}</Markdown>
          </div>
        </div>
      )}

      {stage.note && (
        <div className="flex items-start gap-2.5 border-t border-border bg-card/40 px-5 py-3.5">
          <Info className="mt-0.5 h-[13px] w-[13px] shrink-0 text-muted-foreground/70" strokeWidth={1.5} />
          <p className="text-[12px] leading-relaxed text-muted-foreground">
            {stage.note}
          </p>
        </div>
      )}
    </div>
  );
}

/**
 * NAN-5760: deleted log sources whose events are still inside the 48h health
 * window. A quiet, informational state: never silent and never scored.
 */
export function RemovedSourcesPanel({ sources }: { sources: RemovedSourceMetric[] }) {
  if (sources.length === 0) return null;
  return (
    <SubPanel
      title="Removed sources"
      meta={[
        `${sources.length} deleted source${sources.length === 1 ? '' : 's'}`,
        'Data still in window, not monitored',
      ]}
    >
      <div className="divide-y divide-border" data-testid="siem-health-removed-sources">
        {sources.map((rs) => (
          <div
            key={rs.source_type}
            className="flex items-center gap-3 px-5 py-2.5 hover:bg-foreground/[.02]"
          >
            <span className="flex-1 truncate font-mono text-[12px] text-muted-foreground">
              {rs.source_type}
            </span>
            <span
              className="max-w-[200px] truncate text-[11.5px] text-muted-foreground"
              title={`Deleted ${formatUTCShort(rs.deleted_at)}`}
            >
              {rs.log_source_name}
            </span>
            <span className="w-[100px] text-right font-mono text-[11px] tabular-nums text-muted-foreground">
              {rs.count_24h.toLocaleString()}
            </span>
            <span className="w-[100px] text-right font-mono text-[11px] tabular-nums text-muted-foreground/60">
              prior {rs.count_prior_24h.toLocaleString()}
            </span>
            <span className="text-[11px] text-muted-foreground">
              removed
            </span>
          </div>
        ))}
      </div>
    </SubPanel>
  );
}

function IngestionDetail({
  metrics,
  audit,
  disk,
}: {
  metrics?: CollectedMetrics['ingestion'];
  audit?: CollectedMetrics['audit_durability'];
  disk?: CollectedMetrics['disk'];
}) {
  if (!metrics) return <EmptyDetail label="ingestion" />;
  const total = metrics.total_events_24h;
  const prior = metrics.total_events_prior_24h;
  const delta = prior > 0 ? Math.round(((total - prior) / prior) * 100) : null;
  // NAN-1405: insert-path integrity signals (NAN-1404 silent-loss probes).
  // Optional — reports stored before NAN-1405 lack the block; hidden when the
  // probes could not run (missing system-table grants).
  const ii = metrics.insert_integrity;
  const insertsWithoutParts =
    !!ii && ii.logs_inserts_1h >= 10 && ii.new_parts_1h === 0;
  // NAN-1407: failing/stale dict-staging refreshes — stale enrichment, not
  // loss (rows keep landing with the last good snapshot).
  const staleRefreshes = ii?.stale_dict_refreshes ?? [];
  const stoppedWatchdogs = (ii?.ingest_watchdog ?? []).filter(
    (state) =>
      [
        'auto_stop',
        'manual_stop',
        'manual_stop_reapplied',
        'observed_manual_stop',
        'auto_enabled_shedding',
      ].includes(
        state.action,
      ) && state.disabled_views.length > 0,
  );
  const integrityRows: Array<{
    key: string;
    label: string;
    value: string;
    bad: boolean;
  }> =
    ii && ii.probes_available
      ? [
          {
            key: 'failed-dicts',
            label: 'Failed enrichment dictionaries',
            value:
              ii.failed_logs_dictionaries.length > 0
                ? ii.failed_logs_dictionaries.map((d) => d.name).join(', ')
                : 'none',
            bad: ii.failed_logs_dictionaries.length > 0,
          },
          {
            key: 'inserts-vs-parts',
            label: 'Writes vs new data files on disk (1h)',
            value: `${ii.logs_inserts_1h.toLocaleString()} writes, ${ii.new_parts_1h.toLocaleString()} data files`,
            bad: insertsWithoutParts,
          },
          ...(ii.async_insert_failures_1h !== null
            ? [
                {
                  key: 'flush-failures',
                  label: 'Async-insert flush failures (1h)',
                  value: ii.async_insert_failures_1h.toLocaleString(),
                  bad: ii.async_insert_failures_1h > 0,
                },
              ]
            : []),
          {
            key: 'oom',
            label: 'Memory limit exceeded (24h)',
            value: ii.memory_limit_errors.toLocaleString(),
            bad: ii.memory_limit_errors > 0,
          },
          {
            key: 'dict-update-fail',
            label: 'Dictionary cache update failures (24h)',
            value: ii.cache_dictionary_update_fails.toLocaleString(),
            bad: ii.cache_dictionary_update_fails > 0,
          },
          // NAN-5976: errors from an upgrade's own restart, left out of the
          // two counts above and out of the score.
          ...(ii.upgrade_transient_errors ?? []).map((e) => ({
            key: `upgrade-transient-${e.name}`,
            label: `${e.name} during the upgrade (not scored)`,
            value: `${e.count.toLocaleString()} while the upgrade restarted services, last at ${formatUTCShort(e.last_at)}; none since`,
            bad: false,
          })),
          {
            key: 'stale-dict-refresh',
            label: 'Stale enrichment dictionary refreshes',
            value:
              staleRefreshes.length > 0
                ? staleRefreshes.map((r) => r.view).join(', ')
                : 'none',
            bad: staleRefreshes.length > 0,
          },
          {
            key: 'ingest-watchdog',
            label: 'Summary tables paused to protect intake',
            value:
              stoppedWatchdogs.length > 0
                ? stoppedWatchdogs
                    .map(
                      (state) =>
                        `${state.node} (${state.mode}): ${state.disabled_views.join(', ')}`,
                    )
                    .join('; ')
                : 'none',
            bad: stoppedWatchdogs.length > 0,
          },
          {
            key: 'ingest-watchdog-coverage',
            label: 'Ingest watchdog replica coverage',
            value: (ii.ingest_watchdog ?? []).flatMap((state) => state.replicas ?? []).length
              ? (ii.ingest_watchdog ?? [])
                  .flatMap((state) =>
                    (state.replicas ?? []).map(
                      (replica) =>
                        `${state.node}/${replica.replica}: ${watchdogReplicaState(replica)}`,
                    ),
                  )
                  .join('; ')
              : 'no samples',
            bad: (ii.ingest_watchdog ?? []).some((state) =>
              (state.replicas ?? []).some(
                (replica) => replica.stale || !replica.reachable || replica.hot,
              ),
            ),
          },
        ]
      : [];
  // NAN-4954: security-critical audit events recorded in PostgreSQL but not
  // yet in nanostore, and inline nanostore audit-write failures. PG-backed,
  // so it reports even while event storage is failing.
  if (audit) {
    integrityRows.push(
      {
        key: 'audit-backlog',
        label: 'Security audit events awaiting nano/spool',
        value:
          audit.overdue > 0
            ? `${audit.overdue.toLocaleString()} pending (oldest ${Math.floor((audit.oldest_pending_age_secs ?? 0) / 60)} min)`
            : 'none',
        bad: audit.overdue > 0,
      },
      {
        key: 'audit-deferred',
        label: 'Security audit writes deferred (24h)',
        value: `${audit.deferred_24h.toLocaleString()} of ${audit.recorded_24h.toLocaleString()}`,
        bad: audit.deferred_24h > 0,
      },
    );
  }
  const integrityBadCount = integrityRows.filter((r) => r.bad).length;
  // NAN-4957: dictionaries are resident inside the ClickHouse memory limit and
  // a reload needs the same again. Mirrors DICT_MEMORY_WARN_PCT (analyzer.rs).
  const dictMemory =
    ii?.dictionary_memory_probe_ok && ii.dictionary_memory
      ? ii.dictionary_memory.filter((d) => d.bytes_allocated > 0)
      : [];
  const dictLimit = ii?.server_memory_limit_bytes ?? 0;
  const dictTotal = ii?.dictionary_bytes_total ?? 0;
  const dictPct = dictLimit > 0 ? Math.floor((dictTotal * 100) / dictLimit) : null;
  const dictWarn = dictPct !== null && dictPct >= 35;
  return (
    <>
      <MetricsGrid
        items={[
          {
            label: 'Events / 24h',
            value: total.toLocaleString(),
            delta,
            tone: deltaTone(delta),
          },
          {
            label: 'Prior 24h',
            value: prior.toLocaleString(),
            tone: 'fg-2',
          },
          {
            label: 'Active sources',
            value: `${metrics.source_volumes.length}`,
            tone: 'fg',
          },
          {
            label: 'Silent sources',
            value: `${metrics.silent_sources.length}`,
            tone: metrics.silent_sources.length > 0 ? 'critical' : 'good',
          },
        ]}
      />
      {disk && <DiskPanel disk={disk} />}
      {integrityRows.length > 0 && (
        <SubPanel
          title="Insert integrity"
          meta={
            integrityBadCount > 0
              ? [`${integrityBadCount} storage check${integrityBadCount === 1 ? '' : 's'} failing: events may be getting lost`]
              : ['Storage checks for lost events', 'All clear']
          }
        >
          <div className="divide-y divide-border">
            {integrityRows.map((row) => (
              <div
                key={row.key}
                className="flex items-center gap-3 px-5 py-2.5 hover:bg-foreground/[.02]"
              >
                <span className="flex-1 truncate text-[12px] text-foreground">
                  {row.label}
                </span>
                {row.bad ? (
                  <StatusText
                    tone="danger"
                    className="max-w-[360px] truncate font-mono text-[11px] tabular-nums"
                    title={row.value}
                  >
                    {row.value}
                  </StatusText>
                ) : (
                  <span
                    className="max-w-[360px] truncate text-right font-mono text-[11px] tabular-nums text-muted-foreground"
                    title={row.value}
                  >
                    {row.value}
                  </span>
                )}
              </div>
            ))}
            {ii?.last_async_insert_error && (
              <div className="px-5 py-2.5">
                <SectionLabel as="div" className="mb-1">
                  Last flush exception
                </SectionLabel>
                <div className="break-all font-mono text-[11px] text-destructive">
                  {ii.last_async_insert_error}
                </div>
              </div>
            )}
          </div>
        </SubPanel>
      )}
      {dictMemory.length > 0 && (
        <SubPanel
          title="Dictionary memory"
          meta={
            dictPct !== null
              ? [
                  `${formatBytes(dictTotal)} of ${formatBytes(dictLimit)} storage limit`,
                  `${dictPct}%`,
                  ...(dictWarn ? ['A reload needs this much free again'] : []),
                ]
              : [`${formatBytes(dictTotal)} resident`]
          }
        >
          <div className="divide-y divide-border">
            {dictMemory.map((d) => (
              <div
                key={d.name}
                className="flex items-center gap-3 px-5 py-2.5 hover:bg-foreground/[.02]"
              >
                <span className="flex-1 truncate font-mono text-[12px] text-foreground">
                  {d.name.replace(/^nanosiem\./, '')}
                </span>
                <span className="font-mono text-[11px] text-muted-foreground">
                  {d.layout}
                </span>
                <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                  {d.element_count.toLocaleString()} entries
                </span>
                <span
                  className={cn(
                    'w-[84px] text-right font-mono text-[11px] tabular-nums',
                    dictWarn ? 'text-warning' : 'text-muted-foreground',
                  )}
                >
                  {formatBytes(d.bytes_allocated)}
                </span>
              </div>
            ))}
          </div>
        </SubPanel>
      )}
      {metrics.silent_sources.length > 0 && (
        <SubPanel
          title={<Term id="silent-source">Silent sources</Term>}
          meta={[`${metrics.silent_sources.length} unexpectedly silent`]}
        >
          <div className="divide-y divide-border">
            {metrics.silent_sources.map((src) => {
              const sv = metrics.source_volumes.find((v) => v.source_type === src);
              return (
              <div
                key={src}
                className="flex items-center gap-3 px-5 py-2.5 hover:bg-foreground/[.02]"
                title={sv?.baseline?.assessment}
              >
                <span className="flex-1 truncate font-mono text-[12px] text-foreground">
                  {src}
                </span>
                <StatusText tone="danger">Silent</StatusText>
              </div>
              );
            })}
          </div>
        </SubPanel>
      )}
      <RemovedSourcesPanel sources={metrics.removed_sources ?? []} />
      {metrics.source_volumes.length > 0 && (
        <SubPanel
          title="Active sources"
          meta={[`${metrics.source_volumes.length} types`, 'Sorted by volume']}
        >
          <div className="divide-y divide-border">
            {[...metrics.source_volumes]
              .sort((a, b) => b.count_24h - a.count_24h)
              .slice(0, 12)
              .map((sv) => {
                const useMedian = Boolean(sv.baseline && sv.baseline.median_daily > 0);
                const displayDeltaPct = useMedian && sv.baseline
                  ? ((sv.count_24h - sv.baseline.median_daily) / sv.baseline.median_daily) * 100
                  : sv.change_pct;
                const isAnomalous = sv.baseline
                  ? sv.baseline.unexpectedly_silent || sv.baseline.anomalous_drop
                  : displayDeltaPct < -10;
                const deltaColor = sv.baseline
                  ? sv.baseline.unexpectedly_silent
                    ? 'text-destructive'
                    : sv.baseline.anomalous_drop
                      ? 'text-warning'
                      : 'text-muted-foreground'
                  : displayDeltaPct < -50
                    ? 'text-destructive'
                    : displayDeltaPct < -10
                      ? 'text-warning'
                      : 'text-muted-foreground';
                return (
              <div
                key={sv.source_type}
                className="flex items-center gap-3 px-5 py-2.5 hover:bg-foreground/[.02]"
                title={sv.baseline?.assessment}
              >
                <span className="flex-1 truncate font-mono text-[12px] text-foreground">
                  {sv.source_type}
                </span>
                {sv.baseline && sv.baseline.cadence !== 'steady' && (
                  <span
                    className="text-[11px] text-muted-foreground"
                    title={sv.baseline.assessment}
                  >
                    {sv.baseline.cadence === 'low_volume'
                      ? 'Low volume'
                      : sv.baseline.cadence}
                  </span>
                )}
                <span className="w-[100px] text-right font-mono text-[11px] tabular-nums text-muted-foreground">
                  {sv.count_24h.toLocaleString()}
                </span>
                <span
                  className="w-[110px] text-right font-mono text-[11px] tabular-nums text-muted-foreground/60"
                  title={sv.baseline?.assessment}
                >
                  {useMedian && sv.baseline
                    ? `med ${sv.baseline.median_daily.toLocaleString()}/d`
                    : `prior ${sv.count_prior_24h.toLocaleString()}`}
                </span>
                <span
                  className={cn(
                    'w-[60px] text-right font-mono text-[11px] tabular-nums',
                    isAnomalous && 'font-medium',
                    deltaColor,
                  )}
                  title={
                    useMedian
                      ? 'vs trailing daily median'
                      : 'vs prior 24h'
                  }
                >
                  {signed(Math.round(displayDeltaPct))}
                </span>
              </div>
                );
              })}
          </div>
        </SubPanel>
      )}
    </>
  );
}

function ParsingDetail({
  metrics,
}: {
  metrics?: CollectedMetrics['parsing'];
}) {
  const schemaMap = useSchemaFieldMap();
  if (!metrics) return <EmptyDetail label="parsing" />;
  const cov = metrics.field_coverage;
  // Column names the backend coverage SQL actually measures for the active
  // profile (`build_field_coverage_sql`): src_ip / user / event_type under UDM,
  // src_endpoint.ip / user.name / class_uid under OCSF (NAN-4903).
  const labels = schemaMap.isOcsf
    ? { srcIp: schemaMap.field('srcIp'), user: 'user.name', eventType: 'class_uid' }
    : { srcIp: schemaMap.field('srcIp'), user: schemaMap.field('user'), eventType: schemaMap.field('eventType') };
  const avgUser =
    cov.length > 0
      ? Math.round(
          cov.reduce((acc, c) => acc + c.user_filled_pct, 0) / cov.length,
        )
      : null;
  const avgIp =
    cov.length > 0
      ? Math.round(
          cov.reduce((acc, c) => acc + c.src_ip_filled_pct, 0) / cov.length,
        )
      : null;
  return (
    <>
      <MetricsGrid
        items={[
          {
            label: 'Schemas tracked',
            value: `${cov.length}`,
            tone: 'fg',
          },
          {
            label: `Avg ${labels.user} fill`,
            value: avgUser != null ? `${avgUser}%` : '-',
            tone: coverageTone(avgUser),
          },
          {
            label: `Avg ${labels.srcIp} fill`,
            value: avgIp != null ? `${avgIp}%` : '-',
            tone: coverageTone(avgIp),
          },
          {
            // OCSF has no `ext` column: vendor fields land in `unmapped.*`.
            label: 'Sources with many unmapped fields',
            value: `${metrics.high_ext_sources.length}`,
            tone:
              metrics.high_ext_sources.length > 0 ? 'high' : 'good',
          },
        ]}
      />
      {cov.length > 0 && (
        <SubPanel
          title={<Term id="field-coverage">Field coverage</Term>}
          meta={[`${cov.length} sources`, 'Per-field fill rate']}
        >
          <div className="divide-y divide-border">
            {cov.slice(0, 12).map((c) => (
              <div
                key={c.source_type}
                className="flex items-center gap-3 px-5 py-2.5 hover:bg-foreground/[.02]"
              >
                <span className="flex-1 truncate font-mono text-[12px] text-foreground">
                  {c.source_type}
                </span>
                <CoverageCell
                  label={labels.user}
                  pct={c.user_filled_pct}
                />
                <CoverageCell
                  label={labels.srcIp}
                  pct={c.src_ip_filled_pct}
                />
                <CoverageCell
                  label={labels.eventType}
                  pct={c.event_type_filled_pct}
                />
                <CoverageCell
                  label="msg"
                  pct={c.message_filled_pct}
                />
              </div>
            ))}
          </div>
        </SubPanel>
      )}
    </>
  );
}

function DetectionDetail({
  metrics,
}: {
  metrics?: CollectedMetrics['detection'];
}) {
  if (!metrics) return <EmptyDetail label="detection" />;
  const alertTotal = metrics.alerts_24h_by_severity.reduce(
    (acc, a) => acc + a.count,
    0,
  );
  const hasAlertingRules = metrics.rules_by_mode.some(
    (r) => r.mode.toLowerCase() === 'alerting' && r.count > 0,
  );
  const alertingNoisyCount = metrics.noisy_rules.filter((r) =>
    r.mode
      ? r.mode.toLowerCase() === 'alerting'
      : hasAlertingRules || metrics.rules_by_mode.length === 0,
  ).length;
  return (
    <>
      <MetricsGrid
        items={[
          {
            label: 'Active rules',
            value: `${metrics.total_enabled_rules}`,
            tone: 'fg',
          },
          {
            label: 'Stale rules',
            value: `${metrics.stale_rules.length}`,
            tone: metrics.stale_rules.length > 0 ? 'medium' : 'good',
          },
          {
            label: 'Noisy rules',
            value: `${metrics.noisy_rules.length}`,
            tone:
              alertingNoisyCount > 0
                ? 'high'
                : metrics.noisy_rules.length > 0
                  ? 'fg'
                  : 'good',
          },
          {
            label: 'Alerts / 24h',
            value: `${alertTotal}`,
            tone: 'fg',
          },
        ]}
      />
      {metrics.alerts_24h_by_severity.length > 0 && (
        <SubPanel
          title="Alerts by severity"
          meta={['Last 24h']}
        >
          <div className="flex flex-wrap items-center gap-x-5 gap-y-2 px-5 py-3">
            {metrics.alerts_24h_by_severity.map((a) => (
              <div key={a.severity} className="inline-flex items-center gap-2">
                <SeverityBadge severity={a.severity} />
                <span className="font-mono text-[12px] font-semibold tabular-nums text-foreground">
                  {a.count}
                </span>
              </div>
            ))}
          </div>
        </SubPanel>
      )}
      {metrics.stale_rules.length > 0 && (
        <SubPanel
          title={<Term id="stale-rule">Stale rules</Term>}
          meta={[`${metrics.stale_rules.length} haven't matched in 30d+`]}
        >
          <div className="divide-y divide-border">
            {metrics.stale_rules.slice(0, 10).map((r) => (
              <div
                key={r.rule_name}
                className="flex items-center gap-3 px-5 py-2.5 hover:bg-foreground/[.02]"
              >
                <span className="flex-1 truncate font-mono text-[12px] text-foreground">
                  {r.rule_name}
                </span>
                <StatusText tone="warning" className="font-mono tabular-nums">
                  {r.days_since_match}d since match
                </StatusText>
              </div>
            ))}
          </div>
        </SubPanel>
      )}
      {metrics.noisy_rules.length > 0 && (
        <SubPanel
          title={<Term id="noisy-rule">Noisy rules</Term>}
          meta={
            alertingNoisyCount === metrics.noisy_rules.length
              ? [`${metrics.noisy_rules.length} firing heavily`]
              : [
                  `${alertingNoisyCount} alerting`,
                  `${metrics.noisy_rules.length - alertingNoisyCount} live signal-only`,
                ]
          }
        >
          <div className="divide-y divide-border">
            {metrics.noisy_rules.slice(0, 10).map((r) => (
              <div
                key={r.rule_name}
                className="flex items-center gap-3 px-5 py-2.5 hover:bg-foreground/[.02]"
              >
                <SeverityBadge severity={r.severity} />
                <span className="flex-1 truncate font-mono text-[12px] text-foreground">
                  {r.rule_name}
                </span>
                {r.mode && (
                  <span
                    className="text-[11px] text-muted-foreground"
                    title={
                      r.mode.toLowerCase() === 'live'
                        ? 'Live signal-only rule (does not generate alerts or dock detection score)'
                        : 'Alerting rule'
                    }
                  >
                    {r.mode}
                  </span>
                )}
                <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                  {r.matches_24h.toLocaleString()} matches/24h
                </span>
              </div>
            ))}
          </div>
        </SubPanel>
      )}
    </>
  );
}

function EnrichmentDetail({
  metrics,
}: {
  metrics?: CollectedMetrics['enrichment'];
}) {
  if (!metrics) return <EmptyDetail label="enrichment" />;
  return (
    <>
      <MetricsGrid
        items={[
          {
            label: 'GeoIP fill',
            value: `${Math.round(metrics.geoip_fill_pct)}%`,
            tone: coverageTone(metrics.geoip_fill_pct),
          },
          {
            label: 'ASN fill',
            value: `${Math.round(metrics.asn_fill_pct)}%`,
            tone: coverageTone(metrics.asn_fill_pct),
          },
          {
            label: 'IOC hit rate',
            value: `${metrics.ioc_hit_pct.toFixed(2)}%`,
            tone: 'fg',
          },
          {
            label: 'Identity fill',
            value: `${Math.round(metrics.identity_fill_pct)}%`,
            tone: coverageTone(metrics.identity_fill_pct),
          },
        ]}
      />
      {metrics.per_source_coverage.length > 0 && (
        <SubPanel
          title="Per-source coverage"
          meta={[`Top ${metrics.per_source_coverage.length} sources by volume`, 'Last 24h']}
        >
          <div className="divide-y divide-border">
            {metrics.per_source_coverage.slice(0, 12).map((sv) => (
              <div
                key={sv.source_type}
                className="flex items-center gap-3 px-5 py-2.5 hover:bg-foreground/[.02]"
              >
                <span className="flex-1 truncate font-mono text-[12px] text-foreground">
                  {sv.source_type}
                </span>
                <span className="w-[80px] text-right font-mono text-[11px] tabular-nums text-muted-foreground">
                  {sv.total_events.toLocaleString()}
                </span>
                <CoverageCell label="geo" pct={sv.geoip_pct} />
                <CoverageCell label="ioc" pct={sv.ioc_pct} />
                <CoverageCell label="id" pct={sv.identity_pct} />
              </div>
            ))}
          </div>
        </SubPanel>
      )}
    </>
  );
}

function AlertingDetail({
  metrics,
}: {
  metrics?: CollectedMetrics['alerting'];
}) {
  if (!metrics) return <EmptyDetail label="alerting" />;
  const total = metrics.total_alerts_24h;
  const prior = metrics.total_alerts_prior_24h;
  const delta =
    prior > 0 ? Math.round(((total - prior) / prior) * 100) : null;
  return (
    <>
      <MetricsGrid
        items={[
          {
            label: 'Alerts / 24h',
            value: total.toLocaleString(),
            delta,
            tone: total === 0 && prior > 0 ? 'critical' : 'fg',
          },
          {
            label: 'MTTA',
            value:
              metrics.mean_mtta_minutes != null
                ? formatMinutes(metrics.mean_mtta_minutes)
                : '-',
            tone:
              metrics.mean_mtta_minutes == null
                ? 'fg-2'
                : metrics.mean_mtta_minutes > 240
                  ? 'critical'
                  : metrics.mean_mtta_minutes > 60
                    ? 'high'
                    : 'good',
          },
          {
            label: 'Webhook success',
            value:
              metrics.webhook_success_pct != null
                ? `${Math.round(metrics.webhook_success_pct)}%`
                : '-',
            tone:
              metrics.webhook_success_pct == null
                ? 'fg-2'
                : metrics.webhook_success_pct < 80
                  ? 'critical'
                  : metrics.webhook_success_pct < 95
                    ? 'high'
                    : 'good',
          },
          {
            label: 'Routing rules',
            value: `${metrics.active_routing_rules}`,
            tone: metrics.active_routing_rules > 0 ? 'good' : 'medium',
          },
        ]}
      />
      {metrics.by_status.length > 0 && (
        <SubPanel title="Alerts by status" meta={['Last 24h']}>
          <div className="flex flex-wrap items-center gap-x-5 gap-y-2 px-5 py-3">
            {metrics.by_status.map((s) => (
              <div key={s.status} className="inline-flex items-center gap-2">
                <span className="text-[11px] capitalize text-muted-foreground">
                  {s.status.replace(/_/g, ' ')}
                </span>
                <span className="font-mono text-[12px] font-semibold tabular-nums text-foreground">
                  {s.count}
                </span>
              </div>
            ))}
          </div>
        </SubPanel>
      )}
      <SubPanel title="Routing & delivery" meta={['Current state']}>
        <div className="grid grid-cols-2 gap-4 px-5 py-3 text-[12px] md:grid-cols-4">
          <div>
            <SectionLabel as="div">Active webhooks</SectionLabel>
            <div className="mt-1 text-[18px] font-semibold tabular-nums text-foreground">
              {metrics.active_webhooks}
            </div>
          </div>
          <div>
            <SectionLabel as="div">Deliveries / 24h</SectionLabel>
            <div className="mt-1 text-[18px] font-semibold tabular-nums text-foreground">
              {metrics.webhook_deliveries_24h.toLocaleString()}
            </div>
          </div>
          <div>
            <SectionLabel as="div">Routing rules</SectionLabel>
            <div className="mt-1 text-[18px] font-semibold tabular-nums text-foreground">
              {metrics.active_routing_rules}
            </div>
          </div>
          <div>
            <SectionLabel as="div">Prior 24h volume</SectionLabel>
            <div className="mt-1 text-[18px] font-semibold tabular-nums text-muted-foreground">
              {prior.toLocaleString()}
            </div>
          </div>
        </div>
      </SubPanel>
    </>
  );
}

function EmptyDetail({ label }: { label: string }) {
  return (
    <div className="px-5 py-8 text-center text-[12.5px] text-muted-foreground">
      No {label} metrics in the latest report.
    </div>
  );
}

interface MetricSpec {
  label: string;
  value: string;
  delta?: number | null;
  tone: Tone;
}

function MetricsGrid({ items }: { items: MetricSpec[] }) {
  return (
    <div className="grid grid-cols-2 sm:grid-cols-4 border-b border-border">
      {items.map((m, i) => (
        <div
          key={m.label}
          className={cn(
            'px-4 py-3.5',
            i % 2 === 0 && 'border-r border-border',
            i < items.length - 2 && 'border-b border-border sm:border-b-0',
            i < items.length - 1 && 'sm:border-r sm:border-border',
          )}
        >
          <SectionLabel as="div">{m.label}</SectionLabel>
          <div
            className={cn(
              'mt-1.5 text-[18px] font-semibold leading-[1.05] tabular-nums',
              TONE_FG[m.tone],
            )}
          >
            {m.value}
          </div>
          {m.delta != null && (
            <div
              className={cn(
                'mt-1 text-[11px] tabular-nums',
                m.delta < 0
                  ? 'text-destructive'
                  : m.delta > 0
                    ? 'text-success'
                    : 'text-muted-foreground',
              )}
            >
              <span className="font-mono">{signed(m.delta)}</span> vs prior 24h
            </div>
          )}
        </div>
      ))}
    </div>
  );
}

function deltaTone(delta: number | null | undefined): Tone {
  if (delta == null) return 'fg-2';
  if (delta < -50) return 'critical';
  if (delta < -10) return 'high';
  if (delta < 0) return 'medium';
  return 'good';
}

function coverageTone(pct: number | null): Tone {
  if (pct == null) return 'fg-2';
  if (pct >= 80) return 'good';
  if (pct >= 50) return 'medium';
  return 'high';
}

function CoverageCell({ label, pct }: { label: string; pct: number }) {
  const tone = coverageTone(pct);
  return (
    <div className="flex items-center gap-1.5">
      <span className="font-mono text-[11px] text-muted-foreground">
        {label}
      </span>
      <span
        className={cn(
          'w-[34px] text-right font-mono text-[11px] tabular-nums',
          TONE_FG[tone],
        )}
      >
        {Math.round(pct)}%
      </span>
    </div>
  );
}

/** NAN-5450: data volume usage; mirrors DISK_WARN_FRACTION / DISK_CRITICAL_FRACTION. */
const DISK_STATUS_TONE: Record<DiskHealthReport['status'], StatusTone> = {
  ok: 'neutral',
  unknown: 'neutral',
  warning: 'warning',
  critical: 'danger',
  imminent: 'danger',
};

const DISK_COMPONENT_LABEL: Record<DiskHealthReport['volumes'][number]['component'], string> = {
  clickhouse: 'nano/spool',
  nanostore: 'nano/spool',
  postgres: 'PostgreSQL',
  vector_buffer: 'Ingest buffers',
};

/** `45m`, `7h`, `3d`: the dense form of the server's forecast. */
export function formatHours(h: number): string {
  if (h < 1) return `${Math.max(1, Math.round(h * 60))}m`;
  if (h < 48) return `${Math.round(h)}h`;
  return `${Math.round(h / 24)}d`;
}

export function DiskPanel({ disk }: { disk: DiskHealthReport }) {
  const alarming = disk.volumes.filter(
    (v) => v.level === 'warning' || v.level === 'critical' || v.level === 'imminent',
  ).length;
  return (
    <SubPanel
      title="Disks"
      meta={
        alarming > 0
          ? [`${alarming} volume${alarming === 1 ? '' : 's'} at or above ${Math.round(disk.warn_fraction * 100)}%`]
          : [
              `Warn ${Math.round(disk.warn_fraction * 100)}%`,
              `Critical ${Math.round(disk.critical_fraction * 100)}%`,
            ]
      }
    >
      <div className="divide-y divide-border">
        {disk.volumes.map((v) => {
          const isAlarming =
            v.level === 'warning' || v.level === 'critical' || v.level === 'imminent';
          const key = `${v.component}:${v.host ?? '-'}:${v.name}`;
          const usageLabel =
            v.usage_fraction !== undefined ? `${(v.usage_fraction * 100).toFixed(1)}%` : v.level;
          return (
            <div key={key} className="flex items-center gap-3 px-5 py-2.5 hover:bg-foreground/[.02]">
              <span className="w-[110px] shrink-0 text-[12px] text-foreground">
                {DISK_COMPONENT_LABEL[v.component]}
              </span>
              <MetaRow
                className="flex-1 gap-x-3 font-mono text-[11px]"
                title={v.detail}
                items={[
                  v.host,
                  v.name,
                  v.total_bytes !== undefined && v.free_bytes !== undefined
                    ? `${formatBytes(v.total_bytes - v.free_bytes)} / ${formatBytes(v.total_bytes)}`
                    : null,
                ]}
              />
              <span
                className="w-[96px] shrink-0 text-right font-mono text-[11px] tabular-nums text-muted-foreground"
                data-testid="disk-forecast"
                title={v.forecast ? `${formatBytes(Math.max(0, v.forecast.growth_bytes_per_hour))}/h over ${v.forecast.span_hours.toFixed(1)} h` : undefined}
              >
                {v.forecast?.hours_to_full !== undefined ? `full ~${formatHours(v.forecast.hours_to_full)}` : ''}
              </span>
              <div className="w-[72px] shrink-0 text-right">
                {isAlarming ? (
                  <StatusText
                    tone={DISK_STATUS_TONE[v.level]}
                    className="justify-end font-mono text-[11px] tabular-nums"
                  >
                    {usageLabel}
                  </StatusText>
                ) : (
                  <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                    {usageLabel}
                  </span>
                )}
              </div>
            </div>
          );
        })}
        {disk.notes.map((note) => (
          <div key={note} className="px-5 py-2 text-[11px] text-muted-foreground">
            {note}
          </div>
        ))}
      </div>
    </SubPanel>
  );
}

function SubPanel({
  title,
  meta,
  children,
}: {
  title: React.ReactNode;
  meta?: React.ReactNode[];
  children: React.ReactNode;
}) {
  return (
    <div className="border-b border-border last:border-b-0">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-card/40 px-5 py-2.5">
        <SectionLabel as="h3">{title}</SectionLabel>
        {meta && meta.length > 0 && <MetaRow className="gap-x-3 text-[11px]" items={meta} />}
      </div>
      {children}
    </div>
  );
}

/* ============================================================================
   PAGE
   ============================================================================ */

export function SiemHealth() {
  useDocumentTitle('SIEM Health');
  useBreadcrumbTitle('SIEM Health');

  const queryClient = useQueryClient();
  const { hasPermission } = useAuth();
  const { toast } = useToast();
  const isAdmin = hasPermission('settings:system');
  const aiAuthored = useAiAuthored();
  const sourceHealth = hasPermission('log_sources:view') ? (
    <div className="mt-4">
      <LogSourceHealthList />
    </div>
  ) : null;

  const { data: report, isLoading, error: reportError, refetch: refetchReport, isRefetching: reportRefetching } = useQuery({
    queryKey: SIEM_HEALTH_LATEST_KEY,
    queryFn: () => api.getSiemHealthLatest(),
    retry: false,
  });

  const triggerMutation = useMutation({
    mutationFn: () => api.triggerSiemHealthCheck(),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['siem-health'] });
    },
  });

  // NAN-615: load active finding suppressions so we can hide already-judged
  // findings from the rendered list and let admins manage them inline.
  const { data: suppressionsResp } = useQuery({
    queryKey: ['siem-health', 'suppressions'],
    queryFn: () => api.siemHealth.listSuppressions(false),
    retry: false,
  });
  const suppressions = useMemo(
    () => suppressionsResp?.suppressions ?? [],
    [suppressionsResp]
  );
  const suppressedTitles = useMemo(
    () => new Set(suppressions.map((s) => s.title)),
    [suppressions]
  );

  const suppressMutation = useMutation({
    mutationFn: ({ title, reason }: { title: string; reason: string }) =>
      api.siemHealth.createSuppression(title, reason),
    onSuccess: () => {
      queryClient.invalidateQueries({
        queryKey: ['siem-health', 'suppressions'],
      });
    },
    onError: () => {
      toast({
        title: 'Could not suppress finding',
        description: 'Try again, or contact an admin if the issue persists.',
        variant: 'destructive',
      });
    },
  });

  const undoSuppressionMutation = useMutation({
    mutationFn: (id: string) => api.siemHealth.deactivateSuppression(id),
    onSuccess: () => {
      queryClient.invalidateQueries({
        queryKey: ['siem-health', 'suppressions'],
      });
    },
    onError: () => {
      toast({
        title: 'Could not re-enable finding',
        description: 'Try again, or contact an admin if the issue persists.',
        variant: 'destructive',
      });
    },
  });

  const [activeStage, setActiveStage] = useState<StageId>('ingestion');

  const stages = useMemo(() => buildStages(report), [report]);
  const overallStatus: OverallStatus = report
    ? overallStatusFromReport(
        report.overall_score,
        stages.map((s) => s.status),
      )
    : 'unknown';
  const overallTone: Tone = report ? STATUS_META[overallStatus].tone : 'fg-2';
  const activeStageView =
    stages.find((s) => s.id === activeStage) ?? stages[0];

  const pivtActions = useMemo(
    () => [
      definePivtAction<{ stage: StageId }>({
        name: 'health.select_stage',
        description: 'Focus a specific pipeline health stage (ingestion, parsing, enrichment, detection, alerting).',
        params: {
          stage: {
            type: 'enum',
            description: 'Pipeline health stage',
            required: true,
            values: ['ingestion', 'parsing', 'enrichment', 'detection', 'alerting'],
          },
        },
        permission: 'settings:system',
        mutates: false,
        run: async (p) => {
          setActiveStage(p.stage);
          return { summary: `Focused ${p.stage} health stage` };
        },
      }),
    ],
    [],
  );

  usePivtPage({
    icon: 'AlertTriangle',
    getContext: () => ({
      pageKey: 'health',
      title: 'Platform Health',
      facts: [
        { label: 'overall', value: report ? `${report.overall_score}/100 (${overallStatus})` : 'no report' },
        { label: 'stage', value: activeStage },
        ...(report
          ? [
              { label: 'recommendations', value: String(report.recommendations.filter((r) => !suppressedTitles.has(r.title)).length) },
              { label: 'generated', value: formatUTCShort(report.created_at) },
            ]
          : []),
      ],
      data: report
        ? {
            overall_score: report.overall_score,
            overall_status: overallStatus,
            active_stage: activeStage,
            scores: {
              ingestion: report.ingestion_score ?? null,
              parsing: report.parsing_score ?? null,
              enrichment: report.enrichment_score ?? null,
              detection: report.detection_score ?? null,
              alerting: report.alerting_score ?? null,
            },
            summary: report.summary ? report.summary.slice(0, 500) : null,
            recommendations: report.recommendations
              .filter((r) => !suppressedTitles.has(r.title))
              .slice(0, 10)
              .map((r) => ({
                priority: r.priority,
                title: r.title,
                description: r.description ? r.description.slice(0, 200) : null,
              })),
            silent_sources: (report.metrics?.ingestion?.silent_sources ?? []).slice(0, 10),
          }
        : { active_stage: activeStage, has_report: false },
    }),
    actions: pivtActions,
    suggestions: [
      "What's driving the current health warnings?",
      'Summarize the top ingestion and parsing issues to fix first',
    ],
  });

  /* ---- Loading ---- */
  if (isLoading) {
    return (
      <div className="flex w-full flex-col px-1 sm:px-6 pt-5 pb-6">
        <PageHeader
          breadcrumb="SIEM Health"
          title="Loading latest health report…"
          description="Monitor storage capacity, ingestion latency, detection health, and scheduled platform checks."
        />
        <div className="mt-8 flex items-center justify-center py-16">
          <RefreshCw className="h-5 w-5 animate-spin text-muted-foreground" strokeWidth={1.5} />
        </div>
        <SystemHealthEventsPanel />
      </div>
    );
  }

  /* ---- Load failed (403 / 500): not "no report yet" ----
     Only with nothing to show. The left rail refreshes this same query, so one
     failed refresh must not take away a report that is on screen. */
  if (reportError && !report) {
    return (
      <div className="flex w-full flex-col px-1 sm:px-6 pt-5 pb-6">
        <PageHeader
          breadcrumb="SIEM Health"
          title="Health report unavailable"
          description="Monitor storage capacity, ingestion latency, detection health, and scheduled platform checks."
        />
        <LoadErrorBanner
          className="mt-4"
          what="the latest health report"
          error={reportError}
          onRetry={() => void refetchReport()}
          retrying={reportRefetching}
        />
        <SystemHealthEventsPanel />
        {sourceHealth}
      </div>
    );
  }

  /* ---- No report yet ---- */
  if (!report) {
    return (
      <div className="flex w-full flex-col px-1 sm:px-6 pt-5 pb-6">
        <PageHeader
          breadcrumb="SIEM Health"
          title="No health reports yet"
          description="Monitor storage capacity, ingestion latency, detection health, and scheduled platform checks."
          meta={
            <MetaRow>
              <span>
                Checks run every <span className="font-mono text-foreground">12h</span>
              </span>
            </MetaRow>
          }
        />
        <SystemHealthEventsPanel />
        {sourceHealth}
        <div className="mt-8 rounded-md border border-border bg-card px-6 py-12 text-center">
          <HeartPulse className="mx-auto mb-3 h-8 w-8 text-muted-foreground/40" strokeWidth={1.5} />
          <p className="text-[12px] text-muted-foreground">
            Results appear after the first check.
          </p>
          {isAdmin && (
            <button
              type="button"
              onClick={() => triggerMutation.mutate()}
              disabled={triggerMutation.isPending}
              className="mt-4 inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-[11.5px] font-medium text-primary-foreground hover:bg-primary/90 disabled:opacity-60"
            >
              <RefreshCw
                className={cn(
                  'h-[12px] w-[12px]',
                  triggerMutation.isPending && 'animate-spin',
                )}
                strokeWidth={1.5}
              />
              {triggerMutation.isPending
                ? 'Running…'
                : 'Run first health check'}
            </button>
          )}
        </div>
      </div>
    );
  }

  /* ---- Populated ---- */
  // NAN-1007: UTC formatting to match the rest of the platform
  // (case detail, log sources, etc.) — analysts work across timezones.
  const checkedAt = new Date(report.created_at)
    .toISOString()
    .replace('T', ' ')
    .slice(0, 19) + ' UTC';
  const headline = headlineForHealth(overallStatus, stages);

  return (
    <div className="flex w-full flex-col px-1 sm:px-6 pt-5 pb-6">
      {/* Header */}
      <div className="flex flex-wrap sm:flex-nowrap items-center gap-4">
        <ScoreDial value={report.overall_score} tone={overallTone} size={76} />
        <PageHeader
          className="min-w-0 flex-1 items-center"
          breadcrumb="SIEM Health"
          title={
            <>
              {headline.prefix}{' '}
              <span className={TONE_FG[overallTone]}>{headline.label}</span>
            </>
          }
          description="Monitor storage capacity, ingestion latency, detection health, and scheduled platform checks."
          meta={
            <MetaRow>
              <Term id="siem-health-score">How the score works</Term>
              <span className="inline-flex items-center gap-1 font-mono">
                <Clock className="h-3 w-3" strokeWidth={1.5} />
                {checkedAt}
              </span>
              {report.duration_ms != null && (
                <span>
                  Completed in{' '}
                  <span className="font-mono tabular-nums text-foreground">
                    {report.duration_ms}ms
                  </span>
                </span>
              )}
            </MetaRow>
          }
          actions={
            isAdmin ? (
              <button
                type="button"
                onClick={() => triggerMutation.mutate()}
                disabled={triggerMutation.isPending}
                className="flex h-8 items-center gap-1.5 rounded-md bg-primary px-3 text-[11.5px] font-medium text-primary-foreground hover:bg-primary/90 disabled:opacity-60"
              >
                <RefreshCw
                  className={cn(
                    'h-[12px] w-[12px]',
                    triggerMutation.isPending && 'animate-spin',
                  )}
                  strokeWidth={1.5}
                />
                {triggerMutation.isPending ? 'Running…' : 'Run health check'}
              </button>
            ) : undefined
          }
        />
      </div>

      {/* The report below is the last one that loaded; its time is in the header. */}
      {reportError && (
        <LoadErrorBanner
          className="mt-4"
          what="the latest health report"
          error={reportError}
          onRetry={() => void refetchReport()}
          retrying={reportRefetching}
        />
      )}

      <SystemHealthEventsPanel />

      {sourceHealth}

      {/* Pipeline spine */}
      <div className="mt-4">
        <PipelineSpine
          stages={stages}
          activeId={activeStage}
          onSelect={setActiveStage}
        />
      </div>

      {/* Two-up: narrative + recommendations */}
      <div className="mt-4 grid grid-cols-1 lg:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)] gap-4">
        <Narrative summary={report.summary} />
        <Recommendations
          items={report.recommendations}
          stages={stages}
          onSelectStage={setActiveStage}
          suppressedTitles={suppressedTitles}
          suppressions={suppressions}
          canManage={isAdmin}
          isMutating={
            suppressMutation.isPending || undoSuppressionMutation.isPending
          }
          onSuppress={(title, reason) =>
            suppressMutation.mutate({ title, reason })
          }
          onUndo={(id) => undoSuppressionMutation.mutate(id)}
        />
      </div>

      {/* Stage detail */}
      <div id="siem-health-stage-detail" className="mt-4">
        {activeStageView && (
          <StageDetail stage={activeStageView} report={report} />
        )}
      </div>

      {/* Footer hint */}
      <MetaRow className="mt-3 justify-between text-[11px]">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
          <span>
            Health checks run every{' '}
            <span className="font-mono text-foreground">12h</span>
          </span>
          <span>
            {aiAuthored
              ? 'Narrative regenerated when scores change materially'
              : 'Summary recomputed from live metrics on every run'}
          </span>
        </div>
        <span>Click a stage to drill in</span>
      </MetaRow>
    </div>
  );
}

export { SiemHealth as default };

// SPDX-License-Identifier: AGPL-3.0-or-later

// Clean 4-card overview stack for the Detection Rules page (NAN-6364),
// plus the compact single-line variant retained for nano-desktop.

import { useMemo, type ReactNode } from 'react';
import { AlertTriangle, ArrowRight } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { SectionLabel } from '@/components/ui/section-label';
import { Term } from '@/components/ui/term';
import { cn } from '@/lib/utils';
import type {
  AlertVelocityBucket,
  DetectionRule,
  FleetHealthSummary,
  ScheduleLagSummary,
} from '@/lib/api/types';
import { SEV_META, bandOf, formatLagCompact, type BandId, type SeverityKey } from './helpers';

const MAX_MATRIX_DOTS = 96;

export interface RulesOverviewProps {
  rules: DetectionRule[];
  silentCount: number;
  alerts24h: number;
  /** Optional pre-reconciled band per rule ID (accounts for todayCounts + stats). */
  bandsByRuleId?: ReadonlyMap<string, BandId>;
  /** Currently active severity filter on /rules (highlights the matching legend item). */
  activeSeverity?: SeverityKey | 'all';
  /** Clicking a severity count in the Detection fleet card toggles that filter. */
  onSelectSeverity?: (sev: SeverityKey) => void;
  /** Dense desktop treatment: keeps all four signals in view on a short window. */
  compact?: boolean;
  /** Fleet-health rollup over the schedulable rule fleet (NAN-612). */
  fleetHealth?: FleetHealthSummary | null;
  /** Hourly alert-velocity buckets (24h, chronological) powering Firing now. */
  velocity?: AlertVelocityBucket[] | null;
  /** Scheduling lag summary (NAN-3064). */
  schedulingLag?: ScheduleLagSummary | null;
  onReviewSilent?: () => void;
}

function resolveBand(rule: DetectionRule, bandsByRuleId?: ReadonlyMap<string, BandId>): BandId {
  return bandsByRuleId?.get(rule.id) ?? bandOf(rule);
}

/** Dot matrix: each tile represents one rule, colored by severity when live/firing. */
function FleetMatrix({
  rules,
  bandsByRuleId,
}: {
  rules: DetectionRule[];
  bandsByRuleId?: ReadonlyMap<string, BandId>;
}) {
  const ordered = useMemo(() => {
    const order: Record<BandId, number> = {
      firing: 0,
      active: 1,
      silent: 2,
      staging: 3,
      disabled: 4,
    };
    return [...rules]
      .map((rule) => ({ rule, band: resolveBand(rule, bandsByRuleId) }))
      .sort((a, b) => order[a.band] - order[b.band]);
  }, [rules, bandsByRuleId]);

  if (ordered.length === 0) return null;

  const shown = ordered.slice(0, MAX_MATRIX_DOTS);
  const overflow = ordered.length - shown.length;

  return (
    <div className="flex flex-wrap items-center gap-[3px]" aria-hidden="true">
      {shown.map(({ rule, band }, i) => {
        const alive = band === 'firing' || band === 'active';
        const sevKey = (rule.severity === 'informational' ? 'info' : rule.severity) as SeverityKey;
        const sev = SEV_META[sevKey] || SEV_META.low;
        return (
          <span
            key={`${rule.id}-${i}`}
            title={`${rule.name} (${sev.label}, ${band})`}
            className="h-[8px] w-[8px] rounded-[1.5px]"
            style={{
              background: alive
                ? sev.color
                : 'color-mix(in srgb, var(--foreground) 12%, transparent)',
              boxShadow: band === 'firing' ? `0 0 4px ${sev.color}` : 'none',
            }}
          />
        );
      })}
      {overflow > 0 && (
        <span className="ml-1 font-mono text-[10px] tabular-nums text-muted-foreground">
          +{overflow}
        </span>
      )}
    </div>
  );
}

/** 24-hour alert velocity micro-bars wired to `/api/alerts/velocity`. */
function VelocitySpark({
  buckets,
  compact = false,
}: {
  buckets?: AlertVelocityBucket[] | null;
  compact?: boolean;
}) {
  const bars: { count: number; label: string }[] = useMemo(() => {
    if (!buckets || buckets.length === 0) {
      return Array.from({ length: 24 }, (_, idx) => ({
        count: 0,
        label: `${24 - idx}h ago: 0 alerts`,
      }));
    }
    return buckets.map((b) => {
      const hm = b.bucket_start.length >= 16 ? `${b.bucket_start.slice(11, 16)} UTC` : b.bucket_start;
      return {
        count: b.count,
        label: `${hm}: ${b.count.toLocaleString()} alert${b.count === 1 ? '' : 's'}`,
      };
    });
  }, [buckets]);

  const max = Math.max(...bars.map((b) => b.count), 1);

  return (
    <div
      className={cn('flex items-end gap-[2.5px]', compact ? 'h-[20px]' : 'h-[34px]')}
      aria-hidden="true"
    >
      {bars.map((b, i) => (
        <span
          key={i}
          title={b.label}
          className={cn('rounded-[1px]', compact ? 'w-[3px]' : 'w-[3.5px]')}
          style={{
            height: b.count === 0 ? '3px' : `${Math.max(20, (b.count / max) * 100)}%`,
            background:
              b.count === 0
                ? 'color-mix(in srgb, var(--foreground) 12%, transparent)'
                : b.count >= max * 0.7
                  ? 'var(--primary)'
                  : 'color-mix(in srgb, var(--primary) 55%, transparent)',
          }}
        />
      ))}
    </div>
  );
}

export function RulesOverview({
  rules,
  silentCount,
  alerts24h,
  bandsByRuleId,
  activeSeverity = 'all',
  onSelectSeverity,
  fleetHealth,
  velocity,
  schedulingLag,
  onReviewSilent,
  compact = false,
}: RulesOverviewProps) {
  const byBand = useMemo(() => {
    const acc: Record<BandId, number> = {
      firing: 0,
      active: 0,
      silent: 0,
      staging: 0,
      disabled: 0,
    };
    rules.forEach((r) => {
      acc[resolveBand(r, bandsByRuleId)]++;
    });
    return acc;
  }, [rules, bandsByRuleId]);

  const bySev = useMemo(() => {
    const acc: Record<SeverityKey, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    rules.forEach((r) => {
      const k = (r.severity === 'informational' ? 'info' : r.severity) as SeverityKey;
      if (k in acc) acc[k]++;
    });
    return acc;
  }, [rules]);

  const live = rules.filter((r) => r.mode === 'live' || r.mode === 'alerting').length;
  const total = rules.length || 1;
  const peakHourly = useMemo(() => {
    if (!velocity || velocity.length === 0) return 0;
    return velocity.reduce((m, b) => (b.count > m ? b.count : m), 0);
  }, [velocity]);

  if (compact) {
    return (
      <CompactRulesOverview
        live={live}
        total={rules.length}
        silentCount={silentCount}
        alerts24h={alerts24h}
        fleetHealth={fleetHealth ?? null}
        schedulingLag={schedulingLag ?? null}
        velocity={velocity}
        byBand={byBand}
        bySev={bySev}
        onReviewSilent={onReviewSilent}
      />
    );
  }

  return (
    <section
      aria-label="Detection rules overview"
      data-testid="rules-overview"
      className="mt-5"
      style={{ containerType: 'inline-size' }}
    >
      <div className="grid grid-cols-4 gap-3 @max-[1160px]:grid-cols-2 @max-[640px]:grid-cols-1">
        {/* Card 1: Detection fleet */}
        <article className="flex min-w-0 flex-col gap-2.5 rounded-lg border border-border bg-card p-4">
          <SectionLabel as="div" className="text-[11px] font-medium">
            Detection fleet
          </SectionLabel>

          <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
            <span className="text-[24px] font-semibold leading-none tracking-tight tabular-nums text-foreground">
              {live.toLocaleString()}
            </span>
            <span className="text-[12px] text-foreground">
              {live === 1 ? 'live rule' : 'live rules'}
            </span>
            <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
              {rules.length.toLocaleString()} total
            </span>
          </div>

          <FleetMatrix rules={rules} bandsByRuleId={bandsByRuleId} />

          <div
            className="flex h-[5px] w-full overflow-hidden rounded-full"
            style={{ background: 'color-mix(in srgb, var(--foreground) 6%, transparent)' }}
          >
            {(['critical', 'high', 'medium', 'low'] as SeverityKey[]).map((k) => {
              const pct = ((bySev[k] || 0) / total) * 100;
              if (pct === 0) return null;
              return (
                <span
                  key={k}
                  title={`${SEV_META[k].label}: ${bySev[k] || 0}`}
                  style={{ width: `${pct}%`, background: SEV_META[k].color }}
                />
              );
            })}
          </div>

          <div className="grid grid-cols-4 gap-1 font-mono text-[10.5px]">
            {(['critical', 'high', 'medium', 'low'] as SeverityKey[]).map((k) => {
              const isSelected = activeSeverity === k;
              const shortLabel = k === 'critical' ? 'Crit' : k === 'medium' ? 'Med' : SEV_META[k].label;
              if (onSelectSeverity) {
                return (
                  <Button
                    key={k}
                    type="button"
                    variant="ghost"
                    size="inline"
                    aria-pressed={isSelected}
                    onClick={() => onSelectSeverity(k)}
                    className={cn(
                      'flex h-auto flex-col items-start gap-0.5 rounded px-1 py-0.5 text-left font-mono text-[10.5px] font-normal hover:bg-foreground/5',
                      isSelected && 'bg-primary/10 text-foreground ring-1 ring-primary/35',
                    )}
                  >
                    <span className="inline-flex items-center gap-1 text-muted-foreground">
                      <span
                        className="size-[5px] shrink-0 rounded-full"
                        style={{ background: SEV_META[k].color }}
                      />
                      <span className="truncate">{shortLabel}</span>
                    </span>
                    <span className="text-[12px] font-medium tabular-nums text-foreground">
                      {bySev[k] || 0}
                    </span>
                  </Button>
                );
              }
              return (
                <div key={k} className="flex flex-col gap-0.5 px-1 py-0.5">
                  <div className="flex items-center gap-1 text-muted-foreground">
                    <span
                      className="size-[5px] shrink-0 rounded-full"
                      style={{ background: SEV_META[k].color }}
                    />
                    <span className="truncate">{shortLabel}</span>
                  </div>
                  <div className="text-[12px] font-medium tabular-nums text-foreground">
                    {bySev[k] || 0}
                  </div>
                </div>
              );
            })}
          </div>

          <div className="mt-auto flex flex-wrap items-center gap-x-3 gap-y-0.5 pt-1 text-[11px] text-muted-foreground">
            <span>
              <span className="font-medium tabular-nums text-foreground">
                {(byBand.firing + byBand.active).toLocaleString()}
              </span>{' '}
              active
            </span>
            <span>
              <span className="font-medium tabular-nums text-foreground">
                {byBand.staging.toLocaleString()}
              </span>{' '}
              staging
            </span>
            <span>
              <span className="font-medium tabular-nums text-foreground">
                {byBand.disabled.toLocaleString()}
              </span>{' '}
              paused
            </span>
          </div>
        </article>

        {/* Card 2: Firing now & 24h velocity */}
        <article className="flex min-w-0 flex-col gap-2.5 rounded-lg border border-border bg-card p-4">
          <SectionLabel as="div" className="flex items-center gap-1.5 text-[11px] font-medium">
            <span
              className={cn(
                'size-[6px] shrink-0 rounded-full',
                byBand.firing > 0 ? 'bg-destructive' : 'bg-muted-foreground/40',
              )}
              aria-hidden="true"
            />
            Firing now
          </SectionLabel>

          <div className="flex flex-wrap items-baseline gap-x-1.5 gap-y-0.5">
            <span className="text-[24px] font-semibold leading-none tracking-tight tabular-nums text-foreground">
              {byBand.firing.toLocaleString()}
            </span>
            <span className="text-[12px] text-foreground">
              {byBand.firing === 1 ? 'rule' : 'rules'}
            </span>
          </div>

          <div className="text-[11.5px] text-muted-foreground">
            {byBand.firing > 0
              ? 'Matched events in the last hour.'
              : 'No rules triggered in the last hour.'}
          </div>

          <div className="mt-auto flex items-end justify-between gap-3 border-t border-border/60 pt-2.5">
            <div className="flex min-w-0 flex-col gap-0.5">
              <SectionLabel as="div" className="text-[10.5px]">
                Alerts (24h)
              </SectionLabel>
              <div className="text-[18px] font-semibold leading-tight tabular-nums text-foreground">
                {alerts24h.toLocaleString()}
              </div>
              <div className="font-mono text-[10.5px] text-muted-foreground">
                {peakHourly > 0 ? `Peak ${peakHourly.toLocaleString()}/h` : 'In the last 24 hours'}
              </div>
            </div>
            <VelocitySpark buckets={velocity} />
          </div>
        </article>

        {/* Card 3: Needs review */}
        <article className="flex min-w-0 flex-col gap-2.5 rounded-lg border border-border bg-card p-4">
          <SectionLabel as="div" className="flex items-center gap-1.5 text-[11px] font-medium">
            <AlertTriangle className="size-3.5 text-warning" strokeWidth={1.75} aria-hidden="true" />
            Needs review
          </SectionLabel>

          <div className="flex flex-wrap items-baseline gap-x-1.5 gap-y-0.5">
            <span className="text-[24px] font-semibold leading-none tracking-tight tabular-nums text-foreground">
              {silentCount.toLocaleString()}
            </span>
            <span className="text-[12px] text-foreground">
              <Term id="silent-rule">{silentCount === 1 ? 'silent rule' : 'silent rules'}</Term>
            </span>
          </div>

          <div className="text-[11.5px] text-muted-foreground">
            No matches in <span className="font-medium text-foreground">30+ days</span>.
          </div>

          <div className="flex flex-col gap-1 text-[11.5px]">
            <div className="flex items-center justify-between gap-2 text-muted-foreground">
              <span>Live &amp; matching</span>
              <span className="font-mono tabular-nums text-foreground">
                {(byBand.firing + byBand.active).toLocaleString()}
              </span>
            </div>
            <div className="flex items-center justify-between gap-2 text-muted-foreground">
              <span>In staging</span>
              <span className="font-mono tabular-nums text-foreground">
                {byBand.staging.toLocaleString()}
              </span>
            </div>
            <div className="flex items-center justify-between gap-2 text-muted-foreground">
              <span>Paused</span>
              <span className="font-mono tabular-nums text-foreground">
                {byBand.disabled.toLocaleString()}
              </span>
            </div>
          </div>

          {silentCount > 0 && onReviewSilent && (
            <Button
              type="button"
              variant="link"
              size="inline"
              onClick={onReviewSilent}
              className="mt-auto self-start pt-1 text-[12px]"
            >
              Review silent rules
              <ArrowRight className="size-3" aria-hidden="true" />
            </Button>
          )}
        </article>

        {/* Card 4: Fleet health & scheduler cadence */}
        <FleetHealthCard fleetHealth={fleetHealth ?? null} schedulingLag={schedulingLag ?? null} />
      </div>
    </section>
  );
}

/**
 * Desktop-sized overview retained for compact Tauri windows.
 */
function CompactRulesOverview({
  live,
  total,
  silentCount,
  alerts24h,
  fleetHealth,
  schedulingLag,
  velocity,
  byBand,
  bySev,
  onReviewSilent,
}: {
  live: number;
  total: number;
  silentCount: number;
  alerts24h: number;
  fleetHealth: FleetHealthSummary | null;
  schedulingLag: ScheduleLagSummary | null;
  velocity?: AlertVelocityBucket[] | null;
  byBand: Record<BandId, number>;
  bySev: Record<SeverityKey, number>;
  onReviewSilent?: () => void;
}) {
  const healthTotal = fleetHealth?.total ?? 0;
  const hasHealth = fleetHealth != null && healthTotal > 0;
  const healthPct = hasHealth
    ? Math.round(((fleetHealth?.healthy ?? 0) / healthTotal) * 100)
    : null;

  return (
    <div
      className="overflow-hidden rounded-lg border border-border"
      style={{ background: 'var(--border)', containerType: 'inline-size' }}
      data-density="compact"
    >
      <div className="grid grid-cols-4 gap-px @max-[820px]:grid-cols-2 @max-[480px]:grid-cols-1">
        <div className="min-w-0 bg-card px-3 py-2.5">
          <OverviewLabel>Detection fleet</OverviewLabel>
          <div className="mt-1 flex items-baseline gap-1.5">
            <OverviewValue>{live}</OverviewValue>
            <span className="text-[10.5px] text-muted-foreground">live</span>
            <span className="font-mono text-[10px] tabular-nums text-muted-foreground">
              {total} total
            </span>
          </div>
          <div
            className="mt-2 flex h-1 overflow-hidden rounded-full"
            style={{ background: 'color-mix(in srgb, var(--foreground) 5%, transparent)' }}
          >
            {(['critical', 'high', 'medium', 'low'] as SeverityKey[]).map((key) => {
              const width = ((bySev[key] || 0) / Math.max(total, 1)) * 100;
              return width > 0 ? (
                <span key={key} style={{ width: `${width}%`, background: SEV_META[key].color }} />
              ) : null;
            })}
          </div>
          <div className="mt-1.5 flex min-w-0 flex-wrap gap-x-2.5 gap-y-0.5 font-mono text-[9.5px] text-muted-foreground">
            {(['critical', 'high', 'medium', 'low'] as SeverityKey[]).map((key) => {
              const shortLabel = key === 'critical' ? 'crit' : key === 'medium' ? 'med' : key;
              return (
                <span key={key} className="inline-flex items-center gap-1 whitespace-nowrap">
                  <span className="size-[5px] rounded-full" style={{ background: SEV_META[key].color }} />
                  {bySev[key] || 0} {shortLabel}
                </span>
              );
            })}
          </div>
        </div>

        <div className="min-w-0 bg-card px-3 py-2.5">
          <OverviewLabel>
            <span className="size-[5px] rounded-full bg-destructive" />
            Firing now
          </OverviewLabel>
          <div className="mt-1 flex items-end justify-between gap-3">
            <div className="min-w-0">
              <div className="flex items-baseline gap-1.5">
                <OverviewValue>{byBand.firing}</OverviewValue>
                <span className="text-[10.5px] text-muted-foreground">rules</span>
              </div>
              <div className="mt-1 whitespace-nowrap font-mono text-[9.5px] text-muted-foreground">
                <span className="tabular-nums text-foreground">{alerts24h.toLocaleString()}</span> alerts (24h)
              </div>
            </div>
            <VelocitySpark buckets={velocity} compact />
          </div>
        </div>

        <div className="min-w-0 bg-card px-3 py-2.5">
          <OverviewLabel>
            <AlertTriangle className="size-3 text-warning" strokeWidth={2} />
            Needs review
          </OverviewLabel>
          <div className="mt-1 flex items-baseline gap-1.5">
            <OverviewValue>{silentCount}</OverviewValue>
            <span className="text-[10.5px] text-muted-foreground">
              <Term id="silent-rule">silent rules</Term>
            </span>
          </div>
          <div className="mt-1.5 flex min-w-0 items-center justify-between gap-2 text-[9.5px]">
            <span className="truncate text-muted-foreground">No matches in 30+ days</span>
            {silentCount > 0 && (
              <Button
                type="button"
                variant="link"
                size="inline"
                onClick={onReviewSilent}
                className="shrink-0 gap-0.5 text-[9.5px]"
              >
                Review <ArrowRight className="size-2.5" />
              </Button>
            )}
          </div>
        </div>

        <div className="min-w-0 bg-card px-3 py-2.5">
          <OverviewLabel>
            <Term id="fleet-health">Fleet health</Term>
          </OverviewLabel>
          <div className="mt-1 flex items-baseline gap-1.5">
            <OverviewValue>{healthPct ?? '-'}</OverviewValue>
            {healthPct != null && <span className="text-[12px] text-muted-foreground">%</span>}
            {hasHealth && (
              <span className="font-mono text-[9.5px] tabular-nums text-muted-foreground">
                {healthTotal} scheduled
              </span>
            )}
          </div>
          <div className="mt-1.5 flex items-center gap-3 font-mono text-[9.5px] text-muted-foreground">
            <HealthDatum label="Healthy" value={hasHealth ? fleetHealth?.healthy ?? 0 : '-'} color="var(--success)" />
            <HealthDatum label="Slow" value={hasHealth ? fleetHealth?.slow ?? 0 : '-'} color="var(--warning)" />
            <HealthDatum label="Errors" value={hasHealth ? fleetHealth?.errors ?? 0 : '-'} color="var(--destructive)" />
          </div>
          {!hasHealth && (
            <div className="mt-1 truncate text-[9.5px] text-muted-foreground/70">
              No scheduled runs yet
            </div>
          )}
          <ScheduleLagLine lag={schedulingLag} />
        </div>
      </div>
    </div>
  );
}

function OverviewLabel({ children }: { children: ReactNode }) {
  return (
    <SectionLabel as="div" className="flex items-center gap-1.5 text-[10px] font-medium">
      {children}
    </SectionLabel>
  );
}

function OverviewValue({ children }: { children: ReactNode }) {
  return (
    <span className="text-[22px] font-semibold leading-none tabular-nums text-foreground">
      {children}
    </span>
  );
}

function HealthDatum({ label, value, color }: { label: string; value: number | string; color: string }) {
  return (
    <span className="inline-flex min-w-0 items-center gap-1 whitespace-nowrap">
      <span className="size-[5px] shrink-0 rounded-full" style={{ background: color }} />
      <span className="truncate">{label}</span>
      <span className="tabular-nums text-foreground">{value}</span>
    </span>
  );
}

function FleetHealthCard({
  fleetHealth,
  schedulingLag,
}: {
  fleetHealth: FleetHealthSummary | null;
  schedulingLag: ScheduleLagSummary | null;
}) {
  const total = fleetHealth?.total ?? 0;
  const healthy = fleetHealth?.healthy ?? 0;
  const slow = fleetHealth?.slow ?? 0;
  const errors = fleetHealth?.errors ?? 0;

  const hasData = fleetHealth != null && total > 0;
  const pct = hasData ? Math.round((healthy / total) * 100) : null;

  const healthyPct = hasData ? (healthy / total) * 100 : 0;
  const slowPct = hasData ? (slow / total) * 100 : 0;
  const errorPct = hasData ? (errors / total) * 100 : 0;

  const lateCount = schedulingLag?.behind_schedule ?? 0;
  const worstLag = schedulingLag?.worst?.[0];

  return (
    <article className="flex min-w-0 flex-col gap-2.5 rounded-lg border border-border bg-card p-4">
      <SectionLabel as="div" className="text-[11px] font-medium">
        <Term id="fleet-health">Fleet health</Term>
      </SectionLabel>

      {hasData ? (
        <div className="flex flex-wrap items-baseline gap-x-1.5 gap-y-0.5">
          <span className="text-[24px] font-semibold leading-none tracking-tight tabular-nums text-foreground">
            {pct}
          </span>
          <span className="text-[14px] text-muted-foreground">%</span>
          <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
            {total.toLocaleString()} scheduled
          </span>
        </div>
      ) : lateCount > 0 ? (
        <div className="flex flex-wrap items-baseline gap-x-1.5 gap-y-0.5">
          <span className="text-[24px] font-semibold leading-none tracking-tight tabular-nums text-warning">
            {lateCount.toLocaleString()}
          </span>
          <span className="text-[12px] text-foreground">running late</span>
        </div>
      ) : (
        <div className="flex flex-wrap items-baseline gap-x-1.5 gap-y-0.5">
          <span className="text-[24px] font-semibold leading-none tracking-tight text-foreground">
            All on time
          </span>
        </div>
      )}

      <div
        className="flex h-[5px] w-full overflow-hidden rounded-full"
        style={{ background: 'color-mix(in srgb, var(--foreground) 6%, transparent)' }}
      >
        {hasData ? (
          <>
            {healthyPct > 0 && (
              <span title={`Healthy: ${healthy}`} style={{ width: `${healthyPct}%`, background: 'var(--success)' }} />
            )}
            {slowPct > 0 && (
              <span title={`Slow: ${slow}`} style={{ width: `${slowPct}%`, background: 'var(--warning)' }} />
            )}
            {errorPct > 0 && (
              <span title={`Errors: ${errors}`} style={{ width: `${errorPct}%`, background: 'var(--destructive)' }} />
            )}
          </>
        ) : (
          schedulingLag &&
          schedulingLag.total > 0 && (
            <>
              {schedulingLag.total - lateCount > 0 && (
                <span
                  style={{
                    width: `${((schedulingLag.total - lateCount) / schedulingLag.total) * 100}%`,
                    background: 'var(--success)',
                  }}
                />
              )}
              {lateCount > 0 && (
                <span
                  style={{
                    width: `${(lateCount / schedulingLag.total) * 100}%`,
                    background: schedulingLag.degraded ? 'var(--destructive)' : 'var(--warning)',
                  }}
                />
              )}
            </>
          )
        )}
      </div>

      <div className="grid grid-cols-3 gap-2 font-mono text-[10.5px]">
        <div>
          <div className="flex items-center gap-1 text-muted-foreground">
            <span className="size-[5px] shrink-0 rounded-full" style={{ background: 'var(--success)' }} />
            <span>Healthy</span>
          </div>
          <div className="mt-0.5 text-[12px] font-medium tabular-nums text-foreground">
            {hasData ? healthy.toLocaleString() : '-'}
          </div>
        </div>
        <div>
          <div className="flex items-center gap-1 text-muted-foreground">
            <span className="size-[5px] shrink-0 rounded-full" style={{ background: 'var(--warning)' }} />
            <span>Slow</span>
          </div>
          <div className="mt-0.5 text-[12px] font-medium tabular-nums text-foreground">
            {hasData ? slow.toLocaleString() : '-'}
          </div>
        </div>
        <div>
          <div className="flex items-center gap-1 text-muted-foreground">
            <span className="size-[5px] shrink-0 rounded-full" style={{ background: 'var(--destructive)' }} />
            <span>Errors</span>
          </div>
          <div className="mt-0.5 text-[12px] font-medium tabular-nums text-foreground">
            {hasData ? errors.toLocaleString() : '-'}
          </div>
        </div>
      </div>

      <div className="mt-auto border-t border-border/60 pt-2">
        {schedulingLag && schedulingLag.total > 0 ? (
          <>
            <ScheduleLagLine lag={schedulingLag} />
            {lateCount > 0 && worstLag && (
              <div className="mt-1 truncate font-mono text-[10.5px] text-muted-foreground" title={worstLag.rule_name}>
                {worstLag.rule_name}, {formatLagCompact(worstLag.lag_secs)} behind
              </div>
            )}
          </>
        ) : (
          <div className="text-[11px] text-muted-foreground" data-testid="schedule-lag">
            {hasData ? 'Every scheduled rule on cadence' : 'No scheduled runs yet.'}
          </div>
        )}
      </div>
    </article>
  );
}

/** `1h 2m`, `8m 36s`, `42s`. */
function formatLag(secs: number): string {
  if (secs < 60) return `${secs}s`;
  if (secs < 3600) return `${Math.floor(secs / 60)}m ${String(secs % 60).padStart(2, '0')}s`;
  return `${Math.floor(secs / 3600)}h ${String(Math.floor((secs % 3600) / 60)).padStart(2, '0')}m`;
}

/**
 * NAN-3064: scheduling lag in one dense mono line: rules behind schedule,
 * max and p95 lag.
 */
function ScheduleLagLine({ lag }: { lag: ScheduleLagSummary | null }) {
  if (!lag || lag.total === 0) return null;
  const tone = lag.degraded
    ? 'var(--destructive)'
    : lag.behind_schedule > 0
      ? 'var(--warning)'
      : 'var(--success)';
  const worst = lag.worst
    .map(
      (r) =>
        `${r.rule_name}  ${formatLag(r.lag_secs)} late${r.interval_secs ? ` (every ${formatLag(r.interval_secs)})` : ''}`,
    )
    .join('\n');
  return (
    <div
      className="flex flex-wrap items-center gap-x-2 gap-y-0.5 font-mono text-[10.5px] text-muted-foreground"
      title={worst || `All ${lag.total} scheduled rules on time`}
      data-testid="schedule-lag"
    >
      <span className="size-[5px] shrink-0 rounded-full" style={{ background: tone }} />
      <Term id="schedule-lag">Lag</Term>
      <span className="tabular-nums text-foreground">{lag.behind_schedule}</span>
      <span>behind</span>
      <span>max</span>
      <span
        className="tabular-nums"
        style={{ color: lag.degraded ? 'var(--destructive)' : 'var(--foreground)' }}
      >
        {formatLag(lag.max_lag_secs)}
      </span>
      <span>p95</span>
      <span className="tabular-nums text-foreground">{formatLag(lag.p95_lag_secs)}</span>
      {lag.degraded && (
        <span className="text-destructive">{lag.over_2x_interval} &gt;2x interval</span>
      )}
    </div>
  );
}

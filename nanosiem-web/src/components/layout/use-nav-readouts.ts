// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Asynchronous, permission-gated live readouts for the redesigned SIEM left nav.
 *
 * Design invariants:
 * - Never blocks or shifts initial nav render: starts empty and fills lazily.
 * - Never calls an endpoint without the exact permission + build capability
 *   the server requires (avoids guaranteed 403s and `auth_denied` audit rows).
 * - Group-specific secondary readouts (sparklines, MITRE ticks, list counts)
 *   only load while that group is open; compact summary indicators (Alerts
 *   chip, pending AI Tuning, silent Log Sources, Platform health) load quietly
 *   in the background and refresh every 60s while the tab is visible.
 * - Zero, unknown, loading, failed, or unpermitted values stay `undefined` so
 *   callers render nothing (no spinners, no zeros, no dashes).
 * - Reads go through the React Query cache, so what a page already fetched is
 *   not fetched again and the cache guards clear it on user or enclave change.
 * - Every fetch routes through `api.*` or `getServiceUrl(...)` so `/t/<slug>`
 *   MSSP enclaves stay strictly inside the enclave boundary.
 */

import { useCallback, useEffect, useRef, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { api } from '@/lib/api';
import { getServiceUrl } from '@/lib/api/utils';
import { authenticatedFetch } from '@/lib/authenticated-fetch';
import { SHELL_READ_PERMISSIONS } from '@/lib/shell-permissions';
import type { Capabilities } from '@/hooks/use-capabilities';
import type { MitreCoverageResponse, TacticCoverage } from '@/components/mitre/types';
import { orderTactics } from '@/lib/mitre-tactics';
import { SIEM_HEALTH_LATEST_KEY } from '@/hooks/use-api';

const REFRESH_INTERVAL_MS = 60_000;
/** Just under the interval, so each tick refetches but a remount of the shell (leaving Settings) does not. */
const FRESH_MS = REFRESH_INTERVAL_MS - 5_000;
/** The coverage payload is ~690 KB and changes only when rules do. */
const MITRE_FRESH_MS = 5 * 60_000;
const COUNT_QUERY_LIMIT = 100;

export type NavReadoutSection = 'cases' | 'detections' | 'hunts' | 'automation' | 'ingestion' | null;

export type TacticTickState = 'covered' | 'partial' | 'gap';

export interface MitreNavReadout {
  ticks: TacticTickState[];
  coveredCount: number;
  totalCount: number;
}

export type PlatformProblemSeverity = 'warning' | 'critical';

export interface NavReadouts {
  /** Alerts open (`new`) count formatted as "N" or "99+". */
  alertsChip?: string;
  /** Cases assigned to current user, formatted ("4" or "99+"). */
  myCasesLabel?: string;
  /** 12 hourly rule-hit sparkline buckets (All Rules). */
  ruleHits12h?: number[];
  /** Lookup tables count (number > 0). */
  lookupTablesCount?: number;
  /** IOC lists indicator total (number > 0). */
  iocIndicatorsCount?: number;
  /** MITRE tactic coverage tick strip. */
  mitreCoverage?: MitreNavReadout;
  /** Pending AI tuning proposals needing human review (yellow, numeric lower bound). */
  tuningPendingCount?: number;
  /** Formatted label for pending AI tuning proposals ("5" or "99+"). */
  tuningPendingLabel?: string;
  /** Silent (`stale`) log sources needing attention (yellow, number > 0). */
  silentSourcesCount?: number;
  /** 12 hourly ingestion event buckets (Pipelines). */
  pipelineEvents12h?: number[];
  /** 12 hourly automation run buckets (Automation > Runs). */
  automationRuns12h?: number[];
  /** Active automation flow count (Automation > Flows). */
  automationFlowsCount?: number;
  /** Platform health warning status — defined ONLY when warning/degraded/unhealthy/critical. */
  platformProblemStatus?: PlatformProblemSeverity;
}

export interface UseNavReadoutsOptions {
  hasPermission: (permission: string) => boolean;
  capabilities: Capabilities;
  openSection: NavReadoutSection;
  automationEnabled: boolean;
  isDemoUser: boolean;
  /** Disable background fetching (e.g. when unauthenticated). */
  enabled?: boolean;
}

/**
 * Bucket timestamped counts into 12 chronological hourly slots (oldest -> newest).
 * Anchors the newest slot on the latest point timestamp (or current hour when
 * the server includes the in-progress hour), avoiding an always-empty trailing bar.
 */
export function bucketHourly12(
  points: Array<{ timestamp: string; count: number }>,
  nowMs?: number,
): number[] | undefined {
  if (!Array.isArray(points) || points.length === 0) return undefined;
  const hourMs = 3_600_000;
  let maxPointMs = Number.NEGATIVE_INFINITY;
  const parsed: Array<{ ts: number; count: number }> = [];

  for (const pt of points) {
    const t = Date.parse(pt.timestamp);
    if (!Number.isFinite(t)) continue;
    const count = Number(pt.count);
    if (!Number.isFinite(count) || count < 0) continue;
    parsed.push({ ts: t, count });
    if (t > maxPointMs) maxPointMs = t;
  }
  if (parsed.length === 0) return undefined;

  const anchorMs = nowMs !== undefined ? nowMs : maxPointMs;
  const newestHourStart = Math.floor(anchorMs / hourMs) * hourMs;
  const oldestHourStart = newestHourStart - 11 * hourMs;
  const buckets = new Array<number>(12).fill(0);
  let hasData = false;

  for (const pt of parsed) {
    const idx = Math.floor((pt.ts - oldestHourStart) / hourMs);
    if (idx >= 0 && idx < 12) {
      buckets[idx] += pt.count;
      hasData = true;
    }
  }

  return hasData && buckets.some((v) => v > 0) ? buckets : undefined;
}

/** Derive compact tactic coverage ticks from `/api/mitre/coverage`. */
export function buildMitreReadout(tactics: TacticCoverage[] | undefined): MitreNavReadout | undefined {
  if (!Array.isArray(tactics) || tactics.length === 0) return undefined;
  const ordered = orderTactics(tactics);
  let coveredCount = 0;
  const ticks: TacticTickState[] = ordered.map((t) => {
    if (t.covered_techniques <= 0 || t.total_techniques <= 0) return 'gap';
    coveredCount += 1;
    const ratio = t.covered_techniques / t.total_techniques;
    return ratio >= 0.5 ? 'covered' : 'partial';
  });
  return {
    ticks,
    coveredCount,
    totalCount: ordered.length,
  };
}

/** Normalize raw positive count into a chip string capped at `99+`. */
export function formatAlertChip(newCount: number | null | undefined): string | undefined {
  if (typeof newCount !== 'number' || !Number.isFinite(newCount) || newCount <= 0) return undefined;
  return newCount > 99 ? '99+' : String(Math.floor(newCount));
}

/** Format a capped list count (limit 100) so callers never imply exactness at the cap. */
export function formatCappedCount(count: number, cap = COUNT_QUERY_LIMIT): string | undefined {
  if (!Number.isFinite(count) || count <= 0) return undefined;
  return count >= cap ? `${cap - 1}+` : String(Math.floor(count));
}

/**
 * Classify server `SiemHealthStatus` (`healthy | warning | critical`, plus
 * legacy `degraded | unhealthy` strings) into nav footer warning severity.
 */
export function classifyPlatformProblem(
  rawStatus: string | null | undefined,
): PlatformProblemSeverity | undefined {
  const s = rawStatus?.trim().toLowerCase();
  if (s === 'warning' || s === 'degraded') return 'warning';
  if (s === 'critical' || s === 'unhealthy') return 'critical';
  return undefined;
}

export function useNavReadouts({
  hasPermission,
  capabilities,
  openSection,
  automationEnabled,
  isDemoUser,
  enabled = true,
}: UseNavReadoutsOptions): NavReadouts {
  const [readouts, setReadouts] = useState<NavReadouts>({});
  const mountedRef = useRef(true);
  const queryClient = useQueryClient();
  const read = useCallback(
    <T,>(queryKey: readonly unknown[], queryFn: () => Promise<T>, staleTime = FRESH_MS): Promise<T | null> =>
      queryClient.fetchQuery<T | null>({
        queryKey,
        queryFn: async () => (await queryFn()) ?? null,
        staleTime,
        retry: false,
      }),
    [queryClient],
  );

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  // Capture exact permission + capability gates matching backend handlers.
  const canAlerts = enabled && hasPermission('alerts:view');
  const canMyCases = enabled && Boolean(capabilities.cases) && hasPermission(SHELL_READ_PERMISSIONS.myCases);
  // `/api/alerts/velocity` requires `alerts:view` server-side (alerts.rs:1348).
  const canRuleVelocity = enabled && hasPermission('alerts:view') && hasPermission('detections:view');
  const canLookups = enabled && hasPermission('lookup:view');
  const canIocLists = enabled && Boolean(capabilities.iocLists) && hasPermission('enrichments:view');
  const canMitre = enabled && hasPermission('mitre:view') && hasPermission('detections:view');
  const canAiTuning = enabled && Boolean(capabilities.aiTuning) && hasPermission('detections:view') && !isDemoUser;
  const canLogSources = enabled && hasPermission(SHELL_READ_PERMISSIONS.ingestionHistory);
  const canSiemHealth = enabled && hasPermission(SHELL_READ_PERMISSIONS.siemHealth);
  const canAutomation =
    enabled && automationEnabled && Boolean(capabilities.soar) && hasPermission('soar:view');

  // 1) Lightweight shell-wide readouts (Alerts chip, yellow action counts for
  //    closed groups, and Platform warning status). Runs after paint, refreshes
  //    every 60s, pauses when tab is hidden.
  useEffect(() => {
    if (!enabled) return;
    let cancelled = false;

    const patch = (partial: Partial<NavReadouts>) => {
      if (cancelled || !mountedRef.current) return;
      setReadouts((prev) => ({ ...prev, ...partial }));
    };

    const loadGlobal = () => {
      if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return;

      if (canAlerts && typeof api?.getAlertCounts === 'function') {
        void read(['nav', 'alert-counts'], () => api.getAlertCounts())
          .then((counts) => patch({ alertsChip: formatAlertChip(counts?.new) }))
          .catch(() => patch({ alertsChip: undefined }));
      }

      if (canAiTuning && typeof api?.listTuningProposals === 'function') {
        void read(['nav', 'tuning-proposals'], () => api.listTuningProposals({ limit: COUNT_QUERY_LIMIT }))
          .then((list) => {
            const items = Array.isArray(list) ? list : [];
            const count = items.filter(
              (p) => p?.status === 'proposed' || p?.status === 'test_passed' || p?.status === 'pr_pending',
            ).length;
            const capped = items.length >= COUNT_QUERY_LIMIT && count > 0;
            patch({
              tuningPendingCount: count > 0 ? count : undefined,
              tuningPendingLabel:
                count > 0
                  ? capped
                    ? `${Math.min(count, COUNT_QUERY_LIMIT - 1)}+`
                    : String(count)
                  : undefined,
            });
          })
          .catch(() => patch({ tuningPendingCount: undefined, tuningPendingLabel: undefined }));
      }

      if (canLogSources && typeof api?.getHealthSeries === 'function') {
        void read(['nav', 'health-series'], () => api.getHealthSeries(24))
          .then((series) => {
            const silent = Array.isArray(series)
              ? series.filter((s) => s?.state === 'stale').length
              : 0;
            patch({ silentSourcesCount: silent > 0 ? silent : undefined });
          })
          .catch(() => patch({ silentSourcesCount: undefined }));
      }

      if (canSiemHealth && typeof api?.getSiemHealthLatest === 'function') {
        void read(SIEM_HEALTH_LATEST_KEY, () => api.getSiemHealthLatest())
          .then((report) => {
            patch({ platformProblemStatus: classifyPlatformProblem(report?.overall_status) });
          })
          .catch(() => patch({ platformProblemStatus: undefined }));
      }
    };

    const startTimer = window.setTimeout(loadGlobal, 0);
    const intervalId = window.setInterval(loadGlobal, REFRESH_INTERVAL_MS);
    const onVisibility = () => {
      if (document.visibilityState === 'visible') loadGlobal();
    };
    document.addEventListener('visibilitychange', onVisibility);

    return () => {
      cancelled = true;
      window.clearTimeout(startTimer);
      window.clearInterval(intervalId);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [enabled, canAlerts, canAiTuning, canLogSources, canSiemHealth, read]);

  // 2) Open-group detail readouts (sparklines, MITRE ticks, list counts).
  //    Only fetched while that group is open.
  //    `soar/settings` answers late and flips canAutomation; only the open
  //    Automation group may react to that, or every other group loads twice.
  const automationOpen = openSection === 'automation' && canAutomation;
  useEffect(() => {
    if (!enabled || !openSection) return;
    let cancelled = false;

    const patch = (partial: Partial<NavReadouts>) => {
      if (cancelled || !mountedRef.current) return;
      setReadouts((prev) => ({ ...prev, ...partial }));
    };

    const loadGroup = () => {
      if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return;

      if (openSection === 'cases' && canMyCases && typeof api?.getMyCases === 'function') {
        void read(['cases', 'my', COUNT_QUERY_LIMIT], () => api.getMyCases(COUNT_QUERY_LIMIT))
          .then((cases) => {
            const openMine = Array.isArray(cases)
              ? cases.filter((c) => c?.status !== 'closed' && c?.status !== 'resolved').length
              : 0;
            patch({ myCasesLabel: formatCappedCount(openMine) });
          })
          .catch(() => {});
      }

      if (openSection === 'detections') {
        if (canRuleVelocity && typeof api?.getAlertVelocity === 'function') {
          void read(['nav', 'rule-velocity'], () => api.getAlertVelocity(12, ['detection']))
            .then((buckets) => {
              const pts = Array.isArray(buckets)
                ? buckets.map((b) => ({ timestamp: b.bucket_start, count: b.count }))
                : [];
              patch({ ruleHits12h: bucketHourly12(pts) });
            })
            .catch(() => {});
        }
        if (canLookups && typeof api?.listLookupTables === 'function') {
          void read(['nav', 'lookup-tables'], () => api.listLookupTables())
            .then((tables) => {
              const count = Array.isArray(tables) ? tables.length : 0;
              patch({ lookupTablesCount: count > 0 ? count : undefined });
            })
            .catch(() => {});
        }
        if (canIocLists && typeof api?.iocLists?.list === 'function') {
          const iocApi = api.iocLists as {
            list: () => Promise<{ usage?: { indicators?: number } }>;
          };
          void read(['nav', 'ioc-lists'], () => iocApi.list())
            .then((overview) => {
              const count = overview?.usage?.indicators ?? 0;
              patch({ iocIndicatorsCount: count > 0 ? count : undefined });
            })
            .catch(() => {});
        }
        if (canMitre) {
          const mitrePath = '/api/mitre/coverage?view=summary';
          void read(
            ['nav', 'mitre-coverage'],
            async () => {
              const resp = await authenticatedFetch(
                mitrePath,
                `${getServiceUrl('/api/mitre/coverage')}${mitrePath}`,
                {
                  headers: { Accept: 'application/json' },
                },
              );
              // Throw, so a failure is retried on the next tick instead of cached.
              if (!resp.ok) throw new Error(`MITRE coverage: HTTP ${resp.status}`);
              return (await resp.json()) as MitreCoverageResponse;
            },
            MITRE_FRESH_MS,
          )
            .then((data) => {
              if (data) patch({ mitreCoverage: buildMitreReadout(data.tactics) });
            })
            .catch(() => {});
        }
      }

      if (openSection === 'ingestion' && canLogSources && typeof api?.getIngestionHistory === 'function') {
        void read(['nav', 'ingestion-history'], () => api.getIngestionHistory(12))
          .then((points) => {
            patch({ pipelineEvents12h: bucketHourly12(points ?? []) });
          })
          .catch(() => {});
      }

      if (automationOpen && api?.soar) {
        const soarApi = api.soar as {
          getRunVolume?: (q: { hours: number; bucket_minutes: number }) => Promise<{ buckets?: Array<{ start: string; runs: number }> }>;
          getFlows?: (q: Record<string, unknown>) => Promise<{ flows?: unknown[] }>;
        };
        const getRunVolume = soarApi.getRunVolume?.bind(soarApi);
        const getFlows = soarApi.getFlows?.bind(soarApi);
        if (getRunVolume) {
          void read(['nav', 'soar-run-volume'], () => getRunVolume({ hours: 12, bucket_minutes: 60 }))
            .then((vol) => {
              const raw = vol?.buckets;
              if (Array.isArray(raw) && raw.length > 0) {
                const pts = raw.map((b) => ({
                  timestamp: b.start,
                  count: Number(b.runs ?? 0),
                }));
                patch({ automationRuns12h: bucketHourly12(pts) });
              }
            })
            .catch(() => {});
        }
        if (getFlows) {
          void read(['nav', 'soar-flows'], () => getFlows({}))
            .then((res) => {
              const flows = Array.isArray(res?.flows) ? res.flows : [];
              patch({ automationFlowsCount: flows.length > 0 ? flows.length : undefined });
            })
            .catch(() => {});
        }
      }
    };

    const startTimer = window.setTimeout(loadGroup, 0);
    const intervalId = window.setInterval(loadGroup, REFRESH_INTERVAL_MS);
    const onVisibility = () => {
      if (document.visibilityState === 'visible') loadGroup();
    };
    document.addEventListener('visibilitychange', onVisibility);

    return () => {
      cancelled = true;
      window.clearTimeout(startTimer);
      window.clearInterval(intervalId);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [
    enabled,
    openSection,
    canMyCases,
    canRuleVelocity,
    canLookups,
    canIocLists,
    canMitre,
    canLogSources,
    automationOpen,
    read,
  ]);

  return readouts;
}

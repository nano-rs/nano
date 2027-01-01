// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ExternalLink, Search, ShieldAlert } from 'lucide-react';
import { api } from '@/lib/api';
import type { BaselineEpisodeSummary, EntityBaselineSummary } from '@/lib/api/baselines';
import { useCapabilitiesOptional } from '@/hooks/use-capabilities';
import {
  CoverageBadge,
  CoverageBanner,
  PrivilegedBadge,
  StatusBadge,
} from '@/components/baselines/coverage';
import {
  PRIVILEGED_BUDGET_CAP,
  buildDeviationSearchUrl,
  formatEpisodeTitle,
  formatPct,
  formatSurpriseBits,
  humanRelationLabel,
} from '@/components/baselines/helpers';

interface AssetBaselineCardProps {
  identifierValue: string;
  focus?: boolean;
}

const MAX_NORMAL_BEHAVIORS = 12;
const MAX_ACTIVE_EPISODES = 5;
const ACTIVE_EPISODE_STATUSES = new Set(['open', 'triaging', 'annotated', 'escalated']);

/**
 * Compact "Normal for this entity" card mounted beside AssetPrevalenceCard
 * inside the Search `| asset` entity dossier (`nano/spool` only).
 *
 * Returns null and issues zero API requests when `capabilities.continuousBaselines`
 * is false/absent (legacy ClickHouse installs).
 */
export function AssetBaselineCard({ identifierValue, focus = false }: AssetBaselineCardProps) {
  const caps = useCapabilitiesOptional();
  const enabled = Boolean(caps?.capabilities?.continuousBaselines);

  const [data, setData] = useState<EntityBaselineSummary | null>(null);
  const [episodes, setEpisodes] = useState<BaselineEpisodeSummary[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!enabled || !identifierValue) {
      setData(null);
      setEpisodes([]);
      setError(null);
      setLoading(false);
      return;
    }
    let cancelled = false;
    const controller = new AbortController();
    setData(null);
    setEpisodes([]);
    setLoading(true);
    setError(null);

    const baselineReq = api.baselines
      .getEntityBaseline(identifierValue, MAX_NORMAL_BEHAVIORS, controller.signal)
      .then((resp) => {
        if (!cancelled) setData(resp);
      })
      .catch((err: unknown) => {
        if (cancelled || controller.signal.aborted) return;
        setData(null);
        setError(err instanceof Error ? err.message : String(err));
      });

    const episodesReq =
      typeof api.baselines.listEpisodes === 'function'
        ? api.baselines
            .listEpisodes(
              {
                subject: identifierValue,
                subject_exact: true,
                limit: 10,
                window_hours: 168,
              },
              controller.signal,
            )
            .then((resp) => {
              if (!cancelled) setEpisodes(resp?.items ?? []);
            })
            .catch(() => {
              if (!cancelled && !controller.signal.aborted) setEpisodes([]);
            })
        : Promise.resolve();

    void Promise.all([baselineReq, episodesReq]).finally(() => {
      if (!cancelled) setLoading(false);
    });

    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [enabled, identifierValue]);

  if (!enabled || !identifierValue) return null;

  const activeEpisodes = episodes.filter((ep) => ACTIVE_EPISODE_STATUSES.has(ep.status));
  const recentDeviationsCount = episodes.reduce((acc, ep) => acc + (ep.deviationCount || 0), 0);
  const deviationsSearchUrl = buildDeviationSearchUrl({
    primarySubject: identifierValue,
    families: [],
  });

  return (
    <div
      data-testid="asset-baseline-card"
      className="bg-card border border-border rounded-lg overflow-hidden"
    >
      <div className="px-4 py-2.5 border-b border-border flex flex-wrap items-center gap-2">
        <span className="text-[10.5px] font-mono uppercase tracking-[0.12em] text-muted-foreground/70 font-semibold">
          Normal for this entity
        </span>
        <span className="text-[11px] text-muted-foreground/70">
          ledger for <span className="font-mono text-foreground">{identifierValue}</span>
        </span>
        {data && <CoverageBadge coverage={data.coverage} activeDays={data.active_days} />}
        {data?.privileged_budget_saturated && (
          <span className="inline-flex h-5 items-center gap-1 rounded-sm border border-red-500/35 bg-red-500/10 px-1.5 font-mono text-[10px] font-semibold uppercase tracking-[0.06em] text-red-700 dark:text-red-400">
            <ShieldAlert className="h-2.5 w-2.5" strokeWidth={1.5} />
            priv cap
          </span>
        )}
        <span className="flex-1" />
        <Link
          to={deviationsSearchUrl}
          data-testid="asset-baseline-search-deviations-link"
          className="inline-flex items-center gap-1 font-mono text-[10.5px] text-muted-foreground hover:text-foreground hover:underline"
        >
          <Search className="h-2.5 w-2.5" strokeWidth={1.5} />
          Search deviations
        </Link>
        <Link
          to={`/baselines?tab=baselines&subject=${encodeURIComponent(identifierValue)}`}
          className="inline-flex items-center gap-1 font-mono text-[10.5px] text-primary hover:underline"
        >
          Full baseline
          <ExternalLink className="h-2.5 w-2.5" strokeWidth={1.5} />
        </Link>
        {focus && (
          <span className="text-[10px] font-mono uppercase tracking-[0.12em] text-muted-foreground/60">
            focus mode
          </span>
        )}
      </div>

      <div className="px-4 py-3 space-y-2.5">
        {error ? (
          <div
            role="alert"
            className="py-4 text-center text-[11.5px] text-destructive font-mono"
          >
            Could not load entity baseline: {error}
          </div>
        ) : loading && !data ? (
          <div className="py-4 text-center text-[11.5px] text-muted-foreground/70 font-mono">
            Loading entity baseline…
          </div>
        ) : data ? (
          <>
            <CoverageBanner
              coverage={data.coverage}
              activeDays={data.active_days}
              subject={data.subject}
              compact
            />

            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[10.5px] text-muted-foreground">
              <span>
                active: <span className="tabular-nums text-foreground">{data.active_days}d</span>
              </span>
              <span>
                events:{' '}
                <span className="tabular-nums text-foreground">
                  {data.total_events.toLocaleString()}
                </span>
              </span>
              <span>
                28d novelty:{' '}
                <span className="tabular-nums text-foreground">
                  {formatPct(data.novelty_rate_28d)}
                </span>
              </span>
              <span>
                30d priv budget:{' '}
                <span className="tabular-nums text-foreground">
                  {data.privileged_budget_30d}/{PRIVILEGED_BUDGET_CAP}
                </span>
              </span>
              <span data-testid="asset-baseline-recent-deviations">
                7d deviations:{' '}
                <span className="tabular-nums text-foreground">
                  {recentDeviationsCount.toLocaleString()}
                </span>
              </span>
              <span>v{data.baseline_version}</span>
            </div>

            {activeEpisodes.length > 0 && (
              <div
                data-testid="asset-baseline-active-episodes"
                className="rounded-sm border border-border/80 bg-background/40"
              >
                <div className="flex items-center justify-between border-b border-border/70 px-2.5 py-1.5 font-mono text-[9.5px] uppercase tracking-[0.08em] text-muted-foreground">
                  <span className="font-semibold">
                    Active episodes ({activeEpisodes.length})
                  </span>
                  <span>last 7d · exact subject</span>
                </div>
                <div className="divide-y divide-border/60">
                  {activeEpisodes.slice(0, MAX_ACTIVE_EPISODES).map((ep) => (
                    <Link
                      key={ep.id}
                      to={`/baselines?episode=${encodeURIComponent(ep.id)}`}
                      data-testid="asset-baseline-episode-link"
                      className="flex items-center gap-2 px-2.5 py-1.5 text-[11.5px] transition-colors hover:bg-foreground/[0.03]"
                    >
                      <StatusBadge status={ep.status} />
                      <span className="min-w-0 flex-1 truncate text-foreground">
                        {formatEpisodeTitle(ep.title)}
                      </span>
                      {ep.privileged && <PrivilegedBadge />}
                      <span className="shrink-0 font-mono text-[10.5px] tabular-nums text-foreground">
                        {formatSurpriseBits(ep.maxSurpriseBits)}
                      </span>
                      <span className="shrink-0 font-mono text-[10px] tabular-nums text-muted-foreground">
                        {ep.deviationCount} sig
                      </span>
                    </Link>
                  ))}
                </div>
              </div>
            )}

            {data.normal_behaviors.length === 0 ? (
              <div className="font-mono text-[11px] text-muted-foreground">
                No habitual behaviors established yet for this entity.
              </div>
            ) : (
              <div className="overflow-x-auto rounded-sm border border-border/80">
                <table className="w-full border-collapse text-left">
                  <thead>
                    <tr className="border-b border-border bg-background/50 font-mono text-[9.5px] font-semibold uppercase tracking-[0.08em] text-muted-foreground">
                      <th className="px-2.5 py-1.5">Relation</th>
                      <th className="px-2 py-1.5">Habitual object</th>
                      <th className="px-2 py-1.5 text-right">Days</th>
                      <th className="px-2 py-1.5 text-right">Count</th>
                      <th className="px-2.5 py-1.5 text-right">Sources</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border/70 font-mono text-[11px]">
                    {data.normal_behaviors.slice(0, MAX_NORMAL_BEHAVIORS).map((edge, idx) => (
                      <tr key={`${edge.relation}-${edge.object}-${idx}`} className="h-7">
                        <td
                          className="whitespace-nowrap px-2.5 py-1 font-sans text-[11.5px] text-foreground"
                          title={edge.relation}
                        >
                          {humanRelationLabel(edge.relation)}
                        </td>
                        <td className="max-w-[280px] truncate px-2 py-1 text-foreground" title={edge.object}>
                          {edge.object}
                        </td>
                        <td className="whitespace-nowrap px-2 py-1 text-right tabular-nums text-foreground">
                          {edge.active_days}d
                        </td>
                        <td className="whitespace-nowrap px-2 py-1 text-right tabular-nums text-muted-foreground">
                          {edge.count.toLocaleString()}
                        </td>
                        <td className="max-w-[140px] truncate px-2.5 py-1 text-right text-[10px] text-muted-foreground">
                          {edge.contributing_sources.join(', ') || '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        ) : (
          <div className="py-4 text-center text-[11.5px] text-muted-foreground/70 font-mono">
            No baseline data for this entity
          </div>
        )}
      </div>
    </div>
  );
}

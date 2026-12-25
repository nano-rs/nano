// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Activity, ExternalLink, Search } from 'lucide-react';
import { api } from '@/lib/api';
import type { BaselineEpisodeSummary, EntityBaselineSummary } from '@/lib/api/baselines';
import { useAuth } from '@/contexts/AuthContext';
import { useCapabilitiesOptional } from '@/hooks/use-capabilities';
import { cn } from '@/lib/utils';
import {
  CoverageBadge,
  CoverageBanner,
  PrivilegedBadge,
  StatusBadge,
} from './coverage';
import {
  buildDeviationSearchUrl,
  formatEpisodeTitle,
  formatPct,
  formatSurpriseBits,
} from './helpers';

export interface AlertBaselineEntity {
  value: string;
  type: string;
}

interface AlertBaselineContextCardProps {
  entities: AlertBaselineEntity[];
}

const ACTIVE_STATUSES = new Set(['open', 'triaging', 'annotated', 'escalated']);
const MAX_VISIBLE_EPISODES = 4;

/**
 * Restrained Continuous Baseline Context card mounted on `AlertDetail` when
 * `capabilities.continuousBaselines` is enabled and the viewer holds
 * `prevalence:view`. Uses exact-subject filtering (`subject_exact=true`) so
 * e.g. `web-1` never mixes in episodes from `web-10`.
 */
export function AlertBaselineContextCard({ entities }: AlertBaselineContextCardProps) {
  const caps = useCapabilitiesOptional();
  const { hasPermission } = useAuth();
  const enabled =
    Boolean(caps?.capabilities?.continuousBaselines) &&
    hasPermission('prevalence:view') &&
    entities.length > 0;

  const [selectedIndex, setSelectedIndex] = useState(0);
  const safeIndex = selectedIndex < entities.length ? selectedIndex : 0;
  const activeEntity = entities[safeIndex] ?? null;
  const subject = activeEntity?.value ?? '';

  const [baseline, setBaseline] = useState<EntityBaselineSummary | null>(null);
  const [episodes, setEpisodes] = useState<BaselineEpisodeSummary[]>([]);
  const [loading, setLoading] = useState(false);

  const firstEntityValue = entities[0]?.value;
  useEffect(() => {
    setSelectedIndex(0);
  }, [firstEntityValue]);

  useEffect(() => {
    if (!enabled || !subject) {
      setBaseline(null);
      setEpisodes([]);
      setLoading(false);
      return;
    }
    let cancelled = false;
    const controller = new AbortController();
    setLoading(true);

    const baselineReq =
      typeof api.baselines.getEntityBaseline === 'function'
        ? api.baselines
            .getEntityBaseline(subject, 6, controller.signal)
            .then((resp) => {
              if (!cancelled) setBaseline(resp);
            })
            .catch(() => {
              if (!cancelled && !controller.signal.aborted) setBaseline(null);
            })
        : Promise.resolve();

    const episodesReq =
      typeof api.baselines.listEpisodes === 'function'
        ? api.baselines
            .listEpisodes(
              {
                subject,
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
  }, [enabled, subject]);

  if (!enabled || !activeEntity) return null;

  const activeEpisodes = episodes.filter((ep) => ACTIVE_STATUSES.has(ep.status));
  const recentDeviations = episodes.reduce((sum, ep) => sum + (ep.deviationCount || 0), 0);
  const deviationsUrl = buildDeviationSearchUrl({ primarySubject: subject, families: [] });
  const entityBaselineUrl = `/baselines?tab=baselines&subject=${encodeURIComponent(subject)}`;

  return (
    <section
      aria-label="Baseline context"
      data-testid="alert-baseline-context-card"
      className="rounded-md border border-border bg-card overflow-hidden"
    >
      <div className="flex flex-wrap items-center gap-2 border-b border-border px-3.5 py-2">
        <Activity className="h-3.5 w-3.5 text-muted-foreground" strokeWidth={1.5} />
        <span className="font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-muted-foreground">
          Baseline context
        </span>
        {entities.length > 1 ? (
          <div
            role="group"
            aria-label="Select alert entity for baseline context"
            className="inline-flex items-center rounded-sm border border-border bg-background p-0.5"
          >
            {entities.slice(0, 3).map((ent, idx) => (
              <button
                key={`${ent.type}:${ent.value}`}
                type="button"
                aria-pressed={idx === safeIndex}
                onClick={() => setSelectedIndex(idx)}
                className={cn(
                  'h-5 rounded-sm px-1.5 font-mono text-[10.5px] transition-colors',
                  idx === safeIndex
                    ? 'bg-primary/15 text-primary font-medium'
                    : 'text-muted-foreground hover:text-foreground',
                )}
              >
                {ent.value}
              </button>
            ))}
          </div>
        ) : (
          <span className="font-mono text-[11px] text-foreground">{subject}</span>
        )}
        <span className="font-mono text-[9.5px] uppercase tracking-[0.08em] text-muted-foreground">
          {activeEntity.type}
        </span>
        {baseline && <CoverageBadge coverage={baseline.coverage} activeDays={baseline.active_days} />}
        <span className="flex-1" />
        <Link
          to={deviationsUrl}
          data-testid="alert-baseline-search-deviations"
          className="inline-flex items-center gap-1 font-mono text-[10.5px] text-muted-foreground hover:text-foreground hover:underline"
        >
          <Search className="h-2.5 w-2.5" strokeWidth={1.5} />
          Search deviations
        </Link>
        <Link
          to={entityBaselineUrl}
          data-testid="alert-baseline-explorer-link"
          className="inline-flex items-center gap-1 font-mono text-[10.5px] text-primary hover:underline"
        >
          Entity baseline
          <ExternalLink className="h-2.5 w-2.5" strokeWidth={1.5} />
        </Link>
      </div>

      <div className="px-3.5 py-2.5 space-y-2">
        {loading && !baseline && episodes.length === 0 ? (
          <div className="font-mono text-[11px] text-muted-foreground">
            Loading baseline context…
          </div>
        ) : (
          <>
            {baseline && (
              <>
                <CoverageBanner
                  coverage={baseline.coverage}
                  activeDays={baseline.active_days}
                  subject={baseline.subject}
                  compact
                />
                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[10.5px] text-muted-foreground">
                  <span>
                    active:{' '}
                    <span className="tabular-nums text-foreground">{baseline.active_days}d</span>
                  </span>
                  <span>
                    events:{' '}
                    <span className="tabular-nums text-foreground">
                      {baseline.total_events.toLocaleString()}
                    </span>
                  </span>
                  <span>
                    28d novelty:{' '}
                    <span className="tabular-nums text-foreground">
                      {formatPct(baseline.novelty_rate_28d)}
                    </span>
                  </span>
                  <span>
                    7d deviations:{' '}
                    <span className="tabular-nums text-foreground">
                      {recentDeviations.toLocaleString()}
                    </span>
                  </span>
                  <span>
                    active episodes:{' '}
                    <span className="tabular-nums text-foreground">{activeEpisodes.length}</span>
                  </span>
                </div>
              </>
            )}

            {activeEpisodes.length > 0 ? (
              <div
                data-testid="alert-baseline-active-episodes"
                className="rounded-sm border border-border/80 bg-background/40 divide-y divide-border/60"
              >
                {activeEpisodes.slice(0, MAX_VISIBLE_EPISODES).map((ep) => (
                  <Link
                    key={ep.id}
                    to={`/baselines?episode=${encodeURIComponent(ep.id)}`}
                    data-testid="alert-baseline-episode-link"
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
            ) : (
              <div className="font-mono text-[10.5px] text-muted-foreground">
                No active baseline episodes for {subject} in the last 7d.
              </div>
            )}
          </>
        )}
      </div>
    </section>
  );
}

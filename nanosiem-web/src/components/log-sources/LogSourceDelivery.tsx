// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Log Source → Delivery (main's NAN-3661 panel, re-backed for the ClickHouse
 * product by NAN-4922).
 *
 * Main listed the hosted pull-broker sources and connector feeds feeding the
 * source's lake lane (`/api/log-sources/{id}/pipe-inputs`). Here a source is
 * fed by ingest tokens pushed to Vector (NAN-4907) or by the source
 * configuration it is dispatched from (Kafka, S3/SQS, Pub/Sub, Event Hubs), so
 * the panel shows, from APIs this product already serves:
 *
 * - push: the bound tokens (active count, last request accepted);
 * - pull: the source configuration, whether it is enabled and deployed;
 * - accepted: events in the last 1 h / 24 h and the newest event (`/health`);
 * - collector errors: what the collector reported failing (NAN-2196), with
 *   the hint `/health` attaches. Data that never arrived shows up here, not as
 *   a parse failure.
 *
 * Connector feeds (NAN-4914, pull lane) join this panel once that backend lands.
 *
 * NAN-4941: push listener configurations (HTTP, Vector, OTLP, HEC routing
 * profiles) with a routing rule into this source are listed too, so a
 * user-editable listener is one click from the source it feeds.
 *
 * NAN-5318: a source dispatched from a listener config is a push path, never
 * "Pull". The HEC listener is platform-managed and always on; a `splunk_hec`
 * config is only a routing profile over it, so its row shows whether events
 * are arriving, not the profile's enabled/deployed flags.
 */

import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';

import { api, ApiClientError } from '@/lib/api';
import type { LogSourceHealth } from '@/lib/api/types';
import { connectDetailQueryKey } from '@/lib/api/log-source-connect';
import { INGEST_CREDENTIALS_PATH } from '@/lib/add-data-sources';
import { CLOUD_PULL_PATH, PROVIDER_LABEL, pullState } from '@/lib/cloud-pull';
import { isListenerConfigType, sourceConfigPath } from '@/lib/ingestion-paths';
import { isPlatformHecProfile } from '@/lib/delivery-attention';
import { useAuth } from '@/contexts/AuthContext';
import { formatCompactNumber, formatRelativeCompact, formatUTC } from '@/lib/date-utils';
import { cn } from '@/lib/utils';
import { StatusText, type StatusTone } from '@/components/ui/status-text';
import { Term } from '@/components/ui/term';

const LABEL = 'text-[11.5px] font-medium text-muted-foreground';

const STATE_TONE: Record<string, StatusTone> = {
  active: 'success',
  receiving: 'success',
  pending: 'warning',
  idle: 'neutral',
  paused: 'neutral',
  failing: 'danger',
};

function When({ at, never = 'never', testId }: { at: string | null | undefined; never?: string; testId?: string }) {
  return at ? (
    <span className="font-mono text-[11px]" title={formatUTC(at)} data-testid={testId}>{formatRelativeCompact(at)}</span>
  ) : (
    <span className="font-mono text-[11px] text-muted-foreground" data-testid={testId}>{never}</span>
  );
}

function StateBadge({ state }: { state: string }) {
  return (
    <StatusText tone={STATE_TONE[state] ?? 'neutral'}>{state}</StatusText>
  );
}

const LISTENER_LABEL: Record<string, string> = {
  http: 'HTTP listener',
  vector: 'Vector listener',
  otlp: 'OTLP listener',
  splunk_hec: 'HEC listener',
};

const EMPTY_MATCH_VALUES: readonly string[] = [];

export function LogSourceDelivery({
  logSourceId,
  dispatchSourceConfigId,
  matchValues,
  health,
}: {
  logSourceId: string;
  /** The source's routing keys; a listener rule targeting one of them feeds it. */
  matchValues?: string[] | null;
  /** The source configuration the source is dispatched from (pull transports), if any. */
  dispatchSourceConfigId?: string | null;
  health: LogSourceHealth | null | undefined;
}) {
  const routingMatchValues = matchValues ?? EMPTY_MATCH_VALUES;
  const connect = useQuery({
    queryKey: connectDetailQueryKey(logSourceId),
    queryFn: () => api.logSourceConnect.getStatus(logSourceId),
    refetchInterval: 30_000,
    retry: 1,
  });
  const config = useQuery({
    queryKey: ['source-configs', dispatchSourceConfigId],
    queryFn: () => api.getSourceConfig(dispatchSourceConfigId as string),
    enabled: !!dispatchSourceConfigId,
    staleTime: 30_000,
    retry: 1,
  });
  const { hasPermission } = useAuth();
  const listeners = useQuery({
    queryKey: ['source-configs', 'listener-routes', logSourceId, routingMatchValues],
    queryFn: async () => {
      const configs = (await api.listSourceConfigs()).filter((c) => isListenerConfigType(c.config_type));
      const withRules = await Promise.all(
        configs.map(async (config) => ({ config, rules: await api.listRoutingRules(config.id).catch(() => []) })),
      );
      return withRules
        .filter(({ rules }) => rules.some((r) => routingMatchValues.includes(r.target_source_type)))
        .map(({ config }) => config);
    },
    enabled: hasPermission('source_configs:view') && routingMatchValues.length > 0,
    staleTime: 30_000,
    retry: 1,
  });
  // A dispatching listener config is a push path: list it with the listeners.
  const dispatchIsListener = !!config.data && isListenerConfigType(config.data.config_type);
  const listenerConfigs = [
    ...(dispatchIsListener && config.data ? [config.data] : []),
    ...(listeners.data ?? []).filter((c) => c.id !== dispatchSourceConfigId),
  ];
  const detail = connect.error instanceof ApiClientError && connect.error.status === 404 ? undefined : connect.data;
  const tokens = (detail?.tokens ?? []).filter((t) => t.state === 'active');
  // Token use is sampled from Vector's counters (seconds behind); the rollup's
  // newest event is the other proof of delivery, so either one counts.
  const lastUsed = [...tokens.map((t) => t.last_used_at), detail && detail.events_24h > 0 ? detail.last_seen : null]
    .filter((x): x is string => !!x).sort().at(-1) ?? null;
  const pushState = !detail?.push_capable ? null : tokens.length === 0 ? 'idle' : lastUsed ? 'receiving' : 'pending';
  const errors = health?.collector_errors ?? [];
  const errors24h = health?.collector_errors_24h ?? 0;
  const arriving = !!lastUsed || (health?.events_last_24h ?? 0) > 0;

  return (
    <section className="min-w-0" data-testid="log-source-delivery" aria-label="Delivery">
      <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1 border-b border-border pb-1.5">
        <h2 className="text-[12.5px] font-semibold leading-5 text-foreground">Delivery</h2>
        <span className="text-[11.5px] text-muted-foreground">How events reach this source</span>
        {errors24h > 0 && (
          <span className="text-[11px] text-destructive tabular-nums" data-testid="delivery-errors-24h">{errors24h} collector errors 24h</span>
        )}
      </div>

      <table className="w-full text-left text-[11.5px]" data-testid="delivery-table">
        <thead>
          <tr className={cn(LABEL, 'border-b border-border')}>
            <th className="pr-4 py-1.5 font-medium">Path</th>
            <th className="pr-4 py-1.5 font-medium">State</th>
            <th className="pr-4 py-1.5 font-medium">Last success</th>
            <th className="pr-4 py-1.5 font-medium">Detail</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-border/60">
          {pushState && (
            <tr className="h-8 hover:bg-card/50" data-testid="delivery-row-push">
              <td className="pr-4 py-1.5 text-foreground">Push: <Term id="ingest-credential">ingest tokens</Term></td>
              <td className="pr-4 py-1.5"><StateBadge state={pushState} /></td>
              <td className="pr-4 py-1.5"><When at={lastUsed} testId="delivery-push-last" /></td>
              <td className="pr-4 py-1.5 text-muted-foreground">
                <span className="tabular-nums">{tokens.length} active</span>
                {', '}<Term id="hec">HEC</Term> / HTTP JSON / <Term id="otlp">OTLP</Term> as <span className="font-mono text-[11px] text-foreground/80">source_type={detail?.route_key}</span>
                <Link className="ml-3 text-primary hover:underline" to={INGEST_CREDENTIALS_PATH}>Credentials</Link>
              </td>
            </tr>
          )}
          {dispatchSourceConfigId && !dispatchIsListener && (
            <tr className="h-8 hover:bg-card/50" data-testid="delivery-row-pull">
              <td className="pr-4 py-1.5 text-foreground">
                Pull: {config.data ? (PROVIDER_LABEL[config.data.config_type] ?? config.data.config_type) : 'source configuration'}
              </td>
              <td className="pr-4 py-1.5">
                {config.data ? <StateBadge state={errors.length > 0 && config.data.enabled ? 'failing' : pullState(config.data)} /> : <span className="font-mono text-[11px] text-muted-foreground">-</span>}
              </td>
              <td className="pr-4 py-1.5"><When at={config.data?.last_event_at ?? health?.last_event_at ?? null} /></td>
              <td className="pr-4 py-1.5 text-muted-foreground">
                {config.data ? (
                  <Link className="text-primary hover:underline" to={sourceConfigPath(config.data.id)}>{config.data.name}</Link>
                ) : config.error ? 'unavailable' : 'loading…'}
                {config.data && !config.data.deployed && <span className="ml-2 text-warning">not deployed</span>}
                <Link className="ml-3 text-primary hover:underline" to={CLOUD_PULL_PATH}><Term nested id="cloud-pull">Cloud pull</Term></Link>
              </td>
            </tr>
          )}
          {listenerConfigs.map((c) => {
            const hec = isPlatformHecProfile(c);
            const profileOff = !c.enabled || !c.deployed;
            return (
              <tr key={c.id} className="h-8 hover:bg-card/50" data-testid="delivery-row-listener">
                <td className="pr-4 py-1.5 text-foreground">Push: {LISTENER_LABEL[c.config_type] ?? c.config_type}</td>
                <td className="pr-4 py-1.5">
                  <StateBadge state={hec ? (arriving ? 'receiving' : 'idle') : pullState(c)} />
                </td>
                <td className="pr-4 py-1.5">
                  <When at={c.last_event_at ?? (hec ? lastUsed ?? health?.last_event_at ?? null : null)} />
                </td>
                <td className="pr-4 py-1.5 text-muted-foreground">
                  <Link className="text-primary hover:underline" to={sourceConfigPath(c.id)}>{c.name}</Link>
                  {hec && profileOff ? (
                    <span className="ml-2" data-testid="delivery-hec-profile-off">routing profile off, listener routes by sourcetype</span>
                  ) : (
                    !c.deployed && <span className="ml-2 text-warning">not deployed</span>
                  )}
                  {c.id === dispatchSourceConfigId ? ', dispatches into this source' : ', routing rule into this source'}
                </td>
              </tr>
            );
          })}
          {!pushState && !dispatchSourceConfigId && listenerConfigs.length === 0 && (
            <tr className="h-8 hover:bg-card/50">
              <td colSpan={4} className="pr-4 py-1.5 text-muted-foreground">
                No push path or source configuration feeds this source.
              </td>
            </tr>
          )}
        </tbody>
      </table>

      <div className="border-t border-border/60 py-2 flex flex-wrap items-baseline gap-x-6 gap-y-1" data-testid="delivery-accepted">
        <span className={LABEL}>Accepted</span>
        <span className="font-mono text-[11px] tabular-nums">
          <span className="text-foreground" data-testid="delivery-accepted-1h">{formatCompactNumber(health?.events_last_hour ?? 0)}</span>
          <span className="text-muted-foreground"> 1h</span>
        </span>
        <span className="font-mono text-[11px] tabular-nums">
          <span className="text-foreground" data-testid="delivery-accepted-24h">{formatCompactNumber(health?.events_last_24h ?? 0)}</span>
          <span className="text-muted-foreground"> 24h</span>
        </span>
        {(health?.parse_errors_24h ?? 0) > 0 && (
          <span className="font-mono text-[11px] text-warning">{formatCompactNumber(health!.parse_errors_24h)} parse errors 24h</span>
        )}
      </div>

      {errors.length > 0 && (
        <div className="border-t border-border/60 py-2 space-y-1.5" data-testid="delivery-collector-errors">
          <div className={LABEL}>Collector errors</div>
          {health?.collector_error_hint && (
            <div className="text-[11.5px] text-foreground/90" data-testid="delivery-error-hint">{health.collector_error_hint}</div>
          )}
          <ul className="space-y-0.5">
            {errors.slice(0, 5).map((e, i) => (
              <li key={`${e.timestamp}-${i}`} className="grid grid-cols-[88px_minmax(0,1fr)] gap-2 text-[11px]">
                <When at={e.timestamp} />
                <span className="min-w-0">
                  {e.error_code && <span className="font-mono text-[11px] text-destructive mr-2" data-testid="delivery-error-code">{e.error_code}</span>}
                  <span className="text-muted-foreground [overflow-wrap:anywhere]">{e.message}</span>
                  <span className="font-mono text-[11px] text-muted-foreground/70 ml-2">{e.component_type} {e.stage}</span>
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}

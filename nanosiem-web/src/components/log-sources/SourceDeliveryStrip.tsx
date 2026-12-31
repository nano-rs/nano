// SPDX-License-Identifier: AGPL-3.0-or-later

import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { api } from '@/lib/api';
import type { LogSource } from '@/lib/api';
import type { LogSourceConnectDetail } from '@/lib/api/log-source-connect';
import { CLOUD_PULL_PATH, INGEST_CREDENTIALS_PATH } from '@/lib/ingestion-paths';
import { logSourceTransportLabel } from '@/lib/log-source-transports';
import { cn } from '@/lib/utils';
import { Term } from '@/components/ui/term';

export interface SourceDeliveryStripProps {
  source: LogSource;
  connect?: LogSourceConnectDetail | null;
  activeVersion?: number | null;
  parseSuccessRate?: number | null;
  onOpenParserTab: () => void;
  onOpenConfigTab?: () => void;
}

function formatRate(rate: number | null | undefined): string | null {
  if (rate == null || !Number.isFinite(rate) || rate <= 0) return null;
  if (rate >= 100) return `${Math.round(rate).toLocaleString()} ev/min`;
  return `${rate.toFixed(1)} ev/min`;
}

export function SourceDeliveryStrip({
  source,
  connect,
  activeVersion,
  parseSuccessRate,
  onOpenParserTab,
  onOpenConfigTab,
}: SourceDeliveryStripProps) {
  const [dependentsOpen, setDependentsOpen] = useState(false);

  const dependentsQuery = useQuery({
    queryKey: ['log-sources', source.id, 'dependents'],
    queryFn: () => api.getLogSourceDependents(source.id),
    staleTime: 60_000,
    retry: 0,
  });

  const transportLabel = logSourceTransportLabel(source);
  const rollingRate = formatRate(connect?.current_rate_per_min);

  const parsedPctValue =
    connect?.parsed_pct != null
      ? connect.parsed_pct
      : parseSuccessRate != null
        ? parseSuccessRate * 100
        : null;

  const detectionCount = dependentsQuery.data?.detection_count ?? 0;
  const savedSearchCount = dependentsQuery.data?.saved_search_count ?? 0;
  const totalDependents = detectionCount + savedSearchCount;

  const activeTokens = connect?.active_tokens ?? 0;
  const isPull = !connect?.push_capable && Boolean(source.dispatch_source_config_id);

  return (
    <section
      aria-label="Delivery path"
      data-testid="source-delivery-strip"
      className="space-y-3 min-w-0"
    >
      <ol className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {/* 1. Pull / Push */}
        <li
          data-testid="delivery-card-arrives"
          className="flex flex-col justify-between gap-3 rounded-md border border-border bg-card/70 p-4 min-w-0"
        >
          <div className="space-y-0.5 min-w-0">
            <div className="text-[12px] text-muted-foreground">
              {isPull ? '1. Pull' : '1. Push'}
            </div>
            <div className="truncate text-[14px] font-semibold text-foreground" title={transportLabel}>
              {transportLabel}
            </div>
            <div className="truncate text-[12px] text-muted-foreground tabular-nums">
              {rollingRate ? rollingRate : `Routed by ${source.source_type}`}
            </div>
          </div>
          <div>
            {isPull ? (
              <Link
                to={CLOUD_PULL_PATH}
                className="text-[12.5px] font-medium text-primary hover:underline"
              >
                Change schedule
              </Link>
            ) : onOpenConfigTab ? (
              <button
                type="button"
                onClick={onOpenConfigTab}
                className="text-[12.5px] font-medium text-primary hover:underline"
              >
                Configure
              </button>
            ) : (
              <Link
                to={INGEST_CREDENTIALS_PATH}
                className="text-[12.5px] font-medium text-primary hover:underline"
              >
                Configure
              </Link>
            )}
          </div>
        </li>

        {/* 2. Credential */}
        <li
          data-testid="delivery-card-credential"
          className="flex flex-col justify-between gap-3 rounded-md border border-border bg-card/70 p-4 min-w-0"
        >
          <div className="space-y-0.5 min-w-0">
            <div className="text-[12px] text-muted-foreground">2. Credential</div>
            <div className="truncate text-[14px] font-semibold text-foreground">
              {activeTokens > 0
                ? `${activeTokens} active ingest ${activeTokens === 1 ? 'token' : 'tokens'}`
                : isPull
                  ? 'Pull source credential'
                  : 'No active token'}
            </div>
            <div className="truncate text-[12px] text-muted-foreground tabular-nums">
              {connect?.token_request_count
                ? `${connect.token_request_count.toLocaleString()} token requests`
                : connect?.tokens?.[0]?.token_prefix
                  ? `Prefix ${connect.tokens[0].token_prefix}…`
                  : 'Bound at delivery layer'}
            </div>
          </div>
          <div>
            <Link
              to={INGEST_CREDENTIALS_PATH}
              className="text-[12.5px] font-medium text-primary hover:underline"
            >
              Manage access
            </Link>
          </div>
        </li>

        {/* 3. Parser */}
        <li
          data-testid="delivery-card-parser"
          className="flex flex-col justify-between gap-3 rounded-md border border-border bg-card/70 p-4 min-w-0"
        >
          <div className="space-y-0.5 min-w-0">
            <div className="text-[12px] text-muted-foreground">3. Parser</div>
            <div className="truncate text-[14px] font-semibold text-foreground tabular-nums">
              {parsedPctValue != null
                ? `${parsedPctValue >= 99.95 ? '100' : parsedPctValue.toFixed(1)}% parsed`
                : source.deployed
                  ? activeVersion
                    ? `Active parser (v${activeVersion})`
                    : <>Active <Term id="ocsf">OCSF</Term> parser</>
                  : source.validated
                    ? 'Ready to deploy'
                    : 'Needs validation'}
            </div>
            <div className="truncate text-[12px] text-muted-foreground">
              {parsedPctValue != null
                ? activeVersion
                  ? `Active parser (v${activeVersion})`
                  : source.name
                : source.name}
            </div>
          </div>
          <div>
            <button
              type="button"
              onClick={onOpenParserTab}
              className="text-[12.5px] font-medium text-primary hover:underline"
            >
              Open parser
            </button>
          </div>
        </li>

        {/* 4. Used by (wired to GET /api/log-sources/{id}/dependents) */}
        <li className="min-w-0 flex">
          <button
            type="button"
            data-testid="delivery-card-used-by"
            aria-expanded={dependentsOpen}
            disabled={totalDependents === 0}
            onClick={() => setDependentsOpen((open) => !open)}
            className={cn(
              'flex w-full flex-col justify-between gap-3 rounded-md border border-border bg-card/70 p-4 text-left min-w-0 transition-colors',
              totalDependents > 0
                ? 'hover:border-muted-foreground/50 hover:bg-card cursor-pointer'
                : 'cursor-default',
            )}
          >
            <div className="space-y-0.5 min-w-0">
              <div className="text-[12px] text-muted-foreground">4. Used by</div>
              <div className="truncate text-[14px] font-semibold text-foreground tabular-nums">
                {dependentsQuery.isLoading
                  ? 'Checking dependents…'
                  : dependentsQuery.isError
                    ? 'Dependents unavailable'
                    : totalDependents === 0
                      ? 'No dependent rules yet'
                      : `${detectionCount} detection ${detectionCount === 1 ? 'rule' : 'rules'}`}
              </div>
              <div className="truncate text-[12px] text-muted-foreground tabular-nums">
                {dependentsQuery.isLoading
                  ? 'Detections and saved searches'
                  : dependentsQuery.isError
                    ? 'Could not load dependent rules'
                    : savedSearchCount > 0
                      ? `${savedSearchCount} saved ${savedSearchCount === 1 ? 'search' : 'searches'}`
                      : detectionCount > 0
                        ? 'Active in your library'
                        : 'Events remain searchable in OCSF'}
              </div>
            </div>
            <div className="text-[12.5px] font-medium">
              {totalDependents > 0 ? (
                <span className="text-primary hover:underline">
                  {dependentsOpen ? 'Hide dependencies' : 'See what depends on it'}
                </span>
              ) : (
                <span className="text-muted-foreground font-normal">Searchable in OCSF</span>
              )}
            </div>
          </button>
        </li>
      </ol>

      {/* Expandable dependents breakdown */}
      {dependentsOpen && dependentsQuery.data && totalDependents > 0 && (
        <div
          data-testid="source-dependents-breakdown"
          className="rounded-md border border-border bg-card/70 p-4 grid grid-cols-1 gap-5 lg:grid-cols-2"
        >
          <div className="space-y-1.5 min-w-0">
            <div className="flex items-baseline justify-between border-b border-border pb-1.5 text-[12.5px] font-medium text-foreground">
              <span>Detection rules</span>
              <span className="font-mono text-[11.5px] text-muted-foreground tabular-nums">
                {detectionCount}
              </span>
            </div>
            {dependentsQuery.data.detections.length === 0 ? (
              <div className="text-[12px] text-muted-foreground py-1">No detection rules reference this source.</div>
            ) : (
              <ul className="divide-y divide-border/60 text-[12.5px]">
                {dependentsQuery.data.detections.map((rule) => (
                  <li key={rule.id} className="flex items-center justify-between gap-2 py-2 min-w-0">
                    <Link
                      to={`/rules/editor/${encodeURIComponent(rule.id)}`}
                      className="truncate text-foreground hover:text-primary hover:underline"
                    >
                      {rule.name}
                    </Link>
                    <div className="flex items-center gap-2 shrink-0 font-mono text-[11px] text-muted-foreground">
                      {rule.severity && <span>{rule.severity}</span>}
                      {rule.status && <span>{rule.status}</span>}
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="space-y-1.5 min-w-0">
            <div className="flex items-baseline justify-between border-b border-border pb-1.5 text-[12.5px] font-medium text-foreground">
              <span>Saved searches</span>
              <span className="font-mono text-[11.5px] text-muted-foreground tabular-nums">
                {savedSearchCount}
              </span>
            </div>
            {dependentsQuery.data.saved_searches.length === 0 ? (
              <div className="text-[12px] text-muted-foreground py-1">No saved searches reference this source.</div>
            ) : (
              <ul className="divide-y divide-border/60 text-[12.5px]">
                {dependentsQuery.data.saved_searches.map((ss) => (
                  <li key={ss.id} className="flex items-center justify-between gap-2 py-2 min-w-0">
                    <Link
                      to={`/search?saved=${encodeURIComponent(ss.id)}`}
                      className="truncate text-foreground hover:text-primary hover:underline"
                    >
                      {ss.name}
                    </Link>
                    <span className="shrink-0 font-mono text-[11px] text-muted-foreground">
                      saved search
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      )}
    </section>
  );
}

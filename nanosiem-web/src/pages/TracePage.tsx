// SPDX-License-Identifier: AGPL-3.0-or-later

// TracePage (NAN-1528) — full-page distributed-trace view. Fetches an OTLP
// trace by id (GET /api/search/trace/:id) and renders the waterfall. Reached
// from the event inspector's "View trace" pivot when a log row carries a
// trace_id, from the Services / Traces drill-ins, or directly via /trace/:id.
//
// NAN-1547: this page now renders the richer Observability-console waterfall
// (TraceWaterfall + SpanDrawer) instead of the original rougher
// TraceWaterfallView, so every trace drill-in — Traces tab, Services, the
// log→trace pivot, direct link — lands on the same surface. TraceWaterfall
// brings its own header (back / title / id / "Logs for this trace" pivot) and
// meta strip, so the page is just the data fetch + a padded wrapper.

import { useRef, useState } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { api } from '@/lib/api';
import type { CacheMeta } from '@/lib/api';
import { CachedNotice } from '@/components/search/CachedNotice';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useBreadcrumbTitle } from '@/hooks/useBreadcrumbTitle';
import { usePivtPage } from '@/contexts/pivt-page';
import { TraceWaterfall } from '@/components/observability/TraceWaterfall';

export function TracePage() {
  const { traceId = '' } = useParams<{ traceId: string }>();
  const navigate = useNavigate();

  useDocumentTitle('Trace');
  useBreadcrumbTitle(traceId ? `Trace ${traceId.slice(0, 12)}…` : 'Trace');

  // NAN-1721 (O36): the trace fetch is server-cached (x-nano-cache). Surface the
  // "cached · refresh" badge and let a refresh force a live refetch. Goes via
  // api.observability.getTrace, the getTrace variant that threads cacheOpts.
  const [cacheMeta, setCacheMeta] = useState<CacheMeta | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const bypassRef = useRef(false);

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['otel-trace', traceId],
    queryFn: () => {
      const bypass = bypassRef.current;
      bypassRef.current = false;
      return api.observability.getTrace(traceId, { onMeta: setCacheMeta, bypass });
    },
    enabled: traceId.length > 0,
  });

  const refresh = () => {
    if (refreshing) return;
    bypassRef.current = true;
    setRefreshing(true);
    void refetch().finally(() => setRefreshing(false));
  };

  const spans = data?.spans ?? [];
  const resolvedTraceId = (data?.trace_id || traceId).toLowerCase();

  usePivtPage({
    icon: 'GitBranch',
    getContext: () => {
      const services = Array.from(new Set(spans.map((s) => s.service_name).filter(Boolean)));
      const errorSpans = spans.filter((s) => s.status_code === 'ERROR' || s.status_code === 'STATUS_CODE_ERROR');
      const rootSpan = spans.find((s) => !s.parent_span_id) ?? spans[0];
      return {
        pageKey: 'trace',
        title: `Trace · ${resolvedTraceId.slice(0, 12)}…`,
        entity: { kind: 'trace', id: resolvedTraceId, name: rootSpan?.span_name ?? resolvedTraceId },
        facts: [
          { label: 'trace', value: resolvedTraceId },
          { label: 'spans', value: `${spans.length}${data?.truncated ? ' (truncated)' : ''}` },
          { label: 'services', value: services.slice(0, 4).join(', ') || 'none' },
          { label: 'errors', value: String(errorSpans.length) },
        ],
        data: {
          trace_id: resolvedTraceId,
          span_count: spans.length,
          error_span_count: errorSpans.length,
          truncated: !!data?.truncated,
          services: services.slice(0, 15),
          root_span: rootSpan
            ? {
                service: rootSpan.service_name,
                name: rootSpan.span_name,
                duration_ms: Math.round(rootSpan.duration_ns / 1e6),
                status_code: rootSpan.status_code,
              }
            : null,
          error_spans: errorSpans.slice(0, 10).map((s) => ({
            span_id: s.span_id,
            service: s.service_name,
            name: s.span_name,
            duration_ms: Math.round(s.duration_ns / 1e6),
            status_message: s.status_message ?? null,
          })),
        },
      };
    },
    suggestions: [
      'Explain where latency or errors occurred in this trace',
      'Query logs correlated with this trace ID',
    ],
  });
  const handleBack = () => {
    if (typeof window !== 'undefined' && window.history.length > 1) {
      navigate(-1);
    } else {
      navigate('/observability/traces');
    }
  };

  return (
    <div className="w-full px-6 pt-5 pb-6">
      {isLoading ? (
        <div className="flex items-center justify-center py-16">
          <LoadingIcon variant="tail" className="w-5 h-5 text-muted-foreground" />
        </div>
      ) : error ? (
        <div role="alert" className="flex flex-col items-center gap-3 py-16 text-sm text-destructive">
          <div>
            Failed to load trace:{' '}
            {error instanceof Error ? error.message : String(error)}
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={refresh}
              className="h-7 px-3 rounded-md border border-border text-xs text-foreground hover:border-border-2"
            >
              Retry
            </button>
            <button
              type="button"
              onClick={handleBack}
              className="h-7 px-3 rounded-md border border-border text-xs text-muted-foreground hover:text-foreground"
            >
              Back to traces
            </button>
          </div>
        </div>
      ) : spans.length === 0 ? (
        <div className="text-center py-16 text-sm text-muted-foreground">
          No spans found for this trace.
        </div>
      ) : (
        <TraceWaterfall
          traceId={resolvedTraceId}
          spans={spans}
          truncated={data?.truncated}
          onBack={handleBack}
          backLabel="Back"
          cacheNotice={
            <CachedNotice meta={cacheMeta} onRefresh={refresh} refreshing={refreshing} />
          }
        />
      )}
    </div>
  );
}

export default TracePage;

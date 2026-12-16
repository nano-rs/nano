// SPDX-License-Identifier: AGPL-3.0-or-later

import type { LayoutItem, PanelConfig } from '@/lib/api/types';

/** Conservative dashboard panel concurrency cap preserved for ClickHouse deployments. */
export const CLICKHOUSE_DASHBOARD_CONCURRENCY = 4;

/** Higher in-flight concurrency budget for `nano/spool` (`nanostore`) deployments. */
export const NANOSTORE_DASHBOARD_CONCURRENCY = 10;

/** Maximum co-windowed fast KPI cards coalesced into a single batch-query call. */
export const MAX_FAST_KPI_BATCH_SIZE = 8;

/**
 * Resolve the in-flight dashboard panel concurrency limit for the active storage engine.
 * Fails safe to the ClickHouse limit (`4`) whenever `storageEngine` is `'clickhouse'` or unknown.
 */
export function dashboardConcurrencyLimit(storageEngine?: string): number {
  return storageEngine === 'nanostore'
    ? NANOSTORE_DASHBOARD_CONCURRENCY
    : CLICKHOUSE_DASHBOARD_CONCURRENCY;
}

/**
 * Returns true when a panel renders a fast KPI / single-value summary card that should
 * execute first so top-of-page metrics populate immediately before heavier charts/tables.
 */
export function isFastKpiPanel(panel: PanelConfig): boolean {
  if (panel.visualizationType === 'single_value') {
    return true;
  }
  if (panel.visualizationType === 'obs_metric' && panel.metricConfig?.viz === 'query_value') {
    return true;
  }
  return false;
}

/**
 * Sort panels top-to-bottom (then left-to-right) by grid layout position so
 * above-the-fold panels load first. DSH16: tolerates a malformed imported layout
 * whose `items` isn't an array instead of throwing on `.find`.
 */
export function sortPanelsByLayout(
  panels: readonly PanelConfig[],
  layoutItems: readonly LayoutItem[] | undefined,
): PanelConfig[] {
  const items = Array.isArray(layoutItems) ? layoutItems : [];
  const list = Array.isArray(panels) ? panels : [];
  const byId = new Map<string, LayoutItem>();
  for (const item of items) {
    byId.set(item.i, item);
  }
  return [...list].sort((a, b) => {
    const aLayout = byId.get(a.id);
    const bLayout = byId.get(b.id);
    const aY = aLayout?.y ?? Infinity;
    const bY = bLayout?.y ?? Infinity;
    if (aY === bY) return (aLayout?.x ?? 0) - (bLayout?.x ?? 0);
    return aY - bY;
  });
}

/**
 * Order panels for dashboard loading: fast KPI / single-value cards first (in grid order),
 * followed by all remaining charts and tables in top-to-bottom, left-to-right grid order.
 */
export function prioritizePanelsForLoad(
  panels: readonly PanelConfig[],
  layoutItems: readonly LayoutItem[] | undefined,
): PanelConfig[] {
  const gridSorted = sortPanelsByLayout(panels, layoutItems);
  const fastCards: PanelConfig[] = [];
  const standardPanels: PanelConfig[] = [];
  for (const panel of gridSorted) {
    if (isFastKpiPanel(panel)) {
      fastCards.push(panel);
    } else {
      standardPanels.push(panel);
    }
  }
  return [...fastCards, ...standardPanels];
}

export interface PanelLoadPartition {
  /** Co-windowed fast KPI piped panels eligible for `POST /api/dashboards/panels/batch-query`. */
  batchPanels: PanelConfig[];
  /** Remaining panels streamed via the sliding-window concurrency pool. */
  streamPanels: PanelConfig[];
}

/**
 * Extract co-windowed piped `single_value` KPI panels into a single batch-query call on
 * `nano/spool` (`storageEngine === 'nanostore'`). ClickHouse deployments (or deployments
 * with `< 2` eligible KPI cards) keep `batchPanels = []` and stream everything through
 * individual `panelQuery` calls.
 */
export function partitionFastKpiBatch(
  prioritizedPanels: readonly PanelConfig[],
  storageEngine?: string,
): PanelLoadPartition {
  if (storageEngine !== 'nanostore') {
    return { batchPanels: [], streamPanels: [...prioritizedPanels] };
  }

  const eligible: PanelConfig[] = [];
  for (const panel of prioritizedPanels) {
    if (eligible.length >= MAX_FAST_KPI_BATCH_SIZE) break;
    const isCoWindowedPipedKpi =
      panel.visualizationType === 'single_value' &&
      panel.queryMode !== 'sql' &&
      !(panel.timeRangeMode === 'custom' && panel.customTimeRange);
    if (isCoWindowedPipedKpi) {
      eligible.push(panel);
    }
  }

  if (eligible.length < 2) {
    return { batchPanels: [], streamPanels: [...prioritizedPanels] };
  }

  const batchIds = new Set(eligible.map(p => p.id));
  const streamPanels = prioritizedPanels.filter(p => !batchIds.has(p.id));
  return { batchPanels: eligible, streamPanels };
}

/**
 * Run `worker` over `items` with a true sliding-window concurrency pool:
 * as soon as any in-flight item settles, the next queued item starts immediately
 * (no wave barriers waiting for the slowest panel in a slice).
 */
export async function runSlidingWindowPool<T>(
  items: readonly T[],
  concurrency: number,
  worker: (item: T) => Promise<void>,
  shouldCancel?: () => boolean,
): Promise<void> {
  if (items.length === 0) return;
  const maxWorkers = Math.min(Math.max(1, Math.floor(concurrency)), items.length);
  let nextIndex = 0;

  const runWorker = async () => {
    while (true) {
      if (shouldCancel?.()) return;
      const idx = nextIndex;
      if (idx >= items.length) return;
      nextIndex += 1;
      await worker(items[idx]);
    }
  };

  await Promise.all(Array.from({ length: maxWorkers }, () => runWorker()));
}

/**
 * Detect HTTP 404 / 405 / 501 from an older API pod during an N-1 rolling upgrade so
 * the caller can fall back cleanly to individual `POST /api/dashboards/panel/query` calls.
 */
export function isBatchEndpointUnsupported(err: unknown): boolean {
  const e = err as { status?: number; code?: string } | null;
  if (!e) return false;
  return (
    e.status === 404 ||
    e.status === 405 ||
    e.status === 501 ||
    e.code === 'NOT_FOUND' ||
    e.code === 'METHOD_NOT_ALLOWED' ||
    e.code === 'NOT_IMPLEMENTED'
  );
}

/**
 * Detect per-panel admission / rate-limiting errors inside an HTTP 200
 * `POST /api/dashboards/panels/batch-query` response (Fable R1 P2-15) so
 * rate-limited panels route into the single-panel `panelQuery` retry path
 * (`retryOn429`) while succeeded batch peers render immediately.
 */
export function isBatchPanelRateLimited(
  error?: { status?: number; code?: string } | null,
): boolean {
  if (!error) return false;
  if (error.status === 429) return true;
  const code = typeof error.code === 'string' ? error.code.toUpperCase() : '';
  return (
    code === 'TOO_MANY_REQUESTS' ||
    code === 'RATE_LIMITED' ||
    code === 'ADMISSION_DENIED'
  );
}

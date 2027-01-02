// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Durable async full-scan lifecycle hook for interactive view truncation
 * banners (`| asset`, `| baseline`, `| lateral`, `| retro`, `| cloud`).
 * (NAN-6510)
 *
 * Follows `PagedTreeView`'s progressive async-job pattern:
 * - Dispatches `api.searchAsync({ ..., deep_scan: true, priority: 'analytics' })`
 * - Polls `api.getSearchJob(jobId, signal)` with `abortableDelay`
 * - Aborts polling & ignores stale completions if query/time range/dataset
 *   changes mid-flight or the hook unmounts
 * - Explicit `cancel()` aborts polling AND calls `api.cancelSearchJob(jobId)`
 * - Hydrates the active view seamlessly via `onComplete(result, status)`
 */

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { api } from '@/lib/api';
import { abortableDelay } from '@/lib/abortable-delay';
import type {
  SearchDataset,
  SearchJobProgress,
  SearchJobStatus,
  SearchResponse,
  TimeRange,
} from '@/lib/api/types';
import {
  buildDeepScanScopeKey,
  type DeepScanController,
  type DeepScanStatus,
} from './deep-scan';

export interface UseDeepScanJobOptions {
  /** Executed query string to re-run with `deep_scan: true`. */
  query: string | undefined;
  /** Resolved ISO time range of the active view. */
  timeRange: TimeRange | undefined;
  /** Active search dataset (`logs` by default). */
  dataset?: SearchDataset;
  /**
   * Monotonic counter incremented on each fresh interactive search / refresh /
   * drilldown / history restore (NOT on deep-scan completion hydration).
   * Ensures re-running the exact same query & pinned window aborts any
   * in-flight deep scan and clears sticky completion state.
   */
  runRevision?: number;
  /** Authoritative backend flag indicating current results came from a deep scan. */
  resultDeepScanned?: boolean;
  /** Invoked when the job finishes AND still matches the active query/window. */
  onComplete: (result: SearchResponse, status: SearchJobStatus) => void;
  /** Optional trigger to open the Search Jobs modal/drawer. */
  onOpenJobs?: () => void;
  /** Poll interval in milliseconds (defaults to 750ms). */
  pollIntervalMs?: number;
}

interface InternalJobState {
  scopeKey: string;
  status: DeepScanStatus;
  jobId: string | null;
  progress: SearchJobProgress | null;
  queuePosition: number | null;
  error: string | null;
  completedScopeKey: string | null;
}

interface ActiveRunOwner {
  runId: number;
  scopeKey: string;
  controller: AbortController;
  jobId: string | null;
}

const DEFAULT_POLL_INTERVAL_MS = 750;

export function useDeepScanJob({
  query,
  timeRange,
  dataset,
  runRevision = 0,
  resultDeepScanned = false,
  onComplete,
  onOpenJobs,
  pollIntervalMs = DEFAULT_POLL_INTERVAL_MS,
}: UseDeepScanJobOptions): DeepScanController {
  const scopeKey = useMemo(
    () => buildDeepScanScopeKey(query, timeRange, dataset, runRevision),
    [query, timeRange, dataset, runRevision],
  );
  const canRun = Boolean(query && query.trim().length > 0 && timeRange?.start && timeRange?.end);

  const [state, setState] = useState<InternalJobState>({
    scopeKey,
    status: 'idle',
    jobId: null,
    progress: null,
    queuePosition: null,
    error: null,
    completedScopeKey: null,
  });

  const ownerRef = useRef<ActiveRunOwner | null>(null);
  const runSeqRef = useRef(0);
  const onCompleteRef = useRef(onComplete);
  onCompleteRef.current = onComplete;

  // Detach & reset cleanly whenever the query, time window, or dataset changes,
  // or when the component unmounts — stale completions can never overwrite the
  // newly displayed investigation.
  useEffect(() => {
    if (ownerRef.current && ownerRef.current.scopeKey !== scopeKey) {
      ownerRef.current.controller.abort();
      ownerRef.current = null;
    }
    setState((prev) =>
      prev.scopeKey === scopeKey
        ? prev
        : {
            scopeKey,
            status: 'idle',
            jobId: null,
            progress: null,
            queuePosition: null,
            error: null,
            completedScopeKey: null,
          },
    );
  }, [scopeKey]);

  useEffect(() => {
    return () => {
      ownerRef.current?.controller.abort();
      ownerRef.current = null;
    };
  }, []);

  const start = useCallback(() => {
    const trimmedQuery = (query ?? '').trim();
    if (!trimmedQuery || !timeRange?.start || !timeRange?.end) return;
    // Prevent duplicate concurrent launches for the same active run.
    if (ownerRef.current && ownerRef.current.scopeKey === scopeKey) return;

    ownerRef.current?.controller.abort();
    const controller = new AbortController();
    const signal = controller.signal;
    const runId = ++runSeqRef.current;
    const owner: ActiveRunOwner = { runId, scopeKey, controller, jobId: null };
    ownerRef.current = owner;

    const isCurrent = () =>
      ownerRef.current === owner && !signal.aborted;

    setState({
      scopeKey,
      status: 'submitting',
      jobId: null,
      progress: null,
      queuePosition: null,
      error: null,
      completedScopeKey: null,
    });

    void (async () => {
      try {
        const submitted = await api.searchAsync(
          {
            query: trimmedQuery,
            time_range: timeRange,
            skip_histogram: true,
            skip_field_stats: true,
            priority: 'analytics',
            dataset,
            deep_scan: true,
          },
          signal,
        );
        if (!isCurrent()) return;

        owner.jobId = submitted.job_id;
        setState((prev) =>
          prev.scopeKey === scopeKey
            ? {
                ...prev,
                status: submitted.status === 'running' ? 'running' : 'queued',
                jobId: submitted.job_id,
                error: null,
              }
            : prev,
        );

        while (isCurrent()) {
          const jobStatus = await api.getSearchJob(submitted.job_id, signal);
          if (!isCurrent()) return;

          if (jobStatus.status === 'completed') {
            ownerRef.current = null;
            if (!jobStatus.result) {
              setState((prev) =>
                prev.scopeKey === scopeKey
                  ? {
                      ...prev,
                      status: 'failed',
                      error: 'Full scan completed without results.',
                    }
                  : prev,
              );
              return;
            }
            setState((prev) =>
              prev.scopeKey === scopeKey
                ? {
                    ...prev,
                    status: 'completed',
                    progress: jobStatus.progress ?? null,
                    queuePosition: null,
                    error: null,
                    completedScopeKey: scopeKey,
                  }
                : prev,
            );
            onCompleteRef.current(jobStatus.result, jobStatus);
            return;
          }

          if (jobStatus.status === 'failed') {
            ownerRef.current = null;
            setState((prev) =>
              prev.scopeKey === scopeKey
                ? {
                    ...prev,
                    status: 'failed',
                    progress: jobStatus.progress ?? null,
                    queuePosition: null,
                    error: jobStatus.error || 'Full scan failed.',
                  }
                : prev,
            );
            return;
          }

          if (jobStatus.status === 'cancelled') {
            ownerRef.current = null;
            setState((prev) =>
              prev.scopeKey === scopeKey
                ? {
                    ...prev,
                    status: 'cancelled',
                    progress: null,
                    queuePosition: null,
                    error: null,
                  }
                : prev,
            );
            return;
          }

          setState((prev) =>
            prev.scopeKey === scopeKey
              ? {
                  ...prev,
                  status: jobStatus.status === 'running' ? 'running' : 'queued',
                  progress: jobStatus.progress ?? null,
                  queuePosition: jobStatus.queue_position ?? null,
                }
              : prev,
          );

          await abortableDelay(pollIntervalMs, signal);
        }
      } catch (err) {
        if (!isCurrent()) return;
        ownerRef.current = null;
        setState((prev) =>
          prev.scopeKey === scopeKey
            ? {
                ...prev,
                status: 'failed',
                progress: null,
                queuePosition: null,
                error: err instanceof Error ? err.message : String(err),
              }
            : prev,
        );
      }
    })();
  }, [query, timeRange, dataset, scopeKey, pollIntervalMs]);

  const cancel = useCallback(() => {
    const activeOwner = ownerRef.current;
    const jobId = activeOwner?.jobId ?? (state.scopeKey === scopeKey ? state.jobId : null);
    if (activeOwner) {
      activeOwner.controller.abort();
      ownerRef.current = null;
    }
    setState((prev) =>
      prev.scopeKey === scopeKey
        ? {
            ...prev,
            status: 'cancelled',
            progress: null,
            queuePosition: null,
            error: null,
          }
        : prev,
    );
    if (jobId) {
      void api.cancelSearchJob(jobId).catch(() => {});
    }
  }, [scopeKey, state.jobId, state.scopeKey]);

  const scopedState =
    state.scopeKey === scopeKey
      ? state
      : {
          scopeKey,
          status: 'idle' as DeepScanStatus,
          jobId: null,
          progress: null,
          queuePosition: null,
          error: null,
          completedScopeKey: null,
        };

  const completedForCurrentScope = Boolean(
    resultDeepScanned ||
      (scopedState.completedScopeKey !== null && scopedState.completedScopeKey === scopeKey),
  );

  return useMemo<DeepScanController>(
    () => ({
      status: scopedState.status,
      jobId: scopedState.jobId,
      progress: scopedState.progress,
      queuePosition: scopedState.queuePosition,
      error: scopedState.error,
      completedForCurrentScope,
      canRun,
      start,
      cancel,
      openJobs: onOpenJobs,
    }),
    [
      scopedState.status,
      scopedState.jobId,
      scopedState.progress,
      scopedState.queuePosition,
      scopedState.error,
      completedForCurrentScope,
      canRun,
      start,
      cancel,
      onOpenJobs,
    ],
  );
}

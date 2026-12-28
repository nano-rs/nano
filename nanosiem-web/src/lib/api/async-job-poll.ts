// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Open-core `Prefer: respond-async` (`202 Accepted`) polling helper (`NAN-6185`).
 *
 * Used by Etch forge endpoints (`/api/parsers/forge/{synth,repair}`,
 * `/api/parsers/forge/proposals/{id}/migrate`) and Hunts Recon
 * (`/api/hunts/profile/run`) so long-running operations never hit Cloudflare's
 * 100s origin timeout.
 *
 * Reliability & latency properties (`Fable P1-3` & `P2-2`):
 * - Progressive poll cadence (`200ms -> 500ms -> 1000ms -> 2000ms`) so instant
 *   offline previews finish in ~200ms instead of sleeping 2s upfront.
 * - Tolerates up to 5 consecutive transient poll failures (network blips,
 *   502/503/504 edge errors, or 404 from a rolling-upgrade replica) before
 *   aborting, while failing immediately on auth errors (401/403) or AbortSignal.
 * - Backwards-compatible: if an older server (or unit-test mock) returns the
 *   synchronous result object directly instead of `{ job_id, status }`, it passes
 *   straight through with zero extra requests.
 */

import { safeErrorMessage } from './http-error';

export type AsyncJobStatus = 'pending' | 'running' | 'completed' | 'failed';

export interface AsyncJobStartResponse {
  job_id: string;
  kind?: string;
  status: AsyncJobStatus;
  progress?: string | null;
  created_at?: string;
}

export interface AsyncJobStatusResponse<T = unknown> {
  job_id: string;
  kind?: string;
  status: AsyncJobStatus;
  progress?: string | null;
  result_status?: number | null;
  result?: T;
  error?: string | null;
  error_status?: number | null;
  created_at?: string;
  updated_at?: string;
}

export interface AsyncJobProgress {
  jobId: string;
  status: AsyncJobStatus | string;
  message?: string;
  elapsedMs: number;
}

export interface AsyncJobCallOptions {
  signal?: AbortSignal;
  onProgress?: (progress: AsyncJobProgress) => void;
  /** Override poll interval (defaults to progressive 200 -> 500 -> 1000 -> 2000ms). */
  pollIntervalMs?: number;
  /** Override max poll duration (defaults to 360_000ms = 6 minutes). */
  maxDurationMs?: number;
  /** Override max consecutive transient poll errors before giving up (defaults to 5). */
  maxTransientErrors?: number;
}

export type AsyncJobFetcher = <R>(
  endpoint: string,
  options?: RequestInit,
  opts?: { timeoutMs?: number; signal?: AbortSignal },
) => Promise<R>;

const PROGRESSIVE_POLL_MS = [200, 500, 1000, 2000] as const;
const DEFAULT_MAX_DURATION_MS = 360_000;
const DEFAULT_MAX_TRANSIENT_ERRORS = 5;

export function isAsyncJobStart(value: unknown): value is AsyncJobStartResponse {
  if (typeof value !== 'object' || value === null) return false;
  const obj = value as Record<string, unknown>;
  if (typeof obj.job_id !== 'string' || !obj.job_id) return false;
  if (obj.status !== 'pending' && obj.status !== 'running') return false;
  // Never confuse a synchronous domain payload with an async job receipt.
  if ('parser_yaml' in obj || 'proposal' in obj || 'profile' in obj) return false;
  return true;
}

function makeStatusError(message: string, status?: number, code?: string, details?: unknown): Error {
  const err = new Error(message) as Error & {
    status?: number;
    code?: string;
    details?: unknown;
  };
  if (status !== undefined) err.status = status;
  if (code !== undefined) err.code = code;
  if (details !== undefined) err.details = details;
  return err;
}

function isAbortError(err: unknown, signal?: AbortSignal): boolean {
  if (signal?.aborted) return true;
  if (!err || typeof err !== 'object') return false;
  const rec = err as { name?: unknown; code?: unknown };
  return rec.name === 'AbortError' || rec.code === 'ABORTED';
}

function isTransientPollError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return true;
  const rec = err as { status?: unknown };
  const status = typeof rec.status === 'number' ? rec.status : undefined;
  // Network/transport failure (no HTTP status) -> transient.
  if (status === undefined) return true;
  // Fail immediately on auth/client rejections (401/403/400/422).
  // Tolerate 404 (rolling deploy N-1 pod or brief replication lag), 408, 429, 5xx.
  return status === 404 || status === 408 || status === 429 || status >= 500;
}

function sleepAbortable(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) {
    return Promise.reject(makeStatusError('Request aborted', undefined, 'ABORTED'));
  }
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      reject(makeStatusError('Request aborted', undefined, 'ABORTED'));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

/**
 * Resolve either a synchronous response or a `202 Accepted` async job handle
 * by polling `pollUrl(job_id)` until completion.
 *
 * Logical `422` completions (e.g. Etch 5-Gate or golden regression gate blocks)
 * return their full `result` JSON payload cleanly so callers can render rich
 * verification/regression diagnostics and `repaired_yaml`.
 */
export async function pollAsyncJob<T>(
  started: T | AsyncJobStartResponse,
  pollUrl: (jobId: string) => string,
  fetchJob: AsyncJobFetcher,
  options: AsyncJobCallOptions & { failureMessage: string },
): Promise<T> {
  if (!isAsyncJobStart(started)) {
    return started as T;
  }
  const fixedPollMs = options.pollIntervalMs !== undefined ? Math.max(1, options.pollIntervalMs) : null;
  const maxDurationMs = Math.max(fixedPollMs ?? 200, options.maxDurationMs ?? DEFAULT_MAX_DURATION_MS);
  const maxTransientErrors = Math.max(0, options.maxTransientErrors ?? DEFAULT_MAX_TRANSIENT_ERRORS);
  const begun = Date.now();

  options.onProgress?.({
    jobId: started.job_id,
    status: started.status,
    message: started.progress ?? undefined,
    elapsedMs: 0,
  });

  let pollAttempt = 0;
  let consecutiveErrors = 0;

  for (;;) {
    const delayMs =
      fixedPollMs ??
      PROGRESSIVE_POLL_MS[Math.min(pollAttempt, PROGRESSIVE_POLL_MS.length - 1)];
    await sleepAbortable(delayMs, options.signal);
    pollAttempt += 1;

    let job: AsyncJobStatusResponse<T>;
    try {
      job = await fetchJob<AsyncJobStatusResponse<T>>(
        pollUrl(started.job_id),
        { method: 'GET' },
        options.signal ? { signal: options.signal } : undefined,
      );
      consecutiveErrors = 0;
    } catch (err) {
      if (isAbortError(err, options.signal) || !isTransientPollError(err)) {
        throw err;
      }
      consecutiveErrors += 1;
      const elapsedMs = Date.now() - begun;
      if (consecutiveErrors > maxTransientErrors || elapsedMs >= maxDurationMs) {
        throw err;
      }
      options.onProgress?.({
        jobId: started.job_id,
        status: 'running',
        message: 'Reconnecting to background job…',
        elapsedMs,
      });
      continue;
    }

    const elapsedMs = Date.now() - begun;

    if (job.status === 'completed') {
      if (job.result !== undefined && job.result !== null) {
        return job.result;
      }
      throw makeStatusError(
        safeErrorMessage(job.error, options.failureMessage),
        job.result_status ?? 500,
        'ASYNC_JOB_EMPTY_RESULT',
      );
    }

    if (job.status === 'failed') {
      throw makeStatusError(
        safeErrorMessage(job.error, options.failureMessage),
        job.error_status ?? 500,
        'ASYNC_JOB_FAILED',
      );
    }

    options.onProgress?.({
      jobId: started.job_id,
      status: job.status,
      message: job.progress ?? undefined,
      elapsedMs,
    });

    if (elapsedMs >= maxDurationMs) {
      throw makeStatusError(
        'Background job timed out while waiting for completion. Retry in a moment.',
        504,
        'TIMEOUT',
      );
    }
  }
}

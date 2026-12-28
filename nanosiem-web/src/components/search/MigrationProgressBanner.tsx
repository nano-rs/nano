// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Non-blocking Search UX banner for ClickHouse -> nanostore background migration (NAN-6095).
 *
 * - Silently hidden when status is `idle`, when no migration exists (404 / error), or when
 *   the active search range is already newer than `min_ts_migrated`.
 * - When `running` or `paused` AND `searchRangeStart < min_ts_migrated`, displays progress,
 *   ETA, and a one-click "Prioritize this date range" action.
 * - When `completed && decommission_verified`, displays a dismissible admin-only banner
 *   indicating safe ClickHouse decommission and reclaimable storage. Dismissal is
 *   persisted server-side (`decommission_dismissed`), so it stays gone across
 *   browsers, devices and cleared site storage; localStorage is only a fallback
 *   for backends that predate the dismiss endpoint.
 */

import { useState, useMemo, useEffect } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { CheckCircle2, Database, PauseCircle, X, Zap } from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { Button } from '@/components/ui/button';
import {
  storageMigrationApi,
  type DismissStorageMigrationRequest,
  type PrioritizeMigrationRangeRequest,
  type StorageMigrationStatusResponse,
} from '@/lib/api/storage-migration';

const DISMISS_STORAGE_PREFIX = 'nanosiem_storage_migration_decommission_dismissed:';

export interface MigrationProgressBannerProps {
  /** Active search window start (ISO string or Date). */
  searchRangeStart?: string | Date | null;
  /** Active search window end (ISO string or Date). */
  searchRangeEnd?: string | Date | null;
  /** Whether the current user has admin privileges (required to see the decommission banner). */
  canAdmin?: boolean;
  /** Whether the banner should query migration status (default true). */
  enabled?: boolean;
  /** Optional polling interval in ms while migration is active (default 15s). */
  pollIntervalMs?: number;
  /** Optional override for status fetching (primarily for tests). */
  fetchStatus?: () => Promise<StorageMigrationStatusResponse | null>;
  /** Optional override for priority-jump mutation (primarily for tests). */
  onPrioritize?: (req: PrioritizeMigrationRangeRequest) => Promise<StorageMigrationStatusResponse>;
  /** Optional override for the persistent dismiss mutation (primarily for tests). */
  onDismiss?: (req: DismissStorageMigrationRequest) => Promise<StorageMigrationStatusResponse>;
}

function toTimestampMs(value: string | Date | null | undefined): number | null {
  if (!value) return null;
  const ms = value instanceof Date ? value.getTime() : Date.parse(value);
  return Number.isFinite(ms) ? ms : null;
}

/** Format an ISO timestamp compactly in UTC for monospace meta display. */
export function formatSyncedBackDate(iso: string): string {
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return iso;
  const d = new Date(ms);
  const yyyy = d.getUTCFullYear();
  const mm = String(d.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(d.getUTCDate()).padStart(2, '0');
  const hh = String(d.getUTCHours()).padStart(2, '0');
  const min = String(d.getUTCMinutes()).padStart(2, '0');
  return `${yyyy}-${mm}-${dd} ${hh}:${min} UTC`;
}

/** Format estimated remaining seconds into a concise human ETA string. */
export function formatMigrationEta(secs: number | null | undefined): string {
  if (secs == null || !Number.isFinite(secs) || secs < 0) {
    return 'calculating';
  }
  if (secs < 60) {
    return '< 1m';
  }
  const totalMinutes = Math.round(secs / 60);
  if (totalMinutes < 60) {
    return `${totalMinutes}m`;
  }
  const hours = Math.floor(totalMinutes / 60);
  const remMinutes = totalMinutes % 60;
  if (hours < 24) {
    return remMinutes > 0 ? `${hours}h ${remMinutes}m` : `${hours}h`;
  }
  const days = Math.floor(hours / 24);
  const remHours = hours % 24;
  return remHours > 0 ? `${days}d ${remHours}h` : `${days}d`;
}

/** Format reclaimable ClickHouse bytes in GB for the decommission-verified banner. */
export function formatReclaimGb(bytes: number): string {
  const safeBytes = Number.isFinite(bytes) && bytes > 0 ? bytes : 0;
  const gb = safeBytes / 1_073_741_824;
  if (gb >= 100) {
    return `${Math.round(gb)} GB`;
  }
  const rounded = Number(gb.toFixed(1));
  return `${rounded} GB`;
}

function readDismissedFlag(jobKey: string): boolean {
  try {
    return localStorage.getItem(`${DISMISS_STORAGE_PREFIX}${jobKey}`) === '1';
  } catch {
    return false;
  }
}

function writeDismissedFlag(jobKey: string): void {
  try {
    localStorage.setItem(`${DISMISS_STORAGE_PREFIX}${jobKey}`, '1');
  } catch {
    // Storage unavailable (private browsing / restricted jsdom)
  }
}

function clearDismissedFlag(jobKey: string, legacyJobKey?: string): void {
  try {
    localStorage.removeItem(`${DISMISS_STORAGE_PREFIX}${jobKey}`);
    if (legacyJobKey && legacyJobKey !== jobKey) {
      localStorage.removeItem(`${DISMISS_STORAGE_PREFIX}${legacyJobKey}`);
    }
  } catch {
    // Storage unavailable (private browsing / restricted jsdom)
  }
}

export function MigrationProgressBanner({
  searchRangeStart,
  searchRangeEnd,
  canAdmin = false,
  enabled = true,
  pollIntervalMs = 15_000,
  fetchStatus,
  onPrioritize,
  onDismiss,
}: MigrationProgressBannerProps) {
  const queryClient = useQueryClient();
  const [dismissedJobKey, setDismissedJobKey] = useState<string | null>(null);
  const [prioritizeNote, setPrioritizeNote] = useState<string | null>(null);
  const [prioritizeError, setPrioritizeError] = useState<string | null>(null);

  const { data: migration } = useQuery<StorageMigrationStatusResponse | null>({
    queryKey: ['storage-migration-status'],
    enabled,
    retry: false,
    staleTime: 10_000,
    queryFn: async () => {
      try {
        if (fetchStatus) {
          return await fetchStatus();
        }
        return await storageMigrationApi.getStatus();
      } catch {
        // Non-blocking: hide silently on 404, auth unavailability, or transient errors.
        return null;
      }
    },
    refetchInterval: (query) => {
      if (pollIntervalMs <= 0) return false;
      const current = query.state.data as StorageMigrationStatusResponse | null | undefined;
      if (current && (current.status === 'running' || current.status === 'paused')) {
        return pollIntervalMs;
      }
      return false;
    },
  });

  const baseJobKey = migration?.job_id || migration?.source_table || 'default';
  // Scope local optimistic/fallback dismissal by cutover_ts as well as job_id:
  // re-arming a newer cutover preserves `job_id` while advancing `cutover_ts`
  // and resetting `decommission_dismissed_at = NULL` server-side.
  const jobKey = `${baseJobKey}:${migration?.cutover_ts ?? ''}`;

  const isDismissed = useMemo(() => {
    if (!migration) return false;
    if (migration.decommission_dismissed === true) return true;
    if (dismissedJobKey === jobKey) return true;
    // Only consult localStorage when the server response predates
    // `decommission_dismissed` (undefined). When the server authoritatively
    // returns `false` (e.g., after a newer cutover re-arm), the server wins.
    if (migration.decommission_dismissed === undefined) {
      return readDismissedFlag(jobKey) || readDismissedFlag(baseJobKey);
    }
    return false;
  }, [migration, dismissedJobKey, jobKey, baseJobKey]);

  // Reset per-range feedback whenever the searched time range changes.
  useEffect(() => {
    setPrioritizeNote(null);
    setPrioritizeError(null);
  }, [searchRangeStart, searchRangeEnd]);

  // Persist the dismissal for every admin. Errors are swallowed: the banner is
  // already hidden optimistically, and an older backend without the endpoint
  // (404) falls back to localStorage and never breaks Search.
  const dismissMutation = useMutation({
    mutationFn: async (req: DismissStorageMigrationRequest) => {
      if (onDismiss) {
        return await onDismiss(req);
      }
      return await storageMigrationApi.dismiss(req);
    },
    onSuccess: (updated) => {
      clearDismissedFlag(jobKey, baseJobKey);
      if (updated?.job_id) {
        queryClient.setQueryData(['storage-migration-status'], updated);
      }
    },
    onError: (err) => {
      if (
        migration?.decommission_dismissed === undefined ||
        (err instanceof Error && /\b404\b/.test(err.message))
      ) {
        writeDismissedFlag(jobKey);
      }
    },
  });

  const prioritizeMutation = useMutation({
    mutationFn: async (req: PrioritizeMigrationRangeRequest) => {
      if (onPrioritize) {
        return await onPrioritize(req);
      }
      return await storageMigrationApi.prioritize(req);
    },
    onSuccess: (updated) => {
      setPrioritizeError(null);
      setPrioritizeNote('Range prioritized — draining this window first');
      queryClient.setQueryData(['storage-migration-status'], updated);
    },
    onError: (err) => {
      setPrioritizeNote(null);
      setPrioritizeError(
        err instanceof Error ? err.message : 'Unable to prioritize date range',
      );
    },
  });

  if (!enabled || !migration || migration.status === 'idle') {
    return null;
  }

  // Completed & verified decommission banner (admins only, dismissible).
  if (migration.status === 'completed' && migration.decommission_verified) {
    const showAdminBanner = canAdmin || migration.can_admin;
    if (!showAdminBanner || isDismissed) {
      return null;
    }
    const reclaimLabel = formatReclaimGb(migration.decommission_reclaim_bytes);
    return (
      <div
        role="status"
        data-testid="migration-decommission-banner"
        className="flex items-center justify-between gap-2.5 rounded-md border border-emerald-500/30 bg-emerald-500/5 px-3 py-2 text-[12px] text-foreground"
      >
        <div className="flex items-center gap-2 min-w-0">
          <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-500" strokeWidth={1.5} />
          <span className="truncate">
            Historical migration <span className="font-mono font-medium">100%</span> complete — safe
            to stop/remove ClickHouse and reclaim{' '}
            <span className="font-mono font-medium">{reclaimLabel}</span>.
          </span>
        </div>
        <button
          type="button"
          aria-label="Dismiss migration complete banner"
          onClick={() => {
            if (migration.decommission_dismissed === undefined) {
              writeDismissedFlag(jobKey);
            }
            setDismissedJobKey(jobKey);
            dismissMutation.mutate({ source_table: migration.source_table });
          }}
          className="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded border border-transparent text-muted-foreground hover:border-border hover:text-foreground"
        >
          <X className="h-3.5 w-3.5" strokeWidth={1.5} />
        </button>
      </div>
    );
  }

  // Active backfill banner (running or paused) when search range extends earlier than min_ts_migrated.
  if (migration.status !== 'running' && migration.status !== 'paused') {
    return null;
  }

  const searchStartMs = toTimestampMs(searchRangeStart);
  const minMigratedMs = toTimestampMs(migration.min_ts_migrated);
  if (searchStartMs === null || minMigratedMs === null || searchStartMs >= minMigratedMs) {
    return null;
  }

  const searchEndMs = toTimestampMs(searchRangeEnd);
  const priorityToMs =
    searchEndMs !== null && searchEndMs > searchStartMs
      ? Math.min(searchEndMs, minMigratedMs)
      : minMigratedMs;

  const pctDisplay = `${Number(migration.percent_complete.toFixed(1))}%`;
  const etaDisplay = formatMigrationEta(migration.estimated_remaining_secs);
  const syncedDateLabel = formatSyncedBackDate(migration.min_ts_migrated!);
  const isPaused = migration.status === 'paused';

  const handlePrioritize = () => {
    if (priorityToMs <= searchStartMs) return;
    prioritizeMutation.mutate({
      source_table: migration.source_table,
      priority_from_ts: new Date(searchStartMs).toISOString(),
      priority_to_ts: new Date(priorityToMs).toISOString(),
    });
  };

  return (
    <div
      role="status"
      data-testid="migration-progress-banner"
      className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-sky-500/30 bg-sky-500/5 px-3 py-2 text-[12px] text-foreground"
    >
      <div className="flex flex-wrap items-center gap-2 min-w-0">
        {isPaused ? (
          <PauseCircle className="h-3.5 w-3.5 shrink-0 text-amber-500" strokeWidth={1.5} />
        ) : (
          <Database className="h-3.5 w-3.5 shrink-0 text-sky-500" strokeWidth={1.5} />
        )}
        <span className="leading-snug">
          Historical ClickHouse backfill in progress
          {isPaused ? (
            <span className="ml-1 font-mono text-[10.5px] uppercase text-amber-500">(paused)</span>
          ) : null}{' '}
          — synced back to{' '}
          <span className="font-mono font-medium">{syncedDateLabel}</span>{' '}
          (<span className="font-mono font-medium">{pctDisplay}</span>, ~
          <span className="font-mono">{etaDisplay}</span> remaining)
        </span>
        {migration.priority_active && !prioritizeNote ? (
          <span className="rounded border border-sky-500/30 px-1.5 py-0.5 font-mono text-[10.5px] text-sky-600 dark:text-sky-400">
            priority jump active
          </span>
        ) : null}
        {prioritizeNote ? (
          <span className="font-mono text-[10.5px] text-emerald-600 dark:text-emerald-400">
            {prioritizeNote}
          </span>
        ) : null}
        {prioritizeError ? (
          <span className="font-mono text-[10.5px] text-destructive">
            {prioritizeError}
          </span>
        ) : null}
      </div>

      <Button
        type="button"
        variant="outline"
        size="sm"
        disabled={prioritizeMutation.isPending}
        onClick={handlePrioritize}
        className="h-6 px-2 text-[11px] font-medium shrink-0"
      >
        {prioritizeMutation.isPending ? (
          <LoadingIcon variant="tail" className="mr-1 h-3 w-3" />
        ) : (
          <Zap className="mr-1 h-3 w-3" strokeWidth={1.5} />
        )}
        Prioritize this date range
      </Button>
    </div>
  );
}

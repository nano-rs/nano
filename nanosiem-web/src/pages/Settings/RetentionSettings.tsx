// SPDX-License-Identifier: AGPL-3.0-or-later

import { useCallback, useEffect, useState, type ReactNode } from 'react';
import { useSearchParams } from 'react-router-dom';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { PauseCircle, PlayCircle, AlertTriangle, RefreshCw } from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import {
  api,
  StorageOverview,
  ClickHouseStorageStats,
  DiskPressureStatus,
  IngestionPauseStatus,
  UpdateClickHouseRetentionResponse,
} from '@/lib/api';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { formatUTC } from '@/lib/date-utils';
import { useToast } from '@/hooks/use-toast';
import { useAuth } from '@/contexts/AuthContext';
import { usePivtPage } from '@/contexts/pivt-page';
import { useCapabilities } from '@/hooks/use-capabilities';
import { SettingsPageHeader } from '@/components/settings/SettingsForm';
import { DiskUsageNotice } from '@/components/DiskSpaceBanner';
import { StatGrid, type StatCell } from '@/components/settings/StatGrid';
import { StorageTieringPanel } from '@/enterprise/components/settings/StorageTieringPanel';
import { Term } from '@/components/ui/term';
import { DOCS_PAGES } from '@/lib/glossary/types';
import { Notice } from '@/components/ui/notice';
import { Stat, StatStrip } from '@/components/ui/stat-strip';
import { StatusText, type StatusTone } from '@/components/ui/status-text';

const LEGACY_STORAGE_TABS = new Set(['nanostore', 'postgres', 'clickhouse']);

export function RetentionSettings() {
  useDocumentTitle('Storage & Retention');

  const { toast } = useToast();
  const { capabilities } = useCapabilities();
  const [searchParams, setSearchParams] = useSearchParams();
  const [overview, setOverview] = useState<StorageOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  // Redirect retired ?tab=nanostore|postgres|clickhouse links to bare /settings/storage (UI-012).
  useEffect(() => {
    const tab = searchParams.get('tab');
    if (tab && LEGACY_STORAGE_TABS.has(tab.toLowerCase())) {
      const next = new URLSearchParams(searchParams);
      next.delete('tab');
      setSearchParams(next, { replace: true });
    }
  }, [searchParams, setSearchParams]);

  const loadOverview = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const overviewRes = await api.getStorageOverview();
      setOverview(overviewRes);
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Failed to load storage overview';
      setLoadError(message);
      toast({ title: 'Error', description: message, variant: 'destructive' });
    } finally {
      setLoading(false);
    }
  }, [toast]);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview]);

  usePivtPage({
    icon: 'Gauge',
    getContext: () => ({
      pageKey: 'settings',
      title: 'Storage & Retention',
      facts: [
        { label: 'storage', value: 'nano/spool' },
        ...(overview?.clickhouse
          ? [
              { label: 'log storage', value: overview.clickhouse.total_size_pretty },
              ...(overview.clickhouse.ttl_days != null
                ? [{ label: 'retention', value: `${overview.clickhouse.ttl_days} days` }]
                : []),
            ]
          : []),
        ...(overview?.disk_pressure
          ? [{ label: 'disk pressure', value: `${overview.disk_pressure.level} (${Math.round(overview.disk_pressure.usage_fraction * 100)}%)` }]
          : []),
        ...(overview?.ingestion?.paused ? [{ label: 'ingestion', value: `paused (${overview.ingestion.source ?? 'manual'})` }] : []),
      ],
      data: {
        clickhouse: overview?.clickhouse
          ? {
              total_size_pretty: overview.clickhouse.total_size_pretty,
              row_count: overview.clickhouse.row_count,
              ttl_days: overview.clickhouse.ttl_days,
              oldest_log: overview.clickhouse.oldest_log,
              newest_log: overview.clickhouse.newest_log,
              compression_ratio: overview.clickhouse.compression_ratio,
            }
          : null,
        postgres: overview?.postgres
          ? {
              total_size_pretty: overview.postgres.total_size_pretty,
              log_count: overview.postgres.log_count,
            }
          : null,
        disk_pressure: overview?.disk_pressure
          ? {
              level: overview.disk_pressure.level,
              usage_pct: Math.round(overview.disk_pressure.usage_fraction * 100),
              estimated_retention_days: overview.disk_pressure.estimated_retention_days,
              ingestion_paused: overview.disk_pressure.ingestion_paused,
            }
          : null,
        ingestion_paused: overview?.ingestion?.paused ?? null,
      },
    }),
    suggestions: [
      'Explain my current storage usage and retention window',
      'Why is disk pressure elevated or ingestion paused?',
    ],
  });

  return (
    <div className="w-full px-3 sm:px-6 pt-5 pb-6 space-y-5">
        <SettingsPageHeader
          title="Storage & Retention"
          description="Where OCSF events are stored (nano/spool), how long they are kept, and optional cold storage."
        />
        {loading && !overview ? (
          <div className="flex items-center justify-center py-12">
            <LoadingIcon className="w-5 h-5 text-muted-foreground" />
          </div>
        ) : loadError && !overview ? (
          <div data-testid="storage-load-error">
            <Notice
              tone="danger"
              title="Failed to load storage overview"
              icon={<AlertTriangle className="h-4 w-4" strokeWidth={1.5} />}
              actions={
                <Button
                  size="sm"
                  variant="outline"
                  className="h-8 text-[12px] shrink-0"
                  onClick={() => void loadOverview()}
                >
                  <RefreshCw className="w-3.5 h-3.5 mr-1" />
                  Retry
                </Button>
              }
            >
              {loadError}
            </Notice>
          </div>
        ) : (
          <div className="space-y-5">
            {/* NAN-5450: data disks at 80 % or more, with the forecast. */}
            <DiskUsageNotice />
            {/* nano/spool event storage */}
            <div className="space-y-5">
            {overview?.ingestion && (
              <IngestionPausePanel
                status={overview.ingestion}
                onChange={(ingestion) =>
                  setOverview((prev) =>
                    prev
                      ? {
                          ...prev,
                          ingestion,
                          disk_pressure: prev.disk_pressure
                            ? { ...prev.disk_pressure, ingestion_paused: ingestion.paused }
                            : prev.disk_pressure,
                        }
                      : prev,
                  )
                }
              />
            )}
            {overview?.disk_pressure && (
              <DiskPressurePanel status={overview.disk_pressure} showIngestion={!overview.ingestion} />
            )}

            {overview?.clickhouse ? (
              <>
                <EventStoreStats stats={overview.clickhouse} />
                <RetentionPanel
                  stats={overview.clickhouse}
                  diskDays={overview.disk_pressure?.estimated_retention_days ?? null}
                  onSaved={(days) =>
                    setOverview((prev) =>
                      prev?.clickhouse
                        ? {
                            ...prev,
                            clickhouse: {
                              ...prev.clickhouse,
                              ttl_days: days,
                              effective_retention_days: days,
                              engine_retention_days: days,
                              pending_retention_days: null,
                              retention_sync_status: 'synced',
                              retention_source: 'ui',
                            },
                          }
                        : prev,
                    )
                  }
                  onUpdated={(res) =>
                    setOverview((prev) => {
                      if (!prev?.clickhouse) return prev;
                      const isPending = res.sync_status === 'pending_engine_apply';
                      const engineDays =
                        res.engine_retention_days !== undefined
                          ? res.engine_retention_days
                          : isPending
                            ? prev.clickhouse.engine_retention_days ?? prev.clickhouse.ttl_days
                            : res.retention_days;
                      return {
                        ...prev,
                        clickhouse: {
                          ...prev.clickhouse,
                          ttl_days: isPending ? engineDays : res.retention_days,
                          effective_retention_days: isPending ? engineDays : res.retention_days,
                          engine_retention_days: engineDays,
                          pending_retention_days: isPending
                            ? res.pending_retention_days ?? res.retention_days
                            : null,
                          retention_sync_status: res.sync_status ?? 'synced',
                          retention_source: isPending
                            ? prev.clickhouse.retention_source ?? 'deployment'
                            : 'ui',
                        },
                      };
                    })
                  }
                />
                {/* Enterprise + licensed only: the open stub renders nothing (NAN-2356 gate). */}
                {capabilities.storageTiering && <StorageTieringPanel />}
                <HelperNote
                  title="How retention works"
                  body={
                    <>
                      nano deletes each whole day of events once it is older than the retention window, including in
                      cold storage. If the disk fills up without a cold tier, the oldest days are dropped first.{' '}
                      <a
                        href={DOCS_PAGES.storage}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="text-primary hover:underline"
                      >
                        Storage docs
                      </a>
                    </>
                  }
                />
              </>
            ) : overview?.clickhouse_enabled ? (
              <HelperNote
                title="No log data yet"
                body="No OCSF logs ingested yet."
              />
            ) : (
              <HelperNote
                title="nano/spool not configured"
                body="OCSF event storage is not enabled for this deployment."
              />
            )}
            {overview?.postgres && (
              <div
                className="flex flex-wrap items-baseline gap-x-6 gap-y-1 pt-4 border-t border-border/60 text-[12px]"
                data-testid="metadata-db-size"
              >
                <div className="flex items-baseline gap-2 min-w-0">
                  <span className="text-[12.5px] font-medium text-foreground">
                    <Term id="metadata-storage">Metadata</Term> database size
                  </span>
                  <span className="text-[11px] text-muted-foreground truncate">
                    Rules, alerts, dashboards, and settings (<Term id="postgresql">PostgreSQL</Term>)
                  </span>
                </div>
                <span className="font-mono text-[12px] font-medium text-foreground tabular-nums shrink-0">
                  {overview.postgres.total_size_pretty}
                </span>
              </div>
            )}
            </div>
          </div>
        )}
    </div>
  );
}

function HelperNote({ title, body }: { title: string; body: ReactNode }) {
  return (
    <div className="min-w-0">
      <p className="text-[12.5px] font-medium text-foreground">{title}</p>
      <p className="text-[12px] text-muted-foreground mt-0.5 leading-relaxed">{body}</p>
    </div>
  );
}

const MIN_RETENTION_DAYS = 1;
const MAX_RETENTION_DAYS = 3650;
/** Below this, the installer refuses a disk (NAN-5449); the UI warns. */
const SHORT_RETENTION_DAYS = 7;

/** NAN-5449: the event retention (ClickHouse/nanostore TTL) and the control that sets it. */
export function RetentionPanel({
  stats,
  diskDays,
  onSaved,
  onUpdated,
}: {
  stats: ClickHouseStorageStats;
  diskDays: number | null;
  onSaved: (days: number) => void;
  onUpdated?: (res: UpdateClickHouseRetentionResponse) => void;
}) {
  const { toast } = useToast();
  const { hasPermission } = useAuth();
  const canEdit = hasPermission('settings:retention');
  const current = stats.effective_retention_days ?? stats.ttl_days;
  const pendingDays =
    stats.retention_sync_status === 'pending_engine_apply' ? (stats.pending_retention_days ?? null) : null;
  const [value, setValue] = useState(
    pendingDays != null ? String(pendingDays) : current != null ? String(current) : '',
  );
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    setValue(pendingDays != null ? String(pendingDays) : current != null ? String(current) : '');
  }, [current, pendingDays]);

  const parsed = /^\d+$/.test(value.trim()) ? Number(value.trim()) : NaN;
  const valid = Number.isInteger(parsed) && parsed >= MIN_RETENTION_DAYS && parsed <= MAX_RETENTION_DAYS;
  const changed = valid && parsed !== (pendingDays ?? current);
  // Unknown current TTL: the new value may be a reduction, so confirm too.
  const reducing = changed && (current == null || parsed < current);

  const save = async () => {
    setBusy(true);
    try {
      const res = await api.updateClickHouseRetention(parsed);
      const isPending = res?.sync_status === 'pending_engine_apply';
      if (onUpdated) {
        onUpdated(res);
      } else if (!isPending) {
        onSaved(parsed);
      }
      if (isPending) {
        toast({
          title: 'Retention saved (pending engine apply)',
          description:
            res.message ||
            `Requested ${parsed} days saved; active engine currently enforces ${
              res.engine_retention_days != null ? `${res.engine_retention_days} days` : 'no configured TTL'
            }.`,
        });
      } else {
        toast({
          title: 'Retention updated',
          description: res?.message || `Events are kept for ${parsed} days.`,
        });
      }
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Request failed';
      toast({ title: 'Error', description: message, variant: 'destructive' });
    } finally {
      setBusy(false);
      setConfirmOpen(false);
    }
  };

  const sourceLabel =
    stats.retention_source === 'deployment'
      ? `set by deployment (${stats.deployment_retention_days ?? current} days)`
      : stats.retention_source === 'ui'
        ? 'set in Settings'
        : 'shipped default';

  return (
    <section className="space-y-2 pb-4 border-b border-border/60" aria-label="Event retention">
      <div className="flex items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="min-w-0">
            <p className="text-[12.5px] font-medium text-foreground">
              <Term id="event-retention">Event retention</Term>{' '}
              <span className="font-mono" data-testid="retention-current">
                {current != null ? `${current} days` : 'unknown'}
              </span>
            </p>
            <p className="text-[11.5px] text-muted-foreground mt-0.5 truncate first-letter:uppercase">
              {sourceLabel}
              {diskDays != null && current != null && diskDays < current
                ? `, disk holds ~${Math.floor(diskDays)} days at the current rate`
                : ''}
            </p>
          </div>
        </div>
        {canEdit && (
          <form
            className="flex items-center gap-1.5 shrink-0"
            onSubmit={(e) => {
              e.preventDefault();
              if (!changed || busy) return;
              if (reducing) setConfirmOpen(true);
              else void save();
            }}
          >
            <Input
              aria-label="Retention in days"
              inputMode="numeric"
              value={value}
              onChange={(e) => setValue(e.target.value)}
              className="h-8 w-20 font-mono text-[12px] tabular-nums"
            />
            <span className="text-[11.5px] text-muted-foreground">days</span>
            <Button type="submit" size="sm" variant="outline" className="h-8 text-[12px]" disabled={!changed || busy}>
              Save
            </Button>
          </form>
        )}
      </div>
      {pendingDays != null && (
        <p
          className="text-[11.5px] text-warning leading-relaxed"
          data-testid="retention-pending-notice"
        >
          Pending engine apply: requested <span className="font-mono">{pendingDays} days</span> saved,
          while the active storage engine currently enforces{' '}
          <span className="font-mono">{current != null ? `${current} days` : 'no configured TTL'}</span>.
        </p>
      )}
      {value.trim() !== '' && !valid && (
        <p className="text-[11.5px] text-destructive">
          Enter a whole number of days, {MIN_RETENTION_DAYS}-{MAX_RETENTION_DAYS}.
        </p>
      )}
      {valid && parsed < SHORT_RETENTION_DAYS && (
        <p className="text-[11.5px] text-warning">
          Under {SHORT_RETENTION_DAYS} days leaves little history for investigations and detection tuning.
        </p>
      )}
      <ConfirmDialog
        open={confirmOpen}
        onOpenChange={(open) => !open && setConfirmOpen(false)}
        title={`Reduce retention to ${valid ? parsed : ''} days?`}
        description={
          <>
            {current == null && 'The current retention could not be read, so this may shorten it. '}
            Events older than{' '}
            <span className="text-foreground font-medium font-mono">{valid ? parsed : ''} days</span> are deleted in
            the background, including the audit trail stored in the event table. Whole days that are past the new
            limit go first, usually within minutes. Events are stored in blocks, and a block that also holds newer events is
            kept until all of its events are past the limit, so some older events can stay visible for up to a day.
            This cannot be undone.
          </>
        }
        confirmLabel="Reduce retention"
        variant="danger"
        loading={busy}
        onConfirm={() => void save()}
      />
    </section>
  );
}

function EventStoreStats({ stats }: { stats: ClickHouseStorageStats }) {
  const hasDetailedStats = stats.total_size_bytes > 0 || stats.parts_count > 0;
  const cells: StatCell[] = [
    {
      label: 'Total size',
      value: stats.total_size_pretty,
      sub: hasDetailedStats ? `${stats.compression_ratio.toFixed(1)}× compression` : null,
    },
    {
      label: 'Total logs',
      value: stats.row_count.toLocaleString(),
    },
    {
      label: 'Segments',
      value: hasDetailedStats ? stats.parts_count.toLocaleString() : '-',
      sub: hasDetailedStats
        ? `${stats.partition_count.toLocaleString()} UTC ${stats.partition_count === 1 ? 'day' : 'days'}`
        : null,
    },
    {
      label: 'Date range',
      value: formatUTC(stats.oldest_log),
      sub: `to ${formatUTC(stats.newest_log)}`,
    },
  ];
  return <StatGrid cells={cells} />;
}

export function formatStorageBytesBinary(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const KiB = 1024;
  const MiB = KiB * 1024;
  const GiB = MiB * 1024;
  const TiB = GiB * 1024;
  if (bytes >= TiB) return `${(bytes / TiB).toFixed(1)} TiB`;
  if (bytes >= GiB) return `${(bytes / GiB).toFixed(1)} GiB`;
  if (bytes >= MiB) return `${(bytes / MiB).toFixed(1)} MiB`;
  if (bytes >= KiB) return `${(bytes / KiB).toFixed(1)} KiB`;
  return `${Math.round(bytes)} B`;
}

function DiskPressurePanel({
  status,
  showIngestion,
}: {
  status: DiskPressureStatus;
  /** Only when the ingestion panel, which owns that fact, is not on the page. */
  showIngestion: boolean;
}) {
  const formatBytes = formatStorageBytesBinary;

  const usagePct = (status.usage_fraction * 100).toFixed(1);

  const levelConfig: Record<string, { tone: StatusTone; bar: string; label: string }> = {
    normal: { tone: 'success', bar: 'bg-success', label: 'Normal' },
    elevated: { tone: 'warning', bar: 'bg-warning', label: 'Elevated' },
    critical: { tone: 'warning', bar: 'bg-warning', label: 'Critical' },
    emergency: { tone: 'danger', bar: 'bg-destructive', label: 'Emergency' },
  };
  const level = levelConfig[status.level] ?? levelConfig.normal;
  const clampPct = (fraction: number) => Math.max(0, Math.min(100, fraction * 100));
  const lowPos = clampPct(status.low_watermark);
  const highPos = clampPct(status.high_watermark);
  const criticalPos = clampPct(status.critical_threshold);
  const lowLabel = (status.low_watermark * 100).toFixed(0);
  const highLabel = (status.high_watermark * 100).toFixed(0);
  const criticalLabel = (status.critical_threshold * 100).toFixed(0);

  return (
    <section className="space-y-3 pb-4 border-b border-border/60">
      {/* Header row */}
      <div className="min-w-0">
        <div className="flex items-center gap-3">
          <p className="text-[12.5px] font-medium text-foreground"><Term id="disk-pressure">Disk pressure</Term></p>
          <StatusText tone={level.tone}>{level.label}</StatusText>
        </div>
        <p className="font-mono text-[11.5px] text-muted-foreground mt-0.5">
          {formatBytes(status.used_bytes)} of {formatBytes(status.total_bytes)} used ({usagePct}%)
        </p>
      </div>

      {/* Usage bar with accurately positioned watermark ticks + non-colliding legend (UI-025) */}
      <div>
        <div className="relative">
          <div className="w-full h-2 rounded-full bg-muted overflow-hidden">
            <div
              className={`h-full rounded-full transition-all ${level.bar}`}
              style={{ width: `${clampPct(status.usage_fraction)}%` }}
            />
          </div>
          <div
            data-testid="disk-tick-low"
            title={`Low watermark (${lowLabel}%)`}
            className="absolute top-0 h-2 w-px bg-foreground/45"
            style={{ left: `${lowPos}%` }}
          />
          <div
            data-testid="disk-tick-high"
            title={`High watermark (${highLabel}%)`}
            className="absolute top-0 h-2 w-px bg-warning/80"
            style={{ left: `${highPos}%` }}
          />
          <div
            data-testid="disk-tick-critical"
            title={`Critical threshold (${criticalLabel}%)`}
            className="absolute top-0 h-2 w-px bg-destructive/80"
            style={{ left: `${criticalPos}%` }}
          />
        </div>
        <div
          className="flex items-center justify-between gap-2 mt-1.5 font-mono text-[11px] text-muted-foreground tabular-nums"
          data-testid="disk-thresholds-legend"
        >
          <span>0%</span>
          <span className="flex flex-wrap items-center justify-end gap-x-4 gap-y-0.5">
            <span className="inline-flex items-center gap-1">
              <span className="w-1.5 h-1.5 rounded-full bg-foreground/45" aria-hidden="true" />
              low {lowLabel}%
            </span>
            <span className="inline-flex items-center gap-1">
              <span className="w-1.5 h-1.5 rounded-full bg-warning" aria-hidden="true" />
              high {highLabel}%
            </span>
            <span className="inline-flex items-center gap-1">
              <span className="w-1.5 h-1.5 rounded-full bg-destructive" aria-hidden="true" />
              critical {criticalLabel}%
            </span>
          </span>
        </div>
      </div>

      {/* Stats row */}
      <StatStrip>
        <Stat
          label="Est. retention"
          value={
            status.estimated_retention_days != null
              ? status.estimated_retention_days > 3650
                ? '10+ years'
                : status.estimated_retention_days > 365
                  ? `${(status.estimated_retention_days / 365).toFixed(1)} years`
                  : `${status.estimated_retention_days.toFixed(0)} days`
              : '-'
          }
        />
        <Stat label="Segments dropped" value={String(status.partitions_dropped)} />
        {showIngestion && (
          <Stat
            label="Ingestion"
            value={status.ingestion_paused ? 'Paused' : 'Active'}
            valueClassName={status.ingestion_paused ? 'text-destructive' : undefined}
          />
        )}
      </StatStrip>
    </section>
  );
}

/** NAN-5217: the cluster-wide ingestion pause, its provenance and the admin control. */
function IngestionPausePanel({
  status,
  onChange,
}: {
  status: IngestionPauseStatus;
  onChange: (status: IngestionPauseStatus) => void;
}) {
  const { toast } = useToast();
  const [confirm, setConfirm] = useState<'pause' | 'resume' | null>(null);
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);

  const run = async (action: 'pause' | 'resume') => {
    setBusy(true);
    try {
      const next =
        action === 'pause' ? await api.pauseIngestion(reason.trim()) : await api.resumeIngestion();
      onChange(next);
      setReason('');
      toast({ title: action === 'pause' ? 'Ingestion paused' : 'Ingestion resumed' });
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Request failed';
      toast({ title: 'Error', description: message, variant: 'destructive' });
    } finally {
      setBusy(false);
      setConfirm(null);
    }
  };

  const sourceLabel =
    status.source === 'manual'
      ? 'manual'
      : status.source === 'disk_pressure' || status.paused
        ? 'automatic (disk pressure)'
        : null;
  const guardLabel: Record<IngestionPauseStatus['clickhouse_guard'], string> = {
    applied: 'nano/spool refusing ingest writes',
    absent: status.paused ? 'nano/spool guard pending' : 'nano/spool accepting ingest writes',
    unknown: 'nano/spool guard state unknown',
  };

  return (
    <section className="space-y-2 pb-4 border-b border-border/60">
      <div className="flex items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="min-w-0">
            <p className="text-[12.5px] font-medium text-foreground">
              Ingestion{' '}
              <StatusText tone={status.paused ? 'danger' : 'success'} className="ml-2">
                {status.paused ? 'Paused' : 'Active'}
              </StatusText>
            </p>
            <p className="text-[11.5px] text-muted-foreground mt-0.5 truncate first-letter:uppercase">
              {status.paused
                ? [
                    sourceLabel,
                    status.paused_at ? `since ${formatUTC(status.paused_at)}` : null,
                    guardLabel[status.clickhouse_guard],
                  ]
                    .filter(Boolean)
                    .join(', ')
                : `auto-pause at emergency disk level: ${status.auto_pause_enabled ? 'on' : 'off'}, ${guardLabel[status.clickhouse_guard]}`}
            </p>
            {status.paused && status.reason && (
              <p className="text-[11.5px] text-muted-foreground mt-0.5 truncate">{status.reason}</p>
            )}
          </div>
        </div>
        {status.paused ? (
          <Button
            size="sm"
            variant="outline"
            className="h-8 text-[12px] shrink-0"
            disabled={busy}
            onClick={() => setConfirm('resume')}
          >
            <PlayCircle className="w-3.5 h-3.5 mr-1" />
            Resume ingestion
          </Button>
        ) : (
          <Button
            size="sm"
            variant="outline"
            className="h-8 text-[12px] shrink-0"
            disabled={busy}
            onClick={() => setConfirm('pause')}
          >
            <PauseCircle className="w-3.5 h-3.5 mr-1" />
            Pause ingestion
          </Button>
        )}
      </div>

      <ConfirmDialog
        open={confirm === 'pause'}
        onOpenChange={(open) => !open && setConfirm(null)}
        title="Pause ingestion?"
        description={
          <>
            nano stops taking in events within seconds. Senders are told to retry later and keep their data,
            and pull feeds stop pulling. Nothing is stored until you resume.
          </>
        }
        confirmLabel="Pause ingestion"
        variant="danger"
        loading={busy}
        onConfirm={() => run('pause')}
      >
        <Input
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          placeholder="Reason (shown here and in the audit log)"
          maxLength={500}
          className="h-8 text-[12px]"
        />
      </ConfirmDialog>
      <ConfirmDialog
        open={confirm === 'resume'}
        onOpenChange={(open) => !open && setConfirm(null)}
        title="Resume ingestion?"
        description={
          status.source === 'manual'
            ? 'Senders resend the events they held back, and nano stores them.'
            : 'nano paused intake because the disk was almost full. If it is still that full, intake pauses again at the next check.'
        }
        confirmLabel="Resume ingestion"
        loading={busy}
        onConfirm={() => run('resume')}
      />
    </section>
  );
}

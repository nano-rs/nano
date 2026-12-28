// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * NAN-5204: "Last backup" card on the Settings landing (open core).
 *
 * Reads `GET /api/system/backup-status` (`settings:system`), fed by the
 * optional nano-backup sidecar. Shares the banner's query key so both read
 * one cached response.
 */

import type { ReactNode } from 'react';
import { useQuery } from '@tanstack/react-query';
import { api } from '@/lib/api';
import type { BackupStatusResponse } from '@/lib/api/system-health';
import { StatusText, type StatusTone } from '@/components/ui/status-text';
import { formatBytes, formatRelativeCompact, formatUTCCompact } from '@/lib/date-utils';
import { AUTOMATIC_BACKUPS_DOCS_URL, BACKUP_STATUS_QUERY_KEY } from '@/lib/backup-status';
import { Term } from '@/components/ui/term';
import { useDeploymentFlags } from '@/hooks/use-air-gap';
import { useTier } from '@/hooks/use-tier';
import { isHostedHttpsOnlyIngest } from '@/lib/hosted-ingest';

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex items-baseline gap-3 py-1.5 min-h-[26px]">
      <span className="w-[92px] shrink-0 text-[11px] text-muted-foreground">{label}</span>
      <span className="min-w-0 flex-1 text-[12px] text-foreground">{children}</span>
    </div>
  );
}

function When({ at }: { at: string | null }) {
  if (!at) return <span className="text-muted-foreground">never</span>;
  return (
    <span className="font-mono text-[11px] tabular-nums" title={at}>
      {formatUTCCompact(at)}
      <span className="ml-2 text-muted-foreground">{formatRelativeCompact(at)}</span>
    </span>
  );
}

function StateBadge({ status }: { status: BackupStatusResponse }) {
  const [label, tone]: [string, StatusTone] = !status.enabled
    ? ['Disabled', 'neutral']
    : status.stale
      ? ['Stale', 'warning']
      : status.last_outcome === 'failure'
        ? ['Last run failed', 'danger']
        : status.last_outcome === 'partial'
          ? ['Last run partial', 'warning']
          : ['Enabled', 'success'];
  return <StatusText tone={tone}>{label}</StatusText>;
}

function BackupDetails({ status }: { status: BackupStatusResponse }) {
  return (
    <div className="divide-y divide-border/60">
      <Row label="Destination">
        <span className="font-mono text-[11px] break-all">
          {status.destination_kind ? `${status.destination_kind}: ` : ''}{status.destination ?? '-'}
        </span>
      </Row>
      <Row label="Schedule">
        <span className="font-mono text-[11px]">
          daily {status.schedule ?? '-'}, keep {status.keep ?? '-'}
        </span>
      </Row>
      <Row label="Scope">
        {status.clickhouse_data === 'included'
          ? 'Settings, rules, alerts and users, plus events'
          : 'Settings, rules, alerts and users (no events)'}
      </Row>
      <Row label="Last success">
        <When at={status.last_success_at} />
        {status.last_success_size_bytes !== null && (
          <span className="ml-2 font-mono text-[11px] text-muted-foreground">{formatBytes(status.last_success_size_bytes)}</span>
        )}
        {status.last_success_backup_id && (
          <div className="font-mono text-[11px] text-muted-foreground truncate" title={status.last_success_backup_id}>
            {status.last_success_backup_id}
          </div>
        )}
      </Row>
      {status.last_failure_at && (
        <Row label={status.last_outcome === 'partial' ? 'Last warning' : 'Last failure'}>
          <When at={status.last_failure_at} />
          {(status.consecutive_failures ?? 0) > 0 && (
            <span className="ml-2 font-mono text-[11px] text-destructive">{status.consecutive_failures} in a row</span>
          )}
          {status.last_failure_error && (
            <div className="font-mono text-[11px] text-muted-foreground break-words line-clamp-3" title={status.last_failure_error}>
              {status.last_failure_error}
            </div>
          )}
        </Row>
      )}
      {status.enabled && (
        <Row label="Next run">
          {status.next_run_at
            ? <span className="font-mono text-[11px] tabular-nums">{formatUTCCompact(status.next_run_at)}</span>
            : <span className="text-muted-foreground">-</span>}
        </Row>
      )}
    </div>
  );
}

export function LastBackupCard() {
  const { managed } = useDeploymentFlags();
  const { entitlement } = useTier();
  const isHosted =
    managed === true ||
    isHostedHttpsOnlyIngest() ||
    entitlement.operator === 'hosted';
  const { data: status, isLoading, isError } = useQuery({
    queryKey: BACKUP_STATUS_QUERY_KEY,
    queryFn: () => api.systemHealth.getBackupStatus(),
    staleTime: 5 * 60_000,
    retry: false,
  });

  return (
    <div>
      <div className="flex items-center gap-2 border-b border-border pb-1.5">
        <h2 className="text-[12.5px] font-semibold text-foreground">Last <Term id="backup">backup</Term></h2>
        {status?.configured && <StateBadge status={status} />}
        {!isHosted && (
          <a
            href={AUTOMATIC_BACKUPS_DOCS_URL}
            target="_blank"
            rel="noopener noreferrer"
            className="ml-auto text-[11.5px] text-muted-foreground hover:text-foreground hover:underline"
          >
            Docs
          </a>
        )}
      </div>
      <div>
        {isLoading && <div className="py-3 text-[12px] text-muted-foreground">Loading…</div>}
        {isError && <div className="py-3 text-[12px] text-muted-foreground">Backup status unavailable.</div>}
        {status && !status.configured && (
          <div className="py-3 text-[12px] text-muted-foreground leading-snug">
            {isHosted ? (
              'Backups are managed by the nano platform. Contact support for backup schedule or restore requests.'
            ) : (
              <>
                Automatic backups are off. Set them up with{' '}
                <code className="font-mono text-[11px] text-foreground">scripts/nano backup-schedule --configure</code>.
              </>
            )}
          </div>
        )}
        {status?.configured && <BackupDetails status={status} />}
      </div>
    </div>
  );
}

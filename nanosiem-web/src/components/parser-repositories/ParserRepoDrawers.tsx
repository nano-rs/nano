// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-526 — slide-over drawers for the redesigned Parser Repositories page.
//   • SyncHistoryDrawer — single "last sync" entry until a backend history
//     endpoint exists. Mirrors NAN-505's RuleRepositories drawer.
//
// Bulk import remains in `BatchImportParsersModal.tsx` (already wired to the
// per-parser ingestion-method picker that the legacy page used). The new
// toolbar opens that modal directly.

import { RefreshCw } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { DetailSheet } from '@/components/ui/detail-sheet';
import { Notice } from '@/components/ui/notice';
import { StatusText } from '@/components/ui/status-text';
import { cn } from '@/lib/utils';
import type { ParserRepoView } from './helpers';

// Sync history: a single "last sync" entry until backend history lands.

interface SyncHistoryProps {
  open: boolean;
  onClose: () => void;
  repo: ParserRepoView | null;
  syncing: boolean;
  canSync?: boolean;
  onSyncNow: (id: string) => void;
}

export function SyncHistoryDrawer({
  open,
  onClose,
  repo,
  syncing,
  canSync = true,
  onSyncNow,
}: SyncHistoryProps) {
  if (!repo) return null;
  const lastError = repo.raw.last_sync_error;
  const { result } = repo.lastSync;
  return (
    <DetailSheet
      open={open}
      onOpenChange={(next) => !next && onClose()}
      size="sm"
      title="Last sync details"
      description={
        repo.autoSync !== 'off'
          ? `Next auto-sync in ${repo.nextSync.in} (${repo.nextSync.cadence})`
          : 'Auto-sync disabled'
      }
      meta={repo.slug}
      footer={
        canSync ? (
          <Button
            type="button"
            size="sm"
            onClick={() => onSyncNow(repo.id)}
            disabled={syncing}
            className="h-8 gap-1.5 text-[12px]"
          >
            <RefreshCw className={cn('h-3.5 w-3.5', syncing && 'animate-spin')} strokeWidth={1.5} />
            {syncing ? 'Syncing' : 'Sync now'}
          </Button>
        ) : undefined
      }
    >
      <h3 className="mb-2 text-[12.5px] font-semibold text-foreground">Last sync</h3>
      {repo.lastSync.ts ? (
        <div className="space-y-2">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11.5px] text-muted-foreground">
            <StatusText
              tone={result === 'failed' ? 'danger' : result === 'pending' ? 'warning' : 'success'}
              className="text-[12px]"
            >
              {result === 'failed'
                ? 'Sync failed'
                : result === 'pending'
                  ? 'Sync in progress'
                  : 'Sync complete'}
            </StatusText>
            <span>{repo.lastSync.relative}</span>
            <span className="font-mono">{repo.lastCommit.sha}</span>
            <span className="tabular-nums">{repo.total} parsers</span>
          </div>
          {lastError && (
            <Notice tone="danger">
              <span className="font-mono text-[11.5px] [overflow-wrap:anywhere]">{lastError}</span>
            </Notice>
          )}
        </div>
      ) : (
        <p className="text-[12px] text-muted-foreground">
          Not synced yet.{canSync && ' Click Sync now.'}
        </p>
      )}
    </DetailSheet>
  );
}

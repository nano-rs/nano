// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-6165: inline repository header bar + 4 borderless typographic stats for
// /rules/repositories. Keeps the exported `RepoSidebar` name and prop contract
// for backward compatibility with write-control gating tests.

import { Clock, FolderTree, GitBranch, RefreshCw } from 'lucide-react';
import { SiGithub } from '@icons-pack/react-simple-icons';
import { cn } from '@/lib/utils';
import type { RepoView } from './helpers';

interface SidebarProps {
  repos: RepoView[];
  activeRepoId: string | null;
  onActivate: (id: string) => void;
  /** Omitted without `rule_repositories:sync` (NAN-5709): no Sync button. */
  onSyncNow?: (id: string) => void;
  onOpenHistory: (id: string) => void;
  /** Omitted without `rule_repositories:manage` + `:sync` (NAN-5709). */
  onConfigureFolders?: (id: string) => void;
  syncingId: string | null;
}

export function RepoSidebar({
  repos,
  activeRepoId,
  onActivate,
  onSyncNow,
  onOpenHistory,
  onConfigureFolders,
  syncingId,
}: SidebarProps) {
  const activeRepo = repos.find((r) => r.id === activeRepoId) ?? repos[0] ?? null;
  if (!activeRepo) return null;

  const isSyncing =
    syncingId === activeRepo.id || activeRepo.raw.last_sync_status === 'syncing';
  const syncFailed = activeRepo.lastSync.result === 'failed';
  const hasCommit = Boolean(activeRepo.lastCommit.sha && activeRepo.lastCommit.sha !== '-');
  const updatesCount = activeRepo.counts.needsUpdate;
  const removedCount = activeRepo.counts.deleted;

  const cadenceText =
    activeRepo.autoSync !== 'off'
      ? activeRepo.nextSync.in && activeRepo.nextSync.in !== '-'
        ? `next in ${activeRepo.nextSync.in} (${activeRepo.nextSync.cadence})`
        : activeRepo.nextSync.cadence
      : 'manual sync';

  return (
    <section aria-label="Active repository" className="mt-5">
      {/* Multi-repository switcher pills (shown only when multiple repos exist) */}
      {repos.length > 1 && (
        <div
          role="tablist"
          aria-label="Rule repositories"
          className="mb-3 flex flex-wrap items-center gap-1.5"
        >
          {repos.map((r) => {
            const active = r.id === activeRepo.id;
            const slug = r.org ? `${r.org}/${r.name}` : r.name;
            return (
              <button
                key={r.id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => onActivate(r.id)}
                className={cn(
                  'h-8 px-2.5 rounded-md text-[13px] transition-colors inline-flex items-center gap-1.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                  active
                    ? 'bg-muted font-medium text-foreground'
                    : 'text-muted-foreground hover:bg-muted/50 hover:text-foreground',
                )}
              >
                <SiGithub className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                <span className="font-mono text-[12.5px]">{slug}</span>
                <span className="font-mono text-[11.5px] text-muted-foreground">{r.branch}</span>
              </button>
            );
          })}
        </div>
      )}

      {/* Active repository identity + sync status + actions */}
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2.5 pb-4 border-b border-border">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 min-w-0">
          <div className="inline-flex items-center gap-2 min-w-0">
            <SiGithub className="w-4 h-4 text-muted-foreground shrink-0" aria-hidden="true" />
            <span className="font-mono text-[13px] font-medium text-foreground truncate">
              {activeRepo.org ? (
                <>
                  <span className="text-muted-foreground font-normal">{activeRepo.org} / </span>
                  {activeRepo.name}
                </>
              ) : (
                activeRepo.name
              )}
            </span>
          </div>

          <span className="inline-flex items-center gap-1.5 font-mono text-[12px] text-muted-foreground">
            <GitBranch className="w-3.5 h-3.5 shrink-0" strokeWidth={1.5} aria-hidden="true" />
            <span>{activeRepo.branch}</span>
            {hasCommit && <span className="text-muted-foreground/80">{activeRepo.lastCommit.sha}</span>}
          </span>

          <span className="inline-flex items-center gap-1.5 text-[12.5px] text-muted-foreground">
            <span
              aria-hidden="true"
              className={cn(
                'w-1.5 h-1.5 rounded-full shrink-0',
                syncFailed
                  ? 'bg-destructive'
                  : activeRepo.lastSync.result === 'ok'
                    ? 'bg-success'
                    : 'bg-muted-foreground/60',
              )}
            />
            <span className={cn(syncFailed && 'text-destructive')}>
              {syncFailed ? 'Sync failed' : `Synced ${activeRepo.lastSync.relative}`}
            </span>
          </span>

          <span className="text-[12.5px] text-muted-foreground">{cadenceText}</span>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {onConfigureFolders && (
            <button
              type="button"
              onClick={() => onConfigureFolders(activeRepo.id)}
              aria-label="Configure folders"
              className="h-8 px-2.5 rounded-md text-[13px] text-fg-2 hover:text-foreground hover:bg-muted/50 inline-flex items-center gap-1.5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              <FolderTree className="w-3.5 h-3.5" strokeWidth={1.5} aria-hidden="true" />
              Configure folders
            </button>
          )}
          <button
            type="button"
            onClick={() => onOpenHistory(activeRepo.id)}
            aria-label="Last sync details"
            className="h-8 px-2.5 rounded-md text-[13px] text-fg-2 hover:text-foreground hover:bg-muted/50 inline-flex items-center gap-1.5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <Clock className="w-3.5 h-3.5" strokeWidth={1.5} aria-hidden="true" />
            Last sync
          </button>
          {onSyncNow && (
            <button
              type="button"
              onClick={() => onSyncNow(activeRepo.id)}
              disabled={isSyncing}
              className={cn(
                'h-8 px-3 rounded-md border border-input-border bg-transparent text-[13px] font-medium inline-flex items-center gap-1.5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                isSyncing
                  ? 'text-muted-foreground cursor-not-allowed opacity-60'
                  : 'text-foreground hover:bg-card/60',
              )}
            >
              <RefreshCw
                className={cn('w-3.5 h-3.5', isSyncing && 'animate-spin')}
                strokeWidth={1.5}
                aria-hidden="true"
              />
              {isSyncing ? 'Syncing' : 'Sync'}
            </button>
          )}
        </div>
      </div>

      {/* 4 open borderless typographic stats (visual sibling of RulesStatsStrip) */}
      <div className="mt-4 flex flex-wrap gap-x-8 gap-y-4">
        <div className="flex-1 basis-[180px] min-w-[160px]">
          <div className="flex items-baseline gap-1.5">
            <span className="text-[20px] leading-[26px] font-semibold tabular-nums text-foreground">
              {activeRepo.total.toLocaleString()}
            </span>
            <span className="text-[13px] leading-5 text-foreground">Total</span>
          </div>
          <div className="mt-0.5 text-[12px] leading-4 text-muted-foreground">
            In this repository
          </div>
        </div>

        <div className="flex-1 basis-[180px] min-w-[160px]">
          <div className="flex items-baseline gap-1.5">
            <span className="text-[20px] leading-[26px] font-semibold tabular-nums text-foreground">
              {activeRepo.counts.imported.toLocaleString()}
            </span>
            <span className="text-[13px] leading-5 text-foreground">Imported</span>
          </div>
          <div className="mt-0.5 text-[12px] leading-4 text-muted-foreground">
            In your detection library
          </div>
        </div>

        <div className="flex-1 basis-[180px] min-w-[160px]">
          <div className="flex items-baseline gap-1.5">
            <span
              className={cn(
                'text-[20px] leading-[26px] font-semibold tabular-nums',
                updatesCount > 0 ? 'text-warning' : 'text-foreground',
              )}
            >
              {updatesCount.toLocaleString()}
            </span>
            <span className="text-[13px] leading-5 text-foreground">Updates</span>
          </div>
          <div className="mt-0.5 text-[12px] leading-4 text-muted-foreground">
            {updatesCount > 0 ? 'Upstream changes ready' : 'All up to date'}
          </div>
        </div>

        <div className="flex-1 basis-[180px] min-w-[160px]">
          <div className="flex items-baseline gap-1.5">
            <span
              className={cn(
                'text-[20px] leading-[26px] font-semibold tabular-nums',
                removedCount > 0 ? 'text-destructive' : 'text-foreground',
              )}
            >
              {removedCount.toLocaleString()}
            </span>
            <span className="text-[13px] leading-5 text-foreground">Removed</span>
          </div>
          <div className="mt-0.5 text-[12px] leading-4 text-muted-foreground">
            {removedCount > 0 ? 'Deleted upstream' : 'None removed'}
          </div>
        </div>
      </div>
    </section>
  );
}

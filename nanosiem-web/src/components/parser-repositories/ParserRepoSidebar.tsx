// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-526: repository strip above the parser table (same pattern as
// repositories/RepoSidebar on /rules/repositories). Status counts live in the
// category tabs below it, so they are not repeated here.
// NAN-532: custom-repo connect affordances hidden; only the bundled
// nano-sh/parsers library is supported in the current ship.

import { Clock, GitBranch, RefreshCw, Trash2 } from 'lucide-react';
import { SiGithub } from '@icons-pack/react-simple-icons';
import { cn } from '@/lib/utils';
import { FilterTabs } from '@/components/ui/filter-tabs';
import { StatusText } from '@/components/ui/status-text';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip';
import type { ParserRepoView } from './helpers';

interface SidebarProps {
  repos: ParserRepoView[];
  activeRepoId: string | null;
  onActivate: (id: string) => void;
  onSyncNow: (id: string) => void;
  onOpenHistory: (id: string) => void;
  onDelete: (id: string) => void;
  syncingId: string | null;
  canSync?: boolean;
  canDelete?: boolean;
  airGap?: boolean;
}

const LAST_SYNC_TONE = {
  ok: 'success',
  warn: 'warning',
  pending: 'warning',
  failed: 'danger',
} as const;

const GHOST_BTN =
  'inline-flex h-8 items-center gap-1.5 rounded-md px-2.5 text-[12px] text-muted-foreground transition-colors hover:bg-muted/50 hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring';

export function ParserRepoSidebar({
  repos,
  activeRepoId,
  onActivate,
  onSyncNow,
  onOpenHistory,
  onDelete,
  syncingId,
  canSync = true,
  canDelete = true,
  airGap = false,
}: SidebarProps) {
  const repo = repos.find((r) => r.id === activeRepoId) ?? repos[0];
  if (!repo) return null;
  const syncing = syncingId === repo.id;

  return (
    <section aria-label="Active repository" className="mt-5">
      {repos.length > 1 && (
        <FilterTabs
          aria-label="Repositories"
          className="mb-3"
          value={repo.id}
          onValueChange={onActivate}
          options={repos.map((r) => ({
            value: r.id,
            label: <span className="font-mono">{r.slug}</span>,
            count: r.total,
          }))}
        />
      )}

      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 border-b border-border pb-4">
        <div className="flex min-w-0 flex-wrap items-center gap-x-4 gap-y-1 text-[11.5px] text-muted-foreground">
          <span className="inline-flex min-w-0 items-center gap-2">
            <SiGithub className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span className="truncate font-mono text-[12.5px] font-medium text-foreground">
              {repo.org && <span className="font-normal text-muted-foreground">{repo.org} / </span>}
              {repo.name}
            </span>
          </span>
          {repo.builtin && <span>Built in</span>}
          <span className="inline-flex items-center gap-1.5 font-mono">
            <GitBranch className="h-3.5 w-3.5 shrink-0" strokeWidth={1.5} aria-hidden="true" />
            {repo.branch}
          </span>
          <StatusText tone={repo.lastSync.ts ? LAST_SYNC_TONE[repo.lastSync.result] : 'neutral'}>
            {repo.lastSync.result === 'failed'
              ? `Sync failed ${repo.lastSync.relative}`
              : repo.lastSync.ts
                ? `Synced ${repo.lastSync.relative}`
                : 'Not synced yet'}
          </StatusText>
          {repo.autoSync !== 'off' ? (
            <span>
              Next in {repo.nextSync.in} ({repo.nextSync.cadence})
            </span>
          ) : (
            <span>Manual sync</span>
          )}
          <span>{airGap ? 'Air-gapped, offline' : 'Registry online'}</span>
        </div>

        <div className="ml-auto flex shrink-0 flex-wrap items-center gap-1">
          <button type="button" onClick={() => onOpenHistory(repo.id)} aria-label="Last sync details" className={GHOST_BTN}>
            <Clock className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
            Last sync
          </button>
          {canDelete && (
            <Tooltip>
              <TooltipTrigger asChild>
                <button
                  type="button"
                  onClick={() => onDelete(repo.id)}
                  className={cn(GHOST_BTN, 'w-8 justify-center px-0 hover:text-destructive')}
                  aria-label="Remove repository"
                >
                  <Trash2 className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
                </button>
              </TooltipTrigger>
              <TooltipContent>Remove repository</TooltipContent>
            </Tooltip>
          )}
          {canSync && (
            <button
              type="button"
              onClick={() => onSyncNow(repo.id)}
              disabled={syncing}
              className="inline-flex h-8 items-center gap-1.5 rounded-md border border-border px-3 text-[12px] font-medium text-foreground transition-colors hover:bg-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-60"
            >
              <RefreshCw
                className={cn('h-3.5 w-3.5', syncing && 'animate-spin')}
                strokeWidth={1.5}
                aria-hidden="true"
              />
              {syncing ? 'Syncing' : 'Sync'}
            </button>
          )}
        </div>
      </div>
    </section>
  );
}

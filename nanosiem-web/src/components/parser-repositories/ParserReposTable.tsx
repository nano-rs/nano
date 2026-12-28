// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-526: page header, bulk selection bar, table, row, and per-row action.

import type { ReactNode } from 'react';
import { cn } from '@/lib/utils';
import { BetaBadge } from '@/components/ui/beta-badge';
import { PageHeader } from '@/components/ui/page-header';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip';
import { PermissionAction } from '@/components/repositories/PermissionAction';
import type { ActionAccess } from '@/components/repositories/repository-action-policy';
import { CategoryChip, Chk, StatusChip, TransportChip } from './chips';
import type { RepoParserView } from './helpers';
import { Term } from '@/components/ui/term';

// ------------------------------------------------------------------
// Header strip — title + view toggle + air-gap import slot
// ------------------------------------------------------------------

interface HeaderProps {
  /**
   * Air-gap mode (NAN-1226): offline bundle-sync affordance.
   */
  airgapSlot?: ReactNode;
  /** Optional segmented view switch (e.g. Catalog | etch). */
  viewToggleSlot?: ReactNode;
  /** Optional description override for offline / empty states. */
  description?: ReactNode;
}

export function ReposHeader({
  airgapSlot,
  viewToggleSlot,
  description = 'Browse, import, and sync community and official OCSF parsers from Git repositories.',
}: HeaderProps) {
  return (
    <PageHeader
      title={<Term id="parser-repository">Parser repositories</Term>}
      badge={<BetaBadge />}
      description={description}
      actions={
        viewToggleSlot || airgapSlot ? (
          <>
            {viewToggleSlot}
            {airgapSlot}
          </>
        ) : undefined
      }
    />
  );
}

// ------------------------------------------------------------------
// Inline bulk selection bar (shown only when rows are selected)
// ------------------------------------------------------------------

interface BulkBarProps {
  selectedCount: number;
  totalShown: number;
  onBulkImport: () => void;
  onBulkClear: () => void;
  bulkImportAccess: ActionAccess;
}

export function ReposBulkBar({
  selectedCount,
  totalShown,
  onBulkImport,
  onBulkClear,
  bulkImportAccess,
}: BulkBarProps) {
  const link =
    'min-h-6 rounded-sm font-medium text-primary underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-60';
  return (
    <div
      role="toolbar"
      aria-label="Bulk parser actions"
      className="mt-3 flex min-h-9 flex-wrap items-center gap-x-4 gap-y-1.5 rounded-md bg-muted px-3 py-1 text-[12px]"
    >
      <span className="tabular-nums text-foreground">
        <span className="font-medium">{selectedCount} selected</span>{' '}
        <span className="text-muted-foreground">of {totalShown}</span>
      </span>
      <PermissionAction access={bulkImportAccess}>
        <button type="button" onClick={onBulkImport} disabled={!bulkImportAccess.allowed} className={link}>
          Import {selectedCount}
        </button>
      </PermissionAction>
      <button type="button" onClick={onBulkClear} className={link}>
        Clear
      </button>
    </div>
  );
}

// ------------------------------------------------------------------
// Main parser table
// ------------------------------------------------------------------

interface TableProps {
  parsers: RepoParserView[];
  selected: Set<string>;
  selectedParserId: string | null;
  onToggleSelect: (id: string) => void;
  onToggleSelectAll: (sel: boolean) => void;
  onSelectParser: (id: string) => void;
  onAction: (parser: RepoParserView) => void;
  getActionAccess: (parser: RepoParserView) => ActionAccess;
  /** NAN-974 — current category tab, used for tab-specific empty-state copy. */
  activeCat?: 'all' | 'updated' | 'available' | 'imported' | 'drift' | 'deleted';
}

/** NAN-974 — tab-specific empty-state copy. */
function parserEmptyStateCopy(activeCat: TableProps['activeCat']): { title: string; hint: string } {
  switch (activeCat) {
    case 'updated':
      return { title: 'No upstream updates', hint: 'Your imported parsers match the upstream HEAD.' };
    case 'available':
      return { title: 'Nothing new to import', hint: 'All upstream parsers are already imported.' };
    case 'imported':
      return { title: 'No parsers imported yet', hint: 'Import a parser from the Available tab.' };
    case 'drift':
      return { title: 'No local drift', hint: 'All imported parsers match their upstream version.' };
    case 'deleted':
      return { title: 'No removals tracked', hint: 'No upstream parsers have been removed since the last sync.' };
    default:
      return { title: 'No parsers match these filters', hint: 'Try a different category, or clear your search.' };
  }
}

export function ReposTable({
  parsers,
  selected,
  selectedParserId,
  onToggleSelect,
  onToggleSelectAll,
  onSelectParser,
  onAction,
  getActionAccess,
  activeCat,
}: TableProps) {
  const eligible = parsers.filter((p) => p.status !== 'DELETED' && p.status !== 'IMPORTED');
  const allSel = eligible.length > 0 && eligible.every((p) => selected.has(p.id));
  const someSel = selected.size > 0 && !allSel;
  const empty = parserEmptyStateCopy(activeCat);

  return (
    <div className="w-full overflow-x-auto" style={{ containerType: 'inline-size' }}>
      <table className="w-full text-[12px] tabular-nums" style={{ tableLayout: 'fixed' }}>
        <thead className="border-b border-border">
          <tr className="text-[11.5px] text-muted-foreground">
            <th className="py-2 pl-1 w-[28px]">
              <Chk
                checked={allSel}
                indeterminate={someSel}
                onChange={() => onToggleSelectAll(!allSel)}
                ariaLabel="Select all parsers"
              />
            </th>
            <th className="py-2 pl-1 text-left font-medium w-[96px]">Status</th>
            <th className="py-2 pl-1 text-left font-medium">Parser</th>
            <th className="py-2 pl-1 text-left font-medium w-[78px] @max-[820px]:hidden">Category</th>
            <th className="py-2 pl-1 text-left font-medium w-[74px] @max-[900px]:hidden"><Term id="transport">Transport</Term></th>
            <th className="py-2 pl-1 text-left font-medium w-[74px] @max-[680px]:hidden">Version</th>
            <th className="py-2 pl-1 text-left font-medium w-[100px] @max-[1060px]:hidden">Commit</th>
            <th className="py-2 pl-1 pr-1 w-[80px]" />
          </tr>
        </thead>
        <tbody className="divide-y divide-border/60">
          {parsers.map((p) => (
            <ParserRow
              key={p.id}
              parser={p}
              selected={selected.has(p.id)}
              active={selectedParserId === p.id}
              onToggleSelect={() => onToggleSelect(p.id)}
              onSelect={() => onSelectParser(p.id)}
              onAction={() => onAction(p)}
              actionAccess={getActionAccess(p)}
            />
          ))}
          {parsers.length === 0 && (
            <tr>
              <td colSpan={8} className="py-10 text-left">
                <p className="text-[12.5px] font-medium text-foreground">{empty.title}</p>
                <p className="mt-1 text-[12px] text-muted-foreground">{empty.hint}</p>
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
}

interface RowProps {
  parser: RepoParserView;
  selected: boolean;
  active: boolean;
  onToggleSelect: () => void;
  onSelect: () => void;
  onAction: () => void;
  actionAccess: ActionAccess;
}

function ParserRow({
  parser,
  selected,
  active,
  onToggleSelect,
  onSelect,
  onAction,
  actionAccess,
}: RowProps) {
  const deleted = parser.status === 'DELETED';
  const imported = parser.status === 'IMPORTED';

  return (
    <tr
      onClick={onSelect}
      className={cn(
        'cursor-pointer transition-colors',
        active ? 'bg-muted' : selected ? 'bg-primary/5' : 'hover:bg-card/50',
        deleted && 'opacity-70',
      )}
    >
      <td className="py-2 pl-1" onClick={(e) => e.stopPropagation()}>
        <Chk
          checked={selected}
          onChange={onToggleSelect}
          disabled={deleted || imported}
          ariaLabel={`Select ${parser.name}`}
        />
      </td>
      <td className="py-2 pl-1">
        <StatusChip status={parser.status} />
      </td>
      <td className="py-2 pl-1 pr-3 min-w-0">
        <div className="flex items-center gap-2 min-w-0 flex-wrap">
          <div className="font-mono text-[12.5px] text-foreground truncate">{parser.name}</div>
          {parser.importMode === 'forked' && (
            <span
              className="shrink-0 text-[11px] text-muted-foreground"
              title="Imported as a fork"
            >
              fork
            </span>
          )}
          {parser.importMode === 'linked' && parser.status !== 'AVAILABLE' && (
            <span
              className="shrink-0 text-[11px] text-muted-foreground"
              title="Linked to upstream"
            >
              linked
            </span>
          )}
        </div>
        <div className="text-[11.5px] text-muted-foreground truncate">
          {[parser.vendor, parser.product].filter(Boolean).join(' ')}
          {(parser.vendor || parser.product) && parser.desc && parser.desc !== '-' ? ': ' : ''}
          {parser.desc !== '-' ? parser.desc : ''}
        </div>
        {/* Inline metadata when columns hidden */}
        <div className="hidden @max-[1060px]:flex items-center gap-x-3 gap-y-0.5 flex-wrap mt-1">
          <span className="hidden @max-[820px]:inline-block">
            <CategoryChip cat={parser.category} />
          </span>
          <span className="hidden @max-[900px]:inline-block">
            <TransportChip t={parser.transport} />
          </span>
          <span className="flex items-center gap-3 text-[11px] text-muted-foreground">
            <span className="font-mono">{parser.commit}</span>
            <span>{parser.updated}</span>
          </span>
        </div>
      </td>
      <td className="py-2 pl-1 @max-[820px]:hidden">
        <CategoryChip cat={parser.category} />
      </td>
      <td className="py-2 pl-1 @max-[900px]:hidden">
        <TransportChip t={parser.transport} />
      </td>
      <td className="py-2 pl-1 @max-[680px]:hidden">
        <VersionCell parser={parser} />
      </td>
      <td className="py-2 pl-1 @max-[1060px]:hidden">
        <div className="font-mono text-[11.5px] text-muted-foreground">{parser.commit}</div>
        <div className="text-[11px] text-muted-foreground truncate">{parser.updated}</div>
      </td>
      <td className="py-2 pl-1 pr-3" onClick={(e) => e.stopPropagation()}>
        <RowAction parser={parser} onAction={onAction} access={actionAccess} />
      </td>
    </tr>
  );
}

function VersionCell({ parser }: { parser: RepoParserView }) {
  if (parser.status === 'UPDATED' && parser.upstreamVersion && parser.version) {
    return (
      <span className="font-mono text-[11.5px]">
        <span className="text-muted-foreground line-through mr-1">v{parser.version}</span>
        <span className="text-warning">v{parser.upstreamVersion}</span>
      </span>
    );
  }
  if (parser.status === 'DRIFT' && parser.upstreamVersion) {
    return (
      <span className="font-mono text-[11.5px]">
        <span className="mr-1.5 text-muted-foreground">v{parser.version}</span>
        <span className="text-destructive">v{parser.upstreamVersion}</span>
      </span>
    );
  }
  return (
    <span className="font-mono text-[11.5px] text-foreground/70">
      {parser.version ? `v${parser.version}` : '-'}
    </span>
  );
}

function RowAction({
  parser,
  onAction,
  access,
}: {
  parser: RepoParserView;
  onAction: () => void;
  access: ActionAccess;
}) {
  if (parser.status === 'IMPORTED') {
    return (
      <PermissionAction access={access}>
        <Tooltip>
          <TooltipTrigger asChild>
          <button
            type="button"
            onClick={onAction}
            disabled={!access.allowed}
            className="h-7 px-2.5 rounded-md border border-border hover:bg-muted text-[11.5px] text-foreground/70 disabled:opacity-60 disabled:cursor-not-allowed"
          >
            Open
          </button>
          </TooltipTrigger>
          <TooltipContent>Already imported. Open the log source.</TooltipContent>
        </Tooltip>
      </PermissionAction>
    );
  }
  if (parser.status === 'DELETED') {
    return (
      <PermissionAction access={access}>
        <Tooltip>
          <TooltipTrigger asChild>
          <button
            type="button"
            onClick={onAction}
            disabled={!access.allowed}
            className="h-7 px-2.5 rounded-md border border-destructive/30 text-[11.5px] text-destructive hover:bg-destructive/5 disabled:opacity-60 disabled:cursor-not-allowed"
          >
            Review
          </button>
          </TooltipTrigger>
          <TooltipContent>Review the parser removed upstream</TooltipContent>
        </Tooltip>
      </PermissionAction>
    );
  }
  if (parser.status === 'DRIFT') {
    return (
      <PermissionAction access={access}>
        <Tooltip>
          <TooltipTrigger asChild>
          <button
            type="button"
            onClick={onAction}
            disabled={!access.allowed}
            className="h-7 px-2.5 rounded-md border border-destructive/30 text-[11.5px] text-destructive hover:bg-destructive/10 disabled:opacity-60 disabled:cursor-not-allowed"
          >
            Resolve
          </button>
          </TooltipTrigger>
          <TooltipContent>Your edited copy differs from the repo's latest version. Review the diff to merge changes or keep yours.</TooltipContent>
        </Tooltip>
      </PermissionAction>
    );
  }
  if (parser.status === 'UPDATED') {
    return (
      <PermissionAction access={access}>
        <Tooltip>
          <TooltipTrigger asChild>
          <button
            type="button"
            onClick={onAction}
            disabled={!access.allowed}
            className="h-7 px-2.5 rounded-md border border-warning/30 text-[11.5px] text-warning hover:bg-warning/10 disabled:opacity-60 disabled:cursor-not-allowed"
          >
            Update
          </button>
          </TooltipTrigger>
          <TooltipContent>Update linked copy to latest version</TooltipContent>
        </Tooltip>
      </PermissionAction>
    );
  }
  return (
    <PermissionAction access={access}>
      <Tooltip>
        <TooltipTrigger asChild>
        <button
          type="button"
          onClick={onAction}
          disabled={!access.allowed}
          className="h-7 px-2.5 rounded-md bg-primary text-primary-foreground text-[11.5px] font-medium hover:bg-primary/90 disabled:opacity-60 disabled:cursor-not-allowed"
        >
          Import
        </button>
        </TooltipTrigger>
        <TooltipContent>Import as a draft log source</TooltipContent>
      </Tooltip>
    </PermissionAction>
  );
}

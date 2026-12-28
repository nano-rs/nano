// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-6165: calibrated header, inline bulk bar, and clean 6-column table for
// /rules/repositories.

import type { ReactNode } from 'react';
import { Term } from '@/components/ui/term';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip';
import { cn } from '@/lib/utils';
import { PermissionAction } from './PermissionAction';
import { Chk, SeverityDot, StatusChip } from './chips';
import type { RepoRuleView } from './helpers';
import type { ActionAccess } from './repository-action-policy';

// ------------------------------------------------------------------
// Header: calm title, single-line description, right-aligned actions
// ------------------------------------------------------------------

interface HeaderProps {
  /** Link back to /rules (passed from page so ReposHeader stays router-independent). */
  rulesLinkSlot?: ReactNode;
  /** Air-gap mode (NAN-1226): offline bundle-sync affordance. */
  airgapSlot?: ReactNode;
  /** Detection-as-Code push-target control (NAN-1745). */
  pushTargetsSlot?: ReactNode;
  /** Optional description override for offline / empty states. */
  description?: ReactNode;
}

export function ReposHeader({
  rulesLinkSlot,
  airgapSlot,
  pushTargetsSlot,
  description,
}: HeaderProps) {
  return (
    <header className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2.5">
      <div className="min-w-0 flex-1 basis-[280px]">
        <h1 className="m-0 text-[20px] leading-[26px] font-semibold tracking-tight text-foreground">
          Rule repositories
        </h1>
        <p className="mt-1 mb-0 text-[13px] leading-5 text-muted-foreground">
          {description ?? (
            <>
              Sync detection rules from a <Term id="rule-repository">rule repository</Term>. Local
              edits stay intact and show as <Term id="rule-drift">drift</Term>.
            </>
          )}
        </p>
      </div>
      {(rulesLinkSlot || pushTargetsSlot || airgapSlot) && (
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {rulesLinkSlot}
          {pushTargetsSlot}
          {airgapSlot}
        </div>
      )}
    </header>
  );
}

// ------------------------------------------------------------------
// Inline bulk selection bar (shown only when rows are selected)
// ------------------------------------------------------------------

interface BulkBarProps {
  selectedCount: number;
  onBulkImport: () => void;
  onBulkClear: () => void;
  bulkImportAccess: ActionAccess;
}

export function ReposBulkBar({
  selectedCount,
  onBulkImport,
  onBulkClear,
  bulkImportAccess,
}: BulkBarProps) {
  return (
    <div
      role="toolbar"
      aria-label="Bulk repository rule actions"
      className="mt-3 min-h-9 px-3 py-1 rounded-md bg-secondary border border-border flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[13px]"
    >
      <span className="flex-1 font-medium text-foreground tabular-nums">
        {selectedCount} selected
      </span>
      <PermissionAction access={bulkImportAccess}>
        <button
          type="button"
          onClick={onBulkImport}
          disabled={!bulkImportAccess.allowed}
          className="min-h-[24px] text-[13px] font-medium text-primary hover:underline underline-offset-2 disabled:opacity-50 disabled:cursor-not-allowed focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm"
        >
          Import {selectedCount}
        </button>
      </PermissionAction>
      <button
        type="button"
        onClick={onBulkClear}
        className="min-h-[24px] text-[13px] text-primary hover:underline underline-offset-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm"
      >
        Clear selection
      </button>
    </div>
  );
}

// ------------------------------------------------------------------
// Main 6-column rule table
// ------------------------------------------------------------------

interface TableProps {
  rules: RepoRuleView[];
  selected: Set<string>;
  selectedRuleId: string | null;
  onToggleSelect: (id: string) => void;
  onToggleSelectAll: (sel: boolean) => void;
  onSelectRule: (id: string) => void;
  onAction: (rule: RepoRuleView) => void;
  getActionAccess: (rule: RepoRuleView) => ActionAccess;
  /** NAN-974: current category tab, used for tab-specific empty-state copy. */
  activeCat?: 'all' | 'new' | 'updated' | 'imported' | 'drift' | 'deleted';
  hasActiveFilters?: boolean;
  onClearFilters?: () => void;
}

function emptyStateCopy(activeCat: TableProps['activeCat']): { title: string; hint: string } {
  switch (activeCat) {
    case 'new':
      return { title: 'No new upstream rules', hint: 'All upstream rules are already imported.' };
    case 'updated':
      return { title: 'No upstream updates', hint: 'Your imported rules match upstream HEAD.' };
    case 'imported':
      return { title: 'No rules imported yet', hint: 'Import a rule from the catalog to add it here.' };
    case 'drift':
      return { title: 'No local drift', hint: 'All imported rules match their upstream version.' };
    case 'deleted':
      return {
        title: 'No removals tracked',
        hint: 'No upstream rules have been removed since the last sync.',
      };
    default:
      return {
        title: 'No rules match these filters',
        hint: 'Try another category, source type, or search query.',
      };
  }
}

export function ReposTable({
  rules,
  selected,
  selectedRuleId,
  onToggleSelect,
  onToggleSelectAll,
  onSelectRule,
  onAction,
  getActionAccess,
  activeCat,
  hasActiveFilters,
  onClearFilters,
}: TableProps) {
  const eligible = rules.filter((r) => r.status !== 'DELETED');
  const allSel = eligible.length > 0 && eligible.every((r) => selected.has(r.id));
  const someSel = selected.size > 0 && !allSel;
  const empty = emptyStateCopy(activeCat);

  return (
    <div
      className="w-full overflow-x-auto"
      style={{ containerType: 'inline-size' }}
    >
      <table className="w-full border-collapse tabular-nums" style={{ tableLayout: 'fixed' }}>
        <thead className="border-b border-input-border">
          <tr className="text-[12px] font-medium text-muted-foreground">
            <th scope="col" className="py-2.5 pl-1.5 pr-1 w-[34px] text-left align-middle">
              <Chk
                checked={allSel}
                indeterminate={someSel}
                onChange={() => onToggleSelectAll(!allSel)}
                ariaLabel="Select all rules"
              />
            </th>
            <th scope="col" className="py-2.5 pr-4 text-left font-medium align-middle">
              Rule
            </th>
            <th
              scope="col"
              className="py-2.5 pr-4 text-left font-medium w-[150px] align-middle @max-[680px]:hidden"
            >
              Source
            </th>
            <th scope="col" className="py-2.5 pr-4 text-left font-medium w-[86px] align-middle">
              Severity
            </th>
            <th scope="col" className="py-2.5 pr-4 text-left font-medium w-[96px] align-middle">
              Status
            </th>
            <th scope="col" className="py-2.5 pr-1.5 text-right font-medium w-[76px] align-middle">
              <span className="sr-only">Action</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {rules.map((r) => (
            <RepoRuleRow
              key={r.id}
              rule={r}
              selected={selected.has(r.id)}
              active={selectedRuleId === r.id}
              onToggleSelect={() => onToggleSelect(r.id)}
              onSelect={() => onSelectRule(r.id)}
              onAction={() => onAction(r)}
              actionAccess={getActionAccess(r)}
            />
          ))}
          {rules.length === 0 && (
            <tr>
              <td colSpan={6} className="py-10 text-left">
                <p className="m-0 text-[13.5px] font-medium text-foreground">{empty.title}</p>
                <p className="mt-1 mb-0 text-[13px] text-muted-foreground">
                  {empty.hint}{' '}
                  {hasActiveFilters && onClearFilters && (
                    <button
                      type="button"
                      onClick={onClearFilters}
                      className="text-primary hover:underline underline-offset-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm"
                    >
                      Clear filters
                    </button>
                  )}
                </p>
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
}

interface RowProps {
  rule: RepoRuleView;
  selected: boolean;
  active: boolean;
  onToggleSelect: () => void;
  onSelect: () => void;
  onAction: () => void;
  actionAccess: ActionAccess;
}

function RepoRuleRow({
  rule,
  selected,
  active,
  onToggleSelect,
  onSelect,
  onAction,
  actionAccess,
}: RowProps) {
  const deleted = rule.status === 'DELETED';
  const remapped = rule.source !== rule.destSource;
  const hasDesc = Boolean(rule.desc && rule.desc !== '-');

  return (
    <tr
      onClick={onSelect}
      data-testid="repo-rule-row"
      data-path={rule.raw.file_path}
      data-status={rule.status}
      data-selected={active ? 'true' : undefined}
      className={cn(
        'border-b border-border cursor-pointer transition-colors',
        active
          ? 'bg-card'
          : selected
            ? 'bg-primary/5'
            : 'hover:bg-card/50',
        deleted && 'opacity-70',
      )}
    >
      <td className="py-2.5 pl-1.5 pr-1 align-middle" onClick={(e) => e.stopPropagation()}>
        <Chk
          checked={selected}
          onChange={onToggleSelect}
          disabled={deleted}
          ariaLabel={`Select ${rule.name}`}
        />
      </td>
      <td className="py-2.5 pr-4 min-w-0 align-middle">
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            onSelect();
          }}
          className="block w-full text-left bg-transparent border-0 p-0 font-mono text-[12.5px] leading-[18px] text-foreground truncate focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm"
        >
          {rule.name}
        </button>
        {hasDesc && (
          <div className="mt-0.5 text-[12px] leading-[17px] text-muted-foreground truncate">
            {rule.desc}
          </div>
        )}
      </td>
      <td className="py-2.5 pr-4 min-w-0 align-middle @max-[680px]:hidden">
        <span
          title={rule.source}
          className={cn(
            'block font-mono text-[12px] leading-[18px] truncate',
            remapped ? 'text-warning' : 'text-muted-foreground',
          )}
        >
          {rule.source}
        </span>
      </td>
      <td className="py-2.5 pr-4 align-middle">
        <SeverityDot sev={rule.severity} className="text-[12.5px]" />
      </td>
      <td className="py-2.5 pr-4 align-middle">
        <StatusChip status={rule.status} />
      </td>
      <td className="py-2.5 pr-1.5 text-right align-middle" onClick={(e) => e.stopPropagation()}>
        <RowAction rule={rule} onAction={onAction} access={actionAccess} />
      </td>
    </tr>
  );
}

function RowAction({
  rule,
  onAction,
  access,
}: {
  rule: RepoRuleView;
  onAction: () => void;
  access: ActionAccess;
}) {
  const baseBtn =
    'min-h-[24px] px-1 text-[13px] rounded-sm hover:underline underline-offset-2 transition-colors disabled:opacity-50 disabled:cursor-not-allowed disabled:no-underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring';

  if (rule.status === 'IMPORTED') {
    return (
      <PermissionAction access={access}>
        <Tooltip>
          <TooltipTrigger asChild>
            <button
              type="button"
              onClick={onAction}
              disabled={!access.allowed}
              className={cn(baseBtn, 'text-fg-2 hover:text-foreground')}
            >
              Open
            </button>
          </TooltipTrigger>
          <TooltipContent>Already imported. Open it in the editor.</TooltipContent>
        </Tooltip>
      </PermissionAction>
    );
  }
  if (rule.status === 'DELETED') {
    return (
      <PermissionAction access={access}>
        <Tooltip>
          <TooltipTrigger asChild>
            <button
              type="button"
              onClick={onAction}
              disabled={!access.allowed}
              className={cn(baseBtn, 'text-destructive')}
            >
              Review
            </button>
          </TooltipTrigger>
          <TooltipContent>Open the linked rule to review the upstream removal</TooltipContent>
        </Tooltip>
      </PermissionAction>
    );
  }
  if (rule.status === 'DRIFT') {
    return (
      <PermissionAction access={access}>
        <Tooltip>
          <TooltipTrigger asChild>
            <button
              type="button"
              onClick={onAction}
              disabled={!access.allowed}
              className={cn(baseBtn, 'font-medium text-destructive')}
            >
              Resolve
            </button>
          </TooltipTrigger>
          <TooltipContent>Resolve drift: merge or discard your local changes</TooltipContent>
        </Tooltip>
      </PermissionAction>
    );
  }
  if (rule.status === 'UPDATED') {
    return (
      <PermissionAction access={access}>
        <Tooltip>
          <TooltipTrigger asChild>
            <button
              type="button"
              onClick={onAction}
              disabled={!access.allowed}
              className={cn(baseBtn, 'font-medium text-warning')}
            >
              Update
            </button>
          </TooltipTrigger>
          <TooltipContent>Update to latest upstream version</TooltipContent>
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
            className={cn(baseBtn, 'font-medium text-primary')}
          >
            Import
          </button>
        </TooltipTrigger>
        <TooltipContent>Import into your rule library</TooltipContent>
      </Tooltip>
    </PermissionAction>
  );
}

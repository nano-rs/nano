// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-6165: Calibrated v2.7.4 slide-over drawers for /rules/repositories.
// Hosts:
//   - SideDrawer: shared Radix Sheet chrome matching CaseWallSheet scale
//   - SyncHistoryDrawer: last sync details + manual Sync now
//   - BulkImportDrawer: per-rule severity/mode/source-merge + folder groups
//   - FolderSelectionDrawer: sync scope picker persisting selected_paths

import { useEffect, useMemo, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  ArrowRight,
  ChevronDown,
  ChevronRight,
  CircleAlert,
  CircleCheck,
  Download,
  Folder,
  FolderTree,
  GitCommit,
  RefreshCw,
  X,
  XCircle,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetTitle,
} from '@/components/ui/sheet';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { useIsMobile } from '@/hooks/use-mobile';
import { cn } from '@/lib/utils';
import { ruleRepositoriesApi } from '@/lib/api/rule-repositories';
import type { RuleRepository } from '@/lib/api/rule-repositories';
import { useToast } from '@/hooks/use-toast';
import { Chk, StatusChip } from './chips';
import { SourceTypeCombobox } from './SourceTypeCombobox';
import { folderOf, type RepoRuleView, type RepoView } from './helpers';
import { PermissionAction } from './PermissionAction';
import type { ActionAccess } from './repository-action-policy';

// ------------------------------------------------------------------
// Side drawer shell (Radix Sheet matching v2.7.4 flyout chrome)
// ------------------------------------------------------------------

interface DrawerShellProps {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: React.ReactNode;
  breadcrumb?: string[];
  width?: number;
  footer?: React.ReactNode;
  children: React.ReactNode;
}

export function SideDrawer({
  open,
  onClose,
  title,
  subtitle,
  breadcrumb,
  width = 500,
  footer,
  children,
}: DrawerShellProps) {
  const isMobile = useIsMobile();
  const resolvedSide = isMobile ? 'bottom' : 'right';
  const crumbs = breadcrumb?.filter(Boolean) ?? [];

  return (
    <Sheet open={open} onOpenChange={(next) => !next && onClose()}>
      <SheetContent
        side={resolvedSide}
        hideClose
        overlayClassName="bg-black/40 backdrop-blur-none"
        className={cn(
          'flex flex-col gap-0 overflow-hidden bg-card p-0 text-foreground shadow-xl',
          resolvedSide === 'right'
            ? 'max-w-[calc(100vw-24px)] border-l border-border sm:max-w-[calc(100vw-24px)]'
            : 'max-h-[88vh] w-full rounded-t-xl border-t border-border',
        )}
        style={resolvedSide === 'right' ? { width } : undefined}
        {...(subtitle == null ? { 'aria-describedby': undefined } : {})}
      >
        <header className="shrink-0 border-b border-border px-6 pt-5 pb-4">
          {crumbs.length > 0 && (
            <div className="mb-1.5 flex min-w-0 items-center gap-1.5 font-mono text-[11px] text-muted-foreground">
              {crumbs.map((crumb, idx) => (
                <span key={`${crumb}-${idx}`} className="inline-flex min-w-0 items-center gap-1.5">
                  {idx > 0 && (
                    <span aria-hidden="true" className="opacity-60">
                      /
                    </span>
                  )}
                  <span className={cn('truncate', idx === crumbs.length - 1 && 'text-foreground/80')}>
                    {crumb}
                  </span>
                </span>
              ))}
            </div>
          )}

          <div className="flex items-start justify-between gap-4">
            <div className="min-w-0 flex-1">
              <SheetTitle className="min-w-0 truncate text-[16px] font-semibold leading-[1.3] tracking-[-0.015em] text-foreground">
                {title}
              </SheetTitle>
              {subtitle != null && (
                <SheetDescription className="mt-1 truncate text-[12.5px] leading-[1.45] text-muted-foreground">
                  {subtitle}
                </SheetDescription>
              )}
            </div>
            <button
              type="button"
              onClick={onClose}
              className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
              aria-label="Close drawer"
            >
              <X className="h-4 w-4" strokeWidth={1.5} />
            </button>
          </div>
        </header>

        <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain text-[13px]">
          {children}
        </div>

        {footer && (
          <footer className="shrink-0 border-t border-border bg-card px-6 py-3.5">
            {footer}
          </footer>
        )}
      </SheetContent>
    </Sheet>
  );
}

// ------------------------------------------------------------------
// Last sync details
// ------------------------------------------------------------------

interface SyncHistoryProps {
  open: boolean;
  onClose: () => void;
  repo: RepoView | null;
  syncing: boolean;
  /** Omitted without `rule_repositories:sync` (NAN-5709): no Sync now. */
  onSyncNow?: (id: string) => void;
}

export function SyncHistoryDrawer({
  open,
  onClose,
  repo,
  syncing,
  onSyncNow,
}: SyncHistoryProps) {
  if (!repo) return null;
  return (
    <SideDrawer
      open={open}
      onClose={onClose}
      breadcrumb={['Rule repositories', repo.slug]}
      title="Last sync details"
      subtitle="Most recent repository synchronization and cadence"
      width={500}
      footer={
        <div className="flex items-center justify-between gap-3">
          <div className="min-w-0 truncate text-[12px] text-muted-foreground">
            {repo.autoSync !== 'off' ? (
              <>
                Next auto-sync in{' '}
                <span className="font-mono text-foreground">{repo.nextSync.in}</span>{' '}
                <span className="text-muted-foreground">({repo.nextSync.cadence})</span>
              </>
            ) : (
              'Auto-sync disabled (manual only)'
            )}
          </div>
          {onSyncNow && (
            <button
              type="button"
              onClick={() => onSyncNow(repo.id)}
              disabled={syncing}
              className={cn(
                'inline-flex h-8 shrink-0 items-center gap-1.5 rounded-md px-3 text-[13px] font-medium transition-colors',
                syncing
                  ? 'cursor-not-allowed border border-border bg-muted text-muted-foreground'
                  : 'bg-primary text-primary-foreground hover:bg-primary/90',
              )}
            >
              <RefreshCw
                className={cn('h-3.5 w-3.5', syncing && 'animate-spin')}
                strokeWidth={1.5}
              />
              {syncing ? 'Syncing' : 'Sync now'}
            </button>
          )}
        </div>
      }
    >
      <div className="space-y-5 px-6 py-5">
        <div>
          <h3 className="m-0 mb-3 text-[13px] font-semibold text-foreground">Last sync</h3>

          {repo.lastSync.ts ? (
            <ol className="relative ml-2 space-y-4 border-l border-border pl-5">
              <li className="relative">
                <span
                  className={cn(
                    'absolute -left-[25px] top-[5px] h-2.5 w-2.5 rounded-full ring-4 ring-card',
                    repo.lastSync.result === 'failed'
                      ? 'bg-destructive'
                      : repo.lastSync.result === 'warn'
                        ? 'bg-warning'
                        : 'bg-success',
                  )}
                />
                <div className="flex flex-wrap items-baseline gap-2">
                  <span className="font-mono text-[12.5px] font-medium text-foreground tabular-nums">
                    {repo.lastSync.ts}
                  </span>
                  <span className="text-[12px] text-muted-foreground">
                    ({repo.lastSync.relative})
                  </span>
                </div>

                <div className="mt-1.5 flex items-center gap-2 font-mono text-[12px] text-muted-foreground">
                  <GitCommit className="h-3.5 w-3.5 shrink-0" strokeWidth={1.5} />
                  <span>{repo.branch}</span>
                  <span className="text-foreground/80">{repo.lastCommit.sha}</span>
                </div>

                <div className="mt-3 flex flex-wrap items-center gap-x-5 gap-y-1.5 text-[12.5px]">
                  <span className="text-foreground">
                    <span className="font-mono font-medium tabular-nums">{repo.total}</span> rules cached
                  </span>
                  {repo.counts.imported > 0 && (
                    <span className="text-success">
                      <span className="font-mono font-medium tabular-nums">{repo.counts.imported}</span>{' '}
                      imported
                    </span>
                  )}
                  {repo.counts.needsUpdate > 0 && (
                    <span className="text-warning">
                      <span className="font-mono font-medium tabular-nums">
                        {repo.counts.needsUpdate}
                      </span>{' '}
                      updated
                    </span>
                  )}
                  {repo.counts.deleted > 0 && (
                    <span className="text-destructive">
                      <span className="font-mono font-medium tabular-nums">{repo.counts.deleted}</span>{' '}
                      removed
                    </span>
                  )}
                </div>

                {repo.raw.last_sync_error && (
                  <div className="mt-3 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-[12px] leading-relaxed text-destructive">
                    {repo.raw.last_sync_error}
                  </div>
                )}
              </li>
            </ol>
          ) : (
            <p className="m-0 text-[13px] text-muted-foreground">
              This repository has not been synced yet.
            </p>
          )}
        </div>
      </div>
    </SideDrawer>
  );
}

// ------------------------------------------------------------------
// Bulk import
// ------------------------------------------------------------------

type ImportMode = 'staging' | 'live' | 'alerting';
const MODE_OPTIONS: { id: ImportMode; label: string }[] = [
  { id: 'staging', label: 'Staging' },
  { id: 'live', label: 'Live' },
  { id: 'alerting', label: 'Alerting' },
];

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'informational'] as const;
type Severity = (typeof SEVERITIES)[number];

const SEVERITY_LABELS: Record<Severity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  informational: 'Info',
};

interface BulkRowConfig {
  selected: boolean;
  severity: Severity;
  mode: ImportMode;
  mergeSourceType: string;
}

export interface BulkImportItem {
  path: string;
  severity?: string;
  mode?: string;
  merge_to_single_source_type?: string;
}

interface BulkImportProps {
  open: boolean;
  onClose: () => void;
  rules: RepoRuleView[];
  availableSourceTypes: string[];
  onConfirm: (items: BulkImportItem[]) => Promise<void> | void;
  getImportAccess: (items: BulkImportItem[]) => ActionAccess;
  /** Live progress while a batch is in flight. `total` is the planned size. */
  progress?: {
    running: boolean;
    total: number;
    imported?: number;
    skipped?: number;
    failed?: number;
  };
}

export function BulkImportDrawer({
  open,
  onClose,
  rules,
  availableSourceTypes,
  onConfirm,
  getImportAccess,
  progress,
}: BulkImportProps) {
  const [configs, setConfigs] = useState<Record<string, BulkRowConfig>>({});
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());

  // Reset on the false->true open transition only so sync polls do not wipe edits.
  const wasOpenRef = useRef(false);
  const rulesRef = useRef(rules);
  rulesRef.current = rules;
  useEffect(() => {
    if (!open) {
      wasOpenRef.current = false;
      return;
    }
    if (wasOpenRef.current) return;
    wasOpenRef.current = true;
    const init: Record<string, BulkRowConfig> = {};
    for (const r of rulesRef.current) {
      init[r.id] = {
        selected: r.status !== 'IMPORTED' && r.status !== 'DRIFT' && r.status !== 'DELETED',
        severity: (SEVERITIES.includes(r.severity as Severity)
          ? r.severity
          : 'medium') as Severity,
        mode: 'staging',
        mergeSourceType: '',
      };
    }
    setConfigs(init);
    setCollapsed(new Set());
  }, [open]);

  const grouped = useMemo(() => {
    const map = new Map<string, RepoRuleView[]>();
    for (const r of rules) {
      const f = folderOf(r.raw.file_path) || '(root)';
      const arr = map.get(f) ?? [];
      arr.push(r);
      map.set(f, arr);
    }
    return [...map.entries()].sort((a, b) => a[0].localeCompare(b[0]));
  }, [rules]);

  const selectedCount = useMemo(
    () => Object.values(configs).filter((c) => c.selected).length,
    [configs],
  );

  if (!open || rules.length === 0) return null;

  const updateConfig = (id: string, patch: Partial<BulkRowConfig>) => {
    setConfigs((c) => ({ ...c, [id]: { ...c[id], ...patch } }));
  };

  const toggleAll = (selected: boolean) => {
    setConfigs((c) => {
      const out = { ...c };
      for (const k of Object.keys(out)) out[k] = { ...out[k], selected };
      return out;
    });
  };

  const applyToSelected = (patch: Partial<BulkRowConfig>) => {
    setConfigs((c) => {
      const out = { ...c };
      for (const k of Object.keys(out)) {
        if (out[k].selected) out[k] = { ...out[k], ...patch };
      }
      return out;
    });
  };

  const toggleFolder = (folder: string) => {
    setCollapsed((s) => {
      const n = new Set(s);
      if (n.has(folder)) n.delete(folder);
      else n.add(folder);
      return n;
    });
  };

  const buildItems = (): BulkImportItem[] =>
    rules
      .filter((r) => configs[r.id]?.selected)
      .map((r) => {
        const c = configs[r.id];
        return {
          path: r.raw.file_path,
          severity: c.severity,
          mode: c.mode,
          merge_to_single_source_type: c.mergeSourceType || undefined,
        };
      });

  const plannedItems = buildItems();
  const importAccess = getImportAccess(plannedItems);

  const submit = () => {
    if (!importAccess.allowed) return;
    onConfirm(plannedItems);
  };

  const running = !!progress?.running;
  const done =
    (progress?.imported ?? 0) + (progress?.skipped ?? 0) + (progress?.failed ?? 0);
  const pct = progress && progress.total > 0 ? (done / progress.total) * 100 : 0;

  return (
    <SideDrawer
      open={open}
      onClose={running ? () => undefined : onClose}
      breadcrumb={['Rule repositories', 'Bulk import']}
      title={`Import ${rules.length} rule${rules.length === 1 ? '' : 's'}`}
      subtitle={`${selectedCount} selected across ${grouped.length} folder${grouped.length === 1 ? '' : 's'}`}
      width={780}
      footer={
        <div className="flex items-center gap-3">
          <div className="min-w-0 flex-1 truncate text-[12px] text-muted-foreground">
            {running
              ? 'Importing selected rules, keep this panel open'
              : 'Blank source types keep the repository default'}
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={running}
            className="inline-flex h-8 items-center rounded-md border border-border bg-transparent px-3 text-[13px] font-medium text-foreground transition-colors hover:bg-muted disabled:opacity-50"
          >
            Cancel
          </button>
          <PermissionAction access={importAccess}>
            <button
              type="button"
              onClick={submit}
              disabled={running || selectedCount === 0 || !importAccess.allowed}
              className="inline-flex h-8 items-center gap-1.5 rounded-md bg-primary px-3 text-[13px] font-medium text-primary-foreground transition-colors hover:bg-primary/90 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Download className="h-3.5 w-3.5" strokeWidth={1.75} />
              {running ? 'Importing...' : `Import ${selectedCount}`}
            </button>
          </PermissionAction>
        </div>
      }
    >
      {/* Bulk-apply toolbar */}
      {!running && (
        <div className="flex flex-wrap items-center gap-2 border-b border-border bg-background/40 px-6 py-3">
          <button
            type="button"
            onClick={() => toggleAll(true)}
            className="text-[12.5px] font-medium text-primary hover:underline"
          >
            Select all
          </button>
          <button
            type="button"
            onClick={() => toggleAll(false)}
            className="text-[12.5px] text-muted-foreground hover:text-foreground"
          >
            Deselect all
          </button>
          <span className="mx-1 h-4 w-px bg-border" />
          <span className="text-[12px] text-muted-foreground">Set selected to</span>
          <BulkSeverityMenu onApply={(s) => applyToSelected({ severity: s })} />
          <BulkModeMenu onApply={(m) => applyToSelected({ mode: m })} />
          <SourceTypeCombobox
            value=""
            onSelect={(s) => applyToSelected({ mergeSourceType: s })}
            sourceTypes={availableSourceTypes}
            placeholder="Merge source type..."
            size="sm"
            className="w-[170px]"
          />
        </div>
      )}

      {/* Live progress */}
      {progress && (
        <div className="border-b border-border bg-background/40 px-6 py-3.5">
          <div className="h-1.5 overflow-hidden rounded-full bg-muted">
            <div
              className="h-full bg-primary transition-all"
              style={{ width: `${Math.min(100, pct)}%` }}
            />
          </div>
          <div className="mt-2.5 flex flex-wrap items-center gap-4 text-[12px]">
            <span className="inline-flex items-center gap-1.5 text-success">
              <CircleCheck className="h-3.5 w-3.5" strokeWidth={1.75} />
              <span className="font-mono tabular-nums">{progress.imported ?? 0}</span> imported
            </span>
            <span className="inline-flex items-center gap-1.5 text-muted-foreground">
              <CircleAlert className="h-3.5 w-3.5" strokeWidth={1.75} />
              <span className="font-mono tabular-nums">{progress.skipped ?? 0}</span> skipped
            </span>
            {(progress.failed ?? 0) > 0 && (
              <span className="inline-flex items-center gap-1.5 text-destructive">
                <XCircle className="h-3.5 w-3.5" strokeWidth={1.75} />
                <span className="font-mono tabular-nums">{progress.failed}</span> failed
              </span>
            )}
            <span className="ml-auto font-mono text-muted-foreground tabular-nums">
              {done} / {progress.total}
            </span>
          </div>
        </div>
      )}

      {/* Folder-grouped rule list */}
      <div className="flex flex-col gap-3 px-6 py-4">
        {grouped.map(([folder, list]) => {
          const isCollapsed = collapsed.has(folder);
          const folderSelectedCount = list.filter((r) => configs[r.id]?.selected).length;
          return (
            <div key={folder} className="overflow-hidden rounded-lg border border-border bg-background/40">
              <button
                type="button"
                onClick={() => toggleFolder(folder)}
                className="flex w-full items-center gap-2 px-3 py-2 text-left transition-colors hover:bg-muted/40"
              >
                {isCollapsed ? (
                  <ChevronRight className="h-3.5 w-3.5 text-muted-foreground" strokeWidth={1.75} />
                ) : (
                  <ChevronDown className="h-3.5 w-3.5 text-muted-foreground" strokeWidth={1.75} />
                )}
                <Folder className="h-3.5 w-3.5 text-muted-foreground" strokeWidth={1.5} />
                <span className="flex-1 truncate font-mono text-[12.5px] font-medium text-foreground">
                  {folder}
                </span>
                <span className="font-mono text-[11.5px] text-muted-foreground tabular-nums">
                  {folderSelectedCount}/{list.length}
                </span>
              </button>
              {!isCollapsed && (
                <div className="divide-y divide-border/60 border-t border-border bg-card">
                  {list.map((r) => {
                    const c = configs[r.id];
                    if (!c) return null;
                    return (
                      <BulkRow
                        key={r.id}
                        rule={r}
                        config={c}
                        availableSourceTypes={availableSourceTypes}
                        disabled={running}
                        onChange={(patch) => updateConfig(r.id, patch)}
                      />
                    );
                  })}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </SideDrawer>
  );
}

function BulkRow({
  rule,
  config,
  availableSourceTypes,
  disabled,
  onChange,
}: {
  rule: RepoRuleView;
  config: BulkRowConfig;
  availableSourceTypes: string[];
  disabled?: boolean;
  onChange: (patch: Partial<BulkRowConfig>) => void;
}) {
  return (
    <div
      className={cn(
        'flex items-center gap-2.5 px-3 py-2.5',
        !config.selected && 'opacity-55',
      )}
    >
      <Chk
        checked={config.selected}
        onChange={() => onChange({ selected: !config.selected })}
        disabled={disabled}
        ariaLabel={`Select ${rule.name}`}
      />
      <StatusChip status={rule.status} mini />
      <div className="min-w-0 flex-1">
        <div className="truncate font-mono text-[12.5px] text-foreground">{rule.name}</div>
        <div className="truncate text-[11.5px] text-muted-foreground">
          <span className="font-mono">{rule.source}</span>
          {rule.desc ? ` ${rule.desc}` : ''}
        </div>
      </div>
      <SeveritySelect
        value={config.severity}
        onChange={(s) => onChange({ severity: s })}
        disabled={disabled || !config.selected}
      />
      <ModeSelect
        value={config.mode}
        onChange={(m) => onChange({ mode: m })}
        disabled={disabled || !config.selected}
      />
      <ArrowRight className="h-3 w-3 shrink-0 text-muted-foreground/60" strokeWidth={1.75} />
      <SourceTypeCombobox
        value={config.mergeSourceType}
        onSelect={(s) => onChange({ mergeSourceType: s })}
        sourceTypes={availableSourceTypes}
        placeholder={rule.source !== '-' && rule.source !== '—' ? rule.source : 'source...'}
        size="sm"
        overridden={!!config.mergeSourceType && config.mergeSourceType !== rule.source}
        className="w-[156px]"
      />
    </div>
  );
}

function SeveritySelect({
  value,
  onChange,
  disabled,
}: {
  value: Severity;
  onChange: (s: Severity) => void;
  disabled?: boolean;
}) {
  return (
    <Select
      value={value}
      disabled={disabled}
      onValueChange={(v) => onChange(v as Severity)}
    >
      <SelectTrigger aria-label="Rule severity" className="h-7 w-[96px] px-2 text-[12px]">
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        {SEVERITIES.map((s) => (
          <SelectItem key={s} value={s} className="text-[12.5px]">
            {SEVERITY_LABELS[s]}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}

function ModeSelect({
  value,
  onChange,
  disabled,
}: {
  value: ImportMode;
  onChange: (m: ImportMode) => void;
  disabled?: boolean;
}) {
  return (
    <Select
      value={value}
      disabled={disabled}
      onValueChange={(v) => onChange(v as ImportMode)}
    >
      <SelectTrigger aria-label="Rule mode" className="h-7 w-[92px] px-2 text-[12px]">
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        {MODE_OPTIONS.map((m) => (
          <SelectItem key={m.id} value={m.id} className="text-[12.5px]">
            {m.label}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}

function BulkSeverityMenu({ onApply }: { onApply: (s: Severity) => void }) {
  const [val, setVal] = useState('');
  return (
    <Select
      value={val}
      onValueChange={(v) => {
        if (!v) return;
        onApply(v as Severity);
        setVal('');
      }}
    >
      <SelectTrigger aria-label="Bulk severity" className="h-8 w-[112px] px-2.5 text-[12.5px]">
        <SelectValue placeholder="Severity" />
      </SelectTrigger>
      <SelectContent>
        {SEVERITIES.map((s) => (
          <SelectItem key={s} value={s} className="text-[12.5px]">
            {SEVERITY_LABELS[s]}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}

function BulkModeMenu({ onApply }: { onApply: (m: ImportMode) => void }) {
  const [val, setVal] = useState('');
  return (
    <Select
      value={val}
      onValueChange={(v) => {
        if (!v) return;
        onApply(v as ImportMode);
        setVal('');
      }}
    >
      <SelectTrigger aria-label="Bulk mode" className="h-8 w-[104px] px-2.5 text-[12.5px]">
        <SelectValue placeholder="Mode" />
      </SelectTrigger>
      <SelectContent>
        {MODE_OPTIONS.map((m) => (
          <SelectItem key={m.id} value={m.id} className="text-[12.5px]">
            {m.label}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}

// Shared labelled form field (also used by DetectionCodeTargetsDrawer).
export function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-col gap-1.5">
      <div className="text-[12.5px] font-medium text-foreground">{label}</div>
      {children}
    </div>
  );
}

// ------------------------------------------------------------------
// Folder selection
// ------------------------------------------------------------------

interface FolderSelectionProps {
  repository: RuleRepository | null;
  open: boolean;
  onClose: () => void;
  onSyncStarted: () => void;
}

export function FolderSelectionDrawer({
  repository,
  open,
  onClose,
  onSyncStarted,
}: FolderSelectionProps) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [initialized, setInitialized] = useState(false);

  const { data: foldersData, isLoading } = useQuery({
    queryKey: ['rule-repository-folders', repository?.id],
    queryFn: () =>
      repository
        ? ruleRepositoriesApi.listFolders(repository.id)
        : Promise.resolve({ folders: [] }),
    enabled: open && !!repository,
  });

  const folders = foldersData?.folders ?? [];

  useEffect(() => {
    if (!open) {
      setInitialized(false);
      setSelected(new Set());
      return;
    }
    if (foldersData && !initialized) {
      const existing = repository?.selected_paths;
      if (existing && existing.length > 0) setSelected(new Set(existing));
      setInitialized(true);
    }
  }, [open, foldersData, initialized, repository?.selected_paths]);

  const updateMutation = useMutation({
    mutationFn: (paths: string[] | null) =>
      repository
        ? ruleRepositoriesApi.updateRepository(repository.id, {
            selected_paths: paths ?? undefined,
          })
        : Promise.reject(new Error('No repository')),
    onError: (err: Error) => {
      toast({
        title: 'Failed to update folders',
        description: err.message,
        variant: 'destructive',
      });
    },
  });

  const syncMutation = useMutation({
    mutationFn: () =>
      repository ? ruleRepositoriesApi.syncRepository(repository.id) : Promise.reject(),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['rule-repositories'] });
      toast({ title: 'Sync started', description: 'Rules are syncing in the background.' });
      onSyncStarted();
    },
    onError: (err: Error) => {
      toast({
        title: 'Sync failed to start',
        description: err.message,
        variant: 'destructive',
      });
    },
  });

  if (!repository) return null;

  const totalRules = folders.reduce((sum, f) => sum + f.rule_count, 0);
  const selectedRules = folders
    .filter((f) => selected.has(f.path))
    .reduce((sum, f) => sum + f.rule_count, 0);
  const isPending = updateMutation.isPending || syncMutation.isPending;
  const isSyncingAll = repository.selected_paths === null;

  const toggle = (path: string) => {
    setSelected((s) => {
      const n = new Set(s);
      if (n.has(path)) n.delete(path);
      else n.add(path);
      return n;
    });
  };

  const handleSyncAll = async () => {
    await updateMutation.mutateAsync(null);
    syncMutation.mutate();
  };

  const handleSyncSelected = async () => {
    if (selected.size === 0) {
      toast({ title: 'Select at least one folder', variant: 'destructive' });
      return;
    }
    await updateMutation.mutateAsync([...selected]);
    syncMutation.mutate();
  };

  return (
    <SideDrawer
      open={open}
      onClose={isPending ? () => undefined : onClose}
      breadcrumb={['Rule repositories', repository.name]}
      title="Configure folders"
      subtitle="Choose which repository directories to sync into your rule catalog"
      width={560}
      footer={
        <div className="flex flex-wrap items-center gap-2">
          <div className="min-w-0 flex-1 truncate text-[12px] text-muted-foreground">
            {selected.size > 0
              ? `${selected.size} folder${selected.size === 1 ? '' : 's'} (~${selectedRules.toLocaleString()} rules)`
              : isSyncingAll
                ? 'Currently syncing all folders'
                : 'No folders selected'}
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={isPending}
            className="inline-flex h-8 items-center rounded-md border border-border bg-transparent px-3 text-[13px] font-medium text-foreground transition-colors hover:bg-muted disabled:opacity-50"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={handleSyncSelected}
            disabled={isPending || selected.size === 0}
            className="inline-flex h-8 items-center gap-1.5 rounded-md border border-input-border bg-background px-3 text-[13px] font-medium text-foreground transition-colors hover:bg-muted disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isPending && selected.size > 0 ? (
              <LoadingIcon className="h-3.5 w-3.5" strokeWidth={1.5} />
            ) : (
              <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.5} />
            )}
            Sync selected
          </button>
          <button
            type="button"
            onClick={handleSyncAll}
            disabled={isPending}
            className="inline-flex h-8 items-center gap-1.5 rounded-md bg-primary px-3 text-[13px] font-medium text-primary-foreground transition-colors hover:bg-primary/90 disabled:opacity-50"
          >
            {isPending && selected.size === 0 ? (
              <LoadingIcon className="h-3.5 w-3.5" strokeWidth={1.5} />
            ) : (
              <FolderTree className="h-3.5 w-3.5" strokeWidth={1.5} />
            )}
            Sync all
          </button>
        </div>
      }
    >
      <div className="space-y-4 px-6 py-5">
        {repository.last_synced_at && (
          <div className="flex items-start gap-2.5 rounded-lg border border-border bg-background/60 px-3.5 py-2.5 text-[12.5px] text-muted-foreground">
            <CircleAlert className="mt-0.5 h-4 w-4 shrink-0" strokeWidth={1.5} />
            <div className="leading-relaxed">
              Currently{' '}
              {isSyncingAll ? (
                <span className="font-medium text-foreground">syncing all folders</span>
              ) : repository.selected_paths?.length ? (
                <span className="font-medium text-foreground">
                  syncing {repository.selected_paths.length} folder
                  {repository.selected_paths.length === 1 ? '' : 's'}
                </span>
              ) : (
                <span className="font-medium text-foreground">no folders selected</span>
              )}
              .
            </div>
          </div>
        )}

        <div className="flex items-center justify-between gap-3 text-[12.5px] text-muted-foreground">
          <span>
            <span className="font-mono text-foreground tabular-nums">{selected.size}</span> of{' '}
            <span className="font-mono text-foreground tabular-nums">{folders.length}</span> selected
            {selected.size > 0 && (
              <span className="ml-2">
                (~<span className="font-mono tabular-nums">{selectedRules.toLocaleString()}</span> rules)
              </span>
            )}
          </span>
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setSelected(new Set(folders.map((f) => f.path)))}
              className="text-[12.5px] font-medium text-primary hover:underline"
            >
              Select all
            </button>
            <button
              type="button"
              onClick={() => setSelected(new Set())}
              className="text-[12.5px] text-muted-foreground hover:text-foreground"
            >
              Clear
            </button>
          </div>
        </div>

        {isLoading ? (
          <div className="flex items-center justify-center py-10 text-muted-foreground">
            <LoadingIcon className="h-5 w-5" strokeWidth={1.5} />
          </div>
        ) : folders.length === 0 ? (
          <div className="rounded-lg border border-dashed border-border px-4 py-10 text-center">
            <div className="text-[13.5px] font-medium text-foreground">No folders found</div>
            <div className="mt-1 text-[12.5px] text-muted-foreground">
              Sync the repository first to discover its directories.
            </div>
          </div>
        ) : (
          <div className="max-h-[420px] divide-y divide-border/60 overflow-y-auto rounded-lg border border-border bg-background/40">
            {folders.map((f) => {
              const checked = selected.has(f.path);
              return (
                <label
                  key={f.path}
                  className={cn(
                    'flex cursor-pointer items-center gap-3 px-3.5 py-2.5 transition-colors hover:bg-muted/40',
                    checked && 'bg-primary/[0.05]',
                  )}
                >
                  <span className="shrink-0">
                    <Chk
                      checked={checked}
                      onChange={() => toggle(f.path)}
                      ariaLabel={`Toggle folder ${f.path}`}
                    />
                  </span>
                  <Folder className="h-4 w-4 shrink-0 text-muted-foreground" strokeWidth={1.5} />
                  <span className="min-w-0 flex-1 truncate font-mono text-[12.5px] text-foreground">
                    {f.path || f.name}
                  </span>
                  <span className="shrink-0 font-mono text-[12px] text-muted-foreground tabular-nums">
                    {f.rule_count.toLocaleString()} {f.rule_count === 1 ? 'rule' : 'rules'}
                  </span>
                </label>
              );
            })}
          </div>
        )}

        <div className="flex items-center justify-between gap-3 text-[12px] text-muted-foreground">
          <span className="inline-flex items-center gap-1.5">
            <AlertTriangle className="h-3.5 w-3.5 shrink-0" strokeWidth={1.5} />
            Resyncing fetches only the selected folders.
          </span>
          <span className="shrink-0 font-mono tabular-nums">
            {totalRules.toLocaleString()} total rules
          </span>
        </div>
      </div>
    </SideDrawer>
  );
}

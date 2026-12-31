// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-484 — editor top bar: name + mode pill + UNSAVED badge + view toggle +
// "View matches" + "Test rule" + overflow menu + Save. Meta-chip strip renders
// underneath in read-only mode for this first PR (popover-driven editing comes
// in PR 2).

import { EnterpriseTerm } from '@/enterprise/components/glossary/EnterpriseTerm';
import { useRef, useState } from 'react';
import {
  ArrowLeft,
  ArrowUp,
  ArrowDown,
  Save,
  Play,
  Focus,
  Terminal,
  List as ListIcon,
  Share2,
  MoreHorizontal,
  Copy,
  KeyRound,
  Clock,
  ChevronDown,
  Folder,
  FolderPlus,
  X,
  AlertCircle,
  Users,
  Undo2,
  AlignLeft,
} from 'lucide-react';
import { PivtIcon } from '@/components/icons/PivtIcon';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover';
import { StatusText, type StatusTone } from '@/components/ui/status-text';
import { Separator } from '@/components/ui/separator';
import { TruncatedText } from '@/components/ui/truncated-text';
import {
  DropdownMenu,
  DropdownMenuTrigger,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
} from '@/components/ui/dropdown-menu';
import { cn } from '@/lib/utils';
import { DEVIATIONS_ALERTING_DISABLED_REASON, isDeviationsRule } from '@/lib/detection-metadata';
import { SEV_COLOR, cronHuman, displayMode, normalizeSeverity } from './helpers';
import { iconForSlug } from './folder-icons';

export type ViewMode = 'code' | 'flow' | 'form';

interface Metadata {
  title?: string;
  severity?: string;
  mode?: string;
  dataset?: string;
  baseline_version?: string;
  schedule?: string;
  mitre_tactics?: string;
  mitre_techniques?: string;
  tags?: string;
  folder?: string;
}

// Mirrors the backend validator at
// nanosiem-core/src/models/detection_rule.rs:564 — alphanumeric + dash +
// underscore, ≤ 50 chars, must start with an alphanumeric.
const META_CUSTOM_FOLDER_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,49}$/;
const COMPARE_LOCK_TOOLTIP = 'Exit comparison to edit, test, or save';

interface EditorTopBarProps {
  metadata: Metadata;
  /** Whether this editor is for a new rule (no ruleId yet). */
  isNewMode: boolean;
  /** Rule nPL body (used to detect inline `dataset=deviations` prefixes). */
  query?: string;
  /** Current mode coming from the API rule (so the pill reflects saved state, not draft). */
  apiMode?: string;
  archived?: boolean;
  /** True while main editor pane is locked in read-only version comparison mode (NAN-6288). */
  comparingVersion?: boolean;
  dirty: boolean;
  saving: boolean;
  valid: boolean;
  viewMode: ViewMode;
  onViewMode: (v: ViewMode) => void;
  onBack: () => void;
  /** Omitted for a read-only (archived) rule: no Save button. */
  onSave?: () => void;
  onDiscard?: () => void;
  onFormat?: () => void;
  onOpenTest?: () => void;
  onViewMatches?: () => void;
  onDuplicate?: () => void;
  onTogglePause?: () => void;
  onPromote?: () => void;
  onDemote?: () => void;
  onArchive?: () => void;
  onUnarchive?: () => void;
  onDelete?: () => void;
  onOpenTune?: () => void;
  lifecyclePending?: boolean;
  /** Disabled when FLOW/FORM lenses ship in later PRs. */
  enabledLenses?: ReadonlySet<ViewMode>;
  /** All folders the user can pick from in the meta-row folder chip
      (canonical + any folder currently used by a rule). When omitted the
      chip falls back to the canonical five plus the rule's current folder. */
  availableFolders?: string[];
  /** Called when the user picks (or creates) a folder via the meta-row chip.
      Empty string means "Uncategorized" (clear the folder field). When this
      is omitted, the chip renders read-only. */
  onFolderChange?: (folder: string) => void;
  /** Map of folder name → icon slug (NAN-730). Threaded into FolderChip so
      custom folders show their picked icon both in the trigger and the
      dropdown rows. Canonical folders ignore this map. */
  folderSettings?: Record<string, string>;
}

const MODE_TONE: Record<string, StatusTone> = { alerting: 'success', live: 'info', staging: 'neutral', paused: 'neutral' };

function ModePill({ mode }: { mode: string }) {
  const display = displayMode(mode);
  return (
    <StatusText tone={MODE_TONE[display] ?? 'neutral'} className="capitalize">
      {display}
    </StatusText>
  );
}

function SevChip({ severity }: { severity: string }) {
  const sev = normalizeSeverity(severity);
  return (
    <span className="text-[11px] font-medium capitalize" style={{ color: SEV_COLOR[sev] }}>
      {sev}
    </span>
  );
}

// Folder chip — interactive when `onChange` is set, otherwise a plain text
// chip. Lists canonical + custom folders + a "Create new folder" affordance.
// Saving is "fire-and-forget" via the parent's `onChange`; the parent owns
// API persistence (currently mirrors RuleRail.onMoveRule).
function FolderChip({
  current,
  availableFolders,
  onChange,
  folderSettings,
}: {
  current?: string;
  availableFolders: string[];
  onChange?: (folder: string) => void;
  /** Map of folder name → icon slug (NAN-730). Used to render the picked
      icon inline next to each folder option, including the trigger. */
  folderSettings?: Record<string, string>;
}) {
  const [open, setOpen] = useState(false);
  const [creating, setCreating] = useState(false);
  const [draft, setDraft] = useState('');
  const [error, setError] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);

  const display = current?.trim() || 'Uncategorized';
  const interactive = !!onChange;
  // Resolve the trigger icon: canonical folders keep `Folder`; custom
  // folders pick from folderSettings (falls back to generic Folder).
  const TriggerIcon = (() => {
    if (!current?.trim()) return Folder;
    const lower = current.trim().toLowerCase();
    const canonical = ['network', 'identity', 'endpoint', 'cloud', 'uncategorized'];
    if (canonical.includes(lower)) return Folder;
    return iconForSlug(folderSettings?.[current]);
  })();

  // Stable, sorted list — canonical first in their canonical order, custom
  // alphabetically below.
  const CANONICAL = ['Network', 'Identity', 'Endpoint', 'Cloud', 'Uncategorized'];
  const canonicalSet = new Set(CANONICAL.map((c) => c.toLowerCase()));
  const customFolders = availableFolders
    .filter((f) => !canonicalSet.has(f.toLowerCase()))
    .sort((a, b) => a.localeCompare(b));

  const startCreate = () => {
    setError(null);
    setDraft('');
    setCreating(true);
    requestAnimationFrame(() => inputRef.current?.focus());
  };

  const cancelCreate = () => {
    setCreating(false);
    setError(null);
    setDraft('');
  };

  const submitCreate = () => {
    const raw = draft.trim();
    if (!raw) {
      cancelCreate();
      return;
    }
    if (!META_CUSTOM_FOLDER_RE.test(raw)) {
      setError('Letters, numbers, dash, underscore. Up to 50 chars.');
      return;
    }
    if (!onChange) return;
    onChange(raw);
    setOpen(false);
    cancelCreate();
  };

  const select = (folder: string) => {
    if (!onChange) return;
    // Send empty string to clear (folder cleared = "Uncategorized").
    onChange(folder === 'Uncategorized' ? '' : folder);
    setOpen(false);
    cancelCreate();
  };

  if (!interactive) {
    return (
      <span className="inline-flex items-center gap-1 h-6 px-1.5 rounded-[4px] text-muted-foreground whitespace-nowrap" data-testid="rule-folder-chip">
        <TriggerIcon className="w-3 h-3" strokeWidth={1.75} />
        <span className="text-[11px]">Folder</span>
        <span className="text-[11px] font-mono text-foreground">{display}</span>
      </span>
    );
  }

  return (
    <Popover open={open} onOpenChange={(o) => { setOpen(o); if (!o) cancelCreate(); }}>
      <PopoverTrigger asChild>
        <button
          type="button"
          className="inline-flex items-center gap-1 h-6 px-1.5 rounded-[4px] text-muted-foreground hover:text-foreground hover:bg-[color-mix(in_srgb,var(--foreground)_4%,transparent)] transition-colors whitespace-nowrap"
          title="Change folder"
          data-testid="rule-folder-chip"
        >
          <TriggerIcon className="w-3 h-3" strokeWidth={1.75} />
          <span className="text-[11px]">Folder</span>
          <span className="text-[11px] font-mono text-foreground">{display}</span>
          <ChevronDown className="w-3 h-3 text-muted-foreground/70" strokeWidth={1.75} />
        </button>
      </PopoverTrigger>
      <PopoverContent className="w-[220px] p-1" align="start" sideOffset={4}>
        <div className="px-2 pt-1.5 pb-1 text-[11px] text-muted-foreground">
          Built-in
        </div>
        {CANONICAL.map((name) => {
          const isActive = (current?.trim().toLowerCase() ?? '') === name.toLowerCase()
            || (!current?.trim() && name === 'Uncategorized');
          return (
            <button
              key={name}
              type="button"
              onClick={() => select(name)}
              className={cn(
                'w-full text-left flex items-center gap-1.5 h-7 px-2 rounded-sm text-[12px] transition-colors',
                isActive
                  ? 'bg-primary/10 text-primary'
                  : 'text-foreground hover:bg-[color-mix(in_srgb,var(--foreground)_4%,transparent)]',
              )}
            >
              <Folder className="w-3 h-3 text-muted-foreground" strokeWidth={1.75} />
              <span className="font-mono">{name}</span>
            </button>
          );
        })}
        {customFolders.length > 0 && (
          <>
            <div className="px-2 pt-2 pb-1 text-[11px] text-muted-foreground">
              Custom
            </div>
            {customFolders.map((name) => {
              const isActive = (current?.trim().toLowerCase() ?? '') === name.toLowerCase();
              const RowIcon = iconForSlug(folderSettings?.[name]);
              return (
                <button
                  key={name}
                  type="button"
                  onClick={() => select(name)}
                  className={cn(
                    'w-full text-left flex items-center gap-1.5 h-7 px-2 rounded-sm text-[12px] transition-colors',
                    isActive
                      ? 'bg-primary/10 text-primary'
                      : 'text-foreground hover:bg-[color-mix(in_srgb,var(--foreground)_4%,transparent)]',
                  )}
                >
                  <RowIcon className="w-3 h-3 text-muted-foreground" strokeWidth={1.75} />
                  <span className="font-mono">{name}</span>
                </button>
              );
            })}
          </>
        )}
        <div className="border-t border-border mt-1 pt-1">
          {creating ? (
            <div className="px-1 pb-1 space-y-1">
              <div className="flex items-center gap-1.5">
                <FolderPlus className="w-3 h-3 text-muted-foreground shrink-0" strokeWidth={1.75} />
                <Input
                  ref={inputRef}
                  value={draft}
                  onChange={(e) => {
                    setDraft(e.target.value);
                    if (error) setError(null);
                  }}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      e.preventDefault();
                      submitCreate();
                    } else if (e.key === 'Escape') {
                      e.preventDefault();
                      cancelCreate();
                    }
                  }}
                  placeholder="folder name"
                  maxLength={50}
                  className="h-6 px-1.5 text-[11.5px] font-mono"
                />
                <button
                  type="button"
                  onClick={cancelCreate}
                  className="h-5 w-5 inline-flex items-center justify-center rounded text-muted-foreground hover:text-foreground"
                  aria-label="Cancel"
                >
                  <X className="w-3 h-3" strokeWidth={2} />
                </button>
              </div>
              {error && (
                <div className="text-[10px] font-mono text-[var(--destructive)] pl-5">
                  {error}
                </div>
              )}
            </div>
          ) : (
            <button
              type="button"
              onClick={startCreate}
              className="w-full text-left inline-flex items-center gap-1.5 h-7 px-2 rounded-sm text-[12px] text-muted-foreground hover:text-foreground hover:bg-[color-mix(in_srgb,var(--foreground)_4%,transparent)] transition-colors"
            >
              <FolderPlus className="w-3 h-3" strokeWidth={1.75} />
              <span className="font-mono">New folder…</span>
            </button>
          )}
        </div>
      </PopoverContent>
    </Popover>
  );
}

export function MetaChipStrip({
  metadata,
  availableFolders,
  onFolderChange,
  folderSettings,
  savedMode,
}: {
  metadata: Metadata;
  availableFolders?: string[];
  onFolderChange?: (folder: string) => void;
  folderSettings?: Record<string, string>;
  /** Saved mode already shown beside the title; the strip repeats the mode only when the draft differs. */
  savedMode?: string;
}) {
  const showMode = !savedMode || displayMode(metadata.mode || 'staging') !== displayMode(savedMode);
  const tactics = (metadata.mitre_tactics || '').split(',').map((s) => s.trim()).filter(Boolean);
  const techniques = (metadata.mitre_techniques || '').split(',').map((s) => s.trim()).filter(Boolean);
  const tags = (metadata.tags || '').split(',').map((s) => s.trim()).filter(Boolean);
  const sched = cronHuman(metadata.schedule);

  return (
    // NAN-5783: wrap onto a second row rather than scroll sideways behind a
    // hidden scrollbar (tags were cut off at "#" with pivt open).
    <div
      className="min-h-9 flex flex-wrap items-center px-4 py-1.5 gap-x-2 gap-y-1 border-t border-border/40 bg-background/60"
      data-testid="rule-editor-meta-strip"
    >
      <span className="inline-flex items-center gap-1 h-6 px-1.5 rounded-[4px] text-muted-foreground whitespace-nowrap">
        <span className="text-[11px]">Severity</span>
        <SevChip severity={metadata.severity || 'medium'} />
      </span>

      {showMode && (
        <span className="inline-flex items-center gap-1 h-6 px-1.5 rounded-[4px] text-muted-foreground whitespace-nowrap">
          <span className="text-[11px]">Mode</span>
          <span className="text-[11px] font-mono text-foreground">{metadata.mode || 'staging'}</span>
        </span>
      )}

      <FolderChip
        current={metadata.folder}
        availableFolders={availableFolders ?? []}
        onChange={onFolderChange}
        folderSettings={folderSettings}
      />

      <span className="inline-flex items-center gap-1 h-6 px-1.5 rounded-[4px] text-muted-foreground whitespace-nowrap">
        <Clock className="w-3 h-3" strokeWidth={1.75} />
        <span className="text-[11px]">Schedule</span>
        <span className="text-[11px] font-mono text-foreground">{sched}</span>
      </span>

      {(metadata.dataset === 'deviations' || metadata.baseline_version) && (
        <>
          <span
            data-testid="rule-baseline-version-pill"
            className="inline-flex items-center gap-1 h-6 px-1.5 rounded-[4px] text-muted-foreground whitespace-nowrap"
          >
            <span className="text-[11px]">Dataset</span>
            <span className="text-[11px] font-mono text-foreground">{metadata.dataset || 'deviations'}</span>
            {metadata.baseline_version && (
              <span className="ml-0.5 rounded-sm border border-border bg-card px-1 text-[10px] font-mono text-primary">
                v{metadata.baseline_version}
              </span>
            )}
          </span>
        </>
      )}

      {tactics.length > 0 && (
        <>
          <span className="inline-flex items-center gap-1 h-6 px-1.5 rounded-[4px] text-muted-foreground whitespace-nowrap">
            <span className="text-[11px]">MITRE</span>
            <span className="font-mono text-[11px] text-foreground">{tactics[0]}</span>
            {techniques[0] && (
              <span className="font-mono text-[11px] text-foreground">{techniques[0]}</span>
            )}
            {techniques.length > 1 && (
              <span className="font-mono text-[10px] text-muted-foreground">+{techniques.length - 1}</span>
            )}
          </span>
        </>
      )}

      <div className="flex-1 min-w-0" />

      {tags.length > 0 && (
        // NAN-5783: tags wrap with the strip; a long tag ellipsizes at 160px
        // with the full tag in a focusable tooltip, and the tags past the
        // first three are a "+N" disclosure listing every one of them.
        <div className="flex flex-wrap items-center gap-1 min-w-0 max-w-full" data-testid="rule-editor-meta-tags">
          {tags.slice(0, 3).map((t) => (
            <span
              key={t}
              data-testid="rule-editor-meta-tag"
              className="inline-flex items-center min-w-0 max-w-[160px] h-5 px-1.5 rounded-[3px]"
              style={{ background: 'color-mix(in srgb, var(--foreground) 4%, transparent)' }}
            >
              <TruncatedText text={`#${t}`} className="font-mono text-[10px] leading-5 text-muted-foreground" />
            </span>
          ))}
          {tags.length > 3 && (
            <Popover>
              <PopoverTrigger asChild>
                <button
                  type="button"
                  data-testid="rule-editor-meta-more-tags"
                  aria-label={`Show ${tags.length - 3} more tags`}
                  className="font-mono text-[10px] text-muted-foreground hover:text-foreground h-5 px-1 rounded-[3px] whitespace-nowrap cursor-pointer outline-none focus-visible:ring-1 focus-visible:ring-ring"
                >
                  +{tags.length - 3}
                </button>
              </PopoverTrigger>
              <PopoverContent align="end" className="w-auto max-w-[320px] p-2" data-testid="rule-editor-meta-more-tags-list">
                <ul className="flex flex-col gap-0.5" aria-label="More tags">
                  {tags.slice(3).map((t) => (
                    <li key={t} className="font-mono text-[10.5px] text-foreground/80 [overflow-wrap:anywhere]">
                      #{t}
                    </li>
                  ))}
                </ul>
              </PopoverContent>
            </Popover>
          )}
        </div>
      )}
    </div>
  );
}

export function EditorTopBar({
  metadata,
  query,
  isNewMode,
  apiMode,
  archived,
  comparingVersion = false,
  dirty,
  saving,
  valid,
  viewMode,
  onViewMode,
  onBack,
  onSave,
  onDiscard,
  onFormat,
  onOpenTest,
  onViewMatches,
  onDuplicate,
  onTogglePause,
  onPromote,
  onDemote,
  onArchive,
  onUnarchive,
  onDelete,
  onOpenTune,
  lifecyclePending = false,
  enabledLenses,
  availableFolders,
  onFolderChange,
  folderSettings,
}: EditorTopBarProps) {
  const lenses: ReadonlySet<ViewMode> = enabledLenses ?? new Set<ViewMode>(['code']);
  const title = metadata.title || (isNewMode ? 'untitled_rule' : '…');
  const effectiveMode = isNewMode ? 'staging' : apiMode || metadata.mode || 'staging';
  const paused = effectiveMode === 'paused';
  // Promote advances staging → live → alerting; Demote walks it back. Paused
  // and archived rules can't be promoted/demoted (resume/unarchive first).
  const promotable = !paused && !archived && (effectiveMode === 'staging' || effectiveMode === 'live');
  const demotable = !paused && !archived && (effectiveMode === 'live' || effectiveMode === 'alerting');
  const promoteTarget = effectiveMode === 'staging' ? 'live' : 'alerting';
  const demoteTarget = effectiveMode === 'alerting' ? 'live' : 'staging';
  const promoteToAlertingBlocked =
    promoteTarget === 'alerting' && isDeviationsRule(metadata.dataset, query);

  return (
    <div className="border-b border-border bg-background shrink-0">
      {/* NAN-5783: the row wraps. In a narrow editor column (pivt open at
          1280) the title block squeezed to nothing, the mode pill was drawn
          over the CODE/FLOW/FORM switch and Test rule ran under the inspector
          rail. Now the title keeps a 160px basis and the controls move to a
          second row together. */}
      <div className="min-h-12 py-2 flex flex-wrap items-center px-4 gap-x-3 gap-y-2" data-testid="rule-editor-top-row">
        <Button variant="ghost" size="icon" className="h-7 w-7 shrink-0" onClick={onBack} aria-label="Back">
          <ArrowLeft className="w-3.5 h-3.5" strokeWidth={1.75} />
        </Button>

        <div className="flex items-center gap-2 min-w-0 flex-1 basis-[160px]">
          <TruncatedText text={title} className="text-[14px] font-mono font-semibold text-foreground" />
          {/* NAN-5683: an archived rule has no running mode — the ARCHIVED chip is its state. */}
          {!isNewMode && !archived && (
            <span className="shrink-0">
              <ModePill mode={effectiveMode} />
            </span>
          )}
          {archived && (
            <StatusText className="shrink-0">Archived</StatusText>
          )}
          {dirty && (
            <StatusText tone="warning" className="shrink-0">
              Unsaved
            </StatusText>
          )}
          {isNewMode && (
            <StatusText className="shrink-0">Draft</StatusText>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-x-3 gap-y-2 ml-auto" data-testid="rule-editor-top-actions">
          <div
            className="inline-flex items-center rounded-md border border-border p-0.5 text-muted-foreground shrink-0"
            style={{ background: 'color-mix(in srgb, var(--foreground) 4%, transparent)' }}
          >
            {(['code', 'flow', 'form'] as ViewMode[]).map((m) => {
              const enabled = lenses.has(m);
              const active = viewMode === m;
              const Icon = m === 'code' ? Terminal : m === 'flow' ? Share2 : ListIcon;
              return (
                <button
                  key={m}
                  type="button"
                  onClick={() => enabled && onViewMode(m)}
                  disabled={!enabled}
                  className={cn(
                    'h-6 px-2 rounded-[3px] text-[11.5px] font-medium capitalize transition-colors inline-flex items-center gap-1',
                    active
                      ? 'bg-muted text-foreground'
                      : enabled
                        ? 'hover:text-foreground'
                        : 'opacity-40 cursor-not-allowed',
                  )}
                  title={!enabled ? `${m[0].toUpperCase()}${m.slice(1)} view coming soon` : undefined}
                >
                  <Icon className={cn('w-3 h-3', m === 'flow' && 'rotate-90')} strokeWidth={1.75} />
                  {m}
                </button>
              );
            })}
          </div>

          <Separator orientation="vertical" className="h-6" />

          {onViewMatches && (
            <Button variant="outline" size="sm" className="h-7 text-[11.5px] px-2.5 gap-1.5" onClick={onViewMatches}>
              <Focus className="w-3 h-3" strokeWidth={1.75} />
              Matches
            </Button>
          )}
          {onOpenTest && (
            <span
              className={cn('inline-flex', comparingVersion && 'cursor-not-allowed')}
              title={comparingVersion ? COMPARE_LOCK_TOOLTIP : undefined}
            >
              <Button
                variant="outline"
                size="sm"
                className="h-7 text-[11.5px] px-2.5 gap-1.5"
                onClick={comparingVersion ? undefined : onOpenTest}
                disabled={comparingVersion}
                aria-description={comparingVersion ? COMPARE_LOCK_TOOLTIP : undefined}
              >
                <Play className="w-3 h-3" strokeWidth={1.75} />
                Test rule
              </Button>
            </span>
          )}

          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button variant="ghost" size="icon" className="h-7 w-7" aria-label="Rule actions">
                <MoreHorizontal className="w-3.5 h-3.5" strokeWidth={1.75} />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="min-w-[200px]">
              <DropdownMenuLabel density="compact">Rule actions</DropdownMenuLabel>
              {onDuplicate && (
                <DropdownMenuItem density="compact" onClick={onDuplicate}>
                  <Copy strokeWidth={1.5} />
                  Duplicate rule
                </DropdownMenuItem>
              )}
              {onFormat && (
                comparingVersion ? (
                  <span className="block cursor-not-allowed" title={COMPARE_LOCK_TOOLTIP}>
                    <DropdownMenuItem
                      density="compact"
                      disabled
                      aria-description={COMPARE_LOCK_TOOLTIP}
                    >
                      <AlignLeft strokeWidth={1.5} />
                      Format query
                    </DropdownMenuItem>
                  </span>
                ) : (
                  <DropdownMenuItem density="compact" onClick={onFormat}>
                    <AlignLeft strokeWidth={1.5} />
                    Format query
                  </DropdownMenuItem>
                )
              )}
              {onDiscard && (
                comparingVersion ? (
                  <span className="block cursor-not-allowed" title={COMPARE_LOCK_TOOLTIP}>
                    <DropdownMenuItem
                      density="compact"
                      disabled
                      aria-description={COMPARE_LOCK_TOOLTIP}
                    >
                      <Undo2 strokeWidth={1.5} />
                      Discard changes
                    </DropdownMenuItem>
                  </span>
                ) : (
                  <DropdownMenuItem
                    density="compact"
                    onClick={onDiscard}
                    disabled={!dirty}
                  >
                    <Undo2 strokeWidth={1.5} />
                    Discard changes
                  </DropdownMenuItem>
                )
              )}
              {onOpenTune && (
                <DropdownMenuItem density="compact" onClick={onOpenTune}>
                  <PivtIcon strokeWidth={1.5} />
                  <EnterpriseTerm id="ai-tuning" nested>pivt tune</EnterpriseTerm> rule
                </DropdownMenuItem>
              )}
              {/* bg-border: the shared separator's bg-muted is invisible on the dark popover. */}
              <DropdownMenuSeparator className="bg-border" />
              <DropdownMenuLabel density="compact">Lifecycle</DropdownMenuLabel>
              {onPromote && promotable && (
                <DropdownMenuItem
                  density="compact"
                  onClick={promoteToAlertingBlocked ? undefined : onPromote}
                  disabled={lifecyclePending || promoteToAlertingBlocked}
                  title={promoteToAlertingBlocked ? DEVIATIONS_ALERTING_DISABLED_REASON : undefined}
                  aria-description={promoteToAlertingBlocked ? DEVIATIONS_ALERTING_DISABLED_REASON : undefined}
                  data-testid={promoteToAlertingBlocked ? 'promote-alerting-disabled' : undefined}
                >
                  <ArrowUp strokeWidth={1.5} />
                  Promote to {promoteTarget}
                </DropdownMenuItem>
              )}
              {onDemote && demotable && (
                <DropdownMenuItem density="compact" onClick={onDemote} disabled={lifecyclePending}>
                  <ArrowDown strokeWidth={1.5} />
                  Demote to {demoteTarget}
                </DropdownMenuItem>
              )}
              {onTogglePause && (
                <DropdownMenuItem density="compact" onClick={onTogglePause} disabled={lifecyclePending}>
                  {paused ? (
                    <>
                      <KeyRound strokeWidth={1.5} />
                      Resume rule
                    </>
                  ) : (
                    <>
                      <Clock strokeWidth={1.5} />
                      Pause rule
                    </>
                  )}
                </DropdownMenuItem>
              )}
              {onArchive && !archived && (
                <DropdownMenuItem density="compact" onClick={onArchive} variant="destructive">
                  <X strokeWidth={1.5} />
                  Archive rule
                </DropdownMenuItem>
              )}
              {onUnarchive && archived && (
                <DropdownMenuItem density="compact" onClick={onUnarchive}>
                  <Users strokeWidth={1.5} />
                  Unarchive rule
                </DropdownMenuItem>
              )}
              {onDelete && (
                <DropdownMenuItem density="compact" onClick={onDelete} variant="destructive">
                  <AlertCircle strokeWidth={1.5} />
                  Delete forever
                </DropdownMenuItem>
              )}
            </DropdownMenuContent>
          </DropdownMenu>

          {/* NAN-5842: the rule actions group (Matches, Test rule, overflow)
              ends here; the 1px divider sets it apart from Save, the same
              divider the lens switch uses above. */}
          {onSave && <Separator orientation="vertical" className="h-6" data-testid="rule-editor-actions-divider" />}

          {onSave && (
            <span
              className={cn('inline-flex', comparingVersion && 'cursor-not-allowed')}
              title={comparingVersion ? COMPARE_LOCK_TOOLTIP : undefined}
            >
              <Button
                onClick={comparingVersion ? undefined : onSave}
                disabled={comparingVersion || !dirty || !valid || saving}
                aria-description={comparingVersion ? COMPARE_LOCK_TOOLTIP : undefined}
                className={cn('h-7 text-[11.5px] px-3 gap-1.5', (!dirty || comparingVersion) && 'opacity-60')}
              >
                <Save className="w-3 h-3" strokeWidth={1.75} />
                {/* NAN-5317: an unsaved new-rule draft is never "Saved". */}
                {saving ? 'Saving…' : isNewMode ? 'Create rule' : dirty ? 'Save rule' : 'Saved'}
              </Button>
            </span>
          )}
        </div>
      </div>

      <MetaChipStrip
        metadata={metadata}
        availableFolders={availableFolders}
        onFolderChange={comparingVersion ? undefined : onFolderChange}
        folderSettings={folderSettings}
        savedMode={!isNewMode && !archived ? effectiveMode : undefined}
      />
    </div>
  );
}

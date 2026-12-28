// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-526 — right-side parser preview pane.
// Tabs: Overview | VRL | Schema | Import options
// Footer: Linked/Forked toggle · Source Config picker · Import as draft

import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  Check,
  GitCommit,
  Link as LinkIcon,
  Eye,
  X,
  GitFork,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { cn } from '@/lib/utils';
import { InfoTip } from '@/components/ui/info-tip';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip';
import { PermissionAction } from '@/components/repositories/PermissionAction';
import type { ActionAccess } from '@/components/repositories/repository-action-policy';
import type { SourceConfiguration } from '@/lib/api/types';
import type { ParserImportPreview } from '@/lib/api/parser-repositories';
import { CategoryChip, StatusChip, TransportChip } from './chips';
import type { RepoParserView, RepoTransport } from './helpers';
import { VrlLine } from '@/components/editor/VrlHighlight';
import { useVrlHighlight } from '@/components/editor/use-vrl-highlight';
import { Term } from '@/components/ui/term';

interface PreviewProps {
  parser: RepoParserView;
  preview: ParserImportPreview | null;
  previewLoading: boolean;
  importMode: 'linked' | 'forked';
  onChangeImportMode: (m: 'linked' | 'forked') => void;
  selectedConfigId: string | null;
  onChangeConfigId: (id: string | null) => void;
  sourceTypeInput: string;
  onChangeSourceType: (s: string) => void;
  configs: SourceConfiguration[];
  importing: boolean;
  onImport: () => void;
  onClose: () => void;
  onViewDiff: (logSourceId: string) => void;
  onOpenLogSource: (logSourceId: string) => void;
  importAccess: ActionAccess;
  diffAccess: ActionAccess;
  openLogSourceAccess: ActionAccess;
}

export function ParserRepoPreview({
  parser,
  preview,
  previewLoading,
  importMode,
  onChangeImportMode,
  selectedConfigId,
  onChangeConfigId,
  sourceTypeInput,
  onChangeSourceType,
  configs,
  importing,
  onImport,
  onClose,
  onViewDiff,
  onOpenLogSource,
  importAccess,
  diffAccess,
  openLogSourceAccess,
}: PreviewProps) {
  const [tab, setTab] = useState<'overview' | 'vrl' | 'schema' | 'import'>('overview');

  useEffect(() => {
    setTab('overview');
  }, [parser.id]);

  const isImported = parser.status === 'IMPORTED';
  const isDrift = parser.status === 'DRIFT';
  const isUpdated = parser.status === 'UPDATED';
  const isDeleted = parser.status === 'DELETED';

  const linkedLogSourceId = parser.raw.linked_log_source_id ?? preview?.existing_log_source_id ?? null;

  return (
    <aside
      aria-label="Parser preview"
      className="flex w-full min-w-0 shrink-0 flex-col overflow-hidden rounded-md border border-border lg:sticky lg:top-6 lg:max-h-[calc(100vh-7rem)] lg:w-[400px] xl:w-[440px]"
    >
      {/* Header */}
      <div className="px-4 pt-4 pb-0 shrink-0">
        <div className="flex items-start gap-2.5">
          <div className="flex-1 min-w-0">
            <StatusChip status={parser.status} />
            <h2 className="mt-1 font-mono text-[13px] font-medium leading-[19px] text-foreground [overflow-wrap:anywhere]">
              {parser.name}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="h-7 w-7 rounded-md flex items-center justify-center text-muted-foreground hover:text-foreground hover:bg-foreground/5 shrink-0"
            aria-label="Close preview"
          >
            <X className="h-4 w-4" strokeWidth={1.5} />
          </button>
        </div>

        {/* Commit / author strip */}
        <div className="mt-2 flex items-center gap-x-3 gap-y-1 text-[11.5px] font-mono text-muted-foreground flex-wrap">
          <span className="flex items-center gap-1">
            <GitCommit className="w-[11px] h-[11px]" strokeWidth={1.5} />
            {parser.commit}
          </span>
          {parser.version && (
            <span>v{parser.version}</span>
          )}
          {parser.updated && (
            <span>{parser.updated}</span>
          )}
        </div>

        {/* Tabs */}
        <div className="flex items-center gap-0.5 mt-3 -mb-px">
          {(
            [
              { id: 'overview', label: 'Overview', disabled: false },
              { id: 'vrl', label: 'VRL', disabled: false },
              { id: 'schema', label: 'Schema', disabled: false },
              { id: 'import', label: 'Import', disabled: isDeleted || isImported },
            ] as const
          ).map((t) => (
            <button
              key={t.id}
              type="button"
              disabled={t.disabled}
              onClick={() => setTab(t.id)}
              className={cn(
                'px-2.5 h-8 text-[12px] border-b-2 transition-colors font-medium',
                tab === t.id
                  ? 'border-primary text-foreground'
                  : t.disabled
                    ? 'border-transparent text-muted-foreground/60 cursor-not-allowed'
                    : 'border-transparent text-muted-foreground hover:text-foreground',
              )}
            >
              {t.label}
              {t.id === 'vrl' && isUpdated && (
                <span className="ml-1 text-[11px] text-warning">Updated</span>
              )}
              {t.id === 'vrl' && isDrift && (
                <span className="ml-1 text-[11px] text-destructive">Drift</span>
              )}
            </button>
          ))}
        </div>
      </div>

      {/* Content */}
      <div className="flex-1 min-h-0 overflow-auto border-t border-border">
        {tab === 'overview' && (
          <OverviewPane
            parser={parser}
            onViewDiff={onViewDiff}
            importable={!isImported && !isDeleted}
            selectedConfigId={selectedConfigId}
            onChangeConfigId={onChangeConfigId}
            sourceTypeInput={sourceTypeInput}
            onChangeSourceType={onChangeSourceType}
            configs={configs}
            diffAccess={diffAccess}
          />
        )}
        {tab === 'vrl' && <VrlPane parser={parser} />}
        {tab === 'schema' && <SchemaPane parser={parser} />}
        {tab === 'import' && (
          <ImportOptionsPane
            parser={parser}
            preview={preview}
            previewLoading={previewLoading}
            importMode={importMode}
            onChangeImportMode={onChangeImportMode}
          />
        )}
      </div>

      {/* Footer actions */}
      <div className="shrink-0 border-t border-border px-4 py-3 flex items-center gap-2">
        {isImported && linkedLogSourceId ? (
          <>
            <div className="flex-1 flex items-center gap-1.5 text-[11px] text-muted-foreground">
              <Check className="w-[11px] h-[11px] text-success" strokeWidth={2} />
              Feeding the imported log source
            </div>
            <PermissionAction access={openLogSourceAccess}>
              <button
                type="button"
                onClick={() => onOpenLogSource(linkedLogSourceId)}
                disabled={!openLogSourceAccess.allowed}
                className="h-8 px-3 rounded-md border border-border hover:bg-muted text-[12px] font-medium text-foreground/80 disabled:opacity-60 disabled:cursor-not-allowed"
              >
                View log source
              </button>
            </PermissionAction>
          </>
        ) : isDeleted ? (
          <>
            <div className="flex-1 text-[11px] text-muted-foreground">
              This parser was removed upstream.
            </div>
          </>
        ) : isDrift && linkedLogSourceId ? (
          <>
            <div className="flex-1 text-[11px] text-muted-foreground">
              Forked copy diverges from upstream.
            </div>
            <PermissionAction access={diffAccess}>
              <button
                type="button"
                onClick={() => onViewDiff(linkedLogSourceId)}
                disabled={!diffAccess.allowed}
                className="h-8 px-3 rounded-md border border-border hover:bg-muted text-[12px] font-medium text-foreground/80 flex items-center gap-1.5 disabled:opacity-60 disabled:cursor-not-allowed"
              >
                <Eye className="w-[12px] h-[12px]" strokeWidth={1.5} />
                Resolve
              </button>
            </PermissionAction>
          </>
        ) : isUpdated && linkedLogSourceId ? (
          <>
            <div className="flex-1 text-[11px] text-muted-foreground">
              A linked parser update is available.
            </div>
            <PermissionAction access={diffAccess}>
              <button
                type="button"
                onClick={() => onViewDiff(linkedLogSourceId)}
                disabled={!diffAccess.allowed}
                className="h-8 px-3 rounded-md border border-border hover:bg-muted text-[12px] font-medium text-foreground/80 flex items-center gap-1.5 disabled:opacity-60 disabled:cursor-not-allowed"
              >
                <Eye className="w-[12px] h-[12px]" strokeWidth={1.5} />
                View diff
              </button>
            </PermissionAction>
          </>
        ) : (
          <>
            <div className="flex items-center rounded-md border border-border overflow-hidden shrink-0">
              <ModeBtn
                active={importMode === 'linked'}
                onClick={() => onChangeImportMode('linked')}
                label="Linked"
                tooltip="Auto-update from upstream"
              />
              <div className="w-px self-stretch bg-border" />
              <ModeBtn
                active={importMode === 'forked'}
                onClick={() => onChangeImportMode('forked')}
                label="Forked"
                tooltip="Edit locally; drift surfaces when upstream changes"
              />
            </div>
            <div className="flex-1" />
            <button
              type="button"
              onClick={() => setTab('import')}
              className="h-8 px-2.5 rounded-md text-muted-foreground hover:text-foreground hover:bg-foreground/5 text-[11.5px] shrink-0"
            >
              Options
            </button>
            <PermissionAction access={importAccess}>
              <button
                type="button"
                onClick={onImport}
                disabled={
                  importing ||
                  previewLoading ||
                  (preview?.already_imported ?? false) ||
                  !importAccess.allowed
                }
                className={cn(
                  'h-8 px-3 rounded-md text-[12px] font-medium flex items-center gap-1.5 shrink-0 disabled:opacity-60 disabled:cursor-not-allowed',
                  importing || previewLoading
                    ? 'bg-primary/60 text-primary-foreground cursor-not-allowed'
                    : 'bg-primary text-primary-foreground hover:bg-primary/90',
                )}
              >
                {importing ? (
                  <LoadingIcon variant="parse" className="w-[12px] h-[12px]" strokeWidth={2} />
                ) : null}
                Import
              </button>
            </PermissionAction>
          </>
        )}
      </div>
    </aside>
  );
}

function ModeBtn({
  active,
  onClick,
  label,
  tooltip,
}: {
  active: boolean;
  onClick: () => void;
  label: string;
  tooltip: string;
}) {
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <button
          type="button"
          onClick={onClick}
          className={cn(
            'h-8 px-2.5 flex items-center gap-1.5 text-[11px] font-medium transition',
            active
              ? 'bg-primary/10 text-primary'
              : 'text-muted-foreground hover:text-foreground hover:bg-foreground/5',
          )}
        >
          <span
            className={cn(
              'w-1.5 h-1.5 rounded-full',
              active ? 'bg-primary' : 'bg-muted-foreground/50',
            )}
          />
          {label}
        </button>
      </TooltipTrigger>
      <TooltipContent>{tooltip}</TooltipContent>
    </Tooltip>
  );
}

// ==================================================================
// Overview tab
// ==================================================================

function OverviewPane({
  parser,
  onViewDiff,
  importable,
  selectedConfigId,
  onChangeConfigId,
  sourceTypeInput,
  onChangeSourceType,
  configs,
  diffAccess,
}: {
  parser: RepoParserView;
  onViewDiff: (logSourceId: string) => void;
  importable: boolean;
  selectedConfigId: string | null;
  onChangeConfigId: (id: string | null) => void;
  sourceTypeInput: string;
  onChangeSourceType: (s: string) => void;
  configs: SourceConfiguration[];
  diffAccess: ActionAccess;
}) {
  const linkedId = parser.raw.linked_log_source_id ?? null;
  // NAN-1149: enrichment parsers don't describe a log source_type/transport;
  // they route a per-source mapping into a target table. Surface that pair
  // instead of the log-routing fields.
  const isEnrichment = parser.raw.kind === 'enrichment';
  // NAN-1932: the source_type + dispatch controls used to live only in the
  // Import tab, which users didn't discover. Surface them here on the default
  // landing tab whenever the parser is actually importable (not already
  // imported/deleted) and not an enrichment parser (no log routing to pick).
  const showRouting = importable && !isEnrichment;
  return (
    <div className="p-4 space-y-4">
      <div>
        <div className="text-[11.5px] text-muted-foreground mb-1.5">
          Description
        </div>
        <div className="text-[12.5px] text-foreground/80 leading-relaxed">
          {parser.desc !== '-' ? parser.desc : 'No description provided.'}
        </div>
      </div>

      {/* Routing — source_type + dispatch config, the two fields users most
          often adjust before importing. Grouped in a card so they read as the
          actionable settings on this tab. */}
      {showRouting && (
        <div className="space-y-4">
          <SourceTypeField
            sourceTypeInput={sourceTypeInput}
            onChangeSourceType={onChangeSourceType}
          />
          <DispatchFromField
            parser={parser}
            configs={configs}
            selectedConfigId={selectedConfigId}
            onChangeConfigId={onChangeConfigId}
          />
        </div>
      )}

      <div className="grid grid-cols-2 gap-3">
        {isEnrichment ? (
          <>
            <Meta
              k="Enrich kind"
              v={<span className="font-mono">{parser.raw.enrich_kind || '-'}</span>}
            />
            <Meta
              k="Enrich source"
              v={<span className="font-mono">{parser.raw.enrich_source || '-'}</span>}
            />
            <Meta
              k="Target table"
              v={<span className="font-mono">{parser.raw.target_table || '-'}</span>}
            />
            {parser.transport && <Meta k="Transport" v={<TransportChip t={parser.transport} />} />}
          </>
        ) : (
          <>
            {/* When the editable Source type field is shown above, don't repeat
                it read-only here. */}
            {!showRouting && (
              <Meta
                k="Source type"
                v={<span className="font-mono">{parser.sourceType}</span>}
              />
            )}
            <Meta
              k="Transport"
              v={parser.transport ? <TransportChip t={parser.transport} /> : <span>-</span>}
            />
          </>
        )}
        <Meta
          k="Category"
          v={parser.category ? <CategoryChip cat={parser.category} /> : <span>-</span>}
        />
        <Meta k="Vendor / product" v={[parser.vendor, parser.product].filter(Boolean).join(' / ') || '-'} />
        <Meta
          k="Path"
          v={
            <span className="font-mono text-[11.5px] text-muted-foreground truncate block">
              {parser.path}
            </span>
          }
        />
        {parser.importMode && parser.status !== 'AVAILABLE' && (
          <Meta
            k="Import mode"
            v={
              <span
                className={cn(
                  'font-mono text-[11px]',
                  parser.importMode === 'linked' ? 'text-success' : 'text-foreground/80',
                )}
              >
                {parser.importMode}
              </span>
            }
          />
        )}
      </div>

      {/* Drift warning */}
      {parser.status === 'DRIFT' && (
        <div className="rounded-md border border-destructive/30 bg-destructive/5 px-3 py-2.5">
          <div className="flex items-center gap-1.5 text-[12px] font-medium text-destructive mb-1">
            <AlertTriangle className="w-[12px] h-[12px]" strokeWidth={2} />
            Forked copy diverges from upstream
          </div>
          <div className="text-[11.5px] text-muted-foreground leading-relaxed">
            Open the diff to merge upstream or keep your local edits.
          </div>
          {linkedId && (
            <PermissionAction access={diffAccess}>
              <button
                type="button"
                onClick={() => onViewDiff(linkedId)}
                disabled={!diffAccess.allowed}
                className="mt-2 h-7 px-2.5 rounded-md border border-destructive/30 text-destructive text-[11.5px] hover:bg-destructive/10 inline-flex items-center gap-1 disabled:opacity-60 disabled:cursor-not-allowed"
              >
                <Eye className="w-[10px] h-[10px]" strokeWidth={1.5} />
                View diff
              </button>
            </PermissionAction>
          )}
        </div>
      )}

      {/* Updated hint */}
      {parser.status === 'UPDATED' && (
        <div className="rounded-md border border-warning/30 bg-warning/5 px-3 py-2.5">
          <div className="flex items-center gap-1.5 text-[12px] font-medium text-warning mb-1">
            <ArrowUpRight className="w-[12px] h-[12px]" strokeWidth={2} />
            Upstream update available
          </div>
          <div className="text-[11.5px] text-muted-foreground leading-relaxed">
            Use Update to apply it to the linked log source.
          </div>
          {parser.upstreamVersion && parser.version && (
            <div className="mt-1.5 font-mono text-[11.5px] text-muted-foreground">
              v{parser.version} → v{parser.upstreamVersion}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function Meta({ k, v }: { k: string; v: React.ReactNode }) {
  return (
    <div className="min-w-0">
      <div className="text-[11.5px] text-muted-foreground mb-0.5">{k}</div>
      <div className="text-[11.5px] text-foreground">{v}</div>
    </div>
  );
}

// ==================================================================
// Routing controls — the source_type name and the "Dispatch from"
// config picker. Shared by the Overview tab (importable parsers land
// here) so users don't have to hunt for them. NAN-1932.
// ==================================================================

function SourceTypeField({
  sourceTypeInput,
  onChangeSourceType,
}: {
  sourceTypeInput: string;
  onChangeSourceType: (s: string) => void;
}) {
  return (
    <div>
      <div className="text-[11.5px] text-muted-foreground mb-1.5">
        Source type
      </div>
      <input
        type="text"
        value={sourceTypeInput}
        onChange={(e) => onChangeSourceType(e.target.value)}
        placeholder="e.g., apache"
        className="w-full h-8 px-2.5 rounded-md border border-border bg-transparent text-[12px] font-mono focus:outline-none focus:border-primary"
      />
      <div className="text-[11.5px] text-muted-foreground mt-1 leading-relaxed">
        {sourceTypeInput ? (
          <>
            Routes by <code className="text-foreground">metadata.log_source = &quot;{sourceTypeInput}&quot;</code>
          </>
        ) : (
          'Identifies this log type so the dispatch config can route events into the parser.'
        )}
      </div>
    </div>
  );
}

function DispatchFromField({
  parser,
  configs,
  selectedConfigId,
  onChangeConfigId,
}: {
  parser: RepoParserView;
  configs: SourceConfiguration[];
  selectedConfigId: string | null;
  onChangeConfigId: (id: string | null) => void;
}) {
  return (
    <div>
      <div className="flex items-center gap-1 text-[11.5px] text-muted-foreground mb-2">
        Dispatch from
        <InfoTip label="About dispatch inputs" side="top">
          The input that sends events to this parser: a pull source or a push listener. Inputs that match the way
          this parser expects events to arrive are highlighted.
        </InfoTip>
      </div>
      {configs.length === 0 ? (
        <div className="text-[12px] text-muted-foreground leading-relaxed">
          No deployed <Term id="input">inputs</Term>. Add one under <Term id="cloud-pull">Cloud pull</Term> or Credentials; until then the draft receives no events.
        </div>
      ) : (
        <div className="space-y-1.5">
          {configs.map((c) => {
            const compat = isTransportCompat(parser.transport, c.config_type);
            const active = selectedConfigId === c.id;
            return (
              <button
                key={c.id}
                type="button"
                onClick={() => onChangeConfigId(c.id)}
                className={cn(
                  'w-full text-left rounded-md border px-3 py-2 flex items-center gap-2.5 transition',
                  active
                    ? 'border-primary/40 bg-primary/5'
                    : 'border-border hover:border-border/80 hover:bg-muted/40',
                )}
              >
                <span
                  className={cn(
                    'w-[10px] h-[10px] rounded-full border-2',
                    active ? 'border-primary bg-primary' : 'border-muted-foreground/50 bg-transparent',
                  )}
                />
                <div className="flex-1 min-w-0">
                  <div className="text-[12px] font-medium text-foreground flex items-center gap-1.5">
                    {c.name}
                    {compat ? (
                      <span className="text-[11px] font-normal text-success">
                        Compatible
                      </span>
                    ) : (
                      <span className="font-mono text-[11px] font-normal text-muted-foreground">
                        {c.config_type}
                      </span>
                    )}
                  </div>
                  {c.description && (
                    <div className="text-[11.5px] text-muted-foreground truncate">
                      {c.description}
                    </div>
                  )}
                </div>
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}

// ==================================================================
// VRL tab — shared VRL highlighter (NAN-3195)
// ==================================================================

function VrlPane({ parser }: { parser: RepoParserView }) {
  // NAN-1149: enrichment parsers carry their logic in `normalize_vrl` (the
  // mapping emitted into the enrichment lane), not a log `parser_vrl`.
  const isEnrichment = parser.raw.kind === 'enrichment';
  const vrl = (isEnrichment ? parser.raw.normalize_vrl : parser.raw.parser_vrl) ?? '';
  const lines = useVrlHighlight(vrl);
  if (!vrl) {
    return (
      <div className="p-4 text-[11.5px] text-muted-foreground">
        {isEnrichment
          ? 'No normalize VRL available for this enrichment parser.'
          : 'No VRL source available for this parser.'}
      </div>
    );
  }
  return (
    <pre className="text-[11.5px] font-mono leading-relaxed text-foreground p-4 whitespace-pre overflow-x-auto">
      {lines.map((segments, i) => (
        <div key={i}>
          <VrlLine segments={segments} text={segments.length ? segments.map((s) => s.text).join('') : ' '} />
        </div>
      ))}
    </pre>
  );
}

// ==================================================================
// Schema tab — normalized fields the parser produces
// ==================================================================

function SchemaPane({ parser }: { parser: RepoParserView }) {
  // The backend doesn't yet expose a structured schema field list. As a
  // best-effort, surface the assignments parsed out of the VRL — any line
  // that begins with `.field = …`. Once the API exposes a typed schema
  // list, swap this for that.
  const isEnrichment = parser.raw.kind === 'enrichment';
  const vrl = (isEnrichment ? parser.raw.normalize_vrl : parser.raw.parser_vrl) ?? '';
  const fields = useMemo(() => extractFieldsFromVrl(vrl), [vrl]);
  return (
    <div className="p-4 space-y-3">
      <div className="text-[11px] text-muted-foreground">
        Normalized fields
      </div>
      {fields.length > 0 ? (
        <div className="flex flex-wrap gap-x-4 gap-y-1.5">
          {fields.map((f) => (
            <span
              key={f}
              className="font-mono text-[11.5px] text-foreground inline-flex items-center"
            >
              {f}
            </span>
          ))}
        </div>
      ) : (
        <div className="text-[11px] text-muted-foreground">
          Could not extract fields from the <Term id="vrl">VRL</Term>; the schema is set at parse time.
        </div>
      )}
    </div>
  );
}

function extractFieldsFromVrl(vrl: string | null | undefined): string[] {
  if (!vrl) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  const re = /^\s*(\.[a-zA-Z_][a-zA-Z0-9_.]*)\s*[+|]?=/gm;
  let m: RegExpExecArray | null;
  while ((m = re.exec(vrl))) {
    const f = m[1];
    if (!seen.has(f)) {
      seen.add(f);
      out.push(f);
    }
  }
  return out.slice(0, 64);
}

// ==================================================================
// Import options tab — Linked vs Forked + target config picker + naming
// ==================================================================

function ImportOptionsPane({
  parser,
  preview,
  previewLoading,
  importMode,
  onChangeImportMode,
}: {
  parser: RepoParserView;
  preview: ParserImportPreview | null;
  previewLoading: boolean;
  importMode: 'linked' | 'forked';
  onChangeImportMode: (m: 'linked' | 'forked') => void;
}) {
  // NAN-1149: enrichment imports have no source_type / dispatch-config routing
  // — the lane routes by enrich_source into target_table, both fixed by the
  // parser definition. Show that mapping instead.
  // NAN-1932: the source_type + dispatch-config controls moved to the Overview
  // tab (they're the common case); this tab keeps the advanced import options.
  const isEnrichment = parser.raw.kind === 'enrichment';
  return (
    <div className="p-4 space-y-4">
      {previewLoading && (
        <div className="flex items-center gap-2 text-[11.5px] text-muted-foreground">
          <LoadingIcon variant="parse" className="w-[13px] h-[13px]" strokeWidth={1.5} />
          Loading import preview…
        </div>
      )}

      {preview?.already_imported && (
        <div className="rounded-md border border-warning/30 bg-warning/5 px-3 py-2.5 text-[11px] text-warning leading-relaxed">
          Already imported as <span className="font-mono">{preview.existing_import_type}</span>.
        </div>
      )}

      {/* Mode */}
      <div>
        <div className="text-[11.5px] text-muted-foreground mb-2">
          Import mode
        </div>
        <div className="space-y-2">
          <ModeCard
            active={importMode === 'linked'}
            onClick={() => onChangeImportMode('linked')}
            title="Linked"
            tagline="Stay in sync with upstream"
            body="Updates automatically from upstream. Not editable here."
            Icon={LinkIcon}
          />
          <ModeCard
            active={importMode === 'forked'}
            onClick={() => onChangeImportMode('forked')}
            title="Forked"
            tagline="Edit the copy in your workspace"
            body="A local copy you can edit. Upstream changes show as drift."
            Icon={GitFork}
          />
        </div>
      </div>

      {/* Enrichment routing summary — replaces dispatch/source-type below */}
      {isEnrichment && (
        <div className="space-y-1">
          <div className="flex items-center gap-1.5 text-[12px] font-medium text-foreground/80 mb-1">
            Enrichment routing
          </div>
          <div className="text-[11.5px] text-muted-foreground leading-relaxed">
            This parser normalizes pushed <span className="font-mono text-foreground">{parser.raw.enrich_source || '-'}</span>{' '}
            {parser.raw.enrich_kind || ''} records into{' '}
            <span className="font-mono text-foreground">{parser.raw.target_table || '-'}</span>. Routing is
            fixed by the parser.
          </div>
        </div>
      )}

      {/* Proposed metadata from preview */}
      {preview && !preview.already_imported && (
        <div className="space-y-1">
          <div className="flex items-center gap-1.5 text-[12px] font-medium text-foreground/80 mb-1">
            Proposed log source
          </div>
          <Row k="Name" v={preview.proposed_name} />
          {preview.proposed_category && <Row k="Category" v={preview.proposed_category} />}
          {preview.proposed_vendor && <Row k="Vendor" v={preview.proposed_vendor} />}
          {preview.proposed_product && <Row k="Product" v={preview.proposed_product} />}
        </div>
      )}

      {/* Draft notice */}
      <div className="text-[11.5px] text-muted-foreground leading-relaxed">
        <div className="flex items-center gap-1.5 text-foreground/80 font-medium mb-1">
          Imports as a draft
        </div>
        Nothing changes in production until you{' '}
        <span className="font-mono text-foreground">Deploy</span> the log source.
      </div>
    </div>
  );
}

function Row({ k, v }: { k: string; v: React.ReactNode }) {
  return (
    <div className="grid grid-cols-[80px_minmax(0,1fr)] items-baseline gap-3 text-[11.5px]">
      <span className="text-muted-foreground shrink-0">{k}</span>
      <span className="text-foreground truncate">{v}</span>
    </div>
  );
}

function ModeCard({
  active,
  onClick,
  title,
  tagline,
  body,
  Icon,
}: {
  active: boolean;
  onClick: () => void;
  title: string;
  tagline: string;
  body: string;
  Icon: typeof LinkIcon;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={cn(
        'w-full text-left rounded-md border px-3 py-2.5 transition',
        active ? 'border-primary/40 bg-primary/5' : 'border-border hover:border-border/80 hover:bg-muted/40',
      )}
    >
      <div className="flex items-start gap-2.5">
        <Icon
          className={cn('mt-0.5 h-4 w-4 shrink-0', active ? 'text-primary' : 'text-muted-foreground')}
          strokeWidth={1.5}
        />
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-1.5">
            <span className="text-[12.5px] font-semibold text-foreground">{title}</span>
            <span className="text-[11.5px] text-muted-foreground">{tagline}</span>
            {active && (
              <span className="ml-auto text-[11px] text-primary">
                Selected
              </span>
            )}
          </div>
          <div className="text-[11.5px] text-muted-foreground mt-1 leading-relaxed">{body}</div>
        </div>
      </div>
    </button>
  );
}

// ------------------------------------------------------------------
// Helpers
// ------------------------------------------------------------------

function isTransportCompat(transport: RepoTransport | null, configType: string): boolean {
  if (!transport) return true;
  const t = configType.toLowerCase();
  if (transport === 's3') return t.includes('s3');
  if (transport === 'pubsub') return t.includes('pubsub') || t.includes('gcp');
  if (transport === 'kafka') return t === 'kafka';
  if (transport === 'syslog') return t === 'syslog';
  if (transport === 'splunk_hec') return t.includes('splunk');
  if (transport === 'vector') return t === 'vector';
  if (transport === 'http') return t === 'http' || t === 'routed';
  return false;
}

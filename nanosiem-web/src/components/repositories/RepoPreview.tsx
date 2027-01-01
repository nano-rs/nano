// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-6165: calm same-page sticky right-side inspector box for /rules/repositories.
// Hosts the per-rule import flow (preview, severity/mode/source-mapping, import),
// raw YAML preview, and upstream diff viewer for IMPORTED/UPDATED/DRIFT rules.

import { Term } from '@/components/ui/term';
import { Fragment, useEffect, useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import * as Diff from 'diff';
import {
  AlertTriangle,
  ArrowRight,
  ArrowUpRight,
  Check,
  Database,
  Download,
  ExternalLink,
  GitCommit,
  Info,
  Lightbulb,
  Minus,
  Plus,
  Settings2,
  X,
} from 'lucide-react';
import { cn } from '@/lib/utils';
import { InfoTip } from '@/components/ui/info-tip';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip';
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover';
import { ruleRepositoriesApi } from '@/lib/api/rule-repositories';
import type { ImportPreview, ImportRequest } from '@/lib/api/rule-repositories';
import { useToast } from '@/hooks/use-toast';
import { SeverityDot, StatusChip } from './chips';
import { SourceTypeCombobox } from './SourceTypeCombobox';
import {
  applyMergedSourceType,
  applySourceTypeMappings,
  upstreamDismissOffered,
  type RepoRuleView,
} from './helpers';
import { PermissionAction } from './PermissionAction';
import {
  repositoryQueryEnabled,
  type ActionAccess,
} from './repository-action-policy';

// ------------------------------------------------------------------
// Public props
// ------------------------------------------------------------------

interface PreviewProps {
  rule: RepoRuleView | null;
  repositoryId: string | null;
  availableSourceTypes: string[];
  onClose: () => void;
  /** Called when the user confirms import for an AVAILABLE rule. */
  onImport: (req: ImportRequest) => void;
  /** Called for non-import row actions (open imported, review removal, resolve drift). */
  onAction: (rule: RepoRuleView) => void;
  importing?: boolean;
  previewAccess: ActionAccess;
  diffAccess: ActionAccess;
  dismissAccess: ActionAccess;
  getImportAccess: (mode: ImportMode) => ActionAccess;
  primaryActionAccess: ActionAccess;
  inventoryAccess: ActionAccess;
}

type ImportMode = 'staging' | 'live' | 'alerting';
const MODE_LABELS: Record<ImportMode, string> = {
  staging: 'Staging',
  live: 'Live',
  alerting: 'Alerting',
};
const MODE_HINTS: Record<ImportMode, string> = {
  staging: 'Imported but not executed. Edit and promote when ready.',
  live: 'Bake-in: matches counted, no alerts fired.',
  alerting: 'Imported live. Generates alerts immediately.',
};
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'informational'] as const;
type Severity = (typeof SEVERITIES)[number];

// ------------------------------------------------------------------
// Component
// ------------------------------------------------------------------

export function RepoPreview({
  rule,
  repositoryId,
  availableSourceTypes,
  onClose,
  onImport,
  onAction,
  importing,
  previewAccess,
  diffAccess,
  dismissAccess,
  getImportAccess,
  primaryActionAccess,
  inventoryAccess,
}: PreviewProps) {
  const [tab, setTab] = useState<'overview' | 'yaml' | 'diff' | 'source'>('overview');

  // Per-rule import settings (reset whenever the selected rule changes).
  const [severity, setSeverity] = useState<Severity | ''>('');
  const [mode, setMode] = useState<ImportMode>('staging');
  const [mergeMode, setMergeMode] = useState(false);
  const [mergedSourceType, setMergedSourceType] = useState('');
  const [mappings, setMappings] = useState<Record<string, string>>({});

  const isAvailable = rule?.status === 'AVAILABLE' || rule?.status === 'NEW';
  const hasDiff = rule?.status === 'UPDATED' || rule?.status === 'DRIFT';

  // Fetch preview only for importable rules. Drives Overview meta + Source mapping defaults.
  const { data: preview, isLoading: previewLoading } = useQuery({
    queryKey: ['rule-import-preview', repositoryId, rule?.raw.file_path],
    queryFn: () =>
      repositoryId && rule
        ? ruleRepositoriesApi.previewImport(repositoryId, rule.raw.file_path)
        : Promise.resolve(null),
    enabled: repositoryQueryEnabled(
      previewAccess,
      !!repositoryId && !!rule && isAvailable,
    ),
    staleTime: 30 * 1000,
  });

  const needsRuleBody =
    tab === 'yaml' &&
    Boolean(repositoryId && rule) &&
    !rule?.raw.raw_content &&
    !rule?.raw.converted_npl;
  const {
    data: fullRule,
    isLoading: fullRuleLoading,
    isError: fullRuleError,
    error: fullRuleErr,
  } = useQuery({
    queryKey: ['rule-repository-rule-body', repositoryId, rule?.raw.file_path, rule?.raw.file_sha],
    queryFn: () =>
      repositoryId && rule
        ? ruleRepositoriesApi.getRule(repositoryId, rule.raw.file_path)
        : Promise.resolve(null),
    enabled: needsRuleBody,
    staleTime: 60 * 1000,
    retry: 0,
  });

  const requiredTypes = preview?.required_source_types ?? [];
  const missingTypes = useMemo(() => {
    if (!preview || !inventoryAccess.allowed) return [];
    return preview.required_source_types.filter(
      (st) => !availableSourceTypes.some((a) => a.toLowerCase() === st.toLowerCase()),
    );
  }, [preview, availableSourceTypes, inventoryAccess.allowed]);
  const hasMultipleSourceTypes = requiredTypes.length > 1;

  // Reset when selected rule changes.
  useEffect(() => {
    setTab('overview');
    setSeverity('');
    setMode('staging');
    setMergeMode(false);
    setMergedSourceType('');
    setMappings({});
  }, [rule?.id]);

  // Once preview lands, seed defaults.
  useEffect(() => {
    if (!preview) return;
    setSeverity((s) => s || (preview.proposed_severity as Severity));
    setMergeMode(hasMultipleSourceTypes && missingTypes.length > 0);
    if (missingTypes.length > 0) {
      const init: Record<string, string> = {};
      for (const m of missingTypes) {
        const sugg = preview.source_type_suggestions?.find((s) => s.missing_type === m);
        init[m] = sugg?.suggested_type || '';
      }
      setMappings((cur) => (Object.keys(cur).length ? cur : init));
    }
  }, [preview, hasMultipleSourceTypes, missingTypes]);

  if (!rule) return null;

  const effectiveTab =
    (tab === 'diff' && (!hasDiff || !diffAccess.allowed)) ||
    (tab === 'source' && (!isAvailable || !inventoryAccess.allowed))
      ? 'overview'
      : tab;

  const allMapped = mergeMode
    ? !!mergedSourceType
    : missingTypes.length === 0 || missingTypes.every((m) => mappings[m]);
  const importAccess = getImportAccess(mode);

  const handleImport = () => {
    let customNpl: string | undefined;
    const baseQuery = preview?.proposed_query || '';
    if (baseQuery) {
      if (mergeMode && mergedSourceType) {
        customNpl = applyMergedSourceType(baseQuery, mergedSourceType);
      } else {
        const hasMappings = Object.values(mappings).some((v) => v && v !== '__skip__');
        if (hasMappings) customNpl = applySourceTypeMappings(baseQuery, mappings);
      }
    }
    const activeMappings: Record<string, string> = {};
    if (!mergeMode) {
      for (const [k, v] of Object.entries(mappings)) {
        if (v && v !== '__skip__') activeMappings[k] = v;
      }
    }
    const req: ImportRequest = {
      // NAN-5716: linked, like the row Import and Bulk import.
      import_type: 'linked',
      severity:
        severity && preview && severity !== preview.proposed_severity ? severity : undefined,
      mode,
      custom_npl: customNpl,
      source_type_mappings:
        Object.keys(activeMappings).length > 0 ? activeMappings : undefined,
      merge_to_single_source_type:
        mergeMode && mergedSourceType ? mergedSourceType : undefined,
    };
    onImport(req);
  };

  return (
    <aside
      aria-label={`Rule preview for ${rule.name}`}
      data-testid="repo-preview-panel"
      className="w-full lg:w-[400px] xl:w-[430px] shrink-0 rounded-lg border border-border bg-card/70 lg:sticky lg:top-6 lg:max-h-[calc(100vh-7rem)] flex flex-col overflow-hidden min-w-0"
    >
      {/* Header */}
      <div className="px-4 pt-4 pb-0 shrink-0">
        <div className="flex items-start gap-2.5">
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-3 mb-1.5">
              <StatusChip status={rule.status} />
              <SeverityDot sev={rule.severity} className="text-[12px]" />
            </div>
            <h2 className="m-0 font-mono text-[13px] font-medium leading-[19px] text-foreground [overflow-wrap:anywhere]">
              {rule.name}
            </h2>
            <div
              className="mt-1 font-mono text-[11.5px] text-muted-foreground truncate"
              title={rule.path}
            >
              {rule.path}
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-muted/60 hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            aria-label="Close preview"
          >
            <X className="w-3.5 h-3.5" strokeWidth={1.5} aria-hidden="true" />
          </button>
        </div>

        <div className="mt-2.5 flex items-center gap-x-3 gap-y-1 text-[11.5px] font-mono text-muted-foreground flex-wrap">
          <span className="inline-flex items-center gap-1">
            <GitCommit className="w-3.5 h-3.5" strokeWidth={1.5} aria-hidden="true" />
            <span className="text-fg-2">{rule.commit}</span>
          </span>
          <span>{rule.updated}</span>
        </div>

        <div className="flex items-center gap-1 mt-3 -mb-px">
          {[
            { id: 'overview', label: 'Overview' },
            { id: 'yaml', label: 'YAML' },
            {
              id: 'diff',
              label: 'Diff',
              disabled: !hasDiff || !diffAccess.allowed,
              title: hasDiff && !diffAccess.allowed ? diffAccess.reason ?? undefined : undefined,
            },
            {
              id: 'source',
              label: 'Source mapping',
              disabled: !isAvailable || !inventoryAccess.allowed,
              title:
                isAvailable && !inventoryAccess.allowed
                  ? inventoryAccess.reason ?? undefined
                  : undefined,
            },
          ].map((t) => (
            <button
              key={t.id}
              type="button"
              disabled={t.disabled}
              title={'title' in t ? t.title : undefined}
              onClick={() => setTab(t.id as typeof tab)}
              className={cn(
                'h-9 px-2.5 text-[12.5px] font-medium border-b-2 transition-colors inline-flex items-center gap-1.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-t-sm',
                effectiveTab === t.id
                  ? 'border-primary text-foreground'
                  : t.disabled
                    ? 'border-transparent text-muted-foreground/50 cursor-not-allowed'
                    : 'border-transparent text-muted-foreground hover:text-foreground',
              )}
            >
              <span>{t.label}</span>
              {t.id === 'diff' && rule.status === 'DRIFT' && (
                <span className="text-[11px] font-medium text-destructive">Drift</span>
              )}
            </button>
          ))}
        </div>
      </div>

      {/* Scrollable body (min-h-0 keeps flex child scrollable inside sticky max-h) */}
      <div className="flex-1 min-h-0 overflow-y-auto border-t border-border min-w-0">
        {effectiveTab === 'overview' && (
          <OverviewTab
            rule={rule}
            preview={preview}
            previewLoading={previewLoading}
            missingTypes={missingTypes}
            severity={severity || (preview?.proposed_severity as Severity) || 'medium'}
            mode={mode}
            mergeMode={mergeMode}
            mergedSourceType={mergedSourceType}
            mappings={mappings}
            isAvailable={isAvailable}
            inventoryAccess={inventoryAccess}
          />
        )}
        {effectiveTab === 'yaml' && (
          fullRuleLoading && needsRuleBody ? (
            <div className="p-4 text-[12px] font-mono text-muted-foreground">Loading rule YAML…</div>
          ) : fullRuleError && needsRuleBody ? (
            <div className="p-4 text-[12px] text-destructive" role="alert" data-testid="repo-yaml-load-error">
              Could not load rule YAML:{' '}
              {fullRuleErr instanceof Error ? fullRuleErr.message : 'Request failed'}
            </div>
          ) : (
            <YamlTab
              yaml={
                rule.raw.raw_content ||
                rule.raw.converted_npl ||
                fullRule?.raw_content ||
                fullRule?.converted_npl ||
                ''
              }
            />
          )
        )}
        {effectiveTab === 'diff' && hasDiff && diffAccess.allowed && (
          <DiffTab
            rule={rule}
            onAdopt={() => onAction(rule)}
            diffAccess={diffAccess}
            dismissAccess={dismissAccess}
          />
        )}
        {effectiveTab === 'source' && isAvailable && (
          <SourceMappingTab
            rule={rule}
            preview={preview}
            previewLoading={previewLoading}
            availableSourceTypes={availableSourceTypes}
            missingTypes={missingTypes}
            mergeMode={mergeMode}
            onMergeModeChange={setMergeMode}
            mergedSourceType={mergedSourceType}
            onMergedSourceTypeChange={setMergedSourceType}
            mappings={mappings}
            onMappingsChange={setMappings}
          />
        )}
      </div>

      {/* Footer */}
      <div className="shrink-0 border-t border-border px-4 py-3 flex items-center gap-2 bg-card/90">
        {isAvailable && preview?.already_imported && (
          <div className="flex-1 flex items-center gap-1.5 text-[12px] text-warning leading-snug">
            <AlertTriangle className="w-3.5 h-3.5 shrink-0" strokeWidth={1.75} aria-hidden="true" />
            <span>Already imported. Importing again creates a separate copy.</span>
          </div>
        )}
        {isAvailable && !preview?.already_imported && (mergeMode ? mergedSourceType : !allMapped) && (
          <div className="flex-1 flex items-center gap-1.5 text-[12px] text-warning leading-snug">
            {!allMapped ? (
              <>
                <AlertTriangle className="w-3.5 h-3.5 shrink-0" strokeWidth={1.75} aria-hidden="true" />
                <span>
                  Map missing sources in <Term id="source-mapping">Source mapping</Term>
                </span>
              </>
            ) : (
              <>
                <Info className="w-3.5 h-3.5 shrink-0" strokeWidth={1.75} aria-hidden="true" />
                <span>
                  Merged to <span className="font-mono">{mergedSourceType}</span>
                </span>
              </>
            )}
          </div>
        )}
        {(!isAvailable ||
          (!preview?.already_imported && !(mergeMode ? mergedSourceType : !allMapped))) && (
          <div className="flex-1" />
        )}

        {isAvailable ? (
          <>
            <ImportSettingsPopover
              severity={severity || (preview?.proposed_severity as Severity) || 'medium'}
              proposedSeverity={preview?.proposed_severity as Severity | undefined}
              onSeverity={setSeverity}
              mode={mode}
              onMode={setMode}
            />
            <PermissionAction access={importAccess}>
              <button
                type="button"
                onClick={handleImport}
                disabled={importing || !allMapped || !importAccess.allowed}
                className="h-8 px-3 rounded-md bg-primary text-primary-foreground hover:bg-primary/90 text-[13px] font-medium inline-flex items-center gap-1.5 transition-colors disabled:opacity-60 disabled:cursor-not-allowed focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                <Download className="w-3.5 h-3.5" strokeWidth={1.75} aria-hidden="true" />
                {importing ? 'Importing...' : 'Import rule'}
              </button>
            </PermissionAction>
          </>
        ) : (
          <PrimaryActionBtn
            rule={rule}
            onAction={() => onAction(rule)}
            access={primaryActionAccess}
          />
        )}
      </div>
    </aside>
  );
}

// ------------------------------------------------------------------
// Overview tab
// ------------------------------------------------------------------

function OverviewTab({
  rule,
  preview,
  previewLoading,
  missingTypes,
  severity,
  mode,
  mergeMode,
  mergedSourceType,
  mappings,
  isAvailable,
  inventoryAccess,
}: {
  rule: RepoRuleView;
  preview: ImportPreview | null | undefined;
  previewLoading: boolean;
  missingTypes: string[];
  severity: Severity;
  mode: ImportMode;
  mergeMode: boolean;
  mergedSourceType: string;
  mappings: Record<string, string>;
  isAvailable: boolean;
  inventoryAccess: ActionAccess;
}) {
  const description = preview?.proposed_description?.trim() || rule.desc;
  const proposedSeverity = (preview?.proposed_severity ?? rule.severity) as Severity;
  const conversionStatus = preview?.conversion_status ?? rule.raw.conversion_status;
  const conversionWarnings = preview?.conversion_warnings ?? rule.raw.conversion_warnings ?? [];

  const severityOverridden = isAvailable && severity !== proposedSeverity;

  const requiredTypes = preview?.required_source_types ?? rule.raw.requires_source_types ?? [];
  const hasExplicitRuleSource =
    rule.source !== '-' && rule.source !== '—' && rule.source.trim().length > 0;
  const hasSourceFilter = requiredTypes.length > 0 || hasExplicitRuleSource;
  const displaySource = requiredTypes.length > 0 ? requiredTypes.join(', ') : rule.source;

  // Active mappings (skipped entries collapse to no-op so they don't render).
  const activeMappings = Object.entries(mappings).filter(
    ([, v]) => v && v !== '__skip__',
  );
  const hasIndividualMappings = !mergeMode && activeMappings.length > 0;
  const hasMerge = mergeMode && !!mergedSourceType;
  const hasAnyOverride = isAvailable && (hasIndividualMappings || hasMerge);

  return (
    <div className="p-4 space-y-4">
      {preview?.already_imported && (
        <div className="rounded-md border border-warning/30 bg-warning/5 px-3 py-2.5">
          <div className="flex items-center gap-1.5 text-[12.5px] font-medium text-warning mb-1">
            <AlertTriangle className="w-3.5 h-3.5 shrink-0" strokeWidth={1.75} aria-hidden="true" />
            Already imported
          </div>
          <div className="text-[12px] text-fg-2 leading-relaxed">
            A copy of this rule already exists in your library
            {preview.existing_import_type
              ? ` as a ${preview.existing_import_type} import`
              : ''}
            . Re-importing creates a fork; your copy is kept.
          </div>
        </div>
      )}

      <div>
        <div className="text-[12px] font-medium text-muted-foreground mb-1">Description</div>
        <div className="text-[12.5px] text-foreground/85 leading-relaxed">
          {description || 'No description provided.'}
        </div>
      </div>

      {/* Source mapping and import settings summary */}
      <div>
        <div className="text-[12px] font-medium text-muted-foreground mb-1.5 flex items-center gap-2">
          <span>On import</span>
          {hasAnyOverride && (
            <span className="text-[11.5px] font-medium text-warning">Custom</span>
          )}
        </div>
        <div
          className={cn(
            'rounded-md border px-3 py-2.5 space-y-2',
            hasAnyOverride
              ? 'border-warning/40 bg-warning/[0.06]'
              : 'border-border bg-background/50',
          )}
        >
          {hasMerge ? (
            <SourceMapRow
              from={hasSourceFilter ? displaySource : 'Any OCSF source'}
              to={mergedSourceType}
              overridden
            />
          ) : hasIndividualMappings ? (
            <div className="space-y-1.5">
              {activeMappings.map(([from, to]) => (
                <SourceMapRow key={from} from={from} to={to} overridden />
              ))}
            </div>
          ) : hasSourceFilter ? (
            <SourceMapRow from={displaySource} to={displaySource} />
          ) : (
            <div
              className="flex items-center justify-between gap-2 text-[12px]"
              data-testid="repo-preview-any-source"
            >
              <span className="text-muted-foreground">Source</span>
              <span className="font-mono text-[12px] text-foreground truncate">
                Any OCSF source (schema-matched)
              </span>
            </div>
          )}
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 pt-2 border-t border-border/60 text-[12px]">
            <span className="text-muted-foreground">Severity</span>
            <SeverityDot sev={severity} className="text-[12px]" />
            {severityOverridden && (
              <span className="text-[11.5px] text-muted-foreground">
                was <span className="font-mono text-fg-2 line-through">{proposedSeverity}</span>
              </span>
            )}
            {severityOverridden && (
              <span className="text-[11.5px] font-medium text-warning">Custom</span>
            )}
            {isAvailable && (
              <>
                <span className="ml-auto text-muted-foreground">Mode</span>
                <span className="font-mono text-[12px] text-foreground capitalize">{mode}</span>
              </>
            )}
          </div>
        </div>
      </div>

      <dl className="grid grid-cols-2 gap-3 text-[12.5px]">
        <MetaField
          k="Conversion"
          v={<span className="font-mono text-[12px] text-foreground capitalize">{conversionStatus}</span>}
        />
        <MetaField
          k="MITRE"
          v={
            rule.mitre.length === 0 ? (
              <span className="text-muted-foreground">None</span>
            ) : (
              <div className="flex flex-wrap gap-1">
                {rule.mitre.map((m) => (
                  <span
                    key={m}
                    className="font-mono text-[11.5px] text-fg-2 rounded bg-muted px-1.5 py-0.5"
                  >
                    {m}
                  </span>
                ))}
              </div>
            )
          }
        />
      </dl>

      {previewLoading && (
        <div className="text-[12px] text-muted-foreground font-mono">Loading preview...</div>
      )}

      {isAvailable && !inventoryAccess.allowed && (
        <div className="rounded-md border border-warning/30 bg-warning/5 px-3 py-2.5">
          <div className="flex items-center gap-1.5 text-[12.5px] font-medium text-warning mb-1">
            <AlertTriangle className="w-3.5 h-3.5 shrink-0" strokeWidth={1.75} aria-hidden="true" />
            Source coverage unavailable
          </div>
          <div className="text-[12px] text-fg-2 leading-relaxed">
            Your role cannot read the source inventory, so coverage was not checked. Matching
            sources may still be ingesting.
          </div>
          {inventoryAccess.reason && (
            <div className="text-[11.5px] text-muted-foreground mt-1">
              {inventoryAccess.reason}
            </div>
          )}
        </div>
      )}

      {conversionStatus === 'untranslated' && (
        <div className="rounded-md border border-warning/30 bg-warning/5 px-3 py-2.5">
          <div className="flex items-center gap-1.5 text-[12.5px] font-medium text-warning mb-1">
            <AlertTriangle className="w-3.5 h-3.5 shrink-0" strokeWidth={1.75} aria-hidden="true" />
            <span>
              No <Term id="ocsf">OCSF</Term> version available
            </span>
          </div>
          <div className="text-[12px] text-fg-2 leading-relaxed">
            This rule was written for the older UDM log format. It will not match OCSF events until
            you update its query.
          </div>
        </div>
      )}

      {missingTypes.length > 0 && (
        <div className="rounded-md border border-warning/30 bg-warning/5 px-3 py-2.5">
          <div className="flex items-center gap-1.5 text-[12.5px] font-medium text-warning mb-1">
            <AlertTriangle className="w-3.5 h-3.5 shrink-0" strokeWidth={1.75} aria-hidden="true" />
            Missing source coverage
          </div>
          <div className="text-[12px] text-fg-2 leading-relaxed">
            This rule expects {missingTypes.length === 1 ? 'a source type' : 'source types'} not
            currently ingested:
          </div>
          <div className="mt-1.5 flex flex-wrap gap-1.5">
            {missingTypes.map((m) => (
              <span
                key={m}
                className="font-mono text-[11.5px] text-warning border border-warning/30 rounded px-1.5 py-0.5"
              >
                {m}
              </span>
            ))}
          </div>
          <div className="text-[11.5px] text-muted-foreground mt-1.5 leading-relaxed">
            Remap them in the Source mapping tab.
          </div>
        </div>
      )}

      {preview?.proposed_query && (
        <div>
          <div className="text-[12px] font-medium text-muted-foreground mb-1.5 flex items-center gap-1">
            Query
            <InfoTip label="About the query" variant="inline">
              The search this rule runs on its schedule. Review it before importing.
            </InfoTip>
          </div>
          <pre className="rounded-md border border-border bg-background/70 px-3 py-2.5 text-[12px] font-mono leading-[19px] text-foreground whitespace-pre-wrap break-words">
            {preview.proposed_query}
          </pre>
        </div>
      )}

      {conversionWarnings.length > 0 && (
        <div className="rounded-md border border-warning/30 bg-warning/5 px-3 py-2.5">
          <div className="flex items-center gap-1.5 text-[12.5px] font-medium text-warning mb-1">
            <AlertTriangle className="w-3.5 h-3.5 shrink-0" strokeWidth={1.75} aria-hidden="true" />
            Validation warnings
          </div>
          <ul className="text-[12px] text-fg-2 leading-relaxed space-y-0.5 list-disc pl-4">
            {conversionWarnings.map((w, i) => (
              <li key={i}>{w}</li>
            ))}
          </ul>
        </div>
      )}

      {rule.status === 'DELETED' && (
        <div className="rounded-md border border-border bg-muted/40 px-3 py-2.5">
          <div className="flex items-center gap-1.5 text-[12.5px] font-medium text-foreground">
            <X className="w-3.5 h-3.5 text-muted-foreground" strokeWidth={1.75} aria-hidden="true" />
            Removed upstream
          </div>
          <p className="mt-1 mb-0 text-[12px] text-muted-foreground">
            This file was deleted from the upstream repository. Review your imported copy in the
            editor.
          </p>
        </div>
      )}
    </div>
  );
}

function MetaField({ k, v }: { k: string; v: React.ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-[12px] font-medium text-muted-foreground mb-1">{k}</dt>
      <dd className="m-0 text-[12.5px] text-foreground">{v}</dd>
    </div>
  );
}

function SourceMapRow({
  from,
  to,
  overridden,
}: {
  from: string;
  to: string;
  overridden?: boolean;
}) {
  return (
    <div className="flex items-center gap-2">
      <span className="font-mono text-[12px] text-foreground truncate min-w-0">{from}</span>
      <ArrowRight
        className={cn('w-3.5 h-3.5 shrink-0', overridden ? 'text-warning' : 'text-muted-foreground/60')}
        strokeWidth={1.75}
        aria-hidden="true"
      />
      <span
        className={cn(
          'font-mono text-[12px] truncate min-w-0',
          overridden ? 'text-warning font-medium' : 'text-foreground',
        )}
      >
        {to}
      </span>
      {overridden && (
        <span className="ml-auto shrink-0 text-[11.5px] font-medium text-warning">Custom</span>
      )}
    </div>
  );
}

// ------------------------------------------------------------------
// Source mapping tab
// ------------------------------------------------------------------

function SourceMappingTab({
  rule,
  preview,
  previewLoading,
  availableSourceTypes,
  missingTypes,
  mergeMode,
  onMergeModeChange,
  mergedSourceType,
  onMergedSourceTypeChange,
  mappings,
  onMappingsChange,
}: {
  rule: RepoRuleView;
  preview: ImportPreview | null | undefined;
  previewLoading: boolean;
  availableSourceTypes: string[];
  missingTypes: string[];
  mergeMode: boolean;
  onMergeModeChange: (b: boolean) => void;
  mergedSourceType: string;
  onMergedSourceTypeChange: (s: string) => void;
  mappings: Record<string, string>;
  onMappingsChange: (m: Record<string, string>) => void;
}) {
  const required =
    preview?.required_source_types ??
    rule.raw.requires_source_types ??
    (rule.source && rule.source !== '-' && rule.source !== '—' ? [rule.source] : []);
  const missing = missingTypes;
  const suggestions = preview?.source_type_suggestions ?? [];

  const setMapping = (original: string, replacement: string) => {
    onMappingsChange({ ...mappings, [original]: replacement });
  };

  return (
    <div className="p-4 space-y-4">
      {previewLoading && (
        <div className="text-[12px] text-muted-foreground font-mono">Loading preview...</div>
      )}

      <div>
        <div className="text-[12px] font-medium text-muted-foreground mb-1.5">
          Upstream source types
        </div>
        <div className="flex flex-col gap-1.5">
          {required.length === 0 && (
            <div className="text-[12px] text-muted-foreground">
              Any OCSF source (schema-matched). No metadata.log_source filter detected in this rule.
            </div>
          )}
          {required.map((s) => {
            const isMissing = missing.some((m) => m.toLowerCase() === s.toLowerCase());
            return (
              <div
                key={s}
                className={cn(
                  'rounded-md border bg-background/60 px-3 py-2 flex items-center gap-2',
                  isMissing ? 'border-warning/40' : 'border-border',
                )}
              >
                <Database
                  className={cn(
                    'w-3.5 h-3.5 shrink-0',
                    isMissing ? 'text-warning' : 'text-muted-foreground',
                  )}
                  strokeWidth={1.5}
                  aria-hidden="true"
                />
                <span className="font-mono text-[12px] text-foreground truncate">{s}</span>
                {isMissing && (
                  <span className="ml-auto text-[11.5px] font-medium text-warning shrink-0">
                    Missing
                  </span>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* Mode toggle */}
      <div className="grid grid-cols-2 gap-2">
        <ModeCard
          active={!mergeMode}
          onClick={() => onMergeModeChange(false)}
          title="Map individually"
          sub="Replace each missing source type with one you ingest."
        />
        <ModeCard
          active={mergeMode}
          onClick={() => onMergeModeChange(true)}
          title="Merge to single"
          sub="Collapse the OR-chain into one source type."
        />
      </div>

      {mergeMode ? (
        <div>
          <div className="text-[12px] font-medium text-muted-foreground mb-1.5">Merge target</div>
          <div className="rounded-md border border-border bg-background/50 px-3 py-3 mb-2">
            <div className="flex flex-col items-center gap-2">
              <div className="flex flex-wrap justify-center gap-1.5 max-w-full">
                {(required.length ? required : ['Any OCSF source']).map((s) => (
                  <span
                    key={s}
                    className="font-mono text-[11.5px] text-fg-2 rounded bg-muted px-1.5 py-0.5"
                  >
                    {s}
                  </span>
                ))}
              </div>
              <FunnelSvg />
              {mergedSourceType ? (
                <span className="font-mono text-[12px] text-primary border border-primary/40 bg-primary/10 rounded px-2 py-1">
                  {mergedSourceType}
                </span>
              ) : (
                <span className="text-[12px] text-muted-foreground">Pick a target below</span>
              )}
            </div>
          </div>
          <SourceTypeCombobox
            value={mergedSourceType}
            onSelect={onMergedSourceTypeChange}
            sourceTypes={availableSourceTypes}
            placeholder="Select target source type..."
            overridden={!!mergedSourceType}
            className="w-full"
          />
        </div>
      ) : (
        <div>
          <div className="text-[12px] font-medium text-muted-foreground mb-1.5">
            Map missing source types
          </div>
          {missing.length === 0 ? (
            <div className="text-[12.5px] text-muted-foreground">
              Every source type this rule needs is available. No remapping required.
            </div>
          ) : (
            <div className="flex flex-col gap-2">
              {missing.map((m) => {
                const sugg = suggestions.find((s) => s.missing_type === m)?.suggested_type;
                return (
                  <div
                    key={m}
                    className="rounded-md border border-border bg-background/60 px-3 py-2 flex items-center gap-2"
                  >
                    <span className="font-mono text-[12px] text-warning truncate min-w-[60px]">
                      {m}
                    </span>
                    <ArrowRight
                      className="w-3.5 h-3.5 text-muted-foreground/60 shrink-0"
                      strokeWidth={1.75}
                      aria-hidden="true"
                    />
                    <SourceTypeCombobox
                      value={mappings[m] || ''}
                      onSelect={(v) => setMapping(m, v)}
                      sourceTypes={availableSourceTypes}
                      suggestedType={sugg}
                      placeholder="Pick replacement..."
                      allowSkip
                      overridden={!!mappings[m] && mappings[m] !== '__skip__'}
                      className="flex-1 min-w-0"
                    />
                    {sugg && !mappings[m] && (
                      <Tooltip>
                        <TooltipTrigger asChild>
                          <button
                            type="button"
                            onClick={() => setMapping(m, sugg)}
                            className="h-7 px-2 rounded-md border border-success/40 bg-success/10 text-[11.5px] font-mono text-success hover:bg-success/15 inline-flex items-center gap-1 shrink-0"
                          >
                            <Lightbulb className="w-3 h-3" strokeWidth={1.5} aria-hidden="true" />
                            {sugg}
                          </button>
                        </TooltipTrigger>
                        <TooltipContent>Apply suggested replacement</TooltipContent>
                      </Tooltip>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      <div className="rounded-md border border-border bg-background/50 px-3 py-2.5 flex items-start gap-2">
        <Info className="w-3.5 h-3.5 text-muted-foreground mt-0.5 shrink-0" strokeWidth={1.5} aria-hidden="true" />
        <div className="text-[12px] text-muted-foreground leading-relaxed">
          {mergeMode
            ? "Merge collapses the rule's metadata.log_source filter into one value before import."
            : 'Field references stay unchanged; only the metadata.log_source predicate is rewritten.'}
        </div>
      </div>
    </div>
  );
}

function ModeCard({
  active,
  onClick,
  title,
  sub,
}: {
  active: boolean;
  onClick: () => void;
  title: string;
  sub: string;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={cn(
        'text-left rounded-md border px-3 py-2 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
        active
          ? 'border-primary/50 bg-primary/5'
          : 'border-border bg-background/50 hover:bg-muted/40',
      )}
    >
      <div className={cn('text-[12.5px] font-medium', active ? 'text-foreground' : 'text-fg-2')}>
        {title}
      </div>
      <div className="text-[11.5px] text-muted-foreground mt-0.5 leading-snug">{sub}</div>
    </button>
  );
}

function FunnelSvg() {
  return (
    <svg
      viewBox="0 0 60 30"
      className="w-12 h-7 text-muted-foreground/60"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M2 4h56l-20 14v8h-16v-8z" />
    </svg>
  );
}

// ------------------------------------------------------------------
// Diff tab
// ------------------------------------------------------------------

function DiffTab({
  rule,
  onAdopt,
  diffAccess,
  dismissAccess,
}: {
  rule: RepoRuleView;
  onAdopt: () => void;
  diffAccess: ActionAccess;
  dismissAccess: ActionAccess;
}) {
  const detectionRuleId = rule.raw.linked_detection_rule_id;
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const { data: diff, isLoading } = useQuery({
    queryKey: ['rule-upstream-diff', detectionRuleId],
    queryFn: () =>
      detectionRuleId
        ? ruleRepositoriesApi.getUpstreamDiff(detectionRuleId)
        : Promise.resolve(null),
    enabled: repositoryQueryEnabled(diffAccess, !!detectionRuleId),
  });

  const dismissMutation = useMutation({
    mutationFn: () =>
      detectionRuleId
        ? ruleRepositoriesApi.dismissUpstreamChanges(detectionRuleId)
        : Promise.resolve(),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['rule-repository-upstream'] });
      queryClient.invalidateQueries({ queryKey: ['rule-repository-rules'] });
      toast({ title: 'Upstream changes dismissed' });
    },
    onError: (err: Error) => {
      toast({ title: 'Failed to dismiss', description: err.message, variant: 'destructive' });
    },
  });

  if (!detectionRuleId) {
    return (
      <div className="p-4">
        <div className="rounded-md border border-border px-3 py-3 text-center">
          <div className="text-[13px] font-medium text-foreground mb-1">
            No linked detection rule
          </div>
          <div className="text-[12px] text-muted-foreground leading-relaxed">
            Diff requires an imported rule. Try syncing again.
          </div>
        </div>
      </div>
    );
  }

  if (isLoading) {
    return (
      <div className="p-4 text-[12px] text-muted-foreground font-mono">Loading diff...</div>
    );
  }

  if (!diff) {
    return (
      <div className="p-4 text-[12px] text-muted-foreground font-mono">
        Failed to load diff.
      </div>
    );
  }

  const queriesMatch = diff.upstream_query === diff.current_query;

  return (
    <div className="p-4 space-y-3">
      {/* Status summary */}
      <div className="flex flex-wrap items-center gap-2 text-[12px]">
        {queriesMatch ? (
          <span className="inline-flex items-center gap-1 text-success font-medium">
            <Check className="w-3.5 h-3.5" strokeWidth={1.75} aria-hidden="true" />
            Queries match
          </span>
        ) : (
          <span className="text-warning font-medium">Query changed</span>
        )}
        {diff.customizations_applied && (
          <span className="inline-flex items-center gap-1 text-primary">
            <Info className="w-3.5 h-3.5" strokeWidth={1.75} aria-hidden="true" />
            Customizations applied
          </span>
        )}
        {diff.upstream_title && diff.upstream_title !== diff.current_title && (
          <span className="font-mono text-[11.5px] text-muted-foreground">
            <span className="text-destructive line-through">{diff.current_title}</span>
            <ArrowRight className="w-3 h-3 inline mx-1" strokeWidth={1.75} aria-hidden="true" />
            <span className="text-success">{diff.upstream_title}</span>
          </span>
        )}
      </div>

      <DiffViewer oldText={diff.current_query} newText={diff.upstream_query} />

      <div className="flex items-center gap-2 pt-1">
        {/* NAN-5716: Dismiss acknowledges an UPSTREAM change. A DRIFT rule has
            none (the change is local), so resolve drift through the merge instead. */}
        {upstreamDismissOffered(rule.status) && (
          <PermissionAction access={dismissAccess}>
            <button
              type="button"
              onClick={() => dismissMutation.mutate()}
              disabled={dismissMutation.isPending || !dismissAccess.allowed}
              className="h-8 px-3 rounded-md border border-input-border bg-transparent hover:bg-card/60 text-[13px] text-fg-2 hover:text-foreground disabled:opacity-60 disabled:cursor-not-allowed transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              Dismiss
            </button>
          </PermissionAction>
        )}
        <span className="flex-1" />
        <button
          type="button"
          onClick={onAdopt}
          className="h-8 px-3 rounded-md bg-primary text-primary-foreground hover:bg-primary/90 text-[13px] font-medium inline-flex items-center gap-1.5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          <ArrowUpRight className="w-3.5 h-3.5" strokeWidth={1.75} aria-hidden="true" />
          Merge in editor
        </button>
      </div>
    </div>
  );
}

function DiffViewer({ oldText, newText }: { oldText: string; newText: string }) {
  const lines = useMemo(() => {
    const changes = Diff.diffLines(oldText || '', newText || '');
    const out: { type: 'added' | 'removed' | 'unchanged'; content: string }[] = [];
    for (const change of changes) {
      const seg = change.value.split('\n');
      if (seg[seg.length - 1] === '') seg.pop();
      for (const line of seg) {
        if (change.added) out.push({ type: 'added', content: line });
        else if (change.removed) out.push({ type: 'removed', content: line });
        else out.push({ type: 'unchanged', content: line });
      }
    }
    return out;
  }, [oldText, newText]);

  const stats = useMemo(
    () => ({
      added: lines.filter((l) => l.type === 'added').length,
      removed: lines.filter((l) => l.type === 'removed').length,
    }),
    [lines],
  );

  if (oldText === newText) {
    return (
      <div className="rounded-md border border-border bg-background/50 px-3 py-3 text-center text-[12px] text-muted-foreground flex items-center justify-center gap-1.5">
        <Check className="w-3.5 h-3.5 text-success" strokeWidth={1.75} aria-hidden="true" />
        No differences: the queries are identical
      </div>
    );
  }

  return (
    <div className="rounded-md border border-border overflow-hidden">
      <div className="flex items-center gap-3 px-3 py-1.5 bg-background/70 border-b border-border text-[11.5px] font-mono">
        <span className="text-muted-foreground">local to upstream</span>
        <span className="inline-flex items-center gap-1 text-success">
          <Plus className="w-3 h-3" strokeWidth={2} aria-hidden="true" />
          {stats.added}
        </span>
        <span className="inline-flex items-center gap-1 text-destructive">
          <Minus className="w-3 h-3" strokeWidth={2} aria-hidden="true" />
          {stats.removed}
        </span>
      </div>
      <div className="max-h-[420px] overflow-auto font-mono text-[12px] leading-[19px]">
        {lines.map((line, i) => (
          <div
            key={`${line.type[0]}-${i}-${line.content.slice(0, 32)}`}
            className={cn(
              'flex',
              line.type === 'added'
                ? 'bg-success/10 text-success'
                : line.type === 'removed'
                  ? 'bg-destructive/10 text-destructive'
                  : 'text-foreground/85',
            )}
          >
            <span
              className={cn(
                'w-6 shrink-0 text-center select-none border-r border-border',
                line.type === 'added'
                  ? 'bg-success/15 text-success'
                  : line.type === 'removed'
                    ? 'bg-destructive/15 text-destructive'
                    : 'bg-background/50 text-muted-foreground',
              )}
            >
              {line.type === 'added' ? '+' : line.type === 'removed' ? '-' : ' '}
            </span>
            <pre className="flex-1 px-2.5 py-0.5 whitespace-pre-wrap break-all">
              {line.content || ' '}
            </pre>
          </div>
        ))}
      </div>
    </div>
  );
}

// ------------------------------------------------------------------
// YAML tab
// ------------------------------------------------------------------

function YamlTab({ yaml }: { yaml: string }) {
  return (
    <pre className="p-4 text-[12px] font-mono leading-[19px] text-foreground whitespace-pre overflow-x-auto">
      {tokenizeYaml(yaml)}
    </pre>
  );
}

function tokenizeYaml(src: string): React.ReactNode {
  if (!src) return <span className="text-muted-foreground">(empty)</span>;
  const lines = src.split('\n');
  return lines.map((line, i) => {
    const parts: React.ReactNode[] = [];
    let remaining = line;

    const lead = remaining.match(/^\s*/)?.[0] || '';
    if (lead) parts.push(<span key="lead">{lead}</span>);
    remaining = remaining.slice(lead.length);

    if (remaining.startsWith('#')) {
      return (
        <Fragment key={i}>
          <span className="text-muted-foreground">{line}</span>
          {'\n'}
        </Fragment>
      );
    }

    if (remaining.startsWith('- ')) {
      parts.push(
        <span key="dash" className="text-primary">
          -
        </span>,
      );
      remaining = remaining.slice(2);
    }

    const kvMatch = remaining.match(/^([A-Za-z_][A-Za-z0-9_.-]*)(\s*:)/);
    if (kvMatch) {
      parts.push(
        <span key="key" className="text-foreground">
          {kvMatch[1]}
        </span>,
      );
      parts.push(<span key="col">{kvMatch[2]}</span>);
      remaining = remaining.slice(kvMatch[0].length);
    }

    const tokens = remaining.split(/("[^"]*"|'[^']*')/g);
    tokens.forEach((t, j) => {
      if (!t) return;
      if (/^["']/.test(t)) {
        parts.push(
          <span key={`s${j}`} className="text-[var(--str)]">
            {t}
          </span>,
        );
      } else if (/^\s*\d+[smhd]?\s*$/.test(t) || /^\s*\d+\s*$/.test(t)) {
        parts.push(
          <span key={`n${j}`} className="text-warning">
            {t}
          </span>,
        );
      } else {
        parts.push(
          <span key={`t${j}`} className="text-fg-2">
            {t}
          </span>,
        );
      }
    });

    return (
      <Fragment key={i}>
        {parts}
        {'\n'}
      </Fragment>
    );
  });
}

// ------------------------------------------------------------------
// Severity + mode popover (per-rule import)
// ------------------------------------------------------------------

function ImportSettingsPopover({
  severity,
  proposedSeverity,
  onSeverity,
  mode,
  onMode,
}: {
  severity: Severity;
  proposedSeverity: Severity | undefined;
  onSeverity: (s: Severity) => void;
  mode: ImportMode;
  onMode: (m: ImportMode) => void;
}) {
  const [open, setOpen] = useState(false);
  const overridden = proposedSeverity && severity !== proposedSeverity;

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <Tooltip>
        <TooltipTrigger asChild>
          <PopoverTrigger asChild>
            <button
              type="button"
              className="h-8 w-8 rounded-md border border-input-border bg-transparent hover:bg-card/60 text-fg-2 hover:text-foreground inline-flex items-center justify-center relative transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              aria-label="Import settings"
            >
              <Settings2 className="w-3.5 h-3.5" strokeWidth={1.5} aria-hidden="true" />
              {overridden && (
                <span className="absolute -top-0.5 -right-0.5 w-2 h-2 rounded-full bg-warning border border-card" />
              )}
            </button>
          </PopoverTrigger>
        </TooltipTrigger>
        <TooltipContent>Import settings</TooltipContent>
      </Tooltip>
      <PopoverContent align="end" className="w-[290px] p-3.5 space-y-3.5">
        <div>
          <div className="text-[12px] font-medium text-muted-foreground mb-1.5">Severity</div>
          <div className="flex flex-wrap gap-1.5">
            {SEVERITIES.map((s) => (
              <button
                key={s}
                type="button"
                onClick={() => onSeverity(s)}
                className={cn(
                  'h-7 px-2.5 rounded-md text-[12px] border capitalize transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                  severity === s
                    ? 'border-primary/40 bg-primary/10 text-primary font-medium'
                    : 'border-border bg-background text-fg-2 hover:bg-muted/50 hover:text-foreground',
                )}
              >
                {s === 'informational' ? 'Info' : s}
              </button>
            ))}
          </div>
          {overridden && (
            <div className="text-[11.5px] text-muted-foreground mt-1.5 flex items-center gap-1">
              <Info className="w-3 h-3 shrink-0" strokeWidth={1.5} aria-hidden="true" />
              <span>
                Overrides upstream <span className="font-mono">{proposedSeverity}</span>
              </span>
            </div>
          )}
        </div>
        <div>
          <div className="text-[12px] font-medium text-muted-foreground mb-1.5">Initial mode</div>
          <div className="flex flex-col gap-1.5">
            {(Object.keys(MODE_LABELS) as ImportMode[]).map((m) => (
              <button
                key={m}
                type="button"
                onClick={() => onMode(m)}
                className={cn(
                  'text-left rounded-md border px-2.5 py-2 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                  mode === m
                    ? 'border-primary/50 bg-primary/5'
                    : 'border-border bg-background hover:bg-muted/40',
                )}
              >
                <div
                  className={cn(
                    'text-[12.5px] font-medium',
                    mode === m ? 'text-foreground' : 'text-fg-2',
                  )}
                >
                  {MODE_LABELS[m]}
                </div>
                <div className="text-[11.5px] text-muted-foreground leading-snug mt-0.5">
                  {MODE_HINTS[m]}
                </div>
              </button>
            ))}
          </div>
        </div>
      </PopoverContent>
    </Popover>
  );
}

// ------------------------------------------------------------------
// Primary action (non-import statuses)
// ------------------------------------------------------------------

function PrimaryActionBtn({
  rule,
  onAction,
  access,
}: {
  rule: RepoRuleView;
  onAction: () => void;
  access: ActionAccess;
}) {
  if (rule.status === 'IMPORTED') {
    return (
      <PermissionAction access={access}>
        <button
          type="button"
          onClick={onAction}
          disabled={!access.allowed}
          className="h-8 px-3 rounded-md border border-input-border bg-transparent hover:bg-card/60 text-[13px] font-medium text-foreground inline-flex items-center gap-1.5 transition-colors disabled:opacity-60 disabled:cursor-not-allowed focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          <ExternalLink className="w-3.5 h-3.5" strokeWidth={1.5} aria-hidden="true" />
          Open in editor
        </button>
      </PermissionAction>
    );
  }
  if (rule.status === 'DELETED') {
    return (
      <PermissionAction access={access}>
        <button
          type="button"
          onClick={onAction}
          disabled={!access.allowed}
          className="h-8 px-3 rounded-md bg-destructive/10 border border-destructive/30 text-destructive text-[13px] font-medium hover:bg-destructive/15 transition-colors disabled:opacity-60 disabled:cursor-not-allowed focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          Review removal
        </button>
      </PermissionAction>
    );
  }
  if (rule.status === 'DRIFT') {
    return (
      <PermissionAction access={access}>
        <button
          type="button"
          onClick={onAction}
          disabled={!access.allowed}
          className="h-8 px-3 rounded-md bg-primary text-primary-foreground hover:bg-primary/90 text-[13px] font-medium transition-colors disabled:opacity-60 disabled:cursor-not-allowed focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          Resolve drift
        </button>
      </PermissionAction>
    );
  }
  if (rule.status === 'UPDATED') {
    return (
      <PermissionAction access={access}>
        <button
          type="button"
          onClick={onAction}
          disabled={!access.allowed}
          className="h-8 px-3 rounded-md bg-primary text-primary-foreground hover:bg-primary/90 text-[13px] font-medium inline-flex items-center gap-1.5 transition-colors disabled:opacity-60 disabled:cursor-not-allowed focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          <ArrowUpRight className="w-3.5 h-3.5" strokeWidth={1.75} aria-hidden="true" />
          Open in editor
        </button>
      </PermissionAction>
    );
  }
  return null;
}

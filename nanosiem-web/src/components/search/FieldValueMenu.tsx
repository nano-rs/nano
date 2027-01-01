// SPDX-License-Identifier: AGPL-3.0-or-later

import React, { useRef, useState } from 'react';
import * as DropdownMenuPrimitive from '@radix-ui/react-dropdown-menu';
import { useNavigate } from 'react-router-dom';
import {
  BookOpen,
  ChartColumn,
  Copy,
  ExternalLink,
  GitBranch,
  Group as GroupIcon,
  Minus,
  Network,
  Plus,
  ScanSearch,
  Search as SearchIcon,
  WrapText,
} from 'lucide-react';
import { cn } from '@/lib/utils';
import { useSchemaEntityMap } from '@/hooks/useSchemaEntityMap';
import {
  useIsOcsfOptional,
  useKnownSchemaFieldsOptional,
  useSchemaFieldMap,
} from '@/hooks/useSchemaFieldMap';
import { useCapabilitiesOptional } from '@/hooks/use-capabilities';
import { enrichTypeFor, openEnrich } from '@/enterprise/components/threat-intel/enrich-event';
import { useEnrichEnabled } from '@/enterprise/components/threat-intel/use-threat-intel';
import { SEMANTIC_FIELDS, isSchemaField, semanticFieldsFor, type SemanticField } from '@/lib/schema-fields';
import { copyText } from '@/lib/clipboard';
import { toast } from 'sonner';
import { canNplExactExclude, nplExactEquals, nplRegexBody } from '@/lib/npl-quote';
// NAN-2209: the single regex-aware base-search extractor. SearchResults
// previously carried a quote-only copy that split inside `field=/re|gex/`.
import { appendBaseSearchFilter, endsWithLineComment, getBaseSearch, buildGroupByQuery, nplFilterFieldRef, nplSearchFieldRef, unsearchableFieldMessage } from '@/lib/npl-pipeline';
import { grantSearchAutoRun } from '@/lib/search-auto-run';
import { assetPivotField } from '@/lib/asset-pivot';
import { formatVendorField } from '@/lib/vendor-fields';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuShortcut,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { extractDistinctPrimitiveArrayValues } from './event-flatten';
import { highlightText } from './keyword-highlight';
import { isTextSelectionGesture, recordPointerDown } from './text-selection';

// Field to entity type mapping for notebook. Schema-aware resolution (OCSF
// dotted columns) is layered on top via useSchemaEntityMap; this const is the
// UDM fallback that keeps UDM output byte-identical (NAN-1241).
export const FIELD_TO_ENTITY_TYPE: Record<string, string> = {
  src_ip: 'ip', dest_ip: 'ip', dst_ip: 'ip', source_ip: 'ip', client_ip: 'ip', server_ip: 'ip', dvc_ip: 'ip',
  dest_host: 'domain', dst_host: 'domain', url_domain: 'domain', domain: 'domain',
  src_host: 'host', hostname: 'host', dvc: 'host',
  user: 'user', user_name: 'user', username: 'user', src_user: 'user', dest_user: 'user',
  file_hash: 'hash', process_hash: 'hash', hash: 'hash', md5: 'hash', sha1: 'hash', sha256: 'hash',
  url: 'url', http_referrer: 'url',
};

/** Every column (both profiles) of the given concepts, lowercased. */
function conceptColumns(keys: SemanticField[]): string[] {
  const out: string[] = [];
  for (const k of keys) {
    for (const col of [...SEMANTIC_FIELDS[k].udm, ...SEMANTIC_FIELDS[k].ocsf]) {
      const c = col.toLowerCase();
      if (!out.includes(c)) out.push(c);
    }
  }
  return out;
}

// Query fields that scope a tree to one machine / one session. Time and source
// scoping is kept as well. `hostname` / `dvc` are legacy UDM host aliases.
const HOST_SCOPE_FIELDS = [
  ...conceptColumns(['host', 'srcHost', 'logSource']),
  'hostname', 'dvc', 'sourcetype', 'earliest', 'latest',
];
const SESSION_SCOPE_FIELDS = [
  ...conceptColumns(['user', 'srcUser', 'srcIp', 'srcHost', 'host', 'logSource']),
  'sourcetype', 'earliest', 'latest',
];

/** Field names used as `field<op>value` filters in a query's base search. */
function queryFilterFields(q: string): string[] {
  const out: string[] = [];
  const re = /(?:^|[\s(])([\w.]+)\s*!?=/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(q.toLowerCase())) !== null) out.push(m[1]);
  return out;
}

// ============================================================================
// Field Value Menu - Click-to-open dropdown with contextual actions
// ============================================================================

type FieldType = 'ip' | 'hostname' | 'user' | 'hash' | 'domain' | 'process' | 'url' | 'generic';

// NAN-4903: concepts → field type, resolved through the profile-aware map so
// OCSF dotted columns (`dst_endpoint.hostname`, `actor.user.name`, …) classify
// like their UDM counterparts instead of falling through the name heuristics.
const CONCEPT_FIELD_TYPE: Partial<Record<SemanticField, FieldType>> = {
  srcIp: 'ip', destIp: 'ip', deviceIp: 'ip',
  host: 'hostname', srcHost: 'hostname', destHost: 'hostname',
  user: 'user', srcUser: 'user', destUser: 'user',
  fileHash: 'hash', processHash: 'hash',
  domain: 'domain',
  processName: 'process', processPath: 'process',
  parentProcessName: 'process', parentProcessPath: 'process',
  url: 'url',
  // A command line is not a tree root; identifiers carry no entity actions
  // (mirrors the UDM `command_line` / `_id` / `_guid` behavior).
  commandLine: 'generic', parentCommandLine: 'generic', processId: 'generic', processGuid: 'generic', parentProcessId: 'generic',
  parentProcessGuid: 'generic', userId: 'generic', sessionId: 'generic',
};

// Detect field type based on field name
function getFieldType(fieldName: string): FieldType {
  const lower = fieldName.toLowerCase();

  for (const concept of semanticFieldsFor(lower)) {
    const t = CONCEPT_FIELD_TYPE[concept];
    if (t) return t;
  }

  // IDs are generic - no special actions (process_id, parent_process_id, session_id, etc.)
  if (lower.endsWith('_id') || lower === 'id' || lower.endsWith('_guid')) return 'generic';

  // IP addresses
  if (lower.includes('_ip') || lower === 'ip' || lower.endsWith('ip')) return 'ip';

  // Hostnames
  if (lower.includes('_host') || lower === 'hostname' || lower === 'dvc' || lower === 'computer_name' || lower === 'device_name') return 'hostname';

  // Users
  if (lower.includes('user') || lower === 'account' || lower === 'principal') return 'user';

  // Hashes
  if (lower.includes('hash') || lower === 'md5' || lower === 'sha1' || lower === 'sha256' || lower === 'sha512') return 'hash';

  // Domains
  if (lower === 'domain' || lower.includes('_domain') || lower === 'fqdn') return 'domain';

  // Processes (process_name, process_path, command_line, etc. - but not process_id)
  if (lower.includes('process') || lower === 'image' || lower === 'parent_image') return 'process';

  // URLs
  if (lower === 'url' || lower.includes('_url') || lower === 'http_referrer' || lower === 'uri') return 'url';

  return 'generic';
}

// Field value menu component
interface FieldValueMenuProps {
  fieldName: string;
  value: unknown;
  displayValue: string;
  onAddToQuery: (field: string, value: string, exclude: boolean, eventTimestamp?: Date) => void;
  onSetQuery?: (query: string) => void;
  query?: string;
  /** Reads the query when the menu opens or acts. A memoized row passes this
      instead of `query`, so typing in the search box does not re-render it. */
  getQuery?: () => string | undefined;
  highlightKeywords?: string[];
  className?: string;
  notebookActive?: boolean;
  onAddToNotebook?: (entityType: string, value: string) => void;
  /**
   * Timestamp of the event row this value came from. The "Open asset view"
   * drilldown centers its (≤6h) window on this so it shows activity AROUND the
   * clicked event — anchoring to "now" would render an empty asset view when
   * drilling from older events. Absent for aggregated stats cells, which fall
   * back to a recent now-anchored window. NAN-1451.
   */
  eventTimestamp?: Date;
  /** Active schema's known promoted column set (prevents stripping colliding vendor keys). */
  knownSchemaFields?: ReadonlySet<string>;
  /** Override whether the active schema is OCSF (defaults to React Query cache via `useIsOcsfOptional`). */
  isOcsf?: boolean;
}

// NAN-1450: entity types the search-native asset view (`| asset`) handles —
// ip / host / user. We gate the "Open asset view" action on these (the broader
// FIELD_TO_ENTITY_TYPE also covers domain/hash/url for the notebook surface,
// which `| asset` doesn't model). The legacy dedicated EntityPage was retired in
// favor of redirecting into `<field>="<value>" | asset` on the Search page.
const ASSET_VIEW_ENTITY_TYPES = new Set(['ip', 'host', 'user']);

// "Open asset view" field choice lives in `assetPivotField` (lib/asset-pivot):
// UDM maps onto the canonical identifier (NAN-1452); OCSF keeps the clicked
// path, which `| asset field=` resolves (NAN-5277), and drops fields it cannot
// seed from such as `device.uid` (NAN-5312).

// Fallback window for the asset-view drilldown when there's no event timestamp
// to anchor to (aggregated stats cells). Largest relative preset (see
// DateTimeRangePicker) under the `| asset` 6h cap (MAX_ASSET_VIEW_HOURS in
// nanosiem-core asset.rs); the next preset up (12h) would trip it. NAN-1450.
const ASSET_VIEW_TIME_PRESET = 'Last 4 hours';

// Half-width of the asset-view window centered on a clicked event's timestamp:
// ±3h = a 6h span, exactly the `| asset` cap (the backend rejects only > 6h).
// Centering keeps the asset view populated around the event the analyst clicked
// instead of an empty now-anchored window. NAN-1451.
const ASSET_VIEW_EVENT_HALF_WINDOW_MS = 3 * 60 * 60 * 1000;

// Values longer than this (or containing newlines, such as `raw_data` JSON logs
// and multi-line command lines) switch from the inline `field = value` header to
// a bounded, scrollable monospace preview with a Wrap / No wrap toggle. NAN-6497.
const LONG_VALUE_PREVIEW_THRESHOLD = 120;

// Cap rendered preview text inside the dropdown so huge raw payloads (e.g.
// 500 KB lines) never stall main-thread layout or hit horizontal scroll limits
// in No wrap mode. Copy value and query actions always operate on full text.
const MAX_PREVIEW_CHARS = 32_768;

// NAN-955: exported so StatsView (sibling component) can reuse the same
// popover on aggregated GROUP BY cells. Same affordances (Add to filter /
// Exclude / Copy value / Open entity page) regardless of whether the
// value comes from a raw event or a stats row.
//
// A page of raw events shows hundreds of these, so the value is only a span.
// The menu (Radix, schema lookups, actions) mounts on first open.
export function FieldValueMenu(props: FieldValueMenuProps) {
  const { fieldName, displayValue, highlightKeywords = [], className = '' } = props;
  const [menu, setMenu] = useState<'unmounted' | 'open' | 'closed'>('unmounted');
  const valueRef = useRef<HTMLSpanElement>(null);
  const open = menu === 'open';

  return (
    <>
      {menu !== 'unmounted' && (
        <FieldValueMenuPopup
          {...props}
          open={open}
          onOpenChange={(next) => setMenu(next ? 'open' : 'closed')}
          valueRef={valueRef}
        />
      )}
      <span
        ref={valueRef}
        role="button"
        data-testid="field-value"
        data-field={fieldName}
        tabIndex={0}
        aria-haspopup="menu"
        aria-expanded={open}
        onKeyDown={(e) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            e.stopPropagation();
            setMenu('open');
          }
        }}
        data-stop-row-toggle
        className={`cursor-pointer hover:underline ${className}`}
        onMouseDown={recordPointerDown}
        onClick={(e) => {
          if (isTextSelectionGesture(e)) return;
          setMenu('open');
        }}
        onContextMenu={(e) => {
          e.preventDefault();
          setMenu('open');
        }}
      >
        {highlightKeywords.length > 0 ? highlightText(displayValue, highlightKeywords) : displayValue}
      </span>
    </>
  );
}

/** The menu itself. Mounted the first time its value is opened. */
function FieldValueMenuPopup({
  fieldName,
  value,
  onAddToQuery,
  onSetQuery,
  query: queryProp,
  getQuery,
  notebookActive,
  onAddToNotebook,
  eventTimestamp,
  knownSchemaFields: knownSchemaFieldsProp,
  isOcsf: isOcsfProp,
  open,
  onOpenChange,
  valueRef,
}: FieldValueMenuProps & {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  valueRef: React.RefObject<HTMLSpanElement | null>;
}) {
  const [wrapValue, setWrapValue] = useState(true);
  const [prevOpen, setPrevOpen] = useState(open);
  if (open !== prevOpen) {
    setPrevOpen(open);
    if (open) setWrapValue(true);
  }
  // This renders when the menu opens, so the query is the one on screen now.
  const query = getQuery ? getQuery() : queryProp;
  const navigate = useNavigate();
  const { resolveEntityType } = useSchemaEntityMap({ fallback: FIELD_TO_ENTITY_TYPE });
  const schemaMap = useSchemaFieldMap();
  const isOcsf = useIsOcsfOptional(isOcsfProp);
  const knownSchemaFields = useKnownSchemaFieldsOptional(knownSchemaFieldsProp);
  const vendorInfo = formatVendorField(fieldName, { isOcsf, knownSchemaFields });
  const queryFieldName = vendorInfo.queryName;
  // NAN-1466 / RC3 P0-2: Array(String) columns (url.categories, tags, *_tags)
  // must filter on an ELEMENT — never JSON.stringify of the whole array.
  // Collect EVERY distinct primitive element so multi-element arrays expose
  // filter/exclude actions for every value (not only index 0). Unflattened
  // plain objects / object arrays must never emit broken JSON.stringify
  // exact-equals predicates.
  const extractedArrayValues = extractDistinctPrimitiveArrayValues(value);
  const scalarArray = extractedArrayValues !== null;
  const distinctArrayValues = extractedArrayValues ?? [];
  const isMultiElementScalarArray = scalarArray && distinctArrayValues.length > 1;
  const isComplexObject = value !== null && typeof value === 'object' && !scalarArray;
  const canFilterScalar = !isComplexObject && (!scalarArray || distinctArrayValues.length > 0);
  const stringValue = scalarArray
    ? (distinctArrayValues[0] ?? '')
    : isComplexObject
      ? JSON.stringify(value)
      : String(value ?? '');
  const canExcludeScalar = canFilterScalar && canNplExactExclude(stringValue);
  const isLongScalarValue =
    !isMultiElementScalarArray &&
    (stringValue.length > LONG_VALUE_PREVIEW_THRESHOLD || stringValue.includes('\n'));
  const isPreviewTruncated = isLongScalarValue && stringValue.length > MAX_PREVIEW_CHARS;
  const previewValue = isPreviewTruncated ? stringValue.slice(0, MAX_PREVIEW_CHARS) : stringValue;
  const copyableValue = isMultiElementScalarArray ? distinctArrayValues.join(', ') : stringValue;
  const triggerAddToQuery = (val: string, exclude: boolean) => {
    if (eventTimestamp !== undefined) {
      onAddToQuery(queryFieldName, val, exclude, eventTimestamp);
    } else {
      onAddToQuery(queryFieldName, val, exclude);
    }
  };
  const fieldType = getFieldType(queryFieldName);
  // On-demand threat-intel enrichment for external IPs, hashes, domains and
  // URLs: the enterprise Enrich flyout, gated on the `threatIntel` capability
  // so an open build never renders an inert Enrich item (NAN-2356 rule).
  const threatIntelCapability = !!useCapabilitiesOptional()?.capabilities.threatIntel;
  const enrichAllowed = useEnrichEnabled();
  const threatIntel = threatIntelCapability && enrichAllowed;
  const enrichType =
    threatIntel && canFilterScalar && !isMultiElementScalarArray
      ? enrichTypeFor(fieldType === 'generic' ? null : fieldType, stringValue)
      : null;
  const entityType = resolveEntityType(fieldName);
  const assetField =
    entityType && ASSET_VIEW_ENTITY_TYPES.has(entityType)
      ? assetPivotField(fieldName, entityType, schemaMap.profile)
      : null;
  const canOpenAssetView =
    !!assetField &&
    typeof value === 'string' &&
    value.trim().length > 0;

  // Build prevalence query: base search + exact field filter + prevalence command
  const openPrevalence = (field: string, val: string) => {
    if (!onSetQuery) return;
    const ref = nplSearchFieldRef(field);
    if (!ref) {
      toast.warning(unsearchableFieldMessage(field));
      return;
    }
    const baseSearch = query ? getBaseSearch(query) : '';
    const filter = nplExactEquals(ref, val);
    const searchClause =
      baseSearch && baseSearch !== '*' ? appendBaseSearchFilter(baseSearch, filter) : filter;
    onSetQuery(`${searchClause}${endsWithLineComment(searchClause) ? '\n' : ' '}| prevalence enrich=true window=24h`);
  };

  // Check if query has host-level scoping (for process trees). Either profile's
  // spelling counts (NAN-4903: OCSF queries scope on `device.hostname=` etc.).
  const hasHostScope = (q: string | undefined): boolean =>
    !!q && queryFilterFields(q).some((f) => HOST_SCOPE_FIELDS.includes(f));

  // Check if query has session-level scoping (for web trees)
  const hasSessionScope = (q: string | undefined): boolean =>
    !!q && queryFilterFields(q).some((f) => SESSION_SCOPE_FIELDS.includes(f));

  // Extract only scope-relevant filters for tree queries
  // This prevents filtering out parent/child events needed for tree context
  const extractScopeFilters = (q: string | undefined, treeType: 'process' | 'web'): string => {
    if (!q) return '*';
    const base = getBaseSearch(q);
    if (!base || base === '*') return '*';

    // Fields to keep for each tree type, in either profile's spelling
    // (NAN-4903 profile-aware field map; was UDM names + an entity_type scan).
    const keepFields = treeType === 'process' ? HOST_SCOPE_FIELDS : SESSION_SCOPE_FIELDS;

    // Extract field=value patterns from query
    // Match: field="value", field='value', field=value, field=/regex/
    const filterRegex = /([\w.]+)\s*([!=<>]+)\s*(?:"[^"]*"|'[^']*'|\/[^/]*\/|\S+)/g;
    const filters: string[] = [];
    let match;

    while ((match = filterRegex.exec(base)) !== null) {
      const fieldName = match[0];
      const field = match[1].toLowerCase();
      if (keepFields.some(k => field === k || field.startsWith(k))) {
        filters.push(fieldName);
      }
    }

    return filters.length > 0 ? filters.join(' ') : '*';
  };

  // Contextual actions based on field type
  const getContextualActions = () => {
    const actions: Array<{
      label: string;
      icon: React.ReactNode;
      onClick: () => void;
    }> = [];

    switch (fieldType) {
      case 'ip':
        actions.push({
          label: 'Check prevalence',
          icon: <ChartColumn className="w-4 h-4" />,
          onClick: () => {
            openPrevalence(queryFieldName, stringValue);
          },
        });
        break;

      case 'hostname':
        // Destination hosts / URL domains are remote servers - show web tree
        if (isSchemaField(fieldName, 'destHost') || isSchemaField(fieldName, 'domain')) {
          if (hasSessionScope(query)) {
            actions.push({
              label: 'Open as web tree',
              icon: <Network className="w-4 h-4" />,
              onClick: () => {
                if (onSetQuery) {
                  const scopeFilters = extractScopeFilters(query, 'web');
                  onSetQuery(`${scopeFilters} | tree web root=/${nplRegexBody(stringValue)}/`);
                }
              },
            });
          }
          actions.push({
            label: 'Check prevalence',
            icon: <ChartColumn className="w-4 h-4" />,
            onClick: () => {
              openPrevalence(queryFieldName, stringValue);
            },
          });
        } else {
          // src_host or other hostnames - local machine, show process tree
          if (hasHostScope(query)) {
            actions.push({
              label: 'Open as process tree',
              icon: <GitBranch className="w-4 h-4" />,
              onClick: () => {
                if (onSetQuery) {
                  const scopeFilters = extractScopeFilters(query, 'process');
                  onSetQuery(`${scopeFilters} | tree process`);
                }
              },
            });
          }
        }
        break;

      case 'user':
        actions.push({
          label: 'Find all events',
          icon: <SearchIcon className="w-4 h-4" />,
          // NAN-4903: refused with an error toast until the profile is known.
          onClick: schemaMap.guard(() => {
            if (onSetQuery) {
              onSetQuery(schemaMap.filter('user', stringValue));
            }
          }),
        });
        break;

      case 'hash':
        actions.push({
          label: 'Check prevalence',
          icon: <ChartColumn className="w-4 h-4" />,
          onClick: () => {
            openPrevalence(queryFieldName, stringValue);
          },
        });
        break;

      case 'domain':
        if (hasSessionScope(query)) {
          actions.push({
            label: 'Open as web tree',
            icon: <Network className="w-4 h-4" />,
            onClick: () => {
              if (onSetQuery) {
                const scopeFilters = extractScopeFilters(query, 'web');
                onSetQuery(`${scopeFilters} | tree web root=/${nplRegexBody(stringValue)}/`);
              }
            },
          });
        }
        actions.push({
          label: 'Check prevalence',
          icon: <ChartColumn className="w-4 h-4" />,
          onClick: () => {
            openPrevalence(queryFieldName, stringValue);
          },
        });
        break;

      case 'process':
        if (hasHostScope(query)) {
          actions.push({
            label: 'Open as process tree',
            icon: <GitBranch className="w-4 h-4" />,
            onClick: () => {
              if (onSetQuery) {
                const scopeFilters = extractScopeFilters(query, 'process');
                onSetQuery(`${scopeFilters} | tree process root=/${nplRegexBody(stringValue)}/`);
              }
            },
          });
        }
        actions.push({
          label: 'Check prevalence',
          icon: <ChartColumn className="w-4 h-4" />,
          onClick: () => {
            openPrevalence(queryFieldName, stringValue);
          },
        });
        break;

      case 'url':
        if (hasSessionScope(query)) {
          actions.push({
            label: 'Open as web tree',
            icon: <Network className="w-4 h-4" />,
            onClick: () => {
              if (onSetQuery) {
                const scopeFilters = extractScopeFilters(query, 'web');
                onSetQuery(`${scopeFilters} | tree web root=/${nplRegexBody(stringValue)}/`);
              }
            },
          });
        }
        break;
    }

    return actions;
  };

  const contextualActions = canFilterScalar && !isMultiElementScalarArray ? getContextualActions() : [];
  const showContextualActions = contextualActions.length > 0 && onSetQuery;

  return (
    <DropdownMenu open={open} onOpenChange={onOpenChange}>
      {/* NAN-3220: Radix opens a trigger on pointerdown and cancels it, which
          blocks text selection. The trigger is a zero-width anchor that only
          positions the menu; the visible value opens it on a plain click, so a
          drag or double-click selects the text instead. */}
      <DropdownMenuTrigger asChild>
        <span aria-hidden="true" tabIndex={-1} className="inline-block w-0 overflow-hidden align-baseline" />
      </DropdownMenuTrigger>
      <DropdownMenuContent
        align="start"
        collisionPadding={8}
        data-stop-row-toggle
        className="min-w-[200px] max-w-[min(36rem,calc(100vw-2rem))] max-h-[var(--radix-dropdown-menu-content-available-height)] overflow-auto overflow-x-hidden overflow-y-auto p-1"
        onCloseAutoFocus={(e) => {
          e.preventDefault();
          valueRef.current?.focus();
        }}
      >
        {isLongScalarValue ? (
          <div className="px-2 py-1">
            <div className="flex items-center justify-between gap-2 min-w-0">
              <DropdownMenuLabel
                className="p-0 text-[11px] tracking-normal normal-case text-muted-foreground font-normal truncate min-w-0"
                title={vendorInfo.displayName}
              >
                {vendorInfo.displayName}
              </DropdownMenuLabel>
              <DropdownMenuPrimitive.CheckboxItem
                checked={wrapValue}
                onCheckedChange={(checked) => setWrapValue(checked === true)}
                onSelect={(e) => e.preventDefault()}
                onClick={(e) => e.stopPropagation()}
                aria-label="Wrap long lines"
                textValue="Wrap long lines"
                data-testid="field-value-wrap-toggle"
                title={wrapValue ? 'Disable line wrap' : 'Wrap long lines'}
                className={cn(
                  'inline-flex h-5 shrink-0 cursor-pointer select-none items-center gap-1 rounded-sm px-1.5 text-[10.5px] font-normal outline-none transition-colors focus:bg-accent focus:text-accent-foreground',
                  wrapValue
                    ? 'bg-muted/60 text-foreground'
                    : 'text-muted-foreground hover:bg-muted/60 hover:text-foreground',
                )}
              >
                <WrapText className="w-3 h-3 shrink-0" aria-hidden="true" />
                <span>{wrapValue ? 'Wrap' : 'No wrap'}</span>
              </DropdownMenuPrimitive.CheckboxItem>
            </div>
            <div
              data-testid="field-value-preview"
              data-stop-row-toggle
              onMouseDown={(e) => {
                e.stopPropagation();
              }}
              onPointerDown={(e) => {
                e.stopPropagation();
              }}
              onClick={(e) => {
                e.stopPropagation();
              }}
              className={cn(
                'max-h-[min(35vh,14rem)] overflow-y-auto select-text cursor-text font-mono text-[11px] leading-[1.5] text-primary bg-muted/40 border border-border/50 rounded-sm px-2 py-1.5 mt-1',
                wrapValue
                  ? 'whitespace-pre-wrap [overflow-wrap:anywhere]'
                  : 'whitespace-pre overflow-x-auto',
              )}
            >
              {previewValue}
            </div>
            {isPreviewTruncated && (
              <div
                data-testid="field-value-preview-truncated"
                className="mt-1 text-[10.5px] leading-4 text-muted-foreground"
              >
                Showing first 32 KB of {Math.ceil(stringValue.length / 1024)} KB — Copy value copies full text
              </div>
            )}
          </div>
        ) : (
          <DropdownMenuLabel className="px-2 py-1 text-[11px] tracking-normal normal-case text-muted-foreground font-normal break-words [overflow-wrap:anywhere]">
            {vendorInfo.displayName}
            {isMultiElementScalarArray ? (
              <span className="text-primary font-medium"> ({distinctArrayValues.length} values)</span>
            ) : (
              <>
                {' '}= <span className="text-primary font-medium">{stringValue}</span>
              </>
            )}
          </DropdownMenuLabel>
        )}
        <DropdownMenuSeparator className="-mx-1 my-1 h-px bg-border" />
        {isMultiElementScalarArray ? (
          <div className="max-h-60 overflow-y-auto">
            {distinctArrayValues.map((elem) => {
              const canExcludeElem = canNplExactExclude(elem);
              return (
                <React.Fragment key={elem}>
                  <DropdownMenuItem
                    onClick={() => triggerAddToQuery(elem, false)} className="gap-1.5 px-2 min-w-0"
                  >
                    <Plus className="w-[13px] h-[13px] shrink-0" />
                    <span className="min-w-0 truncate">Add {elem} to filter</span>
                  </DropdownMenuItem>
                  <DropdownMenuItem
                    disabled={!canExcludeElem}
                    onClick={canExcludeElem ? () => triggerAddToQuery(elem, true) : undefined} className="gap-1.5 px-2 min-w-0"
                    title={canExcludeElem ? undefined : 'Exact exclusion unavailable for >1024-byte multiline or mixed-quote values'}
                  >
                    <Minus className="w-[13px] h-[13px] shrink-0" />
                    <span className="min-w-0 truncate">
                      {canExcludeElem ? `Exclude ${elem}` : 'Exclude unavailable (>1024B)'}
                    </span>
                  </DropdownMenuItem>
                </React.Fragment>
              );
            })}
          </div>
        ) : canFilterScalar ? (
          <>
            <DropdownMenuItem
              onClick={() => triggerAddToQuery(stringValue, false)} className="gap-1.5 px-2 min-w-0"
            >
              <Plus className="w-[13px] h-[13px] shrink-0" />
              <span className="min-w-0 truncate">Add to filter</span>
              <DropdownMenuShortcut className="text-[10.5px] shrink-0">⏎</DropdownMenuShortcut>
            </DropdownMenuItem>
            <DropdownMenuItem
              disabled={!canExcludeScalar}
              onClick={canExcludeScalar ? () => triggerAddToQuery(stringValue, true) : undefined} className="gap-1.5 px-2 min-w-0"
              title={canExcludeScalar ? undefined : 'Exact exclusion unavailable for >1024-byte multiline or mixed-quote values'}
            >
              <Minus className="w-[13px] h-[13px] shrink-0" />
              <span className="min-w-0 truncate">{canExcludeScalar ? 'Exclude' : 'Exclude unavailable (>1024B)'}</span>
              {canExcludeScalar && (
                <DropdownMenuShortcut className="text-[10.5px] shrink-0">⇧⏎</DropdownMenuShortcut>
              )}
            </DropdownMenuItem>
          </>
        ) : (
          <DropdownMenuItem disabled className="px-2 text-muted-foreground">
            Expand nested fields to filter
          </DropdownMenuItem>
        )}
        {/* NAN-2209: grouping by a single field is the most common triage move
            and previously required hand-writing the pipeline. Field-scoped, not
            value-scoped — it keeps the base filters and ignores the clicked
            value. Hidden without `onSetQuery` (the stats-cell embedding in
            StatsView has no query to rewrite). */}
        {onSetQuery && (
          <DropdownMenuItem
            onClick={() => onSetQuery(buildGroupByQuery(query, queryFieldName))} className="gap-1.5 px-2 min-w-0"
          >
            <GroupIcon className="w-[13px] h-[13px] shrink-0" />
            <span className="min-w-0 truncate">Group by {vendorInfo.displayName}</span>
          </DropdownMenuItem>
        )}
        <DropdownMenuItem
          onClick={() => { void copyText(copyableValue); }} className="gap-1.5 px-2 min-w-0"
        >
          <Copy className="w-[13px] h-[13px] shrink-0" />
          <span className="min-w-0 truncate">Copy value</span>
          <DropdownMenuShortcut className="text-[10.5px] shrink-0">⌘C</DropdownMenuShortcut>
        </DropdownMenuItem>

        {/* NAN-1450/1452: drill into the search-native asset view for entity
            fields (ip / host / user). The legacy EntityPage was retired — we run
            `<field>="<value>" | asset field=<field>` on the Search page (field
            from `assetPivotField`: UDM canonical, or the clicked OCSF path),
            over a window centered on the clicked event (≤6h cap). */}
        {canOpenAssetView && (
          <DropdownMenuItem
            onClick={() => {
              const assetQuery = `${nplExactEquals(nplFilterFieldRef(assetField), stringValue)} | asset field=${assetField}`;
              const params = new URLSearchParams({
                q: assetQuery,
                run: grantSearchAutoRun(assetQuery),
              });
              // Center the (≤6h) asset window on the clicked event so it isn't
              // empty when drilling from older events; fall back to a recent
              // window for stats cells with no event timestamp. NAN-1451.
              if (eventTimestamp && !Number.isNaN(eventTimestamp.getTime())) {
                const t = eventTimestamp.getTime();
                params.set('start', new Date(t - ASSET_VIEW_EVENT_HALF_WINDOW_MS).toISOString());
                params.set('end', new Date(t + ASSET_VIEW_EVENT_HALF_WINDOW_MS).toISOString());
              } else {
                params.set('time', ASSET_VIEW_TIME_PRESET);
              }
              // Hunt queries ride the URL fragment so they never reach server
              // or proxy logs (Search reads it via readSearchFragment).
              navigate(`/search#${params.toString()}`);
            }} className="gap-1.5 px-2 min-w-0"
          >
            <ExternalLink className="w-[13px] h-[13px] shrink-0" />
            <span className="min-w-0 truncate">Open asset view</span>
          </DropdownMenuItem>
        )}

        {enrichType && (
          <DropdownMenuItem
            data-enrich-action
            onClick={() => openEnrich({ artifact: stringValue, artifactType: enrichType, origin: 'analyst' })} className="gap-1.5 px-2 min-w-0"
          >
            <ScanSearch className="w-[13px] h-[13px] shrink-0" />
            <span className="min-w-0 truncate">Enrich</span>
          </DropdownMenuItem>
        )}

        {/* Add to notebook if available */}
        {notebookActive && onAddToNotebook && entityType && typeof value === 'string' && value.trim() && (
          <DropdownMenuItem
            data-notebook-action
            onClick={() => onAddToNotebook(entityType, value)} className="gap-1.5 px-2 min-w-0"
          >
            <BookOpen className="w-[13px] h-[13px] shrink-0" />
            <span className="min-w-0 truncate">Add to notebook</span>
          </DropdownMenuItem>
        )}

        {/* Contextual actions */}
        {showContextualActions && (
          <>
            <DropdownMenuSeparator className="-mx-1 my-1 h-px bg-border" />
            {contextualActions.map((action, idx) => (
              <DropdownMenuItem
                key={idx}
                onClick={action.onClick} className="gap-1.5 px-2 min-w-0 [&>svg]:shrink-0"
              >
                {action.icon}
                <span className="min-w-0 truncate">{action.label}</span>
              </DropdownMenuItem>
            ))}
          </>
        )}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

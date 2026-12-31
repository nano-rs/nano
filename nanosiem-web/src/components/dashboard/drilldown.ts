// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Drilldown Utilities
 *
 * Functions for generating drilldown filters and constructing search queries
 * from dashboard panel click events.
 *
 * Requirements: 6.1, 6.2, 6.4, 6.5
 */

import type { TimeRangeValue } from '@/hooks/use-api';
import { nplExactEquals, nplExactNotEquals, nplLiteral, nplQuoted, nplQuotedBody } from '@/lib/npl-quote';
import {
  appendBaseSearchFilter,
  endsWithLineComment,
  findFirstPipePosition,
  getBaseSearch,
  getPipeCommands,
  nplFilterFieldRef,
  nplSearchFieldRef,
} from '@/lib/npl-pipeline';
import { vendorFieldQueryName, type FormatVendorFieldOptions } from '@/lib/vendor-fields';

// Drilldown filter interface - represents a single field filter
export interface DrilldownFilter {
  field: string;
  value: string;
  operator: '=' | '!=' | '>' | '<' | '>=' | '<=';
}

/**
 * Payload emitted by a visualization when the user clicks a data element
 * (CONTRACT 3). `filters` carries ALL group-by field/value pairs for the clicked
 * element (numeric group-bys included, never just the first). For time-bucketed
 * (timechart) clicks the emitter sets `anchorStart`/`anchorEnd` to the clicked
 * bucket's `[start, start+span]` ISO window instead of emitting a synthetic
 * `time_bucket` filter (which is not a real column — DSH27).
 */
export interface DrilldownPayload {
  filters: Array<{ field: string; value: string }>;
  anchorStart?: string;
  anchorEnd?: string;
}

/** Options for {@link buildSearchUrl} (CONTRACT 3). */
export interface BuildSearchUrlOptions {
  /** Panel's pre-aggregation search stages, prepended so panel scope is kept. */
  baseQuery?: string;
  /** Absolute ISO start of the anchored window (from the clicked bucket/event). */
  startTime?: string;
  /** Absolute ISO end of the anchored window. */
  endTime?: string;
  /** Custom drilldown template (`drilldownTemplate`); `$value`/`$field` and dashboard `$vars` substituted in one pass. */
  template?: string;
  /** Dashboard variable values substituted alongside `$value`/`$field` in `template` (never double-expanded). */
  variables?: Record<string, string>;
  /** Defined dashboard variable names (excluding `value`/`field`). Defaults to keys of `variables`. */
  definedVariableNames?: string[];
  /** Active schema is OCSF (default `true`); controls `unmapped.*` bare drilldown normalization. */
  isOcsf?: boolean;
  /** Active schema's known promoted columns for dynamic bare vendor collision checks. */
  knownSchemaFields?: ReadonlySet<string>;
}

/** Options for {@link applyDrilldownTemplate}. */
export interface ApplyDrilldownTemplateOptions extends FormatVendorFieldOptions {
  /** Dashboard variable values for single-pass expansion alongside `$value`/`$field`. */
  variables?: Record<string, string>;
  /** Defined dashboard variable names (`value` and `field` are always reserved for the clicked datum). */
  definedVariableNames?: string[];
}

// Extended drilldown context with all data from clicked element
export interface DrilldownContext {
  // Primary filter (the main field clicked)
  primaryFilter: DrilldownFilter;
  // All filters extracted from the clicked element (for grouped visualizations)
  allFilters: DrilldownFilter[];
  // Raw data from the clicked element
  rawData: Record<string, unknown>;
}

/**
 * Extract all grouping fields (non-numeric fields) from a data entry.
 * This is used for drilldown to include all group-by field values.
 *
 * @param entry - The data entry from the clicked chart element
 * @returns Array of DrilldownFilter objects for all non-numeric fields
 */
export function extractGroupingFields(entry: Record<string, unknown>): DrilldownFilter[] {
  const filters: DrilldownFilter[] = [];

  for (const [key, value] of Object.entries(entry)) {
    // Skip numeric values (these are typically aggregation results like count, sum, etc.)
    if (typeof value === 'number') continue;
    // Skip null/undefined values
    if (value === null || value === undefined) continue;
    // Skip internal fields
    if (key.startsWith('_')) continue;

    // Include string and other non-numeric values as filters
    filters.push({
      field: key,
      value: String(value),
      operator: '=',
    });
  }

  return filters;
}

/**
 * Build a drilldown context from clicked element data.
 * Extracts all relevant filters for comprehensive drilldown.
 *
 * @param entry - The data entry from the clicked chart element
 * @param primaryField - Optional primary field to use (defaults to first non-numeric field)
 * @returns DrilldownContext with primary and all filters
 */
export function buildDrilldownContext(
  entry: Record<string, unknown>,
  primaryField?: string
): DrilldownContext | null {
  const allFilters = extractGroupingFields(entry);

  if (allFilters.length === 0) {
    return null;
  }

  // Find primary filter - use specified field or first filter
  let primaryFilter = allFilters[0];
  if (primaryField) {
    const found = allFilters.find(f => f.field === primaryField);
    if (found) {
      primaryFilter = found;
    }
  }

  return {
    primaryFilter,
    allFilters,
    rawData: entry,
  };
}

/**
 * Sanitize a value for inclusion in a double-quoted nPL string literal.
 *
 * Delegates to the shared {@link nplQuotedBody} (NAN-2184) so every nPL call
 * site in the app shares one implementation. The reasoning DSH28 recorded here
 * still holds: nPL has no `\"` mechanism (NAN-1157), so an embedded double
 * quote is stripped rather than backslash-escaped.
 *
 * The one behavioural change is that consecutive backslashes are now doubled
 * on emit, because the parser collapses `\\` → `\`. Windows paths still match
 * (`C:\Windows\cmd.exe` round-trips identically — a lone backslash is
 * unaffected); UNC paths like `\\fileserver\share` stop silently losing a
 * backslash.
 *
 * @param value - The value to sanitize
 * @returns Value safe to place inside `"..."` in an nPL query
 */
export function escapeFilterValue(value: string): string {
  return nplQuotedBody(value);
}

/** Clicked fields a search term cannot name: their filters are left out, and the caller must say so. */
export function unsearchableFilterFields(
  filters: ReadonlyArray<{ field: string }>,
  opts: FormatVendorFieldOptions = {},
): string[] {
  return filters
    .map((filter) => filter.field)
    .filter((field) => nplSearchFieldRef(vendorFieldQueryName(field, opts)) === null);
}

/**
 * Construct a filter query string from drilldown filters.
 * Generates a piped query format filter clause.
 *
 * @param filters - Array of field/value(/operator) filters
 * @returns Query string in piped format (e.g., 'field1="value1" field2="value2"')
 */
export function constructFilterQuery(
  filters: Array<{ field: string; value: string; operator?: DrilldownFilter['operator'] }>,
  opts: FormatVendorFieldOptions = {},
): string {
  return filters
    .map(filter => {
      const fieldRef = nplSearchFieldRef(vendorFieldQueryName(filter.field, opts));
      if (!fieldRef) return ''; // see unsearchableFilterFields
      const op = filter.operator ?? '=';
      if (op === '=') return nplExactEquals(fieldRef, filter.value);
      if (op === '!=') return nplExactNotEquals(fieldRef, filter.value) ?? '';
      const { literal } = nplLiteral(filter.value);
      return `${fieldRef}${op}${literal}`;
    })
    .filter(Boolean)
    .join(' ');
}

/**
 * Split a piped query tail (`| stage1 | stage2 ...`) into individual stage
 * strings using the quote-, regex-, comment-, and `||`-aware splitter from
 * `@/lib/npl-pipeline`.
 */
function splitPipelineStages(pipeTail: string): string[] {
  const stages: string[] = [];
  let rest = pipeTail.trim();
  while (rest.startsWith('|')) {
    const afterPipe = rest.slice(1);
    const nextPipe = findFirstPipePosition(afterPipe);
    if (nextPipe === -1) {
      const stage = afterPipe.trim();
      if (stage) stages.push(stage);
      break;
    }
    const stage = afterPipe.slice(0, nextPipe).trim();
    if (stage) stages.push(stage);
    rest = afterPipe.slice(nextPipe).trim();
  }
  return stages;
}

/**
 * Join non-empty nPL query segments, inserting a newline instead of a space
 * whenever the accumulated text ends inside an unterminated `//` line comment
 * so the comment never swallows subsequent `| where` or template stages.
 */
function joinNplSegments(parts: string[]): string {
  let acc = '';
  for (const raw of parts) {
    const part = raw.trim();
    if (!part) continue;
    if (!acc) {
      acc = part;
    } else {
      acc += (endsWithLineComment(acc) ? '\n' : ' ') + part;
    }
  }
  return acc;
}

/**
 * Extract the panel's event-filtering base query for drilldown navigation.
 *
 * Uses the shared regex-/quote-/comment-aware {@link getBaseSearch} so regex
 * alternations (`user.name=/admin|root/ | stats ...`) are never split mid-regex,
 * and preserves consecutive leading `| where <predicate>` stages that immediately
 * follow the base search (before any `eval`/`stats`/`timechart`/etc.) so panel
 * predicates like `class_uid=3002 | where status_id = 2 | stats ...` stay scoped
 * on drilldown.
 */
export function extractDrilldownBaseQuery(resolvedQuery: string): string {
  const base = getBaseSearch(resolvedQuery);
  const tail = getPipeCommands(resolvedQuery);
  if (!tail) return base;

  const leadingWheres: string[] = [];
  for (const stage of splitPipelineStages(tail)) {
    const match = /^where\s+([\s\S]+)$/i.exec(stage);
    if (!match) break;
    const expr = match[1].trim();
    if (!expr) break;
    leadingWheres.push(`| where ${expr}`);
  }

  if (leadingWheres.length === 0) return base;
  return joinNplSegments([base, ...leadingWheres]);
}

/**
 * Sanitize a value for inclusion inside a single-quoted nPL string literal
 * (`'...'`), doubling backslashes and stripping single quotes / newlines.
 */
function escapeSingleQuotedValue(value: string): string {
  let out = '';
  for (const ch of value.replace(/\\/g, '\\\\')) {
    if (ch === "'" || ch === '\n' || ch === '\r') continue;
    out += ch;
  }
  return out;
}

function sanitizeRelationalTemplateVar(value: string): string {
  return value.replace(/["'|]/g, '').replace(/\s+/g, '');
}

const TEMPLATE_VAR_CLAUSE_RE =
  /^([A-Za-z_][\w.]*)(\s*(?:!=|>=|<=|=|>|<)\s*)\$([A-Za-z_]\w*)(?!\w)/;
const TEMPLATE_BARE_VAR_RE = /^\$([A-Za-z_]\w*)(?!\w)/;

/**
 * Apply a custom drilldown template, expanding `$value`, `$field`, AND defined
 * dashboard `$variables` in a **single left-to-right pass** over the original
 * template so substituted values are never re-scanned (e.g. a dashboard variable
 * whose value is `"$value"` stays literal `"$value"` instead of being expanded
 * into the clicked cell value).
 *
 * - Inside `"..."` or `'...'`: `$value` is sanitized for that quote delimiter
 *   (preserving `$field="$value"` templates); dashboard `$variables` stay
 *   literal (matching `variable-substitution.ts` CONTRACT 5 / DSH3).
 * - Outside quotes: `$value` is wrapped with {@link nplQuoted}; defined dashboard
 *   variables follow CONTRACT 5 semantics (`field <op> $var` with empty value
 *   removes the clause; bare empty `$var` becomes `*`; equality values use
 *   {@link nplQuoted}).
 * - `$field` is normalized for safe bare vendor / nPL LHS syntax.
 * - `value` and `field` are always reserved for the clicked datum even if a
 *   dashboard defines variables with those names.
 */
export function applyDrilldownTemplate(
  template: string,
  primary: { field: string; value: string } | undefined,
  opts: ApplyDrilldownTemplateOptions = {},
): string {
  const field = primary?.field
    ? nplFilterFieldRef(vendorFieldQueryName(primary.field, opts))
    : '';
  const rawValue = primary?.value ?? '';
  const escapedDouble = escapeFilterValue(rawValue);
  const escapedSingle = escapeSingleQuotedValue(rawValue);
  const quotedValue = nplQuoted(rawValue);

  const rawDefinedNames = opts.definedVariableNames ?? Object.keys(opts.variables ?? {});
  const definedVars = new Set(
    rawDefinedNames.filter((name) => name !== 'value' && name !== 'field'),
  );
  const varValues = opts.variables ?? {};

  let out = '';
  let quote: '"' | "'" | null = null;
  let i = 0;

  while (i < template.length) {
    const ch = template[i];

    if (ch === '"' || ch === "'") {
      if (quote === ch) quote = null;
      else if (quote === null) quote = ch;
      out += ch;
      i++;
      continue;
    }

    // Outside quotes: match `field <op> $var` for defined dashboard variables
    // (excluding reserved `$value` / `$field`) at a clean token boundary.
    if (
      quote === null &&
      definedVars.size > 0 &&
      (i === 0 || !/[A-Za-z0-9_.]/.test(template[i - 1]))
    ) {
      const clauseMatch = TEMPLATE_VAR_CLAUSE_RE.exec(template.slice(i));
      if (clauseMatch && definedVars.has(clauseMatch[3])) {
        const [, fieldStr, opStr, varName] = clauseMatch;
        const val = varValues[varName] ?? '';
        const nextIdx = i + clauseMatch[0].length;
        if (val === '') {
          // Empty dashboard variable drops the clause cleanly without leaving
          // double horizontal spaces.
          if (out.endsWith(' ') && template[nextIdx] === ' ') {
            i = nextIdx + 1;
          } else {
            i = nextIdx;
          }
          continue;
        }
        const trimmedOp = opStr.trim();
        out +=
          trimmedOp === '=' || trimmedOp === '!='
            ? `${fieldStr}${opStr}${nplQuoted(val)}`
            : `${fieldStr}${opStr}${sanitizeRelationalTemplateVar(val)}`;
        i = nextIdx;
        continue;
      }
    }

    if (ch === '$') {
      if (
        template.startsWith('$value', i) &&
        (i + 6 >= template.length || !/\w/.test(template[i + 6]))
      ) {
        if (quote === '"') out += escapedDouble;
        else if (quote === "'") out += escapedSingle;
        else out += quotedValue;
        i += 6;
        continue;
      }
      if (
        template.startsWith('$field', i) &&
        (i + 6 >= template.length || !/\w/.test(template[i + 6]))
      ) {
        out += field;
        i += 6;
        continue;
      }
      if (quote === null && definedVars.size > 0) {
        const bareMatch = TEMPLATE_BARE_VAR_RE.exec(template.slice(i));
        if (bareMatch && definedVars.has(bareMatch[1])) {
          const val = varValues[bareMatch[1]] ?? '';
          out += val === '' ? '*' : nplQuoted(val);
          i += bareMatch[0].length;
          continue;
        }
      }
    }

    out += ch;
    i++;
  }

  return out.trim();
}

/**
 * Build URL search parameters for navigating to the search page with drilldown.
 * Includes the filter query and preserves the dashboard time range.
 *
 * @deprecated Prefer {@link buildSearchUrl} with {@link BuildSearchUrlOptions};
 *   retained for the module re-export surface.
 */
export function buildSearchUrlParams(
  filters: DrilldownFilter[],
  timeRange: TimeRangeValue,
  baseQuery?: string
): URLSearchParams {
  const params = new URLSearchParams();

  // Build the query
  const filterQuery = constructFilterQuery(filters);
  const fullQuery = baseQuery
    ? appendBaseSearchFilter(baseQuery, filterQuery)
    : filterQuery;

  if (fullQuery) {
    params.set('q', fullQuery);
  }

  // Set query mode to piped (drilldown always uses piped queries)
  params.set('mode', 'piped');

  // Preserve time range
  if (timeRange.type === 'custom' && timeRange.start && timeRange.end) {
    const startDate = timeRange.start instanceof Date ? timeRange.start : new Date(timeRange.start);
    const endDate = timeRange.end instanceof Date ? timeRange.end : new Date(timeRange.end);
    params.set('start', startDate.toISOString());
    params.set('end', endDate.toISOString());
  } else if (timeRange.type === 'preset' && timeRange.preset) {
    params.set('time', timeRange.preset);
  }

  return params;
}

/**
 * Build the full search URL for drilldown navigation (CONTRACT 3).
 *
 * - `baseQuery` (the panel's pre-aggregation stages) is prepended so the panel
 *   scope is preserved.
 * - When a `template` is supplied it REPLACES the auto-generated filters, with
 *   `$value`/`$field` substituted from the primary clicked filter. The panel
 *   `baseQuery` scope is still prepended so the panel's own filters are kept.
 * - When `startTime`/`endTime` are given they are emitted as explicit absolute
 *   bounds (the clicked bucket window / dashboard window resolved to absolute),
 *   never re-anchored to "now" by Search (NAN-1450/1451).
 *
 * @param filters - Group-by field/value pairs from the clicked element
 * @param opts - {@link BuildSearchUrlOptions}
 * @returns Full URL path with query parameters
 */
export function buildSearchUrl(
  filters: Array<{ field: string; value: string; operator?: DrilldownFilter['operator'] }>,
  opts: BuildSearchUrlOptions = {}
): string {
  const params = new URLSearchParams();

  const vendorOpts: FormatVendorFieldOptions = {
    isOcsf: opts.isOcsf,
    knownSchemaFields: opts.knownSchemaFields,
  };

  // Split any leading `| where ...` stages carried in `opts.baseQuery` so
  // clicked filters are always appended to the pre-pipe base search, and the
  // `| where` stages stay cleanly after the base search (valid nPL syntax).
  const baseSearchPart = opts.baseQuery ? getBaseSearch(opts.baseQuery) : '';
  const basePipePart = opts.baseQuery ? getPipeCommands(opts.baseQuery) : '';

  let query: string;
  if (opts.template && opts.template.trim()) {
    const templated = applyDrilldownTemplate(opts.template, filters[0], {
      ...vendorOpts,
      variables: opts.variables,
      definedVariableNames: opts.definedVariableNames,
    });
    const templateBase = getBaseSearch(templated);
    const templatePipes = getPipeCommands(templated);
    const combinedBase = baseSearchPart
      ? appendBaseSearchFilter(baseSearchPart, templateBase)
      : templateBase;
    query = joinNplSegments([combinedBase, basePipePart, templatePipes]);
  } else {
    const filterQuery = constructFilterQuery(filters, vendorOpts);
    const combinedBase = baseSearchPart
      ? appendBaseSearchFilter(baseSearchPart, filterQuery)
      : filterQuery;
    query = joinNplSegments([combinedBase, basePipePart]);
  }

  if (query) {
    params.set('q', query);
  }

  // Drilldown always navigates to the piped editor.
  params.set('mode', 'piped');

  // Anchored absolute window takes precedence over any preset — Search must not
  // re-anchor a clicked bucket to "now" (NAN-1450/1451).
  if (opts.startTime && opts.endTime) {
    params.set('start', opts.startTime);
    params.set('end', opts.endTime);
  }

  return `/search#${params.toString()}`;
}

export default {
  extractGroupingFields,
  buildDrilldownContext,
  extractDrilldownBaseQuery,
  escapeFilterValue,
  constructFilterQuery,
  applyDrilldownTemplate,
  buildSearchUrlParams,
  buildSearchUrl,
};

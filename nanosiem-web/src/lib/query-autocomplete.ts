// SPDX-License-Identifier: AGPL-3.0-or-later

// Shared autocomplete logic for query editors (Search, RuleEditor)
import { authenticatedFetch } from '@/lib/authenticated-fetch';
import { api } from '@/lib/api';
import { getEnclaveBasePath, registerEnclaveCleanup } from '@/lib/enclave-isolation';
import { registerSessionCleanup } from '@/lib/session-cleanup';
import { PIPE_COMMANDS, EVAL_FUNCTIONS, COMMAND_PARAMS } from '@/lib/query-tokens';
import {
  CURATED_DATASET_FIELDS,
  CURATED_OCSF_FIELDS,
  curatedFieldsFor,
  rankFieldSuggestions,
  type FieldSection,
  type FieldUsage,
  type RankableField,
} from '@/lib/field-suggestion-ranking';
import type { SearchDataset } from '@/lib/api/types';
import { schemaField } from '@/lib/schema-fields';
import { formatVendorField, isInternalBookkeepingField } from '@/lib/vendor-fields';

const OCSF_LOG_SOURCE_FIELD = schemaField('ocsf', 'logSource');

export type { FieldSection, FieldUsage } from '@/lib/field-suggestion-ranking';

export interface AutocompleteOption {
  value: string;
  description?: string;
  category?: string;
  /** Field suggestions only: which group the field belongs to (NAN-3812). */
  section?: FieldSection;
  /** Field suggestions only: schema data type, for the `a` / `#` type glyph. */
  dataType?: string;
}

interface AutocompleteResult {
  options: AutocompleteOption[];
  /**
   * - 'function': callable functions (eval / aggregation); the rule editor appends `()`.
   * - 'parameter': command parameter names (span, window, ...); plain insertion.
   * - 'argument_value': values for `param=` (span=1h, type=inner, ...); plain insertion.
   */
  context:
    | 'command'
    | 'field'
    | 'source_type'
    | 'function'
    | 'parameter'
    | 'argument_value'
    | 'table_wildcard'
    | null;
}

export interface UdmFieldInfo {
  name: string;
  column_name: string;
  data_type: string;
  category: string;
  description: string;
}

/**
 * Where the dynamic half of autocomplete (source types + the field universe)
 * comes from. The static half — pipe commands, eval functions, command params —
 * needs no I/O.
 *
 * The web app uses the default below. The desktop app cannot: its webview is
 * cross-origin to the SIEM, so it issues HTTP from Rust and injects a provider
 * that goes over IPC instead. Same suggestions, different transport.
 */
export interface AutocompleteDataSource {
  /** `/api/source-types` — [value, count] pairs. */
  getSourceTypes(timeRange?: { start: string; end: string }): Promise<[string, number][]>;
  /** `/api/schema/fields` — the active profile's promoted columns. */
  getSchemaFields(): Promise<{
    schema: string;
    fields: { name: string; type: string; category: string }[];
  } | null>;
  /** `/api/udm/fields` — UDM only, but carries the human-readable descriptions. */
  getLegacyUdmFields(): Promise<UdmFieldInfo[]>;
  /** `/api/me/field-usage` — the caller's recent + workspace-popular fields. Optional. */
  getFieldUsage?(): Promise<FieldUsage | null>;
  /** Bare spill keys seen in recent data (the OCSF `unmapped` column). Optional. */
  getSpillFieldNames?(): Promise<string[]>;
}

const defaultDataSource: AutocompleteDataSource = {
  getSourceTypes: (timeRange) => api.getSourceTypes(timeRange),
  getSchemaFields: () => api.getSchemaFields(),
  getLegacyUdmFields: () => {
    const base = import.meta.env.VITE_API_URL || getEnclaveBasePath();
    return authenticatedFetch('/api/udm/fields', `${base}/api/udm/fields`)
      .then((res) => res.json())
      .then((data) => (data.fields || []) as UdmFieldInfo[])
      .catch(() => [] as UdmFieldInfo[]);
  },
  getFieldUsage: () => {
    const base = import.meta.env.VITE_API_URL || getEnclaveBasePath();
    return authenticatedFetch('/api/me/field-usage', `${base}/api/me/field-usage`)
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => (data ? normalizeFieldUsage(data) : null))
      .catch(() => null);
  },
  getSpillFieldNames: () => api.getExtFieldNames().catch(() => [] as string[]),
};

/**
 * NAN-5326: category labels arrive lowercase from `/api/schema/fields`
 * (`network`) and capitalised from the curated/UDM lists (`Network`), so the
 * dropdown showed both spellings. Display one form.
 */
function displayCategory(category: string | undefined): string | undefined {
  if (!category) return category;
  if (category === 'raw') return 'raw';
  return category.charAt(0).toUpperCase() + category.slice(1);
}

/**
 * Vendor spill entries for OCSF autocomplete:
 * - Suggests bare `queryName` (detail: `raw`) for non-colliding spill keys so
 *   analysts can type `gcp_resource_type` directly without `unmapped.`.
 * - Keeps explicit `unmapped.<bare>` for colliding keys AND preserves
 *   `unmapped.<bare>` completions whenever the user explicitly types `unmapped.`.
 */
async function fetchUnmappedFields(knownSchemaFields?: ReadonlySet<string>): Promise<UdmFieldInfo[]> {
  if (!dataSource.getSpillFieldNames) return [];
  let names: string[] = [];
  try {
    names = await dataSource.getSpillFieldNames();
  } catch {
    return [];
  }
  const seen = new Set<string>();
  const out: UdmFieldInfo[] = [];
  const push = (name: string, description: string) => {
    if (!name || seen.has(name)) return;
    seen.add(name);
    out.push({ name, column_name: name, data_type: 'String', category: 'raw', description });
  };
  for (const raw of names) {
    if (typeof raw !== 'string' || !raw) continue;
    if (isInternalBookkeepingField(raw)) continue;
    const prefixed = raw.startsWith('unmapped.') ? raw : `unmapped.${raw}`;
    const info = formatVendorField(prefixed, { knownSchemaFields, isOcsf: true });
    push(info.queryName, info.tooltip ?? '');
    // Also register the canonical `unmapped.<bare>` spelling so explicit
    // `unmapped.` typing completes every spill field cleanly.
    if (info.canonicalPath !== info.queryName) {
      push(info.canonicalPath, info.tooltip ?? '');
    }
  }
  return out;
}

function normalizeFieldUsage(data: unknown): FieldUsage | null {
  if (!data || typeof data !== 'object') return null;
  const pick = (v: unknown) => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []);
  const d = data as Record<string, unknown>;
  return { recent: pick(d.recent), popular: pick(d.popular) };
}

let dataSource: AutocompleteDataSource = defaultDataSource;

/** Swap the transport (see AutocompleteDataSource). Clears any cached results. */
export function setAutocompleteDataSource(source: AutocompleteDataSource) {
  dataSource = source;
  sourceTypesCache = null;
  sourceTypesCacheKey = null;
  sourceTypesFetchPromise = null;
  udmFieldsCache = null;
  udmFieldsFetchPromise = null;
  currentSchemaIsOcsf = true;
  invalidateFieldUsageCache();
}

/** Clear all module-level autocomplete caches (used on enclave boundary reset). */
export function resetQueryAutocompleteCache(): void {
  sourceTypesCache = null;
  sourceTypesCacheKey = null;
  sourceTypesFetchPromise = null;
  udmFieldsCache = null;
  udmFieldsFetchPromise = null;
  currentSchemaIsOcsf = true;
  invalidateFieldUsageCache();
}

registerEnclaveCleanup(resetQueryAutocompleteCache);
// Source and field names are scoped to the signed-in user.
registerSessionCleanup(resetQueryAutocompleteCache);

/** Drop cached field usage so the next suggestion re-reads it (call after a
 *  search lands in history, or history is cleared). */
export function invalidateFieldUsageCache(): void {
  fieldUsageCache = null;
  fieldUsageFetchPromise = null;
}

const pipeCommands = PIPE_COMMANDS as readonly string[];

/** Legacy IOC columns removed in pure OCSF 1.10.0 nanostore. */
const isLegacyIocColumn = (name: string): boolean => name.startsWith('ioc_');

/** Filter & enrichment fields exposed by the `| prevalence` pipe command. */
const PREVALENCE_FILTER_FIELDS: readonly RankableField[] = [
  { value: 'hash_prevalence', description: 'Distinct host count for file hash', category: 'Prevalence', dataType: 'integer' },
  { value: 'hash_first_seen', description: 'First-seen timestamp for file hash', category: 'Prevalence', dataType: 'timestamp' },
  { value: 'domain_prevalence', description: 'Distinct host count for full domain', category: 'Prevalence', dataType: 'integer' },
  { value: 'domain_first_seen', description: 'First-seen timestamp for full domain', category: 'Prevalence', dataType: 'timestamp' },
  { value: 'registered_domain_prevalence', description: 'Distinct host count for eTLD+1 registered domain', category: 'Prevalence', dataType: 'integer' },
  { value: 'registered_domain_first_seen', description: 'First-seen timestamp for eTLD+1 registered domain', category: 'Prevalence', dataType: 'timestamp' },
  { value: 'ip_prevalence', description: 'Distinct host count for destination IP', category: 'Prevalence', dataType: 'integer' },
  { value: 'ip_first_seen', description: 'First-seen timestamp for destination IP', category: 'Prevalence', dataType: 'timestamp' },
  { value: 'src_ip_prevalence', description: 'Distinct host count for public source IP', category: 'Prevalence', dataType: 'integer' },
  { value: 'src_ip_first_seen', description: 'First-seen timestamp for public source IP', category: 'Prevalence', dataType: 'timestamp' },
  { value: 'web_src_ip_prevalence', description: 'Distinct host count for public web/HTTP client IP', category: 'Prevalence', dataType: 'integer' },
  { value: 'web_src_ip_first_seen', description: 'First-seen timestamp for public web/HTTP client IP', category: 'Prevalence', dataType: 'timestamp' },
  { value: 'process_prevalence', description: 'Distinct host count for process basename', category: 'Prevalence', dataType: 'integer' },
  { value: 'process_first_seen', description: 'First-seen timestamp for process basename', category: 'Prevalence', dataType: 'timestamp' },
  { value: 'parent_child_prevalence', description: 'Distinct host count for parent->child process pair', category: 'Prevalence', dataType: 'integer' },
  { value: 'parent_child_first_seen', description: 'First-seen timestamp for parent->child process pair', category: 'Prevalence', dataType: 'timestamp' },
];

/** Ingest-stamped scalar prevalence columns and metadata fields. */
const PREVALENCE_SCALAR_FIELDS: readonly RankableField[] = [
  { value: 'prevalence_min', description: 'Minimum prevalence host count across all tracked artifacts on row', category: 'Prevalence', dataType: 'integer' },
  { value: 'prevalence_file_hash', description: 'File/process hash host prevalence count', category: 'Prevalence', dataType: 'integer' },
  { value: 'prevalence_domain', description: 'Full domain/hostname prevalence host count', category: 'Prevalence', dataType: 'integer' },
  { value: 'prevalence_registered_domain', description: 'eTLD+1 registered domain prevalence host count', category: 'Prevalence', dataType: 'integer' },
  { value: 'prevalence_dst_ip', description: 'Public destination IP prevalence host count', category: 'Prevalence', dataType: 'integer' },
  { value: 'prevalence_src_ip', description: 'Public source IP prevalence host count', category: 'Prevalence', dataType: 'integer' },
  { value: 'prevalence_web_src_ip', description: 'Public web/HTTP client IP prevalence host count', category: 'Prevalence', dataType: 'integer' },
  { value: 'prevalence_process_name', description: 'Process basename prevalence host count', category: 'Prevalence', dataType: 'integer' },
  { value: 'prevalence_parent_child', description: 'Parent->child process pair prevalence host count', category: 'Prevalence', dataType: 'integer' },
  { value: 'prevalence_host_count', description: 'Prevalence distinct host count', category: 'Prevalence', dataType: 'integer' },
  { value: 'prevalence_rarity', description: 'Prevalence rarity classification', category: 'Prevalence', dataType: 'string' },
  { value: 'prevalence_is_exact', description: 'Whether prevalence distinct-host count is exact vs HLL sketch', category: 'Prevalence', dataType: 'boolean' },
];

/** Default OCSF 1.10.0 fallback fields when /api/schema/fields is empty or unavailable. */
const DEFAULT_OCSF_FIELD_INFOS: UdmFieldInfo[] = CURATED_OCSF_FIELDS.map((f) => ({
  name: f.value,
  column_name: f.value,
  data_type: f.dataType ?? 'string',
  category: f.category ?? 'Event',
  description: f.description ?? '',
}));

// Active search dataset for dataset-aware field autocomplete (logs/spans/metrics/risk/signals)
let _currentDataset: SearchDataset = 'logs';

/** Set the active Search dataset so autocomplete prioritizes that dataset's fields. */
export function setAutocompleteDataset(dataset?: SearchDataset) {
  _currentDataset = dataset ?? 'logs';
}

// Field usage (recent + workspace-popular), refreshed at most once a minute.
const FIELD_USAGE_TTL_MS = 60_000;
let fieldUsageCache: { at: number; usage: FieldUsage | null } | null = null;
let fieldUsageFetchPromise: Promise<FieldUsage | null> | null = null;

async function fetchFieldUsage(): Promise<FieldUsage | null> {
  if (!dataSource.getFieldUsage) return null;
  if (fieldUsageCache && Date.now() - fieldUsageCache.at < FIELD_USAGE_TTL_MS) {
    return fieldUsageCache.usage;
  }
  if (fieldUsageFetchPromise) return fieldUsageFetchPromise;
  const promise = dataSource
    .getFieldUsage()
    .catch(() => null)
    .then((usage) => {
      // A failed read is cached too (as null) so a broken endpoint is not
      // hammered on every keystroke; suggestions fall back to the defaults.
      // An invalidation while in flight wins: do not resurrect a stale answer.
      if (fieldUsageFetchPromise === promise) {
        fieldUsageCache = { at: Date.now(), usage };
      }
      return usage;
    })
    .finally(() => {
      if (fieldUsageFetchPromise === promise) fieldUsageFetchPromise = null;
    });
  fieldUsageFetchPromise = promise;
  return promise;
}

// Cache for source types keyed by time range
let sourceTypesCache: string[] | null = null;
let sourceTypesCacheKey: string | null = null;
let sourceTypesFetchPromise: Promise<string[]> | null = null;

// Cache for UDM fields to avoid repeated API calls
let udmFieldsCache: UdmFieldInfo[] | null = null;
let udmFieldsFetchPromise: Promise<UdmFieldInfo[]> | null = null;
let currentSchemaIsOcsf = true;

// Current time range for source type queries (set by caller)
let _currentTimeRange: { start: string; end: string } | undefined;

/** Set the time range used for source type autocomplete (call from search page) */
export function setAutocompleteTimeRange(timeRange?: { start: string; end: string }) {
  _currentTimeRange = timeRange;
}

async function fetchSourceTypes(): Promise<string[]> {
  const cacheKey = _currentTimeRange ? `${_currentTimeRange.start}_${_currentTimeRange.end}` : 'default';
  if (sourceTypesCache && sourceTypesCacheKey === cacheKey) return sourceTypesCache;

  sourceTypesCache = null;
  sourceTypesFetchPromise = null;
  sourceTypesCacheKey = cacheKey;

  // A response that lands after a reset belongs to the previous user: not cached.
  const promise: Promise<string[]> = dataSource.getSourceTypes(_currentTimeRange)
    .then(values => {
      const names = values.map(([value]) => value);
      if (sourceTypesFetchPromise === promise) sourceTypesCache = names;
      return names;
    })
    .catch(() => {
      if (sourceTypesFetchPromise === promise) sourceTypesFetchPromise = null;
      return [];
    });
  sourceTypesFetchPromise = promise;

  return promise;
}

/**
 * Field universe for nPL autocomplete, sourced from `/api/schema/fields`
 * (pure OCSF 1.10.0 — zero UDM fallback and zero dead ClickHouse `ioc_*` columns).
 */
async function fetchUdmFields(): Promise<UdmFieldInfo[]> {
  if (udmFieldsCache) return udmFieldsCache;
  if (udmFieldsFetchPromise) return udmFieldsFetchPromise;

  const promise: Promise<UdmFieldInfo[]> = dataSource
    .getSchemaFields()
    .then(async (resp) => {
      if (resp) {
        currentSchemaIsOcsf = resp.schema !== 'udm';
      }
      if (!resp || resp.schema === 'udm' || !resp.fields?.length) {
        return [...DEFAULT_OCSF_FIELD_INFOS];
      }
      const fields: UdmFieldInfo[] = resp.fields
        .filter((f) => !isLegacyIocColumn(f.name))
        .map((f) => ({
          name: f.name,
          column_name: f.name,
          data_type: f.type,
          category: f.category,
          description: '',
        }));
      // Ensure `metadata.log_source` (OCSF routing key) is always present first.
      if (!fields.some((f) => f.name === OCSF_LOG_SOURCE_FIELD)) {
        fields.unshift({
          name: OCSF_LOG_SOURCE_FIELD,
          column_name: OCSF_LOG_SOURCE_FIELD,
          data_type: 'String',
          category: 'Metadata',
          description: 'Log source (routing key)',
        });
      }
      // Merge vendor spill keys asynchronously without blocking suggestions.
      const knownSchema = new Set(fields.map((f) => f.name));
      void fetchUnmappedFields(knownSchema).then((extra) => {
        const known = new Set(fields.map((f) => f.name));
        for (const f of extra) {
          if (!known.has(f.name) && !isLegacyIocColumn(f.name)) fields.push(f);
        }
      });
      return fields;
    })
    .catch(() => [...DEFAULT_OCSF_FIELD_INFOS])
    .then((fields) => {
      if (udmFieldsFetchPromise === promise) udmFieldsCache = fields;
      return fields;
    })
    .catch(() => {
      if (udmFieldsFetchPromise === promise) udmFieldsFetchPromise = null;
      return [...DEFAULT_OCSF_FIELD_INFOS];
    });
  udmFieldsFetchPromise = promise;

  return promise;
}

/**
 * Field suggestions for `partial`, grouped Recent → Popular → Common → rest
 * (NAN-3812). Prioritizes canonical OCSF 1.10.0 fields for logs, or dataset-
 * specific fields for Traces / Metrics / Risk / Signals.
 */
async function rankedFieldOptions(
  partial: string,
  availableFields: string[],
  udmFields: UdmFieldInfo[],
): Promise<AutocompleteOption[]> {
  const universe = new Map<string, RankableField>();
  const nonLogDataset = _currentDataset !== 'logs' ? _currentDataset : null;

  if (nonLogDataset) {
    const datasetCurated = CURATED_DATASET_FIELDS[nonLogDataset];
    for (const f of datasetCurated) {
      universe.set(f.value, f);
    }
    for (const name of availableFields) {
      if (!isLegacyIocColumn(name) && !universe.has(name)) {
        universe.set(name, { value: name });
      }
    }
    return rankFieldSuggestions({
      partial,
      universe,
      universeComplete: true,
      usage: null,
      curated: datasetCurated,
    });
  }

  const wantsExplicitUnmapped = partial.toLowerCase().startsWith('unmapped.');
  const knownBareSpill = new Set<string>();
  for (const f of udmFields) {
    if (f.category === 'raw' && !f.name.startsWith('unmapped.')) {
      knownBareSpill.add(f.name);
    }
  }
  for (const f of udmFields) {
    if (isLegacyIocColumn(f.name)) continue;
    // Hide duplicate `unmapped.<bare>` entries unless the analyst explicitly
    // starts typing `unmapped.` — colliding keys stay visible always because
    // they are not in `knownBareSpill`.
    if (
      !wantsExplicitUnmapped &&
      f.name.startsWith('unmapped.') &&
      knownBareSpill.has(f.name.slice('unmapped.'.length))
    ) {
      continue;
    }
    universe.set(f.name, {
      value: f.name,
      description: f.description || undefined,
      category: displayCategory(f.category),
      dataType: f.data_type || undefined,
    });
  }
  for (const name of availableFields) {
    if (isLegacyIocColumn(name) || isInternalBookkeepingField(name)) continue;
    const info = formatVendorField(name, { isOcsf: currentSchemaIsOcsf });
    if (info.isVendorField) {
      const target = wantsExplicitUnmapped ? info.canonicalPath : info.queryName;
      if (!universe.has(target)) {
        universe.set(target, {
          value: target,
          description: info.tooltip ?? undefined,
          category: 'raw',
          dataType: 'String',
        });
      }
    } else if (!universe.has(name)) {
      universe.set(name, { value: name });
    }
  }
  for (const f of PREVALENCE_SCALAR_FIELDS) {
    if (!universe.has(f.value)) universe.set(f.value, f);
  }
  for (const f of PREVALENCE_FILTER_FIELDS) {
    if (!universe.has(f.value)) universe.set(f.value, f);
  }
  const schemaKnown = universe.size > 0;
  let usage: FieldUsage | null = null;
  try {
    const rawUsage = await fetchFieldUsage();
    if (rawUsage) {
      usage = {
        recent: rawUsage.recent.filter((n) => !isLegacyIocColumn(n)),
        popular: rawUsage.popular.filter((n) => !isLegacyIocColumn(n)),
      };
    }
  } catch {
    usage = null;
  }
  const curated = curatedFieldsFor(schemaKnown ? universe : new Map(), CURATED_OCSF_FIELDS);
  return rankFieldSuggestions({ partial, universe, universeComplete: schemaKnown, usage, curated });
}

/** Cursor sits where a new search term (field filter) may start, with nothing typed. */
function isInsideQuotes(text: string): boolean {
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (ch === quote) quote = null;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    }
  }
  return quote !== null;
}

function hasUnquotedPipe(text: string): boolean {
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (ch === quote) quote = null;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '|') {
      return true;
    }
  }
  return false;
}

function isEmptyFilterPosition(textBeforeCursor: string): boolean {
  if (hasUnquotedPipe(textBeforeCursor)) return false; // inside a pipe command
  if (isInsideQuotes(textBeforeCursor)) return false; // inside a string
  return /(?:^|\s|\()$/.test(textBeforeCursor);
}

/**
 * Get autocomplete suggestions based on query text and cursor position
 * @param query - The full query text
 * @param cursorPos - Current cursor position in the query
 * @param availableFields - Optional array of fields from current context (e.g., search results)
 * @returns AutocompleteResult with options and context type
 */
export async function getQueryAutocompleteSuggestions(
  query: string,
  cursorPos: number,
  availableFields: string[] = [],
  opts: { explicit?: boolean } = {},
): Promise<AutocompleteResult> {
  const textBeforeCursor = query.substring(0, cursorPos);
  
  // Check for pipe command context
  const pipeCommandMatch = textBeforeCursor.match(/\|\s*(\w*)$/);
  if (pipeCommandMatch) {
    const partial = pipeCommandMatch[1].toLowerCase();
    const matches = pipeCommands.filter(cmd => cmd.toLowerCase().startsWith(partial));

    if (matches.length > 0) {
      return {
        options: matches.map(m => ({ value: m })),
        context: 'command',
      };
    }
  }

  // Check for stats/timechart/eventstats/streamstats/chart aggregation function context
  const statsAggMatch = textBeforeCursor.match(/\|\s*(?:stats|timechart|eventstats|streamstats|chart)\s+(?:.*,\s*)?(\w*)$/i);
  if (statsAggMatch && !/\bby\s+[\w.,\s]*$/i.test(textBeforeCursor)) {
    const partial = statsAggMatch[1].toLowerCase();
    const aggFunctions = [
      'count', 'dc', 'avg', 'sum', 'min', 'max', 'values', 'list',
      'earliest', 'latest', 'first', 'last', 'median', 'mode',
      'percentile', 'perc95', 'perc99', 'stdev', 'var', 'range', 'sparkline',
    ];
    const matches = aggFunctions.filter(f => f.startsWith(partial));
    if (matches.length > 0) {
      return {
        options: matches.map(m => ({ value: m, description: 'Aggregation function' })),
        context: 'function',
      };
    }
  }

  // Check for parameter value context — suggest values for known params
  const paramValueMatch = textBeforeCursor.match(/\b([\w.]+)=(\w*)$/);
  if (paramValueMatch) {
    const paramName = paramValueMatch[1].toLowerCase();
    const partial = paramValueMatch[2].toLowerCase();
    const paramValues: Record<string, { value: string; description?: string }[]> = {
      'method': [
        { value: 'zscore', description: 'Standard deviation method' },
        { value: 'mad', description: 'Median absolute deviation' },
      ],
      'type': [
        { value: 'inner', description: 'Inner join' },
        { value: 'left', description: 'Left outer join' },
        { value: 'outer', description: 'Full outer join' },
      ],
      'format': [
        { value: 'json', description: 'JSON format' },
        { value: 'csv', description: 'CSV format' },
      ],
      'enrich': [
        { value: 'true', description: 'Add prevalence metadata' },
        { value: 'false' },
      ],
      'mode': [
        { value: 'sed', description: 'Sed substitution mode (rex)' },
      ],
      'span': [
        { value: '1m' }, { value: '5m' }, { value: '10m' }, { value: '15m' }, { value: '30m' },
        { value: '1h' }, { value: '4h' }, { value: '12h' }, { value: '1d' }, { value: '7d' }, { value: '30d' },
      ],
      'window': [
        { value: '24h' }, { value: '7d' }, { value: '30d' },
        { value: '1d' }, { value: '14d' }, { value: '90d' },
      ],
      'maxspan': [
        { value: '1m' }, { value: '5m' }, { value: '10m' }, { value: '15m' }, { value: '30m' },
        { value: '1h' }, { value: '4h' }, { value: '12h' }, { value: '24h' },
      ],
      'hop': [
        { value: '1m' }, { value: '5m' }, { value: '10m' }, { value: '15m' }, { value: '30m' },
        { value: '1h' },
      ],
    };
    const knownValues = paramValues[paramName];
    if (knownValues) {
      const matches = knownValues.filter(v => v.value.startsWith(partial));
      if (matches.length > 0) {
        return { options: matches, context: 'argument_value' };
      }
    }
  }

  // Dedicated `| prevalence` stage autocomplete: suggest all 16 *_prevalence / *_first_seen
  // filter fields plus prevalence parameters (`enrich`, `window`).
  const prevalenceStageMatch = textBeforeCursor.match(/\|\s*prevalence\s+(?:[^|]*?\s+)?([\w]*)$/i);
  if (prevalenceStageMatch && !paramValueMatch && !/[=<>!~]\s*[\w]*$/.test(textBeforeCursor)) {
    const partial = prevalenceStageMatch[1].toLowerCase();
    if (partial.length >= 1 || opts.explicit) {
      const prevFieldMatches = PREVALENCE_FILTER_FIELDS
        .filter((f) => f.value.toLowerCase().startsWith(partial))
        .map((f) => ({
          value: f.value,
          description: f.description,
          category: f.category,
          dataType: f.dataType,
        }));
      const prevParamMatches = (['enrich', 'window'] as const)
        .filter((p) => p.startsWith(partial) && p !== partial)
        .map((p) => ({
          value: p,
          description:
            p === 'enrich'
              ? 'Enrich events with prevalence metadata (true/false)'
              : 'Prevalence baseline window (24h/7d/30d)',
        }));
      const combined = [...prevFieldMatches, ...prevParamMatches];
      if (combined.length > 0) {
        return {
          options: combined,
          context: prevFieldMatches.length > 0 ? 'field' : 'parameter',
        };
      }
    }
  }

  // Check for command parameter name context for param-heavy commands
  const paramCmdMatch = textBeforeCursor.match(/\|\s*(?:anomaly|baseline|prevalence|risk|services|service|trace|metric|retro|transaction|sequence|funnel|tree|ai|sample|lookup|inputlookup|bin|fillnull|rex|resolve_identity|timechart|streamstats|eventstats)\s+.*?(\w+)$/i);
  if (paramCmdMatch && !paramValueMatch) {
    const partial = paramCmdMatch[1].toLowerCase();
    const params = COMMAND_PARAMS as readonly string[];
    const matches = params.filter(p => p.startsWith(partial) && p !== partial);
    if (matches.length > 0 && matches.length <= 15) {
      return {
        options: matches.map(m => ({ value: m, description: 'Parameter' })),
        context: 'parameter',
      };
    }
  }

  // Check for source_type= context
  const sourceTypeMatch = textBeforeCursor.match(/(?:source_type|sourcetype|metadata\.log_source)\s*=\s*"?([^"\s]*)$/i);
  if (sourceTypeMatch) {
    const partial = sourceTypeMatch[1].toLowerCase();
    try {
      const sourceTypes = await fetchSourceTypes();
      const matches = sourceTypes.filter(st =>
        st.toLowerCase().startsWith(partial) || partial === ''
      );

      if (matches.length > 0) {
        return {
          options: matches.map(m => ({ value: m })),
          context: 'source_type',
        };
      }
    } catch {
      // Silently fail - autocomplete is optional
    }
  }

  // Fetch UDM fields from API
  let udmFields: UdmFieldInfo[] = [];
  try {
    udmFields = await fetchUdmFields();
  } catch {
    // Silently fail - will fall back to hardcoded fields
  }

  // Field context patterns — commands where the next token is a field name
  const fieldContextPatterns = [
    /\|\s*table\s+[\w.,\s]*$/i,
    /\|\s*fields\s+[\w.,\s]*$/i,
    /\|\s*(?:stats|eventstats|streamstats|chart)\s+.*\bby\s+[\w.,\s]*$/i,
    /\bby\s+[\w.,\s]*$/i,
    /\|\s*sort\s+[-+]?[\w.]*$/i,
    /\|\s*timechart\s+.*\bby\s+[\w.]*$/i,
    /\|\s*where\s+[\w.]*$/i,
    /\|\s*dedup\s+[\w.,\s]*$/i,
    /\|\s*top\s+[\w.,\s]*$/i,
    /\|\s*rare\s+[\w.,\s]*$/i,
    /\|\s*rename\s+[\w.]*$/i,
    /\|\s*mvexpand\s+[\w.]*$/i,
    /\|\s*transaction\s+[\w.,\s]*$/i,
    /\|\s*join\s+(?:type=\w+\s+)?[\w.,\s]*$/i,
    /\|\s*return\s+[\w.,\s]*$/i,
    /\|\s*(?:anomaly|resolve_identity)\s+.*\bfield=[\w.]*$/i,
    /\|\s*prevalence\s+[\w.]*$/i,
    /\|\s*fillnull\s+(?:value="[^"]*"\s+)?[\w.,\s]*$/i,
    /\bfield=[\w.]*$/i,
    /\|\s*rex\s+field=[\w.]*$/i,
  ];
  
  // Check for table command specifically to suggest wildcard
  const tableCommandMatch = textBeforeCursor.match(/\|\s*table\s+$/i);
  if (tableCommandMatch) {
    return {
      options: [
        { value: '*', description: 'Select all fields' },
      ],
      context: 'table_wildcard',
    };
  }
  
  const isInFieldContext = fieldContextPatterns.some(pattern => pattern.test(textBeforeCursor));

  // Empty field prompt (Ctrl+Space at the start of the query, or after a
  // complete filter term): offer the grouped field list. Only on explicit
  // request so it never pops on space.
  if (opts.explicit && !isInFieldContext && isEmptyFilterPosition(textBeforeCursor)) {
    const fieldOptions = await rankedFieldOptions('', availableFields, udmFields);
    if (fieldOptions.length > 0) {
      return { options: fieldOptions, context: 'field' };
    }
  }
  
  // Check for `| eval <var> = <rhs>` context — merge eval functions and field
  // suggestions so neither shadows the other (even on 1-character prefixes).
  const evalRhsMatch = textBeforeCursor.match(/\|\s*eval\s+\w+\s*=\s*([\w.]*)$/i);
  if (evalRhsMatch) {
    const partial = evalRhsMatch[1].toLowerCase();
    const evalFuncs = (EVAL_FUNCTIONS as readonly string[])
      .filter(func => func.toLowerCase().startsWith(partial))
      .map(m => ({ value: m, description: 'Eval function' }));
    const fieldOptions =
      partial.length >= 2 || partial.includes('.')
        ? await rankedFieldOptions(partial, availableFields, udmFields)
        : [];
    const seen = new Set(evalFuncs.map(o => o.value));
    const merged = [...evalFuncs, ...fieldOptions.filter(o => !seen.has(o.value))];
    if (merged.length > 0) {
      return {
        options: merged,
        context: evalFuncs.length > 0 ? 'function' : 'field',
      };
    }
  }

  // Check for filter condition context — typing a field name at the start of
  // the query or after any space-separated filter (quoted or unquoted), while
  // outside quotes, before any pipe, and NOT immediately after an operator
  // (`=`, `!=`, `<`, `>`, `<=`, `>=`, `~`).
  if (!isInFieldContext && !isInsideQuotes(textBeforeCursor) && !hasUnquotedPipe(textBeforeCursor)) {
    const filterConditionMatch = textBeforeCursor.match(/(?:^|---\s*|[\s(])([\w.]+)$/);
    if (filterConditionMatch && filterConditionMatch[1].length >= 1) {
      const token = filterConditionMatch[1];
      const prefix = textBeforeCursor.slice(0, textBeforeCursor.length - token.length).trimEnd();
      if (!/[=<>~]$/.test(prefix)) {
        const partial = token.toLowerCase();
        const fieldOptions = await rankedFieldOptions(partial, availableFields, udmFields);
        if (fieldOptions.length > 0) {
          return { options: fieldOptions, context: 'field' };
        }
      }
    }
  }

  if (isInFieldContext) {
    const lastWord = textBeforeCursor.match(/[\w.]*$/)?.[0] || '';
    const partial = lastWord.toLowerCase();

    // Require at least 2 chars to avoid flooding with all UDM fields
    if (partial.length < 2) {
      return { options: [], context: null };
    }

    const fieldOptions = await rankedFieldOptions(partial, availableFields, udmFields);
    if (fieldOptions.length > 0) {
      return { options: fieldOptions, context: 'field' };
    }
  }

  return {
    options: [],
    context: null,
  };
}


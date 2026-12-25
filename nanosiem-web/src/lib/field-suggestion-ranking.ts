// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Smart field ordering for nPL autocomplete (NAN-3812).
 *
 * Field suggestions come in four groups, in this order:
 *   1. Recent (you): fields from the caller's own search history (server-ranked).
 *   2. Popular in this workspace: fields most used across the deployment.
 *   3. Common: a curated cold-start list (the UDM common fields, or the OCSF
 *      list with `metadata.log_source` first when the schema is OCSF).
 *   4. Everything else, alphabetical.
 * The typed prefix filters inside every group. A field appears in one group only.
 */

export type FieldSection = 'recent' | 'popular' | 'common' | 'other';

/** `GET /api/me/field-usage`: field names only, best first. */
export interface FieldUsage {
  recent: string[];
  popular: string[];
}

export interface RankableField {
  value: string;
  description?: string;
  category?: string;
  /** Schema data type (`integer`, `string`, `timestamp`, ...): drives the
   *  autocomplete type glyph (`#` numeric, `a` everything else). */
  dataType?: string;
}

export interface RankedField extends RankableField {
  section: FieldSection;
}

export const RECENT_GROUP_LIMIT = 5;
export const POPULAR_GROUP_LIMIT = 10;

/** Section labels and their fixed order in the popup. */
export const FIELD_SECTION_LABELS: Record<FieldSection, string> = {
  recent: 'Recent (you)',
  popular: 'Popular in this workspace',
  common: 'Common',
  other: 'All fields',
};
export const FIELD_SECTION_RANK: Record<FieldSection, number> = {
  recent: 0,
  popular: 1,
  common: 2,
  other: 3,
};

/**
 * Curated cold-start list for the OCSF 1.10.0 schema: where analysts start a hunt.
 * Source scoping first, then the entity pivots (network, identity, host,
 * process, file, DNS/HTTP), then event classification and threat enrichment.
 */
export const CURATED_OCSF_FIELDS: RankableField[] = [
  { value: 'metadata.log_source', description: 'OCSF log source', category: 'Source', dataType: 'string' },
  { value: 'src_endpoint.ip', description: 'Source IP address', category: 'Network', dataType: 'string' },
  { value: 'dst_endpoint.ip', description: 'Destination IP address', category: 'Network', dataType: 'string' },
  { value: 'dst_endpoint.port', description: 'Destination port', category: 'Network', dataType: 'integer' },
  { value: 'actor.user.name', description: 'Acting user', category: 'Identity', dataType: 'string' },
  { value: 'user.name', description: 'Target user', category: 'Identity', dataType: 'string' },
  { value: 'device.hostname', description: 'Device hostname', category: 'Host', dataType: 'string' },
  { value: 'src_endpoint.hostname', description: 'Source hostname', category: 'Host', dataType: 'string' },
  { value: 'dst_endpoint.hostname', description: 'Destination hostname', category: 'Host', dataType: 'string' },
  { value: 'process.name', description: 'Process name', category: 'Process', dataType: 'string' },
  { value: 'process.cmd_line', description: 'Process command line', category: 'Process', dataType: 'string' },
  { value: 'actor.process.name', description: 'Parent / acting process', category: 'Process', dataType: 'string' },
  { value: 'file.path', description: 'File path', category: 'File', dataType: 'string' },
  { value: 'file.hashes.value', description: 'File hash', category: 'File', dataType: 'string' },
  { value: 'query.hostname', description: 'DNS query name', category: 'DNS', dataType: 'string' },
  { value: 'http_request.url.hostname', description: 'HTTP host', category: 'HTTP', dataType: 'string' },
  { value: 'class_uid', description: 'OCSF event class', category: 'Event', dataType: 'integer' },
  { value: 'category_uid', description: 'OCSF event category', category: 'Event', dataType: 'integer' },
  { value: 'activity_name', description: 'OCSF activity', category: 'Event', dataType: 'string' },
  { value: 'status', description: 'Event outcome', category: 'Event', dataType: 'string' },
  { value: 'severity', description: 'Event severity', category: 'Event', dataType: 'string' },
  { value: 'observables.value', description: 'OCSF observable value', category: 'Enrichment', dataType: 'string' },
  { value: 'enrichments.value', description: 'OCSF enrichment value', category: 'Enrichment', dataType: 'string' },
];

/** Canonical fields for non-log datasets (Traces / Metrics / Risk / Signals / Deviations). */
export const CURATED_DATASET_FIELDS: Record<'spans' | 'metrics' | 'risk' | 'signals' | 'deviations', RankableField[]> = {
  spans: [
    { value: 'service_name', description: 'Service name', category: 'Traces', dataType: 'string' },
    { value: 'span_name', description: 'Span operation name', category: 'Traces', dataType: 'string' },
    { value: 'trace_id', description: 'Distributed trace ID', category: 'Traces', dataType: 'string' },
    { value: 'span_id', description: 'Span ID', category: 'Traces', dataType: 'string' },
    { value: 'parent_span_id', description: 'Parent span ID', category: 'Traces', dataType: 'string' },
    { value: 'status_code', description: 'Span status code', category: 'Traces', dataType: 'string' },
    { value: 'span_kind', description: 'Span kind', category: 'Traces', dataType: 'string' },
    { value: 'duration_ns', description: 'Span duration (ns)', category: 'Traces', dataType: 'integer' },
    { value: 'timestamp', description: 'Span start time', category: 'Traces', dataType: 'timestamp' },
  ],
  metrics: [
    { value: 'metric_name', description: 'Metric name', category: 'Metrics', dataType: 'string' },
    { value: 'service_name', description: 'Reporting service', category: 'Metrics', dataType: 'string' },
    { value: 'metric_type', description: 'Metric type (gauge/sum/histogram)', category: 'Metrics', dataType: 'string' },
    { value: 'value', description: 'Metric numeric value', category: 'Metrics', dataType: 'float' },
    { value: 'unit', description: 'Metric unit', category: 'Metrics', dataType: 'string' },
    { value: 'timestamp', description: 'Sample timestamp', category: 'Metrics', dataType: 'timestamp' },
  ],
  risk: [
    { value: 'entity_value', description: 'Entity identifier (user/host/IP)', category: 'Risk', dataType: 'string' },
    { value: 'entity_type', description: 'Entity kind', category: 'Risk', dataType: 'string' },
    { value: 'risk_score', description: 'Current entity risk score', category: 'Risk', dataType: 'integer' },
    { value: 'risk_level', description: 'Risk tier (low/medium/high/critical)', category: 'Risk', dataType: 'string' },
    { value: 'risk_score_24h', description: '24-hour accumulated risk', category: 'Risk', dataType: 'integer' },
    { value: 'risk_score_7d', description: '7-day accumulated risk', category: 'Risk', dataType: 'integer' },
    { value: 'signal_count_24h', description: 'Signals in last 24h', category: 'Risk', dataType: 'integer' },
    { value: 'risk_factors', description: 'Contributing risk factors', category: 'Risk', dataType: 'string' },
  ],
  signals: [
    { value: 'rule_name', description: 'Detection rule name', category: 'Signals', dataType: 'string' },
    { value: 'rule_id', description: 'Detection rule ID', category: 'Signals', dataType: 'string' },
    { value: 'severity', description: 'Signal severity', category: 'Signals', dataType: 'string' },
    { value: 'entity_value', description: 'Matched entity', category: 'Signals', dataType: 'string' },
    { value: 'entity_type', description: 'Matched entity type', category: 'Signals', dataType: 'string' },
    { value: 'risk_score', description: 'Signal risk contribution', category: 'Signals', dataType: 'integer' },
    { value: 'class_uid', description: 'OCSF finding class (2004)', category: 'Signals', dataType: 'integer' },
    { value: 'metadata.log_source', description: 'Originating log source', category: 'Signals', dataType: 'string' },
    { value: 'timestamp', description: 'Signal timestamp', category: 'Signals', dataType: 'timestamp' },
  ],
  deviations: [
    // Matches 100% of `DEVIATIONS_COLUMNS` in `nanosiem-core/src/schema/deviations.rs`
    // (never exposes banned `deviation.rank` or `deviation.priority_score`).
    { value: 'deviation.relation', description: 'Behavioral relation kind', category: 'Deviations', dataType: 'string' },
    { value: 'deviation.subject', description: 'Observed subject (principal, host, route)', category: 'Deviations', dataType: 'string' },
    { value: 'deviation.object', description: 'Observed object or target behavior', category: 'Deviations', dataType: 'string' },
    { value: 'deviation.family', description: 'Behavioral family (cloud_iam, identity, process, file, registry, network, web_api)', category: 'Deviations', dataType: 'string' },
    { value: 'deviation.privileged', description: 'Whether deviation involves a privileged or sensitive operation', category: 'Deviations', dataType: 'boolean' },
    { value: 'deviation.observed', description: 'Observed measurement value', category: 'Deviations', dataType: 'float' },
    { value: 'deviation.expected', description: 'Entity baseline expected value', category: 'Deviations', dataType: 'float' },
    { value: 'deviation.peer_expected', description: 'Peer cohort expected value', category: 'Deviations', dataType: 'float' },
    { value: 'deviation.surprise_bits', description: 'Statistical surprise in bits (-log2 P)', category: 'Deviations', dataType: 'float' },
    { value: 'deviation.active_days', description: 'Subject active baseline days', category: 'Deviations', dataType: 'integer' },
    { value: 'deviation.coverage', description: 'Baseline coverage (none, thin, warming, established)', category: 'Deviations', dataType: 'string' },
    { value: 'deviation.baseline_version', description: 'Baseline semantics version', category: 'Deviations', dataType: 'integer' },
    { value: 'deviation.shadow', description: 'Whether emitted in shadow soak mode', category: 'Deviations', dataType: 'boolean' },
    { value: 'deviation.origin_source_type', description: 'Originating log source type', category: 'Deviations', dataType: 'string' },
    { value: 'deviation.definition_id', description: 'Baseline definition slug or ID', category: 'Deviations', dataType: 'string' },
    { value: 'deviation.definition_version', description: 'Baseline definition revision number', category: 'Deviations', dataType: 'integer' },
    { value: 'deviation.parser_quarantined', description: 'Whether source parser changed recently and is quarantined', category: 'Deviations', dataType: 'boolean' },
    { value: 'deviation.fast_lane_ewma', description: '5-minute seasonal EWMA fast-lane score', category: 'Deviations', dataType: 'float' },
    { value: 'deviation.lexical_perplexity_bits', description: '3-gram Markov lexical perplexity (bits)', category: 'Deviations', dataType: 'float' },
    { value: 'deviation.privileged_budget_30d', description: '30-day distinct privileged novelty count', category: 'Deviations', dataType: 'integer' },
    { value: 'deviation.exemplar_event_uids', description: 'Exemplar raw event UIDs supporting this deviation', category: 'Deviations', dataType: 'array' },
    { value: 'deviation.tenant_id', description: 'Tenant identifier', category: 'Deviations', dataType: 'string' },
    { value: 'metadata.log_source', description: 'Originating log source', category: 'Deviations', dataType: 'string' },
    { value: 'source_type', description: 'Originating log source type', category: 'Deviations', dataType: 'string' },
    { value: 'timestamp', description: 'Deviation event timestamp', category: 'Deviations', dataType: 'timestamp' },
    { value: 'time', description: 'Deviation event epoch timestamp (ms)', category: 'Deviations', dataType: 'timestamp' },
    { value: 'class_uid', description: 'OCSF class UID (2099)', category: 'Deviations', dataType: 'integer' },
    { value: 'category_uid', description: 'OCSF category UID (2)', category: 'Deviations', dataType: 'integer' },
    { value: 'activity_id', description: 'OCSF activity ID', category: 'Deviations', dataType: 'integer' },
    { value: 'type_uid', description: 'OCSF type UID (209901)', category: 'Deviations', dataType: 'integer' },
    { value: 'metadata.uid', description: 'Unique deviation record UID', category: 'Deviations', dataType: 'string' },
    { value: 'metadata.version', description: 'OCSF schema version', category: 'Deviations', dataType: 'string' },
    { value: 'metadata.product.name', description: 'Producer product name', category: 'Deviations', dataType: 'string' },
    { value: 'metadata.product.vendor_name', description: 'Producer vendor name', category: 'Deviations', dataType: 'string' },
    { value: 'metadata.product.version', description: 'Producer baseline version tag', category: 'Deviations', dataType: 'string' },
  ],
};

/**
 * Pick the curated list for the active field universe. Pure OCSF 1.10.0 is the
 * canonical default (including cold start before the schema fetch lands):
 * `metadata.log_source` leads, followed by OCSF fields present in the universe
 * (or the full curated OCSF list before schema load).
 */
export function curatedFieldsFor(
  universe: ReadonlyMap<string, RankableField>,
  _legacy: RankableField[],
  override?: RankableField[],
): RankableField[] {
  if (override) return override;
  if (universe.size === 0) return CURATED_OCSF_FIELDS;
  const matched = CURATED_OCSF_FIELDS.filter(
    (f) => f.value === 'metadata.log_source' || universe.has(f.value),
  );
  return matched.length > 0 ? matched : CURATED_OCSF_FIELDS;
}

/**
 * Order field suggestions into groups. `universe` is every known field (schema
 * fields, fields from the current results, legacy common fields) keyed by
 * name. Usage fields outside a complete universe are dropped (a typo or an
 * eval name from an old query); before the schema loads they are trusted.
 */
export function rankFieldSuggestions(input: {
  partial: string;
  universe: ReadonlyMap<string, RankableField>;
  /** False while the schema has not loaded: usage fields are then trusted as-is. */
  universeComplete?: boolean;
  usage: FieldUsage | null;
  curated: RankableField[];
}): RankedField[] {
  const partial = input.partial.toLowerCase();
  const matches = (name: string) => name.toLowerCase().startsWith(partial);
  const complete = input.universeComplete ?? input.universe.size > 0;
  const known = (name: string) => !complete || input.universe.has(name);
  const used = new Set<string>();
  const out: RankedField[] = [];

  const push = (field: RankableField, section: FieldSection) => {
    if (used.has(field.value)) return;
    used.add(field.value);
    out.push({ ...field, section });
  };
  const describe = (name: string): RankableField => input.universe.get(name) ?? { value: name };

  const take = (names: string[] | undefined, section: FieldSection, limit: number) => {
    let n = 0;
    for (const name of names ?? []) {
      if (n >= limit) break;
      if (used.has(name) || !known(name)) continue;
      // Count against the limit before prefix filtering so the group keeps the
      // same members as the user types; the prefix only hides some of them.
      n += 1;
      if (matches(name)) push(describe(name), section);
    }
  };

  take(input.usage?.recent, 'recent', RECENT_GROUP_LIMIT);
  take(input.usage?.popular, 'popular', POPULAR_GROUP_LIMIT);

  for (const field of input.curated) {
    if (matches(field.value)) {
      const info = input.universe.get(field.value);
      push(
        {
          ...field,
          ...(info?.description ? { description: info.description } : {}),
          // The live schema type wins over the curated fallback.
          ...(info?.dataType ? { dataType: info.dataType } : {}),
        },
        'common',
      );
    }
  }

  const rest = [...input.universe.values()]
    .filter((f) => !used.has(f.value) && matches(f.value))
    .sort((a, b) => a.value.localeCompare(b.value));
  for (const field of rest) push(field, 'other');

  return out;
}

/**
 * CodeMirror completion `type` for a field suggestion. Drives the type glyph
 * in the autocomplete popup: `#` for numeric fields, `a` for everything else
 * (strings, IPs, timestamps, booleans, arrays, unknown). Replaces CodeMirror's
 * default `property` hollow-square icon. Shared by the search bar and the
 * detection rule editor.
 */
export type FieldCompletionType = 'field-number' | 'field-alpha';

/** Numeric type names across schema API / Arrow / ClickHouse / SQL / Rust spellings. */
const NUMERIC_FIELD_TYPES = new Set([
  'integer', 'int', 'long', 'float', 'double', 'real', 'number', 'numeric', 'decimal',
  'tinyint', 'smallint', 'mediumint', 'bigint',
  'int8', 'int16', 'int32', 'int64', 'int128', 'int256',
  'uint8', 'uint16', 'uint32', 'uint64', 'uint128', 'uint256',
  'float32', 'float64',
  'i8', 'i16', 'i32', 'i64', 'i128', 'u8', 'u16', 'u32', 'u64', 'u128', 'f32', 'f64',
]);

function isNumericFieldType(type: string): boolean {
  // ClickHouse wrappers: Nullable(UInt16), LowCardinality(Nullable(Int32)).
  const wrapped = /^(?:nullable|lowcardinality)\((.*)\)$/.exec(type);
  if (wrapped) return isNumericFieldType(wrapped[1].trim());
  if (/^decimal(?:32|64|128|256)?\(.*\)$/.test(type)) return true;
  return NUMERIC_FIELD_TYPES.has(type);
}

export function fieldCompletionType(dataType?: string): FieldCompletionType {
  const type = dataType?.trim().toLowerCase();
  return type && isNumericFieldType(type) ? 'field-number' : 'field-alpha';
}

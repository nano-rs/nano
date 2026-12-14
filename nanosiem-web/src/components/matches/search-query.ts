// SPDX-License-Identifier: AGPL-3.0-or-later
import { parseNplFlow } from '@/lib/npl-flow-parser';
import { nplFieldRef } from '@/lib/npl-pipeline';
import { nplQuoted, nplQuotedBody } from '@/lib/npl-quote';
import { splitDatasetPrefix, withDatasetPrefix } from '@/lib/dataset-prefix';
import { parseSearchDataset } from '@/lib/api/types';

const AGGREGATIONS = new Set(['stats', 'eventstats', 'streamstats', 'timechart', 'chart', 'top', 'rare']);
// `top` / `rare` name their fields directly (`top limit=5 user`), no `by` needed.
const FIELD_LIST_AGGREGATIONS = new Set(['top', 'rare']);
// Trailing projection / slicing / scoring stages: appending a filter after them
// would test a column `table` dropped, or only the rows `head` kept.
const TRAILING_OUTPUT_STAGES = new Set(['table', 'fields', 'sort', 'head', 'tail', 'risk']);

// `key=value` options (`span=5m`, `limit=10`, `s=" by "`) are one token, so an
// option is never read as a group field and a quoted " by " never splits.
const STAGE_TOKEN = /[A-Za-z_][A-Za-z0-9_]*\s*=\s*(?:"[^"\n]*"|'[^'\n]*'|[^\s,|()]+)|"[^"\n]*"|'[^'\n]*'|[A-Za-z_][A-Za-z0-9_.]*|[^\s]/g;
const OPTION_TOKEN = /^[A-Za-z_][A-Za-z0-9_]*\s*=/;
const IDENT_TOKEN = /^(?:[A-Za-z_][A-Za-z0-9_.]*|"[^"\n]*"|'[^'\n]*')$/;

// Tokenize identifiers separately from literals and function arguments so a
// "by" inside an aggregate expression cannot become the group-by clause.
export function groupFields(stage: string, command: string): string[] {
  const tokens = stage.match(STAGE_TOKEN) ?? [];
  // Depth-0 tokens after the command word, with `key=value` options dropped.
  const top: string[] = [];
  let depth = 0;
  tokens.slice(1).forEach((token) => {
    if (token === '(') depth++;
    else if (token === ')') depth--;
    else if (depth === 0 && !OPTION_TOKEN.test(token)) top.push(token);
  });
  const by = top.findIndex((token) => token.toLowerCase() === 'by');
  const listed = FIELD_LIST_AGGREGATIONS.has(command)
    ? (by < 0 ? top : top.slice(0, by))
    : [];
  const grouped = by < 0 ? [] : top.slice(by + 1);
  return [...listed, ...grouped]
    .filter((token) => token !== ',' && IDENT_TOKEN.test(token))
    .map((token) => token.replace(/^["']|["']$/g, ''));
}

function fieldValue(row: Record<string, unknown>, field: string): unknown {
  if (Object.prototype.hasOwnProperty.call(row, field)) return row[field];
  return field.split('.').reduce<unknown>((value, key) =>
    value && typeof value === 'object' ? (value as Record<string, unknown>)[key] : undefined, row);
}

export interface PivotEntity {
  raw?: string;
  label?: string;
  type: string;
  id?: string;
}

/** The unresolved placeholder subject (`extractEntity` found nothing) — never searchable. */
export function isUnresolvedEntity(entity: PivotEntity | null | undefined): boolean {
  if (!entity) return true;
  const raw = (entity.raw || entity.label || '').trim();
  if (!raw) return true;
  if (entity.type !== 'other') return false;
  return entity.id === 'unknown' || raw.toLowerCase() === 'unknown';
}

/**
 * nPL filter selecting one entity's events. OCSF identities match the name,
 * email and uid of both the actor (process / API / file) and the subject
 * (authentication) user; an ARN matches the uid or name. `null` for the
 * unresolved placeholder, so "unknown" is never searched.
 */
export function entityFilterClause(entity: PivotEntity | null | undefined, ocsf = true): string | null {
  if (!entity || isUnresolvedEntity(entity)) return null;
  const raw = (entity.raw || entity.label || '').trim();
  const v = nplQuotedBody(raw);
  const anyOf = (cols: string[]) => (cols.length === 1
    ? `${cols[0]}="${v}"`
    : `(${cols.map((c) => `${c}="${v}"`).join(' OR ')})`);
  switch (entity.type) {
    case 'user':
    case 'role':
    case 'service':
      if (raw.startsWith('arn:')) return ocsf ? anyOf(['actor.user.uid', 'actor.user.name']) : anyOf(['user_identity.arn']);
      return ocsf
        ? anyOf(['actor.user.name', 'actor.user.email_addr', 'actor.user.uid', 'user.name', 'user.email_addr', 'user.uid'])
        : anyOf(['user']);
    case 'host':
      return ocsf
        ? anyOf(['device.hostname', 'src_endpoint.hostname', 'dst_endpoint.hostname'])
        : anyOf(['src_host', 'dest_host', 'hostname']);
    case 'ip':
      return ocsf ? anyOf(['src_endpoint.ip', 'dst_endpoint.ip']) : anyOf(['src_ip', 'dest_ip']);
    default:
      return `"${v}"`;
  }
}

/** Target `query` at a rule's dataset; logs (the default) adds nothing. */
export function applyRuleDataset(query: string, dataset?: string | null): string {
  if (!dataset || dataset === 'logs') return query;
  return withDatasetPrefix(query, parseSearchDataset(dataset));
}

/** Raw contributing events: keep detection transforms/filters, stop before aggregation. */
export function ruleMatchSearchQuery(
  query: string,
  events: Record<string, unknown>[],
  entity?: PivotEntity | null,
  ocsf = true,
  dataset?: string | null,
): string {
  // A `dataset=` token on the stored query survives the pivot (and an explicit
  // rule dataset wins); the token itself is not a pipeline stage.
  const split = splitDatasetPrefix(query);
  const body = buildPivot(split.query, events, entity, ocsf);
  return applyRuleDataset(body, dataset || split.dataset);
}

function buildPivot(
  query: string,
  events: Record<string, unknown>[],
  entity: PivotEntity | null | undefined,
  ocsf: boolean,
): string {
  const { stages } = parseNplFlow(query);
  const aggregate = stages.findIndex((stage) => AGGREGATIONS.has(stage.command));
  let kept = aggregate < 0 ? stages : stages.slice(0, aggregate);
  if (aggregate < 0) {
    // Drop trailing table / head / risk / … — the pivot wants every raw event.
    let end = kept.length;
    while (end > 1 && TRAILING_OUTPUT_STAGES.has(kept[end - 1].command)) end--;
    kept = kept.slice(0, end);
  }
  const prefix = kept.map((stage) => stage.rawText).join(' | ') || '*';
  const fields = aggregate < 0 ? [] : groupFields(stages[aggregate].rawText, stages[aggregate].command);
  let filter = '';
  if (fields.length) {
    const groups = events.map((row) => fields.map((field) => {
      const value = fieldValue(row, field);
      if (typeof value === 'string') return `${nplFieldRef(field)}=${nplQuoted(value)}`;
      if ((typeof value === 'number' && Number.isFinite(value)) || typeof value === 'boolean') return `${nplFieldRef(field)}=${value}`;
      return undefined;
    }));
    // Never guess a user/IP for an aggregate group. Older matches can omit
    // group columns; show the detection's raw event scope in that case.
    if (groups.length && groups.every((group) => group.every(Boolean))) {
      filter = [...new Set(groups.map((group) => `(${group.join(' AND ')})`))].join(' OR ');
    }
  } else if (entity) {
    filter = entityFilterClause(entity, ocsf) ?? '';
  }
  if (!filter) return prefix;
  // A pipeline filter must follow pre-aggregation eval/where stages, because
  // group fields may be computed there. Preserve source OR precedence too.
  return kept.length <= 1 ? `(${prefix}) (${filter})`
    : `${prefix} | ${!fields.length && entity?.type === 'other' ? 'search' : 'where'} ${filter}`;
}

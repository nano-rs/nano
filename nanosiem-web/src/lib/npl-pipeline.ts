// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Splitting an nPL query into its base search and its pipeline (NAN-2209).
 *
 * This logic existed twice — a regex-aware copy in `pages/Search.tsx` and a
 * quote-only copy in `components/search/SearchResults.tsx`. The second silently
 * split inside regex literals, so `user=/admin|root/ | stats …` yielded the
 * base `user=/admin`. That does not error: the planner compiles it to
 * `lower("user") = '/admin'` (an equality match on a literal string) instead of
 * the intended `iLike '%admin%' OR iLike '%root%'`, so the analyst's filter is
 * silently dropped. One implementation, used everywhere, is the fix.
 */

// Explicit `.ts` extension (tsconfig `allowImportingTsExtensions`) so this
// module resolves under the `node --test` runner as well as Vite/tsc.
import { nplLiteral, nplQuoted } from './npl-quote.ts';

/**
 * True when `prefix` ends with `.` glued to an `unmapped` field path
 * (`unmapped.` or `unmapped.labels.`), where `values.rs` parses a glued
 * `."..."` segment that honors `\"` and `\\` escapes.
 */
function isGluedUnmappedDot(prefix: string): boolean {
  if (!prefix.endsWith('.')) return false;
  const beforeDot = prefix.slice(0, -1);
  let start = beforeDot.length;
  while (start > 0 && !/[\s([,|]/.test(beforeDot[start - 1])) start--;
  const token = beforeDot.slice(start);
  return token === 'unmapped' || token.startsWith('unmapped.');
}

/**
 * Peek ahead from just after an opening `/` (immediately following `=` / `!=`)
 * to verify it closes as a `/regex/` literal rather than a bare Unix path like
 * `/var/log` or `/admin | stats`.
 */
function hasClosingRegexSlash(q: string, startIndex: number): boolean {
  for (let i = startIndex; i < q.length; i++) {
    const ch = q[i];
    if (ch === '\n' || ch === '\r') return false;
    if (ch === '\\') {
      i++;
      continue;
    }
    if (ch === '/') {
      let j = i + 1;
      while (j < q.length && /[igmsuy]/.test(q[j])) j++;
      if (j === q.length) return true;
      return /\s|[|)\]]/.test(q[j]);
    }
  }
  return false;
}

/**
 * Index of the first `|` that is a genuine command separator — i.e. not inside
 * a double- or single-quoted string, not inside a comment, not inside a
 * `field=/regex/` literal, not inside a `[...]` subsearch, and not part of a
 * `||` logical OR operator. `-1` when the query has no pipeline.
 *
 * Mirrors `stripComments` (`utils.ts`) and NAN-1157 (`values.rs`): inside
 * ordinary `"..."` and `'...'` literals a backslash is literal and does NOT
 * escape the closing quote, so Windows paths like `"C:\Windows\System32\" | stats …`
 * split cleanly at the pipe. Glued `unmapped."..."` key segments retain `\"`
 * escape handling.
 */
export function findFirstPipePosition(q: string): number {
  let quote: '"' | "'" | null = null;
  let inGluedUnmappedQuote = false;
  let inRegex = false;
  let bracketDepth = 0;

  for (let i = 0; i < q.length; i++) {
    const c = q[i];
    const next = q[i + 1];

    if (quote) {
      if (inGluedUnmappedQuote && c === '\\' && i + 1 < q.length) {
        i++;
        continue;
      }
      if (c === quote) {
        quote = null;
        inGluedUnmappedQuote = false;
      }
      continue;
    }

    if (inRegex) {
      if (c === '\\' && i + 1 < q.length) {
        i++;
        continue;
      }
      if (c === '/') {
        inRegex = false;
      }
      continue;
    }

    const atBoundary = i === 0 || /\s/.test(q[i - 1]);
    if (c === '/' && atBoundary && next === '/') {
      while (i < q.length && q[i] !== '\n' && q[i] !== '\r') i++;
      continue;
    }
    if (c === '/' && atBoundary && next === '*') {
      i += 2;
      while (i < q.length && !(q[i] === '*' && q[i + 1] === '/')) i++;
      i = Math.min(i + 1, q.length - 1);
      continue;
    }

    if (c === '"' || c === "'") {
      inGluedUnmappedQuote = c === '"' && isGluedUnmappedDot(q.slice(0, i));
      quote = c;
      continue;
    }

    if (c === '/') {
      const before = q.slice(0, i).trimEnd();
      if (before.endsWith('=') && hasClosingRegexSlash(q, i + 1)) {
        inRegex = true;
      }
      continue;
    }

    if (c === '[') {
      bracketDepth++;
      continue;
    }
    if (c === ']') {
      bracketDepth = Math.max(0, bracketDepth - 1);
      continue;
    }

    if (c === '|' && bracketDepth === 0) {
      // `||` is a logical OR operator inside the search expression, not a pipe.
      if (next === '|') {
        i++;
        continue;
      }
      return i;
    }
  }

  return -1;
}

/**
 * True when `baseSearch` contains an unquoted, top-level `OR` (or `||`)
 * operator outside parentheses and subsearch brackets. Used before appending an
 * ANDed click-to-filter clause so `a=1 OR b=2` becomes `(a=1 OR b=2) c=3`.
 */
export function hasTopLevelOr(baseSearch: string): boolean {
  let quote: '"' | "'" | null = null;
  let inGluedUnmappedQuote = false;
  let inRegex = false;
  let parenDepth = 0;
  let bracketDepth = 0;

  for (let i = 0; i < baseSearch.length; i++) {
    const c = baseSearch[i];
    const next = baseSearch[i + 1];

    if (quote) {
      if (inGluedUnmappedQuote && c === '\\' && i + 1 < baseSearch.length) {
        i++;
        continue;
      }
      if (c === quote) {
        quote = null;
        inGluedUnmappedQuote = false;
      }
      continue;
    }

    if (inRegex) {
      if (c === '\\' && i + 1 < baseSearch.length) {
        i++;
        continue;
      }
      if (c === '/') inRegex = false;
      continue;
    }

    const atBoundary = i === 0 || /\s/.test(baseSearch[i - 1]);
    if (c === '/' && atBoundary && next === '/') {
      while (i < baseSearch.length && baseSearch[i] !== '\n' && baseSearch[i] !== '\r') i++;
      continue;
    }
    if (c === '/' && atBoundary && next === '*') {
      i += 2;
      while (i < baseSearch.length && !(baseSearch[i] === '*' && baseSearch[i + 1] === '/')) i++;
      i = Math.min(i + 1, baseSearch.length - 1);
      continue;
    }

    if (c === '"' || c === "'") {
      inGluedUnmappedQuote = c === '"' && isGluedUnmappedDot(baseSearch.slice(0, i));
      quote = c;
      continue;
    }

    if (c === '/') {
      const before = baseSearch.slice(0, i).trimEnd();
      if (before.endsWith('=') && hasClosingRegexSlash(baseSearch, i + 1)) {
        inRegex = true;
      }
      continue;
    }

    if (c === '(') {
      parenDepth++;
      continue;
    }
    if (c === ')') {
      parenDepth = Math.max(0, parenDepth - 1);
      continue;
    }
    if (c === '[') {
      bracketDepth++;
      continue;
    }
    if (c === ']') {
      bracketDepth = Math.max(0, bracketDepth - 1);
      continue;
    }

    if (parenDepth === 0 && bracketDepth === 0) {
      if (c === '|' && next === '|') {
        return true;
      }
      if (
        (c === 'O' || c === 'o') &&
        (next === 'R' || next === 'r') &&
        i > 0 &&
        /\s/.test(baseSearch[i - 1]) &&
        i + 2 < baseSearch.length &&
        /\s/.test(baseSearch[i + 2])
      ) {
        return true;
      }
    }
  }

  return false;
}

/**
 * True when `q` ends inside an unterminated single-line `//` comment (not
 * inside a quoted string, `/regex/` literal, or `/* ... *\/` block comment).
 *
 * Used before appending tokens (`)`, another filter, or `| ...`) so a trailing
 * `// note` comment cannot swallow the appended clause or closing paren.
 */
export function endsWithLineComment(q: string): boolean {
  let quote: '"' | "'" | null = null;
  let inGluedUnmappedQuote = false;
  let inRegex = false;
  let inLineComment = false;

  for (let i = 0; i < q.length; i++) {
    const c = q[i];
    const next = q[i + 1];

    if (inLineComment) {
      if (c === '\n' || c === '\r') {
        inLineComment = false;
      }
      continue;
    }

    if (quote) {
      if (inGluedUnmappedQuote && c === '\\' && i + 1 < q.length) {
        i++;
        continue;
      }
      if (c === quote) {
        quote = null;
        inGluedUnmappedQuote = false;
      }
      continue;
    }

    if (inRegex) {
      if (c === '\\' && i + 1 < q.length) {
        i++;
        continue;
      }
      if (c === '/') inRegex = false;
      continue;
    }

    const atBoundary = i === 0 || /\s/.test(q[i - 1]);
    if (c === '/' && atBoundary && next === '/') {
      inLineComment = true;
      i++;
      continue;
    }
    if (c === '/' && atBoundary && next === '*') {
      i += 2;
      while (i < q.length && !(q[i] === '*' && q[i + 1] === '/')) i++;
      i = Math.min(i + 1, q.length - 1);
      continue;
    }

    if (c === '"' || c === "'") {
      inGluedUnmappedQuote = c === '"' && isGluedUnmappedDot(q.slice(0, i));
      quote = c;
      continue;
    }

    if (c === '/') {
      const before = q.slice(0, i).trimEnd();
      if (before.endsWith('=') && hasClosingRegexSlash(q, i + 1)) {
        inRegex = true;
      }
      continue;
    }
  }

  return inLineComment;
}

/**
 * Append a filter clause to a base search expression, wrapping `baseSearch` in
 * `(...)` whenever it contains a top-level unquoted `OR` / `||`. Inserts a
 * newline after a trailing `//` line comment so the comment never swallows the
 * closing `)`, the appended filter, or a following `|` pipeline.
 */
export function appendBaseSearchFilter(baseSearch: string, filter: string): string {
  const trimmedBase = baseSearch.trim();
  const trimmedFilter = filter.trim();
  if (!trimmedBase) return trimmedFilter;
  if (!trimmedFilter) return trimmedBase;
  const trailingComment = endsWithLineComment(trimmedBase);
  if (hasTopLevelOr(trimmedBase)) {
    return trailingComment
      ? `(${trimmedBase}\n) ${trimmedFilter}`
      : `(${trimmedBase}) ${trimmedFilter}`;
  }
  return trailingComment
    ? `${trimmedBase}\n${trimmedFilter}`
    : `${trimmedBase} ${trimmedFilter}`;
}

/** The search terms before the first top-level `|` (the whole query if none). */
export function getBaseSearch(q: string): string {
  const pipePos = findFirstPipePosition(q);
  return pipePos === -1 ? q.trim() : q.substring(0, pipePos).trim();
}

/** The pipeline from the first top-level `|` onward (empty when there is none). */
export function getPipeCommands(q: string): string {
  const pipePos = findFirstPipePosition(q);
  return pipePos === -1 ? '' : q.substring(pipePos).trim();
}

/** Rows returned by a one-click group-by before the analyst edits the query. */
export const GROUP_BY_ROW_LIMIT = 20;

/**
 * A bare (unquoted) nPL field reference: an identifier, optionally dotted for
 * OCSF paths (`src_endpoint.ip`, `actor.process.name`), `ext.` keys, or RFC
 * 6901 escaped spill keys (`labels.app~1kubernetes~1io`).
 */
const NPL_BARE_FIELD = /^[A-Za-z_](?:[A-Za-z0-9_]|~[01])*(?:\.(?:[A-Za-z0-9_]|~[01])+)*$/;

/**
 * Double-quoted glued segment for `unmapped."..."` LHS paths parsed by
 * `parse_glued_quoted_unmapped_segment` (`nanosiem-core/src/query/parser/values.rs`),
 * which honors `\\`, `\"`, `\n`, `\r`, and `\t` escapes so crafted JSON keys
 * stay inside a single safe `FieldFilter` LHS token without clause injection.
 */
function nplGluedQuotedSegment(seg: string): string {
  return `"${seg
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\n/g, '\\n')
    .replace(/\r/g, '\\r')
    .replace(/\t/g, '\\t')}"`;
}

/**
 * A field name in a position that expects an identifier (e.g. `stats … by`).
 *
 * UDM/OCSF column names are bare identifiers and dotted OCSF paths (including
 * RFC 6901 `~0`/`~1` escaped spill keys) parse correctly unquoted — verified
 * against the live query planner, which emits `"src_endpoint.ip"` in the
 * generated SQL either way. Keys carrying spaces or punctuation are quoted.
 */
export function nplFieldRef(field: string): string {
  return NPL_BARE_FIELD.test(field) ? field : nplQuoted(field);
}

/**
 * Format a field name for the LHS of a filter predicate (`field="value"` or
 * `| where field = "value"`):
 * - Plain identifiers (including dotted OCSF paths and RFC 6901 `~0`/`~1`
 *   escaped keys like `labels.app~1kubernetes~1io`) remain unquoted.
 * - Non-identifier `unmapped.<rest>` keys emit `unmapped."<escaped>"`, which
 *   `nanosiem-core/src/query/parser/values.rs` parses as a single `FieldFilter`
 *   while escaping `"` and `\` to prevent `OR` clause injection.
 * - Other non-identifier fields fall back to `nplQuoted(field)`.
 */
export function nplFilterFieldRef(field: string): string {
  if (NPL_BARE_FIELD.test(field)) return field;
  if (field.startsWith('unmapped.') && field.length > 'unmapped.'.length) {
    return `unmapped.${nplGluedQuotedSegment(field.slice('unmapped.'.length))}`;
  }
  return nplQuoted(field);
}

/** Words that join search terms: `not IN (…)` negates, and quoting them makes a fixed text. */
const NPL_OPERATOR_FIELD = /^(?:and|or|not)$/i;
/** Names with a meaning of their own at the start of a search term; quoted, they are fields. */
const NPL_KEYWORD_FIELD = /^(?:ioc|earliest|latest)$/i;
/** The tail of an `ext.` key that a quoted field name may hold. */
const NPL_QUOTED_EXT_TAIL = /^(?!\s*$)(?!\.)(?!.*\.\.)(?!.*\.$)[A-Za-z0-9_.\-/:@$ ]+$/;

/**
 * {@link nplFilterFieldRef} for a SEARCH term, or `null` when nPL has no way to
 * name the field there. A quoted name such as `"p95 latency"="v"` is not a field
 * in a search term: it compares two fixed texts, so the filter would match every
 * event or none (NAN-6321). Callers must skip the filter and show
 * {@link unsearchableFieldMessage}. `| where` accepts any quoted name.
 */
export function nplSearchFieldRef(field: string): string | null {
  if (NPL_OPERATOR_FIELD.test(field)) return null;
  if (NPL_BARE_FIELD.test(field)) return NPL_KEYWORD_FIELD.test(field) ? nplQuoted(field) : field;
  if (/^unmapped\../.test(field)) return nplFilterFieldRef(field);
  if (field.startsWith('ext.') && NPL_QUOTED_EXT_TAIL.test(field.slice(4))) return nplQuoted(field);
  return null;
}

/** Why a filter on `field` was not added, for the analyst. */
export function unsearchableFieldMessage(field: string): string {
  const why = NPL_OPERATOR_FIELD.test(field) ? 'it is a search operator' : 'it has spaces or symbols in it';
  return `No filter was added. A search cannot use the field name “${field}” because ${why}.`;
}

/**
 * The one-click "group by this field" query (NAN-2209): keep the analyst's
 * existing filters, drop whatever pipeline followed them, and aggregate.
 *
 * Takes the analyst's FULL query and extracts the base itself — callers must
 * not pre-extract, or we reopen the split-implementation bug this module was
 * created to close. An empty or `*` base becomes an explicit `*`: nPL needs a
 * search term before the first pipe, and a bare leading `|` is not the shape we
 * want to put in front of the analyst.
 */
export function buildGroupByQuery(query: string | undefined, field: string): string {
  const base = getBaseSearch(query ?? '');
  const prefix = base && base !== '*' ? base : '*';
  const sep = endsWithLineComment(prefix) ? '\n' : ' ';
  return `${prefix}${sep}| stats count by ${nplFieldRef(field)} | sort -count | head ${GROUP_BY_ROW_LIMIT}`;
}

/**
 * Span of the first top-level `| <name> …` stage: `start` is its `|`, `end` is
 * the next top-level `|` (or the end of the query). `null` when there is none.
 *
 * Use this, never a `[^|]*` regex: that stops at a `|` INSIDE a
 * quoted, log-derived argument (`| cloud principal="a | head 1"`) and leaves the
 * rest of the value behind as live pipeline (NAN-6321).
 */
export function findStage(
  q: string,
  name: string
): { start: number; end: number; args: string } | null {
  const head = new RegExp(`^\\s*${name}\\b`, 'i');
  let from = 0;
  for (;;) {
    const pipe = findFirstPipePosition(q.slice(from));
    if (pipe === -1) return null;
    const start = from + pipe;
    const next = findFirstPipePosition(q.slice(start + 1));
    const end = next === -1 ? q.length : start + 1 + next;
    const body = q.slice(start + 1, end);
    const match = head.exec(body);
    if (match) return { start, end, args: body.slice(match[0].length).trim() };
    if (next === -1) return null;
    from = end;
  }
}

/** `q` without its first `| <name> …` stage; every other stage is kept. */
export function removeStage(q: string, name: string): string {
  const stage = findStage(q, name);
  if (!stage) return q.trim();
  const head = q.slice(0, stage.start).trimEnd();
  // A `//` comment runs to the end of its line: keep the line break that ends it.
  return `${head}${endsWithLineComment(head) ? '\n' : ' '}${q.slice(stage.end)}`.trim();
}

/**
 * Add an already-built filter clause to the SEARCH TERMS of `q`: before the
 * first top-level pipe, with a top-level `OR` base wrapped in parentheses. A
 * bare `*` base is dropped, since the filter replaces match-all.
 */
export function addSearchFilter(q: string, clause: string): string {
  const base = getBaseSearch(q);
  const pipeline = getPipeCommands(q);
  const search = appendBaseSearchFilter(base === '*' ? '' : base, clause);
  if (!pipeline) return search;
  return `${search}${endsWithLineComment(search) ? '\n' : ' '}${pipeline}`;
}

export interface ParsedCloudQuery {
  /** Base nPL search expression before the first top-level pipe (`null` for empty / `*`). */
  baseQuery: string | null;
  /** `provider=` arg on the `| cloud` stage, if present. */
  provider: string | null;
  /** `account=` arg on the `| cloud` stage, if present. */
  account: string | null;
  /** `principal=` arg on the `| cloud` stage, if present. */
  principal: string | null;
}

function unquoteCloudArgValue(raw: string): string {
  const trimmed = raw.trim();
  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")))
  ) {
    return trimmed.slice(1, -1).replace(/\\\\/g, '\\').trim();
  }
  return trimmed;
}

/**
 * Extract the base nPL search filter and `provider=` / `account=` / `principal=`
 * arguments from a `... | cloud ...` query so cloud companion endpoints
 * (`/api/search/cloud-overview`, `/api/search/cloud-dossier`) honor the full
 * analyst query scope (NAN-6524).
 */
export function parseCloudQuery(query: string | undefined): ParsedCloudQuery {
  if (!query || !query.trim()) {
    return { baseQuery: null, provider: null, account: null, principal: null };
  }
  const stage = findStage(query, 'cloud');
  // Slice everything before `| cloud` (not just before the first pipe) so pre-cloud
  // `| where ...` filters are preserved alongside search terms (NAN-6524 P2-2).
  const rawBase = (stage ? query.slice(0, stage.start) : query).trim();
  const baseQuery =
    rawBase && rawBase !== '*' && rawBase.toLowerCase() !== 'search *' ? rawBase : null;

  if (!stage) {
    return { baseQuery, provider: null, account: null, principal: null };
  }

  let provider: string | null = null;
  let account: string | null = null;
  let principal: string | null = null;
  const tokens =
    stage.args.match(/\/\/[^\r\n]*|\w+\s*=\s*(?:"[^"]*"|'[^']*'|\S+)|"[^"]*"|'[^']*'|\S+/g) ?? [];
  for (const token of tokens) {
    if (token.startsWith('//')) continue;
    const m = /^(\w+)\s*=\s*([\s\S]+)$/.exec(token);
    if (!m) continue;
    const key = m[1].toLowerCase();
    const val = unquoteCloudArgValue(m[2]);
    if (!val) continue;
    if (key === 'provider') provider = val;
    else if (key === 'account') account = val;
    else if (key === 'principal') principal = val;
  }

  return { baseQuery, provider, account, principal };
}

/**
 * Set or clear `principal=` / `account=` / `provider=` on the query's `| cloud`
 * stage and keep every other argument and stage as written. `null` or `""`
 * removes the argument; `undefined` leaves it untouched. Returns `null` when
 * there is no `| cloud` stage. Principals and accounts come from log data, so
 * they are always emitted as one nPL literal (or a plain token).
 */
export function setCloudArgs(
  query: string | undefined,
  args: { principal?: string | null; account?: string | null; provider?: string | null }
): string | null {
  if (!query) return null;
  const stage = findStage(query, 'cloud');
  if (!stage) return null;

  const pending = new Map<string, string | null>(
    Object.entries(args).filter((entry): entry is [string, string | null] => entry[1] !== undefined)
  );
  const replaced = new Set(pending.keys());
  const emit = (key: string): string[] => {
    const value = pending.get(key);
    pending.delete(key);
    if (!value) return [];
    return [`${key}=${/^[A-Za-z0-9_]+$/.test(value) ? value : nplLiteral(value).literal}`];
  };

  // nPL literals close at the first matching quote; a backslash never escapes it.
  // Comments are dropped: the stage is written back on one line.
  const tokens = stage.args.match(/\/\/[^\r\n]*|\w+\s*=\s*(?:"[^"]*"|'[^']*'|\S+)|"[^"]*"|'[^']*'|\S+/g) ?? [];
  const parts = ['| cloud'];
  for (const token of tokens) {
    if (token.startsWith('//')) continue;
    const key = /^(\w+)\s*=/.exec(token)?.[1].toLowerCase();
    if (key && replaced.has(key)) parts.push(...emit(key));
    else parts.push(token);
  }
  for (const key of [...pending.keys()]) parts.push(...emit(key));

  const tail = query.slice(stage.end);
  return `${query.slice(0, stage.start)}${parts.join(' ')}${tail ? ` ${tail}` : ''}`;
}

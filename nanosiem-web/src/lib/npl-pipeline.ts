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
import { nplQuoted } from './npl-quote.ts';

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

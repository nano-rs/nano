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
 * Index of the first `|` that is a genuine command separator — i.e. not inside
 * a double-quoted string and not inside a `field=/regex/` literal. `-1` when
 * the query has no pipeline.
 *
 * Regex detection keys off the `=` / `!=` immediately preceding the opening
 * `/`, which is what makes `user=/admin|root/` survive intact while a bare
 * `path=/var/log` (no operator before the second slash) still behaves.
 */
export function findFirstPipePosition(q: string): number {
  let inRegex = false;
  let inQuote = false;
  let escapeNext = false;

  for (let i = 0; i < q.length; i++) {
    const c = q[i];

    if (escapeNext) {
      escapeNext = false;
      continue;
    }

    if (c === '\\') {
      escapeNext = true;
      continue;
    }

    if (c === '"' && !inRegex) {
      inQuote = !inQuote;
      continue;
    }

    if (c === '/' && !inQuote) {
      if (!inRegex) {
        // Opening delimiter only when it directly follows a comparison operator.
        const before = q.substring(0, i).trimEnd();
        if (before.endsWith('=') || before.endsWith('!=')) {
          inRegex = true;
        }
      } else {
        inRegex = false;
      }
      continue;
    }

    if (c === '|' && !inRegex && !inQuote) {
      return i;
    }
  }

  return -1;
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
  return `${prefix} | stats count by ${nplFieldRef(field)} | sort -count | head ${GROUP_BY_ROW_LIMIT}`;
}

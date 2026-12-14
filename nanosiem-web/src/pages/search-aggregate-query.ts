// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Matches every filter condition field name accepted by `| prevalence` in
 * `nanosiem-core/src/query/parser/commands_security.rs`
 * (`PREVALENCE_FILTER_FIELD_NAMES`), followed by a comparison operator.
 */
export const PREVALENCE_FILTER_RE =
  /\b(?:(?:hash|domain|registered_domain|ip|dst_ip|dest_ip|src_ip|web_src_ip|process|process_name|parent_child|parent_child_process)_(?:prevalence|first_seen)|prevalence_(?:file_hash|process_hash|dest_domain|domain|registered_domain|dst_ip|dest_ip|src_ip|web_src_ip|process_name|parent_child))\b\s*(?:<=|>=|!=|=|<|>)/;

/**
 * Check if a query has aggregate commands (`stats`, `table`, `timechart`,
 * `top`, `rare`, `anomaly`, `transaction`, `return`, or bare summary
 * `prevalence`) outside of regexes and quotes.
 */
export function checkIfAggregateQuery(q: string): boolean {
  // First, find the actual pipe command position (not inside regex/quotes)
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
      // Found a real pipe - check what command follows
      const afterPipe = q.substring(i + 1).trim().toLowerCase();
      if (
        afterPipe.startsWith('stats') ||
        afterPipe.startsWith('table') ||
        afterPipe.startsWith('timechart') ||
        afterPipe.startsWith('top') ||
        afterPipe.startsWith('rare') ||
        afterPipe.startsWith('anomaly') ||
        afterPipe.startsWith('transaction') ||
        afterPipe.startsWith('return')
      ) {
        return true;
      }
      // Prevalence returns event ROWS when it enriches (enrich=true) OR filters on a
      // prevalence field (any of the 35 parser filter names <op> N) — only the bare
      // summary form is a true aggregate. NAN-1695: the filter form now pushes down
      // (NAN-1691) and returns the rare events, so classifying it as aggregate skipped
      // the event field-stats path and flattened ext.* into the field picker.
      // Inspect ONLY the prevalence command segment (up to the next `|`), and require a
      // comparator — so a bare `| prevalence | where hash_prevalence < 5` (summary + a
      // later where) still classifies as aggregate.
      const prevalenceCmd = afterPipe.split('|')[0];
      if (
        afterPipe.startsWith('prevalence') &&
        !prevalenceCmd.includes('enrich=true') &&
        !prevalenceCmd.includes('enrich = true') &&
        !PREVALENCE_FILTER_RE.test(prevalenceCmd)
      ) {
        return true;
      }
    }
  }

  return false;
}

// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * NAN-5702: the columns a results table shows, in display order.
 *
 * The backend's `column_order` is derived from the pipeline's `stats` / `eval`
 * / `table` commands. Commands after them can add columns it does not name,
 * such as a `join`'s subsearch fields, a `lookup`, `rex` or `rename`. Filtering
 * the rows' keys by `column_order` alone hid those columns although every row
 * carried them. The known order comes first, then every other column the rows
 * carry, in first-seen order, so no output column is ever dropped.
 */
/**
 * Internal storage column names that backend row formatters translate onto a
 * user-facing UI key (e.g. `| table timestamp, ...` compiles `timestamp` to
 * `event_time_ms` in the engine plan, while UI rows emit `timestamp`). Resolving
 * them in place preserves the exact column position the user wrote.
 */
const UI_COLUMN_ALIASES: Record<string, string> = {
  event_time_ms: 'timestamp',
  _time: 'timestamp',
  time: 'timestamp',
};

export function completeColumnOrder(
  columnOrder: readonly string[] | undefined | null,
  rows: ReadonlyArray<Record<string, unknown> | undefined | null>,
): string[] {
  const present: string[] = [];
  const seen = new Set<string>();
  for (const row of rows) {
    if (!row) continue;
    for (const key of Object.keys(row)) {
      if (!seen.has(key)) {
        seen.add(key);
        present.push(key);
      }
    }
  }
  if (!columnOrder || columnOrder.length === 0) return present;
  const ordered: string[] = [];
  const named = new Set<string>();
  for (const rawKey of columnOrder) {
    const resolved = seen.has(rawKey)
      ? rawKey
      : (UI_COLUMN_ALIASES[rawKey] && seen.has(UI_COLUMN_ALIASES[rawKey])
          ? UI_COLUMN_ALIASES[rawKey]
          : null);
    if (resolved && !named.has(resolved)) {
      named.add(resolved);
      ordered.push(resolved);
    }
  }
  return [...ordered, ...present.filter((key) => !named.has(key))];
}

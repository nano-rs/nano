// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * NAN-6140: CSV export of the rows the Retro hunt view is showing (summary
 * indicator, campaign list, or by-asset / by-user rollup). Cells go through
 * the shared spreadsheet-safe `csvFromRows`.
 */

import { csvFromRows } from '@/lib/csv-download';
import type { RetroIndicator, RetroListRow, RetroPivotRow, RetroResponse } from '@/lib/api/types';

function isPivotRow(r: RetroListRow | RetroPivotRow): r is RetroPivotRow {
  return 'worst_verdict' in r;
}

/** The CSV for the current retro payload, or null when nothing is shown. */
export function retroCsv(data: RetroResponse | null | undefined): string | null {
  if (!data) return null;
  if (data.submode === 'summary') {
    const d: RetroIndicator | undefined = data.indicator;
    if (!d) return null;
    return csvFromRows(
      ['indicator', 'type', 'verdict', 'hits', 'hosts', 'total_hosts', 'first_seen', 'last_seen', 'matched_fields'],
      [[
        d.value,
        d.type,
        d.verdict,
        d.hits,
        d.distinct_hosts,
        d.total_hosts,
        d.first_seen ?? '',
        d.last_seen ?? '',
        d.matched_fields.map(([f, n]) => `${f}:${n}`).join('; '),
      ]],
    );
  }
  const rows = data.rows ?? [];
  if (rows.length === 0) return null;
  if (isPivotRow(rows[0])) {
    const axis = data.axis === 'user' ? 'user' : 'asset';
    return csvFromRows(
      [axis, 'detail', 'iocs', 'indicators', 'worst_verdict', 'first_seen', 'last_seen'],
      (rows as RetroPivotRow[]).map((r) => [
        r.name,
        r.sub ?? '',
        r.iocs,
        r.indicators.join('; '),
        r.worst_verdict,
        r.first_seen ?? '',
        r.last_seen ?? '',
      ]),
    );
  }
  return csvFromRows(
    ['indicator', 'type', 'verdict', 'hits', 'hosts', 'total_hosts', 'field', 'first_seen', 'last_seen'],
    (rows as RetroListRow[]).map((r) => [
      r.value,
      r.type,
      r.verdict,
      r.hits,
      r.hosts,
      r.total_hosts,
      r.field,
      r.first_seen ?? '',
      r.last_seen ?? '',
    ]),
  );
}

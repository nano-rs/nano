// SPDX-License-Identifier: AGPL-3.0-or-later

import { Stat, StatStrip } from '@/components/ui/stat-strip';

/** Open stat strip (Settings storage panels). */
export interface StatCell {
  label: string;
  value: string;
  sub?: string | null;
}

export function StatGrid({ cells }: { cells: StatCell[] }) {
  return (
    <StatStrip>
      {cells.map((c) => (
        <Stat key={c.label} label={c.label} value={c.value} sub={c.sub || undefined} />
      ))}
    </StatStrip>
  );
}

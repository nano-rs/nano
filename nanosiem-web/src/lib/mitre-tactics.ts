// SPDX-License-Identifier: AGPL-3.0-or-later
import type { TacticCoverage } from '@/components/mitre/types';

// MITRE Enterprise tactic order (kill chain). ATT&CK v19 adds TA0112 Defense
// Impairment next to TA0005 Stealth. Unknown tactics are appended.
export const TACTIC_ORDER = [
  'TA0043', 'TA0042', 'TA0001', 'TA0002', 'TA0003', 'TA0004', 'TA0005', 'TA0112',
  'TA0006', 'TA0007', 'TA0008', 'TA0009', 'TA0011', 'TA0010', 'TA0040',
];

export function orderTactics(tactics: readonly TacticCoverage[]): TacticCoverage[] {
  const rank = (id: string) => {
    const i = TACTIC_ORDER.indexOf(id);
    return i === -1 ? TACTIC_ORDER.length : i;
  };
  return [...tactics].sort((a, b) => rank(a.tactic_id) - rank(b.tactic_id) || a.tactic_id.localeCompare(b.tactic_id));
}

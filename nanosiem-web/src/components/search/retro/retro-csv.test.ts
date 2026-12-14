// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest';
import { retroCsv } from './retro-csv';
import type { RetroResponse } from '@/lib/api/types';

describe('retroCsv (NAN-6140)', () => {
  it('exports campaign list rows, OCSF field names included', () => {
    const csv = retroCsv({
      submode: 'list',
      axis: 'asset',
      total_hosts: 10,
      rows: [
        { value: '1.2.3.4', type: 'ip', hits: 3, hosts: 1, total_hosts: 10, first_seen: '2026-12-01T00:00:00Z', last_seen: null, field: 'src_endpoint.ip', verdict: 'rare' },
      ],
    } as RetroResponse)!;
    const [header, row] = csv.split('\n');
    expect(header).toBe('indicator,type,verdict,hits,hosts,total_hosts,field,first_seen,last_seen');
    expect(row).toBe('1.2.3.4,ip,rare,3,1,10,src_endpoint.ip,2026-12-01T00:00:00Z,');
  });

  it('exports pivot rows under the axis name and neutralizes formulas', () => {
    const csv = retroCsv({
      submode: 'pivot',
      axis: 'user',
      total_hosts: 10,
      rows: [
        { id: 'u1', name: '=cmd', sub: null, iocs: 2, indicators: ['a', 'b'], first_seen: null, last_seen: null, worst_verdict: 'common' },
      ],
    } as RetroResponse)!;
    const [header, row] = csv.split('\n');
    expect(header.startsWith('user,detail,iocs')).toBe(true);
    expect(row.startsWith('=cmd')).toBe(false);
    expect(row).toContain('a; b');
  });

  it('is null when nothing is shown', () => {
    expect(retroCsv(null)).toBeNull();
    expect(retroCsv({ submode: 'list', axis: 'asset', total_hosts: 0, rows: [] } as RetroResponse)).toBeNull();
    expect(retroCsv({ submode: 'summary', axis: 'asset', total_hosts: 0 } as RetroResponse)).toBeNull();
  });
});

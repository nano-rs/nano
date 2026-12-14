// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest';
import { catalogEmptyPhase } from './catalog-phase';

describe('catalogEmptyPhase', () => {
  it('a failed catalog request is an error, not "syncing" forever', () => {
    expect(catalogEmptyPhase(null, 'HTTP 500', false)).toBe('error');
  });
  it('syncing while the catalog loads or the first sync runs', () => {
    expect(catalogEmptyPhase(null, null, true)).toBe('syncing');
    expect(catalogEmptyPhase({ status: 'syncing' } as never, null, false)).toBe('syncing');
  });
  it('unavailable when a sync failed or nothing is known', () => {
    expect(catalogEmptyPhase({ status: 'failed', last_error: 'x' } as never, null, false)).toBe('unavailable');
    expect(catalogEmptyPhase(null, null, false)).toBe('unavailable');
  });
});

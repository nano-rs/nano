// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  PINNED_SEARCHES_KEY,
  loadPinnedSearchIds,
  savePinnedSearchIds,
  subscribePinnedSearchIds,
} from './pinned-searches';

describe('pinned-searches localStorage unification (NAN-6156)', () => {
  beforeEach(() => {
    localStorage.clear();
    window.history.replaceState(null, '', '/search');
  });

  it('migrates legacy nanosiem_pinned_searches entries into canonical key on first read', () => {
    localStorage.setItem('nanosiem_pinned_searches', JSON.stringify(['legacy-1', 'shared-1']));
    localStorage.setItem(PINNED_SEARCHES_KEY, JSON.stringify(['shared-1', 'canon-2']));

    const loaded = loadPinnedSearchIds();
    expect(loaded).toEqual(['shared-1', 'canon-2', 'legacy-1']);
    expect(JSON.parse(localStorage.getItem(PINNED_SEARCHES_KEY) ?? '[]')).toEqual([
      'shared-1',
      'canon-2',
      'legacy-1',
    ]);
    expect(localStorage.getItem('nanosiem_pinned_searches')).toBeNull();
  });

  it('persists under canonical key and syncs same-tab subscribers immediately', () => {
    const spy = vi.fn();
    const unsub = subscribePinnedSearchIds(spy);
    savePinnedSearchIds(['q1', 'q2', 'q1']);
    expect(JSON.parse(localStorage.getItem(PINNED_SEARCHES_KEY) ?? '[]')).toEqual(['q1', 'q2']);
    expect(spy).toHaveBeenCalledWith(['q1', 'q2']);
    unsub();
  });

  it('notifies subscribers on cross-tab storage events for the canonical key', () => {
    const spy = vi.fn();
    const unsub = subscribePinnedSearchIds(spy);
    window.dispatchEvent(
      new StorageEvent('storage', {
        key: PINNED_SEARCHES_KEY,
        newValue: JSON.stringify(['remote-q1']),
      }),
    );
    expect(spy).toHaveBeenCalledWith(['remote-q1']);
    unsub();
  });
});

// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest';
import { INBOX_LINKS, inboxPathForLegacyCases } from './inbox-links';

describe('inboxPathForLegacyCases', () => {
  it('maps filter=my to the Mine tab', () => {
    expect(inboxPathForLegacyCases('?filter=my')).toBe(INBOX_LINKS.mine);
  });
  it('maps any status filter to the Active tab', () => {
    expect(inboxPathForLegacyCases('?status=open,in_progress,pending')).toBe(INBOX_LINKS.active);
  });
  it('falls back to the inbox default', () => {
    expect(inboxPathForLegacyCases('')).toBe('/inbox');
    expect(inboxPathForLegacyCases('?filter=all')).toBe('/inbox');
  });
});

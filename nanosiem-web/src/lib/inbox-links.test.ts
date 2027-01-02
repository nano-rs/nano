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
  it('preserves valid non-default sort, tab, q, and page params across the /cases redirect', () => {
    expect(inboxPathForLegacyCases('?sort=sla')).toBe('/inbox?sort=sla');
    expect(inboxPathForLegacyCases('?sort=priority')).toBe('/inbox?sort=priority');
    expect(inboxPathForLegacyCases('?sort=severity')).toBe('/inbox?sort=priority');
    expect(inboxPathForLegacyCases('?sort=SLA')).toBe('/inbox?sort=sla');
    expect(inboxPathForLegacyCases('?sort=newest')).toBe('/inbox');
    expect(inboxPathForLegacyCases('?sort=unknown')).toBe('/inbox');
    expect(inboxPathForLegacyCases('?filter=my&sort=sla')).toBe('/inbox?tab=mine&sort=sla');
    expect(inboxPathForLegacyCases('?status=open&sort=priority')).toBe('/inbox?tab=active&sort=priority');
    expect(inboxPathForLegacyCases('?tab=pending&sort=sla&page=2')).toBe('/inbox?tab=pending&sort=sla&page=2');
    expect(inboxPathForLegacyCases('?q=beacon&sort=priority')).toBe('/inbox?q=beacon&sort=priority');
    expect(inboxPathForLegacyCases('?tab=bogus&q=%20%20&page=1')).toBe('/inbox');
    expect(inboxPathForLegacyCases('?page=02&sort=sla')).toBe('/inbox?sort=sla&page=2');
    expect(inboxPathForLegacyCases('?page=0&page=abc')).toBe('/inbox');
  });
});

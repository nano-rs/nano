// SPDX-License-Identifier: AGPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import { isWithheldFromTenant } from './tenant-permissions';

describe('isWithheldFromTenant', () => {
  it('withholds deployment settings, hunts and Evidence Packs from a user of one tenant', () => {
    for (const permission of ['settings:system', 'settings:view', 'risk:configure', 'hunts:view', 'compliance:export']) {
      expect(isWithheldFromTenant({ tenant_limited: true }, permission)).toBe(true);
    }
  });

  it('leaves the daily work alone', () => {
    for (const permission of ['search:execute', 'alerts:view', 'detections:edit', 'users:view']) {
      expect(isWithheldFromTenant({ tenant_limited: true }, permission)).toBe(false);
    }
  });

  it('changes nothing for everyone else', () => {
    expect(isWithheldFromTenant({}, 'settings:system')).toBe(false);
    expect(isWithheldFromTenant({ tenant_limited: false }, 'hunts:view')).toBe(false);
  });
});

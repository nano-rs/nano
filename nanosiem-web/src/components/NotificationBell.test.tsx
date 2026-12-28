// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
import { describe, expect, it } from 'vitest';
import {
  resolveNotificationLink,
  resolveSafeNotificationLink,
} from './NotificationBell';

const makeAuth = (perms: string[]) => {
  const set = new Set(perms);
  return {
    hasPermission: (p: string) => set.has(p),
    hasAnyPermission: (ps: string[]) => ps.some((p) => set.has(p)),
  };
};

describe('NotificationBell Etch deep-linking & gates (NAN-6185)', () => {
  it('retroactively upgrades legacy /settings/etch quarantine auto-forge notifications to Log Sources revisions', () => {
    const link = resolveNotificationLink({
      link: '/settings/etch',
      metadata: {
        kind: 'etch_quarantine_auto_forged',
        parser_name: 'github webhook/v2',
        revision: 3,
      },
    });
    expect(link).toBe('/ingestion/log-sources?etch_parser=github+webhook%2Fv2&revision=3');
  });

  it('retroactively upgrades clean & beneficial auto-promoted proposals to Log Sources revisions', () => {
    expect(
      resolveNotificationLink({
        link: '/settings/etch',
        metadata: {
          kind: 'proposal_auto_promoted_clean',
          parser_name: 'okta_system_ocsf',
          revision: 4,
          proposal_id: 'prop_clean',
        },
      }),
    ).toBe('/ingestion/log-sources?etch_parser=okta_system_ocsf&revision=4');

    expect(
      resolveNotificationLink({
        link: '/settings/etch',
        metadata: {
          kind: 'proposal_auto_promoted_beneficial',
          parser_name: 'okta_system_ocsf',
          proposal_id: 'prop_ben',
        },
      }),
    ).toBe('/ingestion/log-sources?etch_parser=okta_system_ocsf');
  });

  it('retroactively upgrades reviewable/breaking legacy /settings/etch notifications to ?proposal=<id>', () => {
    expect(
      resolveNotificationLink({
        link: '/settings/etch',
        metadata: {
          kind: 'proposal_pending_review',
          proposal_id: 'prop_123',
          parser_name: 'okta_system_ocsf',
        },
      }),
    ).toBe('/settings/etch?proposal=prop_123');
  });

  it('preserves already deep-linked notification links unchanged', () => {
    expect(
      resolveNotificationLink({
        link: '/ingestion/log-sources?etch_parser=cloudflare_ocsf&revision=2',
        metadata: { kind: 'etch_quarantine_auto_forged', parser_name: 'other' },
      }),
    ).toBe('/ingestion/log-sources?etch_parser=cloudflare_ocsf&revision=2');

    expect(
      resolveNotificationLink({
        link: '/settings/etch?proposal=prop_99',
        metadata: { kind: 'proposal_pending_review', proposal_id: 'prop_other' },
      }),
    ).toBe('/settings/etch?proposal=prop_99');
  });

  it('enforces RBAC gates for /settings/etch and /ingestion/log-sources (including parsers:view)', () => {
    const parsersOnly = makeAuth(['parsers:view']);
    const settingsOnly = makeAuth(['settings:view']);
    const noPerms = makeAuth([]);

    expect(
      resolveSafeNotificationLink(
        '/settings/etch?proposal=prop_1',
        parsersOnly.hasPermission,
        parsersOnly.hasAnyPermission,
        {},
      ),
    ).toBe('/settings/etch?proposal=prop_1');

    expect(
      resolveSafeNotificationLink(
        '/settings/etch?proposal=prop_1',
        settingsOnly.hasPermission,
        settingsOnly.hasAnyPermission,
        {},
      ),
    ).toBe('/settings/etch?proposal=prop_1');

    expect(
      resolveSafeNotificationLink(
        '/settings/etch?proposal=prop_1',
        noPerms.hasPermission,
        noPerms.hasAnyPermission,
        {},
      ),
    ).toBeNull();

    // parsers:view can deep-link to Log Sources revisions sheet
    expect(
      resolveSafeNotificationLink(
        '/ingestion/log-sources?etch_parser=okta_ocsf&revision=2',
        parsersOnly.hasPermission,
        parsersOnly.hasAnyPermission,
        {},
      ),
    ).toBe('/ingestion/log-sources?etch_parser=okta_ocsf&revision=2');

    expect(
      resolveSafeNotificationLink(
        '/ingestion/log-sources?etch_parser=okta_ocsf&revision=2',
        noPerms.hasPermission,
        noPerms.hasAnyPermission,
        {},
      ),
    ).toBeNull();

    // Open-redirect guard stays intact
    expect(
      resolveSafeNotificationLink(
        '//evil.example/phish',
        parsersOnly.hasPermission,
        parsersOnly.hasAnyPermission,
        {},
      ),
    ).toBeNull();
  });
});

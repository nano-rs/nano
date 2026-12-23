// SPDX-License-Identifier: AGPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import type { AuditLogEntry } from '@/lib/api/types';
import {
  AUTH_DENIED_SUMMARY_ID,
  auditActorLabel,
  isAuthDeniedSummaryEntry,
  isRoutineAuditEntry,
  meaningfulAuditEntries,
} from './audit-feed';

function entry(id: string, action: string, success = true): AuditLogEntry {
  return { id, timestamp: '2026-09-29T11:00:00Z', action, success } as AuditLogEntry;
}

describe('audit feed filtering', () => {
  it('drops routine successful key and session authentications', () => {
    expect(isRoutineAuditEntry(entry('1', 'apikey_authenticated'))).toBe(true);
    expect(isRoutineAuditEntry(entry('2', 'auth_session_refreshed'))).toBe(true);
    expect(isRoutineAuditEntry(entry('3', 'token_refresh'))).toBe(true);
    expect(isRoutineAuditEntry(entry('4', 'rule_created'))).toBe(false);
  });

  it('keeps failures and security-relevant key events', () => {
    expect(isRoutineAuditEntry(entry('1', 'apikey_authenticated', false))).toBe(false);
    for (const action of ['apikey_rate_limited', 'apikey_created', 'apikey_revoked', 'auth_denied']) {
      expect(isRoutineAuditEntry(entry(action, action))).toBe(false);
    }
  });

  it('returns the newest meaningful entries up to the limit', () => {
    const rows = [
      entry('a', 'apikey_authenticated'),
      entry('b', 'rule_created'),
      entry('c', 'token_refresh'),
      entry('d', 'auth_denied', false),
      entry('e', 'webhook_updated'),
    ];
    expect(meaningfulAuditEntries(rows, 2).map((r) => r.id)).toEqual(['b', AUTH_DENIED_SUMMARY_ID]);
    expect(meaningfulAuditEntries(rows, 10).map((r) => r.id)).toEqual(['b', AUTH_DENIED_SUMMARY_ID, 'e']);
    expect(meaningfulAuditEntries(rows, 10)[1].message).toBe('1 blocked request');
    expect(meaningfulAuditEntries([entry('x', 'apikey_authenticated')], 6)).toEqual([]);
  });

  it('collapses auth_denied floods into a single summary row so real config changes stay visible (UI-021)', () => {
    const deniedBurst = Array.from({ length: 46 }, (_, i) => ({
      ...entry(`denied-${i}`, 'auth_denied', false),
      timestamp: `2026-09-29T12:${String(46 - i).padStart(2, '0')}:00Z`,
    }));
    const realChanges = [
      entry('c1', 'rule_created'),
      entry('c2', 'webhook_updated'),
      entry('c3', 'user_created'),
      entry('c4', 'retention_updated'),
      entry('c5', 'oidc_updated'),
      entry('c6', 'role_updated'),
    ];
    const result = meaningfulAuditEntries([...deniedBurst, ...realChanges], 6);

    expect(result).toHaveLength(6);
    expect(isAuthDeniedSummaryEntry(result[0])).toBe(true);
    expect(result[0].id).toBe(AUTH_DENIED_SUMMARY_ID);
    expect(result[0].message).toBe('46 blocked requests');
    expect(result[0].timestamp).toBe(deniedBurst[0].timestamp);
    expect(result[0].resource_type).toBe('audit_log');
    expect(result.slice(1).map((r) => r.id)).toEqual(['c1', 'c2', 'c3', 'c4', 'c5']);
  });
});

describe('audit actor label', () => {
  it('names the key and its owner for an API-key action', () => {
    expect(auditActorLabel({ user_name: 'alice', api_key_name: 'ci-bot' })).toBe('alice via key ci-bot');
    expect(auditActorLabel({ api_key_name: 'orphan' })).toBe('API key orphan');
    expect(auditActorLabel({ user_id: 'user_1', api_key_id: 'key_1' })).toBe('user_1 via key key_1');
  });

  it('falls back to the user, then system', () => {
    expect(auditActorLabel({ user_name: 'bob' })).toBe('bob');
    expect(auditActorLabel({})).toBe('system');
  });
});

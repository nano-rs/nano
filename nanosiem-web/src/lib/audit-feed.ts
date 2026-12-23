// SPDX-License-Identifier: AGPL-3.0-or-later

import type { AuditLogEntry } from '@/lib/api/types';

/**
 * Audit actions that record routine, successful access rather than a change:
 * automation-key authentications (`apikey_authenticated`) and session/token
 * refreshes (`auth_session_refreshed`, dedicated `token_refresh`). They stay in
 * the audit log (Settings → Audit shows them) but never fill the "recent
 * changes" / activity feeds. Failures of the same actions are kept: a failed
 * authentication is security-relevant (NAN-3031).
 */
export const ROUTINE_AUDIT_ACTIONS: ReadonlySet<string> = new Set([
  'apikey_authenticated',
  'auth_session_refreshed',
  'token_refresh',
]);

/** Rows fetched per feed so that a burst of routine rows cannot hide changes. */
export const RECENT_CHANGES_FETCH_LIMIT = 200;

/** Synthetic row ID used when `auth_denied` entries are grouped into one summary row (UI-021). */
export const AUTH_DENIED_SUMMARY_ID = 'summary:auth_denied';

/** Filtered Audit log deep link for grouped blocked-request entries. */
export const AUTH_DENIED_AUDIT_HREF = '/settings/audit?action=auth_denied';

export function isRoutineAuditEntry(entry: Pick<AuditLogEntry, 'action' | 'success'>): boolean {
  return entry.success !== false && ROUTINE_AUDIT_ACTIONS.has((entry.action || '').toLowerCase());
}

export function isAuthDeniedEntry(entry: Pick<AuditLogEntry, 'action'>): boolean {
  return (entry.action || '').toLowerCase() === 'auth_denied';
}

export function isAuthDeniedSummaryEntry(entry: Pick<AuditLogEntry, 'id' | 'action'>): boolean {
  return entry.id === AUTH_DENIED_SUMMARY_ID && isAuthDeniedEntry(entry);
}

/**
 * The first `limit` meaningful entries, newest first (input order kept).
 *
 * UI-021: collapse `auth_denied` bursts into at most ONE summary row
 * (e.g. "46 blocked requests") anchored at the newest denial's position so
 * denied requests stay visible without burying real configuration changes.
 */
export function meaningfulAuditEntries(entries: AuditLogEntry[], limit: number): AuditLogEntry[] {
  const cap = Math.max(0, limit);
  if (cap === 0) return [];

  let deniedCount = 0;
  for (const entry of entries) {
    if (!isRoutineAuditEntry(entry) && isAuthDeniedEntry(entry)) {
      deniedCount += 1;
    }
  }

  const collapsed: AuditLogEntry[] = [];
  let emittedDenied = false;

  for (const entry of entries) {
    if (isRoutineAuditEntry(entry)) continue;
    if (isAuthDeniedEntry(entry)) {
      if (emittedDenied) continue;
      emittedDenied = true;
      const label = `${deniedCount} blocked ${deniedCount === 1 ? 'request' : 'requests'}`;
      collapsed.push({
        ...entry,
        id: AUTH_DENIED_SUMMARY_ID,
        action: 'auth_denied',
        success: false,
        user_id: undefined,
        user_name: undefined,
        api_key_id: undefined,
        api_key_name: undefined,
        resource_type: 'audit_log',
        resource_name: label,
        message: label,
        details: { ...(entry.details ?? {}), collapsed_count: deniedCount },
      });
      continue;
    }
    collapsed.push(entry);
  }

  return collapsed.slice(0, cap);
}

/**
 * Who acted, as the audit trail shows it. An API-key action names the key
 * and its owner ("alice via key ci-bot"); `user_name` is the owning user
 * the server resolved for the key (NAN-3031).
 */
export function auditActorLabel(
  log: Pick<AuditLogEntry, 'user_name' | 'user_id' | 'api_key_name' | 'api_key_id'>,
): string {
  const owner = log.user_name || log.user_id;
  const key = log.api_key_name || log.api_key_id;
  if (key) return owner ? `${owner} via key ${key}` : `API key ${key}`;
  return owner || 'system';
}

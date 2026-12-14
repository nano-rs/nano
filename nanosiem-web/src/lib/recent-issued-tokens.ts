// SPDX-License-Identifier: AGPL-3.0-or-later

import type { IssuedCredential } from './ingest-credential-issuance';

/**
 * Tab-memory store for freshly issued ingest tokens (15-minute TTL).
 *
 * Keeps a newly minted plaintext token in JS heap memory only (never in
 * `localStorage`, URLs, React Query caches, or the server) so an accidental
 * mouse-Back navigation or panel collapse doesn't strand the operator before
 * they finish pasting the key into their log forwarder.
 *
 * Cleared automatically on tab close, after TTL expiry, or immediately when
 * the operator clicks "Forget key".
 */
export interface RecentIssuedToken extends IssuedCredential {
  copied: boolean;
  hidden: boolean;
  issuedAt: string;
  expiresAtMs: number;
}

const RECENT_TOKEN_TTL_MS = 15 * 60 * 1000;
const store = new Map<string, RecentIssuedToken[]>();

function prune(logSourceId: string, nowMs = Date.now()): RecentIssuedToken[] {
  const existing = store.get(logSourceId);
  if (!existing) return [];
  const alive = existing.filter((entry) => entry.expiresAtMs > nowMs);
  if (alive.length === 0) {
    store.delete(logSourceId);
  } else if (alive.length !== existing.length) {
    store.set(logSourceId, alive);
  }
  return alive;
}

export function rememberIssuedToken(
  logSourceId: string,
  credential: IssuedCredential,
  opts?: { issuedAt?: string; copied?: boolean; hidden?: boolean; ttlMs?: number },
): RecentIssuedToken {
  const nowMs = Date.now();
  const entry: RecentIssuedToken = {
    ...credential,
    copied: opts?.copied ?? false,
    hidden: opts?.hidden ?? false,
    issuedAt: opts?.issuedAt ?? new Date(nowMs).toISOString(),
    expiresAtMs: nowMs + (opts?.ttlMs ?? RECENT_TOKEN_TTL_MS),
  };
  const current = prune(logSourceId, nowMs).filter((e) => e.requestId !== entry.requestId);
  store.set(logSourceId, [entry, ...current]);
  return entry;
}

export function getRecentIssuedTokens(logSourceId: string): RecentIssuedToken[] {
  return prune(logSourceId).map((e) => ({ ...e }));
}

export function markRecentTokenCopied(logSourceId: string, requestId: string): void {
  const current = prune(logSourceId);
  if (current.length === 0) return;
  store.set(
    logSourceId,
    current.map((e) => (e.requestId === requestId ? { ...e, copied: true } : e)),
  );
}

export function setRecentTokenHidden(
  logSourceId: string,
  requestId: string,
  hidden: boolean,
): void {
  const current = prune(logSourceId);
  if (current.length === 0) return;
  store.set(
    logSourceId,
    current.map((e) => (e.requestId === requestId ? { ...e, hidden } : e)),
  );
}

export function forgetRecentToken(logSourceId: string, requestId: string): void {
  const current = prune(logSourceId).filter((e) => e.requestId !== requestId);
  if (current.length === 0) store.delete(logSourceId);
  else store.set(logSourceId, current);
}

export function clearRecentIssuedTokens(): void {
  store.clear();
}

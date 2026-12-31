// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Module-level caches that hold one user's data and outlive a logout, because
 * signing out does not reload the app. `SessionQueryCacheGuard` runs every hook
 * when the signed-in user goes away or changes (NAN-6321).
 */
const hooks = new Set<() => void>();

export function registerSessionCleanup(hook: () => void): () => void {
  hooks.add(hook);
  return () => hooks.delete(hook);
}

export function runSessionCleanup(): void {
  for (const hook of hooks) hook();
}

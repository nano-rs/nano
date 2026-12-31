// SPDX-License-Identifier: AGPL-3.0-or-later

import { getEnclaveBasePath } from '@/lib/enclave-isolation';

/**
 * Assemble the full shareable one-time invite URL for the active deployment
 * origin and optional `/t/<slug>` enclave base path without double slashes.
 */
export function buildInviteUrl(inviteToken: string, invitePath?: string): string {
  const origin = typeof window !== 'undefined' ? window.location.origin : '';
  const base = getEnclaveBasePath().replace(/\/+$/, '');
  if (invitePath && invitePath.startsWith('/')) {
    const normalizedPath = invitePath.replace(/^\/{2,}/, '/');
    if (!base || normalizedPath.startsWith(`${base}/`)) {
      return `${origin}${normalizedPath}`;
    }
    return `${origin}${base}${normalizedPath}`;
  }
  return `${origin}${base}/invite#token=${encodeURIComponent(inviteToken)}`;
}

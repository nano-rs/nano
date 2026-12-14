// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Links into the case inbox (NAN-1070: `/cases` redirects to `/inbox`, whose
 * tabs are selected with `?tab=`). Home cards and widgets link here directly
 * so they land on the right tab instead of the default one.
 */
export const INBOX_LINKS = {
  /** Cases assigned to me. */
  mine: '/inbox?tab=mine',
  /** Unassigned / pending triage queue. */
  triage: '/inbox?tab=triage',
  /** Open and in-progress work. */
  active: '/inbox?tab=active',
} as const;

/**
 * Map a legacy `/cases` query string to its inbox tab: `filter=my` → Mine,
 * any `status=` filter → Active, anything else → the inbox default.
 */
export function inboxPathForLegacyCases(search: string): string {
  const params = new URLSearchParams(search);
  if (params.get('filter') === 'my') return INBOX_LINKS.mine;
  if (params.has('status')) return INBOX_LINKS.active;
  return '/inbox';
}

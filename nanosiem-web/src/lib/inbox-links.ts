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

const VALID_LEGACY_TABS = new Set([
  'active',
  'mine',
  'pending',
  'triage',
  'closed',
  'resolved',
  'all',
]);

/**
 * Map a legacy `/cases` query string to its inbox path: `filter=my` → Mine,
 * any `status=` filter → Active, preserving valid `tab=`, non-empty `q=`,
 * non-default `sort=` (`sla` / `priority`), and `page=` (> 1).
 */
export function inboxPathForLegacyCases(search: string): string {
  const params = new URLSearchParams(search);
  const out = new URLSearchParams();
  if (params.get('filter') === 'my') {
    out.set('tab', 'mine');
  } else if (params.has('status')) {
    out.set('tab', 'active');
  } else {
    const rawTab = params.get('tab')?.trim().toLowerCase();
    if (rawTab && VALID_LEGACY_TABS.has(rawTab)) {
      out.set('tab', rawTab);
    }
  }

  const rawQ = params.get('q');
  if (rawQ && rawQ.trim().length > 0) {
    out.set('q', rawQ);
  }

  const rawSort = params.get('sort')?.trim().toLowerCase();
  if (rawSort === 'sla') out.set('sort', 'sla');
  else if (rawSort === 'priority' || rawSort === 'severity') out.set('sort', 'priority');

  const rawPage = params.get('page')?.trim();
  if (rawPage && /^\d+$/.test(rawPage)) {
    const parsedPage = Number.parseInt(rawPage, 10);
    if (Number.isSafeInteger(parsedPage) && parsedPage > 1) {
      out.set('page', String(parsedPage));
    }
  }

  const qs = out.toString();
  return qs ? `/inbox?${qs}` : '/inbox';
}

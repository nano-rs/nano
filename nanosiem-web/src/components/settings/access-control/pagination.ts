// SPDX-License-Identifier: AGPL-3.0-or-later

import { api, type SessionInfo, type UserDetail } from '@/lib/api';

/** Backend Pagination::resolved_capped(50, 100) max page size for /api/users & /api/sessions. */
export const ACCESS_PAGE_SIZE = 100;
const MAX_PAGES = 100;

/**
 * Page through a limit/offset list endpoint until all rows up to `total` are
 * fetched (deduplicating by `id` in case rows shift between pages).
 */
export async function fetchAllPaginated<T extends { id: string }>(
  fetchPage: (params: { limit: number; offset: number }) => Promise<{ items: T[]; total?: number }>,
  pageSize = ACCESS_PAGE_SIZE,
): Promise<{ items: T[]; total: number; truncated: boolean }> {
  const seen = new Set<string>();
  const collected: T[] = [];
  let offset = 0;
  let total = 0;

  for (let page = 0; page < MAX_PAGES; page++) {
    const res = await fetchPage({ limit: pageSize, offset });
    const batch = res.items ?? [];
    total = typeof res.total === 'number' && Number.isFinite(res.total) ? res.total : batch.length;

    let added = 0;
    for (const item of batch) {
      if (!seen.has(item.id)) {
        seen.add(item.id);
        collected.push(item);
        added++;
      }
    }

    if (batch.length === 0 || added === 0 || collected.length >= total) {
      return {
        items: collected,
        total: Math.max(total, collected.length),
        truncated: collected.length < total,
      };
    }

    offset += batch.length;
  }

  return {
    items: collected,
    total: Math.max(total, collected.length),
    truncated: collected.length < total,
  };
}

export async function fetchAllUsers(): Promise<{ users: UserDetail[]; total: number; truncated: boolean }> {
  const { items, total, truncated } = await fetchAllPaginated<UserDetail>(async (params) => {
    const res = await api.listUsers(params);
    return { items: res.users, total: res.total };
  });
  return { users: items, total, truncated };
}

export async function fetchAllSessions(): Promise<{ sessions: SessionInfo[]; total: number; truncated: boolean }> {
  const { items, total, truncated } = await fetchAllPaginated<SessionInfo>(async (params) => {
    const res = await api.listAllSessions(params);
    return { items: res.sessions, total: res.total };
  });
  return { sessions: items, total, truncated };
}

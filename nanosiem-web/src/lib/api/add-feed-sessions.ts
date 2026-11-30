// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * NAN-6112: saved Add Feed progress ("pick up where you left off").
 *
 * One saved session per user per unfinished Add Feed wizard. Before a draft
 * log source exists it stands alone; after, it is attached to the draft and
 * goes away with it. The server strips secret-looking keys, and the wizard
 * never sends tokens in the first place.
 */

export type AddFeedStage = 'source' | 'details' | 'transport' | 'connect' | 'parse' | 'review';

export interface AddFeedSessionSummary {
  id: string;
  user_id: string;
  /** Owner's display name (shown in the admin list). */
  user_name?: string | null;
  log_source_id?: string | null;
  step: AddFeedStage;
  title: string;
  revision: number;
  created_at: string;
  updated_at: string;
  log_source_name?: string | null;
  /** `draft` or `active` for the attached source. */
  log_source_lifecycle_status?: string | null;
}

export interface AddFeedSession extends Omit<AddFeedSessionSummary, 'user_name'> {
  /** The wizard's own saved state. */
  state: Record<string, unknown>;
}

export interface AddFeedSessionList {
  sessions: AddFeedSessionSummary[];
  /** The caller may list everyone's sessions and discard others'. */
  can_manage_all: boolean;
}

export interface SaveAddFeedSessionRequest {
  log_source_id?: string | null;
  step: AddFeedStage;
  title: string;
  state: Record<string, unknown>;
  /** The revision this tab last saw (lets the server flag a race). */
  base_revision?: number | null;
}

export interface SaveAddFeedSessionResponse {
  id: string;
  revision: number;
  updated_at: string;
  log_source_id?: string | null;
  /** Another tab or device saved since `base_revision`; this save replaced it. */
  conflict: boolean;
  stripped_keys: string[];
}

export const ADD_FEED_SESSIONS_QUERY_KEY = ['add-feed-sessions'] as const;

const BASE = '/api/log-sources/add-feed-sessions';

export class AddFeedSessionsApi {
  constructor(private request: <T>(endpoint: string, options?: RequestInit) => Promise<T>) {}

  list(options: { scope?: 'mine' | 'all'; logSourceId?: string } = {}): Promise<AddFeedSessionList> {
    const params = new URLSearchParams();
    if (options.scope) params.set('scope', options.scope);
    if (options.logSourceId) params.set('log_source_id', options.logSourceId);
    const query = params.toString();
    return this.request<AddFeedSessionList>(query ? `${BASE}?${query}` : BASE);
  }

  get(id: string): Promise<AddFeedSession> {
    return this.request<AddFeedSession>(`${BASE}/${encodeURIComponent(id)}`);
  }

  /** `keepalive` lets a save started as the tab closes finish (small bodies only). */
  save(id: string, body: SaveAddFeedSessionRequest, options?: { keepalive?: boolean }): Promise<SaveAddFeedSessionResponse> {
    return this.request<SaveAddFeedSessionResponse>(`${BASE}/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(body),
      ...(options?.keepalive ? { keepalive: true } : {}),
    });
  }

  discard(id: string): Promise<AddFeedSessionSummary> {
    return this.request<AddFeedSessionSummary>(`${BASE}/${encodeURIComponent(id)}`, { method: 'DELETE' });
  }
}

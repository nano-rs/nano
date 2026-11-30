// SPDX-License-Identifier: AGPL-3.0-or-later

/** NAN-6112: links back into a saved Add Feed session, and the user's own sessions. */
import { useQuery } from '@tanstack/react-query';
import { useAuth } from '@/contexts/AuthContext';
import { ADD_DATA_PATH } from '@/lib/add-data-sources';
import { SESSION_PARAM, STAGE_HINT_PARAM } from '@/lib/add-feed-session';
import { ADD_FEED_SESSIONS_QUERY_KEY, type AddFeedSessionSummary } from '@/lib/api/add-feed-sessions';
import { addFeedSessionsApi } from './use-add-feed-autosave';

/**
 * The Add Feed address that resumes `session`. With a draft it carries the
 * saved step as `stage_hint`: the route's permission gate reads it, so a user
 * who may edit (not create) sources can still resume their own Parse / Review
 * work. It is a hint, not `stage`, so the server's newer snapshot always wins
 * over a stale list (NAN-6118).
 */
export function resumeHref(session: Pick<AddFeedSessionSummary, 'id' | 'log_source_id' | 'step'>): string {
  const params = new URLSearchParams({ [SESSION_PARAM]: session.id });
  if (session.log_source_id) {
    params.set('source_id', session.log_source_id);
    params.set(STAGE_HINT_PARAM, session.step);
  }
  return `${ADD_DATA_PATH}?${params.toString()}`;
}

/** Who may do what with their own saved setups (mirrors the API's checks). */
export function addFeedSessionAbilities(hasPermission: (permission: string) => boolean) {
  const view = hasPermission('log_sources:view');
  return {
    /** An early setup (no draft yet) finishes by creating a source. */
    canFinishEarly: view && hasPermission('log_sources:create'),
    /** Discarding your own needs create or edit; admins (delete) may discard any. */
    canDiscardOwn: view && (hasPermission('log_sources:create') || hasPermission('log_sources:edit') || hasPermission('log_sources:delete')),
  };
}

/** The caller's own saved sessions (shared with the table's "Finish setup"). */
export function useMyAddFeedSessions() {
  const { hasPermission, user } = useAuth();
  const sessions = addFeedSessionsApi();
  return useQuery({
    queryKey: [...ADD_FEED_SESSIONS_QUERY_KEY, 'mine', user?.id ?? ''],
    queryFn: () => sessions!.list(),
    enabled: !!sessions && hasPermission('log_sources:view'),
    staleTime: 30_000,
    retry: 1,
  });
}


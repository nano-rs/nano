// SPDX-License-Identifier: AGPL-3.0-or-later

import { useCallback, useEffect, useState } from 'react';
import { api } from '@/lib/api';
import type { AlertAssignee } from '@/lib/api/types';

export interface AlertAssigneesState {
  users: AlertAssignee[];
  loading: boolean;
  /** Set when the last load failed (403 / 500 / network). */
  error: string | null;
  retry: () => void;
}

/**
 * The assign picker's users, from `GET /api/alerts/assignees` (needs only
 * `alerts:assign`, not `users:view`). Loads lazily the first time `open`
 * turns true; a failure is reported, never left as an endless "Loading…".
 */
export function useAlertAssignees(open: boolean): AlertAssigneesState {
  const [users, setUsers] = useState<AlertAssignee[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    if (!open || loaded) return;
    let cancelled = false;
    setLoading(true);
    setError(null);
    api
      .listAlertAssignees()
      .then((res) => {
        if (cancelled) return;
        setUsers(Array.isArray(res) ? res : []);
        setLoaded(true);
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        setError(err instanceof Error ? err.message : 'Could not load users');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [open, loaded, attempt]);

  const retry = useCallback(() => {
    setLoaded(false);
    setAttempt((n) => n + 1);
  }, []);

  return { users, loading, error, retry };
}

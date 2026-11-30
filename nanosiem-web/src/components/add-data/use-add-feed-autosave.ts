// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * NAN-6112: autosave for the Add Feed wizard.
 *
 * Saves at once when the step changes and after a short pause while typing.
 * One save runs at a time; changes made during a save go out right after it.
 * Last write wins across tabs: the server says when another tab saved in
 * between, and the indicator tells the user.
 *
 * Nothing is sent until the user changes something: when saving turns on
 * (after a restore, or on a fresh page) the snapshot on screen is taken as
 * already saved. Opening a saved setup in a second tab therefore never
 * overwrites the first tab's work by itself.
 */
import { useCallback, useEffect, useRef, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { api } from '@/lib/api';
import { ADD_FEED_SESSIONS_QUERY_KEY, type AddFeedSessionsApi } from '@/lib/api/add-feed-sessions';
import {
  AUTOSAVE_DEBOUNCE_MS,
  STEP_STAGE,
  forgetLocalSamples,
  newSessionId,
  snapshotForServer,
  snapshotIsEmpty,
  snapshotTitle,
  type AddFeedSnapshot,
} from '@/lib/add-feed-session';

export type AutosaveStatus = 'idle' | 'saving' | 'saved' | 'error' | 'conflict' | 'source_gone';

/** 409 codes from the server (see add_feed_sessions.rs). */
export const SOURCE_DELETED = 'SOURCE_DELETED';
export const SOURCE_PUBLISHED = 'SOURCE_PUBLISHED';

/** Bodies up to this size go out with `keepalive`, so a save started as the tab closes still lands. */
const KEEPALIVE_MAX_BYTES = 60 * 1024;

/** The sessions API, or null when this build or test has none. */
export function addFeedSessionsApi(): AddFeedSessionsApi | null {
  try {
    const sessions = (api as unknown as { addFeedSessions?: AddFeedSessionsApi }).addFeedSessions;
    return sessions && typeof sessions.list === 'function' ? sessions : null;
  } catch {
    return null;
  }
}

export function useAddFeedAutosave({
  enabled,
  snapshot,
  sessionId,
  onSessionId,
  initialRevision,
  restoreKey,
}: {
  /** Saving is allowed (restore finished, permission held, API present). */
  enabled: boolean;
  snapshot: AddFeedSnapshot;
  sessionId: string | null;
  /** A new session id was chosen on the first save. */
  onSessionId: (id: string) => void;
  /** The revision a restored session was read at. */
  initialRevision: number | null;
  /** Bumped each time a saved session is put back on screen. */
  restoreKey: number;
}) {
  const queryClient = useQueryClient();
  const [status, setStatus] = useState<AutosaveStatus>('idle');
  const [savedAt, setSavedAt] = useState<string | null>(null);
  const sessionIdRef = useRef(sessionId);
  sessionIdRef.current = sessionId;
  const revisionRef = useRef<number | null>(initialRevision);
  const lastSavedRef = useRef<string | null>(null);
  const lastStepRef = useRef(snapshot.activeStep);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const inFlightRef = useRef<Promise<void> | null>(null);
  const pendingRef = useRef<AddFeedSnapshot | null>(null);
  const stoppedRef = useRef(false);
  const latestRef = useRef(snapshot);
  latestRef.current = snapshot;
  const mountedRef = useRef(true);
  const baselineKeyRef = useRef<number | null>(null);

  useEffect(() => {
    if (initialRevision !== null) revisionRef.current = initialRevision;
  }, [initialRevision]);

  const invalidateLists = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: ADD_FEED_SESSIONS_QUERY_KEY });
  }, [queryClient]);

  /** Stop saving and delete the saved session (Start over, finished, or published elsewhere). */
  const discard = useCallback(async (): Promise<void> => {
    stoppedRef.current = true;
    if (timerRef.current) {
      clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    if (inFlightRef.current) {
      try {
        await inFlightRef.current;
      } catch {
        /* handled in runSave */
      }
    }
    const id = sessionIdRef.current;
    const sessions = addFeedSessionsApi();
    if (id && sessions) {
      try {
        await sessions.discard(id);
      } catch {
        /* already gone is fine */
      }
      forgetLocalSamples(id);
    }
    invalidateLists();
  }, [invalidateLists]);

  const runSave = useCallback(
    async (snap: AddFeedSnapshot, keepalive = false): Promise<void> => {
      const sessions = addFeedSessionsApi();
      if (!sessions || stoppedRef.current) return;
      const body = JSON.stringify(snap);
      if (body === lastSavedRef.current) return;
      let id = sessionIdRef.current;
      if (!id) {
        id = newSessionId();
        sessionIdRef.current = id;
        onSessionId(id);
        invalidateLists();
      }
      if (mountedRef.current) setStatus('saving');
      try {
        const state = snapshotForServer(snap, id);
        const request = {
          log_source_id: snap.draftId,
          step: STEP_STAGE[snap.activeStep] ?? 'source',
          title: snapshotTitle(snap),
          state: state as unknown as Record<string, unknown>,
          base_revision: revisionRef.current,
        };
        const small = keepalive && JSON.stringify(request).length <= KEEPALIVE_MAX_BYTES;
        const result = await sessions.save(id, request, small ? { keepalive: true } : undefined);
        lastSavedRef.current = body;
        revisionRef.current = result.revision;
        if (!mountedRef.current) return;
        setSavedAt(result.updated_at);
        setStatus(result.conflict ? 'conflict' : 'saved');
      } catch (err) {
        const code = (err as { code?: string } | null)?.code;
        if (code === SOURCE_PUBLISHED) {
          // Published: the setup is finished, so there is nothing to resume.
          void discard();
          if (mountedRef.current) setStatus('idle');
          return;
        }
        if (!mountedRef.current) return;
        if (code === SOURCE_DELETED || (err as { status?: number } | null)?.status === 409) {
          stoppedRef.current = true;
          setStatus('source_gone');
          return;
        }
        setStatus('error');
      }
    },
    [discard, invalidateLists, onSessionId],
  );

  /** Save `snap` now, or right after the save in flight. */
  const queueSave = useCallback(
    (snap: AddFeedSnapshot, keepalive = false): Promise<void> => {
      if (inFlightRef.current) {
        pendingRef.current = snap;
        return inFlightRef.current;
      }
      const run = (async () => {
        let next: AddFeedSnapshot | null = snap;
        let first = true;
        while (next) {
          pendingRef.current = null;
          await runSave(next, keepalive && first);
          first = false;
          next = pendingRef.current;
        }
      })().finally(() => {
        inFlightRef.current = null;
      });
      inFlightRef.current = run;
      return run;
    },
    [runSave],
  );

  useEffect(() => {
    if (!enabled) return;
    if (baselineKeyRef.current !== restoreKey) {
      // Saving turned on for the first time, or a saved session was just put
      // back on screen: what is shown is what is saved. The first real
      // change goes out; restoring alone never writes.
      baselineKeyRef.current = restoreKey;
      lastSavedRef.current = JSON.stringify(snapshot);
      lastStepRef.current = snapshot.activeStep;
      return;
    }
    if (stoppedRef.current || snapshotIsEmpty(snapshot)) return;
    const stepChanged = snapshot.activeStep !== lastStepRef.current;
    lastStepRef.current = snapshot.activeStep;
    if (timerRef.current) clearTimeout(timerRef.current);
    if (stepChanged) {
      timerRef.current = null;
      void queueSave(snapshot);
      return;
    }
    timerRef.current = setTimeout(() => {
      timerRef.current = null;
      void queueSave(latestRef.current);
    }, AUTOSAVE_DEBOUNCE_MS);
    return () => {
      if (timerRef.current) clearTimeout(timerRef.current);
    };
  }, [enabled, queueSave, restoreKey, snapshot]);

  // Leaving the page (in-app navigation or tab close): send what is pending.
  const enabledRef = useRef(enabled);
  enabledRef.current = enabled;
  useEffect(() => {
    mountedRef.current = true;
    const flush = (keepalive: boolean) => {
      if (!enabledRef.current || stoppedRef.current || snapshotIsEmpty(latestRef.current)) return;
      if (JSON.stringify(latestRef.current) === lastSavedRef.current) return;
      if (timerRef.current) {
        clearTimeout(timerRef.current);
        timerRef.current = null;
      }
      void queueSave(latestRef.current, keepalive);
    };
    const onPageHide = () => flush(true);
    window.addEventListener('pagehide', onPageHide);
    return () => {
      window.removeEventListener('pagehide', onPageHide);
      mountedRef.current = false;
      flush(false);
    };
  }, [queueSave]);

  /** True while a change on screen is not saved yet (debounce or save in flight). */
  const hasUnsavedChanges = useCallback((): boolean => {
    if (!enabledRef.current || stoppedRef.current) return false;
    if (snapshotIsEmpty(latestRef.current)) return false;
    return inFlightRef.current !== null || JSON.stringify(latestRef.current) !== lastSavedRef.current;
  }, []);

  return { status, savedAt, discard, hasUnsavedChanges };
}

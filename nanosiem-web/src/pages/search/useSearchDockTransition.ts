// SPDX-License-Identifier: AGPL-3.0-or-later

import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import type { RefObject } from 'react';
import type { SearchHistoryEntry } from '@/hooks/useSearchHistory';

export const DOCK_DURATION_MS = 460;
export const DOCK_EASING = 'cubic-bezier(0.22, 0.9, 0.24, 1)';
export const RESULTS_ENTER_DURATION_MS = 360;
export const MAX_IDLE_RECENT_QUERIES = 3;

export type SearchStage = 'idle' | 'running' | 'results';

export interface ExitingIdleGeometry {
  top: number;
  left: number;
  width: number;
}

interface BarRectSnapshot {
  top: number;
  left: number;
  width: number;
  height: number;
}

export function prefersReducedMotion(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
    return false;
  }
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

export interface SelectIdleRecentQueriesOptions {
  limit?: number;
  allowSql?: boolean;
}

/**
 * Select up to `limit` unique, non-empty recent search queries for the idle
 * chips row, preserving most-recent-first order. Excludes SQL entries when
 * `allowSql` is `false`.
 */
export function selectIdleRecentQueries(
  history: readonly SearchHistoryEntry[],
  options: number | SelectIdleRecentQueriesOptions = MAX_IDLE_RECENT_QUERIES,
): SearchHistoryEntry[] {
  const limit =
    typeof options === 'number' ? options : (options.limit ?? MAX_IDLE_RECENT_QUERIES);
  const allowSql = typeof options === 'number' ? true : (options.allowSql ?? true);
  const seen = new Set<string>();
  const out: SearchHistoryEntry[] = [];
  for (const entry of history) {
    if (!allowSql && entry.queryMode === 'sql') continue;
    const trimmed = entry.query?.trim();
    if (!trimmed) continue;
    if (seen.has(trimmed)) continue;
    seen.add(trimmed);
    out.push({ ...entry, query: trimmed });
    if (out.length >= limit) break;
  }
  return out;
}

export function computeSearchStage(opts: {
  docked: boolean;
  isSearching: boolean;
  aiLoading: boolean;
  hasAsyncJob: boolean;
  isDockTransitioning: boolean;
}): SearchStage {
  if (!opts.docked) return 'idle';
  if (opts.isSearching || opts.aiLoading || opts.hasAsyncJob || opts.isDockTransitioning) {
    return 'running';
  }
  return 'results';
}

export interface UseSearchDockTransitionOptions {
  initialDocked: boolean;
  pageRef: RefObject<HTMLDivElement | null>;
  barRef: RefObject<HTMLDivElement | null>;
  idleStartRef: RefObject<HTMLDivElement | null>;
}

export interface UseSearchDockTransitionResult {
  docked: boolean;
  isDockTransitioning: boolean;
  resultsEntering: boolean;
  exitingIdleGeometry: ExitingIdleGeometry | null;
  dock: (opts?: { animate?: boolean }) => void;
  resetToIdle: () => void;
}

/**
 * Drives the single-element centered-to-docked search bar FLIP transition
 * (NAN-6454).
 *
 * Captures the bar's pre-dock bounding box right before flipping `docked` to
 * `true`, then in `useLayoutEffect` (before paint) animates the exact same DOM
 * node from its centered offset back to its docked layout position using WAAPI
 * (`transform: translate3d(...)` + `maxWidth`, `fill: 'none'`) so focus,
 * selection, undo history, CodeMirror state, and `position: sticky` remain
 * completely intact.
 */
export function useSearchDockTransition({
  initialDocked,
  pageRef,
  barRef,
  idleStartRef,
}: UseSearchDockTransitionOptions): UseSearchDockTransitionResult {
  const [docked, setDocked] = useState(initialDocked);
  const dockedRef = useRef(initialDocked);
  dockedRef.current = docked;

  const [isDockTransitioning, setIsDockTransitioning] = useState(false);
  const [resultsEntering, setResultsEntering] = useState(false);
  const [exitingIdleGeometry, setExitingIdleGeometry] = useState<ExitingIdleGeometry | null>(null);

  const pendingFlipRef = useRef<BarRectSnapshot | null>(null);
  const activeBarAnimRef = useRef<Animation | null>(null);
  const dockTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const enterTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const cleanupFallbackRef = useRef<(() => void) | null>(null);

  const clearBarInlineStyles = useCallback(() => {
    const bar = barRef.current;
    if (!bar) return;
    bar.style.transition = '';
    bar.style.transform = '';
    bar.style.maxWidth = '';
  }, [barRef]);

  const cancelActiveTransition = useCallback(() => {
    if (dockTimerRef.current) {
      clearTimeout(dockTimerRef.current);
      dockTimerRef.current = null;
    }
    if (enterTimerRef.current) {
      clearTimeout(enterTimerRef.current);
      enterTimerRef.current = null;
    }
    if (cleanupFallbackRef.current) {
      cleanupFallbackRef.current();
      cleanupFallbackRef.current = null;
    }
    if (activeBarAnimRef.current) {
      const anim = activeBarAnimRef.current;
      activeBarAnimRef.current = null;
      anim.onfinish = null;
      anim.oncancel = null;
      try {
        anim.cancel();
      } catch {
        // Ignore already-finished animation cancellation errors
      }
    }
    clearBarInlineStyles();
  }, [clearBarInlineStyles]);

  useEffect(() => () => cancelActiveTransition(), [cancelActiveTransition]);

  const dock = useCallback((opts?: { animate?: boolean }) => {
    if (dockedRef.current) return;
    const shouldAnimate = (opts?.animate ?? true) && !prefersReducedMotion();

    if (shouldAnimate && barRef.current) {
      const barRect = barRef.current.getBoundingClientRect();
      if (barRect.width > 0 && barRect.height > 0) {
        pendingFlipRef.current = {
          top: barRect.top,
          left: barRect.left,
          width: barRect.width,
          height: barRect.height,
        };
        if (idleStartRef.current && pageRef.current) {
          const idleRect = idleStartRef.current.getBoundingClientRect();
          const pageRect = pageRef.current.getBoundingClientRect();
          if (idleRect.width > 0 && idleRect.height > 0) {
            setExitingIdleGeometry({
              top: idleRect.top - pageRect.top,
              left: idleRect.left - pageRect.left,
              width: idleRect.width,
            });
          }
        }
        setIsDockTransitioning(true);
      }
    }

    dockedRef.current = true;
    setDocked(true);
  }, [barRef, idleStartRef, pageRef]);

  const resetToIdle = useCallback(() => {
    cancelActiveTransition();
    pendingFlipRef.current = null;
    dockedRef.current = false;
    setDocked(false);
    setIsDockTransitioning(false);
    setExitingIdleGeometry(null);
    setResultsEntering(false);
  }, [cancelActiveTransition]);

  useLayoutEffect(() => {
    if (!docked) return;
    const prev = pendingFlipRef.current;
    pendingFlipRef.current = null;
    if (!prev) return;

    const bar = barRef.current;
    if (!bar || prefersReducedMotion()) {
      setIsDockTransitioning(false);
      setExitingIdleGeometry(null);
      return;
    }

    const next = bar.getBoundingClientRect();
    const deltaY = prev.top - next.top;
    const deltaX = (prev.left + prev.width / 2) - (next.left + next.width / 2);
    const widthDelta = Math.abs(next.width - prev.width);

    // Guard against zero/negligible displacement (short viewport already at top, or headless/jsdom).
    if (Math.abs(deltaY) < 1 && Math.abs(deltaX) < 1 && widthDelta < 1) {
      setIsDockTransitioning(false);
      setExitingIdleGeometry(null);
      return;
    }

    let finished = false;
    const finish = () => {
      if (finished) return;
      finished = true;
      if (dockTimerRef.current) {
        clearTimeout(dockTimerRef.current);
        dockTimerRef.current = null;
      }
      if (cleanupFallbackRef.current) {
        cleanupFallbackRef.current();
        cleanupFallbackRef.current = null;
      }
      if (activeBarAnimRef.current) {
        activeBarAnimRef.current.onfinish = null;
        activeBarAnimRef.current.oncancel = null;
        activeBarAnimRef.current = null;
      }
      clearBarInlineStyles();
      setIsDockTransitioning(false);
      setExitingIdleGeometry(null);
      setResultsEntering(true);
      if (enterTimerRef.current) clearTimeout(enterTimerRef.current);
      enterTimerRef.current = setTimeout(() => {
        enterTimerRef.current = null;
        setResultsEntering(false);
      }, RESULTS_ENTER_DURATION_MS + 40);
    };

    // Failsafe timer in case animation events never fire (e.g. background tab).
    dockTimerRef.current = setTimeout(finish, DOCK_DURATION_MS + 60);

    if (typeof bar.animate === 'function') {
      const anim = bar.animate(
        [
          {
            transform: `translate3d(${deltaX}px, ${deltaY}px, 0)`,
            maxWidth: `${prev.width}px`,
          },
          {
            transform: 'translate3d(0, 0, 0)',
            maxWidth: `${next.width}px`,
          },
        ],
        {
          duration: DOCK_DURATION_MS,
          easing: DOCK_EASING,
          fill: 'none',
        },
      );
      activeBarAnimRef.current = anim;
      anim.onfinish = finish;
      anim.oncancel = finish;
    } else {
      bar.style.transition = 'none';
      bar.style.maxWidth = `${prev.width}px`;
      bar.style.transform = `translate3d(${deltaX}px, ${deltaY}px, 0)`;
      // Force layout flush so the transition starts from the inverted coordinates.
      void bar.offsetHeight;
      bar.style.transition = `transform ${DOCK_DURATION_MS}ms ${DOCK_EASING}, max-width ${DOCK_DURATION_MS}ms ${DOCK_EASING}`;
      bar.style.maxWidth = `${next.width}px`;
      bar.style.transform = 'translate3d(0, 0, 0)';
      const onEnd = (event: TransitionEvent) => {
        if (
          event.target === bar &&
          (event.propertyName === 'transform' || event.propertyName === 'max-width')
        ) {
          finish();
        }
      };
      bar.addEventListener('transitionend', onEnd);
      cleanupFallbackRef.current = () => {
        bar.removeEventListener('transitionend', onEnd);
      };
    }
  }, [docked, barRef, clearBarInlineStyles]);

  return {
    docked,
    isDockTransitioning,
    resultsEntering,
    exitingIdleGeometry,
    dock,
    resetToIdle,
  };
}

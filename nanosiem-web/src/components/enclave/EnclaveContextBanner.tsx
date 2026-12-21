// SPDX-License-Identifier: AGPL-3.0-or-later

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ArrowLeft, ChevronDown } from 'lucide-react';
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover';
import { clearAccessToken, getAccessToken } from '@/lib/auth-token';
import {
  broadcastEnclaveSessionEnded,
  getEnclaveSessionContext,
  getEnclaveSlug,
  loadEnclaveBannerContext,
  markEnclaveSessionEnded,
  navigateAcrossEnclaveBoundary,
  persistEnclaveBannerContext,
  resolveEnclaveUrl,
  saveMsspEndIntent,
  saveMsspExtendIntent,
  setEnclaveSessionContext,
  subscribeEnclaveSessionContext,
  subscribeEnclaveSessionEnded,
  type EnclaveSessionContext,
} from '@/lib/enclave-isolation';
import { sessionCredentials } from '@/lib/session-credentials';
import { clearSessionPresenceCookie } from '@/lib/session-presence';
import { cn } from '@/lib/utils';

export interface EnclaveContextBannerProps {
  /** Optional explicit session override (primarily for tests/storybooks). */
  session?: EnclaveSessionContext | null;
  /** Optional navigation callback override for tests. */
  onReturnToCommandPlane?: (targetPath: string) => void;
  /** Optional fetch implementation override for tests. */
  fetchImpl?: typeof fetch;
}

const LOW_TIME_THRESHOLD_SECS = 600; // 10 minutes
const ONE_MIN_THRESHOLD_SECS = 60;
const LIVENESS_POLL_INTERVAL_MS = 60_000;

function humanizeSlug(slug: string): string {
  return slug
    .split(/[-_]+/)
    .filter((part) => part.length > 0)
    .map((part) => part[0].toUpperCase() + part.slice(1))
    .join(' ');
}

function getCustomerInitials(displayName: string): string {
  const cleaned = displayName.trim();
  if (!cleaned) return '??';
  const words = cleaned.split(/[\s._-]+/).filter((w) => w.length > 0);
  if (words.length >= 2) {
    return `${words[0][0]}${words[1][0]}`.toUpperCase();
  }
  return cleaned.slice(0, 2).toUpperCase();
}

function formatRoleDisplay(role?: string): string {
  switch (role) {
    case 'soc_analyst':
      return 'SOC analyst';
    case 'enclave_admin':
      return 'Enclave admin';
    default:
      return role ? role.replace(/_/g, ' ') : 'MSSP operator';
  }
}

function formatDurationSummary(enteredAt?: string, expiresAt?: string): string | null {
  if (!enteredAt || !expiresAt) return null;
  const start = Date.parse(enteredAt);
  const end = Date.parse(expiresAt);
  if (!Number.isFinite(start) || !Number.isFinite(end) || end <= start) return null;
  const mins = Math.round((end - start) / 60_000);
  if (mins < 60) return `${mins} min`;
  if (mins % 60 === 0) {
    const hrs = mins / 60;
    return hrs === 1 ? '60 min' : `${hrs} hr`;
  }
  const hrs = Math.floor(mins / 60);
  const rem = mins % 60;
  return `${hrs}h ${rem}m`;
}

function formatOpenedLabel(enteredAt?: string, expiresAt?: string): string | null {
  if (!enteredAt) return null;
  const parsed = Date.parse(enteredAt);
  if (!Number.isFinite(parsed)) return null;
  let timeStr: string;
  try {
    timeStr = new Intl.DateTimeFormat(undefined, {
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
      timeZoneName: 'short',
    }).format(new Date(parsed));
  } catch {
    timeStr = new Date(parsed).toISOString().slice(11, 16) + ' UTC';
  }
  const duration = formatDurationSummary(enteredAt, expiresAt);
  return duration ? `${timeStr}, ${duration}` : timeStr;
}

/**
 * Normal state (>= 10 min): whole minutes, no ticking seconds ("59 min left", or "2h 15m left").
 * Low-time state (< 10 min): minutes and seconds ("8:12 left").
 */
function formatTimeLeft(remainingSecs: number): string {
  if (remainingSecs <= 0) return '0:00 left';
  if (remainingSecs < LOW_TIME_THRESHOLD_SECS) {
    const mins = Math.floor(remainingSecs / 60);
    const secs = remainingSecs % 60;
    return `${mins}:${String(secs).padStart(2, '0')} left`;
  }
  const wholeMins = Math.ceil(remainingSecs / 60);
  if (wholeMins >= 120) {
    const hrs = Math.floor(wholeMins / 60);
    const remMins = wholeMins % 60;
    return remMins > 0 ? `${hrs}h ${remMins}m left` : `${hrs}h left`;
  }
  return `${wholeMins} min left`;
}

function computeProgressPercent(
  remainingSecs: number | null,
  enteredAt?: string,
  expiresAt?: string,
): number {
  if (remainingSecs === null || remainingSecs <= 0) return 0;
  const startMs = enteredAt ? Date.parse(enteredAt) : Number.NaN;
  const endMs = expiresAt ? Date.parse(expiresAt) : Number.NaN;
  const totalSecs =
    Number.isFinite(startMs) && Number.isFinite(endMs) && endMs > startMs
      ? (endMs - startMs) / 1000
      : 3600;
  return Math.max(0, Math.min(100, (remainingSecs / Math.max(1, totalSecs)) * 100));
}

function currentEnclaveSubpath(slug: string): string {
  if (typeof window === 'undefined' || !window.location?.pathname) return '/';
  const prefix = `/t/${slug}`;
  const path = window.location.pathname;
  if (!path.startsWith(prefix)) return '/';
  const rest = path.slice(prefix.length);
  return rest.startsWith('/') && rest.length > 0 ? rest : '/';
}

/**
 * Full-width top MSSP session strip rendered ONLY when MSSP staff are operating
 * inside an isolated `/t/<slug>` customer enclave. Single-tenant `/` installs
 * and direct local customer logins inside `/t/<slug>` render nothing.
 *
 * Placement: first element above the left rail, logo, nav, and topbar so it stays
 * pinned while the customer's SIEM scrolls beneath it.
 */
export function EnclaveContextBanner({
  session: explicitSession,
  onReturnToCommandPlane,
  fetchImpl,
}: EnclaveContextBannerProps) {
  const [storeSession, setStoreSession] = useState<EnclaveSessionContext | null>(
    () => getEnclaveSessionContext() ?? loadEnclaveBannerContext(),
  );
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [detailsOpen, setDetailsOpen] = useState(false);
  const [reasonOpen, setReasonOpen] = useState(false);
  const [reasonDraft, setReasonDraft] = useState('');
  const [localReasonOverride, setLocalReasonOverride] = useState<string | null>(null);
  const [endingSession, setEndingSession] = useState(false);
  const [endError, setEndError] = useState<string | null>(null);
  const [announcement, setAnnouncement] = useState('');
  const announcedMilestonesRef = useRef<Set<string>>(new Set());

  useEffect(() => {
    if (explicitSession !== undefined) return;
    const hydrated = getEnclaveSessionContext() ?? loadEnclaveBannerContext();
    if (hydrated) setStoreSession(hydrated);
    return subscribeEnclaveSessionContext((next) => {
      setStoreSession(next);
    });
  }, [explicitSession]);

  const activeSession = explicitSession !== undefined ? explicitSession : storeSession;
  const slug = activeSession?.enclaveSlug ?? null;

  const adjustedNowMs = nowMs + (activeSession?.serverClockOffsetMs ?? 0);
  const expiresAtMs = activeSession?.expiresAt ? Date.parse(activeSession.expiresAt) : Number.NaN;
  const remainingSecs = Number.isFinite(expiresAtMs)
    ? Math.floor((expiresAtMs - adjustedNowMs) / 1000)
    : null;

  const isEnded = Boolean(
    activeSession?.ended || (remainingSecs !== null && remainingSecs <= 0),
  );
  const isLowTime = !isEnded && remainingSecs !== null && remainingSecs < LOW_TIME_THRESHOLD_SECS;
  const stripState: 'normal' | 'low' | 'ended' = isEnded
    ? 'ended'
    : isLowTime
      ? 'low'
      : 'normal';

  const displayName = useMemo(() => {
    if (!slug) return '';
    return activeSession?.enclaveDisplayName?.trim() || humanizeSlug(slug);
  }, [activeSession?.enclaveDisplayName, slug]);

  // Reset per-grant state if the active grant changes.
  useEffect(() => {
    announcedMilestonesRef.current = new Set();
    setLocalReasonOverride(null);
    setReasonDraft('');
  }, [activeSession?.grantId, slug]);

  // Close popovers automatically if session ends.
  useEffect(() => {
    if (isEnded) {
      setDetailsOpen(false);
      setReasonOpen(false);
    }
  }, [isEnded]);

  // Authoritative countdown tick (1s cadence keeps the 10-min boundary & low-time
  // seconds exact; normal state renders whole minutes only so there is no visual ticking).
  useEffect(() => {
    if (!slug || !activeSession?.expiresAt || isEnded) return;
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [slug, activeSession?.expiresAt, isEnded]);

  // When the local clock crosses the server's grant expiry while live, latch the
  // session read-only so background polling/SSE stop immediately (matching the server's 401).
  useEffect(() => {
    if (explicitSession !== undefined) return;
    if (!activeSession || activeSession.ended) return;
    if (remainingSecs !== null && remainingSecs <= 0) {
      clearAccessToken();
      sessionCredentials.expire(false);
      markEnclaveSessionEnded('expired');
    }
  }, [explicitSession, activeSession, remainingSecs]);

  // Cross-tab BroadcastChannel listener: if End session is clicked in another tab for
  // this same `/t/<slug>` enclave, immediately enter the red Ended state here.
  useEffect(() => {
    if (explicitSession !== undefined || !slug) return;
    return subscribeEnclaveSessionEnded(slug, () => {
      clearAccessToken();
      sessionCredentials.expire(false);
      markEnclaveSessionEnded('ended');
    });
  }, [explicitSession, slug]);

  // Server sync on wake-from-sleep / tab refocus + periodic 60s liveness check so
  // customer-admin kill-switch revocations and clock skew after sleep are reflected.
  const verifySessionWithServer = useCallback(async () => {
    if (explicitSession !== undefined || !slug || !activeSession || activeSession.ended) return;
    if (getEnclaveSlug() !== slug) return;
    const doFetch = fetchImpl ?? globalThis.fetch.bind(globalThis);
    try {
      const bearer = getAccessToken();
      const resp = await doFetch(resolveEnclaveUrl('/api/mssp-enclave/session?liveness=true'), {
        method: 'GET',
        credentials: 'include',
        headers: {
          Accept: 'application/json',
          'X-Nano-Enclave-Slug': slug,
          ...(bearer ? { Authorization: `Bearer ${bearer}` } : {}),
        },
      });
      if (resp.status === 401) {
        clearAccessToken();
        sessionCredentials.expire(false);
        markEnclaveSessionEnded('revoked');
        return;
      }
      if (resp.ok) {
        const data = (await resp.json()) as {
          expires_at?: string;
          entered_at?: string;
          server_now?: string;
          enclave_display_name?: string;
          compliance_tags?: string[];
          reason?: string;
        };
        const serverNowMs = data.server_now ? Date.parse(data.server_now) : Number.NaN;
        const offsetMs = Number.isFinite(serverNowMs)
          ? serverNowMs - Date.now()
          : activeSession.serverClockOffsetMs;
        const nextCtx: EnclaveSessionContext = {
          ...activeSession,
          ...(data.expires_at ? { expiresAt: data.expires_at } : {}),
          ...(data.entered_at ? { enteredAt: data.entered_at } : {}),
          ...(data.enclave_display_name ? { enclaveDisplayName: data.enclave_display_name } : {}),
          ...(Array.isArray(data.compliance_tags) && data.compliance_tags.length > 0
            ? { complianceTags: data.compliance_tags }
            : {}),
          ...(data.reason ? { reason: data.reason } : {}),
          ...(offsetMs !== undefined ? { serverClockOffsetMs: offsetMs } : {}),
        };
        persistEnclaveBannerContext(nextCtx);
        setEnclaveSessionContext(nextCtx);
        setNowMs(Date.now());
      }
    } catch {
      // Transient network hiccup; keep current state until next check.
    }
  }, [explicitSession, slug, activeSession, fetchImpl]);

  useEffect(() => {
    if (explicitSession !== undefined || !slug || isEnded) return;
    const onWake = () => {
      if (document.visibilityState === 'visible') {
        setNowMs(Date.now());
        void verifySessionWithServer();
      }
    };
    const onFocus = () => {
      setNowMs(Date.now());
    };
    document.addEventListener('visibilitychange', onWake);
    window.addEventListener('focus', onFocus);
    const pollId = window.setInterval(() => {
      if (document.visibilityState === 'visible') {
        void verifySessionWithServer();
      }
    }, LIVENESS_POLL_INTERVAL_MS);
    return () => {
      document.removeEventListener('visibilitychange', onWake);
      window.removeEventListener('focus', onFocus);
      window.clearInterval(pollId);
    };
  }, [explicitSession, slug, isEnded, verifySessionWithServer]);

  // Accessible milestone announcements: ONCE at 10 min, ONCE at 1 min, ONCE on ended.
  // Never announces every tick.
  useEffect(() => {
    if (!slug || !displayName) return;
    const keyPrefix = activeSession?.grantId || slug;
    if (isEnded) {
      const k = `${keyPrefix}:ended`;
      if (!announcedMilestonesRef.current.has(k)) {
        announcedMilestonesRef.current.add(k);
        setAnnouncement(
          `Session with ${displayName} ended. This page is read-only and no longer updates.`,
        );
      }
      return;
    }
    if (remainingSecs === null) return;
    if (remainingSecs <= ONE_MIN_THRESHOLD_SECS) {
      const k = `${keyPrefix}:1m`;
      if (!announcedMilestonesRef.current.has(k)) {
        announcedMilestonesRef.current.add(k);
        setAnnouncement(`Less than 1 minute left in your session with ${displayName}.`);
      }
    } else if (remainingSecs <= LOW_TIME_THRESHOLD_SECS) {
      const k = `${keyPrefix}:10m`;
      if (!announcedMilestonesRef.current.has(k)) {
        announcedMilestonesRef.current.add(k);
        setAnnouncement(`Less than 10 minutes left in your session with ${displayName}.`);
      }
    }
  }, [slug, displayName, activeSession?.grantId, isEnded, remainingSecs]);

  if (!slug || !activeSession) {
    return null;
  }

  const breakGlass = Boolean(activeSession.breakGlass);
  const complianceTags = activeSession.complianceTags ?? [];
  const houseRules = activeSession.houseRules ?? [];
  const effectiveTicketRef = activeSession.ticketRef?.trim() || '';
  const effectiveReason = (localReasonOverride ?? activeSession.reason ?? '').trim();
  const hasCaseOrReason = Boolean(effectiveTicketRef || effectiveReason);
  const distinctReasonDetail =
    effectiveReason && effectiveReason.toLowerCase() !== effectiveTicketRef.toLowerCase()
      ? effectiveReason
      : '';
  const combinedReasonLine =
    effectiveTicketRef && distinctReasonDetail
      ? `${effectiveTicketRef}, ${distinctReasonDetail}`
      : effectiveTicketRef || effectiveReason || 'Not set';

  const canOfferExtend = Boolean(
    activeSession.grantId && activeSession.roleGranted !== 'enclave_admin' && !breakGlass,
  );
  const timeLeftLabel = remainingSecs !== null ? formatTimeLeft(remainingSecs) : null;
  const progressPct = isEnded
    ? 0
    : computeProgressPercent(remainingSecs, activeSession.enteredAt, activeSession.expiresAt);
  const openedLabel = formatOpenedLabel(activeSession.enteredAt, activeSession.expiresAt);

  // "Portal" navigates back to the MSSP Command Plane WITHOUT ending or revoking the session.
  const handleGoToPortal = (targetPath = '/') => {
    navigateAcrossEnclaveBoundary(targetPath, onReturnToCommandPlane);
  };

  // "End session" revokes the access grant immediately on the enclave, broadcasts Ended to
  // sibling tabs, clears local tokens/cookies, and returns to the portal (mirroring revocation
  // to the Control Plane audit trail via a one-time CSRF nonce). Fails closed on 5xx / network
  // errors so an unrevoked HttpOnly cookie is never hidden behind a fake "ended" state.
  const handleEndSession = async () => {
    if (endingSession) return;
    setEndingSession(true);
    setEndError(null);
    setDetailsOpen(false);
    const doFetch = fetchImpl ?? globalThis.fetch.bind(globalThis);
    const fetchWithTimeout = async (url: string, init: RequestInit): Promise<Response> => {
      const controller = new AbortController();
      const timeoutId = window.setTimeout(() => controller.abort(), 10_000);
      try {
        return await doFetch(url, { ...init, signal: controller.signal });
      } finally {
        window.clearTimeout(timeoutId);
      }
    };

    let serverConfirmedEnded = false;
    try {
      let bearer = getAccessToken();
      const postEndSession = (token: string | null) =>
        fetchWithTimeout(resolveEnclaveUrl('/api/mssp-enclave/session/end'), {
          method: 'POST',
          credentials: 'include',
          headers: {
            'Content-Type': 'application/json',
            'X-Nano-Enclave-Slug': slug,
            ...(token ? { Authorization: `Bearer ${token}` } : {}),
          },
          body: '{}',
        });

      let endResp = await postEndSession(bearer);
      // If End session was clicked before AuthContext hydrated the in-memory bearer token,
      // `auth_middleware` rejects cookie-only POST with 403; hydrate once and retry.
      if (!bearer && endResp.status === 403) {
        const hydrateResp = await fetchWithTimeout(resolveEnclaveUrl('/api/mssp-enclave/session'), {
          method: 'GET',
          credentials: 'include',
          headers: {
            Accept: 'application/json',
            'X-Nano-Enclave-Slug': slug,
          },
        });
        if (hydrateResp.status === 401) {
          serverConfirmedEnded = true;
        } else if (hydrateResp.ok) {
          const hydrated = (await hydrateResp.json()) as { access_token?: string };
          const hydratedToken =
            typeof hydrated.access_token === 'string' ? hydrated.access_token.trim() : '';
          if (hydratedToken) {
            bearer = hydratedToken;
            endResp = await postEndSession(bearer);
          }
        }
      }
      // Fallback for older enclave API builds that predate `/api/mssp-enclave/session/end`.
      if (!serverConfirmedEnded && endResp.status === 404) {
        const logoutResp = await fetchWithTimeout(resolveEnclaveUrl('/api/auth/logout'), {
          method: 'POST',
          credentials: 'include',
          headers: {
            'Content-Type': 'application/json',
            ...(bearer ? { Authorization: `Bearer ${bearer}` } : {}),
          },
          body: '{}',
        });
        serverConfirmedEnded = logoutResp.ok || logoutResp.status === 401;
      } else if (!serverConfirmedEnded) {
        serverConfirmedEnded = endResp.ok || endResp.status === 401;
      }
    } catch {
      serverConfirmedEnded = false;
    }

    if (!serverConfirmedEnded) {
      setEndingSession(false);
      setEndError('Could not end session — try again');
      setAnnouncement(`Could not end session with ${displayName}. Try again.`);
      return;
    }

    broadcastEnclaveSessionEnded(slug, activeSession.grantId);
    clearAccessToken();
    clearSessionPresenceCookie();

    if (activeSession.grantId) {
      const nonce = saveMsspEndIntent(activeSession.grantId, slug);
      const qs = new URLSearchParams({
        end_grant: activeSession.grantId,
        enclave: slug,
        nonce,
      });
      navigateAcrossEnclaveBoundary(`/?${qs.toString()}`, onReturnToCommandPlane, {
        preserveEndIntent: true,
      });
      return;
    }
    navigateAcrossEnclaveBoundary('/', onReturnToCommandPlane);
  };

  const handleExtend = () => {
    if (!activeSession.grantId) return;
    const subPath = currentEnclaveSubpath(slug);
    const nonce = saveMsspExtendIntent(activeSession.grantId, slug);
    const qs = new URLSearchParams({
      extend_grant: activeSession.grantId,
      enclave: slug,
      return: subPath,
      nonce,
    });
    // Crosses back to the Command Plane so step-up renewal uses the Command Plane
    // session (zero Command Plane bearer tokens ever enter `/t/<slug>`).
    navigateAcrossEnclaveBoundary(`/?${qs.toString()}`, onReturnToCommandPlane, {
      preserveExtendIntent: true,
    });
  };

  const handleStartAgain = () => {
    // If the session expired naturally on an extendable analyst grant, try the seamless
    // extend flow first (MsspApp automatically opens PivotDialog if past the 15m grace window).
    if (canOfferExtend && activeSession.endedReason !== 'revoked' && activeSession.endedReason !== 'ended') {
      handleExtend();
      return;
    }
    const subPath = currentEnclaveSubpath(slug);
    const qs = new URLSearchParams({
      pivot_enclave: slug,
      return: subPath,
    });
    navigateAcrossEnclaveBoundary(`/?${qs.toString()}`, onReturnToCommandPlane);
  };

  const handleSaveReason = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = reasonDraft.trim();
    if (!trimmed) {
      setReasonOpen(false);
      return;
    }
    setLocalReasonOverride(trimmed);
    const updated: EnclaveSessionContext = {
      ...activeSession,
      reason: trimmed,
    };
    persistEnclaveBannerContext(updated);
    if (explicitSession === undefined) {
      setEnclaveSessionContext(updated);
    }
    setReasonOpen(false);
  };

  const stripBg =
    stripState === 'ended'
      ? 'var(--mssp-strip-bg-ended)'
      : stripState === 'low'
        ? 'var(--mssp-strip-bg-low)'
        : 'var(--mssp-strip-bg)';

  return (
    <header
      aria-label="MSSP session"
      data-testid="enclave-context-banner"
      data-enclave-slug={slug}
      data-state={stripState}
      className="relative z-30 flex min-h-[44px] w-full shrink-0 flex-wrap items-center gap-x-3.5 gap-y-1.5 px-4 py-1.5 text-[13px] leading-5 text-foreground select-none"
      style={{
        background: stripBg,
        boxShadow: 'inset 0 -1px 0 var(--mssp-strip-border)',
      }}
    >
      {/* Screen-reader milestone announcements (10m, 1m, ended only — never every tick) */}
      <span role="status" aria-live="polite" className="sr-only" data-testid="enclave-banner-live">
        {announcement}
      </span>

      {/* Leftmost: Portal return (does NOT end the session) */}
      <button
        type="button"
        data-testid="enclave-return-portal"
        onClick={() => handleGoToPortal('/')}
        className="inline-flex h-6 shrink-0 items-center gap-1.5 whitespace-nowrap border-r pr-3.5 text-[13px] font-medium transition-colors hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
        style={{
          color: 'var(--mssp-strip-fg2)',
          borderRightColor: 'var(--mssp-strip-divider)',
        }}
      >
        <ArrowLeft className="h-3.5 w-3.5 shrink-0" strokeWidth={1.7} aria-hidden="true" />
        Portal
      </button>

      {isEnded ? (
        <div className="flex min-w-0 flex-1 flex-wrap items-center gap-x-3.5 gap-y-1.5">
          <strong className="font-semibold text-foreground" data-testid="enclave-ended-heading">
            Session with {displayName} ended
          </strong>
          <span
            className="text-[13px]"
            style={{ color: 'var(--mssp-strip-fg2)' }}
            data-testid="enclave-ended-message"
          >
            This page is read-only and no longer updates.
          </span>
          <div className="flex-1 min-w-2" />
          <button
            type="button"
            data-testid="enclave-start-again"
            onClick={handleStartAgain}
            className="inline-flex h-7 shrink-0 items-center justify-center whitespace-nowrap rounded-md border border-primary bg-primary px-2.5 text-[12px] font-medium text-primary-foreground transition-opacity hover:opacity-90 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
          >
            Start again
          </button>
        </div>
      ) : (
        <div className="flex min-w-0 flex-1 flex-wrap items-center gap-x-3.5 gap-y-1.5">
          {/* Customer initials + display name -> opens Details popover (never hidden/shortened first) */}
          <Popover open={detailsOpen} onOpenChange={setDetailsOpen}>
            <PopoverTrigger asChild>
              <button
                type="button"
                data-testid="enclave-customer-trigger"
                aria-expanded={detailsOpen}
                className="inline-flex shrink-0 items-center gap-2 whitespace-nowrap rounded-lg px-1.5 py-[3px] -mx-1.5 text-[14px] leading-5 font-semibold text-foreground transition-colors hover:bg-foreground/10 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
              >
                <span
                  aria-hidden="true"
                  className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-[6px] bg-primary font-mono text-[10px] font-semibold leading-none text-primary-foreground"
                >
                  {getCustomerInitials(displayName)}
                </span>
                <span data-testid="enclave-banner-customer-name">{displayName}</span>
                <ChevronDown
                  className={cn(
                    'h-3.5 w-3.5 shrink-0 transition-transform',
                    detailsOpen && 'rotate-180',
                  )}
                  strokeWidth={1.7}
                  aria-hidden="true"
                />
              </button>
            </PopoverTrigger>
            <PopoverContent
              align="start"
              sideOffset={8}
              data-testid="enclave-details-panel"
              className="w-[380px] max-w-[92vw] rounded-xl border border-border bg-popover p-4 text-popover-foreground shadow-xl"
            >
              <div className="flex flex-col gap-3.5">
                <div className="flex items-center justify-between gap-2">
                  <h3 className="text-[13px] font-semibold leading-5 text-popover-foreground">
                    This session
                  </h3>
                  <div className="flex items-center gap-1.5">
                    {breakGlass && (
                      <span className="inline-flex h-5 items-center rounded-[4px] bg-destructive/15 px-[7px] font-mono text-[11px] font-medium text-destructive">
                        Break-glass
                      </span>
                    )}
                    <span className="inline-flex h-5 items-center rounded-[4px] bg-primary/15 px-[7px] font-mono text-[11px] font-medium text-primary">
                      Logged
                    </span>
                  </div>
                </div>

                <dl className="grid grid-cols-[112px_1fr] gap-x-3 gap-y-1.5 text-[12.5px] leading-5">
                  <dt className="text-muted-foreground">Reason</dt>
                  <dd className="min-w-0 break-words text-popover-foreground" data-testid="enclave-details-reason">
                    {combinedReasonLine}
                  </dd>

                  <dt className="text-muted-foreground">Your role here</dt>
                  <dd className="text-popover-foreground" data-testid="enclave-details-role">
                    {formatRoleDisplay(activeSession.roleGranted)}
                  </dd>

                  {openedLabel && (
                    <>
                      <dt className="text-muted-foreground">Opened</dt>
                      <dd className="text-popover-foreground" data-testid="enclave-details-opened">
                        {openedLabel}
                      </dd>
                    </>
                  )}

                  <dt className="text-muted-foreground">Path</dt>
                  <dd
                    className="font-mono text-[12px] text-popover-foreground"
                    data-testid="enclave-banner-slug"
                  >
                    /t/{slug}
                  </dd>

                  {activeSession.msspOrg && (
                    <>
                      <dt className="text-muted-foreground">Organization</dt>
                      <dd
                        className="font-mono text-[12px] text-popover-foreground"
                        data-testid="enclave-banner-org"
                      >
                        {activeSession.msspOrg}
                      </dd>
                    </>
                  )}
                </dl>

                {houseRules.length > 0 && (
                  <div
                    className="space-y-1 border-t border-border pt-3"
                    data-testid="enclave-details-house-rules"
                  >
                    <h4 className="text-[13px] font-semibold leading-5 text-popover-foreground">
                      House rules
                    </h4>
                    {houseRules.map((rule, idx) => (
                      <p key={idx} className="text-[12.5px] leading-5 text-muted-foreground">
                        {rule}
                      </p>
                    ))}
                  </div>
                )}

                <div className="flex flex-wrap items-center gap-2 pt-0.5">
                  <button
                    type="button"
                    data-testid="enclave-details-customer-page"
                    onClick={() => handleGoToPortal(`/#customer/${slug}`)}
                    className="inline-flex h-7 items-center justify-center rounded-md border border-border bg-transparent px-2.5 text-[12px] font-medium text-popover-foreground transition-colors hover:bg-accent"
                  >
                    Customer page
                  </button>
                  <button
                    type="button"
                    data-testid="enclave-details-switch-customer"
                    onClick={() => handleGoToPortal('/#enclaves')}
                    className="inline-flex h-7 items-center justify-center rounded-md border border-border bg-transparent px-2.5 text-[12px] font-medium text-popover-foreground transition-colors hover:bg-accent"
                  >
                    Switch customer
                  </button>
                </div>
              </div>
            </PopoverContent>
          </Popover>

          {/* Compliance tag(s) from `regulated:*` — dropped on narrow viewports (<= 760px) */}
          {complianceTags.map((tag) => (
            <span
              key={tag}
              data-testid="enclave-banner-compliance"
              className="hidden h-5 shrink-0 items-center rounded-[4px] px-[7px] font-mono text-[11px] font-medium leading-none min-[761px]:inline-flex"
              style={{
                background: 'var(--mssp-strip-chip-bg)',
                color: 'var(--mssp-strip-fg2)',
              }}
            >
              {tag}
            </span>
          ))}

          {/* Break-glass chip when elevated — keeps bar background semantics strictly accent/amber/red */}
          {breakGlass && (
            <span
              data-testid="enclave-banner-mode"
              className="inline-flex h-5 shrink-0 items-center rounded-[4px] bg-destructive/20 px-[7px] font-mono text-[11px] font-semibold leading-none text-foreground"
            >
              Break-glass
            </span>
          )}

          {/* Case / ticket text (plain text until case picker exists) or "Add a reason" */}
          {hasCaseOrReason ? (
            <span
              data-testid="enclave-banner-ticket"
              className="inline-flex min-w-0 items-baseline gap-2 truncate"
            >
              {effectiveTicketRef && (
                <span className="shrink-0 font-mono text-[12px] text-foreground">
                  {effectiveTicketRef}
                </span>
              )}
              {distinctReasonDetail && (
                <span
                  data-testid="enclave-banner-reason-title"
                  className="hidden truncate text-[13px] min-[900px]:inline"
                  style={{ color: 'var(--mssp-strip-fg2)' }}
                >
                  {distinctReasonDetail}
                </span>
              )}
            </span>
          ) : (
            <Popover open={reasonOpen} onOpenChange={setReasonOpen}>
              <PopoverTrigger asChild>
                <button
                  type="button"
                  data-testid="enclave-add-reason"
                  className="inline-flex h-7 shrink-0 items-center justify-center whitespace-nowrap rounded-md border border-dashed px-2.5 text-[12px] font-medium text-foreground transition-colors hover:bg-foreground/10 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
                  style={{ borderColor: 'var(--mssp-strip-btn-border)' }}
                >
                  Add a reason
                </button>
              </PopoverTrigger>
              <PopoverContent
                align="start"
                sideOffset={8}
                className="w-72 rounded-xl border border-border bg-popover p-3 text-popover-foreground shadow-xl"
              >
                <form onSubmit={handleSaveReason} className="space-y-2.5">
                  <label
                    htmlFor="enclave-session-reason-input"
                    className="block text-[12px] font-medium text-popover-foreground"
                  >
                    Session reason or ticket
                  </label>
                  <input
                    id="enclave-session-reason-input"
                    type="text"
                    value={reasonDraft}
                    onChange={(e) => setReasonDraft(e.target.value)}
                    placeholder="e.g. CASE-0413 Key policy change"
                    maxLength={200}
                    autoFocus
                    className="h-8 w-full rounded-md border border-border bg-background px-2.5 text-[12.5px] text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-primary"
                  />
                  <div className="flex items-center justify-end gap-1.5">
                    <button
                      type="button"
                      onClick={() => setReasonOpen(false)}
                      className="inline-flex h-7 items-center rounded-md border border-border px-2.5 text-[12px] font-medium text-popover-foreground hover:bg-accent"
                    >
                      Cancel
                    </button>
                    <button
                      type="submit"
                      className="inline-flex h-7 items-center rounded-md bg-primary px-2.5 text-[12px] font-medium text-primary-foreground hover:opacity-90"
                    >
                      Save
                    </button>
                  </div>
                </form>
              </PopoverContent>
            </Popover>
          )}

          <div className="flex-1 min-w-2" />

          {/* Right side: Time left, Extend, End session */}
          {timeLeftLabel && (
            <span
              data-testid="enclave-banner-countdown"
              className="shrink-0 whitespace-nowrap font-mono text-[12px] tabular-nums"
              style={{
                color: isLowTime ? 'var(--mssp-strip-warn-fg)' : 'var(--mssp-strip-fg2)',
              }}
            >
              {timeLeftLabel}
            </span>
          )}

          {canOfferExtend && (
            <button
              type="button"
              data-testid="enclave-extend-session"
              onClick={handleExtend}
              className={cn(
                'inline-flex h-7 shrink-0 items-center justify-center whitespace-nowrap rounded-md px-2.5 text-[12px] font-medium transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary',
                isLowTime
                  ? 'border border-primary bg-primary text-primary-foreground hover:opacity-90'
                  : 'border bg-transparent text-foreground hover:bg-foreground/10',
              )}
              style={isLowTime ? undefined : { borderColor: 'var(--mssp-strip-btn-border)' }}
            >
              Extend
            </button>
          )}

          {endError && (
            <span
              role="alert"
              data-testid="enclave-end-error"
              className="shrink-0 whitespace-nowrap font-mono text-[11.5px] font-medium text-destructive"
            >
              {endError}
            </span>
          )}

          <button
            type="button"
            data-testid="enclave-end-session"
            disabled={endingSession}
            onClick={() => void handleEndSession()}
            className="inline-flex h-7 shrink-0 items-center justify-center whitespace-nowrap rounded-md border bg-transparent px-2.5 text-[12px] font-medium text-foreground transition-colors hover:bg-foreground/10 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
            style={{ borderColor: 'var(--mssp-strip-btn-border)' }}
          >
            {endingSession ? 'Ending…' : 'End session'}
          </button>
        </div>
      )}

      {/* 2px remaining-time progress hairline along the bottom */}
      <span
        aria-hidden="true"
        data-testid="enclave-banner-progress"
        className="pointer-events-none absolute bottom-0 left-0 h-[2px] transition-[width] duration-500"
        style={{
          width: `${progressPct}%`,
          background: isLowTime ? 'var(--warning)' : 'var(--primary)',
        }}
      />
    </header>
  );
}

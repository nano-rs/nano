// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Authentication Context
 *
 * Provides authentication state and methods throughout the application.
 * Handles local login, OIDC/SSO login, logout, token refresh, and permission checking.
 *
 * Access tokens are stored in-memory only (via auth-token.ts).
 * Refresh tokens are stored in HttpOnly cookies (managed by the backend).
 * On page reload, a silent refresh via cookie restores the session.
 *
 * Requirements: 10.4, 10.5
 * - 10.4: Redirect to login if not authenticated, check permissions for route access
 * - 10.5: Provide logout button that terminates the session
 */

import React, { createContext, useContext, useState, useEffect, useCallback, useRef } from 'react';
import { api } from '../lib/api';
import { assertSafeApiPath, pathSegment } from '../lib/api/path-segment';
import { sessionCredentials } from '../lib/session-credentials';
import { accessOnlyRefreshResult, coordinateBrowserRefresh } from '../lib/refresh-coordinator';
import { setAccessToken, getAccessToken, clearAccessToken, setCookieOnlySession, persistDemoSession, restoreDemoSession, getDemoRefreshToken } from '../lib/auth-token';
import { ProviderMissingError } from '@/lib/stale-build';
import { isWithheldFromTenant } from '@/lib/tenant-permissions';
import { clearSessionPresenceCookie, shouldProbeSilentRefresh } from '../lib/session-presence';
import {
  enclaveChannelName,
  enclaveStorageKey,
  getEnclaveBasePath,
  getEnclaveSessionContext,
  getEnclaveSlug,
  loadEnclaveBannerContext,
  markEnclaveSessionEnded,
  persistEnclaveBannerContext,
  resolveEnclaveUrl,
  setEnclaveSessionContext,
} from '../lib/enclave-isolation';

// ============================================================================
// Types
// ============================================================================

export type QueryMode = 'standard' | 'advanced';
export type TimeRangePreset =
  | 'last_15_minutes'
  | 'last_hour'
  | 'last_4_hours'
  | 'last_24_hours'
  | 'last_7_days'
  | 'last_30_days';

export type LandingPage = 'search' | 'home' | 'cases' | 'dashboards' | 'rules';

export interface User {
  id: string;
  email: string;
  name: string;
  roles: string[];
  permissions: string[];
  preferred_query_mode?: QueryMode;
  default_time_range?: TimeRangePreset;
  landing_page?: LandingPage;
  isApiKey?: boolean;
  /** NAN-5328: the role's data scope hides some sources from live data. */
  data_scope_restricted?: boolean;
  /** NAN-6318: the user's roles hide some log sources; they cannot create or change hunts. */
  source_restricted?: boolean;
  /** NAN-6308: belongs to one tenant of a deployment that hosts several. */
  tenant_limited?: boolean;
}

/**
 * Public provider shape from `GET /api/auth/oidc/providers`.
 *
 * Mirrors `OidcProviderInfo` in nanosiem-core: slug and name only. It carried a
 * phantom `id` that the endpoint has never returned, so consumers keying on it
 * were keying on `undefined` (NAN-2179). Pre-auth, the slug is the identifier —
 * it is what `/authorize` takes and what the callback path is built from.
 */
export interface OidcProvider {
  name: string;
  slug: string;
}

export interface AuthState {
  user: User | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  error: string | null;
}

export interface AuthContextType extends AuthState {
  permissions: string[];
  isDemoUser: boolean;
  /** Resolves to how the attempt ended; rejects on bad credentials / errors. */
  login: (email: string, password: string) => Promise<LoginOutcome>;
  loginAsDemo: (displayName?: string) => Promise<void>;
  claimDemoToken: (token: string) => Promise<void>;
  loginWithOidc: (providerSlug: string, currentPath?: string) => Promise<void>;
  handleOidcCallback: (
    providerSlug: string,
    code: string,
    state: string,
  ) => Promise<string>;
  logout: () => Promise<void>;
  hasPermission: (permission: string) => boolean;
  hasAnyPermission: (permissions: string[]) => boolean;
  hasAllPermissions: (permissions: string[]) => boolean;
  refreshAuth: () => Promise<boolean>;
  clearError: () => void;
  // MFA
  mfaPending: boolean;
  mfaSetupPending: boolean;
  challengeToken: string | null;
  verifyMfa: (code: string) => Promise<void>;
  cancelMfa: () => void;
}

// ============================================================================
// OIDC State (sessionStorage — non-sensitive, needed across redirect)
// ============================================================================

const OIDC_STATE_KEY = 'nanosiem_oidc_state';

interface OidcStateData {
  state: string;
  providerSlug: string;
  redirectUri: string;
  returnTo: string;
}

function storeOidcState(data: OidcStateData): void {
  sessionStorage.setItem(enclaveStorageKey(OIDC_STATE_KEY), JSON.stringify(data));
}

function getOidcState(): OidcStateData | null {
  try {
    const stored = sessionStorage.getItem(enclaveStorageKey(OIDC_STATE_KEY));
    if (!stored) return null;
    return JSON.parse(stored);
  } catch {
    return null;
  }
}

function clearOidcState(): void {
  sessionStorage.removeItem(enclaveStorageKey(OIDC_STATE_KEY));
}

/**
 * Validates that a return path is safe for redirection.
 * Prevents open redirect vulnerabilities by ensuring the path:
 * - Starts with a single forward slash (relative path)
 * - Does not contain protocol indicators
 * - Does not use protocol-relative URLs (//example.com)
 */
function isValidReturnPath(path: string): boolean {
  // Must start with exactly one forward slash (not //)
  if (!path.startsWith('/') || path.startsWith('//')) {
    return false;
  }

  // #7030: validate the navigation path only. The search and fragment carry
  // values (ISO timestamps, URLs inside a hunt query) that legitimately hold
  // ':' and must survive the login round trip; they cannot change the origin.
  const pathname = path.split(/[?#]/, 1)[0];

  // No control characters or whitespace in the path
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u0020\u007f]/.test(pathname)) {
    return false;
  }

  // Must not contain protocol indicators
  if (pathname.includes(':')) {
    return false;
  }

  // Must not contain backslashes (Windows path or encoding tricks)
  if (pathname.includes('\\')) {
    return false;
  }

  // Must not contain encoded characters that could bypass validation
  // Check for %2f (/) %5c (\) %3a (:) encoded
  const lowerPath = pathname.toLowerCase();
  if (lowerPath.includes('%2f') || lowerPath.includes('%5c') || lowerPath.includes('%3a')) {
    return false;
  }

  return true;
}

/** True for `/login` itself (with or without a query, fragment or trailing slash). */
function isLoginPath(path: string): boolean {
  const pathname = path.split(/[?#]/, 1)[0].replace(/\/+$/, '');
  return pathname.toLowerCase() === '/login';
}

/**
 * Sanitizes a post-login return path, returning '/' if it is not a safe
 * in-app path. Rejects protocol-relative (`//host`, `/\host`) and other
 * off-origin forms, and `/login` itself (returning there would loop).
 */
export function sanitizeReturnPath(path: string | undefined | null): string {
  if (!path || !isValidReturnPath(path) || isLoginPath(path)) {
    return '/';
  }
  return path;
}

/** What a password `login()` call ended in. */
export type LoginOutcome = 'authenticated' | 'mfa' | 'mfa_setup';

// ============================================================================
// API Functions
// ============================================================================

const API_BASE_URL = import.meta.env.VITE_API_URL ?? '';

async function apiRequest<T>(
  endpoint: string,
  options: RequestInit = {},
  accessToken?: string
): Promise<T> {
  assertSafeApiPath(endpoint);
  const headers: HeadersInit = {
    'Content-Type': 'application/json',
    ...options.headers,
  };

  if (accessToken) {
    (headers as Record<string, string>)['Authorization'] = `Bearer ${accessToken}`;
  }

  const resolvedBase = API_BASE_URL || getEnclaveBasePath();
  const response = await fetch(`${resolvedBase}${endpoint}`, {
    ...options,
    headers,
    credentials: 'include',
  });

  if (!response.ok) {
    const errorBody = await response.json().catch(() => ({ message: 'Request failed' }));
    throw new AuthError(
      errorBody.message || errorBody.error || 'Request failed',
      response.status,
      errorBody.error
    );
  }

  // Handle 204 No Content
  if (response.status === 204) {
    return {} as T;
  }

  return response.json();
}

class AuthError extends Error {
  status: number;
  code?: string;

  constructor(message: string, status: number, code?: string) {
    super(message);
    this.name = 'AuthError';
    this.status = status;
    this.code = code;
  }
}

// ============================================================================
// Multi-tab logout via BroadcastChannel
// ============================================================================

const AUTH_CHANNEL_NAME = 'nanosiem-auth';

function broadcastLogout(): void {
  try {
    const channel = new BroadcastChannel(enclaveChannelName(AUTH_CHANNEL_NAME));
    channel.postMessage({ type: 'logout' });
    channel.close();
  } catch {
    // BroadcastChannel not supported — single-tab fallback
  }
}

// ============================================================================
// Context
// ============================================================================

const AuthContext = createContext<AuthContextType | undefined>(undefined);

// ============================================================================
// Provider Component
// ============================================================================

interface AuthProviderProps {
  children: React.ReactNode;
}

export function AuthProvider({ children }: AuthProviderProps) {
  const [state, setState] = useState<AuthState>({
    user: null,
    isAuthenticated: false,
    isLoading: true,
    error: null,
  });

  // MFA state
  const [mfaPending, setMfaPending] = useState(false);
  const [mfaSetupPending, setMfaSetupPending] = useState(false);
  const [challengeToken, setChallengeToken] = useState<string | null>(null);

  const refreshTimeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  // Deduplication: concurrent callers wait on the same promise
  const refreshPromiseRef = useRef<Promise<boolean> | null>(null);

  // Schedule token refresh before expiration
  const scheduleTokenRefresh = useCallback((expiresInSeconds: number) => {
    if (refreshTimeoutRef.current) {
      clearTimeout(refreshTimeoutRef.current);
    }

    // Refresh 1 minute before expiration
    const refreshMs = (expiresInSeconds * 1000) - 60000;

    if (refreshMs > 0) {
      refreshTimeoutRef.current = setTimeout(async () => {
        await refreshAuth();
      }, refreshMs);
    }
  }, []);

  // Refresh authentication via HttpOnly refresh_token cookie (or demo refresh token).
  //
  // NAN-2453: the cookie refresh is coordinated across tabs. Exactly one tab
  // calls /api/auth/refresh (the rotating, single-use cookie); the others
  // receive its access token. All of this tab's protected requests wait on
  // the same refresh (sessionCredentials) and a failure notifies once.
  // `silent` is the page-load probe of a visitor who may never have signed
  // in: a failure there is "not signed in", not "session expired".
  const refreshAuth = useCallback(async (silent = false): Promise<boolean> => {
    // Dedup: if a refresh is already in-flight, return the same promise
    if (refreshPromiseRef.current) return refreshPromiseRef.current;

    const doRefresh = async (): Promise<boolean> => {
      try {
        // Demo users: send refresh token in body (no HttpOnly cookie), per tab.
        // Regular users: empty body, refresh token is in the HttpOnly cookie.
        const demoRefreshToken = getDemoRefreshToken();
        const callRefresh = () => apiRequest<{
          access_token: string;
          refresh_token: string;
          expires_in: number;
          user?: User;
        }>('/api/auth/refresh', {
          method: 'POST',
          body: demoRefreshToken
            ? JSON.stringify({ refresh_token: demoRefreshToken })
            : JSON.stringify({}),
          signal: AbortSignal.timeout(10_000),
        });

        let accessToken: string;
        let expiresIn: number;
        let inlineUser: User | undefined;
        let demoRotated: string | null = null;
        if (demoRefreshToken) {
          const response = await callRefresh();
          accessToken = response.access_token;
          expiresIn = response.expires_in;
          inlineUser = response.user;
          // An empty refresh_token is a grace refresh (the token was rotated a
          // moment ago by a concurrent tab): keep whatever that tab persisted.
          demoRotated = response.refresh_token || getDemoRefreshToken() || demoRefreshToken;
        } else {
          // Only the access token (and optional inline user) crosses tabs;
          // the refresh token stays in the HttpOnly cookie.
          const shared = await coordinateBrowserRefresh(
            async () => accessOnlyRefreshResult(await callRefresh()),
          );
          accessToken = shared.access_token;
          expiresIn = shared.expires_in;
          inlineUser = shared.user;
        }

        // NAN-6182: POST /api/auth/refresh returns `user` inline on current servers,
        // eliminating the extra /api/auth/me round-trip. Fall back to /api/auth/me
        // when absent (N-1 servers, MSSP brokered sessions, or lookup timeout).
        const userInfo =
          inlineUser && typeof inlineUser.id === 'string'
            ? inlineUser
            : await apiRequest<User>(
                '/api/auth/me',
                { signal: AbortSignal.timeout(10_000) },
                accessToken,
              );
        setAccessToken(accessToken, expiresIn, userInfo.id);

        // Update demo session with new tokens
        if (demoRefreshToken && demoRotated) {
          persistDemoSession(accessToken, demoRotated, expiresIn, userInfo);
        }

        setState({
          user: userInfo,
          isAuthenticated: true,
          isLoading: false,
          error: null,
        });

        scheduleTokenRefresh(expiresIn);
        return true;
      } catch {
        clearAccessToken();
        setState(prev => ({
          ...prev,
          user: null,
          isAuthenticated: false,
          isLoading: false,
        }));
        return false;
      }
    };

    // runRefresh rejects (once-latched SessionExpiredError) on failure; the
    // public contract stays boolean.
    const pending = sessionCredentials
      .runRefresh(doRefresh, !silent)
      .catch(() => false)
      .finally(() => { refreshPromiseRef.current = null; });
    refreshPromiseRef.current = pending;
    return pending;
  }, [scheduleTokenRefresh]);

  // Handle auth failure from API client (401 that couldn't be refreshed)
  const handleAuthFailure = useCallback(() => {
    // Clear any scheduled refresh
    if (refreshTimeoutRef.current) {
      clearTimeout(refreshTimeoutRef.current);
      refreshTimeoutRef.current = null;
    }

    clearAccessToken();

    // Inside an MSSP brokered enclave session (`/t/<slug>`), when the session expires
    // or is revoked by an admin / sibling tab, keep the customer SIEM page visible in
    // read-only frozen mode and flip the top session strip to its red "Ended" state
    // (the server already rejects every request with 401 and `sessionCredentials` has
    // latched expiry). Local customer sessions continue redirecting to `/login`.
    if (getEnclaveSlug() !== null && getEnclaveSessionContext() !== null) {
      markEnclaveSessionEnded('revoked');
      return;
    }

    // Update state to logged out
    setState({
      user: null,
      isAuthenticated: false,
      isLoading: false,
      error: 'Session expired. Please log in again.',
    });
  }, []);

  // Initialize auth state on mount
  useEffect(() => {
    // Register auth failure callback with API client
    // This handles 401s that occur during normal API calls
    api.setAuthFailureCallback(handleAuthFailure);

    // Register refresh callback for 401 retry in ApiClient
    api.setRefreshCallback(refreshAuth);

    const initAuth = async () => {
      // Clear legacy localStorage tokens (one-time migration; both unscoped and enclave-scoped)
      const scopedAuthKey = enclaveStorageKey('nanosiem_auth');
      if (localStorage.getItem(scopedAuthKey)) {
        localStorage.removeItem(scopedAuthKey);
      }
      if (scopedAuthKey !== 'nanosiem_auth' && localStorage.getItem('nanosiem_auth')) {
        localStorage.removeItem('nanosiem_auth');
      }

      // Skip silent refresh on OIDC callback pages — the callback component
      // will authenticate via handleOidcCallback, and racing with refreshAuth
      // would use a stale cookie and fail.
      const callbackPrefix = resolveEnclaveUrl('/auth/callback');
      if (
        window.location.pathname.startsWith(callbackPrefix) ||
        window.location.pathname.startsWith('/auth/callback')
      ) {
        setState(prev => ({ ...prev, isLoading: false }));
        return;
      }

      // Restore demo session from localStorage (survives page reloads)
      const demoSession = restoreDemoSession();
      if (demoSession) {
        setAccessToken(demoSession.accessToken, 900, (demoSession.user as User).id); // re-set in memory
        setState({
          user: demoSession.user as User,
          isAuthenticated: true,
          isLoading: false,
          error: null,
        });
        scheduleTokenRefresh(900);
        return;
      }

      // Inside an isolated `/t/<slug>` customer enclave, an MSSP pivot handoff
      // exchanges a one-time JWT for an HttpOnly `access_token` cookie on
      // `Path=/t/<slug>/api` with intentionally NO refresh token and NO
      // `nano_session` cookie. First hydrate the bounded in-memory bearer token
      // and authoritative banner metadata via `GET /t/<slug>/api/mssp-enclave/session`
      // (requiring `X-Nano-Enclave-Slug`), falling back to `/api/auth/me` only when
      // the session endpoint is unavailable (403/404).
      const adoptEnclaveCookieSession = async (): Promise<boolean> => {
        const slug = getEnclaveSlug();
        if (slug === null) return false;
        try {
          const sessionUrl = API_BASE_URL
            ? `${API_BASE_URL}/api/mssp-enclave/session`
            : resolveEnclaveUrl('/api/mssp-enclave/session');
          const meUrl = API_BASE_URL
            ? `${API_BASE_URL}/api/auth/me`
            : resolveEnclaveUrl('/api/auth/me');

          const sessionResp = await fetch(sessionUrl, {
            method: 'GET',
            credentials: 'include',
            headers: {
              Accept: 'application/json',
              'X-Nano-Enclave-Slug': slug,
            },
          });

          if (sessionResp.status === 401) {
            return false;
          }

          if (sessionResp.ok) {
            const hydrated = (await sessionResp.json()) as {
              grant_id?: string;
              enclave_slug?: string;
              enclave_display_name?: string;
              compliance_tags?: string[];
              reason?: string;
              mssp_org?: string;
              role_granted?: string;
              ticket_ref?: string;
              mfa_method?: string;
              break_glass?: boolean;
              entered_at?: string;
              expires_at?: string;
              server_now?: string;
              access_token?: string;
            };
            const bearer =
              typeof hydrated.access_token === 'string' ? hydrated.access_token.trim() : '';
            const meResp = await fetch(meUrl, {
              method: 'GET',
              credentials: 'include',
              headers: {
                Accept: 'application/json',
                ...(bearer ? { Authorization: `Bearer ${bearer}` } : {}),
              },
            });
            if (!meResp.ok) return false;
            const userInfo = (await meResp.json()) as User;
            if (!userInfo || typeof userInfo.id !== 'string') return false;

            const serverNowMs = hydrated.server_now ? Date.parse(hydrated.server_now) : Number.NaN;
            const serverClockOffsetMs = Number.isFinite(serverNowMs)
              ? serverNowMs - Date.now()
              : undefined;
            const expMs = hydrated.expires_at ? Date.parse(hydrated.expires_at) : Number.NaN;
            const adjustedNowMs = Date.now() + (serverClockOffsetMs ?? 0);
            const remainingSecs = Number.isFinite(expMs)
              ? Math.max(1, Math.floor((expMs - adjustedNowMs) / 1000))
              : 900;
            if (bearer) {
              setAccessToken(bearer, remainingSecs, userInfo.id);
            } else {
              setCookieOnlySession(userInfo.id);
            }

            // Preserve UI-only display metadata from the pivot handoff when talking to an
            // older enclave build that has not yet emitted `enclave_display_name` / `compliance_tags`.
            const priorBanner = loadEnclaveBannerContext(hydrated.enclave_slug || slug);
            const displayName =
              hydrated.enclave_display_name?.trim() || priorBanner?.enclaveDisplayName;
            const complianceTags =
              Array.isArray(hydrated.compliance_tags) && hydrated.compliance_tags.length > 0
                ? hydrated.compliance_tags
                : priorBanner?.complianceTags;
            const reason = hydrated.reason?.trim() || priorBanner?.reason;

            const bannerCtx = {
              enclaveSlug: hydrated.enclave_slug || slug,
              ...(displayName ? { enclaveDisplayName: displayName } : {}),
              ...(complianceTags && complianceTags.length > 0 ? { complianceTags } : {}),
              ...(reason ? { reason } : {}),
              ...(priorBanner?.houseRules && priorBanner.houseRules.length > 0
                ? { houseRules: priorBanner.houseRules }
                : {}),
              ...(hydrated.mssp_org ? { msspOrg: hydrated.mssp_org } : {}),
              ...(hydrated.grant_id ? { grantId: hydrated.grant_id } : {}),
              ...(hydrated.ticket_ref ? { ticketRef: hydrated.ticket_ref } : {}),
              ...(hydrated.role_granted ? { roleGranted: hydrated.role_granted } : {}),
              ...(hydrated.mfa_method ? { mfaMethod: hydrated.mfa_method } : {}),
              breakGlass: Boolean(hydrated.break_glass),
              ...(hydrated.entered_at ? { enteredAt: hydrated.entered_at } : {}),
              ...(hydrated.expires_at ? { expiresAt: hydrated.expires_at } : {}),
              ...(serverClockOffsetMs !== undefined ? { serverClockOffsetMs } : {}),
            };
            persistEnclaveBannerContext(bannerCtx);
            setEnclaveSessionContext(bannerCtx);

            setState({
              user: userInfo,
              isAuthenticated: true,
              isLoading: false,
              error: null,
            });
            return true;
          }

          if (sessionResp.status !== 403 && sessionResp.status !== 404) {
            return false;
          }

          const resp = await fetch(meUrl, {
            method: 'GET',
            credentials: 'include',
            headers: { Accept: 'application/json' },
          });
          if (!resp.ok) return false;
          const userInfo = (await resp.json()) as User;
          if (!userInfo || typeof userInfo.id !== 'string') return false;
          setCookieOnlySession(userInfo.id);
          setState({
            user: userInfo,
            isAuthenticated: true,
            isLoading: false,
            error: null,
          });
          return true;
        } catch {
          return false;
        }
      };

      // NAN-5483: no presence cookie means the API never issued (or has
      // cleared) a refresh cookie — the probe could only 400, which the
      // browser logs in red on every signed-out load. Skip it (unless inside
      // `/t/<slug>` where an HttpOnly pivot cookie may already authenticate us).
      if (!getDemoRefreshToken() && !shouldProbeSilentRefresh(API_BASE_URL)) {
        if (await adoptEnclaveCookieSession()) {
          return;
        }
        setState(prev => ({ ...prev, isLoading: false }));
        return;
      }

      // Attempt silent refresh via HttpOnly cookie; if that fails inside `/t/<slug>`,
      // still check whether a fresh HttpOnly pivot cookie is active on `/api/auth/me`.
      const refreshed = await refreshAuth(true);
      if (!refreshed) {
        await adoptEnclaveCookieSession();
      }
    };

    initAuth();

    // Listen for logout events from other tabs
    let channel: BroadcastChannel | null = null;
    try {
      channel = new BroadcastChannel(enclaveChannelName(AUTH_CHANNEL_NAME));
      channel.onmessage = (event) => {
        if (event.data?.type === 'logout') {
          clearAccessToken();
          if (refreshTimeoutRef.current) {
            clearTimeout(refreshTimeoutRef.current);
            refreshTimeoutRef.current = null;
          }
          setState({
            user: null,
            isAuthenticated: false,
            isLoading: false,
            error: null,
          });
        }
      };
    } catch {
      // BroadcastChannel not supported
    }

    return () => {
      if (refreshTimeoutRef.current) {
        clearTimeout(refreshTimeoutRef.current);
      }
      channel?.close();
    };
  }, [refreshAuth, handleAuthFailure]);

  // The sign-in responses do not say whether the user's roles hide log sources
  // (refresh and /api/auth/me do). Read it in the background: only the hunt
  // pages use it, and the server refuses the write either way.
  const fillSourceRestricted = useCallback(async (user: User, accessToken: string): Promise<void> => {
    if (user.source_restricted !== undefined) return;
    try {
      const me = await apiRequest<User>('/api/auth/me', { signal: AbortSignal.timeout(10_000) }, accessToken);
      if (typeof me?.source_restricted !== 'boolean') return;
      setState(prev => (prev.user?.id === user.id ? { ...prev, user: { ...prev.user, source_restricted: me.source_restricted } } : prev));
    } catch {
      // Unknown: the pages stay as they are.
    }
  }, []);

  // Login with email and password (may return MFA challenge)
  const login = useCallback(async (email: string, password: string): Promise<LoginOutcome> => {
    setState(prev => ({ ...prev, isLoading: true, error: null }));
    setMfaPending(false);
    setMfaSetupPending(false);
    setChallengeToken(null);

    try {
      // Use raw fetch to inspect the response shape (may be MFA challenge)
      const response = await apiRequest<Record<string, unknown>>('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({ email, password }),
      });

      // Check if MFA is required
      if (response.mfa_required) {
        setChallengeToken(response.challenge_token as string);
        setMfaPending(true);
        setState(prev => ({ ...prev, isLoading: false, error: null }));
        return 'mfa'; // Don't navigate — Login page will show MFA form
      }

      // Check if MFA setup is required (admin-enforced)
      if (response.mfa_setup_required) {
        setChallengeToken(response.challenge_token as string);
        setMfaSetupPending(true);
        setState(prev => ({ ...prev, isLoading: false, error: null }));
        return 'mfa_setup'; // Don't navigate — Login page will redirect to MFA setup
      }

      // Normal login success
      const authResponse = response as unknown as {
        user: User;
        tokens: { access_token: string; refresh_token: string; expires_in: number };
      };
      setAccessToken(authResponse.tokens.access_token, authResponse.tokens.expires_in, authResponse.user.id);

      setState({
        user: authResponse.user,
        isAuthenticated: true,
        isLoading: false,
        error: null,
      });

      scheduleTokenRefresh(authResponse.tokens.expires_in);
      void fillSourceRestricted(authResponse.user, authResponse.tokens.access_token);
      return 'authenticated';
    } catch (error) {
      const message = error instanceof AuthError
        ? error.message
        : 'An unexpected error occurred';

      setState(prev => ({
        ...prev,
        isLoading: false,
        error: message,
      }));
      throw error;
    }
  }, [scheduleTokenRefresh, fillSourceRestricted]);

  // Verify MFA challenge (TOTP code or backup code)
  const verifyMfa = useCallback(async (code: string): Promise<void> => {
    if (!challengeToken) throw new Error('No MFA challenge pending');

    setState(prev => ({ ...prev, isLoading: true, error: null }));

    try {
      const response = await apiRequest<{
        user: User;
        tokens: { access_token: string; refresh_token: string; expires_in: number };
      }>('/api/auth/mfa/challenge', {
        method: 'POST',
        body: JSON.stringify({ challenge_token: challengeToken, code }),
      });

      setAccessToken(response.tokens.access_token, response.tokens.expires_in, response.user.id);
      setMfaPending(false);
      setMfaSetupPending(false);
      setChallengeToken(null);

      setState({
        user: response.user,
        isAuthenticated: true,
        isLoading: false,
        error: null,
      });

      scheduleTokenRefresh(response.tokens.expires_in);
      void fillSourceRestricted(response.user, response.tokens.access_token);
    } catch (error) {
      const message = error instanceof AuthError
        ? error.message
        : 'Invalid code — please try again';

      setState(prev => ({
        ...prev,
        isLoading: false,
        error: message,
      }));
      throw error;
    }
  }, [challengeToken, scheduleTokenRefresh, fillSourceRestricted]);

  // Cancel MFA challenge (go back to login)
  const cancelMfa = useCallback(() => {
    setMfaPending(false);
    setMfaSetupPending(false);
    setChallengeToken(null);
    setState(prev => ({ ...prev, error: null }));
  }, []);

  // Start a demo session (no credentials needed)
  const loginAsDemo = useCallback(async (displayName?: string): Promise<void> => {
    setState(prev => ({ ...prev, isLoading: true, error: null }));

    try {
      const response = await api.demo.createSession(displayName);

      setAccessToken(response.auth.access_token, response.auth.expires_in, response.auth.user.id);

      const demoUser = {
        id: response.auth.user.id,
        email: `demo-${response.session_id}@demo.nano.local`,
        name: response.auth.user.name,
        roles: response.auth.user.roles,
        permissions: response.auth.user.permissions,
      };

      // Persist demo session in sessionStorage for page reload survival
      persistDemoSession(response.auth.access_token, response.auth.refresh_token, response.auth.expires_in, demoUser);

      setState({
        user: demoUser,
        isAuthenticated: true,
        isLoading: false,
        error: null,
      });

      scheduleTokenRefresh(response.auth.expires_in);
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Failed to start demo session';
      setState(prev => ({ ...prev, isLoading: false, error: message }));
      throw error;
    }
  }, [scheduleTokenRefresh]);

  // Claim a demo session by one-time token (from unique link)
  const claimDemoToken = useCallback(async (token: string): Promise<void> => {
    setState(prev => ({ ...prev, isLoading: true, error: null }));

    try {
      const response = await api.demo.claimToken(token);

      setAccessToken(response.auth.access_token, response.auth.expires_in, response.auth.user.id);

      const demoUser = {
        id: response.auth.user.id,
        email: `demo-${response.session_id}@demo.nano.local`,
        name: response.auth.user.name,
        roles: response.auth.user.roles,
        permissions: response.auth.user.permissions,
      };

      persistDemoSession(response.auth.access_token, response.auth.refresh_token, response.auth.expires_in, demoUser);

      setState({
        user: demoUser,
        isAuthenticated: true,
        isLoading: false,
        error: null,
      });

      scheduleTokenRefresh(response.auth.expires_in);
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Invalid or expired demo link';
      setState(prev => ({ ...prev, isLoading: false, error: message }));
      throw error;
    }
  }, [scheduleTokenRefresh]);

  // Initiate OIDC login
  const loginWithOidc = useCallback(async (providerSlug: string, currentPath?: string): Promise<void> => {
    setState(prev => ({ ...prev, isLoading: true, error: null }));

    try {
      const redirectUri = `${window.location.origin}${resolveEnclaveUrl(`/auth/callback/${pathSegment(providerSlug)}`)}`;
      // Sanitize returnTo to prevent open redirect attacks
      const returnTo = sanitizeReturnPath(currentPath);

      const response = await apiRequest<{
        url: string;
        state: string;
      }>(`/api/auth/oidc/${pathSegment(providerSlug)}/authorize?redirect_uri=${encodeURIComponent(redirectUri)}`);

      // Store the state token client-side too so the callback page can do a
      // local sanity check before round-tripping. The server-side transaction
      // store (NAN-657) is the actual security boundary; this is just a UX
      // guard against navigating to /auth/callback with stale querystring.
      storeOidcState({
        state: response.state,
        providerSlug,
        redirectUri,
        returnTo,
      });

      // Redirect to OIDC provider
      window.location.href = response.url;
    } catch (error) {
      const message = error instanceof AuthError
        ? error.message
        : 'Failed to initiate SSO login';

      setState(prev => ({
        ...prev,
        isLoading: false,
        error: message,
      }));
      throw error;
    }
  }, []);

  // Handle OIDC callback - returns the redirect path instead of navigating
  const handleOidcCallback = useCallback(async (
    providerSlug: string,
    code: string,
    state: string,
  ): Promise<string> => {
    setState(prev => ({ ...prev, isLoading: true, error: null }));

    const storedState = getOidcState();

    // Local sanity check (UX). The server-side transaction store is the real
    // security boundary — it'll reject unknown/expired/replayed states regardless
    // of what we do here.
    if (!storedState || storedState.state !== state) {
      setState(prev => ({
        ...prev,
        isLoading: false,
        error: 'Invalid authentication state. Please try again.',
      }));
      clearOidcState();
      throw new Error('Invalid authentication state');
    }

    try {
      const response = await apiRequest<{
        user: User;
        tokens: {
          access_token: string;
          refresh_token: string;
          expires_in: number;
        };
      }>(`/api/auth/oidc/${pathSegment(providerSlug)}/callback`, {
        method: 'POST',
        body: JSON.stringify({
          code,
          state,
          redirect_uri: storedState.redirectUri,
        }),
      });

      // Access token in memory; refresh token already set as HttpOnly cookie by backend
      setAccessToken(response.tokens.access_token, response.tokens.expires_in, response.user.id);

      setState({
        user: response.user,
        isAuthenticated: true,
        isLoading: false,
        error: null,
      });

      scheduleTokenRefresh(response.tokens.expires_in);
      void fillSourceRestricted(response.user, response.tokens.access_token);

      clearOidcState();

      // Return the redirect path instead of navigating
      // Re-validate returnTo even though it was sanitized on storage (defense in depth)
      return sanitizeReturnPath(storedState.returnTo);
    } catch (error) {
      const message = error instanceof AuthError
        ? error.message
        : 'SSO authentication failed';

      setState(prev => ({
        ...prev,
        isLoading: false,
        error: message,
      }));
      clearOidcState();
      throw error;
    }
  }, [scheduleTokenRefresh, fillSourceRestricted]);

  // Logout - returns true when complete, caller handles navigation
  const logout = useCallback(async (): Promise<void> => {
    const token = getAccessToken();

    try {
      // Empty body — refresh token is in the HttpOnly cookie
      await apiRequest('/api/auth/logout', {
        method: 'POST',
        body: JSON.stringify({}),
      }, token ?? undefined);
    } catch {
      // Ignore logout errors, clear local state anyway
    }

    if (refreshTimeoutRef.current) {
      clearTimeout(refreshTimeoutRef.current);
    }

    clearAccessToken();
    // The server clears it too; this covers a logout request that failed.
    clearSessionPresenceCookie();
    setState({
      user: null,
      isAuthenticated: false,
      isLoading: false,
      error: null,
    });

    // Notify other tabs
    broadcastLogout();

    // Navigation handled by caller
  }, []);

  // Permission helpers
  const hasPermission = useCallback((permission: string): boolean => {
    if (!state.user) return false;
    if (isWithheldFromTenant(state.user, permission)) return false;
    // Admin has all permissions
    if (state.user.permissions.includes('*')) return true;
    return state.user.permissions.includes(permission);
  }, [state.user]);

  const hasAnyPermission = useCallback((permissions: string[]): boolean => {
    if (!state.user) return false;
    if (state.user.permissions.includes('*') && !state.user.tenant_limited) return true;
    return permissions.some(hasPermission);
  }, [state.user, hasPermission]);

  const hasAllPermissions = useCallback((permissions: string[]): boolean => {
    if (!state.user) return false;
    return permissions.every(hasPermission);
  }, [state.user, hasPermission]);

  const clearError = useCallback(() => {
    setState(prev => ({ ...prev, error: null }));
  }, []);

  const isDemoUser = state.user?.roles?.includes('demo_analyst') ?? false;

  const value: AuthContextType = {
    ...state,
    permissions: state.user?.permissions || [],
    isDemoUser,
    login,
    loginAsDemo,
    claimDemoToken,
    loginWithOidc,
    handleOidcCallback,
    logout,
    hasPermission,
    hasAnyPermission,
    hasAllPermissions,
    refreshAuth,
    clearError,
    mfaPending,
    mfaSetupPending,
    challengeToken,
    verifyMfa,
    cancelMfa,
  };

  return (
    <AuthContext.Provider value={value}>
      {children}
    </AuthContext.Provider>
  );
}

// ============================================================================
// Hook
// ============================================================================

export function useAuth(): AuthContextType {
  const context = useContext(AuthContext);
  if (context === undefined) {
    // NAN-5273: typed so the route boundary can recognize a stale module copy.
    throw new ProviderMissingError('useAuth', 'AuthProvider');
  }
  return context;
}

export function useAuthOptional(): AuthContextType | undefined {
  return useContext(AuthContext);
}

// ============================================================================
// Utility: Get OIDC state for callback handling
// ============================================================================

export { getOidcState, clearOidcState };

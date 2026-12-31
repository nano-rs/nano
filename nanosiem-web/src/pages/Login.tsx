// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Login page: a two-column split card (`AuthSplitShell`, shared with every
 * other sign-in surface).
 *
 * Left: the sign-in steps (choose method → password → MFA → done, plus the SSO
 * hand-off). Right (lg and up only): a quiet hero pane with a decorative
 * OCSF-style event stream, the release, and the transport. Everything is drawn
 * with the theme tokens, so it follows all nine themes; the theme strip in the
 * header lets someone switch themes before signing in.
 *
 * Real auth, nothing theatrical:
 *   - Email + password → `login(email, password)` from AuthContext
 *   - TOTP / backup code → `verifyMfa(code)`; MFA setup-required → `/mfa-setup`
 *   - SSO providers from `/api/auth/oidc/providers` → `loginWithOidc(slug, from)`
 *   - Which methods the tenant accepts from `/api/auth/methods` (NAN-2181)
 *   - Every SSO / login-mode presentation decision goes through
 *     `login-auth-methods.ts`; SSO is never behind a viewport gate (NAN-2179).
 *
 * Remembered method: with "Make my choice the default on this device" ticked,
 * the chosen method (a provider slug, or `email`) is stored under
 * `nano-login-default`. Next time, if that method is still offered, the page
 * opens on a "Welcome back" card. A fresh browser always lands on the full
 * method list with the email form visible (the e2e driver depends on it).
 *
 * Not exposed pre-auth: last-login user, IP, or anything tied to the email
 * being typed.
 */

import { useEffect, useRef, useState, type FormEvent } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { ArrowLeft, Check, Eye, EyeOff, RefreshCw } from 'lucide-react';

import { AuthSplitShell } from '@/components/auth/AuthSplitShell';
import {
  AUTH_FOCUS as FOCUS,
  AUTH_INPUT as INPUT,
  AUTH_LINK_BUTTON as LINK_BUTTON,
  AUTH_MUTED_LINK_BUTTON as MUTED_LINK_BUTTON,
  AUTH_PRIMARY_BUTTON as PRIMARY_BUTTON,
  AUTH_SECONDARY_BUTTON as SECONDARY_BUTTON,
  InlineError,
  StepHeader,
} from '@/components/auth/auth-ui';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { Checkbox } from '@/components/ui/checkbox';
import { sanitizeReturnPath, useAuth, type OidcProvider } from '@/contexts/AuthContext';
import { getSsoIcon } from '@/enterprise/components/icons/SsoIcons';
import { useCapabilities } from '@/hooks/use-capabilities';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { OUTSIDE_ARRIVAL_STATE } from '@/lib/search-auto-run';
import { enclaveStorageKey, resolveEnclaveUrl } from '@/lib/enclave-isolation';
import { cn } from '@/lib/utils';
import {
  SSO_PANEL_CLASS,
  resolveLoginMode,
  resolveSsoSurface,
  showPasswordPrompt,
  showSsoPanel,
  type OidcProviderRef,
  type SsoSurface,
} from './login-auth-methods';

const API_BASE_URL = import.meta.env.VITE_API_URL ?? '';

/** localStorage key for the remembered sign-in method (a provider slug or `email`). */
const LOGIN_DEFAULT_KEY = 'nano-login-default';
const EMAIL_METHOD = 'email';
const MAX_ATTEMPTS = 5;

type Step = 'email' | 'sso' | 'password' | 'mfa' | 'done';

function readDefault(): string | null {
  try {
    return window.localStorage.getItem(enclaveStorageKey(LOGIN_DEFAULT_KEY));
  } catch {
    return null;
  }
}

function writeDefault(value: string | null) {
  try {
    const key = enclaveStorageKey(LOGIN_DEFAULT_KEY);
    if (value === null) window.localStorage.removeItem(key);
    else window.localStorage.setItem(key, value);
  } catch {
    // Storage blocked (private mode, policy): the default is a convenience only.
  }
}

// ── Small pieces ───────────────────────────────────────────────────────

function BackButton({ onClick }: { onClick: () => void }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={cn(
        'inline-flex w-fit items-center gap-1.5 rounded-sm text-[12px] text-muted-foreground hover:text-foreground',
        FOCUS,
      )}
    >
      <ArrowLeft className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
      Back
    </button>
  );
}

function DefaultPill() {
  return (
    <span className="shrink-0 rounded-sm border border-[var(--border-2)] px-1 py-px font-mono text-[9.5px] tracking-[0.08em] text-primary">
      DEFAULT
    </span>
  );
}

/** Grid columns for the provider buttons: wide enough that long names never clip. */
function ssoGridClass(providers: readonly OidcProviderRef[]): string {
  if (providers.length <= 1) return 'grid-cols-1';
  if (providers.length === 2) {
    // Long names get a row each on narrow screens rather than clipping.
    return providers.some((p) => p.name.length > 10) ? 'grid-cols-1 sm:grid-cols-2' : 'grid-cols-2';
  }
  const short = providers.every((p) => p.name.length <= 10);
  return short ? 'grid-cols-2 sm:grid-cols-3' : 'grid-cols-1 sm:grid-cols-2';
}

function SsoButtons({
  providers,
  savedDefault,
  launching,
  disabled,
  onPick,
}: {
  providers: readonly OidcProviderRef[];
  savedDefault: string | null;
  launching: string | null;
  disabled: boolean;
  onPick: (provider: OidcProviderRef) => void;
}) {
  const single = providers.length === 1;
  return (
    <div role="group" aria-label="Single sign-on providers" className={cn('grid gap-2', ssoGridClass(providers))}>
      {providers.map((p) => {
        const Icon = getSsoIcon(p);
        const busy = launching === p.slug;
        return (
          <button
            // The public providers endpoint returns only {slug, name}; the slug
            // is unique per tenant.
            key={p.slug}
            type="button"
            onClick={() => onPick(p)}
            disabled={disabled}
            aria-label={`Continue with ${p.name}`}
            aria-busy={busy}
            title={p.name}
            className={cn(SECONDARY_BUTTON, 'h-10 min-w-0 justify-center px-3 text-[13px]')}
          >
            <Icon className="h-[18px] w-[18px] shrink-0 text-muted-foreground" />
            <span className="min-w-0 truncate">{single ? `Continue with ${p.name}` : p.name}</span>
            {savedDefault === p.slug && <DefaultPill />}
            {busy && <LoadingIcon variant="nano" className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />}
          </button>
        );
      })}
    </div>
  );
}

// ── Page ───────────────────────────────────────────────────────────────

export function Login() {
  const navigate = useNavigate();
  const location = useLocation();
  const {
    login,
    loginWithOidc,
    isAuthenticated,
    isLoading: authLoading,
    error: authError,
    clearError,
    mfaPending,
    mfaSetupPending,
    challengeToken,
    verifyMfa,
    cancelMfa,
  } = useAuth();

  useDocumentTitle('Login');

  // SSO/OIDC is enterprise-only (NAN-745). Open builds skip the providers
  // fetch and never render an SSO surface.
  const { capabilities, fallback: capabilitiesFallback } = useCapabilities();
  // Before `/api/capabilities` answers, `sso` is a fail-closed guess (false).
  // In an enterprise bundle treat SSO as still loading rather than resolving
  // to "no providers" (which would flash "No sign-in method is available" on
  // an SSO-only tenant, or the full list before a saved SSO default loads).
  const capabilitiesPending = capabilitiesFallback === true && __EDITION__ !== 'open';
  const ssoEnabled = capabilities.sso;
  // Only ever a safe in-app path, never `/login` itself (loop) or an
  // off-origin `//host` / `/\host` form: it feeds navigate(), /mfa-setup,
  // the OIDC round trip and the session-expired state below.
  const rawFrom = (location.state as { from?: string } | null)?.from;
  const returnTo = rawFrom ? sanitizeReturnPath(rawFrom) : undefined;

  const [step, setStep] = useState<Step>('email');
  // Direction of the last step change: 1 forward, -1 back (slide direction).
  const [dir, setDir] = useState<1 | -1>(1);
  const [email, setEmail] = useState(
    () => (location.state as { email?: string } | null)?.email ?? '',
  );
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [code, setCode] = useState('');
  const [backupMode, setBackupMode] = useState(false);
  const [busy, setBusy] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  // Per-identity count of failed password attempts. The server owns lockout;
  // this only drives the `attempt n/5` badge (asserted by e2e test_auth.py).
  const [attempts, setAttempts] = useState(0);

  const [oidcProviders, setOidcProviders] = useState<OidcProvider[]>([]);
  // Tracks which `providersReload` epoch has settled; staying behind
  // `providersReload` keeps SSO in the loading state synchronously on the very
  // render `ssoEnabled` flips false -> true (zero 1-frame flash before effects).
  const [providersSettledEpoch, setProvidersSettledEpoch] = useState(-1);
  // "Endpoint unreachable" vs "no providers configured" (NAN-2179).
  const [providersFailed, setProvidersFailed] = useState(false);
  const [providersReload, setProvidersReload] = useState(0);
  const [ssoTarget, setSsoTarget] = useState<OidcProviderRef | null>(null);
  const [ssoProgress, setSsoProgress] = useState(false);
  // NAN-2181: null until `/api/auth/methods` answers. Not defaulted to true:
  // that would flash a password form on every load of an SSO-only tenant.
  const [localPasswordEnabled, setLocalPasswordEnabled] = useState<boolean | null>(null);

  const [savedDefault, setSavedDefault] = useState<string | null>(readDefault);
  const [remember, setRemember] = useState(false);
  const [showAll, setShowAll] = useState(false);

  // Session-expired & invite-accepted notices survive clearing location state below.
  const [sessionExpired] = useState(
    () => !!(location.state as { sessionExpired?: boolean } | null)?.sessionExpired,
  );
  const [inviteAccepted] = useState(
    () => !!(location.state as { inviteAccepted?: boolean } | null)?.inviteAccepted,
  );

  const emailRef = useRef<HTMLInputElement>(null);
  const passwordRef = useRef<HTMLInputElement>(null);
  const codeRef = useRef<HTMLInputElement>(null);
  // True once the page has rendered. After that `authLoading` cycles come from
  // an in-flight login()/verifyMfa()/loginWithOidc(), which must stay inline:
  // swapping in the full-page spinner would flash between password and MFA.
  const shownRef = useRef(false);

  // Single source of truth for every SSO presentation decision on this page.
  const loadingProviders = capabilitiesPending || (ssoEnabled && providersSettledEpoch !== providersReload);
  const ssoSurface: SsoSurface = resolveSsoSurface({
    ssoEnabled: ssoEnabled || capabilitiesPending,
    loading: loadingProviders,
    failed: providersFailed,
    providers: oidcProviders,
  });
  const ssoProviders = ssoSurface.kind === 'providers' ? ssoSurface.providers : [];
  const loginMode = resolveLoginMode({ localPassword: localPasswordEnabled, sso: ssoSurface });
  const passwordPromptVisible = showPasswordPrompt(loginMode);

  // A remembered method only counts while it is still on offer.
  const defaultProvider =
    savedDefault && savedDefault !== EMAIL_METHOD
      ? ssoProviders.find((p) => p.slug === savedDefault) ?? null
      : null;
  // A default (and the "remember" checkbox) only means something when there is
  // more than one method to choose between.
  const methodCount = (passwordPromptVisible ? 1 : 0) + ssoProviders.length;
  const hasChoice = methodCount > 1;
  const defaultValid =
    !inviteAccepted &&
    hasChoice &&
    (savedDefault === EMAIL_METHOD ? passwordPromptVisible : defaultProvider !== null);
  const activeDefault = defaultValid ? savedDefault : null;
  // Remembered method while the provider list is still loading: wait rather
  // than flash the full list and then swap to the quick card. Applies to an
  // email default too, since whether there is a choice depends on the list.
  const defaultPending = !!savedDefault && ssoSurface.kind === 'loading';

  // ── Effects ──────────────────────────────────────────────────────────

  useEffect(() => {
    if (isAuthenticated && !authLoading) {
      // NAN-5235: the original URL was an arrival from outside the app.
      navigate(returnTo || '/', { replace: true, state: OUTSIDE_ARRIVAL_STATE });
    }
  }, [isAuthenticated, authLoading, navigate, returnTo]);

  // OIDC providers. Skipped in open-core builds (no SSO surface).
  useEffect(() => {
    if (!ssoEnabled) {
      setProvidersSettledEpoch(-1);
      return;
    }
    let cancelled = false;
    setProvidersFailed(false);
    fetch(API_BASE_URL ? `${API_BASE_URL}/api/auth/oidc/providers` : resolveEnclaveUrl('/api/auth/oidc/providers'))
      .then(async (res) => {
        if (!res.ok) throw new Error(`providers request failed: ${res.status}`);
        return (await res.json()) as OidcProvider[];
      })
      .then((providers) => {
        if (!cancelled) setOidcProviders(Array.isArray(providers) ? providers : []);
      })
      .catch(() => {
        // Never blocks sign-in: the page says SSO is unavailable rather than
        // pretending it isn't configured.
        if (!cancelled) {
          setOidcProviders([]);
          setProvidersFailed(true);
        }
      })
      .finally(() => {
        if (!cancelled) setProvidersSettledEpoch(providersReload);
      });
    return () => {
      cancelled = true;
    };
  }, [ssoEnabled, providersReload]);

  // NAN-2181: which methods this deployment accepts. A failure falls back to
  // password enabled; the server still refuses it on an SSO-only tenant.
  useEffect(() => {
    let cancelled = false;
    fetch(API_BASE_URL ? `${API_BASE_URL}/api/auth/methods` : resolveEnclaveUrl('/api/auth/methods'))
      .then(async (res) => {
        if (!res.ok) throw new Error(`auth methods request failed: ${res.status}`);
        return (await res.json()) as { localPassword: boolean };
      })
      .then((methods) => {
        if (!cancelled) setLocalPasswordEnabled(methods.localPassword !== false);
      })
      .catch(() => {
        if (!cancelled) setLocalPasswordEnabled(true);
      });
    return () => {
      cancelled = true;
    };
  }, [providersReload]);

  useEffect(() => {
    if (mfaPending) {
      setDir(1);
      setStep('mfa');
    }
  }, [mfaPending]);

  useEffect(() => {
    if (mfaSetupPending && challengeToken) {
      navigate('/mfa-setup', { state: { challengeToken, from: returnTo || '/' } });
    }
  }, [mfaSetupPending, challengeToken, navigate, returnTo]);

  // Drop `sessionExpired` / `inviteAccepted` from history state so a refresh
  // doesn't repeat the notice, but keep `from` so sign-in still returns to the
  // original page.
  useEffect(() => {
    if (sessionExpired || inviteAccepted) {
      navigate(location.pathname, { replace: true, state: returnTo ? { from: returnTo } : {} });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sessionExpired, inviteAccepted]);

  // SSO hand-off progress bar: start empty, then fill on the next frame.
  useEffect(() => {
    if (step !== 'sso') {
      setSsoProgress(false);
      return;
    }
    const id = requestAnimationFrame(() => setSsoProgress(true));
    return () => cancelAnimationFrame(id);
  }, [step]);

  // ── Handlers ─────────────────────────────────────────────────────────

  const go = (next: Step, direction: 1 | -1 = 1) => {
    setDir(direction);
    setStep(next);
  };

  const rememberChoice = (method: string) => {
    if (!remember) return;
    writeDefault(method);
    setSavedDefault(method);
  };

  const onEmailSubmit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const value = email.trim();
    if (!value) return;
    setEmail(value);
    rememberChoice(EMAIL_METHOD);
    clearError();
    setFormError(null);
    setAttempts(0); // Fresh identity → fresh attempt budget.
    setPassword('');
    setShowPassword(false);
    go('password');
  };

  const onPasswordSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (busy || !password) return;
    setBusy(true);
    setFormError(null);
    clearError();
    try {
      const outcome = await login(email, password);
      setAttempts(0);
      // 'done' only for a completed sign-in, so an MFA login never flashes
      // "Signed in". MFA setup stays here until the /mfa-setup effect
      // navigates; a full sign-in is navigated away by the isAuthenticated effect.
      if (outcome === 'authenticated') go('done');
      else if (outcome === 'mfa') go('mfa');
    } catch (err) {
      const next = Math.min(attempts + 1, MAX_ATTEMPTS);
      setAttempts(next);
      setFormError(err instanceof Error && err.message ? err.message : 'Invalid email or password');
      // The message is shown here; don't let it resurface on another step.
      clearError();
      requestAnimationFrame(() => passwordRef.current?.select());
    } finally {
      setBusy(false);
    }
  };

  const onMfaSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const value = code.replace(/\s/g, '');
    if (busy || !value) return;
    setBusy(true);
    clearError();
    try {
      await verifyMfa(value);
      go('done');
    } catch {
      // AuthContext sets `error`; it renders inline below the code field.
      setCode('');
      requestAnimationFrame(() => codeRef.current?.focus());
    } finally {
      setBusy(false);
    }
  };

  const startSso = async (provider: OidcProviderRef) => {
    rememberChoice(provider.slug);
    clearError();
    setSsoTarget(provider);
    go('sso');
    try {
      // #7030: return to the page that sent the analyst here, not /login.
      await loginWithOidc(provider.slug, returnTo);
    } catch {
      // AuthContext sets `error`; show it back on the method list.
      setSsoTarget(null);
      go('email', -1);
    }
  };

  const backToMethods = () => {
    clearError();
    setFormError(null);
    setSsoTarget(null);
    setPassword('');
    setShowPassword(false);
    setShowAll(true);
    go('email', -1);
  };

  const backFromMfa = () => {
    cancelMfa();
    setCode('');
    setBackupMode(false);
    setPassword('');
    go('password', -1);
  };

  const clearDefault = () => {
    writeDefault(null);
    setSavedDefault(null);
    setShowAll(true);
    setDir(1);
  };

  const showAllMethods = () => {
    setShowAll(true);
    setDir(1);
  };

  // ── View selection ───────────────────────────────────────────────────

  type View =
    | 'loading'
    | 'ssoOnlyLoading'
    | 'unavailable'
    | 'quick'
    | 'choose'
    | 'sso'
    | 'password'
    | 'mfa'
    | 'done';

  let view: View;
  if (step !== 'email') view = step;
  else if (loginMode.kind === 'loading' || (defaultPending && !showAll)) view = 'loading';
  else if (loginMode.kind === 'ssoOnlyLoading') view = 'ssoOnlyLoading';
  else if (loginMode.kind === 'ssoOnlyUnavailable') view = 'unavailable';
  else if (savedDefault && defaultValid && !showAll) view = 'quick';
  else view = 'choose';

  // Focus the step's main field when the view changes.
  useEffect(() => {
    if (view === 'choose' || (view === 'quick' && savedDefault === EMAIL_METHOD)) emailRef.current?.focus();
    else if (view === 'password') passwordRef.current?.focus();
    else if (view === 'mfa') codeRef.current?.focus();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [view]);

  // ── Initial auth probe ───────────────────────────────────────────────
  if (authLoading && !shownRef.current) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-background">
        <LoadingIcon variant="nano" className="h-6 w-6 text-primary" />
      </div>
    );
  }
  shownRef.current = true;

  // ── Step bodies ──────────────────────────────────────────────────────

  const ssoErrorBanner = authError && view !== 'mfa' && view !== 'password' && (
    <InlineError>
      <span>{authError}</span>
    </InlineError>
  );

  const sessionExpiredNotice = sessionExpired && (
    <div
      role="status"
      className="rounded-lg border border-border bg-[var(--card-2)] px-3 py-2 text-[12px] text-[var(--warning)]"
    >
      Your session expired. Sign in again to continue.
    </div>
  );

  const inviteAcceptedNotice = inviteAccepted && (
    <div
      role="status"
      className="flex items-center gap-2 rounded-lg border border-border bg-[var(--card-2)] px-3 py-2 text-[12px] text-[var(--success)]"
    >
      <Check className="h-3.5 w-3.5 shrink-0" strokeWidth={1.5} aria-hidden="true" />
      <span>Account activated. Sign in with your new password.</span>
    </div>
  );

  const emailForm = (submitLabel: string, isDefault: boolean) => (
    <form onSubmit={onEmailSubmit} className="flex flex-col gap-3">
      <div className="flex flex-col gap-1.5">
        <div className="flex items-center justify-between gap-2">
          <label htmlFor="login-email" className="text-[12px] font-medium text-foreground">
            Work email
          </label>
          {isDefault && <DefaultPill />}
        </div>
        <input
          ref={emailRef}
          id="login-email"
          name="email"
          type="email"
          autoComplete="username"
          spellCheck={false}
          autoCapitalize="off"
          enterKeyHint="next"
          required
          placeholder="you@company.co"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          className={INPUT}
        />
      </div>
      <button type="submit" className={PRIMARY_BUTTON}>
        {submitLabel}
      </button>
    </form>
  );

  const rememberBox = hasChoice && (
    <div className="flex min-h-6 items-center gap-2.5">
      <Checkbox
        id="login-remember-method"
        checked={remember}
        onCheckedChange={(v) => setRemember(v === true)}
        className="size-3.5"
      />
      <label
        htmlFor="login-remember-method"
        className="cursor-pointer select-none text-[12px] text-muted-foreground"
      >
        Make my choice the default on this device
      </label>
    </div>
  );

  const ssoSection = (() => {
    if (!showSsoPanel(step)) return null;
    if (loginMode.kind === 'ssoOnly') {
      return (
        <div className={SSO_PANEL_CLASS}>
          <SsoButtons
            providers={loginMode.providers}
            savedDefault={activeDefault}
            launching={ssoTarget?.slug ?? null}
            disabled={ssoTarget !== null}
            onPick={startSso}
          />
        </div>
      );
    }
    switch (ssoSurface.kind) {
      case 'hidden':
        return null;
      case 'loading':
        return (
          <div className={SSO_PANEL_CLASS}>
            <div className="flex h-10 items-center gap-2 rounded-lg border border-border bg-[var(--card-2)] px-3 text-[12px] text-muted-foreground">
              <LoadingIcon variant="nano" className="h-3.5 w-3.5" />
              Checking single sign-on providers…
            </div>
          </div>
        );
      case 'error':
        return (
          <div className={SSO_PANEL_CLASS}>
            <div className="flex min-h-10 items-center gap-2 rounded-lg border border-border bg-[var(--card-2)] px-3 py-2 text-[12px]">
              <span className="min-w-0 flex-1 text-[var(--warning)]">
                Single sign-on is unavailable right now. Email and password still work.
              </span>
              <button
                type="button"
                onClick={() => setProvidersReload((n) => n + 1)}
                className={cn(SECONDARY_BUTTON, 'h-7 shrink-0 px-2 text-[12px]')}
              >
                <RefreshCw className="h-3 w-3" strokeWidth={1.5} aria-hidden="true" />
                Retry
              </button>
            </div>
          </div>
        );
      case 'providers':
        return (
          <div className={SSO_PANEL_CLASS}>
            <SsoButtons
              providers={ssoSurface.providers}
              savedDefault={activeDefault}
              launching={ssoTarget?.slug ?? null}
              disabled={ssoTarget !== null}
              onPick={startSso}
            />
          </div>
        );
    }
  })();

  const renderView = () => {
    switch (view) {
      case 'loading':
        return (
          <div className="flex items-center gap-2 text-[12px] text-muted-foreground">
            <LoadingIcon variant="nano" className="h-3.5 w-3.5" />
            Checking sign-in options…
          </div>
        );

      case 'ssoOnlyLoading':
        return (
          <div className="flex flex-col gap-5">
            <StepHeader title="Sign in to nano" subtitle="Your organization requires single sign-on." />
            <div className="flex items-center gap-2 text-[12px] text-muted-foreground">
              <LoadingIcon variant="nano" className="h-3.5 w-3.5" />
              Loading single sign-on providers…
            </div>
          </div>
        );

      case 'unavailable':
        return (
          <div className="flex flex-col gap-5">
            <StepHeader title="Sign in to nano" />
            <div className="rounded-lg border border-destructive/40 bg-destructive/[0.08] px-3.5 py-3" role="alert">
              <div className="mb-1 text-[13px] font-medium text-foreground">No sign-in method is available</div>
              <div className="text-[12px] text-muted-foreground">
                {loginMode.kind === 'ssoOnlyUnavailable' && loginMode.reason === 'error'
                  ? 'Password sign-in is turned off and the single sign-on providers could not be loaded.'
                  : 'Password sign-in is turned off and no single sign-on provider is enabled.'}{' '}
                Contact an administrator.
              </div>
              <button
                type="button"
                onClick={() => setProvidersReload((n) => n + 1)}
                className={cn(SECONDARY_BUTTON, 'mt-2.5 h-7 px-2 text-[12px]')}
              >
                <RefreshCw className="h-3 w-3" strokeWidth={1.5} aria-hidden="true" />
                Retry
              </button>
            </div>
          </div>
        );

      case 'quick': {
        const isEmail = savedDefault === EMAIL_METHOD;
        const label = isEmail ? 'your work email' : defaultProvider?.name ?? '';
        const Icon = defaultProvider ? getSsoIcon(defaultProvider) : null;
        return (
          <div className="flex flex-col gap-5">
            <StepHeader title="Welcome back" subtitle={`You usually sign in with ${label}.`} />
            {inviteAcceptedNotice}
            {sessionExpiredNotice}
            {ssoErrorBanner}
            {isEmail ? (
              emailForm('Continue', false)
            ) : (
              defaultProvider && (
                <button
                  type="button"
                  onClick={() => startSso(defaultProvider)}
                  disabled={ssoTarget !== null}
                  aria-label={`Continue with ${defaultProvider.name}`}
                  className={PRIMARY_BUTTON}
                >
                  {Icon && (
                    <span className="flex h-[22px] w-[22px] shrink-0 items-center justify-center rounded-sm bg-background">
                      <Icon className="h-[16px] w-[16px] text-muted-foreground" />
                    </span>
                  )}
                  <span className="min-w-0 truncate">Continue with {defaultProvider.name}</span>
                </button>
              )
            )}
            <div className="flex flex-wrap items-center justify-between gap-3">
              <button type="button" onClick={showAllMethods} className={LINK_BUTTON}>
                Use a different method
              </button>
              <button type="button" onClick={clearDefault} className={MUTED_LINK_BUTTON}>
                Clear default
              </button>
            </div>
          </div>
        );
      }

      case 'choose': {
        const ssoOnly = loginMode.kind === 'ssoOnly';
        const subtitle = ssoOnly
          ? 'Your organization requires single sign-on.'
          : ssoSurface.kind === 'hidden'
            ? 'Use your work email to continue.'
            : 'Use your identity provider or your work email.';
        return (
          <div className="flex flex-col gap-5">
            <StepHeader title="Sign in to nano" subtitle={subtitle} />
            {inviteAcceptedNotice}
            {sessionExpiredNotice}
            {ssoErrorBanner}
            {ssoSection}
            {ssoSection && passwordPromptVisible && (
              <div className="flex items-center gap-3 font-mono text-[10.5px] text-muted-foreground" aria-hidden="true">
                <span className="h-px flex-1 bg-border" />
                OR
                <span className="h-px flex-1 bg-border" />
              </div>
            )}
            {passwordPromptVisible && emailForm('Continue', activeDefault === EMAIL_METHOD)}
            {rememberBox}
          </div>
        );
      }

      case 'sso': {
        const Icon = ssoTarget ? getSsoIcon(ssoTarget) : null;
        return (
          <div className="flex flex-col gap-5">
            <BackButton onClick={backToMethods} />
            <div className="flex min-w-0 items-start gap-3">
              {Icon && (
                <span className="mt-1 flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-border bg-[var(--card-2)]">
                  <Icon className="h-[18px] w-[18px] text-muted-foreground" />
                </span>
              )}
              <div className="min-w-0 flex-1 break-words">
                <StepHeader
                  title={`Redirecting to ${ssoTarget?.name ?? 'your identity provider'}`}
                  subtitle="Finish signing in with your identity provider. You'll come back here automatically."
                />
              </div>
            </div>
            <div
              role="progressbar"
              aria-label="Redirecting"
              className="h-1 overflow-hidden rounded-full bg-[var(--border-2)]"
            >
              <div
                className="h-full bg-primary transition-[width] duration-[1800ms] ease-in-out motion-reduce:transition-none"
                style={{ width: ssoProgress ? '90%' : '0%' }}
              />
            </div>
          </div>
        );
      }

      case 'password':
        return (
          <form onSubmit={onPasswordSubmit} className="flex flex-col gap-5">
            <BackButton onClick={backToMethods} />
            <StepHeader title="Enter your password" />
            <div className="flex h-10 items-center justify-between gap-3 rounded-lg border border-border bg-[var(--card-2)] px-3">
              <span className="min-w-0 truncate font-mono text-[12.5px] text-foreground">{email}</span>
              <button type="button" onClick={backToMethods} className={cn(LINK_BUTTON, 'shrink-0')}>
                Change
              </button>
            </div>
            {/* Lets password managers pair the password with the account. */}
            <input type="email" name="username" autoComplete="username" value={email} readOnly hidden />
            <div className="flex flex-col gap-1.5">
              <label htmlFor="login-password" className="text-[12px] font-medium text-foreground">
                Password
              </label>
              <div className="relative">
                <input
                  ref={passwordRef}
                  id="login-password"
                  name="password"
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="current-password"
                  enterKeyHint="done"
                  required
                  readOnly={busy}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  aria-invalid={formError ? true : undefined}
                  aria-describedby={formError ? 'login-password-error' : undefined}
                  className={cn(INPUT, 'pr-10')}
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                  aria-pressed={showPassword}
                  className={cn(
                    'absolute inset-y-0 right-0 flex w-10 items-center justify-center rounded-r-lg text-muted-foreground hover:text-foreground',
                    FOCUS,
                  )}
                >
                  {showPassword ? (
                    <EyeOff className="h-4 w-4" strokeWidth={1.5} aria-hidden="true" />
                  ) : (
                    <Eye className="h-4 w-4" strokeWidth={1.5} aria-hidden="true" />
                  )}
                </button>
              </div>
            </div>
            {formError && (
              <div id="login-password-error">
                <InlineError>
                  <span className="min-w-0 flex-1">
                    {formError}
                    {attempts >= 3 && (
                      <span className="mt-0.5 block text-muted-foreground">
                        If this keeps happening, ask an administrator to reset your password.
                      </span>
                    )}
                  </span>
                  <span className="shrink-0 rounded-sm border border-destructive/40 px-1.5 py-px font-mono text-[10.5px] tabular-nums">
                    {`attempt ${attempts}/${MAX_ATTEMPTS}`}
                  </span>
                </InlineError>
              </div>
            )}
            <button type="submit" disabled={busy} className={PRIMARY_BUTTON}>
              {busy && <LoadingIcon variant="nano" className="h-3.5 w-3.5" />}
              Sign in
            </button>
            {showSsoPanel(step) && ssoProviders.length > 0 && (
              <div className={cn(SSO_PANEL_CLASS, 'flex flex-col gap-2')}>
                <span className="text-[12px] text-muted-foreground">Or use single sign-on</span>
                <SsoButtons
                  providers={ssoProviders}
                  savedDefault={activeDefault}
                  launching={ssoTarget?.slug ?? null}
                  disabled={ssoTarget !== null || busy}
                  onPick={startSso}
                />
              </div>
            )}
          </form>
        );

      case 'mfa':
        return (
          <form onSubmit={onMfaSubmit} className="flex flex-col gap-5">
            <BackButton onClick={backFromMfa} />
            <StepHeader
              title="Two-step verification"
              subtitle={
                backupMode
                  ? 'Enter one of the backup codes you saved when you set up two-step verification.'
                  : 'Enter the 6-digit code from your authenticator app.'
              }
            />
            <div className="flex flex-col gap-1.5">
              <label htmlFor="login-mfa-code" className="text-[12px] font-medium text-foreground">
                {backupMode ? 'Backup code' : 'Authentication code'}
              </label>
              <input
                ref={codeRef}
                id="login-mfa-code"
                name="code"
                type="text"
                autoComplete="one-time-code"
                inputMode={backupMode ? 'text' : 'numeric'}
                pattern={backupMode ? undefined : '[0-9]{6}'}
                maxLength={backupMode ? 32 : 6}
                spellCheck={false}
                autoCapitalize="off"
                enterKeyHint="done"
                required
                readOnly={busy}
                placeholder={backupMode ? 'xxxx-xxxx' : '000000'}
                value={code}
                onChange={(e) =>
                  setCode(backupMode ? e.target.value : e.target.value.replace(/\D/g, '').slice(0, 6))
                }
                aria-invalid={authError ? true : undefined}
                aria-describedby={authError ? 'login-mfa-error' : undefined}
                className={cn(INPUT, 'h-12 text-center font-mono text-[20px] tracking-[0.4em]')}
              />
            </div>
            {authError && (
              <div id="login-mfa-error">
                <InlineError>
                  <span>{authError}</span>
                </InlineError>
              </div>
            )}
            <button
              type="submit"
              disabled={busy || (backupMode ? code.trim().length === 0 : code.length !== 6)}
              className={PRIMARY_BUTTON}
            >
              {busy && <LoadingIcon variant="nano" className="h-3.5 w-3.5" />}
              Verify
            </button>
            <button
              type="button"
              onClick={() => {
                setBackupMode((b) => !b);
                setCode('');
                clearError();
                codeRef.current?.focus();
              }}
              className={cn(LINK_BUTTON, 'w-fit')}
            >
              {backupMode ? 'Use authenticator code' : 'Use a backup code'}
            </button>
          </form>
        );

      case 'done':
        return (
          <div className="flex flex-col items-start gap-4" role="status">
            <span className="flex h-10 w-10 items-center justify-center rounded-full border border-border bg-[var(--card-2)] text-[var(--success)]">
              <Check className="h-5 w-5" strokeWidth={1.5} aria-hidden="true" />
            </span>
            <StepHeader title="Signed in" subtitle="Redirecting to nano…" />
          </div>
        );
    }
  };

  // Re-key on the view so each step slides/fades in (170ms). Entering only:
  // the next step mounts at once, so its inputs are there immediately.
  const viewKey = `${view}:${backupMode ? 'backup' : 'totp'}`;

  return (
    <AuthSplitShell themeTestId="login-theme" footer="Sessions are logged and tied to your identity for audit.">
      <div
        key={viewKey}
        className={cn(
          'animate-in fade-in-0 duration-[170ms] ease-out motion-reduce:animate-none motion-reduce:transition-none',
          dir > 0 ? 'slide-in-from-right-4' : 'slide-in-from-left-4',
        )}
      >
        {renderView()}
      </div>
    </AuthSplitShell>
  );
}

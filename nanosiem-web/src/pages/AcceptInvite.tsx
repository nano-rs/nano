// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Public single-use user invite acceptance page (`/invite`, NAN-6301).
 *
 * Security invariants:
 * - Reads the raw invite token from the URL fragment (`#token=...`) with a
 *   query-string (`?token=...`) fallback, and immediately scrubs it from the
 *   browser address bar and history via `window.history.replaceState`.
 * - Sends the token strictly in POST JSON bodies (`/api/auth/invite/preview`
 *   and `/api/auth/invite/accept`), never in GET URLs or query strings.
 * - Activation never mints a session or JWT: on success the user is routed to
 *   `/login` so org/enclave MFA enrollment and sign-in policies always apply.
 */

import { useEffect, useRef, useState, type ChangeEvent, type FormEvent, type ReactNode } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { Check, Eye, EyeOff } from 'lucide-react';
import { AuthSplitShell } from '@/components/auth/AuthSplitShell';
import {
  AUTH_FOCUS,
  AUTH_INPUT,
  AUTH_LABEL,
  AUTH_PRIMARY_BUTTON,
  AUTH_SECONDARY_BUTTON,
  InlineError,
  StepHeader,
} from '@/components/auth/auth-ui';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { Button } from '@/components/ui/button';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { api, ApiClientError, type InvitePreviewResponse } from '@/lib/api';
import { formatUTC } from '@/lib/date-utils';
import { PASSWORD_MAX_BYTES, PASSWORD_MIN_BYTES, unmetPasswordRequirements } from '@/lib/password';
import { cn } from '@/lib/utils';

const SHELL_PROPS = {
  themeTestId: 'invite-theme',
  contentClassName: 'max-w-[420px]',
  footer: 'Invite links are single-use and expire automatically.',
  heroTitle: 'Join nano.',
  heroSubtitle: 'Choose a password to activate your account and sign in.',
} as const;

type PagePhase = 'loading' | 'invalid' | 'error' | 'ready';

function parseTokenParam(raw: string): string | null {
  const cleaned = raw.startsWith('#') || raw.startsWith('?') ? raw.slice(1) : raw;
  if (!cleaned) return null;
  const value = new URLSearchParams(cleaned).get('token')?.trim();
  return value && value.length > 0 ? value : null;
}

/**
 * Extract the invite token from `#token=...` (preferred — never sent to HTTP
 * servers or proxy logs) or `?token=...` fallback. Checks `window.location`
 * first and falls back to React Router's `location` (for in-memory router tests).
 */
function readInviteTokenFromLocation(routerLocation: { hash: string; search: string }): string | null {
  if (typeof window !== 'undefined' && window.location) {
    const fromWindowHash = parseTokenParam(window.location.hash);
    if (fromWindowHash) return fromWindowHash;
    const fromWindowSearch = parseTokenParam(window.location.search);
    if (fromWindowSearch) return fromWindowSearch;
  }
  const fromRouterHash = parseTokenParam(routerLocation.hash);
  if (fromRouterHash) return fromRouterHash;
  return parseTokenParam(routerLocation.search);
}

function Field({
  id,
  label,
  children,
  hint,
  hintId,
}: {
  id: string;
  label: ReactNode;
  children: ReactNode;
  hint?: ReactNode;
  hintId?: string;
}) {
  return (
    <div className="flex flex-col gap-1.5">
      <label htmlFor={id} className={AUTH_LABEL}>
        {label}
      </label>
      {children}
      {hint && hintId ? <div id={hintId}>{hint}</div> : hint}
    </div>
  );
}

function RevealToggle({ shown, onToggle, what }: { shown: boolean; onToggle: () => void; what: string }) {
  return (
    <Button
      type="button"
      variant="ghost"
      size="icon"
      onClick={onToggle}
      aria-label={shown ? `Hide ${what}` : `Show ${what}`}
      aria-pressed={shown}
      className={cn(
        'absolute inset-y-0 right-0 h-full w-10 rounded-l-none rounded-r-lg text-muted-foreground hover:bg-transparent hover:text-foreground',
        AUTH_FOCUS,
      )}
    >
      {shown ? (
        <EyeOff className="h-4 w-4" strokeWidth={1.5} aria-hidden="true" />
      ) : (
        <Eye className="h-4 w-4" strokeWidth={1.5} aria-hidden="true" />
      )}
    </Button>
  );
}

function Hint({ ok, children }: { ok: boolean; children: ReactNode }) {
  return (
    <p className={cn('flex items-center gap-1.5 text-[11.5px]', ok ? 'text-[var(--success)]' : 'text-destructive')}>
      {ok ? (
        <Check className="h-3 w-3 shrink-0" strokeWidth={1.5} aria-hidden="true" />
      ) : (
        <span aria-hidden="true" className="h-1 w-1 shrink-0 rounded-full bg-destructive" />
      )}
      {children}
    </p>
  );
}

function isInvalidInviteError(err: unknown): boolean {
  if (err instanceof ApiClientError) {
    if (err.code === 'invalid_or_expired_invite') return true;
    // Only treat 4xx invite rejections as terminal; 429/5xx are retryable.
    if (err.status !== undefined && err.status !== 400) return false;
  }
  if (err instanceof Error) {
    return /invalid or has expired/i.test(err.message);
  }
  return false;
}

export function AcceptInvite() {
  const navigate = useNavigate();
  const location = useLocation();
  useDocumentTitle('Accept Invite');

  // Read once into memory before scrubbing so React StrictMode double-mounts
  // keep the token safely in component state without leaving it in the URL.
  const [inviteToken] = useState<string | null>(() => readInviteTokenFromLocation(location));
  const [phase, setPhase] = useState<PagePhase>(inviteToken ? 'loading' : 'invalid');
  const [retryNonce, setRetryNonce] = useState(0);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [preview, setPreview] = useState<InvitePreviewResponse | null>(null);
  const [name, setName] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirm, setShowConfirm] = useState(false);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const submitInFlightRef = useRef(false);

  // Immediately scrub `#token=...` / `?token=...` from the browser URL and
  // history while preserving React Router's internal `history.state` (`idx`/`key`).
  useEffect(() => {
    if (typeof window !== 'undefined' && window.location && (window.location.hash || window.location.search)) {
      window.history.replaceState(window.history.state, '', window.location.pathname);
    }
  }, []);

  // Validate and preview the invite token via POST JSON body.
  useEffect(() => {
    if (!inviteToken) {
      setPhase('invalid');
      return;
    }
    let cancelled = false;
    setPhase('loading');
    setPreviewError(null);
    api.auth
      .previewInvite(inviteToken)
      .then((res) => {
        if (cancelled) return;
        setPreview(res);
        setName(res.name);
        setPhase('ready');
      })
      .catch((err) => {
        if (cancelled) return;
        if (isInvalidInviteError(err)) {
          setPhase('invalid');
        } else {
          setPreviewError(
            err instanceof Error && err.message
              ? err.message
              : 'Unable to reach the server. Please try again.',
          );
          setPhase('error');
        }
      });
    return () => {
      cancelled = true;
    };
  }, [inviteToken, retryNonce]);

  const passwordErrors = password.length > 0 ? unmetPasswordRequirements(password) : [];
  const passwordsMatch = password === confirmPassword;
  const passwordInvalid = password.length > 0 && passwordErrors.length > 0;
  const confirmInvalid = confirmPassword.length > 0 && !passwordsMatch;
  const showPasswordHint = password.length > 0;
  const showConfirmHint = confirmPassword.length > 0 && (!passwordsMatch || password.length > 0);

  const onFieldChange = (setter: (value: string) => void) => (e: ChangeEvent<HTMLInputElement>) => {
    setter(e.target.value);
    if (error) setError(null);
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!inviteToken || isSubmitting || submitInFlightRef.current) return;
    setError(null);

    if (!name.trim()) {
      setError('Display name is required.');
      return;
    }
    if (!password) {
      setError('Password is required.');
      return;
    }
    if (passwordErrors.length > 0) {
      setError('Password does not meet requirements.');
      return;
    }
    if (password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }

    submitInFlightRef.current = true;
    setIsSubmitting(true);
    try {
      const res = await api.auth.acceptInvite({
        token: inviteToken,
        password,
        name: name.trim(),
      });
      navigate('/login', {
        replace: true,
        state: {
          inviteAccepted: true,
          email: res.email || preview?.email || '',
        },
      });
    } catch (err) {
      if (isInvalidInviteError(err)) {
        setPhase('invalid');
      } else {
        setError(err instanceof Error && err.message ? err.message : 'Unable to activate account.');
      }
    } finally {
      submitInFlightRef.current = false;
      setIsSubmitting(false);
    }
  };

  if (phase === 'loading') {
    return (
      <AuthSplitShell {...SHELL_PROPS}>
        <div className="flex items-center gap-2 text-[12px] text-muted-foreground" role="status">
          <LoadingIcon variant="nano" className="h-3.5 w-3.5" />
          Checking your invite link…
        </div>
      </AuthSplitShell>
    );
  }

  if (phase === 'error') {
    return (
      <AuthSplitShell {...SHELL_PROPS}>
        <div className="flex flex-col gap-5">
          <StepHeader
            title="Could not verify invite link"
            subtitle="A temporary error prevented checking your invite. Your link is still ready to retry."
          />
          <InlineError>
            <span>{previewError || 'Unable to reach the server. Please try again.'}</span>
          </InlineError>
          <div className="flex flex-col gap-2.5">
            <Button
              type="button"
              onClick={() => setRetryNonce((n) => n + 1)}
              className={AUTH_PRIMARY_BUTTON}
            >
              Try again
            </Button>
            <Link
              to="/login"
              className={cn(AUTH_SECONDARY_BUTTON, 'h-10 w-full justify-center px-4 text-[13px] font-medium')}
            >
              Back to sign in
            </Link>
          </div>
        </div>
      </AuthSplitShell>
    );
  }

  if (phase === 'invalid' || !preview) {
    return (
      <AuthSplitShell {...SHELL_PROPS}>
        <div className="flex flex-col gap-5">
          <StepHeader
            title="Invite link unavailable"
            subtitle="This link can no longer be used to activate an account."
          />
          <InlineError>
            <span>
              This invite link is invalid or has expired. Ask your administrator to generate a new invite link.
            </span>
          </InlineError>
          <Link
            to="/login"
            className={cn(AUTH_SECONDARY_BUTTON, 'h-10 w-full justify-center px-4 text-[13px] font-medium')}
          >
            Back to sign in
          </Link>
        </div>
      </AuthSplitShell>
    );
  }

  return (
    <AuthSplitShell {...SHELL_PROPS}>
      <form onSubmit={handleSubmit} className="flex flex-col gap-5">
        <StepHeader
          title="Set up your account"
          subtitle={
            <>
              Activate your account before{' '}
              <span className="font-mono text-foreground">{formatUTC(preview.expires_at)}</span>.
            </>
          }
        />

        {error && (
          <InlineError>
            <span>{error}</span>
          </InlineError>
        )}

        <Field id="invite-email" label="Email address">
          <input
            id="invite-email"
            name="email"
            type="email"
            value={preview.email}
            readOnly
            autoComplete="username"
            spellCheck={false}
            autoCapitalize="off"
            className={cn(AUTH_INPUT, 'font-mono bg-[var(--card-2)]')}
          />
        </Field>

        <Field id="invite-name" label="Display name">
          <input
            id="invite-name"
            name="name"
            type="text"
            placeholder="Your full name"
            value={name}
            onChange={onFieldChange(setName)}
            className={AUTH_INPUT}
            disabled={isSubmitting}
            autoComplete="name"
            enterKeyHint="next"
            required
          />
        </Field>

        <Field
          id="invite-password"
          label="Password"
          hintId="invite-password-hint"
          hint={
            password.length > 0 &&
            (passwordErrors.length > 0 ? (
              <div className="flex flex-col gap-1" data-testid="invite-password-requirements">
                <p className="text-[11.5px] text-muted-foreground">Password requirements:</p>
                {passwordErrors.map((errMsg, i) => (
                  <Hint key={i} ok={false}>
                    {errMsg}
                  </Hint>
                ))}
              </div>
            ) : (
              <Hint ok>Password meets all requirements</Hint>
            ))
          }
        >
          <div className="relative">
            <input
              id="invite-password"
              name="new-password"
              type={showPassword ? 'text' : 'password'}
              placeholder="••••••••••••"
              value={password}
              onChange={onFieldChange(setPassword)}
              className={cn(AUTH_INPUT, 'pr-10')}
              disabled={isSubmitting}
              autoComplete="new-password"
              enterKeyHint="next"
              aria-invalid={passwordInvalid}
              aria-describedby={showPasswordHint ? 'invite-password-hint' : undefined}
              minLength={PASSWORD_MIN_BYTES}
              maxLength={PASSWORD_MAX_BYTES}
              autoFocus
              required
            />
            <RevealToggle shown={showPassword} onToggle={() => setShowPassword((v) => !v)} what="password" />
          </div>
        </Field>

        <Field
          id="invite-confirm-password"
          label="Confirm password"
          hintId="invite-confirm-password-hint"
          hint={
            confirmPassword.length > 0 &&
            (!passwordsMatch ? (
              <Hint ok={false}>Passwords do not match</Hint>
            ) : (
              password.length > 0 && <Hint ok>Passwords match</Hint>
            ))
          }
        >
          <div className="relative">
            <input
              id="invite-confirm-password"
              name="confirm-password"
              type={showConfirm ? 'text' : 'password'}
              placeholder="••••••••••••"
              value={confirmPassword}
              onChange={onFieldChange(setConfirmPassword)}
              className={cn(AUTH_INPUT, 'pr-10')}
              disabled={isSubmitting}
              autoComplete="new-password"
              enterKeyHint="done"
              aria-invalid={confirmInvalid}
              aria-describedby={showConfirmHint ? 'invite-confirm-password-hint' : undefined}
              required
            />
            <RevealToggle
              shown={showConfirm}
              onToggle={() => setShowConfirm((v) => !v)}
              what="confirm password"
            />
          </div>
        </Field>

        <Button
          type="submit"
          className={AUTH_PRIMARY_BUTTON}
          disabled={isSubmitting || passwordErrors.length > 0 || !passwordsMatch}
        >
          {isSubmitting ? (
            <>
              <LoadingIcon variant="nano" className="h-3.5 w-3.5" />
              Activating account…
            </>
          ) : (
            'Activate account'
          )}
        </Button>
      </form>
    </AuthSplitShell>
  );
}

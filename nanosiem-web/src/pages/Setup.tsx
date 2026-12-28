// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * First-Run Setup Page
 * 
 * Creates the first admin account. Renders inside the shared
 * `AuthSplitShell` so first run looks like `/login` in every theme.
 *
 * e2e contract (tests/e2e/ui/driver.mjs `first_run_setup`): field ids
 * `#setupToken` (only when required), `#name`, `#email`, `#password`,
 * `#confirmPassword`; submit button name "Create Admin Account"; success
 * heading "Setup Complete!" then a redirect to /login.
 * 
 * Requirements: 13.1, 13.2, 13.3
 * - 13.1: Display setup wizard when no users exist
 * - 13.2: Require creating an admin account with email and password
 * - 13.3: Optionally allow configuring an OIDC provider
 */

import { useState, FormEvent, useEffect, useRef, type ChangeEvent, type ReactNode } from 'react';
import { useNavigate } from 'react-router-dom';
import { Check, CircleCheck, Eye, EyeOff } from 'lucide-react';
import { AuthSplitShell } from '@/components/auth/AuthSplitShell';
import {
  AUTH_FOCUS,
  AUTH_INPUT,
  AUTH_LABEL,
  AUTH_PRIMARY_BUTTON,
  InlineError,
  StepHeader,
} from '@/components/auth/auth-ui';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { PASSWORD_MAX_BYTES, PASSWORD_MIN_BYTES, unmetPasswordRequirements } from '@/lib/password';
import { resolveEnclaveUrl } from '@/lib/enclave-isolation';
import { cn } from '@/lib/utils';
import { Term } from '@/components/ui/term';

const API_BASE_URL = import.meta.env.VITE_API_URL ?? '';

interface SetupStatus {
  initialized: boolean;
  has_users: boolean;
  /** NAN-5237: initialize needs the installer's NANO_SETUP_TOKEN as a bearer. */
  setup_token_required?: boolean;
}

const SHELL_PROPS = {
  themeTestId: 'setup-theme',
  contentClassName: 'max-w-[420px]',
  footer: 'This account will have full administrative access to nano.',
  heroTitle: 'Welcome to nano.',
  heroSubtitle: 'Create your initial administrator account to secure this deployment.',
} as const;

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
  /** When set, the hint is wrapped in an element with this id for `aria-describedby`. */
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
    <button
      type="button"
      onClick={onToggle}
      aria-label={shown ? `Hide ${what}` : `Show ${what}`}
      aria-pressed={shown}
      className={cn(
        'absolute inset-y-0 right-0 flex w-10 items-center justify-center rounded-r-lg text-muted-foreground hover:text-foreground',
        AUTH_FOCUS,
      )}
    >
      {shown ? (
        <EyeOff className="h-4 w-4" strokeWidth={1.5} aria-hidden="true" />
      ) : (
        <Eye className="h-4 w-4" strokeWidth={1.5} aria-hidden="true" />
      )}
    </button>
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

export function Setup() {
  const navigate = useNavigate();
  useDocumentTitle('Setup');
  
  // Form state
  const [email, setEmail] = useState('');
  const [name, setName] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [setupToken, setSetupToken] = useState('');
  const [setupTokenRequired, setSetupTokenRequired] = useState(false);
  
  // UI state
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [isCheckingStatus, setIsCheckingStatus] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirm, setShowConfirm] = useState(false);
  
  // Password validation state
  const [passwordErrors, setPasswordErrors] = useState<string[]>([]);
  // Synchronous single-flight guard: two Enter presses in the same tick both
  // see `isSubmitting === false` before React re-renders.
  const submitInFlightRef = useRef(false);

  // Check setup status on mount
  useEffect(() => {
    let cancelled = false;
    const checkStatus = async () => {
      try {
        const response = await fetch(
          API_BASE_URL ? `${API_BASE_URL}/api/setup/status` : resolveEnclaveUrl('/api/setup/status'),
        );
        if (cancelled) return;
        if (response.ok) {
          const status: SetupStatus = await response.json();
          if (cancelled) return;
          if (status.initialized || status.has_users) {
            // System already initialized, redirect to login
            navigate('/login', { replace: true });
          }
          setSetupTokenRequired(status.setup_token_required === true);
        }
      } catch {
        // If we can't check status, show the setup form anyway
      } finally {
        if (!cancelled) setIsCheckingStatus(false);
      }
    };

    void checkStatus();
    return () => {
      cancelled = true;
    };
  }, [navigate]);

  // After a successful setup, redirect to sign in. The timer is cleared on
  // unmount so a navigation away never fires a stale redirect.
  useEffect(() => {
    if (!success) return;
    const id = window.setTimeout(() => navigate('/login', { replace: true }), 2000);
    return () => window.clearTimeout(id);
  }, [success, navigate]);

  // Validate password on change. NAN-2361 / NAN-4902: the shared mirror of
  // the server policy (auth/password.rs). The old hand-rolled checks used a
  // narrower special-character class than the server accepts.
  useEffect(() => {
    setPasswordErrors(password.length > 0 ? unmetPasswordRequirements(password) : []);
  }, [password]);

  // Editing any field clears a stale submit error.
  const onFieldChange = (setter: (value: string) => void) => (e: ChangeEvent<HTMLInputElement>) => {
    setter(e.target.value);
    if (error) setError(null);
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (isSubmitting || submitInFlightRef.current) return;
    setError(null);

    // Validate inputs
    if (setupTokenRequired && !setupToken.trim()) {
      setError('Setup token is required');
      return;
    }

    if (!email.trim()) {
      setError('Email is required');
      return;
    }

    if (!name.trim()) {
      setError('Name is required');
      return;
    }

    if (!password) {
      setError('Password is required');
      return;
    }

    if (passwordErrors.length > 0) {
      setError('Password does not meet requirements');
      return;
    }

    if (password !== confirmPassword) {
      setError('Passwords do not match');
      return;
    }

    submitInFlightRef.current = true;
    setIsSubmitting(true);

    try {
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (setupTokenRequired) headers.Authorization = `Bearer ${setupToken.trim()}`;
      const response = await fetch(
        API_BASE_URL ? `${API_BASE_URL}/api/setup/initialize` : resolveEnclaveUrl('/api/setup/initialize'),
        {
        method: 'POST',
        headers,
        body: JSON.stringify({
          email: email.trim(),
          name: name.trim(),
          password,
        }),
      });

      if (!response.ok) {
        const errorBody = await response.json().catch(() => ({ message: 'Setup failed' }));
        throw new Error(errorBody.message || errorBody.error || 'Setup failed');
      }

      // The success effect owns the delayed redirect to /login.
      setSuccess(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'An unexpected error occurred');
    } finally {
      submitInFlightRef.current = false;
      setIsSubmitting(false);
    }
  };

  // Show loading while checking status
  if (isCheckingStatus) {
    return (
      <AuthSplitShell {...SHELL_PROPS}>
        <div className="flex items-center gap-2 text-[12px] text-muted-foreground" role="status">
          <LoadingIcon variant="nano" className="h-3.5 w-3.5" />
          Checking setup status…
        </div>
      </AuthSplitShell>
    );
  }

  // Show success message
  if (success) {
    return (
      <AuthSplitShell {...SHELL_PROPS}>
        <div className="flex flex-col items-start gap-4" role="status">
          <span className="flex h-10 w-10 items-center justify-center rounded-full border border-border bg-[var(--card-2)] text-[var(--success)]">
            <CircleCheck className="h-5 w-5" strokeWidth={1.5} aria-hidden="true" />
          </span>
          <StepHeader
            title="Setup Complete!"
            subtitle="Your admin account has been created. Redirecting to sign in…"
          />
          <LoadingIcon variant="nano" className="h-4 w-4 text-primary" />
        </div>
      </AuthSplitShell>
    );
  }

  const passwordsMatch = password === confirmPassword;
  const passwordInvalid = password.length > 0 && passwordErrors.length > 0;
  const confirmInvalid = confirmPassword.length > 0 && !passwordsMatch;
  const showPasswordHint = password.length > 0;
  const showConfirmHint = confirmPassword.length > 0 && (!passwordsMatch || password.length > 0);

  return (
    <AuthSplitShell {...SHELL_PROPS}>
      <form onSubmit={handleSubmit} className="flex flex-col gap-5">
        <StepHeader title="Set up your admin account" subtitle="This is the first account on this deployment." />

        {error && (
          <InlineError>
            <span>{error}</span>
          </InlineError>
        )}

        {/* Setup token (NAN-5237): only when the server requires one */}
        {setupTokenRequired && (
          <Field
            id="setupToken"
            label="Setup token"
            hint={
              <p className="text-[11.5px] leading-relaxed text-muted-foreground">
                The installer printed this <Term id="setup-token">setup token</Term>. It is also saved as{' '}
                <span className="font-mono">NANO_SETUP_TOKEN</span> in the <span className="font-mono">.env</span>{' '}
                file in the install folder.
              </p>
            }
          >
            <input
              id="setupToken"
              type="password"
              value={setupToken}
              onChange={onFieldChange(setSetupToken)}
              className={cn(AUTH_INPUT, 'font-mono')}
              disabled={isSubmitting}
              autoComplete="off"
              spellCheck={false}
              autoFocus
            />
          </Field>
        )}

        <Field id="name" label="Full Name">
          <input
            id="name"
            type="text"
            placeholder="Admin User"
            value={name}
            onChange={onFieldChange(setName)}
            className={AUTH_INPUT}
            disabled={isSubmitting}
            autoComplete="name"
            autoFocus={!setupTokenRequired}
          />
        </Field>

        <Field id="email" label="Email Address">
          <input
            id="email"
            type="email"
            placeholder="admin@example.com"
            value={email}
            onChange={onFieldChange(setEmail)}
            className={AUTH_INPUT}
            disabled={isSubmitting}
            autoComplete="email"
            spellCheck={false}
            autoCapitalize="off"
          />
        </Field>

        <Field
          id="password"
          label="Password"
          hintId="setup-password-hint"
          hint={
            password.length > 0 &&
            (passwordErrors.length > 0 ? (
              <div className="flex flex-col gap-1" data-testid="setup-password-requirements">
                <p className="text-[11.5px] text-muted-foreground">Password requirements:</p>
                {passwordErrors.map((err, i) => (
                  <Hint key={i} ok={false}>
                    {err}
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
              id="password"
              type={showPassword ? 'text' : 'password'}
              placeholder="••••••••••••"
              value={password}
              onChange={onFieldChange(setPassword)}
              className={cn(AUTH_INPUT, 'pr-10')}
              disabled={isSubmitting}
              autoComplete="new-password"
              aria-invalid={passwordInvalid}
              aria-describedby={showPasswordHint ? 'setup-password-hint' : undefined}
              minLength={PASSWORD_MIN_BYTES}
              maxLength={PASSWORD_MAX_BYTES}
            />
            <RevealToggle shown={showPassword} onToggle={() => setShowPassword((v) => !v)} what="password" />
          </div>
        </Field>

        <Field
          id="confirmPassword"
          label="Confirm Password"
          hintId="setup-confirm-password-hint"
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
              id="confirmPassword"
              type={showConfirm ? 'text' : 'password'}
              placeholder="••••••••••••"
              value={confirmPassword}
              onChange={onFieldChange(setConfirmPassword)}
              className={cn(AUTH_INPUT, 'pr-10')}
              disabled={isSubmitting}
              autoComplete="new-password"
              aria-invalid={confirmInvalid}
              aria-describedby={showConfirmHint ? 'setup-confirm-password-hint' : undefined}
            />
            <RevealToggle
              shown={showConfirm}
              onToggle={() => setShowConfirm((v) => !v)}
              what="confirm password"
            />
          </div>
        </Field>

        <button
          type="submit"
          className={AUTH_PRIMARY_BUTTON}
          disabled={isSubmitting || passwordErrors.length > 0 || !passwordsMatch}
        >
          {isSubmitting ? (
            <>
              <LoadingIcon variant="nano" className="h-3.5 w-3.5" />
              Creating Account…
            </>
          ) : (
            'Create Admin Account'
          )}
        </button>
      </form>
    </AuthSplitShell>
  );
}

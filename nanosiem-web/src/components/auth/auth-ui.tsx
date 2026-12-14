// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Shared form kit for the sign-in surfaces that render inside
 * `AuthSplitShell` (`/login`, `/setup`, `/mfa-setup`, `/auth/callback`,
 * `/demo`, `/d/:token`). One source for input / button classes and the small
 * step pieces so every auth page looks the same in all nine themes.
 */

import { useEffect, useState, type ReactNode } from 'react';

import { cn } from '@/lib/utils';

export const AUTH_FOCUS =
  'outline-none focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--ring)]';

export const AUTH_INPUT = cn(
  'h-10 w-full rounded-lg border border-border bg-background px-3 text-[13px] text-foreground',
  'placeholder:text-muted-foreground/60 transition-colors hover:border-[var(--border-2)]',
  'outline-none focus-visible:border-primary read-only:opacity-70 disabled:opacity-50',
);

export const AUTH_PRIMARY_BUTTON = cn(
  'inline-flex h-10 w-full items-center justify-center gap-2 rounded-lg bg-primary px-4',
  'text-[13px] font-medium text-primary-foreground transition-opacity hover:opacity-90',
  'disabled:cursor-not-allowed disabled:opacity-50',
  AUTH_FOCUS,
);

export const AUTH_SECONDARY_BUTTON = cn(
  'inline-flex items-center gap-2 rounded-lg border border-border bg-card text-foreground transition-colors',
  'hover:border-[var(--border-2)] hover:bg-[var(--card-2)] disabled:cursor-not-allowed disabled:opacity-50',
  AUTH_FOCUS,
);

export const AUTH_LINK_BUTTON = cn(
  'rounded-sm text-[12px] text-primary underline-offset-2 hover:underline disabled:opacity-50',
  AUTH_FOCUS,
);

export const AUTH_MUTED_LINK_BUTTON = cn(
  'rounded-sm text-[12px] text-muted-foreground underline-offset-2 hover:text-foreground hover:underline',
  AUTH_FOCUS,
);

export const AUTH_LABEL = 'text-[12px] font-medium text-foreground';

export function StepHeader({ title, subtitle }: { title: ReactNode; subtitle?: ReactNode }) {
  return (
    <div className="flex flex-col gap-1.5">
      <h1 className="text-[24px] font-semibold leading-tight tracking-[-0.01em] text-foreground">{title}</h1>
      {subtitle && <p className="text-[13px] leading-relaxed text-muted-foreground">{subtitle}</p>}
    </div>
  );
}

/** Semantic destructive alert. Uses theme tokens only, so it reads in every theme. */
export function InlineError({ children, className, id }: { children: ReactNode; className?: string; id?: string }) {
  return (
    <div
      id={id}
      role="alert"
      className={cn(
        'flex items-start gap-2 rounded-lg border border-destructive/40 bg-destructive/[0.08] px-3 py-2 text-[12px] text-destructive',
        className,
      )}
    >
      {children}
    </div>
  );
}

/**
 * Thin primary progress track that fills to 90% on the next frame — the same
 * motion as `/login`'s SSO hand-off. Purely cosmetic.
 */
export function AuthProgress({ label, active = true }: { label: string; active?: boolean }) {
  const [filled, setFilled] = useState(false);
  useEffect(() => {
    if (!active) {
      setFilled(false);
      return;
    }
    const id = requestAnimationFrame(() => setFilled(true));
    return () => cancelAnimationFrame(id);
  }, [active]);
  return (
    <div role="progressbar" aria-label={label} className="h-1 overflow-hidden rounded-full bg-[var(--border-2)]">
      <div
        className="h-full bg-primary transition-[width] duration-[1800ms] ease-in-out motion-reduce:transition-none"
        style={{ width: filled ? '90%' : '0%' }}
      />
    </div>
  );
}

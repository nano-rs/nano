// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * App-wide loading indicator (NAN-2585 / Slide Shift) — replaces lucide `Loader2`.
 *
 * Three square tiles chasing around a 2×2 grid (`viewBox="0 0 52 52"`: 24×24
 * tiles, 4-unit gap, 28-unit stride, rx=1.5). Each tile slides 0.55s with
 * `cubic-bezier(0.65, 0, 0.35, 1)` easing and a 0.1s hold (7s full 4-corner
 * cycle), brightening from 0.35 → 1 → 0.35 while in motion. Keyframes live in
 * `src/index.css` (`.nano-loading-icon`), including the `prefers-reduced-motion`
 * static L-mark fallback.
 *
 * Drop-in for `<Loader2 className="h-4 w-4 animate-spin" />`: same 24px
 * default size, sized by className, colored by `currentColor` so it follows
 * active theme/semantic colors automatically. It animates itself, so an
 * `animate-spin` class is stripped rather than rotating the grid. Fill-based
 * by design — the 1.5 stroke-width icon convention does not apply.
 */
import { forwardRef, type SVGProps } from 'react';
import { cn } from '@/lib/utils';

function withoutSpin(className: string | undefined): string | undefined {
  return className
    ?.split(/\s+/)
    .filter((c) => c !== 'animate-spin')
    .join(' ');
}

export const LoadingIcon = forwardRef<SVGSVGElement, SVGProps<SVGSVGElement>>(
  ({ className, ...props }, ref) => (
    <svg
      ref={ref}
      xmlns="http://www.w3.org/2000/svg"
      width={24}
      height={24}
      viewBox="0 0 52 52"
      fill="currentColor"
      aria-hidden="true"
      className={cn('nano-loading-icon', withoutSpin(className))}
      {...props}
    >
      <rect className="nano-ss-b0" width="24" height="24" rx="1.5" />
      <rect className="nano-ss-b1" width="24" height="24" rx="1.5" />
      <rect className="nano-ss-b2" width="24" height="24" rx="1.5" />
    </svg>
  ),
);

LoadingIcon.displayName = 'LoadingIcon';

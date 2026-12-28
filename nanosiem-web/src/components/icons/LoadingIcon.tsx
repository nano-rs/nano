// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Contextual app-wide loading indicator (NAN-6190) — 6 domain-specific animated
 * SVG loaders replacing the single generic Slide Shift mark and lucide `Loader2`.
 *
 * Variants:
 * - `nano`: app boot, auth/session setup, workspace loading, route Suspense fallbacks
 * - `tail`: live event streaming, log search, rule testing, matches, distributed traces
 * - `sweep`: threat hunting, baselines/behavior, prevalence, MITRE coverage, rule scans, IOC sweeps
 * - `join`: alerts, cases, notebooks, risk, entities, SOAR automation flows
 * - `parse`: log sources, parsers, pipelines, ingestion setup, uploads, SIEM migration, Etch
 * - `stripes`: dashboards, observability, lookup tables, reports, settings, marketplace (default)
 *
 * Resolution precedence: explicit `variant` prop > nearest `<LoadingIconScope>` context > `'stripes'`.
 *
 * All animations and `@media (prefers-reduced-motion: reduce)` fallbacks live in
 * `src/index.css` (`.nano-loading-icon.ns-*`) so no `<style>` tags are emitted inside
 * React JSX (CSP-safe, zero duplicate stylesheet injection). Icons inherit `currentColor`
 * to match every theme and semantic token automatically, and `animate-spin` is stripped
 * so callers cannot accidentally rotate the custom motion.
 */
import {
  createContext,
  forwardRef,
  useContext,
  type CSSProperties,
  type ReactNode,
  type SVGProps,
} from 'react';
import { cn } from '@/lib/utils';

export type LoadingIconVariant = 'nano' | 'tail' | 'sweep' | 'join' | 'parse' | 'stripes';

export interface LoadingIconProps extends SVGProps<SVGSVGElement> {
  variant?: LoadingIconVariant;
}

interface LoaderCssVars extends CSSProperties {
  '--dx'?: string;
  '--dy'?: string;
}

const LoadingIconContext = createContext<LoadingIconVariant | undefined>(undefined);

/**
 * Provides a default `LoadingIconVariant` for all `<LoadingIcon />` instances
 * within its React subtree (including portaled Radix Sheets, Dialogs, and Popovers).
 * An explicit `variant` prop on `<LoadingIcon />` always takes precedence.
 */
export function LoadingIconScope({
  variant,
  children,
}: {
  variant: LoadingIconVariant;
  children: ReactNode;
}) {
  return (
    <LoadingIconContext.Provider value={variant}>
      {children}
    </LoadingIconContext.Provider>
  );
}

// eslint-disable-next-line react-refresh/only-export-components -- hook is part of the primitive's API
export function useLoadingIconVariant(): LoadingIconVariant | undefined {
  return useContext(LoadingIconContext);
}

function withoutSpin(className: string | undefined): string | undefined {
  return className
    ?.split(/\s+/)
    .filter((c) => c !== 'animate-spin')
    .join(' ');
}

const TAIL_ROWS = [
  { delay: '-0s', opacity: 1 },
  { delay: '-0.75s', opacity: 0.77 },
  { delay: '-1.5s', opacity: 0.52 },
  { delay: '-2.25s', opacity: 0.25 },
] as const;

const JOIN_PULSES = [
  { d: 'M3 4C13 4 9 12 18 12', delay: '-0.2s' },
  { d: 'M3 12H18', delay: '-0s' },
  { d: 'M3 20C13 20 9 12 18 12', delay: '-0.1s' },
] as const;

const PARSE_BITS = [
  { x: 6.6, dx: '3.8px', delay: '-0.16s' },
  { x: 10.6, dx: '0px', delay: '-0.08s' },
  { x: 14.6, dx: '-3.8px', delay: '-0s' },
] as const;

const STRIPES_TILES = [
  { x: 2, y: 4, opacity: 0.45, dx: '1px', dy: '-1px', delay: '-0.35s' },
  { x: 9, y: 4, opacity: 0.45, dx: '0px', dy: '-1px', delay: '-0.24s' },
  { x: 16, y: 4, opacity: 0.45, dx: '-1px', dy: '-1px', delay: '-0.13s' },
  { x: 2, y: 10, opacity: 0.7, dx: '1px', dy: '0px', delay: '-0.285s' },
  { x: 9, y: 10, opacity: 0.7, dx: '0px', dy: '0px', delay: '-0.175s' },
  { x: 16, y: 10, opacity: 0.7, dx: '-1px', dy: '0px', delay: '-0.065s' },
  { x: 2, y: 16, opacity: 0.95, dx: '1px', dy: '1px', delay: '-0.22s' },
  { x: 9, y: 16, opacity: 0.95, dx: '0px', dy: '1px', delay: '-0.11s' },
  { x: 16, y: 16, opacity: 0.95, dx: '-1px', dy: '1px', delay: '-0s' },
] as const;

function renderVariantGeometry(variant: LoadingIconVariant): ReactNode {
  switch (variant) {
    case 'nano':
      return (
        <>
          <g transform="translate(1 1) scale(.19904)">
            <path
              opacity="0.40"
              d="M88.43,11.05c0-6.08-4.97-11.05-11.05-11.05h-44.21c-6.08,0-11.05,4.97-11.05,11.05s-4.97,11.05-11.05,11.05S0,27.08,0,33.16v22.11c0,6.08,4.97,11.05,11.05,11.05s11.05-4.97,11.05-11.05v-22.11c0-6.08,4.97-11.05,11.05-11.05h44.21c6.08,0,11.05,4.97,11.05,11.05v66.32c0,6.08,4.97,11.05,11.05,11.05s11.05-4.97,11.05-11.05V33.16c0-6.08-4.97-11.05-11.05-11.05s-11.05-4.97-11.05-11.05Z"
            />
            <path
              className="nn-dot"
              d="M22.11,99.48c0-6.08-4.97-11.05-11.05-11.05S0,93.4,0,99.48s4.97,11.05,11.05,11.05,11.05-4.97,11.05-11.05Z"
            />
          </g>
          <path
            className="nn-trace"
            d="M3.2 12V7.6Q3.2 5.4 5.4 5.4Q7.6 5.4 7.6 3.2H16.4Q16.4 5.4 18.6 5.4Q20.8 5.4 20.8 7.6V20.8"
            pathLength={100}
            fill="none"
            stroke="currentColor"
            strokeLinecap="round"
            strokeLinejoin="round"
            strokeWidth={4.4}
            opacity={0}
          />
        </>
      );

    case 'tail':
      return TAIL_ROWS.map((row) => (
        <g key={row.delay} transform="translate(0 20)">
          <g className="nt-row" style={{ animationDelay: row.delay }} opacity={row.opacity}>
            <circle cx={3} cy={0} r={1.45} />
            <rect
              x={7}
              y={-1.35}
              width={15}
              height={2.7}
              rx={1.35}
              className="nt-write"
              style={{ animationDelay: row.delay }}
            />
          </g>
        </g>
      ));

    case 'sweep':
      return (
        <>
          <g fill="none" stroke="currentColor">
            <circle cx={12} cy={12} r={10.4} strokeWidth={1.6} opacity={0.47} />
            <circle cx={12} cy={12} r={5.65} strokeWidth={1.15} opacity={0.24} />
          </g>
          <g className="ns-arm">
            <path d="M12 12L3.5 6.05A10.4 10.4 0 0 1 12 1.6Z" opacity={0.14} />
            <path d="M12 12L8.45 2.23A10.4 10.4 0 0 1 12 1.6Z" opacity={0.16} />
            <path d="M12 12V1.6" stroke="currentColor" strokeWidth={1.8} strokeLinecap="round" />
          </g>
          <circle cx={12} cy={12} r={1.5} />
          <circle className="ns-hit" cx={17.5} cy={7.7} r={1.75} />
          <circle className="ns-hit" style={{ animationDelay: '-1.04s' }} cx={7.7} cy={16.3} r={1.65} />
        </>
      );

    case 'join':
      return (
        <>
          <g fill="none" stroke="currentColor" strokeWidth={1.65} strokeLinecap="round" opacity={0.32}>
            <path d="M3 4C13 4 9 12 18 12M3 20C13 20 9 12 18 12M3 12H18" />
          </g>
          <circle cx={3} cy={4} r={2} opacity={0.66} />
          <circle cx={3} cy={12} r={2} opacity={0.66} />
          <circle cx={3} cy={20} r={2} opacity={0.66} />
          <g fill="none" stroke="currentColor" strokeWidth={2.85} strokeLinecap="round">
            {JOIN_PULSES.map((pulse) => (
              <path
                key={pulse.d}
                className="nj-pulse"
                d={pulse.d}
                pathLength={100}
                strokeDasharray="5 120"
                opacity={0}
                style={{ animationDelay: pulse.delay }}
              />
            ))}
          </g>
          <circle className="nj-target" cx={19.5} cy={12} r={3.15} />
        </>
      );

    case 'parse':
      return (
        <>
          <g fill="none" stroke="currentColor" strokeWidth={2.1} strokeLinecap="round" strokeLinejoin="round">
            <path className="np-left" d="M6.2 3Q3.6 3 3.6 6V9Q3.6 11.4 1.4 12Q3.6 12.6 3.6 15V18Q3.6 21 6.2 21" />
            <path className="np-right" d="M17.8 3Q20.4 3 20.4 6V9Q20.4 11.4 22.6 12Q20.4 12.6 20.4 15V18Q20.4 21 17.8 21" />
          </g>
          {PARSE_BITS.map((bit) => {
            const style: LoaderCssVars = { '--dx': bit.dx, animationDelay: bit.delay };
            return (
              <rect
                key={bit.x}
                x={bit.x}
                y={10.4}
                width={3.2}
                height={3.2}
                rx={0.9}
                className="np-bit"
                style={style}
              />
            );
          })}
        </>
      );

    case 'stripes':
      return STRIPES_TILES.map((tile) => {
        const style: LoaderCssVars = {
          '--dx': tile.dx,
          '--dy': tile.dy,
          animationDelay: tile.delay,
        };
        return (
          <rect
            key={`${tile.x}-${tile.y}`}
            x={tile.x}
            y={tile.y}
            width={6}
            height={4}
            rx={1}
            opacity={tile.opacity}
            className="nst-tile"
            style={style}
          />
        );
      });
  }
}

export const LoadingIcon = forwardRef<SVGSVGElement, LoadingIconProps>(
  ({ variant, className, ...props }, ref) => {
    const contextVariant = useLoadingIconVariant();
    const resolvedVariant: LoadingIconVariant = variant ?? contextVariant ?? 'stripes';

    return (
      <svg
        ref={ref}
        xmlns="http://www.w3.org/2000/svg"
        width={24}
        height={24}
        viewBox="0 0 24 24"
        fill="currentColor"
        aria-hidden="true"
        data-loader-variant={resolvedVariant}
        className={cn('nano-loading-icon', `ns-${resolvedVariant}`, withoutSpin(className))}
        {...props}
      >
        {renderVariantGeometry(resolvedVariant)}
      </svg>
    );
  },
);

LoadingIcon.displayName = 'LoadingIcon';

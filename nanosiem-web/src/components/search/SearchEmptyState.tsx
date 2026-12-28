// SPDX-License-Identifier: AGPL-3.0-or-later

import { memo, useId } from 'react';
import { cn } from '@/lib/utils';
import './search-empty-state.css';

type BarTone = 'ts' | 'source' | 'field' | 'value';

interface LogBar {
  x: number;
  y: number;
  width: number;
  tone: BarTone;
}

const LOG_ROW_WIDTHS: readonly (readonly number[])[] = [
  [44, 64, 72, 38, 120, 26, 54],
  [44, 52, 96, 72, 96],
  [44, 58, 26, 38, 96, 72, 72],
  [44, 58, 120, 72, 120],
  [44, 64, 72, 120, 54, 96],
  [44, 52, 96, 72, 54, 26],
  [44, 58, 38, 26, 72, 72, 96],
  [44, 58, 54, 54, 26, 26, 38, 26],
  [44, 64, 38, 72, 120, 72, 26],
];

const BAR_START_X = 20;
const BAR_START_Y = 26;
const BAR_GAP_X = 12;
const BAR_STRIDE_Y = 26;
const BAR_HEIGHT = 8;
const BAR_RADIUS = 4;

const LOG_BARS: readonly LogBar[] = LOG_ROW_WIDTHS.flatMap((widths, rowIdx) => {
  const y = BAR_START_Y + rowIdx * BAR_STRIDE_Y;
  let x = BAR_START_X;
  return widths.map((width, colIdx) => {
    const tone: BarTone =
      colIdx === 0
        ? 'ts'
        : colIdx === 1
          ? 'source'
          : colIdx % 2 === 0
            ? 'field'
            : 'value';
    const bar: LogBar = { x, y, width, tone };
    x += width + BAR_GAP_X;
    return bar;
  });
});

const LENS_TRANSFORM = 'translate(208 60) scale(1.3) translate(-369.48 0)';

const LENS_HOLE_PATH =
  'M446.84,22.11c6.08,0,11.05,4.97,11.05,11.05v44.21c0,6.08-4.97,11.05-11.05,11.05h-44.21c-6.08,0-11.05-4.97-11.05-11.05v-44.21c0-6.08,4.97-11.05,11.05-11.05h44.21Z';

const LENS_OUTER_PATH =
  'M391.58,11.05c0,6.08-4.97,11.05-11.05,11.05s-11.05,4.97-11.05,11.05v44.21c0,6.08,4.97,11.05,11.05,11.05s11.05,4.97,11.05,11.05,4.97,11.05,11.05,11.05h44.21c6.08,0,11.05-4.97,11.05-11.05s4.97-11.05,11.05-11.05,11.05-4.97,11.05-11.05v-44.21c0-6.08-4.97-11.05-11.05-11.05s-11.05-4.97-11.05-11.05-4.97-11.05-11.05-11.05h-44.21c-6.08,0-11.05,4.97-11.05,11.05h0Z';

const LENS_RING_PATH = `${LENS_OUTER_PATH}${LENS_HOLE_PATH}`;

export interface SearchEmptyStateProps {
  className?: string;
}

/**
 * Frameless pre-search empty state for `/search` (NAN-6153).
 *
 * Renders the animated nano magnifying lens sweeping over dimmed log rows and
 * revealing lit tokens inside the lens aperture, with keyboard shortcut hints.
 */
export const SearchEmptyState = memo(function SearchEmptyState({
  className,
}: SearchEmptyStateProps) {
  const uid = useId().replace(/[^a-zA-Z0-9_-]/g, '');
  const holeId = `nano-empty-hole-${uid}`;
  const fadeId = `nano-empty-fade-${uid}`;
  const edgeId = `nano-empty-edge-${uid}`;
  const titleId = `nano-empty-title-${uid}`;

  return (
    <section
      className={cn('nano-empty', className)}
      data-testid="search-empty-state"
      aria-labelledby={titleId}
    >
      <svg
        className="nano-empty__art"
        aria-hidden="true"
        focusable="false"
        viewBox="0 0 560 270"
      >
        <defs>
          <clipPath id={holeId}>
            <path transform={LENS_TRANSFORM} d={LENS_HOLE_PATH} />
          </clipPath>
          <radialGradient id={fadeId} cx="50%" cy="50%" r="50%">
            <stop offset="35%" stopColor="white" />
            <stop offset="100%" stopColor="black" />
          </radialGradient>
          <mask id={edgeId}>
            <rect width="560" height="270" fill={`url(#${fadeId})`} />
          </mask>
        </defs>

        <g mask={`url(#${edgeId})`}>
          {LOG_BARS.map((bar, idx) => (
            <rect
              key={idx}
              x={bar.x}
              y={bar.y}
              width={bar.width}
              height={BAR_HEIGHT}
              rx={BAR_RADIUS}
              className={`nano-empty__dim-${bar.tone}`}
            />
          ))}
        </g>

        <g className="nano-empty__lens">
          <path
            className="nano-empty__lens-fill"
            transform={LENS_TRANSFORM}
            d={LENS_OUTER_PATH}
          />

          <g clipPath={`url(#${holeId})`}>
            <g className="nano-empty__lit">
              {LOG_BARS.map((bar, idx) => (
                <rect
                  key={idx}
                  x={bar.x}
                  y={bar.y}
                  width={bar.width}
                  height={BAR_HEIGHT}
                  rx={BAR_RADIUS}
                  className={`nano-empty__lit-${bar.tone}`}
                />
              ))}
            </g>
          </g>

          <path
            className="nano-empty__lens-ring"
            transform={LENS_TRANSFORM}
            fillRule="evenodd"
            d={LENS_RING_PATH}
          />

          <path
            className="nano-empty__lens-handle"
            d="M346 197l24 24"
            strokeWidth="28.700"
            strokeLinecap="round"
          />
        </g>
      </svg>

      <h2 id={titleId} className="nano-empty__title">
        No search yet
      </h2>
      <p className="nano-empty__body">
        Run a search to see the event stream and results.
      </p>
      <div className="nano-empty__keys">
        <span>
          <kbd>⌘↵</kbd>
          run
        </span>
        <span>
          <kbd>↓</kbd>
          history
        </span>
      </div>
    </section>
  );
});

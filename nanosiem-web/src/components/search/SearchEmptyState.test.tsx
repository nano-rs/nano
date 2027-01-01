// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import { SearchEmptyState } from './SearchEmptyState';

afterEach(cleanup);

describe('SearchEmptyState (NAN-6153 / NAN-6454)', () => {
  it('renders a decorative aria-hidden illustration without redundant pre-search heading copy', () => {
    render(<SearchEmptyState />);

    const container = screen.getByTestId('search-empty-state');
    expect(container.getAttribute('aria-hidden')).toBe('true');
    expect(screen.queryByRole('heading', { name: /No search yet/i })).toBeNull();
    expect(screen.queryByText(/Run a search to see the event stream and results/i)).toBeNull();
  });

  it('renders the animated nano lens SVG with matching dim and lit bar geometries', () => {
    const { container } = render(<SearchEmptyState />);

    const svg = container.querySelector('svg.nano-empty__art');
    expect(svg).toBeTruthy();
    expect(svg?.getAttribute('viewBox')).toBe('0 0 560 270');
    expect(svg?.getAttribute('aria-hidden')).toBe('true');

    const clipPath = svg?.querySelector('defs clipPath');
    const gradient = svg?.querySelector('defs radialGradient');
    const mask = svg?.querySelector('defs mask');
    expect(clipPath?.id).toMatch(/^nano-empty-hole-/);
    expect(gradient?.id).toMatch(/^nano-empty-fade-/);
    expect(mask?.id).toMatch(/^nano-empty-edge-/);

    const maskedGroup = svg?.querySelector(`g[mask="url(#${mask?.id})"]`);
    const lensGroup = svg?.querySelector('g.nano-empty__lens');
    const clippedGroup = lensGroup?.querySelector(`g[clip-path="url(#${clipPath?.id})"]`);
    const litGroup = clippedGroup?.querySelector('g.nano-empty__lit');
    expect(maskedGroup).toBeTruthy();
    expect(lensGroup).toBeTruthy();
    expect(litGroup).toBeTruthy();

    const dimRects = Array.from(maskedGroup?.querySelectorAll('rect') ?? []);
    const litRects = Array.from(litGroup?.querySelectorAll('rect') ?? []);
    expect(dimRects.length).toBe(58);
    expect(litRects.length).toBe(dimRects.length);

    // Every lit bar must align pixel-for-pixel with its dim counterpart.
    const coords = (rects: SVGRectElement[]) =>
      rects.map((r) => [r.getAttribute('x'), r.getAttribute('y'), r.getAttribute('width')]);
    expect(coords(litRects)).toEqual(coords(dimRects));

    // Lens fill, ring, and magnifying handle are present inside the drifting group.
    expect(lensGroup?.querySelector('path.nano-empty__lens-fill')).toBeTruthy();
    expect(lensGroup?.querySelector('path.nano-empty__lens-ring')?.getAttribute('fill-rule')).toBe(
      'evenodd',
    );
    expect(lensGroup?.querySelector('path.nano-empty__lens-handle')?.getAttribute('d')).toBe(
      'M346 197l24 24',
    );
  });

  it('assigns unique SVG def IDs when mounted multiple times', () => {
    const { container } = render(
      <>
        <SearchEmptyState />
        <SearchEmptyState />
      </>,
    );

    const clipIds = Array.from(container.querySelectorAll('clipPath')).map((el) => el.id);
    const maskIds = Array.from(container.querySelectorAll('mask')).map((el) => el.id);
    const gradIds = Array.from(container.querySelectorAll('radialGradient')).map((el) => el.id);

    expect(new Set(clipIds).size).toBe(2);
    expect(new Set(maskIds).size).toBe(2);
    expect(new Set(gradIds).size).toBe(2);
  });
});

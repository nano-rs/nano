// SPDX-License-Identifier: AGPL-3.0-or-later

// @vitest-environment jsdom
import { createRef } from 'react';
import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, render } from '@testing-library/react';
import {
  LoadingIcon,
  LoadingIconScope,
  useLoadingIconVariant,
  type LoadingIconVariant,
} from './LoadingIcon';

afterEach(cleanup);

const ALL_VARIANTS: ReadonlyArray<{
  variant: LoadingIconVariant;
  selector: string;
  count: number;
}> = [
  { variant: 'nano', selector: '.nn-trace', count: 1 },
  { variant: 'tail', selector: '.nt-row', count: 4 },
  { variant: 'sweep', selector: '.ns-hit', count: 2 },
  { variant: 'join', selector: '.nj-pulse', count: 3 },
  { variant: 'parse', selector: '.np-bit', count: 3 },
  { variant: 'stripes', selector: '.nst-tile', count: 9 },
];

describe('LoadingIcon', () => {
  it.each(ALL_VARIANTS)(
    'renders the $variant variant with exact base attributes and no embedded <style>',
    ({ variant, selector, count }) => {
      const { container } = render(<LoadingIcon variant={variant} />);
      const svg = container.querySelector('svg');

      expect(svg).toBeTruthy();
      expect(svg?.classList.contains('nano-loading-icon')).toBe(true);
      expect(svg?.classList.contains(`ns-${variant}`)).toBe(true);
      expect(svg?.getAttribute('data-loader-variant')).toBe(variant);
      expect(svg?.getAttribute('viewBox')).toBe('0 0 24 24');
      expect(svg?.getAttribute('aria-hidden')).toBe('true');
      expect(svg?.getAttribute('fill')).toBe('currentColor');
      expect(svg?.hasAttribute('variant')).toBe(false);
      expect(svg?.querySelector('style')).toBeNull();
      expect(svg?.querySelectorAll(selector)).toHaveLength(count);
      if (variant === 'tail') {
        expect(svg?.querySelectorAll(':scope > g')).toHaveLength(4);
      }
    },
  );

  it('defaults to stripes when neither variant prop nor LoadingIconScope is provided', () => {
    const { container } = render(<LoadingIcon />);
    const svg = container.querySelector('svg');

    expect(svg?.classList.contains('nano-loading-icon')).toBe(true);
    expect(svg?.classList.contains('ns-stripes')).toBe(true);
    expect(svg?.getAttribute('data-loader-variant')).toBe('stripes');
    expect(svg?.querySelectorAll('.nst-tile')).toHaveLength(9);
  });

  it('inherits variant from LoadingIconScope and overrides in nested scopes', () => {
    function Probe() {
      const scoped = useLoadingIconVariant();
      return <span data-testid="probe">{scoped ?? 'none'}</span>;
    }

    const { container, getAllByTestId } = render(
      <>
        <Probe />
        <LoadingIconScope variant="tail">
          <Probe />
          <LoadingIcon data-testid="outer" />
          <LoadingIconScope variant="sweep">
            <Probe />
            <LoadingIcon data-testid="inner" />
          </LoadingIconScope>
        </LoadingIconScope>
      </>,
    );

    const probes = getAllByTestId('probe').map((el) => el.textContent);
    expect(probes).toEqual(['none', 'tail', 'sweep']);

    const outer = container.querySelector('[data-testid="outer"]');
    expect(outer?.getAttribute('data-loader-variant')).toBe('tail');
    expect(outer?.classList.contains('ns-tail')).toBe(true);

    const inner = container.querySelector('[data-testid="inner"]');
    expect(inner?.getAttribute('data-loader-variant')).toBe('sweep');
    expect(inner?.classList.contains('ns-sweep')).toBe(true);
  });

  it('gives an explicit variant prop precedence over LoadingIconScope', () => {
    const { container } = render(
      <LoadingIconScope variant="parse">
        <LoadingIcon variant="join" />
      </LoadingIconScope>,
    );
    const svg = container.querySelector('svg');

    expect(svg?.getAttribute('data-loader-variant')).toBe('join');
    expect(svg?.classList.contains('ns-join')).toBe(true);
    expect(svg?.classList.contains('ns-parse')).toBe(false);
  });

  it('strips animate-spin while preserving other utility classes', () => {
    const { container } = render(
      <LoadingIcon variant="nano" className="w-4 h-4 animate-spin text-primary" />,
    );
    const svg = container.querySelector('svg');

    expect(svg?.classList.contains('animate-spin')).toBe(false);
    expect(svg?.classList.contains('nano-loading-icon')).toBe(true);
    expect(svg?.classList.contains('ns-nano')).toBe(true);
    expect(svg?.classList.contains('w-4')).toBe(true);
    expect(svg?.classList.contains('h-4')).toBe(true);
    expect(svg?.classList.contains('text-primary')).toBe(true);
  });

  it('forwards ref to the underlying SVGSVGElement', () => {
    const ref = createRef<SVGSVGElement>();
    render(<LoadingIcon ref={ref} variant="parse" />);

    expect(ref.current).toBeInstanceOf(SVGSVGElement);
    expect(ref.current?.getAttribute('data-loader-variant')).toBe('parse');
  });
});

// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import { SeverityBadge, StatusText, type StatusTone } from './status-text';

afterEach(cleanup);

describe('StatusText', () => {
  it.each<[StatusTone, string, string]>([
    ['neutral', 'text-muted-foreground', 'bg-muted-foreground'],
    ['success', 'text-success', 'bg-success'],
    ['warning', 'text-warning', 'bg-warning'],
    ['danger', 'text-destructive', 'bg-destructive'],
    ['info', 'text-primary', 'bg-primary'],
  ])('maps tone %s to semantic tokens without pulsing or pill borders', (tone, textCls, dotCls) => {
    render(
      <StatusText tone={tone} data-testid="status">
        Active
      </StatusText>,
    );
    const el = screen.getByTestId('status');
    expect(el.getAttribute('data-tone')).toBe(tone);
    expect(el.className).toContain(textCls);
    expect(el.className).not.toContain('border');
    expect(el.className).not.toContain('uppercase');
    const dot = el.querySelector('[data-slot="status-dot"]') as HTMLElement;
    expect(dot).toBeTruthy();
    expect(dot.getAttribute('aria-hidden')).toBe('true');
    expect(dot.className).toContain(dotCls);
    expect(dot.className).not.toContain('animate-ping');
    expect(dot.className).not.toContain('animate-pulse');
  });

  it('omits the static dot when dot={false}', () => {
    render(
      <StatusText tone="neutral" dot={false} data-testid="status">
        Idle
      </StatusText>,
    );
    const el = screen.getByTestId('status');
    expect(el.querySelector('[data-slot="status-dot"]')).toBeNull();
    expect(el.textContent).toBe('Idle');
  });
});

describe('SeverityBadge', () => {
  it('renders info and low as plain muted text with no dot or border', () => {
    const { rerender } = render(<SeverityBadge severity="info" data-testid="sev" />);
    let el = screen.getByTestId('sev');
    expect(el.textContent).toBe('Info');
    expect(el.getAttribute('data-severity')).toBe('info');
    expect(el.className).toContain('text-muted-foreground');
    expect(el.className).not.toContain('border');
    expect(el.className).not.toContain('uppercase');
    expect(el.querySelector('[data-slot="severity-dot"]')).toBeNull();

    rerender(<SeverityBadge severity="LOW" data-testid="sev" />);
    el = screen.getByTestId('sev');
    expect(el.textContent).toBe('Low');
    expect(el.getAttribute('data-severity')).toBe('low');
    expect(el.className).toContain('text-muted-foreground');
    expect(el.querySelector('[data-slot="severity-dot"]')).toBeNull();
  });

  it('renders medium as subtle text without warning/destructive color or box', () => {
    render(<SeverityBadge severity="medium" data-testid="sev" />);
    const el = screen.getByTestId('sev');
    expect(el.textContent).toBe('Medium');
    expect(el.getAttribute('data-severity')).toBe('medium');
    expect(el.className).toContain('text-fg-2');
    expect(el.className).not.toContain('text-warning');
    expect(el.className).not.toContain('text-destructive');
    expect(el.className).not.toContain('border');
    expect(el.querySelector('[data-slot="severity-dot"]')).toBeNull();
  });

  it('applies semantic --warning and --destructive emphasis only to high and critical', () => {
    const { rerender } = render(<SeverityBadge severity="high" data-testid="sev" />);
    let el = screen.getByTestId('sev');
    expect(el.textContent).toBe('High');
    expect(el.getAttribute('data-severity')).toBe('high');
    expect(el.className).toContain('text-warning');
    expect(el.className).not.toContain('uppercase');
    const highDot = el.querySelector('[data-slot="severity-dot"]') as HTMLElement;
    expect(highDot.className).toContain('bg-warning');
    expect(highDot.className).not.toContain('animate-ping');

    rerender(<SeverityBadge severity="CRITICAL" data-testid="sev" />);
    el = screen.getByTestId('sev');
    expect(el.textContent).toBe('Critical');
    expect(el.getAttribute('data-severity')).toBe('critical');
    expect(el.className).toContain('text-destructive');
    const critDot = el.querySelector('[data-slot="severity-dot"]') as HTMLElement;
    expect(critDot.className).toContain('bg-destructive');
    expect(critDot.className).not.toContain('animate-pulse');
  });

  it('normalizes aliases and supports prominent border only for high/critical', () => {
    const { rerender } = render(
      <SeverityBadge severity="informational" prominent data-testid="sev" />,
    );
    let el = screen.getByTestId('sev');
    expect(el.getAttribute('data-severity')).toBe('info');
    expect(el.textContent).toBe('Info');
    expect(el.className).not.toContain('border');

    rerender(<SeverityBadge severity="crit" prominent data-testid="sev" />);
    el = screen.getByTestId('sev');
    expect(el.getAttribute('data-severity')).toBe('critical');
    expect(el.className).toContain('border-destructive/30');
    expect(el.className).toContain('bg-destructive/10');
  });

  it('allows a custom label override and handles nullish severity safely', () => {
    const { rerender } = render(
      <SeverityBadge severity="info" label="Informational" data-testid="sev" />,
    );
    expect(screen.getByTestId('sev').textContent).toBe('Informational');

    rerender(<SeverityBadge severity={undefined} data-testid="sev" />);
    const el = screen.getByTestId('sev');
    expect(el.getAttribute('data-severity')).toBe('info');
    expect(el.textContent).toBe('Info');
  });
});

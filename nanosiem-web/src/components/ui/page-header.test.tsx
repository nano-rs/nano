// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import { MetaRow, PageHeader } from './page-header';
import { SectionLabel } from './section-label';

afterEach(cleanup);

describe('MetaRow', () => {
  it('renders items spaced by flex gaps with no middle-dot separators', () => {
    render(
      <MetaRow
        data-testid="meta"
        items={[<span key="a">24 open</span>, null, false, '', <span key="b">3 critical</span>]}
      />,
    );
    const row = screen.getByTestId('meta');
    expect(row.className).toContain('gap-x-4');
    expect(row.className).toContain('gap-y-1');
    expect(row.className).toContain('text-[11px]');
    expect(row.className).toContain('text-muted-foreground');
    expect(row.textContent).not.toContain('·');
    expect(screen.getByText('24 open')).toBeTruthy();
    expect(screen.getByText('3 critical')).toBeTruthy();
  });

  it('returns null when empty or all items are falsy', () => {
    const { container } = render(<MetaRow items={[null, undefined, false, '']} />);
    expect(container.firstChild).toBeNull();
  });

  it('renders raw children directly when items prop is omitted', () => {
    render(
      <MetaRow data-testid="meta">
        <span>revision 7</span>
        <span>updated 2m ago</span>
      </MetaRow>,
    );
    const row = screen.getByTestId('meta');
    expect(row.textContent).toContain('revision 7');
    expect(row.textContent).toContain('updated 2m ago');
    expect(row.textContent).not.toContain('·');
  });
});

describe('PageHeader', () => {
  it('renders breadcrumb, title, badge, description, meta, and actions cleanly', () => {
    render(
      <PageHeader
        breadcrumb={<nav aria-label="Breadcrumb">Detections / Alerts</nav>}
        title="Alerts"
        badge={<span>Beta</span>}
        description="Active detection matches"
        meta={
          <>
            <span>24 open</span>
            <span>3 critical</span>
          </>
        }
        actions={<button type="button">Create rule</button>}
      />,
    );

    expect(screen.getByRole('navigation', { name: 'Breadcrumb' })).toBeTruthy();
    const heading = screen.getByRole('heading', { level: 1, name: 'Alerts' });
    expect(heading.className).toContain('text-[20px]');
    expect(screen.getByText('Beta')).toBeTruthy();
    expect(screen.getByText('Active detection matches')).toBeTruthy();
    expect(screen.getByText('24 open')).toBeTruthy();
    expect(screen.getByText('3 critical')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Create rule' })).toBeTruthy();
  });

  it('preserves caller MetaRow attributes without double-wrapping', () => {
    render(
      <PageHeader
        title="SOAR"
        meta={<MetaRow data-testid="settings-meta" items={['on', 'revision 7']} />}
      />,
    );
    const metaNodes = document.querySelectorAll('[data-slot="meta-row"]');
    expect(metaNodes).toHaveLength(1);
    const meta = screen.getByTestId('settings-meta');
    expect(meta.textContent).toContain('revision 7');
    expect(meta.textContent).not.toContain('·');
  });

  it('omits optional slots when not provided and avoids empty wrappers for empty MetaRow', () => {
    const { container } = render(
      <PageHeader title="Search" meta={<MetaRow items={[null, false]} />} />,
    );
    expect(container.querySelector('[data-slot="breadcrumb"]')).toBeNull();
    expect(container.querySelector('[data-slot="meta-row"]')).toBeNull();
    expect(container.querySelector('[data-slot="actions"]')).toBeNull();
  });

  it('preserves numeric 0 values in MetaRow', () => {
    render(<MetaRow data-testid="meta" items={[0]} />);
    expect(screen.getByTestId('meta').textContent).toBe('0');
  });
});

describe('SectionLabel', () => {
  it('defaults to sentence-case h2 without uppercase or wide tracking', () => {
    render(<SectionLabel id="grp-1">Rarity policy</SectionLabel>);
    const el = screen.getByRole('heading', { level: 2, name: 'Rarity policy' });
    expect(el.id).toBe('grp-1');
    expect(el.className).toContain('text-[11px]');
    expect(el.className).toContain('font-medium');
    expect(el.className).toContain('text-muted-foreground');
    expect(el.className).not.toContain('uppercase');
    expect(el.className).not.toContain('tracking-');
  });

  it('supports h3, div, and label with htmlFor', () => {
    render(
      <div>
        <SectionLabel as="h3">Subsection</SectionLabel>
        <SectionLabel as="div" data-testid="div-label">
          Metadata
        </SectionLabel>
        <SectionLabel as="label" htmlFor="field-1">
          Threshold
        </SectionLabel>
        <input id="field-1" />
      </div>,
    );
    expect(screen.getByRole('heading', { level: 3, name: 'Subsection' })).toBeTruthy();
    expect(screen.getByTestId('div-label').tagName).toBe('DIV');
    expect(screen.getByLabelText('Threshold').id).toBe('field-1');
  });
});

// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { SortHeader, type SortDirection } from './sort-header';

afterEach(cleanup);

function renderHeader({
  field = 'severity',
  current = 'created_at',
  dir = 'desc',
  onSort = vi.fn(),
  align,
}: {
  field?: string;
  current?: string | null;
  dir?: SortDirection;
  onSort?: (f: string) => void;
  align?: 'left' | 'right';
} = {}) {
  return render(
    <table>
      <thead>
        <tr>
          <SortHeader
            field={field}
            current={current}
            dir={dir}
            onSort={onSort}
            align={align}
          >
            Severity
          </SortHeader>
        </tr>
      </thead>
    </table>,
  );
}

describe('SortHeader', () => {
  it('renders an accessible button inside a sentence-case th with aria-sort="none" when inactive', () => {
    const onSort = vi.fn();
    renderHeader({ field: 'severity', current: 'created_at', dir: 'desc', onSort });

    const th = screen.getByRole('columnheader', { name: 'Severity' });
    expect(th.getAttribute('aria-sort')).toBe('none');
    expect(th.className).not.toContain('uppercase');
    expect(th.className).not.toContain('font-mono');

    const btn = screen.getByRole('button', { name: 'Severity' });
    expect(btn.getAttribute('type')).toBe('button');
    expect(btn.className).toContain('font-medium');
    expect(btn.className).not.toContain('uppercase');

    fireEvent.click(btn);
    expect(onSort).toHaveBeenCalledTimes(1);
    expect(onSort).toHaveBeenCalledWith('severity');
  });

  it('sets aria-sort="ascending" and "descending" when active without changing font weight', () => {
    const { rerender } = render(
      <table>
        <thead>
          <tr>
            <SortHeader field="severity" current="severity" dir="asc" onSort={() => {}}>
              Severity
            </SortHeader>
          </tr>
        </thead>
      </table>,
    );

    const th = screen.getByRole('columnheader', { name: 'Severity' });
    const btn = screen.getByRole('button', { name: 'Severity' });
    expect(th.getAttribute('aria-sort')).toBe('ascending');
    expect(btn.className).toContain('text-foreground');
    expect(btn.className).toContain('font-medium');

    rerender(
      <table>
        <thead>
          <tr>
            <SortHeader field="severity" current="severity" dir="desc" onSort={() => {}}>
              Severity
            </SortHeader>
          </tr>
        </thead>
      </table>,
    );

    expect(th.getAttribute('aria-sort')).toBe('descending');
    expect(btn.className).toContain('font-medium');
  });

  it('supports right-aligned numeric columns', () => {
    renderHeader({ align: 'right' });
    const th = screen.getByRole('columnheader', { name: 'Severity' });
    const btn = screen.getByRole('button', { name: 'Severity' });
    expect(th.className).toContain('text-right');
    expect(btn.className).toContain('flex-row-reverse');
  });
});

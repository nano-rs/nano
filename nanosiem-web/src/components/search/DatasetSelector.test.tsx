// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  continuousBaselines: false,
}));

vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilitiesOptional: () => ({
    edition: 'enterprise',
    version: '2.7.3-rc.1',
    capabilities: { continuousBaselines: mocks.continuousBaselines },
  }),
}));

vi.mock('@/components/ui/term', () => ({ Term: ({ children }: { children: unknown }) => children }));
vi.mock('@/enterprise/components/glossary/EnterpriseTerm', () => ({
  EnterpriseTerm: ({ children }: { children: unknown }) => children,
}));

import { DatasetSelector } from './DatasetSelector';

beforeEach(() => {
  mocks.continuousBaselines = false;
  globalThis.ResizeObserver ??= class {
    observe() {}
    unobserve() {}
    disconnect() {}
  } as unknown as typeof ResizeObserver;
});

afterEach(cleanup);

describe('DatasetSelector deviations capability gate', () => {
  it('hides Deviations on ClickHouse (continuousBaselines=false)', () => {
    mocks.continuousBaselines = false;
    render(
      <MemoryRouter>
        <DatasetSelector value="logs" onChange={vi.fn()} />
      </MemoryRouter>,
    );

    fireEvent.click(screen.getByRole('button', { name: /Dataset/i }));
    expect(screen.getByText('Signals')).toBeTruthy();
    expect(screen.queryByText('Deviations')).toBeNull();
  });

  it('shows Deviations when continuousBaselines=true and selects it', () => {
    mocks.continuousBaselines = true;
    const onChange = vi.fn();
    render(
      <MemoryRouter>
        <DatasetSelector value="logs" onChange={onChange} />
      </MemoryRouter>,
    );

    fireEvent.click(screen.getByRole('button', { name: /Dataset/i }));
    const deviationsBtn = screen.getByRole('button', { name: /Deviations/i });
    expect(deviationsBtn.textContent).toContain('baseline measurements');
    fireEvent.click(deviationsBtn);
    expect(onChange).toHaveBeenCalledWith('deviations');
  });

  it('shows nano/spool deviations info note when deviations is active', () => {
    mocks.continuousBaselines = true;
    render(
      <MemoryRouter>
        <DatasetSelector value="deviations" onChange={vi.fn()} />
      </MemoryRouter>,
    );

    fireEvent.click(screen.getByRole('button', { name: /Dataset/i }));
    expect(screen.getByText(/behavioral measurements from nano\/spool/i)).toBeTruthy();
  });
});

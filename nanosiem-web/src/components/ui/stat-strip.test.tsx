// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { FilterTabs } from './filter-tabs';
import { Notice } from './notice';
import { Stat, StatStrip } from './stat-strip';

afterEach(cleanup);

describe('StatStrip', () => {
  it('renders plain cells, and buttons only when a cell filters', () => {
    const onClick = vi.fn();
    render(
      <StatStrip>
        <Stat label="Entities" value={12} />
        <Stat label="Critical" value={3} onClick={onClick} pressed />
      </StatStrip>,
    );
    const buttons = screen.getAllByRole('button');
    expect(buttons).toHaveLength(1);
    expect(buttons[0].getAttribute('aria-pressed')).toBe('true');
    fireEvent.click(buttons[0]);
    expect(onClick).toHaveBeenCalledOnce();
  });
});

describe('FilterTabs', () => {
  it('marks the selection for both roles and reports changes', () => {
    const onChange = vi.fn();
    const options = [
      { value: 'all', label: 'All', count: 0 },
      { value: 'mine', label: 'Mine' },
    ] as const;
    const { rerender } = render(<FilterTabs value="all" onValueChange={onChange} options={options} />);
    const all = screen.getByRole('button', { name: /All/ });
    expect(all.getAttribute('aria-pressed')).toBe('true');
    expect(all.textContent).toBe('All0');
    fireEvent.click(screen.getByRole('button', { name: 'Mine' }));
    expect(onChange).toHaveBeenCalledWith('mine');
    rerender(<FilterTabs role="tablist" value="mine" onValueChange={onChange} options={options} />);
    expect(screen.getByRole('tab', { name: 'Mine' }).getAttribute('aria-selected')).toBe('true');
  });
});

describe('Notice', () => {
  it('exposes a role only when asked', () => {
    render(<><Notice tone="warning">Quiet</Notice><Notice role="alert" tone="danger" title="Failed">Try again</Notice></>);
    expect(screen.getAllByRole('alert')).toHaveLength(1);
    expect(screen.getByRole('alert').textContent).toBe('FailedTry again');
  });
});

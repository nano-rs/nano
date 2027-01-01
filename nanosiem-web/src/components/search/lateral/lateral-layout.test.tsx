// @vitest-environment jsdom
// SPDX-License-Identifier: AGPL-3.0-or-later

import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { LateralGraph, PAD_Y } from './LateralGraph';
import { LateralReasoningBand, MAX_INLINE_CRITICAL_PATH } from './LateralReasoningBand';
import type { LateralEdge, LateralMethodGroup, LateralNode, LateralSummary } from './types';

afterEach(cleanup);

function makeSummary(overrides: Partial<LateralSummary> = {}): LateralSummary {
  return {
    seed: { kind: 'host', id: 'web01' },
    method: 'auto',
    maxHops: 2,
    windowLabel: '14:00 — 14:15 · 15m',
    windowStart: '14:00',
    windowEnd: '14:15',
    hops: 2,
    nodes: 32,
    edges: 31,
    reachCritical: 2,
    reachCrown: 2,
    deadEnds: 1,
    truncated: true,
    originalNodes: 52,
    ...overrides,
  };
}

function makeNode(
  id: string,
  hop: number,
  overrides: Partial<LateralNode> = {}
): LateralNode {
  return {
    id,
    type: 'host',
    hop,
    label: id,
    sub: 'workstation',
    band: 'low',
    role: 'edge',
    firstSeen: '14:00',
    events: 1,
    ...overrides,
  };
}

describe('LateralReasoningBand', () => {
  it('renders short criticalPath inline without an expand toggle', () => {
    const onPivot = vi.fn();
    render(
      <LateralReasoningBand
        summary={makeSummary()}
        criticalPath={['web01', 'dc01', 'ca01']}
        onPivotNode={onPivot}
      />
    );
    expect(screen.getByRole('button', { name: 'web01' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'dc01' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'ca01' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: /more$/i })).toBeNull();
  });

  it('caps an oversized criticalPath inline with a +N more expand/collapse toggle', () => {
    const onPivot = vi.fn();
    const longPath = Array.from({ length: 44 }, (_, i) => `node-${i}`);
    render(
      <LateralReasoningBand
        summary={makeSummary()}
        criticalPath={longPath}
        onPivotNode={onPivot}
      />
    );

    // First MAX_INLINE_CRITICAL_PATH hops are visible; tail nodes are hidden.
    for (let i = 0; i < MAX_INLINE_CRITICAL_PATH; i++) {
      expect(screen.getByRole('button', { name: `node-${i}` })).toBeTruthy();
    }
    expect(screen.queryByRole('button', { name: 'node-43' })).toBeNull();

    const expandBtn = screen.getByRole('button', {
      name: `+${longPath.length - MAX_INLINE_CRITICAL_PATH} more`,
    });
    expect(expandBtn.getAttribute('aria-expanded')).toBe('false');

    // Expanding reveals the remaining hops and switches to a collapse button.
    fireEvent.click(expandBtn);
    expect(screen.getByRole('button', { name: 'node-43' })).toBeTruthy();
    const collapseBtn = screen.getByRole('button', { name: 'show less' });
    expect(collapseBtn.getAttribute('aria-expanded')).toBe('true');

    // Collapsing hides the tail hops again.
    fireEvent.click(collapseBtn);
    expect(screen.queryByRole('button', { name: 'node-43' })).toBeNull();
    expect(
      screen.getByRole('button', {
        name: `+${longPath.length - MAX_INLINE_CRITICAL_PATH} more`,
      })
    ).toBeTruthy();
  });

  it('resets back to collapsed when criticalPath changes on rerender', () => {
    const onPivot = vi.fn();
    const firstPath = Array.from({ length: 12 }, (_, i) => `first-${i}`);
    const secondPath = Array.from({ length: 10 }, (_, i) => `second-${i}`);
    const { rerender } = render(
      <LateralReasoningBand
        summary={makeSummary()}
        criticalPath={firstPath}
        onPivotNode={onPivot}
      />
    );

    fireEvent.click(
      screen.getByRole('button', {
        name: `+${firstPath.length - MAX_INLINE_CRITICAL_PATH} more`,
      })
    );
    expect(screen.getByRole('button', { name: 'first-11' })).toBeTruthy();

    rerender(
      <LateralReasoningBand
        summary={makeSummary()}
        criticalPath={secondPath}
        onPivotNode={onPivot}
      />
    );
    expect(screen.queryByRole('button', { name: 'second-9' })).toBeNull();
    const resetBtn = screen.getByRole('button', {
      name: `+${secondPath.length - MAX_INLINE_CRITICAL_PATH} more`,
    });
    expect(resetBtn.getAttribute('aria-expanded')).toBe('false');
  });
});

describe('LateralGraph layout', () => {
  const allMethods = new Set<LateralMethodGroup>(['auth', 'network', 'process']);

  it('top-aligns columns when any hop column has > 8 nodes so seed stays at PAD_Y', () => {
    const nodes: LateralNode[] = [
      makeNode('web01', 0, { role: 'seed', band: 'medium', sub: 'web server' }),
      makeNode('dc01', 1, { role: 'crown', band: 'critical', sub: 'domain controller' }),
      ...Array.from({ length: 29 }, (_, i) =>
        makeNode(`104.18.22.${i + 1}`, 1, { type: 'ip', band: 'low', role: 'edge' })
      ),
      makeNode('ca01', 2, { role: 'crown', band: 'critical', sub: 'certificate authority' }),
    ];
    const edges: LateralEdge[] = [
      {
        from: 'web01',
        to: 'dc01',
        method: 'auth-kerberos',
        detail: 'kerberos',
        count: 3,
        firstSeen: '14:00',
        band: 'critical',
      },
      {
        from: 'dc01',
        to: 'ca01',
        method: 'auth-kerberos',
        detail: 'kerberos',
        count: 2,
        firstSeen: '14:05',
        band: 'critical',
      },
    ];

    const { container } = render(
      <LateralGraph
        nodes={nodes}
        edges={edges}
        seedId="web01"
        selectedId={null}
        selectedEdge={null}
        onSelectNode={vi.fn()}
        onSelectEdge={vi.fn()}
        activeMethods={allMethods}
        maxHops={3}
        criticalOnly={false}
        criticalPath={['web01', 'dc01']}
        criticalEdges={[['web01', 'dc01']]}
      />
    );

    const web01El = container.querySelector('[data-node-id="web01"]') as HTMLElement | null;
    const dc01El = container.querySelector('[data-node-id="dc01"]') as HTMLElement | null;
    const ca01El = container.querySelector('[data-node-id="ca01"]') as HTMLElement | null;
    const secondHop1El = container.querySelector(
      '[data-node-id="104.18.22.1"]'
    ) as HTMLElement | null;

    expect(web01El).not.toBeNull();
    expect(dc01El).not.toBeNull();
    expect(ca01El).not.toBeNull();
    expect(secondHop1El).not.toBeNull();

    // Seed and top-ranked crown nodes sit at y = PAD_Y (32px), never pushed ~1,000-2,000px down.
    expect(web01El?.style.top).toBe(`${PAD_Y}px`);
    expect(dc01El?.style.top).toBe(`${PAD_Y}px`);
    expect(ca01El?.style.top).toBe(`${PAD_Y}px`);
    // Dense columns use tighter 8px vertical gap: 32 + 56 + 8 = 96px.
    expect(secondHop1El?.style.top).toBe(`${PAD_Y + 56 + 8}px`);
  });

  it('keeps small graphs (<= 8 nodes per column) vertically centered', () => {
    const nodes: LateralNode[] = [
      makeNode('web01', 0, { role: 'seed', band: 'medium' }),
      makeNode('dc01', 1, { role: 'crown', band: 'critical' }),
      makeNode('app01', 1, { role: 'spread', band: 'medium' }),
      makeNode('app02', 1, { role: 'dead-end', band: 'medium' }),
    ];

    const { container } = render(
      <LateralGraph
        nodes={nodes}
        edges={[]}
        seedId="web01"
        selectedId={null}
        selectedEdge={null}
        onSelectNode={vi.fn()}
        onSelectEdge={vi.fn()}
        activeMethods={allMethods}
        maxHops={2}
        criticalOnly={false}
        criticalPath={['web01', 'dc01']}
        criticalEdges={[['web01', 'dc01']]}
      />
    );

    const web01El = container.querySelector('[data-node-id="web01"]') as HTMLElement | null;
    const dc01El = container.querySelector('[data-node-id="dc01"]') as HTMLElement | null;
    expect(web01El).not.toBeNull();
    expect(dc01El).not.toBeNull();

    // 3 nodes in hop 1 => height 3*(56+12)-12 = 192; 1 node in hop 0 => centered at 32 + (192-56)/2 = 100px.
    expect(dc01El?.style.top).toBe(`${PAD_Y}px`);
    expect(web01El?.style.top).toBe(`${PAD_Y + 68}px`);
  });
});

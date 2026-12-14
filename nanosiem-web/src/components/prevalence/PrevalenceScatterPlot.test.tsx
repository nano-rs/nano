// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import {
  PrevalenceScatterPlot,
  type PrevalenceScatterData,
  type PrevalenceScatterPoint,
} from './PrevalenceScatterPlot';

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver;

afterEach(cleanup);

const ts = (minOffset: number) => new Date(Date.UTC(2026, 11, 13, 12, minOffset, 0));

const pt = (
  artifact: string,
  artifactType: PrevalenceScatterPoint['artifactType'],
  hostCount: number,
  minOffset: number,
): PrevalenceScatterPoint => ({
  artifact,
  artifactType,
  hostCount,
  firstSeen: ts(minOffset),
  lastSeen: ts(minOffset),
  totalOccurrences: 2,
  isRare: hostCount > 0 && hostCount < 3,
  prevalenceScore: hostCount < 3 ? 10 : 80,
});

const ALL_EIGHT_DATA: PrevalenceScatterData = {
  hashPoints: [pt('a'.repeat(64), 'hash', 1, 1)],
  domainPoints: [pt('c2.evil.example.com', 'domain', 2, 2)],
  registeredDomainPoints: [pt('example.com', 'registered_domain', 2, 3)],
  ipPoints: [pt('198.51.100.10', 'ip', 1, 4)],
  srcIpPoints: [pt('203.0.113.5', 'src_ip', 1, 5)],
  webSrcIpPoints: [pt('203.0.113.99', 'web_src_ip', 1, 6)],
  processPoints: [pt('powershell.exe', 'process_name', 2, 7)],
  parentChildPoints: [pt('winword.exe->powershell.exe', 'parent_child_process', 1, 8)],
  rarityThreshold: 3,
};

describe('PrevalenceScatterPlot (all 8 artifact kinds)', () => {
  it('renders all 8 artifact kinds, filters by inline kind chips, shows kind badge in tooltip, and fires click callback', () => {
    const onArtifactClick = vi.fn();
    render(
      <PrevalenceScatterPlot
        data={ALL_EIGHT_DATA}
        onArtifactClick={onArtifactClick}
        defaultMaxHostCount={10}
      />,
    );

    // All 8 dots rendered initially
    expect(screen.getAllByTestId('rarity-dot')).toHaveLength(8);

    // Inline kind chips appear with All + each present kind
    const filterGroup = screen.getByRole('group', { name: /Filter artifacts by kind/i });
    expect(filterGroup).toBeTruthy();

    // Filter to Parent→Child only
    const parentChildBtn = screen.getByRole('button', { name: /Parent→Child/i });
    fireEvent.click(parentChildBtn);
    const filteredDots = screen.getAllByTestId('rarity-dot');
    expect(filteredDots).toHaveLength(1);
    expect(filteredDots[0].getAttribute('data-artifact')).toBe('winword.exe->powershell.exe');
    expect(filteredDots[0].getAttribute('data-artifact-type')).toBe('parent_child_process');

    // Hover dot -> tooltip shows short mono badge + artifact value
    fireEvent.mouseEnter(filteredDots[0]);
    expect(screen.getByText('PARENT→CHILD')).toBeTruthy();
    expect(screen.getByText('winword.exe->powershell.exe')).toBeTruthy();

    // Click dot -> forwards exact artifactType
    fireEvent.click(filteredDots[0]);
    expect(onArtifactClick).toHaveBeenCalledWith(
      'winword.exe->powershell.exe',
      'parent_child_process',
      ts(8),
    );

    // Clicking All restores all 8 dots
    fireEvent.click(screen.getByRole('button', { name: /^All/i }));
    expect(screen.getAllByTestId('rarity-dot')).toHaveLength(8);
  });
});

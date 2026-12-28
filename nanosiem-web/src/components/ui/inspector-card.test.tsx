// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { useState } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import {
  InspectorCard,
  InspectorFactGrid,
  InspectorField,
  MasterDetailLayout,
} from './inspector-card';

afterEach(cleanup);

const ITEMS = [
  { id: 'row-1', name: 'ws-eng-001', ip: '10.42.1.10', status: 'Active' },
  { id: 'row-2', name: 'ws-eng-002', ip: '10.42.1.20', status: 'Escalated' },
  { id: 'row-3', name: 'ws-eng-003', ip: '10.42.1.30', status: 'Resolved' },
];

function Harness({
  initialSelected = 'row-1' as string | null,
  keyboardEnabled = true,
  onInspectFull,
  withOverlay = false,
}: {
  initialSelected?: string | null;
  keyboardEnabled?: boolean;
  onInspectFull?: (id: string) => void;
  withOverlay?: boolean;
}) {
  const [selectedId, setSelectedId] = useState<string | null>(initialSelected);
  const current = ITEMS.find((item) => item.id === selectedId) ?? null;

  return (
    <div>
      <input aria-label="Search filter" />
      <textarea aria-label="Notes" />
      <select aria-label="Severity">
        <option value="all">All</option>
      </select>
      <div contentEditable suppressContentEditableWarning data-testid="editable-div" />
      {withOverlay && <div data-detail-sheet="" role="dialog" aria-modal="true">Sheet</div>}

      <MasterDetailLayout
        data-testid="master-detail"
        itemIds={ITEMS.map((i) => i.id)}
        selectedId={selectedId}
        onSelectId={setSelectedId}
        onCloseInspector={() => setSelectedId(null)}
        keyboardEnabled={keyboardEnabled}
        inspector={
          current ? (
            <InspectorCard
              data-testid="test-inspector"
              title={current.name}
              titleMono
              badge={<span data-testid="inspector-badge">{current.status}</span>}
              subtitle="Correlated with endpoint telemetry"
              onClose={() => setSelectedId(null)}
              actions={<button type="button">Acknowledge</button>}
              onInspectFull={onInspectFull ? () => onInspectFull(current.id) : undefined}
              inspectFullTestId="inspect-full-btn"
            >
              <InspectorFactGrid>
                <InspectorField label="Host" value={current.name} mono valueTestId="fact-host" />
                <InspectorField label="IP address" value={current.ip} mono valueTestId="fact-ip" />
                <InspectorField label="Status" value={current.status} valueTestId="fact-status" />
              </InspectorFactGrid>
            </InspectorCard>
          ) : null
        }
      >
        <ul>
          {ITEMS.map((item) => (
            <li key={item.id}>
              <button
                type="button"
                data-testid={`row-${item.id}`}
                data-selected={selectedId === item.id ? 'true' : 'false'}
                onClick={() => setSelectedId(item.id)}
              >
                {item.name}
              </button>
            </li>
          ))}
        </ul>
      </MasterDetailLayout>
    </div>
  );
}

describe('InspectorCard and MasterDetailLayout', () => {
  it('renders header, badge, subtitle, 2-column facts with mono only on machine values, actions, and Inspect full details', () => {
    const onInspectFull = vi.fn();
    render(<Harness onInspectFull={onInspectFull} />);

    const card = screen.getByTestId('test-inspector');
    expect(card.tagName).toBe('ASIDE');
    expect(card.getAttribute('aria-label')).toBe('Inspector for ws-eng-001');
    // Responsive inline right-hand sizing without shadows or dimmed backdrops.
    expect(card.className).toContain('w-full');
    expect(card.className).toContain('lg:w-[320px]');
    expect(card.className).toContain('xl:w-[340px]');
    expect(card.className).not.toContain('shadow');

    const layout = screen.getByTestId('master-detail');
    expect(layout.className).toContain('flex-col');
    expect(layout.className).toContain('lg:flex-row');

    const heading = within(card).getByRole('heading', { level: 3, name: 'ws-eng-001' });
    expect(heading.className).toContain('text-[13px]');
    expect(heading.className).toContain('font-semibold');
    expect(heading.className).toContain('font-mono');

    expect(within(card).getByTestId('inspector-badge').textContent).toBe('Active');
    expect(within(card).getByText('Correlated with endpoint telemetry')).toBeTruthy();

    // Mono applies strictly to literal machine values, not sentence-case status or labels.
    expect(within(card).getByTestId('fact-ip').className).toContain('font-mono');
    expect(within(card).getByTestId('fact-status').className).not.toContain('font-mono');
    expect(within(card).getByText('IP address').className).not.toContain('font-mono');

    expect(within(card).getByRole('button', { name: 'Acknowledge' })).toBeTruthy();
    fireEvent.click(within(card).getByTestId('inspect-full-btn'));
    expect(onInspectFull).toHaveBeenCalledWith('row-1');
  });

  it('closes when clicking the close button with aria-label="Close inspector"', () => {
    render(<Harness />);
    const closeBtn = screen.getByRole('button', { name: 'Close inspector' });
    fireEvent.click(closeBtn);
    expect(screen.queryByTestId('test-inspector')).toBeNull();
  });

  it('closes on Escape and steps cleanly with ArrowDown and ArrowUp (clamped at bounds)', () => {
    render(<Harness initialSelected="row-1" />);

    expect(screen.getByTestId('fact-host').textContent).toBe('ws-eng-001');

    // ArrowUp at index 0 stays at row-1.
    fireEvent.keyDown(window, { key: 'ArrowUp' });
    expect(screen.getByTestId('fact-host').textContent).toBe('ws-eng-001');

    // ArrowDown steps through visible rows and clamps at last item.
    fireEvent.keyDown(window, { key: 'ArrowDown' });
    expect(screen.getByTestId('fact-host').textContent).toBe('ws-eng-002');
    fireEvent.keyDown(window, { key: 'ArrowDown' });
    expect(screen.getByTestId('fact-host').textContent).toBe('ws-eng-003');
    fireEvent.keyDown(window, { key: 'ArrowDown' });
    expect(screen.getByTestId('fact-host').textContent).toBe('ws-eng-003');

    // ArrowUp steps back.
    fireEvent.keyDown(window, { key: 'ArrowUp' });
    expect(screen.getByTestId('fact-host').textContent).toBe('ws-eng-002');

    // Escape closes the inspector.
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(screen.queryByTestId('test-inspector')).toBeNull();
  });

  it('ignores keyboard events originating inside inputs, textareas, selects, and contentEditable', () => {
    render(<Harness initialSelected="row-1" />);

    const input = screen.getByLabelText('Search filter');
    fireEvent.keyDown(input, { key: 'ArrowDown' });
    fireEvent.keyDown(input, { key: 'Escape' });
    expect(screen.getByTestId('fact-host').textContent).toBe('ws-eng-001');

    const textarea = screen.getByLabelText('Notes');
    fireEvent.keyDown(textarea, { key: 'ArrowDown' });
    fireEvent.keyDown(textarea, { key: 'Escape' });
    expect(screen.getByTestId('fact-host').textContent).toBe('ws-eng-001');

    const select = screen.getByLabelText('Severity');
    fireEvent.keyDown(select, { key: 'ArrowDown' });
    fireEvent.keyDown(select, { key: 'Escape' });
    expect(screen.getByTestId('fact-host').textContent).toBe('ws-eng-001');

    const editable = screen.getByTestId('editable-div');
    fireEvent.keyDown(editable, { key: 'ArrowDown' });
    fireEvent.keyDown(editable, { key: 'Escape' });
    expect(screen.getByTestId('fact-host').textContent).toBe('ws-eng-001');
  });

  it('ignores Escape and arrows while a modal or DetailSheet overlay is open on top', () => {
    render(<Harness initialSelected="row-1" withOverlay />);

    fireEvent.keyDown(window, { key: 'ArrowDown' });
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(screen.getByTestId('fact-host').textContent).toBe('ws-eng-001');
  });

  it('supports declarative facts array with hidden items omitted', () => {
    render(
      <InspectorCard title="Rule summary" onClose={() => {}}>
        <InspectorFactGrid
          facts={[
            { label: 'Mode', value: 'Alerting' },
            { label: 'Hidden', value: 'secret', hidden: true },
            { label: 'Matches', value: '42', mono: true },
          ]}
        />
      </InspectorCard>,
    );

    expect(screen.getByText('Alerting')).toBeTruthy();
    expect(screen.getByText('42')).toBeTruthy();
    expect(screen.queryByText('secret')).toBeNull();
  });

  it('remains strictly open-core safe with zero enterprise imports and zero em-dashes', () => {
    const src = readFileSync(
      join(process.cwd(), 'src/components/ui/inspector-card.tsx'),
      'utf8',
    );
    const codeLines = src.split('\n').filter((line) => !/^\s*(\/\/|\*|\/\*)/.test(line));
    const code = codeLines.join('\n');
    expect(code).not.toMatch(/@\/enterprise\b|enterprise\//);
    expect(code).not.toMatch(/bg-(?:red|amber|emerald|green|blue|yellow|slate|zinc|gray)-\d/);
    expect(code).not.toContain('\u2014');
  });
});

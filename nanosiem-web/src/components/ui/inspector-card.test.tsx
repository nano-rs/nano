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
import { Popover, PopoverContent, PopoverTrigger } from './popover';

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

  it('ignores Escape and arrows while a Radix dialog or alertdialog is open without aria-modal, but allows closed dialogs and non-modal Radix popovers', () => {
    globalThis.ResizeObserver ??= class {
      observe() {}
      unobserve() {}
      disconnect() {}
    } as unknown as typeof ResizeObserver;

    const { rerender } = render(
      <div>
        <div role="dialog" data-state="open">Radix dialog</div>
        <Harness initialSelected="row-1" />
      </div>,
    );

    fireEvent.keyDown(window, { key: 'ArrowDown' });
    fireEvent.keyDown(window, { key: 'ArrowUp' });
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(screen.getByTestId('fact-host').textContent).toBe('ws-eng-001');

    rerender(
      <div>
        <div role="alertdialog" data-state="open">Radix alertdialog</div>
        <Harness initialSelected="row-1" />
      </div>,
    );

    fireEvent.keyDown(window, { key: 'ArrowDown' });
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(screen.getByTestId('fact-host').textContent).toBe('ws-eng-001');

    // Closed Radix dialogs and alertdialogs must NOT block ArrowDown or Escape.
    rerender(
      <div>
        <div role="dialog" data-state="closed">Closed dialog</div>
        <div role="alertdialog" data-state="closed">Closed alertdialog</div>
        <Harness initialSelected="row-1" />
      </div>,
    );

    fireEvent.keyDown(window, { key: 'ArrowDown' });
    expect(screen.getByTestId('fact-host').textContent).toBe('ws-eng-002');
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(screen.queryByTestId('test-inspector')).toBeNull();

    // An open non-modal Radix Popover (e.g. hover-triggered <Term> glossary preview inside
    // [data-radix-popper-content-wrapper]) must NOT block ArrowDown/ArrowUp.
    cleanup();
    render(
      <div>
        <Popover open>
          <PopoverTrigger asChild>
            <button type="button">Glossary term</button>
          </PopoverTrigger>
          <PopoverContent>Glossary preview</PopoverContent>
        </Popover>
        <Harness initialSelected="row-1" />
      </div>,
    );

    const popoverDialog = screen.getByRole('dialog');
    expect(popoverDialog.getAttribute('data-state')).toBe('open');
    expect(popoverDialog.closest('[data-radix-popper-content-wrapper]')).not.toBeNull();

    fireEvent.keyDown(window, { key: 'ArrowDown' });
    expect(screen.getByTestId('fact-host').textContent).toBe('ws-eng-002');
    fireEvent.keyDown(window, { key: 'ArrowUp' });
    expect(screen.getByTestId('fact-host').textContent).toBe('ws-eng-001');
  });

  it('lets ArrowDown and ArrowUp scroll natively inside an overflowing region within data-master-detail-drawer while Escape still closes', () => {
    function DrawerHarness() {
      const [selectedId, setSelectedId] = useState<string | null>('row-1');
      return (
        <MasterDetailLayout
          itemIds={ITEMS.map((i) => i.id)}
          selectedId={selectedId}
          onSelectId={setSelectedId}
          onCloseInspector={() => setSelectedId(null)}
          inspector={
            selectedId ? (
              <InspectorCard title={selectedId} onClose={() => setSelectedId(null)} data-testid="drawer-inspector" />
            ) : null
          }
        >
          <div data-master-detail-drawer="">
            <div data-testid="drawer-scroller" tabIndex={0}>
              <a href="#inner" data-testid="drawer-inner-link">Inner link</a>
            </div>
          </div>
        </MasterDetailLayout>
      );
    }

    render(<DrawerHarness />);
    const scroller = screen.getByTestId('drawer-scroller');
    const link = screen.getByTestId('drawer-inner-link');
    scroller.style.overflowY = 'auto';
    Object.defineProperty(scroller, 'clientHeight', { configurable: true, value: 200 });
    Object.defineProperty(scroller, 'scrollHeight', { configurable: true, value: 600 });

    const downOnLink = new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true, cancelable: true });
    fireEvent(link, downOnLink);
    expect(downOnLink.defaultPrevented).toBe(false);
    expect(screen.getByTestId('drawer-inspector').textContent).toContain('row-1');

    const upOnScroller = new KeyboardEvent('keydown', { key: 'ArrowUp', bubbles: true, cancelable: true });
    fireEvent(scroller, upOnScroller);
    expect(upOnScroller.defaultPrevented).toBe(false);
    expect(screen.getByTestId('drawer-inspector').textContent).toContain('row-1');

    // Non-overflowing drawer region allows ArrowDown stepping.
    Object.defineProperty(scroller, 'scrollHeight', { configurable: true, value: 200 });
    fireEvent.keyDown(scroller, { key: 'ArrowDown' });
    expect(screen.getByTestId('drawer-inspector').textContent).toContain('row-2');

    // Escape still closes even when overflowing.
    Object.defineProperty(scroller, 'scrollHeight', { configurable: true, value: 600 });
    fireEvent.keyDown(scroller, { key: 'Escape' });
    expect(screen.queryByTestId('drawer-inspector')).toBeNull();
  });

  it('lets ArrowDown and ArrowUp scroll natively inside an overflowing inspector body while Escape still closes, and steps rows when not overflowing', () => {
    render(<Harness initialSelected="row-1" />);

    const card = screen.getByTestId('test-inspector');
    const body = card.querySelector('[data-inspector-body]') as HTMLElement;
    body.style.overflowY = 'auto';

    // Non-overflowing body: ArrowDown/ArrowUp still step rows cleanly.
    Object.defineProperty(body, 'clientHeight', { configurable: true, value: 400 });
    Object.defineProperty(body, 'scrollHeight', { configurable: true, value: 400 });
    body.focus();

    const nonOverflowDown = new KeyboardEvent('keydown', {
      key: 'ArrowDown',
      bubbles: true,
      cancelable: true,
    });
    fireEvent(body, nonOverflowDown);
    expect(nonOverflowDown.defaultPrevented).toBe(true);
    expect(screen.getByTestId('fact-host').textContent).toBe('ws-eng-002');

    // Overflowing body: ArrowDown and ArrowUp must neither preventDefault nor change selection.
    Object.defineProperty(body, 'clientHeight', { configurable: true, value: 300 });
    Object.defineProperty(body, 'scrollHeight', { configurable: true, value: 900 });

    const overflowDown = new KeyboardEvent('keydown', {
      key: 'ArrowDown',
      bubbles: true,
      cancelable: true,
    });
    fireEvent(body, overflowDown);
    expect(overflowDown.defaultPrevented).toBe(false);
    expect(screen.getByTestId('fact-host').textContent).toBe('ws-eng-002');

    const overflowUp = new KeyboardEvent('keydown', {
      key: 'ArrowUp',
      bubbles: true,
      cancelable: true,
    });
    fireEvent(body, overflowUp);
    expect(overflowUp.defaultPrevented).toBe(false);
    expect(screen.getByTestId('fact-host').textContent).toBe('ws-eng-002');

    // ArrowDown outside the overflowing inspector (e.g. on a table row) still steps rows.
    fireEvent.keyDown(screen.getByTestId('row-row-2'), { key: 'ArrowDown' });
    expect(screen.getByTestId('fact-host').textContent).toBe('ws-eng-003');

    // Escape inside the overflowing inspector body still closes the inspector.
    const overflowEsc = new KeyboardEvent('keydown', {
      key: 'Escape',
      bubbles: true,
      cancelable: true,
    });
    fireEvent(body, overflowEsc);
    expect(overflowEsc.defaultPrevented).toBe(true);
    expect(screen.queryByTestId('test-inspector')).toBeNull();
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

  it('pins the inspector rail with sticky desktop classes and stacks cleanly on narrow viewports', () => {
    render(<Harness initialSelected="row-1" />);

    const layout = screen.getByTestId('master-detail');
    const rail = layout.querySelector('[data-master-detail-inspector]') as HTMLElement;
    expect(rail).toBeTruthy();

    // Direct flex child of MasterDetailLayout so sticky works even when a page
    // wraps InspectorCard in a spacing div (e.g., Alerts / Rules lg:mt-6).
    expect(rail.parentElement).toBe(layout);
    expect(rail.className).toContain('w-full');
    expect(rail.className).toContain('shrink-0');
    expect(rail.className).toContain('empty:hidden');
    expect(rail.className).toContain('lg:sticky');
    expect(rail.className).toContain('lg:top-3');
    expect(rail.className).toContain('lg:self-start');
    expect(rail.className).toContain('lg:w-auto');

    // Sticky stays desktop-scoped (lg:*) so narrow viewports stack cleanly below.
    expect(rail.className.split(/\s+/)).not.toContain('sticky');

    // No ancestor inside MasterDetailLayout applies overflow-hidden, which kills position: sticky.
    for (const el of [layout, rail]) {
      const tokens = el.className.split(/\s+/);
      expect(tokens).not.toContain('overflow-hidden');
      expect(tokens).not.toContain('overflow-x-hidden');
    }

    // Closing the inspector unmounts the rail completely so the table regains full width.
    fireEvent.click(screen.getByRole('button', { name: 'Close inspector' }));
    expect(layout.querySelector('[data-master-detail-inspector]')).toBeNull();
  });

  it('caps desktop inspector height to the viewport with internal body scrolling and pinned header/footer', () => {
    render(<Harness initialSelected="row-1" onInspectFull={() => {}} />);

    const card = screen.getByTestId('test-inspector');
    expect(card.className).toContain('flex');
    expect(card.className).toContain('flex-col');
    expect(card.className).toContain('scrollbar-thin');
    expect(card.className).toContain('lg:max-h-[calc(100dvh-var(--inspector-offset,7rem))]');
    expect(card.className).toContain('lg:overflow-y-auto');
    expect(card.className).toContain('lg:overscroll-contain');
    expect(card.className.split(/\s+/)).not.toContain('overflow-hidden');

    const header = card.querySelector('[data-inspector-header]') as HTMLElement;
    const body = card.querySelector('[data-inspector-body]') as HTMLElement;
    const footer = card.querySelector('[data-inspector-footer]') as HTMLElement;
    expect(header).toBeTruthy();
    expect(body).toBeTruthy();
    expect(footer).toBeTruthy();

    // Header (with close button) and footer (with actions + Inspect full details)
    // stay pinned with shrink-0 while the body scrolls independently.
    expect(header.className).toContain('shrink-0');
    expect(within(header).getByRole('button', { name: 'Close inspector' })).toBeTruthy();

    // Keyboard-focusable scroll region (WCAG 2.1.1 / scrollable-region-focusable).
    expect(body.getAttribute('tabindex')).toBe('0');
    expect(body.className).toContain('focus-visible:outline-none');
    expect(body.className).toContain('focus-visible:ring-1');
    expect(body.className).toContain('focus-visible:ring-inset');
    expect(body.className).toContain('focus-visible:ring-ring');
    expect(body.className).toContain('min-h-0');
    expect(body.className).toContain('flex-auto');
    expect(body.className).toContain('lg:overflow-y-auto');
    expect(body.className).toContain('lg:overscroll-contain');
    expect(body.className).toContain('scrollbar-thin');
    // Body scrolling is scoped to lg+ so mobile stacked cards do not trap touch scroll.
    expect(body.className.split(/\s+/)).not.toContain('overflow-y-auto');

    expect(footer.className).toContain('shrink-0');
    expect(within(footer).getByTestId('inspect-full-btn')).toBeTruthy();
  });

  it('omits duplicate divider borders when body is absent', () => {
    render(
      <InspectorCard
        data-testid="footer-only-card"
        title="Minimal item"
        onClose={() => {}}
        onInspectFull={() => {}}
      />,
    );

    const card = screen.getByTestId('footer-only-card');
    const header = card.querySelector('[data-inspector-header]') as HTMLElement;
    const footer = card.querySelector('[data-inspector-footer]') as HTMLElement;
    expect(card.querySelector('[data-inspector-body]')).toBeNull();
    expect(header.className).not.toContain('border-b');
    expect(footer.className).toContain('border-t');
  });

  it('resets internal scrollTop to 0 when switching selection via click or keyboard, but preserves scroll on same-row re-renders', () => {
    function RerenderableHarness() {
      const [selectedId, setSelectedId] = useState<string | null>('row-1');
      const [pollTick, setPollTick] = useState(0);
      const current = ITEMS.find((item) => item.id === selectedId) ?? null;

      return (
        <div>
          <button type="button" data-testid="trigger-poll" onClick={() => setPollTick((n) => n + 1)}>
            Poll {pollTick}
          </button>
          <MasterDetailLayout
            data-testid="master-detail"
            itemIds={ITEMS.map((i) => i.id)}
            selectedId={selectedId}
            onSelectId={setSelectedId}
            onCloseInspector={() => setSelectedId(null)}
            inspector={
              current ? (
                <div className="lg:mt-6">
                  <InspectorCard
                    data-testid="test-inspector"
                    title={current.name}
                    onClose={() => setSelectedId(null)}
                  >
                    <div data-testid="poll-value">
                      {current.id}:{pollTick}
                    </div>
                  </InspectorCard>
                </div>
              ) : null
            }
          >
            {ITEMS.map((item) => (
              <button
                key={item.id}
                type="button"
                data-testid={`select-${item.id}`}
                onClick={() => setSelectedId(item.id)}
              >
                {item.name}
              </button>
            ))}
          </MasterDetailLayout>
        </div>
      );
    }

    render(<RerenderableHarness />);

    const card = screen.getByTestId('test-inspector');
    const body = card.querySelector('[data-inspector-body]') as HTMLElement;

    // Simulate user scrolling deep inside row-1's inspector card.
    body.scrollTop = 240;
    card.scrollTop = 48;
    expect(body.scrollTop).toBe(240);

    // Background poll re-render on the same row must preserve scroll position.
    fireEvent.click(screen.getByTestId('trigger-poll'));
    expect(screen.getByTestId('poll-value').textContent).toBe('row-1:1');
    expect(body.scrollTop).toBe(240);
    expect(card.scrollTop).toBe(48);

    // Clicking row-2 resets both body and card scrollTop to 0.
    fireEvent.click(screen.getByTestId('select-row-2'));
    expect(screen.getByTestId('poll-value').textContent).toBe('row-2:1');
    expect(body.scrollTop).toBe(0);
    expect(card.scrollTop).toBe(0);

    // Scroll again and step via ArrowDown keyboard navigation -> resets to 0.
    body.scrollTop = 180;
    fireEvent.keyDown(window, { key: 'ArrowDown' });
    expect(screen.getByTestId('poll-value').textContent).toBe('row-3:1');
    expect(body.scrollTop).toBe(0);

    // Scroll again and step via ArrowUp -> resets to 0.
    body.scrollTop = 95;
    fireEvent.keyDown(window, { key: 'ArrowUp' });
    expect(screen.getByTestId('poll-value').textContent).toBe('row-2:1');
    expect(body.scrollTop).toBe(0);
  });

  it('resets scrollTop when switching rows that share the same title or when standalone scrollResetKey changes', () => {
    function DuplicateTitleHarness() {
      const [selectedId, setSelectedId] = useState('dup-1');
      return (
        <MasterDetailLayout
          itemIds={['dup-1', 'dup-2']}
          selectedId={selectedId}
          onSelectId={setSelectedId}
          inspector={
            <InspectorCard data-testid="dup-card" title="Duplicate name" onClose={() => {}}>
              <div>{selectedId}</div>
            </InspectorCard>
          }
        >
          <button type="button" data-testid="pick-dup-2" onClick={() => setSelectedId('dup-2')}>
            Pick 2
          </button>
        </MasterDetailLayout>
      );
    }

    const { unmount } = render(<DuplicateTitleHarness />);
    const dupBody = screen
      .getByTestId('dup-card')
      .querySelector('[data-inspector-body]') as HTMLElement;
    dupBody.scrollTop = 150;
    fireEvent.click(screen.getByTestId('pick-dup-2'));
    expect(dupBody.scrollTop).toBe(0);
    unmount();

    // Standalone InspectorCard using scrollResetKey.
    const { rerender } = render(
      <InspectorCard
        data-testid="standalone-card"
        title="Same title"
        scrollResetKey="ep-1"
        onClose={() => {}}
      >
        <div>Episode 1</div>
      </InspectorCard>,
    );
    const standaloneBody = screen
      .getByTestId('standalone-card')
      .querySelector('[data-inspector-body]') as HTMLElement;
    standaloneBody.scrollTop = 120;

    rerender(
      <InspectorCard
        data-testid="standalone-card"
        title="Same title"
        scrollResetKey="ep-2"
        onClose={() => {}}
      >
        <div>Episode 2</div>
      </InspectorCard>,
    );
    expect(standaloneBody.scrollTop).toBe(0);
  });

  it('preserves scrollTop when title hydrates or updates for the same selectedId', () => {
    function HydratingTitleHarness() {
      const [selectedId, setSelectedId] = useState<string | null>('row-1');
      const [hydrated, setHydrated] = useState(false);

      return (
        <div>
          <button type="button" data-testid="hydrate-title" onClick={() => setHydrated(true)}>
            Hydrate
          </button>
          <button type="button" data-testid="switch-row-2" onClick={() => setSelectedId('row-2')}>
            Row 2
          </button>
          <MasterDetailLayout
            itemIds={['row-1', 'row-2']}
            selectedId={selectedId}
            onSelectId={setSelectedId}
            inspector={
              selectedId ? (
                <InspectorCard
                  data-testid="hydrating-card"
                  title={selectedId === 'row-1' ? (hydrated ? 'Hydrated Host 1' : 'Loading host...') : 'Host 2'}
                  onClose={() => setSelectedId(null)}
                >
                  <div>Body for {selectedId}</div>
                </InspectorCard>
              ) : null
            }
          >
            <div>Table</div>
          </MasterDetailLayout>
        </div>
      );
    }

    render(<HydratingTitleHarness />);

    const card = screen.getByTestId('hydrating-card');
    const body = card.querySelector('[data-inspector-body]') as HTMLElement;
    body.scrollTop = 190;
    card.scrollTop = 32;

    // Async title hydration while selectedId stays row-1 must NOT reset scrollTop.
    fireEvent.click(screen.getByTestId('hydrate-title'));
    expect(within(card).getByRole('heading', { level: 3, name: 'Hydrated Host 1' })).toBeTruthy();
    expect(body.scrollTop).toBe(190);
    expect(card.scrollTop).toBe(32);

    // Changing selectedId to row-2 resets scrollTop to 0.
    fireEvent.click(screen.getByTestId('switch-row-2'));
    expect(within(card).getByRole('heading', { level: 3, name: 'Host 2' })).toBeTruthy();
    expect(body.scrollTop).toBe(0);
    expect(card.scrollTop).toBe(0);
  });

  it('adapts --inspector-offset for shorter scroll containers and respects explicit ancestor overrides', () => {
    const originalInnerHeight = window.innerHeight;
    Object.defineProperty(window, 'innerHeight', { configurable: true, value: 900 });

    try {
      const { rerender } = render(
        <div data-testid="scroller" style={{ overflowY: 'auto' }}>
          <MasterDetailLayout
            data-testid="nested-md"
            selectedId="r1"
            inspector={
              <InspectorCard data-testid="nested-card" title="Run 1" onClose={() => {}}>
                <div>Details</div>
              </InspectorCard>
            }
          >
            <div>List</div>
          </MasterDetailLayout>
        </div>,
      );

      const scroller = screen.getByTestId('scroller');
      const rail = screen
        .getByTestId('nested-md')
        .querySelector('[data-master-detail-inspector]') as HTMLElement;

      // Simulate Automation Runs nested scroll container (660px tall inside 900px viewport).
      Object.defineProperty(scroller, 'clientHeight', { configurable: true, value: 660 });
      fireEvent(window, new Event('resize'));
      // 900 - 660 + 32 = 272px
      expect(rail.style.getPropertyValue('--inspector-offset')).toBe('272px');

      // Standard AppLayout scrollport (836px tall): 900 - 836 + 32 = 96px <= 112px default -> no inline override.
      Object.defineProperty(scroller, 'clientHeight', { configurable: true, value: 836 });
      fireEvent(window, new Event('resize'));
      expect(rail.style.getPropertyValue('--inspector-offset')).toBe('');

      // Alerts / Rules wrap InspectorCard in a div with top margin (24px = lg:mt-6):
      // 900 - 836 + 32 + 24 = 120px > 112px -> accounts for wrapper margin so bottom never clips.
      rerender(
        <div data-testid="scroller" style={{ overflowY: 'auto' }}>
          <MasterDetailLayout
            data-testid="nested-md"
            selectedId="r1"
            inspector={
              <div style={{ marginTop: '24px' }}>
                <InspectorCard data-testid="nested-card" title="Alert 1" onClose={() => {}}>
                  <div>Details</div>
                </InspectorCard>
              </div>
            }
          >
            <div>List</div>
          </MasterDetailLayout>
        </div>,
      );
      Object.defineProperty(screen.getByTestId('scroller'), 'clientHeight', {
        configurable: true,
        value: 836,
      });
      fireEvent(window, new Event('resize'));
      expect(rail.style.getPropertyValue('--inspector-offset')).toBe('120px');

      // Negative wrapper margin is clamped to 0 so it never shrinks the computed offset.
      rerender(
        <div data-testid="scroller" style={{ overflowY: 'auto' }}>
          <MasterDetailLayout
            data-testid="nested-md"
            selectedId="r1"
            inspector={
              <div style={{ marginTop: '-24px' }}>
                <InspectorCard data-testid="nested-card" title="Alert 1" onClose={() => {}}>
                  <div>Details</div>
                </InspectorCard>
              </div>
            }
          >
            <div>List</div>
          </MasterDetailLayout>
        </div>,
      );
      Object.defineProperty(screen.getByTestId('scroller'), 'clientHeight', {
        configurable: true,
        value: 660,
      });
      const setPropertySpy = vi.spyOn(rail.style, 'setProperty');
      fireEvent(window, new Event('resize'));
      expect(rail.style.getPropertyValue('--inspector-offset')).toBe('272px');
      expect(setPropertySpy).toHaveBeenCalledTimes(1);

      // Repeat resize with identical geometry skips redundant setProperty writes.
      fireEvent(window, new Event('resize'));
      expect(setPropertySpy).toHaveBeenCalledTimes(1);
      setPropertySpy.mockRestore();

      // Ultra-short viewport clamps offset so at least 160px remains for the card.
      Object.defineProperty(screen.getByTestId('scroller'), 'clientHeight', {
        configurable: true,
        value: 80,
      });
      fireEvent(window, new Event('resize'));
      expect(rail.style.getPropertyValue('--inspector-offset')).toBe('740px');

      // Explicit ancestor --inspector-offset wins untouched.
      rerender(
        <div data-testid="scroller" style={{ overflowY: 'auto', ['--inspector-offset' as string]: '10rem' }}>
          <MasterDetailLayout
            data-testid="nested-md"
            selectedId="r1"
            inspector={
              <InspectorCard data-testid="nested-card" title="Run 1" onClose={() => {}}>
                <div>Details</div>
              </InspectorCard>
            }
          >
            <div>List</div>
          </MasterDetailLayout>
        </div>,
      );
      Object.defineProperty(screen.getByTestId('scroller'), 'clientHeight', {
        configurable: true,
        value: 660,
      });
      fireEvent(window, new Event('resize'));
      expect(rail.style.getPropertyValue('--inspector-offset')).toBe('');
    } finally {
      Object.defineProperty(window, 'innerHeight', { configurable: true, value: originalInnerHeight });
    }
  });

  it('updates --inspector-offset from scrollContainer ResizeObserver without window resize and disconnects on close', () => {
    const originalInnerHeight = window.innerHeight;
    const originalResizeObserver = globalThis.ResizeObserver;
    Object.defineProperty(window, 'innerHeight', { configurable: true, value: 900 });

    const observed: Element[] = [];
    const disconnectSpy = vi.fn();
    let observerCallback: ResizeObserverCallback | null = null;

    class MockResizeObserver implements ResizeObserver {
      constructor(cb: ResizeObserverCallback) {
        observerCallback = cb;
      }
      observe(target: Element) {
        observed.push(target);
      }
      unobserve() {}
      disconnect() {
        disconnectSpy();
      }
    }

    globalThis.ResizeObserver = MockResizeObserver;

    try {
      const { rerender } = render(
        <div data-testid="ro-scroller" style={{ overflowY: 'auto' }}>
          <MasterDetailLayout
            data-testid="ro-md"
            selectedId="r1"
            inspector={
              <InspectorCard data-testid="ro-card" title="Run 1" onClose={() => {}}>
                <div>Details</div>
              </InspectorCard>
            }
          >
            <div>List</div>
          </MasterDetailLayout>
        </div>,
      );

      const scroller = screen.getByTestId('ro-scroller');
      const rail = screen
        .getByTestId('ro-md')
        .querySelector('[data-master-detail-inspector]') as HTMLElement;

      expect(observed).toContain(scroller);
      expect(observerCallback).not.toBeNull();

      // Banner mounts or volume chart expands, shrinking scroller without a window resize event.
      Object.defineProperty(scroller, 'clientHeight', { configurable: true, value: 640 });
      observerCallback!([], {} as ResizeObserver);
      // 900 - 640 + 32 = 292px
      expect(rail.style.getPropertyValue('--inspector-offset')).toBe('292px');

      // Closing the inspector disconnects the ResizeObserver cleanly.
      rerender(
        <div data-testid="ro-scroller" style={{ overflowY: 'auto' }}>
          <MasterDetailLayout data-testid="ro-md" selectedId={null} inspector={null}>
            <div>List</div>
          </MasterDetailLayout>
        </div>,
      );
      expect(disconnectSpy).toHaveBeenCalledTimes(1);
    } finally {
      globalThis.ResizeObserver = originalResizeObserver;
      Object.defineProperty(window, 'innerHeight', { configurable: true, value: originalInnerHeight });
    }
  });

  it('keeps AppLayout scroll container hierarchy sticky-safe on desktop (md:[overflow-x:clip], no sticky-breaking overflow-hidden)', () => {
    const appLayoutSrc = readFileSync(
      join(process.cwd(), 'src/components/layout/AppLayout.tsx'),
      'utf8',
    );
    // The scroll container wrapping route children must remain a vertical scrollport
    // with clip (not bare overflow-hidden) on desktop so position: sticky works across
    // all MasterDetailLayout surfaces.
    expect(appLayoutSrc).toMatch(
      /ref=\{scrollContainerRef\}[\s\S]{0,220}overflow-y-auto[\s\S]{0,120}md:\[overflow-x:clip\]/,
    );
  });
});

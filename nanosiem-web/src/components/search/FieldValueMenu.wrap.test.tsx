// SPDX-License-Identifier: AGPL-3.0-or-later

// @vitest-environment jsdom
// NAN-6497: FieldValueMenu bounds menu width/height and wraps long field values
// (such as `raw_data` JSON logs and long command lines) in a scrollable monospace
// preview with a keyboard-reachable Radix menuitemcheckbox Wrap toggle, and
// EventInspectorPanel's Raw tab offers a matching wrap toggle.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { copyText } from '@/lib/clipboard';
import { FieldValueMenu } from './FieldValueMenu';
import { EventInspectorPanel } from './EventInspectorPanel';

vi.mock('@/lib/api', () => ({
  api: {
    getSchemaFields: async () => ({ schema: 'ocsf', fields: [] }),
  },
}));

vi.mock('@/lib/clipboard', () => ({
  copyText: vi.fn(async () => true),
}));

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

function makeQueryClient() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  client.setQueryData(['schema-fields'], { schema: 'ocsf', fields: [] });
  return client;
}

const LONG_RAW_JSON = JSON.stringify({
  timestamp: '2026-12-31T23:50:00.000Z',
  metadata: { log_source: 'aws_cloudtrail', version: '1.1.0' },
  actor: { user: { name: 'svc-deploy-automation', uid: 'AIDACKCEVSQ6C2EXAMPLE' } },
  process: { cmd_line: 'curl -sS https://example.invalid/payload?token=' + 'A'.repeat(180) },
  tail_marker: 'END_OF_RAW_DATA_UNTRUNCATED',
});

describe('FieldValueMenu wrapping & width/height bounds (NAN-6497)', () => {
  it('bounds DropdownMenuContent width and height and renders long raw_data wrapped in a scrollable preview by default', async () => {
    const client = makeQueryClient();
    const truncatedDisplay = LONG_RAW_JSON.slice(0, 220);

    render(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <FieldValueMenu
            fieldName="raw_data"
            value={LONG_RAW_JSON}
            displayValue={truncatedDisplay}
            onAddToQuery={vi.fn()}
            onSetQuery={vi.fn()}
            query="*"
          />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    const user = userEvent.setup();
    await user.click(screen.getByTestId('field-value'));

    const menu = await screen.findByRole('menu');
    expect(menu.className).toContain('max-w-[min(36rem,calc(100vw-2rem))]');
    expect(menu.className).toContain('max-h-[var(--radix-dropdown-menu-content-available-height)]');
    expect(menu.className).toContain('overflow-x-hidden');
    expect(menu.className).toContain('overflow-y-auto');
    expect(menu.className).not.toContain('overflow-hidden');

    const preview = screen.getByTestId('field-value-preview');
    // Full value (<= 32 KB) is rendered, not truncated to displayValue's 220 chars.
    expect(preview.textContent).toBe(LONG_RAW_JSON);
    expect(preview.textContent).toContain('END_OF_RAW_DATA_UNTRUNCATED');
    expect(preview.className).toContain('max-h-[min(35vh,14rem)]');
    expect(preview.className).toContain('overflow-y-auto');
    expect(preview.className).toContain('select-text');
    expect(preview.className).toContain('whitespace-pre-wrap');
    expect(preview.className).toContain('[overflow-wrap:anywhere]');
    expect(preview.className).not.toContain('overflow-x-auto');
    expect(screen.queryByTestId('field-value-preview-truncated')).toBeNull();

    const toggle = screen.getByRole('menuitemcheckbox', { name: 'Wrap long lines' });
    expect(toggle.getAttribute('aria-checked')).toBe('true');
    expect(toggle.textContent).toContain('Wrap');

    // Action items remain present below the preview.
    expect(screen.getByText('Add to filter')).toBeTruthy();
    expect(screen.getByText('Group by raw_data')).toBeTruthy();
    expect(screen.getByText('Copy value')).toBeTruthy();
  });

  it('supports keyboard ArrowDown/Space/Enter roving focus on the Wrap menuitemcheckbox without closing, and resets to wrapped on reopen', async () => {
    const client = makeQueryClient();

    render(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <FieldValueMenu
            fieldName="raw_data"
            value={LONG_RAW_JSON}
            displayValue={LONG_RAW_JSON.slice(0, 120)}
            onAddToQuery={vi.fn()}
            onSetQuery={vi.fn()}
            query="*"
          />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    const user = userEvent.setup();
    const trigger = screen.getByTestId('field-value');

    // Open via keyboard and navigate with ArrowDown — no imperative .focus().
    await user.tab();
    expect(document.activeElement).toBe(trigger);
    await user.keyboard('{Enter}');
    await screen.findByRole('menu');

    const toggle = screen.getByRole('menuitemcheckbox', { name: 'Wrap long lines' });
    const preview = screen.getByTestId('field-value-preview');

    await user.keyboard('{ArrowDown}');
    expect(document.activeElement).toBe(toggle);

    // Space toggles to No wrap without closing menu; accessible name stays stable.
    await user.keyboard(' ');
    expect(screen.getByRole('menu')).toBeTruthy();
    expect(toggle.getAttribute('aria-checked')).toBe('false');
    expect(toggle.getAttribute('aria-label')).toBe('Wrap long lines');
    expect(toggle.textContent).toContain('No wrap');
    expect(preview.className).toContain('whitespace-pre');
    expect(preview.className).toContain('overflow-x-auto');
    expect(preview.className).not.toContain('whitespace-pre-wrap');

    // Enter toggles back to Wrap without closing menu.
    await user.keyboard('{Enter}');
    expect(screen.getByRole('menu')).toBeTruthy();
    expect(toggle.getAttribute('aria-checked')).toBe('true');
    expect(toggle.textContent).toContain('Wrap');
    expect(preview.className).toContain('whitespace-pre-wrap');
    expect(preview.className).toContain('[overflow-wrap:anywhere]');

    // ArrowDown continues roving cleanly onto Add to filter.
    await user.keyboard('{ArrowDown}');
    const addToFilterItem = screen.getByText('Add to filter').closest('[role="menuitem"]');
    expect(document.activeElement).toBe(addToFilterItem);

    // Pointer click toggles to No wrap without closing menu.
    await user.click(toggle);
    expect(screen.getByRole('menu')).toBeTruthy();
    expect(toggle.getAttribute('aria-checked')).toBe('false');
    expect(preview.className).toContain('overflow-x-auto');

    // Close via Escape and reopen: wrapValue must reset to true (wrapped).
    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('menu')).toBeNull());

    await user.click(trigger);
    const reopenedToggle = await screen.findByRole('menuitemcheckbox', { name: 'Wrap long lines' });
    const reopenedPreview = screen.getByTestId('field-value-preview');
    expect(reopenedToggle.getAttribute('aria-checked')).toBe('true');
    expect(reopenedToggle.textContent).toContain('Wrap');
    expect(reopenedPreview.className).toContain('whitespace-pre-wrap');
    expect(reopenedPreview.className).toContain('[overflow-wrap:anywhere]');
  });

  it('caps preview rendering at 32 KB with a caption while Copy value still copies the full text', async () => {
    const client = makeQueryClient();
    const hugeRaw = `${'X'.repeat(35_000)}_TAIL_MARKER`;

    render(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <FieldValueMenu
            fieldName="raw_data"
            value={hugeRaw}
            displayValue={hugeRaw.slice(0, 220)}
            onAddToQuery={vi.fn()}
            query="*"
          />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    const user = userEvent.setup();
    await user.click(screen.getByTestId('field-value'));

    const preview = await screen.findByTestId('field-value-preview');
    expect(preview.textContent?.length).toBe(32_768);
    expect(preview.textContent).not.toContain('_TAIL_MARKER');

    const caption = screen.getByTestId('field-value-preview-truncated');
    expect(caption.textContent).toBe(
      `Showing first 32 KB of ${Math.ceil(hugeRaw.length / 1024)} KB — Copy value copies full text`,
    );

    await user.click(screen.getByText('Copy value'));
    expect(copyText).toHaveBeenCalledTimes(1);
    expect(copyText).toHaveBeenCalledWith(hugeRaw);
  });

  it('uses the scrollable preview and wrap toggle for short multi-line values', async () => {
    const client = makeQueryClient();
    const multiLine = 'line one\nline two';

    render(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <FieldValueMenu
            fieldName="message"
            value={multiLine}
            displayValue={multiLine}
            onAddToQuery={vi.fn()}
            query="*"
          />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    const user = userEvent.setup();
    await user.click(screen.getByTestId('field-value'));

    expect(await screen.findByRole('menuitemcheckbox', { name: 'Wrap long lines' })).toBeTruthy();
    expect(screen.getByTestId('field-value-preview').textContent).toBe(multiLine);
  });

  it('keeps short scalar values in a compact inline field = value header without a wrap toggle', async () => {
    const client = makeQueryClient();

    render(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <FieldValueMenu
            fieldName="severity"
            value="Informational"
            displayValue="Informational"
            onAddToQuery={vi.fn()}
            onSetQuery={vi.fn()}
            query="*"
          />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    const user = userEvent.setup();
    await user.click(screen.getByTestId('field-value'));

    const menu = await screen.findByRole('menu');
    expect(menu.className).toContain('max-w-[min(36rem,calc(100vw-2rem))]');
    expect(screen.queryByTestId('field-value-wrap-toggle')).toBeNull();
    expect(screen.queryByTestId('field-value-preview')).toBeNull();
    expect(menu.textContent).toContain('severity = Informational');
  });

  it('does not dismiss Radix DismissableLayer or bubble clicks to ancestor row handlers when clicking inside the preview', async () => {
    const client = makeQueryClient();
    const parentRowClick = vi.fn();

    render(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <div onClick={parentRowClick}>
            <FieldValueMenu
              fieldName="raw_data"
              value={LONG_RAW_JSON}
              displayValue={LONG_RAW_JSON.slice(0, 120)}
              onAddToQuery={vi.fn()}
              query="*"
            />
          </div>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    const user = userEvent.setup();
    await user.click(screen.getByTestId('field-value'));
    const preview = await screen.findByTestId('field-value-preview');

    parentRowClick.mockClear();
    // Real user.click fires pointerdown + mousedown + pointerup + mouseup + click.
    await user.click(preview);

    expect(screen.getByRole('menu')).toBeTruthy();
    expect(parentRowClick).not.toHaveBeenCalled();

    // Clicking the wrap checkbox also must not bubble to ancestor row handlers.
    await user.click(screen.getByRole('menuitemcheckbox', { name: 'Wrap long lines' }));
    expect(screen.getByRole('menu')).toBeTruthy();
    expect(parentRowClick).not.toHaveBeenCalled();
  });

  it('truncates long Group by field labels so action rows never overflow horizontally', async () => {
    const client = makeQueryClient();
    const longField = 'unmapped.very_deeply_nested_vendor_namespace.request_parameters.long_attribute_name';

    render(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <FieldValueMenu
            fieldName={longField}
            value="short"
            displayValue="short"
            onAddToQuery={vi.fn()}
            onSetQuery={vi.fn()}
            query="*"
          />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    const user = userEvent.setup();
    await user.click(screen.getByTestId('field-value'));

    const groupBySpan = await screen.findByText(/^Group by /);
    expect(groupBySpan.className).toContain('truncate');
    expect(groupBySpan.className).toContain('min-w-0');
  });
});

describe('EventInspectorPanel Raw tab wrap toggle (NAN-6497)', () => {
  it('defaults to wrapped, switches cleanly with stable accessible name, and preserves wrap state across event switches', async () => {
    const client = makeQueryClient();
    const firstEvent = {
      id: 'evt-raw-1',
      timestamp: new Date('2026-12-31T23:50:00Z'),
      hasEventTimestamp: true,
      source: 'aws_cloudtrail',
      fields: { raw_data: LONG_RAW_JSON },
    };
    const secondEvent = {
      id: 'evt-raw-2',
      timestamp: new Date('2026-12-31T23:51:00Z'),
      hasEventTimestamp: true,
      source: 'aws_cloudtrail',
      fields: { raw_data: '{"event":"second_event_raw_payload"}' },
    };

    const { rerender } = render(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <EventInspectorPanel
            event={firstEvent}
            onClose={vi.fn()}
            onNavigate={vi.fn()}
            onAddToQuery={vi.fn()}
            FieldValueMenu={FieldValueMenu}
          />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    const user = userEvent.setup();
    await user.click(screen.getByTestId('inspector-tab-raw'));

    const toggle = await screen.findByRole('button', { name: 'Wrap long lines' });
    const rawPre = screen.getByTestId('inspector-raw');

    expect(toggle.getAttribute('aria-pressed')).toBe('true');
    expect(toggle.textContent).toContain('Wrap');
    expect(rawPre.textContent).toBe(LONG_RAW_JSON);
    expect(rawPre.className).toContain('whitespace-pre-wrap');
    expect(rawPre.className).toContain('[overflow-wrap:anywhere]');

    await user.click(toggle);
    expect(toggle.getAttribute('aria-pressed')).toBe('false');
    expect(toggle.getAttribute('aria-label')).toBe('Wrap long lines');
    expect(toggle.textContent).toContain('No wrap');
    expect(rawPre.className).toContain('whitespace-pre');
    expect(rawPre.className).toContain('overflow-x-auto');
    expect(rawPre.className).not.toContain('whitespace-pre-wrap');

    // Stepping to another event preserves the analyst's wrap preference.
    rerender(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <EventInspectorPanel
            event={secondEvent}
            onClose={vi.fn()}
            onNavigate={vi.fn()}
            onAddToQuery={vi.fn()}
            FieldValueMenu={FieldValueMenu}
          />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    const afterSwitchToggle = screen.getByRole('button', { name: 'Wrap long lines' });
    const afterSwitchPre = screen.getByTestId('inspector-raw');
    expect(afterSwitchToggle.getAttribute('aria-pressed')).toBe('false');
    expect(afterSwitchToggle.textContent).toContain('No wrap');
    expect(afterSwitchPre.textContent).toBe('{"event":"second_event_raw_payload"}');
    expect(afterSwitchPre.className).toContain('whitespace-pre');
    expect(afterSwitchPre.className).toContain('overflow-x-auto');
  });
});

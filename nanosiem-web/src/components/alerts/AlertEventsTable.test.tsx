// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { AlertEventsTable } from './AlertEventsTable';
import { deriveEventTableColumns } from './alertEventsColumns';

const HUNT_EVENTS: Record<string, unknown>[] = [
  {
    id: '01a2cb4c-82f8-8bba-8003-b45962f77f81',
    message: '10.10.1.20',
    source_type: 'mizan2_windows',
    timestamp: '2026-12-31T08:51:58.840Z',
    _hunt_event_ref: { idx: 0 },
    _match_kind: 'raw',
    _nano_detected_at: '2026-12-31T08:52:00Z',
  },
  {
    id: '01a2cb4c-5fbe-83ef-8008-5d0717475638',
    message:
      'w3wp.exe -> "powershell.exe" -NonInteractive -ExecutionPolicy Bypass -Command "$p=ConvertTo-SecureString \'TestSecret123!\' -AsPlainText -Force; $c=New-Object System.Management.Automation.PSCredential(\'MIZAN\\\\svc_settle\',$p); Invoke-Command -ComputerName dc01"',
    source_type: 'mizan2_windows',
    timestamp: '2026-12-31T08:51:49.822Z',
    'device.hostname': 'iis-web-01',
    'actor.user.name': 'IIS APPPOOL\\DefaultAppPool',
    'src_endpoint.ip': '10.10.1.20',
    'process.name': 'powershell.exe',
    'process.cmd_line': 'powershell.exe -NonInteractive -ExecutionPolicy Bypass',
    _hunt_evidence_aged_out: false,
  },
];

describe('deriveEventTableColumns', () => {
  it('orders prioritized telemetry columns first, puts Event ID last, and hides internal keys', () => {
    const cols = deriveEventTableColumns(HUNT_EVENTS);
    const labels = cols.map((c) => c.label);
    expect(labels).toEqual([
      'Timestamp',
      'Source',
      'Host',
      'User',
      'Src IP',
      'Process',
      'Command Line',
      'Message',
      'Event ID',
    ]);
    expect(labels.some((l) => l.toLowerCase().includes('hunt') || l.toLowerCase().includes('nano'))).toBe(
      false,
    );
  });
});

describe('AlertEventsTable', () => {
  const writeText = vi.fn();

  beforeEach(() => {
    writeText.mockReset().mockResolvedValue(undefined);
    Object.assign(navigator, { clipboard: { writeText } });
  });

  afterEach(cleanup);

  it('renders a horizontally scrollable table with opaque sticky headers, readable commands, cell copy buttons, inline inspector, and Raw JSON', async () => {
    render(
      <AlertEventsTable
        events={HUNT_EVENTS}
        matchedEventCount={3}
        fallbackDate={new Date('2026-12-31T08:52:00Z')}
      />,
    );

    expect(screen.getByTestId('alert-events-summary').textContent).toBe(
      '3 matched, 2 kept as a sample',
    );
    const table = screen.getByTestId('alert-events-table');
    expect(table.tagName).toBe('TABLE');

    // Sticky headers use opaque bg-card on each <th> (no translucent backdrop-blur on <thead>).
    const headers = table.querySelectorAll('thead th');
    expect(headers[0].className).toContain('sticky');
    expect(headers[0].className).toContain('top-0');
    expect(headers[0].className).toContain('left-0');
    expect(headers[0].className).toContain('bg-card');
    expect(headers[1].className).toContain('sticky');
    expect(headers[1].className).toContain('top-0');
    expect(headers[1].className).toContain('bg-card');

    // Full PowerShell message is rendered in the table without truncation.
    expect(table.textContent).toContain('Invoke-Command -ComputerName dc01');
    expect(table.textContent).not.toContain('_hunt_event_ref');

    // Cell copy button copies exact value without expanding the row.
    const copySrcIpBtn = screen.getByRole('button', { name: 'Copy Src IP (row 2)' });
    fireEvent.click(copySrcIpBtn);
    await waitFor(() => {
      expect(writeText).toHaveBeenCalledWith('10.10.1.20');
    });
    expect(screen.queryByTestId('alert-event-expanded')).toBeNull();

    // Expand row 2 via its inspect toggle button.
    const expandBtn = screen.getByRole('button', { name: 'Inspect event 2' });
    expect(expandBtn.getAttribute('aria-expanded')).toBe('false');
    fireEvent.click(expandBtn);
    expect(expandBtn.getAttribute('aria-expanded')).toBe('true');

    const expanded = screen.getByTestId('alert-event-expanded');
    expect(expanded.className).toContain('w-[100cqi]');
    expect(expanded.textContent).toContain('iis-web-01');
    expect(expanded.textContent).not.toContain('_hunt_evidence_aged_out');
    expect(screen.queryByTestId('alert-event-raw-json')).toBeNull();

    // Copy individual field inside the expanded detail panel.
    const copyHostField = within(expanded).getByRole('button', { name: 'Copy device.hostname' });
    fireEvent.click(copyHostField);
    await waitFor(() => {
      expect(writeText).toHaveBeenCalledWith('iis-web-01');
    });

    // Reveal Raw JSON on demand (contains full raw object).
    fireEvent.click(within(expanded).getByRole('button', { name: 'Raw JSON' }));
    const rawBlock = screen.getByTestId('alert-event-raw-json');
    expect(rawBlock.textContent).toContain('"device.hostname": "iis-web-01"');
  });

  it('filters events by field values and visible formatted UTC timestamps, expands filtered rows accurately, and copies all events JSON lazily', async () => {
    const epochEvents: Record<string, unknown>[] = [
      {
        id: 'ev-epoch-1',
        time: Date.parse('2026-12-31T08:51:49.000Z'),
        'device.hostname': 'iis-web-01',
        message: 'powershell execution',
      },
      {
        id: 'ev-epoch-2',
        time: Date.parse('2026-12-31T09:15:10.000Z'),
        'device.hostname': 'dc-01',
        message: 'kerberos ticket request',
      },
    ];

    render(
      <AlertEventsTable
        events={epochEvents}
        matchedEventCount={2}
        fallbackDate={new Date('2026-12-31T09:20:00Z')}
      />,
    );

    expect(screen.getAllByTestId('alert-event-row')).toHaveLength(2);

    // Filter by visible formatted UTC timestamp (even though raw event only had numeric epoch-ms `time`).
    const filterInput = screen.getByTestId('alert-events-filter');
    fireEvent.change(filterInput, { target: { value: '2026-12-31 09:15' } });
    expect(screen.getAllByTestId('alert-event-row')).toHaveLength(1);
    expect(screen.getByTestId('alert-events-filter-count').textContent).toBe('1 of 2 shown');

    // Expanding the filtered row expands the right original event (row 2: dc-01).
    fireEvent.click(screen.getByRole('button', { name: 'Inspect event 2' }));
    const expanded = screen.getByTestId('alert-event-expanded');
    expect(expanded.textContent).toContain('dc-01');
    expect(expanded.textContent).toContain('kerberos ticket request');
    expect(expanded.textContent).not.toContain('iis-web-01');

    fireEvent.change(filterInput, { target: { value: 'nonexistent-needle' } });
    expect(screen.getByTestId('alert-events-no-matches')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Clear event filter' }));
    expect(screen.getAllByTestId('alert-event-row')).toHaveLength(2);

    // Copy all events (JSON)
    fireEvent.click(screen.getByTestId('copy-all-events-json'));
    await waitFor(() => {
      expect(writeText).toHaveBeenCalledWith(JSON.stringify(epochEvents, null, 2));
    });
  });

  it('guards null/non-object entries and handles circular objects safely on mount and lazy copy', async () => {
    const circular: Record<string, unknown> = {
      id: 'ev-circ',
      source_type: 'sysmon',
      message: 'ok',
    };
    circular.self = circular;

    const malformed = [null, undefined, 'bad-string', circular] as unknown as Record<string, unknown>[];

    render(
      <AlertEventsTable
        events={malformed}
        matchedEventCount={1}
        fallbackDate={new Date('2026-12-31T08:52:00Z')}
      />,
    );

    expect(screen.getAllByTestId('alert-event-row')).toHaveLength(1);
    fireEvent.click(screen.getByTestId('copy-all-events-json'));
    await waitFor(() => {
      expect(writeText).toHaveBeenCalledTimes(1);
    });
  });
});

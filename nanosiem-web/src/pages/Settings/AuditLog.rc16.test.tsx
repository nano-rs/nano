// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AuditApi, normalizeAuditTimestampUtc, toDateTimeLocalUtc } from '@/lib/api/audit';
import { AUDIT_SOURCES } from '@/lib/audit-actions';

const mock = vi.hoisted(() => ({
  queryAuditLogs: vi.fn(),
  exportAuditLogs: vi.fn(),
  getAuditActions: vi.fn(),
  toast: vi.fn(),
}));

vi.mock('@/lib/api', () => ({ api: mock }));
vi.mock('@/hooks/use-mobile', () => ({ useIsMobile: () => false }));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: mock.toast }) }));

import { AuditLogContent } from './AuditLog';

beforeEach(() => {
  vi.clearAllMocks();
  mock.queryAuditLogs.mockResolvedValue({ logs: [], total: 0, limit: 50, offset: 0 });
  mock.exportAuditLogs.mockResolvedValue({ blob: new Blob(['id,timestamp\n']), filename: 'audit_logs.csv' });
  mock.getAuditActions.mockResolvedValue([]);
  globalThis.URL.createObjectURL = vi.fn(() => 'blob:audit-export');
  globalThis.URL.revokeObjectURL = vi.fn();
});

afterEach(() => {
  cleanup();
});

describe('Audit timestamp UTC normalization (P0)', () => {
  it('converts datetime-local values to UTC RFC3339 and preserves existing RFC3339', () => {
    expect(normalizeAuditTimestampUtc('2026-06-01T14:30')).toBe('2026-06-01T14:30:00.000Z');
    expect(normalizeAuditTimestampUtc('2026-06-01T14:30:45')).toBe('2026-06-01T14:30:45.000Z');
    expect(normalizeAuditTimestampUtc('2026-06-01T14:30:00Z')).toBe('2026-06-01T14:30:00Z');
    expect(normalizeAuditTimestampUtc('2026-06-01T10:30:00-04:00')).toBe('2026-06-01T10:30:00-04:00');
    expect(normalizeAuditTimestampUtc('')).toBeUndefined();
    expect(normalizeAuditTimestampUtc('not-a-date')).toBeUndefined();
  });

  it('formats UTC RFC3339 back to datetime-local input value', () => {
    expect(toDateTimeLocalUtc('2026-06-01T14:30:00.000Z')).toBe('2026-06-01T14:30');
    expect(toDateTimeLocalUtc('2026-06-01T14:30')).toBe('2026-06-01T14:30');
    expect(toDateTimeLocalUtc(undefined)).toBe('');
  });

  it('AuditApi normalizes start_time and end_time to UTC RFC3339 on query and export', async () => {
    const requestSpy = vi.fn().mockResolvedValue({ logs: [], total: 0, limit: 50, offset: 0 });
    const requestRawSpy = vi.fn().mockResolvedValue({
      headers: new Headers({ 'content-disposition': 'attachment; filename="audit_logs.csv"' }),
      blob: async () => new Blob(['id\n']),
    });
    const client = new AuditApi(requestSpy, requestRawSpy);

    await client.queryAuditLogs({
      start_time: '2026-06-01T08:15',
      end_time: '2026-06-01T09:45',
    });
    const queryUrl = String(requestSpy.mock.calls[0][0]);
    expect(queryUrl).toContain('start_time=2026-06-01T08%3A15%3A00.000Z');
    expect(queryUrl).toContain('end_time=2026-06-01T09%3A45%3A00.000Z');

    await client.exportAuditLogs({
      start_time: '2026-06-01T08:15',
      end_time: '2026-06-01T09:45',
      format: 'csv',
    });
    const exportUrl = String(requestRawSpy.mock.calls[0][0]);
    expect(exportUrl).toContain('start_time=2026-06-01T08%3A15%3A00.000Z');
    expect(exportUrl).toContain('end_time=2026-06-01T09%3A45%3A00.000Z');
  });
});

describe('AuditLogContent (P0/P2)', () => {
  it('labels date filters as UTC and sends UTC RFC3339 on query and export', async () => {
    render(
      <MemoryRouter initialEntries={['/settings/audit']}>
        <AuditLogContent />
      </MemoryRouter>,
    );
    await waitFor(() => expect(mock.queryAuditLogs).toHaveBeenCalledTimes(1));

    fireEvent.click(screen.getByRole('button', { name: /Filters/i }));
    const startInput = await screen.findByLabelText('Start Time (UTC)');
    const endInput = screen.getByLabelText('End Time (UTC)');

    fireEvent.change(startInput, { target: { value: '2026-06-01T10:00' } });
    fireEvent.change(endInput, { target: { value: '2026-06-01T12:30' } });

    await waitFor(() =>
      expect(mock.queryAuditLogs).toHaveBeenLastCalledWith(
        expect.objectContaining({
          start_time: '2026-06-01T10:00:00.000Z',
          end_time: '2026-06-01T12:30:00.000Z',
        }),
      ),
    );

    fireEvent.click(screen.getByRole('button', { name: /Export all/i }));
    await waitFor(() =>
      expect(mock.exportAuditLogs).toHaveBeenCalledWith(
        expect.objectContaining({
          start_time: '2026-06-01T10:00:00.000Z',
          end_time: '2026-06-01T12:30:00.000Z',
          format: 'csv',
        }),
      ),
    );
  });

  it('includes all newly added AuditSource variants in AUDIT_SOURCES', () => {
    const values = new Set(AUDIT_SOURCES.map((s) => s.value));
    for (const expected of [
      'source_scope',
      'hunt',
      'risk',
      'lookup',
      'gdpr',
      'audit',
      'report',
      'artifact',
      'webhook',
      'storage',
      'ingest',
      'mitre',
    ]) {
      expect(values.has(expected), `missing AuditSource ${expected}`).toBe(true);
    }
  });

  it('surfaces and clears resource_type inside Filters popover and renders truncation warning banner', async () => {
    mock.queryAuditLogs.mockResolvedValue({
      logs: [],
      total: 1000,
      limit: 50,
      offset: 0,
      truncated: true,
      warnings: ['Audit scan reached its maximum row cap; narrow the time range.'],
    });
    render(
      <MemoryRouter initialEntries={['/settings/audit?resource_type=webhook']}>
        <AuditLogContent />
      </MemoryRouter>,
    );

    const warning = await screen.findByTestId('audit-truncation-warning');
    expect(warning.textContent).toContain('maximum row cap');

    fireEvent.click(screen.getByRole('button', { name: /Filters/i }));
    const rtInput = (await screen.findByLabelText('Resource Type')) as HTMLInputElement;
    expect(rtInput.value).toBe('webhook');
    fireEvent.change(rtInput, { target: { value: '' } });

    await waitFor(() => {
      const lastArg = mock.queryAuditLogs.mock.calls.at(-1)?.[0];
      expect(lastArg.resource_type).toBeUndefined();
    });
  });
});

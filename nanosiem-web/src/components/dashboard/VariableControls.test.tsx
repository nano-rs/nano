// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api, type DashboardVariable, type PanelQueryRequest, type PanelQueryResponse } from '@/lib/api';
import { VariableControls } from './VariableControls';
import { VariableEditor } from './VariableEditor';

const panelQueryMock = vi.fn<(req: PanelQueryRequest) => Promise<PanelQueryResponse>>();

beforeEach(() => {
  panelQueryMock.mockReset();
  vi.spyOn(api, 'panelQuery').mockImplementation(req => panelQueryMock(req));
  vi.stubGlobal('matchMedia', (query: string) => ({
    matches: false,
    media: query,
    onchange: null,
    addEventListener: () => {},
    removeEventListener: () => {},
    addListener: () => {},
    removeListener: () => {},
    dispatchEvent: () => false,
  }));
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} });
  Element.prototype.scrollIntoView = () => {};
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('VariableControls (P0-3, P0-5, P1-C3)', () => {
  const fixedRange = {
    start: '2026-12-27T00:00:00.000Z',
    end: '2026-12-27T23:00:00.000Z',
  };

  it('loads query-backed variable options immediately on mount even when hasRunOnce=false and filters out empty/whitespace strings (P0-3 + P1-C3)', async () => {
    panelQueryMock.mockResolvedValueOnce({
      results: [
        { 'metadata.log_source': '' },
        { 'metadata.log_source': '   ' },
        { 'metadata.log_source': null },
        { 'metadata.log_source': 'windows_sysmon' },
        { 'metadata.log_source': 'windows_sysmon' },
        { 'metadata.log_source': 'okta' },
      ],
      total_count: 6,
      execution_time_ms: 4,
    });

    const variables: DashboardVariable[] = [
      {
        name: 'source',
        label: 'Log Source',
        type: 'query',
        query: '* | stats count() by metadata.log_source | table metadata.log_source',
        queryField: 'metadata.log_source',
      },
    ];

    render(
      <VariableControls
        variables={variables}
        values={{}}
        onChange={vi.fn()}
        timeRange={fixedRange}
        hasRunOnce={false}
      />,
    );

    // Must load immediately without waiting for Run!
    await waitFor(() => expect(panelQueryMock).toHaveBeenCalledTimes(1));

    // Must render Select trigger without throwing Radix empty-string SelectItem crash!
    await waitFor(() => {
      expect(screen.getByRole('combobox')).toBeTruthy();
    });
    expect(screen.queryByText('Load error')).toBeNull();
  });

  it('does NOT re-fetch query variables on unrelated re-renders or own-value changes, and ONLY re-fetches chained downstream vars or on timeRange change (P0-5)', async () => {
    panelQueryMock.mockImplementation(async req => {
      if (req.query.includes('device.hostname')) {
        return {
          results: [{ 'device.hostname': 'wkstn-01' }],
          total_count: 1,
          execution_time_ms: 2,
        };
      }
      return {
        results: [{ 'metadata.log_source': 'windows_sysmon' }, { 'metadata.log_source': 'okta' }],
        total_count: 2,
        execution_time_ms: 2,
      };
    });

    const variables: DashboardVariable[] = [
      {
        name: 'source',
        label: 'Log Source',
        type: 'query',
        query: '* | stats count() by metadata.log_source | table metadata.log_source',
        queryField: 'metadata.log_source',
      },
      {
        name: 'host',
        label: 'Host',
        type: 'query',
        query: 'metadata.log_source=$source | stats count() by device.hostname | table device.hostname',
        queryField: 'device.hostname',
      },
      {
        name: 'user',
        label: 'User',
        type: 'text',
      },
    ];

    const onChange = vi.fn();
    const { rerender } = render(
      <VariableControls
        variables={variables}
        values={{}}
        onChange={onChange}
        timeRange={fixedRange}
        hasRunOnce={true}
      />,
    );

    // Initial mount fetches both query variables once each (2 calls total).
    await waitFor(() => expect(panelQueryMock).toHaveBeenCalledTimes(2));

    // Unrelated parent re-render with fresh object identities but identical start/end -> 0 extra fetches!
    rerender(
      <VariableControls
        variables={[...variables]}
        values={{}}
        onChange={onChange}
        timeRange={{ start: fixedRange.start, end: fixedRange.end }}
        hasRunOnce={true}
      />,
    );
    await new Promise(r => setTimeout(r, 20));
    expect(panelQueryMock).toHaveBeenCalledTimes(2);

    // Unrelated variable `$user` changes -> neither `source` nor `host` references `$user` -> 0 extra fetches!
    rerender(
      <VariableControls
        variables={variables}
        values={{ user: 'alice' }}
        onChange={onChange}
        timeRange={fixedRange}
        hasRunOnce={true}
      />,
    );
    await new Promise(r => setTimeout(r, 20));
    expect(panelQueryMock).toHaveBeenCalledTimes(2);

    // `$source` changes -> ONLY chained `$host` re-fetches (+1 call, NOT `$source` itself!).
    rerender(
      <VariableControls
        variables={variables}
        values={{ user: 'alice', source: 'windows_sysmon' }}
        onChange={onChange}
        timeRange={fixedRange}
        hasRunOnce={true}
      />,
    );
    await waitFor(() => expect(panelQueryMock).toHaveBeenCalledTimes(3));
    expect(panelQueryMock.mock.calls[2][0].query).toBe(
      'metadata.log_source="windows_sysmon" | stats count() by device.hostname | table device.hostname',
    );

    // `timeRange` changes -> both query variables re-fetch (+2 calls -> 5 total).
    rerender(
      <VariableControls
        variables={variables}
        values={{ user: 'alice', source: 'windows_sysmon' }}
        onChange={onChange}
        timeRange={{ start: '2026-12-20T00:00:00.000Z', end: '2026-12-27T23:00:00.000Z' }}
        hasRunOnce={true}
      />,
    );
    await waitFor(() => expect(panelQueryMock).toHaveBeenCalledTimes(5));
  });

  it('commits text variable on blur when hasRunOnce=false without requiring extra Apply click', () => {
    const onChange = vi.fn();
    const variables: DashboardVariable[] = [
      { name: 'user', label: 'User', type: 'text' },
    ];
    render(
      <VariableControls
        variables={variables}
        values={{}}
        onChange={onChange}
        timeRange={fixedRange}
        hasRunOnce={false}
      />,
    );

    const input = screen.getByRole('textbox');
    fireEvent.change(input, { target: { value: 'alice' } });
    // Typing alone does not fire onChange
    expect(onChange).not.toHaveBeenCalled();

    // Leaving focus before Run commits value so Run uses it
    fireEvent.blur(input);
    expect(onChange).toHaveBeenCalledWith({ user: 'alice' });
  });

  it('uses upstream defaultValue on mount (no chained double-fetch), never clobbers dropdown picks on text Apply, and supports Retry after error (P2-2, P3-4)', async () => {
    panelQueryMock
      .mockRejectedValueOnce(new Error('temporary timeout'))
      .mockResolvedValue({
        results: [{ 'device.hostname': 'wkstn-01' }],
        total_count: 1,
        execution_time_ms: 2,
      });

    const variables: DashboardVariable[] = [
      {
        name: 'source',
        label: 'Source',
        type: 'dropdown',
        options: ['windows_sysmon', 'okta'],
        defaultValue: 'windows_sysmon',
      },
      {
        name: 'host',
        label: 'Host',
        type: 'query',
        query: 'metadata.log_source=$source | stats count() by device.hostname | table device.hostname',
        queryField: 'device.hostname',
      },
      {
        name: 'user',
        label: 'User',
        type: 'text',
      },
    ];

    const onChange = vi.fn();
    const { rerender } = render(
      <VariableControls
        variables={variables}
        values={{}}
        onChange={onChange}
        timeRange={fixedRange}
        hasRunOnce={true}
      />,
    );

    // Chained `$host` uses upstream `defaultValue: 'windows_sysmon'` on its very first fetch!
    await waitFor(() => expect(panelQueryMock).toHaveBeenCalledTimes(1));
    expect(panelQueryMock.mock.calls[0][0].query).toContain('metadata.log_source="windows_sysmon"');

    // First fetch failed -> surfaces Load error + Retry button.
    // Unrelated variable change while errored MUST NOT auto-re-fire the failed query (P3-2).
    const retryBtn = await screen.findByRole('button', { name: /Retry loading Host/i });
    rerender(
      <VariableControls
        variables={variables}
        values={{ user: 'bob' }}
        onChange={onChange}
        timeRange={fixedRange}
        hasRunOnce={true}
      />,
    );
    await new Promise(r => setTimeout(r, 20));
    expect(panelQueryMock).toHaveBeenCalledTimes(1);

    // Explicit Retry button recovers cleanly.
    fireEvent.click(retryBtn);
    await waitFor(() => expect(panelQueryMock).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.queryByText('Load error')).toBeNull());

    // Seeding `values` with the already-used defaultValue does NOT trigger a redundant re-fetch!
    rerender(
      <VariableControls
        variables={variables}
        values={{ source: 'windows_sysmon' }}
        onChange={onChange}
        timeRange={fixedRange}
        hasRunOnce={true}
      />,
    );
    await new Promise(r => setTimeout(r, 20));
    expect(panelQueryMock).toHaveBeenCalledTimes(2);

    // Typing into `$user` while external `values.source` updates to `'okta'`, then clicking Apply
    // MUST preserve `source: 'okta'` and never clobber it with stale textValues!
    const input = screen.getByRole('textbox');
    fireEvent.change(input, { target: { value: 'alice' } });
    rerender(
      <VariableControls
        variables={variables}
        values={{ source: 'okta' }}
        onChange={onChange}
        timeRange={fixedRange}
        hasRunOnce={true}
      />,
    );
    fireEvent.click(screen.getByRole('button', { name: /Apply/i }));
    expect(onChange).toHaveBeenCalledWith({ source: 'okta', user: 'alice' });
  });
});

describe('VariableEditor hygiene (P1-C3 / P2)', () => {
  it('uses matching device.hostname placeholder, real sibling <button> controls (no nested buttons), and omits dead multi field on save', () => {
    const onSave = vi.fn();
    render(
      <VariableEditor
        open={true}
        onOpenChange={vi.fn()}
        variables={[
          {
            name: 'host',
            label: 'Host',
            type: 'query',
            query: '* | stats count by device.hostname | table device.hostname',
            queryField: 'device.hostname',
            multi: true,
          },
        ]}
        onSave={onSave}
      />,
    );

    // Expand variable header
    const headerBtn = screen.getByRole('button', { name: /Host/i });
    expect(headerBtn.querySelector('[role="button"]')).toBeNull();
    expect(headerBtn.querySelector('button')).toBeNull();

    // Action buttons are real sibling <button> elements with accessible labels
    expect(screen.getByRole('button', { name: 'Move variable up' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Move variable down' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Remove variable' })).toBeTruthy();

    fireEvent.click(headerBtn);
    // Matching placeholder for queryField
    expect(screen.getByPlaceholderText('e.g., device.hostname')).toBeTruthy();

    // Saving drops dead `multi` field
    fireEvent.click(screen.getByRole('button', { name: 'Save variables' }));
    expect(onSave).toHaveBeenCalledTimes(1);
    const saved = onSave.mock.calls[0][0][0];
    expect(saved.name).toBe('host');
    expect('multi' in saved).toBe(false);
  });
});

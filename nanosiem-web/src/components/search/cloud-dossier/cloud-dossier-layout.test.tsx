// @vitest-environment jsdom
// SPDX-License-Identifier: AGPL-3.0-or-later

import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type {
  CloudDossierAssumeChain,
  CloudDossierStreamEvent,
  CloudDossierTimeline,
} from '@/lib/api/types';
import { AssumeRoleChain } from './AssumeRoleChain';
import { CloudDossierTopStrip } from './CloudDossierTopStrip';
import { TimelineLanes } from './TimelineLanes';
import { Stream, effectiveStreamErrorCode } from './Stream';

vi.mock('@/hooks/useSchemaFieldMap', async () => {
  const { schemaFieldMap } = await import('@/lib/schema-fields');
  return {
    useSchemaFieldMap: () => ({
      ...schemaFieldMap('ocsf'),
      ready: true,
      unresolved: false,
      error: false,
      unresolvedReason: null,
      retry: () => {},
      guard: <A extends unknown[]>(fn: (...a: A) => void) => fn,
    }),
  };
});

afterEach(() => {
  cleanup();
});

describe('AssumeRoleChain', () => {
  it('formats ISO timestamps compactly with full ISO tooltip, truncates UUID roles, and scrolls long lists', () => {
    const isoAt = '2026-12-31T17:46:38.677Z';
    const hopAt = '2026-12-31T17:40:12.100Z';
    const uuidRole = '8a045aed-07a5-471c-b8ea-5b7c579e07b9';
    const chain: CloudDossierAssumeChain = {
      origin_label: 'alice',
      origin_account: '111122223333',
      origin_ip: '198.51.100.1',
      origin_first_at: hopAt,
      origin_note: null,
      hops: [
        {
          at: hopAt,
          session_name: 'sess-1',
          via: 'sts:AssumeRole',
          to_label: 'AdminRole',
          to_account: '111122223333',
          permissions: [],
          calls: 12,
          note: null,
          sensitive: true,
        },
      ],
      key_actions: [
        {
          at: isoAt,
          role: uuidRole,
          action: 'UpdateRoleAssignment',
          target: 'arn:aws:iam::111122223333:role/AdminRole',
          severity: 'high',
          detail: null,
        },
      ],
    };

    const { container } = render(<AssumeRoleChain chain={chain} onPivotPrincipal={vi.fn()} />);

    // Key action timestamp is compact HH:MM:SS UTC with full ISO tooltip and no-wrap styling.
    const actionTime = screen.getByText('17:46:38');
    expect(actionTime.getAttribute('title')).toBe(isoAt);
    expect(actionTime.className).toContain('shrink-0');
    expect(actionTime.className).toContain('whitespace-nowrap');
    expect(actionTime.className).toContain('tabular-nums');
    expect(screen.queryByText(isoAt)).toBeNull();

    // AssumeRole hop arrow timestamp is also compact with tooltip.
    const hopTime = screen.getByText('17:40:12');
    expect(hopTime.getAttribute('title')).toBe(hopAt);

    // UUID principal truncates inside its slot instead of colliding.
    const roleButton = screen.getByRole('button', { name: uuidRole });
    expect(roleButton.className).toContain('min-w-0');
    expect(roleButton.className).toContain('truncate');

    // Key actions list is height-capped and vertically scrollable.
    const scrollList = container.querySelector('.max-h-\\[260px\\].overflow-y-auto');
    expect(scrollList).not.toBeNull();
  });
});

describe('TimelineLanes', () => {
  it('renders evenly spaced non-colliding UTC ticks for 45 buckets and anchors edge labels', () => {
    const timeline: CloudDossierTimeline = {
      label: '1h',
      buckets: 45,
      lanes: [{ id: 'microsoft.graph', label: 'microsoft.graph', accent: '#3b82f6' }],
      points: [[10, 'microsoft.graph', 2]],
      markers: [],
    };
    const timeRange = {
      start: '2026-12-31T17:00:00.000Z',
      end: '2026-12-31T18:00:00.000Z',
    };

    const { container } = render(<TimelineLanes timeline={timeline} timeRange={timeRange} />);
    const tickSpans = Array.from(
      container.querySelectorAll<HTMLSpanElement>('.relative.h-3 > span')
    );

    expect(tickSpans.length).toBe(6);

    const leftPcts = tickSpans.map((el) => parseFloat(el.style.left));
    expect(leftPcts[0]).toBe(0);
    expect(leftPcts[leftPcts.length - 1]).toBe(100);

    // Every adjacent pair of ticks must have generous spacing (>= 15% of axis width),
    // preventing the right-edge collision seen with 45 buckets (95.45% vs 100%).
    for (let i = 1; i < leftPcts.length; i++) {
      expect(leftPcts[i] - leftPcts[i - 1]).toBeGreaterThanOrEqual(15);
    }

    // Edge ticks align inside the ruler bounds; interior ticks stay centered.
    expect(tickSpans[0].style.transform).toBe('translateX(0)');
    expect(tickSpans[tickSpans.length - 1].style.transform).toBe('translateX(-100%)');
    expect(tickSpans[1].style.transform).toBe('translateX(-50%)');
    for (const el of tickSpans) {
      expect(el.className).toContain('whitespace-nowrap');
    }
  });
});

describe('Stream', () => {
  const baseEvent = (overrides: Partial<CloudDossierStreamEvent>): CloudDossierStreamEvent => ({
    id: 'ev-1',
    ts: '2026-12-31T17:46:38.677Z',
    type: 'permission_change',
    event_name: 'UpdateRoleAssignment',
    service: 'microsoft.graph',
    user: 'alice',
    account: 'sub-1',
    region: 'eastus',
    source_ip: '198.51.100.42',
    resource: 'role-admin',
    error_code: null,
    summary: { status: 'Success', failed: false },
    detail: {},
    interesting: true,
    ...overrides,
  });

  it('formats single-day timestamps compactly, widens TYPE for PERMISSION_CHANGE, and hides HTTP 200 success pills', () => {
    const events: CloudDossierStreamEvent[] = [
      baseEvent({
        id: 'ok-200',
        ts: '2026-12-31T17:46:38.677Z',
        type: 'permission_change',
        error_code: '200',
        summary: { status: 'Success', failed: false },
      }),
      baseEvent({
        id: 'err-403',
        ts: '2026-12-31T17:48:10.000Z',
        type: 'delete',
        event_name: 'DeleteRoleAssignment',
        error_code: 'AccessDenied',
        summary: { status: 'Failure', failed: true },
      }),
    ];

    render(<Stream events={events} />);

    // Compact HH:MM:SS UTC timestamp with full ISO tooltip.
    const tsEl = screen.getByText('17:46:38');
    expect(tsEl.getAttribute('title')).toBe('2026-12-31T17:46:38.677Z');
    expect(tsEl.className).toContain('shrink-0');
    expect(tsEl.className).toContain('whitespace-nowrap');
    expect(tsEl.className).toContain('tabular-nums');

    // TYPE column is wide enough for PERMISSION_CHANGE with overflow protection.
    const typeCell = screen.getByTitle('permission_change');
    expect(typeCell.className).toContain('w-[136px]');
    expect(typeCell.className).toContain('overflow-hidden');

    // HTTP 200 on a non-failed Success event MUST NOT render a red 200 badge.
    expect(screen.queryByText('200')).toBeNull();
    expect(screen.getByText('AccessDenied')).toBeTruthy();

    // Toggling "errors only" shows only the genuinely failed event (1 of 2 loaded).
    fireEvent.click(screen.getByRole('button', { name: 'errors only' }));
    expect(screen.getByText('1 of 2 loaded')).toBeTruthy();
    expect(screen.getByText('DeleteRoleAssignment')).toBeTruthy();
    expect(screen.queryByText('UpdateRoleAssignment')).toBeNull();
  });

  it('switches to MMM DD HH:MM:SS UTC when events span multiple days', () => {
    const events: CloudDossierStreamEvent[] = [
      baseEvent({ id: 'd1', ts: '2026-12-30T23:59:10.000Z' }),
      baseEvent({ id: 'd2', ts: '2026-12-31T00:05:12.000Z' }),
    ];

    render(<Stream events={events} />);

    const first = screen.getByText('Dec 30 23:59:10');
    const second = screen.getByText('Dec 31 00:05:12');
    expect(first.getAttribute('title')).toBe('2026-12-30T23:59:10.000Z');
    expect(second.getAttribute('title')).toBe('2026-12-31T00:05:12.000Z');
    expect(first.className).toContain('w-[116px]');
  });

  it('effectiveStreamErrorCode filters out 2xx/benign codes while preserving real errors', () => {
    expect(
      effectiveStreamErrorCode(
        baseEvent({ error_code: '200', summary: { status: 'Success', failed: false } })
      )
    ).toBeNull();
    expect(
      effectiveStreamErrorCode(
        baseEvent({ error_code: '204', summary: { status: 'Success', failed: false } })
      )
    ).toBeNull();
    expect(
      effectiveStreamErrorCode(
        baseEvent({ error_code: 'Success', summary: { status: 'Success', failed: false } })
      )
    ).toBeNull();
    expect(
      effectiveStreamErrorCode(
        baseEvent({ error_code: 'AccessDenied', summary: { status: 'Failure', failed: true } })
      )
    ).toBe('AccessDenied');
    expect(
      effectiveStreamErrorCode(baseEvent({ error_code: 'HTTP_403', summary: {} }))
    ).toBe('HTTP_403');
  });
});

describe('CloudDossierTopStrip', () => {
  it('wraps cleanly and truncates long principal/account UUID chips with full tooltips', () => {
    const principal = '8a045aed-07a5-471c-b8ea-5b7c579e07b9';
    const account = '074e3f93-4944-43f3-9f8d-6847e6bd7e04';
    const { container } = render(
      <CloudDossierTopStrip
        provider="azure"
        principal={principal}
        account={account}
        windowLabel="8h"
      />
    );
    const root = container.firstElementChild as HTMLElement;
    expect(root.className).toContain('flex-wrap');
    const principalEl = screen.getByText(principal);
    expect(principalEl.className).toContain('truncate');
    expect(principalEl.parentElement?.getAttribute('title')).toBe(`principal: ${principal}`);
  });
});

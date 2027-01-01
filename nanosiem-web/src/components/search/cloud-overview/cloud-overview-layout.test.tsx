// @vitest-environment jsdom
// SPDX-License-Identifier: AGPL-3.0-or-later

import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import type {
  CloudOverviewChange,
  CloudOverviewPrincipal,
  CloudOverviewServiceHealth,
} from '@/lib/api/types';
import { RiskyPrincipals } from './RiskyPrincipals';
import { TopChanges } from './TopChanges';
import { ServiceHealth, formatServiceErrorRate } from './ServiceHealth';
import { computeRulerTickBuckets, formatCloudTime } from './shared';

afterEach(() => {
  cleanup();
});

describe('TopChanges', () => {
  it('formats ISO timestamps compactly with full ISO tooltip and fixed aligned badge column', () => {
    const iso1 = '2026-12-31T17:55:43.819Z';
    const iso2 = '2026-12-31T17:56:01.005Z';
    const changes: CloudOverviewChange[] = [
      {
        at: iso1,
        kind: 'permission_change',
        severity: 'high',
        account: 'sub-prod-01',
        actor: 'alice',
        action: 'PutRolePolicy',
        target: 'AdminRole',
        detail: null,
      },
      {
        at: iso2,
        kind: 'create',
        severity: 'low',
        account: 'sub-prod-01',
        actor: 'bob',
        action: 'CreateAccessKey',
        target: 'svc-deploy',
        detail: null,
      },
    ];

    render(<TopChanges changes={changes} />);

    const t1 = screen.getByText('17:55:43');
    expect(t1.getAttribute('title')).toBe(iso1);
    expect(t1.className).toContain('shrink-0');
    expect(t1.className).toContain('whitespace-nowrap');
    expect(t1.className).toContain('tabular-nums');
    expect(screen.queryByText(iso1)).toBeNull();

    const t2 = screen.getByText('17:56:01');
    expect(t2.getAttribute('title')).toBe(iso2);

    const permBadge = screen.getByText('permission_change');
    const createBadge = screen.getByText('create');
    expect(permBadge.className).toContain('whitespace-nowrap');
    expect(createBadge.className).toContain('whitespace-nowrap');
    expect(permBadge.parentElement?.className).toContain(
      'grid-cols-[64px_132px_minmax(0,1fr)_auto]'
    );

    const actionEl = screen.getByText('PutRolePolicy');
    expect(actionEl.className).toContain('truncate');
    expect(actionEl.className).toContain('max-w-full');
    expect(actionEl.getAttribute('title')).toBe('PutRolePolicy');
    expect(actionEl.parentElement?.className).toContain('overflow-hidden');
  });
});

describe('ServiceHealth', () => {
  it('displays 0..1 error_rate fractions accurately and never renders >100% rates', () => {
    const services: CloudOverviewServiceHealth[] = [
      {
        id: 'microsoft.graph',
        label: 'microsoft.graph',
        events: 441,
        errors: 63,
        error_rate: 63 / 441,
        delta: 0,
        accent: '#3b82f6',
        status: 'bad',
        top_error: 'AccessDenied',
        trend: [10, 20, 30],
      },
      {
        id: 'microsoft.keyvault',
        label: 'microsoft.keyvault',
        events: 400,
        errors: 20,
        error_rate: 20 / 400,
        delta: 0,
        accent: '#10b981',
        status: 'bad',
        top_error: 'Forbidden',
        trend: [5, 10, 15],
      },
      {
        id: 'microsoft.billing',
        label: 'microsoft.billing',
        events: 1,
        errors: 1,
        error_rate: 1.0,
        delta: 0,
        accent: '#f59e0b',
        status: 'bad',
        top_error: 'InternalError',
        trend: [0, 0, 1],
      },
    ];

    render(<ServiceHealth services={services} />);

    expect(screen.getByText('14.29%')).toBeTruthy();
    expect(screen.getByText('5.00%')).toBeTruthy();
    expect(screen.getByText('100.00%')).toBeTruthy();
    expect(screen.queryByText('1428.57%')).toBeNull();
    expect(screen.queryByText('500.00%')).toBeNull();
    expect(screen.queryByText('10000.00%')).toBeNull();
  });

  it('formatServiceErrorRate normalizes 0..1 fractions and guards legacy >1 percentage payloads', () => {
    expect(formatServiceErrorRate(0)).toBe('0.00%');
    expect(formatServiceErrorRate(63 / 441)).toBe('14.29%');
    expect(formatServiceErrorRate(0.05)).toBe('5.00%');
    expect(formatServiceErrorRate(1.0)).toBe('100.00%');
    // Defensive guard if a cached response ever carries 0..100 values:
    expect(formatServiceErrorRate(14.2857)).toBe('14.29%');
    expect(formatServiceErrorRate(100)).toBe('100.00%');
    expect(formatServiceErrorRate(150)).toBe('100.00%');
  });
});

describe('cloud shared time and ruler helpers', () => {
  it('formatCloudTime handles RFC3339, ClickHouse UTC, TZ suffixes, compact HH:MM, and invalid inputs', () => {
    expect(formatCloudTime('2026-12-31T17:46:38.677Z')).toEqual({
      display: '17:46:38',
      full: '2026-12-31T17:46:38.677Z',
    });
    expect(formatCloudTime('2026-12-31 17:46:38.000000')).toEqual({
      display: '17:46:38',
      full: '2026-12-31 17:46:38.000000',
    });
    expect(formatCloudTime('2026-12-31 17:46:38Z')).toEqual({
      display: '17:46:38',
      full: '2026-12-31 17:46:38Z',
    });
    expect(formatCloudTime('2026-12-31 17:46:38+00:00')).toEqual({
      display: '17:46:38',
      full: '2026-12-31 17:46:38+00:00',
    });
    expect(formatCloudTime('2026-12-31T17:46:38+00:00')).toEqual({
      display: '17:46:38',
      full: '2026-12-31T17:46:38+00:00',
    });
    expect(formatCloudTime('17:46')).toEqual({ display: '17:46', full: '17:46' });
    expect(formatCloudTime('2026-12-31T17:46:38.677Z', { includeDate: true })).toEqual({
      display: 'Dec 31 17:46:38',
      full: '2026-12-31T17:46:38.677Z',
    });
    expect(formatCloudTime('')).toEqual({ display: '—', full: '' });
    expect(formatCloudTime('not-a-date')).toEqual({ display: 'not-a-date', full: 'not-a-date' });
  });

  it('computeRulerTickBuckets avoids runt trailing gaps for 45 and 48 buckets', () => {
    const t45 = computeRulerTickBuckets(45, 6);
    expect(t45[0]).toBe(0);
    expect(t45[t45.length - 1]).toBe(44);
    for (let i = 1; i < t45.length; i++) {
      expect(t45[i] - t45[i - 1]).toBeGreaterThanOrEqual(8);
    }

    const t48 = computeRulerTickBuckets(48, 7);
    expect(t48[0]).toBe(0);
    expect(t48[t48.length - 1]).toBe(47);
    for (let i = 1; i < t48.length; i++) {
      expect(t48[i] - t48[i - 1]).toBeGreaterThanOrEqual(7);
    }
  });
});

describe('RiskyPrincipals', () => {
  it('gives the PRINCIPAL column a generous min-width and keeps account in tooltip so UUIDs stay readable', () => {
    const principals: CloudOverviewPrincipal[] = [
      {
        id: '8a045aed-07a5-471c-b8ea-5b7c579e07b9',
        account: '074e3f93-4944-43f3-9f8d-6847e6bd7e04',
        type: 'user',
        risk: 70,
        band: 'high',
        delta: 0,
        events_24h: 126,
        reasons: ['45 IAM changes'],
        sparkline: [1, 3, 2, 5],
        last_seen: '2026-12-31T18:45:00Z',
      },
    ];
    const { container } = render(<RiskyPrincipals principals={principals} />);
    const card = container.firstElementChild as HTMLElement;
    expect(card.className).toContain('min-w-0');
    const rowBtn = screen.getByRole('button', { name: /8a045aed-07a5-471c-b8ea-5b7c579e07b9/ });
    expect(rowBtn.className).toContain('minmax(140px,1.8fr)');
    expect(rowBtn.getAttribute('title')).toBe(
      '8a045aed-07a5-471c-b8ea-5b7c579e07b9 · 074e3f93-4944-43f3-9f8d-6847e6bd7e04'
    );
  });
});

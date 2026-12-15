// @vitest-environment jsdom
import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { BaselineView } from './BaselineView';

vi.mock('@/hooks/useSchemaFieldMap', () => {
  const fields: Record<string, string> = {
    processName: 'process.name',
    destIp: 'dst_endpoint.ip',
    srcIp: 'src_endpoint.ip',
    user: 'user.name',
    srcHost: 'device.hostname',
    destPort: 'dst_endpoint.port',
    domain: 'query.hostname',
  };
  return {
    useSchemaFieldMap: () => ({
      field: (key: string) => fields[key] ?? key,
    }),
  };
});

describe('BaselineView nano/spool coverage & dimension parity', () => {
  it('renders no-history state when nano/spool emits coverage=blind', () => {
    render(
      <BaselineView
        results={[
          {
            id: '1',
            timestamp: new Date(),
            source: 'baseline',
            fields: {
              entity: '10.222.88.20',
              entity_type: 'ip',
              coverage: 'blind',
              baseline_unknown: true,
              count: 0,
              note: 'no activity in the last 7d — baseline UNKNOWN, cannot judge what is new for this ip',
            },
          },
        ]}
      />,
    );
    expect(screen.getByText('No history to baseline against')).toBeTruthy();
    expect(screen.queryByText(/Nothing new/)).toBeNull();
  });

  it('normalizes coverage=full and partial and maps nano/spool dimension labels', () => {
    render(
      <BaselineView
        results={[
          {
            id: '2',
            timestamp: new Date(),
            source: 'baseline',
            fields: {
              entity: '10.222.88.20',
              entity_type: 'ip',
              dimension: 'dest_ip',
              value: '198.51.100.51',
              count: 4,
              first_seen: '2026-12-14T23:02:18Z',
              coverage: 'full',
              baseline_unknown: false,
            },
          },
        ]}
      />,
    );
    expect(screen.getByText('sufficient')).toBeTruthy();
    expect(screen.getByText('198.51.100.51')).toBeTruthy();
    expect(screen.getByText(/addresses this IP reached out to for the first time/i)).toBeTruthy();
  });
});

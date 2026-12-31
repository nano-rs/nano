// @vitest-environment jsdom
// SPDX-License-Identifier: AGPL-3.0-or-later

import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { LogSourceHero } from './LogSourceDetail';
import type { LogSource } from '@/lib/api';
import type { LogSourceConnectDetail } from '@/lib/api/log-source-connect';

function makeConnectDetail(
  overrides: Partial<LogSourceConnectDetail> = {},
): LogSourceConnectDetail {
  return {
    source_id: 'ls-1',
    route_key: 'mikrotik_routeros',
    state: 'receiving',
    health_state: 'receiving',
    enabled: true,
    deployed: true,
    lifecycle_status: 'active',
    push_capable: true,
    events_24h: 120,
    active_tokens: 1,
    tokens: [],
    ...overrides,
  };
}

function makeSource(overrides: Partial<LogSource> = {}): LogSource {
  return {
    id: 'ls-1',
    name: 'MikroTik RouterOS (OCSF)',
    source_type: 'mikrotik_routeros',
    description: 'Parses MikroTik RouterOS logs.',
    vrl_code: '.',
    input_type: 'http',
    enabled: true,
    validated: true,
    deployed: true,
    created_at: '2026-12-16T00:00:00Z',
    updated_at: '2026-12-16T00:00:00Z',
    ...overrides,
  } as LogSource;
}

describe('LogSourceHero Screen 5 header clarity (NAN-6192)', () => {
  afterEach(cleanup);

  it('shows calm single-line Receiving status, outline Pause, and primary Search these events without legacy KPI strip', () => {
    render(
      <MemoryRouter>
        <LogSourceHero
          source={makeSource({ deployed: true, validated: true })}
          connectDetail={makeConnectDetail()}
          dirty={false}
          hasDraft={false}
          activeVersion={2}
          health={{ last_event_at: new Date().toISOString() }}
          deploying={false}
          undeploying={false}
          onToggleEnabled={vi.fn()}
          onDeploy={vi.fn()}
          onUndeploy={vi.fn()}
          onClone={vi.fn()}
          onViewLogs={vi.fn()}
        />
      </MemoryRouter>,
    );

    expect(screen.getByTestId('source-status-summary').textContent).toContain('Receiving.');
    expect(screen.queryByText('Events, last 24h')).toBeNull();
    expect(screen.queryByText('DEPLOYED')).toBeNull();
    expect(screen.queryByText('Validated')).toBeNull();

    const pauseBtn = screen.getByTestId('source-pause-resume-btn');
    expect(pauseBtn.textContent).toBe('Pause');
    expect(pauseBtn.className).toContain('border');

    const searchBtn = screen.getByTestId('source-search-events-btn');
    expect(searchBtn.textContent).toBe('Search these events');
    expect(searchBtn.className).toContain('bg-primary');
    expect(screen.queryByTestId('source-deploy-btn')).toBeNull();
  });

  it('shows neutral Deployed status rather than false-green Receiving when connectDetail is absent', () => {
    render(
      <MemoryRouter>
        <LogSourceHero
          source={makeSource({ deployed: true, validated: true })}
          dirty={false}
          hasDraft={false}
          activeVersion={2}
          health={{ last_event_at: new Date().toISOString() }}
          deploying={false}
          undeploying={false}
          onToggleEnabled={vi.fn()}
          onDeploy={vi.fn()}
          onUndeploy={vi.fn()}
          onClone={vi.fn()}
          onViewLogs={vi.fn()}
        />
      </MemoryRouter>,
    );

    expect(screen.getByTestId('source-status-summary').textContent).toContain('Deployed.');
    expect(screen.getByTestId('source-status-summary').textContent).not.toContain('Receiving.');
  });

  it('shows primary Deploy and Not deployed yet status when source is undeployed', () => {
    render(
      <MemoryRouter>
        <LogSourceHero
          source={makeSource({ deployed: false, validated: true })}
          dirty={false}
          hasDraft={false}
          health={null}
          deploying={false}
          undeploying={false}
          onToggleEnabled={vi.fn()}
          onDeploy={vi.fn()}
          onUndeploy={vi.fn()}
          onClone={vi.fn()}
        />
      </MemoryRouter>,
    );

    expect(screen.getByTestId('source-status-summary').textContent).toContain('Not deployed yet.');
    const deployBtn = screen.getByTestId('source-deploy-btn');
    expect(deployBtn.textContent).toBe('Deploy');
    expect(deployBtn.className).toContain('bg-primary');
  });

  it('shows Resume and Paused status when source is disabled', () => {
    render(
      <MemoryRouter>
        <LogSourceHero
          source={makeSource({ deployed: true, validated: true, enabled: false })}
          dirty={false}
          hasDraft={false}
          health={null}
          deploying={false}
          undeploying={false}
          onToggleEnabled={vi.fn()}
          onDeploy={vi.fn()}
          onUndeploy={vi.fn()}
          onClone={vi.fn()}
        />
      </MemoryRouter>,
    );

    expect(screen.getByTestId('source-status-summary').textContent).toContain('Paused.');
    expect(screen.getByTestId('source-pause-resume-btn').textContent).toBe('Resume');
  });
});

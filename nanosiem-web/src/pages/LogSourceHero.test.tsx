// @vitest-environment jsdom
// SPDX-License-Identifier: AGPL-3.0-or-later

import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import { LogSourceHero } from './LogSourceDetail';
import type { LogSource } from '@/lib/api';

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

describe('LogSourceHero deploy/redeploy clarity', () => {
  afterEach(cleanup);

  it('shows calm saved status and outline Redeploy when source is live and up to date', () => {
    render(
      <LogSourceHero
        source={makeSource({ deployed: true, validated: true })}
        dirty={false}
        hasDraft={false}
        activeVersion={2}
        health={null}
        deploying={false}
        undeploying={false}
        onToggleEnabled={vi.fn()}
        onDeploy={vi.fn()}
        onUndeploy={vi.fn()}
        onClone={vi.fn()}
      />,
    );

    expect(screen.getByTestId('deploy-status-hint').textContent).toBe('Live · All changes saved');
    expect(screen.queryByText(/Feed workspace/i)).toBeNull();
    expect(screen.queryByText('DEPLOYED')).toBeNull();
    expect(screen.queryByText('Validated')).toBeNull();
    const redeployBtn = screen.getByRole('button', { name: 'Redeploy' });
    // Demoted to outline (border + muted text, not solid primary bg-primary)
    expect(redeployBtn.className).toContain('border');
    expect(redeployBtn.className).not.toContain('bg-primary ');
    expect(redeployBtn.hasAttribute('disabled')).toBe(false);
  });

  it('shows bright primary Deploy and no saved hint when source is not yet deployed', () => {
    render(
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
      />,
    );

    expect(screen.queryByTestId('deploy-status-hint')).toBeNull();
    const deployBtn = screen.getByRole('button', { name: 'Deploy' });
    expect(deployBtn.className).toContain('bg-primary');
  });

  it('hides the up-to-date hint and keeps Redeploy outline when unpublished draft exists', () => {
    render(
      <LogSourceHero
        source={makeSource({ deployed: true, validated: true })}
        dirty={false}
        hasDraft={true}
        activeVersion={2}
        health={null}
        deploying={false}
        undeploying={false}
        onToggleEnabled={vi.fn()}
        onDeploy={vi.fn()}
        onUndeploy={vi.fn()}
        onClone={vi.fn()}
      />,
    );

    expect(screen.queryByTestId('deploy-status-hint')).toBeNull();
    const redeployBtn = screen.getByRole('button', { name: 'Redeploy' });
    expect(redeployBtn.className).toContain('border');
    expect(redeployBtn.className).not.toContain('bg-primary ');
  });
});

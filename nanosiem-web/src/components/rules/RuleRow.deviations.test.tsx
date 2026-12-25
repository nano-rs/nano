// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { DEVIATIONS_ALERTING_DISABLED_REASON } from '@/lib/detection-metadata';
import type { DetectionRule } from '@/lib/api/types';
import { buildRuleView } from './helpers';
import { RuleRow } from './RuleRow';

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({ hasPermission: () => true }),
}));

vi.mock('@/hooks/use-api', () => ({
  useDetectionMatches: () => ({ data: undefined, isLoading: false }),
}));

afterEach(cleanup);

function makeRule(overrides: Partial<DetectionRule> = {}): DetectionRule {
  return {
    id: 'rule-dev-1',
    name: 'behavioral_surprise_rule',
    description: 'High surprise deviation',
    query: 'deviation.surprise_bits >= 8',
    severity: 'high',
    mode: 'live',
    detection_mode: 'scheduled',
    dataset: 'deviations',
    schedule_cron: '*/15 * * * *',
    lookback_minutes: 60,
    enabled: true,
    match_count: 3,
    alert_count: 0,
    mitre_tactics: ['TA0002'],
    mitre_techniques: ['T1059'],
    tags: [],
    created_at: '2026-12-20T00:00:00Z',
    updated_at: '2026-12-20T00:00:00Z',
    ...overrides,
  } as DetectionRule;
}

function openSetModeSubmenu(rule: DetectionRule, onSetMode = vi.fn()) {
  render(
    <MemoryRouter>
      <table>
        <tbody>
          <RuleRow
            rule={buildRuleView(rule, 0, [0, 0, 0])}
            expanded={false}
            onToggle={() => {}}
            selected={false}
            onSelect={() => {}}
            onSetMode={onSetMode}
            onDelete={() => {}}
          />
        </tbody>
      </table>
    </MemoryRouter>,
  );

  const actionsTrigger = screen.getByRole('button', { name: 'Rule actions' });
  fireEvent.keyDown(actionsTrigger, { key: 'Enter' });
  const setModeTrigger = screen.getByRole('menuitem', { name: /Set mode/i });
  fireEvent.keyDown(setModeTrigger, { key: 'ArrowRight' });
  return { onSetMode };
}

describe('RuleRow mode menu for dataset=deviations (Opus P0-6)', () => {
  it('disables Alerting mode with 2.7.3 explanation while keeping Staging and Live selectable', () => {
    const { onSetMode } = openSetModeSubmenu(makeRule({ dataset: 'deviations', mode: 'live' }));

    const alertingItem = screen.getByRole('menuitem', { name: /Alerting/i });
    expect(alertingItem.getAttribute('aria-disabled')).toBe('true');
    expect(alertingItem.getAttribute('title')).toBe(DEVIATIONS_ALERTING_DISABLED_REASON);
    fireEvent.click(alertingItem);
    expect(onSetMode).not.toHaveBeenCalled();

    const stagingItem = screen.getByRole('menuitem', { name: /^Staging$/i });
    expect(stagingItem.getAttribute('aria-disabled')).toBeNull();
    fireEvent.click(stagingItem);
    expect(onSetMode).toHaveBeenCalledWith('rule-dev-1', 'staging');
  });

  it('also disables Alerting when dataset=deviations is declared inline in query text', () => {
    const { onSetMode } = openSetModeSubmenu(
      makeRule({ dataset: undefined, query: 'dataset=deviations deviation.surprise_bits >= 8', mode: 'staging' }),
    );
    const alertingItem = screen.getByRole('menuitem', { name: /Alerting/i });
    expect(alertingItem.getAttribute('aria-disabled')).toBe('true');
    expect(alertingItem.getAttribute('title')).toBe(DEVIATIONS_ALERTING_DISABLED_REASON);
    fireEvent.click(alertingItem);
    expect(onSetMode).not.toHaveBeenCalled();
  });

  it('keeps Alerting enabled for standard logs rules', () => {
    const { onSetMode } = openSetModeSubmenu(
      makeRule({ id: 'rule-logs-1', dataset: 'logs', query: 'class_uid=3002', mode: 'live' }),
    );
    const alertingItem = screen.getByRole('menuitem', { name: /^Alerting$/i });
    expect(alertingItem.getAttribute('aria-disabled')).toBeNull();
    fireEvent.click(alertingItem);
    expect(onSetMode).toHaveBeenCalledWith('rule-logs-1', 'alerting');
  });
});

// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';

import { fixtureHuntLayerMap, unifiedCoverageFixture } from './__fixtures__/unified-coverage';
import type { PlannerFeedInput } from './coverage-planner-model';
import { KillChainRows } from './KillChainRows';
import {
  type KillChainGroup,
  countClasses,
  groupOfClass,
  techniqueLayers,
} from './layers';
import { summarizeTechniqueCoverage } from './types';

afterEach(cleanup);

let currentLocation = '';
function LocationSpy() {
  const loc = useLocation();
  currentLocation = `${loc.pathname}${loc.search}`;
  return null;
}

function renderKillChain(overrides: {
  huntLayer?: boolean;
  activeGroup?: KillChainGroup | null;
  searchQuery?: string;
  feeds?: readonly PlannerFeedInput[];
  onToggleGroup?: (g: KillChainGroup) => void;
  onOpenFullDetails?: (tid: string, id: string) => void;
  onStartHunt?: (() => void) | null;
} = {}) {
  const huntLayer = overrides.huntLayer ?? true;
  const activeGroup = overrides.activeGroup ?? null;
  const searchQuery = overrides.searchQuery ?? '';
  const { coverage, hunts } = unifiedCoverageFixture;
  const huntMap = fixtureHuntLayerMap(hunts);
  const factsById = new Map(
    coverage.techniques.map((t) => [
      t.technique_id,
      techniqueLayers(t, huntLayer ? huntMap.get(t.technique_id) ?? null : null, 30),
    ]),
  );
  const stats = summarizeTechniqueCoverage(coverage.techniques);
  const counts = countClasses(factsById.values());
  const needle = searchQuery.trim().toLowerCase();
  const matches = (t: (typeof coverage.techniques)[number]) => {
    const f = factsById.get(t.technique_id);
    if (!f) return false;
    if (activeGroup && groupOfClass(f.cls) !== activeGroup) return false;
    if (needle && !`${t.technique_id} ${t.technique_name}`.toLowerCase().includes(needle)) {
      return false;
    }
    return true;
  };

  return render(
    <MemoryRouter initialEntries={['/rules/coverage']}>
      <Routes>
        <Route
          path="/rules/coverage"
          element={
            <KillChainRows
              tactics={coverage.tactics}
              techniques={coverage.techniques}
              factsById={factsById}
              counts={counts}
              coveragePct={stats.percentage}
              coveredCount={stats.covered}
              totalCount={stats.total}
              activeGroup={activeGroup}
              onToggleGroup={overrides.onToggleGroup ?? vi.fn()}
              matches={matches}
              filtersActive={Boolean(activeGroup || needle)}
              searchQuery={searchQuery}
              tacticFilter={null}
              isDimmed={() => false}
              huntLayer={huntLayer}
              selectedId={null}
              regressed={new Set(huntLayer ? ['T1003.001'] : [])}
              feeds={overrides.feeds}
              actionPerms={{ createRule: true, viewSources: true, onboard: true }}
              onOpenFullDetails={overrides.onOpenFullDetails ?? vi.fn()}
              onStartHunt={overrides.onStartHunt === undefined ? vi.fn() : overrides.onStartHunt}
            />
          }
        />
        <Route path="*" element={<div data-testid="navigated" />} />
      </Routes>
      <LocationSpy />
    </MemoryRouter>,
  );
}

describe('KillChainRows', () => {
  it('renders hero summary, 3 legend chips, tactic accordion, and expands Execution by default', () => {
    renderKillChain();

    expect(screen.getByTestId('coverage-pct').textContent).toBe('31%');
    expect(screen.getByTestId('coverage-legend-done').textContent).toContain('Has a rule');
    expect(screen.getByTestId('coverage-legend-ready').textContent).toContain('Ready to cover');
    expect(screen.getByTestId('coverage-legend-none').textContent).toContain('No telemetry');

    // Execution (TA0002) opens by default with T1059 selected in the inline inspector card.
    const execToggle = screen.getByTestId('kill-chain-toggle-TA0002');
    expect(execToggle.getAttribute('aria-expanded')).toBe('true');
    const inspector = screen.getByTestId('kill-chain-inspector');
    expect(inspector.getAttribute('data-technique')).toBe('T1059');
    expect(within(inspector).getByText('Command and Scripting Interpreter')).toBeTruthy();
    expect(within(inspector).getByText('Technique itself')).toBeTruthy();
    expect(within(inspector).getByText('PowerShell')).toBeTruthy();

    // Clicking the open tactic row collapses it cleanly without snapping back open.
    fireEvent.click(execToggle);
    expect(execToggle.getAttribute('aria-expanded')).toBe('false');
    expect(screen.queryByTestId('kill-chain-inspector')).toBeNull();
  });

  it('switches tactics, selects sub-techniques for Draft a rule, and opens Full details', () => {
    const onOpenFullDetails = vi.fn();
    renderKillChain({ onOpenFullDetails });

    // Select .001 PowerShell inside the inspector and click Draft a rule.
    fireEvent.click(screen.getByTestId('coverage-cell-T1059.001'));
    fireEvent.click(screen.getByTestId('inspector-full-details'));
    expect(onOpenFullDetails).toHaveBeenCalledWith('TA0002', 'T1059.001');

    fireEvent.click(screen.getByTestId('inspector-draft-rule'));
    expect(currentLocation).toMatch(/^\/rules\/editor\/new\?mitre=T1059\.001/);
  });

  it('auto-expands the first matching tactic on search and toggles legend groups', () => {
    const onToggleGroup = vi.fn();
    renderKillChain({ searchQuery: 'LSASS', onToggleGroup });

    // Execution has no LSASS match, so Credential Access (TA0006) auto-expands.
    expect(screen.getByTestId('kill-chain-toggle-TA0006').getAttribute('aria-expanded')).toBe('true');
    expect(screen.getByTestId('kill-chain-inspector').getAttribute('data-technique')).toBe('T1003');

    fireEvent.click(screen.getByTestId('coverage-legend-ready'));
    expect(onToggleGroup).toHaveBeenCalledWith('ready');
  });

  it('hides Start a hunt in open-core mode and shows it when huntLayer is active', () => {
    const onStartHunt = vi.fn();
    renderKillChain({ huntLayer: false, onStartHunt });
    expect(screen.queryByTestId('inspector-start-hunt')).toBeNull();
    cleanup();

    renderKillChain({ huntLayer: true, onStartHunt });
    fireEvent.click(screen.getByTestId('inspector-start-hunt'));
    expect(onStartHunt).toHaveBeenCalledTimes(1);
  });

  it('grounds inspector summary in actual detections and actual onboarded/onboarding feeds without recommending generic feeds', () => {
    const feeds: PlannerFeedInput[] = [
      { id: 'ls-sysmon', name: 'Prod Sysmon', sourceType: 'windows_sysmon', origin: 'onboarded' },
      { id: 'ob-win', name: 'Windows Event Log', sourceType: 'windows_event_log', origin: 'onboarding' },
    ];
    renderKillChain({ feeds });

    // T1059 has 2 live rules across its family and is observed by Prod Sysmon + Windows Event Log (onboarding).
    const summary = screen.getByTestId('inspector-summary').textContent ?? '';
    expect(summary).toContain('2 live rules');
    expect(summary).toContain('powershell_encoded_command');
    expect(summary).toContain('Observed by Prod Sysmon, Windows Event Log (onboarding).');
    expect(summary).not.toContain('macOS unified log');
    expect(summary).not.toContain('VMware ESXi');

    // T1003 (Credential Access) has no live rules and is observed by Prod Sysmon + Windows Event Log (onboarding).
    fireEvent.click(screen.getByTestId('kill-chain-toggle-TA0006'));
    const credSummary = screen.getByTestId('inspector-summary').textContent ?? '';
    expect(credSummary).toContain('Ready to cover. Observed by Prod Sysmon, Windows Event Log (onboarding).');

    // T1071 (Command and Control) with only Okta onboarded has 1 live rule and no feed observing it.
    cleanup();
    renderKillChain({
      feeds: [{ id: 'ls-okta', name: 'Prod Okta', sourceType: 'okta', origin: 'onboarded' }],
    });
    fireEvent.click(screen.getByTestId('kill-chain-toggle-TA0011'));
    expect(screen.getByTestId('inspector-summary').textContent).toBe(
      '1 live rule (beacon_jitter_http). No connected feed yet.',
    );

    // With no tenant feeds at all and no live rules/active telemetry on T1003, shows calm empty state.
    cleanup();
    renderKillChain({ feeds: [] });
    fireEvent.click(screen.getByTestId('kill-chain-toggle-TA0006'));
    expect(screen.getByTestId('inspector-summary').textContent).toBe(
      'No rule or connected feed yet.',
    );
  });
});

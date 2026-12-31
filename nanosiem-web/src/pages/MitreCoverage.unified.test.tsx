// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
/**
 * NAN-5850 / NAN-6152: the unified MITRE ATT&CK coverage page with Kill-Chain
 * Rows default layout, Filters popover, Export menu, Plan sources Coverage
 * Planner, and URL-synced state (including backwards-compatible `?tab=matrix`).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fixtureHuntLayerMap, unifiedCoverageFixture } from '@/components/mitre/__fixtures__/unified-coverage';
import type { MitreQuarantinedMapping } from '@/hooks/useMitreData';

const mocks = vi.hoisted(() => ({
  hunts: true,
  permissions: new Set<string>(),
  pivt: vi.fn(),
  quarantined: [] as MitreQuarantinedMapping[],
}));

vi.mock('@/hooks/useMitreData', () => ({
  useMitreCoverage: () => ({ data: unifiedCoverageFixture.coverage, loading: false, error: null }),
  useMitreData: () => ({ data: { tactics: [], techniques: [], last_sync: { last_sync_at: '2026-11-22T00:00:00Z', version: 'v19.1', technique_count: 16, tactic_count: 7 } }, loading: false, error: null }),
  useMitreQuarantine: () => ({
    mappings: mocks.quarantined,
    unrepairedCount: mocks.quarantined.length,
    loading: false,
    error: null,
  }),
}));
vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: () => undefined }));
vi.mock('@/contexts/AuthContext', () => ({ useAuth: () => ({ hasPermission: (p: string) => mocks.permissions.has(p) }) }));
vi.mock('@/hooks/use-capabilities', () => ({ useCapabilities: () => ({ capabilities: { hunts: mocks.hunts, melod: false } }) }));
vi.mock('@/enterprise/hooks/use-hunt-technique-coverage', () => ({
  useHuntTechniqueCoverage: (days: number, enabled: boolean) => {
    const body = days === 7 ? unifiedCoverageFixture.hunts7d : unifiedCoverageFixture.hunts;
    return {
      data: enabled ? fixtureHuntLayerMap(body) : null,
      recon: enabled ? body.recon : null,
      unattributed: null,
      windowDays: enabled ? days : null,
      isLoading: false,
      error: null,
    };
  },
}));
vi.mock('@/enterprise/components/coverage', async () => import('@/enterprise-stubs/components/coverage/index'));
vi.mock('@/enterprise/components/pivt/commands/router', () => ({ openPivtPanel: mocks.pivt }));

import { MitreCoverage } from './MitreCoverage';

let location = '';
function LocationSpy() {
  const loc = useLocation();
  location = `${loc.pathname}${loc.search}`;
  return null;
}

function renderAt(url: string) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[url]}>
        <Routes>
          <Route path="/rules/coverage" element={<MitreCoverage />} />
          <Route path="*" element={<div data-testid="elsewhere" />} />
        </Routes>
        <LocationSpy />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const params = () => new URLSearchParams(location.split('?')[1] ?? '');
const cell = (id: string) => screen.getAllByTestId(`coverage-cell-${id}`)[0];

beforeEach(() => {
  mocks.hunts = true;
  mocks.permissions = new Set([
    'detections:view',
    'detections:create',
    'hunts:view',
    'log_sources:view',
    'log_sources:create',
  ]);
  mocks.pivt.mockReset();
  mocks.quarantined = [];
});
afterEach(cleanup);

describe('enterprise with hunts:view (Kill-Chain Rows)', () => {
  it('renders Kill-Chain Rows by default with combined D/H/T data attributes and preserves ?tab=matrix', () => {
    renderAt('/rules/coverage?tab=matrix');
    expect(screen.getByTestId('mitre-kill-chain')).toBeTruthy();
    expect(screen.getByTestId('mitre-coverage-page').getAttribute('data-view')).toBe('both');
    // Execution (TA0002) is open by default with T1059 selected in the inline inspector.
    expect(cell('T1059.001').getAttribute('data-class')).toBe('both');
    expect(cell('T1059.001').getAttribute('data-h')).toBe('hunted');

    // Clicking T1053 reveals its sub-technique T1053.005 with rule_no_telemetry warning.
    fireEvent.click(cell('T1053'));
    expect(cell('T1053.005').getAttribute('data-warn')).toBe('rule_no_telemetry');
    expect(screen.getByTestId('coverage-legend-done')).toBeTruthy();
    expect(screen.getByTestId('coverage-legend-ready')).toBeTruthy();
    expect(screen.getByTestId('coverage-legend-none')).toBeTruthy();
  });

  it('opens Filters popover to switch view mode, rule mode, severity, and hunt window in URL', async () => {
    renderAt('/rules/coverage');
    fireEvent.click(screen.getByTestId('coverage-filters-trigger'));

    expect(await screen.findByTestId('coverage-view-both')).toBeTruthy();
    expect(screen.getByTestId('coverage-view-both').getAttribute('aria-checked')).toBe('true');

    fireEvent.click(screen.getByTestId('coverage-view-gaps'));
    expect(params().get('view')).toBe('gaps');
    fireEvent.click(screen.getByTestId('coverage-gap-chip-huntable_no_rule'));
    expect(params().get('gap')).toBe('huntable_no_rule');

    fireEvent.click(screen.getByTestId('coverage-filter-mode-staging'));
    expect(params().get('mode')).toBe('staging');

    fireEvent.click(screen.getByTestId('coverage-filter-severity-critical'));
    expect(params().get('severity')).toBe('critical');

    fireEvent.click(screen.getByTestId('coverage-filter-hunted-7'));
    expect(params().get('hunted')).toBe('7');
  });

  it('hunts window changes the H layer (T1105 back-dated sweep)', async () => {
    renderAt('/rules/coverage?hunted=90&tactic=TA0011');
    expect(cell('T1105').getAttribute('data-h')).toBe('hunted');
    cleanup();

    renderAt('/rules/coverage?hunted=7&tactic=TA0011');
    expect(cell('T1105').getAttribute('data-class')).toBe('blind');

    fireEvent.click(screen.getByTestId('coverage-filters-trigger'));
    fireEvent.click(await screen.findByTestId('coverage-filter-hunted-30'));
    expect(params().get('hunted')).toBeNull();
    expect(cell('T1105').getAttribute('data-class')).toBe('hunted');
  });

  it('tactic URL filter and hero legend group chips narrow and persist in URL', () => {
    renderAt('/rules/coverage?tactic=TA0008');
    expect(screen.getByTestId('kill-chain-tactic-TA0008')).toBeTruthy();
    expect(screen.queryByTestId('kill-chain-tactic-TA0002')).toBeNull();

    fireEvent.click(screen.getByTestId('coverage-legend-ready'));
    expect(params().get('class')).toBe('huntable,hunted');
    fireEvent.click(screen.getByTestId('coverage-legend-ready'));
    expect(params().get('class')).toBeNull();
  });

  it('opens TechniqueDetailSheet from inline Full details and from ?tech= deep links', () => {
    renderAt('/rules/coverage');
    fireEvent.click(screen.getByTestId('inspector-full-details'));
    expect(params().get('tech')).toBe('T1059');
    expect(screen.getByTestId('coverage-panel').getAttribute('data-technique')).toBe('T1059');
    cleanup();

    renderAt('/rules/coverage?tech=T1021.002');
    const panel = screen.getByTestId('coverage-panel');
    expect(panel.getAttribute('data-technique')).toBe('T1021.002');
    fireEvent.click(within(panel).getByTestId('coverage-panel-action-review_idea'));
    expect(location).toBe('/rules/ideas?technique=T1021.002');
  });

  it('Gaps tab renders gap-kind strip, lists hunted-no-rule first, and Draft rule prefills editor', () => {
    renderAt('/rules/coverage?tab=gaps&gap=huntable_no_rule');
    expect(screen.getByTestId('coverage-gap-chip-huntable_no_rule')).toBeTruthy();
    expect(screen.getByTestId('coverage-gap-chip-rule_no_telemetry')).toBeTruthy();
    expect(screen.getByTestId('coverage-gap-chip-no_coverage')).toBeTruthy();
    expect(screen.getByTestId('coverage-gap-row-T1021.002')).toBeTruthy();
    expect(screen.queryByTestId('coverage-gap-row-T1059.001')).toBeNull();

    fireEvent.click(screen.getByTestId('coverage-gap-row-T1053'));
    expect(params().get('tech')).toBe('T1053');
    fireEvent.click(
      within(screen.getByTestId('coverage-panel')).getByTestId('coverage-panel-action-draft_rule'),
    );
    expect(location).toMatch(/^\/rules\/editor\/new\?mitre=T1053&mitre_tactics=/);
  });

  it('Sources tab renders CoveragePlanner and required data components without generic backlog recommendations', () => {
    renderAt('/rules/coverage?tab=telemetry');
    expect(screen.getByTestId('coverage-tab-telemetry').textContent).toBe('Sources');
    expect(screen.getByTestId('coverage-planner')).toBeTruthy();
    expect(screen.getByTestId('coverage-telemetry-components')).toBeTruthy();
    expect(screen.queryByTestId('coverage-telemetry-backlog')).toBeNull();
    expect(screen.queryByTestId('mitre-kill-chain')).toBeNull();
  });

  it('surfaces DroppedMappingsBanner when unrepaired quarantined mappings exist', () => {
    mocks.quarantined = [
      {
        id: 1,
        rule_id: 'rule-1',
        rule_name: 'legacy_rule',
        original_tactics: ['TA0002'],
        original_techniques: ['T1086'],
        reason: 'technique deprecated',
        quarantined_at: '2026-11-22T00:00:00Z',
        repaired_at: null,
        repaired_tactics: null,
        repaired_techniques: null,
      },
    ];
    renderAt('/rules/coverage');
    expect(screen.getByTestId('dropped-mappings-banner')).toBeTruthy();
    expect(screen.getByTestId('dropped-mappings-banner').textContent).toContain(
      '1 rule has no ATT&CK mapping',
    );
  });

  it('labels a dropped mapping whose rule the user may not read', () => {
    mocks.quarantined = [
      {
        id: 1,
        rule_id: null,
        rule_name: null,
        original_tactics: ['TA0002'],
        original_techniques: ['T1086'],
        reason: 'technique deprecated',
        quarantined_at: '2026-11-22T00:00:00Z',
        repaired_at: null,
        repaired_tactics: null,
        repaired_techniques: null,
      },
    ];
    renderAt('/rules/coverage');
    fireEvent.click(screen.getByText('Show affected rules'));
    const banner = screen.getByTestId('dropped-mappings-banner').textContent;
    expect(banner).toContain('Rule name hidden');
    expect(banner).toContain('T1086');
  });

  it('provides Export menu with ATT&CK Navigator JSON, CSV, and Print/PDF triggers', async () => {
    const printSpy = vi.spyOn(window, 'print').mockImplementation(() => undefined);
    renderAt('/rules/coverage');
    const trigger = screen.getByTestId('coverage-export-menu');
    fireEvent.pointerDown(trigger, { button: 0, ctrlKey: false });
    expect(await screen.findByTestId('coverage-export-navigator')).toBeTruthy();
    expect(screen.getByTestId('coverage-export-csv')).toBeTruthy();
    fireEvent.click(screen.getByTestId('coverage-export-print'));
    expect(printSpy).toHaveBeenCalledTimes(1);
    printSpy.mockRestore();
  });
});

describe('action gates, recon and keyboard access', () => {
  it('hides Draft rule and Onboard without detections:create / log_sources:create', () => {
    mocks.permissions = new Set(['detections:view', 'hunts:view']);
    renderAt('/rules/coverage?tech=T1027');
    const panel = screen.getByTestId('coverage-panel');
    expect(within(panel).queryByTestId('coverage-panel-action-draft_rule')).toBeNull();
    expect(within(panel).queryByTestId('coverage-panel-action-onboard_source')).toBeNull();
    cleanup();

    mocks.permissions = new Set(['detections:view', 'hunts:view', 'log_sources:create']);
    renderAt('/rules/coverage?tech=T1027');
    expect(
      within(screen.getByTestId('coverage-panel')).getByTestId('coverage-panel-action-onboard_source'),
    ).toBeTruthy();
  });

  it('hides Open log sources without log_sources:view', () => {
    mocks.permissions = new Set(['detections:view', 'hunts:view']);
    renderAt('/rules/coverage?tech=T1053.005');
    expect(screen.queryByTestId('coverage-panel-action-open_log_sources')).toBeNull();
  });

  it('marks recon regressions on the technique row and in TechniqueDetailSheet', () => {
    const regressed = unifiedCoverageFixture.hunts.recon?.regressed_to_blind ?? [];
    expect(regressed.length).toBeGreaterThan(0);
    renderAt(`/rules/coverage?tech=${regressed[0]}&tactic=TA0006`);
    expect(cell(regressed[0]).getAttribute('data-regressed')).toBe('true');
    expect(screen.getByTestId('coverage-panel-regressed')).toBeTruthy();
  });

  it('opens a gap from the keyboard-reachable row button and debounces search into URL', async () => {
    renderAt('/rules/coverage?tab=gaps');
    const open = screen.getByTestId('coverage-gap-open-T1027');
    expect(open.tagName).toBe('BUTTON');
    fireEvent.click(open);
    expect(params().get('tech')).toBe('T1027');
    cleanup();

    vi.useFakeTimers();
    try {
      renderAt('/rules/coverage');
      fireEvent.change(screen.getByTestId('coverage-filter-q'), { target: { value: 'lsass' } });
      expect(params().get('q')).toBeNull();
      await act(async () => {
        await vi.advanceTimersByTimeAsync(250);
      });
      expect(params().get('q')).toBe('lsass');
    } finally {
      vi.useRealTimers();
    }
  });
});

describe('without the hunt layer (open core / no hunts:view)', () => {
  it('hides Hunts/Both views and Hunt window, and ?view=hunts falls back to detections', async () => {
    mocks.permissions = new Set(['detections:view']);
    renderAt('/rules/coverage?view=hunts');
    expect(screen.getByTestId('coverage-view-fallback').textContent).toContain(
      'Hunt coverage needs Hunts access',
    );
    expect(screen.getByTestId('mitre-coverage-page').getAttribute('data-view')).toBe('detections');

    fireEvent.click(screen.getByTestId('coverage-filters-trigger'));
    expect(await screen.findByTestId('coverage-view-detections')).toBeTruthy();
    expect(screen.queryByTestId('coverage-view-hunts')).toBeNull();
    expect(screen.queryByTestId('coverage-view-both')).toBeNull();
    expect(screen.queryByTestId('coverage-filter-hunted')).toBeNull();
  });

  it('open core degrades combined classes cleanly to detected / huntable', () => {
    mocks.hunts = false;
    renderAt('/rules/coverage');
    expect(screen.getByTestId('mitre-coverage-page').getAttribute('data-view')).toBe('detections');
    expect(cell('T1059.001').getAttribute('data-class')).toBe('detected');

    // Switch to Lateral Movement (TA0008) to inspect T1021.002.
    fireEvent.click(screen.getByTestId('kill-chain-toggle-TA0008'));
    expect(cell('T1021.002').getAttribute('data-class')).toBe('huntable');
    expect(cell('T1021.002').getAttribute('data-h')).toBe('none');
  });
});

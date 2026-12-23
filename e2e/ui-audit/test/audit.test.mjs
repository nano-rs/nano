// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from 'node:assert/strict';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  analyzePageInventory,
  buildCrossPageOverlapGraph,
  classifyRouteGroup,
  isBenignConsoleError,
  jaccardSimilarity,
  loadAuditRoutes,
  normalizeApiPath,
  renderPrecheckSummary,
} from '../analyzers.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../../..');

test('loadAuditRoutes reads e2e/coverage/ui-surfaces.json and respects edition and group filters', () => {
  const allEnt = loadAuditRoutes(REPO_ROOT, { edition: 'enterprise' });
  const allOpen = loadAuditRoutes(REPO_ROOT, { edition: 'open' });
  assert.ok(allEnt.length >= 20, `expected >= 20 enterprise smoke routes, got ${allEnt.length}`);
  assert.ok(allEnt.length >= allOpen.length, 'enterprise must include at least as many routes as open');
  assert.ok(allEnt.every((r) => !r.route.includes(':') && !r.route.startsWith('/auth/')));

  const settingsOnly = loadAuditRoutes(REPO_ROOT, { edition: 'enterprise', onlyGroup: 'settings' });
  assert.ok(settingsOnly.length > 0);
  assert.ok(settingsOnly.every((r) => r.group === 'settings'));
  assert.equal(classifyRouteGroup('/automation/flows'), 'automation-soar');
  assert.equal(classifyRouteGroup('/hunts'), 'detections-hunts');
  assert.equal(classifyRouteGroup('/search'), 'core-soc');
});

test('normalizeApiPath strips hosted /t/<slug> prefix and canonicalizes IDs', () => {
  assert.equal(
    normalizeApiPath('https://us-east-01.cloud.nano.rs/t/foozbah/api/cases/01a29e79-2571-7154-843b-e7d2b74f19fc/wall'),
    '/api/cases/:id/wall',
  );
  assert.equal(
    normalizeApiPath('/api/hunts/pb_7k446rqgmr88wrrpznmz8c4apq/sweeps/42'),
    '/api/hunts/:id/sweeps/:id',
  );
});

test('analyzePageInventory flags duplicate header buttons while ignoring table-row actions', () => {
  const signals = analyzePageInventory({
    route: '/rules',
    group: 'detections-hunts',
    mainText: 'Detection rules overview with OCSF schema',
    controls: [
      { kind: 'button', label: 'Create detection rule', landmark: 'header', inTableBody: false, disabled: false, rect: { x: 10, y: 20, w: 140, h: 32 } },
      { kind: 'button', label: 'Create detection rule', landmark: 'main', inTableBody: false, disabled: false, rect: { x: 160, y: 80, w: 140, h: 32 } },
      // Repeated per-row buttons inside tbody must NOT false-positive
      { kind: 'button', label: 'Run now', landmark: 'main', inTableBody: true, disabled: false, rect: { x: 800, y: 200, w: 60, h: 24 } },
      { kind: 'button', label: 'Run now', landmark: 'main', inTableBody: true, disabled: false, rect: { x: 800, y: 230, w: 60, h: 24 } },
    ],
    tabs: [],
  });
  const dupes = signals.filter((s) => s.kind === 'duplicate_visible_button');
  assert.equal(dupes.length, 1);
  assert.match(dupes[0].summary, /Create detection rule/);
});

test('analyzePageInventory detects dead no-op tabs, redundant tabs, crowded toolbars, and copy drift', () => {
  const sharedPanel = 'Active repositories list showing synced rules playbooks parsers status updated timestamp';
  const signals = analyzePageInventory({
    route: '/sources/forge',
    group: 'ingest-parsers',
    mainText: 'Welcome to ocsf-forge powered by nanostore and PIVT using src_ip',
    controls: Array.from({ length: 8 }, (_, i) => ({
      kind: 'button',
      label: `Action ${i + 1}`,
      landmark: 'main',
      inTableBody: false,
      disabled: false,
      rect: { x: 20 + i * 90, y: 120, w: 80, h: 28 },
    })),
    tabs: [
      {
        label: 'Overview',
        probeStatus: 'clicked',
        wasAlreadySelected: true,
        beforeUrl: 'https://nano.local/sources/forge',
        afterUrl: 'https://nano.local/sources/forge',
        beforeText: sharedPanel,
        afterText: sharedPanel,
        triggeredApis: ['/api/content/channels'],
        screenshot: 'screenshots/sources_forge__tab-0-overview.png',
      },
      {
        label: 'Catalog Mirror',
        probeStatus: 'clicked',
        wasAlreadySelected: false,
        beforeUrl: 'https://nano.local/sources/forge',
        afterUrl: 'https://nano.local/sources/forge',
        beforeText: sharedPanel,
        afterText: sharedPanel,
        triggeredApis: [],
        screenshot: 'screenshots/sources_forge__tab-1-catalog.png',
      },
    ],
  });

  const kinds = new Set(signals.map((s) => s.kind));
  assert.ok(kinds.has('dead_or_noop_tab'), 'must detect dead/no-op tab');
  assert.ok(kinds.has('redundant_tab_content'), 'must detect redundant tab content');
  assert.ok(kinds.has('control_density_spike'), 'must detect >=7 button toolbar clutter');
  const driftIds = new Set(signals.filter((s) => s.kind === 'copy_or_convention_drift').map((s) => s.rule));
  assert.ok(driftIds.has('brand-ocsf-forge'));
  assert.ok(driftIds.has('brand-nanostore'));
  assert.ok(driftIds.has('brand-pivt-caps'));
  assert.ok(driftIds.has('udm-field-leftover'));
});

test('buildCrossPageOverlapGraph detects redundant pages sharing non-shell APIs and renders summary', () => {
  const captures = [
    {
      route: '/repositories',
      group: 'ingest-parsers',
      mainText: 'Content repositories rules parsers playbooks sync status catalog',
      screenshot: 'screenshots/repositories.png',
      apiCalls: ['/api/auth/me', '/api/content/channels', '/api/repositories'],
      controls: [{ label: 'Sync now', landmark: 'main', inTableBody: false }],
      tabs: [],
      signals: [],
    },
    {
      route: '/settings/repositories',
      group: 'settings',
      mainText: 'Content repositories rules parsers playbooks sync status settings',
      screenshot: 'screenshots/settings_repositories.png',
      apiCalls: ['/api/auth/me', '/api/content/channels', '/api/repositories'],
      controls: [{ label: 'Sync now', landmark: 'main', inTableBody: false }],
      tabs: [],
      signals: [{ kind: 'duplicate_visible_button', severity: 'medium', summary: 'Sync now x2' }],
    },
  ];
  const graph = buildCrossPageOverlapGraph(captures);
  assert.equal(graph.overlapPairs.length, 1);
  assert.equal(graph.overlapPairs[0].apiSimilarity, 1);
  assert.deepEqual(graph.overlapPairs[0].sharedApis, ['/api/content/channels', '/api/repositories']);
  assert.ok(jaccardSimilarity('a b c', 'a b d') > 0.4);

  const md = renderPrecheckSummary(
    { baseUrl: 'https://us-east-01.cloud.nano.rs/t/demo', capturedAt: '2026-12-22T00:00:00Z' },
    captures,
    graph,
  );
  assert.match(md, /Cross-Page Redundancy Candidates/);
  assert.match(md, /\/repositories/);
});

test('analyzePageInventory filters benign Cloudflare Web Analytics CSP noise from console error signals', () => {
  const cfBeaconCspError =
    "Refused to load the script 'https://static.cloudflareinsights.com/beacon.min.js/vcd15cbe7772f49c399c6a5babf22c1241717689176015' because it violates the following Content Security Policy directive: \"script-src 'self'\".";
  assert.equal(isBenignConsoleError(cfBeaconCspError), true);
  assert.equal(isBenignConsoleError('TypeError: Cannot read properties of undefined'), false);

  // Page + tab with ONLY Cloudflare beacon CSP noise must emit ZERO broken_route_or_api signals.
  const noiseOnly = analyzePageInventory({
    route: '/search',
    group: 'core-soc',
    mainText: 'Search workspace with OCSF logs',
    consoleErrors: [cfBeaconCspError],
    pageErrors: [],
    httpErrors: [],
    controls: [],
    tabs: [
      {
        label: 'Events',
        probeStatus: 'clicked',
        wasAlreadySelected: true,
        beforeText: 'Search workspace events table with rows and timestamps',
        afterText: 'Search workspace events table with rows and timestamps',
        consoleErrors: [cfBeaconCspError],
        httpErrors: [],
      },
    ],
  });
  assert.equal(noiseOnly.filter((s) => s.kind === 'broken_route_or_api').length, 0);

  // Real console errors alongside CF beacon CSP noise must still be reported with accurate count (1, not 2).
  const mixed = analyzePageInventory({
    route: '/alerts',
    group: 'core-soc',
    mainText: 'Alerts triage queue',
    consoleErrors: [cfBeaconCspError, 'TypeError: Cannot read properties of undefined (reading "id")'],
    pageErrors: [],
    httpErrors: [],
    controls: [],
    tabs: [],
  });
  const broken = mixed.filter((s) => s.kind === 'broken_route_or_api');
  assert.equal(broken.length, 1);
  assert.match(broken[0].summary, /0 uncaught page errors, 1 console errors/);
  assert.deepEqual(broken[0].sample, ['TypeError: Cannot read properties of undefined (reading "id")']);
});

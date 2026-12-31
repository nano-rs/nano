// SPDX-License-Identifier: AGPL-3.0-or-later

// CI runs the node tests but not `npm run lint`, so the per-file caps are
// enforced here (NAN-6262).

import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { compareRatchet, currentCounts, loadRatchet } from './ui-ratchet.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

describe('ui ratchet', () => {
  it('no file has more raw buttons, raw tables, or fixed palette colors than its cap', () => {
    const { over } = compareRatchet(currentCounts(), loadRatchet());
    assert.deepEqual(
      over.map((o) => `${o.file}: ${o.count} ${o.rule}, cap is ${o.cap}`),
      [],
      'Use <Button> / <Table> / theme tokens instead. See eslint-rules/no-ui-slop.mjs.',
    );
  });

  it('flags growth, new files and spare room', () => {
    const caps = { 'no-raw-button': { 'a.tsx': 2, 'b.tsx': 3 }, 'no-raw-table': { 't.tsx': 1 }, 'no-fixed-palette-color': {} };
    const counts = { 'no-raw-button': { 'a.tsx': 3, 'b.tsx': 1 }, 'no-raw-table': { 't.tsx': 2 }, 'no-fixed-palette-color': { 'new.tsx': 1 } };
    const { over, slack } = compareRatchet(counts, caps);
    assert.deepEqual(over.map((o) => o.file), ['a.tsx', 't.tsx', 'new.tsx']);
    assert.deepEqual(slack.map((o) => o.file), ['b.tsx']);
  });

  it('keeps private file names out of the open caps file', () => {
    const open = readFileSync(path.join(ROOT, 'eslint-rules/ui-ratchet.json'), 'utf8');
    assert.doesNotMatch(open, /src\/(?:enterprise|mssp)\//);
  });
});

// Browsers block navigator.clipboard on plain http, so copy goes through
// copyText(), which has a fallback.
describe('clipboard', () => {
  const ALLOWED = new Set([
    'src/lib/clipboard.ts',
    // Held for the dashboard PRs open against v2.7.5 (NAN-6253, NAN-6254).
    'src/components/dashboard/Panel.tsx',
    'src/pages/DashboardView.tsx',
  ]);

  it('nothing calls navigator.clipboard outside lib/clipboard.ts', () => {
    const hits = readdirSync(path.join(ROOT, 'src'), { recursive: true })
      .map((file) => `src/${String(file).split(path.sep).join('/')}`)
      .filter((file) => /\.tsx?$/.test(file) && !/\.test\.tsx?$/.test(file) && !ALLOWED.has(file))
      .filter((file) => /navigator\s*\??\.\s*clipboard/.test(readFileSync(path.join(ROOT, file), 'utf8')));
    assert.deepEqual(hits, [], 'Use copyText() from @/lib/clipboard.');
  });
});

import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { checkBudget, measureBundle } from './check-bundle-budget.mjs';

const BUDGET = {
  firstLoadJsGzipKB: 1,
  firstLoadCssGzipKB: 1,
  firstLoadFiles: 3,
  tinyJsChunks: 2,
  forbidden: [{ name: 'ChartLib', marker: 'chartlib-wrapper' }],
};

function build(t, { base = '/', entry = 'boot()', extra = {} } = {}) {
  const dist = mkdtempSync(path.join(tmpdir(), 'bundle-budget-'));
  t.after(() => rmSync(dist, { recursive: true, force: true }));
  mkdirSync(path.join(dist, 'assets'));
  writeFileSync(
    path.join(dist, 'index.html'),
    `<script type="module" src="${base}assets/index-a.js"></script>
     <link rel="modulepreload" href="${base}assets/vendor-b.js"><link rel="stylesheet" href="${base}assets/index-c.css">`,
  );
  const files = { 'index-a.js': entry, 'vendor-b.js': 'lib()', 'index-c.css': 'a{}', ...extra };
  for (const [name, body] of Object.entries(files)) writeFileSync(path.join(dist, 'assets', name), body);
  return dist;
}
const failures = (dist) => checkBudget(measureBundle(dist), BUDGET).filter(({ ok }) => !ok).map(({ name }) => name);

test('a build inside every limit passes, under any base path', (t) => {
  assert.deepEqual(failures(build(t)), []);
  const enclave = build(t, { base: '/enclave-assets/' });
  assert.equal(measureBundle(enclave).firstLoad.length, 3);
  assert.deepEqual(failures(enclave), []);
});

test('a forbidden library fails in the first load, whatever chunk holds it', (t) => {
  assert.deepEqual(failures(build(t, { entry: 'x="chartlib-wrapper"' })), ['ChartLib in the first load']);
  assert.deepEqual(failures(build(t, { extra: { 'Lazy-d.js': `x="chartlib-wrapper"${' '.repeat(3000)}` } })), []);
});

test('size and tiny-chunk limits fail', (t) => {
  const noise = Array.from({ length: 4000 }, (_, i) => (i * 7919).toString(36)).join('');
  assert.deepEqual(failures(build(t, { entry: noise })), ['first-load JS, gzip KB']);
  assert.deepEqual(failures(build(t, { extra: { 'i-1.js': '1' } })), ['JS chunks under 2 KB']);
});

test('a directory without an entry script is an error, not a pass', (t) => {
  const dist = build(t);
  writeFileSync(path.join(dist, 'index.html'), '<html></html>');
  assert.throws(() => measureBundle(dist), /names no \/assets script/);
});

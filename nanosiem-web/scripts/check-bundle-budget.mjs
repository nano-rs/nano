// First-load budget for the production bundle (NAN-6183).
//
// `npm run build` runs this on `dist/` after vite, so every build (local, CI
// open edition, Docker image) fails when code creeps back into the first load.
// The first load is what `dist/index.html` names: the entry script, its
// modulepreloads and stylesheets. Vite preloads the entry's whole static
// import closure, so that list is complete.
//
// One set of limits covers the enterprise, open and MSSP editions, so each
// limit is the largest of the three. Limits only go down. If a change trips one,
// find what became eager before raising it: usually one static import on the App
// or AppLayout path.
//
// usage: node scripts/check-bundle-budget.mjs [distDir]
import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';

export const BUDGET = {
  firstLoadJsGzipKB: 470,
  firstLoadCssGzipKB: 82,
  firstLoadFiles: 12,
  // Chunks under 2 KB cost a request each and barely compress.
  tinyJsChunks: 95,
  // Libraries no first load may contain. `marker` is a string literal from the
  // library's own code, so it is found whichever chunk the library lands in.
  forbidden: [
    { name: 'Recharts', marker: 'recharts-responsive-container' },
    { name: 'CodeMirror', marker: 'cm-cursorLayer' },
    { name: 'pivt panel', marker: 'pivt-chat-error' },
  ],
};

const TINY_BYTES = 2048;

/** Sizes and contents of one build. Throws when the build has no entry script. */
export function measureBundle(distDir) {
  const html = readFileSync(path.join(distDir, 'index.html'), 'utf8');
  const refs = [...html.matchAll(/(?:src|href)="(?:[^"]*\/)?(assets\/[^"/]+\.(?:js|css))"/g)];
  const files = [...new Set(refs.map((match) => match[1]))];
  if (!files.some((file) => file.endsWith('.js'))) {
    throw new Error(`${distDir}/index.html names no /assets script; is this a vite build?`);
  }
  const firstLoad = files.map((file) => {
    const body = readFileSync(path.join(distDir, file));
    return { file, body, raw: body.length, gzip: gzipSync(body).length };
  });
  const tinyJsChunks = readdirSync(path.join(distDir, 'assets')).filter(
    (name) => name.endsWith('.js') && readFileSync(path.join(distDir, 'assets', name)).length < TINY_BYTES,
  ).length;
  return { firstLoad, tinyJsChunks };
}

/** One row per limit, and the names of the limits this build breaks. */
export function checkBudget({ firstLoad, tinyJsChunks }, budget = BUDGET) {
  const gzipKB = (ext) =>
    firstLoad.filter(({ file }) => file.endsWith(ext)).reduce((sum, { gzip }) => sum + gzip, 0) / 1000;
  const rows = [
    ['first-load JS, gzip KB', gzipKB('.js'), budget.firstLoadJsGzipKB],
    ['first-load CSS, gzip KB', gzipKB('.css'), budget.firstLoadCssGzipKB],
    ['first-load files', firstLoad.length, budget.firstLoadFiles],
    ['JS chunks under 2 KB', tinyJsChunks, budget.tinyJsChunks],
  ].map(([name, actual, limit]) => ({ name, actual: Math.round(actual * 10) / 10, limit, ok: actual <= limit }));
  for (const { name, marker } of budget.forbidden) {
    const carrier = firstLoad.find(({ file, body }) => file.endsWith('.js') && body.includes(marker));
    rows.push({ name: `${name} in the first load`, actual: carrier?.file ?? 'no', limit: 'no', ok: !carrier });
  }
  return rows;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const rows = checkBudget(measureBundle(path.resolve(process.argv[2] ?? path.join(root, 'dist'))));
  for (const { name, actual, limit, ok } of rows) {
    console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}: ${actual} (limit ${limit})`);
  }
  if (rows.some(({ ok }) => !ok)) {
    console.error('Bundle budget exceeded. See the header of scripts/check-bundle-budget.mjs.');
    process.exit(1);
  }
}

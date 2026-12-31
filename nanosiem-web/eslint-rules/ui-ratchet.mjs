// SPDX-License-Identifier: AGPL-3.0-or-later

// Per-file caps for the raw `<button>`, raw `<table>`, and fixed palette color rules (NAN-6262, NAN-6290).
//
// Counts can only fall. `npm run lint:ui-ratchet` fails when a file goes over
// its cap (the node test suite runs the same check in CI, which does not run
// the full `npm run lint`). After removing some, run
// `npm run lint:ui-ratchet -- --write` to lower the caps; it never raises one.
//
// Caps for enterprise and MSSP files live under src/enterprise/ so the open
// mirror, which strips that directory, never lists private file names.

import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Linter } from 'eslint';
import tseslint from 'typescript-eslint';
import plugin from './no-ui-slop.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const OPEN_FILE = path.join(ROOT, 'eslint-rules/ui-ratchet.json');
const PRIVATE_FILE = path.join(ROOT, 'src/enterprise/ui-ratchet.json');
const PRIVATE_PATH_RE = /^src\/(?:enterprise|mssp)\//;

export const RATCHET_RULES = ['no-raw-button', 'no-raw-table', 'no-fixed-palette-color'];

/** The shared components are where raw elements belong; Search tables are exempt (NAN-6290). */
const RAW_BUTTON_EXEMPT_RE = /^src\/components\/ui\//;
const RAW_TABLE_EXEMPT_RE = /^(?:src\/components\/ui\/table\.tsx$|src\/components\/search\/)/;
const TEST_FILE_RE = /\.(?:test|spec)\.tsx?$|\/__tests__\//;

function readCaps(file) {
  return existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : {};
}

/** `{ rule: { file: cap } }`, open and private caps merged. */
export function loadRatchet() {
  const open = readCaps(OPEN_FILE);
  const priv = readCaps(PRIVATE_FILE);
  return Object.fromEntries(
    RATCHET_RULES.map((rule) => [rule, { ...open[rule], ...priv[rule] }]),
  );
}

function sourceFiles(dir = path.join(ROOT, 'src'), out = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const abs = path.join(dir, entry.name);
    if (entry.isDirectory()) sourceFiles(abs, out);
    else if (/\.tsx?$/.test(entry.name)) {
      const rel = path.relative(ROOT, abs).split(path.sep).join('/');
      if (!TEST_FILE_RE.test(rel)) out.push(rel);
    }
  }
  return out;
}

/** Actual counts from the rules themselves: `{ rule: { file: count } }`. */
export function currentCounts() {
  const linter = new Linter({ configType: 'flat' });
  const counts = Object.fromEntries(RATCHET_RULES.map((rule) => [rule, {}]));
  for (const file of sourceFiles().sort()) {
    const text = readFileSync(path.join(ROOT, file), 'utf8');
    // Cheap prefilter: parsing every file takes far longer than reading it.
    if (!/<(?:button|table)\b|-(?:50|[1-9]00|950)\b/.test(text)) continue;
    const messages = linter.verify(
      text,
      [
        {
          files: ['**/*.{ts,tsx}'],
          languageOptions: {
            parser: tseslint.parser,
            parserOptions: { ecmaFeatures: { jsx: file.endsWith('.tsx') } },
          },
          linterOptions: { reportUnusedDisableDirectives: 'off' },
          plugins: { nano: plugin },
          rules: Object.fromEntries(RATCHET_RULES.map((rule) => [`nano/${rule}`, 'error'])),
        },
      ],
      // Inline `eslint-disable` must not be a way around the cap.
      { filename: file, allowInlineConfig: false },
    );
    for (const message of messages) {
      if (message.fatal) throw new Error(`${file}: ${message.message}`);
      const rule = message.ruleId.replace('nano/', '');
      if (rule === 'no-raw-button' && RAW_BUTTON_EXEMPT_RE.test(file)) continue;
      if (rule === 'no-raw-table' && RAW_TABLE_EXEMPT_RE.test(file)) continue;
      counts[rule][file] = (counts[rule][file] ?? 0) + 1;
    }
  }
  return counts;
}

/** Files over their cap, and caps that can be lowered. */
export function compareRatchet(counts, caps) {
  const over = [];
  const slack = [];
  for (const rule of RATCHET_RULES) {
    const files = new Set([...Object.keys(counts[rule] ?? {}), ...Object.keys(caps[rule] ?? {})]);
    for (const file of [...files].sort()) {
      const count = counts[rule]?.[file] ?? 0;
      const cap = caps[rule]?.[file] ?? 0;
      if (count > cap) over.push({ rule, file, count, cap });
      else if (count < cap) slack.push({ rule, file, count, cap });
    }
  }
  return { over, slack };
}

function writeCaps(caps) {
  for (const [target, isPrivate] of [[OPEN_FILE, false], [PRIVATE_FILE, true]]) {
    if (isPrivate && !existsSync(path.dirname(target))) continue;
    const out = Object.fromEntries(
      RATCHET_RULES.map((rule) => [
        rule,
        Object.fromEntries(
          Object.entries(caps[rule])
            .filter(([file, cap]) => cap > 0 && PRIVATE_PATH_RE.test(file) === isPrivate)
            .sort(([a], [b]) => (a < b ? -1 : 1)),
        ),
      ]),
    );
    writeFileSync(target, `${JSON.stringify(out, null, 2)}\n`);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const counts = currentCounts();
  if (process.argv.includes('--init')) {
    if (existsSync(OPEN_FILE)) throw new Error('caps already exist; use --write to lower them');
    writeCaps(counts);
  }
  const caps = loadRatchet();
  const { over, slack } = compareRatchet(counts, caps);
  if (process.argv.includes('--write')) {
    for (const { rule, file, count } of slack) caps[rule][file] = count;
    writeCaps(caps);
    console.log(`Lowered ${slack.length} cap(s).`);
  } else if (slack.length > 0) {
    console.log(`${slack.length} cap(s) can be lowered: npm run lint:ui-ratchet -- --write`);
  }
  for (const { rule, file, count, cap } of over) {
    console.error(`${file}: ${count} nano/${rule}, cap is ${cap}`);
  }
  const total = (rule) => Object.values(counts[rule]).reduce((a, b) => a + b, 0);
  console.log(RATCHET_RULES.map((rule) => `${rule}: ${total(rule)}`).join(', '));
  process.exitCode = over.length > 0 ? 1 : 0;
}

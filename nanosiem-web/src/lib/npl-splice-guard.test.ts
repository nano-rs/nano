// SPDX-License-Identifier: AGPL-3.0-or-later
/// <reference types="node" />

import { readdirSync, readFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { describe, expect, it } from 'vitest';

/**
 * NAN-6321: queries built from log data must go through `npl-pipeline` /
 * `npl-quote`. These two hand-written shapes were each a way out of the literal:
 * a `[^|]*` stage rewrite stops at a `|` inside a quoted value, and `\"` does not
 * escape anything in nPL.
 */
const ROOTS = [join(__dirname, '..'), join(__dirname, '../../../nano-desktop/src')];

/** Not queries: exact HTML attributes in the standalone HTML report, escaped for HTML by `escapeHtml`. */
const ALLOWED_HTML_ATTRS = [
  {
    file: 'escalation-export.ts',
    text: `alt="\${escapeHtml(orgName || 'Organization logo')}"`,
  },
  {
    file: 'escalation-export.ts',
    text: `aria-label="\${escapeHtml(\`\${formatPct1(detW)} deterministic, \${formatPct1(t1W)} Tier-1, \${formatPct1(t2W)} Tier-2\`)}"`,
  },
] as const;

const ESCAPED_VALUE_IN_LITERAL = /="\$\{(?:escape\w*\(|\w+(?:\.\w+)*\.replace\(\/\[?["\\])/;

/** Whether `text` puts a backslash-escaped value in a literal, apart from {@link ALLOWED_HTML_ATTRS}. */
function splicesEscapedValue(path: string, text: string): boolean {
  const name = basename(path);
  let checked = text;
  for (const allowed of ALLOWED_HTML_ATTRS) {
    if (name === allowed.file) {
      checked = checked.replace(allowed.text, '');
    }
  }
  return ESCAPED_VALUE_IN_LITERAL.test(checked);
}

function sources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return entry.name === 'node_modules' ? [] : sources(path);
    return /\.tsx?$/.test(entry.name) && !/\.test\.tsx?$/.test(entry.name) ? [path] : [];
  });
}

describe('nPL built from log data', () => {
  const files = ROOTS.flatMap(sources).map((path) => ({ path, text: readFileSync(path, 'utf8') }));

  it('never rewrites a pipeline stage with a regex', () => {
    const offenders = files.filter(({ text }) =>
      /\.replace\(\s*\/(?:\\s\*)?\\\|\\s\*(?:cloud|lateral|tree|retro|asset|trace|service)\\b/.test(text)
    );
    expect(offenders.map((f) => f.path)).toEqual([]);
  });

  it('never puts a backslash-escaped value in a field literal', () => {
    const offenders = files.filter(({ path, text }) => splicesEscapedValue(path, text));
    expect(offenders.map((f) => f.path)).toEqual([]);
  });

  it('allows the allowlisted HTML attributes only, once each and in their own file', () => {
    const query = 'user.name="${escapeHtml(user)}"';
    for (const { file, text } of ALLOWED_HTML_ATTRS) {
      expect(splicesEscapedValue(file, text)).toBe(false);
      expect(splicesEscapedValue(file, `${text} ${text}`)).toBe(true);
      expect(splicesEscapedValue(file, `${text} ${query}`)).toBe(true);
      expect(splicesEscapedValue('other.ts', text)).toBe(true);
    }
  });
});

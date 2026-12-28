// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Static regression guard (NAN-6258):
 * Production UI modules under `nanosiem-web/src` must never render raw browser-native
 * `<select>` or `<datalist>` elements. Native dropdown popups break dark/light theme
 * parity across OS/browser chrome.
 *
 * Uses the TypeScript AST parser (after a cheap substring prefilter) so comments,
 * string literals, JSX text apostrophes, and TypeScript generic arguments like
 * `Foo<select>` never cause false positives or bypasses.
 *
 * Use:
 * - `@/components/ui/select` (Radix `<Select>`) for fixed option lists
 * - `@/components/ui/dropdown-menu` for compact toolbar filter menus
 * - `@/components/ui/suggestion-input` (`<SuggestionInput>`) for free-text suggestions
 */
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';
import { describe, expect, it } from 'vitest';

const SRC_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const SOURCE_FILE_RE = /\.tsx?$/;
const EXCLUDED_FILE_RE = /(?:\.(?:test|spec|stories)\.tsx?|\.d\.ts)$/;
const EXCLUDED_DIRS = new Set(['__tests__', '__mocks__', 'node_modules', 'dist']);

function collectProductionFiles(dir: string, out: string[] = []): string[] {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!EXCLUDED_DIRS.has(entry.name)) {
        collectProductionFiles(full, out);
      }
      continue;
    }
    if (SOURCE_FILE_RE.test(entry.name) && !EXCLUDED_FILE_RE.test(entry.name)) {
      out.push(full);
    }
  }
  return out;
}

/**
 * Scan a TypeScript/TSX source string via the TypeScript AST for raw JSX `<select>`
 * or `<datalist>` opening/self-closing elements.
 */
function findNativeDropdownTags(fileLabel: string, source: string): string[] {
  if (!source.includes('<select') && !source.includes('<datalist')) {
    return [];
  }

  const sf = ts.createSourceFile(
    fileLabel,
    source,
    ts.ScriptTarget.Latest,
    false,
    ts.ScriptKind.TSX,
  );
  const violations: string[] = [];

  function visit(node: ts.Node): void {
    if (
      (ts.isJsxOpeningElement(node) || ts.isJsxSelfClosingElement(node)) &&
      ts.isIdentifier(node.tagName) &&
      (node.tagName.text === 'select' || node.tagName.text === 'datalist')
    ) {
      const { line } = sf.getLineAndCharacterOfPosition(node.getStart(sf));
      violations.push(`${fileLabel}:${line + 1}: native <${node.tagName.text}>`);
    }
    ts.forEachChild(node, visit);
  }

  visit(sf);
  return violations;
}

describe('No browser-native <select> or <datalist> in production UI (NAN-6258)', () => {
  it('AST scanner catches real multiline/self-closing native tags and ignores comments, strings, JSX apostrophes, and generics', () => {
    const multilineSelect = `export function Bad() {\n  return (\n    <select\n      value="a"\n    >\n      <option value="a">A</option>\n    </select>\n  );\n}`;
    expect(findNativeDropdownTags('Bad.tsx', multilineSelect)).toEqual([
      'Bad.tsx:3: native <select>',
    ]);

    const selfClosingDatalist = `export const BadList = () => <datalist id="x" />;`;
    expect(findNativeDropdownTags('BadList.tsx', selfClosingDatalist)).toEqual([
      'BadList.tsx:1: native <datalist>',
    ]);

    const commentsAfterJsxApostrophe = [
      'export function Safe() {',
      "  return <div>don't use raw tags</div>; // <select> and <datalist> in comment",
      '}',
      '/* block comment with <select value="1"> and <datalist /> */',
    ].join('\n');
    expect(findNativeDropdownTags('Safe.tsx', commentsAfterJsxApostrophe)).toEqual([]);

    const stringLiteralsAndGenerics = [
      'type select = string;',
      'type Foo<T> = { value: T };',
      'export const typed: Foo<select> = { value: "<select><datalist /></select>" };',
      'export const tpl = `<select id="raw">`;',
    ].join('\n');
    expect(findNativeDropdownTags('Generics.tsx', stringLiteralsAndGenerics)).toEqual([]);

    const jsxAfterApostropheCaught = [
      'export function Caught() {',
      "  return <div><p>it's bad</p><select><option>a</option></select></div>;",
      '}',
    ].join('\n');
    expect(findNativeDropdownTags('Caught.tsx', jsxAfterApostropheCaught)).toEqual([
      'Caught.tsx:2: native <select>',
    ]);
  });

  it('finds zero raw <select> and zero raw <datalist> tags across nanosiem-web/src', () => {
    const files = collectProductionFiles(SRC_ROOT);
    expect(files.length).toBeGreaterThan(100);

    const violations: string[] = [];

    for (const absPath of files) {
      const raw = readFileSync(absPath, 'utf8');
      const rel = `src/${path.relative(SRC_ROOT, absPath).split(path.sep).join('/')}`;
      violations.push(...findNativeDropdownTags(rel, raw));
    }

    expect(
      violations,
      'Replace native <select> with @/components/ui/select and <datalist> with @/components/ui/suggestion-input',
    ).toEqual([]);
  });
});

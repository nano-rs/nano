// SPDX-License-Identifier: AGPL-3.0-or-later
/** NAN-4903: exact nPL literals for pivots (mirrors Rust npl_quoted_literal). */
import { describe, expect, it } from 'vitest';
import {
  canNplExactExclude,
  nplExactEquals,
  nplExactNotEquals,
  nplExactRegexBody,
  nplLiteral,
} from './npl-quote';

describe('nplLiteral', () => {
  it('uses double quotes by default', () => {
    expect(nplLiteral('abc')).toEqual({ literal: '"abc"', lossy: false });
  });
  it('switches to single quotes to preserve a double quote', () => {
    expect(nplLiteral('say "hi"')).toEqual({ literal: `'say "hi"'`, lossy: false });
  });
  it('doubles backslashes and drops newlines', () => {
    expect(nplLiteral('\\\\srv\\s\nx').literal).toBe('"\\\\\\\\srv\\\\sx"');
  });
  it('flags a value with both quote kinds as lossy', () => {
    expect(nplLiteral(`it's "x"`)).toEqual({ literal: `"it's x"`, lossy: true });
  });
});

describe('nplExactEquals', () => {
  it.each([
    ['*', 'f IN ("*")'],
    ['a?b', 'f IN ("a?b")'],
    ['https://e.com/p?q=1&r=*', 'f IN ("https://e.com/p?q=1&r=*")'],
    ['plain', 'f="plain"'],
    ['C:\\x\\*', 'f IN ("C:\\\\x\\\\*")'],
    ['cmd /c "whoami"', `f='cmd /c "whoami"'`],
    ['cmd /c "dir *"', `f IN ('cmd /c "dir *"')`],
    ["O'Brien", `f="O'Brien"`],
  ])('%s', (value, expected) => {
    expect(nplExactEquals('f', value)).toBe(expected);
  });

  it('emits an anchored regex with hex-escaped quotes for values containing both " and \'', () => {
    const val = `cmd /c "echo 'hello world'"`;
    const emitted = nplExactEquals('process.cmd_line', val);
    expect(emitted).toMatch(/^process\.cmd_line=\/\^.*\/\s*$/);
    expect(emitted).not.toContain('"');
    expect(emitted).not.toContain("'");
    const pat = emitted.slice('process.cmd_line=/'.length, -1);
    const re = new RegExp(pat);
    expect(re.test(val)).toBe(true);
    expect(re.test(`${val} extra`)).toBe(false);
    expect(re.test('cmd /c "echo hello world"')).toBe(false);
  });

  it('emits an anchored regex preserving newlines without stripping them', () => {
    const val = 'Jan  5 10:00:00 host\nline2\r\nline3\t(foo) [bar] $1';
    const emitted = nplExactEquals('message', val);
    expect(emitted).not.toContain('\n');
    expect(emitted).not.toContain('\r');
    expect(emitted.startsWith('message=/^')).toBe(true);
    const pat = emitted.slice('message=/'.length, -1);
    const re = new RegExp(pat);
    expect(re.test(val)).toBe(true);
    expect(re.test('Jan  5 10:00:00 hostline2line3')).toBe(false);
  });

  it('falls back to sound include-only STARTSWITH/CONTAINS/ENDSWITH when anchored regex exceeds 1024 UTF-8 bytes', () => {
    const val = `header "a" 'b'\n${'x'.repeat(600)}\n${'y'.repeat(600)}\nfooter`;
    const emitted = nplExactEquals('message', val);
    expect(emitted).not.toContain('=/^');
    expect(emitted).toContain('STARTSWITH');
    expect(emitted).toContain('ENDSWITH');
    expect(emitted).toContain('CONTAINS');
    expect(emitted).not.toContain('\n');
  });

  it('encodes = as \\x3d so earliest=/latest= inside regex literals cannot hijack time modifiers', () => {
    const val = `search index="main" user='bob' earliest=-1h latest=now foo=bar`;
    const emitted = nplExactEquals('message', val);
    expect(emitted.startsWith('message=/^')).toBe(true);
    const pat = emitted.slice('message=/'.length, -1);
    expect(pat).not.toContain('=');
    expect(pat).not.toContain('earliest=');
    expect(pat).not.toContain('latest=');
    const re = new RegExp(pat);
    expect(re.test(val)).toBe(true);
    expect(re.test(`${val} extra`)).toBe(false);

    const negated = nplExactNotEquals('message', val);
    expect(negated).toBe(`message!=/${pat}/`);
  });

  it('matches newline-only values over the 1024-byte limit without collapsing to IN ("")', () => {
    const val = '\n'.repeat(600);
    const eq = nplExactEquals('message', val);
    expect(eq).toBe('message=/[\\r\\n]/');
    expect(new RegExp('[\\r\\n]').test(val)).toBe(true);
    expect(nplExactNotEquals('message', val)).toBeNull();
  });

  it('measures the 1024-byte regex cap in UTF-8 bytes, not UTF-16 code units (Cyrillic / multibyte)', () => {
    // 28 repeats of a 29-char Cyrillic+quotes chunk -> ~822 JS chars, >1024 UTF-8 bytes.
    const cyr = `Привет "мир" it's `.repeat(32);
    const pattern = `^${nplExactRegexBody(cyr)}$`;
    expect(pattern.length).toBeLessThanOrEqual(1024);
    expect(new TextEncoder().encode(pattern).length).toBeGreaterThan(1024);

    // Must NOT emit a regex that ClickHouse validate_regex_pattern would reject.
    const eq = nplExactEquals('message', cyr);
    expect(eq).not.toContain('=/^');
    expect(canNplExactExclude(cyr)).toBe(false);
    expect(nplExactNotEquals('message', cyr)).toBeNull();
  });
});

describe('nplExactNotEquals', () => {
  it.each([
    ['*', 'f NOT IN ("*")'],
    ['a?b', 'f NOT IN ("a?b")'],
    ['plain', 'f!="plain"'],
    ['cmd /c "whoami"', `f!='cmd /c "whoami"'`],
    ['cmd /c "dir *"', `f NOT IN ('cmd /c "dir *"')`],
  ])('%s', (value, expected) => {
    expect(nplExactNotEquals('f', value)).toBe(expected);
  });

  it('emits negated anchored regex for mixed quotes and newlines within 1024 UTF-8 bytes', () => {
    const val = `it's "here"\nnow`;
    expect(canNplExactExclude(val)).toBe(true);
    const emitted = nplExactNotEquals('msg', val);
    expect(emitted).toBe(`msg!=/^${nplExactRegexBody(val)}$/`);
  });

  it('returns null instead of an approximate NOT (...) when a multiline/mixed-quote value exceeds 1024 UTF-8 bytes', () => {
    const val = `start "a" 'b'\n${'z'.repeat(1100)}\nend`;
    expect(canNplExactExclude(val)).toBe(false);
    expect(nplExactNotEquals('msg', val)).toBeNull();
  });

  it('still emits exact != / NOT IN for >1024-byte single-line values without mixed quotes', () => {
    const longCmd = `powershell.exe -EncodedCommand ${'A'.repeat(2000)} "arg"`;
    expect(canNplExactExclude(longCmd)).toBe(true);
    expect(nplExactNotEquals('process.cmd_line', longCmd)).toBe(`process.cmd_line!='${longCmd}'`);

    const longWild = `${'B'.repeat(2000)}*`;
    expect(canNplExactExclude(longWild)).toBe(true);
    expect(nplExactNotEquals('process.cmd_line', longWild)).toBe(`process.cmd_line NOT IN ("${longWild}")`);
  });
});

// SPDX-License-Identifier: AGPL-3.0-or-later

// `//` opens an nPL line comment only at a line start or after whitespace and
// never inside quotes, so an unquoted URL keeps its pipeline; the highlighter
// follows the same rule and tokenizes single-quoted strings.

import { describe, expect, it } from 'vitest';
import { lineCommentStart, parseNplFlow } from './npl-flow-parser';
import { tokenizeQuery } from './syntax-highlight';

describe('lineCommentStart', () => {
  it.each([
    ['// whole line', 0],
    ['src=a // trailing', 6],
    ['url=https://foo | stats count', -1],
    ['msg="a // b" | head 1', -1],
    ["msg='a // b' // real", 13],
    ['x=1\t// tab', 4],
  ])('%s → %i', (line, idx) => {
    expect(lineCommentStart(line)).toBe(idx);
  });
});

describe('parseNplFlow keeps unquoted URLs', () => {
  it('does not truncate at https://', () => {
    const { stages } = parseNplFlow('http_request.url.url_string=https://evil.example/a | stats count by src_endpoint.ip');
    expect(stages.map((s) => s.command)).toEqual(['source', 'stats']);
    expect(stages[0].rawText).toBe('http_request.url.url_string=https://evil.example/a');
  });
  it('still strips real comments', () => {
    const { stages } = parseNplFlow('src=a // why\n| head 5');
    expect(stages.map((s) => s.rawText)).toEqual(['src=a', 'head 5']);
  });
});

describe('tokenizeQuery', () => {
  const comments = (q: string) => tokenizeQuery(q).filter((t) => t.type === 'comment').map((t) => t.value);
  const strings = (q: string) => tokenizeQuery(q).filter((t) => t.type === 'string').map((t) => t.value);

  it('does not treat a URL // as a comment', () => {
    const q = 'url=https://foo.example/x | stats count';
    expect(comments(q)).toEqual([]);
    expect(tokenizeQuery(q).map((t) => t.value).join('')).toBe(q);
    expect(tokenizeQuery(q).some((t) => t.type === 'function' && t.value === 'stats')).toBe(true);
  });
  it('still highlights leading and trailing comments', () => {
    expect(comments('// note\nsrc=a // tail')).toEqual(['// note', '// tail']);
  });
  it('tokenizes single-quoted strings', () => {
    expect(strings(`msg='a b' OR msg="c"`)).toEqual([`'a b'`, '"c"']);
  });
});

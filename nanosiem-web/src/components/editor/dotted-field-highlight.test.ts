// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * NAN-3383: dotted field paths (`metadata.log_source`) highlight as ONE field
 * token in every nPL highlighter — the search-bar / query editor StreamLanguage,
 * the detection-rule StreamLanguage, and the static code-block tokenizer —
 * while dotted values (IPs, domains) stay non-fields.
 */
import { describe, expect, it } from 'vitest';
import { StringStream } from '@codemirror/language';
import { queryLanguageDefinition } from './query-language';
import { detectionLanguageDefinition } from './detection-language';
import { tokenizeQuery } from '@/lib/syntax-highlight';

type Pair = [string, string | null];
type StreamDef<S> = { startState: () => S; token: (stream: StringStream, state: S) => string | null };

function tokenizeStream<S>(def: StreamDef<S>, line: string): Pair[] {
  const state = def.startState();
  const out: Pair[] = [];
  const stream = new StringStream(line, 2, 2);
  while (!stream.eol()) {
    const style = def.token(stream, state);
    const text = stream.current();
    if (text.trim()) out.push([text, style]);
    stream.start = stream.pos;
  }
  return out;
}

function tokenizeStatic(line: string): Pair[] {
  return tokenizeQuery(line)
    .filter((t) => t.value.trim())
    .map((t) => [t.value, t.type]);
}

const highlighters: Array<{ name: string; field: string; tokenize: (line: string) => Pair[] }> = [
  { name: 'search bar (query-language)', field: 'special(propertyName)', tokenize: (l) => tokenizeStream(queryLanguageDefinition, l) },
  { name: 'rule editor (detection-language)', field: 'special(propertyName)', tokenize: (l) => tokenizeStream(detectionLanguageDefinition, l) },
  { name: 'static code blocks (syntax-highlight)', field: 'udm-field', tokenize: tokenizeStatic },
];

describe('rule editor (detection-language) multi-line', () => {
  it('leaves YAML frontmatter alone and highlights dotted paths in the query body', () => {
    const def = detectionLanguageDefinition;
    const state = def.startState();
    const out: Pair[] = [];
    for (const line of ['---', 'title: evil.example.com', '---', 'metadata.log_source="x"', '| stats count by actor.user.name']) {
      const stream = new StringStream(line, 2, 2);
      while (!stream.eol()) {
        const style = def.token(stream, state);
        if (stream.current().trim()) out.push([stream.current(), style]);
        stream.start = stream.pos;
      }
    }
    expect(out.filter(([, s]) => s === 'special(propertyName)').map(([t]) => t)).toEqual([
      'metadata.log_source',
      'actor.user.name',
    ]);
  });

  it('highlights YAML block-scalar descriptions cleanly as strings without keyword confetti', () => {
    const def = detectionLanguageDefinition;
    const state = def.startState();
    const lines = [
      '---',
      'title: agent_auth_burst',
      'description: |-',
      '  High burst of 200 responses from low prevalence IP.',
      '',
      '  Agent detection written by hunt Auth Hunt. Live only: it never alerts.',
      'author: "hunt:auth"',
      'severity: high',
      '---',
      'metadata.log_source="edge"',
    ];
    const perLine: Pair[][] = [];
    for (const line of lines) {
      const stream = new StringStream(line, 2, 2);
      const tokens: Pair[] = [];
      while (!stream.eol()) {
        const style = def.token(stream, state);
        if (stream.current().trim()) tokens.push([stream.current(), style]);
        stream.start = stream.pos;
      }
      perLine.push(tokens);
    }
    // Header line: `description:` propertyName, `|-` meta
    expect(perLine[2]).toEqual([
      ['description:', 'propertyName'],
      ['|-', 'meta'],
    ]);
    // Indented prose lines are uniform `'string'` tokens (no random atom/number highlights)
    expect(perLine[3]).toEqual([['  High burst of 200 responses from low prevalence IP.', 'string']]);
    expect(perLine[4]).toEqual([]);
    expect(perLine[5]).toEqual([['  Agent detection written by hunt Auth Hunt. Live only: it never alerts.', 'string']]);
    // Following top-level keys resume normal YAML tokenization
    expect(perLine[6]).toEqual([
      ['author:', 'propertyName'],
      ['"hunt:auth"', 'string'],
    ]);
    expect(perLine[7]).toEqual([
      ['severity:', 'propertyName'],
      ['high', 'atom'],
    ]);
    // Query body still highlights OCSF dotted fields
    expect(perLine[9][0]).toEqual(['metadata.log_source', 'special(propertyName)']);
  });

  it('handles trailing spaces on --- delimiters and requires space before # on block scalar headers', () => {
    const def = detectionLanguageDefinition;
    const state = def.startState();
    const lines = [
      '---   ',
      'description: |- # 9 lines comment',
      '  Indented body',
      'author: |-#not-a-header',
      '---  ',
      'metadata.log_source="edge"',
    ];
    const perLine: Pair[][] = [];
    for (const line of lines) {
      const stream = new StringStream(line, 2, 2);
      const tokens: Pair[] = [];
      while (!stream.eol()) {
        const style = def.token(stream, state);
        if (stream.current().trim()) tokens.push([stream.current(), style]);
        stream.start = stream.pos;
      }
      perLine.push(tokens);
    }
    expect(perLine[0]).toEqual([['---   ', 'meta']]);
    expect(perLine[1][0]).toEqual(['description:', 'propertyName']);
    expect(perLine[1][1]).toEqual(['|-', 'meta']);
    expect(perLine[2]).toEqual([['  Indented body', 'string']]);
    // `|-#not-a-header` lacks whitespace before `#`, so it must NOT be treated as a block header.
    expect(perLine[3].some(([, s]) => s === 'meta')).toBe(false);
    expect(perLine[4]).toEqual([['---  ', 'meta']]);
    expect(perLine[5][0]).toEqual(['metadata.log_source', 'special(propertyName)']);
  });
});

describe.each(highlighters)('$name', ({ field, tokenize }) => {
  const fieldTokens = (line: string) => tokenize(line).filter(([, s]) => s === field).map(([t]) => t);

  it('tokenizes metadata.log_source="x" as one field token', () => {
    expect(tokenize('metadata.log_source="x"')[0]).toEqual(['metadata.log_source', field]);
    expect(fieldTokens('metadata.log_source="conduit_proxy"')).toEqual(['metadata.log_source']);
  });

  it('covers multi-segment paths and != comparisons', () => {
    expect(fieldTokens('a.b.c="x"')).toEqual(['a.b.c']);
    expect(fieldTokens('a.b!=1')).toEqual(['a.b']);
    expect(fieldTokens('a.b != 1')).toEqual(['a.b']);
  });

  it('covers dotted paths inside pipe commands', () => {
    expect(fieldTokens('* | where a.b > 1')).toEqual(['a.b']);
    expect(fieldTokens('* | stats count by a.b')).toEqual(['a.b']);
    expect(fieldTokens('* | table a.b, c')).toContain('a.b');
    expect(fieldTokens('* | eval x=a.b')).toContain('a.b');
  });

  it('does not classify dotted values as fields', () => {
    // IP after = — first token is the (plain) field, the IP is never a field
    expect(fieldTokens('src_ip=10.0.0.1')).toEqual(['src_ip']);
    // quoted domain
    expect(fieldTokens('dest_host="evil.example.com"')).toEqual(['dest_host']);
    // bare domain after =
    expect(fieldTokens('dest_host=evil.example.com')).toEqual(['dest_host']);
    expect(tokenize('dest_host=evil.example.com').map(([t]) => t)).toContain('evil.example.com');
    // bare free-text domain keyword
    expect(fieldTokens('evil.example.com')).toEqual([]);
  });
});

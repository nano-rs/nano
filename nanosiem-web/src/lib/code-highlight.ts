// SPDX-License-Identifier: AGPL-3.0-or-later

import type { CSSProperties } from 'react';
import { jsonLanguage } from '@codemirror/lang-json';
import { StandardSQL } from '@codemirror/lang-sql';
import { highlightTree, tagHighlighter, tags } from '@lezer/highlight';
import type { Parser } from '@lezer/common';
import { tokenizeQuery, type Token as QueryToken } from '@/lib/syntax-highlight';

export type CodeBlockLanguage = 'json' | 'yaml' | 'sql' | 'npl' | 'vrl' | 'markdown' | 'text';

export type CodeTokenKind =
  | 'text'
  | 'property'
  | 'string'
  | 'number'
  | 'boolean'
  | 'null'
  | 'keyword'
  | 'function'
  | 'eval-function'
  | 'comment'
  | 'operator'
  | 'pipe'
  | 'arithmetic'
  | 'punctuation'
  | 'regex'
  | 'wildcard'
  | 'field'
  | 'udm-field';

export interface CodeToken {
  kind: CodeTokenKind;
  value: string;
}

const MAX_HIGHLIGHT_CHARS = 200_000;

export const CODE_TOKEN_STYLES: Record<Exclude<CodeTokenKind, 'text'>, CSSProperties> = {
  property: { color: 'var(--syntax-field)', fontWeight: 500 },
  string: { color: 'var(--syntax-string)' },
  number: { color: 'var(--syntax-number)' },
  boolean: { color: 'var(--syntax-boolean, var(--syntax-number))', fontWeight: 600 },
  null: { color: 'var(--syntax-keyword)' },
  keyword: { color: 'var(--syntax-keyword)', fontWeight: 600 },
  function: { color: 'var(--syntax-function)', fontWeight: 500 },
  'eval-function': { color: 'var(--syntax-eval-function)', fontWeight: 500 },
  comment: { color: 'var(--syntax-comment)', fontStyle: 'italic' },
  operator: { color: 'var(--syntax-operator)' },
  pipe: { color: 'var(--syntax-pipe)', fontWeight: 700 },
  arithmetic: { color: 'var(--syntax-arithmetic)' },
  punctuation: { color: 'var(--muted-foreground)' },
  regex: { color: 'var(--syntax-regex)', fontWeight: 500 },
  wildcard: { color: 'var(--syntax-wildcard)', fontWeight: 500 },
  field: { color: 'var(--syntax-field)', fontWeight: 500 },
  'udm-field': { color: 'var(--syntax-udm-field)', fontWeight: 600 },
};

const LEZER_HIGHLIGHTER = tagHighlighter([
  { tag: [tags.comment, tags.lineComment, tags.blockComment], class: 'comment' },
  { tag: [tags.propertyName, tags.definition(tags.propertyName), tags.labelName], class: 'property' },
  { tag: [tags.special(tags.propertyName)], class: 'udm-field' },
  { tag: [tags.string, tags.character], class: 'string' },
  { tag: [tags.special(tags.string)], class: 'wildcard' },
  { tag: [tags.regexp, tags.escape], class: 'regex' },
  { tag: [tags.number, tags.integer, tags.float], class: 'number' },
  { tag: tags.bool, class: 'boolean' },
  { tag: tags.null, class: 'null' },
  { tag: [tags.keyword, tags.modifier], class: 'keyword' },
  { tag: [tags.operatorKeyword, tags.logicOperator, tags.compareOperator, tags.operator], class: 'operator' },
  { tag: tags.arithmeticOperator, class: 'arithmetic' },
  { tag: tags.separator, class: 'pipe' },
  { tag: [tags.function(tags.variableName), tags.standard(tags.variableName), tags.typeName, tags.className, tags.atom], class: 'function' },
  { tag: tags.punctuation, class: 'punctuation' },
]);

function pushToken(out: CodeToken[], kind: CodeTokenKind, value: string): void {
  if (!value) return;
  const last = out[out.length - 1];
  if (last && last.kind === kind) {
    last.value += value;
    return;
  }
  out.push({ kind, value });
}

function tokenizeWithLezer(code: string, parser: Parser): CodeToken[] {
  const tokens: CodeToken[] = [];
  const tree = parser.parse(code);
  let pos = 0;

  highlightTree(tree, LEZER_HIGHLIGHTER, (from, to, classes) => {
    if (from > pos) {
      pushToken(tokens, 'text', code.slice(pos, from));
    }
    const kind = (classes.split(' ')[0] || 'text') as CodeTokenKind;
    pushToken(tokens, kind in CODE_TOKEN_STYLES ? kind : 'text', code.slice(from, to));
    pos = to;
  });

  if (pos < code.length) {
    pushToken(tokens, 'text', code.slice(pos));
  }
  return tokens;
}

const TEMPLATE_RE = /^\{\{[^{}]+\}\}/;

function tokenizeQuotedValue(
  line: string,
  start: number,
  quote: '"' | "'",
  out: CodeToken[],
): number {
  let i = start + 1;
  let segStart = start;

  while (i < line.length) {
    if (quote === '"' && line[i] === '\\' && i + 1 < line.length) {
      i += 2;
      continue;
    }
    if (line[i] === '{') {
      const tpl = line.slice(i).match(TEMPLATE_RE);
      if (tpl) {
        if (i > segStart) pushToken(out, 'string', line.slice(segStart, i));
        pushToken(out, 'wildcard', tpl[0]);
        i += tpl[0].length;
        segStart = i;
        continue;
      }
    }
    if (line[i] === quote) {
      if (quote === "'" && line[i + 1] === "'") {
        i += 2;
        continue;
      }
      i += 1;
      pushToken(out, 'string', line.slice(segStart, i));
      return i;
    }
    i += 1;
  }

  pushToken(out, 'string', line.slice(segStart, i));
  return i;
}

function tokenizeYamlLine(line: string, out: CodeToken[]): void {
  if (!line) return;

  const trimmedStart = line.trimStart();
  if (/^(?:---|\.\.\.)(?:\s|$)/.test(trimmedStart)) {
    pushToken(out, 'comment', line);
    return;
  }

  let i = 0;
  let afterColon = false;

  const indentMatch = line.match(/^[ \t]+/);
  if (indentMatch) {
    pushToken(out, 'text', indentMatch[0]);
    i += indentMatch[0].length;
  }

  if (line[i] === '#') {
    pushToken(out, 'comment', line.slice(i));
    return;
  }

  if (line[i] === '-' && (i + 1 === line.length || line[i + 1] === ' ' || line[i + 1] === '\t')) {
    pushToken(out, 'operator', '-');
    i += 1;
    const ws = line.slice(i).match(/^[ \t]+/);
    if (ws) {
      pushToken(out, 'text', ws[0]);
      i += ws[0].length;
    }
  }

  while (i < line.length) {
    const rest = line.slice(i);

    const ws = rest.match(/^[ \t]+/);
    if (ws) {
      pushToken(out, 'text', ws[0]);
      i += ws[0].length;
      continue;
    }

    if (rest[0] === '#' && (i === 0 || /\s/.test(line[i - 1]))) {
      pushToken(out, 'comment', rest);
      return;
    }

    if (!afterColon) {
      const bareKey = rest.match(/^([A-Za-z_][A-Za-z0-9_.-]*)(?=\s*:(?:\s|$))/);
      if (bareKey) {
        pushToken(out, 'property', bareKey[1]);
        i += bareKey[1].length;
        continue;
      }
      const quotedKey = rest.match(/^("(?:[^"\\]|\\.)*"|'(?:[^']|'')*')(?=\s*:(?:\s|$))/);
      if (quotedKey) {
        pushToken(out, 'property', quotedKey[1]);
        i += quotedKey[1].length;
        continue;
      }
    }

    if (rest[0] === ':' && (rest.length === 1 || /\s/.test(rest[1]))) {
      pushToken(out, 'punctuation', ':');
      afterColon = true;
      i += 1;
      continue;
    }

    const tpl = rest.match(TEMPLATE_RE);
    if (tpl) {
      pushToken(out, 'wildcard', tpl[0]);
      i += tpl[0].length;
      continue;
    }

    if (rest[0] === '"' || rest[0] === "'") {
      i = tokenizeQuotedValue(line, i, rest[0], out);
      continue;
    }

    if (afterColon) {
      const blockScalar = rest.match(/^[|>][+-]?(?=\s*(?:#|$))/);
      if (blockScalar) {
        pushToken(out, 'operator', blockScalar[0]);
        i += blockScalar[0].length;
        continue;
      }
    }

    if (/^[[\]{},]/.test(rest[0])) {
      pushToken(out, 'punctuation', rest[0]);
      i += 1;
      continue;
    }

    const boolMatch = rest.match(/^(?:true|false)(?=[\s,[\]{}#]|$)/);
    if (boolMatch) {
      pushToken(out, 'boolean', boolMatch[0]);
      i += boolMatch[0].length;
      continue;
    }

    const nullMatch = rest.match(/^(?:null|~)(?=[\s,[\]{}#]|$)/);
    if (nullMatch) {
      pushToken(out, 'null', nullMatch[0]);
      i += nullMatch[0].length;
      continue;
    }

    const numMatch = rest.match(/^-?\d+(?:\.\d+)?(?=[\s,[\]{}#]|$)/);
    if (numMatch) {
      pushToken(out, 'number', numMatch[0]);
      i += numMatch[0].length;
      continue;
    }

    const scalar = rest.match(/^[^\s,[\]{}#"']+/);
    if (scalar) {
      const value = scalar[0];
      const tplIdx = value.indexOf('{{');
      if (tplIdx > 0) {
        pushToken(out, afterColon ? 'string' : 'text', value.slice(0, tplIdx));
        i += tplIdx;
        continue;
      }
      pushToken(out, afterColon ? 'string' : 'text', value);
      i += value.length;
      continue;
    }

    pushToken(out, 'text', rest[0]);
    i += 1;
  }
}

function tokenizeYaml(code: string): CodeToken[] {
  const tokens: CodeToken[] = [];
  const lines = code.split('\n');
  for (let idx = 0; idx < lines.length; idx += 1) {
    tokenizeYamlLine(lines[idx], tokens);
    if (idx < lines.length - 1) {
      pushToken(tokens, 'text', '\n');
    }
  }
  return tokens;
}

function mapQueryToken(token: QueryToken): CodeTokenKind {
  switch (token.type) {
    case 'comment':
      return 'comment';
    case 'string':
      return 'string';
    case 'regex':
    case 'regex-content':
      return 'regex';
    case 'regex-delim':
      return 'operator';
    case 'wildcard':
      return 'wildcard';
    case 'keyword':
      return 'keyword';
    case 'function':
      return 'function';
    case 'eval-function':
      return 'eval-function';
    case 'udm-field':
      return 'udm-field';
    case 'field':
    case 'param':
      return 'field';
    case 'operator':
      return token.value === '|' ? 'pipe' : 'operator';
    case 'arithmetic':
      return 'arithmetic';
    case 'number':
    case 'time-window':
      return 'number';
    case 'boolean':
      return 'boolean';
    default:
      return 'text';
  }
}

function tokenizeNpl(code: string): CodeToken[] {
  const tokens: CodeToken[] = [];
  for (const token of tokenizeQuery(code)) {
    pushToken(tokens, mapQueryToken(token), token.value);
  }
  return tokens;
}

function tokenizeVrl(code: string): CodeToken[] {
  const tokens: CodeToken[] = [];
  let i = 0;

  while (i < code.length) {
    const rest = code.slice(i);

    const ws = rest.match(/^[ \t\r\n]+/);
    if (ws) {
      pushToken(tokens, 'text', ws[0]);
      i += ws[0].length;
      continue;
    }

    if (rest[0] === '#') {
      const nl = rest.indexOf('\n');
      const comment = nl === -1 ? rest : rest.slice(0, nl);
      pushToken(tokens, 'comment', comment);
      i += comment.length;
      continue;
    }

    const prefixed = rest.match(/^([rst])'(?:[^'\\]|\\.)*'/);
    if (prefixed) {
      const kind: CodeTokenKind =
        prefixed[1] === 'r' ? 'regex' : prefixed[1] === 't' ? 'wildcard' : 'string';
      pushToken(tokens, kind, prefixed[0]);
      i += prefixed[0].length;
      continue;
    }

    const dblStr = rest.match(/^"(?:[^"\\]|\\.)*"/);
    if (dblStr) {
      pushToken(tokens, 'string', dblStr[0]);
      i += dblStr[0].length;
      continue;
    }

    const metaPath = rest.match(/^%[A-Za-z_]\w*/);
    if (metaPath) {
      pushToken(tokens, 'udm-field', metaPath[0]);
      i += metaPath[0].length;
      continue;
    }

    const fieldPath = rest.match(/^\.(?:[A-Za-z_@][\w@]*|"(?:[^"\\]|\\.)*")/);
    if (fieldPath) {
      pushToken(tokens, 'field', fieldPath[0]);
      i += fieldPath[0].length;
      continue;
    }

    const numMatch = rest.match(/^\d[\d_]*(?:\.\d[\d_]*)?(?:[eE][+-]?\d+)?/);
    if (numMatch) {
      pushToken(tokens, 'number', numMatch[0]);
      i += numMatch[0].length;
      continue;
    }

    const ident = rest.match(/^[A-Za-z_]\w*/);
    if (ident) {
      const word = ident[0];
      const afterWord = rest.slice(word.length);
      if (word === 'if' || word === 'else' || word === 'abort' || word === 'return') {
        pushToken(tokens, 'keyword', word);
        i += word.length;
      } else if (word === 'true' || word === 'false') {
        pushToken(tokens, 'boolean', word);
        i += word.length;
      } else if (word === 'null') {
        pushToken(tokens, 'null', word);
        i += word.length;
      } else if (/^!?(?=\s*\()/.test(afterWord)) {
        const bang = afterWord.startsWith('!') ? '!' : '';
        pushToken(tokens, 'function', word + bang);
        i += word.length + bang.length;
      } else {
        pushToken(tokens, 'text', word);
        i += word.length;
      }
      continue;
    }

    const op = rest.match(/^(?:\?\?|&&|\|\||==|!=|>=|<=|\|=|[=><+\-*/%!|])/);
    if (op) {
      pushToken(tokens, 'operator', op[0]);
      i += op[0].length;
      continue;
    }

    if (/^[{}()[\],;:.]/.test(rest[0])) {
      pushToken(tokens, 'punctuation', rest[0]);
      i += 1;
      continue;
    }

    pushToken(tokens, 'text', rest[0]);
    i += 1;
  }

  return tokens;
}

function fencedCodeLanguage(tag: string): CodeBlockLanguage {
  const lower = tag.trim().toLowerCase();
  if (lower === 'yaml' || lower === 'yml') return 'yaml';
  if (lower === 'json' || lower === 'ndjson') return 'json';
  if (lower === 'vrl') return 'vrl';
  if (lower === 'npl') return 'npl';
  if (lower === 'sql') return 'sql';
  return 'text';
}

function tokenizeMarkdown(code: string): CodeToken[] {
  const tokens: CodeToken[] = [];
  const lines = code.split('\n');
  let fenceLang: CodeBlockLanguage | null = null;
  let fenceLines: string[] = [];

  for (let idx = 0; idx < lines.length; idx += 1) {
    const line = lines[idx];
    const nl = idx < lines.length - 1 ? '\n' : '';

    if (fenceLang !== null) {
      if (/^\s*```/.test(line)) {
        if (fenceLines.length > 0) {
          const inner = fenceLines.join('\n') + '\n';
          for (const t of tokenizeCode(inner, fenceLang)) {
            pushToken(tokens, t.kind, t.value);
          }
          fenceLines = [];
        }
        pushToken(tokens, 'punctuation', line + nl);
        fenceLang = null;
      } else {
        fenceLines.push(line);
      }
      continue;
    }

    const openMatch = /^\s*```([\w-]*)(?:\s+[^`]*)?\s*$/.exec(line);
    if (openMatch) {
      fenceLang = fencedCodeLanguage(openMatch[1] ?? '');
      fenceLines = [];
      pushToken(tokens, 'punctuation', line + nl);
      continue;
    }

    if (/^\s{0,3}#{1,6}\s/.test(line)) {
      pushToken(tokens, 'keyword', line + nl);
      continue;
    }

    // Highlight inline `code` spans while preserving exact text.
    let pos = 0;
    const inlineRe = /`[^`]+`/g;
    let m: RegExpExecArray | null;
    while ((m = inlineRe.exec(line)) !== null) {
      if (m.index > pos) pushToken(tokens, 'text', line.slice(pos, m.index));
      pushToken(tokens, 'string', m[0]);
      pos = m.index + m[0].length;
    }
    if (pos < line.length) pushToken(tokens, 'text', line.slice(pos));
    if (nl) pushToken(tokens, 'text', nl);
  }

  if (fenceLang !== null && fenceLines.length > 0) {
    for (const t of tokenizeCode(fenceLines.join('\n'), fenceLang)) {
      pushToken(tokens, t.kind, t.value);
    }
  }
  return tokens;
}

/** Synchronously tokenize source text for React `<CodeBlock>` rendering. */
export function tokenizeCode(code: string, language: CodeBlockLanguage): CodeToken[] {
  if (!code || language === 'text' || code.length > MAX_HIGHLIGHT_CHARS) {
    return code ? [{ kind: 'text', value: code }] : [];
  }
  switch (language) {
    case 'json':
      return tokenizeWithLezer(code, jsonLanguage.parser);
    case 'sql':
      return tokenizeWithLezer(code, StandardSQL.language.parser);
    case 'yaml':
      return tokenizeYaml(code);
    case 'npl':
      return tokenizeNpl(code);
    case 'vrl':
      return tokenizeVrl(code);
    case 'markdown':
      return tokenizeMarkdown(code);
    default:
      return [{ kind: 'text', value: code }];
  }
}

/** Safely serialize an unknown value to pretty-printed JSON. */
export function safeFormatJson(value: unknown): string {
  if (value === undefined) return '';
  try {
    const out = JSON.stringify(value, null, 2);
    return out ?? '';
  } catch {
    return String(value);
  }
}

/** Detect whether a raw string is valid JSON or header/YAML-like key-value text. */
export function detectCodeLanguage(text: string): CodeBlockLanguage {
  const trimmed = text.trim();
  if (!trimmed) return 'text';
  if (
    (trimmed.startsWith('{') && trimmed.endsWith('}')) ||
    (trimmed.startsWith('[') && trimmed.endsWith(']'))
  ) {
    try {
      JSON.parse(trimmed);
      return 'json';
    } catch {
      // Fall through to non-JSON detection.
    }
  }
  if (/^[A-Za-z_][A-Za-z0-9_.-]*:\s/m.test(trimmed)) {
    return 'yaml';
  }
  return 'text';
}

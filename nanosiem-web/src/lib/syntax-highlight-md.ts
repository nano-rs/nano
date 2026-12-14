// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Syntax highlighting for code blocks in the Markdown component.
 * Extracted from the old render-markdown.ts — preserves VRL, SQL, nPL, and generic highlighting.
 */

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

/** Highlight code for a given language, returning an HTML string */
export function highlightCode(code: string, lang: string): string {
  const l = lang.toLowerCase();
  if (l === 'vrl' || l === 'sql' || l === 'npl' || l === 'search') {
    return highlightSinglePass(code, l);
  }
  return highlightSinglePass(code, 'generic');
}

const VRL_KEYWORDS = new Set(['if', 'else', 'for', 'abort', 'null', 'true', 'false', 'err', 'ok']);
const SQL_KEYWORDS = new Set([
  'select', 'from', 'where', 'and', 'or', 'not', 'in', 'like', 'join',
  'left', 'right', 'inner', 'outer', 'on', 'as', 'group', 'by', 'order',
  'having', 'limit', 'offset', 'insert', 'update', 'delete', 'create',
  'table', 'index', 'into', 'values', 'set', 'null', 'is', 'between',
  'union', 'all', 'distinct', 'count', 'sum', 'avg', 'min', 'max',
  'case', 'when', 'then', 'else', 'end', 'with', 'prewhere',
]);
const NPL_KEYWORDS = new Set([
  'stats', 'where', 'sort', 'head', 'tail', 'table', 'timechart',
  'eval', 'rename', 'dedup', 'top', 'rare', 'count', 'by', 'as',
  'span', 'and', 'or', 'not',
]);

// Carbon-19 P2-5: single-pass tokenizer over RAW code that escapes every emitted token
// individually — prevents prior regex passes from corrupting `&#039;`/`&quot;`, URLs (`//`),
// or inserted `<span class="text-green-600">` tags.
function highlightSinglePass(rawCode: string, lang: string): string {
  const tokenRe =
    lang === 'vrl'
      ? /("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\/\/.*$|\b[a-z_]+!(?=\()|\.[A-Za-z_][A-Za-z0-9_.]*|\b\d+(?:\.\d+)?\b|\b[A-Za-z_][A-Za-z0-9_]*\b)/g
      : lang === 'npl' || lang === 'search'
        ? /("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\/\/.*$|\||\b\d+(?:\.\d+)?\b|\b[A-Za-z_][A-Za-z0-9_]*\b)/g
        : /("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\/\/.*$|\b\d+(?:\.\d+)?\b|\b[A-Za-z_][A-Za-z0-9_]*\b)/g;

  return rawCode
    .split('\n')
    .map(line => {
      if (/^\s*(#|\/\/)/.test(line)) {
        return `<span class="text-muted-foreground italic">${escapeHtml(line)}</span>`;
      }
      let out = '';
      let lastIndex = 0;
      tokenRe.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = tokenRe.exec(line)) !== null) {
        if (m.index > lastIndex) {
          out += escapeHtml(line.slice(lastIndex, m.index));
        }
        const tok = m[0];
        const esc = escapeHtml(tok);
        if (tok.startsWith('//')) {
          out += `<span class="text-muted-foreground italic">${esc}</span>`;
        } else if (tok.startsWith('"') || tok.startsWith("'")) {
          out += `<span class="text-green-600 dark:text-green-400">${esc}</span>`;
        } else if (tok === '|') {
          out += `<span class="text-purple-500 dark:text-purple-400 font-bold">|</span>`;
        } else if (lang === 'vrl' && tok.endsWith('!')) {
          out += `<span class="text-blue-600 dark:text-blue-400">${esc}</span>`;
        } else if (lang === 'vrl' && tok.startsWith('.')) {
          out += `<span class="text-cyan-600 dark:text-cyan-400">${esc}</span>`;
        } else if (/^\d/.test(tok)) {
          out += `<span class="text-amber-600 dark:text-amber-400">${esc}</span>`;
        } else if (
          (lang === 'vrl' && VRL_KEYWORDS.has(tok)) ||
          (lang === 'sql' && SQL_KEYWORDS.has(tok.toLowerCase())) ||
          ((lang === 'npl' || lang === 'search') &&
            (NPL_KEYWORDS.has(tok) || NPL_KEYWORDS.has(tok.toLowerCase())))
        ) {
          out += `<span class="text-blue-600 dark:text-blue-400 font-semibold">${esc}</span>`;
        } else {
          out += esc;
        }
        lastIndex = tokenRe.lastIndex;
      }
      if (lastIndex < line.length) {
        out += escapeHtml(line.slice(lastIndex));
      }
      return out;
    })
    .join('\n');
}

/** Check if a language tag represents a runnable query (nPL/search) */
export function isQueryLang(lang: string): boolean {
  const l = lang.toLowerCase();
  return l === 'npl' || l === 'search';
}

/** Format a language label for display */
export function langLabel(lang: string): string {
  const map: Record<string, string> = {
    vrl: 'VRL',
    sql: 'SQL',
    npl: 'nPL',
    search: 'nPL',
    json: 'JSON',
    yaml: 'YAML',
    bash: 'Bash',
    sh: 'Shell',
    rust: 'Rust',
    ts: 'TypeScript',
    typescript: 'TypeScript',
    js: 'JavaScript',
    javascript: 'JavaScript',
    python: 'Python',
    py: 'Python',
  };
  return map[lang.toLowerCase()] || lang.toUpperCase();
}

// SPDX-License-Identifier: AGPL-3.0-or-later

const COMMONMARK_PUNCT_ESCAPE = /\\([!"#$%&'()*+,\-./:;<=>?@[\\\]^_`{|}~])/g;

function isAsciiPunctuation(code: number): boolean {
  return (
    (code >= 0x21 && code <= 0x2f) ||
    (code >= 0x3a && code <= 0x40) ||
    (code >= 0x5b && code <= 0x60) ||
    (code >= 0x7b && code <= 0x7e)
  );
}

function stripMarkdownProse(segment: string): string {
  return segment
    .replace(/^[ \t]*#{1,6}[ \t]+/gm, '') // # headers -> text
    .replace(/^[ \t]*>[ \t]?/gm, '') // > blockquotes at line start
    .replace(/^[ \t]*---+[ \t]*$/gm, '') // horizontal rules
    .replace(/(?<!\\)!?\[([^[\]\n]+)\]\([^()\n]+\)/g, '$1') // [text](url) / ![alt](url) -> label
    .replace(/(?<!\\)\*\*((?:\\.|[^*\\\n])+)\*\*/g, '$1') // **bold** -> bold
    .replace(/(?<!\\)\*((?:\\.|[^*\\\n])+)\*/g, '$1') // *italic* -> italic
    .replace(/(^|[^\w\\])__((?:\\.|[^_\\\n])+)__(?=[^\w]|$)/g, '$1$2') // __bold__ (preserve intraword underscores)
    .replace(/(^|[^\w\\])_((?:\\.|[^_\\\n])+)_(?=[^\w]|$)/g, '$1$2') // _italic_ (preserve TypeIDs & snake_case)
    .replace(COMMONMARK_PUNCT_ESCAPE, '$1'); // unescape CommonMark ASCII punctuation escapes
}

/**
 * Strip markdown formatting to plain text for truncated/inline contexts —
 * list-row previews, chips, labels, titles — where rendering markdown would be
 * busy or impossible. Content surfaces should render markdown via
 * `@/components/ui/markdown` instead of stripping it.
 *
 * Uses a single-pass O(N) backtick-run scanner so code-span contents (including
 * underscores inside TypeIDs and field names, and Windows paths) are preserved
 * verbatim while escaped backticks (`\``) stay literal prose without ReDoS.
 */
export function stripMarkdown(text: string): string {
  const n = text.length;
  // Pass 1 (O(N)): index every maximal backtick run by its length so closing
  // runs can be matched in amortized O(1) without rescanning.
  const runsByLen = new Map<number, number[]>();
  for (let k = 0; k < n; ) {
    if (text.charCodeAt(k) === 0x60) {
      const start = k;
      while (k < n && text.charCodeAt(k) === 0x60) k++;
      const len = k - start;
      let list = runsByLen.get(len);
      if (!list) {
        list = [];
        runsByLen.set(len, list);
      }
      list.push(start);
    } else {
      k++;
    }
  }

  // Pass 2 (O(N)): walk prose and pair unescaped opening backtick runs with the
  // next maximal run of identical length. Backslash-escaped ASCII punctuation
  // (including `\``) stays in prose and never opens a code span.
  const nextIdxByLen = new Map<number, number>();
  let out = '';
  let proseStart = 0;
  let i = 0;

  while (i < n) {
    const ch = text.charCodeAt(i);
    if (ch === 0x5c && i + 1 < n && isAsciiPunctuation(text.charCodeAt(i + 1))) {
      i += 2;
      continue;
    }
    if (ch === 0x60) {
      let end = i;
      while (end < n && text.charCodeAt(end) === 0x60) end++;
      const len = end - i;
      const offsets = runsByLen.get(len);
      if (offsets) {
        let ptr = nextIdxByLen.get(len) ?? 0;
        while (ptr < offsets.length && offsets[ptr] < end) ptr++;
        nextIdxByLen.set(len, ptr);
        if (ptr < offsets.length) {
          const closeStart = offsets[ptr];
          if (i > proseStart) {
            out += stripMarkdownProse(text.slice(proseStart, i));
          }
          const inner = text.slice(end, closeStart);
          out +=
            inner.length >= 2 &&
            inner.startsWith(' ') &&
            inner.endsWith(' ') &&
            inner.trim().length > 0
              ? inner.slice(1, -1)
              : inner;
          i = closeStart + len;
          proseStart = i;
          continue;
        }
      }
      i = end;
      continue;
    }
    i++;
  }

  if (proseStart < n) {
    out += stripMarkdownProse(text.slice(proseStart));
  }
  return out.trim();
}

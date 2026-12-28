// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Dashboard variable substitution — NAN-1719 / NAN-6252, CONTRACT 5
 * (DSH3 / DSH4 / DSH20 / DSH21 / DSH51).
 *
 * ONE shared implementation used by the dashboard VIEW, the EDITOR preview, and
 * the panel Test modal so all three produce byte-identical queries across both
 * `piped` (nPL) and `sql` query modes.
 *
 * Semantics:
 *  - Only `$name` tokens whose `name` is in `definedNames` are substituted.
 *    Unknown `$tokens` and reserved SQL macros (`$__*`, e.g. `$__timeFilter`,
 *    `$__timeFrom`, `$__timeTo`) are left literal.
 *  - **nPL (`piped`) mode:**
 *    - Arbitrary quoted hunting literals (`"$RECYCLE.BIN"`, `"$PSHome"`, `"*$env*"`)
 *      are NEVER touched (DSH3).
 *    - Exact whole-quoted `"$var"` / `'$var'` IS substituted ONLY when `var` is in
 *      `definedNames`, preserving compatibility with legacy saved dashboards
 *      (e.g. `| where user.name="$user" OR actor.user.name="$user" OR "$user"="*"`)
 *      while keeping quoting injection-safe via `nplQuoted`.
 *    - Values are quoted/escaped via `nplQuoted` (backslashes doubled, double
 *      quotes & newlines stripped) — DSH4 / NAN-2184.
 *    - Relational comparisons (`>`, `<`, `>=`, `<=`) use a strict numeric
 *      allowlist (`^-?\d+(?:\.\d+)?$`); any non-numeric value is safely quoted
 *      via `nplQuoted` to prevent boolean/comment/field injection.
 *    - Empty / Any values (`""` or `"*"`) reduce cleanly through boolean logic
 *      (`AND`/`&&`/implicit-AND, `OR`/`||`, `NOT`, `(...)`, `| where`, `| search`,
 *      `IN (...)`, unparenthesized arithmetic comparisons) with De Morgan
 *      polarity under `NOT` so `NOT (a=1 OR b=$x)` preserves `NOT (a=1)`.
 *    - Whitespace is collapsed ONLY outside quoted regions (DSH20); quoted
 *      literals keep their exact spacing.
 *  - **SQL (`sql`) mode (dialect-aware):**
 *    - `duckdb` (`nano/spool`, `standard_conforming_strings = true`): inside
 *      `'...'`, ONLY `''` escapes a quote (backslashes are literal — never
 *      treated as escape chars and never doubled on substitution), double-quoted
 *      identifiers escape `""`, block comments nest, and `$tag$...$tag$` /
 *      `$$...$$` heredocs are skipped verbatim.
 *    - `clickhouse`: inside `'...'`, both `\x` and `''` escape; double-quoted
 *      (`"..."`) and backtick (`` `...` ``) identifiers honor backslash & doubled
 *      escapes; `$tag$...$tag$` / `$$...$$` heredocs are skipped verbatim;
 *      substituted values strip NUL, double `\`, then double `'`.
 */

import { nplQuoted } from '@/lib/npl-quote';

export type PanelQueryMode = 'piped' | 'sql';
export type SqlDialect = 'clickhouse' | 'duckdb';

const IDENT_START_RE = /[A-Za-z_]/;
const IDENT_CONT_RE = /[A-Za-z0-9_]/;
const NUMERIC_LITERAL_RE = /^-?\d+(?:\.\d+)?$/;
const MAX_SUBST_DEPTH = 64;

function isReservedSqlMacro(name: string): boolean {
  return name.startsWith('__');
}

function isAnyValue(value: string): boolean {
  const t = value.trim();
  return t === '' || t === '*';
}

function quoteEqualityValue(value: string): string {
  return nplQuoted(value);
}

/**
 * Format a relational RHS (`>`, `<`, `>=`, `<=`) using a strict numeric
 * allowlist; any non-numeric value (e.g. timestamps, strings, or injection
 * attempts like `1&&status_id=2` / `1/*`) is quoted via `nplQuoted`.
 */
function formatRelationalValue(value: string): string {
  const trimmed = value.trim();
  if (NUMERIC_LITERAL_RE.test(trimmed)) {
    return trimmed;
  }
  return quoteEqualityValue(value);
}

/**
 * Escape a value for safe interpolation inside a SQL single-quoted string
 * literal according to the target engine's string-literal rules:
 * - `duckdb`: `standard_conforming_strings = true` — strip NUL and double `'`
 *   ONLY (backslashes are literal and must NOT be doubled).
 * - `clickhouse`: strip NUL, double `\` first, then double `'`.
 */
export function escapeSqlVariableValue(
  value: string,
  dialect: SqlDialect = 'clickhouse',
): string {
  const clean = value.replace(/\0/g, '');
  if (dialect === 'duckdb') {
    return clean.replace(/'/g, "''");
  }
  return clean.replace(/\\/g, '\\\\').replace(/'/g, "''");
}

/**
 * Extract the sorted, deduplicated set of declared variable names referenced as
 * `$name` in `query` (including exact-quoted `"$name"` / `'$name'`).
 * Used by `VariableControls` to determine upstream chained dependencies.
 */
export function extractReferencedVariables(
  query: string,
  definedNames: Iterable<string>,
): string[] {
  if (!query) return [];
  const defined = definedNames instanceof Set ? definedNames : new Set(definedNames);
  if (defined.size === 0) return [];

  const found = new Set<string>();
  const re = /\$([A-Za-z_]\w*)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(query)) !== null) {
    const name = m[1];
    if (defined.has(name)) {
      found.add(name);
    }
  }
  return Array.from(found).sort();
}

// ============================================================================
// SQL-mode substitution (dialect-aware: ClickHouse vs DuckDB)
// ============================================================================

/**
 * Match a PostgreSQL/DuckDB/ClickHouse dollar-quoted heredoc delimiter
 * (`$$` or `$tag$`) starting at `start` ONLY if a matching closing delimiter
 * exists later in `query`. Returns the index immediately after the closing
 * delimiter, or `-1` if `start` does not open a closed dollar-quoted literal.
 */
function findDollarQuoteEnd(query: string, start: number): number {
  const n = query.length;
  if (start >= n || query[start] !== '$') return -1;
  let j = start + 1;
  if (j < n && IDENT_START_RE.test(query[j])) {
    j++;
    while (j < n && IDENT_CONT_RE.test(query[j])) j++;
  }
  if (j >= n || query[j] !== '$') return -1;
  const delim = query.slice(start, j + 1);
  const closeIdx = query.indexOf(delim, j + 1);
  if (closeIdx === -1) return -1;
  return closeIdx + delim.length;
}

/**
 * Substitute dashboard variables in a raw SQL panel query using the exact
 * lexing and escaping rules of `dialect` (`'clickhouse'` or `'duckdb'`).
 * Only names present in `definedNames` (and not reserved `$__*` macros) are
 * touched.
 */
export function substituteSqlVariables(
  query: string,
  values: Record<string, string>,
  definedNames: string[],
  dialect: SqlDialect = 'clickhouse',
): string {
  if (!query || definedNames.length === 0) return query;
  const defined = new Set(definedNames);
  const isClickHouse = dialect === 'clickhouse';

  let out = '';
  let i = 0;
  const n = query.length;

  while (i < n) {
    const ch = query[i];

    // SQL line comment: `-- ... \n`
    if (ch === '-' && i + 1 < n && query[i + 1] === '-') {
      const start = i;
      i += 2;
      while (i < n && query[i] !== '\n') i++;
      out += query.slice(start, i);
      continue;
    }

    // SQL block comment: nested in DuckDB/PostgreSQL, flat in ClickHouse
    if (ch === '/' && i + 1 < n && query[i + 1] === '*') {
      const start = i;
      i += 2;
      let depth = 1;
      while (i < n && depth > 0) {
        if (!isClickHouse && query[i] === '/' && i + 1 < n && query[i + 1] === '*') {
          depth++;
          i += 2;
          continue;
        }
        if (query[i] === '*' && i + 1 < n && query[i + 1] === '/') {
          depth--;
          i += 2;
          continue;
        }
        i++;
      }
      out += query.slice(start, i);
      continue;
    }

    // Dollar-quoted heredoc string (`$$...$$` or `$tag$...$tag$`): opaque verbatim
    if (ch === '$') {
      const heredocEnd = findDollarQuoteEnd(query, i);
      if (heredocEnd !== -1) {
        out += query.slice(i, heredocEnd);
        i = heredocEnd;
        continue;
      }
    }

    // Double-quoted SQL identifier (`"user.name"`)
    if (ch === '"') {
      const start = i;
      i++;
      while (i < n) {
        if (isClickHouse && query[i] === '\\' && i + 1 < n) {
          i += 2;
          continue;
        }
        if (query[i] === '"') {
          if (i + 1 < n && query[i + 1] === '"') {
            i += 2;
            continue;
          }
          i++;
          break;
        }
        i++;
      }
      out += query.slice(start, i);
      continue;
    }

    // ClickHouse backtick-quoted identifier (`` `user's_col` ``)
    if (isClickHouse && ch === '`') {
      const start = i;
      i++;
      while (i < n) {
        if (query[i] === '\\' && i + 1 < n) {
          i += 2;
          continue;
        }
        if (query[i] === '`') {
          if (i + 1 < n && query[i + 1] === '`') {
            i += 2;
            continue;
          }
          i++;
          break;
        }
        i++;
      }
      out += query.slice(start, i);
      continue;
    }

    // Single-quoted SQL string literal: `'...'` (plus DuckDB/PG `E'...'` escape strings)
    const isDuckDbEscapeString =
      !isClickHouse &&
      (ch === 'E' || ch === 'e') &&
      i + 1 < n &&
      query[i + 1] === "'" &&
      (i === 0 || !IDENT_CONT_RE.test(query[i - 1]));

    if (ch === "'" || isDuckDbEscapeString) {
      const backslashEscapes = isClickHouse || isDuckDbEscapeString;
      if (isDuckDbEscapeString) {
        out += `${ch}'`;
        i += 2;
      } else {
        out += "'";
        i++;
      }
      while (i < n) {
        const c = query[i];
        // ClickHouse `'...'` and DuckDB `E'...'` treat `\x` as an escape sequence;
        // DuckDB normal `'...'` has `standard_conforming_strings = true` so `\` is literal!
        if (backslashEscapes && c === '\\' && i + 1 < n) {
          out += query.slice(i, i + 2);
          i += 2;
          continue;
        }
        if (c === "'") {
          if (i + 1 < n && query[i + 1] === "'") {
            out += "''";
            i += 2;
            continue;
          }
          out += "'";
          i++;
          break;
        }
        if (c === '$' && i + 1 < n && IDENT_START_RE.test(query[i + 1])) {
          let end = i + 2;
          while (end < n && IDENT_CONT_RE.test(query[end])) end++;
          const name = query.slice(i + 1, end);
          if (defined.has(name) && !isReservedSqlMacro(name)) {
            out += escapeSqlVariableValue(
              values[name] ?? '',
              backslashEscapes ? 'clickhouse' : dialect,
            );
          } else {
            out += query.slice(i, end);
          }
          i = end;
          continue;
        }
        out += c;
        i++;
      }
      continue;
    }

    // Unquoted `$name` outside strings/identifiers/comments -> single-quoted literal
    if (ch === '$' && i + 1 < n && IDENT_START_RE.test(query[i + 1])) {
      let end = i + 2;
      while (end < n && IDENT_CONT_RE.test(query[end])) end++;
      const name = query.slice(i + 1, end);
      if (defined.has(name) && !isReservedSqlMacro(name)) {
        out += `'${escapeSqlVariableValue(values[name] ?? '', dialect)}'`;
      } else {
        out += query.slice(i, end);
      }
      i = end;
      continue;
    }

    out += ch;
    i++;
  }

  return out;
}

// ============================================================================
// nPL (piped) mode substitution with boolean-safe empty/Any reduction
// ============================================================================

/**
 * True when an nPL comment (`//` or `/*`) may start at `idx` — matching
 * `nanosiem-query/src/query/parser.rs`, comments only begin at start-of-input
 * or immediately after whitespace (never mid-token in `https://...` or `/var/log/*`).
 */
function isNplCommentBoundary(src: string, idx: number): boolean {
  return idx === 0 || /\s/.test(src[idx - 1]);
}

function readNplLineCommentEnd(src: string, start: number): number {
  let i = start + 2;
  while (i < src.length && src[i] !== '\n') i++;
  return i;
}

function readNplBlockCommentEnd(src: string, start: number): number {
  let i = start + 2;
  while (i + 1 < src.length && !(src[i] === '*' && src[i + 1] === '/')) i++;
  return i + 1 < src.length ? i + 2 : src.length;
}

function isRegexEndBoundary(src: string, closeSlashIdx: number): boolean {
  let j = closeSlashIdx + 1;
  while (j < src.length && /[imsxguy]/.test(src[j])) j++;
  if (j >= src.length) return true;
  const ch = src[j];
  return /\s/.test(ch) || ch === ')' || ch === ']' || ch === ',' || ch === '|' || ch === '&';
}

function hasClosingRegexSlash(src: string, slashIdx: number): boolean {
  for (let i = slashIdx + 1; i < src.length; i++) {
    const ch = src[i];
    if (ch === '\n' || ch === '\r') return false;
    if (ch === '\\') {
      i++;
      continue;
    }
    if (ch === '/') return isRegexEndBoundary(src, i);
  }
  return false;
}

function isRegexStart(src: string, slashIdx: number): boolean {
  if (slashIdx === 0 || slashIdx + 1 >= src.length) return false;
  const prev = src[slashIdx - 1];
  const next = src[slashIdx + 1];
  // Never confuse arithmetic division `a / b`, `//` line comment, or `/*` block comment with a regex literal.
  if (next === ' ' || next === '\t' || next === '/' || next === '*') return false;
  const validPrefix =
    prev === '=' ||
    prev === '~' ||
    prev === ' ' ||
    prev === '\t' ||
    prev === '(' ||
    (slashIdx >= 2 && src[slashIdx - 2] === '<' && prev === '>');
  return validPrefix && hasClosingRegexSlash(src, slashIdx);
}

function readQuotedLiteral(src: string, start: number): { text: string; end: number } {
  const quote = src[start];
  let i = start + 1;
  while (i < src.length && src[i] !== quote) i++;
  if (i < src.length) i++;
  return { text: src.slice(start, i), end: i };
}

function readRegexLiteral(src: string, start: number): { text: string; end: number } {
  let i = start + 1;
  while (i < src.length) {
    if (src[i] === '\\' && i + 1 < src.length) {
      i += 2;
      continue;
    }
    if (src[i] === '/') {
      i++;
      while (i < src.length && /[imsxguy]/.test(src[i])) i++;
      break;
    }
    i++;
  }
  return { text: src.slice(start, i), end: i };
}

function quotedInner(lit: string): string {
  if (lit.length >= 2 && (lit[0] === '"' || lit[0] === "'") && lit[lit.length - 1] === lit[0]) {
    return lit.slice(1, -1);
  }
  if (lit.length >= 1 && (lit[0] === '"' || lit[0] === "'")) {
    return lit.slice(1);
  }
  return lit;
}

/**
 * Find the matching closing delimiter (`)` or `]`) starting from the index of
 * the opening delimiter, respecting nPL quotes, regex literals, and comments.
 */
function findMatchingClose(src: string, openIdx: number, openCh: '(' | '[', closeCh: ')' | ']'): number {
  let depth = 0;
  let inQuote: '"' | "'" | null = null;
  let inRegex = false;
  for (let i = openIdx; i < src.length; i++) {
    const ch = src[i];
    if (inRegex) {
      if (ch === '\\') {
        i++;
      } else if (ch === '/') {
        inRegex = false;
      }
      continue;
    }
    if (inQuote) {
      if (ch === inQuote) inQuote = null;
      continue;
    }
    if (ch === '/' && i + 1 < src.length && src[i + 1] === '/' && isNplCommentBoundary(src, i)) {
      i = readNplLineCommentEnd(src, i) - 1;
      continue;
    }
    if (ch === '/' && i + 1 < src.length && src[i + 1] === '*' && isNplCommentBoundary(src, i)) {
      i = readNplBlockCommentEnd(src, i) - 1;
      continue;
    }
    if (ch === '"' || ch === "'") {
      inQuote = ch;
    } else if (ch === '/' && isRegexStart(src, i)) {
      inRegex = true;
    } else if (ch === openCh) {
      depth++;
    } else if (ch === closeCh) {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

/**
 * If `quoted` is an exact whole-quoted variable reference (`"$name"` or `'$name'`),
 * return `name`; otherwise return `null`.
 */
function exactQuotedVarName(quoted: string): string | null {
  if (quoted.length < 4) return null;
  const q = quoted[0];
  if ((q !== '"' && q !== "'") || quoted[quoted.length - 1] !== q) return null;
  const inner = quoted.slice(1, -1);
  if (!/^\$[A-Za-z_][A-Za-z0-9_]*$/.test(inner)) return null;
  return inner.slice(1);
}

/**
 * Split an nPL query into top-level pipeline stages on single `|` (never `||`),
 * ignoring pipes inside quotes, regexes, comments, parens, or `[...]` subsearches.
 */
function splitPipelineStages(query: string): string[] {
  const stages: string[] = [];
  let start = 0;
  let inQuote: '"' | "'" | null = null;
  let inRegex = false;
  let parenDepth = 0;
  let bracketDepth = 0;

  for (let i = 0; i < query.length; i++) {
    const ch = query[i];
    if (inRegex) {
      if (ch === '\\') {
        i++;
      } else if (ch === '/') {
        inRegex = false;
      }
      continue;
    }
    if (inQuote) {
      if (ch === inQuote) inQuote = null;
      continue;
    }
    if (ch === '/' && i + 1 < query.length && query[i + 1] === '/' && isNplCommentBoundary(query, i)) {
      i = readNplLineCommentEnd(query, i) - 1;
      continue;
    }
    if (ch === '/' && i + 1 < query.length && query[i + 1] === '*' && isNplCommentBoundary(query, i)) {
      i = readNplBlockCommentEnd(query, i) - 1;
      continue;
    }
    if (ch === '"' || ch === "'") {
      inQuote = ch;
    } else if (ch === '/' && isRegexStart(query, i)) {
      inRegex = true;
    } else if (ch === '(') {
      parenDepth++;
    } else if (ch === ')') {
      if (parenDepth > 0) parenDepth--;
    } else if (ch === '[') {
      bracketDepth++;
    } else if (ch === ']') {
      if (bracketDepth > 0) bracketDepth--;
    } else if (
      ch === '|' &&
      parenDepth === 0 &&
      bracketDepth === 0 &&
      query[i + 1] !== '|' &&
      (i === 0 || query[i - 1] !== '|')
    ) {
      stages.push(query.slice(start, i));
      start = i + 1;
    }
  }
  stages.push(query.slice(start));
  return stages;
}

/**
 * Collapse whitespace outside quoted literals and nPL comments (DSH20).
 */
function collapseUnquotedWhitespace(text: string): string {
  let out = '';
  let i = 0;
  let pendingSpace = false;
  while (i < text.length) {
    const ch = text[i];
    if (ch === '"' || ch === "'") {
      if (pendingSpace && out.length > 0) out += ' ';
      pendingSpace = false;
      const lit = readQuotedLiteral(text, i);
      out += lit.text;
      i = lit.end;
    } else if (
      ch === '/' &&
      i + 1 < text.length &&
      text[i + 1] === '/' &&
      isNplCommentBoundary(text, i)
    ) {
      if (pendingSpace && out.length > 0) out += ' ';
      pendingSpace = false;
      const end = readNplLineCommentEnd(text, i);
      out += text.slice(i, end);
      if (end < text.length && text[end] === '\n') {
        out += '\n';
        i = end + 1;
      } else {
        i = end;
      }
    } else if (
      ch === '/' &&
      i + 1 < text.length &&
      text[i + 1] === '*' &&
      isNplCommentBoundary(text, i)
    ) {
      if (pendingSpace && out.length > 0) out += ' ';
      pendingSpace = false;
      const end = readNplBlockCommentEnd(text, i);
      out += text.slice(i, end);
      i = end;
    } else if (/\s/.test(ch)) {
      pendingSpace = true;
      i++;
    } else {
      if (pendingSpace && out.length > 0) out += ' ';
      pendingSpace = false;
      out += ch;
      i++;
    }
  }
  return out;
}

/**
 * Substitute defined variables inside a non-filter pipeline stage (e.g. `stats`,
 * `eval`, `table`, `join ... [search ...]`) or function argument list, without
 * boolean clause deletion. When `inExprContext` is true (`eval` or function
 * args), empty/Any values emit `""` rather than bare `*` so expressions stay
 * syntactically valid.
 */
function substituteNonFilterStage(
  stage: string,
  values: Record<string, string>,
  defined: Set<string>,
  inExprContext = false,
  depth = 0,
): string {
  if (depth > MAX_SUBST_DEPTH) return stage.trim();
  const isEvalStage = inExprContext || /^\s*eval\s+/i.test(stage);
  let out = '';
  let i = 0;
  const n = stage.length;

  while (i < n) {
    const ch = stage[i];

    // nPL comments (only at start-of-stage or after whitespace)
    if (ch === '/' && i + 1 < n && stage[i + 1] === '/' && isNplCommentBoundary(stage, i)) {
      const end = readNplLineCommentEnd(stage, i);
      out += stage.slice(i, end);
      i = end;
      continue;
    }
    if (ch === '/' && i + 1 < n && stage[i + 1] === '*' && isNplCommentBoundary(stage, i)) {
      const end = readNplBlockCommentEnd(stage, i);
      out += stage.slice(i, end);
      i = end;
      continue;
    }

    // Subsearch `[search ...]` inside join/append
    if (ch === '[') {
      const closeIdx = findMatchingClose(stage, i, '[', ']');
      if (closeIdx !== -1) {
        const inner = stage.slice(i + 1, closeIdx);
        const searchMatch = /^(\s*search\s+)([\s\S]*)$/i.exec(inner);
        if (searchMatch) {
          const sub = substituteNplQuery(searchMatch[2], values, defined, depth + 1);
          out += `[${searchMatch[1].trimStart()}${sub}]`;
        } else {
          out += `[${substituteNonFilterStage(inner, values, defined, isEvalStage, depth + 1)}]`;
        }
        i = closeIdx + 1;
        continue;
      }
    }

    // Quoted string literal
    if (ch === '"' || ch === "'") {
      const lit = readQuotedLiteral(stage, i);
      const varName = exactQuotedVarName(lit.text);
      if (varName && defined.has(varName)) {
        const val = values[varName] ?? '';
        out += quoteEqualityValue(isAnyValue(val) && isEvalStage ? '' : val);
      } else {
        out += lit.text;
      }
      i = lit.end;
      continue;
    }

    // Regex literal
    if (ch === '/' && isRegexStart(stage, i)) {
      const rx = readRegexLiteral(stage, i);
      out += rx.text;
      i = rx.end;
      continue;
    }

    // Unquoted `$var`
    if (ch === '$' && i + 1 < n && IDENT_START_RE.test(stage[i + 1])) {
      let end = i + 2;
      while (end < n && IDENT_CONT_RE.test(stage[end])) end++;
      const name = stage.slice(i + 1, end);
      if (defined.has(name)) {
        const val = values[name] ?? '';
        if (isAnyValue(val)) {
          out += isEvalStage ? '""' : '*';
        } else {
          out += quoteEqualityValue(val);
        }
      } else {
        out += stage.slice(i, end);
      }
      i = end;
      continue;
    }

    out += ch;
    i++;
  }

  return collapseUnquotedWhitespace(out).trim();
}

type ExprToken =
  | { kind: 'true' }
  | { kind: 'and'; op: string }
  | { kind: 'or'; op: string }
  | { kind: 'not'; op: string }
  | { kind: 'atom'; text: string };

type BoolNode =
  | { kind: 'true' }
  | { kind: 'atom'; text: string }
  | { kind: 'not'; op: string; inner: BoolNode }
  | { kind: 'and'; op: string; left: BoolNode; right: BoolNode }
  | { kind: 'or'; op: string; left: BoolNode; right: BoolNode };

interface FilterResult {
  allTrue: boolean;
  text: string;
}

function skipWs(src: string, idx: number): number {
  while (idx < src.length && /\s/.test(src[idx])) idx++;
  return idx;
}

const SYMBOL_OP_RE = /^(?:!=|<>|>=|<=|==|=~|!~|=|>|<)/;
const WORD_OP_RE = /^(?:NOT\s+LIKE|NOT\s+ILIKE|CONTAINS|STARTSWITH|ENDSWITH|ILIKE|LIKE)(?=\s)/i;

function matchComparator(src: string, idx: number): { op: string; kind: 'eq' | 'rel'; end: number } | null {
  const wsEnd = skipWs(src, idx);
  const rest = src.slice(wsEnd);
  const sym = SYMBOL_OP_RE.exec(rest);
  if (sym) {
    const rawOp = src.slice(idx, wsEnd + sym[0].length);
    const trimmed = sym[0];
    const kind = trimmed === '>' || trimmed === '<' || trimmed === '>=' || trimmed === '<=' ? 'rel' : 'eq';
    return { op: rawOp, kind, end: wsEnd + sym[0].length };
  }
  if (wsEnd > idx) {
    const word = WORD_OP_RE.exec(rest);
    if (word) {
      const afterWord = wsEnd + word[0].length;
      const afterSpace = skipWs(src, afterWord);
      if (afterSpace > afterWord) {
        return {
          op: ` ${word[0].replace(/\s+/g, ' ')} `,
          kind: 'eq',
          end: afterSpace,
        };
      }
    }
  }
  return null;
}

/**
 * True when `idx` is at a clean token delimiter after an unquoted `$var`, so
 * template values like `$ip/24`, `$user*`, or `$user@example.com` are NOT
 * split from their suffix.
 */
function isVarTokenBoundary(src: string, idx: number): boolean {
  if (idx >= src.length) return true;
  const ch = src[idx];
  return /\s/.test(ch) || ch === ')' || ch === ']' || ch === ',' || ch === '|' || ch === '&';
}

function readVarRhs(
  src: string,
  idx: number,
  defined: Set<string>,
): { varName: string; end: number } | null {
  const start = skipWs(src, idx);
  if (start >= src.length) return null;
  const ch = src[start];
  if (ch === '$' && start + 1 < src.length && IDENT_START_RE.test(src[start + 1])) {
    let end = start + 2;
    while (end < src.length && IDENT_CONT_RE.test(src[end])) end++;
    if (!isVarTokenBoundary(src, end)) {
      return null;
    }
    const name = src.slice(start + 1, end);
    if (defined.has(name)) {
      return { varName: name, end };
    }
    return null;
  }
  if (ch === '"' || ch === "'") {
    const lit = readQuotedLiteral(src, start);
    const name = exactQuotedVarName(lit.text);
    if (name && defined.has(name)) {
      return { varName: name, end: lit.end };
    }
    return null;
  }
  return null;
}

function readUnquotedAtomTail(src: string, idx: number): number {
  let i = idx;
  while (i < src.length) {
    const ch = src[i];
    if (/\s/.test(ch) || ch === ')' || ch === '(') break;
    if ((ch === '&' && src[i + 1] === '&') || (ch === '|' && src[i + 1] === '|')) {
      break;
    }
    if (ch === '"' || ch === "'") {
      i = readQuotedLiteral(src, i).end;
      continue;
    }
    if (ch === '/' && isRegexStart(src, i)) {
      i = readRegexLiteral(src, i).end;
      continue;
    }
    i++;
  }
  return i;
}

/**
 * Expand an unquoted RHS template containing one or more defined `$var` tokens
 * with attached affixes (e.g. `$ip/24`, `$user*`, `$user@example.com`).
 * Returns `'any'` when a referenced variable is empty/Any (so the filter clause
 * drops cleanly rather than leaving `/24`), or the substituted quoted string.
 */
function expandUnquotedVarTemplate(
  rawRhs: string,
  values: Record<string, string>,
  defined: Set<string>,
): { kind: 'unchanged' } | { kind: 'any' } | { kind: 'quoted'; text: string } {
  if (!rawRhs.includes('$')) return { kind: 'unchanged' };
  let out = '';
  let touched = false;
  let i = 0;
  while (i < rawRhs.length) {
    if (rawRhs[i] === '$' && i + 1 < rawRhs.length && IDENT_START_RE.test(rawRhs[i + 1])) {
      let end = i + 2;
      while (end < rawRhs.length && IDENT_CONT_RE.test(rawRhs[end])) end++;
      const name = rawRhs.slice(i + 1, end);
      if (defined.has(name)) {
        touched = true;
        const val = values[name] ?? '';
        if (isAnyValue(val)) return { kind: 'any' };
        out += val;
      } else {
        out += rawRhs.slice(i, end);
      }
      i = end;
      continue;
    }
    out += rawRhs[i];
    i++;
  }
  if (!touched) return { kind: 'unchanged' };
  return { kind: 'quoted', text: quoteEqualityValue(out) };
}

function formatClauseValue(kind: 'eq' | 'rel', value: string): string {
  return kind === 'rel' ? formatRelationalValue(value) : quoteEqualityValue(value);
}

function isArithOpToken(tok: ExprToken | undefined): boolean {
  return (
    tok !== undefined &&
    tok.kind === 'atom' &&
    (tok.text === '+' || tok.text === '-' || tok.text === '*' || tok.text === '/' || tok.text === '%')
  );
}

/**
 * When a comparison against an empty/Any `$var` (e.g. `first_seen >= $min`) is
 * the tail of an unparenthesized arithmetic expression (`last_seen - first_seen >= $min`),
 * pop the preceding `operand (arithOp operand)* arithOp` prefix from `tokens`
 * so the whole arithmetic comparison collapses cleanly to `{ kind: 'true' }`.
 */
function collapsePrecedingArithPrefix(tokens: ExprToken[]): void {
  while (tokens.length >= 2 && isArithOpToken(tokens[tokens.length - 1])) {
    const operand = tokens[tokens.length - 2];
    if (operand.kind !== 'atom') break;
    tokens.pop(); // arith op
    tokens.pop(); // left operand
  }
}

function splitTopLevelCommas(src: string): string[] {
  const parts: string[] = [];
  let start = 0;
  let inQuote: '"' | "'" | null = null;
  let parenDepth = 0;
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (inQuote) {
      if (ch === inQuote) inQuote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      inQuote = ch;
    } else if (ch === '(') {
      parenDepth++;
    } else if (ch === ')') {
      if (parenDepth > 0) parenDepth--;
    } else if (ch === ',' && parenDepth === 0) {
      parts.push(src.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(src.slice(start));
  return parts;
}

/**
 * Read a field identifier starting at `i` (where `src[i]` matches `IDENT_START_RE`).
 * Supports OCSF dotted paths, `~0`/`~1` JSON-pointer escapes, `:` vendor keys,
 * and `-`/`/` segments after a dot (e.g. `unmapped.k8s-app`, `labels.k8s-pod/app`)
 * without ever consuming bare arithmetic `a-b` or `a/b`.
 */
function readFieldNameEnd(src: string, start: number): number {
  let i = start + 1;
  let sawDot = false;
  while (i < src.length) {
    const ch = src[i];
    if (ch === '.') {
      sawDot = true;
      i++;
    } else if (IDENT_CONT_RE.test(ch) || ch === ':' || ch === '~') {
      i++;
    } else if (
      sawDot &&
      (ch === '-' || (ch === '/' && !(src[i + 1] === '/' || src[i + 1] === '*'))) &&
      i + 1 < src.length &&
      /[A-Za-z0-9_~]/.test(src[i + 1])
    ) {
      i++;
    } else {
      break;
    }
  }
  return i;
}

/**
 * Lex a filter expression (base search or `where`/`search` body) into boolean
 * operators, atoms, and `{ kind: 'true' }` tokens (from empty/Any variables).
 */
function lexFilterExpr(
  expr: string,
  values: Record<string, string>,
  defined: Set<string>,
  isWhere: boolean,
  negated: boolean,
  depth: number,
): ExprToken[] {
  const tokens: ExprToken[] = [];
  let i = 0;
  const n = expr.length;

  while (i < n) {
    i = skipWs(expr, i);
    if (i >= n) break;

    const ch = expr[i];

    // nPL comments (`// ... \n` and `/* ... */` after whitespace or at start)
    if (ch === '/' && i + 1 < n && expr[i + 1] === '/' && isNplCommentBoundary(expr, i)) {
      i = readNplLineCommentEnd(expr, i);
      continue;
    }
    if (ch === '/' && i + 1 < n && expr[i + 1] === '*' && isNplCommentBoundary(expr, i)) {
      i = readNplBlockCommentEnd(expr, i);
      continue;
    }

    // Symbolic boolean operators
    if (ch === '&' && expr[i + 1] === '&') {
      tokens.push({ kind: 'and', op: '&&' });
      i += 2;
      continue;
    }
    if (ch === '|' && expr[i + 1] === '|') {
      tokens.push({ kind: 'or', op: '||' });
      i += 2;
      continue;
    }

    // Parenthesized group `(...)` (or arithmetic `(a + b) > 10`)
    if (ch === '(') {
      const closeIdx = findMatchingClose(expr, i, '(', ')');
      if (closeIdx === -1) {
        tokens.push({ kind: 'atom', text: '(' });
        i++;
        continue;
      }
      const inner = expr.slice(i + 1, closeIdx);
      const afterClose = skipWs(expr, closeIdx + 1);
      const followedByCmp = afterClose < n && SYMBOL_OP_RE.test(expr.slice(afterClose));
      const followedByArith =
        isWhere &&
        afterClose < n &&
        (expr[afterClose] === '+' ||
          expr[afterClose] === '-' ||
          expr[afterClose] === '%' ||
          expr[afterClose] === '*' ||
          (expr[afterClose] === '/' && !isRegexStart(expr, afterClose)));

      if (followedByCmp || followedByArith || depth >= MAX_SUBST_DEPTH) {
        // Arithmetic predicate like `(last_seen - first_seen) >= 300`:
        // keep parens intact and consume trailing comparator/value if `$var`.
        const subInner = substituteNonFilterStage(inner, values, defined, true, depth + 1);
        const cmp = matchComparator(expr, closeIdx + 1);
        if (cmp) {
          const rhsVar = readVarRhs(expr, cmp.end, defined);
          if (rhsVar) {
            const val = values[rhsVar.varName] ?? '';
            if (isAnyValue(val)) {
              if (isWhere) collapsePrecedingArithPrefix(tokens);
              tokens.push({ kind: 'true' });
            } else {
              const postOpWs = expr.slice(cmp.end, skipWs(expr, cmp.end));
              tokens.push({
                kind: 'atom',
                text: `(${subInner})${cmp.op}${postOpWs}${formatClauseValue(cmp.kind, val)}`,
              });
            }
            i = rhsVar.end;
            continue;
          }
          const rhsStart = skipWs(expr, cmp.end);
          const postOpWs = expr.slice(cmp.end, rhsStart);
          const rhsEnd =
            rhsStart < n && (expr[rhsStart] === '"' || expr[rhsStart] === "'")
              ? readQuotedLiteral(expr, rhsStart).end
              : readUnquotedAtomTail(expr, rhsStart);
          tokens.push({
            kind: 'atom',
            text: `(${subInner})${cmp.op}${postOpWs}${expr.slice(rhsStart, rhsEnd)}`,
          });
          i = rhsEnd;
          continue;
        }
        tokens.push({ kind: 'atom', text: `(${subInner})` });
        i = closeIdx + 1;
        continue;
      }

      // Track De Morgan polarity when this group is immediately negated (`NOT (a=1 OR b=$x)`)
      const prevIsNot = tokens.length > 0 && tokens[tokens.length - 1].kind === 'not';
      const childNegated = prevIsNot ? !negated : negated;
      const innerResult = substituteFilterExpr(inner, values, defined, isWhere, childNegated, depth + 1);
      if (innerResult.allTrue) {
        tokens.push({ kind: 'true' });
      } else {
        tokens.push({ kind: 'atom', text: `(${innerResult.text})` });
      }
      i = closeIdx + 1;
      continue;
    }

    // Quoted string at start of term:
    //  1) Legacy wildcard guard `"$user"="*"` / `"$user"=="*"` / `"$user"=""` / `"*"="$user"`
    //  2) Quoted field filter `"unmapped.User Agent" = $ua`
    //  3) Standalone exact-quoted `"$var"`
    //  4) Plain quoted keyword literal `"failed login"` or `"$RECYCLE.BIN"`
    if (ch === '"' || ch === "'") {
      const lit = readQuotedLiteral(expr, i);
      const lhsVar = exactQuotedVarName(lit.text);
      const cmp = matchComparator(expr, lit.end);

      if (cmp) {
        const rhsStart = skipWs(expr, cmp.end);
        const postOpWs = expr.slice(cmp.end, rhsStart);
        const trimmedOp = cmp.op.trim();
        const isEqOp = trimmedOp === '=' || trimmedOp === '==';

        // Case 1: `"$var" = "*"` / `"$var" == "*"` / `"$var" = ""` (legacy pivt wildcard guard)
        if (lhsVar && defined.has(lhsVar) && rhsStart < n && (expr[rhsStart] === '"' || expr[rhsStart] === "'")) {
          const rhsLit = readQuotedLiteral(expr, rhsStart);
          const val = values[lhsVar] ?? '';
          const rhsInner = quotedInner(rhsLit.text);
          if (isAnyValue(val)) {
            if (isEqOp && (rhsInner === '*' || rhsInner === '')) {
              tokens.push({ kind: 'true' });
            } else {
              const coerced = val === '' && rhsInner === '*' ? '*' : val;
              tokens.push({
                kind: 'atom',
                text: `${quoteEqualityValue(coerced)}${cmp.op}${postOpWs}${rhsLit.text}`,
              });
            }
          } else {
            tokens.push({
              kind: 'atom',
              text: `${quoteEqualityValue(val)}${cmp.op}${postOpWs}${rhsLit.text}`,
            });
          }
          i = rhsLit.end;
          continue;
        }

        // Case 2: `"*" = "$var"` or `"unmapped.User Agent" = $var` / `"unmapped.User Agent" = "$var"`
        const rhsVar = readVarRhs(expr, cmp.end, defined);
        if (rhsVar) {
          const val = values[rhsVar.varName] ?? '';
          const lhsInner = quotedInner(lit.text);
          if (isAnyValue(val)) {
            if (lhsInner === '*' || lhsInner === '') {
              if (isEqOp) {
                tokens.push({ kind: 'true' });
              } else {
                const coerced = val === '' && lhsInner === '*' ? '*' : val;
                tokens.push({
                  kind: 'atom',
                  text: `${lit.text}${cmp.op}${postOpWs}${quoteEqualityValue(coerced)}`,
                });
              }
            } else {
              // Quoted field filter `"unmapped.Field" = $var`
              tokens.push({ kind: 'true' });
            }
          } else {
            tokens.push({
              kind: 'atom',
              text: `${lit.text}${cmp.op}${postOpWs}${formatClauseValue(cmp.kind, val)}`,
            });
          }
          i = rhsVar.end;
          continue;
        }

        // Plain quoted-LHS comparison without defined $var
        const rhsEnd =
          rhsStart < n && (expr[rhsStart] === '"' || expr[rhsStart] === "'")
            ? readQuotedLiteral(expr, rhsStart).end
            : rhsStart < n && expr[rhsStart] === '/' && isRegexStart(expr, rhsStart)
              ? readRegexLiteral(expr, rhsStart).end
              : readUnquotedAtomTail(expr, rhsStart);
        tokens.push({ kind: 'atom', text: expr.slice(i, rhsEnd) });
        i = rhsEnd;
        continue;
      }

      // Standalone exact-quoted `"$var"`
      if (lhsVar && defined.has(lhsVar)) {
        const val = values[lhsVar] ?? '';
        if (isAnyValue(val)) {
          tokens.push({ kind: 'true' });
        } else {
          tokens.push({ kind: 'atom', text: quoteEqualityValue(val) });
        }
        i = lit.end;
        continue;
      }

      tokens.push({ kind: 'atom', text: lit.text });
      i = lit.end;
      continue;
    }

    // Bare unquoted `$var` (or `$var` template like `$user@example.com`)
    if (ch === '$' && i + 1 < n && IDENT_START_RE.test(expr[i + 1])) {
      let end = i + 2;
      while (end < n && IDENT_CONT_RE.test(expr[end])) end++;
      if (isVarTokenBoundary(expr, end)) {
        const name = expr.slice(i + 1, end);
        if (defined.has(name)) {
          const val = values[name] ?? '';
          if (isAnyValue(val)) {
            tokens.push({ kind: 'true' });
          } else {
            tokens.push({ kind: 'atom', text: quoteEqualityValue(val) });
          }
        } else {
          tokens.push({ kind: 'atom', text: expr.slice(i, end) });
        }
        i = end;
        continue;
      }
      const tailEnd = readUnquotedAtomTail(expr, i);
      const rawTok = expr.slice(i, tailEnd);
      const exp = expandUnquotedVarTemplate(rawTok, values, defined);
      if (exp.kind === 'any') {
        tokens.push({ kind: 'true' });
      } else if (exp.kind === 'quoted') {
        tokens.push({ kind: 'atom', text: exp.text });
      } else {
        tokens.push({ kind: 'atom', text: rawTok });
      }
      i = tailEnd;
      continue;
    }

    // Identifier: boolean keyword (AND/OR/NOT), function call, field IN (...), or field filter
    if (IDENT_START_RE.test(ch)) {
      const identEnd = readFieldNameEnd(expr, i);
      const ident = expr.slice(i, identEnd);
      const upper = ident.toUpperCase();

      // Check boolean keywords (only when NOT immediately followed by comparator or `(`)
      if (
        (upper === 'AND' || upper === 'OR' || upper === 'NOT') &&
        (identEnd >= n || /\s/.test(expr[identEnd]) || expr[identEnd] === '(')
      ) {
        const nextNonWs = skipWs(expr, identEnd);
        const followedBySymOp = nextNonWs < n && SYMBOL_OP_RE.test(expr.slice(nextNonWs));
        if (!followedBySymOp) {
          if (upper === 'AND') tokens.push({ kind: 'and', op: ident });
          else if (upper === 'OR') tokens.push({ kind: 'or', op: ident });
          else tokens.push({ kind: 'not', op: ident });
          i = identEnd;
          continue;
        }
      }

      // Function call: `func(...)` (with optional trailing comparator + value)
      if (identEnd < n && expr[identEnd] === '(') {
        const closeIdx = findMatchingClose(expr, identEnd, '(', ')');
        if (closeIdx !== -1) {
          const args = expr.slice(identEnd + 1, closeIdx);
          const subArgs = substituteNonFilterStage(args, values, defined, true, depth + 1);
          const callText = `${ident}(${subArgs})`;
          const cmp = matchComparator(expr, closeIdx + 1);
          if (cmp) {
            const rhsVar = readVarRhs(expr, cmp.end, defined);
            if (rhsVar) {
              const val = values[rhsVar.varName] ?? '';
              if (isAnyValue(val)) {
                if (isWhere) collapsePrecedingArithPrefix(tokens);
                tokens.push({ kind: 'true' });
              } else {
                const postOpWs = expr.slice(cmp.end, skipWs(expr, cmp.end));
                tokens.push({
                  kind: 'atom',
                  text: `${callText}${cmp.op}${postOpWs}${formatClauseValue(cmp.kind, val)}`,
                });
              }
              i = rhsVar.end;
              continue;
            }
            const rhsStart = skipWs(expr, cmp.end);
            const postOpWs = expr.slice(cmp.end, rhsStart);
            const rhsEnd =
              rhsStart < n && (expr[rhsStart] === '"' || expr[rhsStart] === "'")
                ? readQuotedLiteral(expr, rhsStart).end
                : readUnquotedAtomTail(expr, rhsStart);
            tokens.push({
              kind: 'atom',
              text: `${callText}${cmp.op}${postOpWs}${expr.slice(rhsStart, rhsEnd)}`,
            });
            i = rhsEnd;
            continue;
          }
          tokens.push({ kind: 'atom', text: callText });
          i = closeIdx + 1;
          continue;
        }
      }

      // `field (NOT )? IN (...)` or `field (NOT )? IN [...]`
      const inMatch = /^(\s+(?:NOT\s+)?IN\s*)(\(|\[)/i.exec(expr.slice(identEnd));
      if (inMatch) {
        const delimIdx = identEnd + inMatch[1].length;
        const openCh = inMatch[2] as '(' | '[';
        const closeCh = openCh === '(' ? ')' : ']';
        const closeIdx = findMatchingClose(expr, delimIdx, openCh, closeCh);
        if (closeIdx !== -1) {
          const inPrefix = ` ${inMatch[1].trim().replace(/\s+/g, ' ')} `;
          const inner = expr.slice(delimIdx + 1, closeIdx);
          if (openCh === '(') {
            const rawItems = splitTopLevelCommas(inner);
            const keptItems: string[] = [];
            let droppedAny = false;
            for (const rawItem of rawItems) {
              const trimmedItem = rawItem.trim();
              if (!trimmedItem) continue;
              const varMatch = readVarRhs(trimmedItem, 0, defined);
              if (varMatch && varMatch.end === trimmedItem.length) {
                const val = values[varMatch.varName] ?? '';
                if (isAnyValue(val)) {
                  droppedAny = true;
                  continue;
                }
                keptItems.push(quoteEqualityValue(val));
              } else {
                keptItems.push(substituteNonFilterStage(trimmedItem, values, defined, true, depth + 1));
              }
            }
            if (droppedAny && keptItems.length === 0) {
              tokens.push({ kind: 'true' });
            } else {
              tokens.push({
                kind: 'atom',
                text: `${ident}${inPrefix}(${keptItems.join(', ')})`,
              });
            }
          } else {
            const searchMatch = /^(\s*search\s+)([\s\S]*)$/i.exec(inner);
            const subInner = searchMatch
              ? `${searchMatch[1].trimStart()}${substituteNplQuery(searchMatch[2], values, defined, depth + 1)}`
              : substituteNonFilterStage(inner, values, defined, false, depth + 1);
            tokens.push({ kind: 'atom', text: `${ident}${inPrefix}[${subInner}]` });
          }
          i = closeIdx + 1;
          continue;
        }
      }

      // `field <op> <value>` (where <value> may be `$var`, `"$var"`, `'$var'`, `$ip/24`, or literal)
      const cmp = matchComparator(expr, identEnd);
      if (cmp) {
        const rhsVar = readVarRhs(expr, cmp.end, defined);
        if (rhsVar) {
          const val = values[rhsVar.varName] ?? '';
          if (isAnyValue(val)) {
            if (isWhere) collapsePrecedingArithPrefix(tokens);
            tokens.push({ kind: 'true' });
          } else {
            const postOpWs = expr.slice(cmp.end, skipWs(expr, cmp.end));
            tokens.push({
              kind: 'atom',
              text: `${ident}${cmp.op}${postOpWs}${formatClauseValue(cmp.kind, val)}`,
            });
          }
          i = rhsVar.end;
          continue;
        }
        const rhsStart = skipWs(expr, cmp.end);
        const postOpWs = expr.slice(cmp.end, rhsStart);
        let rhsEnd: number;
        let rhsText: string;
        if (rhsStart < n && (expr[rhsStart] === '"' || expr[rhsStart] === "'")) {
          rhsEnd = readQuotedLiteral(expr, rhsStart).end;
          rhsText = expr.slice(rhsStart, rhsEnd);
        } else if (rhsStart < n && expr[rhsStart] === '/' && isRegexStart(expr, rhsStart)) {
          rhsEnd = readRegexLiteral(expr, rhsStart).end;
          rhsText = expr.slice(rhsStart, rhsEnd);
        } else {
          rhsEnd = readUnquotedAtomTail(expr, rhsStart);
          const rawRhs = expr.slice(rhsStart, rhsEnd);
          const exp = expandUnquotedVarTemplate(rawRhs, values, defined);
          if (exp.kind === 'any') {
            if (isWhere) collapsePrecedingArithPrefix(tokens);
            tokens.push({ kind: 'true' });
            i = rhsEnd;
            continue;
          }
          rhsText = exp.kind === 'quoted' ? exp.text : rawRhs;
        }
        tokens.push({
          kind: 'atom',
          text: `${ident}${cmp.op}${postOpWs}${rhsText}`,
        });
        i = rhsEnd;
        continue;
      }

      // Bare keyword/identifier (may continue with `-`, `:`, `/`, `*`, etc., e.g. `web-01`, `10.0.0.1`)
      const kwEnd = readUnquotedAtomTail(expr, i);
      tokens.push({ kind: 'atom', text: expr.slice(i, kwEnd) });
      i = kwEnd;
      continue;
    }

    // Regex literal or arbitrary bare keyword (`*`, `10.0.0.1`, `/pattern/`, etc.)
    if (ch === '/' && isRegexStart(expr, i)) {
      const rx = readRegexLiteral(expr, i);
      tokens.push({ kind: 'atom', text: rx.text });
      i = rx.end;
      continue;
    }

    const tailEnd = readUnquotedAtomTail(expr, i);
    if (tailEnd > i) {
      tokens.push({ kind: 'atom', text: expr.slice(i, tailEnd) });
      i = tailEnd;
    } else {
      tokens.push({ kind: 'atom', text: ch });
      i++;
    }
  }

  return tokens;
}

function parseBoolAst(tokens: ExprToken[], isWhere: boolean): BoolNode {
  let pos = 0;

  function peek(): ExprToken | undefined {
    return tokens[pos];
  }

  function canStartPrimary(tok: ExprToken | undefined): boolean {
    return tok !== undefined && (tok.kind === 'atom' || tok.kind === 'true' || tok.kind === 'not');
  }

  function parsePrimary(): BoolNode {
    const tok = peek();
    if (!tok) return { kind: 'true' };
    if (tok.kind === 'not') {
      pos++;
      if (!canStartPrimary(peek())) {
        return { kind: 'true' };
      }
      return { kind: 'not', op: tok.op, inner: parsePrimary() };
    }
    if (tok.kind === 'true') {
      pos++;
      return { kind: 'true' };
    }
    if (tok.kind === 'atom') {
      pos++;
      return { kind: 'atom', text: tok.text };
    }
    pos++;
    return { kind: 'true' };
  }

  // Search precedence: NOT > OR > AND/implicit-AND
  function parseSearchOr(): BoolNode {
    let left = parsePrimary();
    while (peek()?.kind === 'or') {
      const op = (tokens[pos++] as { kind: 'or'; op: string }).op;
      const right = canStartPrimary(peek()) ? parsePrimary() : { kind: 'true' as const };
      left = { kind: 'or', op, left, right };
    }
    return left;
  }

  function parseSearchAnd(): BoolNode {
    let left = parseSearchOr();
    while (pos < tokens.length) {
      const tok = peek();
      if (!tok) break;
      if (tok.kind === 'and') {
        const op = tok.op;
        pos++;
        const right = canStartPrimary(peek()) ? parseSearchOr() : { kind: 'true' as const };
        left = { kind: 'and', op, left, right };
      } else if (canStartPrimary(tok)) {
        const right = parseSearchOr();
        left = { kind: 'and', op: ' ', left, right };
      } else if (tok.kind === 'or') {
        const op = tok.op;
        pos++;
        const right = canStartPrimary(peek()) ? parseSearchOr() : { kind: 'true' as const };
        left = { kind: 'or', op, left, right };
      } else {
        pos++;
      }
    }
    return left;
  }

  // Where precedence: NOT > AND/implicit-AND > OR
  function parseWhereAnd(): BoolNode {
    let left = parsePrimary();
    while (pos < tokens.length) {
      const tok = peek();
      if (!tok) break;
      if (tok.kind === 'and') {
        const op = tok.op;
        pos++;
        const right = canStartPrimary(peek()) ? parsePrimary() : { kind: 'true' as const };
        left = { kind: 'and', op, left, right };
      } else if (canStartPrimary(tok)) {
        const right = parsePrimary();
        left = { kind: 'and', op: ' ', left, right };
      } else {
        break;
      }
    }
    return left;
  }

  function parseWhereOr(): BoolNode {
    let left = parseWhereAnd();
    while (pos < tokens.length) {
      const tok = peek();
      if (!tok) break;
      if (tok.kind === 'or') {
        const op = tok.op;
        pos++;
        const right = canStartPrimary(peek()) ? parseWhereAnd() : { kind: 'true' as const };
        left = { kind: 'or', op, left, right };
      } else {
        pos++;
      }
    }
    return left;
  }

  return isWhere ? parseWhereOr() : parseSearchAnd();
}

function simplifyBoolAst(node: BoolNode, negated = false): BoolNode {
  switch (node.kind) {
    case 'true':
    case 'atom':
      return node;
    case 'not': {
      const inner = simplifyBoolAst(node.inner, !negated);
      // Dropping an optional excluded variable (`NOT user.name=$exclude` with
      // `$exclude=""`) omits the exclusion rather than matching 0 rows.
      if (inner.kind === 'true') return { kind: 'true' };
      return { kind: 'not', op: node.op, inner };
    }
    case 'and': {
      const left = simplifyBoolAst(node.left, negated);
      const right = simplifyBoolAst(node.right, negated);
      if (left.kind === 'true') return right;
      if (right.kind === 'true') return left;
      return { kind: 'and', op: node.op, left, right };
    }
    case 'or': {
      const left = simplifyBoolAst(node.left, negated);
      const right = simplifyBoolAst(node.right, negated);
      if (negated) {
        // De Morgan: `NOT (A OR omitted)` == `(NOT A) AND TRUE` == `NOT A`,
        // preserving concrete exclusions instead of dropping `NOT A`.
        if (left.kind === 'true') return right;
        if (right.kind === 'true') return left;
        return { kind: 'or', op: node.op, left, right };
      }
      if (left.kind === 'true' || right.kind === 'true') return { kind: 'true' };
      return { kind: 'or', op: node.op, left, right };
    }
  }
}

function renderBoolAst(node: BoolNode): string {
  switch (node.kind) {
    case 'true':
      return '';
    case 'atom':
      return node.text;
    case 'not':
      return `${node.op} ${renderBoolAst(node.inner)}`;
    case 'and':
      return node.op === ' '
        ? `${renderBoolAst(node.left)} ${renderBoolAst(node.right)}`
        : `${renderBoolAst(node.left)} ${node.op} ${renderBoolAst(node.right)}`;
    case 'or':
      return `${renderBoolAst(node.left)} ${node.op} ${renderBoolAst(node.right)}`;
  }
}

function substituteFilterExpr(
  expr: string,
  values: Record<string, string>,
  defined: Set<string>,
  isWhere: boolean,
  negated = false,
  depth = 0,
): FilterResult {
  if (!expr.includes('$')) {
    return { allTrue: false, text: collapseUnquotedWhitespace(expr).trim() };
  }

  const tokens = lexFilterExpr(expr, values, defined, isWhere, negated, depth);
  if (tokens.length === 0) {
    return { allTrue: true, text: '' };
  }

  // Fast path: when no token simplified to `true`, preserve the exact token
  // sequence with single-space separation.
  if (!tokens.some(t => t.kind === 'true')) {
    const joined = tokens
      .map(t => (t.kind === 'atom' ? t.text : t.kind === 'true' ? '' : t.op))
      .join(' ');
    return { allTrue: false, text: joined.trim() };
  }

  const ast = parseBoolAst(tokens, isWhere);
  const simplified = simplifyBoolAst(ast, negated);
  if (simplified.kind === 'true') {
    return { allTrue: true, text: '' };
  }
  return { allTrue: false, text: renderBoolAst(simplified).trim() };
}

function substituteNplQuery(
  query: string,
  values: Record<string, string>,
  defined: Set<string>,
  depth = 0,
): string {
  const stages = splitPipelineStages(query);
  const outStages: string[] = [];
  let hadLeadingPipe = false;

  for (let idx = 0; idx < stages.length; idx++) {
    const raw = stages[idx];
    const trimmed = raw.trim();

    if (idx === 0) {
      if (trimmed === '' && stages.length > 1) {
        hadLeadingPipe = true;
        continue;
      }
      const res = substituteFilterExpr(raw, values, defined, false, false, depth);
      outStages.push(res.allTrue ? '*' : res.text);
      continue;
    }

    const filterStage = /^(where|search)(\s+)([\s\S]*)$/i.exec(trimmed);
    if (filterStage) {
      const cmd = filterStage[1];
      const isWhere = cmd.toLowerCase() === 'where';
      const res = substituteFilterExpr(filterStage[3], values, defined, isWhere, false, depth);
      if (!res.allTrue && res.text.length > 0) {
        outStages.push(`${cmd} ${res.text}`);
      }
      continue;
    }

    outStages.push(substituteNonFilterStage(raw, values, defined, false, depth));
  }

  if (outStages.length === 0) {
    return '*';
  }
  const joined = outStages.join(' | ');
  return hadLeadingPipe ? `| ${joined}` : joined;
}

/**
 * Substitute dashboard variables in an nPL (`piped`) or SQL (`sql`) query.
 * Only names present in `definedNames` are touched; see the module docblock for
 * the full semantics.
 */
export function substituteVariables(
  query: string,
  values: Record<string, string>,
  definedNames: string[],
  queryMode: PanelQueryMode = 'piped',
  sqlDialect: SqlDialect = 'clickhouse',
): string {
  if (!query) return query;
  if (queryMode === 'sql') {
    return substituteSqlVariables(query, values, definedNames, sqlDialect);
  }
  const defined = new Set(definedNames);
  return substituteNplQuery(query, values, defined);
}

export default {
  substituteVariables,
  substituteSqlVariables,
  escapeSqlVariableValue,
  extractReferencedVariables,
};

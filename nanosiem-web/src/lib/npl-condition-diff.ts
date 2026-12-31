// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Semantic condition-level parser and diff engine for nPL detection rules (NAN-6288).
 *
 * Parses nPL base search filters, nested boolean groups (`AND`/`OR`/`NOT`/`(...)`),
 * `IN (...)` lists, quoted strings with spaces, regex literals, and piped stages into
 * canonical condition lines (one condition per line, indented by group depth), then
 * computes aligned side-by-side and inline diffs across:
 *   1. Query (semantic condition AST diff, with automatic wrapped word-diff fallback)
 *   2. Triage hints (`metadata_snapshot.ai_triage_hints`)
 *   3. Settings (YAML frontmatter settings compared by key)
 */

import { diffArrays, diffWordsWithSpace } from 'diff';
import type {
  AiTriageHints,
  RuleVersionMetadataSnapshot,
  RuleVersionResponse,
} from '@/lib/api/types';
import type { DetectionMetadata } from '@/lib/detection-metadata';

// ============================================================================
// Public Types
// ============================================================================

export type DiffSegmentMark = 'same' | 'added' | 'removed';

export interface DiffSegment {
  text: string;
  mark: DiffSegmentMark;
}

export type DiffRowKind = 'same' | 'added' | 'removed' | 'changed';

export interface DiffRow {
  kind: DiffRowKind;
  indent: number;
  /** Segments rendered on the left (older) column in side-by-side layout. Empty when row is added. */
  leftSegments: DiffSegment[];
  /** Segments rendered on the right (newer) column in side-by-side layout. Empty when row is removed. */
  rightSegments: DiffSegment[];
  /** Segments rendered in single-column inline layout (old value struck through beside new value on changed rows). */
  inlineSegments: DiffSegment[];
  /** True for structural syntax-only lines such as `(`, `)`, `OR`, `OR (`, `NOT (`. */
  structural?: boolean;
  /** Old condition clause eligible for quick one-click "Copy clause" cherry-picking. */
  copyClause?: string;
}

export type DiffSectionId = 'query' | 'triage_hints' | 'settings';

export interface DiffSection {
  id: DiffSectionId;
  title: string;
  note: string;
  hasChanges: boolean;
  /** True when the section fell back to a wrapped word-level text diff because a query failed to parse. */
  fallback?: boolean;
  fallbackReason?: string;
  /** True when historical versions did not capture this section's snapshot. */
  notCaptured?: boolean;
  rows: DiffRow[];
}

export interface RuleVersionDiffSnapshot {
  query: string;
  name: string;
  description?: string | null;
  severity: string;
  enabled: boolean;
  metadata_snapshot?: RuleVersionMetadataSnapshot | null;
}

export interface RuleDiffOptions {
  /** 1-based line number where the query starts in the YAML document (e.g. 17). */
  queryStartLine?: number;
  /** 1-based inclusive line range of the YAML settings frontmatter (e.g. [1, 15]). */
  settingsLineRange?: [number, number];
  /** Context label for identical-diff summary (e.g. "current", "v2", "unsaved draft"). */
  noDiffTargetLabel?: string;
}

export interface RuleDiffResult {
  sections: DiffSection[];
  summary: string;
  hasChanges: boolean;
  queryFallback: boolean;
  counts: {
    queryChanged: number;
    queryAdded: number;
    queryRemoved: number;
    hintsChanged: number;
    hintsAdded: number;
    hintsRemoved: number;
    settingsChanged: number;
    settingsAdded: number;
    settingsRemoved: number;
  };
}

export interface ParsedQueryLine {
  text: string;
  indent: number;
  kind: 'condition' | 'structural' | 'pipe';
  field: string | null;
  groupPath: string;
}

export type ParseQueryLinesResult =
  | { ok: true; lines: ParsedQueryLine[] }
  | { ok: false; reason: string };

// ============================================================================
// Comment Stripping & Pipe Splitting (nPL-safe)
// ============================================================================

const MAX_DIFF_QUERY_CHARS = 32_768;
const MAX_DIFF_LINES = 500;
const MAX_INLINE_DIFF_TOKENS = 400;
const MAX_WORD_DIFF_CHARS = 8_192;

/**
 * Check without prefix slicing whether `input[quoteIdx]` (a `"`) is glued onto
 * an `unmapped.` field segment (e.g. `unmapped."foo.bar"` or `unmapped.nested."foo"`).
 */
function isGluedUnmappedDotAt(input: string, quoteIdx: number, minIdx = 0): boolean {
  if (quoteIdx <= minIdx || input[quoteIdx - 1] !== '.') return false;
  let start = quoteIdx - 1;
  while (start > minIdx && !/[\s([,|]/.test(input[start - 1])) start--;
  const len = quoteIdx - 1 - start;
  if (len === 8) {
    return input.startsWith('unmapped', start);
  }
  return len >= 9 && input.startsWith('unmapped.', start);
}

/**
 * Check without prefix slicing whether the non-whitespace character immediately
 * preceding `slashIdx` closes a regex-capable comparator (`=`, `~`, or `<>`).
 */
function isAfterRegexComparator(input: string, slashIdx: number): boolean {
  let j = slashIdx - 1;
  while (j >= 0 && /\s/.test(input[j])) j--;
  if (j < 0) return false;
  const c = input[j];
  if (c === '=' || c === '~') return true;
  return c === '>' && j > 0 && input[j - 1] === '<';
}

function hasClosingRegexSlash(input: string, startIndex: number): boolean {
  for (let i = startIndex; i < input.length; i++) {
    const ch = input[i];
    if (ch === '\n' || ch === '\r') return false;
    if (ch === '\\') {
      i++;
      continue;
    }
    if (ch === '/') {
      let j = i + 1;
      while (j < input.length && /[igmsuy]/.test(input[j])) j++;
      if (j === input.length) return true;
      return /\s|[|)\],]/.test(input[j]);
    }
  }
  return false;
}

function stripNplCommentsStrict(input: string): { ok: true; text: string } | { ok: false; reason: string } {
  let out = '';
  let quote: '"' | "'" | null = null;
  let inGluedUnmappedQuote = false;
  let inRegex = false;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    const next = input[i + 1];

    if (quote) {
      out += ch;
      if (inGluedUnmappedQuote && ch === '\\' && i + 1 < input.length) {
        out += input[i + 1];
        i++;
        continue;
      }
      if (ch === quote) {
        quote = null;
        inGluedUnmappedQuote = false;
      }
      continue;
    }

    if (inRegex) {
      out += ch;
      if (ch === '\\' && i + 1 < input.length) {
        out += input[i + 1];
        i++;
        continue;
      }
      if (ch === '/') {
        inRegex = false;
      }
      continue;
    }

    const atBoundary = i === 0 || /\s/.test(input[i - 1]);
    if (ch === '/' && atBoundary && next === '/') {
      while (i < input.length && input[i] !== '\n' && input[i] !== '\r') i++;
      out += ' ';
      continue;
    }
    if (ch === '/' && atBoundary && next === '*') {
      let closed = false;
      i += 2;
      while (i < input.length) {
        if (input[i] === '*' && input[i + 1] === '/') {
          i += 1;
          closed = true;
          break;
        }
        i++;
      }
      if (!closed) {
        return { ok: false, reason: 'Unclosed block comment' };
      }
      out += ' ';
      continue;
    }

    if (ch === '"' || ch === "'") {
      inGluedUnmappedQuote = ch === '"' && isGluedUnmappedDotAt(input, i);
      quote = ch;
      out += ch;
      continue;
    }

    if (ch === '/') {
      if (isAfterRegexComparator(out, out.length) && hasClosingRegexSlash(input, i + 1)) {
        inRegex = true;
      }
      out += ch;
      continue;
    }

    out += ch;
  }

  if (quote) {
    return { ok: false, reason: `Unclosed ${quote === '"' ? 'double' : 'single'} quote` };
  }
  if (inRegex) {
    return { ok: false, reason: 'Unclosed regex literal' };
  }
  return { ok: true, text: out };
}

function splitPipeStagesStrict(input: string): { ok: true; stages: string[] } | { ok: false; reason: string } {
  const stages: string[] = [];
  let current = '';
  let quote: '"' | "'" | null = null;
  let inGluedUnmappedQuote = false;
  let inRegex = false;
  let parenDepth = 0;
  let bracketDepth = 0;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    const next = input[i + 1];

    if (quote) {
      current += ch;
      if (inGluedUnmappedQuote && ch === '\\' && i + 1 < input.length) {
        current += input[i + 1];
        i++;
        continue;
      }
      if (ch === quote) {
        quote = null;
        inGluedUnmappedQuote = false;
      }
      continue;
    }

    if (inRegex) {
      current += ch;
      if (ch === '\\' && i + 1 < input.length) {
        current += input[i + 1];
        i++;
        continue;
      }
      if (ch === '/') {
        inRegex = false;
      }
      continue;
    }

    if (ch === '"' || ch === "'") {
      inGluedUnmappedQuote = ch === '"' && isGluedUnmappedDotAt(input, i);
      quote = ch;
      current += ch;
      continue;
    }

    if (ch === '/') {
      if (isAfterRegexComparator(input, i) && hasClosingRegexSlash(input, i + 1)) {
        inRegex = true;
      }
      current += ch;
      continue;
    }

    if (ch === '(') {
      parenDepth++;
      current += ch;
      continue;
    }
    if (ch === ')') {
      parenDepth--;
      if (parenDepth < 0) {
        return { ok: false, reason: 'Unmatched closing parenthesis' };
      }
      current += ch;
      continue;
    }
    if (ch === '[') {
      bracketDepth++;
      current += ch;
      continue;
    }
    if (ch === ']') {
      bracketDepth--;
      if (bracketDepth < 0) {
        return { ok: false, reason: 'Unmatched closing bracket' };
      }
      current += ch;
      continue;
    }

    if (ch === '|' && parenDepth === 0 && bracketDepth === 0) {
      if (next === '|') {
        current += '||';
        i++;
        continue;
      }
      const trimmed = current.trim();
      if (!trimmed && stages.length > 0) {
        return { ok: false, reason: 'Empty pipe stage' };
      }
      stages.push(trimmed);
      current = '';
      continue;
    }

    current += ch;
  }

  if (quote) return { ok: false, reason: 'Unclosed string literal' };
  if (inRegex) return { ok: false, reason: 'Unclosed regex literal' };
  if (parenDepth !== 0) return { ok: false, reason: 'Unmatched opening parenthesis' };
  if (bracketDepth !== 0) return { ok: false, reason: 'Unmatched opening bracket' };

  const tail = current.trim();
  if (stages.length > 0 && !tail) {
    return { ok: false, reason: 'Trailing pipe with no command' };
  }
  if (tail || stages.length === 0) {
    stages.push(tail);
  }
  return { ok: true, stages };
}

// ============================================================================
// Filter Expression Lexer & Recursive-Descent Parser
// ============================================================================

type TokenKind =
  | 'lparen'
  | 'rparen'
  | 'comma'
  | 'bracket'
  | 'or'
  | 'and'
  | 'not'
  | 'op'
  | 'string'
  | 'regex'
  | 'atom';

interface Token {
  kind: TokenKind;
  value: string;
  /** True when directly adjacent to the previous token with no intervening whitespace. */
  adjacent: boolean;
}

const WORD_COMPARATORS = new Set([
  'CONTAINS',
  'STARTSWITH',
  'ENDSWITH',
  'LIKE',
  'ILIKE',
  'MATCHES',
]);

const ARITHMETIC_OPS = new Set(['+', '-', '*', '/', '%']);

function tokenizeFilterExpr(input: string): { ok: true; tokens: Token[] } | { ok: false; reason: string } {
  const tokens: Token[] = [];
  let i = 0;

  while (i < input.length) {
    const startWs = i;
    while (i < input.length && /\s/.test(input[i])) i++;
    if (i >= input.length) break;

    const adjacent = tokens.length > 0 && i === startWs;
    const ch = input[i];
    const next = input[i + 1];

    // Delimiters
    if (ch === '(') {
      tokens.push({ kind: 'lparen', value: '(', adjacent });
      i++;
      continue;
    }
    if (ch === ')') {
      tokens.push({ kind: 'rparen', value: ')', adjacent });
      i++;
      continue;
    }
    if (ch === ',') {
      tokens.push({ kind: 'comma', value: ',', adjacent });
      i++;
      continue;
    }

    // Balanced [...] block (subsearch or list literal)
    if (ch === '[') {
      const start = i;
      let depth = 0;
      let q: '"' | "'" | null = null;
      let glued = false;
      while (i < input.length) {
        const c = input[i];
        if (q) {
          if (glued && c === '\\' && i + 1 < input.length) {
            i += 2;
            continue;
          }
          if (c === q) {
            q = null;
            glued = false;
          }
        } else if (c === '"' || c === "'") {
          glued = c === '"' && isGluedUnmappedDotAt(input, i);
          q = c;
        } else if (c === '[') {
          depth++;
        } else if (c === ']') {
          depth--;
          if (depth === 0) {
            i++;
            break;
          }
        }
        i++;
      }
      if (depth !== 0 || q !== null) {
        return { ok: false, reason: 'Unclosed bracket expression' };
      }
      const rawBracket = normalizeWhitespaceOutsideLiterals(input.slice(start, i));
      tokens.push({ kind: 'bracket', value: rawBracket, adjacent });
      continue;
    }

    // Logical symbolic operators
    if (ch === '|' && next === '|') {
      tokens.push({ kind: 'or', value: 'OR', adjacent });
      i += 2;
      continue;
    }
    if (ch === '&' && next === '&') {
      tokens.push({ kind: 'and', value: 'AND', adjacent });
      i += 2;
      continue;
    }

    // Symbolic comparators
    if (
      (ch === '!' && (next === '=' || next === '~')) ||
      (ch === '=' && next === '~') ||
      (ch === '<' && (next === '=' || next === '>')) ||
      (ch === '>' && next === '=')
    ) {
      tokens.push({ kind: 'op', value: ch + next, adjacent });
      i += 2;
      continue;
    }
    if (ch === '=' || ch === '<' || ch === '>') {
      tokens.push({ kind: 'op', value: ch, adjacent });
      i++;
      continue;
    }

    // Quoted strings
    if (ch === '"' || ch === "'") {
      const quote = ch;
      const start = i;
      i++;
      while (i < input.length && input[i] !== quote) {
        i++;
      }
      if (i >= input.length) {
        return { ok: false, reason: 'Unclosed string literal' };
      }
      i++;
      tokens.push({ kind: 'string', value: input.slice(start, i), adjacent });
      continue;
    }

    // Regex literal after a comparator (=, !=, =~, !~, <>)
    const prevTok = tokens[tokens.length - 1];
    if (ch === '/' && prevTok?.kind === 'op' && hasClosingRegexSlash(input, i + 1)) {
      const start = i;
      i++;
      while (i < input.length) {
        if (input[i] === '\\' && i + 1 < input.length) {
          i += 2;
          continue;
        }
        if (input[i] === '/') {
          i++;
          while (i < input.length && /[igmsuy]/.test(input[i])) i++;
          break;
        }
        i++;
      }
      tokens.push({ kind: 'regex', value: input.slice(start, i), adjacent });
      continue;
    }

    // Bare atom (identifier, dotted field path, number, wildcard, CIDR, unquoted path, glued unmapped."...")
    const start = i;
    while (i < input.length) {
      const c = input[i];
      const n = input[i + 1];
      if (/\s/.test(c)) break;
      if (c === '(' || c === ')' || c === '[' || c === ']' || c === ',') break;
      if (c === '=' || c === '<' || c === '>') break;
      if (c === '!' && (n === '=' || n === '~')) break;
      if ((c === '|' && n === '|') || (c === '&' && n === '&')) break;
      if (c === '"' || c === "'") {
        // Glued `unmapped."foo.bar"` field path segment stays one atom.
        if (c === '"' && isGluedUnmappedDotAt(input, i, start)) {
          i++;
          while (i < input.length) {
            if (input[i] === '\\' && i + 1 < input.length) {
              i += 2;
              continue;
            }
            if (input[i] === '"') {
              i++;
              break;
            }
            i++;
          }
          continue;
        }
        break;
      }
      i++;
    }
    const raw = input.slice(start, i);
    if (!raw) {
      return { ok: false, reason: `Unexpected character '${ch}'` };
    }
    const upper = raw.toUpperCase();
    if (upper === 'OR') {
      tokens.push({ kind: 'or', value: 'OR', adjacent });
    } else if (upper === 'AND') {
      tokens.push({ kind: 'and', value: 'AND', adjacent });
    } else if (upper === 'NOT') {
      tokens.push({ kind: 'not', value: 'NOT', adjacent });
    } else {
      tokens.push({ kind: 'atom', value: raw, adjacent });
    }
  }

  return { ok: true, tokens };
}

type ExprNode =
  | { kind: 'condition'; text: string; field: string | null }
  | { kind: 'group'; inner: ExprNode }
  | { kind: 'not'; inner: ExprNode }
  | { kind: 'and'; items: ExprNode[] }
  | { kind: 'or'; items: ExprNode[] };

class ExprParser {
  private pos = 0;
  private depth = 0;
  private static readonly MAX_DEPTH = 64;

  constructor(
    private readonly tokens: Token[],
    private readonly precedence: 'search' | 'where',
  ) {}

  private peek(offset = 0): Token | undefined {
    return this.tokens[this.pos + offset];
  }

  private consume(): Token {
    return this.tokens[this.pos++];
  }

  parseAll(): ExprNode {
    if (this.tokens.length === 0) {
      throw new Error('Empty expression');
    }
    const expr = this.precedence === 'search' ? this.parseSearchAnd() : this.parseWhereOr();
    if (this.pos < this.tokens.length) {
      throw new Error(`Unexpected token '${this.tokens[this.pos].value}'`);
    }
    return expr;
  }

  private parseSearchAnd(): ExprNode {
    const items: ExprNode[] = [this.parseSearchOr()];
    while (this.pos < this.tokens.length) {
      const next = this.peek()!;
      if (next.kind === 'rparen') break;
      if (next.kind === 'and') {
        this.consume();
        if (!this.peek() || this.peek()!.kind === 'rparen' || this.peek()!.kind === 'and' || this.peek()!.kind === 'or') {
          throw new Error('Expected condition after AND');
        }
        items.push(this.parseSearchOr());
        continue;
      }
      if (next.kind === 'or') {
        // Handled by caller or invalid here
        break;
      }
      // Implicit AND
      items.push(this.parseSearchOr());
    }
    return items.length === 1 ? items[0] : { kind: 'and', items };
  }

  private parseSearchOr(): ExprNode {
    const items: ExprNode[] = [this.parseNot()];
    while (this.peek()?.kind === 'or') {
      this.consume();
      if (!this.peek() || this.peek()!.kind === 'rparen' || this.peek()!.kind === 'or' || this.peek()!.kind === 'and') {
        throw new Error('Expected condition after OR');
      }
      items.push(this.parseNot());
    }
    return items.length === 1 ? items[0] : { kind: 'or', items };
  }

  private parseWhereOr(): ExprNode {
    const items: ExprNode[] = [this.parseWhereAnd()];
    while (this.peek()?.kind === 'or') {
      this.consume();
      if (!this.peek() || this.peek()!.kind === 'rparen' || this.peek()!.kind === 'or' || this.peek()!.kind === 'and') {
        throw new Error('Expected condition after OR');
      }
      items.push(this.parseWhereAnd());
    }
    return items.length === 1 ? items[0] : { kind: 'or', items };
  }

  private parseWhereAnd(): ExprNode {
    const items: ExprNode[] = [this.parseNot()];
    while (this.pos < this.tokens.length) {
      const next = this.peek()!;
      if (next.kind === 'rparen' || next.kind === 'or') break;
      if (next.kind === 'and') {
        this.consume();
        if (!this.peek() || this.peek()!.kind === 'rparen' || this.peek()!.kind === 'and' || this.peek()!.kind === 'or') {
          throw new Error('Expected condition after AND');
        }
        items.push(this.parseNot());
        continue;
      }
      items.push(this.parseNot());
    }
    return items.length === 1 ? items[0] : { kind: 'and', items };
  }

  private parseNot(): ExprNode {
    if (this.peek()?.kind === 'not') {
      this.consume();
      const next = this.peek();
      if (!next || next.kind === 'rparen' || next.kind === 'and' || next.kind === 'or') {
        throw new Error('Expected expression after NOT');
      }
      return { kind: 'not', inner: this.parsePrimary() };
    }
    return this.parsePrimary();
  }

  private parsePrimary(): ExprNode {
    const tok = this.peek();
    if (!tok) {
      throw new Error('Unexpected end of expression');
    }
    if (tok.kind === 'lparen') {
      this.depth++;
      if (this.depth > ExprParser.MAX_DEPTH) {
        throw new Error('Expression nesting limit exceeded');
      }
      this.consume();
      if (this.peek()?.kind === 'rparen') {
        throw new Error('Empty parentheses');
      }
      const inner = this.precedence === 'search' ? this.parseSearchAnd() : this.parseWhereOr();
      if (this.peek()?.kind !== 'rparen') {
        throw new Error('Missing closing parenthesis');
      }
      this.consume();
      this.depth--;
      return { kind: 'group', inner };
    }
    if (tok.kind === 'rparen' || tok.kind === 'and' || tok.kind === 'or' || tok.kind === 'op' || tok.kind === 'comma') {
      throw new Error(`Unexpected token '${tok.value}'`);
    }
    return this.parseCondition();
  }

  /** Parse a function call `name(arg1, arg2, ...)`, returning its canonical string + first arg for pairing. */
  private parseFunctionCall(fnName: string): { text: string; key: string } {
    this.consume(); // '('
    const args: string[] = [];
    let currentParts: string[] = [];
    let depth = 1;

    while (this.pos < this.tokens.length && depth > 0) {
      const t = this.consume();
      if (t.kind === 'lparen') {
        depth++;
        currentParts.push('(');
      } else if (t.kind === 'rparen') {
        depth--;
        if (depth === 0) {
          if (currentParts.length > 0) {
            args.push(joinExprParts(currentParts));
          }
          break;
        }
        currentParts.push(')');
      } else if (t.kind === 'comma' && depth === 1) {
        args.push(joinExprParts(currentParts));
        currentParts = [];
      } else {
        currentParts.push(t.value);
      }
    }

    if (depth !== 0) {
      throw new Error(`Unclosed function call '${fnName}('`);
    }
    const text = `${fnName}(${args.join(', ')})`;
    const firstArg = args[0]?.trim() || '';
    const key = firstArg ? `${fnName.toLowerCase()}(${firstArg})` : `${fnName.toLowerCase()}()`;
    return { text, key };
  }

  /** Read a single RHS operand (string, regex, function call, or atom). */
  private parseValueOperand(): string {
    const t = this.peek();
    if (!t || t.kind === 'rparen' || t.kind === 'and' || t.kind === 'or' || t.kind === 'comma') {
      throw new Error('Expected value operand');
    }
    if (t.kind === 'lparen') {
      // Parenthesized arithmetic / sub-expression on RHS (e.g. `where a > (b + c)`).
      this.consume();
      const parts: string[] = [];
      let depth = 1;
      while (this.pos < this.tokens.length && depth > 0) {
        const cur = this.consume();
        if (cur.kind === 'lparen') {
          depth++;
          parts.push('(');
        } else if (cur.kind === 'rparen') {
          depth--;
          if (depth === 0) break;
          parts.push(')');
        } else {
          parts.push(cur.value);
        }
      }
      if (depth !== 0) throw new Error('Unclosed parenthesis in value');
      return `(${joinExprParts(parts)})`;
    }
    if (t.kind === 'atom' && this.peek(1)?.kind === 'lparen' && this.peek(1)?.adjacent) {
      const fn = this.consume();
      return this.parseFunctionCall(fn.value).text;
    }
    if (t.kind === 'string' || t.kind === 'regex' || t.kind === 'atom' || t.kind === 'bracket') {
      return this.consume().value;
    }
    throw new Error(`Unexpected value token '${t.value}'`);
  }

  /** Parse an arithmetic value chain on RHS in `where` mode (e.g. `10 * b` in `where a > 10 * b`). */
  private parseValueExpression(): string {
    let acc = this.parseValueOperand();
    while (
      this.precedence === 'where' &&
      this.peek()?.kind === 'atom' &&
      ARITHMETIC_OPS.has(this.peek()!.value) &&
      !this.peek()!.adjacent
    ) {
      const opTok = this.consume();
      const rhs = this.parseValueOperand();
      acc = `${acc} ${opTok.value} ${rhs}`;
    }
    return acc;
  }

  private parseInList(): string {
    const next = this.peek();
    if (!next) throw new Error('Expected list after IN');

    if (next.kind === 'bracket') {
      return this.consume().value;
    }
    if (next.kind === 'atom' && this.peek(1)?.kind === 'lparen' && this.peek(1)?.adjacent) {
      const fn = this.consume();
      return this.parseFunctionCall(fn.value).text;
    }
    if (next.kind !== 'lparen') {
      throw new Error('Expected parenthesized list after IN');
    }
    this.consume(); // '('
    const items: string[] = [];
    if (this.peek()?.kind === 'rparen') {
      throw new Error('Empty IN list');
    }
    while (this.pos < this.tokens.length) {
      items.push(this.parseValueOperand());
      const sep = this.peek();
      if (sep?.kind === 'comma') {
        this.consume();
        continue;
      }
      if (sep?.kind === 'rparen') {
        this.consume();
        return `(${items.join(', ')})`;
      }
      throw new Error('Expected comma or closing parenthesis in IN list');
    }
    throw new Error('Unclosed IN list');
  }

  private parseCondition(): ExprNode {
    const first = this.consume();

    // Function call LHS: `func(args)` optionally followed by comparator + value
    if (first.kind === 'atom' && this.peek()?.kind === 'lparen' && this.peek()?.adjacent) {
      const fn = this.parseFunctionCall(first.value);
      return this.maybeFinishComparison(fn.text, fn.key);
    }

    // Build LHS (handle arithmetic LHS only in `where`, matching search_expr.rs)
    let lhs = first.value;
    let lhsField: string | null = first.kind === 'atom' || first.kind === 'string' ? first.value : null;

    while (
      this.precedence === 'where' &&
      this.peek()?.kind === 'atom' &&
      ARITHMETIC_OPS.has(this.peek()!.value) &&
      !this.peek()!.adjacent &&
      this.peek(1) != null
    ) {
      const opTok = this.consume();
      const rhs = this.parseValueOperand();
      lhs = `${lhs} ${opTok.value} ${rhs}`;
      lhsField = lhs;
    }

    return this.maybeFinishComparison(lhs, lhsField);
  }

  private maybeFinishComparison(lhs: string, fieldKey: string | null): ExprNode {
    const next = this.peek();
    if (!next) {
      return { kind: 'condition', text: lhs, field: fieldKey };
    }

    // Symbolic comparator: `field=val`, `field!=val`, `field>=val`, etc.
    if (next.kind === 'op') {
      const op = this.consume().value;
      const rhs = this.parseValueExpression();
      const spacedOp = this.precedence === 'where' ? ` ${op} ` : op;
      return {
        kind: 'condition',
        text: `${lhs}${spacedOp}${rhs}`,
        field: fieldKey ?? lhs,
      };
    }

    // `field IN (...)` / `field NOT IN (...)`
    if (next.kind === 'atom' && next.value.toUpperCase() === 'IN') {
      this.consume();
      const list = this.parseInList();
      return {
        kind: 'condition',
        text: `${lhs} IN ${list}`,
        field: fieldKey ?? lhs,
      };
    }
    if (next.kind === 'not' && this.peek(1)?.kind === 'atom' && this.peek(1)!.value.toUpperCase() === 'IN') {
      this.consume();
      this.consume();
      const list = this.parseInList();
      return {
        kind: 'condition',
        text: `${lhs} NOT IN ${list}`,
        field: fieldKey ?? lhs,
      };
    }

    // `field IS NULL` / `field IS NOT NULL`
    if (next.kind === 'atom' && next.value.toUpperCase() === 'IS') {
      const t1 = this.peek(1);
      const t2 = this.peek(2);
      if (t1?.kind === 'atom' && t1.value.toUpperCase() === 'NULL') {
        this.consume();
        this.consume();
        return { kind: 'condition', text: `${lhs} IS NULL`, field: fieldKey ?? lhs };
      }
      if (t1?.kind === 'not' && t2?.kind === 'atom' && t2.value.toUpperCase() === 'NULL') {
        this.consume();
        this.consume();
        this.consume();
        return { kind: 'condition', text: `${lhs} IS NOT NULL`, field: fieldKey ?? lhs };
      }
    }

    // `field EXISTS`
    if (next.kind === 'atom' && next.value.toUpperCase() === 'EXISTS') {
      this.consume();
      return { kind: 'condition', text: `${lhs} EXISTS`, field: fieldKey ?? lhs };
    }

    // Word comparators: `field CONTAINS "x"`, `field NOT LIKE "x"`, etc.
    if (next.kind === 'atom' && WORD_COMPARATORS.has(next.value.toUpperCase())) {
      const wordOp = this.consume().value.toUpperCase();
      const rhs = this.parseValueOperand();
      return {
        kind: 'condition',
        text: `${lhs} ${wordOp} ${rhs}`,
        field: fieldKey ?? lhs,
      };
    }
    if (
      next.kind === 'not' &&
      this.peek(1)?.kind === 'atom' &&
      WORD_COMPARATORS.has(this.peek(1)!.value.toUpperCase())
    ) {
      this.consume();
      const wordOp = this.consume().value.toUpperCase();
      const rhs = this.parseValueOperand();
      return {
        kind: 'condition',
        text: `${lhs} NOT ${wordOp} ${rhs}`,
        field: fieldKey ?? lhs,
      };
    }

    // Standalone keyword / quoted term (not a field filter)
    return { kind: 'condition', text: lhs, field: null };
  }
}

function joinExprParts(parts: string[]): string {
  let out = '';
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i];
    const prev = i > 0 ? parts[i - 1] : '';
    if (i > 0 && prev !== '(' && p !== ')' && p !== ',') {
      out += ' ';
    }
    out += p;
  }
  return out;
}

function normalizeWhitespaceOutsideLiterals(input: string): string {
  let out = '';
  let quote: '"' | "'" | null = null;
  let inGluedUnmappedQuote = false;
  let inRegex = false;
  let pendingSpace = false;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (quote) {
      out += ch;
      if (inGluedUnmappedQuote && ch === '\\' && i + 1 < input.length) {
        out += input[i + 1];
        i++;
        continue;
      }
      if (ch === quote) {
        quote = null;
        inGluedUnmappedQuote = false;
      }
      continue;
    }
    if (inRegex) {
      out += ch;
      if (ch === '\\' && i + 1 < input.length) {
        out += input[i + 1];
        i++;
        continue;
      }
      if (ch === '/') inRegex = false;
      continue;
    }
    if (/\s/.test(ch)) {
      if (out.length > 0) pendingSpace = true;
      continue;
    }
    if (pendingSpace) {
      out += ' ';
      pendingSpace = false;
    }
    if (ch === '"' || ch === "'") {
      inGluedUnmappedQuote = ch === '"' && isGluedUnmappedDotAt(input, i);
      quote = ch;
      out += ch;
      continue;
    }
    if (ch === '/') {
      if (isAfterRegexComparator(out, out.length) && hasClosingRegexSlash(input, i + 1)) {
        inRegex = true;
      }
      out += ch;
      continue;
    }
    out += ch;
  }
  return out.trim();
}

// ============================================================================
// AST -> Canonical Condition Lines
// ============================================================================

function emitExprLines(
  node: ExprNode,
  depth: number,
  groupPath: string,
  out: ParsedQueryLine[],
  fieldPrefix = '',
): void {
  switch (node.kind) {
    case 'condition':
      out.push({
        text: node.text,
        indent: depth,
        kind: 'condition',
        field: node.field ? `${fieldPrefix}${node.field}` : null,
        groupPath,
      });
      return;

    case 'not':
      if (node.inner.kind === 'condition') {
        out.push({
          text: `NOT ${node.inner.text}`,
          indent: depth,
          kind: 'condition',
          field: node.inner.field ? `${fieldPrefix}NOT ${node.inner.field}` : null,
          groupPath,
        });
        return;
      }
      out.push({ text: 'NOT (', indent: depth, kind: 'structural', field: null, groupPath });
      emitExprLines(
        node.inner.kind === 'group' ? node.inner.inner : node.inner,
        depth + 1,
        `${groupPath}/not`,
        out,
        fieldPrefix,
      );
      out.push({ text: ')', indent: depth, kind: 'structural', field: null, groupPath });
      return;

    case 'group':
      out.push({ text: '(', indent: depth, kind: 'structural', field: null, groupPath });
      emitExprLines(node.inner, depth + 1, `${groupPath}/g`, out, fieldPrefix);
      out.push({ text: ')', indent: depth, kind: 'structural', field: null, groupPath });
      return;

    case 'and':
      for (const item of node.items) {
        emitExprLines(item, depth, groupPath, out, fieldPrefix);
      }
      return;

    case 'or':
      emitExprLines(node.items[0], depth, `${groupPath}/or0`, out, fieldPrefix);
      for (let i = 1; i < node.items.length; i++) {
        const branch = node.items[i];
        const branchPath = `${groupPath}/or${i}`;
        if (branch.kind === 'group') {
          out.push({ text: 'OR (', indent: depth, kind: 'structural', field: null, groupPath: branchPath });
          emitExprLines(branch.inner, depth + 1, branchPath, out, fieldPrefix);
          out.push({ text: ')', indent: depth, kind: 'structural', field: null, groupPath: branchPath });
        } else {
          out.push({ text: 'OR', indent: depth, kind: 'structural', field: null, groupPath: branchPath });
          emitExprLines(branch, depth, branchPath, out, fieldPrefix);
        }
      }
      return;
  }
}

function parseFilterExpression(
  text: string,
  precedence: 'search' | 'where',
): { ok: true; node: ExprNode } | { ok: false; reason: string } {
  const lexed = tokenizeFilterExpr(text);
  if (!lexed.ok) return lexed;
  if (lexed.tokens.length === 0) return { ok: false, reason: 'Empty filter expression' };
  try {
    const parser = new ExprParser(lexed.tokens, precedence);
    return { ok: true, node: parser.parseAll() };
  } catch (err) {
    return { ok: false, reason: err instanceof Error ? err.message : 'Invalid syntax' };
  }
}

/**
 * Parse an nPL query string into canonical structured condition lines.
 * Returns `{ ok: false, reason }` if the query has invalid syntax so the caller
 * can fall back to a wrapped word-level text diff.
 */
export function parseNplQueryToLines(query: string): ParseQueryLinesResult {
  const trimmed = (query ?? '').trim();
  if (!trimmed) {
    return { ok: true, lines: [] };
  }
  if (trimmed.length > MAX_DIFF_QUERY_CHARS) {
    return { ok: false, reason: 'Query exceeds diff size limit' };
  }

  const stripped = stripNplCommentsStrict(trimmed);
  if (!stripped.ok) return stripped;

  const cleaned = stripped.text.trim();
  if (!cleaned) {
    return { ok: true, lines: [] };
  }

  const split = splitPipeStagesStrict(cleaned);
  if (!split.ok) return split;

  const lines: ParsedQueryLine[] = [];

  for (let idx = 0; idx < split.stages.length; idx++) {
    const stage = split.stages[idx];
    if (idx === 0) {
      if (!stage) continue;
      const parsed = parseFilterExpression(stage, 'search');
      if (!parsed.ok) return parsed;
      emitExprLines(parsed.node, 0, 's0', lines);
      continue;
    }

    const cmdMatch = stage.match(/^([A-Za-z_][A-Za-z0-9_]*)(?:\s+([\s\S]*))?$/);
    if (!cmdMatch) {
      return { ok: false, reason: `Invalid pipe stage: ${stage}` };
    }
    const cmd = cmdMatch[1].toLowerCase();
    const rest = (cmdMatch[2] ?? '').trim();

    if (cmd === 'where' || cmd === 'search') {
      if (!rest) {
        return { ok: false, reason: `Missing expression after '| ${cmd}'` };
      }
      const parsed = parseFilterExpression(rest, cmd === 'where' ? 'where' : 'search');
      if (!parsed.ok) return parsed;

      if (parsed.node.kind === 'condition') {
        lines.push({
          text: `| ${cmd} ${parsed.node.text}`,
          indent: 0,
          kind: 'pipe',
          field: parsed.node.field ? `|${cmd}:${parsed.node.field}` : `|${cmd}`,
          groupPath: `p${idx}`,
        });
      } else {
        lines.push({
          text: `| ${cmd}`,
          indent: 0,
          kind: 'pipe',
          field: `|${cmd}`,
          groupPath: `p${idx}`,
        });
        emitExprLines(parsed.node, 1, `p${idx}`, lines, `${cmd}:`);
      }
      continue;
    }

    const normalizedArgs = rest ? normalizeWhitespaceOutsideLiterals(rest) : '';
    const display = normalizedArgs ? `| ${cmd} ${normalizedArgs}` : `| ${cmd}`;
    let pipeField = `|${cmd}`;
    if (cmd === 'eval') {
      const assignMatch = normalizedArgs.match(/^("[^"]+"|[A-Za-z_][A-Za-z0-9_.]*)\s*=/);
      if (assignMatch) {
        pipeField = `|eval:${assignMatch[1]}`;
      }
    }
    lines.push({
      text: display,
      indent: 0,
      kind: 'pipe',
      field: pipeField,
      groupPath: `p${idx}`,
    });
  }

  return { ok: true, lines };
}

// ============================================================================
// Intra-Line Token Diff (highlights only differing substrings/values)
// ============================================================================

function tokenizeForInlineDiff(text: string): string[] {
  const out: string[] = [];
  let i = 0;
  while (i < text.length) {
    const ch = text[i];
    if (/\s/.test(ch)) {
      const start = i;
      while (i < text.length && /\s/.test(text[i])) i++;
      out.push(text.slice(start, i));
      continue;
    }
    if (ch === '"' || ch === "'") {
      const start = i;
      const q = ch;
      i++;
      while (i < text.length && text[i] !== q) i++;
      if (i < text.length) i++;
      out.push(text.slice(start, i));
      continue;
    }
    if (
      (ch === '!' && (text[i + 1] === '=' || text[i + 1] === '~')) ||
      (ch === '=' && text[i + 1] === '~') ||
      (ch === '<' && (text[i + 1] === '=' || text[i + 1] === '>')) ||
      (ch === '>' && text[i + 1] === '=')
    ) {
      out.push(text.slice(i, i + 2));
      i += 2;
      continue;
    }
    if (/[(),=<>|[\]]/.test(ch)) {
      out.push(ch);
      i++;
      continue;
    }
    const start = i;
    while (i < text.length && !/[\s(),=<>|[\]"']/.test(text[i]) && !(text[i] === '!' && (text[i + 1] === '=' || text[i + 1] === '~'))) {
      i++;
    }
    if (i === start) {
      out.push(text[i]);
      i++;
    } else {
      out.push(text.slice(start, i));
    }
  }
  return out;
}

function mergeAdjacentSegments(segments: DiffSegment[]): DiffSegment[] {
  const merged: DiffSegment[] = [];
  for (const seg of segments) {
    if (!seg.text) continue;
    const last = merged[merged.length - 1];
    if (last && last.mark === seg.mark) {
      last.text += seg.text;
    } else {
      merged.push({ ...seg });
    }
  }
  return merged;
}

/**
 * Compute fine-grained intra-line diff segments for a paired `changed` row so
 * ONLY the differing token/value is highlighted on left, right, and inline.
 */
export function computeIntraLineSegments(
  leftText: string,
  rightText: string,
): {
  leftSegments: DiffSegment[];
  rightSegments: DiffSegment[];
  inlineSegments: DiffSegment[];
} {
  const leftTokens = tokenizeForInlineDiff(leftText);
  const rightTokens = tokenizeForInlineDiff(rightText);
  if (leftTokens.length + rightTokens.length > MAX_INLINE_DIFF_TOKENS) {
    return {
      leftSegments: [{ text: leftText, mark: 'removed' }],
      rightSegments: [{ text: rightText, mark: 'added' }],
      inlineSegments: [
        { text: leftText, mark: 'removed' },
        { text: rightText, mark: 'added' },
      ],
    };
  }
  const changes = diffArrays(leftTokens, rightTokens);

  const leftSegments: DiffSegment[] = [];
  const rightSegments: DiffSegment[] = [];
  const inlineSegments: DiffSegment[] = [];

  for (let i = 0; i < changes.length; i++) {
    const part = changes[i];
    const joined = part.value.join('');

    // Refine single long quoted strings (e.g. prose/descriptions) at word level
    const next = changes[i + 1];
    if (
      part.removed &&
      next?.added &&
      part.value.length === 1 &&
      next.value.length === 1 &&
      joined.length > 28 &&
      next.value[0].length > 28 &&
      joined.length + next.value[0].length <= MAX_WORD_DIFF_CHARS &&
      ((joined.startsWith('"') && next.value[0].startsWith('"')) ||
        (joined.startsWith("'") && next.value[0].startsWith("'")))
    ) {
      const subDiff = diffWordsWithSpace(joined, next.value[0]);
      for (const s of subDiff) {
        if (s.removed) {
          leftSegments.push({ text: s.value, mark: 'removed' });
          inlineSegments.push({ text: s.value, mark: 'removed' });
        } else if (s.added) {
          rightSegments.push({ text: s.value, mark: 'added' });
          inlineSegments.push({ text: s.value, mark: 'added' });
        } else {
          leftSegments.push({ text: s.value, mark: 'same' });
          rightSegments.push({ text: s.value, mark: 'same' });
          inlineSegments.push({ text: s.value, mark: 'same' });
        }
      }
      i++;
      continue;
    }

    if (part.removed) {
      leftSegments.push({ text: joined, mark: 'removed' });
      inlineSegments.push({ text: joined, mark: 'removed' });
    } else if (part.added) {
      rightSegments.push({ text: joined, mark: 'added' });
      inlineSegments.push({ text: joined, mark: 'added' });
    } else {
      leftSegments.push({ text: joined, mark: 'same' });
      rightSegments.push({ text: joined, mark: 'same' });
      inlineSegments.push({ text: joined, mark: 'same' });
    }
  }

  return {
    leftSegments: mergeAdjacentSegments(leftSegments),
    rightSegments: mergeAdjacentSegments(rightSegments),
    inlineSegments: mergeAdjacentSegments(inlineSegments),
  };
}

// ============================================================================
// Condition-Line Diffing & Hunk Pairing
// ============================================================================

function diffParsedLines(leftLines: ParsedQueryLine[], rightLines: ParsedQueryLine[]): DiffRow[] {
  if (leftLines.length + rightLines.length > MAX_DIFF_LINES) {
    const rows: DiffRow[] = [];
    for (const rem of leftLines) {
      rows.push(
        makeRemovedRow(
          rem.text,
          rem.indent,
          rem.kind === 'structural',
          rem.kind === 'structural' ? undefined : rem.text,
        ),
      );
    }
    for (const add of rightLines) {
      rows.push(makeAddedRow(add.text, add.indent, add.kind === 'structural'));
    }
    return rows;
  }

  const leftKeys = leftLines.map((l) => `${l.indent}::${l.text}`);
  const rightKeys = rightLines.map((l) => `${l.indent}::${l.text}`);
  const keyDiff = diffArrays(leftKeys, rightKeys);

  const rows: DiffRow[] = [];
  let li = 0;
  let ri = 0;

  let pendingRemoved: ParsedQueryLine[] = [];
  let pendingAdded: ParsedQueryLine[] = [];

  const flushHunk = () => {
    if (pendingRemoved.length === 0 && pendingAdded.length === 0) return;

    // Pair removed + added conditions that share a field and group position (indent/groupPath)
    const matchedRight = new Map<number, number>(); // removedIdx -> addedIdx
    const usedAdded = new Set<number>();

    // Pass 1: exact (field, indent, groupPath) match
    for (let rIdx = 0; rIdx < pendingRemoved.length; rIdx++) {
      const rem = pendingRemoved[rIdx];
      if (rem.kind === 'structural' || !rem.field) continue;
      const aIdx = pendingAdded.findIndex(
        (add, idx) =>
          !usedAdded.has(idx) &&
          add.kind !== 'structural' &&
          add.field === rem.field &&
          add.indent === rem.indent &&
          add.groupPath === rem.groupPath,
      );
      if (aIdx !== -1) {
        matchedRight.set(rIdx, aIdx);
        usedAdded.add(aIdx);
      }
    }

    // Pass 2: (field, indent) match inside the same hunk
    for (let rIdx = 0; rIdx < pendingRemoved.length; rIdx++) {
      if (matchedRight.has(rIdx)) continue;
      const rem = pendingRemoved[rIdx];
      if (rem.kind === 'structural' || !rem.field) continue;
      const aIdx = pendingAdded.findIndex(
        (add, idx) =>
          !usedAdded.has(idx) &&
          add.kind !== 'structural' &&
          add.field === rem.field &&
          add.indent === rem.indent,
      );
      if (aIdx !== -1) {
        matchedRight.set(rIdx, aIdx);
        usedAdded.add(aIdx);
      }
    }

    // Emit rows in stable top-to-bottom order
    let emittedAddedCursor = 0;
    for (let rIdx = 0; rIdx < pendingRemoved.length; rIdx++) {
      const rem = pendingRemoved[rIdx];
      const pairedAIdx = matchedRight.get(rIdx);
      if (pairedAIdx !== undefined) {
        while (emittedAddedCursor < pairedAIdx) {
          if (!usedAdded.has(emittedAddedCursor)) {
            const add = pendingAdded[emittedAddedCursor];
            rows.push(makeAddedRow(add.text, add.indent, add.kind === 'structural'));
          }
          emittedAddedCursor++;
        }
        const add = pendingAdded[pairedAIdx];
        const segs = computeIntraLineSegments(rem.text, add.text);
        rows.push({
          kind: 'changed',
          indent: add.indent,
          leftSegments: segs.leftSegments,
          rightSegments: segs.rightSegments,
          inlineSegments: segs.inlineSegments,
          structural: false,
          copyClause: rem.text,
        });
        if (emittedAddedCursor === pairedAIdx) emittedAddedCursor++;
      } else {
        rows.push(
          makeRemovedRow(
            rem.text,
            rem.indent,
            rem.kind === 'structural',
            rem.kind === 'structural' ? undefined : rem.text,
          ),
        );
      }
    }

    while (emittedAddedCursor < pendingAdded.length) {
      if (!usedAdded.has(emittedAddedCursor)) {
        const add = pendingAdded[emittedAddedCursor];
        rows.push(makeAddedRow(add.text, add.indent, add.kind === 'structural'));
      }
      emittedAddedCursor++;
    }

    pendingRemoved = [];
    pendingAdded = [];
  };

  for (const part of keyDiff) {
    if (part.removed) {
      for (let k = 0; k < part.value.length; k++) {
        pendingRemoved.push(leftLines[li++]);
      }
    } else if (part.added) {
      for (let k = 0; k < part.value.length; k++) {
        pendingAdded.push(rightLines[ri++]);
      }
    } else {
      flushHunk();
      for (let k = 0; k < part.value.length; k++) {
        const line = rightLines[ri];
        li++;
        ri++;
        rows.push({
          kind: 'same',
          indent: line.indent,
          leftSegments: [{ text: line.text, mark: 'same' }],
          rightSegments: [{ text: line.text, mark: 'same' }],
          inlineSegments: [{ text: line.text, mark: 'same' }],
          structural: line.kind === 'structural',
        });
      }
    }
  }
  flushHunk();

  return rows;
}

function makeAddedRow(text: string, indent: number, structural = false): DiffRow {
  return {
    kind: 'added',
    indent,
    leftSegments: [],
    rightSegments: [{ text, mark: 'same' }],
    inlineSegments: [{ text, mark: 'same' }],
    structural,
  };
}

function makeRemovedRow(text: string, indent: number, structural = false, copyClause?: string): DiffRow {
  return {
    kind: 'removed',
    indent,
    leftSegments: [{ text, mark: 'same' }],
    rightSegments: [],
    inlineSegments: [{ text, mark: 'same' }],
    structural,
    copyClause,
  };
}

/**
 * Fallback wrapped word-level text diff when either query fails to parse.
 * Never returns an empty diff when the raw strings differ.
 */
function buildFallbackWordDiff(leftQuery: string, rightQuery: string): DiffRow[] {
  const left = leftQuery.trim();
  const right = rightQuery.trim();
  if (left === right) {
    return left
      ? [
          {
            kind: 'same',
            indent: 0,
            leftSegments: [{ text: left, mark: 'same' }],
            rightSegments: [{ text: right, mark: 'same' }],
            inlineSegments: [{ text: right, mark: 'same' }],
          },
        ]
      : [];
  }

  if (!left && right) {
    return [makeAddedRow(right, 0)];
  }
  if (left && !right) {
    return [makeRemovedRow(left, 0, false, left)];
  }

  if (left.length + right.length > MAX_WORD_DIFF_CHARS) {
    return [
      {
        kind: 'changed',
        indent: 0,
        leftSegments: [{ text: left, mark: 'removed' }],
        rightSegments: [{ text: right, mark: 'added' }],
        inlineSegments: [
          { text: left, mark: 'removed' },
          { text: right, mark: 'added' },
        ],
        copyClause: left,
      },
    ];
  }

  const wordChanges = diffWordsWithSpace(left, right);
  const leftSegments: DiffSegment[] = [];
  const rightSegments: DiffSegment[] = [];
  const inlineSegments: DiffSegment[] = [];

  for (const part of wordChanges) {
    if (part.removed) {
      leftSegments.push({ text: part.value, mark: 'removed' });
      inlineSegments.push({ text: part.value, mark: 'removed' });
    } else if (part.added) {
      rightSegments.push({ text: part.value, mark: 'added' });
      inlineSegments.push({ text: part.value, mark: 'added' });
    } else {
      leftSegments.push({ text: part.value, mark: 'same' });
      rightSegments.push({ text: part.value, mark: 'same' });
      inlineSegments.push({ text: part.value, mark: 'same' });
    }
  }

  return [
    {
      kind: 'changed',
      indent: 0,
      leftSegments: mergeAdjacentSegments(leftSegments),
      rightSegments: mergeAdjacentSegments(rightSegments),
      inlineSegments: mergeAdjacentSegments(inlineSegments),
      copyClause: left,
    },
  ];
}

// ============================================================================
// Triage Hints Diff
// ============================================================================

interface HintLine {
  category: 'ignore_when' | 'suspicious_when' | 'context';
  text: string;
}

function extractHintLines(hints: AiTriageHints | null | undefined): HintLine[] {
  if (!hints) return [];
  const out: HintLine[] = [];
  for (const item of hints.ignore_when ?? []) {
    const trimmed = item.trim();
    if (trimmed) out.push({ category: 'ignore_when', text: `Ignore when: ${trimmed}` });
  }
  for (const item of hints.suspicious_when ?? []) {
    const trimmed = item.trim();
    if (trimmed) out.push({ category: 'suspicious_when', text: `Suspicious when: ${trimmed}` });
  }
  const ctx = hints.context?.trim();
  if (ctx) {
    out.push({ category: 'context', text: `Context: ${ctx}` });
  }
  return out;
}

function diffTriageHints(
  left: RuleVersionDiffSnapshot,
  right: RuleVersionDiffSnapshot,
): { section: DiffSection; changed: number; added: number; removed: number } {
  const leftCaptured = left.metadata_snapshot != null;
  const rightCaptured = right.metadata_snapshot != null;

  if (!leftCaptured || !rightCaptured) {
    return {
      section: {
        id: 'triage_hints',
        title: 'Triage hints',
        note: 'Not captured in older versions',
        hasChanges: false,
        notCaptured: true,
        rows: [],
      },
      changed: 0,
      added: 0,
      removed: 0,
    };
  }

  const leftHints = extractHintLines(left.metadata_snapshot?.ai_triage_hints);
  const rightHints = extractHintLines(right.metadata_snapshot?.ai_triage_hints);

  const leftParsed: ParsedQueryLine[] = leftHints.map((h, i) => ({
    text: h.text,
    indent: 0,
    kind: 'condition',
    field: h.category === 'context' ? 'context' : `${h.category}:${i}`,
    groupPath: h.category,
  }));
  const rightParsed: ParsedQueryLine[] = rightHints.map((h, i) => ({
    text: h.text,
    indent: 0,
    kind: 'condition',
    field: h.category === 'context' ? 'context' : `${h.category}:${i}`,
    groupPath: h.category,
  }));

  const rows = diffParsedLines(leftParsed, rightParsed);
  let changed = 0;
  let added = 0;
  let removed = 0;
  for (const r of rows) {
    if (r.kind === 'changed') changed++;
    else if (r.kind === 'added') added++;
    else if (r.kind === 'removed') removed++;
  }

  const hasChanges = changed + added + removed > 0;
  if (!hasChanges) {
    return {
      section: {
        id: 'triage_hints',
        title: 'Triage hints',
        note: 'No changes',
        hasChanges: false,
        rows: [],
      },
      changed: 0,
      added: 0,
      removed: 0,
    };
  }

  // Strip copyClause from hints rows (Copy clause is for query conditions)
  const cleanRows = rows.map((r) => ({ ...r, copyClause: undefined }));
  const parts: string[] = [];
  if (changed > 0) parts.push(`${changed} changed`);
  if (added > 0) parts.push(`${added} added`);
  if (removed > 0) parts.push(`${removed} removed`);

  return {
    section: {
      id: 'triage_hints',
      title: 'Triage hints',
      note: parts.join(', '),
      hasChanges: true,
      rows: cleanRows,
    },
    changed,
    added,
    removed,
  };
}

// ============================================================================
// Settings (YAML Frontmatter) Diff
// ============================================================================

const SETTINGS_KEY_ORDER = [
  'title',
  'description',
  'author',
  'severity',
  'mode',
  'detection_mode',
  'dataset',
  'baseline_version',
  'schedule',
  'lookback',
  'folder',
  'alert_mode',
  'mitre_tactics',
  'mitre_techniques',
  'tags',
  'reference_url',
  'playbook',
  'enabled',
] as const;

type SettingsKey = (typeof SETTINGS_KEY_ORDER)[number];

function normalizeListValue(val: string[] | string | null | undefined): string {
  if (Array.isArray(val)) {
    return val
      .map((s) => s.trim())
      .filter(Boolean)
      .join(', ');
  }
  if (typeof val === 'string') {
    return val
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
      .join(', ');
  }
  return '';
}

function normalizeDetectionMode(raw: string | null | undefined): string {
  if (!raw) return '';
  const lower = raw.trim().toLowerCase();
  if (lower === 'real-time' || lower === 'realtime') return 'realtime';
  if (lower === 'scheduled') return 'scheduled';
  return lower;
}

function extractSettingsMap(
  snap: RuleVersionDiffSnapshot,
  includeExtendedSnapshot: boolean,
): Record<SettingsKey, string> {
  const meta = snap.metadata_snapshot;
  const clean = (v: string | number | null | undefined) => (v == null ? '' : String(v).trim());

  const map: Record<SettingsKey, string> = {
    title: clean(snap.name),
    description: clean(snap.description),
    author: '',
    severity: clean(snap.severity).toLowerCase(),
    mode: '',
    detection_mode: '',
    dataset: '',
    baseline_version: '',
    schedule: '',
    lookback: '',
    folder: '',
    alert_mode: '',
    mitre_tactics: '',
    mitre_techniques: '',
    tags: '',
    reference_url: '',
    playbook: '',
    enabled: includeExtendedSnapshot ? '' : String(Boolean(snap.enabled)),
  };

  if (includeExtendedSnapshot && meta) {
    map.author = clean(meta.author);
    map.mode = clean(meta.mode).toLowerCase();
    map.detection_mode = normalizeDetectionMode(meta.detection_mode);
    map.dataset = clean(meta.dataset).toLowerCase() || 'logs';
    map.baseline_version = meta.baseline_version != null ? String(meta.baseline_version) : '';
    map.schedule = clean(meta.schedule);
    map.lookback = clean(meta.lookback);
    map.folder = clean(meta.folder);
    map.alert_mode = clean(meta.alert_mode).toLowerCase() || 'grouped';
    map.mitre_tactics = normalizeListValue(meta.mitre_tactics);
    map.mitre_techniques = normalizeListValue(meta.mitre_techniques);
    map.tags = normalizeListValue(meta.tags);
    map.reference_url = clean(meta.reference_url);
    const pb = clean(meta.playbook);
    map.playbook = pb === 'none' ? '' : pb;
  }

  return map;
}

function diffSettings(
  left: RuleVersionDiffSnapshot,
  right: RuleVersionDiffSnapshot,
  settingsLineRange?: [number, number],
): { section: DiffSection; changed: number; added: number; removed: number } {
  const bothHaveSnapshot = left.metadata_snapshot != null && right.metadata_snapshot != null;
  const leftMap = extractSettingsMap(left, bothHaveSnapshot);
  const rightMap = extractSettingsMap(right, bothHaveSnapshot);

  const rows: DiffRow[] = [];
  let changed = 0;
  let added = 0;
  let removed = 0;

  for (const key of SETTINGS_KEY_ORDER) {
    const lVal = leftMap[key];
    const rVal = rightMap[key];
    if (lVal === rVal) continue;

    if (!lVal && rVal) {
      added++;
      rows.push(makeAddedRow(`${key}: ${rVal}`, 0));
    } else if (lVal && !rVal) {
      removed++;
      rows.push(makeRemovedRow(`${key}: ${lVal}`, 0));
    } else {
      changed++;
      const leftText = `${key}: ${lVal}`;
      const rightText = `${key}: ${rVal}`;
      const segs = computeIntraLineSegments(leftText, rightText);
      rows.push({
        kind: 'changed',
        indent: 0,
        leftSegments: segs.leftSegments,
        rightSegments: segs.rightSegments,
        inlineSegments: segs.inlineSegments,
      });
    }
  }

  const hasChanges = rows.length > 0;
  const linePrefix =
    settingsLineRange && settingsLineRange[1] >= settingsLineRange[0]
      ? `Lines ${settingsLineRange[0]} to ${settingsLineRange[1]}, `
      : '';

  let note: string;
  if (!hasChanges) {
    if (!bothHaveSnapshot) {
      note = 'Extended settings not captured in older versions';
    } else {
      note = linePrefix ? `${linePrefix}no changes` : 'No changes';
    }
  } else {
    const parts: string[] = [];
    if (changed > 0) parts.push(`${changed} changed`);
    if (added > 0) parts.push(`${added} added`);
    if (removed > 0) parts.push(`${removed} removed`);
    const suffix = !bothHaveSnapshot ? ', extended settings not captured in older versions' : '';
    note = `${linePrefix}${parts.join(', ')}${suffix}`;
  }

  return {
    section: {
      id: 'settings',
      title: 'Settings',
      note,
      hasChanges,
      ...(bothHaveSnapshot ? {} : { notCaptured: true }),
      rows,
    },
    changed,
    added,
    removed,
  };
}

// ============================================================================
// Top-Level Rule Version Diff API
// ============================================================================

/** Build a `RuleVersionDiffSnapshot` from the live editor draft state (for comparing against unsaved edits). */
export function buildDraftDiffSnapshot(params: {
  query: string;
  metadata: DetectionMetadata;
  triageHints: AiTriageHints;
}): RuleVersionDiffSnapshot {
  const { query, metadata, triageHints } = params;
  const splitCsv = (raw?: string): string[] =>
    (raw ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

  const mode = metadata.mode || 'staging';
  return {
    query,
    name: metadata.title?.trim() || '',
    description: metadata.description ?? '',
    severity: metadata.severity || 'medium',
    enabled: mode !== 'staging' && mode !== 'paused',
    metadata_snapshot: {
      author: metadata.author || null,
      mode,
      detection_mode: metadata.detection_mode || 'realtime',
      dataset: metadata.dataset || 'logs',
      baseline_version:
        metadata.baseline_version && /^\d+$/.test(metadata.baseline_version.trim())
          ? Number(metadata.baseline_version.trim())
          : null,
      folder: metadata.folder || null,
      alert_mode: metadata.alert_mode || 'grouped',
      mitre_tactics: splitCsv(metadata.mitre_tactics),
      mitre_techniques: splitCsv(metadata.mitre_techniques),
      tags: splitCsv(metadata.tags),
      playbook: metadata.playbook || null,
      schedule: metadata.schedule || null,
      lookback: metadata.lookback || null,
      reference_url: metadata.reference_url || null,
      ai_triage_hints: triageHints,
    },
  };
}

/**
 * Compare two rule snapshots (`left` = older, `right` = newer/current/draft) across
 * Query (AST-parsed condition diff), Triage hints, and Settings.
 * Changed sections are sorted first; unchanged sections appear after with `"No changes"`.
 */
export function diffRuleVersions(
  left: RuleVersionDiffSnapshot,
  right: RuleVersionDiffSnapshot,
  options: RuleDiffOptions = {},
): RuleDiffResult {
  // 1. Query diff
  const parsedLeft = parseNplQueryToLines(left.query);
  const parsedRight = parseNplQueryToLines(right.query);

  let querySection: DiffSection;
  let queryChanged = 0;
  let queryAdded = 0;
  let queryRemoved = 0;
  let queryFallback = false;

  const withinLineLimit =
    parsedLeft.ok &&
    parsedRight.ok &&
    parsedLeft.lines.length + parsedRight.lines.length <= MAX_DIFF_LINES;

  if (parsedLeft.ok && parsedRight.ok && withinLineLimit) {
    const rows = diffParsedLines(parsedLeft.lines, parsedRight.lines);
    let hasAnyDiff = false;
    for (const r of rows) {
      if (r.kind !== 'same') hasAnyDiff = true;
      if (r.kind === 'changed') queryChanged++;
      else if (r.kind === 'added' && !r.structural) queryAdded++;
      else if (r.kind === 'removed' && !r.structural) queryRemoved++;
    }

    const linePrefix =
      options.queryStartLine != null ? `Line ${options.queryStartLine}, ` : '';
    querySection = {
      id: 'query',
      title: 'Query',
      note: hasAnyDiff
        ? `${linePrefix}shown one condition per line`
        : 'No changes',
      hasChanges: hasAnyDiff,
      rows: hasAnyDiff ? rows : [],
    };
  } else {
    queryFallback = true;
    const reason = !parsedLeft.ok
      ? parsedLeft.reason
      : !parsedRight.ok
        ? parsedRight.reason
        : 'Query exceeds condition diff limit';
    const rows = buildFallbackWordDiff(left.query, right.query);
    const hasAnyDiff = rows.some((r) => r.kind !== 'same');
    for (const r of rows) {
      if (r.kind === 'changed') queryChanged++;
      else if (r.kind === 'added') queryAdded++;
      else if (r.kind === 'removed') queryRemoved++;
    }
    querySection = {
      id: 'query',
      title: 'Query',
      note: hasAnyDiff ? 'Showing wrapped text diff' : 'No changes',
      hasChanges: hasAnyDiff,
      fallback: true,
      fallbackReason: reason,
      rows: hasAnyDiff ? rows : [],
    };
  }

  // 2. Triage hints diff
  const hintsDiff = diffTriageHints(left, right);

  // 3. Settings diff
  const settingsDiff = diffSettings(left, right, options.settingsLineRange);

  // Sort changed sections first while keeping canonical Query -> Triage hints -> Settings order within each group
  const allSections: DiffSection[] = [querySection, hintsDiff.section, settingsDiff.section];
  const sections = [
    ...allSections.filter((s) => s.hasChanges),
    ...allSections.filter((s) => !s.hasChanges),
  ];

  const hasChanges = allSections.some((s) => s.hasChanges);

  // Build plain-English summary line
  const summaryParts: string[] = [];
  const queryParts: string[] = [];
  if (queryChanged > 0) {
    queryParts.push(
      queryFallback
        ? 'query text changed'
        : `${queryChanged} ${queryChanged === 1 ? 'condition' : 'conditions'} changed`,
    );
  }
  if (queryAdded > 0) {
    queryParts.push(
      queryParts.length > 0
        ? `${queryAdded} added`
        : `${queryAdded} ${queryAdded === 1 ? 'condition' : 'conditions'} added`,
    );
  }
  if (queryRemoved > 0) {
    queryParts.push(
      queryParts.length > 0
        ? `${queryRemoved} removed`
        : `${queryRemoved} ${queryRemoved === 1 ? 'condition' : 'conditions'} removed`,
    );
  }
  if (queryParts.length === 0 && querySection.hasChanges) {
    queryParts.push('query grouping changed');
  }
  summaryParts.push(...queryParts);

  const hintParts: string[] = [];
  if (hintsDiff.changed > 0) {
    hintParts.push(`${hintsDiff.changed} ${hintsDiff.changed === 1 ? 'triage hint' : 'triage hints'} changed`);
  }
  if (hintsDiff.added > 0) {
    hintParts.push(
      hintParts.length > 0
        ? `${hintsDiff.added} added`
        : `${hintsDiff.added} ${hintsDiff.added === 1 ? 'triage hint' : 'triage hints'} added`,
    );
  }
  if (hintsDiff.removed > 0) {
    hintParts.push(
      hintParts.length > 0
        ? `${hintsDiff.removed} removed`
        : `${hintsDiff.removed} ${hintsDiff.removed === 1 ? 'triage hint' : 'triage hints'} removed`,
    );
  }
  summaryParts.push(...hintParts);

  const settingsTotal = settingsDiff.changed + settingsDiff.added + settingsDiff.removed;
  if (settingsTotal > 0) {
    const settingParts: string[] = [];
    if (settingsDiff.changed > 0) {
      settingParts.push(
        `${settingsDiff.changed} ${settingsDiff.changed === 1 ? 'setting' : 'settings'} changed`,
      );
    }
    if (settingsDiff.added > 0) {
      settingParts.push(
        settingParts.length > 0
          ? `${settingsDiff.added} added`
          : `${settingsDiff.added} ${settingsDiff.added === 1 ? 'setting' : 'settings'} added`,
      );
    }
    if (settingsDiff.removed > 0) {
      settingParts.push(
        settingParts.length > 0
          ? `${settingsDiff.removed} removed`
          : `${settingsDiff.removed} ${settingsDiff.removed === 1 ? 'setting' : 'settings'} removed`,
      );
    }
    summaryParts.push(...settingParts);
  }

  const target = options.noDiffTargetLabel ?? 'current';
  const summary = hasChanges ? summaryParts.join(', ') : `No differences from ${target}.`;

  return {
    sections,
    summary,
    hasChanges,
    queryFallback,
    counts: {
      queryChanged,
      queryAdded,
      queryRemoved,
      hintsChanged: hintsDiff.changed,
      hintsAdded: hintsDiff.added,
      hintsRemoved: hintsDiff.removed,
      settingsChanged: settingsDiff.changed,
      settingsAdded: settingsDiff.added,
      settingsRemoved: settingsDiff.removed,
    },
  };
}

// ============================================================================
// Plain-English Change Reason & Relative Time Formatting
// ============================================================================

/**
 * Convert stored `change_reason` codes into plain-English labels for the
 * Versions list, matching SPEC.md ("Say what was edited if known, otherwise 'Edited'").
 */
export function formatVersionChangeReason(
  version: Pick<
    RuleVersionResponse,
    'id' | 'change_reason' | 'reverted_from_version' | 'query' | 'name' | 'description' | 'severity' | 'enabled' | 'metadata_snapshot'
  >,
  predecessor?: RuleVersionResponse | null,
  allVersions?: ReadonlyArray<Pick<RuleVersionResponse, 'id' | 'version_number'>>,
): string {
  const raw = (version.change_reason ?? '').trim();
  const lower = raw.toLowerCase();

  if (lower === 'initial_creation') return 'Rule created';
  if (lower === 'repo_sync') return 'Synced from repository';
  if (lower === 'auto_tuning') return 'Tuned by pivt';
  if (lower === 'mode_change_to_realtime') return 'Switched to real-time';
  if (lower === 'mode_change_to_scheduled') return 'Switched to scheduled';

  if (lower === 'revert') {
    if (version.reverted_from_version != null) {
      const matchById = allVersions?.find((item) => item.id === version.reverted_from_version);
      const displayNum = matchById ? matchById.version_number : version.reverted_from_version;
      return `Restored from v${displayNum}`;
    }
    return 'Version restored';
  }

  if (lower === 'manual_edit') {
    if (predecessor) {
      const diff = diffRuleVersions(predecessor, version);
      const changedParts: string[] = [];
      if (diff.sections.some((s) => s.id === 'query' && s.hasChanges)) {
        changedParts.push('query');
      }
      if (diff.sections.some((s) => s.id === 'settings' && s.hasChanges)) {
        changedParts.push('settings');
      }
      if (diff.sections.some((s) => s.id === 'triage_hints' && s.hasChanges)) {
        changedParts.push('triage hints');
      }
      if (changedParts.length === 0) return 'Edited';
      const joined =
        changedParts.length === 1
          ? changedParts[0]
          : changedParts.length === 2
            ? `${changedParts[0]} and ${changedParts[1]}`
            : `${changedParts.slice(0, -1).join(', ')}, and ${changedParts[changedParts.length - 1]}`;
      return `${joined[0].toUpperCase()}${joined.slice(1)} edited`;
    }
    return 'Edited';
  }

  if (lower.startsWith('ai tuning triage hints approved')) {
    return 'Triage hint approved from AI tuning';
  }
  if (lower.startsWith('auto-tuning triage hints applied')) {
    return 'Triage hints applied by pivt';
  }
  if (lower.startsWith('silent rule paused via ai tuning')) {
    return 'Paused by pivt (silent rule)';
  }
  if (lower.startsWith('auto-tuning applied')) {
    return 'Tuned by pivt';
  }

  return raw || 'Edited';
}

export function formatRelativeVersionTime(iso: string): string {
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return iso;
  const diffMs = Date.now() - then;
  const sec = Math.max(1, Math.floor(diffMs / 1000));
  if (sec < 60) return 'just now';
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min}m ago`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return `${hr}h ago`;
  const day = Math.floor(hr / 24);
  if (day < 30) return `${day}d ago`;
  const mo = Math.floor(day / 30);
  if (mo < 12) return `${mo}mo ago`;
  return `${Math.floor(mo / 12)}y ago`;
}

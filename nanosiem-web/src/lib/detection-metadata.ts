// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Detection rule metadata parser
 * 
 * Parses YAML frontmatter from detection queries:
 * ---
 * title: Rule Name
 * author: dan
 * severity: medium
 * mode: live
 * detection_mode: realtime
 * tags: auth, brute-force
 * risk_score: auto
 * risk_entity: auto-detect
 * ---
 * 
 * event.type = "login" AND auth_result = "failure"
 */

import { datasetOfQuery } from '@/lib/dataset-prefix';

export const DEVIATIONS_ALERTING_DISABLED_REASON =
  'Behavioral detection rules on dataset=deviations support Staging and Live modes in nano 2.7.3 (not Alerting) to prevent alert fatigue before baseline bake-in.';

/**
 * True when a detection rule targets `dataset=deviations` (explicitly or via a
 * leading inline `dataset=deviations` / `dataset=deviation` query prefix).
 */
export function isDeviationsRule(dataset?: string | null, query?: string | null): boolean {
  const ds = dataset?.trim().toLowerCase();
  if (ds === 'deviations' || ds === 'deviation') return true;
  if (query && datasetOfQuery(query) === 'deviations') return true;
  return false;
}

export interface DetectionMetadata {
  title?: string;
  description?: string;
  author?: string;
  // `informational` is a real stored severity: keep it on a load/save
  // round trip instead of coercing it to `low` (NAN-5716).
  severity?: 'critical' | 'high' | 'medium' | 'low' | 'informational';
  mode?: 'staging' | 'live' | 'alerting' | 'paused';
  detection_mode?: 'realtime' | 'scheduled';
  // NAN-1561: dataset this rule queries. 'logs' (default UDM/OCSF), 'spans',
  // 'metrics', 'risk' (NAN-1805: derived accumulated-entity-risk grain), or
  // 'deviations' (2.7.3: nano/spool continuous behavioral measurements).
  // Non-logs datasets are scheduled-only — the editor forces scheduled mode
  // when this is set to a non-logs value.
  dataset?: 'logs' | 'spans' | 'metrics' | 'risk' | 'deviations';
  /** Pinned baseline semantics version for `dataset: deviations` rules. */
  baseline_version?: string;
  schedule?: string;
  lookback?: string; // e.g., "24h", "1h", "30m"
  folder?: string; // organization folder: network, identity, endpoint, cloud, stash
  alert_mode?: 'grouped' | 'per_event'; // alert mode: grouped (default) or per_event (1:1 mapping)
  tags?: string;
  narrative?: string;
  mitre_tactics?: string;
  mitre_techniques?: string;
  reference_url?: string; // Reference URL for more info (e.g., Sigma rule source, threat intel)
  // NAN-453: playbook auto-attach shorthand. Encoded as:
  //   omitted / ""  — mode='none'
  //   "adaptive"    — Shadow Investigator composes on wrap
  //   "pb_<typeid>" — attach that specific library playbook at firing time
  // Decoded server-side into the two-column form: (playbook_selector_mode, playbook_id).
  playbook?: string;
  // NOTE: risk_score and risk_entity are now set in-query using the | risk command
  // Example: | risk score=50 entity=user weight=0.5
}

export interface ParsedDetection {
  metadata: DetectionMetadata;
  query: string;
}

export interface FrontmatterEntry {
  key: string;
  value: string;
  /** 0-indexed line number in the normalized document (line 0 is the opening `---`). */
  line: number;
}

export interface FrontmatterBounds {
  /** Character offset of the opening `---` (0). */
  openStart: number;
  /** Character offset immediately after opening `---[ \t]*\r?\n` (start of YAML body). */
  openEnd: number;
  /** Character offset of the column-0 closing `---` delimiter. */
  closeStart: number;
  /** Character offset immediately after closing `---[ \t]*` (end of closing delimiter line, before `\r?\n`). */
  closeEnd: number;
  /** Character offset where the query body starts (after closing `---[ \t]*\r?\n`, or `text.length`). */
  queryStart: number;
}

const BLOCK_SCALAR_HEADER_REGEX = /^([|>])(?:([1-9])([-+])?|([-+])([1-9])?)?(?:[ \t]+#[\s\S]*)?$/;
const LEADING_YAML_INDICATOR_REGEX = /^[&*!|>%@`[\]{},?]|^[-?](?:[ \t]|$)/;
const RESERVED_YAML_LITERAL_REGEX = /^(?:~|null|true|false|yes|no|on|off)$/i;
const FORBIDDEN_METADATA_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/**
 * Locate the opening and closing column-0 `---` YAML frontmatter delimiters
 * without mis-matching indented `  ---` lines inside block-scalar values.
 */
export function findFrontmatterBounds(text: string): FrontmatterBounds | null {
  const openMatch = text.match(/^---[ \t]*\r?\n/);
  if (!openMatch) return null;
  const openEnd = openMatch[0].length;
  const rest = text.slice(openEnd);
  const closeMatch = rest.match(/(?:^|\r?\n)(---[ \t]*)(\r?\n|$)/);
  if (!closeMatch || closeMatch.index === undefined) return null;
  const leadingBreakLen = closeMatch[0].length - closeMatch[1].length - closeMatch[2].length;
  const closeStart = openEnd + closeMatch.index + leadingBreakLen;
  const closeEnd = closeStart + closeMatch[1].length;
  const queryStart = closeEnd + closeMatch[2].length;
  return { openStart: 0, openEnd, closeStart, closeEnd, queryStart };
}

function countLeadingSpaces(line: string): number {
  let n = 0;
  while (n < line.length && line[n] === ' ') n += 1;
  return n;
}

function isYamlBlankLine(line: string): boolean {
  return /^ *$/.test(line);
}

function stripInlineYamlComment(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.startsWith('#')) return '';
  return trimmed.replace(/[ \t]+#[\s\S]*$/, '').trimEnd();
}

function findClosingDoubleQuote(line: string, startIndex: number): number {
  let i = startIndex;
  while (i < line.length) {
    const ch = line[i];
    if (ch === '\\') {
      i += i + 1 < line.length ? 2 : 1;
      continue;
    }
    if (ch === '"') return i;
    i += 1;
  }
  return -1;
}

function findClosingSingleQuote(line: string, startIndex: number): number {
  let i = startIndex;
  while (i < line.length) {
    if (line[i] === "'") {
      if (line[i + 1] === "'") {
        i += 2;
        continue;
      }
      return i;
    }
    i += 1;
  }
  return -1;
}

function unquoteYamlSequenceItem(raw: string): string {
  const s = raw.trim();
  if (s.startsWith('"')) {
    const closeIdx = findClosingDoubleQuote(s, 1);
    if (closeIdx !== -1 && (s.slice(closeIdx + 1).trim() === '' || s.slice(closeIdx + 1).trim().startsWith('#'))) {
      return unescapeYamlDoubleQuoted(s.slice(1, closeIdx));
    }
  }
  if (s.startsWith("'")) {
    const closeIdx = findClosingSingleQuote(s, 1);
    if (closeIdx !== -1 && (s.slice(closeIdx + 1).trim() === '' || s.slice(closeIdx + 1).trim().startsWith('#'))) {
      return s.slice(1, closeIdx).replace(/''/g, "'");
    }
  }
  return stripInlineYamlComment(s);
}

/**
 * Fold block lines according to YAML 1.2 §8.1.3 (Folded Style):
 * - Single newline between normal lines folds to a single space.
 * - `k >= 1` empty lines between normal lines yield `k` newlines.
 * - More-indented lines (leading space/tab after stripping block indent)
 *   preserve line breaks before and after them.
 */
function foldBlockLines(lines: Array<{ text: string; isEmpty: boolean }>): string {
  let out = '';
  let i = 0;

  while (i < lines.length && lines[i].isEmpty) {
    out += '\n';
    i += 1;
  }

  let prevMoreIndented = false;
  let hasPrev = false;

  while (i < lines.length) {
    if (lines[i].isEmpty) {
      let emptyCount = 0;
      while (i < lines.length && lines[i].isEmpty) {
        emptyCount += 1;
        i += 1;
      }
      if (i >= lines.length) break;
      const nextMoreIndented = /^[ \t]/.test(lines[i].text);
      const newlineCount = prevMoreIndented || nextMoreIndented ? emptyCount + 1 : emptyCount;
      out += '\n'.repeat(newlineCount);
      out += lines[i].text;
      prevMoreIndented = nextMoreIndented;
      hasPrev = true;
      i += 1;
    } else {
      const moreIndented = /^[ \t]/.test(lines[i].text);
      if (hasPrev) {
        out += prevMoreIndented || moreIndented ? '\n' : ' ';
      }
      out += lines[i].text;
      prevMoreIndented = moreIndented;
      hasPrev = true;
      i += 1;
    }
  }

  return out;
}

function decodeBlockScalar(
  rawLines: string[],
  style: '|' | '>',
  blockIndent: number | null,
  chomp: '' | '-' | '+',
): string {
  if (blockIndent === null) {
    return chomp === '+' ? '\n'.repeat(rawLines.length) : '';
  }

  const mapped = rawLines.map((rawLine) => {
    if (isYamlBlankLine(rawLine) && rawLine.length <= blockIndent) {
      return { text: '', isEmpty: true };
    }
    return { text: rawLine.slice(blockIndent), isEmpty: false };
  });

  let trailingEmptyCount = 0;
  while (
    trailingEmptyCount < mapped.length &&
    mapped[mapped.length - 1 - trailingEmptyCount].isEmpty
  ) {
    trailingEmptyCount += 1;
  }

  const coreLines = mapped.slice(0, mapped.length - trailingEmptyCount);
  if (coreLines.length === 0) {
    return chomp === '+' ? '\n'.repeat(trailingEmptyCount) : '';
  }

  const body =
    style === '|'
      ? coreLines.map((l) => l.text).join('\n')
      : foldBlockLines(coreLines);

  if (chomp === '-') return body;
  if (chomp === '+') return `${body}\n${'\n'.repeat(trailingEmptyCount)}`;
  return `${body}\n`;
}

/**
 * Parse YAML frontmatter entries with their 0-indexed document line numbers.
 *
 * Supports:
 * - YAML literal (`|`, `|-`, `|+`) and folded (`>`, `>-`, `>+`) block scalars
 *   with optional explicit indentation indicator (e.g. `|2-`, `|-2`).
 * - Single-line and legacy multi-line double-quoted scalars (`"..."`).
 * - Single-line and multi-line single-quoted scalars (`'...'`, `''` escape).
 * - YAML block sequences (`key:\n  - a\n  - b` or column-0 `- a`), joined as `a, b`.
 * - Plain unquoted scalars (with inline `# comment` stripping).
 */
export function parseFrontmatterEntries(text: string): {
  entries: FrontmatterEntry[];
  query: string;
  hasFrontmatter: boolean;
} {
  const normalized = text.replace(/\r\n?/g, '\n');
  const bounds = findFrontmatterBounds(normalized);
  if (!bounds) {
    return { entries: [], query: normalized.trim(), hasFrontmatter: false };
  }

  const rawFrontmatter = normalized.slice(bounds.openEnd, bounds.closeStart);
  const frontmatter = rawFrontmatter.endsWith('\n') ? rawFrontmatter.slice(0, -1) : rawFrontmatter;
  const query = normalized.slice(bounds.queryStart).trim();
  const entries: FrontmatterEntry[] = [];

  if (!frontmatter) {
    return { entries, query, hasFrontmatter: true };
  }

  const lines = frontmatter.split('\n');
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      i += 1;
      continue;
    }

    // Top-level mapping key (column 0). Use `[\s\S]*` so Unicode line/paragraph
    // separators (`\u2028`, `\u2029`) in a value never drop the key.
    const keyMatch = line.match(/^([A-Za-z_][A-Za-z0-9_-]*)[ \t]*:([\s\S]*)$/);
    if (!keyMatch) {
      i += 1;
      continue;
    }

    const key = keyMatch[1];
    const rawValue = keyMatch[2].trim();
    const entryLine = i + 1;

    // 1. YAML block scalar (`|`, `|-`, `|+`, `>`, `>-`, `>+`, optional indent `1-9`)
    const blockMatch = rawValue.match(BLOCK_SCALAR_HEADER_REGEX);
    if (blockMatch) {
      const style = blockMatch[1] as '|' | '>';
      const indentStr = blockMatch[2] ?? blockMatch[5];
      const chomp = (blockMatch[3] ?? blockMatch[4] ?? '') as '' | '-' | '+';
      const explicitIndent = indentStr ? parseInt(indentStr, 10) : null;

      let blockIndent: number | null = explicitIndent;
      const rawBlockLines: string[] = [];
      let j = i + 1;

      while (j < lines.length) {
        const candidate = lines[j];
        if (isYamlBlankLine(candidate)) {
          rawBlockLines.push(candidate);
          j += 1;
          continue;
        }
        const leadSpaces = countLeadingSpaces(candidate);
        if (blockIndent === null) {
          if (leadSpaces === 0) break;
          blockIndent = leadSpaces;
        } else if (leadSpaces < blockIndent) {
          break;
        }
        rawBlockLines.push(candidate);
        j += 1;
      }

      entries.push({
        key,
        value: decodeBlockScalar(rawBlockLines, style, blockIndent, chomp),
        line: entryLine,
      });
      i = j;
      continue;
    }

    // 2. Empty value (or comment-only value) — check for a YAML block sequence
    //    (`  - item` or column-0 `- item`) for parity with backend `.npl` files.
    if (rawValue === '' || rawValue.startsWith('#')) {
      const seqItems: string[] = [];
      let j = i + 1;
      while (j < lines.length) {
        const seqLine = lines[j];
        if (/^[ \t]*$/.test(seqLine) || /^[ \t]*#/.test(seqLine)) {
          j += 1;
          continue;
        }
        const seqMatch = seqLine.match(/^[ \t]*-(?:[ \t]+([\s\S]*)|[ \t]*)$/);
        if (!seqMatch) break;
        const item = unquoteYamlSequenceItem(seqMatch[1] ?? '');
        if (item) seqItems.push(item);
        j += 1;
      }
      entries.push({ key, value: seqItems.join(', '), line: entryLine });
      i = j;
      continue;
    }

    // 3. Double-quoted scalar (single-line or legacy multi-line `"..."`)
    if (rawValue.startsWith('"')) {
      const closeIdx = findClosingDoubleQuote(rawValue, 1);
      if (closeIdx !== -1) {
        const after = rawValue.slice(closeIdx + 1).trim();
        if (after === '' || after.startsWith('#')) {
          entries.push({
            key,
            value: unescapeYamlDoubleQuoted(rawValue.slice(1, closeIdx)),
            line: entryLine,
          });
          i += 1;
          continue;
        }
      } else {
        // Legacy multi-line double-quoted scalar: scan until a closing `"` that
        // terminates its line. If an unescaped `"` appears mid-line (e.g. an
        // author mid-edit above `author: "hunt:..."`), bail out so subsequent
        // keys are never swallowed.
        let closedLine = -1;
        let closedCol = -1;
        for (let j = i + 1; j < lines.length; j++) {
          const idx = findClosingDoubleQuote(lines[j], 0);
          if (idx !== -1) {
            const after = lines[j].slice(idx + 1).trim();
            if (after === '' || after.startsWith('#')) {
              closedLine = j;
              closedCol = idx;
            }
            break;
          }
        }
        if (closedLine !== -1) {
          const parts = [
            rawValue.slice(1),
            ...lines.slice(i + 1, closedLine),
            lines[closedLine].slice(0, closedCol),
          ];
          entries.push({
            key,
            value: unescapeYamlDoubleQuoted(parts.join('\n')),
            line: entryLine,
          });
          i = closedLine + 1;
          continue;
        }
      }
    }

    // 4. Single-quoted scalar (single-line or multi-line `'...'`)
    if (rawValue.startsWith("'")) {
      const closeIdx = findClosingSingleQuote(rawValue, 1);
      if (closeIdx !== -1) {
        const after = rawValue.slice(closeIdx + 1).trim();
        if (after === '' || after.startsWith('#')) {
          entries.push({
            key,
            value: rawValue.slice(1, closeIdx).replace(/''/g, "'"),
            line: entryLine,
          });
          i += 1;
          continue;
        }
      } else {
        let closedLine = -1;
        let closedCol = -1;
        for (let j = i + 1; j < lines.length; j++) {
          const idx = findClosingSingleQuote(lines[j], 0);
          if (idx !== -1) {
            const after = lines[j].slice(idx + 1).trim();
            if (after === '' || after.startsWith('#')) {
              closedLine = j;
              closedCol = idx;
            }
            break;
          }
        }
        if (closedLine !== -1) {
          const parts = [
            rawValue.slice(1),
            ...lines.slice(i + 1, closedLine),
            lines[closedLine].slice(0, closedCol),
          ];
          entries.push({
            key,
            value: parts.join('\n').replace(/''/g, "'"),
            line: entryLine,
          });
          i = closedLine + 1;
          continue;
        }
      }
    }

    // 5. Plain unquoted scalar (strip trailing inline `# comment`)
    entries.push({ key, value: stripInlineYamlComment(rawValue), line: entryLine });
    i += 1;
  }

  return { entries, query, hasFrontmatter: true };
}

/**
 * Parse YAML frontmatter from a detection query
 */
export function parseDetectionMetadata(text: string): ParsedDetection {
  const { entries, query, hasFrontmatter } = parseFrontmatterEntries(text);
  if (!hasFrontmatter) {
    return {
      metadata: {},
      query,
    };
  }

  const metadata: DetectionMetadata = {};
  for (const entry of entries) {
    if (FORBIDDEN_METADATA_KEYS.has(entry.key)) continue;
    (metadata as Record<string, string>)[entry.key] = entry.value;
  }

  return {
    metadata,
    query,
  };
}

/**
 * Escape a value for a YAML 1.2 double-quoted scalar (NAN-2184 / NAN-6243).
 *
 * Escapes backslashes, double quotes, and every non-printable C0/DEL/C1 control
 * character plus Unicode line/paragraph separators (`\u0085`, `\u2028`, `\u2029`)
 * so both `yaml` and `serde_yaml` parse the output without error.
 *
 * This is deliberately NOT the nPL rule (`@/lib/npl-quote`), where backslash is
 * not an escape at all and an embedded quote has to be stripped instead.
 */
function escapeYamlDoubleQuoted(value: string): string {
  let out = '';
  for (let i = 0; i < value.length; i++) {
    const ch = value[i];
    const code = value.charCodeAt(i);
    switch (code) {
      case 0x5c: // '\'
        out += '\\\\';
        break;
      case 0x22: // '"'
        out += '\\"';
        break;
      case 0x00:
        out += '\\0';
        break;
      case 0x07:
        out += '\\a';
        break;
      case 0x08:
        out += '\\b';
        break;
      case 0x09:
        out += '\\t';
        break;
      case 0x0a:
        out += '\\n';
        break;
      case 0x0b:
        out += '\\v';
        break;
      case 0x0c:
        out += '\\f';
        break;
      case 0x0d:
        out += '\\r';
        break;
      case 0x1b:
        out += '\\e';
        break;
      case 0x2028:
        out += '\\u2028';
        break;
      case 0x2029:
        out += '\\u2029';
        break;
      default:
        if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) {
          out += `\\x${code.toString(16).toUpperCase().padStart(2, '0')}`;
        } else {
          out += ch;
        }
        break;
    }
  }
  return out;
}

/** Inverse of {@link escapeYamlDoubleQuoted} in a single pass (YAML 1.2 escapes). */
function unescapeYamlDoubleQuoted(value: string): string {
  return value.replace(
    /\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|(["\\/0abtnvfreNLP_]))/g,
    (match, xHex?: string, uHex?: string, UHex?: string, short?: string) => {
      if (xHex !== undefined) return String.fromCharCode(parseInt(xHex, 16));
      if (uHex !== undefined) return String.fromCharCode(parseInt(uHex, 16));
      if (UHex !== undefined) {
        const cp = parseInt(UHex, 16);
        return cp <= 0x10ffff ? String.fromCodePoint(cp) : match;
      }
      switch (short) {
        case '0':
          return '\0';
        case 'a':
          return '\x07';
        case 'b':
          return '\b';
        case 't':
          return '\t';
        case 'n':
          return '\n';
        case 'v':
          return '\v';
        case 'f':
          return '\f';
        case 'r':
          return '\r';
        case 'e':
          return '\x1b';
        case 'N':
          return '\u0085';
        case '_':
          return '\u00a0';
        case 'L':
          return '\u2028';
        case 'P':
          return '\u2029';
        default:
          return short ?? match;
      }
    },
  );
}

function hasDisallowedBlockControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (
      (code < 0x20 && code !== 0x0a && code !== 0x09) ||
      (code >= 0x7f && code <= 0x9f) ||
      code === 0x2028 ||
      code === 0x2029
    ) {
      return true;
    }
  }
  return false;
}

function serializeYamlField(key: string, rawValue: string): string {
  const stringValue = rawValue.replace(/\r\n?/g, '\n');

  // Multi-line values with at least one non-whitespace character emit valid
  // YAML literal block scalars (`|-` / `|` / `|+`) with 2-space indentation and
  // blank lines for paragraph breaks — zero `\"` noise and 100% lossless
  // round-trip (NAN-6243). Whitespace-only multi-line strings (e.g. `" \n"`)
  // fall through to double-quoted scalars so `parseDetectionMetadata`, `yaml`,
  // and `serde_yaml` agree identically.
  if (
    stringValue.includes('\n') &&
    !hasDisallowedBlockControlChars(stringValue) &&
    /\S/.test(stringValue)
  ) {
    let trailingNewlines = 0;
    while (
      trailingNewlines < stringValue.length &&
      stringValue[stringValue.length - 1 - trailingNewlines] === '\n'
    ) {
      trailingNewlines += 1;
    }
    const contentWithoutTrailing = stringValue.slice(0, stringValue.length - trailingNewlines);

    const bodyLines = contentWithoutTrailing.split('\n');
    const firstNonEmpty = bodyLines.find((l) => l.length > 0);
    const indentIndicator = firstNonEmpty && /^[ \t]/.test(firstNonEmpty) ? '2' : '';

    let chomp: '' | '-' | '+';
    let extraTrailingLines = 0;
    if (trailingNewlines === 0) {
      chomp = '-';
    } else if (trailingNewlines === 1) {
      chomp = '';
    } else {
      chomp = '+';
      extraTrailingLines = trailingNewlines - 1;
    }

    const indentedLines = bodyLines.map((line) => (line.length === 0 ? '' : `  ${line}`));
    for (let k = 0; k < extraTrailingLines; k++) {
      indentedLines.push('');
    }
    return `${key}: |${indentIndicator}${chomp}\n${indentedLines.join('\n')}`;
  }

  if (stringValue.length === 0) {
    return `${key}: `;
  }

  // Single-line values carrying `"` (without `'`, `\n`, or control chars) read
  // cleanly as single-quoted YAML without `\"` escapes.
  if (
    stringValue.includes('"') &&
    !stringValue.includes("'") &&
    !stringValue.includes('\n') &&
    !hasDisallowedBlockControlChars(stringValue)
  ) {
    return `${key}: '${stringValue}'`;
  }

  // NAN-2184 / NAN-6243: quote any scalar containing special YAML chars,
  // leading YAML indicators (such as `*` in cron `*/5 * * * *`), reserved
  // null/bool literals, leading/trailing spaces, control chars, or non-empty
  // descriptions so output is always valid YAML 1.2.
  const needsQuotes =
    stringValue.includes(':') ||
    stringValue.includes('#') ||
    stringValue.includes(',') ||
    stringValue.includes('\n') ||
    stringValue.includes('"') ||
    stringValue.includes('\\') ||
    stringValue.startsWith("'") ||
    /^[ \t]|[ \t]$/.test(stringValue) ||
    LEADING_YAML_INDICATOR_REGEX.test(stringValue) ||
    RESERVED_YAML_LITERAL_REGEX.test(stringValue) ||
    BLOCK_SCALAR_HEADER_REGEX.test(stringValue) ||
    hasDisallowedBlockControlChars(stringValue) ||
    (key === 'description' && stringValue.length > 0);

  if (needsQuotes) {
    return `${key}: "${escapeYamlDoubleQuoted(stringValue)}"`;
  }
  return `${key}: ${stringValue}`;
}

/**
 * Serialize detection metadata and query into YAML frontmatter format
 */
export function serializeDetectionMetadata(metadata: DetectionMetadata, query: string): string {
  const lines: string[] = ['---'];

  // Add fields in a specific order for consistency
  // NOTE: risk_score and risk_entity removed - now set in-query using | risk command
  const orderedKeys: (keyof DetectionMetadata)[] = [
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
  ];

  for (const key of orderedKeys) {
    const value = metadata[key];
    // Always include title, description, tags, and MITRE fields, even if empty (as placeholders for dropdowns)
    const alwaysInclude = ['title', 'description', 'tags', 'mitre_tactics', 'mitre_techniques', 'alert_mode', 'playbook'];
    if (alwaysInclude.includes(key) || (value !== undefined && value !== null && value !== '')) {
      lines.push(serializeYamlField(key, String(value ?? '')));
    }
  }

  lines.push('---');
  lines.push('');
  lines.push(query.trim());

  return lines.join('\n');
}

/**
 * NAN-453: encode (selectorMode, playbookId) into the YAML `playbook:` value.
 * Inverse of `decodePlaybookField`.
 */
export function encodePlaybookField(
  mode: 'none' | 'specific' | 'adaptive' | undefined,
  playbookId: string | null | undefined,
): string {
  if (mode === 'adaptive') return 'adaptive';
  if (mode === 'specific' && playbookId) return playbookId;
  return ''; // omitted — serializer drops empty values for the playbook key
}

/**
 * NAN-453: decode the YAML `playbook:` value into (selectorMode, playbookId).
 * Accepts the encoded forms written by `encodePlaybookField` plus author
 * typos — anything unrecognised degrades to mode='none' so a malformed YAML
 * can't silently pin a stale playbook.
 */
export function decodePlaybookField(raw: string | undefined | null): {
  mode: 'none' | 'specific' | 'adaptive';
  playbookId: string | null;
} {
  const s = (raw ?? '').trim();
  if (!s || s === 'none') return { mode: 'none', playbookId: null };
  if (s === 'adaptive') return { mode: 'adaptive', playbookId: null };
  if (/^pb_[0-9a-z]+$/i.test(s)) return { mode: 'specific', playbookId: s };
  return { mode: 'none', playbookId: null };
}

/**
 * Create a template for a new detection rule
 */
export function createDetectionTemplate(
  author: string = '',
  overrides: Partial<Pick<DetectionMetadata, 'mitre_tactics' | 'mitre_techniques'>> = {},
): string {
  const metadata: DetectionMetadata = {
    title: 'newrule',
    description: 'Describe what this detection identifies',
    author: author || 'Your Name',
    severity: 'medium',
    mode: 'staging',
    // NAN-5317: the example query carries a `| risk` pipe, and piped rules
    // can only run scheduled. A `realtime` default contradicted its own body
    // (the validator then flagged it and the API silently switched it).
    detection_mode: 'scheduled',
    schedule: '*/5 * * * *',
    lookback: '15m',
    alert_mode: 'grouped',
    tags: '',
    mitre_tactics: '',
    mitre_techniques: '',
    // NAN-5850: `?mitre=` from MITRE Coverage prefills the technique.
    ...Object.fromEntries(Object.entries(overrides).filter(([, v]) => Boolean(v))),
  };

  // OCSF field names (NAN-5317): parsers emit OCSF, not UDM, so the example
  // filters on the routing key and attributes risk to the OCSF actor.
  const query = `// Write your detection query here (OCSF field names)
metadata.log_source = "your_source"
| risk score=50 entity=actor.user.name factor="Detection match"`;

  return serializeDetectionMetadata(metadata, query);
}

/**
 * Convert a string to snake_case format
 * Handles: "Brute Force Login", "brute-force-login", "BruteForceLogin" -> "brute_force_login"
 */
export function toSnakeCase(s: string): string {
  if (!s) return s;

  const trimmed = s.trim();

  // If already looks like valid snake_case, just normalize
  if (/^[a-z0-9_-]+$/.test(trimmed)) {
    return trimmed.replace(/-/g, '_');
  }

  // Convert from various formats
  let result = '';
  let prevWasSeparator = true;

  for (let i = 0; i < trimmed.length; i++) {
    const c = trimmed[i];

    if (/[a-zA-Z0-9]/.test(c)) {
      // Insert underscore before uppercase if not at start and not after separator
      if (/[A-Z]/.test(c) && !prevWasSeparator && i > 0) {
        result += '_';
      }
      result += c.toLowerCase();
      prevWasSeparator = false;
    } else if (c === ' ' || c === '-' || c === '_') {
      if (!prevWasSeparator && result.length > 0) {
        result += '_';
      }
      prevWasSeparator = true;
    }
    // Skip other characters
  }

  // Clean up double underscores and trailing
  return result.replace(/__+/g, '_').replace(/^_|_$/g, '');
}

/**
 * Validate metadata fields
 */
/** Maximum lookback period in minutes (7 days) — must match backend MAX_LOOKBACK_MINUTES */
export const MAX_LOOKBACK_MINUTES = 10080;

export function validateMetadata(metadata: DetectionMetadata): string[] {
  const errors: string[] = [];
  
  if (metadata.title) {
    // Validate title format: no spaces, only lowercase letters, numbers, underscores, and hyphens
    if (!/^[a-z0-9_-]+$/.test(metadata.title)) {
      errors.push('title must use snake_case format (lowercase letters, numbers, underscores, and hyphens only - no spaces)');
    }
  }
  
  if (metadata.severity && !['critical', 'high', 'medium', 'low', 'informational'].includes(metadata.severity)) {
    errors.push('severity must be one of: critical, high, medium, low, informational');
  }
  
  if (metadata.mode && !['staging', 'live', 'alerting', 'paused'].includes(metadata.mode)) {
    errors.push('mode must be one of: staging, live, alerting, paused');
  }
  
  if (metadata.detection_mode && !['realtime', 'scheduled'].includes(metadata.detection_mode)) {
    errors.push('detection_mode must be one of: realtime, scheduled');
  }
  
  if (metadata.detection_mode === 'scheduled' && !metadata.schedule) {
    errors.push('schedule is required when detection_mode is scheduled');
  }

  // NAN-1561: dataset validation. Non-logs datasets (spans/metrics/risk/deviations) are
  // scheduled-only — risk and deviations included.
  if (metadata.dataset && !['logs', 'spans', 'metrics', 'risk', 'deviations'].includes(metadata.dataset)) {
    errors.push('dataset must be one of: logs, spans, metrics, risk, deviations');
  }

  if (metadata.dataset && metadata.dataset !== 'logs' && metadata.detection_mode !== 'scheduled') {
    errors.push('non-logs datasets (spans, metrics, risk, deviations) require detection_mode: scheduled');
  }

  if (isDeviationsRule(metadata.dataset) && metadata.mode === 'alerting') {
    errors.push(DEVIATIONS_ALERTING_DISABLED_REASON);
  }

  if (metadata.lookback) {
    const lookbackMinutes = parseLookbackToMinutes(metadata.lookback);
    if (lookbackMinutes !== null && lookbackMinutes > MAX_LOOKBACK_MINUTES) {
      errors.push(`lookback cannot exceed 7 days (${MAX_LOOKBACK_MINUTES} minutes)`);
    }
  }

  return errors;
}

/**
 * Parse lookback duration string to minutes
 * Supports formats like: "24h", "1h", "30m", "1d"
 * Returns null if invalid or not provided
 */
export function parseLookbackToMinutes(lookback?: string): number | null {
  if (!lookback) return null;
  
  const match = lookback.match(/^(\d+)([smhd])$/i);
  if (!match) return null;
  
  const value = parseInt(match[1], 10);
  const unit = match[2].toLowerCase();
  
  switch (unit) {
    case 's': return Math.ceil(value / 60); // Convert seconds to minutes (round up)
    case 'm': return value;
    case 'h': return value * 60;
    case 'd': return value * 24 * 60;
    default: return null;
  }
}

/**
 * Format minutes to human-readable duration
 * e.g., 1440 -> "24h", 60 -> "1h", 30 -> "30m"
 */
export function formatMinutesToDuration(minutes: number): string {
  if (minutes >= 1440 && minutes % 1440 === 0) {
    return `${minutes / 1440}d`;
  }
  if (minutes >= 60 && minutes % 60 === 0) {
    return `${minutes / 60}h`;
  }
  return `${minutes}m`;
}

/**
 * Strip comments from an nPL query, inspect quoted field identifiers and
 * unquoted tokens, and test whether a `dataset: deviations` rule references
 * non-reproducible ranking fields (`rank`, `priority_score`, `deviation.rank`,
 * or `deviation.priority_score`), which are forbidden at rule compile time.
 */
export function hasDisallowedDeviationRankReference(query: string): boolean {
  if (!query) return false;
  let stripped = '';
  let i = 0;
  while (i < query.length) {
    const ch = query[i];
    if (ch === '"' || ch === "'") {
      const quote = ch;
      i += 1;
      let literal = '';
      while (i < query.length) {
        if (query[i] === '\\' && i + 1 < query.length) {
          literal += query[i + 1];
          i += 2;
          continue;
        }
        if (query[i] === quote) {
          i += 1;
          break;
        }
        literal += query[i];
        i += 1;
      }
      // Catch quoted field identifiers such as `| sort -"priority_score"` or
      // `| rename "deviation.rank" as r` while ignoring prose strings like
      // `note="top rank anomaly"`.
      if (/^(?:deviation\.)?(?:rank|priority_score)$/i.test(literal.trim())) {
        return true;
      }
      stripped += ' ';
      continue;
    }
    if (ch === '/' && query[i + 1] === '/') {
      while (i < query.length && query[i] !== '\n') i += 1;
      stripped += ' ';
      continue;
    }
    if (ch === '/' && query[i + 1] === '*') {
      i += 2;
      while (i < query.length && !(query[i] === '*' && query[i + 1] === '/')) i += 1;
      if (i < query.length) i += 2;
      stripped += ' ';
      continue;
    }
    stripped += ch;
    i += 1;
  }
  return /(?:^|[^\w.])(?:deviation\.)?(?:rank|priority_score)(?![\w.])/i.test(stripped);
}

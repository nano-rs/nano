// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Custom CodeMirror 6 language mode for detection rules
 * Supports dual-section format: YAML frontmatter + query language
 */
import { StreamLanguage, StringStream } from '@codemirror/language';
import { tags, Tag } from '@lezer/highlight';
import { findFrontmatterBounds } from '@/lib/detection-metadata';
import { withSchemaHighlightFields } from '@/lib/schema-highlight-fields';
import { UDM_COLUMNS } from '@/lib/udm-fields';
import { CURATED_OCSF_FIELDS } from '@/lib/field-suggestion-ranking';
import { SEMANTIC_FIELDS } from '@/lib/schema-fields';
import {
  PIPE_COMMANDS_SET,
  COMMAND_PARAMS_SET,
  EVAL_FUNCTIONS_SET,
  ENRICHED_FIELDS_SET,
  COMPUTED_FIELDS_SET,
  FIELD_ALIASES_SET,
  TREE_STEP_PATTERN,
  DOTTED_FIELD_PATH_PATTERN,
  isDottedFieldReference,
} from '@/lib/query-tokens';

// OCSF columns the detection editor highlights out of the box — before (or
// without) `registerSchemaHighlightFields` seeding the tenant's promoted set.
// Top-level enum / routing columns are plain identifiers (`class_uid`), the
// rest are the curated dotted paths plus every concept column.
const OCSF_TOP_LEVEL_FIELDS = [
  'class_uid', 'class_name', 'category_uid', 'category_name', 'activity_id', 'activity_name',
  'type_uid', 'type_name', 'status_id', 'status', 'status_code', 'status_detail',
  'severity_id', 'disposition_id', 'disposition', 'action_id', 'logon_type_id', 'logon_type',
  'auth_protocol', 'auth_protocol_id', 'is_mfa', 'message', 'raw_data', 'time', 'count',
];
const OCSF_FIELD_NAMES = new Set<string>([
  ...OCSF_TOP_LEVEL_FIELDS,
  ...CURATED_OCSF_FIELDS.map((f) => f.value),
  ...Object.values(SEMANTIC_FIELDS).flatMap((f) => f.ocsf),
]);

// Combined known field names: UDM (legacy alias layer), OCSF, enriched,
// computed, and aliases.
const UDM_FIELD_NAMES = withSchemaHighlightFields(new Set([
  ...UDM_COLUMNS,
  ...OCSF_FIELD_NAMES,
  ...ENRICHED_FIELDS_SET,
  ...COMPUTED_FIELDS_SET,
  ...FIELD_ALIASES_SET,
]));

// YAML keywords for value highlighting (sorted by length descending so longer matches are tried first)
const YAML_KEYWORDS = [
  'informational', 'auto-detect', 'per_event', 'scheduled', 'alerting', 'realtime', 'critical', 'staging',
  'grouped', 'paused', 'medium', 'live', 'high', 'auto', 'low',
];

// YAML field names that have autocomplete
const YAML_AUTOCOMPLETE_FIELDS = new Set([
  'severity', 'mode', 'detection_mode', 'alert_mode', 'risk_score', 'risk_entity', 'mitre_tactics', 'mitre_techniques',
]);

export interface DetectionState {
  inYaml: boolean;
  yamlStarted: boolean;
  yamlEnded: boolean;
  /**
   * Non-null while tokenizing a YAML block scalar (`|-`, `|`, `|+`, `>-`, `>`, `>+`).
   * `0` means the header was just seen and the first non-empty indented line will
   * establish the block indentation; `> 0` is the active block indentation in spaces.
   */
  yamlBlockIndent: number | null;
  afterRegexOp: boolean;
  inBlockComment: boolean;
  /** Previous significant token was a comparison operator (NAN-3383). */
  afterComparison: boolean;
  /** Next significant token starts a pipe segment (query start or after `|`). */
  segmentStart: boolean;
  /** Pipe command of the current segment (lowercase), null in the search segment. */
  command: string | null;
}

function createInitialState(): DetectionState {
  return {
    inYaml: false,
    yamlStarted: false,
    yamlEnded: false,
    yamlBlockIndent: null,
    afterRegexOp: false,
    inBlockComment: false,
    afterComparison: false,
    segmentStart: true,
    command: null,
  };
}

/**
 * Stream-based tokenizer for detection rules
 */
export const detectionLanguageDefinition = {
  name: 'detection',

  startState: createInitialState,

  copyState(state: DetectionState): DetectionState {
    return { ...state };
  },

  token(stream: StringStream, state: DetectionState): string | null {
    // Handle YAML frontmatter delimiters (column 0, allowing trailing horizontal whitespace)
    if (stream.sol() && stream.match(/^---[ \t]*$/)) {
      if (!state.yamlStarted) {
        state.yamlStarted = true;
        state.inYaml = true;
        return 'meta';
      } else if (state.inYaml) {
        state.inYaml = false;
        state.yamlEnded = true;
        state.yamlBlockIndent = null;
        return 'meta';
      }
    }

    // YAML section parsing
    if (state.inYaml && state.yamlStarted && !state.yamlEnded) {
      return tokenizeYaml(stream, state);
    }

    // Query section parsing
    return tokenizeQuery(stream, state);
  },

  languageData: {
    commentTokens: { line: '//', block: { open: '/*', close: '*/' } },
  },
};

const YAML_BLOCK_HEADER_PATTERN = /^[|>](?:[1-9][-+]?|[-+][1-9]?)?(?=[ \t]+#|[ \t]*$)/;

/**
 * Tokenize YAML frontmatter
 */
function tokenizeYaml(stream: StringStream, state: DetectionState): string | null {
  // Handle indented body lines of a YAML block scalar (`description: |-`, etc.)
  if (stream.sol() && state.yamlBlockIndent !== null) {
    if (stream.match(/^[ \t]+$/)) {
      return null;
    }
    const leadSpaces = stream.string.match(/^ */)?.[0].length ?? 0;
    if (state.yamlBlockIndent === 0) {
      if (leadSpaces > 0) {
        state.yamlBlockIndent = leadSpaces;
        stream.skipToEnd();
        return 'string';
      }
      state.yamlBlockIndent = null;
    } else if (leadSpaces >= state.yamlBlockIndent) {
      stream.skipToEnd();
      return 'string';
    } else {
      state.yamlBlockIndent = null;
    }
  }

  // YAML key: value pattern at column 0
  if (stream.sol()) {
    const match = stream.match(/^([a-z_]+):/);
    if (match) {
      return 'propertyName';
    }
  }

  // Skip leading whitespace
  if (stream.eatSpace()) {
    return null;
  }

  // YAML comments
  if (stream.match(/^#.*/)) {
    return 'comment';
  }

  // YAML block scalar indicator (`|-`, `|`, `|+`, `>-`, `>`, `>+`, `|2-`, etc.)
  // only when immediately following a top-level `key:` on this line.
  if (/^[a-z_]+:[ \t]*$/.test(stream.string.slice(0, stream.pos))) {
    const blockHeader = stream.match(YAML_BLOCK_HEADER_PATTERN);
    if (blockHeader && Array.isArray(blockHeader)) {
      const indentDigit = blockHeader[0].match(/[1-9]/);
      state.yamlBlockIndent = indentDigit ? parseInt(indentDigit[0], 10) : 0;
      return 'meta';
    }
  }

  // Quoted strings (double-quoted with escapes, and single-quoted with `''` escapes)
  if (stream.match(/^"(?:\\.|[^"\\])*"/) || stream.match(/^'(?:''|[^'])*'/)) {
    return 'string';
  }

  // YAML keywords (mode values, severity, etc.)
  // Check longest first to match 'auto-detect' before 'auto'
  for (const keyword of YAML_KEYWORDS) {
    // Escape every regex metacharacter, not just the hyphen (NAN-2184). The
    // keyword list is internal so nothing here is attacker-controlled, but a
    // keyword containing `.`, `+`, `(`, … would otherwise compile to a pattern
    // that silently matches the wrong tokens.
    const escaped = keyword.replace(/[.*+?^${}()|[\]\\-]/g, '\\$&');
    if (stream.match(new RegExp(`^${escaped}(?=[\\s,]|$)`))) {
      return 'atom';
    }
  }

  // MITRE IDs (TA0001, T1059, etc.) - match as whole token
  if (stream.match(/^T[AS]?\d{4}(\.\d{3})?(?=[\s,]|$)/)) {
    return 'atom';
  }

  // Cron expressions (contains * or / with numbers)
  if (stream.match(/^\*[\d\/\s\*,]+/)) {
    return 'string';
  }

  // Time durations (15m, 1h, 6h, 24h, 7d, etc.) - standalone only
  if (stream.match(/^\d+[hdms](?=[\s,]|$)/)) {
    return 'number';
  }

  // Plain numbers - only match if standalone (not part of identifier)
  // Must be followed by whitespace, comma, or end of line
  if (stream.match(/^\d+(?=[\s,]|$)/)) {
    return 'number';
  }

  // Identifiers/values: match whole words including alphanumeric with underscores/hyphens
  // This prevents numbers in the middle of words from being matched separately
  if (stream.match(/^[a-zA-Z_][a-zA-Z0-9_-]*/)) {
    return null; // Plain text, no special highlighting
  }

  // Handle remaining digits that are part of identifiers starting with numbers (e.g., after underscore)
  if (stream.match(/^[0-9]+[a-zA-Z_][a-zA-Z0-9_-]*/)) {
    return null; // Part of identifier
  }

  // Everything else (punctuation, etc.)
  stream.next();
  return null;
}

/**
 * Tokenize query language
 */
function tokenizeQuery(stream: StringStream, state: DetectionState): string | null {
  // Handle block comments
  if (state.inBlockComment) {
    if (stream.match(/.*?\*\//)) {
      state.inBlockComment = false;
      return 'blockComment';
    }
    stream.skipToEnd();
    return 'blockComment';
  }

  // Start of block comment
  if (stream.match(/^\/\*/)) {
    if (stream.match(/.*?\*\//)) {
      return 'blockComment';
    }
    state.inBlockComment = true;
    return 'blockComment';
  }

  // Skip whitespace
  if (stream.eatSpace()) {
    return null;
  }

  // Line comments
  if (stream.match(/^\/\/.*/)) {
    return 'lineComment';
  }

  // Context for dotted-path classification (NAN-3383): consume the
  // previous-token flags; the operator / pipe branches below re-arm them.
  const afterComparison = state.afterComparison;
  const atSegmentStart = state.segmentStart;
  state.afterComparison = false;
  state.segmentStart = false;

  // Regex patterns after =~ or ~ operators
  if (state.afterRegexOp && stream.peek() === '/') {
    if (stream.match(/^\/(?:[^/\\\n]|\\.)+\/[igmsuy]*/)) {
      state.afterRegexOp = false;
      return 'regexp';
    }
  }

  // Check for regex operators (=~ and ~)
  if (stream.match(/^=~|^~/)) {
    state.afterRegexOp = true;
    state.afterComparison = true;
    return 'operator';
  }

  // Comparison operators - = can also precede regex like: sourcetype = /sys/
  if (stream.match(/^!=|^>=|^<=/)) {
    state.afterRegexOp = false;
    state.afterComparison = true;
    return 'operator';
  }

  // Plain = can be followed by regex
  if (stream.match(/^=/)) {
    state.afterRegexOp = true;
    state.afterComparison = true;
    return 'operator';
  }

  // Other comparison operators
  if (stream.match(/^>|^</)) {
    state.afterRegexOp = false;
    state.afterComparison = true;
    return 'operator';
  }

  // Pipe operator (special highlighting)
  if (stream.match(/^\|/)) {
    state.afterRegexOp = false;
    state.segmentStart = true;
    state.command = null;
    return 'separator';
  }

  // Wildcard patterns *keyword*
  if (stream.match(/^\*[^*\s]+\*/)) {
    return 'string';
  }

  // Strings
  if (stream.match(/^"[^"]*"/)) {
    return 'string';
  }

  // Dotted field paths (`metadata.log_source`, `actor.user.name`) are ONE
  // token (NAN-3383). Checked before keywords / identifiers so the head
  // segment isn't split off at the `.`. Dotted values (`dest_host=evil.com`,
  // a bare `evil.com` term) are not fields; IPs start with a digit so never match.
  const pathStart = stream.pos;
  if (stream.match(DOTTED_FIELD_PATH_PATTERN)) {
    const path = stream.string.slice(pathStart, stream.pos);
    const isField = isDottedFieldReference(path, {
      command: state.command,
      afterComparison,
      rest: stream.string.slice(stream.pos),
      knownFields: UDM_FIELD_NAMES,
    });
    return isField ? 'special(propertyName)' : 'variableName';
  }

  // Keywords (AND, OR, NOT, IN, CONTAINS, LIKE, STARTSWITH, ENDSWITH, INTERVAL)
  if (stream.match(/^(AND|OR|NOT|IN|CONTAINS|LIKE|STARTSWITH|ENDSWITH|INTERVAL)\b/i)) {
    return 'keyword';
  }

  // Boolean and enum values (true/false, sort order, join types, anomaly methods, window types, interval units)
  if (stream.match(/^(true|false|asc|desc|inner|left|outer|zscore|mad|sliding|tumbling|microseconds?|milliseconds?|seconds?|minutes?|hours?|days?|weeks?|months?|years?)\b/i)) {
    return 'bool';
  }

  // Time window values (24h, 7d, 30m, etc.)
  if (stream.match(/^\d+[hdms]\b/)) {
    return 'number';
  }

  // Numbers
  if (stream.match(/^\d+(\.\d+)?/)) {
    return 'number';
  }

  // Handle extension field patterns (ext_, enriched_, ioc_)
  if (stream.match(/^(ext|enriched|ioc)_[a-zA-Z_][a-zA-Z0-9_]*/)) {
    return 'special(propertyName)';
  }

  // Identifiers (check against known sets). Dotted OCSF paths
  // (`src_endpoint.ip`, NAN-1241) are handled by the dotted-path branch above.
  // Save current position to get the matched string
  const startPos = stream.pos;
  if (stream.match(/^[a-zA-Z_][a-zA-Z0-9_]*/)) {
    // Get the matched word by extracting from the string
    const word = stream.string.slice(startPos, stream.pos);
    const wordLower = word.toLowerCase();

    // Pipe commands
    if (PIPE_COMMANDS_SET.has(wordLower)) {
      if (atSegmentStart) state.command = wordLower;
      return 'function(variableName)';
    }

    // Command parameters (including step1, step2, etc. for tree command)
    if (COMMAND_PARAMS_SET.has(wordLower) || TREE_STEP_PATTERN.test(word)) {
      return 'propertyName';
    }

    // Eval functions (case-insensitive)
    if (EVAL_FUNCTIONS_SET.has(word) || EVAL_FUNCTIONS_SET.has(wordLower)) {
      return 'function(variableName)';
    }

    // Known field names — OCSF columns (`class_uid`, `status_id`) and the
    // legacy UDM names.
    if (UDM_FIELD_NAMES.has(word)) {
      return 'special(propertyName)';
    }

    // Default identifier
    return 'variableName';
  }

  // Arithmetic operators
  if (stream.match(/^[+\-*\/%\.]/)) {
    return 'arithmeticOperator';
  }

  // Parentheses and brackets
  if (stream.match(/^[()[\]{}]/)) {
    return 'punctuation';
  }

  // Commas
  if (stream.match(/^,/)) {
    return 'punctuation';
  }

  // Colon
  if (stream.match(/^:/)) {
    return 'punctuation';
  }

  // Default: consume one character
  stream.next();
  return null;
}

/**
 * Tag mappings for the highlighting (match with codemirror-theme.ts)
 */
const tokenTable: Record<string, Tag> = {
  comment: tags.comment,
  lineComment: tags.lineComment,
  blockComment: tags.blockComment,
  string: tags.string,
  regexp: tags.regexp,
  keyword: tags.keyword,
  bool: tags.bool,
  number: tags.number,
  'function(variableName)': tags.function(tags.variableName),
  propertyName: tags.propertyName,
  'special(propertyName)': tags.special(tags.propertyName),
  variableName: tags.variableName,
  operator: tags.operator,
  arithmeticOperator: tags.arithmeticOperator,
  separator: tags.separator,
  punctuation: tags.punctuation,
  meta: tags.meta,
  atom: tags.atom,
};

/**
 * StreamLanguage instance for detection rules
 */
export const detectionLanguage = StreamLanguage.define({
  ...detectionLanguageDefinition,
  tokenTable,
});

/**
 * Helper to determine if a position is in the YAML section
 */
export function isInYamlSection(doc: string, pos: number): boolean {
  const bounds = findFrontmatterBounds(doc);
  if (bounds) {
    return pos >= bounds.openStart && pos <= bounds.closeEnd;
  }
  // Unclosed frontmatter while the author is still typing
  return /^---[ \t]*(?:\r?\n|$)/.test(doc) && pos >= 0;
}

/**
 * Helper to get the YAML field name at cursor position
 */
export function getYamlFieldAtPosition(doc: string, pos: number): string | null {
  if (!isInYamlSection(doc, pos)) return null;

  const lines = doc.substring(0, pos).split('\n');
  const currentLine = lines[lines.length - 1];
  const match = currentLine.match(/^(\w+):/);

  return match ? match[1] : null;
}

/**
 * Check if a YAML field has autocomplete available
 */
export function hasYamlAutocomplete(fieldName: string): boolean {
  return YAML_AUTOCOMPLETE_FIELDS.has(fieldName);
}

export default detectionLanguage;

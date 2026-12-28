// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Pure classification, diffing, event title, VRL line lookup, and diagnostic
 * helpers for the redesigned VRL Editor & Parser Test Lab (NAN-6202).
 *
 * Eliminates the "22% parsed in header vs 10/10 passed in Test Lab"
 * contradiction by distinguishing:
 *   - matched:  VRL + OCSF valid, class_uid > 0, not marked parse_fallback
 *   - fallback: VRL + OCSF valid, but landed on Base Event (class_uid === 0)
 *               or explicitly marked unmapped.parse_fallback
 *   - error:    VRL compile/runtime error or OCSF schema validation failure
 */

import type {
  LogSourceTestResult,
  LogSourceVrlValidationResult,
  OcsfValidationResult,
} from '@/lib/api/types';
import { extractFields } from '@/components/parser/TestResultRow';

export type EventOutcome = 'matched' | 'fallback' | 'error';

export interface EventClassification {
  outcome: EventOutcome;
  /** Honest short label shown on the event row header. */
  label: string;
  /** Numeric OCSF class_uid if present (defaults to 0 when absent/non-numeric). */
  classUid: number;
  /** Resolved OCSF class_name if present. */
  className: string | null;
  /** True when unmapped.parse_fallback is truthy. */
  isParseFallback: boolean;
}

export type ClassifiableParseResult = Pick<
  LogSourceTestResult,
  'success' | 'output' | 'error' | 'schema_validation'
>;

/** Fields carrying Base Event / fallback defaults that get amber tinting when an event is unmatched. */
export const FALLBACK_HIGHLIGHT_FIELDS: ReadonlySet<string> = new Set([
  'class_uid',
  'class_name',
  'category_uid',
  'category_name',
  'activity_id',
  'activity_name',
  'type_uid',
  'type_name',
  'unmapped.parse_fallback',
]);

export function isFallbackField(key: string): boolean {
  return FALLBACK_HIGHLIGHT_FIELDS.has(key);
}

function readParseFallbackFlag(output: Record<string, unknown> | undefined): boolean {
  if (!output) return false;
  let val: unknown;
  const unmapped = output.unmapped;
  if (unmapped && typeof unmapped === 'object' && !Array.isArray(unmapped)) {
    val = (unmapped as Record<string, unknown>).parse_fallback;
  }
  if (val === undefined && 'unmapped.parse_fallback' in output) {
    val = output['unmapped.parse_fallback'];
  }
  if (val == null) return false;
  if (typeof val === 'boolean') return val;
  if (typeof val === 'number') return val !== 0;
  if (typeof val === 'string') {
    const normalized = val.trim().toLowerCase();
    return normalized !== '' && normalized !== 'false' && normalized !== '0';
  }
  return Boolean(val);
}

function readClassUid(output: Record<string, unknown> | undefined): number {
  if (!output) return 0;
  const raw = output.class_uid;
  if (typeof raw === 'number' && Number.isFinite(raw)) {
    return raw;
  }
  if (typeof raw === 'string' && raw.trim() !== '') {
    const parsed = Number(raw);
    if (Number.isFinite(parsed)) return parsed;
  }
  return 0;
}

function readClassName(output: Record<string, unknown> | undefined): string | null {
  if (!output) return null;
  const raw = output.class_name;
  if (typeof raw === 'string' && raw.trim().length > 0) {
    return raw.trim();
  }
  return null;
}

function readUdmEventType(output: Record<string, unknown> | undefined): string | null {
  if (!output) return null;
  const top = output.event_type;
  if (typeof top === 'string' && top.trim().length > 0) return top.trim();
  const meta = output.metadata;
  if (meta && typeof meta === 'object' && !Array.isArray(meta)) {
    const metaType = (meta as Record<string, unknown>).event_type;
    if (typeof metaType === 'string' && metaType.trim().length > 0) return metaType.trim();
  }
  return null;
}

export interface ClassifyParserTestOptions {
  /** True on OCSF deployments (default); false on UDM deployments where class_uid is absent. */
  isOcsf?: boolean;
}

/**
 * Classify a single parser test result honestly into matched / fallback / error.
 */
export function classifyParserTestResult(
  result: ClassifiableParseResult,
  options?: ClassifyParserTestOptions,
): EventClassification {
  const isOcsf = options?.isOcsf ?? true;
  const output = result.output;
  const classUid = readClassUid(output);
  const className = readClassName(output);
  const isParseFallback = readParseFallbackFlag(output);

  if (result.schema_validation && !result.schema_validation.valid) {
    return {
      outcome: 'error',
      label: isOcsf ? 'OCSF error' : 'Schema error',
      classUid,
      className,
      isParseFallback,
    };
  }

  if (!result.success) {
    return {
      outcome: 'error',
      label: 'Parse error',
      classUid,
      className,
      isParseFallback,
    };
  }

  if (!isOcsf) {
    if (isParseFallback) {
      return {
        outcome: 'fallback',
        label: 'Fallback, no rule',
        classUid,
        className,
        isParseFallback: true,
      };
    }
    const udmLabel = readUdmEventType(output) ?? 'Parsed';
    return {
      outcome: 'matched',
      label: udmLabel,
      classUid,
      className,
      isParseFallback: false,
    };
  }

  if (classUid <= 0) {
    return {
      outcome: 'fallback',
      label: 'Base Event, no rule',
      classUid: 0,
      className,
      isParseFallback,
    };
  }

  if (isParseFallback) {
    return {
      outcome: 'fallback',
      label: 'Fallback, no rule',
      classUid,
      className,
      isParseFallback: true,
    };
  }

  return {
    outcome: 'matched',
    label: className ?? `Class ${classUid}`,
    classUid,
    className,
    isParseFallback: false,
  };
}

export interface ParserResultsSummary {
  total: number;
  matched: number;
  fallback: number;
  errored: number;
  hasComparison: boolean;
  previousMatched: number;
  /** Primary honest summary sentence (never includes middots). */
  text: string;
  /** Optional concise error count label when any events errored. */
  errorLabel: string | null;
}

/**
 * Compute honest rule-match summary copy for live, unmatched, paste, or draft-compare runs.
 */
export function summarizeParserResults(
  items: ReadonlyArray<{
    newParse: EventClassification;
    currentParse?: EventClassification | null;
  }>,
): ParserResultsSummary {
  const total = items.length;
  let matched = 0;
  let fallback = 0;
  let errored = 0;
  let hasComparison = false;
  let previousMatched = 0;

  for (const item of items) {
    if (item.newParse.outcome === 'matched') matched++;
    else if (item.newParse.outcome === 'fallback') fallback++;
    else errored++;

    if (item.currentParse) {
      hasComparison = true;
      if (item.currentParse.outcome === 'matched') {
        previousMatched++;
      }
    }
  }

  const errorLabel = errored > 0 ? `${errored} failed` : null;

  if (total === 0) {
    return {
      total: 0,
      matched: 0,
      fallback: 0,
      errored: 0,
      hasComparison: false,
      previousMatched: 0,
      text: 'No events',
      errorLabel: null,
    };
  }

  if (hasComparison) {
    const verb = matched === 1 ? 'matches' : 'match';
    const delta =
      matched > previousMatched
        ? `up from ${previousMatched}`
        : matched < previousMatched
          ? `down from ${previousMatched}`
          : 'unchanged';
    return {
      total,
      matched,
      fallback,
      errored,
      hasComparison: true,
      previousMatched,
      text: `${matched} of ${total} ${verb} a rule, ${delta}`,
      errorLabel,
    };
  }

  let text: string;
  if (total === 1) {
    text = matched === 1 ? '1 event, matched a rule' : '1 event, did not match a rule';
  } else if (matched === 0) {
    text = `${total} events, none matched a rule`;
  } else if (matched === total) {
    text = `${total} events, all matched a rule`;
  } else {
    text = `${total} events, ${matched} matched a rule`;
  }

  return {
    total,
    matched,
    fallback,
    errored,
    hasComparison: false,
    previousMatched: 0,
    text,
    errorLabel,
  };
}

const GENERIC_LABELS = new Set(['unknown', 'other', 'base event', 'base event: other', 'n/a', '-']);

function nonGeneric(value: string | undefined): string | null {
  if (!value) return null;
  const trimmed = value.trim();
  if (!trimmed || GENERIC_LABELS.has(trimmed.toLowerCase())) return null;
  return trimmed;
}

/**
 * Derive a concise, human-readable title for an event row from parsed fields and raw input.
 */
export function deriveEventTitle(
  fields: Record<string, string>,
  rawInput: string,
  index: number,
): string {
  const apiOp = nonGeneric(fields['api.operation']);
  if (apiOp) return apiOp;

  const appName = nonGeneric(fields['app.name']);
  if (appName) return appName;

  const httpPath = nonGeneric(fields['http_request.url.path']);
  if (httpPath) {
    const method = nonGeneric(fields['http_request.http_method']);
    return method ? `${method} ${httpPath}` : httpPath;
  }

  const procName = nonGeneric(fields['process.name']);
  if (procName) return procName;

  const dnsHost = nonGeneric(fields['query.hostname']);
  if (dnsHost) return dnsHost;

  const findingTitle = nonGeneric(fields['finding_info.title']);
  if (findingTitle) return findingTitle;

  const eventCode = nonGeneric(fields['metadata.event_code']);
  if (eventCode) return eventCode;

  // Probe common structured KV / JSON identifiers in raw input (e.g. watchdog `endpoint=Auth service;`).
  const kvMatch =
    rawInput.match(/\b(?:endpoint|service|operation|method|event_type|action)=([^;,\r\n}]+)/i) ??
    rawInput.match(/"(?:methodName|eventName|operationName|endpoint)"\s*:\s*"([^"]+)"/);
  if (kvMatch?.[1]) {
    const candidate = nonGeneric(kvMatch[1].replace(/^["']|["']$/g, ''));
    if (candidate) return candidate;
  }

  const activityName = nonGeneric(fields['activity_name']);
  if (activityName) return activityName;

  const userName = nonGeneric(fields['user.name']) ?? nonGeneric(fields['actor.user.name']);
  if (userName) return userName;

  const compact = rawInput.replace(/\s+/g, ' ').trim();
  if (compact.length > 0) {
    return compact.length > 68 ? `${compact.slice(0, 68)}…` : compact;
  }

  return `Event ${index + 1}`;
}

export interface VrlFieldLineIndex {
  /** Exact dotted OCSF path (e.g. `src_endpoint.ip`, `class_uid`, `resources.name`) -> 1-based line number. */
  exact: Map<string, number>;
  /** Leaf quoted key (e.g. `class_uid`, `status_id`) -> 1-based line number. */
  topLevel: Map<string, number>;
}

function stripTrailingVrlComment(line: string): string {
  let quote: '"' | "'" | null = null;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (quote === '"' && ch === '\\') {
      escaped = true;
      continue;
    }
    if (quote) {
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '#') {
      return line.slice(0, i).trimEnd();
    }
  }
  return line;
}

function countBracesOutsideStrings(code: string): { opens: number; closes: number } {
  let opens = 0;
  let closes = 0;
  let quote: '"' | "'" | null = null;
  let escaped = false;
  for (let i = 0; i < code.length; i++) {
    const ch = code[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (quote) {
      if (ch === '\\') {
        escaped = true;
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '{') {
      opens++;
    } else if (ch === '}') {
      closes++;
    }
  }
  return { opens, closes };
}

/**
 * Best-effort scan of VRL code to map output field paths to the 1-based line
 * number that assigns them. Never throws on partial/invalid VRL.
 */
export function buildVrlFieldLineIndex(vrlCode: string): VrlFieldLineIndex {
  const exact = new Map<string, number>();
  const topLevel = new Map<string, number>();
  if (!vrlCode) return { exact, topLevel };

  // Track local variable object properties (e.g., `user = { "name": ... }`, `user.email_addr = ...`)
  // so when the variable is later attached into `ocsf` (`"actor": { "user": user }`),
  // we can project `actor.user.name` -> line of `"name"`, etc.
  const varFields = new Map<string, Map<string, number>>();
  const recordVarField = (varName: string, subPath: string, lineNo: number) => {
    let map = varFields.get(varName);
    if (!map) {
      map = new Map<string, number>();
      varFields.set(varName, map);
    }
    map.set(subPath, lineNo);
  };

  const attachVarToPath = (varName: string, targetPath: string) => {
    const fields = varFields.get(varName);
    if (!fields) return;
    for (const [sub, lineNo] of fields.entries()) {
      exact.set(`${targetPath}.${sub}`, lineNo);
    }
  };

  const lines = vrlCode.split('\n');
  // Stack of active object-literal path prefixes while inside `ocsf = { ... }` or `. = { ... }`.
  let insideOcsfBraceDepth = 0;
  let ocsfPendingOpen = false;
  const ocsfKeyStack: Array<{ key: string; depth: number }> = [];

  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 1;
    const rawLine = lines[i];
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    // Strip trailing inline comments outside string literals
    const code = stripTrailingVrlComment(trimmed);

    // 1. Direct root / ocsf dotted assignment: `.src_endpoint.ip = ...` or `ocsf.resources = [res]`
    const directAssign = code.match(/(?:^|[{\s])(?:\.|ocsf\.)([a-zA-Z_][\w.]*)\s*=(?!=)\s*(.+)$/);
    if (directAssign) {
      const path = directAssign[1];
      const rhs = directAssign[2].trim();
      exact.set(path, lineNo);
      if (!path.includes('.')) topLevel.set(path, lineNo);

      // Attach local var if rhs is `varName` or `[varName]`
      const varRef = rhs.match(/^\[?\s*([a-zA-Z_]\w*)\s*\]?$/);
      if (varRef) {
        attachVarToPath(varRef[1], path);
      }
    }

    // 2. Local variable property assignment: `user.email_addr = ...`, `res.type = ...`
    const varPropAssign = code.match(/(?:^|[{\s])([a-zA-Z_]\w*)\.([a-zA-Z_][\w.]*)\s*=(?!=)/);
    if (varPropAssign && varPropAssign[1] !== 'ocsf') {
      recordVarField(varPropAssign[1], varPropAssign[2], lineNo);
    }

    // 3. Local variable object literal on a single line:
    //    `user = { "name": principal }`
    //    `src = { "ip": downcase(caller_ip) }`
    //    `api_obj = { "operation": method_name, "service": { "name": ... } }`
    const varObjAssign = code.match(/(?:^|[{\s])([a-zA-Z_]\w*)\s*=(?!=)\s*\{(.+)\}/);
    if (varObjAssign && varObjAssign[1] !== 'ocsf') {
      const varName = varObjAssign[1];
      const body = varObjAssign[2];
      // Extract nested `"outer": { "inner": ... }` keys first
      const nestedRe = /"([a-zA-Z_][\w.-]*)"\s*:\s*\{\s*"([a-zA-Z_][\w.-]*)"\s*:/g;
      let nm: RegExpExecArray | null;
      while ((nm = nestedRe.exec(body)) !== null) {
        recordVarField(varName, `${nm[1]}.${nm[2]}`, lineNo);
      }
      // Extract top-level `"key":` pairs on this line
      const keyRe = /"([a-zA-Z_][\w.-]*)"\s*:/g;
      let km: RegExpExecArray | null;
      while ((km = keyRe.exec(body)) !== null) {
        recordVarField(varName, km[1], lineNo);
      }
    }

    // 4. Detect start of `ocsf = {` or `. = {` block (multi-line OR single-line)
    const ocsfOpenMatch = code.match(/(?:^|\s)(?:ocsf|\.)\s*=(?!=)\s*\{(.*)$/);
    if (ocsfOpenMatch) {
      insideOcsfBraceDepth = 1;
      ocsfPendingOpen = false;
      ocsfKeyStack.length = 0;
      const tail = ocsfOpenMatch[1].trim();
      if (!tail) continue;
      // Fall through so single-line `ocsf = { "src_endpoint": src }` is parsed in step 5 below.
    } else if (/(?:^|\s)(?:ocsf|\.)\s*=(?!=)\s*$/.test(code)) {
      ocsfPendingOpen = true;
      continue;
    } else if (ocsfPendingOpen && code.startsWith('{')) {
      insideOcsfBraceDepth = 1;
      ocsfPendingOpen = false;
      ocsfKeyStack.length = 0;
      if (code.trim() === '{') continue;
    }

    // 5. Inside `ocsf = { ... }` block: capture `"key": value` entries and nested objects
    if (insideOcsfBraceDepth > 0) {
      const pairSource = ocsfOpenMatch ? ocsfOpenMatch[1] : code;
      const pairRe = /"([a-zA-Z_][\w.-]*)"\s*:\s*([^,}]+)/g;
      let pm: RegExpExecArray | null;
      const prefix = ocsfKeyStack.map((entry) => entry.key).join('.');
      while ((pm = pairRe.exec(pairSource)) !== null) {
        const key = pm[1];
        const rhs = pm[2].trim();
        const fullPath = prefix ? `${prefix}.${key}` : key;
        if (!exact.has(fullPath) || insideOcsfBraceDepth === 1) {
          exact.set(fullPath, lineNo);
        }
        if (!prefix) {
          topLevel.set(key, lineNo);
        }

        // Inline nested object: `"actor": { "user": user }`
        const inlineNested = rhs.match(/^\{\s*"([a-zA-Z_][\w.-]*)"\s*:\s*([a-zA-Z_]\w*)/);
        if (inlineNested) {
          const nestedPath = `${fullPath}.${inlineNested[1]}`;
          exact.set(nestedPath, lineNo);
          attachVarToPath(inlineNested[2], nestedPath);
        } else {
          // Direct local variable binding: `"api": api_obj` or `"src_endpoint": src`
          const directVar = rhs.match(/^\[?\s*([a-zA-Z_]\w*)\s*\]?$/);
          if (directVar) {
            attachVarToPath(directVar[1], fullPath);
          }
        }
      }

      // Update brace depth for multiline nested objects inside `ocsf = { ... }`,
      // ignoring braces inside string or regex literals like `r'\{(?P<x>.*)\}'`.
      const { opens, closes } = countBracesOutsideStrings(pairSource);
      if (opens > closes) {
        const openKey = pairSource.match(/"([a-zA-Z_][\w.-]*)"\s*:\s*\{\s*$/);
        if (openKey) {
          ocsfKeyStack.push({ key: openKey[1], depth: insideOcsfBraceDepth + 1 });
        }
      }
      insideOcsfBraceDepth += opens - closes;
      while (ocsfKeyStack.length > 0 && ocsfKeyStack[ocsfKeyStack.length - 1].depth > insideOcsfBraceDepth) {
        ocsfKeyStack.pop();
      }
      if (insideOcsfBraceDepth < 0) insideOcsfBraceDepth = 0;
    } else {
      // Outside explicit `ocsf = { ... }` block, still capture top-level quoted OCSF keys like `"class_uid": 6003`
      const quotedTop = code.match(/^"([a-zA-Z_][\w.-]*)"\s*:/);
      if (quotedTop && !topLevel.has(quotedTop[1])) {
        topLevel.set(quotedTop[1], lineNo);
      }
    }
  }

  return { exact, topLevel };
}

/**
 * Look up the best-effort 1-based VRL line number that sets `fieldKey`.
 */
export function findFieldSourceLine(
  index: VrlFieldLineIndex | undefined,
  fieldKey: string,
): number | null {
  if (!index || !fieldKey) return null;

  // 1. Exact path match (`src_endpoint.ip`, `actor.user.name`, `class_uid`)
  const direct = index.exact.get(fieldKey);
  if (direct != null) return direct;

  // 2. Array-index normalized match (`resources[0].name` -> `resources.name`)
  const normalizedArray = fieldKey.replace(/\[\d+\]/g, '');
  if (normalizedArray !== fieldKey) {
    const arrMatch = index.exact.get(normalizedArray);
    if (arrMatch != null) return arrMatch;
  }

  // 3. Top-level non-dotted key fallback (`class_uid`, `status_id`)
  if (!fieldKey.includes('.')) {
    const top = index.topLevel.get(fieldKey);
    if (top != null) return top;
  }

  // 4. Parent object match (`api.service.name` -> `api.service` -> `api`, `resources[0].uid` -> `resources`)
  const parts = normalizedArray.split('.');
  for (let len = parts.length - 1; len >= 1; len--) {
    const parentPath = parts.slice(0, len).join('.');
    const parentHit = index.exact.get(parentPath);
    if (parentHit != null) return parentHit;
  }

  return null;
}

export type FieldRowTone = 'default' | 'fallback' | 'changed' | 'removed';

export interface EventFieldRow {
  key: string;
  value: string;
  /** 'new' | 'was <prev>' | 'removed' | null */
  changeNote: string | null;
  changed: boolean;
  tone: FieldRowTone;
  lineNumber: number | null;
}

export interface EventFieldRowsResult {
  rows: EventFieldRow[];
  totalCount: number;
  changedCount: number;
}

/**
 * Build sorted, diff-aware, fallback-tinted field rows for one parsed event.
 */
export function buildEventFieldRows({
  newFields,
  currentFields,
  classification,
  lineIndex,
  showLineLinks,
  onlyChanges,
}: {
  newFields: Record<string, string>;
  currentFields?: Record<string, string>;
  classification: EventClassification;
  lineIndex?: VrlFieldLineIndex;
  showLineLinks: boolean;
  onlyChanges: boolean;
}): EventFieldRowsResult {
  const hasComparison = currentFields !== undefined;
  const allKeys = [
    ...new Set([
      ...Object.keys(newFields),
      ...(currentFields ? Object.keys(currentFields) : []),
    ]),
  ].sort();

  const allRows: EventFieldRow[] = [];
  let changedCount = 0;

  for (const key of allKeys) {
    const next = newFields[key];
    const curr = currentFields?.[key];

    let value = next ?? '';
    let changeNote: string | null = null;
    let changed = false;
    let tone: FieldRowTone =
      classification.outcome === 'fallback' && isFallbackField(key) ? 'fallback' : 'default';

    if (hasComparison) {
      if (curr === undefined && next !== undefined) {
        changed = true;
        changeNote = 'new';
        tone = 'changed';
      } else if (curr !== undefined && next === undefined) {
        changed = true;
        value = curr;
        changeNote = 'removed';
        tone = 'removed';
      } else if (curr !== undefined && next !== undefined && curr !== next) {
        changed = true;
        changeNote = `was ${curr}`;
        tone = 'changed';
      }
    }

    if (changed) changedCount++;

    const lineNumber =
      showLineLinks && classification.outcome !== 'fallback'
        ? findFieldSourceLine(lineIndex, key)
        : null;

    allRows.push({
      key,
      value,
      changeNote,
      changed,
      tone,
      lineNumber,
    });
  }

  const rows = hasComparison && onlyChanges ? allRows.filter((row) => row.changed) : allRows;

  return {
    rows,
    totalCount: allRows.length,
    changedCount,
  };
}

export interface DiagnosticEventInput {
  input: string;
  parse: ClassifiableParseResult;
  classification: EventClassification;
  fields?: Record<string, string>;
}

export type ParserDiagnosticKind =
  | 'vrl-syntax'
  | 'vrl-warning'
  | 'vrl-smell'
  | 'ocsf-error'
  | 'runtime-error'
  | 'fallback'
  | 'level-mismatch'
  | 'unmapped-ratio';

export interface ParserDiagnosticItem {
  id: string;
  severity: 'error' | 'warning' | 'info';
  kind: ParserDiagnosticKind;
  title: string;
  description: string;
  line?: number;
  eventIndex?: number;
  code?: string;
}

function extractLineFromErrorText(text: string): number | undefined {
  const arrow = text.match(/┌─[^:\n]*:(\d+):\d+/);
  if (arrow) return Number(arrow[1]);
  const plain = text.match(/\bline\s+(\d+)\b/i);
  if (plain) return Number(plain[1]);
  return undefined;
}

/**
 * Compute real, grounded diagnostics from VRL validation output, static VRL
 * inspection, and tested events.
 */
export function computeParserDiagnostics({
  vrlCode,
  validationResult,
  events,
  isExtension = false,
}: {
  vrlCode: string;
  validationResult?: LogSourceVrlValidationResult | null;
  events: ReadonlyArray<DiagnosticEventInput>;
  isExtension?: boolean;
}): ParserDiagnosticItem[] {
  const diagnostics: ParserDiagnosticItem[] = [];

  // 1. VRL validation errors and warnings
  if (validationResult) {
    if (validationResult.diagnostics && validationResult.diagnostics.length > 0) {
      validationResult.diagnostics.forEach((d, idx) => {
        const isWarn = d.severity === 'warn';
        const firstLine = d.message.split('\n')[0]?.trim() || (isWarn ? 'VRL warning' : 'VRL syntax error');
        diagnostics.push({
          id: `vrl-diag-${idx}`,
          severity: isWarn ? 'warning' : d.severity === 'info' ? 'info' : 'error',
          kind: isWarn ? 'vrl-warning' : 'vrl-syntax',
          title: d.code ? `${isWarn ? 'Warning' : 'VRL error'} ${d.code}` : isWarn ? 'VRL warning' : 'VRL syntax error',
          description: d.hint ? `${firstLine} — ${d.hint}` : d.message,
          line: d.line ?? extractLineFromErrorText(d.message),
          code: d.code,
        });
      });
    } else if (!validationResult.valid && validationResult.errors.length > 0) {
      validationResult.errors.forEach((err, idx) => {
        diagnostics.push({
          id: `vrl-err-${idx}`,
          severity: 'error',
          kind: 'vrl-syntax',
          title: 'VRL syntax error',
          description: err,
          line: extractLineFromErrorText(err),
        });
      });
    }
  }

  // 2. Static VRL inspection
  const vrlLines = (vrlCode || '').split('\n');
  if (!isExtension && vrlCode.trim() === '. = .') {
    diagnostics.push({
      id: 'vrl-raw-passthrough',
      severity: 'warning',
      kind: 'vrl-smell',
      title: 'Parser is a raw pass-through',
      description: 'Incoming events pass through `. = .` without mapping fields to an OCSF event class.',
      line: 1,
    });
  } else {
    for (let i = 0; i < vrlLines.length; i++) {
      const line = vrlLines[i];
      if (line.trim().startsWith('#')) continue;
      if (
        /"ip"\s*:\s*"0\.0\.0\.0"/.test(line) ||
        /\.ip\s*=(?!=)\s*"0\.0\.0\.0"/.test(line)
      ) {
        diagnostics.push({
          id: `vrl-zero-ip-${i + 1}`,
          severity: 'warning',
          kind: 'vrl-smell',
          title: 'A missing IP falls back to 0.0.0.0',
          description: 'Searches and detections will treat 0.0.0.0 as a real address instead of an absent endpoint.',
          line: i + 1,
        });
        break;
      }
    }
  }

  // 3. Test-derived diagnostics
  if (events.length > 0) {
    let firstOcsfErrIdx: number | undefined;
    let ocsfErrCount = 0;
    let firstOcsfValidation: OcsfValidationResult | undefined;

    let firstRuntimeErrIdx: number | undefined;
    let runtimeErrCount = 0;
    let firstRuntimeErrorText: string | undefined;

    let firstFallbackIdx: number | undefined;
    let fallbackCount = 0;
    let baseEventFallbackCount = 0;

    let firstLevelMismatchIdx: number | undefined;
    let levelMismatchCount = 0;

    let firstUnmappedRatioIdx: number | undefined;
    let unmappedRatioCount = 0;

    events.forEach((ev, idx) => {
      const fields = ev.fields ?? extractFields(ev.parse.output);
      if (ev.parse.schema_validation && !ev.parse.schema_validation.valid) {
        ocsfErrCount++;
        if (firstOcsfErrIdx === undefined) {
          firstOcsfErrIdx = idx;
          firstOcsfValidation = ev.parse.schema_validation;
        }
      } else if (!ev.parse.success) {
        runtimeErrCount++;
        if (firstRuntimeErrIdx === undefined) {
          firstRuntimeErrIdx = idx;
          firstRuntimeErrorText = ev.parse.error;
        }
      } else if (ev.classification.outcome === 'fallback') {
        fallbackCount++;
        if (ev.classification.classUid <= 0) baseEventFallbackCount++;
        if (firstFallbackIdx === undefined) firstFallbackIdx = idx;
      }

      // Check error-level logging on successful events (e.g. stderr health checks with success=true)
      const logLevel = (fields['metadata.log_level'] ?? '').toLowerCase();
      if (
        (logLevel === 'error' || logLevel === 'err') &&
        (/\bsuccess=true\b/i.test(ev.input) || fields['status_id'] === '1')
      ) {
        levelMismatchCount++;
        if (firstLevelMismatchIdx === undefined) firstLevelMismatchIdx = idx;
      }

      // High unmapped ratio check (only for successfully parsed non-fallback events or events with many fields)
      const keys = Object.keys(fields);
      if (ev.parse.success && keys.length >= 6) {
        const unmappedCount = keys.filter((k) => k.startsWith('unmapped.')).length;
        if (unmappedCount >= 4 && unmappedCount / keys.length >= 0.6) {
          unmappedRatioCount++;
          if (firstUnmappedRatioIdx === undefined) firstUnmappedRatioIdx = idx;
        }
      }
    });

    if (ocsfErrCount > 0 && firstOcsfErrIdx !== undefined) {
      const sampleErrors = (firstOcsfValidation?.errors ?? [])
        .slice(0, 2)
        .map((e) => `${e.attribute_path || '(event)'}: ${e.message}`)
        .join('; ');
      diagnostics.push({
        id: 'ocsf-schema-errors',
        severity: 'error',
        kind: 'ocsf-error',
        title: `OCSF schema errors on ${ocsfErrCount} ${ocsfErrCount === 1 ? 'event' : 'events'}`,
        description: sampleErrors || 'One or more events failed OCSF schema validation.',
        eventIndex: firstOcsfErrIdx,
      });
    }

    if (runtimeErrCount > 0 && firstRuntimeErrIdx !== undefined) {
      diagnostics.push({
        id: 'vrl-runtime-errors',
        severity: 'error',
        kind: 'runtime-error',
        title: `Parse errors on ${runtimeErrCount} ${runtimeErrCount === 1 ? 'event' : 'events'}`,
        description: firstRuntimeErrorText?.split('\n')[0] || 'VRL execution failed on tested events.',
        eventIndex: firstRuntimeErrIdx,
      });
    }

    if (fallbackCount > 0 && firstFallbackIdx !== undefined) {
      const allBaseEvent = baseEventFallbackCount === fallbackCount;
      const noneBaseEvent = baseEventFallbackCount === 0;
      diagnostics.push({
        id: 'unmatched-fallback-events',
        severity: 'warning',
        kind: 'fallback',
        title: allBaseEvent
          ? `${fallbackCount} of ${events.length} ${fallbackCount === 1 ? 'event' : 'events'} landed on Base Event`
          : `${fallbackCount} of ${events.length} ${fallbackCount === 1 ? 'event' : 'events'} fell back without a rule match`,
        description: allBaseEvent
          ? 'No rule covered these events, so they fell back to class_uid 0. Filter to unmatched events or ask pivt to draft a rule.'
          : noneBaseEvent
            ? 'These events set unmapped.parse_fallback on a non-zero OCSF class. Filter to unmatched events or ask pivt to draft a rule.'
            : 'These events landed on Base Event (class_uid 0) or set unmapped.parse_fallback. Filter to unmatched events or ask pivt to draft a rule.',
        eventIndex: firstFallbackIdx,
      });
    }

    if (levelMismatchCount > 0 && firstLevelMismatchIdx !== undefined) {
      diagnostics.push({
        id: 'log-level-mismatch',
        severity: 'warning',
        kind: 'level-mismatch',
        title: 'Healthy events are stored with error log level',
        description: `${levelMismatchCount === 1 ? 'An event reports' : `${levelMismatchCount} events report`} success, but metadata.log_level is error.`,
        eventIndex: firstLevelMismatchIdx,
      });
    }

    if (unmappedRatioCount > 0 && firstUnmappedRatioIdx !== undefined) {
      diagnostics.push({
        id: 'high-unmapped-ratio',
        severity: 'info',
        kind: 'unmapped-ratio',
        title: `High unmapped field ratio on ${unmappedRatioCount} ${unmappedRatioCount === 1 ? 'event' : 'events'}`,
        description: 'Over 60% of extracted fields remain in unmapped.* instead of canonical OCSF slots.',
        eventIndex: firstUnmappedRatioIdx,
      });
    }
  }

  return diagnostics;
}

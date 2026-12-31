// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Pure helper utilities for OCSF Parser Forge UI (NAN-6098):
 * - Multiline-safe sample splitter preserving XML events, pretty-printed JSON objects,
 *   and indented stack traces while keeping NDJSON / single-line logs split cleanly.
 * - `DriftPolicy`-aware drift classification avoiding false alerts on a single novel key.
 */

import type { ForgeDriftPolicy, ParserDriftSnapshot } from '@/lib/api/parsers-forge';

export const DEFAULT_DRIFT_POLICY: ForgeDriftPolicy = {
  min_events: 10,
  max_fallback_ratio: 0.15,
  max_unmapped_spike_ratio: 0.25,
  min_novel_unmapped_keys: 1,
  min_drift_samples: 1,
};

function leadingIndent(line: string): number {
  let count = 0;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === ' ') count += 1;
    else if (ch === '\t') count += 2;
    else break;
  }
  return count;
}

function scanJsonBraceDelta(line: string, inStringInit: boolean): { delta: number; inString: boolean } {
  let delta = 0;
  let inString = inStringInit;
  let escaped = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
    } else if (ch === '{') {
      delta += 1;
    } else if (ch === '}') {
      delta -= 1;
    }
  }
  return { delta, inString };
}

function extractXmlRootTag(trimmed: string): string | null {
  const m = /^<([A-Za-z_][\w:.-]*)(?=[\s/>]|$)/.exec(trimmed);
  return m ? m[1] : null;
}

function scanXmlTagDelta(line: string, tagName: string): number {
  // One forward pass. A `<Tag[^>]*>` regex rescans the rest of the line for every
  // unclosed `<Tag `, which is quadratic on a hostile sample (NAN-6321).
  let delta = 0;
  let pos = 0;
  for (;;) {
    const lt = line.indexOf('<', pos);
    if (lt === -1) return delta;
    const isClose = line[lt + 1] === '/';
    const nameStart = lt + (isClose ? 2 : 1);
    const nameEnd = nameStart + tagName.length;
    if (!line.startsWith(tagName, nameStart) || (nameEnd < line.length && !/[\s/>]/.test(line[nameEnd]))) {
      pos = lt + 1;
      continue;
    }
    const gt = line.indexOf('>', nameEnd);
    if (gt === -1) return delta;
    if (isClose) delta -= 1;
    else if (gt === nameEnd || line[gt - 1] !== '/') delta += 1;
    pos = gt + 1;
  }
}

function isStackContinuationLine(line: string, trimmed: string, baseIndent: number): boolean {
  if (leadingIndent(line) > baseIndent) {
    return true;
  }
  return (
    /^Caused by:/i.test(trimmed) ||
    /^Suppressed:/i.test(trimmed) ||
    /^\.\.\.\s+\d+\s+more\b/.test(trimmed) ||
    /^at\s+[\w.$<>/-]+\(/.test(trimmed) ||
    /^File\s+"[^"]+",\s+line\s+\d+/.test(trimmed)
  );
}

/**
 * Split pasted raw log text into discrete event samples without shredding multiline
 * XML events (`<Event>...</Event>`), pretty-printed JSON objects, or indented stack traces.
 */
export function parseSampleLines(text: string): string[] {
  const normalized = text.replace(/\r\n?/g, '\n');
  if (!normalized.trim()) {
    return [];
  }

  const lines = normalized.split('\n');
  const samples: string[] = [];

  let mode: 'idle' | 'json' | 'xml' | 'text' = 'idle';
  let buf: string[] = [];
  let jsonDepth = 0;
  let jsonInString = false;
  let xmlTag: string | null = null;
  let xmlDepth = 0;
  let xmlAwaitingRoot = false;
  let textBaseIndent = 0;

  const flush = () => {
    if (buf.length === 0) return;
    const joined = buf.join('\n').trim();
    if (joined.length > 0) {
      samples.push(joined);
    }
    buf = [];
    mode = 'idle';
    jsonDepth = 0;
    jsonInString = false;
    xmlTag = null;
    xmlDepth = 0;
    xmlAwaitingRoot = false;
    textBaseIndent = 0;
  };

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();

    if (mode === 'json') {
      // NAN-6185 / Fable P3: when a previous single-line JSON quarantine sample was
      // truncated mid-object, the next column-0 `{` line starts a fresh NDJSON object.
      // Preserve unindented pretty-printed JSON objects whose preceding line ended with
      // a JSON container continuation token (`{`, `[`, `,`, or `:`).
      const prevTrimmed = buf[buf.length - 1]?.trimEnd() ?? '';
      const prevExpectsNestedValue = /[{[:,]$/.test(prevTrimmed);
      if (rawLine.startsWith('{') && !prevExpectsNestedValue) {
        flush();
      } else {
        buf.push(rawLine);
        const res = scanJsonBraceDelta(rawLine, jsonInString);
        jsonDepth += res.delta;
        jsonInString = res.inString;
        if (jsonDepth <= 0 || jsonInString) {
          flush();
        }
        continue;
      }
    }

    if (mode === 'xml') {
      buf.push(rawLine);
      if (xmlAwaitingRoot) {
        const root = extractXmlRootTag(trimmed);
        if (root) {
          xmlTag = root;
          xmlAwaitingRoot = false;
          xmlDepth = scanXmlTagDelta(rawLine, root);
          if (xmlDepth <= 0) {
            flush();
          }
        }
      } else if (xmlTag) {
        xmlDepth += scanXmlTagDelta(rawLine, xmlTag);
        if (xmlDepth <= 0) {
          flush();
        }
      }
      continue;
    }

    if (trimmed.length === 0) {
      flush();
      continue;
    }

    if (mode === 'text') {
      // Do not glue a new JSON or XML root onto a preceding text line.
      const startsStructured =
        trimmed.startsWith('{') ||
        /^<\?xml\b/i.test(trimmed) ||
        extractXmlRootTag(trimmed) !== null;
      if (!startsStructured && isStackContinuationLine(rawLine, trimmed, textBaseIndent)) {
        buf.push(rawLine);
        continue;
      }
      flush();
    }

    // Idle: start a new event sample based on the line's opening syntax.
    if (trimmed.startsWith('{')) {
      const res = scanJsonBraceDelta(rawLine, false);
      buf = [trimmed];
      // Flush immediately if balanced OR if the line ended mid-string (truncated JSON
      // sample — valid JSON strings never span a raw newline).
      if (res.delta <= 0 || res.inString) {
        flush();
      } else {
        mode = 'json';
        jsonDepth = res.delta;
        jsonInString = res.inString;
      }
      continue;
    }

    if (/^<\?xml\b/i.test(trimmed)) {
      buf = [rawLine];
      // Handle `<?xml ...?><Event>...</Event>` on the same line or split across lines.
      const afterDecl = trimmed.replace(/^<\?xml[^>]*\?>\s*/i, '');
      const root = extractXmlRootTag(afterDecl);
      if (root) {
        const delta = scanXmlTagDelta(afterDecl, root);
        if (delta <= 0) {
          flush();
        } else {
          mode = 'xml';
          xmlTag = root;
          xmlDepth = delta;
          xmlAwaitingRoot = false;
        }
      } else {
        mode = 'xml';
        xmlTag = null;
        xmlDepth = 0;
        xmlAwaitingRoot = true;
      }
      continue;
    }

    const xmlRoot = extractXmlRootTag(trimmed);
    if (xmlRoot) {
      const delta = scanXmlTagDelta(rawLine, xmlRoot);
      buf = [rawLine];
      if (delta <= 0) {
        flush();
      } else {
        mode = 'xml';
        xmlTag = xmlRoot;
        xmlDepth = delta;
        xmlAwaitingRoot = false;
      }
      continue;
    }

    mode = 'text';
    textBaseIndent = leadingIndent(rawLine);
    buf = [rawLine];
  }

  flush();
  return samples;
}

/**
 * Evaluate whether a parser's drift snapshot breaches the active `DriftPolicy`.
 *
 * Honors server-evaluated `snap.is_drifted` when present; otherwise evaluates
 * against `policy` (respecting `min_events`, `max_fallback_ratio`, and
 * `max_unmapped_spike_ratio` + `min_novel_unmapped_keys`) so a single stray
 * novel unmapped key never lights up the drift alert badge on its own.
 */
export function isDrifted(
  snap: ParserDriftSnapshot,
  policy?: ForgeDriftPolicy | null,
): boolean {
  if (typeof snap.is_drifted === 'boolean') {
    return snap.is_drifted;
  }
  const p = policy ?? DEFAULT_DRIFT_POLICY;
  const win1h = snap.window_1h_events ?? 0;
  const win24h = snap.window_24h_events ?? 0;
  const activeEvents =
    win1h >= p.min_events
      ? win1h
      : win24h > 0
        ? win24h
        : snap.total_events;

  if (activeEvents < p.min_events) {
    return false;
  }

  const fallbackHit = snap.fallback_ratio > p.max_fallback_ratio;
  const unmappedHit =
    snap.unmapped_spike_ratio > p.max_unmapped_spike_ratio &&
    snap.novel_unmapped_keys.length >= p.min_novel_unmapped_keys;

  return fallbackHit || unmappedHit;
}

export function effectiveDriftRatio(snap: ParserDriftSnapshot): number {
  if (typeof snap.drift_ratio === 'number' && Number.isFinite(snap.drift_ratio)) {
    return snap.drift_ratio;
  }
  const fb = Number.isFinite(snap.fallback_ratio) ? snap.fallback_ratio : 0;
  const spike = Number.isFinite(snap.unmapped_spike_ratio) ? snap.unmapped_spike_ratio : 0;
  return Math.max(fb, spike);
}

const POLYMORPHIC_DISCRIMINATOR_KEYS: ReadonlyArray<string> = [
  'event_simpleName',
  'EventID',
  'eventID',
  'event_id',
  'eventName',
  'event_name',
  'eventType',
  'event_type',
  'EventType',
  'ActionType',
  'action_type',
  'type',
  'log_type',
  'subtype',
  'log_subtype',
  'event_subtype',
  'product',
  'blade',
  'module',
  'category',
  'Category',
  'Operation',
  'operation',
  'recordType',
  'RecordType',
  'opcode',
  'action',
];

function extractSampleShapeKey(raw: string): string {
  const s = raw.trim();
  if (!s) return 'empty';

  // 1. JSON (including nested EventBridge/CloudTrail/HEC payloads)
  if (s.startsWith('{') && s.endsWith('}')) {
    try {
      const parsed: unknown = JSON.parse(s);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        const obj = parsed as Record<string, unknown>;
        const target =
          obj.detail && typeof obj.detail === 'object' && !Array.isArray(obj.detail)
            ? (obj.detail as Record<string, unknown>)
            : obj.event && typeof obj.event === 'object' && !Array.isArray(obj.event)
              ? (obj.event as Record<string, unknown>)
              : obj;
        const keys = Object.keys(target).sort();
        for (const k of POLYMORPHIC_DISCRIMINATOR_KEYS) {
          const v = target[k];
          if (typeof v === 'string' && v.trim().length > 0 && v.length <= 64) {
            return `json:${k}=${v.trim()}|${keys.length}`;
          }
          if (typeof v === 'number' && Number.isFinite(v)) {
            return `json:${k}=${v}|${keys.length}`;
          }
        }
        return `json:keys:${keys.slice(0, 16).join(',')}`;
      }
    } catch {
      // Fall through to text heuristics
    }
  }

  // 2. XML (Windows EventLog / Sysmon `<EventID>` or root tag)
  if (s.startsWith('<') && !/^<\d{1,3}>/.test(s)) {
    const eid = /<EventID(?:\s[^<>]*)?>\s*(\d+)\s*<\/EventID>/i.exec(s);
    if (eid) {
      const channel = /<Channel>([^<]*)<\/Channel>/i.exec(s)?.[1].trim() ?? '';
      return `xml:${channel.length <= 48 ? channel : ''}:${eid[1]}`;
    }
    const root = /^<([A-Za-z_][\w:.-]*)/.exec(s);
    if (root) return `xml:root:${root[1]}`;
  }

  // 3. CEF / LEEF header signature ID
  const cef = /CEF:\d+\|([^|]*)\|([^|]*)\|[^|]*\|([^|]*)\|/.exec(s);
  if (cef) return `cef:${cef[1]}|${cef[2]}|${cef[3]}`;
  const leef = /LEEF:[^|]{1,32}\|([^|]*)\|([^|]*)\|[^|]*\|([^|]*)\|/.exec(s);
  if (leef) return `leef:${leef[1]}|${leef[2]}|${leef[3]}`;

  // 4. Structured syslog / KV discriminator (`product:"..."`, `type=...`, `subtype=...`, `%ASA-...`)
  const discKv =
    /(?:^|[\s[;,])(product|blade|type|subtype|log_subtype|event_type|event|action|category|SecurityEvent)(?:="([^"]{1,48})"|:"([^"]{1,48})"|=([^\s,;]{1,48}))/i.exec(
      s,
    );
  if (discKv) {
    const val = discKv[2] ?? discKv[3] ?? discKv[4] ?? '';
    return `kv:${discKv[1].toLowerCase()}=${val}`;
  }
  const cisco = /%([A-Z]+-\d-\d+)/.exec(s);
  if (cisco) return `cisco:${cisco[1]}`;

  // 5. Delimited tabular (TSV / CSV / pipe)
  const tabs = (s.match(/\t/g) ?? []).length;
  if (tabs >= 5) return `tsv:cols=${tabs + 1}`;
  const pipes = (s.match(/\|/g) ?? []).length;
  if (pipes >= 5) return `psv:cols=${pipes + 1}`;

  // 6. Fallback structural token skeleton (first non-timestamp/non-IP alpha token)
  const noPri = s.replace(/^<\d{1,3}>(?:\d+\s+)?/, '');
  const tokens = noPri.split(/\s+/).slice(0, 8);
  const anchor = tokens.find((t) => /^[A-Za-z][A-Za-z0-9_./:-]{2,32}$/.test(t)) ?? 'line';
  return `text:${anchor}:${Math.min(tokens.length, 8)}`;
}

/**
 * Select a stratified, shape-diverse subset of raw log events for Day-1 `ocsf-forge`
 * synthesis (`NAN-6107`). Round-robins across distinct structural signatures
 * (`event_simpleName`, `EventID`, CEF/LEEF signature IDs, KV `product`/`type`, etc.)
 * so polymorphic feeds like CrowdStrike FDR, Windows Sysmon, or multi-blade firewalls
 * surface maximum subtype coverage upfront instead of 15 copies of the highest-volume event.
 */
export function selectDiverseSamples(raws: ReadonlyArray<string>, maxSamples = 36): string[] {
  const cleaned = raws.map((s) => s.trim()).filter((s) => s.length > 0);
  if (cleaned.length <= maxSamples) {
    return cleaned;
  }

  const buckets = new Map<string, string[]>();
  for (const sample of cleaned) {
    const key = extractSampleShapeKey(sample);
    const list = buckets.get(key);
    if (list) {
      list.push(sample);
    } else {
      buckets.set(key, [sample]);
    }
  }

  const out: string[] = [];
  const queues = Array.from(buckets.values());
  let round = 0;
  while (out.length < maxSamples) {
    let addedAny = false;
    for (const q of queues) {
      if (round < q.length) {
        out.push(q[round]);
        addedAny = true;
        if (out.length >= maxSamples) break;
      }
    }
    if (!addedAny) break;
    round += 1;
  }
  return out;
}

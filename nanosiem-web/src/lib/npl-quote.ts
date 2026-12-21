// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Canonical quoting for values interpolated into nPL double-quoted string
 * literals (NAN-2184).
 *
 * ## Why `\"` does not work
 *
 * nPL's `double_quoted_string` is `take_while(|c| c != '"')` — the FIRST `"`
 * always terminates the literal and a backslash NEVER escapes it. That is
 * deliberate (NAN-1157) so Windows paths like `"C:\Windows\System32\"` parse
 * instead of the trailing `\"` swallowing the close quote.
 *
 * The consequence is that the once-ubiquitous `value.replace(/"/g, '\\"')` is
 * not merely incomplete — it is a no-op that corrupts the query. Given a host
 * name `a" OR src_ip=10.0.0.9`, it emits:
 *
 *     src_host="a\" OR src_ip=\"10.0.0.9"
 *
 * which the parser rejects with `Unexpected token '='`. Attacker-controlled log
 * data (hostname, user, asset identity, IOC value) therefore breaks the
 * analyst's pivot. Stripping `"` — as the Rust pretty-printer already does in
 * `query::pretty_print::helpers::npl_quoted_body` — is the only representation
 * that keeps the value inside its literal.
 *
 * ## Why backslashes still need escaping
 *
 * `\\` collapses to `\` on parse, so a value carrying CONSECUTIVE backslashes
 * loses one unless it is doubled first. This is not hypothetical in a SIEM:
 * UNC paths (`\\fileserver\share`) are everywhere in Windows telemetry. A
 * single backslash round-trips either way, which is why the pre-existing
 * `.replace(/\\/g, '\\\\')` sites looked correct to CodeQL while still
 * carrying the broken `"` handling.
 *
 * Order matters: escape backslashes BEFORE stripping quotes, so a value ending
 * in `\` cannot pair with a doubling introduced afterwards.
 *
 * Newlines are stripped so a serialized query stays a single line.
 *
 * Characters such as `|`, backtick, `(`, `)`, `[`, `]` are deliberately KEPT —
 * they are inert inside the quotes, and preserving them lets legitimate values
 * (`cmd|powershell`) survive the round-trip.
 *
 * ## Divergence from the Rust helper (NAN-2241)
 *
 * The Rust side no longer strips: `query::pretty_print::helpers::npl_quoted_literal`
 * emits a COMPLETE literal and picks `'…'` when the value contains a `"`, so
 * the value survives byte-for-byte (a `rex` pattern's `[^"]+` was silently
 * becoming `[^]+`, a regex that matches nothing). These helpers still strip,
 * because every caller below wraps the BODY in its own `"…"` and the delimiter
 * choice has to be made where the quotes are written. Pivots built from a
 * `"`-bearing value are therefore still lossy — a drilldown concern, not a
 * correctness-of-the-executed-query one. Fixing it means moving callers onto
 * `nplQuoted`/`nplFieldEquals` (which own their delimiters) first.
 */
export function nplQuotedBody(value: string): string {
  let out = '';
  for (const ch of value.replace(/\\/g, '\\\\')) {
    if (ch === '"' || ch === '\n' || ch === '\r') continue;
    out += ch;
  }
  return out;
}

/**
 * Body of an nPL `/…/` regex literal (e.g. `tree … root=/<body>/`, NAN-5159).
 *
 * A different grammar from the double-quoted string: the regex scanner
 * (`parse_pattern_value` in `query/parser/commands_enrichment.rs`) treats a
 * backslash as escaping the NEXT character and ends the literal at the first
 * unescaped `/`. So a `/` in the value must become `\/` or everything after it
 * is parsed as more pipeline. The escaped pair reaches the Rust `regex` crate
 * unchanged, where `\/` is a literal `/`.
 *
 * Backslashes are doubled so a value ending in `\` cannot escape the
 * closing slash, and so a literal backslash stays literal in the regex (`\\`).
 * `"` needs no handling here (it is inert inside `/…/`); newlines are stripped
 * so the query stays one line.
 */
export function nplRegexBody(value: string): string {
  let out = '';
  for (const ch of value) {
    if (ch === '\n' || ch === '\r') continue;
    if (ch === '\\' || ch === '/') out += '\\';
    out += ch;
  }
  return out;
}

/**
 * [`nplQuotedBody`] wrapped in the double quotes it is designed for.
 *
 * Prefer this over hand-writing `` `"${nplQuotedBody(v)}"` `` so the quoting
 * and the wrapping can never drift apart.
 */
export function nplQuoted(value: string): string {
  return `"${nplQuotedBody(value)}"`;
}

/**
 * `field="value"` with the value quoted per [`nplQuoted`].
 *
 * The field name is emitted verbatim: every caller in the app passes a
 * hard-coded UDM/OCSF column (`src_ip`, `device.hostname`, …) or a field name
 * that already came back from the schema endpoint, so it is not an
 * interpolation point for log data.
 */
export function nplFieldEquals(field: string, value: string): string {
  return `${field}=${nplQuoted(value)}`;
}

/**
 * A COMPLETE nPL string literal that keeps the value byte-for-byte whenever
 * the grammar can express it. Mirrors the Rust
 * `query::pretty_print::helpers::npl_quoted_literal` (NAN-2241): `"…"` unless
 * the value contains a `"`, then `'…'` (nPL has both delimiters and neither
 * honours a backslash escape). Backslashes are doubled; newlines dropped.
 *
 * A value containing BOTH quote kinds cannot be represented; `lossy` is then
 * true and the `"` characters are dropped (the historical shape). Callers that
 * persist the result (a detection) must surface `lossy`, not ignore it.
 */
export function nplLiteral(value: string): { literal: string; lossy: boolean } {
  const hasDouble = value.includes('"');
  const hasSingle = value.includes("'");
  const delimiter = !hasDouble ? '"' : !hasSingle ? "'" : '"';
  let out = delimiter;
  for (const ch of value) {
    if (ch === delimiter || ch === '\n' || ch === '\r') continue;
    out += ch === '\\' ? '\\\\' : ch;
  }
  out += delimiter;
  return { literal: out, lossy: hasDouble && hasSingle };
}

/**
 * Maximum regex UTF-8 byte length accepted by ClickHouse
 * `validate_regex_pattern` (`pattern.len() > 1024` in Rust counts UTF-8 bytes,
 * not JS UTF-16 code units).
 */
export const MAX_EXACT_REGEX_BYTES = 1024;

const UTF8_ENCODER = new TextEncoder();

function utf8ByteLength(value: string): number {
  return UTF8_ENCODER.encode(value).length;
}

function needsExactRegex(value: string): boolean {
  return (
    (value.includes('"') && value.includes("'")) ||
    value.includes('\n') ||
    value.includes('\r')
  );
}

/**
 * Escape a literal string for exact matching inside an nPL `/…/` regex literal.
 *
 * Escapes all regex metacharacters, `/`, `\n`, `\r`, `\t`, `\0`, encodes `"`
 * (`\x22`) and `'` (`\x27`) as hex escapes, and encodes `=` as `\x3d` so the
 * emitted `/^…$/` pattern contains no quotes, raw newlines, or bare `earliest=`
 * / `latest=` tokens and passes safely through comment/time-modifier scanners,
 * Rust `regex`, ClickHouse RE2, and DuckDB RE2.
 */
export function nplExactRegexBody(value: string): string {
  let out = '';
  for (const ch of value) {
    if (ch === '\n') {
      out += '\\n';
    } else if (ch === '\r') {
      out += '\\r';
    } else if (ch === '\t') {
      out += '\\t';
    } else if (ch === '\0') {
      out += '\\x00';
    } else if (ch === '"') {
      out += '\\x22';
    } else if (ch === "'") {
      out += '\\x27';
    } else if (ch === '=') {
      out += '\\x3d';
    } else if ('\\^$.*+?()[]{}|/'.includes(ch)) {
      out += `\\${ch}`;
    } else {
      out += ch;
    }
  }
  return out;
}

/**
 * True when `value` can be negated with a guaranteed-exact predicate in nPL.
 *
 * Values without mixed quotes or newlines are always exact at any length via
 * `!=` or `NOT IN (...)`. Mixed-quote or multiline values are exact via
 * `!=/^…$/` whenever the escaped pattern fits within ClickHouse's 1024-byte
 * regex limit; longer values return `false` so callers refuse to emit a lossy
 * `NOT (...)` that could hide unrelated events.
 */
export function canNplExactExclude(value: string): boolean {
  if (!needsExactRegex(value)) return true;
  const pattern = `^${nplExactRegexBody(value)}$`;
  return utf8ByteLength(pattern) <= MAX_EXACT_REGEX_BYTES;
}

/**
 * Sound include-only over-approximation for values whose anchored `/^…$/`
 * regex would exceed ClickHouse's 1024-byte `validate_regex_pattern` limit.
 *
 * Splits the value into quote-safe, single-line segments and combines boundary
 * + longest segments with `STARTSWITH`/`CONTAINS`/`ENDSWITH`. Because every
 * clause is a necessary condition of the full value, the clicked event always
 * matches (no false negatives), though other events sharing those fragments
 * may also match. MUST NEVER be negated for exclusion.
 */
function nplApproximateInclude(field: string, value: string): string {
  const chunks: string[] = [];
  for (const line of value.split(/[\r\n]+/)) {
    if (!line) continue;
    if (line.includes('"') && line.includes("'")) {
      for (const piece of line.split('"')) {
        if (piece) chunks.push(piece);
      }
    } else {
      chunks.push(line);
    }
  }

  if (chunks.length === 0) {
    // Value consists solely of newlines/CRs over the 1024-byte regex limit.
    return `${field}=/[\\r\\n]/`;
  }

  const clauses: string[] = [];
  const used = new Set<string>();
  const first = chunks[0];
  const last = chunks[chunks.length - 1];

  if (value.startsWith(first)) {
    clauses.push(`${field} STARTSWITH ${nplLiteral(first).literal}`);
    used.add(first);
  }
  if (chunks.length > 1 && value.endsWith(last) && !used.has(last)) {
    clauses.push(`${field} ENDSWITH ${nplLiteral(last).literal}`);
    used.add(last);
  }

  const extras = chunks
    .filter((c) => !used.has(c))
    .sort((a, b) => b.length - a.length);
  for (const chunk of extras) {
    if (clauses.length >= 5) break;
    if (used.has(chunk)) continue;
    used.add(chunk);
    clauses.push(`${field} CONTAINS ${nplLiteral(chunk).literal}`);
  }

  return clauses.length === 1 ? clauses[0] : `(${clauses.join(' AND ')})`;
}

/**
 * Exact (literal) equality on a field, for pivots built from log values
 * (NAN-4903 / RC3 P0-2).
 *
 * - Uses `'…'` when the value contains `"` so double quotes are preserved.
 * - Uses `field IN (literal)` whenever `*` or `?` appears so literal `"*"`
 *   and URL query strings (`?q=1`) never trigger wildcards or existence tests.
 * - Uses an anchored `/^…$/` regex (with `\x22`/`\x27`/`\n`/`\r` escaped)
 *   whenever the value contains BOTH `"` and `'` or newlines and fits within
 *   ClickHouse's 1024-byte regex limit.
 * - Falls back to a sound include-only `STARTSWITH`/`CONTAINS`/`ENDSWITH`
 *   conjunction when a mixed-quote/multiline pattern exceeds 1024 UTF-8 bytes
 *   (the clicked event still matches, though broader matches are possible).
 */
export function nplExactEquals(field: string, value: string): string {
  if (needsExactRegex(value)) {
    const pattern = `^${nplExactRegexBody(value)}$`;
    if (utf8ByteLength(pattern) <= MAX_EXACT_REGEX_BYTES) {
      return `${field}=/${pattern}/`;
    }
    return nplApproximateInclude(field, value);
  }

  const { literal } = nplLiteral(value);
  if (/[*?]/.test(value)) {
    return `${field} IN (${literal})`;
  }
  return `${field}=${literal}`;
}

/**
 * Exact (literal) inequality on a field — the exact negation of
 * {@link nplExactEquals} whenever an exact predicate exists, or `null` when
 * excluding would require a lossy approximation.
 *
 * - Uses `field NOT IN (literal)` whenever `*` or `?` is present so excluding
 *   a literal `"*"` never excludes every populated row.
 * - Uses `field!=/^…$/` for mixed-quote or multiline values whose escaped
 *   pattern fits within ClickHouse's 1024-byte regex limit.
 * - Returns `null` when a mixed-quote/multiline pattern exceeds 1024 UTF-8
 *   bytes rather than emitting an over-broad `NOT (...)` that could hide
 *   unrelated events.
 */
export function nplExactNotEquals(field: string, value: string): string | null {
  if (needsExactRegex(value)) {
    const pattern = `^${nplExactRegexBody(value)}$`;
    if (utf8ByteLength(pattern) <= MAX_EXACT_REGEX_BYTES) {
      return `${field}!=/${pattern}/`;
    }
    return null;
  }

  const { literal } = nplLiteral(value);
  if (/[*?]/.test(value)) {
    return `${field} NOT IN (${literal})`;
  }
  return `${field}!=${literal}`;
}

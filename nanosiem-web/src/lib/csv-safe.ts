// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Spreadsheet-safe CSV cells — the one helper every client-side CSV export uses.
 * Mirrors `nanosiem-core/src/csv_safe.rs`: a cell a spreadsheet would evaluate
 * (leading `=`, `+`, `-`, `@`, also behind whitespace, or a leading tab/CR/LF;
 * after an embedded `;`, tab or line break, `=`, or `+`, `-`, `@` when `(`, `|`,
 * `!` or `#$` follows before the next `;` or line break) gets a single `'` "treat as text" prefix. Genuine numbers (`-5`, `-1.25`) stay
 * numeric. A cell that is already `'`-guarded formula text gets one more `'`, so
 * the mapping stays reversible for importers.
 */
const PLAIN_NUMBER = /^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$/u;

function isFormulaLike(value: string): boolean {
  if (/^[\t\r\n]/u.test(value)) return true;
  const trimmed = value.trimStart();
  return /^[=+\-@]/u.test(trimmed) && !PLAIN_NUMBER.test(trimmed.trimEnd());
}

/** A separator a spreadsheet may split the cell on, then the text up to the next one. */
const EMBEDDED_FIELD = /([;\t\r\n])([^;\t\r\n]*)/gu;

/** Where the last function call, DDE link or sheet reference marker of `text` is, or -1. */
function lastMarker(text: string): number {
  return Math.max(...['(', '|', '!', '#$'].map((marker) => text.lastIndexOf(marker)));
}

/** `marked`: a marker follows the start of `field`. Not a command flag, bullet or @name. */
function startsFormula(field: string, marked: boolean): boolean {
  const core = field.replace(/^[\s"']+/u, '');
  return core.startsWith('=') || (marked && /^[+\-@]/u.test(core));
}

/**
 * Prefix `'` to every part of a cell a spreadsheet would evaluate as a formula:
 * the cell itself, and text after a `;`, tab or line break. Where `;` is the list
 * separator (most of Europe) Excel splits `x;=cmd` into two cells, and quoting
 * does not stop it, because a quote only counts at the start of a field.
 */
export function neutralizeCsvFormula(value: string): string {
  // One marker lookup per formula, not per part, so many tabs stay linear. A tab
  // does not end a formula: it may be a space inside one.
  let formulaEnd = 0;
  let marker = -1;
  const safe = value.replace(EMBEDDED_FIELD, (whole, separator: string, field: string, at: number) => {
    const start = at + 1;
    if (separator !== '\t' || formulaEnd === 0) {
      const length = value.slice(start).search(/[;\r\n]/u);
      formulaEnd = length === -1 ? value.length : start + length;
      const found = lastMarker(value.slice(start, formulaEnd));
      marker = found === -1 ? -1 : start + found;
    }
    return startsFormula(field, marker >= start) ? `${separator}'${field}` : whole;
  });
  return isFormulaLike(value.replace(/^'+/u, '')) ? `'${safe}` : safe;
}

/** Neutralize, then quote per RFC 4180 when the cell holds `,` `"` CR or LF. */
export function csvCell(value: unknown): string {
  const safe = neutralizeCsvFormula(value == null ? '' : String(value));
  return /[",\n\r]/u.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
}

/** {@link csvCell} that always wraps the cell in quotes. */
export function csvCellQuoted(value: unknown): string {
  return `"${neutralizeCsvFormula(value == null ? '' : String(value)).replace(/"/g, '""')}"`;
}

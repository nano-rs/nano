// SPDX-License-Identifier: AGPL-3.0-or-later

function escapeRegex(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** Check whether an nPL detection query references `tableName` via `@table`, `| lookup`, `| inputlookup`, or `ioc in lookup(...)`. */
export function queryReferencesLookupTable(queryText: string, tableName: string): boolean {
  const name = tableName.trim();
  if (!name || !queryText) return false;
  const escaped = escapeRegex(name);
  const pattern = new RegExp(
    `(?:@${escaped}(?![A-Za-z0-9_])|\\b(?:input)?lookup\\s+(?:lookup:\\/\\/)?["']?${escaped}["']?(?![A-Za-z0-9_])|\\blookup\\s*\\(\\s*["']${escaped}["'])`,
    'i',
  );
  return pattern.test(queryText);
}

// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * The active schema's field names, for the syntax highlighters (NAN-1241).
 *
 * App registers the names once, right after sign-in. The highlighters live with
 * the CodeMirror editors, which load later or not at all, so this module sits
 * between them and imports neither: a highlighter that loads after the names
 * arrived gets them immediately, one that loaded earlier gets them when they do.
 */

const schemaFields = new Set<string>();
const highlighterSets: Set<string>[] = [];

/** Make every highlighter, loaded or not, treat `names` as fields. */
export function registerSchemaHighlightFields(names: Iterable<string>): void {
  for (const name of names) {
    schemaFields.add(name);
    for (const set of highlighterSets) set.add(name);
  }
}

/** Keep a highlighter's own field set up to date with the schema's names. */
export function withSchemaHighlightFields(set: Set<string>): Set<string> {
  for (const name of schemaFields) set.add(name);
  highlighterSets.push(set);
  return set;
}

// SPDX-License-Identifier: AGPL-3.0-or-later
// NAN-6183: the schema's field names reach every highlighter without App
// importing an editor, whichever of the two loads first.
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { StringStream } from '@codemirror/language';

type Highlighter = (word: string) => Promise<boolean>;

function firstToken<S>(def: { startState: () => S; token: (s: StringStream, state: S) => string | null }, word: string) {
  return def.token(new StringStream(word, 2, 2), def.startState());
}

const highlighters: Record<string, Highlighter> = {
  'search bar': async (word) => {
    const { queryLanguageDefinition } = await import('@/components/editor/query-language');
    return firstToken(queryLanguageDefinition, word) === 'special(propertyName)';
  },
  'rule editor': async (word) => {
    const { detectionLanguageDefinition } = await import('@/components/editor/detection-language');
    return firstToken(detectionLanguageDefinition, word) === 'special(propertyName)';
  },
  'code blocks': async (word) => {
    const { tokenizeQuery } = await import('./syntax-highlight');
    return tokenizeQuery(word)[0].type === 'udm-field';
  },
};

describe.each(Object.entries(highlighters))('%s', (_name, isField) => {
  beforeEach(() => vi.resetModules());

  it('highlights a registered OCSF field when the names arrive after it loaded', async () => {
    expect(await isField('ocsf_test_column')).toBe(false);
    const { registerSchemaHighlightFields } = await import('./schema-highlight-fields');
    registerSchemaHighlightFields(['ocsf_test_column']);
    expect(await isField('ocsf_test_column')).toBe(true);
  });

  it('highlights a registered OCSF field when it loads after the names arrived', async () => {
    const { registerSchemaHighlightFields } = await import('./schema-highlight-fields');
    registerSchemaHighlightFields(['ocsf_test_column']);
    expect(await isField('ocsf_test_column')).toBe(true);
    expect(await isField('not_a_column')).toBe(false);
  });
});

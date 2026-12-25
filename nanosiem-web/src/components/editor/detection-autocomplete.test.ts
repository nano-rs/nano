// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { EditorState } from '@codemirror/state';
import { EditorView } from '@codemirror/view';
import { afterEach, describe, expect, it } from 'vitest';
import {
  getDatasetYamlOptions,
  getYamlFieldOptions,
  getYamlFieldSnippets,
} from './detection-autocomplete';
import { createEmptyFieldHintsPlugin } from './yaml-helper-plugins';

let view: EditorView | null = null;

afterEach(() => {
  view?.destroy();
  view = null;
  document.body.innerHTML = '';
});

describe('detection-autocomplete continuousBaselines capability gate', () => {
  it('hides dataset: deviations and baseline_version YAML completions when continuousBaselines is false', () => {
    expect(getDatasetYamlOptions(false).map((o) => o.value)).toEqual([
      'logs',
      'spans',
      'metrics',
      'risk',
    ]);
    expect(getYamlFieldOptions('dataset', false)?.map((o) => o.value)).not.toContain('deviations');
    expect(getYamlFieldOptions('dataset')?.map((o) => o.value)).not.toContain('deviations');

    const snippets = getYamlFieldSnippets(false);
    expect(snippets.map((s) => s.label)).not.toContain('baseline_version');
    expect(snippets.find((s) => s.label === 'dataset')).toBeTruthy();
  });

  it('exposes dataset: deviations and baseline_version YAML completions when continuousBaselines is true', () => {
    expect(getDatasetYamlOptions(true).map((o) => o.value)).toEqual([
      'logs',
      'spans',
      'metrics',
      'risk',
      'deviations',
    ]);
    expect(getYamlFieldOptions('dataset', true)?.map((o) => o.value)).toContain('deviations');

    const snippets = getYamlFieldSnippets(true);
    expect(snippets.map((s) => s.label)).toContain('baseline_version');
  });

  it('gates empty-field dataset hint widget on continuousBaselines', () => {
    const doc = '---\ntitle: r\ndataset:\n---\n*';

    const mountHints = (continuousBaselines: boolean) => {
      const parent = document.createElement('div');
      document.body.appendChild(parent);
      view = new EditorView({
        parent,
        state: EditorState.create({
          doc,
          selection: { anchor: doc.length },
          extensions: [createEmptyFieldHintsPlugin({ continuousBaselines })],
        }),
      });
      return parent.textContent ?? '';
    };

    expect(mountHints(false)).not.toContain('deviations');
    view?.destroy();
    document.body.innerHTML = '';

    expect(mountHints(true)).toContain('deviations');
  });
});

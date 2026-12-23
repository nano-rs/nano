// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
/**
 * RC3 UI audit checks for Rule Editor:
 * - UI-009: RuleRail uses "New rule" (standardized capitalization) and bare
 *   /rules/editor empty pane does not render a duplicate New rule button.
 * - UI-013: CodeLens omits the duplicate "Unchecked" validation status copy
 *   (status stays in the BottomTray header).
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

vi.mock('@/components/editor', () => ({
  CodeMirrorEditor: () => <div data-testid="mock-codemirror" />,
}));

import { RuleRail } from './RuleRail';
import { CodeLens } from './CodeLens';

afterEach(cleanup);

describe('Rule Editor UI-009 & UI-013', () => {
  it('RuleRail uses "New rule" spelling and RuleEditorRedesign empty pane has no duplicate button (UI-009)', () => {
    render(
      <RuleRail
        rules={[]}
        selectedId={undefined}
        onSelect={vi.fn()}
        onCreateNew={vi.fn()}
      />,
    );
    expect(screen.getByRole('button', { name: 'New rule' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'New Rule' })).toBeNull();

    const editorSrc = readFileSync(resolve(__dirname, '../../pages/RuleEditorRedesign.tsx'), 'utf8');
    const emptyIdx = editorSrc.indexOf('data-testid="rule-editor-empty"');
    expect(emptyIdx).toBeGreaterThan(-1);
    const emptyBlock = editorSrc.slice(emptyIdx, emptyIdx + 700);
    expect(emptyBlock).not.toContain("navigate('/rules/editor/new')");
  });

  it('CodeLens drops the duplicate Unchecked validation status copy (UI-013)', () => {
    render(
      <CodeLens
        value="class_uid=3002"
        onChange={vi.fn()}
        detectionMode="scheduled"
      />,
    );
    expect(screen.queryByText(/Unchecked/i)).toBeNull();
    expect(screen.queryByTestId('rule-validation-status')).toBeNull();
  });
});

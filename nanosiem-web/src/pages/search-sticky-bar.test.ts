// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The pinned search console bar (`data-testid="search-console-sticky"`) is a
// z-30 stacking context. Full-screen dialogs rendered inside it (fixed
// inset-0 z-[100]) are trapped under pivt (z-40/z-50), and anything with
// unbounded height (error drawer, AI panel) would pin half the viewport.
// Search.tsx is too large to mount here, so check its JSX tree statically.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import ts from 'typescript';
import { describe, expect, it } from 'vitest';

const src = readFileSync(join(__dirname, 'Search.tsx'), 'utf8');
const sf = ts.createSourceFile('Search.tsx', src, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);

function attr(el: ts.JsxOpeningLikeElement, name: string): string | undefined {
  for (const p of el.attributes.properties) {
    if (ts.isJsxAttribute(p) && p.name.getText() === name && p.initializer && ts.isStringLiteral(p.initializer)) {
      return p.initializer.text;
    }
  }
  return undefined;
}

let sticky: ts.JsxElement | undefined;
const visit = (n: ts.Node) => {
  if (ts.isJsxElement(n) && attr(n.openingElement, 'data-testid') === 'search-console-sticky') sticky = n;
  ts.forEachChild(n, visit);
};
visit(sf);

describe('Search sticky console bar', () => {
  it('exists and is sticky only from md up', () => {
    expect(sticky).toBeTruthy();
    const cls = attr(sticky!.openingElement, 'className') ?? '';
    expect(cls).toContain('md:sticky');
    expect(cls).not.toMatch(/(^|\s)sticky(\s|$)/);
  });

  it('pins flush to the scroller edge, cancelling AppLayout p-3 padding', () => {
    const cls = attr(sticky!.openingElement, 'className') ?? '';
    // top-0 pins 12px below the scroller edge and rows peek through the gap.
    expect(cls).toContain('md:-top-3');
    expect(cls).not.toContain('md:top-0');
    // No pt-3: the bar keeps normal breathing room at scrollTop 0 and
    // docks flush once scrolled.
    expect(cls).not.toMatch(/(^|\s)(md:)?pt-3(\s|$)/);
  });

  it('offsets sticky siblings 0.5rem below the flush-pinned bar', () => {
    const css = readFileSync(join(__dirname, '..', 'index.css'), 'utf8');
    expect(css).toContain('--search-sticky-top: max(0px, calc(var(--search-bar-height, 0px) - 0.25rem));');
    const stuck = css.slice(css.indexOf('@container search-bar scroll-state(stuck: top)'));
    const block = stuck.slice(0, stuck.indexOf('@media'));
    expect(block).toContain('border-top-left-radius: 0');
    expect(block).toContain('border-top-right-radius: 0');
    expect(css).toMatch(/\.search-console-sticky \{\s*background: var\(--background\);/);
  });

  it('holds no full-screen dialog, error drawer or AI panel', () => {
    const inner = sticky!.getText();
    for (const tag of ['<SavedQueriesPalette', '<ScheduleReportDialog', '<SearchJobsModal', 'saveDialogOpen &&', 'fixed inset-0']) {
      expect(inner, `${tag} must render outside the sticky bar`).not.toContain(tag);
    }
    expect(inner).not.toContain('gridTemplateRows: showErrorOrWarning');
    expect(inner).not.toContain('Analyzing your question');
    // ...and they still exist on the page.
    for (const tag of ['<SavedQueriesPalette', '<ScheduleReportDialog', '<SearchJobsModal', 'saveDialogOpen && (']) {
      expect(src).toContain(tag);
    }
  });
});

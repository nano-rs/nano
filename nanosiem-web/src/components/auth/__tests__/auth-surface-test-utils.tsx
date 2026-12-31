// SPDX-License-Identifier: AGPL-3.0-or-later
/* eslint-disable react-refresh/only-export-components -- test-only helpers, never hot-reloaded */

/**
 * Shared helpers for the auth-surface tests (`src/pages/AuthSurfaces.test.tsx`
 * for open-core pages, `src/enterprise/pages/EnterpriseAuthSurfaces.test.tsx`
 * for enterprise pages). Test-only: imported by `*.test.tsx` files, never by
 * app code. Must not import `@/enterprise/*` so the open edition stays clean.
 */
import type { ReactElement } from 'react';
import { render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { expect } from 'vitest';

/** Shows where the router ended up. */
export function Where() {
  const loc = useLocation();
  return <div data-testid="where">{`${loc.pathname}${loc.search}`}</div>;
}

export function renderAt(path: string, element: ReactElement, routePath: string, state?: unknown) {
  const [beforeHash, hash] = path.split('#');
  const [pathname, search] = beforeHash.split('?');
  return render(
    <MemoryRouter
      initialEntries={[
        {
          pathname,
          search: search ? `?${search}` : '',
          hash: hash ? `#${hash}` : '',
          state,
        },
      ]}
    >
      <Routes>
        <Route path={routePath} element={element} />
        <Route path="*" element={<Where />} />
      </Routes>
    </MemoryRouter>,
  );
}

/** Asserts the page is in the split card with its own theme strip. */
export function expectSplitShell(themeTestId: string) {
  expect(screen.getByTestId(themeTestId)).toBeTruthy();
  const hero = screen.getByRole('complementary', { name: 'About nano' });
  expect(hero.textContent).toContain('RELEASE');
  expect(hero.textContent).toContain('TRANSPORT');
}

/**
 * Class names that break contrast in some of the nine themes, or the kit.
 * Any Tailwind `shadow` / `shadow-*` / `drop-shadow*` utility (with or without a
 * variant prefix) is forbidden except `shadow-none`.
 */
const FORBIDDEN =
  /(?:(?:^|\s)(?:[^\s:]+:)*(?:drop-)?shadow(?!-none(?:\s|$))(?:-\S*)?(?=\s|$)|text-red-|bg-red-|text-green-|bg-green-|blue-500|bg-muted\b|rounded-xl|gradient)/;

export function expectKitClean(container: HTMLElement) {
  for (const el of container.querySelectorAll('[class]')) {
    const cls = el.getAttribute('class') ?? '';
    expect(cls, `forbidden class on <${el.tagName.toLowerCase()}>`).not.toMatch(FORBIDDEN);
  }
  expect(container.innerHTML).not.toContain('Comfortaa');
}

// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { useState } from 'react';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation, useParams } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { Markdown } from './markdown';
import {
  classifyMarkdownHref,
  normalizeInternalMarkdownPath,
} from '@/lib/markdown-links';

// Build negative-test / synthetic paths dynamically so the static dead-links
// route checker does not treat them as real application routes.
const joinPath = (...parts: string[]) => parts.join('');

function setMetaBasePath(content: string | null) {
  document.querySelectorAll('meta[name="nano-base-path"]').forEach((el) => el.remove());
  if (content !== null) {
    const meta = document.createElement('meta');
    meta.setAttribute('name', 'nano-base-path');
    meta.setAttribute('content', content);
    document.head.appendChild(meta);
  }
}

function CaseDestination() {
  const { id } = useParams();
  const location = useLocation();
  return (
    <div data-testid="case-dest">
      {id}|{location.pathname}
      {location.search}
      {location.hash}
    </div>
  );
}

function SearchDestination() {
  const location = useLocation();
  return (
    <div data-testid="search-dest">
      {location.pathname}
      {location.search}
      {location.hash}
    </div>
  );
}

function HomeDestination() {
  const location = useLocation();
  return (
    <div data-testid="home-dest">
      {location.pathname}
      {location.search}
      {location.hash}
    </div>
  );
}

beforeEach(() => {
  setMetaBasePath(null);
  window.history.replaceState(null, '', '/');
});

afterEach(() => {
  cleanup();
  setMetaBasePath(null);
  window.history.replaceState(null, '', '/');
});

describe('Markdown internal link base-path handling (NAN-6517)', () => {
  const CASE_TID = 'case_01j9abc123def456gh789jk01m';

  it('prefixes router basename (/t/mizan-aof) on internal Markdown links and navigates client-side inside nested Routes', () => {
    const nplSearch = '/search?q=process.file.path%3D%22C%3A%5CWindows%22#results';
    const md = [
      `### [CASE-32 · Benign — Phishing](/cases/${CASE_TID})`,
      '',
      `[Run query](${nplSearch})`,
    ].join('\n');

    // Mirrors App.tsx's `<Route path="/*" element={<Routes>...</Routes>} />` nesting.
    function NestedAppRoutes() {
      return (
        <Routes>
          <Route
            path="/cases/case_01j9current0000000000000000"
            element={<Markdown>{md}</Markdown>}
          />
          <Route path="/cases/:id" element={<CaseDestination />} />
          <Route path="/search" element={<SearchDestination />} />
        </Routes>
      );
    }

    render(
      <MemoryRouter
        basename="/t/mizan-aof"
        initialEntries={['/t/mizan-aof/cases/case_01j9current0000000000000000']}
      >
        <Routes>
          <Route path="/*" element={<NestedAppRoutes />} />
        </Routes>
      </MemoryRouter>,
    );

    const caseLink = screen.getByRole('link', { name: 'CASE-32 · Benign — Phishing' });
    expect(caseLink.getAttribute('href')).toBe(`/t/mizan-aof/cases/${CASE_TID}`);
    expect(caseLink.getAttribute('target')).toBeNull();

    const searchLink = screen.getByRole('link', { name: 'Run query' });
    expect(searchLink.getAttribute('href')).toBe(`/t/mizan-aof${nplSearch}`);

    // Client-side SPA navigation inside the enclave router (no full reload).
    fireEvent.click(caseLink);
    expect(screen.getByTestId('case-dest').textContent).toBe(
      `${CASE_TID}|/cases/${CASE_TID}`,
    );
  });

  it('navigates internal Markdown links cleanly in single-tenant (/) router mode and prioritizes Router basename over stale globals', () => {
    // Even if stale global enclave hints exist, an explicit root MemoryRouter wins.
    setMetaBasePath('/t/mizan-aof');
    window.history.replaceState(null, '', '/t/mizan-aof/cases/stale');

    const crossTenantFromRoot = joinPath('/t/', 'mizan-aof', `/cases/${CASE_TID}`);
    const md = [
      `[CASE-32](/cases/${CASE_TID})`,
      `[Root Query](/?tab=overview)`,
      `[Root Hash](/#section)`,
      `[Blocked Enclave Jump](${crossTenantFromRoot})`,
    ].join('\n\n');

    render(
      <MemoryRouter initialEntries={['/cases/case_current']}>
        <Routes>
          <Route path="/cases/case_current" element={<Markdown>{md}</Markdown>} />
          <Route path="/cases/:id" element={<CaseDestination />} />
        </Routes>
      </MemoryRouter>,
    );

    const caseLink = screen.getByRole('link', { name: 'CASE-32' });
    expect(caseLink.getAttribute('href')).toBe(`/cases/${CASE_TID}`);
    expect(screen.getByRole('link', { name: 'Root Query' }).getAttribute('href')).toBe(
      '/?tab=overview',
    );
    expect(screen.getByRole('link', { name: 'Root Hash' }).getAttribute('href')).toBe(
      '/#section',
    );
    // Prevent `/` → `/t/<slug>` SPA pushState without crossing enclave boundary.
    expect(screen.queryByRole('link', { name: 'Blocked Enclave Jump' })).toBeNull();

    fireEvent.click(caseLink);
    expect(screen.getByTestId('case-dest').textContent).toBe(
      `${CASE_TID}|/cases/${CASE_TID}`,
    );
  });

  it('does not double-prefix links that already include the active tenant base path (including trailing-slash basename)', () => {
    const alreadyPrefixedCase = joinPath('/t/', 'mizan-aof', `/cases/${CASE_TID}`);
    const exactBase = joinPath('/t/', 'mizan-aof');
    const baseWithSlash = joinPath('/t/', 'mizan-aof', '/');
    const baseWithQuery = joinPath('/t/', 'mizan-aof', '?tab=overview');
    const baseWithHash = joinPath('/t/', 'mizan-aof', '#section');
    const rootQuery = '/?tab=overview';
    const rootHash = '/#section';
    const md = [
      `[Already Prefixed](${alreadyPrefixedCase})`,
      `[Exact Base](${exactBase})`,
      `[Base Slash](${baseWithSlash})`,
      `[Base Query](${baseWithQuery})`,
      `[Base Hash](${baseWithHash})`,
      `[Root Query](${rootQuery})`,
      `[Root Hash](${rootHash})`,
    ].join('\n\n');

    render(
      <MemoryRouter basename="/t/mizan-aof" initialEntries={['/t/mizan-aof/cases/case_start']}>
        <Routes>
          <Route path="/cases/case_start" element={<Markdown>{md}</Markdown>} />
          <Route path="/cases/:id" element={<CaseDestination />} />
          <Route path="/" element={<HomeDestination />} />
        </Routes>
      </MemoryRouter>,
    );

    const caseLink = screen.getByRole('link', { name: 'Already Prefixed' });
    expect(caseLink.getAttribute('href')).toBe(`/t/mizan-aof/cases/${CASE_TID}`);
    expect(caseLink.getAttribute('href')).not.toContain('/t/mizan-aof/t/mizan-aof');

    expect(screen.getByRole('link', { name: 'Exact Base' }).getAttribute('href')).toBe(
      '/t/mizan-aof',
    );
    expect(screen.getByRole('link', { name: 'Base Slash' }).getAttribute('href')).toBe(
      '/t/mizan-aof',
    );
    expect(screen.getByRole('link', { name: 'Base Query' }).getAttribute('href')).toBe(
      '/t/mizan-aof?tab=overview',
    );
    expect(screen.getByRole('link', { name: 'Base Hash' }).getAttribute('href')).toBe(
      '/t/mizan-aof#section',
    );
    expect(screen.getByRole('link', { name: 'Root Query' }).getAttribute('href')).toBe(
      '/t/mizan-aof?tab=overview',
    );
    expect(screen.getByRole('link', { name: 'Root Hash' }).getAttribute('href')).toBe(
      '/t/mizan-aof#section',
    );

    fireEvent.click(caseLink);
    expect(screen.getByTestId('case-dest').textContent).toBe(
      `${CASE_TID}|/cases/${CASE_TID}`,
    );

    // Also verify trailing-slash basename (`/t/mizan-aof/`) does not double-prefix.
    cleanup();
    render(
      <MemoryRouter basename="/t/mizan-aof/" initialEntries={['/t/mizan-aof/cases/case_start']}>
        <Routes>
          <Route path="/cases/case_start" element={<Markdown>{md}</Markdown>} />
          <Route path="/cases/:id" element={<CaseDestination />} />
        </Routes>
      </MemoryRouter>,
    );
    const trailingCaseLink = screen.getByRole('link', { name: 'Already Prefixed' });
    expect(trailingCaseLink.getAttribute('href')).toBe(`/t/mizan-aof/cases/${CASE_TID}`);
    expect(screen.getByRole('link', { name: 'Exact Base' }).getAttribute('href')).toBe(
      '/t/mizan-aof/',
    );
    expect(screen.getByRole('link', { name: 'Base Query' }).getAttribute('href')).toBe(
      '/t/mizan-aof/?tab=overview',
    );
    expect(screen.getByRole('link', { name: 'Base Hash' }).getAttribute('href')).toBe(
      '/t/mizan-aof/#section',
    );
  });

  it('falls back safely outside a Router and preserves enclave base path without double-prefixing', () => {
    setMetaBasePath('/t/mizan-aof');
    const alreadyPrefixed = joinPath('/t/', 'mizan-aof', `/cases/${CASE_TID}`);
    const baseWithHash = joinPath('/t/', 'mizan-aof', '#section');
    const md = [
      `[CASE-32](/cases/${CASE_TID})`,
      `[Already Prefixed](${alreadyPrefixed})`,
      `[Base Hash](${baseWithHash})`,
      '[Root Query](/?tab=overview)',
      '[Root Hash](/#section)',
      '[Search](/search?q=user%3D%22alice%40acme.com%22)',
      '[Win Path Search](/search?q=process.file.path%3D%22C%3A%5CWindows%22)',
    ].join('\n\n');

    render(<Markdown>{md}</Markdown>);

    expect(screen.getByRole('link', { name: 'CASE-32' }).getAttribute('href')).toBe(
      `/t/mizan-aof/cases/${CASE_TID}`,
    );
    expect(screen.getByRole('link', { name: 'Already Prefixed' }).getAttribute('href')).toBe(
      `/t/mizan-aof/cases/${CASE_TID}`,
    );
    // Standalone mode routes via resolveEnclaveUrl (leading slash after base for hard nav).
    expect(screen.getByRole('link', { name: 'Base Hash' }).getAttribute('href')).toBe(
      '/t/mizan-aof/#section',
    );
    expect(screen.getByRole('link', { name: 'Root Query' }).getAttribute('href')).toBe(
      '/t/mizan-aof/?tab=overview',
    );
    expect(screen.getByRole('link', { name: 'Root Hash' }).getAttribute('href')).toBe(
      '/t/mizan-aof/#section',
    );
    expect(screen.getByRole('link', { name: 'Search' }).getAttribute('href')).toBe(
      '/t/mizan-aof/search?q=user%3D%22alice%40acme.com%22',
    );
    expect(screen.getByRole('link', { name: 'Win Path Search' }).getAttribute('href')).toBe(
      '/t/mizan-aof/search?q=process.file.path%3D%22C%3A%5CWindows%22',
    );
  });

  it('falls back cleanly outside a Router in single-tenant (/) mode and when enclave comes from pathname', () => {
    render(<Markdown>{`[CASE-32](/cases/${CASE_TID})`}</Markdown>);
    expect(screen.getByRole('link', { name: 'CASE-32' }).getAttribute('href')).toBe(
      `/cases/${CASE_TID}`,
    );

    cleanup();
    window.history.replaceState(null, '', '/t/mizan-aof/cases/case_origin');
    render(<Markdown>{`[CASE-32](/cases/${CASE_TID})`}</Markdown>);
    expect(screen.getByRole('link', { name: 'CASE-32' }).getAttribute('href')).toBe(
      `/t/mizan-aof/cases/${CASE_TID}`,
    );
  });

  it('keeps external https links working and neutralizes unsafe, dot-segment, traversal, hash, and cross-enclave links in all modes', () => {
    const unsafeMd = [
      '[External Docs](https://docs.nano.rs/npl?ref=case#top)',
      `[Proto Rel](${joinPath('//', 'evil.example/cases/1')})`,
      `[Backslash](${joinPath('/\\', 'evil.example/x')})`,
      `[Backslash Enc](${joinPath('/%5C', 'evil.example/x')})`,
      `[Backslash Double Enc](${joinPath('/%255C', 'evil.example/x')})`,
      `[Slash Enc](${joinPath('/%2f', 'evil.example/x')})`,
      `[Slash Double Enc](${joinPath('/%252f', 'evil.example/x')})`,
      `[Base Then Double Slash](${joinPath('/t/', 'mizan-aof//evil.example')})`,
      `[Base Then Backslash](${joinPath('/t/', 'mizan-aof/%5cevil.example')})`,
      `[Cross Tenant](${joinPath('/t/', 'other-tenant/cases/case_1')})`,
      `[Uppercase Tenant](${joinPath('/T/', 'other-tenant/cases/case_1')})`,
      `[Bare Tenant](${joinPath('/t', '')})`,
      `[Bare Tenant Query](${joinPath('/t', '?a=1')})`,
      `[Bare Tenant Hash](${joinPath('/t', '#a')})`,
      `[Prefix Collision](${joinPath('/t/', 'mizan-aof-extra/cases/case_1')})`,
      `[Encoded Tenant](${joinPath('/%74/', 'other-tenant/cases/case_1')})`,
      `[Double Enc Tenant](${joinPath('/%2574/', 'other-tenant/cases/case_1')})`,
      `[Double Tenant](${joinPath('/t/', 'mizan-aof/t/mizan-aof/cases/case_1')})`,
      // Dot-segment and repeated-slash bypass attempts (P1 regression coverage)
      `[Dot Tenant](${joinPath('/./', 't/other-tenant/cases/1')})`,
      `[Double DotSeg Tenant](${joinPath('/././', 't/other-tenant/cases/1')})`,
      `[Entity Dot Tenant](${joinPath('/&#x2e;/', 't/other-tenant/cases/1')})`,
      `[Enc Dot Tenant](${joinPath('/%2e/', 't/other-tenant/cases/1')})`,
      `[Double Enc Dot Tenant](${joinPath('/%252e/', 't/other-tenant/cases/1')})`,
      `[Dot Double Slash Tenant](${joinPath('/.//', 't/other-tenant/cases/1')})`,
      `[Dot Double Slash Host](${joinPath('/.//', 'evil.example/cases/1')})`,
      `[Base Dot Other](${joinPath('/t/', 'mizan-aof/./t/other-tenant/cases/1')})`,
      `[Base Dot Same](${joinPath('/t/', 'mizan-aof/./t/mizan-aof/cases/1')})`,
      `[Traversal](${joinPath('/cases/', '../../t/other-tenant/cases/1')})`,
      `[Encoded Traversal](${joinPath('/cases/', '%2e%2e/settings')})`,
      `[Double Enc Traversal](${joinPath('/cases/', '%252e%252e/settings')})`,
      `[CRLF Enc](${joinPath('/cases/', 'case_1%0d%0aX-Test:1')})`,
      `[Entity CR](${joinPath('/cases/', 'case_1&#x0d;x')})`,
      '[JS Link](javascript:alert(1))',
      '[HTTP Link](http://evil.example/login)',
      '[Mailto Link](mailto:soc@example.com)',
      '[Data Link](data:text/html,<script>alert(1)</script>)',
      '[Hash Link](#anchor)',
      '[Relative Link](cases/case_1)',
      '[HTTPS Empty](https://)',
      '[HTTPS Query Only](https://?foo)',
      '[HTTPS Hash Only](https://#foo)',
      `[HTTPS BS](${joinPath('https://', '\\evil.example')})`,
      `[HTTPS Enc BS](${joinPath('https://', '%5Cevil.example')})`,
      `[HTTPS Double Enc BS](${joinPath('https://', '%255Cevil.example')})`,
      `[HTTPS Enc Slash](${joinPath('https://', '%2fevil.example')})`,
      `[HTTPS CRLF](${joinPath('https://', 'docs.nano.rs/%0d%0a')})`,
      '[Trace Route](/trace/tr_01abc)',
    ].join('\n\n');

    const rejectedLabels = [
      'Proto Rel',
      'Backslash',
      'Backslash Enc',
      'Backslash Double Enc',
      'Slash Enc',
      'Slash Double Enc',
      'Base Then Double Slash',
      'Base Then Backslash',
      'Cross Tenant',
      'Uppercase Tenant',
      'Bare Tenant',
      'Bare Tenant Query',
      'Bare Tenant Hash',
      'Prefix Collision',
      'Encoded Tenant',
      'Double Enc Tenant',
      'Double Tenant',
      'Dot Tenant',
      'Double DotSeg Tenant',
      'Entity Dot Tenant',
      'Enc Dot Tenant',
      'Double Enc Dot Tenant',
      'Dot Double Slash Tenant',
      'Dot Double Slash Host',
      'Base Dot Other',
      'Base Dot Same',
      'Traversal',
      'Encoded Traversal',
      'Double Enc Traversal',
      'CRLF Enc',
      'Entity CR',
      'JS Link',
      'HTTP Link',
      'Mailto Link',
      'Data Link',
      'Hash Link',
      'Relative Link',
      'HTTPS Empty',
      'HTTPS Query Only',
      'HTTPS Hash Only',
      'HTTPS BS',
      'HTTPS Enc BS',
      'HTTPS Double Enc BS',
      'HTTPS Enc Slash',
      'HTTPS CRLF',
    ];

    // 1. Inside Router with tenant basename
    const enclaveRender = render(
      <MemoryRouter basename="/t/mizan-aof" initialEntries={['/t/mizan-aof/cases/case_start']}>
        <Markdown>{unsafeMd}</Markdown>
      </MemoryRouter>,
    );
    expect(
      Array.from(enclaveRender.container.querySelectorAll('a')).map((a) => a.textContent),
    ).toEqual(['External Docs', 'Trace Route']);

    const external = screen.getByRole('link', { name: 'External Docs' });
    expect(external.getAttribute('href')).toBe('https://docs.nano.rs/npl?ref=case#top');
    expect(external.getAttribute('target')).toBe('_blank');
    expect(external.getAttribute('rel')).toBe('noopener noreferrer');
    expect(screen.getByRole('link', { name: 'Trace Route' }).getAttribute('href')).toBe(
      '/t/mizan-aof/trace/tr_01abc',
    );
    for (const label of rejectedLabels) {
      expect(enclaveRender.container.textContent).toContain(label);
      expect(screen.queryByRole('link', { name: label })).toBeNull();
    }

    // 2. Inside Router in single-tenant (/) mode — dot-segments must NEVER slip into `/t/<other>` pushState
    cleanup();
    const rootRender = render(
      <MemoryRouter initialEntries={['/cases/case_start']}>
        <Markdown>{unsafeMd}</Markdown>
      </MemoryRouter>,
    );
    expect(
      Array.from(rootRender.container.querySelectorAll('a')).map((a) => a.textContent),
    ).toEqual(['External Docs', 'Trace Route']);
    expect(screen.getByRole('link', { name: 'Trace Route' }).getAttribute('href')).toBe(
      '/trace/tr_01abc',
    );

    // 3. Outside Router with tenant meta base path
    cleanup();
    setMetaBasePath('/t/mizan-aof');
    const standalone = render(<Markdown>{unsafeMd}</Markdown>);
    expect(
      Array.from(standalone.container.querySelectorAll('a')).map((a) => a.textContent),
    ).toEqual(['External Docs', 'Trace Route']);
    expect(screen.getByRole('link', { name: 'Trace Route' }).getAttribute('href')).toBe(
      '/t/mizan-aof/trace/tr_01abc',
    );

    // Direct helper assertions for raw control characters (which Markdown parsers strip/escape)
    expect(classifyMarkdownHref('/cases/case_1\x00')).toBeNull();
    expect(classifyMarkdownHref('/cases/case_1\r\n')).toBeNull();
    expect(classifyMarkdownHref('https://docs.nano.rs/\x00')).toBeNull();
    expect(normalizeInternalMarkdownPath('/./t/other-tenant/cases/1', '')).toBeNull();
    expect(normalizeInternalMarkdownPath('/%2e/t/other-tenant/cases/1', '/t/mizan-aof')).toBeNull();
  });

  it('preserves mounted <Link> DOM node identity across parent re-renders', () => {
    function Host() {
      const [tick, setTick] = useState(0);
      return (
        <div>
          <button type="button" onClick={() => setTick((t) => t + 1)}>
            tick-{tick}
          </button>
          <Markdown>{`[CASE-32](/cases/${CASE_TID})`}</Markdown>
        </div>
      );
    }

    render(
      <MemoryRouter basename="/t/mizan-aof" initialEntries={['/t/mizan-aof/cases/case_start']}>
        <Host />
      </MemoryRouter>,
    );

    const firstAnchor = screen.getByRole('link', { name: 'CASE-32' });
    firstAnchor.focus();
    expect(document.activeElement).toBe(firstAnchor);

    fireEvent.click(screen.getByRole('button', { name: 'tick-0' }));
    expect(screen.getByRole('button', { name: 'tick-1' })).toBeTruthy();

    const afterAnchor = screen.getByRole('link', { name: 'CASE-32' });
    expect(afterAnchor).toBe(firstAnchor);
    expect(document.activeElement).toBe(firstAnchor);
  });

  it('applies transformChildren to rejected links while keeping valid links free of nested anchors', () => {
    const transform = (children: React.ReactNode) => (
      <span data-testid="transformed">{children}</span>
    );
    const md = `[Valid](/cases/${CASE_TID}) and [Rejected](#anchor) and [Cross](${joinPath('/t/', 'other/cases/1')})`;

    render(
      <MemoryRouter basename="/t/mizan-aof" initialEntries={['/t/mizan-aof/cases/case_start']}>
        <Markdown transformChildren={transform}>{md}</Markdown>
      </MemoryRouter>,
    );

    const validLink = screen.getByRole('link', { name: 'Valid' });
    expect(validLink.querySelector('[data-testid="transformed"]')).toBeNull();
    expect(screen.queryByRole('link', { name: 'Rejected' })).toBeNull();
    expect(screen.queryByRole('link', { name: 'Cross' })).toBeNull();

    const transformedTexts = screen
      .getAllByTestId('transformed')
      .map((el) => el.textContent);
    expect(transformedTexts).toContain('Rejected');
    expect(transformedTexts).toContain('Cross');
  });
});

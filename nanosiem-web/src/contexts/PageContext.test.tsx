// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
//
// NAN-4597: a page's live Here card (Search's query + result count) must
// survive its own mount and every navigation back to it, and must never leak
// onto another page. The old `[pageKey]` reset effect in the provider ran
// after the page's own effect and wiped the override on mount.
import { act, cleanup, render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useNavigate } from 'react-router-dom';
import { afterEach, describe, expect, test } from 'vitest';
import { PageContextProvider, pageKeyFor, useHereCardOverride, usePageContext } from './PageContext';
import {
  clearPivtPageRegistration,
  definePivtAction,
  readPivtPage,
  usePivtPage,
} from './pivt-page';

/** Stands in for Search: registers a live card built from its state. */
function SearchPage() {
  useHereCardOverride({
    icon: 'Search',
    title: 'Search',
    tags: ['nPL'],
    lines: [
      { label: 'query', value: 'src_ip="10.0.0.5"' },
      { label: 'results', value: '42 events' },
    ],
  });
  return <div>search page</div>;
}

let go: (path: string) => void = () => {};
function Probe() {
  const { pageKey, hereCard } = usePageContext();
  go = useNavigate();
  return (
    <div data-testid="here">
      {pageKey}:{hereCard ? hereCard.lines?.map((l) => l.value).join('|') : 'static'}
    </div>
  );
}

function renderAt(path: string) {
  render(
    <MemoryRouter initialEntries={[path]}>
      <PageContextProvider>
        <Probe />
        <Routes>
          <Route path="/search" element={<SearchPage />} />
          <Route path="/rules" element={<div>rules page</div>} />
        </Routes>
      </PageContextProvider>
    </MemoryRouter>,
  );
}

const here = () => screen.getByTestId('here').textContent;

afterEach(() => {
  cleanup();
  clearPivtPageRegistration();
});

describe('PageContext Here card overrides', () => {
  test("Search's live card shows on mount, clears on another page, and returns with Search", () => {
    renderAt('/search');
    expect(here()).toBe('search:src_ip="10.0.0.5"|42 events');

    act(() => go('/rules'));
    expect(here()).toBe('rules:static');

    act(() => go('/search'));
    expect(here()).toBe('search:src_ip="10.0.0.5"|42 events');
  });

  test('a page without an override keeps the static card', () => {
    renderAt('/rules');
    expect(here()).toBe('rules:static');
  });

  test('pageKeyFor maps authoring and repository routes', () => {
    expect(pageKeyFor('/playbooks/new')).toBe('playbook-editor');
    expect(pageKeyFor('/playbooks/repositories')).toBe('playbook-repositories');
    expect(pageKeyFor('/rules/repositories')).toBe('rule-repositories');
    expect(pageKeyFor('/nowhere')).toBe('home');
  });

  // NAN-5571: segment-aware matching and the routes that used to fall
  // through to `home` or collapse into the wrong key.
  test.each([
    ['/', 'home'],
    ['/search', 'search'],
    ['/alerts', 'alerts'],
    ['/alerts/01890000-0000-7000-8000-000000000001', 'alert'],
    ['/rules', 'rules'],
    ['/rules/abc/matches', 'matches'],
    ['/rules/editor/new', 'rule-editor'],
    ['/rules/editor/abc', 'rule-editor'],
    ['/rules/tuning', 'ai-tuning'],
    ['/rules/tuning/p1', 'tuning-proposal'],
    ['/rules/coverage', 'mitre-coverage'],
    ['/rules/lookup-tables/geo', 'lookup-tables'],
    ['/hunts', 'hunts'],
    ['/hunts/h1', 'hunt'],
    ['/hunts/leads', 'hunt-leads'],
    ['/hunts/leads/l1', 'hunt-lead'],
    ['/hunts/actors', 'hunt-actors'],
    ['/hunts/actors/review', 'hunt-actor-review'],
    // NAN-5859: the old campaign routes redirect to Actors.
    ['/hunts/campaigns', 'hunt-actors'],
    ['/hunts/campaigns/candidates', 'hunt-actor-review'],
    // NAN-5850: the moved hunt pages and their legacy redirect routes.
    ['/hunts/leads/decisions', 'hunt-decisions'],
    ['/hunts/rulings', 'hunt-decisions'],
    ['/hunts/knowledge', 'hunt-knowledge'],
    ['/hunts/memory', 'hunt-knowledge'],
    ['/hunts/suppressions', 'hunt-knowledge'],
    ['/rules/ideas', 'rule-ideas'],
    ['/hunts/rule-ideas', 'rule-ideas'],
    ['/settings/hunts', 'settings-hunts'],
    ['/settings/hunts/charter', 'settings-hunts'],
    ['/hunts/runners', 'settings-hunts'],
    ['/hunts/actors/hcmp_1', 'hunt-actor'],
    ['/hunts/campaigns/c1', 'hunt-actor'],
    ['/inbox', 'inbox'],
    ['/cases/search', 'case-search'],
    ['/cases/c1', 'case'],
    ['/automation/runs', 'automation-runs'],
    ['/automation/runs/r1', 'automation-runs'],
    ['/automation/flows/f1', 'automation-flow'],
    ['/automation/approvals', 'automation-approvals'],
    ['/automation/approvals/appr_1', 'automation-approvals'],
    ['/automation/capabilities', 'automation-capabilities'],
    ['/upload', 'upload'],
    ['/dashboards/d1', 'dashboard'],
    ['/notebooks', 'notebooks'],
    ['/notebooks/n1', 'notebook'],
    ['/ingestion/log-sources', 'log-sources'],
    ['/ingestion/log-sources/connect', 'add-source'],
    ['/ingestion/log-sources/ls1', 'log-source'],
    ['/ingestion/log-sources/repositories', 'parser-repositories'],
    ['/ingestion/log-sources/credentials', 'ingest-credentials'],
    ['/ingestion/log-sources/cloud-pull', 'cloud-pull'],
    ['/ingestion/log-sources/inputs/sc1', 'source-config'],
    ['/ingestion/pipelines', 'pipelines'],
    ['/ingestion/pipelines/p1', 'pipeline'],
    ['/ingestion/migration', 'siem-migration'],
    ['/ingestion/log-sources/onboarding', 'source-onboarding'],
    ['/marketplace', 'marketplace'],
    ['/risk', 'risk'],
    ['/risk/watchlists', 'risk-watchlists'],
    ['/settings', 'settings'],
    ['/settings/cases/queues', 'settings'],
    ['/platform/health', 'health'],
    ['/search/', 'search'],
  ])('pageKeyFor(%s) = %s', (path, key) => {
    expect(pageKeyFor(path)).toBe(key);
  });

  test('prefixes need a segment boundary', () => {
    expect(pageKeyFor('/risky')).toBe('home');
    expect(pageKeyFor('/rulesx')).toBe('home');
    expect(pageKeyFor('/searchable')).toBe('home');
    expect(pageKeyFor('/matches')).toBe('home');
  });

  test('no literal route in App.tsx is read as a :param detail page', async () => {
    const app = (await import('../App.tsx?raw')).default as string;
    const literal = new Set<string>();
    for (const m of app.matchAll(/path(?:=|:\s*)["'](\/[^"'*:]*)["']/g)) literal.add(m[1]);
    // Keys that only a `:param` route produces.
    const detailKeys = new Set(['alert', 'matches', 'tuning-proposal', 'hunt', 'hunt-lead', 'hunt-actor', 'case', 'automation-flow', 'dashboard', 'notebook', 'source-config', 'log-source', 'pipeline']);
    const misread = [...literal].filter((p) => detailKeys.has(pageKeyFor(p)));
    expect(misread).toEqual([]);
  });
});

describe('usePivtPage registration & graceful fallback', () => {
  test('registers live context and actions on mount, updates Here card, and clears on unmount', () => {
    const action = definePivtAction<{ filter?: string }>({
      name: 'hunts.filter_leads',
      description: 'Filter hunt leads',
      params: { filter: { type: 'string', description: 'Entity filter' } },
      permission: 'hunts:view',
      mutates: false,
      run: async () => ({ summary: 'ok' }),
    });

    function LeadMock({ score }: { score: number }) {
      usePivtPage({
        icon: 'Crosshair',
        getContext: () => ({
          pageKey: 'hunt-lead',
          title: 'Lead · svc-backup',
          entity: { kind: 'hunt_lead', id: 'lead_1', name: 'svc-backup' },
          facts: [
            { label: 'entity', value: 'svc-backup' },
            { label: 'score', value: score.toFixed(2) },
          ],
          data: { score },
        }),
        actions: [action],
        suggestions: ['Dig into this hunt finding'],
      });
      return <div>lead detail</div>;
    }

    const { rerender, unmount } = render(
      <MemoryRouter initialEntries={['/hunts/leads/lead_1']}>
        <PageContextProvider>
          <Probe />
          <LeadMock score={0.85} />
        </PageContextProvider>
      </MemoryRouter>,
    );

    const reg = readPivtPage('hunt-lead');
    expect(reg).not.toBeNull();
    expect(reg?.getContext().entity).toEqual({ kind: 'hunt_lead', id: 'lead_1', name: 'svc-backup' });
    expect(reg?.actions?.map((a) => a.name)).toEqual(['hunts.filter_leads']);
    expect(here()).toBe('hunt-lead:svc-backup|0.85');

    rerender(
      <MemoryRouter initialEntries={['/hunts/leads/lead_1']}>
        <PageContextProvider>
          <Probe />
          <LeadMock score={0.92} />
        </PageContextProvider>
      </MemoryRouter>,
    );
    expect(readPivtPage('hunt-lead')?.getContext().data).toEqual({ score: 0.92 });
    expect(here()).toBe('hunt-lead:svc-backup|0.92');

    unmount();
    expect(readPivtPage('hunt-lead')).toBeNull();
  });

  test('renders safely without a PageContextProvider wrapper', () => {
    function StandalonePage() {
      usePivtPage({
        icon: 'Shield',
        getContext: () => ({
          pageKey: 'prevalence',
          title: 'Prevalence Explorer',
          facts: [{ label: 'kind', value: 'all' }],
          data: { count: 5 },
        }),
      });
      return <div data-testid="standalone">ok</div>;
    }

    const { unmount } = render(<StandalonePage />);
    expect(screen.getByTestId('standalone').textContent).toBe('ok');
    // Falls back to 'home' routeKey without throwing when PageContextProvider is absent.
    expect(readPivtPage('home')?.getContext().title).toBe('Prevalence Explorer');

    unmount();
    expect(readPivtPage('home')).toBeNull();
  });

  test('nested drawer LIFO stack overrides parent while open and restores parent context, actions, and HereCard on unmount', () => {
    const parentAction = definePivtAction<{ q?: string }>({
      name: 'marketplace.filter',
      description: 'Filter marketplace',
      params: { q: { type: 'string', description: 'Query' } },
      permission: 'enrichments:view',
      mutates: false,
      run: async () => ({ summary: 'filtered' }),
    });
    const childAction = definePivtAction<{ name?: string }>({
      name: 'enrichment.save',
      description: 'Save enrichment draft',
      params: { name: { type: 'string', description: 'Name' } },
      permission: 'enrichments:write',
      mutates: true,
      run: async () => ({ summary: 'saved' }),
    });

    function NestedDrawer({ draftName }: { draftName: string }) {
      usePivtPage({
        icon: 'Wrench',
        getContext: () => ({
          pageKey: 'marketplace',
          title: `Inventory Editor · ${draftName}`,
          entity: { kind: 'enrichment_draft', id: 'draft_1', name: draftName },
          facts: [{ label: 'draft', value: draftName }],
          data: { draftName },
        }),
        actions: [childAction],
        suggestions: ['Validate this enrichment mapping'],
      });
      return <div data-testid="drawer">drawer</div>;
    }

    function ParentPage({ showDrawer, count }: { showDrawer: boolean; count: number }) {
      usePivtPage({
        icon: 'Bolt',
        getContext: () => ({
          pageKey: 'marketplace',
          title: 'Marketplace',
          facts: [{ label: 'showing', value: `${count} items` }],
          data: { count },
        }),
        actions: [parentAction],
        suggestions: ['Which enrichments are installed?'],
      });
      return (
        <div>
          <span>marketplace</span>
          {showDrawer && <NestedDrawer draftName="whois-custom" />}
        </div>
      );
    }

    const { rerender, unmount } = render(
      <MemoryRouter initialEntries={['/marketplace']}>
        <PageContextProvider>
          <Probe />
          <ParentPage showDrawer={false} count={12} />
        </PageContextProvider>
      </MemoryRouter>,
    );

    // 1. Parent mounted alone
    expect(readPivtPage('marketplace')?.getContext().title).toBe('Marketplace');
    expect(readPivtPage('marketplace')?.actions?.map((a) => a.name)).toEqual(['marketplace.filter']);
    expect(here()).toBe('marketplace:12 items');

    // 2. Child drawer mounts -> overrides context, actions, and HereCard
    rerender(
      <MemoryRouter initialEntries={['/marketplace']}>
        <PageContextProvider>
          <Probe />
          <ParentPage showDrawer={true} count={12} />
        </PageContextProvider>
      </MemoryRouter>,
    );
    expect(readPivtPage('marketplace')?.getContext().title).toBe('Inventory Editor · whois-custom');
    expect(readPivtPage('marketplace')?.actions?.map((a) => a.name)).toEqual(['enrichment.save']);
    expect(here()).toBe('marketplace:whois-custom');

    // 3. Parent re-renders with fresh state while drawer is open -> drawer stays on top!
    rerender(
      <MemoryRouter initialEntries={['/marketplace']}>
        <PageContextProvider>
          <Probe />
          <ParentPage showDrawer={true} count={15} />
        </PageContextProvider>
      </MemoryRouter>,
    );
    expect(readPivtPage('marketplace')?.getContext().title).toBe('Inventory Editor · whois-custom');
    expect(here()).toBe('marketplace:whois-custom');

    // 4. Child drawer unmounts -> parent's LATEST context, actions, and HereCard are restored!
    rerender(
      <MemoryRouter initialEntries={['/marketplace']}>
        <PageContextProvider>
          <Probe />
          <ParentPage showDrawer={false} count={15} />
        </PageContextProvider>
      </MemoryRouter>,
    );
    expect(readPivtPage('marketplace')?.getContext().title).toBe('Marketplace');
    expect(readPivtPage('marketplace')?.getContext().data).toEqual({ count: 15 });
    expect(readPivtPage('marketplace')?.actions?.map((a) => a.name)).toEqual(['marketplace.filter']);
    expect(here()).toBe('marketplace:15 items');

    // 5. Unmounting parent clears cleanly
    unmount();
    expect(readPivtPage('marketplace')).toBeNull();
  });

  test('parent and nested child mounting in the same commit still puts child on top and restores parent on child unmount', () => {
    function ChildSheet() {
      usePivtPage({
        getContext: () => ({
          title: 'Child Sheet',
          facts: [{ label: 'view', value: 'sheet' }],
        }),
      });
      return <div>sheet</div>;
    }

    function ParentWithOpenSheet({ open }: { open: boolean }) {
      usePivtPage({
        getContext: () => ({
          title: 'Parent Page',
          facts: [{ label: 'view', value: 'parent' }],
        }),
      });
      return <div>{open && <ChildSheet />}</div>;
    }

    const { rerender } = render(
      <MemoryRouter initialEntries={['/marketplace']}>
        <PageContextProvider>
          <Probe />
          <ParentWithOpenSheet open={true} />
        </PageContextProvider>
      </MemoryRouter>,
    );

    expect(readPivtPage('marketplace')?.getContext().title).toBe('Child Sheet');
    expect(here()).toBe('marketplace:sheet');

    rerender(
      <MemoryRouter initialEntries={['/marketplace']}>
        <PageContextProvider>
          <Probe />
          <ParentWithOpenSheet open={false} />
        </PageContextProvider>
      </MemoryRouter>,
    );

    expect(readPivtPage('marketplace')?.getContext().title).toBe('Parent Page');
    expect(here()).toBe('marketplace:parent');
  });
});

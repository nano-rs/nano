// SPDX-License-Identifier: AGPL-3.0-or-later

// Per-route context surface that feeds the PIVT "Here" card. A page can
// either rely on the default pageKey (derived from `useLocation`) and
// the static `HERE_CARDS` registry in `components/pivt/HereCard.tsx`,
// or override the card dynamically with `useHereCardOverride` to surface
// live page state (current query, case id, counts, etc.).
//
// Design decisions:
// - One provider mounted at app root (above `AppLayout`).
// - `pageKey` is derived from the URL so the card still works on pages
//   that haven't opted in — the default static variant covers basics.
// - `hereCard` is a plain object (no React nodes in state) so it stays
//   serialisable and cheap to compare.
// - `useHereCardOverride` is a fire-and-forget effect: pages call it on
//   mount, and it clears on unmount so navigating away resets to the
//   static default.
import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { matchPath, useLocation } from 'react-router-dom';

/** Labelled pair rendered in the Here card meta block. */
export interface HereCardLine {
  label: string;
  value: string;
}

/** Shape of a Here-card payload. Mirrors the `PIVT_HERE_CARDS` entries in
    `design-ref/shadcn/pivt-data.jsx`. Icon is a Lucide name so the type
    doesn't bleed into JSX at the context boundary. */
export interface HereCardData {
  icon?: string;
  title: string;
  tags?: string[];
  lines?: HereCardLine[];
  suggestions?: string[];
}

interface PageContextValue {
  /** Short slug derived from the URL. Stable per-route; pages can't
      change it, only override the card content via `setHereCard`. */
  pageKey: string;
  /** Live override, if any. `null` means "fall back to the static
      registry for `pageKey`". */
  hereCard: HereCardData | null;
  setHereCard: (data: HereCardData | null, token?: number) => void;
}

const PageContextImpl = createContext<PageContextValue | null>(null);

/**
 * Route table → PIVT pageKey (NAN-5571). Matched with React Router's
 * `matchPath`, so segments are exact (`/risk` no longer matches `/risky`) and
 * a detail route gets its own key (`/alerts/:id` → `alert`). First match wins:
 * literal routes sit above the `:param` routes at the same depth. Unknown
 * routes fall through to `'home'` so the card always has something to render.
 * Pages that register with `usePivtPage` may name their own key.
 */
const PAGE_ROUTES: ReadonlyArray<readonly [pattern: string, pageKey: string]> = [
  ['/', 'home'],
  ['/home', 'home'],
  ['/search', 'search'],
  ['/trace/:traceId', 'trace'],
  ['/observability/*', 'observability'],
  ['/reports', 'reports'],
  ['/getting-started', 'onboarding'],

  ['/alerts', 'alerts'],
  ['/alerts/:id', 'alert'],
  ['/rules/:id/matches', 'matches'],

  ['/rules/coverage', 'mitre-coverage'],
  ['/rules/tuning', 'ai-tuning'],
  ['/rules/tuning/:id', 'tuning-proposal'],
  ['/rules/ideas', 'rule-ideas'],
  ['/rules/repositories', 'rule-repositories'],
  ['/rules/editor/*', 'rule-editor'],
  ['/rules/retro-hunt/*', 'retro-hunt'],
  ['/rules/ioc-lists', 'ioc-lists'],
  ['/rules/lookup-tables/*', 'lookup-tables'],
  ['/upload', 'upload'],
  ['/rules', 'rules'],

  ['/hunts', 'hunts'],
  ['/hunts/leads', 'hunt-leads'],
  ['/hunts/leads/decisions', 'hunt-decisions'],
  ['/hunts/leads/:id', 'hunt-lead'],
  ['/hunts/knowledge', 'hunt-knowledge'],
  // NAN-5850: old hunt settings routes that redirect to their new homes;
  // listed so they never read as a hunt id.
  ['/hunts/memory', 'hunt-knowledge'],
  ['/hunts/suppressions', 'hunt-knowledge'],
  ['/hunts/rulings', 'hunt-decisions'],
  ['/hunts/runners', 'settings-hunts'],
  ['/hunts/rule-ideas', 'rule-ideas'],
  // NAN-5859: Campaigns became Actors. The old paths redirect; listed so
  // they never read as a hunt id.
  ['/hunts/actors', 'hunt-actors'],
  ['/hunts/actors/review', 'hunt-actor-review'],
  ['/hunts/actors/:id', 'hunt-actor'],
  ['/hunts/campaigns', 'hunt-actors'],
  ['/hunts/campaigns/candidates', 'hunt-actor-review'],
  ['/hunts/campaigns/:id', 'hunt-actor'],
  ['/hunts/escalations', 'hunt-escalations'],
  ['/hunts/profile', 'hunt-profile'],
  ['/hunts/:id', 'hunt'],

  ['/inbox', 'inbox'],
  ['/cases', 'inbox'],
  ['/cases/search', 'case-search'],
  ['/cases/:id', 'case'],

  ['/playbooks', 'playbooks'],
  ['/playbooks/new', 'playbook-editor'],
  ['/playbooks/repositories', 'playbook-repositories'],
  ['/automation/flows', 'automation-flows'],
  ['/automation/flows/:id', 'automation-flow'],
  ['/automation/approvals', 'automation-approvals'],
  ['/automation/approvals/:id', 'automation-approvals'],
  ['/automation/capabilities', 'automation-capabilities'],
  ['/automation/*', 'automation-runs'],

  ['/dashboards', 'dashboards'],
  ['/dashboards/:id', 'dashboard'],
  ['/notebooks', 'notebooks'],
  ['/notebooks/:id', 'notebook'],

  ['/ingestion/log-sources', 'log-sources'],
  ['/ingestion/log-sources/connect', 'add-source'],
  ['/ingestion/log-sources/new', 'add-source'],
  ['/ingestion/log-sources/onboarding', 'source-onboarding'],
  ['/ingestion/log-sources/wizard', 'add-source'],
  ['/ingestion/log-sources/credentials', 'ingest-credentials'],
  ['/ingestion/log-sources/cloud-pull', 'cloud-pull'],
  ['/ingestion/log-sources/pull-feeds', 'pull-feeds'],
  ['/ingestion/log-sources/repositories', 'parser-repositories'],
  ['/ingestion/log-sources/inputs/:id', 'source-config'],
  ['/ingestion/log-sources/:id', 'log-source'],
  ['/ingestion/pipelines', 'pipelines'],
  ['/ingestion/pipelines/:id', 'pipeline'],
  ['/ingestion/migration', 'siem-migration'],
  ['/ingestion/*', 'log-sources'],
  ['/integrations/custom/*', 'custom-integration'],

  ['/marketplace', 'marketplace'],
  ['/enrichments/*', 'enrichments'],
  ['/baselines', 'baselines'],
  ['/prevalence', 'prevalence'],
  ['/risk', 'risk'],
  ['/risk/watchlists', 'risk-watchlists'],
  ['/platform/health', 'health'],
  ['/settings/hunts/*', 'settings-hunts'],
  ['/settings/*', 'settings'],
];

/** Map a pathname to a PIVT pageKey. See `PAGE_ROUTES`. */
export function pageKeyFor(pathname: string): string {
  const path = pathname.length > 1 ? pathname.replace(/\/+$/, '') : pathname;
  for (const [pattern, key] of PAGE_ROUTES) {
    if (matchPath({ path: pattern, end: true }, path)) return key;
  }
  return 'home';
}

interface HereCardEntry {
  id: number;
  pageKey: string;
  card: HereCardData;
}

let nextHereCardToken = 0;

interface PageContextProviderProps {
  children: ReactNode;
}

export function PageContextProvider({ children }: PageContextProviderProps) {
  const location = useLocation();
  const pageKey = useMemo(() => pageKeyFor(location.pathname), [location.pathname]);
  // Overrides are tracked in a token-keyed LIFO stack tagged by pageKey:
  // - NAN-4597: tagging each entry with its pageKey resets on route changes
  //   without racing the new page's mount effect.
  // - Nested drawers/editors register with their own higher monotonic token
  //   so unmounting the drawer restores the parent page's Here card instead
  //   of wiping it to `null`.
  const [stack, setStack] = useState<HereCardEntry[]>([]);
  const hereCard = useMemo(() => {
    let top: HereCardEntry | null = null;
    for (const entry of stack) {
      if (entry.pageKey === pageKey && (!top || entry.id > top.id)) {
        top = entry;
      }
    }
    return top ? top.card : null;
  }, [stack, pageKey]);

  const setHereCard = useCallback(
    (data: HereCardData | null, token = 0) => {
      setStack((prev) => {
        const without = prev.filter((e) => e.id !== token);
        if (!data) {
          return without.length === prev.length ? prev : without;
        }
        return [...without, { id: token, pageKey, card: data }];
      });
    },
    [pageKey],
  );

  const value = useMemo<PageContextValue>(
    () => ({ pageKey, hereCard, setHereCard }),
    [pageKey, hereCard, setHereCard]
  );

  return <PageContextImpl.Provider value={value}>{children}</PageContextImpl.Provider>;
}

/**
 * Returns the current page context. Safe to call outside the provider —
 * returns a neutral default so PIVT doesn't crash on pages that forget
 * to wrap (which shouldn't happen, but defending the dev loop is cheap).
 */
export function usePageContext(): PageContextValue {
  const ctx = useContext(PageContextImpl);
  if (ctx) return ctx;
  return { pageKey: 'home', hereCard: null, setHereCard: () => {} };
}

/**
 * Register a dynamic Here-card for the duration of a page's mount.
 * Call this at the top of a page component to override the static
 * registry with live data (current query, case id, counts, etc.).
 *
 * ```tsx
 * useHereCardOverride({
 *   icon: 'Search',
 *   title: 'Search',
 *   lines: [
 *     { label: 'query', value: query },
 *     { label: 'results', value: `${total.toLocaleString()} events` },
 *   ],
 *   suggestions: ['Summarize these results', 'Pivot by src_ip'],
 * });
 * ```
 *
 * Passing `null` keeps the static registry entry.
 *
 * Call it only from a component mounted by its route (a page). The override
 * is tagged with the pageKey current when it registers, and `setHereCard`
 * changes with every route, so a component that stays mounted across routes
 * (layout, rail, pivt panel) would re-register on each navigation and its
 * card would replace the Here card on every page.
 */
export function useHereCardOverride(card: HereCardData | null): void {
  const { setHereCard } = usePageContext();
  const tokenRef = useRef<number | null>(null);
  if (tokenRef.current === null) {
    tokenRef.current = ++nextHereCardToken;
  }
  const token = tokenRef.current;
  // Stringify the payload so the effect only re-fires when contents
  // actually change — callers don't need to `useMemo` their object.
  const key = card ? JSON.stringify(card) : null;
  useEffect(() => {
    setHereCard(card, token);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, setHereCard, token]);
  useEffect(() => {
    return () => setHereCard(null, token);
  }, [setHereCard, token]);
}

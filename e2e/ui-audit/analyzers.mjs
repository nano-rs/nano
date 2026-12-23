// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Deterministic UI forensic analyzers for the Opus 5.6 UI Surface Audit Framework.
// Pure functions (zero browser/network dependencies) so unit tests verify every
// detector (duplicate buttons, dead tabs, redundant tabs, toolbar clutter, copy
// drift, and cross-page API/feature overlap).

import fs from 'node:fs';
import path from 'node:path';

export const ROUTE_GROUPS = [
  'core-soc',
  'detections-hunts',
  'ingest-parsers',
  'automation-soar',
  'dashboards-reports',
  'settings',
];

const EXCLUDED_AUTH_ROUTES = new Set(['/login', '/setup', '/signup', '/logout', '/forgot-password', '/reset-password']);

/** Classify a route path into a cohesive SIEM product domain for batched Opus analysis. */
export function classifyRouteGroup(route) {
  const r = String(route || '/').replace(/\/+$/, '') || '/';
  if (r === '/' || r.startsWith('/search') || r.startsWith('/alerts') || r.startsWith('/cases')
    || r.startsWith('/incidents') || r.startsWith('/notebooks') || r.startsWith('/risk')
    || r.startsWith('/entities') || r.startsWith('/assets') || r.startsWith('/threat-intel')) {
    return 'core-soc';
  }
  if (r.startsWith('/rules') || r.startsWith('/detections') || r.startsWith('/hunts')
    || r.startsWith('/mitre') || r.startsWith('/signals') || r.startsWith('/tuning')) {
    return 'detections-hunts';
  }
  if (r.startsWith('/sources') || r.startsWith('/log-sources') || r.startsWith('/parsers')
    || r.startsWith('/ingest') || r.startsWith('/onboarding') || r.startsWith('/add-data')
    || r.startsWith('/lookups') || r.startsWith('/enrichment') || r.startsWith('/repositories')
    || r.startsWith('/catalog') || r.startsWith('/marketplace')) {
    return 'ingest-parsers';
  }
  if (r.startsWith('/automation') || r.startsWith('/soar') || r.startsWith('/playbooks')) {
    return 'automation-soar';
  }
  if (r.startsWith('/dashboards') || r.startsWith('/reports') || r.startsWith('/observability')
    || r.startsWith('/siem-health') || r.startsWith('/health')) {
    return 'dashboards-reports';
  }
  if (r.startsWith('/settings') || r.startsWith('/admin') || r.startsWith('/users')
    || r.startsWith('/roles') || r.startsWith('/audit') || r.startsWith('/billing')) {
    return 'settings';
  }
  return 'core-soc';
}

/**
 * Load canonical auditable routes from `e2e/coverage/ui-surfaces.json`.
 * Defaults to `smoke: true` non-parameterized routes matching `edition`.
 */
export function loadAuditRoutes(repoRoot, options = {}) {
  const {
    edition = 'enterprise',
    onlyGroup = null,
    explicitRoutes = null,
    includeNonSmoke = false,
  } = options;

  if (Array.isArray(explicitRoutes) && explicitRoutes.length > 0) {
    return explicitRoutes
      .map((r) => (r.startsWith('/') ? r : `/${r}`))
      .map((route) => ({ route, group: classifyRouteGroup(route), edition }));
  }

  const manifestPath = path.join(repoRoot, 'e2e', 'coverage', 'ui-surfaces.json');
  const raw = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  const surfaces = raw.surfaces || {};
  const out = [];

  for (const [route, meta] of Object.entries(surfaces)) {
    if (!route || route.includes(':') || route.includes('*')) continue;
    if (EXCLUDED_AUTH_ROUTES.has(route) || route.startsWith('/auth/')) continue;
    if (!includeNonSmoke && !meta.smoke) continue;
    if (edition === 'open' && meta.edition === 'enterprise') continue;
    const group = classifyRouteGroup(route);
    if (onlyGroup && group !== onlyGroup) continue;
    out.push({ route, group, edition: meta.edition || 'open' });
  }

  out.sort((a, b) => a.group.localeCompare(b.group) || a.route.localeCompare(b.route));
  return out;
}

export function routeToSlug(route) {
  const cleaned = String(route || '/').replace(/^\/+|\/+$/g, '');
  return cleaned ? cleaned.replace(/[^a-zA-Z0-9]+/g, '_') : 'home';
}

export function normalizeLabel(text) {
  return String(text || '')
    .toLowerCase()
    .replace(/\s+/g, ' ')
    .replace(/[()[\]•·:.,]+/g, ' ')
    .replace(/\b\d+\b/g, '#')
    .replace(/\s+/g, ' ')
    .trim();
}

export function tokenizeText(text) {
  const words = String(text || '')
    .toLowerCase()
    .replace(/[^a-z0-9_./-]+/g, ' ')
    .split(/\s+/)
    .filter((w) => w.length >= 2);
  return new Set(words);
}

/** Jaccard similarity in [0, 1] between two token sets or strings. */
export function jaccardSimilarity(a, b) {
  const setA = a instanceof Set ? a : tokenizeText(a);
  const setB = b instanceof Set ? b : tokenizeText(b);
  if (setA.size === 0 && setB.size === 0) return 1.0;
  if (setA.size === 0 || setB.size === 0) return 0.0;
  let inter = 0;
  for (const tok of setA) {
    if (setB.has(tok)) inter += 1;
  }
  const union = setA.size + setB.size - inter;
  return union === 0 ? 0.0 : inter / union;
}

/** Normalize an API request path by replacing UUIDs / ULIDs / numeric IDs with `:id`. */
export function normalizeApiPath(rawUrl) {
  let pathname = String(rawUrl || '');
  try {
    pathname = new URL(pathname, 'https://nano.local').pathname;
  } catch {
    // keep raw
  }
  // Strip optional hosted `/t/<slug>` prefix before `/api/`
  const apiIdx = pathname.indexOf('/api/');
  if (apiIdx > 0) pathname = pathname.slice(apiIdx);
  return pathname
    .replace(/\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, '/:id')
    .replace(/\/[a-z]{2,8}_[0-9a-z]{16,}\b/g, '/:id')
    .replace(/\/\d+\b/g, '/:id');
}

const GENERIC_REPEATABLE_LABELS = new Set([
  '',
  'close',
  'cancel',
  'copy',
  'edit',
  'delete',
  'remove',
  'view',
  'open',
  'details',
  'more',
  'actions',
  'expand',
  'collapse',
  'select',
  'enable',
  'disable',
  'run',
  'test',
  'retry',
  'previous',
  'next',
  'clear',
  'dismiss',
  'learn more',
  'help',
  'info',
]);

const PLACEHOLDER_RE = /\b(coming soon|under construction|todo|placeholder|not implemented yet|lorem ipsum)\b/i;

const BENIGN_CONSOLE_ERROR_PATTERNS = [
  /static\.cloudflareinsights\.com\/beacon\.min\.js/i,
];

/** Returns true for known benign external console noise (e.g. Cloudflare Web Analytics CSP blocks). */
export function isBenignConsoleError(message) {
  const text = String(message || '');
  return BENIGN_CONSOLE_ERROR_PATTERNS.some((re) => re.test(text));
}

const COPY_DRIFT_RULES = [
  { id: 'brand-ocsf-forge', re: /\bocsf[- ]forge\b/i, hint: 'Legacy "ocsf-forge" copy (canonical name is "etch")' },
  { id: 'brand-nanostore', re: /\bnanostore\b/i, hint: 'Legacy "nanostore" copy (canonical name is "spool")' },
  { id: 'brand-melod', re: /\bmeloD\b/, hint: 'Legacy "meloD" brand name (canonical name is lowercase "pivt")' },
  { id: 'brand-pivt-caps', re: /\bPIVT\b/, hint: 'Uppercase "PIVT" (CLAUDE.md convention is lowercase "pivt")' },
  {
    id: 'udm-field-leftover',
    re: /\b(src_ip|dest_ip|src_host|dest_host|source_type|event_type|auth_result|process_name|command_line)\b/,
    hint: 'Legacy UDM field name surfaced in UI (nano v2 is OCSF-only)',
  },
];

/**
 * Run all deterministic UI-quality pre-checks on one captured route payload.
 * Returns structured high-signal leads for Opus 5.6 to visually & source-verify.
 */
export function analyzePageInventory(page) {
  const signals = [];
  const route = page.route || '/';
  const controls = Array.isArray(page.controls) ? page.controls : [];
  const tabs = Array.isArray(page.tabs) ? page.tabs : [];

  // 1. Broken route / console / HTTP errors
  if (page.is404) {
    signals.push({
      kind: 'broken_route_or_api',
      severity: 'high',
      route,
      summary: 'Route rendered a 404 / Not Found view',
    });
  }
  const consoleErrors = (page.consoleErrors || []).filter((e) => !isBenignConsoleError(e));
  if (consoleErrors.length > 0 || (page.pageErrors || []).length > 0) {
    signals.push({
      kind: 'broken_route_or_api',
      severity: 'high',
      route,
      summary: `${(page.pageErrors || []).length} uncaught page errors, ${consoleErrors.length} console errors`,
      sample: [...(page.pageErrors || []), ...consoleErrors].slice(0, 3),
    });
  }
  if ((page.httpErrors || []).length > 0) {
    signals.push({
      kind: 'broken_route_or_api',
      severity: 'high',
      route,
      summary: `${page.httpErrors.length} failed network requests (>=400)`,
      sample: page.httpErrors.slice(0, 4),
    });
  }

  // 2. Duplicate visible action buttons in header/main (excluding repeated table rows & nav rail)
  const actionButtons = controls.filter(
    (c) =>
      (c.kind === 'button' || c.kind === 'link-button') &&
      !c.disabled &&
      !c.inTableBody &&
      c.landmark !== 'nav' &&
      c.landmark !== 'aside',
  );
  const byLabel = new Map();
  for (const btn of actionButtons) {
    const norm = normalizeLabel(btn.label || btn.ariaLabel);
    if (!norm || norm.length < 3 || GENERIC_REPEATABLE_LABELS.has(norm)) continue;
    const list = byLabel.get(norm) || [];
    list.push(btn);
    byLabel.set(norm, list);
  }
  for (const [norm, instances] of byLabel.entries()) {
    if (instances.length >= 2) {
      signals.push({
        kind: 'duplicate_visible_button',
        severity: 'medium',
        route,
        summary: `Button "${instances[0].label || instances[0].ariaLabel}" appears ${instances.length} times outside table rows`,
        controls: instances.map((b) => ({
          label: b.label || b.ariaLabel,
          landmark: b.landmark,
          testId: b.testId || null,
          rect: b.rect,
        })),
      });
    }
  }

  // 3. Toolbar / action cluster density spike (>= 7 visible action buttons on the same horizontal band)
  const mainHeaderButtons = actionButtons.filter((b) => b.rect && b.rect.w > 0 && b.rect.h > 0);
  const yBands = new Map();
  for (const b of mainHeaderButtons) {
    const band = Math.round(b.rect.y / 36);
    const arr = yBands.get(band) || [];
    arr.push(b);
    yBands.set(band, arr);
  }
  for (const [band, btns] of yBands.entries()) {
    if (btns.length >= 7) {
      signals.push({
        kind: 'control_density_spike',
        severity: 'low',
        route,
        summary: `Crowded action row (~y=${band * 36}px) has ${btns.length} competing buttons: ${btns
          .slice(0, 10)
          .map((b) => b.label || b.ariaLabel || '?')
          .join(', ')}`,
      });
    }
  }

  // 4. Tab-probe analysis: dead/no-op tabs, empty/stub tabs, and near-duplicate tabs
  for (let i = 0; i < tabs.length; i += 1) {
    const t = tabs[i];
    if (t.disabled) continue;

    if (t.probeStatus === 'clicked') {
      const simVsBefore = jaccardSimilarity(t.beforeText || '', t.afterText || '');
      const urlChanged = Boolean(t.beforeUrl && t.afterUrl && t.beforeUrl !== t.afterUrl);
      const apiCount = (t.triggeredApis || []).length;
      const domDelta = Math.abs((t.afterText || '').length - (t.beforeText || '').length);

      if (!t.wasAlreadySelected && simVsBefore >= 0.97 && domDelta < 25 && apiCount === 0 && !urlChanged) {
        signals.push({
          kind: 'dead_or_noop_tab',
          severity: 'high',
          route,
          tab: t.label,
          summary: `Clicking tab "${t.label}" produced virtually zero visible DOM change (similarity ${(simVsBefore * 100).toFixed(1)}%), 0 API requests, and no URL change`,
          screenshot: t.screenshot || null,
        });
      }

      const afterTrim = (t.afterText || '').trim();
      if (afterTrim.length < 40 || PLACEHOLDER_RE.test(afterTrim)) {
        signals.push({
          kind: 'empty_or_stub_tab',
          severity: 'medium',
          route,
          tab: t.label,
          summary: `Tab "${t.label}" looks empty or stubbed (${afterTrim.length} chars)`,
          screenshot: t.screenshot || null,
        });
      }

      const tabConsoleErrors = (t.consoleErrors || []).filter((e) => !isBenignConsoleError(e));
      if (tabConsoleErrors.length > 0 || (t.httpErrors || []).length > 0) {
        signals.push({
          kind: 'broken_route_or_api',
          severity: 'high',
          route,
          tab: t.label,
          summary: `Clicking tab "${t.label}" triggered ${tabConsoleErrors.length} console errors and ${(t.httpErrors || []).length} HTTP errors`,
          screenshot: t.screenshot || null,
        });
      }
    }

    // Pairwise redundant tab comparison on the same route
    for (let j = i + 1; j < tabs.length; j += 1) {
      const other = tabs[j];
      if (!t.afterText || !other.afterText) continue;
      const sim = jaccardSimilarity(t.afterText, other.afterText);
      const apisA = new Set((t.triggeredApis || []).map(normalizeApiPath));
      const apisB = new Set((other.triggeredApis || []).map(normalizeApiPath));
      const apiSim = apisA.size > 0 && apisB.size > 0 ? jaccardSimilarity(apisA, apisB) : 0;
      if (sim >= 0.82 || (sim >= 0.65 && apiSim >= 0.8)) {
        signals.push({
          kind: 'redundant_tab_content',
          severity: 'medium',
          route,
          summary: `Tabs "${t.label}" and "${other.label}" render highly similar content (text=${(sim * 100).toFixed(0)}%, api=${(apiSim * 100).toFixed(0)}%)`,
          screenshots: [t.screenshot || null, other.screenshot || null].filter(Boolean),
        });
      }
    }
  }

  // 5. Layout collisions / overflow / clipping from layout.mjs
  for (const issue of page.layoutIssues || []) {
    signals.push({
      kind: 'layout_issue',
      severity: issue.check === 'overdrawn' ? 'high' : 'medium',
      route,
      summary: `Layout ${issue.check}: ${issue.detail || issue.target || JSON.stringify(issue).slice(0, 140)}`,
    });
  }

  // 6. Copy & brand / OCSF convention drift (inspect visible main text, ignore code/log payloads when short)
  const mainText = String(page.mainText || '');
  for (const rule of COPY_DRIFT_RULES) {
    const match = mainText.match(rule.re);
    if (match) {
      signals.push({
        kind: 'copy_or_convention_drift',
        severity: 'low',
        route,
        rule: rule.id,
        summary: `${rule.hint} (matched "${match[0]}")`,
      });
    }
  }

  return signals;
}

const SHARED_SHELL_APIS = new Set([
  '/api/auth/me',
  '/api/auth/session',
  '/api/auth/status',
  '/api/capabilities',
  '/api/settings/ai-availability',
  '/api/settings/branding',
  '/api/notifications',
  '/api/license/status',
  '/api/health',
  '/api/version',
]);

/**
 * Build a cross-page API & surface overlap graph so Opus can spot tabs or entire pages
 * that duplicate another page's data & controls without adding distinct workflow value.
 */
export function buildCrossPageOverlapGraph(pageCaptures) {
  const endpointToSurfaces = new Map();
  const surfaceSnapshots = [];

  for (const page of pageCaptures) {
    const pageApis = new Set(
      (page.apiCalls || [])
        .map(normalizeApiPath)
        .filter((p) => p.startsWith('/api/') && !SHARED_SHELL_APIS.has(p)),
    );
    const pageControls = new Set(
      (page.controls || [])
        .filter((c) => !c.inTableBody && c.landmark !== 'nav')
        .map((c) => normalizeLabel(c.label || c.ariaLabel))
        .filter((l) => l.length >= 3 && !GENERIC_REPEATABLE_LABELS.has(l)),
    );
    surfaceSnapshots.push({
      id: page.route,
      route: page.route,
      tab: null,
      group: page.group,
      apis: pageApis,
      controls: pageControls,
      mainText: page.mainText || '',
      screenshot: page.screenshot || null,
    });

    for (const api of pageApis) {
      const list = endpointToSurfaces.get(api) || [];
      list.push({ route: page.route, tab: null, group: page.group });
      endpointToSurfaces.set(api, list);
    }

    for (const tab of page.tabs || []) {
      const tabApis = new Set(
        (tab.triggeredApis || [])
          .map(normalizeApiPath)
          .filter((p) => p.startsWith('/api/') && !SHARED_SHELL_APIS.has(p)),
      );
      if (tabApis.size === 0 && !tab.afterText) continue;
      surfaceSnapshots.push({
        id: `${page.route}#${tab.label}`,
        route: page.route,
        tab: tab.label,
        group: page.group,
        apis: tabApis.size > 0 ? tabApis : pageApis,
        controls: pageControls,
        mainText: tab.afterText || '',
        screenshot: tab.screenshot || page.screenshot || null,
      });
      for (const api of tabApis) {
        const list = endpointToSurfaces.get(api) || [];
        list.push({ route: page.route, tab: tab.label, group: page.group });
        endpointToSurfaces.set(api, list);
      }
    }
  }

  const overlapPairs = [];
  for (let i = 0; i < surfaceSnapshots.length; i += 1) {
    const a = surfaceSnapshots[i];
    for (let j = i + 1; j < surfaceSnapshots.length; j += 1) {
      const b = surfaceSnapshots[j];
      if (a.route === b.route) continue; // Same-route tabs already checked per page
      const sharedApis = [...a.apis].filter((ep) => b.apis.has(ep));
      if (sharedApis.length === 0) continue;
      const apiSim = jaccardSimilarity(a.apis, b.apis);
      const textSim = jaccardSimilarity(a.mainText, b.mainText);
      const ctrlSim = jaccardSimilarity(a.controls, b.controls);
      if (apiSim >= 0.5 || textSim >= 0.55) {
        overlapPairs.push({
          surfaceA: a.id,
          surfaceB: b.id,
          sharedApis: sharedApis.sort(),
          apiSimilarity: Number(apiSim.toFixed(2)),
          textSimilarity: Number(textSim.toFixed(2)),
          controlSimilarity: Number(ctrlSim.toFixed(2)),
          screenshots: [a.screenshot, b.screenshot].filter(Boolean),
        });
      }
    }
  }

  overlapPairs.sort(
    (x, y) =>
      y.apiSimilarity + y.textSimilarity - (x.apiSimilarity + x.textSimilarity) ||
      x.surfaceA.localeCompare(y.surfaceA),
  );

  const sharedEndpoints = {};
  for (const [ep, surfaces] of endpointToSurfaces.entries()) {
    const distinctRoutes = new Set(surfaces.map((s) => s.route));
    if (distinctRoutes.size >= 2) {
      sharedEndpoints[ep] = surfaces;
    }
  }

  return {
    totalSurfacesAnalyzed: surfaceSnapshots.length,
    sharedEndpoints,
    overlapPairs: overlapPairs.slice(0, 60),
  };
}

/** Render a concise Markdown summary of deterministic pre-check leads. */
export function renderPrecheckSummary(manifest, pageCaptures, crossGraph) {
  const lines = [
    '# UI Audit Deterministic Pre-Check Summary',
    '',
    `- **Target**: \`${manifest.baseUrl}\``,
    `- **Captured At**: ${manifest.capturedAt}`,
    `- **Routes Crawled**: ${pageCaptures.length}`,
    `- **Tabs Probed**: ${pageCaptures.reduce((n, p) => n + (p.tabs || []).length, 0)}`,
    `- **Pre-Check Leads**: ${pageCaptures.reduce((n, p) => n + (p.signals || []).length, 0)}`,
    `- **Cross-Page Overlap Leads**: ${(crossGraph.overlapPairs || []).length}`,
    '',
  ];

  const byKind = new Map();
  for (const p of pageCaptures) {
    for (const s of p.signals || []) {
      byKind.set(s.kind, (byKind.get(s.kind) || 0) + 1);
    }
  }
  if (byKind.size > 0) {
    lines.push('## Signal Counts by Category', '');
    for (const [kind, count] of [...byKind.entries()].sort((a, b) => b[1] - a[1])) {
      lines.push(`- \`${kind}\`: **${count}**`);
    }
    lines.push('');
  }

  lines.push('## Per-Route Pre-Check Leads', '');
  for (const p of pageCaptures) {
    if (!p.signals || p.signals.length === 0) continue;
    lines.push(`### \`${p.route}\` (${p.group})`);
    for (const s of p.signals) {
      lines.push(`- **[${s.severity.toUpperCase()} · \`${s.kind}\`]** ${s.summary}`);
    }
    lines.push('');
  }

  if ((crossGraph.overlapPairs || []).length > 0) {
    lines.push('## Cross-Page Redundancy Candidates', '');
    for (const pair of crossGraph.overlapPairs.slice(0, 20)) {
      lines.push(
        `- \`${pair.surfaceA}\` <-> \`${pair.surfaceB}\` — apiSim=${pair.apiSimilarity}, textSim=${pair.textSimilarity}, shared=[${pair.sharedApis.join(', ')}]`,
      );
    }
    lines.push('');
  }

  return `${lines.join('\n')}\n`;
}

#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Headless Puppeteer UI Forensic Crawler for the Opus 5.6 UI Surface Audit Framework.
// Crawls every route from `e2e/coverage/ui-surfaces.json` (or an explicit list),
// captures full-page screenshots, extracts interactive control inventories, actively
// clicks every visible tab to measure DOM/API/URL diffs, runs `layout.mjs` checks,
// and emits a structured forensic bundle for Opus 5.6 visual + source analysis.

import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  analyzePageInventory,
  buildCrossPageOverlapGraph,
  loadAuditRoutes,
  normalizeApiPath,
  renderPrecheckSummary,
  routeToSlug,
} from './analyzers.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../..');

function resolveWebDir() {
  const local = path.join(REPO_ROOT, 'nanosiem-web');
  if (fs.existsSync(path.join(local, 'node_modules', 'puppeteer-core'))) {
    return local;
  }
  // Support running inside a git worktree whose sibling main repo holds node_modules.
  const mainSibling = path.resolve(REPO_ROOT, '../../nanosiem/nanosiem-web');
  if (fs.existsSync(path.join(mainSibling, 'node_modules', 'puppeteer-core'))) {
    return mainSibling;
  }
  return local;
}

const WEB_DIR = resolveWebDir();
const require = createRequire(path.join(WEB_DIR, 'package.json'));
const puppeteer = require('puppeteer-core');
const { layoutScan, loadAllowlist } = await import(
  path.join(REPO_ROOT, 'nanosiem-web/tests/e2e/ui/layout.mjs')
);

function parseCliArgs(argv) {
  const out = {
    edition: 'enterprise',
    group: null,
    routes: null,
    maxTabsPerPage: 10,
    viewportWidth: 1440,
    viewportHeight: 900,
    headless: process.env.HEADLESS !== '0',
    includeNonSmoke: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!arg.startsWith('--')) continue;
    const key = arg.slice(2);
    if (key === 'include-non-smoke') {
      out.includeNonSmoke = true;
      continue;
    }
    if (key === 'headed') {
      out.headless = false;
      continue;
    }
    const val = argv[i + 1];
    i += 1;
    switch (key) {
      case 'base-url':
        out.baseUrl = val;
        break;
      case 'out':
        out.outDir = val;
        break;
      case 'creds-file':
        out.credsFile = val;
        break;
      case 'session-file':
        out.sessionFile = val;
        break;
      case 'edition':
        out.edition = val;
        break;
      case 'group':
        out.group = val;
        break;
      case 'routes':
        out.routes = val.split(',').map((s) => s.trim()).filter(Boolean);
        break;
      case 'max-tabs':
        out.maxTabsPerPage = Math.max(0, Number(val) || 10);
        break;
      case 'viewport': {
        const [w, h] = String(val).split('x').map(Number);
        if (w > 200 && h > 200) {
          out.viewportWidth = w;
          out.viewportHeight = h;
        }
        break;
      }
      default:
        break;
    }
  }
  return out;
}

function findChromeExecutable() {
  const candidates = [
    process.env.CHROME_PATH,
    process.env.PUPPETEER_EXECUTABLE_PATH,
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/Applications/Chromium.app/Contents/MacOS/Chromium',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
  ].filter(Boolean);
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return undefined;
}

function base32Decode(str) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const cleaned = String(str || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = '';
  for (const ch of cleaned) {
    const val = alphabet.indexOf(ch);
    if (val >= 0) bits += val.toString(2).padStart(5, '0');
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    bytes.push(parseInt(bits.slice(i, i + 8), 2));
  }
  return Buffer.from(bytes);
}

function generateTotp(secret, offsetSteps = 0) {
  const key = base32Decode(secret);
  const counter = Math.floor(Date.now() / 1000 / 30) + offsetSteps;
  const buf = Buffer.alloc(8);
  buf.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
  buf.writeUInt32BE(counter >>> 0, 4);
  const hmac = crypto.createHmac('sha1', key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    (((hmac[offset] & 0x7f) << 24) |
      ((hmac[offset + 1] & 0xff) << 16) |
      ((hmac[offset + 2] & 0xff) << 8) |
      (hmac[offset + 3] & 0xff)) %
    1000000;
  return String(code).padStart(6, '0');
}

async function verifyAuthMe(page, apiBase) {
  return page.evaluate(async (base) => {
    const r = await fetch(`${base}/api/auth/me`, { credentials: 'include' });
    return { ok: r.ok, status: r.status };
  }, apiBase);
}

async function authenticateBrowser(page, baseUrl, opts) {
  const session = opts.sessionFile && fs.existsSync(opts.sessionFile)
    ? JSON.parse(fs.readFileSync(opts.sessionFile, 'utf8'))
    : null;
  const creds = opts.credsFile && fs.existsSync(opts.credsFile)
    ? JSON.parse(fs.readFileSync(opts.credsFile, 'utf8'))
    : null;

  const email = creds?.email || process.env.UI_AUDIT_EMAIL || '';
  const password = creds?.password || process.env.UI_AUDIT_PASSWORD || '';
  const totpSecret = creds?.totp_secret || process.env.UI_AUDIT_TOTP_SECRET || '';
  const bearerToken = session?.bearer_token || process.env.UI_AUDIT_BEARER_TOKEN || '';
  const cookieHeader = session?.cookie_header || process.env.UI_AUDIT_COOKIE || '';

  // 1. Try existing HttpOnly session cookies (+ silent refresh) first to avoid login rate limits.
  if (cookieHeader && !opts.forceCredentials) {
    const parsedUrl = new URL(baseUrl);
    const cookies = cookieHeader
      .split(';')
      .map((pair) => pair.trim())
      .filter(Boolean)
      .map((pair) => {
        const eq = pair.indexOf('=');
        return eq > 0
          ? {
              name: pair.slice(0, eq).trim(),
              value: pair.slice(eq + 1).trim(),
              domain: parsedUrl.hostname,
              path: '/',
              secure: parsedUrl.protocol === 'https:',
              httpOnly: true,
            }
          : null;
      })
      .filter(Boolean);
    if (cookies.length > 0) {
      await page.setCookie(...cookies);
      await page.goto(`${baseUrl}/login`, { waitUntil: 'domcontentloaded', timeout: 45_000 });
      const check = await page.evaluate(async (apiBase) => {
        let me = await fetch(`${apiBase}/api/auth/me`, { credentials: 'include' });
        if (me.ok) return { ok: true, refreshed: false };
        const ref = await fetch(`${apiBase}/api/auth/refresh`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          credentials: 'include',
          body: JSON.stringify({}),
        });
        if (ref.ok) {
          me = await fetch(`${apiBase}/api/auth/me`, { credentials: 'include' });
          return { ok: me.ok, refreshed: true };
        }
        return { ok: false, refreshed: false };
      }, baseUrl);
      if (check.ok) {
        return 'session-cookie';
      }
    }
  }

  // 2. Credential login with real nano MFA challenge flow (`/api/auth/mfa/challenge`).
  if (email && password) {
    await page.goto(`${baseUrl}/login`, { waitUntil: 'domcontentloaded', timeout: 45_000 });
    const loginRes = await page.evaluate(
      async ({ apiBase, emailVal, passwordVal, totpCode }) => {
        const r = await fetch(`${apiBase}/api/auth/login`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          credentials: 'include',
          body: JSON.stringify({ email: emailVal, password: passwordVal }),
        });
        const data = await r.json().catch(() => ({}));
        if (!r.ok) return { ok: false, status: r.status, step: 'login', body: data };

        const challengeToken = data.challenge_token || data.mfa_token || null;
        if (challengeToken) {
          if (!totpCode) {
            return { ok: false, status: 401, step: 'mfa_missing_totp_secret', body: {} };
          }
          const r2 = await fetch(`${apiBase}/api/auth/mfa/challenge`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            credentials: 'include',
            body: JSON.stringify({ challenge_token: challengeToken, code: totpCode }),
          });
          const d2 = await r2.json().catch(() => ({}));
          if (!r2.ok) return { ok: false, status: r2.status, step: 'mfa_challenge', body: d2 };
        }
        const me = await fetch(`${apiBase}/api/auth/me`, { credentials: 'include' });
        if (!me.ok) return { ok: false, status: me.status, step: 'auth_me_verify' };
        return { ok: true, step: challengeToken ? 'mfa_challenge' : 'login' };
      },
      {
        apiBase: baseUrl,
        emailVal: email,
        passwordVal: password,
        totpCode: totpSecret ? generateTotp(totpSecret) : null,
      },
    );
    if (!loginRes.ok) {
      throw new Error(
        `UI audit authentication failed at ${loginRes.step} (HTTP ${loginRes.status}): ${JSON.stringify(loginRes.body || {}).slice(0, 200)}`,
      );
    }
    return 'credentials';
  }

  if (bearerToken) {
    await page.setExtraHTTPHeaders({ Authorization: `Bearer ${bearerToken}` });
    await page.goto(`${baseUrl}/`, { waitUntil: 'domcontentloaded', timeout: 45_000 });
    const me = await verifyAuthMe(page, baseUrl);
    if (!me.ok) {
      throw new Error(`UI audit bearer-token auth verification failed (/api/auth/me HTTP ${me.status})`);
    }
    return 'bearer';
  }

  return 'anonymous';
}

async function safeScreenshot(page, filePath) {
  const tryShot = (fullPage, ms) =>
    Promise.race([
      page.screenshot({ path: filePath, fullPage }).then(() => true),
      new Promise((_, reject) => setTimeout(() => reject(new Error(`screenshot timeout (${ms}ms)`)), ms)),
    ]);
  try {
    return await tryShot(true, 15_000);
  } catch {
    try {
      return await tryShot(false, 10_000);
    } catch {
      return false;
    }
  }
}

async function waitForPageSettle(page, maxWaitMs = 8000) {
  const start = Date.now();
  while (Date.now() - start < maxWaitMs) {
    const busy = await page.evaluate(() => {
      const isVisible = (el) => {
        const st = window.getComputedStyle(el);
        if (st.display === 'none' || st.visibility === 'hidden' || Number(st.opacity) === 0) {
          return false;
        }
        const r = el.getBoundingClientRect();
        return r.width > 0 && r.height > 0;
      };

      let visibleBusy = 0;
      for (const el of document.querySelectorAll('[aria-busy="true"], .animate-spin')) {
        if (isVisible(el)) visibleBusy += 1;
      }

      const main = document.querySelector('main') || document.body;
      if (visibleBusy === 0 && main) {
        const mainLoaders = main.querySelectorAll(
          '.animate-pulse, [role="progressbar"], [data-loading="true"]',
        );
        for (const el of mainLoaders) {
          if (isVisible(el)) visibleBusy += 1;
        }
      }

      if (visibleBusy === 0 && main) {
        const mainText = (main.innerText || '').trim();
        if (
          /^loading(?:\s+[a-z0-9 _-]{1,32})?(?:\.{3}|…)?$/i.test(mainText) ||
          /(?:^|\n)\s*loading(?:\s+[a-z0-9_-]+){0,3}(?:\.{3}|…)?\s*(?:$|\n)/i.test(mainText)
        ) {
          visibleBusy += 1;
        }
      }

      return visibleBusy;
    });
    if (busy === 0 && Date.now() - start >= 600) break;
    await new Promise((r) => setTimeout(r, 250));
  }
}

async function extractDomSnapshot(page) {
  return page.evaluate(() => {
    const isVisible = (el) => {
      if (!el) return false;
      const st = window.getComputedStyle(el);
      if (st.display === 'none' || st.visibility === 'hidden' || Number(st.opacity) === 0) return false;
      const r = el.getBoundingClientRect();
      return r.width > 1 && r.height > 1;
    };

    const landmarkOf = (el) => {
      if (el.closest('[role="dialog"], dialog')) return 'dialog';
      if (el.closest('[role="tablist"]')) return 'tablist';
      if (el.closest('nav')) return 'nav';
      if (el.closest('aside')) return 'aside';
      if (el.closest('header')) return 'header';
      if (el.closest('main')) return 'main';
      return 'body';
    };

    const mainEl = document.querySelector('main') || document.body;
    const mainText = (mainEl?.innerText || '').trim().slice(0, 12_000);
    const headings = Array.from(mainEl.querySelectorAll('h1, h2, h3'))
      .filter(isVisible)
      .map((h) => ({ level: h.tagName.toLowerCase(), text: (h.innerText || '').trim().slice(0, 140) }))
      .filter((h) => h.text);

    const tableHeaders = Array.from(mainEl.querySelectorAll('table thead th'))
      .filter(isVisible)
      .map((th) => (th.innerText || '').trim())
      .filter(Boolean)
      .slice(0, 40);

    const selectors = [
      'button',
      'a[href]',
      '[role="tab"]',
      '[role="button"]',
      '[role="switch"]',
      'select',
      '[role="combobox"]',
      'input[type="search"]',
    ];
    const seen = new Set();
    const controls = [];
    for (const el of document.querySelectorAll(selectors.join(','))) {
      if (seen.has(el) || !isVisible(el)) continue;
      seen.add(el);
      const r = el.getBoundingClientRect();
      const tag = el.tagName.toLowerCase();
      const role = el.getAttribute('role') || '';
      let kind = tag;
      if (role === 'tab') kind = 'tab';
      else if (role === 'switch') kind = 'switch';
      else if (role === 'combobox' || tag === 'select') kind = 'select';
      else if (tag === 'a' && /button|btn/i.test(el.className || '')) kind = 'link-button';
      else if (tag === 'button' || role === 'button') kind = 'button';

      const label = (el.innerText || el.value || '').replace(/\s+/g, ' ').trim().slice(0, 100);
      const ariaLabel = (el.getAttribute('aria-label') || el.getAttribute('title') || '').trim().slice(0, 100);
      const testId = el.getAttribute('data-testid') || null;
      controls.push({
        kind,
        label,
        ariaLabel,
        testId,
        disabled: Boolean(el.disabled || el.getAttribute('aria-disabled') === 'true'),
        selected: el.getAttribute('aria-selected') === 'true' || el.getAttribute('data-state') === 'active',
        href: tag === 'a' ? el.getAttribute('href') : null,
        landmark: landmarkOf(el),
        inTableBody: Boolean(el.closest('tbody')),
        rect: {
          x: Math.round(r.x),
          y: Math.round(r.y),
          w: Math.round(r.width),
          h: Math.round(r.height),
        },
        inViewport: r.top >= 0 && r.left >= 0 && r.bottom <= window.innerHeight && r.right <= window.innerWidth,
      });
    }

    const bodyLower = mainText.toLowerCase();
    const is404 =
      headings.some((h) => /\b404\b|page not found/i.test(h.text)) ||
      (mainText.length < 300 && /page not found|route not found/i.test(bodyLower));

    return {
      title: document.title,
      url: window.location.href,
      is404,
      headings,
      tableHeaders,
      mainText,
      controls,
    };
  });
}

async function probePageTabs(page, routeSlug, screenshotsDir, maxTabs, activeListeners) {
  const tabMeta = await page.evaluate((limit) => {
    const isVisible = (el) => {
      const st = window.getComputedStyle(el);
      if (st.display === 'none' || st.visibility === 'hidden' || Number(st.opacity) === 0) return false;
      const r = el.getBoundingClientRect();
      return r.width > 1 && r.height > 1;
    };
    const main = document.querySelector('main') || document.body;
    const els = Array.from(main.querySelectorAll('[role="tab"]')).filter(isVisible);
    return els.slice(0, limit).map((el, idx) => ({
      index: idx,
      label: (el.innerText || el.getAttribute('aria-label') || `tab-${idx}`).replace(/\s+/g, ' ').trim().slice(0, 80),
      disabled: Boolean(el.disabled || el.getAttribute('aria-disabled') === 'true'),
      wasAlreadySelected:
        el.getAttribute('aria-selected') === 'true' || el.getAttribute('data-state') === 'active',
      testId: el.getAttribute('data-testid') || null,
    }));
  }, maxTabs);

  if (tabMeta.length === 0) return [];
  const results = [];

  for (const tab of tabMeta) {
    if (tab.disabled) {
      results.push({ ...tab, probeStatus: 'disabled' });
      continue;
    }

    const before = await page.evaluate(() => ({
      url: window.location.href,
      text: ((document.querySelector('main') || document.body)?.innerText || '').trim().slice(0, 12_000),
    }));

    activeListeners.resetTabEvents();
    const coords = await page.evaluate((idx) => {
      const main = document.querySelector('main') || document.body;
      const visible = Array.from(main.querySelectorAll('[role="tab"]')).filter((el) => {
        const st = window.getComputedStyle(el);
        const r = el.getBoundingClientRect();
        return (
          st.display !== 'none' &&
          st.visibility !== 'hidden' &&
          Number(st.opacity) !== 0 &&
          r.width > 1 &&
          r.height > 1
        );
      });
      const target = visible[idx];
      if (!target) return null;
      target.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' });
      const r = target.getBoundingClientRect();
      if (r.width <= 0 || r.height <= 0) return null;
      return { cx: r.left + r.width / 2, cy: r.top + r.height / 2 };
    }, tab.index);

    if (!coords) {
      results.push({ ...tab, probeStatus: 'not_found' });
      continue;
    }

    // Use real Puppeteer pointer click so Radix UI tabs (which activate on mousedown) switch reliably.
    await page.mouse.click(coords.cx, coords.cy);

    await waitForPageSettle(page, 3500);
    const after = await page.evaluate(() => ({
      url: window.location.href,
      text: ((document.querySelector('main') || document.body)?.innerText || '').trim().slice(0, 12_000),
    }));
    const tabEvents = activeListeners.snapshotTabEvents();

    const safeTabSlug = tab.label.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, '').slice(0, 32) || `t${tab.index}`;
    const shotRel = `screenshots/${routeSlug}__tab-${tab.index}-${safeTabSlug}.png`;
    const shotOk = await safeScreenshot(page, path.join(screenshotsDir, path.basename(shotRel)));

    results.push({
      ...tab,
      probeStatus: 'clicked',
      beforeUrl: before.url,
      afterUrl: after.url,
      beforeText: before.text,
      afterText: after.text,
      triggeredApis: [...new Set(tabEvents.apis.map(normalizeApiPath))],
      consoleErrors: tabEvents.consoleErrors,
      httpErrors: tabEvents.httpErrors,
      screenshot: shotOk ? shotRel : null,
    });
  }

  return results;
}

async function main() {
  const opts = parseCliArgs(process.argv.slice(2));
  if (!opts.baseUrl || !opts.outDir) {
    console.error(
      'Usage: node e2e/ui-audit/crawl.mjs --base-url <url> --out <dir> [--creds-file <creds.json> | --session-file <session.json>] [--edition enterprise|open] [--group <group>] [--routes /a,/b] [--max-tabs 10]',
    );
    process.exit(2);
  }

  const baseUrl = opts.baseUrl.replace(/\/+$/, '');
  const outDir = path.resolve(opts.outDir);
  const pagesDir = path.join(outDir, 'pages');
  const screenshotsDir = path.join(outDir, 'screenshots');
  fs.mkdirSync(pagesDir, { recursive: true });
  fs.mkdirSync(screenshotsDir, { recursive: true });

  const routes = loadAuditRoutes(REPO_ROOT, {
    edition: opts.edition,
    onlyGroup: opts.group,
    explicitRoutes: opts.routes,
    includeNonSmoke: opts.includeNonSmoke,
  });
  if (routes.length === 0) {
    console.error('No routes selected for audit.');
    process.exit(2);
  }

  const allowlist = loadAllowlist(path.join(REPO_ROOT, 'e2e/coverage/layout-allowlist.json'));
  const chromePath = findChromeExecutable();
  const browser = await puppeteer.launch({
    executablePath: chromePath,
    headless: opts.headless ? 'new' : false,
    protocolTimeout: 60_000,
    args: [
      '--no-sandbox',
      '--disable-setuid-sandbox',
      '--disable-dev-shm-usage',
      `--window-size=${opts.viewportWidth},${opts.viewportHeight}`,
    ],
  });

  const pageCaptures = [];
  try {
    const page = await browser.newPage();
    await page.setViewport({ width: opts.viewportWidth, height: opts.viewportHeight, deviceScaleFactor: 1 });

    const authMode = await authenticateBrowser(page, baseUrl, opts);
    console.log(`[ui-audit:crawl] authenticated via ${authMode}; crawling ${routes.length} routes on ${baseUrl}`);

    let routeConsoleErrors = [];
    let routePageErrors = [];
    let routeHttpErrors = [];
    let routeApis = [];
    let tabConsoleErrors = [];
    let tabHttpErrors = [];
    let tabApis = [];

    page.on('dialog', (dialog) => {
      // Auto-accept beforeunload / unsaved-draft confirmation dialogs (e.g. leaving /rules/editor/new).
      dialog.accept().catch(() => {});
    });
    page.on('pageerror', (err) => {
      const msg = String(err?.message || err).slice(0, 300);
      routePageErrors.push(msg);
      tabConsoleErrors.push(`pageerror: ${msg}`);
    });
    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        const text = msg.text().slice(0, 300);
        routeConsoleErrors.push(text);
        tabConsoleErrors.push(text);
      }
    });
    page.on('response', (resp) => {
      const url = resp.url();
      const status = resp.status();
      if (url.includes('/api/')) {
        const norm = normalizeApiPath(url);
        routeApis.push(norm);
        tabApis.push(norm);
      }
      if (status >= 400 && !url.includes('favicon')) {
        const rec = { status, method: resp.request().method(), url: normalizeApiPath(url) };
        routeHttpErrors.push(rec);
        tabHttpErrors.push(rec);
      }
    });

    const activeListeners = {
      resetTabEvents: () => {
        tabConsoleErrors = [];
        tabHttpErrors = [];
        tabApis = [];
      },
      snapshotTabEvents: () => ({
        consoleErrors: [...tabConsoleErrors],
        httpErrors: [...tabHttpErrors],
        apis: [...tabApis],
      }),
    };

    let lastReauthAt = 0;
    for (let idx = 0; idx < routes.length; idx += 1) {
      const { route, group } = routes[idx];
      const slug = routeToSlug(route);
      routeConsoleErrors = [];
      routePageErrors = [];
      routeHttpErrors = [];
      routeApis = [];

      const targetUrl = `${baseUrl}${route}`;
      process.stdout.write(`[ui-audit:crawl] (${idx + 1}/${routes.length}) ${route} [${group}] ... `);
      try {
        await page.goto(targetUrl, { waitUntil: 'domcontentloaded', timeout: 45_000 });
        await waitForPageSettle(page);
        // Auto-recover if a short-lived JWT expired mid-crawl and redirected to /login.
        if (authMode !== 'anonymous' && new URL(page.url()).pathname.endsWith('/login')) {
          const refreshed = await page.evaluate(async (apiBase) => {
            const ref = await fetch(`${apiBase}/api/auth/refresh`, {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              credentials: 'include',
              body: JSON.stringify({}),
            });
            return ref.ok;
          }, baseUrl);
          if (!refreshed && Date.now() - lastReauthAt > 45_000) {
            lastReauthAt = Date.now();
            await authenticateBrowser(page, baseUrl, { ...opts, forceCredentials: true });
          }
          routeConsoleErrors = [];
          routePageErrors = [];
          routeHttpErrors = [];
          routeApis = [];
          await page.goto(targetUrl, { waitUntil: 'domcontentloaded', timeout: 45_000 });
          await waitForPageSettle(page);
          if (new URL(page.url()).pathname.endsWith('/login')) {
            throw new Error(`Session redirected to /login while crawling ${route}; refusing to capture login page`);
          }
        }
      } catch (err) {
        routePageErrors.push(`navigation error: ${err?.message || err}`);
      }

      const shotRel = `screenshots/${slug}.png`;
      const shotOk = await safeScreenshot(page, path.join(screenshotsDir, path.basename(shotRel)));

      let dom;
      try {
        dom = await extractDomSnapshot(page);
      } catch (err) {
        routePageErrors.push(`dom snapshot error: ${err?.message || err}`);
        dom = { url: targetUrl, title: '', is404: false, headings: [], tableHeaders: [], mainText: '', controls: [] };
      }
      let layoutIssues = [];
      try {
        const scan = await page.evaluate(layoutScan, { route, allowlist });
        layoutIssues = Array.isArray(scan?.issues) ? scan.issues : [];
      } catch {
        layoutIssues = [];
      }

      let tabs = [];
      try {
        tabs = await probePageTabs(page, slug, screenshotsDir, opts.maxTabsPerPage, activeListeners);
      } catch (err) {
        routePageErrors.push(`tab probe error: ${err?.message || err}`);
      }

      const capture = {
        route,
        slug,
        group,
        url: dom.url,
        title: dom.title,
        is404: dom.is404,
        screenshot: shotOk ? shotRel : null,
        headings: dom.headings,
        tableHeaders: dom.tableHeaders,
        mainText: dom.mainText,
        controls: dom.controls,
        tabs,
        apiCalls: [...new Set(routeApis)],
        consoleErrors: [...routeConsoleErrors],
        pageErrors: [...routePageErrors],
        httpErrors: [...routeHttpErrors],
        layoutIssues,
      };
      capture.signals = analyzePageInventory(capture);
      pageCaptures.push(capture);

      fs.writeFileSync(path.join(pagesDir, `${slug}.json`), JSON.stringify(capture, null, 2));
      console.log(`tabs=${tabs.length} controls=${dom.controls.length} signals=${capture.signals.length}`);
    }
  } finally {
    await browser.close();
  }

  const crossGraph = buildCrossPageOverlapGraph(pageCaptures);
  const manifest = {
    schemaVersion: 1,
    baseUrl,
    edition: opts.edition,
    viewport: `${opts.viewportWidth}x${opts.viewportHeight}`,
    capturedAt: new Date().toISOString(),
    routeCount: pageCaptures.length,
    totalTabsProbed: pageCaptures.reduce((n, p) => n + p.tabs.length, 0),
    totalSignals: pageCaptures.reduce((n, p) => n + p.signals.length, 0),
    groups: Object.fromEntries(
      [...new Set(pageCaptures.map((p) => p.group))].sort().map((g) => [
        g,
        pageCaptures
          .filter((p) => p.group === g)
          .map((p) => ({
            route: p.route,
            slug: p.slug,
            file: `pages/${p.slug}.json`,
            screenshot: p.screenshot,
            tabCount: p.tabs.length,
            signalCount: p.signals.length,
          })),
      ]),
    ),
  };

  fs.writeFileSync(path.join(outDir, 'manifest.json'), JSON.stringify(manifest, null, 2));
  fs.writeFileSync(path.join(outDir, 'cross-page-graph.json'), JSON.stringify(crossGraph, null, 2));
  fs.writeFileSync(
    path.join(outDir, 'precheck-summary.md'),
    renderPrecheckSummary(manifest, pageCaptures, crossGraph),
  );
  console.log(
    `[ui-audit:crawl] DONE: ${manifest.routeCount} routes, ${manifest.totalTabsProbed} tabs, ${manifest.totalSignals} pre-check signals -> ${outDir}`,
  );
}

main().catch((err) => {
  console.error('[ui-audit:crawl] fatal:', err);
  process.exit(1);
});

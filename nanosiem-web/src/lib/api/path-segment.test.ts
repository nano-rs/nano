// SPDX-License-Identifier: AGPL-3.0-or-later
import { readdirSync, readFileSync } from 'node:fs';
import { join, sep } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { authenticatedFetch } from '@/lib/authenticated-fetch';
import { assertSafeApiPath, pathSegment } from './path-segment';

// NAN-6321: a case link with an encoded id made the presence ping POST to
// another endpoint with the analyst's session.
describe('ids in API paths', () => {
  it('keeps a hostile id inside one segment', () => {
    for (const id of ['x/ai-actions/y/approve?', '../../hunts/h1/toggle#', 'a\\..\\b', 'x?y=1']) {
      const url = new URL(`/api/cases/${pathSegment(id)}/presence`, 'https://nano.example');
      expect(url.pathname.split('/')).toHaveLength(5);
      expect(url.pathname.startsWith('/api/cases/')).toBe(true);
      expect(url.pathname.endsWith('/presence')).toBe(true);
      expect(url.search + url.hash).toBe('');
      expect(() => assertSafeApiPath(url.pathname)).not.toThrow();
    }
    expect(pathSegment('case_01H-x.y')).toBe('case_01H-x.y');
  });

  it('refuses a dot segment before any request is sent', async () => {
    const spy = vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('{}'));
    for (const path of ['/api/cases/../presence', '/api/cases/%2e%2E/presence', '/api/cases/.%2e', '/api/./x', '/api/a\\b']) {
      await expect(authenticatedFetch(path, path)).rejects.toThrow('Invalid id');
    }
    expect(spy).not.toHaveBeenCalled();
    for (const path of ['/api/a.b/..c/x', '/api/x?next=/../y']) expect(() => assertSafeApiPath(path)).not.toThrow();
    spy.mockRestore();
  });

  // Interpolations that are not one encoded value, by file and expression, and why each is safe.
  const ALLOWED: Record<string, string> = {
    'enterprise/api/hunts.ts: action': 'closed CampaignStatusAction union',
    'enterprise/api/hunts.ts: decision': 'closed confirm/reject/apply/undo union',
    'enterprise/api/risk.ts: encodedValue': 'encodeURIComponent on the line above',
    "enterprise/api/playbooks.ts: path.split('/').map(pathSegment).join('/')": 'every segment is encoded',
    'lib/api/pipelines.ts: suffix': 'fixed strings from this module',
    'lib/sentry.ts: projectId': 'digits of the build-time Sentry DSN, not a nano API',
  };
  const ENCODED = /^(?:encodeURIComponent|pathSegment|seg)\(/;
  /** A whole `?a=b` suffix, built by URLSearchParams or a query helper. */
  const QUERY = /^(?:(?:qs|\w*QueryString)\(.*|params|query|suffix|qs|q)$/;

  it('no source file puts a raw value in an API path', () => {
    const root = join(__dirname, '../..');
    const raw = new Set<string>();
    let paths = 0;
    for (const file of readdirSync(root, { recursive: true, encoding: 'utf8' })) {
      if (!/\.tsx?$/.test(file) || /\.test\.|__tests__|\.gen\./.test(file)) continue;
      const source = readFileSync(join(root, file), 'utf8');
      for (const [, body] of source.matchAll(/`([^`]*\/api\/[^`]*)`/g)) {
        paths += 1;
        const path = body.slice(body.indexOf('/api/')).split(/\?(?![.:?])|"/)[0]; // a `"` ends a shell example
        for (const match of path.matchAll(/\$\{([^}]*)\}/g)) {
          const expr = match[1].trim();
          const segment = path[match.index - 1] === '/';
          if (ENCODED.test(expr) || (!segment && QUERY.test(expr))) continue;
          const hit = `${file.split(sep).join('/')}: ${expr}`;
          if (!(hit in ALLOWED)) raw.add(hit);
        }
      }
      // The same path glued together with `+`.
      for (const [, expr] of source.matchAll(/['"]\/api\/[^'"\n?]*\/['"]\s*\+\s*([\w.]+)/g)) {
        if (!/^(?:encodeURIComponent|pathSegment|seg)$/.test(expr)) raw.add(`${file}: + ${expr}`);
      }
    }
    expect(paths).toBeGreaterThan(200);
    expect([...raw]).toEqual([]);
  });
});

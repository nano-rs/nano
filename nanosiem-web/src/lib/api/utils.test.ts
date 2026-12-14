// SPDX-License-Identifier: AGPL-3.0-or-later

import { afterEach, describe, expect, test, vi } from 'vitest';
import { isSearchServicePath, resolveServiceUrl, type ServiceUrls } from './utils';

const URLS: ServiceUrls = {
  apiBaseUrl: 'https://api.example.test',
  ingestUrl: 'https://ingest.example.test',
  searchUrl: 'https://search.example.test',
};

describe('service URL routing (P1-2)', () => {
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.resetModules();
  });

  const searchServicePaths = [
    // Core search & streaming
    '/api/search',
    '/api/search?debug=1',
    '/api/search/stream',
    '/api/search/tree-page',
    '/api/search/550e8400-e29b-41d4-a716-446655440000',
    '/api/search/sql',
    '/api/search/explain',
    '/api/search/sql-to-npl',
    '/api/search/sql-to-npl/batch',
    '/api/search/log',
    '/api/search/prevalence-artifacts',
    '/api/search/field-stats',
    '/api/search/field-inventory',
    '/api/search/field-values',
    '/api/search/retro',
    // OpenTelemetry / observability
    '/api/search/trace/0123456789abcdef0123456789abcdef',
    '/api/search/traces',
    '/api/search/traces?start=2026-11-26T00:00:00Z&end=2026-11-27T00:00:00Z',
    '/api/search/metrics/timeseries',
    '/api/search/metrics/names',
    '/api/search/metrics/names?service=checkout',
    '/api/search/metrics/tags?metric_name=http.duration&key=env',
    '/api/search/services',
    '/api/search/services?start=2026-11-26T00:00:00Z&end=2026-11-27T00:00:00Z',
    '/api/search/services/checkout?start=2026-11-26T00:00:00Z&end=2026-11-27T00:00:00Z',
    '/api/search/infra/hosts',
    '/api/search/infra/hosts?start=2026-11-26T00:00:00Z&end=2026-11-27T00:00:00Z',
    '/api/search/rum',
    '/api/search/rum?start=2026-11-26T00:00:00Z&end=2026-11-27T00:00:00Z',
    // Asset & cloud dossiers / pivots
    '/api/search/asset-events',
    '/api/search/asset-true-time-range',
    '/api/search/asset-artifacts',
    '/api/search/asset-dossier',
    '/api/search/cloud-events',
    '/api/search/cloud-user-timeline',
    '/api/search/cloud-entity-pivot',
    '/api/search/cloud-overview',
    '/api/search/cloud-dossier',
    // Background jobs, admin search & saved searches
    '/api/search/jobs',
    '/api/search/jobs/job-42',
    '/api/search/jobs/job-42/results?offset=0&limit=50',
    '/api/search/admin/jobs',
    '/api/search/admin/stats',
    '/api/search/admin/jobs/job-42',
    '/api/search/saved',
    '/api/search/saved/shared',
    '/api/search/saved/mine',
    '/api/search/saved/saved-1',
    '/api/search/saved/saved-1/share',
    // Identity IP resolution (served by nanosiem-search)
    '/api/identity/resolve',
    '/api/identity/resolve?ip=10.1.6.176&timestamp=2026-11-27T00:00:00Z',
    // Native nanostore Agent Lane endpoints
    '/api/agentlane/npl',
    '/api/agentlane/sql',
    '/api/agentlane/schema',
    '/api/agentlane/schema?format=json',
  ] as const;

  test.each(searchServicePaths)('routes %s to SEARCH_URL', (path) => {
    expect(isSearchServicePath(path)).toBe(true);
    expect(resolveServiceUrl(path, URLS)).toBe(URLS.searchUrl);
  });

  const mainApiPaths = [
    // User-tied search features owned by nanosiem-api
    '/api/search/history',
    '/api/search/history?limit=25',
    '/api/search/history/settings',
    '/api/search/history/entry-123',
    '/api/search/share',
    '/api/search/shared/share-abc',
    '/api/search/explanation',
    '/api/search/explanation/lookup',
    '/api/search/explanation?q=class_uid%3D3002',
    // Identity directory & provider management stay on Main API
    '/api/identity/users',
    '/api/identity/users?search=alice',
    '/api/identity/users/okta%7Cuser-1',
    '/api/identity/users/lookup?q=alice',
    '/api/identity/stats',
    '/api/settings/identity-providers',
    // Agent Lane control-plane settings stay on Main API
    '/api/settings/agentlane',
    '/api/settings/agentlane/tokens',
    '/api/settings/agentlane/schema',
    // Segment-boundary checks (must not collide with /api/ingest or /api/search)
    '/api/ingest-tokens',
    '/api/ingest-tokens/install-token',
    '/api/ingest-tokens/cred-1/rotate',
    '/api/searches',
    '/api/identity/resolve-extra',
    // Other Main API routes
    '/api/parsers/forge/status',
    '/api/parsers/forge/synth',
    '/api/alerts',
    '/api/rules',
  ] as const;

  test.each(mainApiPaths)('keeps %s on API_BASE_URL', (path) => {
    expect(isSearchServicePath(path)).toBe(false);
    expect(resolveServiceUrl(path, URLS)).toBe(URLS.apiBaseUrl);
  });

  const ingestPaths = [
    '/api/ingest',
    '/api/ingest?source=syslog',
    '/api/ingest/batch',
  ] as const;

  test.each(ingestPaths)('routes %s to INGEST_URL', (path) => {
    expect(isSearchServicePath(path)).toBe(false);
    expect(resolveServiceUrl(path, URLS)).toBe(URLS.ingestUrl);
  });

  test('getServiceUrl resolves split-origin Vite env URLs cleanly', async () => {
    vi.stubEnv('VITE_API_URL', 'http://localhost:3000');
    vi.stubEnv('VITE_SEARCH_URL', 'http://localhost:3002');
    vi.stubEnv('VITE_INGEST_URL', 'http://localhost:3001');
    vi.resetModules();

    const { getServiceUrl } = await import('./utils');
    expect(getServiceUrl('/api/search/trace/abc')).toBe('http://localhost:3002');
    expect(getServiceUrl('/api/search/infra/hosts?start=a&end=b')).toBe('http://localhost:3002');
    expect(getServiceUrl('/api/search/rum?start=a&end=b')).toBe('http://localhost:3002');
    expect(getServiceUrl('/api/search/cloud-overview')).toBe('http://localhost:3002');
    expect(getServiceUrl('/api/identity/resolve?ip=10.0.0.1')).toBe('http://localhost:3002');
    expect(getServiceUrl('/api/agentlane/schema')).toBe('http://localhost:3002');
    expect(getServiceUrl('/api/search/history')).toBe('http://localhost:3000');
    expect(getServiceUrl('/api/identity/users')).toBe('http://localhost:3000');
    expect(getServiceUrl('/api/ingest-tokens')).toBe('http://localhost:3000');
    expect(getServiceUrl('/api/ingest/events')).toBe('http://localhost:3001');
  });
});

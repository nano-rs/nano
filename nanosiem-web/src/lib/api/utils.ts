// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * API utility functions and constants
 * Handles service URL routing for microservices architecture
 */

import { getEnclaveBasePath } from '../enclave-isolation';

const API_BASE_URL = import.meta.env.VITE_API_URL ?? '';
const INGEST_URL = import.meta.env.VITE_INGEST_URL || API_BASE_URL;
const SEARCH_URL = import.meta.env.VITE_SEARCH_URL || API_BASE_URL;

/**
 * `/api/search/*` routes owned by `nanosiem-api` (user-tied history, shared
 * links, and cached query explanations). Every other `/api/search` and
 * `/api/search/*` path is served by `nanosiem-search`.
 */
const MAIN_API_SEARCH_PREFIXES = [
  '/api/search/history',
  '/api/search/share',
  '/api/search/shared',
  '/api/search/explanation',
] as const;

function stripQueryAndHash(path: string): string {
  return path.split(/[?#]/, 1)[0];
}

function matchesRoutePrefix(pathname: string, prefix: string): boolean {
  return pathname === prefix || pathname.startsWith(`${prefix}/`);
}

/**
 * Returns true when `path` is served by `nanosiem-search` rather than
 * `nanosiem-api`:
 * - `/api/agentlane/*` (native nanostore Agent Lane, NAN-6024)
 * - `/api/identity/resolve` (IP identity resolution; directory routes stay on Main API)
 * - `/api/search` and `/api/search/*` except Main API user-tied routes
 *   (`history`, `share`, `shared`, `explanation`)
 */
export function isSearchServicePath(path: string): boolean {
  const pathname = stripQueryAndHash(path);

  if (matchesRoutePrefix(pathname, '/api/agentlane')) {
    return true;
  }

  if (pathname === '/api/identity/resolve') {
    return true;
  }

  if (matchesRoutePrefix(pathname, '/api/search')) {
    return !MAIN_API_SEARCH_PREFIXES.some((prefix) => matchesRoutePrefix(pathname, prefix));
  }

  return false;
}

export interface ServiceUrls {
  apiBaseUrl: string;
  ingestUrl: string;
  searchUrl: string;
}

/**
 * Pure service URL resolver used by `getServiceUrl` and unit tests.
 */
export function resolveServiceUrl(path: string, urls: ServiceUrls): string {
  const pathname = stripQueryAndHash(path);

  // Ingest endpoints -> Ingest Service (segment-bounded so `/api/ingest-tokens` stays on Main API)
  if (matchesRoutePrefix(pathname, '/api/ingest')) {
    return urls.ingestUrl;
  }

  if (isSearchServicePath(pathname)) {
    return urls.searchUrl;
  }

  // Everything else -> Main API
  return urls.apiBaseUrl;
}

/**
 * Get the appropriate base URL for a given API path
 * Routes to different services based on the endpoint
 */
export function getServiceUrl(path: string): string {
  const enclaveBase = getEnclaveBasePath();
  return resolveServiceUrl(path, {
    apiBaseUrl: API_BASE_URL || enclaveBase,
    ingestUrl: INGEST_URL || enclaveBase,
    searchUrl: SEARCH_URL || enclaveBase,
  });
}

export { API_BASE_URL };

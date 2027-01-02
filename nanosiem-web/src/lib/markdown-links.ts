// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  decodePercentIteratively,
  getEnclaveBasePath,
  hasControlChar,
  resolveEnclaveUrl,
} from '@/lib/enclave-isolation';

const ENCLAVE_PREFIX_RE = /^\/t(?:\/|[?#]|$)/i;
const SYNTHETIC_ORIGIN = 'https://nano.invalid';

/**
 * Strip the active base path (e.g. `/t/mizan-aof`) from an already-prefixed
 * internal path so React Router `<Link>` (which applies its own `basename`)
 * never double-prefixes `/t/<slug>/t/<slug>/...`.
 */
export function stripBasePath(href: string, basePath: string): string {
  const base = basePath.replace(/\/+$/, '');
  if (!base) return href;
  if (href === base) return '/';
  if (href.startsWith(`${base}/`)) return href.slice(base.length);
  if (href.startsWith(`${base}?`) || href.startsWith(`${base}#`)) {
    return `/${href.slice(base.length)}`;
  }
  return href;
}

/**
 * Reject dot-segments (`.` / `..`, raw or iteratively percent-decoded) and
 * repeated slashes (`//`) anywhere in a pathname so neither React Router's
 * `resolvePathname` nor WHATWG URL normalization can collapse `/./t/<other>`
 * or `/.//evil` past the enclave-prefix and protocol-relative guards.
 */
function hasUnsafePathSegment(pathOnly: string): boolean {
  const candidates = [pathOnly, decodePercentIteratively(pathOnly, 2)];
  for (const candidate of candidates) {
    if (candidate.includes('//')) return true;
    for (const seg of candidate.split('/')) {
      const decodedSeg = decodePercentIteratively(seg, 2);
      if (seg === '.' || seg === '..' || decodedSeg === '.' || decodedSeg === '..') {
        return true;
      }
    }
  }
  return false;
}

function targetsEnclavePrefix(href: string, pathOnly: string): boolean {
  return (
    ENCLAVE_PREFIX_RE.test(href) ||
    ENCLAVE_PREFIX_RE.test(decodePercentIteratively(pathOnly, 2))
  );
}

/**
 * NAN-5691 / NAN-6463 / NAN-6517: classify Markdown link targets.
 *
 * - `'internal'`: a same-origin app path (`/x`, never protocol-relative `//host`,
 *   `/\host`, `/%5Chost`, or `/%2Fhost`).
 * - `'external'`: strict `https://` URL with a non-empty host (rejecting empty
 *   authority, leading `/`, `\`, `%5C`, `%2F`, raw/encoded control chars, and
 *   double-encoded bypasses).
 * - `null`: everything else (`http:`, `mailto:`, `javascript:`, `data:`, hash
 *   `#anchor`, relative `x/y`) renders as inert plain text.
 */
export function classifyMarkdownHref(href: string | undefined): 'internal' | 'external' | null {
  if (!href || hasControlChar(href) || /[\s\\]/.test(href)) return null;
  if (hasControlChar(decodePercentIteratively(href, 2))) return null;

  if (href.startsWith('/')) {
    if (/^\/(?:\/|\\|%5c|%2f)/i.test(href)) return null;
    return 'internal';
  }

  if (/^https:\/\//i.test(href)) {
    const afterScheme = href.slice('https://'.length);
    const decodedAfterScheme = decodePercentIteratively(afterScheme, 2);
    if (/^(?:[/\\]|%5c|%2f)/i.test(afterScheme) || /^[/\\]/.test(decodedAfterScheme)) {
      return null;
    }
    try {
      const parsed = new URL(href);
      if (parsed.protocol !== 'https:' || !parsed.hostname) return null;
      return 'external';
    } catch {
      return null;
    }
  }

  return null;
}

/**
 * NAN-6517: normalize an internal Markdown href to a safe app-relative path.
 *
 * - Strips `activeBase` when already prefixed so `<Link>` / `resolveEnclaveUrl`
 *   never double-prefix `/t/<slug>/t/<slug>/...`.
 * - Rejects dot-segments (`.`, `..`, `%2e`, `%252e`), repeated slashes (`//`),
 *   and cross-enclave `/t/<other>` targets (raw, uppercase, or percent-encoded)
 *   both before and after WHATWG `URL` normalization.
 * - Re-validates against `resolveEnclaveUrl(..., '/')` so protocol-relative,
 *   backslashes, control chars, length limits, and traversal all fail closed.
 */
export function normalizeInternalMarkdownPath(href: string, activeBase: string): string | null {
  const stripped = stripBasePath(href, activeBase);
  const pathOnly = stripped.split(/[?#]/, 1)[0] ?? '';
  if (hasUnsafePathSegment(pathOnly) || targetsEnclavePrefix(stripped, pathOnly)) {
    return null;
  }
  try {
    const parsed = new URL(stripped, SYNTHETIC_ORIGIN);
    if (
      parsed.origin !== SYNTHETIC_ORIGIN ||
      parsed.pathname.includes('//') ||
      targetsEnclavePrefix(parsed.pathname, parsed.pathname)
    ) {
      return null;
    }
    return resolveEnclaveUrl(stripped, '/');
  } catch {
    return null;
  }
}

/**
 * Resolve an internal Markdown href when rendered outside a React Router
 * context: preserves any active `/t/<slug>` enclave base path via
 * `resolveEnclaveUrl` (emitting `/t/<slug>/` for root hard navigations so the
 * edge proxy avoids a redirect) without double-prefixing or throwing.
 */
export function resolveStandaloneInternalHref(href: string, baseOverride?: string): string | null {
  const base = (baseOverride ?? getEnclaveBasePath()).replace(/\/+$/, '');
  const normalized = normalizeInternalMarkdownPath(href, base);
  if (!normalized) return null;
  if (!base) return normalized;
  try {
    return resolveEnclaveUrl(normalized, base);
  } catch {
    return null;
  }
}

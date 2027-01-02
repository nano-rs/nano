// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Hardened `/t/<slug>` path-based browser isolation for isolated MSSP customer
 * enclaves sharing a single hostname.
 *
 * Single-tenant `/` deployments see zero behavior change: when the active page
 * is not under `/t/<slug>` (neither via `<meta name="nano-base-path">` nor via
 * `window.location.pathname`), every helper returns identity / empty-prefix
 * values.
 *
 * Security invariants:
 * - Strictly validates slugs against `nano-mssp/src/models.rs` rules + reserved
 *   route prefix blocklist.
 * - Scopes `sessionStorage` keys (`nano:t:<slug>:*`), `BroadcastChannel` names,
 *   and Web Locks per enclave slug so side-by-side `/t/tenant1` and `/t/tenant2`
 *   tabs never bleed auth refresh/logout or UI state.
 * - Rejects open-redirect targets (`//`, external origins, `..`, backslashes,
 *   reserved slugs) and enforces a hard document reload (`location.assign`)
 *   after purging all registered client caches, SSE listeners, React Query
 *   caches, and cross-enclave sessionStorage entries.
 * - Never writes JWT tokens or raw log samples to `localStorage`.
 */

export const RESERVED_ENCLAVE_SLUGS: ReadonlySet<string> = new Set([
  'api',
  'auth',
  'admin',
  'health',
  'metrics',
  'mssp',
  'default',
  'system',
  'internal',
  'static',
  'assets',
  'well-known',
  'login',
  'logout',
  'openapi',
  'swagger',
  't',
]);

const SLUG_RE = /^[a-z0-9][a-z0-9-]{1,31}$/;
const PATH_PREFIX_RE = /^\/t\/([a-z0-9][a-z0-9-]{1,31})(?:\/|$)/;
const STORAGE_PREFIX = 'nano:t:';
export const MSSP_BANNER_STORAGE_SUFFIX = 'mssp_banner';
export const MSSP_EXTEND_INTENT_KEY = 'nano:mssp:extend_intent';
export const MSSP_END_INTENT_KEY = 'nano:mssp:end_intent';
export const MSSP_SESSION_CHANNEL_BASE = 'nanosiem-mssp-session';
const EXTEND_INTENT_TTL_MS = 5 * 60_000;

export interface MsspExtendIntent {
  nonce: string;
  grantId: string;
  slug: string;
  createdAt: number;
}

export interface EnclaveSessionContext {
  enclaveSlug: string;
  /** Human-readable customer name (e.g. "Globex Healthcare"). */
  enclaveDisplayName?: string;
  /** Compliance tags extracted from `regulated:*` enclave tags (e.g. ["HIPAA"]). */
  complianceTags?: string[];
  /** Audited pivot reason / description text. */
  reason?: string;
  /** Optional customer house rules shown in the Details panel when present. */
  houseRules?: string[];
  msspOrg?: string;
  grantId?: string;
  ticketRef?: string;
  roleGranted?: string;
  mfaMethod?: string;
  breakGlass: boolean;
  enteredAt?: string;
  expiresAt?: string;
  /** Server-minus-client clock offset in ms (`server_now - Date.now()`). */
  serverClockOffsetMs?: number;
  /** True when the session ended (timer, End session in another tab, or admin kill-switch). */
  ended?: boolean;
  endedReason?: 'expired' | 'revoked' | 'ended';
}

export interface ResetEnclaveStateOptions {
  /** Keep `nano:t:<keepSlug>:` sessionStorage entries; purge all others. */
  keepSlug?: string | null;
  /** When true, purge ALL `nano:t:*` sessionStorage entries regardless of `keepSlug`. */
  clearAllEnclaveSessionStorage?: boolean;
  /** Preserve the one-time `nano:mssp:extend_intent` CSRF nonce strictly when returning to `/`. */
  preserveExtendIntent?: boolean;
  /** Preserve the one-time `nano:mssp:end_intent` CSRF nonce strictly when returning to `/`. */
  preserveEndIntent?: boolean;
}

/**
 * Extracts normalized compliance badges from `regulated:*` enclave tags
 * (e.g. `["regulated:hipaa", "tier:enterprise"]` -> `["HIPAA"]`).
 */
export function extractComplianceTagsFromEnclaveTags(tags?: readonly string[] | null): string[] {
  if (!Array.isArray(tags) || tags.length === 0) return [];
  const out: string[] = [];
  for (const raw of tags) {
    if (typeof raw !== 'string') continue;
    const trimmed = raw.trim();
    const colon = trimmed.indexOf(':');
    if (colon <= 0) continue;
    if (trimmed.slice(0, colon).toLowerCase() !== 'regulated') continue;
    const badge = trimmed.slice(colon + 1).trim().toUpperCase();
    if (badge && badge.length <= 32 && !out.includes(badge)) {
      out.push(badge);
      if (out.length >= 8) break;
    }
  }
  return out;
}

type CleanupHook = () => void;
type SessionContextListener = (ctx: EnclaveSessionContext | null) => void;

const cleanupHooks = new Set<CleanupHook>();
const queryClientClearHooks = new Set<CleanupHook>();
const sseCloserHooks = new Set<CleanupHook>();
const sessionContextListeners = new Set<SessionContextListener>();

// Strictly memory-only; never persisted to localStorage.
let inMemoryPivotToken: string | null = null;
let activeSessionContext: EnclaveSessionContext | null = null;

/**
 * Validates an enclave slug identically to `nano-mssp/src/models.rs::validate_enclave_slug`.
 */
export function isValidEnclaveSlug(slug: string): boolean {
  if (!slug || slug.length < 2 || slug.length > 32) return false;
  if (!SLUG_RE.test(slug)) return false;
  if (slug.endsWith('-')) return false;
  if (slug.includes('--')) return false;
  if (RESERVED_ENCLAVE_SLUGS.has(slug)) return false;
  return true;
}

function readMetaBasePath(): string | null {
  if (typeof document === 'undefined' || typeof document.querySelector !== 'function') {
    return null;
  }
  const meta = document.querySelector('meta[name="nano-base-path"]');
  const raw = meta?.getAttribute('content')?.trim() ?? '';
  return raw.length > 0 ? raw : null;
}

function extractSlugFromPath(rawPath: string): string | null {
  const match = PATH_PREFIX_RE.exec(rawPath);
  if (!match) return null;
  const candidate = match[1];
  return isValidEnclaveSlug(candidate) ? candidate : null;
}

/**
 * Returns the active customer enclave slug when running under `/t/<slug>` (via
 * `<meta name="nano-base-path" content="/t/<slug>">` or `window.location.pathname`),
 * or `null` in single-tenant `/` mode.
 */
export function getEnclaveSlug(pathnameOverride?: string): string | null {
  if (pathnameOverride !== undefined) {
    return extractSlugFromPath(pathnameOverride);
  }

  const metaBase = readMetaBasePath();
  if (metaBase) {
    const fromMeta = extractSlugFromPath(metaBase);
    if (fromMeta) return fromMeta;
  }

  if (typeof window !== 'undefined' && window.location && typeof window.location.pathname === 'string') {
    return extractSlugFromPath(window.location.pathname);
  }

  return null;
}

/**
 * Returns `""` at `/` or `"/t/<slug>"` inside an isolated enclave.
 */
export function getEnclaveBasePath(pathnameOverride?: string): string {
  const slug = getEnclaveSlug(pathnameOverride);
  return slug ? `/t/${slug}` : '';
}

/** Decode percent-encoding up to `rounds` iterations (tolerating malformed `%`). */
export function decodePercentIteratively(raw: string, rounds = 2): string {
  let current = raw;
  for (let i = 0; i < rounds; i += 1) {
    let next = current;
    try {
      next = decodeURIComponent(current);
    } catch {
      // Malformed percent encoding: decode well-formed sequences selectively so
      // obfuscated `.%2e` or `%5c` cannot sneak past a stray `%`.
      next = current.replace(/%[0-9a-fA-F]{2}/g, (seq) => {
        try {
          return decodeURIComponent(seq);
        } catch {
          return seq;
        }
      });
    }
    if (next === current) break;
    current = next;
  }
  return current;
}

/** Returns true if `s` contains any ASCII control character (`0x00`–`0x1f`, `0x7f`). */
export function hasControlChar(s: string): boolean {
  for (let i = 0; i < s.length; i += 1) {
    const code = s.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) return true;
  }
  return false;
}

function hasForbiddenUrlCharacters(raw: string): boolean {
  if (!raw || raw.length > 2048) return true;
  // Reject unencoded control characters, whitespace, or backslashes anywhere in the raw URL.
  if (hasControlChar(raw) || /[\s\\]/.test(raw)) return true;
  // Reject percent-encoded control characters (e.g. CRLF %0d%0a) anywhere in the URL.
  if (hasControlChar(decodePercentIteratively(raw, 2))) return true;

  const pathOnly = raw.split(/[?#]/, 1)[0] ?? '';
  const pathCandidates = [pathOnly, decodePercentIteratively(pathOnly, 2)];
  for (const candidate of pathCandidates) {
    // Reject control chars, whitespace, backslashes, protocol-relative prefixes, and schemes in the path.
    if (hasControlChar(candidate) || /[\s\\]/.test(candidate)) return true;
    if (candidate.startsWith('//')) return true;
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(candidate)) return true;
    if (candidate.includes('://')) return true;
  }
  return false;
}

function hasPathTraversal(pathOnly: string): boolean {
  const candidates = [pathOnly, decodePercentIteratively(pathOnly, 2)];
  for (const candidate of candidates) {
    if (candidate.includes('\\')) return true;
    if (candidate.startsWith('//')) return true;
    const segments = candidate.split('/');
    for (const seg of segments) {
      const decodedSeg = decodePercentIteratively(seg, 2);
      if (
        seg === '..' ||
        decodedSeg === '..' ||
        decodedSeg.includes('/') ||
        decodedSeg.includes('\\')
      ) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Resolves a same-origin app/API path against the active `/t/<slug>` base path
 * without double-slashing or double-prefixing. Strictly rejects protocol-relative
 * (`//`), external (`https://`, `javascript:`), or traversal (`..`) URLs.
 */
export function resolveEnclaveUrl(path: string, pathnameOverride?: string): string {
  if (hasForbiddenUrlCharacters(path) || !path.startsWith('/')) {
    throw new Error(`Invalid enclave-relative URL: ${path}`);
  }
  const pathOnly = path.split(/[?#]/, 1)[0] ?? '';
  if (hasPathTraversal(pathOnly)) {
    throw new Error(`Path traversal rejected in enclave URL: ${path}`);
  }

  const base = getEnclaveBasePath(pathnameOverride);
  if (!base) {
    return path;
  }
  if (path === base || path.startsWith(`${base}/`) || path.startsWith(`${base}?`) || path.startsWith(`${base}#`)) {
    return path;
  }
  if (path === '/') {
    return `${base}/`;
  }
  return `${base}${path}`;
}

/**
 * Prefixes storage keys with `nano:t:<slug>:` inside `/t/<slug>`, leaving `/`
 * single-tenant keys untouched.
 */
export function enclaveStorageKey(key: string, slugOverride?: string | null): string {
  const slug = slugOverride !== undefined ? slugOverride : getEnclaveSlug();
  if (!slug || !isValidEnclaveSlug(slug)) return key;
  const prefix = `${STORAGE_PREFIX}${slug}:`;
  return key.startsWith(prefix) ? key : `${prefix}${key}`;
}

/**
 * Scopes `BroadcastChannel` names per enclave slug so concurrent `/t/tenant1`
 * and `/t/tenant2` tabs never share auth refresh or logout broadcasts.
 */
export function enclaveChannelName(base: string, slugOverride?: string | null): string {
  const slug = slugOverride !== undefined ? slugOverride : getEnclaveSlug();
  if (!slug || !isValidEnclaveSlug(slug)) return base;
  return `${base}:t:${slug}`;
}

/**
 * Scopes Web Lock names (`navigator.locks`) per enclave slug so concurrent
 * `/t/tenant1` and `/t/tenant2` tabs never contend on the same refresh lock.
 */
export function enclaveLockName(base: string, slugOverride?: string | null): string {
  const slug = slugOverride !== undefined ? slugOverride : getEnclaveSlug();
  if (!slug || !isValidEnclaveSlug(slug)) return base;
  return `${base}:t:${slug}`;
}

/** Register a module-level cache cleanup hook invoked on enclave boundary transitions. */
export function registerEnclaveCleanup(hook: CleanupHook): () => void {
  cleanupHooks.add(hook);
  return () => {
    cleanupHooks.delete(hook);
  };
}

/** Register a React Query client clear callback invoked on enclave boundary transitions. */
export function registerEnclaveQueryClient(clearFn: CleanupHook): () => void {
  queryClientClearHooks.add(clearFn);
  return () => {
    queryClientClearHooks.delete(clearFn);
  };
}

/** Register an active SSE / EventSource / streaming fetch closer invoked on enclave reset. */
export function registerEnclaveSseCloser(closeFn: CleanupHook): () => void {
  sseCloserHooks.add(closeFn);
  return () => {
    sseCloserHooks.delete(closeFn);
  };
}

/** Store a transient pivot JWT strictly in process memory (never localStorage). */
export function setInMemoryPivotToken(token: string | null): void {
  inMemoryPivotToken = token && token.trim().length > 0 ? token.trim() : null;
}

/** Read the transient in-memory pivot JWT, or null if absent. */
export function getInMemoryPivotToken(): string | null {
  return inMemoryPivotToken;
}

/** Persist non-secret banner metadata in `sessionStorage` under `nano:t:<slug>:mssp_banner`.
 * NEVER writes JWTs, refresh tokens, or raw telemetry to storage. */
export function persistEnclaveBannerContext(ctx: EnclaveSessionContext): void {
  if (!isValidEnclaveSlug(ctx.enclaveSlug)) return;
  if (typeof sessionStorage === 'undefined') return;
  const complianceTags = Array.isArray(ctx.complianceTags)
    ? ctx.complianceTags.filter((t): t is string => typeof t === 'string' && t.trim().length > 0).slice(0, 8)
    : [];
  const houseRules = Array.isArray(ctx.houseRules)
    ? ctx.houseRules.filter((r): r is string => typeof r === 'string' && r.trim().length > 0).slice(0, 12)
    : [];
  const safePayload: EnclaveSessionContext = {
    enclaveSlug: ctx.enclaveSlug,
    ...(ctx.enclaveDisplayName ? { enclaveDisplayName: ctx.enclaveDisplayName } : {}),
    ...(complianceTags.length > 0 ? { complianceTags } : {}),
    ...(ctx.reason ? { reason: ctx.reason } : {}),
    ...(houseRules.length > 0 ? { houseRules } : {}),
    ...(ctx.msspOrg ? { msspOrg: ctx.msspOrg } : {}),
    ...(ctx.grantId ? { grantId: ctx.grantId } : {}),
    ...(ctx.ticketRef ? { ticketRef: ctx.ticketRef } : {}),
    ...(ctx.roleGranted ? { roleGranted: ctx.roleGranted } : {}),
    ...(ctx.mfaMethod ? { mfaMethod: ctx.mfaMethod } : {}),
    breakGlass: Boolean(ctx.breakGlass),
    ...(ctx.enteredAt ? { enteredAt: ctx.enteredAt } : {}),
    ...(ctx.expiresAt ? { expiresAt: ctx.expiresAt } : {}),
    ...(typeof ctx.serverClockOffsetMs === 'number' && Number.isFinite(ctx.serverClockOffsetMs)
      ? { serverClockOffsetMs: ctx.serverClockOffsetMs }
      : {}),
  };
  try {
    sessionStorage.setItem(
      enclaveStorageKey(MSSP_BANNER_STORAGE_SUFFIX, ctx.enclaveSlug),
      JSON.stringify(safePayload),
    );
  } catch {
    // sessionStorage unavailable
  }
}

/** Load persisted non-secret banner metadata for the active (or specified) `/t/<slug>` enclave. */
export function loadEnclaveBannerContext(
  slugOverride?: string | null,
): EnclaveSessionContext | null {
  const slug = slugOverride !== undefined ? slugOverride : getEnclaveSlug();
  if (!slug || !isValidEnclaveSlug(slug) || typeof sessionStorage === 'undefined') {
    return null;
  }
  try {
    const raw = sessionStorage.getItem(enclaveStorageKey(MSSP_BANNER_STORAGE_SUFFIX, slug));
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<EnclaveSessionContext> | null;
    if (!parsed || typeof parsed !== 'object' || parsed.enclaveSlug !== slug) {
      return null;
    }
    const complianceTags = Array.isArray(parsed.complianceTags)
      ? parsed.complianceTags.filter((t): t is string => typeof t === 'string' && t.trim().length > 0)
      : [];
    const houseRules = Array.isArray(parsed.houseRules)
      ? parsed.houseRules.filter((r): r is string => typeof r === 'string' && r.trim().length > 0)
      : [];
    return {
      enclaveSlug: slug,
      ...(typeof parsed.enclaveDisplayName === 'string' && parsed.enclaveDisplayName.trim()
        ? { enclaveDisplayName: parsed.enclaveDisplayName }
        : {}),
      ...(complianceTags.length > 0 ? { complianceTags } : {}),
      ...(typeof parsed.reason === 'string' && parsed.reason.trim() ? { reason: parsed.reason } : {}),
      ...(houseRules.length > 0 ? { houseRules } : {}),
      ...(typeof parsed.msspOrg === 'string' ? { msspOrg: parsed.msspOrg } : {}),
      ...(typeof parsed.grantId === 'string' ? { grantId: parsed.grantId } : {}),
      ...(typeof parsed.ticketRef === 'string' ? { ticketRef: parsed.ticketRef } : {}),
      ...(typeof parsed.roleGranted === 'string' ? { roleGranted: parsed.roleGranted } : {}),
      ...(typeof parsed.mfaMethod === 'string' ? { mfaMethod: parsed.mfaMethod } : {}),
      breakGlass: Boolean(parsed.breakGlass),
      ...(typeof parsed.enteredAt === 'string' ? { enteredAt: parsed.enteredAt } : {}),
      ...(typeof parsed.expiresAt === 'string' ? { expiresAt: parsed.expiresAt } : {}),
      ...(typeof parsed.serverClockOffsetMs === 'number' && Number.isFinite(parsed.serverClockOffsetMs)
        ? { serverClockOffsetMs: parsed.serverClockOffsetMs }
        : {}),
    };
  } catch {
    return null;
  }
}

/** Remove persisted non-secret banner metadata for a slug. */
export function clearEnclaveBannerContext(slugOverride?: string | null): void {
  const slug = slugOverride !== undefined ? slugOverride : getEnclaveSlug();
  if (!slug || !isValidEnclaveSlug(slug) || typeof sessionStorage === 'undefined') {
    return;
  }
  try {
    sessionStorage.removeItem(enclaveStorageKey(MSSP_BANNER_STORAGE_SUFFIX, slug));
  } catch {
    // sessionStorage unavailable
  }
}

/** Store transient MSSP enclave session metadata in memory (for the pinned context banner). */
export function setEnclaveSessionContext(ctx: EnclaveSessionContext | null): void {
  activeSessionContext = ctx;
  for (const listener of sessionContextListeners) {
    try {
      listener(ctx);
    } catch {
      // ignore listener errors
    }
  }
}

export function getEnclaveSessionContext(): EnclaveSessionContext | null {
  if (activeSessionContext) return activeSessionContext;
  const persisted = loadEnclaveBannerContext();
  if (persisted) {
    activeSessionContext = persisted;
    return persisted;
  }
  return null;
}

export function subscribeEnclaveSessionContext(listener: SessionContextListener): () => void {
  sessionContextListeners.add(listener);
  return () => {
    sessionContextListeners.delete(listener);
  };
}

/**
 * Transitions the active in-memory MSSP session into the read-only Ended state,
 * closes any active enclave SSE streams so the page stops updating, and clears
 * persisted `mssp_banner` metadata so a reload does not show stale context.
 */
export function markEnclaveSessionEnded(
  endedReason: 'expired' | 'revoked' | 'ended' = 'ended',
): void {
  const current = activeSessionContext ?? loadEnclaveBannerContext();
  if (!current || current.ended) return;
  for (const closeSse of Array.from(sseCloserHooks)) {
    try {
      closeSse();
    } catch {
      // fail safe
    }
  }
  clearEnclaveBannerContext(current.enclaveSlug);
  setEnclaveSessionContext({
    ...current,
    ended: true,
    endedReason,
  });
}

/** Broadcasts a same-enclave session-ended notification to sibling `/t/<slug>` tabs. */
export function broadcastEnclaveSessionEnded(slug: string, grantId?: string): void {
  if (!isValidEnclaveSlug(slug) || typeof BroadcastChannel === 'undefined') return;
  try {
    const channel = new BroadcastChannel(enclaveChannelName(MSSP_SESSION_CHANNEL_BASE, slug));
    channel.postMessage({ type: 'mssp_session_ended', slug, grantId });
    channel.close();
  } catch {
    // BroadcastChannel unavailable
  }
}

/** Subscribes to same-enclave session-ended broadcasts from sibling `/t/<slug>` tabs. */
export function subscribeEnclaveSessionEnded(
  slug: string,
  onEnded: (grantId?: string) => void,
): () => void {
  if (!isValidEnclaveSlug(slug) || typeof BroadcastChannel === 'undefined') {
    return () => {};
  }
  try {
    const channel = new BroadcastChannel(enclaveChannelName(MSSP_SESSION_CHANNEL_BASE, slug));
    channel.onmessage = (event: MessageEvent) => {
      if (event.data?.type === 'mssp_session_ended' && event.data?.slug === slug) {
        onEnded(typeof event.data.grantId === 'string' ? event.data.grantId : undefined);
      }
    };
    return () => {
      try {
        channel.close();
      } catch {
        // ignore
      }
    };
  } catch {
    return () => {};
  }
}

function generateRandomNonce(): string {
  const bytes = new Uint8Array(16);
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i += 1) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Records a one-time same-tab CSRF intent before navigating back to `/?extend_grant=...`
 * so untrusted cross-origin links cannot trigger automatic grant extension/pivot mutations.
 */
export function saveMsspExtendIntent(grantId: string, slug: string): string {
  const nonce = generateRandomNonce();
  if (typeof sessionStorage !== 'undefined' && grantId && isValidEnclaveSlug(slug)) {
    const intent: MsspExtendIntent = {
      nonce,
      grantId,
      slug,
      createdAt: Date.now(),
    };
    try {
      sessionStorage.setItem(MSSP_EXTEND_INTENT_KEY, JSON.stringify(intent));
    } catch {
      // sessionStorage unavailable
    }
  }
  return nonce;
}

/**
 * Verifies and immediately consumes a one-time `nano:mssp:extend_intent` nonce.
 * Returns `true` strictly when `grantId`, `slug`, and `nonce` match a fresh (<5m) intent.
 */
export function consumeMsspExtendIntent(grantId: string, slug: string, nonce: string): boolean {
  return consumeNamedMsspIntent(MSSP_EXTEND_INTENT_KEY, grantId, slug, nonce);
}

/**
 * Records a one-time same-tab CSRF intent before navigating back to `/?end_grant=...`
 * so the Command Plane can also revoke the grant on the control plane side.
 */
export function saveMsspEndIntent(grantId: string, slug: string): string {
  const nonce = generateRandomNonce();
  if (typeof sessionStorage !== 'undefined' && grantId && isValidEnclaveSlug(slug)) {
    const intent: MsspExtendIntent = {
      nonce,
      grantId,
      slug,
      createdAt: Date.now(),
    };
    try {
      sessionStorage.setItem(MSSP_END_INTENT_KEY, JSON.stringify(intent));
    } catch {
      // sessionStorage unavailable
    }
  }
  return nonce;
}

/**
 * Verifies and immediately consumes a one-time `nano:mssp:end_intent` nonce.
 */
export function consumeMsspEndIntent(grantId: string, slug: string, nonce: string): boolean {
  return consumeNamedMsspIntent(MSSP_END_INTENT_KEY, grantId, slug, nonce);
}

function consumeNamedMsspIntent(
  storageKey: string,
  grantId: string,
  slug: string,
  nonce: string,
): boolean {
  if (typeof sessionStorage === 'undefined' || !grantId || !nonce || !isValidEnclaveSlug(slug)) {
    return false;
  }
  try {
    const raw = sessionStorage.getItem(storageKey);
    sessionStorage.removeItem(storageKey);
    if (!raw) return false;
    const parsed = JSON.parse(raw) as Partial<MsspExtendIntent> | null;
    if (!parsed || typeof parsed !== 'object') return false;
    if (parsed.grantId !== grantId || parsed.slug !== slug || parsed.nonce !== nonce) {
      return false;
    }
    if (
      typeof parsed.createdAt !== 'number' ||
      !Number.isFinite(parsed.createdAt) ||
      Date.now() - parsed.createdAt > EXTEND_INTENT_TTL_MS
    ) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

function purgeCrossEnclaveSessionStorage(options: ResetEnclaveStateOptions): void {
  if (typeof sessionStorage === 'undefined') return;
  try {
    const keepPrefix =
      !options.clearAllEnclaveSessionStorage &&
      options.keepSlug &&
      isValidEnclaveSlug(options.keepSlug)
        ? `${STORAGE_PREFIX}${options.keepSlug}:`
        : null;
    const allowExtendIntent = keepPrefix === null && options.preserveExtendIntent === true;
    const allowEndIntent = keepPrefix === null && options.preserveEndIntent === true;
    const keysToRemove: string[] = [];
    for (let i = 0; i < sessionStorage.length; i += 1) {
      const key = sessionStorage.key(i);
      if (!key) continue;
      if (keepPrefix && key.startsWith(keepPrefix)) continue;
      if (allowExtendIntent && key === MSSP_EXTEND_INTENT_KEY) continue;
      if (allowEndIntent && key === MSSP_END_INTENT_KEY) continue;
      keysToRemove.push(key);
    }
    for (const key of keysToRemove) {
      sessionStorage.removeItem(key);
    }
  } catch {
    // sessionStorage unavailable
  }
}

/**
 * Purges all registered client-side enclave state: module caches, SSE streams,
 * React Query caches, cross-enclave `sessionStorage` keys, and in-memory pivot
 * tokens/session metadata.
 */
export function resetEnclaveClientState(options: ResetEnclaveStateOptions = {}): void {
  inMemoryPivotToken = null;
  setEnclaveSessionContext(null);

  for (const closeSse of Array.from(sseCloserHooks)) {
    try {
      closeSse();
    } catch {
      // fail safe
    }
  }
  for (const clearQuery of Array.from(queryClientClearHooks)) {
    try {
      clearQuery();
    } catch {
      // fail safe
    }
  }
  for (const hook of Array.from(cleanupHooks)) {
    try {
      hook();
    } catch {
      // fail safe
    }
  }

  purgeCrossEnclaveSessionStorage(options);
}

/**
 * Validates that a cross-enclave navigation target is strictly `/` or
 * `/t/<valid-slug>(/...)` on the same origin (zero open-redirect risk).
 */
export function isValidCrossEnclaveTarget(targetPath: string): boolean {
  if (hasForbiddenUrlCharacters(targetPath) || !targetPath.startsWith('/')) {
    return false;
  }
  const pathOnly = targetPath.split(/[?#]/, 1)[0] ?? '';
  const decodedPath = decodePercentIteratively(pathOnly, 2);
  if (pathOnly.includes('@') || decodedPath.includes('@')) return false;
  if (hasPathTraversal(pathOnly)) return false;

  if (pathOnly === '/') return true;

  const match = /^\/t\/([^/]+)(?:\/(.*))?$/.exec(pathOnly);
  if (!match) return false;
  const slug = match[1] ?? '';
  return isValidEnclaveSlug(slug);
}

export interface ExchangeEnclavePivotParams {
  enclaveSlug: string;
  enclaveJwt: string;
  redirectUrl: string;
  sessionContext: EnclaveSessionContext;
  fetchImpl?: typeof fetch;
  assignImpl?: (url: string) => void;
}

/**
 * Complete an MSSP enclave pivot handoff without ever persisting the JWT in
 * `localStorage`, `sessionStorage`, or URL parameters:
 *
 * 1. Validates the enclave slug and same-origin `/t/<slug>/...` redirect target.
 * 2. Exchanges the one-time enclave JWT via `POST /t/<slug>/api/mssp-enclave/exchange`
 *    with `credentials: 'include'` so the enclave sets its `Path=/t/<slug>/api`
 *    HttpOnly session cookie.
 * 3. Persists ONLY non-secret banner context under `nano:t:<slug>:mssp_banner` in
 *    `sessionStorage`.
 * 4. Executes `navigateAcrossEnclaveBoundary(redirectUrl)` to wipe all other
 *    enclaves' state and hard-reload into `/t/<slug>/...`.
 */
export async function exchangeEnclavePivotAndNavigate(
  params: ExchangeEnclavePivotParams,
): Promise<void> {
  const { enclaveSlug, enclaveJwt, redirectUrl, sessionContext, fetchImpl, assignImpl } = params;
  if (!isValidEnclaveSlug(enclaveSlug)) {
    throw new Error(`Invalid target enclave slug: ${enclaveSlug}`);
  }
  if (!isValidCrossEnclaveTarget(redirectUrl)) {
    throw new Error(`Refusing cross-enclave navigation to untrusted target: ${redirectUrl}`);
  }
  const redirectSlug = extractSlugFromPath(redirectUrl);
  if (redirectSlug !== enclaveSlug) {
    throw new Error(
      `Pivot redirect target (${redirectUrl}) does not match enclave slug (${enclaveSlug})`,
    );
  }
  const token = enclaveJwt.trim();
  if (!token) {
    throw new Error('Missing enclave pivot token');
  }

  const doFetch = fetchImpl ?? globalThis.fetch.bind(globalThis);
  const exchangeUrl = `/t/${enclaveSlug}/api/mssp-enclave/exchange`;
  const resp = await doFetch(exchangeUrl, {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token }),
  });
  if (!resp.ok) {
    let detail = `Enclave session exchange failed (HTTP ${resp.status})`;
    try {
      const body = (await resp.json()) as { message?: string; error?: string };
      if (typeof body?.message === 'string' && body.message.trim()) {
        detail = body.message;
      } else if (typeof body?.error === 'string' && body.error.trim()) {
        detail = body.error;
      }
    } catch {
      // non-JSON error body
    }
    throw new Error(detail);
  }

  // Persist strictly non-secret banner metadata for the destination slug so
  // `EnclaveContextBanner` hydrates immediately after the hard reload.
  persistEnclaveBannerContext({
    ...sessionContext,
    enclaveSlug,
  });

  // `navigateAcrossEnclaveBoundary` keeps `nano:t:<enclaveSlug>:*` (preserving
  // `mssp_banner`) while purging all other slugs, caches, SSE listeners, and
  // the transient in-memory pivot token before hard-reloading.
  navigateAcrossEnclaveBoundary(redirectUrl, assignImpl);
}

/**
 * Crosses a tenant boundary (`/ -> /t/<slug>`, `/t/a -> /t/b`, or `/t/a -> /`):
 * 1. Validates same-origin target strictly (zero open-redirect).
 * 2. Runs `resetEnclaveClientState()` to clear all caches, SSE streams, query
 *    caches, cross-tenant sessionStorage, and in-memory pivot tokens.
 * 3. Forces a hard document reload via `window.location.assign` — NEVER SPA
 *    `history.pushState` across tenants.
 */
export function navigateAcrossEnclaveBoundary(
  targetPath: string,
  assignImpl?: (url: string) => void,
  options: { preserveExtendIntent?: boolean; preserveEndIntent?: boolean } = {},
): void {
  if (!isValidCrossEnclaveTarget(targetPath)) {
    throw new Error(`Refusing cross-enclave navigation to untrusted target: ${targetPath}`);
  }

  const nextSlug = extractSlugFromPath(targetPath);
  resetEnclaveClientState({
    keepSlug: nextSlug,
    clearAllEnclaveSessionStorage: nextSlug === null,
    preserveExtendIntent: nextSlug === null && options.preserveExtendIntent === true,
    preserveEndIntent: nextSlug === null && options.preserveEndIntent === true,
  });

  if (assignImpl) {
    assignImpl(targetPath);
    return;
  }

  if (typeof window !== 'undefined' && window.location && typeof window.location.assign === 'function') {
    window.location.assign(targetPath);
  }
}

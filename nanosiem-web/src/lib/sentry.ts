// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Zero-new-dependency opt-in Sentry Envelope v7 frontend reporter (NAN-6097).
 *
 * Activated ONLY when `import.meta.env.VITE_SENTRY_DSN` is non-empty (or an
 * explicit `dsn` is passed to `initSentry` in tests). When unset, every API
 * is a strict zero-overhead no-op: no event listeners, no timers, no fetch calls.
 */

import { setErrorReporter } from './error-tracking/reporter';

export const SENTRY_CLIENT_NAME = 'nanosiem-web/2.0';
export const STORAGE_ENGINE_TAG = 'nanostore';
export const DEFAULT_RATE_LIMIT_PER_MIN = 20;
export const DEFAULT_DEDUP_WINDOW_MS = 60_000;
export const MAX_DEDUP_ENTRIES = 256;
export const REDACTED = '[REDACTED]';

export interface ParsedSentryDsn {
  scheme: 'http' | 'https';
  publicKey: string;
  host: string;
  pathPrefix: string;
  projectId: string;
  envelopeUrl: string;
  authHeader: string;
  publicDsn: string;
}

export interface SentryInitOptions {
  dsn?: string;
  environment?: string;
  release?: string;
  service?: string;
  rateLimitPerMin?: number;
  dedupWindowMs?: number;
  fetchImpl?: typeof fetch;
  now?: () => number;
}

export interface SentryHandle {
  enabled: boolean;
  dispose: () => void;
}

interface ActiveSentryState {
  dsn: ParsedSentryDsn;
  service: string;
  environment: string;
  release: string;
  limiter: FrontendRateLimiter;
  fetchImpl: typeof fetch;
  now: () => number;
  dispose: () => void;
}

const SENSITIVE_KEY_EXACT = new Set([
  'authorization',
  'cookie',
  'set-cookie',
  'x-nano-ingest-token',
  'x-nano-internal-token',
  'x-api-key',
  'jwt_secret',
  'postgres_password',
  'nanosiem_encryption_key',
  'sentry_dsn',
  'vite_sentry_dsn',
  'password',
  'passwd',
  'secret',
  'token',
  'api_key',
  'apikey',
  'api_secret',
  'access_token',
  'refresh_token',
  'client_secret',
  'private_key',
  'secret_key',
]);

const SENSITIVE_KEY_SUFFIXES = [
  '_secret',
  '_password',
  '_passwd',
  '_token',
  '_tokens',
  '_api_key',
  '_apikey',
  '_encryption_key',
  '_private_key',
  '_dsn',
];

let activeState: ActiveSentryState | null = null;

function readImportMetaEnv(key: string): string | undefined {
  try {
    const env = (import.meta as unknown as { env?: Record<string, unknown> }).env;
    const raw = env?.[key];
    if (typeof raw !== 'string') return undefined;
    const trimmed = raw.trim();
    return trimmed.length > 0 ? trimmed : undefined;
  } catch {
    return undefined;
  }
}

function defaultRelease(): string {
  const fromEnv = readImportMetaEnv('VITE_SENTRY_RELEASE');
  if (fromEnv) return fromEnv;
  if (typeof __APP_VERSION__ === 'string' && __APP_VERSION__.trim().length > 0) {
    return __APP_VERSION__.trim();
  }
  return '2.0.0';
}

function defaultEnvironment(): string {
  return (
    readImportMetaEnv('VITE_SENTRY_ENVIRONMENT') ??
    readImportMetaEnv('MODE') ??
    'development'
  );
}

/**
 * Parse a Sentry DSN (`https://<public_key>@<host>[:port][/<prefix>]/<project_id>`)
 * into its canonical Envelope v7 endpoint and `X-Sentry-Auth` header.
 */
export function parseSentryDsn(raw: string | undefined | null): ParsedSentryDsn | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed || /[\s\x00-\x1f\x7f]/.test(trimmed)) return null;

  const schemeSep = trimmed.indexOf('://');
  if (schemeSep <= 0) return null;

  const schemeLower = trimmed.slice(0, schemeSep).toLowerCase();
  if (schemeLower !== 'https' && schemeLower !== 'http') return null;

  const afterScheme = trimmed.slice(schemeSep + 3).split(/[?#]/, 1)[0] ?? '';
  const firstSlash = afterScheme.indexOf('/');
  if (firstSlash <= 0) return null;

  const authority = afterScheme.slice(0, firstSlash);
  const pathPart = afterScheme.slice(firstSlash + 1);

  const atIdx = authority.lastIndexOf('@');
  if (atIdx <= 0) return null;

  const userinfo = authority.slice(0, atIdx);
  const host = authority.slice(atIdx + 1);
  if (!host) return null;

  const colonIdx = userinfo.indexOf(':');
  const publicKey = colonIdx >= 0 ? userinfo.slice(0, colonIdx) : userinfo;
  if (!publicKey) return null;

  const segments = pathPart.split('/').filter((seg) => seg.length > 0);
  if (segments.length === 0) return null;

  const projectId = segments[segments.length - 1] ?? '';
  if (!/^\d+$/.test(projectId)) return null;

  const prefixSegments = segments.slice(0, -1);
  const pathPrefix = prefixSegments.length > 0 ? `/${prefixSegments.join('/')}` : '';
  const envelopeUrl = `${schemeLower}://${host}${pathPrefix}/api/${projectId}/envelope/`;
  const authHeader = `Sentry sentry_version=7, sentry_client=${SENTRY_CLIENT_NAME}, sentry_key=${publicKey}`;
  const publicDsn = `${schemeLower}://${publicKey}@${host}${pathPrefix}/${projectId}`;

  return {
    scheme: schemeLower,
    publicKey,
    host,
    pathPrefix,
    projectId,
    envelopeUrl,
    authHeader,
    publicDsn,
  };
}

/**
 * Scrub Bearer tokens, cookies, API keys, passwords, and URL credentials from text.
 */
export function scrubSensitiveText(input: string): string {
  if (!input) return '';
  return input
    .replace(
      /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
      REDACTED,
    )
    .replace(/([A-Za-z][A-Za-z0-9+.-]{1,20}):\/\/([^\s/@"'<>]+)@/g, `$1://${REDACTED}@`)
    .replace(/\b(set-cookie|cookie)\s*:\s*[^\r\n]+/gi, `$1: ${REDACTED}`)
    .replace(
      /\b(authorization)\s*:\s*(?:(?:bearer|basic|token|splunk|digest)\s+)?[^\s\r\n,;"'}]+/gi,
      `$1: ${REDACTED}`,
    )
    .replace(
      /\b(x-nano-ingest-token|x-nano-internal-token|x-api-key)\s*:\s*[^\s\r\n,;"'}]+/gi,
      `$1: ${REDACTED}`,
    )
    .replace(/\bbearer\s+[A-Za-z0-9._~+/=-]{6,}/gi, `Bearer ${REDACTED}`)
    .replace(/\bbasic\s+[A-Za-z0-9._~+/=-]{6,}/gi, `Basic ${REDACTED}`)
    .replace(/\bsplunk\s+[A-Za-z0-9._~+/=-]{6,}/gi, `Splunk ${REDACTED}`)
    .replace(/\bsk-ant-[A-Za-z0-9._-]{6,}/g, REDACTED)
    .replace(/\bsk-[A-Za-z0-9._-]{8,}/g, REDACTED)
    .replace(/\b(?:nal|nit|nsk|nano)_[A-Za-z0-9._-]{4,}/g, REDACTED)
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, REDACTED)
    .replace(
      /\b([a-z0-9_]*(?:secret|password|passwd|tokens?|api_key|apikey|encryption_key|private_key|dsn))\s*([=:])\s*("[^"]*"|'[^']*'|[^\s&;,}\]\r\n]+)/gi,
      `$1$2${REDACTED}`,
    )
    .replace(
      /([?&](?:token|access_token|api_key|apikey|key|secret|password|passwd|auth|sig|signature|cookie)=)[^&\s#"'<>]+/gi,
      `$1${REDACTED}`,
    );
}

function isSensitiveKey(key: string): boolean {
  const lower = key.trim().toLowerCase();
  if (SENSITIVE_KEY_EXACT.has(lower)) return true;
  return SENSITIVE_KEY_SUFFIXES.some((suffix) => lower.endsWith(suffix));
}

export function scrubUnknown(
  value: unknown,
  depth = 0,
  seen = new WeakSet<object>(),
): unknown {
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') return scrubSensitiveText(value);
  if (typeof value === 'number' || typeof value === 'boolean') return value;
  if (depth >= 8) return '[TRUNCATED]';

  if (Array.isArray(value)) {
    if (seen.has(value)) return '[CIRCULAR]';
    seen.add(value);
    return value.slice(0, 64).map((item) => scrubUnknown(item, depth + 1, seen));
  }

  if (typeof value === 'object') {
    if (seen.has(value)) return '[CIRCULAR]';
    seen.add(value);
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (isSensitiveKey(k)) {
        out[k] = typeof v === 'object' && v !== null ? scrubUnknown(v, depth + 1, seen) : REDACTED;
      } else {
        out[k] = scrubUnknown(v, depth + 1, seen);
      }
    }
    return out;
  }

  return scrubSensitiveText(String(value));
}

export type RateLimitOutcome = 'allow' | 'deduplicated' | 'rate_limited';

export class FrontendRateLimiter {
  private readonly capacity: number;
  private readonly refillPerMs: number;
  private readonly dedupWindowMs: number;
  private tokens: number;
  private lastRefillMs: number;
  private readonly seen = new Map<string, number>();

  constructor(
    rateLimitPerMin = DEFAULT_RATE_LIMIT_PER_MIN,
    dedupWindowMs = DEFAULT_DEDUP_WINDOW_MS,
    nowMs = Date.now(),
  ) {
    this.capacity = Math.max(1, rateLimitPerMin);
    this.tokens = this.capacity;
    this.refillPerMs = this.capacity / 60_000;
    this.dedupWindowMs = Math.max(0, dedupWindowMs);
    this.lastRefillMs = nowMs;
  }

  checkAndRecord(fingerprint: string, nowMs: number): RateLimitOutcome {
    const prev = this.seen.get(fingerprint);
    if (prev !== undefined && nowMs - prev < this.dedupWindowMs) {
      return 'deduplicated';
    }

    const elapsed = Math.max(0, nowMs - this.lastRefillMs);
    if (elapsed > 0) {
      this.tokens = Math.min(this.capacity, this.tokens + elapsed * this.refillPerMs);
      this.lastRefillMs = nowMs;
    }

    if (this.tokens < 1) {
      return 'rate_limited';
    }
    this.tokens -= 1;

    if (this.seen.size >= MAX_DEDUP_ENTRIES) {
      for (const [k, ts] of this.seen.entries()) {
        if (nowMs - ts >= this.dedupWindowMs) {
          this.seen.delete(k);
        }
      }
      if (this.seen.size >= MAX_DEDUP_ENTRIES) {
        const oldestKey = this.seen.keys().next().value;
        if (oldestKey !== undefined) {
          this.seen.delete(oldestKey);
        }
      }
    }
    this.seen.set(fingerprint, nowMs);
    return 'allow';
  }
}

function generateEventId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID().replace(/-/g, '');
  }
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

function normalizeError(input: unknown): {
  type: string;
  message: string;
  stack?: string;
} {
  if (input instanceof Error) {
    return {
      type: input.name || 'Error',
      message: input.message || 'Unknown error',
      stack: input.stack,
    };
  }
  if (typeof input === 'string') {
    return { type: 'Error', message: input };
  }
  if (typeof input === 'object' && input !== null) {
    const record = input as Record<string, unknown>;
    const msg =
      typeof record.message === 'string'
        ? record.message
        : (() => {
            try {
              return JSON.stringify(scrubUnknown(record));
            } catch {
              return String(input);
            }
          })();
    const type = typeof record.name === 'string' ? record.name : 'Error';
    const stack = typeof record.stack === 'string' ? record.stack : undefined;
    return { type, message: msg, stack };
  }
  return { type: 'Error', message: String(input) };
}

function parseStackFrames(stack: string | undefined): Array<Record<string, unknown>> {
  if (!stack) return [];
  const frames: Array<Record<string, unknown>> = [];
  const lines = stack.split('\n').slice(0, 40);
  for (const rawLine of lines) {
    const line = scrubSensitiveText(rawLine.trim());
    if (!line) continue;
    // Chrome/V8: "at fn (https://host/file.js:10:20)" or "at https://host/file.js:10:20"
    const v8Match = /^at\s+(?:(.+?)\s+\()?(.+?):(\d+):(\d+)\)?$/.exec(line);
    if (v8Match) {
      frames.push({
        function: v8Match[1] || '<anonymous>',
        filename: v8Match[2],
        lineno: Number(v8Match[3]),
        colno: Number(v8Match[4]),
      });
      continue;
    }
    // Firefox/Safari: "fn@https://host/file.js:10:20"
    const ffMatch = /^([^@]*)@(.+?):(\d+):(\d+)$/.exec(line);
    if (ffMatch) {
      frames.push({
        function: ffMatch[1] || '<anonymous>',
        filename: ffMatch[2],
        lineno: Number(ffMatch[3]),
        colno: Number(ffMatch[4]),
      });
    }
  }
  return frames.reverse();
}

export function buildSentryEnvelope(params: {
  dsn: ParsedSentryDsn;
  service: string;
  environment: string;
  release: string;
  error: unknown;
  context?: Record<string, unknown>;
  url?: string;
  eventId?: string;
  nowMs?: number;
}): { eventId: string; fingerprint: string; body: string } {
  const nowMs = params.nowMs ?? Date.now();
  const eventId = params.eventId ?? generateEventId();
  const normalized = normalizeError(params.error);

  const scrubbedType = scrubSensitiveText(normalized.type).slice(0, 128);
  const scrubbedMessage = scrubSensitiveText(normalized.message).slice(0, 4096);
  const frames = parseStackFrames(normalized.stack);
  const topFrame = frames.length > 0 ? frames[frames.length - 1] : undefined;
  const fingerprint = `${scrubbedType}::${scrubbedMessage.split('\n', 1)[0].slice(0, 160)}::${String(topFrame?.filename ?? '')}:${String(topFrame?.lineno ?? '')}`;

  const scrubbedUrl = params.url ? scrubSensitiveText(params.url) : undefined;
  const scrubbedExtra = params.context
    ? (scrubUnknown(params.context) as Record<string, unknown>)
    : undefined;

  const eventPayload: Record<string, unknown> = {
    event_id: eventId,
    timestamp: nowMs / 1000,
    platform: 'javascript',
    level: 'error',
    release: params.release,
    environment: params.environment,
    sdk: { name: 'nanosiem.web', version: '2.0' },
    tags: {
      service: params.service,
      environment: params.environment,
      release: params.release,
      storage_engine: STORAGE_ENGINE_TAG,
    },
    fingerprint: [params.service, scrubbedType, fingerprint],
    exception: {
      values: [
        {
          type: scrubbedType,
          value: scrubbedMessage,
          ...(frames.length > 0 ? { stacktrace: { frames } } : {}),
        },
      ],
    },
    ...(scrubbedUrl ? { request: { url: scrubbedUrl } } : {}),
    ...(scrubbedExtra ? { extra: scrubbedExtra } : {}),
  };

  const payloadJson = JSON.stringify(eventPayload);
  const payloadByteLen = new TextEncoder().encode(payloadJson).byteLength;

  const envelopeHeader = JSON.stringify({
    event_id: eventId,
    sent_at: new Date(nowMs).toISOString(),
    dsn: params.dsn.publicDsn,
    sdk: { name: 'nanosiem.web', version: '2.0' },
  });
  const itemHeader = JSON.stringify({
    type: 'event',
    length: payloadByteLen,
    content_type: 'application/json',
  });

  return {
    eventId,
    fingerprint,
    body: `${envelopeHeader}\n${itemHeader}\n${payloadJson}\n`,
  };
}

/**
 * Capture an exception from frontend code or React ErrorBoundary.
 * Returns `true` when an envelope POST was dispatched, `false` when disabled,
 * deduplicated, or rate-limited.
 */
export function captureFrontendException(
  error: unknown,
  context?: Record<string, unknown>,
): boolean {
  const state = activeState;
  if (!state) return false;

  const nowMs = state.now();
  const currentUrl =
    typeof window !== 'undefined' && window.location ? window.location.href : undefined;

  const built = buildSentryEnvelope({
    dsn: state.dsn,
    service: state.service,
    environment: state.environment,
    release: state.release,
    error,
    context,
    url: currentUrl,
    nowMs,
  });

  const decision = state.limiter.checkAndRecord(built.fingerprint, nowMs);
  if (decision !== 'allow') {
    return false;
  }

  try {
    const targetUrl = `${state.dsn.envelopeUrl}?sentry_version=7&sentry_key=${encodeURIComponent(state.dsn.publicKey)}`;
    const req = state.fetchImpl(targetUrl, {
      method: 'POST',
      keepalive: true,
      headers: {
        'Content-Type': 'application/x-sentry-envelope',
        'X-Sentry-Auth': state.dsn.authHeader,
      },
      body: built.body,
    });
    if (req && typeof req.catch === 'function') {
      req.catch(() => {
        // Best-effort telemetry must never trigger secondary unhandled rejections.
      });
    }
    return true;
  } catch {
    return false;
  }
}

/**
 * Initialize opt-in zero-dependency Sentry Envelope v7 reporting for the SPA.
 *
 * Strictly a no-op unless `VITE_SENTRY_DSN` (or `options.dsn`) is a valid DSN.
 */
export function initSentry(options: SentryInitOptions = {}): SentryHandle {
  const rawDsn = options.dsn ?? readImportMetaEnv('VITE_SENTRY_DSN');
  const parsed = parseSentryDsn(rawDsn);
  if (!parsed) {
    return { enabled: false, dispose: () => {} };
  }

  if (activeState) {
    activeState.dispose();
  }

  const nowFn = options.now ?? (() => Date.now());
  const fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const limiter = new FrontendRateLimiter(
    options.rateLimitPerMin ?? DEFAULT_RATE_LIMIT_PER_MIN,
    options.dedupWindowMs ?? DEFAULT_DEDUP_WINDOW_MS,
    nowFn(),
  );

  const onWindowError = (event: ErrorEvent): void => {
    const err = event.error ?? new Error(event.message || 'Uncaught window error');
    captureFrontendException(err, {
      mechanism: 'window.onerror',
      filename: event.filename,
      lineno: event.lineno,
      colno: event.colno,
    });
  };

  const onUnhandledRejection = (event: PromiseRejectionEvent): void => {
    captureFrontendException(event.reason ?? new Error('Unhandled promise rejection'), {
      mechanism: 'window.unhandledrejection',
    });
  };

  const hasWindow =
    typeof window !== 'undefined' && typeof window.addEventListener === 'function';
  if (hasWindow) {
    window.addEventListener('error', onWindowError);
    window.addEventListener('unhandledrejection', onUnhandledRejection);
  }

  // Wire RouteErrorBoundary reporter seam when NAN-5798's VITE_NANO_SENTRY_DSN is not active.
  const bridgedRouteBoundary = !readImportMetaEnv('VITE_NANO_SENTRY_DSN');
  if (bridgedRouteBoundary) {
    setErrorReporter({
      captureBoundary(error: unknown, componentStack: string): void {
        captureFrontendException(error, {
          mechanism: 'react.error_boundary',
          boundary: 'route',
          componentStack,
        });
      },
    });
  }

  let disposed = false;
  const dispose = (): void => {
    if (disposed) return;
    disposed = true;
    if (hasWindow) {
      window.removeEventListener('error', onWindowError);
      window.removeEventListener('unhandledrejection', onUnhandledRejection);
    }
    if (bridgedRouteBoundary) {
      setErrorReporter(null);
    }
    if (activeState?.dispose === dispose) {
      activeState = null;
    }
  };

  activeState = {
    dsn: parsed,
    service: options.service ?? 'nanosiem-web',
    environment: options.environment ?? defaultEnvironment(),
    release: options.release ?? defaultRelease(),
    limiter,
    fetchImpl,
    now: nowFn,
    dispose,
  };

  return { enabled: true, dispose };
}

export function isSentryEnabled(): boolean {
  return activeState !== null;
}

export function resetSentryForTests(): void {
  if (activeState) {
    activeState.dispose();
  }
  activeState = null;
}

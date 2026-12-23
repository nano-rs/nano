import type { CloudflareWorkerEnv } from "./types.js";

const SENTRY_CLIENT_NAME = "nano-cf-mssp-edge/2.7";
const SENTRY_HTTP_TIMEOUT_MS = 3_000;
const MAX_SENTRY_TEXT_CHARS = 2_048;

export interface ParsedWorkerSentryDsn {
  publicKey: string;
  envelopeUrl: string;
  authHeader: string;
  publicDsn: string;
}

export interface ResolvedHostedSentryEnv {
  dsn: string;
  environment: string;
  release?: string;
  cellId?: string;
}

/**
 * Parses a standard Sentry DSN (`https://<public_key>[:secret]@<host>[:port][/<prefix>]/<project_id>`)
 * into its Envelope v7 endpoint URL and `X-Sentry-Auth` header.
 */
export function parseSentryDsn(raw: string | undefined | null): ParsedWorkerSentryDsn | null {
  const trimmed = raw?.trim() ?? "";
  if (!trimmed || /[\s\r\n\0]/.test(trimmed)) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return null;
  const publicKey = parsed.username.trim();
  if (!publicKey) return null;
  const host = parsed.host.trim();
  if (!host) return null;

  const segments = parsed.pathname.split("/").filter(Boolean);
  if (segments.length === 0) return null;
  const projectId = segments.pop()!;
  if (!/^[0-9]+$/.test(projectId)) return null;
  const prefix = segments.length > 0 ? `/${segments.join("/")}` : "";
  const secretKey = parsed.password.trim();
  const envelopeUrl = `${parsed.protocol}//${host}${prefix}/api/${projectId}/envelope/`;
  const authHeader = secretKey
    ? `Sentry sentry_version=7, sentry_client=${SENTRY_CLIENT_NAME}, sentry_key=${publicKey}, sentry_secret=${secretKey}`
    : `Sentry sentry_version=7, sentry_client=${SENTRY_CLIENT_NAME}, sentry_key=${publicKey}`;
  const publicDsn = `${parsed.protocol}//${publicKey}@${host}${prefix}/${projectId}`;
  return { publicKey, envelopeUrl, authHeader, publicDsn };
}

/**
 * Resolves hosted Sentry forwarding config from Worker secrets/vars.
 *
 * Security & data-residency guardrails:
 * - `SENTRY_DSN` comes ONLY from Cloudflare Worker secrets (never persisted in DO SQLite).
 * - Fails CLOSED on restricted data-residency jurisdictions (`eu`, `fedramp`) unless
 *   `SENTRY_ALLOW_RESTRICTED_JURISDICTION="true"` is explicitly opted in (e.g. with an EU DSN).
 */
export function resolveHostedSentryEnv(
  env: Pick<
    CloudflareWorkerEnv,
    | "CELL_ID"
    | "DO_JURISDICTION"
    | "SENTRY_DSN"
    | "SENTRY_ENVIRONMENT"
    | "SENTRY_RELEASE"
    | "SENTRY_ALLOW_RESTRICTED_JURISDICTION"
  >,
): ResolvedHostedSentryEnv | null {
  const rawDsn = env.SENTRY_DSN?.trim() ?? "";
  if (!rawDsn || !parseSentryDsn(rawDsn)) return null;

  const jurisdiction = env.DO_JURISDICTION?.trim().toLowerCase() ?? "";
  const isRestrictedJurisdiction = Boolean(jurisdiction && jurisdiction !== "default");
  const allowRestricted = env.SENTRY_ALLOW_RESTRICTED_JURISDICTION?.trim().toLowerCase() === "true";
  if (isRestrictedJurisdiction && !allowRestricted) {
    return null;
  }

  const cellId = env.CELL_ID?.trim() || undefined;
  const environment =
    env.SENTRY_ENVIRONMENT?.trim() || (cellId ? `hosted-${cellId}` : "hosted");
  const release = env.SENTRY_RELEASE?.trim() || undefined;
  return {
    dsn: rawDsn,
    environment,
    ...(release ? { release } : {}),
    ...(cellId ? { cellId } : {}),
  };
}

/** Scrubs tokens, JWTs, URL credentials, PEM blocks, and secret headers before dispatching to Sentry. */
export function scrubWorkerSentryText(input: string): string {
  const scrubbed = input
    .replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g, "[REDACTED]")
    .replace(
      /\b(authorization|proxy-authorization|cf-access-client-secret|x-nano-internal-secret|x-amz-server-side-encryption-customer-key|cookie)\s*[:=]\s*[^\s,;]+/gi,
      "$1=[REDACTED]",
    )
    .replace(/\b(Bearer|Splunk)\s+[A-Za-z0-9._~+/=-]{8,}/gi, "$1 [REDACTED]")
    .replace(/\bnit_[A-Za-z0-9_-]{8,}\b/g, "nit_[REDACTED]")
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\b/g, "[REDACTED_JWT]")
    .replace(/(https?:\/\/|postgres(?:ql)?:\/\/)([^:@\s/]+):([^@\s/]+)@/gi, "$1$2:[REDACTED]@");
  return scrubbed.length > MAX_SENTRY_TEXT_CHARS
    ? `${scrubbed.slice(0, MAX_SENTRY_TEXT_CHARS)}...[truncated]`
    : scrubbed;
}

/**
 * Non-blocking zero-dependency Sentry Envelope v7 exception reporter for uncaught Edge Worker 5xxs.
 * Never throws and never sends request bodies, query params, or auth headers.
 */
export async function captureWorkerExceptionToSentry(
  env: Pick<
    CloudflareWorkerEnv,
    | "CELL_ID"
    | "DO_JURISDICTION"
    | "SENTRY_DSN"
    | "SENTRY_ENVIRONMENT"
    | "SENTRY_RELEASE"
    | "SENTRY_ALLOW_RESTRICTED_JURISDICTION"
  >,
  err: unknown,
  context: {
    operation: "fetch" | "scheduled";
    method?: string;
    routePrefix?: string;
  },
  fetchFn: typeof fetch = fetch,
): Promise<boolean> {
  const resolved = resolveHostedSentryEnv(env);
  if (!resolved) return false;
  const parsed = parseSentryDsn(resolved.dsn);
  if (!parsed) return false;

  const eventId = crypto.randomUUID().replace(/-/g, "");
  const sentAt = new Date().toISOString();
  const errName = err instanceof Error && err.name ? err.name : "WorkerUnhandledError";
  const rawMsg = err instanceof Error ? err.message : String(err);
  const message = scrubWorkerSentryText(rawMsg || errName);
  const stack = err instanceof Error && err.stack ? scrubWorkerSentryText(err.stack) : undefined;

  const tags: Record<string, string> = {
    service: "nano-cf-mssp-edge",
    deployment_model: "hosted",
    operation: context.operation,
  };
  if (resolved.cellId) tags.cell_id = resolved.cellId;
  if (context.method) tags.http_method = context.method;
  if (context.routePrefix) tags.route_prefix = context.routePrefix;

  const payload: Record<string, unknown> = {
    event_id: eventId,
    timestamp: Date.now() / 1000,
    platform: "javascript",
    level: "error",
    logger: "nano-cf-mssp-edge",
    environment: resolved.environment,
    ...(resolved.release ? { release: resolved.release } : {}),
    ...(resolved.cellId ? { server_name: `edge-${resolved.cellId}` } : {}),
    sdk: { name: "nano-cf-mssp-edge", version: "2.7" },
    tags,
    message: { formatted: message },
    exception: {
      values: [
        {
          type: errName,
          value: message,
          mechanism: { type: "generic", handled: false },
        },
      ],
    },
    ...(stack ? { extra: { stack } } : {}),
  };

  const envelopeHeader = JSON.stringify({
    event_id: eventId,
    sent_at: sentAt,
    dsn: parsed.publicDsn,
  });
  const itemHeader = JSON.stringify({ type: "event", content_type: "application/json" });
  const body = `${envelopeHeader}\n${itemHeader}\n${JSON.stringify(payload)}\n`;

  try {
    const resp = await fetchFn(parsed.envelopeUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-sentry-envelope",
        "X-Sentry-Auth": parsed.authHeader,
      },
      body,
      signal: AbortSignal.timeout(SENTRY_HTTP_TIMEOUT_MS),
    });
    return resp.ok;
  } catch {
    return false;
  }
}

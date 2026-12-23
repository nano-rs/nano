import { scrubWorkerSentryText } from "./sentry.js";
import type { CloudflareWorkerEnv } from "./types.js";

const OPS_INGEST_TIMEOUT_MS = 4_000;
const OPS_SLACK_TIMEOUT_MS = 4_000;
const OPS_SOURCE_TYPE = "ops_cf_mssp_edge";
const IP_LITERAL_RE = /^(\d{1,3}(\.\d{1,3}){3}|\[.*\])$/;
const TOKEN_SHAPE_RE = /^[\x21-\x7e]{16,4096}$/;

export interface ResolvedOpsTelemetryConfig {
  ingestUrl: string;
  token: string;
  relaySecret?: string;
  cellId: string;
  environment: string;
}

export interface EdgeOpsEvent {
  event_type: string;
  severity: "info" | "warn" | "error" | "critical";
  message: string;
  enclave_id?: string;
  enclave_slug?: string;
  details?: Record<string, unknown>;
}

/**
 * Resolves Kestrel/ops SIEM telemetry shipping configuration from Cloudflare Worker env/secrets.
 *
 * Security & privacy guardrails:
 * - Strictly opt-in & fail-closed: requires valid `https://` DNS hostname (no IP literal,
 *   no userinfo, no query/fragment) AND a bearer token >= 16 printable ASCII chars.
 * - Fails closed on restricted data-residency jurisdictions (`eu`, `fedramp`) unless
 *   `OPS_TELEMETRY_ALLOW_RESTRICTED_JURISDICTION="true"` is explicitly opted in.
 * - Callers MUST emit ONLY platform operational/health/security-boundary metadata — NEVER
 *   customer SIEM log payloads, query strings, user PII, or secrets.
 */
export function resolveOpsTelemetryConfig(
  env: Pick<
    CloudflareWorkerEnv,
    | "CELL_ID"
    | "DO_JURISDICTION"
    | "SENTRY_ENVIRONMENT"
    | "OPS_TELEMETRY_INGEST_BASE_URL"
    | "OPS_TELEMETRY_TOKEN"
    | "OPS_TELEMETRY_RELAY_SECRET"
    | "OPS_TELEMETRY_ALLOW_RESTRICTED_JURISDICTION"
  >,
): ResolvedOpsTelemetryConfig | null {
  const rawBase = env.OPS_TELEMETRY_INGEST_BASE_URL?.trim() ?? "";
  const rawToken = env.OPS_TELEMETRY_TOKEN?.trim() ?? "";
  if (!rawBase || !rawToken || !TOKEN_SHAPE_RE.test(rawToken)) {
    return null;
  }
  const rawRelaySecret = env.OPS_TELEMETRY_RELAY_SECRET?.trim() ?? "";
  if (rawRelaySecret && !TOKEN_SHAPE_RE.test(rawRelaySecret)) {
    return null;
  }

  const jurisdiction = env.DO_JURISDICTION?.trim().toLowerCase() ?? "";
  const isRestricted = Boolean(jurisdiction && jurisdiction !== "default");
  const allowRestricted =
    env.OPS_TELEMETRY_ALLOW_RESTRICTED_JURISDICTION?.trim().toLowerCase() === "true";
  if (isRestricted && !allowRestricted) {
    return null;
  }

  let parsed: URL;
  try {
    parsed = new URL(rawBase);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:") return null;
  if (parsed.username || parsed.password) return null;
  if (parsed.search || parsed.hash || rawBase.includes("?") || rawBase.includes("#")) return null;
  if (IP_LITERAL_RE.test(parsed.hostname) || !parsed.hostname.includes(".")) return null;

  const prefix = parsed.pathname.replace(/\/+$/, "");
  const ingestUrl = prefix.endsWith("/ingest")
    ? `${parsed.origin}${prefix}`
    : `${parsed.origin}${prefix}/ingest`;
  const cellId = env.CELL_ID?.trim() || "unknown-cell";
  const environment = env.SENTRY_ENVIRONMENT?.trim() || `hosted-${cellId}`;

  return {
    ingestUrl,
    token: rawToken,
    ...(rawRelaySecret ? { relaySecret: rawRelaySecret } : {}),
    cellId,
    environment,
  };
}

function scrubUnknown(value: unknown, depth = 0): unknown {
  if (depth > 4) return "[truncated]";
  if (typeof value === "string") return scrubWorkerSentryText(value);
  if (value === null || typeof value === "number" || typeof value === "boolean") return value;
  if (Array.isArray(value)) return value.slice(0, 50).map((item) => scrubUnknown(item, depth + 1));
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (/(token|secret|password|authorization|cookie|private_key|api_key|customer_key)/i.test(k)) {
        out[k] = "[REDACTED]";
      } else {
        out[k] = scrubUnknown(v, depth + 1);
      }
    }
    return out;
  }
  return String(value);
}

/**
 * Ships a bounded batch of scrubbed platform operational events as NDJSON to Kestrel
 * (`X-Source-Type: ops_cf_mssp_edge`). Never throws and never leaks tokens.
 */
export async function emitEdgeOpsEvents(
  env: Pick<
    CloudflareWorkerEnv,
    | "CELL_ID"
    | "DO_JURISDICTION"
    | "SENTRY_ENVIRONMENT"
    | "OPS_TELEMETRY_INGEST_BASE_URL"
    | "OPS_TELEMETRY_TOKEN"
    | "OPS_TELEMETRY_RELAY_SECRET"
    | "OPS_TELEMETRY_ALLOW_RESTRICTED_JURISDICTION"
  >,
  events: EdgeOpsEvent[],
  fetchFn: typeof fetch = fetch,
): Promise<boolean> {
  if (events.length === 0) return true;
  const cfg = resolveOpsTelemetryConfig(env);
  if (!cfg) return false;

  const ts = new Date().toISOString();
  const lines = events.map((ev) =>
    JSON.stringify({
      timestamp: ts,
      service: "nano-cf-mssp-edge",
      deployment_model: "hosted",
      cell_id: cfg.cellId,
      environment: cfg.environment,
      event_type: ev.event_type,
      severity: ev.severity,
      message: scrubWorkerSentryText(ev.message),
      ...(ev.enclave_id ? { enclave_id: ev.enclave_id } : {}),
      ...(ev.enclave_slug ? { enclave_slug: ev.enclave_slug } : {}),
      ...(ev.details ? { details: scrubUnknown(ev.details) } : {}),
    }),
  );

  try {
    const resp = await fetchFn(cfg.ingestUrl, {
      method: "POST",
      redirect: "error",
      headers: {
        "content-type": "application/x-ndjson",
        "x-source-type": OPS_SOURCE_TYPE,
        authorization: `Bearer ${cfg.token}`,
        ...(cfg.relaySecret ? { "x-nano-relay-secret": cfg.relaySecret } : {}),
      },
      body: `${lines.join("\n")}\n`,
      signal: AbortSignal.timeout(OPS_INGEST_TIMEOUT_MS),
    });
    await resp.body?.cancel().catch(() => undefined);
    return resp.ok;
  } catch {
    return false;
  }
}

/**
 * Posts a scrubbed operational escalation alert to Slack (`OPS_SLACK_WEBHOOK_URL`).
 * Restricts target URL strictly to `https://hooks.slack.com/` to prevent SSRF misuse.
 */
export async function sendOpsSlackAlert(
  env: Pick<CloudflareWorkerEnv, "CELL_ID" | "OPS_SLACK_WEBHOOK_URL">,
  alert: {
    title: string;
    severity: "warn" | "critical";
    enclaveSlug?: string;
    enclaveId?: string;
    summary: string;
  },
  fetchFn: typeof fetch = fetch,
): Promise<boolean> {
  const rawWebhook = env.OPS_SLACK_WEBHOOK_URL?.trim() ?? "";
  if (!rawWebhook) return false;
  let parsed: URL;
  try {
    parsed = new URL(rawWebhook);
  } catch {
    return false;
  }
  if (parsed.protocol !== "https:" || parsed.hostname.toLowerCase() !== "hooks.slack.com") {
    return false;
  }

  const cellId = env.CELL_ID?.trim() || "unknown-cell";
  const prefix = alert.severity === "critical" ? ":rotating_light:" : ":warning:";
  const target = alert.enclaveSlug ? ` • enclave \`${alert.enclaveSlug}\`` : "";
  const text = `${prefix} *${scrubWorkerSentryText(alert.title)}* (\`${cellId}\`${target})\n${scrubWorkerSentryText(alert.summary)}`;

  try {
    const resp = await fetchFn(parsed.toString(), {
      method: "POST",
      redirect: "error",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ text }),
      signal: AbortSignal.timeout(OPS_SLACK_TIMEOUT_MS),
    });
    await resp.body?.cancel().catch(() => undefined);
    return resp.ok;
  } catch {
    return false;
  }
}

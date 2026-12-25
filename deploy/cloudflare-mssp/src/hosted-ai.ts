import type { CloudflareWorkerEnv, EnclaveRouteRecord, FleetIncludedAiConfig } from "./types.js";

export const DEFAULT_HOSTED_INCLUDED_AI_MODEL =
  "workers-ai/@cf/deepseek-ai/deepseek-v4.1-flash-1214";
export const DEFAULT_HOSTED_INCLUDED_AI_DAILY_LIMIT = 200;
export const MAX_INCLUDED_AI_MODEL_LEN = 160;
export const MAX_INCLUDED_AI_DAILY_LIMIT = 100_000;
export const HOSTED_INCLUDED_AI_RATE_LIMIT_WINDOW_MS = 24 * 60 * 60 * 1000;
export const MAX_HOSTED_AI_BODY_BYTES = 256 * 1024;
export const HOSTED_AI_HTTP_TIMEOUT_MS = 120_000;

export const QUERY_AGENT_MAX_TOKENS = 4096;
export const PARSER_AGENT_MAX_TOKENS = 8192;
export const BEHAVIOR_TRIAGE_AGENT_MAX_TOKENS = 4096;
/** Reserved fraction of daily enclave quota allocated to background `behavior_triage`. */
export const DEFAULT_BEHAVIOR_TRIAGE_DAILY_CAP_FRACTION = 0.25;
/** Hard daily ceiling on background `behavior_triage` requests per enclave. */
export const DEFAULT_BEHAVIOR_TRIAGE_DAILY_MAX_CAP = 50;

const DEEPSEEK_WORKERS_AI_PREFIX = "workers-ai/@cf/deepseek-ai/";

export const HOSTED_INCLUDED_AI_AGENTS = [
  "query",
  "query_correction",
  "parser",
  "parser_edit",
  "behavior_triage",
] as const;

export type HostedIncludedAiAgent = (typeof HOSTED_INCLUDED_AI_AGENTS)[number];

const HOSTED_INCLUDED_AI_AGENT_SET = new Set<string>(HOSTED_INCLUDED_AI_AGENTS);

export interface ResolvedHostedIncludedAiConfig {
  /** Normalized Cloudflare AI Gateway `/compat/chat/completions` URL. */
  completionsUrl: string;
  /** Worker-only Cloudflare AI Gateway auth token (NEVER forwarded to containers). */
  authToken: string;
  /** Server-pinned model ID that overwrites any container-requested model. */
  model: string;
  /** Rolling 24h per-enclave request limit. */
  dailyLimit: number;
}

/**
 * Checks whether an `X-Nano-Ai-Agent` header value is on the strict included-AI allowlist.
 * Fail-closed: missing, empty, or any non-allowlisted agent returns `null`.
 */
export function parseHostedIncludedAiAgent(raw: string | null): HostedIncludedAiAgent | null {
  if (!raw || raw.includes(",")) return null;
  const trimmed = raw.trim();
  if (!trimmed || !HOSTED_INCLUDED_AI_AGENT_SET.has(trimmed)) return null;
  return trimmed as HostedIncludedAiAgent;
}

/** Per-agent output token ceiling enforced server-side on the Edge Worker. */
export function maxTokensCapForAgent(agent: HostedIncludedAiAgent): number {
  switch (agent) {
    case "query":
    case "query_correction":
      return QUERY_AGENT_MAX_TOKENS;
    case "parser":
    case "parser_edit":
      return PARSER_AGENT_MAX_TOKENS;
    case "behavior_triage":
      return BEHAVIOR_TRIAGE_AGENT_MAX_TOKENS;
  }
}

/**
 * Computes the reserved rolling-24h quota cap for background `behavior_triage`
 * so automated anomaly triage can NEVER starve interactive Search (`query`) or
 * `nano/etch` (`parser`) usage.
 *
 * Defaults to `min(50, floor(dailyLimit * 0.25))` with a floor of 1 (so 200/day -> 50/day).
 */
export function resolveBehaviorTriageDailyCap(dailyLimit: number): number {
  const normalized = Number.isFinite(dailyLimit) && dailyLimit >= 1 ? Math.floor(dailyLimit) : 1;
  return Math.max(
    1,
    Math.min(
      DEFAULT_BEHAVIOR_TRIAGE_DAILY_MAX_CAP,
      Math.floor(normalized * DEFAULT_BEHAVIOR_TRIAGE_DAILY_CAP_FRACTION),
    ),
  );
}

/** Parses `HOSTED_INCLUDED_AI_DAILY_LIMIT` safely, defaulting to 200. */
export function resolveHostedIncludedAiDailyLimit(raw: string | undefined): number {
  const trimmed = raw?.trim() ?? "";
  if (!trimmed) return DEFAULT_HOSTED_INCLUDED_AI_DAILY_LIMIT;
  const parsed = Number(trimmed);
  if (!Number.isFinite(parsed) || parsed < 1) {
    return DEFAULT_HOSTED_INCLUDED_AI_DAILY_LIMIT;
  }
  return Math.min(MAX_INCLUDED_AI_DAILY_LIMIT, Math.floor(parsed));
}

/**
 * Validates an optional fleet-default or per-enclave `included_ai_model` override.
 * `null` explicitly clears the override back to the next fallback tier.
 * Non-null values must be 1..=160 printable non-whitespace ASCII chars (0x21..=0x7e).
 */
export function validateIncludedAiModel(
  raw: unknown,
): { ok: true; value: string | null } | { ok: false; error: string } {
  if (raw === null) return { ok: true, value: null };
  if (typeof raw !== "string") {
    return { ok: false, error: "included_ai_model must be a non-empty string or null" };
  }
  if (/[\x00-\x20\x7f-\uffff]/.test(raw)) {
    return {
      ok: false,
      error: "included_ai_model must contain only printable ASCII characters with no whitespace",
    };
  }
  if (raw.length === 0 || raw.length > MAX_INCLUDED_AI_MODEL_LEN) {
    return {
      ok: false,
      error: `included_ai_model must be between 1 and ${MAX_INCLUDED_AI_MODEL_LEN} characters`,
    };
  }
  return { ok: true, value: raw };
}

/**
 * Validates an optional fleet-default or per-enclave `included_ai_daily_limit` override.
 * `null` explicitly clears the override back to the next fallback tier.
 * Non-null values must be an integer in `1..=100_000`.
 */
export function validateIncludedAiDailyLimit(
  raw: unknown,
): { ok: true; value: number | null } | { ok: false; error: string } {
  if (raw === null) return { ok: true, value: null };
  if (
    typeof raw !== "number" ||
    !Number.isSafeInteger(raw) ||
    raw < 1 ||
    raw > MAX_INCLUDED_AI_DAILY_LIMIT
  ) {
    return {
      ok: false,
      error: `included_ai_daily_limit must be an integer between 1 and ${MAX_INCLUDED_AI_DAILY_LIMIT}, or null`,
    };
  }
  return { ok: true, value: raw };
}

/**
 * Resolves effective Hosted Included AI policy for a single enclave request in strict priority order:
 * 1. `route.included_ai_enabled === false` -> disabled (403 `hosted_ai_disabled`).
 * 2. Model: `route.included_ai_model || fleetConfig.default_model || env.HOSTED_INCLUDED_AI_MODEL || default`.
 * 3. Daily limit: `route.included_ai_daily_limit ?? fleetConfig.default_daily_limit ?? env.HOSTED_INCLUDED_AI_DAILY_LIMIT ?? 200`.
 */
export function resolveEffectiveHostedAiPolicy(
  baseConfig: ResolvedHostedIncludedAiConfig,
  fleetConfig: FleetIncludedAiConfig | null | undefined,
  route: Pick<
    EnclaveRouteRecord,
    "included_ai_enabled" | "included_ai_model" | "included_ai_daily_limit"
  >,
): { enabled: false } | { enabled: true; config: ResolvedHostedIncludedAiConfig } {
  if (route.included_ai_enabled === false) {
    return { enabled: false };
  }

  const pickModel = (candidate: string | null | undefined): string | null => {
    if (typeof candidate !== "string") return null;
    const v = validateIncludedAiModel(candidate);
    return v.ok ? v.value : null;
  };
  const pickLimit = (candidate: number | null | undefined): number | null => {
    if (typeof candidate !== "number") return null;
    const v = validateIncludedAiDailyLimit(candidate);
    return v.ok ? v.value : null;
  };

  const model =
    pickModel(route.included_ai_model) ??
    pickModel(fleetConfig?.default_model) ??
    baseConfig.model;
  const dailyLimit =
    pickLimit(route.included_ai_daily_limit) ??
    pickLimit(fleetConfig?.default_daily_limit) ??
    baseConfig.dailyLimit;

  return {
    enabled: true,
    config: {
      ...baseConfig,
      model,
      dailyLimit,
    },
  };
}

/**
 * Normalizes `CLOUDFLARE_AI_GATEWAY_URL` into the `/compat/chat/completions` endpoint.
 * Returns `null` on missing, control-char-tainted, or non-HTTP(S) URLs.
 */
export function normalizeGatewayCompletionsUrl(raw: string | undefined): string | null {
  const trimmed = raw?.trim() ?? "";
  if (!trimmed || /[\x00-\x1f\x7f\s]/.test(trimmed)) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return null;
  if (!parsed.host) return null;

  const base = trimmed.replace(/\/+$/, "");
  if (base.endsWith("/compat/chat/completions")) {
    return base;
  }
  if (base.endsWith("/compat")) {
    return `${base}/chat/completions`;
  }
  return `${base}/compat/chat/completions`;
}

/**
 * Resolves Worker-only Cloudflare AI Gateway config for Zero-Trust Hosted Included AI.
 *
 * Security invariant:
 * - `CF_AIG_AUTH_TOKEN` and `CLOUDFLARE_AI_GATEWAY_URL` live ONLY on the Cloudflare Edge
 *   Worker and MUST NEVER be passed into customer enclave containers.
 * - Fails closed (`null`) if either `CF_AIG_AUTH_TOKEN` or `CLOUDFLARE_AI_GATEWAY_URL`
 *   is missing or malformed.
 */
export function resolveHostedIncludedAiConfig(
  env: Pick<
    CloudflareWorkerEnv,
    | "CF_AIG_AUTH_TOKEN"
    | "CLOUDFLARE_AI_GATEWAY_URL"
    | "HOSTED_INCLUDED_AI_MODEL"
    | "HOSTED_INCLUDED_AI_DAILY_LIMIT"
  >,
): ResolvedHostedIncludedAiConfig | null {
  const authToken = env.CF_AIG_AUTH_TOKEN?.trim() ?? "";
  if (!authToken || /[\x00-\x1f\x7f\s]/.test(authToken)) return null;

  const completionsUrl = normalizeGatewayCompletionsUrl(env.CLOUDFLARE_AI_GATEWAY_URL);
  if (!completionsUrl) return null;

  const rawModel = env.HOSTED_INCLUDED_AI_MODEL?.trim() ?? "";
  if (rawModel && /[\x00-\x1f\x7f]/.test(rawModel)) return null;
  const model = rawModel || DEFAULT_HOSTED_INCLUDED_AI_MODEL;

  const dailyLimit = resolveHostedIncludedAiDailyLimit(env.HOSTED_INCLUDED_AI_DAILY_LIMIT);

  return {
    completionsUrl,
    authToken,
    model,
    dailyLimit,
  };
}

function clampTokenLimit(value: unknown, cap: number): number {
  if (typeof value === "number" && Number.isFinite(value) && value >= 1) {
    return Math.max(1, Math.min(cap, Math.floor(value)));
  }
  return cap;
}

/**
 * Validates and hardens a container chat-completions request body before forwarding
 * to Cloudflare AI Gateway:
 * - Requires a JSON object with a non-empty `messages` array.
 * - Always overwrites `model` with the server-pinned `config.model`.
 * - Clamps `max_tokens` (and `max_completion_tokens` if present) to the agent's ceiling.
 * - Clamps `n` to 1 if supplied so a container cannot multiply completions per request.
 * - When `config.model` starts with `workers-ai/@cf/deepseek-ai/`, sets
 *   `chat_template_kwargs: { enable_thinking: false }` server-side; otherwise strips any
 *   container-supplied `chat_template_kwargs`.
 */
export function sanitizeHostedAiRequestPayload(
  raw: unknown,
  agent: HostedIncludedAiAgent,
  config: Pick<ResolvedHostedIncludedAiConfig, "model">,
):
  | { ok: true; payload: Record<string, unknown>; stream: boolean }
  | { ok: false; error: string } {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return { ok: false, error: "request body must be a JSON object" };
  }
  const src = raw as Record<string, unknown>;
  if (!Array.isArray(src.messages) || src.messages.length === 0) {
    return { ok: false, error: "messages must be a non-empty array" };
  }

  const cap = maxTokensCapForAgent(agent);
  const out: Record<string, unknown> = { ...src };

  // Server-side model pinning: ignore any model requested by the container.
  out.model = config.model;

  // Token clamping: always bound completion output tokens strictly to the agent cap.
  out.max_tokens = clampTokenLimit(src.max_tokens, cap);
  if (src.max_completion_tokens !== undefined && src.max_completion_tokens !== null) {
    out.max_completion_tokens = clampTokenLimit(src.max_completion_tokens, cap);
  } else {
    delete out.max_completion_tokens;
  }

  // Prevent fan-out amplification via n > 1.
  if (src.n !== undefined) {
    out.n = 1;
  }

  // DeepSeek Workers AI models default to reasoning/thinking mode unless disabled,
  // which burns 27s and 4,096 reasoning tokens on VRL/query prompts. Force
  // enable_thinking: false server-side ONLY for workers-ai/@cf/deepseek-ai/* models.
  if (config.model.startsWith(DEEPSEEK_WORKERS_AI_PREFIX)) {
    out.chat_template_kwargs = { enable_thinking: false };
  } else {
    delete out.chat_template_kwargs;
  }

  const stream = out.stream === true;
  if (out.stream !== undefined && typeof out.stream !== "boolean") {
    out.stream = false;
  }

  return { ok: true, payload: out, stream };
}

/**
 * Forwards a hardened chat-completions payload to Cloudflare AI Gateway using
 * Worker-only `cf-aig-authorization`. Preserves SSE streaming cleanly when `stream: true`.
 */
export async function forwardHostedAiCompletion(
  config: ResolvedHostedIncludedAiConfig,
  payload: Record<string, unknown>,
  meta: { enclaveId: string; enclaveSlug: string; agent: HostedIncludedAiAgent; stream: boolean },
  fetchFn: typeof fetch = fetch,
): Promise<Response> {
  let upstream: Response;
  try {
    upstream = await fetchFn(config.completionsUrl, {
      method: "POST",
      redirect: "error",
      signal: AbortSignal.timeout(HOSTED_AI_HTTP_TIMEOUT_MS),
      headers: {
        "Content-Type": "application/json",
        "cf-aig-authorization": `Bearer ${config.authToken}`,
        "cf-skip-cache": "true",
        "cf-aig-metadata": JSON.stringify({
          enclave_id: meta.enclaveId,
          enclave_slug: meta.enclaveSlug,
          agent_id: meta.agent,
          included_ai: true,
        }),
      },
      body: JSON.stringify(payload),
    });
  } catch {
    return Response.json(
      {
        code: "hosted_ai_upstream_failed",
        message: "included AI gateway request failed or timed out",
      },
      { status: 502, headers: { "cache-control": "no-store" } },
    );
  }

  const defaultContentType =
    meta.stream && upstream.ok
      ? "text/event-stream; charset=utf-8"
      : "application/json; charset=utf-8";
  const contentType = upstream.headers.get("content-type") ?? defaultContentType;

  return new Response(upstream.body, {
    status: upstream.status,
    headers: {
      "content-type": contentType,
      "cache-control": "no-store",
    },
  });
}

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { INTERNAL_DO_SECRET_HEADER, sha256Hex } from "../src/auth.js";
import {
  BEHAVIOR_TRIAGE_AGENT_MAX_TOKENS,
  DEFAULT_HOSTED_INCLUDED_AI_DAILY_LIMIT,
  DEFAULT_HOSTED_INCLUDED_AI_MODEL,
  HOSTED_INCLUDED_AI_RATE_LIMIT_WINDOW_MS,
  MAX_HOSTED_AI_BODY_BYTES,
  PARSER_AGENT_MAX_TOKENS,
  QUERY_AGENT_MAX_TOKENS,
  normalizeGatewayCompletionsUrl,
  parseHostedIncludedAiAgent,
  resolveBehaviorTriageDailyCap,
  resolveHostedIncludedAiConfig,
  sanitizeHostedAiRequestPayload,
} from "../src/hosted-ai.js";

const containerMockControl = {
  running: false,
  lastStartEnv: {} as Record<string, string>,
};

vi.mock("cloudflare:workers", () => ({
  DurableObject: class MockDurableObject {
    ctx: unknown;
    env: unknown;
    constructor(ctx: unknown, env: unknown) {
      this.ctx = ctx;
      this.env = env;
    }
  },
}));

vi.mock("@cloudflare/containers", () => ({
  Container: class MockContainer {
    ctx: DurableObjectState<{}>;
    env: unknown;
    defaultPort = 8080;
    sleepAfter: string | number = "5m";
    enableInternet = true;
    constructor(ctx: DurableObjectState<{}>, env: unknown) {
      this.ctx = ctx;
      this.env = env;
    }
    async getState() {
      return { status: containerMockControl.running ? "running" : "stopped" };
    }
    async startAndWaitForPorts(
      _ports?: unknown,
      _cancel?: unknown,
      startOpts?: { envVars?: Record<string, string> },
    ) {
      containerMockControl.lastStartEnv = startOpts?.envVars ?? {};
      containerMockControl.running = true;
    }
    async containerFetch() {
      return Response.json({ ok: true });
    }
    async stop() {
      containerMockControl.running = false;
    }
    async destroy() {
      containerMockControl.running = false;
    }
    renewActivityTimeout() {}
  },
}));

import { EnclaveContainerDO } from "../src/enclave-container-do.js";
import { EnclaveRegistryDO } from "../src/enclave-registry-do.js";
import { clearRouteCacheForTest, handleWorkerFetch } from "../src/index.js";
import type { CloudflareWorkerEnv, EnclaveRouteRecord } from "../src/types.js";

const DRIVER_SECRET = "driver-secret-0123456789abcdef0123456789abcdef";
const BRIDGE_TOKEN = "bridge-secret-token-for-acme-enclave-0123456789";
const CF_AIG_SECRET = "cf-aig-super-secret-gateway-token-never-in-container";
const CF_AIG_URL = "https://gateway.ai.cloudflare.com/v1/acct12345678/nano-gw";
const ACME_ID = "01945000-0000-7000-8000-000000000042";

function makeHarness(envOverrides: Partial<CloudflareWorkerEnv> = {}) {
  const routes = new Map<string, EnclaveRouteRecord>();
  const fleetMeta = new Map<string, string>();
  const containerInstances = new Map<string, EnclaveContainerDO>();

  const wrapStub = (target: { fetch: (req: Request) => Promise<Response> }): DurableObjectStub =>
    ({
      fetch: (input: RequestInfo | URL, init?: RequestInit) =>
        target.fetch(input instanceof Request ? input : new Request(String(input), init)),
    }) as unknown as DurableObjectStub;

  const makeNamespace = (
    resolver: (id: string) => DurableObjectStub,
  ): DurableObjectNamespace => {
    const ns = {
      idFromName: (name: string) => name as unknown as DurableObjectId,
      get: (id: DurableObjectId) => resolver(String(id)),
      jurisdiction: () => ns,
    } as unknown as DurableObjectNamespace;
    return ns;
  };

  const env: CloudflareWorkerEnv = {
    ENCLAVE_REGISTRY: {} as DurableObjectNamespace,
    ENCLAVE_WAL: makeNamespace(() =>
      wrapStub({ fetch: async () => Response.json({ ok: true }) }),
    ),
    ENCLAVE_CONTAINER: {} as DurableObjectNamespace,
    CF_EDGE_DRIVER_TOKEN: DRIVER_SECRET,
    EDGE_PUBLIC_URL: "https://us-east-01.cloud.nano.rs",
    CF_AIG_AUTH_TOKEN: CF_AIG_SECRET,
    CLOUDFLARE_AI_GATEWAY_URL: CF_AIG_URL,
    ...envOverrides,
  };

  const registrySql = {
    exec: (rawQuery: string, ...args: unknown[]) => {
      const q = rawQuery.replace(/\s+/g, " ").trim();
      if (q.startsWith("CREATE TABLE")) return { toArray: () => [] };
      if (q.startsWith("SELECT route_json FROM enclaves WHERE slug = ? LIMIT 1")) {
        const found = routes.get(String(args[0]));
        return { toArray: () => (found ? [{ route_json: JSON.stringify(found) }] : []) };
      }
      if (q.startsWith("SELECT route_json FROM enclaves WHERE slug = ? OR enclave_id = ?")) {
        const slug = String(args[0]);
        const id = String(args[1]);
        const found =
          routes.get(slug) ?? Array.from(routes.values()).find((r) => r.enclave_id === id);
        return { toArray: () => (found ? [{ route_json: JSON.stringify(found) }] : []) };
      }
      if (q.startsWith("INSERT INTO enclaves")) {
        const slug = String(args[0]);
        const rec = JSON.parse(String(args[2])) as EnclaveRouteRecord;
        routes.set(slug, rec);
        return { toArray: () => [] };
      }
      if (q.startsWith("UPDATE enclaves SET route_json = ?, updated_at = ? WHERE slug = ?")) {
        const rec = JSON.parse(String(args[0])) as EnclaveRouteRecord;
        const slug = String(args[2]);
        routes.set(slug, rec);
        return { toArray: () => [] };
      }
      if (q.startsWith("SELECT value FROM fleet_meta WHERE key = ? LIMIT 1")) {
        const val = fleetMeta.get(String(args[0]));
        return { toArray: () => (val !== undefined ? [{ value: val }] : []) };
      }
      if (q.startsWith("INSERT INTO fleet_meta")) {
        fleetMeta.set(String(args[0]), String(args[1]));
        return { toArray: () => [] };
      }
      return { toArray: () => [] };
    },
  };
  const registry = new EnclaveRegistryDO(
    { storage: { sql: registrySql } } as unknown as DurableObjectState,
    env,
  );
  env.ENCLAVE_REGISTRY = makeNamespace(() => wrapStub(registry));

  const getContainer = (name: string): EnclaveContainerDO => {
    let inst = containerInstances.get(name);
    if (!inst) {
      const kv = new Map<string, string>();
      const sql = {
        exec: (query: string, ...args: unknown[]) => {
          if (query.includes("SELECT value FROM nano_enclave_container_cfg")) {
            const val = kv.get(String(args[0]));
            return { toArray: () => (val !== undefined ? [{ value: val }] : []) };
          }
          if (query.includes("INSERT INTO nano_enclave_container_cfg")) {
            kv.set(String(args[0]), String(args[1]));
          }
          if (query.includes("DELETE FROM nano_enclave_container_cfg")) {
            kv.clear();
          }
          return { toArray: () => [] };
        },
      };
      const ctx = {
        storage: { sql, deleteAll: async () => kv.clear() },
        waitUntil: (p: Promise<unknown>) => {
          void p;
        },
      } as unknown as DurableObjectState<{}>;
      inst = new EnclaveContainerDO(ctx, env);
      containerInstances.set(name, inst);
    }
    return inst;
  };

  const containerNs = makeNamespace((id) => wrapStub(getContainer(id)));
  env.ENCLAVE_CONTAINER = containerNs;
  env.ENCLAVE_CONTAINER_STD1 = containerNs;

  async function seedEnclave(overrides: Partial<EnclaveRouteRecord> = {}) {
    const tokenHash = await sha256Hex(BRIDGE_TOKEN);
    const route: EnclaveRouteRecord = {
      enclave_id: ACME_ID,
      slug: "acme",
      status: "active",
      plan_tier: "hobby",
      ingest_paused: false,
      eps_cap: 500,
      bytes_per_sec_cap: 500_000,
      r2_bucket: "nano-acme-bucket",
      r2_endpoint: "https://acct.r2.cloudflarestorage.com",
      r2_prefix: `enclaves/${ACME_ID}`,
      r2_upload_mode: "direct",
      r2_bridge_token_sha256: tokenHash,
      container_instance_type: "standard-1",
      sleep_policy: {
        scale_to_zero: true,
        sleep_after_secs: 300,
        keep_alive: false,
        wal_flush_interval_secs: 300,
        wal_flush_threshold_bytes: 16 * 1024 * 1024,
        max_wal_bytes: 64 * 1024 * 1024,
      },
      console_access: {
        mode: "ip_allowlist",
        allowed_cidrs: ["203.0.113.1/32"],
        ingest_allowed_cidrs: [],
        require_mtls: false,
        allowed_mtls_fingerprints: [],
      },
      active_credentials: [],
      updated_at: new Date().toISOString(),
      ...overrides,
    };
    routes.set(route.slug, route);

    const container = getContainer(`enclave:${route.enclave_id}`);
    const cfgResp = await container.fetch(
      new Request("https://container.internal/__internal/configure", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET,
        },
        body: JSON.stringify({
          enclave_id: route.enclave_id,
          slug: route.slug,
          plan_tier: route.plan_tier,
          r2_bucket: route.r2_bucket,
          r2_endpoint: route.r2_endpoint,
          r2_prefix: route.r2_prefix,
          r2_upload_mode: route.r2_upload_mode,
          r2_bridge_token_plaintext: BRIDGE_TOKEN,
          sleep_policy: route.sleep_policy,
        }),
      }),
    );
    expect(cfgResp.status).toBe(200);
    return { route, container };
  }

  return { env, routes, getContainer, seedEnclave };
}

describe("hosted included AI config, allowlist, and payload hardening", () => {
  it("defaults to workers-ai/@cf/deepseek-ai/deepseek-v4.1-flash-1214 and fails closed on missing secrets", () => {
    const resolved = resolveHostedIncludedAiConfig({
      CF_AIG_AUTH_TOKEN: CF_AIG_SECRET,
      CLOUDFLARE_AI_GATEWAY_URL: CF_AIG_URL,
    });
    expect(resolved).toEqual({
      completionsUrl: `${CF_AIG_URL}/compat/chat/completions`,
      authToken: CF_AIG_SECRET,
      model: DEFAULT_HOSTED_INCLUDED_AI_MODEL,
      dailyLimit: DEFAULT_HOSTED_INCLUDED_AI_DAILY_LIMIT,
    });
    expect(DEFAULT_HOSTED_INCLUDED_AI_MODEL).toBe(
      "workers-ai/@cf/deepseek-ai/deepseek-v4.1-flash-1214",
    );

    expect(
      resolveHostedIncludedAiConfig({
        CF_AIG_AUTH_TOKEN: "",
        CLOUDFLARE_AI_GATEWAY_URL: CF_AIG_URL,
      }),
    ).toBeNull();
    expect(
      resolveHostedIncludedAiConfig({
        CF_AIG_AUTH_TOKEN: CF_AIG_SECRET,
        CLOUDFLARE_AI_GATEWAY_URL: "",
      }),
    ).toBeNull();
    expect(normalizeGatewayCompletionsUrl("javascript:alert(1)")).toBeNull();
    expect(normalizeGatewayCompletionsUrl(`${CF_AIG_URL}/compat`)).toBe(
      `${CF_AIG_URL}/compat/chat/completions`,
    );
  });

  it("enforces strict edge agent allowlist", () => {
    for (const okAgent of [
      "query",
      "query_correction",
      "parser",
      "parser_edit",
      "behavior_triage",
    ]) {
      expect(parseHostedIncludedAiAgent(okAgent)).toBe(okAgent);
    }
    for (const badAgent of [
      null,
      "",
      "   ",
      "hunt_investigator",
      "investigation",
      "chat",
      "concierge",
      "detection",
      "summarize",
      "dashboard",
      "notebook",
      "ai_pipe",
      "query,hunt_investigator",
    ]) {
      expect(parseHostedIncludedAiAgent(badAgent)).toBeNull();
    }
  });

  it("pins model, clamps tokens per agent, and disables thinking ONLY for DeepSeek Workers AI models", () => {
    const deepseekRes = sanitizeHostedAiRequestPayload(
      {
        model: "anthropic/claude-opus-5",
        messages: [{ role: "user", content: "find failed logins" }],
        max_tokens: 65_536,
        max_completion_tokens: 32_768,
        n: 10,
        chat_template_kwargs: { enable_thinking: true },
      },
      "query",
      { model: DEFAULT_HOSTED_INCLUDED_AI_MODEL },
    );
    expect(deepseekRes.ok).toBe(true);
    if (deepseekRes.ok) {
      expect(deepseekRes.payload.model).toBe("workers-ai/@cf/deepseek-ai/deepseek-v4.1-flash-1214");
      expect(deepseekRes.payload.max_tokens).toBe(QUERY_AGENT_MAX_TOKENS);
      expect(deepseekRes.payload.max_completion_tokens).toBe(QUERY_AGENT_MAX_TOKENS);
      expect(deepseekRes.payload.n).toBe(1);
      expect(deepseekRes.payload.chat_template_kwargs).toEqual({ enable_thinking: false });
    }

    const parserRes = sanitizeHostedAiRequestPayload(
      {
        model: "openai/gpt-6",
        messages: [{ role: "user", content: "build vrl parser" }],
        max_tokens: 99_999,
      },
      "parser",
      { model: DEFAULT_HOSTED_INCLUDED_AI_MODEL },
    );
    expect(parserRes.ok).toBe(true);
    if (parserRes.ok) {
      expect(parserRes.payload.max_tokens).toBe(PARSER_AGENT_MAX_TOKENS);
      expect(parserRes.payload.chat_template_kwargs).toEqual({ enable_thinking: false });
    }

    // Non-DeepSeek override MUST NOT inject chat_template_kwargs.
    const geminiRes = sanitizeHostedAiRequestPayload(
      {
        model: "anthropic/claude-opus-5",
        messages: [{ role: "user", content: "find failed logins" }],
        max_tokens: 1024,
        chat_template_kwargs: { enable_thinking: true },
      },
      "query",
      { model: "google-ai-studio/gemini-3.5-flash-lite" },
    );
    expect(geminiRes.ok).toBe(true);
    if (geminiRes.ok) {
      expect(geminiRes.payload.model).toBe("google-ai-studio/gemini-3.5-flash-lite");
      expect(geminiRes.payload.max_tokens).toBe(1024);
      expect(geminiRes.payload.chat_template_kwargs).toBeUndefined();
    }
  });
});

describe("zero-trust container env isolation & POST /internal/enclave-ai/v1/chat/completions", () => {
  beforeEach(() => {
    clearRouteCacheForTest();
    containerMockControl.running = false;
    containerMockControl.lastStartEnv = {};
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("injects ONLY NANO_HOSTED_INCLUDED_AI_URL into container env and NEVER leaks CF_AIG_AUTH_TOKEN or gateway URL", async () => {
    const { seedEnclave } = makeHarness();
    const { container } = await seedEnclave();

    const resp = await container.fetch(
      new Request("https://us-east-01.cloud.nano.rs/health?wake=1", { method: "GET" }),
    );
    expect(resp.status).toBe(200);
    expect(containerMockControl.lastStartEnv.NANO_HOSTED_INCLUDED_AI_URL).toBe(
      "https://us-east-01.cloud.nano.rs/internal/enclave-ai/v1",
    );
    expect(containerMockControl.lastStartEnv.NANO_R2_UPLOAD_BRIDGE_TOKEN).toBe(BRIDGE_TOKEN);
    expect(containerMockControl.lastStartEnv.NANO_ENCLAVE_ID).toBe(ACME_ID);
    expect(containerMockControl.lastStartEnv.NANO_ENCLAVE_SLUG).toBe("acme");

    // NON-NEGOTIABLE: CF AI Gateway credentials NEVER enter customer containers!
    expect(containerMockControl.lastStartEnv.CF_AIG_AUTH_TOKEN).toBeUndefined();
    expect(containerMockControl.lastStartEnv.CLOUDFLARE_AI_GATEWAY_URL).toBeUndefined();
    expect(containerMockControl.lastStartEnv.HOSTED_INCLUDED_AI_MODEL).toBeUndefined();
    expect(Object.values(containerMockControl.lastStartEnv)).not.toContain(CF_AIG_SECRET);
    expect(Object.values(containerMockControl.lastStartEnv)).not.toContain(CF_AIG_URL);

    // When CF_AIG_AUTH_TOKEN is absent on the Worker, NANO_HOSTED_INCLUDED_AI_URL is NOT injected.
    containerMockControl.running = false;
    containerMockControl.lastStartEnv = {};
    const unconfigured = makeHarness({ CF_AIG_AUTH_TOKEN: undefined });
    const seeded = await unconfigured.seedEnclave();
    await seeded.container.fetch(
      new Request("https://us-east-01.cloud.nano.rs/health?wake=1", { method: "GET" }),
    );
    expect(containerMockControl.lastStartEnv.NANO_HOSTED_INCLUDED_AI_URL).toBeUndefined();
  });

  it("enforces auth, active status, agent allowlist, payload cap, model pinning, DeepSeek thinking off, streaming, and daily quota", async () => {
    const { env, seedEnclave, routes } = makeHarness({
      HOSTED_INCLUDED_AI_DAILY_LIMIT: "5",
    });
    await seedEnclave();

    const capturedUpstream: Array<{ url: string; init: RequestInit }> = [];
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
        capturedUpstream.push({ url: String(input), init: init ?? {} });
        const parsed = JSON.parse(String(init?.body ?? "{}")) as { stream?: boolean };
        if (parsed.stream === true) {
          const encoder = new TextEncoder();
          const stream = new ReadableStream({
            start(controller) {
              controller.enqueue(
                encoder.encode('data: {"choices":[{"delta":{"content":"class_uid=3002"}}]}\n\ndata: [DONE]\n\n'),
              );
              controller.close();
            },
          });
          return new Response(stream, {
            status: 200,
            headers: { "content-type": "text/event-stream; charset=utf-8" },
          });
        }
        return Response.json({
          id: "chatcmpl-test",
          choices: [{ message: { role: "assistant", content: "OK" }, finish_reason: "stop" }],
        });
      });

    const makeReq = (
      overrides: {
        token?: string | null;
        enclaveId?: string | null;
        slug?: string | null;
        agent?: string | null;
        body?: unknown;
        rawBody?: string;
      } = {},
    ) => {
      const headers = new Headers({ "content-type": "application/json" });
      const tok = overrides.token === undefined ? BRIDGE_TOKEN : overrides.token;
      if (tok !== null) headers.set("authorization", `Bearer ${tok}`);
      const enclaveId = overrides.enclaveId === undefined ? ACME_ID : overrides.enclaveId;
      if (enclaveId !== null) headers.set("x-nano-enclave-id", enclaveId);
      const slug = overrides.slug === undefined ? "acme" : overrides.slug;
      if (slug !== null) headers.set("x-nano-enclave-slug", slug);
      const agent = overrides.agent === undefined ? "query" : overrides.agent;
      if (agent !== null) headers.set("x-nano-ai-agent", agent);
      return new Request("https://us-east-01.cloud.nano.rs/internal/enclave-ai/v1/chat/completions", {
        method: "POST",
        headers,
        body:
          overrides.rawBody ??
          JSON.stringify(
            overrides.body ?? {
              model: "anthropic/claude-opus-5",
              max_tokens: 32_768,
              messages: [{ role: "user", content: "show failed ssh logins" }],
            },
          ),
      });
    };

    // Missing token -> 401
    expect((await handleWorkerFetch(makeReq({ token: null }), env)).status).toBe(401);
    // Forged bridge token -> 403
    expect((await handleWorkerFetch(makeReq({ token: "forged-token" }), env)).status).toBe(403);
    // Missing enclave slug/id -> 400
    expect((await handleWorkerFetch(makeReq({ slug: null }), env)).status).toBe(400);
    expect((await handleWorkerFetch(makeReq({ enclaveId: null }), env)).status).toBe(400);
    // Cross-enclave mismatch -> 403
    expect((await handleWorkerFetch(makeReq({ slug: "other" }), env)).status).toBe(403);

    // Suspended enclave -> 403
    routes.get("acme")!.status = "suspended";
    expect((await handleWorkerFetch(makeReq(), env)).status).toBe(403);
    routes.get("acme")!.status = "active";

    // Disallowed agents MUST return 403 hosted_ai_agent_not_included BEFORE calling CF AI Gateway or burning quota!
    for (const badAgent of ["hunt_investigator", "investigation", "chat", "concierge", "detection", "summarize", "", null]) {
      const resp = await handleWorkerFetch(makeReq({ agent: badAgent }), env);
      expect(resp.status).toBe(403);
      const body = (await resp.json()) as { code: string; message: string };
      expect(body.code).toBe("hosted_ai_agent_not_included");
      expect(body.message).toContain("Search query building");
      expect(body.message).toContain("nano/etch");
      expect(body.message).toContain("behavior_triage");
    }
    expect(fetchSpy).toHaveBeenCalledTimes(0);

    // Oversized body (> 256 KiB) -> 413 BEFORE calling gateway or burning quota!
    const huge = JSON.stringify({
      messages: [{ role: "user", content: "x".repeat(MAX_HOSTED_AI_BODY_BYTES + 1024) }],
    });
    const tooBig = await handleWorkerFetch(makeReq({ rawBody: huge }), env);
    expect(tooBig.status).toBe(413);
    expect(fetchSpy).toHaveBeenCalledTimes(0);

    // All 4 allowed agents succeed with server-pinned model, clamped max_tokens, and DeepSeek thinking disabled.
    const allowedChecks: Array<[string, number]> = [
      ["query", QUERY_AGENT_MAX_TOKENS],
      ["query_correction", QUERY_AGENT_MAX_TOKENS],
      ["parser", PARSER_AGENT_MAX_TOKENS],
      ["parser_edit", PARSER_AGENT_MAX_TOKENS],
    ];
    for (const [agent, expectedCap] of allowedChecks) {
      const resp = await handleWorkerFetch(makeReq({ agent }), env);
      expect(resp.status).toBe(200);
      const last = capturedUpstream[capturedUpstream.length - 1]!;
      expect(last.url).toBe(`${CF_AIG_URL}/compat/chat/completions`);
      const headers = last.init.headers as Record<string, string>;
      expect(headers["cf-aig-authorization"]).toBe(`Bearer ${CF_AIG_SECRET}`);
      expect(headers["authorization"]).toBeUndefined();
      const sentBody = JSON.parse(String(last.init.body)) as Record<string, unknown>;
      expect(sentBody.model).toBe("workers-ai/@cf/deepseek-ai/deepseek-v4.1-flash-1214");
      expect(sentBody.max_tokens).toBe(expectedCap);
      expect(sentBody.chat_template_kwargs).toEqual({ enable_thinking: false });
    }

    // 5th request: streaming pass-through works cleanly.
    const streamResp = await handleWorkerFetch(
      makeReq({
        agent: "query",
        body: {
          model: "openai/gpt-6",
          stream: true,
          messages: [{ role: "user", content: "stream query" }],
        },
      }),
      env,
    );
    expect(streamResp.status).toBe(200);
    expect(streamResp.headers.get("content-type")).toContain("text/event-stream");
    expect(await streamResp.text()).toContain("class_uid=3002");
    expect(fetchSpy).toHaveBeenCalledTimes(5);

    // 6th request exceeds daily quota (limit=5) -> 429 with Retry-After and NO upstream call!
    const limited = await handleWorkerFetch(makeReq({ agent: "query" }), env);
    expect(limited.status).toBe(429);
    expect(Number(limited.headers.get("retry-after"))).toBeGreaterThanOrEqual(1);
    expect(fetchSpy).toHaveBeenCalledTimes(5);
  });

  it("does NOT inject chat_template_kwargs when HOSTED_INCLUDED_AI_MODEL is overridden to a non-DeepSeek provider", async () => {
    const { env, seedEnclave } = makeHarness({
      HOSTED_INCLUDED_AI_MODEL: "google-ai-studio/gemini-3.5-flash-lite",
    });
    await seedEnclave();

    let sentBody: Record<string, unknown> | null = null;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) => {
      sentBody = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      return Response.json({
        choices: [{ message: { role: "assistant", content: "OK" } }],
      });
    });

    const resp = await handleWorkerFetch(
      new Request("https://us-east-01.cloud.nano.rs/internal/enclave-ai/v1/chat/completions", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${BRIDGE_TOKEN}`,
          "x-nano-enclave-id": ACME_ID,
          "x-nano-enclave-slug": "acme",
          "x-nano-ai-agent": "parser",
        },
        body: JSON.stringify({
          model: "anthropic/claude-opus-5",
          max_tokens: 4096,
          messages: [{ role: "user", content: "parse syslog" }],
        }),
      }),
      env,
    );
    expect(resp.status).toBe(200);
    expect(sentBody).not.toBeNull();
    expect(sentBody!.model).toBe("google-ai-studio/gemini-3.5-flash-lite");
    expect(sentBody!.chat_template_kwargs).toBeUndefined();
  });

  it("rolling 24-hour DO quota resets after window elapses", async () => {
    const { seedEnclave } = makeHarness({ HOSTED_INCLUDED_AI_DAILY_LIMIT: "2" });
    const { container } = await seedEnclave();
    const t0 = 1_700_000_000_000;

    for (let i = 0; i < 2; i++) {
      const resp = await container.fetch(
        new Request("https://container.internal/__internal/consume-hosted-ai-quota", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET,
          },
          body: JSON.stringify({ enclave_id: ACME_ID, now_ms: t0 + i * 1000 }),
        }),
      );
      expect(resp.status).toBe(200);
    }

    const blocked = await container.fetch(
      new Request("https://container.internal/__internal/consume-hosted-ai-quota", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET,
        },
        body: JSON.stringify({ enclave_id: ACME_ID, now_ms: t0 + 12 * 60 * 60 * 1000 }),
      }),
    );
    expect(blocked.status).toBe(429);

    const allowedAgain = await container.fetch(
      new Request("https://container.internal/__internal/consume-hosted-ai-quota", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET,
        },
        body: JSON.stringify({
          enclave_id: ACME_ID,
          now_ms: t0 + HOSTED_INCLUDED_AI_RATE_LIMIT_WINDOW_MS + 1_000,
        }),
      }),
    );
    expect(allowedAgain.status).toBe(200);
  });

  it("supports fleet-wide defaults, per-enclave overrides, null clearing, dynamic DeepSeek thinking toggle, and per-enclave kill-switch", async () => {
    const { env, seedEnclave } = makeHarness({
      HOSTED_INCLUDED_AI_MODEL: "workers-ai/@cf/deepseek-ai/deepseek-v4.1-flash-1214",
      HOSTED_INCLUDED_AI_DAILY_LIMIT: "10",
    });
    await seedEnclave();

    const capturedBodies: Array<Record<string, unknown>> = [];
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (_input, init) => {
        capturedBodies.push(JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>);
        return Response.json({
          choices: [{ message: { role: "assistant", content: "OK" } }],
        });
      });

    const driverReq = (method: string, path: string, body?: unknown, withAuth = true) => {
      const headers = new Headers();
      if (withAuth) headers.set("authorization", `Bearer ${DRIVER_SECRET}`);
      if (body !== undefined) headers.set("content-type", "application/json");
      return new Request(`https://us-east-01.cloud.nano.rs${path}`, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
    };

    const callBridge = () =>
      handleWorkerFetch(
        new Request("https://us-east-01.cloud.nano.rs/internal/enclave-ai/v1/chat/completions", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${BRIDGE_TOKEN}`,
            "x-nano-enclave-id": ACME_ID,
            "x-nano-enclave-slug": "acme",
            "x-nano-ai-agent": "query",
          },
          body: JSON.stringify({
            // Container sends logical alias and never locks an upstream model.
            model: "nano-included",
            max_tokens: 1024,
            messages: [{ role: "user", content: "show failed ssh logins" }],
          }),
        }),
        env,
      );

    // 1. Driver auth is required on /internal/cf-driver/config/included-ai.
    expect(
      (await handleWorkerFetch(driverReq("GET", "/internal/cf-driver/config/included-ai", undefined, false), env))
        .status,
    ).toBe(401);

    // Validation rejects bad model / limit values cleanly.
    expect(
      (
        await handleWorkerFetch(
          driverReq("PUT", "/internal/cf-driver/config/included-ai", {
            default_model: "bad model with spaces",
          }),
          env,
        )
      ).status,
    ).toBe(400);
    expect(
      (
        await handleWorkerFetch(
          driverReq("PUT", "/internal/cf-driver/config/included-ai", {
            default_daily_limit: 0,
          }),
          env,
        )
      ).status,
    ).toBe(400);
    expect(
      (
        await handleWorkerFetch(
          driverReq("PUT", "/internal/cf-driver/config/included-ai", {
            default_daily_limit: 100_001,
          }),
          env,
        )
      ).status,
    ).toBe(400);

    // 2. Set fleet-wide default to a non-DeepSeek model + fleet daily limit = 4.
    const setFleetResp = await handleWorkerFetch(
      driverReq("PUT", "/internal/cf-driver/config/included-ai", {
        default_model: "google-ai-studio/gemini-3.5-flash-lite",
        default_daily_limit: 4,
      }),
      env,
    );
    expect(setFleetResp.status).toBe(200);
    const getFleetResp = await handleWorkerFetch(
      driverReq("GET", "/internal/cf-driver/config/included-ai"),
      env,
    );
    expect(getFleetResp.status).toBe(200);
    const fleetJson = (await getFleetResp.json()) as {
      default_model: string | null;
      default_daily_limit: number | null;
    };
    expect(fleetJson.default_model).toBe("google-ai-studio/gemini-3.5-flash-lite");
    expect(fleetJson.default_daily_limit).toBe(4);

    // Request #1: uses fleet-wide non-DeepSeek model (no chat_template_kwargs!).
    expect((await callBridge()).status).toBe(200);
    expect(capturedBodies[0]!.model).toBe("google-ai-studio/gemini-3.5-flash-lite");
    expect(capturedBodies[0]!.chat_template_kwargs).toBeUndefined();

    // 3. Per-enclave override takes precedence over fleet default!
    // Switch this enclave to a DeepSeek Workers AI model -> thinking mode auto-disabled.
    const setOverrideResp = await handleWorkerFetch(
      driverReq("PUT", "/internal/cf-driver/enclaves/acme/policy", {
        included_ai_model: "workers-ai/@cf/deepseek-ai/deepseek-v4.1-flash-1214",
        included_ai_daily_limit: 3,
      }),
      env,
    );
    expect(setOverrideResp.status).toBe(200);

    // Request #2: resolves to enclave's DeepSeek override with chat_template_kwargs.
    expect((await callBridge()).status).toBe(200);
    expect(capturedBodies[1]!.model).toBe("workers-ai/@cf/deepseek-ai/deepseek-v4.1-flash-1214");
    expect(capturedBodies[1]!.chat_template_kwargs).toEqual({ enable_thinking: false });

    // 4. Per-enclave kill-switch (`included_ai_enabled: false`) returns 403 hosted_ai_disabled
    // BEFORE consuming quota or calling upstream gateway!
    const disableResp = await handleWorkerFetch(
      driverReq("PUT", "/internal/cf-driver/enclaves/acme/policy", {
        included_ai_enabled: false,
      }),
      env,
    );
    expect(disableResp.status).toBe(200);
    const blockedDisabled = await callBridge();
    expect(blockedDisabled.status).toBe(403);
    const disabledBody = (await blockedDisabled.json()) as { code: string; message: string };
    expect(disabledBody.code).toBe("hosted_ai_disabled");
    expect(fetchSpy).toHaveBeenCalledTimes(2);

    // 5. Re-enable included AI and clear per-enclave overrides with `null` -> falls back to fleet default!
    const clearOverrideResp = await handleWorkerFetch(
      driverReq("PUT", "/internal/cf-driver/enclaves/acme/policy", {
        included_ai_enabled: true,
        included_ai_model: null,
        included_ai_daily_limit: null,
      }),
      env,
    );
    expect(clearOverrideResp.status).toBe(200);

    // Request #3: back to fleet-wide Gemini default (no chat_template_kwargs).
    expect((await callBridge()).status).toBe(200);
    expect(capturedBodies[2]!.model).toBe("google-ai-studio/gemini-3.5-flash-lite");
    expect(capturedBodies[2]!.chat_template_kwargs).toBeUndefined();

    // 6. Clear fleet-wide model with `null` -> falls back to env.HOSTED_INCLUDED_AI_MODEL (DeepSeek)!
    const clearFleetModelResp = await handleWorkerFetch(
      driverReq("PUT", "/internal/cf-driver/config/included-ai", {
        default_model: null,
      }),
      env,
    );
    expect(clearFleetModelResp.status).toBe(200);

    // Request #4: hits fleet daily limit (4/4), resolves back to env DeepSeek model.
    expect((await callBridge()).status).toBe(200);
    expect(capturedBodies[3]!.model).toBe("workers-ai/@cf/deepseek-ai/deepseek-v4.1-flash-1214");
    expect(capturedBodies[3]!.chat_template_kwargs).toEqual({ enable_thinking: false });

    // Request #5: exceeds fleet daily limit (4) -> 429 Retry-After, no upstream call.
    const rateLimited = await callBridge();
    expect(rateLimited.status).toBe(429);
    expect(Number(rateLimited.headers.get("retry-after"))).toBeGreaterThanOrEqual(1);
    expect(fetchSpy).toHaveBeenCalledTimes(4);

    // Per-enclave daily limit override can raise the quota above fleet default immediately.
    const raiseLimitResp = await handleWorkerFetch(
      driverReq("PUT", "/internal/cf-driver/enclaves/acme/policy", {
        included_ai_daily_limit: 5,
      }),
      env,
    );
    expect(raiseLimitResp.status).toBe(200);
    expect((await callBridge()).status).toBe(200);
    expect(fetchSpy).toHaveBeenCalledTimes(5);
    expect((await callBridge()).status).toBe(429);
  });

  it("admits behavior_triage with 4096 max_tokens and enforces reserved quota slice without starving interactive query/parser", async () => {
    expect(resolveBehaviorTriageDailyCap(200)).toBe(50);
    expect(resolveBehaviorTriageDailyCap(1000)).toBe(50);
    expect(resolveBehaviorTriageDailyCap(20)).toBe(5);
    expect(resolveBehaviorTriageDailyCap(2)).toBe(1);

    const triageSanitized = sanitizeHostedAiRequestPayload(
      {
        model: "anthropic/claude-opus-5",
        messages: [{ role: "user", content: "triage episode" }],
        max_tokens: 32_768,
      },
      "behavior_triage",
      { model: DEFAULT_HOSTED_INCLUDED_AI_MODEL },
    );
    expect(triageSanitized.ok).toBe(true);
    if (triageSanitized.ok) {
      expect(triageSanitized.payload.max_tokens).toBe(BEHAVIOR_TRIAGE_AGENT_MAX_TOKENS);
      expect(triageSanitized.payload.model).toBe(DEFAULT_HOSTED_INCLUDED_AI_MODEL);
    }

    // Configure an enclave with dailyLimit=8 -> behavior_triage slice is floor(8 * 0.25) = 2/day!
    const { env, seedEnclave } = makeHarness({
      HOSTED_INCLUDED_AI_DAILY_LIMIT: "8",
    });
    await seedEnclave();

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async () =>
      Response.json({
        choices: [{ message: { role: "assistant", content: "{\"verdict\":\"escalated\"}" } }],
      }),
    );

    const callAgent = (agent: string) =>
      handleWorkerFetch(
        new Request("https://us-east-01.cloud.nano.rs/internal/enclave-ai/v1/chat/completions", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${BRIDGE_TOKEN}`,
            "x-nano-enclave-id": ACME_ID,
            "x-nano-enclave-slug": "acme",
            "x-nano-ai-agent": agent,
          },
          body: JSON.stringify({
            model: "nano-included",
            max_tokens: 8192,
            messages: [{ role: "user", content: "packet" }],
          }),
        }),
        env,
      );

    // 1st & 2nd behavior_triage succeed within the reserved 25% slice.
    expect((await callAgent("behavior_triage")).status).toBe(200);
    expect((await callAgent("behavior_triage")).status).toBe(200);

    // 3rd behavior_triage hits the reserved sub-cap (429 hosted_ai_behavior_triage_quota_exceeded)!
    const cappedTriage = await callAgent("behavior_triage");
    expect(cappedTriage.status).toBe(429);
    const cappedBody = (await cappedTriage.json()) as { code?: string };
    expect(cappedBody.code).toBe("hosted_ai_behavior_triage_quota_exceeded");
    expect(Number(cappedTriage.headers.get("retry-after"))).toBeGreaterThanOrEqual(1);

    // Interactive Search (`query`) and nano/etch (`parser`) STILL succeed on their protected 75% quota!
    expect((await callAgent("query")).status).toBe(200);
    expect((await callAgent("parser")).status).toBe(200);
    expect(fetchSpy).toHaveBeenCalledTimes(4);
  });
});

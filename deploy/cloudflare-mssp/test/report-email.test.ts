import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { INTERNAL_DO_SECRET_HEADER, sha256Hex } from "../src/auth.js";
import {
  REPORT_EMAIL_RATE_LIMIT_MAX,
  REPORT_EMAIL_RATE_LIMIT_WINDOW_MS,
  escapeHtml,
  isValidRecipientEmail,
  parseEmailFrom,
  renderReportReadyEmail,
  resolveHostedReportEmailConfig,
  sendCloudflareReportEmail,
  validateReportEmailPayload,
} from "../src/report-email.js";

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
const CF_ACCOUNT_ID = "0123456789abcdef0123456789abcdef";
const CF_API_TOKEN = "cf-email-api-token-super-secret-value";
const ACME_ID = "01945000-0000-7000-8000-000000000042";

function makeHarness(envOverrides: Partial<CloudflareWorkerEnv> = {}) {
  const routes = new Map<string, EnclaveRouteRecord>();
  const containerKvByName = new Map<string, Map<string, string>>();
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
    CLOUDFLARE_EMAIL_ACCOUNT_ID: CF_ACCOUNT_ID,
    CLOUDFLARE_EMAIL_API_TOKEN: CF_API_TOKEN,
    EMAIL_FROM: "Nano SIEM <reports@nano.rs>",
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
      containerKvByName.set(name, kv);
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
      plan_tier: "team",
      ingest_paused: false,
      eps_cap: 1000,
      bytes_per_sec_cap: 1_000_000,
      r2_bucket: "nano-acme-bucket",
      r2_endpoint: "https://acct.r2.cloudflarestorage.com",
      r2_prefix: `enclaves/${ACME_ID}`,
      r2_upload_mode: "direct",
      r2_bridge_token_sha256: tokenHash,
      container_instance_type: "standard-1",
      sleep_policy: {
        scale_to_zero: false,
        sleep_after_secs: 0,
        keep_alive: true,
        wal_flush_interval_secs: 10,
        wal_flush_threshold_bytes: 4 * 1024 * 1024,
        max_wal_bytes: 192 * 1024 * 1024,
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

describe("hosted scheduled report email config, validation, and rendering", () => {
  it("resolves config and enforces fail-closed restricted jurisdiction guard", () => {
    const base = {
      CLOUDFLARE_EMAIL_ACCOUNT_ID: CF_ACCOUNT_ID,
      CLOUDFLARE_EMAIL_API_TOKEN: CF_API_TOKEN,
      EMAIL_FROM: "Nano SIEM <reports@nano.rs>",
    };

    const resolved = resolveHostedReportEmailConfig(base);
    expect(resolved).toEqual({
      accountId: CF_ACCOUNT_ID,
      apiToken: CF_API_TOKEN,
      from: { address: "reports@nano.rs", name: "Nano SIEM" },
      fromRaw: "Nano SIEM <reports@nano.rs>",
    });

    // Missing any required secret fails closed.
    expect(resolveHostedReportEmailConfig({ ...base, CLOUDFLARE_EMAIL_API_TOKEN: "" })).toBeNull();
    expect(resolveHostedReportEmailConfig({ ...base, CLOUDFLARE_EMAIL_ACCOUNT_ID: "" })).toBeNull();
    expect(resolveHostedReportEmailConfig({ ...base, EMAIL_FROM: "" })).toBeNull();

    // Restricted residency jurisdictions fail closed unless explicitly opted in.
    expect(resolveHostedReportEmailConfig({ ...base, DO_JURISDICTION: "eu" })).toBeNull();
    expect(resolveHostedReportEmailConfig({ ...base, DO_JURISDICTION: "fedramp" })).toBeNull();
    expect(
      resolveHostedReportEmailConfig({
        ...base,
        DO_JURISDICTION: "eu",
        REPORT_EMAIL_ALLOW_RESTRICTED_JURISDICTION: "true",
      }),
    ).not.toBeNull();
    expect(
      resolveHostedReportEmailConfig({
        ...base,
        DO_JURISDICTION: "fedramp",
        REPORT_EMAIL_ALLOW_RESTRICTED_JURISDICTION: "true",
      }),
    ).not.toBeNull();

    // Bare address format works too.
    expect(parseEmailFrom("reports@nano.rs")).toBe("reports@nano.rs");
    expect(parseEmailFrom("reports@nano.rs\r\nBcc: evil@attacker.com")).toBeNull();
  });

  it("strictly validates report email payloads and rejects injection attempts", () => {
    const ok = validateReportEmailPayload({
      recipient_email: "analyst+soc@acme.co.uk",
      report_id: "rpt_01945000000070008000000000000001",
      report_name: "Daily Failed Logins\r\nBcc: attacker@evil.com",
      source_type: "search",
      row_count: 142,
      // Container-supplied overrides must be completely ignored
      html: "<script>alert(1)</script>",
      from: "spoofed@evil.com",
    });
    expect(ok.ok).toBe(true);
    if (ok.ok) {
      expect(ok.payload).toEqual({
        recipient_email: "analyst+soc@acme.co.uk",
        report_id: "rpt_01945000000070008000000000000001",
        report_name: "Daily Failed Logins Bcc: attacker@evil.com",
        source_type: "search",
        row_count: 142,
      });
    }

    // Reject CR/LF, angle brackets, commas, semicolons, overlength recipient_email.
    for (const badEmail of [
      "a@b.com\r\nBcc: x@y.com",
      "a@b.com\n",
      "Admin <a@b.com>",
      "a@b.com,c@d.com",
      "a@b.com;c@d.com",
      "not-an-email",
      "user@localhost",
      `${"a".repeat(250)}@b.com`,
    ]) {
      expect(isValidRecipientEmail(badEmail)).toBe(false);
      const res = validateReportEmailPayload({
        recipient_email: badEmail,
        report_id: "rpt_123",
        report_name: "Test",
        source_type: "search",
      });
      expect(res.ok).toBe(false);
    }

    // Reject bad report_id, source_type, negative/float row_count, empty report_name.
    expect(
      validateReportEmailPayload({
        recipient_email: "soc@acme.com",
        report_id: "../etc/passwd",
        report_name: "Test",
        source_type: "search",
      }).ok,
    ).toBe(false);
    expect(
      validateReportEmailPayload({
        recipient_email: "soc@acme.com",
        report_id: "a".repeat(81),
        report_name: "Test",
        source_type: "search",
      }).ok,
    ).toBe(false);
    expect(
      validateReportEmailPayload({
        recipient_email: "soc@acme.com",
        report_id: "rpt_1",
        report_name: "\r\n\t",
        source_type: "search",
      }).ok,
    ).toBe(false);
    expect(
      validateReportEmailPayload({
        recipient_email: "soc@acme.com",
        report_id: "rpt_1",
        report_name: "Valid",
        source_type: "alert",
      }).ok,
    ).toBe(false);
    expect(
      validateReportEmailPayload({
        recipient_email: "soc@acme.com",
        report_id: "rpt_1",
        report_name: "Valid",
        source_type: "dashboard",
        row_count: -1,
      }).ok,
    ).toBe(false);
    expect(
      validateReportEmailPayload({
        recipient_email: "soc@acme.com",
        report_id: "rpt_1",
        report_name: "Valid",
        source_type: "dashboard",
        row_count: 1.5,
      }).ok,
    ).toBe(false);

    // Truncates long report_name safely to 160 chars.
    const longRes = validateReportEmailPayload({
      recipient_email: "soc@acme.com",
      report_id: "rpt_1",
      report_name: "X".repeat(220),
      source_type: "dashboard",
    });
    expect(longRes.ok).toBe(true);
    if (longRes.ok) {
      expect(longRes.payload.report_name.length).toBe(160);
      expect(longRes.payload.row_count).toBeNull();
    }
  });

  it("HTML-escapes all fields and links strictly to ${EDGE_PUBLIC_URL}/t/${slug}/reports", () => {
    const rendered = renderReportReadyEmail({
      edgePublicUrl: "https://us-east-01.cloud.nano.rs/",
      slug: "acme",
      payload: {
        recipient_email: "soc@acme.com",
        report_id: "rpt_abc-123",
        report_name: `<script>alert("xss")</script> & 'SOC'`,
        source_type: "search",
        row_count: 2500,
      },
    });
    expect(rendered.reportsUrl).toBe("https://us-east-01.cloud.nano.rs/t/acme/reports");
    expect(rendered.html).not.toContain("<script>");
    expect(rendered.html).toContain(escapeHtml(`<script>alert("xss")</script> & 'SOC'`));
    expect(rendered.html).toContain(`href="https://us-east-01.cloud.nano.rs/t/acme/reports"`);
    expect(rendered.text).toContain("https://us-east-01.cloud.nano.rs/t/acme/reports");
    expect(rendered.text).toContain("2,500");
  });

  it("dispatches to Cloudflare Email Sending API with redirect=error and exact payload shape", async () => {
    const config = resolveHostedReportEmailConfig({
      CLOUDFLARE_EMAIL_ACCOUNT_ID: CF_ACCOUNT_ID,
      CLOUDFLARE_EMAIL_API_TOKEN: CF_API_TOKEN,
      EMAIL_FROM: "Nano SIEM <reports@nano.rs>",
    })!;
    const rendered = renderReportReadyEmail({
      edgePublicUrl: "https://us-east-01.cloud.nano.rs",
      slug: "acme",
      payload: {
        recipient_email: "soc@acme.com",
        report_id: "rpt_1",
        report_name: "Hourly Auth Failures",
        source_type: "search",
        row_count: 17,
      },
    });

    const mockFetch = vi.fn(async () => Response.json({ success: true, result: { id: "msg_1" } }));
    const res = await sendCloudflareReportEmail(config, "soc@acme.com", rendered, mockFetch as unknown as typeof fetch);
    expect(res).toEqual({ ok: true });
    expect(mockFetch).toHaveBeenCalledTimes(1);
    const [url, init] = mockFetch.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe(`https://api.cloudflare.com/client/v4/accounts/${CF_ACCOUNT_ID}/email/sending/send`);
    expect(init.method).toBe("POST");
    expect(init.redirect).toBe("error");
    expect(init.signal).toBeDefined();
    expect((init.headers as Record<string, string>).Authorization).toBe(`Bearer ${CF_API_TOKEN}`);
    const body = JSON.parse(String(init.body));
    expect(body).toEqual({
      from: { address: "reports@nano.rs", name: "Nano SIEM" },
      to: ["soc@acme.com"],
      subject: rendered.subject,
      html: rendered.html,
      text: rendered.text,
    });
  });
});

describe("zero-trust container env isolation & POST /internal/enclave-email/report-ready", () => {
  beforeEach(() => {
    clearRouteCacheForTest();
    containerMockControl.running = false;
    containerMockControl.lastStartEnv = {};
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("injects ONLY relay URL + bridge token into enclave container env (NEVER Cloudflare Email secrets)", async () => {
    const { seedEnclave } = makeHarness();
    const { container } = await seedEnclave();

    // Wake container via interactive proxy path with ?wake=1 so startAndWaitForPorts captures envVars.
    const resp = await container.fetch(
      new Request("https://us-east-01.cloud.nano.rs/health?wake=1", { method: "GET" }),
    );
    expect(resp.status).toBe(200);
    expect(containerMockControl.lastStartEnv.NANO_HOSTED_REPORT_EMAIL_URL).toBe(
      "https://us-east-01.cloud.nano.rs/internal/enclave-email/report-ready",
    );
    expect(containerMockControl.lastStartEnv.NANO_HOSTED_REPORT_EMAIL_TOKEN).toBe(BRIDGE_TOKEN);
    // NON-NEGOTIABLE: CF Email secrets MUST NEVER appear in container env!
    expect(containerMockControl.lastStartEnv.CLOUDFLARE_EMAIL_ACCOUNT_ID).toBeUndefined();
    expect(containerMockControl.lastStartEnv.CLOUDFLARE_EMAIL_API_TOKEN).toBeUndefined();
    expect(containerMockControl.lastStartEnv.EMAIL_FROM).toBeUndefined();

    // Restricted jurisdiction (eu) without opt-in must NOT inject report email env vars.
    containerMockControl.running = false;
    containerMockControl.lastStartEnv = {};
    const euHarness = makeHarness({ DO_JURISDICTION: "eu" });
    const euSeed = await euHarness.seedEnclave();
    await euSeed.container.fetch(
      new Request("https://eu-01.cloud.nano.rs/health?wake=1", { method: "GET" }),
    );
    expect(containerMockControl.lastStartEnv.NANO_HOSTED_REPORT_EMAIL_URL).toBeUndefined();
    expect(containerMockControl.lastStartEnv.NANO_HOSTED_REPORT_EMAIL_TOKEN).toBeUndefined();
  });

  it("authenticates enclave bridge token, enforces active status, and enforces persistent 20/hr rate limit", async () => {
    const { env, seedEnclave, routes } = makeHarness();
    await seedEnclave();

    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async () => Response.json({ success: true }));

    const makeReq = (
      overrides: {
        token?: string | null;
        slug?: string | null;
        enclaveId?: string | null;
        body?: unknown;
      } = {},
    ) => {
      const headers = new Headers({ "content-type": "application/json" });
      const tok = overrides.token === undefined ? BRIDGE_TOKEN : overrides.token;
      if (tok !== null) headers.set("authorization", `Bearer ${tok}`);
      const slug = overrides.slug === undefined ? "acme" : overrides.slug;
      if (slug !== null) headers.set("x-nano-enclave-slug", slug);
      if (overrides.enclaveId) headers.set("x-nano-enclave-id", overrides.enclaveId);
      return new Request("https://us-east-01.cloud.nano.rs/internal/enclave-email/report-ready", {
        method: "POST",
        headers,
        body: JSON.stringify(
          overrides.body ?? {
            recipient_email: "analyst@acme.com",
            report_id: "rpt_01945000000070008000000000000001",
            report_name: "Daily Threat Summary",
            source_type: "search",
            row_count: 42,
          },
        ),
      });
    };

    // Missing token -> 401
    expect((await handleWorkerFetch(makeReq({ token: null }), env)).status).toBe(401);
    // Wrong token -> 403
    expect((await handleWorkerFetch(makeReq({ token: "wrong-token" }), env)).status).toBe(403);
    // Missing enclave identity -> 400
    expect((await handleWorkerFetch(makeReq({ slug: null }), env)).status).toBe(400);
    // Cross-enclave id/slug mismatch -> 403
    expect(
      (
        await handleWorkerFetch(
          makeReq({ slug: "acme", enclaveId: "01945000-0000-7000-8000-000000000099" }),
          env,
        )
      ).status,
    ).toBe(403);

    // Suspended enclave -> 403
    routes.get("acme")!.status = "suspended";
    expect((await handleWorkerFetch(makeReq(), env)).status).toBe(403);
    routes.get("acme")!.status = "active";

    // Invalid payload -> 400 (does not consume quota or call CF API)
    expect(
      (
        await handleWorkerFetch(
          makeReq({
            body: {
              recipient_email: "bad\r\n@acme.com",
              report_id: "rpt_1",
              report_name: "Bad",
              source_type: "search",
            },
          }),
          env,
        )
      ).status,
    ).toBe(400);
    expect(fetchSpy).toHaveBeenCalledTimes(0);

    // 20 valid deliveries succeed (works via X-Nano-Enclave-Slug or X-Nano-Enclave-Id).
    for (let i = 0; i < REPORT_EMAIL_RATE_LIMIT_MAX; i++) {
      const resp = await handleWorkerFetch(
        i === 0 ? makeReq({ slug: null, enclaveId: ACME_ID }) : makeReq(),
        env,
      );
      expect(resp.status).toBe(200);
      expect(await resp.json()).toMatchObject({ ok: true, delivered: true });
    }
    expect(fetchSpy).toHaveBeenCalledTimes(REPORT_EMAIL_RATE_LIMIT_MAX);

    // 21st request in same 60-minute window returns 429 with Retry-After and does NOT call CF Email API.
    const limited = await handleWorkerFetch(makeReq(), env);
    expect(limited.status).toBe(429);
    expect(Number(limited.headers.get("retry-after"))).toBeGreaterThanOrEqual(1);
    expect(fetchSpy).toHaveBeenCalledTimes(REPORT_EMAIL_RATE_LIMIT_MAX);
  });

  it("rolling 60-minute quota resets after window elapses", async () => {
    const { seedEnclave } = makeHarness();
    const { container } = await seedEnclave();
    const t0 = 1_700_000_000_000;

    for (let i = 0; i < REPORT_EMAIL_RATE_LIMIT_MAX; i++) {
      const resp = await container.fetch(
        new Request("https://container.internal/__internal/consume-report-email-quota", {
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
      new Request("https://container.internal/__internal/consume-report-email-quota", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET,
        },
        body: JSON.stringify({ enclave_id: ACME_ID, now_ms: t0 + 30 * 60 * 1000 }),
      }),
    );
    expect(blocked.status).toBe(429);

    // After 60 minutes + 1s from oldest send, a new send is permitted again.
    const allowedAgain = await container.fetch(
      new Request("https://container.internal/__internal/consume-report-email-quota", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET,
        },
        body: JSON.stringify({
          enclave_id: ACME_ID,
          now_ms: t0 + REPORT_EMAIL_RATE_LIMIT_WINDOW_MS + 1_000,
        }),
      }),
    );
    expect(allowedAgain.status).toBe(200);
  });
});

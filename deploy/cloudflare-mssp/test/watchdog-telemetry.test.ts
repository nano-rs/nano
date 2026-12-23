import { describe, expect, it, vi } from "vitest";

const mockControl = {
  running: false,
  startCalls: 0,
  stopCalls: 0,
  healthResponses: [] as Array<Response | Error>,
  lastStartEnv: {} as Record<string, string>,
  containerFetchCalls: 0,
};

vi.mock("@cloudflare/containers", () => {
  class MockContainer {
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
      return { status: mockControl.running ? "running" : "stopped" };
    }

    async startAndWaitForPorts(
      _ports?: unknown,
      _cancel?: unknown,
      startOpts?: { envVars?: Record<string, string> },
    ) {
      mockControl.startCalls += 1;
      mockControl.lastStartEnv = startOpts?.envVars ?? {};
      mockControl.running = true;
    }

    async containerFetch(_req: Request) {
      mockControl.containerFetchCalls += 1;
      const next = mockControl.healthResponses.shift();
      if (next instanceof Error) {
        throw next;
      }
      if (next) return next;
      return Response.json({ status: "ok" });
    }

    async stop() {
      mockControl.stopCalls += 1;
      mockControl.running = false;
    }

    async destroy() {
      mockControl.running = false;
    }

    renewActivityTimeout() {}
  }
  return { Container: MockContainer };
});

import { INTERNAL_DO_SECRET_HEADER } from "../src/auth.js";
import {
  DEFAULT_HOSTED_OUTBOUND_EGRESS_BURST,
  DEFAULT_HOSTED_OUTBOUND_EGRESS_RPM,
  DEFAULT_HOSTED_SOAR_MAX_CONCURRENT_EXCHANGES,
  EnclaveContainerDO,
  SELF_HEAL_COOLDOWN_MS,
} from "../src/enclave-container-do.js";
import {
  emitEdgeOpsEvents,
  resolveOpsTelemetryConfig,
  sendOpsSlackAlert,
} from "../src/ops-telemetry.js";
import type { CloudflareWorkerEnv, WatchdogProbeResult } from "../src/types.js";

const DRIVER_SECRET = "driver-secret-0123456789abcdef0123456789abcdef";

function makeFakeState() {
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
  return {
    ctx: {
      storage: { sql, deleteAll: async () => kv.clear() },
      waitUntil: () => {},
    } as unknown as DurableObjectState<{}>,
    kv,
  };
}

describe("Hosted Kestrel ops telemetry & Slack escalation guardrails", () => {
  it("validates https DNS ingest URLs and fails closed on restricted jurisdictions", () => {
    const valid = resolveOpsTelemetryConfig({
      CELL_ID: "prod-us-east-01",
      OPS_TELEMETRY_INGEST_BASE_URL: "https://ingest.kestrel.nano.rs/",
      OPS_TELEMETRY_TOKEN: "nit_kestrel_ops_1234567890abcdef",
    });
    expect(valid).not.toBeNull();
    expect(valid?.ingestUrl).toBe("https://ingest.kestrel.nano.rs/ingest");

    // Rejects HTTP, IP literals, userinfo, query strings, short tokens.
    expect(
      resolveOpsTelemetryConfig({
        OPS_TELEMETRY_INGEST_BASE_URL: "http://ingest.kestrel.nano.rs",
        OPS_TELEMETRY_TOKEN: "nit_kestrel_ops_1234567890abcdef",
      }),
    ).toBeNull();
    expect(
      resolveOpsTelemetryConfig({
        OPS_TELEMETRY_INGEST_BASE_URL: "https://10.0.0.1",
        OPS_TELEMETRY_TOKEN: "nit_kestrel_ops_1234567890abcdef",
      }),
    ).toBeNull();
    expect(
      resolveOpsTelemetryConfig({
        OPS_TELEMETRY_INGEST_BASE_URL: "https://ingest.kestrel.nano.rs?a=1",
        OPS_TELEMETRY_TOKEN: "nit_kestrel_ops_1234567890abcdef",
      }),
    ).toBeNull();
    expect(
      resolveOpsTelemetryConfig({
        OPS_TELEMETRY_INGEST_BASE_URL: "https://ingest.kestrel.nano.rs",
        OPS_TELEMETRY_TOKEN: "short",
      }),
    ).toBeNull();

    // Fails closed on EU residency unless explicitly opted in.
    expect(
      resolveOpsTelemetryConfig({
        DO_JURISDICTION: "eu",
        OPS_TELEMETRY_INGEST_BASE_URL: "https://ingest.kestrel.nano.rs",
        OPS_TELEMETRY_TOKEN: "nit_kestrel_ops_1234567890abcdef",
      }),
    ).toBeNull();
    expect(
      resolveOpsTelemetryConfig({
        DO_JURISDICTION: "eu",
        OPS_TELEMETRY_ALLOW_RESTRICTED_JURISDICTION: "true",
        OPS_TELEMETRY_INGEST_BASE_URL: "https://ingest.kestrel.nano.rs",
        OPS_TELEMETRY_TOKEN: "nit_kestrel_ops_1234567890abcdef",
      }),
    ).not.toBeNull();
  });

  it("scrubs secrets before shipping NDJSON to Kestrel and restricts Slack alerts to hooks.slack.com", async () => {
    const sent: Array<{ url: string; headers: Record<string, string>; body: string }> = [];
    const mockFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      sent.push({
        url: String(input),
        headers: (init?.headers ?? {}) as Record<string, string>,
        body: String(init?.body ?? ""),
      });
      return new Response("ok", { status: 200 });
    }) as typeof fetch;

    const ok = await emitEdgeOpsEvents(
      {
        CELL_ID: "prod-us-east-01",
        OPS_TELEMETRY_INGEST_BASE_URL: "https://ingest.kestrel.nano.rs",
        OPS_TELEMETRY_TOKEN: "nit_kestrel_ops_1234567890abcdef",
        OPS_TELEMETRY_RELAY_SECRET: "relay-secret-0123456789abcdef",
      },
      [
        {
          event_type: "enclave_self_healed",
          severity: "warn",
          message: "Failed with Bearer secret_token_123456789 and nit_abc123456789",
          enclave_slug: "acme",
          details: { api_key: "must-never-leak", wake_ms: 1200 },
        },
      ],
      mockFetch,
    );
    expect(ok).toBe(true);
    expect(sent).toHaveLength(1);
    expect(sent[0]!.headers["x-source-type"]).toBe("ops_cf_mssp_edge");
    expect(sent[0]!.headers["x-nano-relay-secret"]).toBe("relay-secret-0123456789abcdef");
    expect(sent[0]!.body).not.toContain("secret_token_123456789");
    expect(sent[0]!.body).not.toContain("nit_abc123456789");
    expect(sent[0]!.body).not.toContain("must-never-leak");
    expect(sent[0]!.body).toContain("[REDACTED]");

    // Rejects arbitrary non-Slack webhook URLs (SSRF prevention).
    const badSlack = await sendOpsSlackAlert(
      {
        CELL_ID: "prod-us-east-01",
        OPS_SLACK_WEBHOOK_URL: "https://evil.example/services/T00/B00/XXX",
      },
      { title: "Test", severity: "critical", summary: "bad host" },
      mockFetch,
    );
    expect(badSlack).toBe(false);
    expect(sent).toHaveLength(1);

    const goodSlack = await sendOpsSlackAlert(
      {
        CELL_ID: "prod-us-east-01",
        OPS_SLACK_WEBHOOK_URL: "https://hooks.slack.com/services/T00/B00/XXX",
      },
      { title: "Self-heal escalation", severity: "critical", enclaveSlug: "acme", summary: "wedged" },
      mockFetch,
    );
    expect(goodSlack).toBe(true);
    expect(sent).toHaveLength(2);
  });
});

describe("EnclaveContainerDO hosted egress caps and bounded proactive self-healing", () => {
  async function setupEnclave(envOverrides: Partial<CloudflareWorkerEnv> = {}) {
    mockControl.running = false;
    mockControl.startCalls = 0;
    mockControl.stopCalls = 0;
    mockControl.healthResponses = [];
    mockControl.lastStartEnv = {};
    mockControl.containerFetchCalls = 0;

    const { ctx } = makeFakeState();
    const doInst = new EnclaveContainerDO(ctx, {
      CF_EDGE_DRIVER_TOKEN: DRIVER_SECRET,
      CELL_ID: "prod-us-east-01",
      ...envOverrides,
    } as CloudflareWorkerEnv);
    const enclaveId = "01945000-0000-7000-8000-000000000099";
    await doInst.fetch(
      new Request("https://container.internal/__internal/configure", {
        method: "POST",
        headers: { [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET },
        body: JSON.stringify({
          enclave_id: enclaveId,
          slug: "watchdog-acme",
          plan_tier: "hobby",
          r2_bucket: "nano-mssp-watchdog-acme",
          r2_endpoint: "https://156f6c44a634420513a63a3929ea201d.r2.cloudflarestorage.com",
          r2_prefix: `enclaves/${enclaveId}`,
          r2_upload_mode: "direct",
        }),
      }),
    );
    return { doInst, enclaveId };
  }

  async function probe(
    doInst: EnclaveContainerDO,
    body: Record<string, unknown>,
  ): Promise<WatchdogProbeResult> {
    const resp = await doInst.fetch(
      new Request("https://container.internal/__internal/watchdog-probe", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET,
        },
        body: JSON.stringify(body),
      }),
    );
    expect(resp.status).toBe(200);
    return (await resp.json()) as WatchdogProbeResult;
  }

  it("never wakes sleeping $0 containers and injects hosted outbound egress caps on start", async () => {
    const { doInst } = await setupEnclave();
    const res = await probe(doInst, { wal_stuck: false, now_ms: 1_000_000 });
    expect(res.status).toBe("sleeping");
    expect(res.action).toBe("none");
    expect(mockControl.startCalls).toBe(0);
    expect(mockControl.containerFetchCalls).toBe(0);

    // Wake via stuck WAL -> injects default outbound egress & SOAR caps.
    mockControl.healthResponses = [Response.json({ status: "ok" })];
    const healed = await probe(doInst, {
      wal_stuck: true,
      wal_last_error: "HTTP 502 container timeout",
      now_ms: 2_000_000,
    });
    expect(healed.status).toBe("recovered");
    expect(healed.action).toBe("self_healed");
    expect(mockControl.lastStartEnv.NANO_OUTBOUND_EGRESS_RPM).toBe(
      String(DEFAULT_HOSTED_OUTBOUND_EGRESS_RPM),
    );
    expect(mockControl.lastStartEnv.NANO_OUTBOUND_EGRESS_BURST).toBe(
      String(DEFAULT_HOSTED_OUTBOUND_EGRESS_BURST),
    );
    expect(mockControl.lastStartEnv.SOAR_MAX_CONCURRENT_EXCHANGES).toBe(
      String(DEFAULT_HOSTED_SOAR_MAX_CONCURRENT_EXCHANGES),
    );
  });

  it("observes 1st failure, self-heals on 2nd consecutive failure, enforces 15m cooldown and 3/hr cap", async () => {
    const { doInst } = await setupEnclave();
    mockControl.running = true;

    // 1st failure -> observe (no restart).
    mockControl.healthResponses = [new Response("bad gateway", { status: 502 })];
    const r1 = await probe(doInst, { now_ms: 10_000_000 });
    expect(r1.status).toBe("degraded");
    expect(r1.action).toBe("observe");
    expect(r1.consecutive_failures).toBe(1);
    expect(mockControl.stopCalls).toBe(0);

    // 2nd consecutive failure -> recycle + verify /health passes -> self_healed!
    mockControl.healthResponses = [
      new Response("bad gateway", { status: 502 }),
      Response.json({ status: "ok" }),
    ];
    const r2 = await probe(doInst, { now_ms: 10_300_000 });
    expect(r2.status).toBe("recovered");
    expect(r2.action).toBe("self_healed");
    expect(r2.heals_last_hour).toBe(1);
    expect(mockControl.stopCalls).toBe(1);
    expect(mockControl.startCalls).toBe(1);

    // Another double-failure INSIDE the 15-minute cooldown -> escalate_throttled!
    mockControl.healthResponses = [new Error("socket hang up"), new Error("socket hang up")];
    await probe(doInst, { now_ms: 10_400_000 });
    const rCooldown = await probe(doInst, { now_ms: 10_500_000 });
    expect(rCooldown.status).toBe("unhealthy");
    expect(rCooldown.action).toBe("escalate_throttled");
    expect(rCooldown.reason).toContain("cooldown");

    // Heals #2 and #3 after cooldown windows pass; 4th within the same hour hits 3/hr cap!
    const t2 = 10_300_000 + SELF_HEAL_COOLDOWN_MS + 10_000;
    mockControl.healthResponses = [new Error("wedged"), Response.json({ status: "ok" })];
    expect((await probe(doInst, { now_ms: t2 })).action).toBe("self_healed");

    const t3 = t2 + SELF_HEAL_COOLDOWN_MS + 10_000;
    mockControl.healthResponses = [
      new Error("wedged"),
      new Error("wedged"),
      Response.json({ status: "ok" }),
    ];
    await probe(doInst, { now_ms: t3 - 1000 });
    expect((await probe(doInst, { now_ms: t3 })).action).toBe("self_healed");

    const t4 = t3 + SELF_HEAL_COOLDOWN_MS + 10_000; // still within 1h of 10_300_000 (45m elapsed)
    mockControl.healthResponses = [new Error("wedged"), new Error("wedged")];
    await probe(doInst, { now_ms: t4 - 1000 });
    const rCap = await probe(doInst, { now_ms: t4 });
    expect(rCap.status).toBe("unhealthy");
    expect(rCap.action).toBe("escalate_throttled");
    expect(rCap.reason).toContain("hourly cap 3/hr reached");
  });

  it("escalates with escalate_heal_failed if container stays unhealthy after recycle", async () => {
    const { doInst } = await setupEnclave();
    mockControl.running = true;
    mockControl.healthResponses = [
      new Response("down", { status: 503 }),
      new Response("down", { status: 503 }),
      new Response("still down", { status: 503 }),
    ];
    await probe(doInst, { now_ms: 50_000_000 });
    const r = await probe(doInst, { now_ms: 50_060_000 });
    expect(r.status).toBe("unhealthy");
    expect(r.action).toBe("escalate_heal_failed");
    expect(r.reason).toContain("post-recycle health check still failing");
  });
});

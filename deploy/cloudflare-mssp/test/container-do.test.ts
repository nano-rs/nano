import { describe, expect, it, vi } from "vitest";

const mockControl = {
  running: false,
  stopGracePolls: 0,
  stopping: false,
  destroyFails: false,
  startCalls: 0,
  stopCalls: 0,
  destroyCalls: 0,
  renewCalls: 0,
  getStateCalls: 0,
  startSawRunningBeforeStart: false,
  nextFetchResponse: null as Response | null,
  lastStartEnv: {} as Record<string, string>,
  lastFetchHeaders: {} as Record<string, string>,
  lastFetchPort: 0,
  containerFetchCalls: 0,
  onStartHook: null as (() => Promise<void>) | null,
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
      mockControl.getStateCalls += 1;
      if (mockControl.stopping && mockControl.stopGracePolls > 0) {
        mockControl.stopGracePolls -= 1;
        if (mockControl.stopGracePolls === 0) {
          mockControl.stopping = false;
          mockControl.running = false;
        }
        return { status: "stopping" };
      }
      return { status: mockControl.running ? "running" : "stopped" };
    }

    async startAndWaitForPorts(
      _ports?: unknown,
      _cancel?: unknown,
      startOpts?: { envVars?: Record<string, string> },
    ) {
      mockControl.startSawRunningBeforeStart = mockControl.running;
      mockControl.startCalls += 1;
      mockControl.lastStartEnv = startOpts?.envVars ?? {};
      if (mockControl.onStartHook) {
        const hook = mockControl.onStartHook;
        mockControl.onStartHook = null;
        await hook();
      }
      mockControl.running = true;
    }

    async containerFetch(req: Request, port?: number) {
      mockControl.containerFetchCalls += 1;
      mockControl.lastFetchPort = port ?? this.defaultPort;
      mockControl.lastFetchHeaders = {};
      req.headers.forEach((v, k) => {
        mockControl.lastFetchHeaders[k] = v;
      });
      if (mockControl.nextFetchResponse) {
        const custom = mockControl.nextFetchResponse;
        mockControl.nextFetchResponse = null;
        return custom;
      }
      this.renewActivityTimeout();
      const url = new URL(req.url);
      return Response.json({
        committed: true,
        segment_id: "seg-1",
        r2_key: "enclaves/01945000-0000-7000-8000-000000000001/segments/seg-1.seg",
        sha256: "a".repeat(64),
        acked_seqs: [1],
        container_path: url.pathname,
      });
    }

    async stop() {
      mockControl.stopCalls += 1;
      if (mockControl.stopGracePolls > 0) {
        mockControl.stopping = true;
      } else {
        mockControl.running = false;
      }
    }

    async destroy() {
      mockControl.destroyCalls += 1;
      if (mockControl.destroyFails) {
        throw new Error("container runtime destroy rpc timeout");
      }
      mockControl.running = false;
    }

    renewActivityTimeout() {
      mockControl.renewCalls += 1;
    }
  }
  return { Container: MockContainer };
});

import { INTERNAL_DO_SECRET_HEADER, clientIpProof } from "../src/auth.js";
import {
  CONSOLE_ACTIVITY_PERSIST_THROTTLE_MS,
  EnclaveContainerDO,
  POST_WAL_FLUSH_GRACE_SECS,
} from "../src/enclave-container-do.js";
import type { CloudflareWorkerEnv } from "../src/types.js";

const DRIVER_SECRET = "driver-secret-0123456789abcdef0123456789abcdef";

function makeFakeState() {
  const kv = new Map<string, string>();
  const waitUntilPromises: Promise<unknown>[] = [];
  let deleteAllCalls = 0;
  const sqlWritesByKey = new Map<string, number>();
  const sqlReadsByKey = new Map<string, number>();
  const sql = {
    exec: (query: string, ...args: unknown[]) => {
      if (query.includes("SELECT value FROM nano_enclave_container_cfg")) {
        const key = String(args[0]);
        sqlReadsByKey.set(key, (sqlReadsByKey.get(key) ?? 0) + 1);
        const val = kv.get(key);
        return { toArray: () => (val !== undefined ? [{ value: val }] : []) };
      }
      if (query.includes("INSERT INTO nano_enclave_container_cfg")) {
        const key = String(args[0]);
        sqlWritesByKey.set(key, (sqlWritesByKey.get(key) ?? 0) + 1);
        kv.set(key, String(args[1]));
      }
      if (query.includes("DELETE FROM nano_enclave_container_cfg")) {
        kv.clear();
      }
      return { toArray: () => [] };
    },
  };
  const ctx = {
    storage: {
      sql,
      deleteAll: async () => {
        deleteAllCalls += 1;
        kv.clear();
      },
    },
    waitUntil: (p: Promise<unknown>) => {
      waitUntilPromises.push(p);
    },
  } as unknown as DurableObjectState<{}>;
  return {
    ctx,
    kv,
    waitUntilPromises,
    sqlReadsByKey,
    sqlWritesByKey,
    getDeleteAllCalls: () => deleteAllCalls,
  };
}

describe("EnclaveContainerDO internal auth, scale-to-zero WAL grace, keepAlive, and honest shred", () => {
  it("blocks unauthenticated /__internal/* calls (P0-1), enforces 15s post-WAL-flush sleep grace (P1-7), and reports real shred errors (P1-5)", async () => {
    mockControl.running = false;
    mockControl.destroyFails = false;
    mockControl.startCalls = 0;
    mockControl.stopCalls = 0;
    mockControl.destroyCalls = 0;
    mockControl.renewCalls = 0;
    mockControl.containerFetchCalls = 0;

    const { ctx, kv, waitUntilPromises } = makeFakeState();
    const doInst = new EnclaveContainerDO(ctx, {
      CF_EDGE_DRIVER_TOKEN: DRIVER_SECRET,
    } as CloudflareWorkerEnv);
    const acmeId = "01945000-0000-7000-8000-000000000001";

    // P0-1: Unauthenticated call to /__internal/configure or /__internal/shred MUST return 403!
    const unauthCfg = await doInst.fetch(
      new Request("https://container.internal/__internal/configure", {
        method: "POST",
        body: JSON.stringify({ enclave_id: acmeId, slug: "acme" }),
      }),
    );
    expect(unauthCfg.status).toBe(403);

    // Authenticated configure with full DockerEnclaveDriver parity env vars.
    const cfgResp = await doInst.fetch(
      new Request("https://container.internal/__internal/configure", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET,
        },
        body: JSON.stringify({
          enclave_id: acmeId,
          slug: "acme",
          plan_tier: "hobby",
          container_instance_type: "standard-1",
          r2_bucket: "nano-cf-mssp-dev-acme",
          r2_endpoint: "https://acct.r2.cloudflarestorage.com",
          r2_prefix: `enclaves/${acmeId}`,
          r2_upload_mode: "direct",
          r2_access_key_id: "ak-acme",
          r2_secret_access_key: "sk-acme",
          pg_database_url: "postgres://nano_role_acme:pw@host:5432/nano_cust_acme?sslmode=require",
          jwt_secret: "jwt-secret-acme",
          encryption_key: "enc-key-acme",
          setup_token: "setup-tok-acme",
          spool_ingest_token: "spool-tok-acme",
          internal_control_token: "ctrl-tok-acme",
          mssp_broker_jwks_url: "https://mssp.nano.rs/.well-known/jwks.json",
          parent_license_json: '{"plan":"mssp","sig":"test-c05"}',
          ai_credits_per_month: 2500,
          wal_flush_port: 18080,
          initial_keep_alive_secs: 0,
          sleep_policy: { scale_to_zero: true, sleep_after_secs: 300, keep_alive: false },
        }),
      }),
    );
    expect(cfgResp.status).toBe(200);

    // Export config requires internal DO secret and returns full PersistedContainerConfig.
    const unauthExport = await doInst.fetch(
      new Request("https://container.internal/__internal/export-config"),
    );
    expect(unauthExport.status).toBe(403);
    const exportResp = await doInst.fetch(
      new Request("https://container.internal/__internal/export-config", {
        headers: { [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET },
      }),
    );
    expect(exportResp.status).toBe(200);
    expect(await exportResp.json()).toMatchObject({
      enclave_id: acmeId,
      pg_database_url: "postgres://nano_role_acme:pw@host:5432/nano_cust_acme?sslmode=require",
      parent_license_json: '{"plan":"mssp","sig":"test-c05"}',
      ai_credits_per_month: 2500,
      wal_flush_port: 18080,
    });

    const statusResp = await doInst.fetch(
      new Request("https://container.internal/__internal/status", {
        headers: { [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET },
      }),
    );
    expect(statusResp.status).toBe(200);
    expect(await statusResp.json()).toMatchObject({ configured: true, enclave_id: acmeId });

    // P1-7: Background WAL flush on sleeping Hobby container uses short 15s post-flush grace
    // (NOT 300s!) and authenticates with NANO_INTERNAL_CONTROL_TOKEN on port 18080!
    const walResp = await doInst.fetch(
      new Request("https://container.internal/__internal/wal-flush", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-nano-enclave-id": acmeId,
          [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET,
        },
        body: JSON.stringify({ enclave_id: acmeId, slug: "acme", batches: [] }),
      }),
    );
    expect(walResp.status).toBe(200);
    expect(doInst.sleepAfter).toBe(POST_WAL_FLUSH_GRACE_SECS);
    expect(mockControl.lastFetchPort).toBe(18080);
    expect(mockControl.lastFetchHeaders["authorization"]).toBe("Bearer ctrl-tok-acme");
    expect(mockControl.lastStartEnv.API_PORT).toBe("8080");
    expect(mockControl.lastStartEnv.NANO_MSSP_BROKER_JWKS_URL).toBe(
      "https://mssp.nano.rs/.well-known/jwks.json",
    );
    expect(mockControl.lastStartEnv.JWT_SECRET).toBe("jwt-secret-acme");
    expect(mockControl.lastStartEnv.NANO_SETUP_TOKEN).toBe("setup-tok-acme");
    expect(mockControl.lastStartEnv.NANO_PARENT_LICENSE_JSON).toBe(
      '{"plan":"mssp","sig":"test-c05"}',
    );
    expect(mockControl.lastStartEnv.NANO_AI_CREDITS_PER_MONTH).toBe("2500");

    // Interactive console request restores full 300s sleep window.
    await doInst.onActivityExpired();
    expect(mockControl.running).toBe(false);
    const htmlResp = await doInst.fetch(
      new Request("https://container.internal/", {
        method: "GET",
        headers: { accept: "text/html" },
      }),
    );
    expect(htmlResp.status).toBe(503);
    await Promise.all(waitUntilPromises);

    const warmResp = await doInst.fetch(
      new Request("https://container.internal/api/search", { method: "GET" }),
    );
    expect(warmResp.status).toBe(200);
    expect(doInst.sleepAfter).toBe(300);

    // P1-5: Failed container destroy MUST fail closed 500 with container_stopped: false (NEVER fake success!).
    mockControl.destroyFails = true;
    const failedShred = await doInst.fetch(
      new Request("https://container.internal/__internal/shred", {
        method: "POST",
        headers: { [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET },
      }),
    );
    expect(failedShred.status).toBe(500);
    expect(await failedShred.json()).toMatchObject({ shredded: false, container_stopped: false });
    expect(kv.size).toBeGreaterThan(0);

    // Once destroy succeeds, shred clears secrets and returns 200.
    mockControl.destroyFails = false;
    const okShred = await doInst.fetch(
      new Request("https://container.internal/__internal/shred", {
        method: "POST",
        headers: { [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET },
      }),
    );
    expect(okShred.status).toBe(200);
    expect(await okShred.json()).toEqual({ shredded: true, container_stopped: true });
    expect(kv.size).toBe(0);
  });

  it("P0-2: shredding an unconfigured container DO calls storage.deleteAll() and returns 200 with was_unconfigured:true", async () => {
    mockControl.running = false;
    mockControl.destroyFails = false;
    const { ctx, getDeleteAllCalls } = makeFakeState();
    const freshDo = new EnclaveContainerDO(ctx, {
      CF_EDGE_DRIVER_TOKEN: DRIVER_SECRET,
    } as CloudflareWorkerEnv);

    // Export config on unconfigured DO returns 404.
    const expResp = await freshDo.fetch(
      new Request("https://container.internal/__internal/export-config", {
        headers: { [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET },
      }),
    );
    expect(expResp.status).toBe(404);

    // Shred on unconfigured DO succeeds 200 with was_unconfigured: true and calls storage.deleteAll().
    const shredResp = await freshDo.fetch(
      new Request("https://container.internal/__internal/shred", {
        method: "POST",
        headers: { [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET },
      }),
    );
    expect(shredResp.status).toBe(200);
    expect(await shredResp.json()).toEqual({
      shredded: true,
      container_stopped: true,
      was_unconfigured: true,
    });
    expect(getDeleteAllCalls()).toBe(1);
  });

  it("notifies EnclaveWalDO on interactive wake/sleep (enabling 5s fast-flush & drain) without triggering awake mode during background WAL flushes", async () => {
    mockControl.running = false;
    mockControl.destroyFails = false;
    const { ctx, waitUntilPromises } = makeFakeState();
    const walNotices: Array<{ awake: boolean; awake_until_ms: number; flush_pending: boolean }> = [];
    const fakeWalNs = {
      idFromName: (name: string) => name as unknown as DurableObjectId,
      get: () => ({
        fetch: async (url: string | Request, init?: RequestInit) => {
          const rawBody = typeof url === "string" ? String(init?.body ?? "{}") : await url.text();
          const parsed = JSON.parse(rawBody) as {
            awake: boolean;
            awake_until_ms: number;
            flush_pending: boolean;
          };
          walNotices.push({
            awake: parsed.awake,
            awake_until_ms: parsed.awake_until_ms,
            flush_pending: parsed.flush_pending,
          });
          return Response.json({ ok: true });
        },
      }),
    } as unknown as DurableObjectNamespace;

    const doInst = new EnclaveContainerDO(ctx, {
      CF_EDGE_DRIVER_TOKEN: DRIVER_SECRET,
      ENCLAVE_WAL: fakeWalNs,
    } as CloudflareWorkerEnv);
    const acmeId = "01945000-0000-7000-8000-000000000001";

    await doInst.fetch(
      new Request("https://container.internal/__internal/configure", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET,
        },
        body: JSON.stringify({
          enclave_id: acmeId,
          slug: "acme",
          plan_tier: "hobby",
          initial_keep_alive_secs: 0,
          sleep_policy: { scale_to_zero: true, sleep_after_secs: 300, keep_alive: false },
        }),
      }),
    );

    // 1. Background WAL flush on sleeping container must NOT mark WAL awake.
    await doInst.fetch(
      new Request("https://container.internal/__internal/wal-flush", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-nano-enclave-id": acmeId,
          [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET,
        },
        body: JSON.stringify({ enclave_id: acmeId, slug: "acme", batches: [] }),
      }),
    );
    await Promise.all(waitUntilPromises.splice(0));
    expect(walNotices).toHaveLength(0);

    // 2. Sleep transition sends awake=false.
    await doInst.onActivityExpired();
    await Promise.all(waitUntilPromises.splice(0));
    expect(walNotices.at(-1)).toMatchObject({ awake: false, awake_until_ms: 0 });

    // 3. Interactive console wake sends awake=true + flush_pending=true to drain buffered logs immediately.
    const wakeResp = await doInst.fetch(
      new Request("https://container.internal/", {
        method: "GET",
        headers: { accept: "text/html" },
      }),
    );
    expect(wakeResp.status).toBe(503);
    await Promise.all(waitUntilPromises.splice(0));
    expect(walNotices.at(-1)).toMatchObject({ awake: true, flush_pending: true });
    expect(walNotices.at(-1)!.awake_until_ms).toBeGreaterThan(Date.now());
  });

  it("injects hosted public ingest/edge sync env vars and verifies per-enclave sync tokens", async () => {
    mockControl.running = false;
    mockControl.destroyFails = false;
    const { ctx, waitUntilPromises } = makeFakeState();
    const doInst = new EnclaveContainerDO(ctx, {
      CF_EDGE_DRIVER_TOKEN: DRIVER_SECRET,
    } as CloudflareWorkerEnv);
    const acmeId = "01945000-0000-7000-8000-000000000042";

    await doInst.fetch(
      new Request("https://container.internal/__internal/configure", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET,
        },
        body: JSON.stringify({
          enclave_id: acmeId,
          slug: "foozbah",
          plan_tier: "hobby",
          edge_public_url: "https://us-east-01.cloud.nano.rs",
          internal_control_token: "enclave-ctrl-secret-42",
        }),
      }),
    );

    await doInst.fetch(
      new Request("https://container.internal/__internal/warm", {
        method: "POST",
        headers: { [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET },
      }),
    );
    await Promise.all(waitUntilPromises.splice(0));

    expect(mockControl.lastStartEnv).toMatchObject({
      BASE_URL: "https://us-east-01.cloud.nano.rs/t/foozbah",
      NANO_INGEST_PUBLIC_BASE_URL: "https://foozbah.us-east-01.cloud.nano.rs",
      NANO_INGEST_HEC_SCHEME: "https",
      NANO_INGEST_HEC_PORT: "443",
      NANO_HOSTED_INGEST_MODE: "https_edge",
      NANO_EDGE_TOKEN_SYNC_URL: `https://us-east-01.cloud.nano.rs/internal/enclave-sync/${acmeId}/ingest-tokens`,
    });

    const bad = await doInst.fetch(
      new Request("https://container.internal/__internal/verify-sync-token", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET,
        },
        body: JSON.stringify({ enclave_id: acmeId, token: "wrong" }),
      }),
    );
    expect(bad.status).toBe(403);

    const ok = await doInst.fetch(
      new Request("https://container.internal/__internal/verify-sync-token", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET,
        },
        body: JSON.stringify({ enclave_id: acmeId, token: "enclave-ctrl-secret-42" }),
      }),
    );
    expect(ok.status).toBe(200);
    expect(await ok.json()).toEqual({ valid: true });
  });

  it("recycles an already-running container once when container env vars drift after a Worker rollout", async () => {
    mockControl.running = false;
    mockControl.destroyFails = false;
    mockControl.startCalls = 0;
    mockControl.stopCalls = 0;
    const { ctx, kv, waitUntilPromises } = makeFakeState();
    const doInst = new EnclaveContainerDO(ctx, {
      CF_EDGE_DRIVER_TOKEN: DRIVER_SECRET,
      EDGE_PUBLIC_URL: "https://us-east-01.cloud.nano.rs",
    } as CloudflareWorkerEnv);
    const acmeId = "01945000-0000-7000-8000-000000000099";

    await doInst.fetch(
      new Request("https://container.internal/__internal/configure", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET,
        },
        body: JSON.stringify({
          enclave_id: acmeId,
          slug: "foozbah",
          plan_tier: "hobby",
          internal_control_token: "enclave-ctrl-secret-99",
        }),
      }),
    );

    // Simulate a legacy pre-v2.7.4 container already running with no recorded env hash.
    mockControl.running = true;
    expect(kv.get("last_applied_env_hash")).toBeUndefined();

    const warmResp = await doInst.fetch(
      new Request("https://container.internal/__internal/warm", {
        method: "POST",
        headers: { [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET },
      }),
    );
    expect(warmResp.status).toBe(200);
    expect(await warmResp.json()).toMatchObject({ warming: true, env_refresh: true });
    await Promise.all(waitUntilPromises.splice(0));

    expect(mockControl.stopCalls).toBe(1);
    expect(mockControl.startCalls).toBe(1);
    expect(mockControl.lastStartEnv).toMatchObject({
      NANO_INGEST_PUBLIC_BASE_URL: "https://foozbah.us-east-01.cloud.nano.rs",
      PG_MAX_CONNECTIONS: "8",
      PG_MIN_CONNECTIONS: "1",
      DATABASE_MIN_CONNECTIONS: "1",
      PG_IDLE_TIMEOUT: "45",
      DATABASE_IDLE_TIMEOUT: "45",
      PG_TEST_BEFORE_ACQUIRE: "false",
      DATABASE_TEST_BEFORE_ACQUIRE: "false",
      NANO_CLOUD_PULL_ENABLED: "true",
    });
    expect(mockControl.lastStartEnv.CONNECTOR_EGRESS_DENY_HOSTS).toBe(
      mockControl.lastStartEnv.NANO_SSRF_BLOCKED_DOMAINS,
    );
    expect(kv.get("last_applied_env_hash")).toMatch(/^[0-9a-f]{64}$/);

    // Subsequent warm/request must NOT recycle again now that the env hash matches.
    const warmAgain = await doInst.fetch(
      new Request("https://container.internal/__internal/warm", {
        method: "POST",
        headers: { [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET },
      }),
    );
    expect(await warmAgain.json()).toMatchObject({ warming: true, env_refresh: false });
    await Promise.all(waitUntilPromises.splice(0));
    expect(mockControl.stopCalls).toBe(1);
    expect(mockControl.startCalls).toBe(1);
  });

  it("waits for async SIGTERM shutdown before starting replacement and maps control-plane not-listening 500 to 503", async () => {
    mockControl.running = true;
    mockControl.stopGracePolls = 2;
    mockControl.stopping = false;
    mockControl.destroyFails = false;
    mockControl.startCalls = 0;
    mockControl.stopCalls = 0;
    mockControl.startSawRunningBeforeStart = true;
    mockControl.nextFetchResponse = null;
    const { ctx, waitUntilPromises } = makeFakeState();
    const doInst = new EnclaveContainerDO(ctx, {
      CF_EDGE_DRIVER_TOKEN: DRIVER_SECRET,
      EDGE_PUBLIC_URL: "https://us-east-01.cloud.nano.rs",
    } as CloudflareWorkerEnv);
    const acmeId = "01945000-0000-7000-8000-000000000105";

    await doInst.fetch(
      new Request("https://container.internal/__internal/configure", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET,
        },
        body: JSON.stringify({
          enclave_id: acmeId,
          slug: "draining",
          plan_tier: "hobby",
          internal_control_token: "enclave-ctrl-secret-105",
        }),
      }),
    );

    // Trigger env refresh recycle; must wait for stopGracePolls to drain before startAndWaitForPorts.
    await doInst.fetch(
      new Request("https://container.internal/__internal/warm", {
        method: "POST",
        headers: { [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET },
      }),
    );
    await Promise.all(waitUntilPromises.splice(0));
    expect(mockControl.stopCalls).toBe(1);
    expect(mockControl.startCalls).toBe(1);
    expect(mockControl.startSawRunningBeforeStart).toBe(false);

    // Control plane RPC hitting Cloudflare raw plain-text 500 not-listening maps cleanly to 503 enclave_waking.
    mockControl.nextFetchResponse = new Response(
      "Error proxying request to container: The container is not listening in the TCP address 10.0.0.1:8080",
      { status: 500, headers: { "content-type": "text/plain; charset=utf-8" } },
    );
    const rpcResp = await doInst.fetch(
      new Request("https://container.internal/api/internal/mssp/quota", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ ingest_paused: true }),
      }),
    );
    expect(rpcResp.status).toBe(503);
    expect(rpcResp.headers.get("x-nano-enclave-state")).toBe("waking");
    expect(await rpcResp.json()).toMatchObject({ code: "enclave_waking", enclave_slug: "draining" });
  });

  it("forwards Worker-secret SENTRY_DSN into container env without persisting it in SQLite and blocks restricted jurisdictions by default", async () => {
    const sampleDsn = "https://pub123@o99999.ingest.us.sentry.io/4500123456";
    mockControl.running = false;
    mockControl.stopping = false;
    mockControl.stopGracePolls = 0;
    mockControl.startCalls = 0;
    mockControl.stopCalls = 0;
    mockControl.lastStartEnv = {};
    mockControl.nextFetchResponse = new Response(JSON.stringify({ ok: true }), { status: 200 });

    const { ctx, kv, waitUntilPromises } = makeFakeState();
    const doInst = new EnclaveContainerDO(ctx, {
      CF_EDGE_DRIVER_TOKEN: DRIVER_SECRET,
      CELL_ID: "prod-us-east-01",
      SENTRY_DSN: sampleDsn,
      SENTRY_RELEASE: "2.7.1",
    } as any);

    await doInst.fetch(
      new Request("https://container.internal/__internal/configure", {
        method: "POST",
        headers: {
          [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          enclave_id: "01950000-0000-7000-8000-000000000777",
          slug: "sentry-check",
          plan_tier: "startup",
          r2_bucket: "nano-enclave-sentry-check",
          r2_endpoint: "https://acct.r2.cloudflarestorage.com",
          r2_prefix: "enclaves/01950000-0000-7000-8000-000000000777",
          r2_upload_mode: "direct",
          pg_database_url: "postgres://nano_role_sc:pw@host:5432/nano_cust_sc?sslmode=require",
        }),
      }),
    );

    const warmResp = await doInst.fetch(
      new Request("https://container.internal/__internal/warm", {
        method: "POST",
        headers: { [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET },
      }),
    );
    expect(warmResp.status).toBe(200);
    await Promise.all(waitUntilPromises.splice(0));

    expect(mockControl.lastStartEnv).toMatchObject({
      NANO_CELL_ID: "prod-us-east-01",
      SENTRY_DSN: sampleDsn,
      SENTRY_ENVIRONMENT: "hosted-prod-us-east-01",
      SENTRY_RELEASE: "2.7.1",
    });

    // SENTRY_DSN MUST NEVER be persisted in SQLite config or returned by /export-config
    const persistedRaw = JSON.stringify([...kv.entries()]);
    expect(persistedRaw).not.toContain(sampleDsn);
    const expResp = await doInst.fetch(
      new Request("https://container.internal/__internal/export-config", {
        headers: { [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET },
      }),
    );
    expect(await expResp.text()).not.toContain(sampleDsn);

    // Restricted jurisdiction (EU) MUST omit SENTRY_DSN unless SENTRY_ALLOW_RESTRICTED_JURISDICTION="true"
    mockControl.running = false;
    mockControl.lastStartEnv = {};
    const { ctx: euCtx, waitUntilPromises: euWait } = makeFakeState();
    const euInst = new EnclaveContainerDO(euCtx, {
      CF_EDGE_DRIVER_TOKEN: DRIVER_SECRET,
      CELL_ID: "prod-eu-west-01",
      DO_JURISDICTION: "eu",
      SENTRY_DSN: sampleDsn,
    } as any);
    await euInst.fetch(
      new Request("https://container.internal/__internal/configure", {
        method: "POST",
        headers: {
          [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          enclave_id: "01950000-0000-7000-8000-000000000778",
          slug: "sentry-eu",
          plan_tier: "startup",
          r2_bucket: "nano-enclave-sentry-eu",
          r2_endpoint: "https://acct.r2.cloudflarestorage.com",
          r2_prefix: "enclaves/01950000-0000-7000-8000-000000000778",
          r2_upload_mode: "direct",
          pg_database_url: "postgres://nano_role_eu:pw@host:5432/nano_cust_eu?sslmode=require",
        }),
      }),
    );
    await euInst.fetch(
      new Request("https://container.internal/__internal/warm", {
        method: "POST",
        headers: { [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET },
      }),
    );
    await Promise.all(euWait.splice(0));
    expect(mockControl.lastStartEnv?.NANO_CELL_ID).toBe("prod-eu-west-01");
    expect(mockControl.lastStartEnv?.SENTRY_DSN).toBeUndefined();
  });

  it("treats ctx.container.running === false as sleeping even when cached getState() lags as healthy", async () => {
    mockControl.running = true; // simulated stale getState() returning "healthy"
    const { ctx } = makeFakeState();
    (ctx as unknown as { container?: { running: boolean } }).container = { running: false };
    const doInst = new EnclaveContainerDO(ctx, {
      CF_EDGE_DRIVER_TOKEN: DRIVER_SECRET,
      CELL_ID: "prod-us-east-01",
    } as any);

    await doInst.fetch(
      new Request("https://container.internal/__internal/configure", {
        method: "POST",
        headers: {
          [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          enclave_id: "01950000-0000-7000-8000-000000000779",
          slug: "stale-state-check",
          plan_tier: "hobby",
          r2_bucket: "nano-enclave-stale-check",
          r2_endpoint: "https://acct.r2.cloudflarestorage.com",
          r2_prefix: "enclaves/01950000-0000-7000-8000-000000000779",
          r2_upload_mode: "direct",
          pg_database_url: "postgres://nano_role_ss:pw@host:5432/nano_cust_ss?sslmode=require",
        }),
      }),
    );

    const statusResp = await doInst.fetch(
      new Request("https://container.internal/__internal/status", {
        headers: { [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET },
      }),
    );
    expect(statusResp.status).toBe(200);
    const snap = (await statusResp.json()) as { state: string };
    expect(snap.state).toBe("sleeping");

    const noWakeResp = await doInst.fetch(
      new Request("https://us-east-01.cloud.nano.rs/t/stale-state-check/health", {
        headers: { "x-nano-no-wake": "true" },
      }),
    );
    expect(noWakeResp.status).toBe(503);
    const body = (await noWakeResp.json()) as { code: string };
    expect(body.code).toBe("enclave_sleeping");
  });

  it("enables per-enclave R2 SSE-C HKDF and injects hosted edge/R2/PG SSRF blocked domains into container env", async () => {
    mockControl.running = false;
    mockControl.stopping = false;
    mockControl.stopGracePolls = 0;
    mockControl.startCalls = 0;
    mockControl.stopCalls = 0;
    mockControl.lastStartEnv = {};
    mockControl.nextFetchResponse = new Response(JSON.stringify({ ok: true }), { status: 200 });

    const { ctx, waitUntilPromises } = makeFakeState();
    const doInst = new EnclaveContainerDO(ctx, {
      CF_EDGE_DRIVER_TOKEN: DRIVER_SECRET,
      CELL_ID: "prod-us-east-01",
      EDGE_PUBLIC_URL: "https://us-east-01.cloud.nano.rs",
      SPIFFE_TRUST_DOMAIN: "cloud.nano.rs",
    } as any);

    await doInst.fetch(
      new Request("https://container.internal/__internal/configure", {
        method: "POST",
        headers: {
          [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          enclave_id: "01950000-0000-7000-8000-000000000888",
          slug: "ssec-check",
          plan_tier: "startup",
          r2_bucket: "nano-enclave-ssec-check",
          r2_endpoint: "https://156f6c44a634420513a63a3929ea201d.r2.cloudflarestorage.com",
          r2_prefix: "enclaves/01950000-0000-7000-8000-000000000888",
          r2_upload_mode: "direct",
          pg_database_url: "postgres://nano_role_ssec:pw@aws-us-east-1.pg.psdb.cloud:5432/nano_cust_ssec?sslmode=require",
          encryption_key: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
          mssp_control_plane_url: "https://cp-us-east-01.cloud.nano.rs",
        }),
      }),
    );

    const warmResp = await doInst.fetch(
      new Request("https://container.internal/__internal/warm", {
        method: "POST",
        headers: { [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET },
      }),
    );
    expect(warmResp.status).toBe(200);
    await Promise.all(waitUntilPromises.splice(0));

    expect(mockControl.lastStartEnv.NANO_COLD_TIER_SSE_C_MODE).toBe("enclave_hkdf");
    expect(mockControl.lastStartEnv.NANO_COLD_TIER_SSE_C_ALLOW_LEGACY_UNENCRYPTED_READS).toBe("true");
    const blocked = (mockControl.lastStartEnv.NANO_SSRF_BLOCKED_DOMAINS ?? "").split(",");
    expect(blocked).toContain("cloud.nano.rs");
    expect(blocked).toContain("us-east-01.cloud.nano.rs");
    expect(blocked).toContain("cp-us-east-01.cloud.nano.rs");
    expect(blocked).toContain("156f6c44a634420513a63a3929ea201d.r2.cloudflarestorage.com");
    expect(blocked).toContain("156f6c44a634420513a63a3929ea201d.eu.r2.cloudflarestorage.com");
    expect(blocked).toContain("156f6c44a634420513a63a3929ea201d.fedramp.r2.cloudflarestorage.com");
    expect(blocked).toContain("aws-us-east-1.pg.psdb.cloud");
  });

  it("caches desired env hash (invalidated on /__internal/configure), throttles last_console_activity_ms SQLite writes to 30s, and skips getState() on awake fast-path", async () => {
    vi.useFakeTimers();
    const baseNow = 1_770_000_000_000;
    vi.setSystemTime(baseNow);
    const digestSpy = vi.spyOn(crypto.subtle, "digest");
    try {
      mockControl.running = false;
      mockControl.stopping = false;
      mockControl.stopGracePolls = 0;
      mockControl.startCalls = 0;
      mockControl.stopCalls = 0;
      mockControl.getStateCalls = 0;
      mockControl.lastStartEnv = {};
      mockControl.nextFetchResponse = null;

      const { ctx, kv, waitUntilPromises, sqlReadsByKey, sqlWritesByKey } = makeFakeState();
      const runtimeContainer = { running: false };
      (ctx as unknown as { container?: { running: boolean } }).container = runtimeContainer;

      const doInst = new EnclaveContainerDO(ctx, {
        CF_EDGE_DRIVER_TOKEN: DRIVER_SECRET,
        EDGE_PUBLIC_URL: "https://us-east-01.cloud.nano.rs",
      } as CloudflareWorkerEnv);
      const acmeId = "01950000-0000-7000-8000-000000000999";

      await doInst.fetch(
        new Request("https://container.internal/__internal/configure", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET,
          },
          body: JSON.stringify({
            enclave_id: acmeId,
            slug: "hotpath",
            plan_tier: "startup",
            r2_bucket: "nano-enclave-hotpath",
            r2_endpoint: "https://acct.r2.cloudflarestorage.com",
            r2_prefix: `enclaves/${acmeId}`,
            r2_upload_mode: "direct",
            pg_database_url: "postgres://nano_role_hp:pw@host:5432/nano_cust_hp?sslmode=require",
            retention_days: 30,
          }),
        }),
      );

      // Wake once via /__internal/warm so container is awake and env hash is cached & applied.
      await doInst.fetch(
        new Request("https://container.internal/__internal/warm", {
          method: "POST",
          headers: { [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET },
        }),
      );
      await Promise.all(waitUntilPromises.splice(0));
      runtimeContainer.running = true;
      expect(mockControl.startCalls).toBe(1);

      // Snapshot baseline counters before hot-path traffic.
      const digestBefore = digestSpy.mock.calls.length;
      const getStateBefore = mockControl.getStateCalls;
      const configReadsBefore = sqlReadsByKey.get("config_json") ?? 0;
      const appliedReadsBefore = sqlReadsByKey.get("last_applied_env_hash") ?? 0;
      const consoleWritesBefore = sqlWritesByKey.get("last_console_activity_ms") ?? 0;

      // 1st interactive request persists last_console_activity_ms once, with 0 extra SHA-256 / getState / config reads.
      const r1 = await doInst.fetch(new Request("https://us-east-01.cloud.nano.rs/t/hotpath/api/alerts"));
      expect(r1.status).toBe(200);
      expect(sqlWritesByKey.get("last_console_activity_ms") ?? 0).toBe(consoleWritesBefore + 1);
      expect(kv.get("last_console_activity_ms")).toBe(String(baseNow));
      expect(digestSpy.mock.calls.length).toBe(digestBefore);
      expect(mockControl.getStateCalls).toBe(getStateBefore);
      expect(sqlReadsByKey.get("config_json") ?? 0).toBe(configReadsBefore);
      expect(sqlReadsByKey.get("last_applied_env_hash") ?? 0).toBe(appliedReadsBefore);

      // Next 4 requests within 30s update in-memory activity but perform ZERO SQLite writes, ZERO getState() calls, and ZERO SHA-256 hashes.
      for (let i = 1; i <= 4; i++) {
        vi.setSystemTime(baseNow + i * 5_000);
        const r = await doInst.fetch(new Request(`https://us-east-01.cloud.nano.rs/t/hotpath/api/search?i=${i}`));
        expect(r.status).toBe(200);
      }
      expect(sqlWritesByKey.get("last_console_activity_ms") ?? 0).toBe(consoleWritesBefore + 1);
      expect(digestSpy.mock.calls.length).toBe(digestBefore);
      expect(mockControl.getStateCalls).toBe(getStateBefore);

      // Status snapshot reflects fresh in-memory last_console_activity_ms even before the 30s SQLite flush.
      const statusMid = await doInst.fetch(
        new Request("https://container.internal/__internal/status", {
          headers: { [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET },
        }),
      );
      expect((await statusMid.json()) as { last_console_activity_ms: number }).toMatchObject({
        last_console_activity_ms: baseNow + 20_000,
      });

      // After 30s elapse, the next interactive request flushes last_console_activity_ms to SQLite once.
      vi.setSystemTime(baseNow + CONSOLE_ACTIVITY_PERSIST_THROTTLE_MS);
      const rAfter30s = await doInst.fetch(new Request("https://us-east-01.cloud.nano.rs/t/hotpath/api/rules"));
      expect(rAfter30s.status).toBe(200);
      expect(sqlWritesByKey.get("last_console_activity_ms") ?? 0).toBe(consoleWritesBefore + 2);
      expect(kv.get("last_console_activity_ms")).toBe(String(baseNow + CONSOLE_ACTIVITY_PERSIST_THROTTLE_MS));

      // Updating config via /__internal/configure MUST invalidate cached desiredEnvHash and trigger a container recycle on next warm/request.
      const hashBeforeUpdate = kv.get("last_applied_env_hash");
      await doInst.fetch(
        new Request("https://container.internal/__internal/configure", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET,
          },
          body: JSON.stringify({
            enclave_id: acmeId,
            slug: "hotpath",
            retention_days: 90,
          }),
        }),
      );

      const warmAfterUpdate = await doInst.fetch(
        new Request("https://container.internal/__internal/warm", {
          method: "POST",
          headers: { [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET },
        }),
      );
      expect(await warmAfterUpdate.json()).toMatchObject({ warming: true, env_refresh: true });
      await Promise.all(waitUntilPromises.splice(0));
      expect(mockControl.stopCalls).toBe(1);
      expect(mockControl.startCalls).toBe(2);
      expect(mockControl.lastStartEnv.NANO_RETENTION_DAYS).toBe("90");
      expect(kv.get("last_applied_env_hash")).not.toBe(hashBeforeUpdate);

      // Platform eviction (ctx.container.running === false) still overrides cached runtimeState === "awake" immediately.
      runtimeContainer.running = false;
      const evictedResp = await doInst.fetch(
        new Request("https://us-east-01.cloud.nano.rs/t/hotpath/health", {
          headers: { "x-nano-no-wake": "true" },
        }),
      );
      expect(evictedResp.status).toBe(503);
      expect(await evictedResp.json()).toMatchObject({ code: "enclave_sleeping" });
    } finally {
      digestSpy.mockRestore();
      vi.useRealTimers();
    }
  });

  it("P1-1: prevents cachedDesiredEnv poisoning when stale config races with /__internal/configure", async () => {
    mockControl.running = false;
    mockControl.destroyFails = false;
    mockControl.startCalls = 0;
    mockControl.stopCalls = 0;
    mockControl.destroyCalls = 0;
    mockControl.onStartHook = null;

    const { ctx } = makeFakeState();
    const doInst = new EnclaveContainerDO(ctx, {
      CF_EDGE_DRIVER_TOKEN: DRIVER_SECRET,
    } as CloudflareWorkerEnv);
    const acmeId = "01945000-0000-7000-8000-000000000011";

    await doInst.fetch(
      new Request("https://container.internal/__internal/configure", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET,
        },
        body: JSON.stringify({
          enclave_id: acmeId,
          slug: "poison-race",
          plan_tier: "hobby",
          retention_days: 30,
          initial_keep_alive_secs: 0,
        }),
      }),
    );

    const internal = doInst as unknown as {
      loadConfig: () => Record<string, unknown> | null;
      getDesiredEnv: (cfg: Record<string, unknown>) => Promise<{ envVars: Record<string, string>; hash: string }>;
    };
    const staleCfg = internal.loadConfig()!;

    // Update config to retention_days=180; clears cachedDesiredEnv and advances configVersion.
    await doInst.fetch(
      new Request("https://container.internal/__internal/configure", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET,
        },
        body: JSON.stringify({
          enclave_id: acmeId,
          slug: "poison-race",
          plan_tier: "hobby",
          retention_days: 180,
          initial_keep_alive_secs: 0,
        }),
      }),
    );

    // An in-flight caller holding the old `staleCfg` invokes getDesiredEnv(staleCfg).
    // Even though configVersion doesn't change during this call, it MUST NOT poison cachedDesiredEnv!
    const staleRes = await internal.getDesiredEnv(staleCfg);
    expect(staleRes.envVars.NANO_RETENTION_DAYS).toBe("30");

    // Subsequent call with the current config MUST compute retention_days=180, NOT return the poisoned 30!
    const freshCfg = internal.loadConfig()!;
    const freshRes = await internal.getDesiredEnv(freshCfg);
    expect(freshRes.envVars.NANO_RETENTION_DAYS).toBe("180");
    expect(freshRes.hash).not.toBe(staleRes.hash);
  });

  it("P1-1: prevents shred-race resurrection during in-flight wake (unconditional destroy, no SQLite/WAL resurrection)", async () => {
    mockControl.running = false;
    mockControl.destroyFails = false;
    mockControl.startCalls = 0;
    mockControl.stopCalls = 0;
    mockControl.destroyCalls = 0;
    mockControl.onStartHook = null;

    const { ctx, kv, waitUntilPromises } = makeFakeState();
    const runtimeContainer = { running: false };
    (ctx as unknown as { container?: { running?: boolean } }).container = runtimeContainer;

    const walNotices: Array<{ awake: boolean }> = [];
    const fakeWalNs = {
      idFromName: (name: string) => name as unknown as DurableObjectId,
      get: () => ({
        fetch: async (_url: string | Request, init?: RequestInit) => {
          const parsed = JSON.parse(String(init?.body ?? "{}")) as { awake: boolean };
          walNotices.push({ awake: parsed.awake });
          return Response.json({ ok: true });
        },
      }),
    } as unknown as DurableObjectNamespace;

    const doInst = new EnclaveContainerDO(ctx, {
      CF_EDGE_DRIVER_TOKEN: DRIVER_SECRET,
      ENCLAVE_WAL: fakeWalNs,
    } as CloudflareWorkerEnv);
    const acmeId = "01945000-0000-7000-8000-000000000012";

    await doInst.fetch(
      new Request("https://container.internal/__internal/configure", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET,
        },
        body: JSON.stringify({
          enclave_id: acmeId,
          slug: "shred-race",
          plan_tier: "hobby",
          initial_keep_alive_secs: 0,
        }),
      }),
    );

    // Trigger /__internal/shred mid-boot while startAndWaitForPorts is awaiting and
    // ctx.container.running is STILL false!
    let shredStatus = 0;
    mockControl.onStartHook = async () => {
      const shredResp = await doInst.fetch(
        new Request("https://container.internal/__internal/shred", {
          method: "POST",
          headers: { [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET },
        }),
      );
      shredStatus = shredResp.status;
    };

    const wakeResp = await doInst.fetch(
      new Request("https://us-east-01.cloud.nano.rs/t/shred-race/api/search?wake=1", {
        method: "GET",
      }),
    );
    await Promise.all(waitUntilPromises.splice(0));

    expect(shredStatus).toBe(200);
    expect(wakeResp.status).toBe(404);
    // destroy() must have been called BOTH unconditionally during /__internal/shred AND
    // immediately after startAndWaitForPorts resolved into a shredded state!
    expect(mockControl.destroyCalls).toBeGreaterThanOrEqual(2);
    expect(mockControl.running).toBe(false);
    // Zero resurrected metadata rows in SQLite and zero awake WAL notifications!
    expect(kv.size).toBe(0);
    expect(walNotices.filter((n) => n.awake)).toHaveLength(0);

    // Status remains unconfigured (404), never resurrected to awake/sleeping.
    const statusAfter = await doInst.fetch(
      new Request("https://container.internal/__internal/status", {
        headers: { [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET },
      }),
    );
    expect(statusAfter.status).toBe(404);
  });

  it("NAN-6322: passes a client address on only when the current Worker proves it, and can turn the enclave's allowlist off", async () => {
    mockControl.running = false;
    mockControl.onStartHook = null;
    const { ctx } = makeFakeState();
    const doInst = new EnclaveContainerDO(ctx, { CF_EDGE_DRIVER_TOKEN: DRIVER_SECRET } as CloudflareWorkerEnv);
    const enclaveId = "01945000-0000-7000-8000-000000000012";
    const configure = (extra: Record<string, unknown>) =>
      doInst.fetch(
        new Request("https://container.internal/__internal/configure", {
          method: "POST",
          headers: { "content-type": "application/json", [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET },
          body: JSON.stringify({ enclave_id: enclaveId, slug: "acme", plan_tier: "hobby", ...extra }),
        }),
      );
    // What the container's nginx receives for a request with these headers.
    const seenByContainer = async (headers: Record<string, string>) => {
      const req = () =>
        new Request("https://enclave-container.internal/api/rules", {
          headers: { ...headers, "x-nano-wait-for-wake": "true" },
        });
      expect((await doInst.fetch(req())).status).toBe(200);
      const { ["x-nano-client-ip"]: ip, ["x-nano-client-ip-proof"]: proof } = mockControl.lastFetchHeaders;
      return { ip, proof };
    };
    await configure({});

    const ip = "198.51.100.7";
    const fromWorker = (await clientIpProof(DRIVER_SECRET, enclaveId, ip))!;
    const proven = await seenByContainer({ "x-nano-client-ip": ip, "x-nano-client-ip-proof": fromWorker });
    const token = mockControl.lastStartEnv.NANO_CLIENT_IP_PROOF_TOKEN;
    expect(token).toMatch(/^[0-9a-f]{64}$/);
    expect(proven).toEqual({ ip, proof: token });
    expect(fromWorker).not.toBe(token);
    expect(mockControl.lastStartEnv.NANO_IP_ALLOWLIST_DISABLED).toBeUndefined();

    // The Worker could not measure an address: proven, but empty.
    const unknown = (await clientIpProof(DRIVER_SECRET, enclaveId, ""))!;
    expect(await seenByContainer({ "x-nano-client-ip-proof": unknown })).toEqual({ ip: undefined, proof: token });

    // An older Worker passes on what the client claims: no proof, a guess, or proof for another
    // address or enclave.
    const otherEnclave = (await clientIpProof(DRIVER_SECRET, "01945000-0000-7000-8000-000000000013", ip))!;
    const unproven: Record<string, string>[] = [
      { "x-nano-client-ip": ip },
      { "x-nano-client-ip": ip, "x-nano-client-ip-proof": "guess" },
      { "x-nano-client-ip": "203.0.113.9", "x-nano-client-ip-proof": fromWorker },
      { "x-nano-client-ip": ip, "x-nano-client-ip-proof": otherEnclave },
    ];
    for (const headers of unproven) {
      expect(await seenByContainer(headers)).toEqual({ ip: undefined, proof: undefined });
    }

    // Break-glass: the container restarts without its allowlist, and with it again when cleared.
    const starts = mockControl.startCalls;
    await configure({ ip_allowlist_disabled: true });
    await seenByContainer({});
    expect(mockControl.lastStartEnv.NANO_IP_ALLOWLIST_DISABLED).toBe("true");
    expect(mockControl.lastStartEnv.NANO_CLIENT_IP_PROOF_TOKEN).toBe(token);
    await configure({ ip_allowlist_disabled: false });
    await seenByContainer({});
    expect(mockControl.lastStartEnv.NANO_IP_ALLOWLIST_DISABLED).toBeUndefined();
    expect(mockControl.startCalls).toBe(starts + 2);
  });
});

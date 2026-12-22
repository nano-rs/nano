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
  startSawRunningBeforeStart: false,
  nextFetchResponse: null as Response | null,
  lastStartEnv: {} as Record<string, string>,
  lastFetchHeaders: {} as Record<string, string>,
  lastFetchPort: 0,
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

import { INTERNAL_DO_SECRET_HEADER } from "../src/auth.js";
import { EnclaveContainerDO, POST_WAL_FLUSH_GRACE_SECS } from "../src/enclave-container-do.js";
import type { CloudflareWorkerEnv } from "../src/types.js";

const DRIVER_SECRET = "driver-secret-0123456789abcdef0123456789abcdef";

function makeFakeState() {
  const kv = new Map<string, string>();
  const waitUntilPromises: Promise<unknown>[] = [];
  let deleteAllCalls = 0;
  const sql = {
    exec: (query: string, ...args: unknown[]) => {
      if (query.includes("SELECT value FROM nano_enclave_container_cfg")) {
        const key = String(args[0]);
        const val = kv.get(key);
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
  return { ctx, kv, waitUntilPromises, getDeleteAllCalls: () => deleteAllCalls };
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
      PG_MIN_CONNECTIONS: "0",
      PG_IDLE_TIMEOUT: "60",
    });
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
});

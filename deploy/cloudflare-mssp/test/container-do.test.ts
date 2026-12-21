import { describe, expect, it, vi } from "vitest";

const mockControl = {
  running: false,
  destroyFails: false,
  startCalls: 0,
  stopCalls: 0,
  destroyCalls: 0,
  renewCalls: 0,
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

    async containerFetch(req: Request, port?: number) {
      mockControl.containerFetchCalls += 1;
      mockControl.lastFetchPort = port ?? this.defaultPort;
      mockControl.lastFetchHeaders = {};
      req.headers.forEach((v, k) => {
        mockControl.lastFetchHeaders[k] = v;
      });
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
      mockControl.running = false;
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
});

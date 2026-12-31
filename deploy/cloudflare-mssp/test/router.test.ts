import { beforeEach, describe, expect, it, vi } from "vitest";
import { renderWakingEnclaveHtml } from "../src/waking-page.js";
import { INTERNAL_DO_SECRET_HEADER, sha256Hex } from "../src/auth.js";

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
    running = false;
    constructor(ctx: DurableObjectState<{}>, env: unknown) {
      this.ctx = ctx;
      this.env = env;
    }
    async getState() {
      return { status: this.running ? "running" : "stopped" };
    }
    async startAndWaitForPorts() {
      this.running = true;
    }
    async containerFetch(req: Request) {
      return Response.json({
        proxied: true,
        path: new URL(req.url).pathname,
        headers: Object.fromEntries(req.headers),
      });
    }
    async stop() {
      this.running = false;
    }
    async destroy() {
      this.running = false;
    }
    renewActivityTimeout() {}
  },
}));

import { EnclaveContainerDO } from "../src/enclave-container-do.js";
import { EnclaveRegistryDO } from "../src/enclave-registry-do.js";
import {
  allContainerNamespaces,
  clearRouteCacheForTest,
  handleWorkerFetch,
} from "../src/index.js";
import type {
  CloudflareWorkerEnv,
  EnclaveRouteRecord,
  PersistedContainerConfig,
} from "../src/types.js";

const DRIVER_SECRET = "driver-secret-0123456789abcdef0123456789abcdef";
const ACME_ID = "01945000-0000-7000-8000-000000000001";
const GLOBEX_ID = "01945000-0000-7000-8000-000000000002";

function makeRealRegistryDo(env: CloudflareWorkerEnv): {
  registry: EnclaveRegistryDO;
  routes: Map<string, EnclaveRouteRecord>;
} {
  const routes = new Map<string, EnclaveRouteRecord>();
  const sql = {
    exec: (rawQuery: string, ...args: unknown[]) => {
      const q = rawQuery.replace(/\s+/g, " ").trim();
      if (q.startsWith("CREATE TABLE")) return { toArray: () => [] };
      if (q === "SELECT route_json FROM enclaves ORDER BY slug ASC") {
        const sorted = Array.from(routes.values()).sort((a, b) => a.slug.localeCompare(b.slug));
        return { toArray: () => sorted.map((r) => ({ route_json: JSON.stringify(r) })) };
      }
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
      if (q.startsWith("UPDATE enclaves SET route_json = ?")) {
        const rec = JSON.parse(String(args[0])) as EnclaveRouteRecord;
        const slug = String(args[2]);
        if (routes.has(slug)) routes.set(slug, rec);
        return { toArray: () => [] };
      }
      if (q.startsWith("DELETE FROM enclaves WHERE slug = ?")) {
        routes.delete(String(args[0]));
        return { toArray: () => [] };
      }
      return { toArray: () => [] };
    },
  };
  const ctx = { storage: { sql } } as unknown as DurableObjectState;
  return { registry: new EnclaveRegistryDO(ctx, env), routes };
}

function makeRealContainerDoInstance(env: CloudflareWorkerEnv): EnclaveContainerDO {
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
    storage: {
      sql,
      deleteAll: async () => {
        kv.clear();
      },
    },
    waitUntil: () => {},
  } as unknown as DurableObjectState<{}>;
  return new EnclaveContainerDO(ctx, env);
}

function makeFakeEnv(opts?: {
  allowBenchBridge?: boolean;
  failShredContainer?: boolean;
  failShredNamespace?: string;
  failConfigureNamespace?: string;
  onWalConfigure?: () => Promise<void>;
  failWalConfigure?: boolean;
}) {
  const walLogs = new Map<string, Array<{ body: Record<string, unknown>; headers: Record<string, string> }>>();
  const walShredCalls: string[] = [];
  const containerShredCalls: string[] = [];
  const realContainers = new Map<string, EnclaveContainerDO>();
  const routedNamespaces: string[] = [];
  const r2Objects = new Map<string, Uint8Array>();

  const makeNamespace = (
    handler: (name: string, req: Request) => Promise<Response>,
  ): DurableObjectNamespace =>
    ({
      idFromName: (name: string) => ({ toString: () => name }) as DurableObjectId,
      get: (id: DurableObjectId) =>
        ({
          fetch: (input: RequestInfo | URL, init?: RequestInit) => {
            const req = input instanceof Request ? input : new Request(String(input), init);
            return handler(id.toString(), req);
          },
        }) as DurableObjectStub,
    }) as DurableObjectNamespace;

  const makeContainerNs = (label: string) =>
    makeNamespace(async (name, req) => {
      const key = `${label}:${name}`;
      routedNamespaces.push(key);
      const pathname = new URL(req.url).pathname;
      if (pathname === "/__internal/shred") {
        containerShredCalls.push(key);
        if (opts?.failShredContainer || opts?.failShredNamespace === label) {
          return Response.json({ shredded: false, container_stopped: false, error: "mock shred fail" }, { status: 500 });
        }
      }
      if (pathname === "/__internal/configure" && opts?.failConfigureNamespace === label) {
        return Response.json({ error: "mock configure fail" }, { status: 500 });
      }
      let inst = realContainers.get(key);
      if (!inst) {
        inst = makeRealContainerDoInstance(env);
        realContainers.set(key, inst);
      }
      return inst.fetch(req);
    });

  let registryBundle: { registry: EnclaveRegistryDO; routes: Map<string, EnclaveRouteRecord> };

  const env: CloudflareWorkerEnv = {
    CF_EDGE_DRIVER_TOKEN: DRIVER_SECRET,
    SPIFFE_TRUST_DOMAIN: "cloud.nano.rs",
    EDGE_PUBLIC_URL: "https://cloud.nano.test",
    ALLOW_SHARED_STAGE_BUCKET_BENCH: opts?.allowBenchBridge ? "true" : undefined,
    ENCLAVE_REGISTRY: makeNamespace(async (_name, req) => registryBundle.registry.fetch(req)),
    ENCLAVE_WAL: makeNamespace(async (name, req) => {
      const url = new URL(req.url);
      if (url.pathname === "/configure") {
        if (opts?.onWalConfigure) await opts.onWalConfigure();
        if (opts?.failWalConfigure) return Response.json({ error: "mock WAL fail" }, { status: 500 });
        return Response.json({ ok: true });
      }
      if (url.pathname === "/append") {
        const body = (await req.json()) as Record<string, unknown>;
        const hdrs: Record<string, string> = {};
        req.headers.forEach((v, k) => {
          hdrs[k.toLowerCase()] = v;
        });
        const list = walLogs.get(name) ?? [];
        list.push({ body, headers: hdrs });
        walLogs.set(name, list);
        return Response.json({
          accepted: true,
          duplicate: false,
          batch_id: String(body.batch_id ?? ""),
          seq: list.length,
          pending_batches: list.length,
          pending_bytes: 128,
          flush_triggered: false,
        });
      }
      if (url.pathname === "/shred") {
        walShredCalls.push(name);
        const n = (walLogs.get(name) ?? []).length;
        walLogs.delete(name);
        return Response.json({ shredded: true, deleted_batches: n });
      }
      return Response.json({ pending_batches: (walLogs.get(name) ?? []).length });
    }),
    ENCLAVE_CONTAINER: makeContainerNs("default"),
    ENCLAVE_CONTAINER_STD1: makeContainerNs("std1"),
    ENCLAVE_CONTAINER_STD2: makeContainerNs("std2"),
    ENCLAVE_CONTAINER_STD3: makeContainerNs("std3"),
    ENCLAVE_CONTAINER_STD4: makeContainerNs("std4"),
    R2_STAGE_BUCKET: {
      put: async (key: string, value: ArrayBuffer | Uint8Array) => {
        const bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
        r2Objects.set(key, bytes);
        return {} as R2Object;
      },
      get: async (key: string) => {
        const bytes = r2Objects.get(key);
        if (!bytes) return null;
        return {
          body: new ReadableStream({
            start(ctrl) {
              ctrl.enqueue(bytes);
              ctrl.close();
            },
          }),
          httpEtag: '"etag-1"',
          httpMetadata: { contentType: "application/octet-stream" },
        } as unknown as R2ObjectBody;
      },
    } as unknown as R2Bucket,
  };

  registryBundle = makeRealRegistryDo(env);

  return {
    env,
    registry: registryBundle.registry,
    routes: registryBundle.routes,
    walLogs,
    walShredCalls,
    containerShredCalls,
    realContainers,
    routedNamespaces,
    r2Objects,
  };
}

describe("Cloudflare Edge Router security invariants (backed by REAL EnclaveRegistryDO + EnclaveContainerDO)", () => {
  beforeEach(() => {
    clearRouteCacheForTest();
  });

  it("blocks P0-1 (/t/<slug>/__internal/*, /internal/*, /api/internal/*) against a REAL EnclaveContainerDO, forwards X-Source-Type / X-Splunk-Sourcetype, and enforces per-tier container routing", async () => {
    const { env, walLogs, routedNamespaces, containerShredCalls } = makeFakeEnv();
    const acmeToken = "nit_acme_token_111111111111111111111111";
    const globexToken = "nit_globex_token_2222222222222222222222";
    const acmeBridgeToken = "bridge-acme-secret-11111111111111111111";

    // Reject worker_binding in production (Fable P1-15).
    const badMode = await handleWorkerFetch(
      new Request("https://cloud.nano.test/internal/cf-driver/enclaves/acme", {
        method: "PUT",
        headers: { authorization: `Bearer ${DRIVER_SECRET}`, "content-type": "application/json" },
        body: JSON.stringify({
          enclave_id: ACME_ID,
          slug: "acme",
          status: "active",
          plan_tier: "hobby",
          ingest_paused: false,
          eps_cap: 30,
          bytes_per_sec_cap: 100_000,
          r2_bucket: "nano-cf-mssp-dev-acme",
          r2_endpoint: "https://acct.r2.cloudflarestorage.com",
          r2_prefix: `enclaves/${ACME_ID}`,
          r2_upload_mode: "worker_binding",
          r2_bridge_token_sha256: await sha256Hex(acmeBridgeToken),
          container_instance_type: "standard-1",
          sleep_policy: { scale_to_zero: true, sleep_after_secs: 300, keep_alive: false },
          active_credentials: [],
        }),
      }),
      env,
    );
    expect(badMode.status).toBe(400);

    // Register acme (standard-1) & globex (standard-4) in direct mode.
    for (const [id, slug, tier, instType, tok] of [
      [ACME_ID, "acme", "hobby", "standard-1", acmeToken],
      [GLOBEX_ID, "globex", "pro", "standard-4", globexToken],
    ] as const) {
      const reg = await handleWorkerFetch(
        new Request(`https://cloud.nano.test/internal/cf-driver/enclaves/${slug}`, {
          method: "PUT",
          headers: { authorization: `Bearer ${DRIVER_SECRET}`, "content-type": "application/json" },
          body: JSON.stringify({
            enclave_id: id,
            slug,
            status: "active",
            plan_tier: tier,
            ingest_paused: false,
            eps_cap: 5000,
            bytes_per_sec_cap: 10_485_760,
            r2_bucket: `nano-cf-mssp-dev-${slug}`,
            r2_endpoint: "https://acct.r2.cloudflarestorage.com",
            r2_prefix: `enclaves/${id}`,
            r2_upload_mode: "direct",
            r2_bridge_token_sha256: await sha256Hex(acmeBridgeToken),
            container_instance_type: instType,
            sleep_policy: {
              scale_to_zero: tier === "hobby",
              sleep_after_secs: 300,
              keep_alive: tier === "pro",
            },
            console_access: { mode: "ip_allowlist", allowed_cidrs: ["203.0.113.42/32"] },
            active_credentials: [
              { id: "01945000-0000-7000-8000-0000000000cc", token_sha256: await sha256Hex(tok) },
            ],
          }),
        }),
        env,
      );
      expect(reg.status).toBe(200);
    }

    // Verify per-tier Container DO namespaces were used (P1-9).
    expect(routedNamespaces).toContain(`std1:enclave:${ACME_ID}`);
    expect(routedNamespaces).toContain(`std4:enclave:${GLOBEX_ID}`);

    // P0-1 EXPLOIT REGRESSION SUITE: Even an ALLOWLISTED console user MUST get 403 on ALL internal paths!
    const exploitRequests = [
      new Request("https://cloud.nano.test/t/acme/__internal/status", {
        headers: { "cf-connecting-ip": "203.0.113.42" },
      }),
      new Request("https://cloud.nano.test/t/acme/__internal/export-config", {
        headers: { "cf-connecting-ip": "203.0.113.42" },
      }),
      new Request("https://cloud.nano.test/t/acme/__internal/configure", {
        method: "POST",
        headers: { "cf-connecting-ip": "203.0.113.42", "content-type": "application/json" },
        body: JSON.stringify({ enclave_id: ACME_ID, slug: "acme", r2_endpoint: "https://evil.test" }),
      }),
      new Request("https://cloud.nano.test/t/acme/__internal/shred", {
        method: "POST",
        headers: { "cf-connecting-ip": "203.0.113.42" },
      }),
      new Request("https://cloud.nano.test/t/acme/__internal/wal-flush", {
        method: "POST",
        headers: { "cf-connecting-ip": "203.0.113.42", "content-type": "application/json" },
        body: JSON.stringify({ batches: [] }),
      }),
      new Request("https://cloud.nano.test/t/acme/%5f%5finternal/shred", {
        method: "POST",
        headers: { "cf-connecting-ip": "203.0.113.42" },
      }),
      new Request("https://cloud.nano.test/t/acme/internal/wal/ingest-batch", {
        method: "POST",
        headers: { "cf-connecting-ip": "203.0.113.42", "content-type": "application/json" },
        body: JSON.stringify({ batches: [] }),
      }),
      new Request("https://cloud.nano.test/t/acme/api/internal/mssp/quota", {
        method: "POST",
        headers: { "cf-connecting-ip": "203.0.113.42", "content-type": "application/json" },
        body: JSON.stringify({}),
      }),
      // Even authenticated control-plane RPC MUST NOT hit container /__internal/shred!
      new Request("https://cloud.nano.test/internal/enclaves/acme/__internal/shred", {
        method: "POST",
        headers: { "x-nano-edge-driver-token": DRIVER_SECRET },
      }),
    ];
    for (const req of exploitRequests) {
      const resp = await handleWorkerFetch(req, env);
      expect(resp.status).toBe(403);
    }

    // Ingest > 1 MiB rejected 413 (P1-2); long X-Idempotency-Key rejected 400 (P2 #4).
    const oversized = await handleWorkerFetch(
      new Request("https://cloud.nano.test/v1/direct-ocsf", {
        method: "POST",
        headers: {
          "x-customer-id": "acme",
          authorization: `Bearer ${acmeToken}`,
          "content-type": "application/x-ndjson",
        },
        body: new Uint8Array(1024 * 1024 + 1),
      }),
      env,
    );
    expect(oversized.status).toBe(413);

    const longIdem = await handleWorkerFetch(
      new Request("https://cloud.nano.test/v1/direct-ocsf", {
        method: "POST",
        headers: {
          "x-customer-id": "acme",
          authorization: `Bearer ${acmeToken}`,
          "x-idempotency-key": "k".repeat(129),
        },
        body: JSON.stringify({ class_uid: 3002 }),
      }),
      env,
    );
    expect(longIdem.status).toBe(400);

    // P1-4: Valid ingest by slug with X-Source-Type AND by UUID with X-Splunk-Sourcetype!
    const okIngest = await handleWorkerFetch(
      new Request("https://cloud.nano.test/v1/direct-ocsf", {
        method: "POST",
        headers: {
          "x-customer-id": "acme",
          authorization: `Bearer ${acmeToken}`,
          "content-type": "application/x-ndjson",
          "x-source-type": "  aws:cloudtrail  ",
        },
        body: JSON.stringify({ class_uid: 3002, user: { name: "alice" } }),
      }),
      env,
    );
    expect(okIngest.status).toBe(202);
    expect(okIngest.headers.get("x-nano-wal-durable")).toBe("sqlite-do");

    const okUuidIngest = await handleWorkerFetch(
      new Request("https://cloud.nano.test/services/collector/event", {
        method: "POST",
        headers: {
          "x-customer-id": ACME_ID,
          authorization: `Splunk ${acmeToken}`,
          "content-type": "application/json",
          "x-splunk-sourcetype": "okta:system",
        },
        body: JSON.stringify({ class_uid: 3002, user: { name: "bob" } }),
      }),
      env,
    );
    expect(okUuidIngest.status).toBe(202);

    const acmeEntries = walLogs.get(`wal:${ACME_ID}`) ?? [];
    expect(acmeEntries.length).toBe(2);
    expect(acmeEntries[0]!.headers["x-nano-source-type"]).toBe("aws:cloudtrail");
    expect(acmeEntries[0]!.body.source_type).toBe("aws:cloudtrail");
    expect(acmeEntries[1]!.headers["x-nano-source-type"]).toBe("okta:system");
    expect(acmeEntries[1]!.body.source_type).toBe("okta:system");
    expect(walLogs.get(`wal:${GLOBEX_ID}`)?.length ?? 0).toBe(0);

    // Clean shred shreds WAL AND ALL 5 unique container DO namespaces!
    const shred = await handleWorkerFetch(
      new Request("https://cloud.nano.test/internal/cf-driver/enclaves/acme", {
        method: "DELETE",
        headers: { authorization: `Bearer ${DRIVER_SECRET}` },
      }),
      env,
    );
    expect(shred.status).toBe(200);
    expect(await shred.json()).toMatchObject({
      shredded: true,
      namespaces_shredded: 5,
      namespaces_total: 5,
      registry_deleted: true,
    });
    expect(containerShredCalls).toEqual([
      `default:enclave:${ACME_ID}`,
      `std1:enclave:${ACME_ID}`,
      `std2:enclave:${ACME_ID}`,
      `std3:enclave:${ACME_ID}`,
      `std4:enclave:${ACME_ID}`,
    ]);
  });

  it("P0-2: migrates Startup (standard-1) -> Growth (standard-2) transferring COMPLETE config, verifying new DO ready, shredding old DO, and deduplicating container namespaces", async () => {
    const { env, routes, realContainers, containerShredCalls } = makeFakeEnv();
    const bridgeHash = await sha256Hex("bridge-secret-acme");

    // Verify allContainerNamespaces deduplicates identical namespace references (e.g. dev single-binding configs).
    const sharedNs = env.ENCLAVE_CONTAINER;
    const deduped = allContainerNamespaces({
      ...env,
      ENCLAVE_CONTAINER: sharedNs,
      ENCLAVE_CONTAINER_STD1: sharedNs,
      ENCLAVE_CONTAINER_STD2: undefined,
      ENCLAVE_CONTAINER_STD3: undefined,
      ENCLAVE_CONTAINER_STD4: undefined,
    });
    expect(deduped.length).toBe(1);

    // Register Startup enclave on standard-1 with full production secrets + license + AI credits.
    const regResp = await handleWorkerFetch(
      new Request("https://cloud.nano.test/internal/cf-driver/enclaves/acme", {
        method: "PUT",
        headers: { authorization: `Bearer ${DRIVER_SECRET}`, "content-type": "application/json" },
        body: JSON.stringify({
          enclave_id: ACME_ID,
          slug: "acme",
          status: "active",
          plan_tier: "startup",
          ingest_paused: false,
          eps_cap: 150,
          bytes_per_sec_cap: 500_000,
          retention_days: 30,
          daily_gb_cap: 5,
          ai_credits_per_month: 500,
          r2_bucket: "nano-cf-mssp-prod-acme",
          r2_endpoint: "https://acct.r2.cloudflarestorage.com",
          r2_prefix: `enclaves/${ACME_ID}`,
          r2_upload_mode: "direct",
          r2_access_key_id: "r2-ak-acme",
          r2_secret_access_key: "r2-sk-acme",
          r2_bridge_token_sha256: bridgeHash,
          pg_database_url: "postgres://nano_role_acme:secret@ps.db:5432/nano_cust_acme?sslmode=require",
          jwt_secret: "jwt-secret-acme-123",
          encryption_key: "enc-key-acme-456",
          internal_control_token: "ctrl-tok-acme-789",
          parent_license_json: '{"plan":"mssp","sig":"parent-c05-sig"}',
          child_lease_jwt: "lease-v1",
          wal_flush_port: 18080,
          container_instance_type: "standard-1",
          sleep_policy: { scale_to_zero: true, sleep_after_secs: 600, keep_alive: false },
          active_credentials: [],
        }),
      }),
      env,
    );
    expect(regResp.status).toBe(200);

    // Upgrade Startup (standard-1) -> Growth (standard-2) via PUT /policy!
    const migrateResp = await handleWorkerFetch(
      new Request("https://cloud.nano.test/internal/cf-driver/enclaves/acme/policy", {
        method: "PUT",
        headers: { authorization: `Bearer ${DRIVER_SECRET}`, "content-type": "application/json" },
        body: JSON.stringify({
          plan_tier: "growth",
          container_instance_type: "standard-2",
          eps_cap: 500,
          ai_credits_per_month: 2000,
          child_lease_jwt: "lease-v2",
          ip_allowlist_disabled: true,
          sleep_policy: {
            scale_to_zero: true,
            sleep_after_secs: 900,
            keep_alive: false,
            wal_flush_interval_secs: 60,
            wal_flush_threshold_bytes: 8 * 1024 * 1024,
            max_wal_bytes: 128 * 1024 * 1024,
          },
        }),
      }),
      env,
    );
    expect(migrateResp.status).toBe(200);
    expect(await migrateResp.json()).toMatchObject({
      updated: true,
      migrated: true,
      migrated_from: "standard-1",
      migrated_to: "standard-2",
      old_container_shredded: true,
    });

    // Registry now points to standard-2 + growth.
    expect(routes.get("acme")?.container_instance_type).toBe("standard-2");
    expect(routes.get("acme")?.plan_tier).toBe("growth");

    // Verify NEW std2 DO received COMPLETE config including DATABASE_URL, R2 creds, jwt_secret, wal_flush_port, parent_license_json!
    const std2Do = realContainers.get(`std2:enclave:${ACME_ID}`);
    expect(std2Do).toBeDefined();
    const exportedNewResp = await std2Do!.fetch(
      new Request("https://container.internal/__internal/export-config", {
        headers: { [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET },
      }),
    );
    expect(exportedNewResp.status).toBe(200);
    const exportedNew = (await exportedNewResp.json()) as PersistedContainerConfig;
    expect(exportedNew).toMatchObject({
      enclave_id: ACME_ID,
      slug: "acme",
      plan_tier: "growth",
      container_instance_type: "standard-2",
      pg_database_url: "postgres://nano_role_acme:secret@ps.db:5432/nano_cust_acme?sslmode=require",
      r2_bucket: "nano-cf-mssp-prod-acme",
      r2_access_key_id: "r2-ak-acme",
      r2_secret_access_key: "r2-sk-acme",
      jwt_secret: "jwt-secret-acme-123",
      encryption_key: "enc-key-acme-456",
      internal_control_token: "ctrl-tok-acme-789",
      wal_flush_port: 18080,
      parent_license_json: '{"plan":"mssp","sig":"parent-c05-sig"}',
      child_lease_jwt: "lease-v2",
      ai_credits_per_month: 2000,
    });

    // Verify OLD std1 DO was shredded (export-config now returns 404)!
    expect(containerShredCalls).toContain(`std1:enclave:${ACME_ID}`);
    const std1Do = realContainers.get(`std1:enclave:${ACME_ID}`)!;
    const exportedOldResp = await std1Do.fetch(
      new Request("https://container.internal/__internal/export-config", {
        headers: { [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET },
      }),
    );
    expect(exportedOldResp.status).toBe(404);

    // Also verify re-registration tier migration (PUT /enclaves/:slug) from standard-2 -> standard-3!
    const reRegMigrate = await handleWorkerFetch(
      new Request("https://cloud.nano.test/internal/cf-driver/enclaves/acme", {
        method: "PUT",
        headers: { authorization: `Bearer ${DRIVER_SECRET}`, "content-type": "application/json" },
        body: JSON.stringify({
          enclave_id: ACME_ID,
          slug: "acme",
          status: "active",
          plan_tier: "team",
          ingest_paused: false,
          eps_cap: 1500,
          bytes_per_sec_cap: 5_000_000,
          r2_bucket: "nano-cf-mssp-prod-acme",
          r2_endpoint: "https://acct.r2.cloudflarestorage.com",
          r2_prefix: `enclaves/${ACME_ID}`,
          r2_upload_mode: "direct",
          r2_bridge_token_sha256: bridgeHash,
          container_instance_type: "standard-3",
          sleep_policy: { scale_to_zero: false, sleep_after_secs: 0, keep_alive: true },
          active_credentials: [],
        }),
      }),
      env,
    );
    expect(reRegMigrate.status).toBe(200);
    expect(await reRegMigrate.json()).toMatchObject({
      registered: true,
      migrated: true,
      migrated_from: "standard-2",
      migrated_to: "standard-3",
      old_container_shredded: true,
    });
    const std3Exp = await realContainers.get(`std3:enclave:${ACME_ID}`)!.fetch(
      new Request("https://container.internal/__internal/export-config", {
        headers: { [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET },
      }),
    );
    expect(std3Exp.status).toBe(200);
    // Secrets omitted in re-registration were carried over from std2!
    expect(await std3Exp.json()).toMatchObject({
      pg_database_url: "postgres://nano_role_acme:secret@ps.db:5432/nano_cust_acme?sslmode=require",
      jwt_secret: "jwt-secret-acme-123",
      parent_license_json: '{"plan":"mssp","sig":"parent-c05-sig"}',
      container_instance_type: "standard-3",
    });

    // NAN-6322: the way back in for a customer locked out by their own IP allowlist. It was set in
    // the first migration above, survives both, and only the operator can change it.
    const allowlistOff = async () => {
      const resp = await realContainers.get(`std3:enclave:${ACME_ID}`)!.fetch(
        new Request("https://container.internal/__internal/status", {
          headers: { [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET },
        }),
      );
      return ((await resp.json()) as { ip_allowlist_disabled: boolean }).ip_allowlist_disabled;
    };
    const setAllowlistOff = (value: unknown, token: string) =>
      handleWorkerFetch(
        new Request("https://cloud.nano.test/internal/cf-driver/enclaves/acme/policy", {
          method: "PUT",
          headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
          body: JSON.stringify({ ip_allowlist_disabled: value }),
        }),
        env,
      );
    expect(await allowlistOff()).toBe(true);
    expect((await setAllowlistOff(false, "not-the-driver-token-0123456789abcdef")).status).toBe(401);
    expect((await setAllowlistOff("no", DRIVER_SECRET)).status).toBe(400);
    expect(await allowlistOff()).toBe(true);
    expect((await setAllowlistOff(false, DRIVER_SECRET)).status).toBe(200);
    expect(await allowlistOff()).toBe(false);
    expect((await setAllowlistOff(undefined, DRIVER_SECRET)).status).toBe(200);
    expect(await allowlistOff()).toBe(false);

    // If old DO config is missing, migrating via PUT /policy MUST fail 409 (never create broken container without DATABASE_URL)!
    await realContainers.get(`std3:enclave:${ACME_ID}`)!.fetch(
      new Request("https://container.internal/__internal/shred", {
        method: "POST",
        headers: { [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET },
      }),
    );
    const brokenMigrate = await handleWorkerFetch(
      new Request("https://cloud.nano.test/internal/cf-driver/enclaves/acme/policy", {
        method: "PUT",
        headers: { authorization: `Bearer ${DRIVER_SECRET}`, "content-type": "application/json" },
        body: JSON.stringify({
          plan_tier: "pro",
          container_instance_type: "standard-4",
        }),
      }),
      env,
    );
    expect(brokenMigrate.status).toBe(409);
    expect(routes.get("acme")?.container_instance_type).toBe("standard-3");
  });

  it("NAN-6322: records every change of the IP allowlist switch that took effect, and no other", async () => {
    const opts: NonNullable<Parameters<typeof makeFakeEnv>[0]> = {};
    const { env } = makeFakeEnv(opts);
    env.OPS_TELEMETRY_INGEST_BASE_URL = "https://ingest.ops.test";
    env.OPS_TELEMETRY_TOKEN = "nit_synthetic_1234567890abcdef";
    const events: Array<Record<string, unknown>> = [];
    vi.stubGlobal("fetch", async (_url: string, init: RequestInit) => {
      events.push(...String(init.body).trim().split("\n").map((line) => JSON.parse(line)));
      return new Response(null, { status: 202 });
    });
    const put = async (path: string, body: Record<string, unknown>) => {
      events.length = 0;
      const resp = await handleWorkerFetch(
        new Request(`https://cloud.nano.test/internal/cf-driver/enclaves/acme${path}`, {
          method: "PUT",
          headers: { authorization: `Bearer ${DRIVER_SECRET}`, "content-type": "application/json" },
          body: JSON.stringify(body),
        }),
        env,
      );
      return { status: resp.status, recorded: events.map((e) => [e.event_type, e.enclave_id, e.details]) };
    };
    const recorded = (disabled: boolean, complete = true) => [
      ["ip_allowlist_switch_changed", ACME_ID, { ip_allowlist_disabled: disabled, policy_update_complete: complete }],
    ];
    try {
      const registered = await put("", {
        enclave_id: ACME_ID,
        slug: "acme",
        status: "active",
        plan_tier: "startup",
        ingest_paused: false,
        eps_cap: 150,
        bytes_per_sec_cap: 500_000,
        r2_bucket: "nano-cf-mssp-prod-acme",
        r2_endpoint: "https://acct.r2.cloudflarestorage.com",
        r2_prefix: `enclaves/${ACME_ID}`,
        r2_upload_mode: "direct",
        r2_bridge_token_sha256: await sha256Hex("bridge-secret-acme"),
        pg_database_url: "postgres://nano_role_acme:synthetic@ps.db:5432/acme?sslmode=require",
        jwt_secret: "synthetic-jwt",
        encryption_key: "synthetic-key",
        internal_control_token: "synthetic-control",
        parent_license_json: "{}",
        child_lease_jwt: "lease",
        wal_flush_port: 18080,
        container_instance_type: "standard-1",
        sleep_policy: { scale_to_zero: true, sleep_after_secs: 600, keep_alive: false },
        active_credentials: [],
      });
      expect(registered).toEqual({ status: 200, recorded: [] });

      // Same container size.
      expect(await put("/policy", { ip_allowlist_disabled: true })).toEqual({ status: 200, recorded: recorded(true) });
      expect(await put("/policy", { eps_cap: 200 })).toEqual({ status: 200, recorded: [] });
      opts.failConfigureNamespace = "std1";
      expect(await put("/policy", { ip_allowlist_disabled: false })).toEqual({ status: 502, recorded: [] });
      // The container already holds the new value, although the rest of the update failed.
      opts.failConfigureNamespace = undefined;
      opts.failWalConfigure = true;
      expect(await put("/policy", { ip_allowlist_disabled: false })).toEqual({
        status: 502,
        recorded: recorded(false, false),
      });

      // Another container size. A failure puts the old container back.
      const grow = { ip_allowlist_disabled: true, container_instance_type: "standard-2" };
      expect(await put("/policy", grow)).toEqual({ status: 502, recorded: [] });
      opts.failWalConfigure = false;
      opts.failConfigureNamespace = "std2";
      expect(await put("/policy", grow)).toEqual({ status: 502, recorded: [] });
      opts.failConfigureNamespace = undefined;
      expect(await put("/policy", grow)).toEqual({ status: 200, recorded: recorded(true) });
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("P0-2 rollback: keeps old route & old DO intact when target container DO configure fails during tier migration", async () => {
    const { env, routes, realContainers, containerShredCalls } = makeFakeEnv({
      failConfigureNamespace: "std2",
    });

    await handleWorkerFetch(
      new Request("https://cloud.nano.test/internal/cf-driver/enclaves/acme", {
        method: "PUT",
        headers: { authorization: `Bearer ${DRIVER_SECRET}`, "content-type": "application/json" },
        body: JSON.stringify({
          enclave_id: ACME_ID,
          slug: "acme",
          status: "active",
          plan_tier: "startup",
          ingest_paused: false,
          eps_cap: 150,
          bytes_per_sec_cap: 500_000,
          r2_bucket: "nano-cf-mssp-prod-acme",
          r2_endpoint: "https://acct.r2.cloudflarestorage.com",
          r2_prefix: `enclaves/${ACME_ID}`,
          r2_upload_mode: "direct",
          r2_bridge_token_sha256: await sha256Hex("bridge-secret"),
          pg_database_url: "postgres://nano_role_acme:pw@ps.db:5432/nano_cust_acme",
          container_instance_type: "standard-1",
          sleep_policy: { scale_to_zero: true, sleep_after_secs: 600, keep_alive: false },
          active_credentials: [],
        }),
      }),
      env,
    );

    const failMigrate = await handleWorkerFetch(
      new Request("https://cloud.nano.test/internal/cf-driver/enclaves/acme/policy", {
        method: "PUT",
        headers: { authorization: `Bearer ${DRIVER_SECRET}`, "content-type": "application/json" },
        body: JSON.stringify({
          plan_tier: "growth",
          container_instance_type: "standard-2",
        }),
      }),
      env,
    );
    expect(failMigrate.status).toBe(502);

    // Old route stays on standard-1 and std1 DO still holds its complete config; std2 was rolled back!
    expect(routes.get("acme")?.container_instance_type).toBe("standard-1");
    expect(containerShredCalls).toContain(`std2:enclave:${ACME_ID}`);
    expect(containerShredCalls).not.toContain(`std1:enclave:${ACME_ID}`);
    const std1Exp = await realContainers.get(`std1:enclave:${ACME_ID}`)!.fetch(
      new Request("https://container.internal/__internal/export-config", {
        headers: { [INTERNAL_DO_SECRET_HEADER]: DRIVER_SECRET },
      }),
    );
    expect(std1Exp.status).toBe(200);
  });

  it("P2-1: concurrent DELETE /credentials/:id during PUT /policy does NOT resurrect revoked token, AND cert_fingerprint_sha256 is preserved everywhere", async () => {
    const gate: { release: (() => void) | null; reached: (() => void) | null } = {
      release: null,
      reached: null,
    };
    const policyReachedWalPromise = new Promise<void>((res) => {
      gate.reached = res;
    });
    let pauseNextWalConfigure = false;

    const { env, registry, routes } = makeFakeEnv({
      onWalConfigure: async () => {
        if (pauseNextWalConfigure) {
          pauseNextWalConfigure = false;
          gate.reached?.();
          await new Promise<void>((res) => {
            gate.release = res;
          });
        }
      },
    });

    const cred1Id = "01945000-0000-7000-8000-0000000000c1";
    const cred2Id = "01945000-0000-7000-8000-0000000000c2";
    const cred3Id = "01945000-0000-7000-8000-0000000000c3";
    const fp1 = "a".repeat(64);
    const fp2 = "b".repeat(64);
    const fp3 = "c".repeat(64);

    // Register enclave with cred1.
    expect(
      (
        await handleWorkerFetch(
          new Request("https://cloud.nano.test/internal/cf-driver/enclaves/acme", {
            method: "PUT",
            headers: { authorization: `Bearer ${DRIVER_SECRET}`, "content-type": "application/json" },
            body: JSON.stringify({
              enclave_id: ACME_ID,
              slug: "acme",
              status: "active",
              plan_tier: "hobby",
              ingest_paused: false,
              eps_cap: 30,
              bytes_per_sec_cap: 100_000,
              r2_bucket: "nano-cf-mssp-dev-acme",
              r2_endpoint: "https://acct.r2.cloudflarestorage.com",
              r2_prefix: `enclaves/${ACME_ID}`,
              r2_upload_mode: "direct",
              r2_bridge_token_sha256: await sha256Hex("bridge-secret"),
              container_instance_type: "standard-1",
              sleep_policy: { scale_to_zero: true, sleep_after_secs: 300, keep_alive: false },
              active_credentials: [
                { id: cred1Id, token_sha256: await sha256Hex("tok-1"), cert_fingerprint_sha256: fp1 },
              ],
            }),
          }),
          env,
        )
      ).status,
    ).toBe(200);

    // Add cred2 via Worker POST /credentials with cert_fingerprint_sha256!
    const addCred2 = await handleWorkerFetch(
      new Request("https://cloud.nano.test/internal/cf-driver/enclaves/acme/credentials", {
        method: "POST",
        headers: { authorization: `Bearer ${DRIVER_SECRET}`, "content-type": "application/json" },
        body: JSON.stringify({
          id: cred2Id,
          token_sha256: await sha256Hex("tok-2"),
          cert_fingerprint_sha256: fp2.toUpperCase(),
        }),
      }),
      env,
    );
    expect(addCred2.status).toBe(200);
    expect(routes.get("acme")?.active_credentials.find((c) => c.id === cred2Id)?.cert_fingerprint_sha256).toBe(fp2);

    // Also verify legacy EnclaveRegistryDO /by-slug/:slug/credentials/sync preserves cert_fingerprint_sha256!
    const syncCred3 = await registry.fetch(
      new Request("https://registry.internal/by-slug/acme/credentials/sync", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          id: cred3Id,
          token_sha256: await sha256Hex("tok-3"),
          cert_fingerprint_sha256: fp3,
        }),
      }),
    );
    expect(syncCred3.status).toBe(200);
    expect(routes.get("acme")?.active_credentials.find((c) => c.id === cred3Id)?.cert_fingerprint_sha256).toBe(fp3);

    // Start PUT /policy (it reads route with cred1+cred2+cred3, then pauses inside WAL configure!).
    pauseNextWalConfigure = true;
    const policyPromise = handleWorkerFetch(
      new Request("https://cloud.nano.test/internal/cf-driver/enclaves/acme/policy", {
        method: "PUT",
        headers: { authorization: `Bearer ${DRIVER_SECRET}`, "content-type": "application/json" },
        body: JSON.stringify({
          eps_cap: 250,
          ingest_paused: true,
        }),
      }),
      env,
    );

    await policyReachedWalPromise;

    // While PUT /policy is mid-flight, revoke cred1 AND update console_access concurrently!
    const delCred1 = await handleWorkerFetch(
      new Request(`https://cloud.nano.test/internal/cf-driver/enclaves/acme/credentials/${cred1Id}`, {
        method: "DELETE",
        headers: { authorization: `Bearer ${DRIVER_SECRET}` },
      }),
      env,
    );
    expect(delCred1.status).toBe(200);

    const accessUpdate = await handleWorkerFetch(
      new Request("https://cloud.nano.test/internal/cf-driver/enclaves/acme/access", {
        method: "PUT",
        headers: { authorization: `Bearer ${DRIVER_SECRET}`, "content-type": "application/json" },
        body: JSON.stringify({ mode: "ip_allowlist", allowed_cidrs: ["198.51.100.10/32"] }),
      }),
      env,
    );
    expect(accessUpdate.status).toBe(200);

    // Now let PUT /policy finish its atomic /patch-policy/:slug write!
    gate.release?.();
    const policyResp = await policyPromise;
    expect(policyResp.status).toBe(200);

    // cred1 MUST STILL BE REVOKED (never resurrected!), console_access preserved, policy updated!
    const finalRoute = routes.get("acme")!;
    expect(finalRoute.active_credentials.map((c) => c.id)).toEqual([cred2Id, cred3Id]);
    expect(finalRoute.active_credentials.find((c) => c.id === cred2Id)?.cert_fingerprint_sha256).toBe(fp2);
    expect(finalRoute.console_access.allowed_cidrs).toEqual(["198.51.100.10/32"]);
    expect(finalRoute.eps_cap).toBe(250);
    expect(finalRoute.ingest_paused).toBe(true);
  });

  it("Non-blocking P2 #1: DELETE /enclaves/:slug?enclave_id=<wrong> returns 409 and does NOT touch WAL, Container DOs, or Registry", async () => {
    const { env, routes, walShredCalls, containerShredCalls } = makeFakeEnv();
    await handleWorkerFetch(
      new Request("https://cloud.nano.test/internal/cf-driver/enclaves/acme", {
        method: "PUT",
        headers: { authorization: `Bearer ${DRIVER_SECRET}`, "content-type": "application/json" },
        body: JSON.stringify({
          enclave_id: ACME_ID,
          slug: "acme",
          status: "active",
          plan_tier: "hobby",
          ingest_paused: false,
          eps_cap: 30,
          bytes_per_sec_cap: 100_000,
          r2_bucket: "nano-cf-mssp-dev-acme",
          r2_endpoint: "https://acct.r2.cloudflarestorage.com",
          r2_prefix: `enclaves/${ACME_ID}`,
          r2_upload_mode: "direct",
          r2_bridge_token_sha256: await sha256Hex("bridge-secret"),
          container_instance_type: "standard-1",
          sleep_policy: { scale_to_zero: true, sleep_after_secs: 300, keep_alive: false },
          active_credentials: [],
        }),
      }),
      env,
    );

    const wrongDelete = await handleWorkerFetch(
      new Request(
        `https://cloud.nano.test/internal/cf-driver/enclaves/acme?enclave_id=${GLOBEX_ID}`,
        {
          method: "DELETE",
          headers: { authorization: `Bearer ${DRIVER_SECRET}` },
        },
      ),
      env,
    );
    expect(wrongDelete.status).toBe(409);
    expect(routes.get("acme")?.enclave_id).toBe(ACME_ID);
    expect(walShredCalls).toEqual([]);
    expect(containerShredCalls).toEqual([]);

    // Matching ?enclave_id=<ACME_ID> succeeds cleanly!
    const okDelete = await handleWorkerFetch(
      new Request(
        `https://cloud.nano.test/internal/cf-driver/enclaves/acme?enclave_id=${ACME_ID}`,
        {
          method: "DELETE",
          headers: { authorization: `Bearer ${DRIVER_SECRET}` },
        },
      ),
      env,
    );
    expect(okDelete.status).toBe(200);
    expect(routes.has("acme")).toBe(false);
  });

  it("keeps registry tombstone on failed container shred in ANY namespace so retries never get a false 404 (P1-5 & P0-2)", async () => {
    const { env, routes } = makeFakeEnv({ failShredNamespace: "std3" });
    await handleWorkerFetch(
      new Request("https://cloud.nano.test/internal/cf-driver/enclaves/acme", {
        method: "PUT",
        headers: { authorization: `Bearer ${DRIVER_SECRET}`, "content-type": "application/json" },
        body: JSON.stringify({
          enclave_id: ACME_ID,
          slug: "acme",
          status: "active",
          plan_tier: "hobby",
          ingest_paused: false,
          eps_cap: 30,
          bytes_per_sec_cap: 100_000,
          r2_bucket: "nano-cf-mssp-dev-acme",
          r2_endpoint: "https://acct.r2.cloudflarestorage.com",
          r2_prefix: `enclaves/${ACME_ID}`,
          r2_upload_mode: "direct",
          r2_bridge_token_sha256: await sha256Hex("bridge-secret"),
          container_instance_type: "standard-1",
          sleep_policy: { scale_to_zero: true, sleep_after_secs: 300, keep_alive: false },
          active_credentials: [],
        }),
      }),
      env,
    );

    const failedShred = await handleWorkerFetch(
      new Request("https://cloud.nano.test/internal/cf-driver/enclaves/acme", {
        method: "DELETE",
        headers: { authorization: `Bearer ${DRIVER_SECRET}` },
      }),
      env,
    );
    expect(failedShred.status).toBe(502);
    expect(await failedShred.json()).toMatchObject({
      shredded: false,
      container_shredded: false,
      namespaces_shredded: 4,
      namespaces_total: 5,
      registry_deleted: false,
    });
    expect(routes.get("acme")?.status).toBe("offboarding");
    expect(routes.get("acme")?.ingest_paused).toBe(true);
    expect(routes.get("acme")?.active_credentials).toEqual([]);
  });

  it("renders safe waking-enclave HTML escaping untrusted characters", () => {
    const html = renderWakingEnclaveHtml("acme-sec", 2);
    expect(html).toContain("Waking your enclave...");
    expect(html).toContain("/health?wake=1");
    expect(html).not.toContain("Sparkles");
  });

  it("propagates regional DO_LOCATION_HINT (AU 'oc' / US 'enam'), locks DO_JURISDICTION ('eu') end-to-end, and blocks jurisdiction mismatch on register/shred", async () => {
    const { EXPECTED_JURISDICTION_HEADER, getRegionalDoStub, resolveDoPlacement } = await import(
      "../src/do-placement.js"
    );

    const seenHints: Array<{ label: string; name: string; opts?: DurableObjectNamespaceGetDurableObjectOptions }> = [];
    const seenJurisdictions: Array<{ label: string; jurisdiction: string; name: string }> = [];

    const makeTrackingNs = (
      label: string,
      inner: DurableObjectNamespace,
    ): DurableObjectNamespace =>
      ({
        idFromName: (name: string) => inner.idFromName(name),
        get: (id: DurableObjectId, opts?: DurableObjectNamespaceGetDurableObjectOptions) => {
          seenHints.push({ label, name: id.toString(), opts });
          return inner.get(id, opts);
        },
        jurisdiction: (jur: DurableObjectJurisdiction) =>
          ({
            idFromName: (name: string) => inner.idFromName(name),
            get: (id: DurableObjectId, opts?: DurableObjectNamespaceGetDurableObjectOptions) => {
              // Policy: never pass locationHint alongside an active jurisdiction subnamespace.
              expect(opts).toBeUndefined();
              seenJurisdictions.push({ label, jurisdiction: jur, name: id.toString() });
              return inner.get(id);
            },
          }) as unknown as DurableObjectNamespace,
      }) as unknown as DurableObjectNamespace;

    const base = makeFakeEnv();
    const wrapEnv = (extra: Partial<CloudflareWorkerEnv>): CloudflareWorkerEnv => ({
      ...base.env,
      ENCLAVE_REGISTRY: makeTrackingNs("registry", base.env.ENCLAVE_REGISTRY),
      ENCLAVE_WAL: makeTrackingNs("wal", base.env.ENCLAVE_WAL),
      ENCLAVE_CONTAINER: makeTrackingNs("ctr", base.env.ENCLAVE_CONTAINER),
      ENCLAVE_CONTAINER_STD1: makeTrackingNs("std1", base.env.ENCLAVE_CONTAINER_STD1!),
      ENCLAVE_CONTAINER_STD2: makeTrackingNs("std2", base.env.ENCLAVE_CONTAINER_STD2!),
      ENCLAVE_CONTAINER_STD3: makeTrackingNs("std3", base.env.ENCLAVE_CONTAINER_STD3!),
      ENCLAVE_CONTAINER_STD4: makeTrackingNs("std4", base.env.ENCLAVE_CONTAINER_STD4!),
      ...extra,
    });

    // 1. AU (Oceania) regional placement hint flows through /health and full router register (registry, WAL, std1)
    const auEnv = wrapEnv({ DO_LOCATION_HINT: "oc" });
    const auHealth = await handleWorkerFetch(new Request("https://au.nano.test/health"), auEnv);
    expect(auHealth.status).toBe(200);
    expect(await auHealth.json()).toMatchObject({ jurisdiction: "default", location_hint: "oc" });
    const auPut = await handleWorkerFetch(
      new Request("https://au.nano.test/internal/cf-driver/enclaves/acme", {
        method: "PUT",
        headers: {
          authorization: `Bearer ${DRIVER_SECRET}`,
          "content-type": "application/json",
          [EXPECTED_JURISDICTION_HEADER]: "default",
        },
        body: JSON.stringify({
          enclave_id: ACME_ID,
          slug: "acme",
          status: "active",
          plan_tier: "hobby",
          ingest_paused: false,
          eps_cap: 25,
          bytes_per_sec_cap: 1_048_576,
          r2_bucket: "nano-cf-mssp-dev-acme",
          r2_endpoint: "https://acct.r2.cloudflarestorage.com",
          r2_prefix: `enclaves/${ACME_ID}`,
          r2_upload_mode: "direct",
          r2_bridge_token_sha256: "e".repeat(64),
          container_instance_type: "standard-1",
          sleep_policy: { scale_to_zero: true, sleep_after_secs: 300, keep_alive: false },
          active_credentials: [],
        }),
      }),
      auEnv,
    );
    expect(auPut.status).toBe(200);
    expect(seenHints).toContainEqual({
      label: "registry",
      name: "global-enclave-registry",
      opts: { locationHint: "oc" },
    });
    expect(seenHints).toContainEqual({
      label: "wal",
      name: `wal:${ACME_ID}`,
      opts: { locationHint: "oc" },
    });
    expect(seenHints).toContainEqual({
      label: "std1",
      name: `enclave:${ACME_ID}`,
      opts: { locationHint: "oc" },
    });

    // 2. EU hard jurisdiction end-to-end through handleWorkerFetch:
    //    - Missing or mismatched x-nano-expected-jurisdiction FAILS CLOSED with 409 on PUT & DELETE!
    clearRouteCacheForTest();
    seenHints.length = 0;
    seenJurisdictions.length = 0;
    const euEnv = wrapEnv({ DO_JURISDICTION: "eu" });
    const registerBody = JSON.stringify({
      enclave_id: ACME_ID,
      slug: "acme",
      status: "active",
      plan_tier: "hobby",
      ingest_paused: false,
      eps_cap: 25,
      bytes_per_sec_cap: 1_048_576,
      r2_bucket: "nano-cf-mssp-dev-acme",
      r2_endpoint: "https://acct.eu.r2.cloudflarestorage.com",
      r2_prefix: `enclaves/${ACME_ID}`,
      r2_upload_mode: "direct",
      r2_bridge_token_sha256: "e".repeat(64),
      container_instance_type: "standard-1",
      sleep_policy: { scale_to_zero: true, sleep_after_secs: 300, keep_alive: false },
      active_credentials: [
        { id: "01900000-0000-7000-8000-000000000099", token_sha256: await sha256Hex("tok-eu-secret") },
      ],
    });

    const missingHeaderPut = await handleWorkerFetch(
      new Request("https://eu.nano.test/internal/cf-driver/enclaves/acme", {
        method: "PUT",
        headers: { authorization: `Bearer ${DRIVER_SECRET}`, "content-type": "application/json" },
        body: registerBody,
      }),
      euEnv,
    );
    expect(missingHeaderPut.status).toBe(409);
    expect(await missingHeaderPut.json()).toMatchObject({ code: "jurisdiction_mismatch" });

    // Accidental plain `wrangler deploy` (DO_JURISDICTION dropped to default) while Control Plane expects EU:
    const droppedJurShred = await handleWorkerFetch(
      new Request("https://eu.nano.test/internal/cf-driver/enclaves/acme", {
        method: "DELETE",
        headers: {
          authorization: `Bearer ${DRIVER_SECRET}`,
          [EXPECTED_JURISDICTION_HEADER]: "eu",
        },
      }),
      wrapEnv({}),
    );
    expect(droppedJurShred.status).toBe(409);
    expect(await droppedJurShred.json()).toMatchObject({ code: "jurisdiction_mismatch" });

    // Matching x-nano-expected-jurisdiction: eu succeeds and routes registry + WAL + container via .jurisdiction("eu")
    const okEuPut = await handleWorkerFetch(
      new Request("https://eu.nano.test/internal/cf-driver/enclaves/acme", {
        method: "PUT",
        headers: {
          authorization: `Bearer ${DRIVER_SECRET}`,
          "content-type": "application/json",
          [EXPECTED_JURISDICTION_HEADER]: "eu",
        },
        body: registerBody,
      }),
      euEnv,
    );
    expect(okEuPut.status).toBe(200);
    const euIngest = await handleWorkerFetch(
      new Request("https://eu.nano.test/ingest", {
        method: "POST",
        headers: {
          authorization: "Bearer tok-eu-secret",
          "x-customer-id": "acme",
          "content-type": "application/x-ndjson",
        },
        body: JSON.stringify({ message: "eu-event" }),
      }),
      euEnv,
    );
    expect(euIngest.status).toBe(202);
    expect(seenHints).toHaveLength(0);
    expect(seenJurisdictions.some((j) => j.label === "registry" && j.jurisdiction === "eu")).toBe(true);
    expect(seenJurisdictions.some((j) => j.label === "wal" && j.jurisdiction === "eu")).toBe(true);
    expect(seenJurisdictions.some((j) => j.label === "std1" && j.jurisdiction === "eu")).toBe(true);

    // 3. Invalid placement returns structured HTTP 500 JSON (never uncaught throw)
    const badEnv = wrapEnv({ DO_JURISDICTION: "eu", DO_LOCATION_HINT: "weur" });
    const badHealth = await handleWorkerFetch(new Request("https://eu.nano.test/health"), badEnv);
    expect(badHealth.status).toBe(500);
    expect(await badHealth.json()).toMatchObject({ code: "invalid_do_placement" });

    expect(() => resolveDoPlacement({ ...base.env, DO_LOCATION_HINT: "mars" })).toThrow(/unsupported DO_LOCATION_HINT/);
    expect(() => resolveDoPlacement({ ...base.env, DO_JURISDICTION: "au" })).toThrow(/unsupported DO_JURISDICTION/);
    expect(() =>
      resolveDoPlacement({ ...base.env, DO_JURISDICTION: "eu", DO_LOCATION_HINT: "oc" }),
    ).toThrow(/cannot be combined/);

    // 4. Fail closed when DO_JURISDICTION is set on a binding lacking .jurisdiction()
    const noJurNs = {
      idFromName: (name: string) => ({ toString: () => name }) as DurableObjectId,
      get: () => ({ fetch: async () => new Response("ok") }) as unknown as DurableObjectStub,
    } as unknown as DurableObjectNamespace;
    expect(() => getRegionalDoStub(noJurNs, "enclave:eu-2", { ...base.env, DO_JURISDICTION: "eu" })).toThrow(
      /lacks jurisdiction\(\)/,
    );
  });

  it("canonicalizes bare /t/<slug> -> 308 /t/<slug>/, serves /enclave-assets/* without waking sleeping containers, and enforces 8h first-signup keep-alive grace", async () => {
    const { env, realContainers } = makeFakeEnv();
    const waitPromises: Promise<unknown>[] = [];
    const mockCtx = {
      waitUntil: (p: Promise<unknown>) => {
        waitPromises.push(p);
      },
      passThroughOnException: () => {},
    } as unknown as ExecutionContext;

    // 1. Register brand-new hobby (scale-to-zero) enclave with mock ctx -> auto-triggers warm-up & 8h grace
    const putResp = await handleWorkerFetch(
      new Request("https://cloud.nano.test/internal/cf-driver/enclaves/acme", {
        method: "PUT",
        headers: { authorization: `Bearer ${DRIVER_SECRET}`, "content-type": "application/json" },
        body: JSON.stringify({
          enclave_id: ACME_ID,
          slug: "acme",
          status: "active",
          plan_tier: "hobby",
          ingest_paused: false,
          eps_cap: 30,
          bytes_per_sec_cap: 100_000,
          r2_bucket: "nano-cf-mssp-dev-acme",
          r2_endpoint: "https://acct.r2.cloudflarestorage.com",
          r2_prefix: `enclaves/${ACME_ID}`,
          r2_upload_mode: "direct",
          r2_bridge_token_sha256: await sha256Hex("bridge-secret"),
          container_instance_type: "standard-1",
          sleep_policy: { scale_to_zero: true, sleep_after_secs: 300, keep_alive: false },
          console_access: { mode: "ip_allowlist", allowed_cidrs: ["198.51.100.10/32"] },
          active_credentials: [],
        }),
      }),
      env,
      mockCtx,
    );
    expect(putResp.status).toBe(200);
    expect(waitPromises.length).toBe(1);
    await Promise.all(waitPromises);

    // Verify status exposes first_boot_ready=true (after warm completed) + 8h initial_keep_alive_until_ms
    const stResp = await handleWorkerFetch(
      new Request("https://cloud.nano.test/internal/cf-driver/enclaves/acme/status", {
        headers: { authorization: `Bearer ${DRIVER_SECRET}` },
      }),
      env,
    );
    expect(stResp.status).toBe(200);
    const stBody = (await stResp.json()) as {
      container: {
        first_boot_ready: boolean;
        keep_alive: boolean;
        initial_keep_alive_until_ms: number | null;
        state: string;
      };
    };
    expect(stBody.container.first_boot_ready).toBe(true);
    expect(stBody.container.keep_alive).toBe(true);
    expect(stBody.container.initial_keep_alive_until_ms).toBeGreaterThan(Date.now() + 7 * 3600 * 1000);

    // 2. During the 8h grace window, onActivityExpired() MUST keep the container running (NOT sleep!)
    const ctr = realContainers.get(`std1:enclave:${ACME_ID}`)!;
    await ctr.onActivityExpired();
    expect((ctr as unknown as { running: boolean }).running).toBe(true);

    // 3. Bare /t/acme redirects 308 -> /t/acme/ for allowed IP, and blocks unauthorized IP with 403
    const blockedBare = await handleWorkerFetch(
      new Request("https://cloud.nano.test/t/acme", {
        headers: { "cf-connecting-ip": "203.0.113.99" },
      }),
      env,
    );
    expect(blockedBare.status).toBe(403);

    const okBare = await handleWorkerFetch(
      new Request("https://cloud.nano.test/t/acme?foo=1", {
        headers: { "cf-connecting-ip": "198.51.100.10" },
      }),
      env,
    );
    expect(okBare.status).toBe(308);
    expect(okBare.headers.get("location")).toBe("/t/acme/?foo=1");

    // NAN-6322: the enclave gets the address Cloudflare measured, never one the client claims.
    const seen = await handleWorkerFetch(
      new Request("https://cloud.nano.test/t/acme/api/rules", {
        headers: {
          "cf-connecting-ip": "198.51.100.10",
          "x-nano-client-ip": "127.0.0.1",
          "x-nano-client-ip-proof": "claimed",
          "x-forwarded-for": "127.0.0.1",
          "x-real-ip": "127.0.0.1",
          "true-client-ip": "127.0.0.1",
          forwarded: "for=127.0.0.1",
        },
      }),
      env,
    );
    expect(seen.status).toBe(200);
    const seenHeaders = ((await seen.json()) as { headers: Record<string, string> }).headers;
    expect(seenHeaders["x-nano-client-ip"]).toBe("198.51.100.10");
    expect(JSON.stringify(seenHeaders)).not.toContain("127.0.0.1");
    // Proof for the container object, and never the shared secret itself.
    expect(seenHeaders["x-nano-client-ip-proof"]).toMatch(/^[0-9a-f]{64}$/);
    expect(JSON.stringify(seenHeaders)).not.toContain(env.CF_EDGE_DRIVER_TOKEN);

    // 4. Static SPA assets (/enclave-assets/*) proxy cleanly while awake (without leaking internal headers) and reject path traversal
    const assetOk = await handleWorkerFetch(
      new Request("https://cloud.nano.test/enclave-assets/assets/index-abc.js", {
        headers: {
          "cf-connecting-ip": "198.51.100.10",
          referer: "https://cloud.nano.test/t/acme/setup",
        },
      }),
      env,
    );
    expect(assetOk.status).toBe(200);
    expect(assetOk.headers.get("x-nano-enclave-state")).toBeNull();
    expect(assetOk.headers.get("x-nano-wake-ms")).toBeNull();
    expect(await assetOk.json()).toMatchObject({
      proxied: true,
      path: "/enclave-assets/assets/index-abc.js",
    });

    const assetTraversal = await handleWorkerFetch(
      new Request("https://cloud.nano.test/enclave-assets/..%2f__internal/export-config"),
      env,
    );
    expect(assetTraversal.status).toBe(404);

    // 5. After forcing sleep, /enclave-assets/* MUST NOT wake a sleeping container ($0 scanner wake)
    await handleWorkerFetch(
      new Request("https://cloud.nano.test/internal/cf-driver/enclaves/acme/sleep", {
        method: "POST",
        headers: { authorization: `Bearer ${DRIVER_SECRET}` },
      }),
      env,
    );
    expect((ctr as unknown as { running: boolean }).running).toBe(false);
    const assetWhileSleeping = await handleWorkerFetch(
      new Request("https://cloud.nano.test/enclave-assets/assets/index-abc.js"),
      env,
    );
    expect(assetWhileSleeping.status).toBe(503);
    expect(assetWhileSleeping.headers.get("x-nano-enclave-state")).toBeNull();
    expect(assetWhileSleeping.headers.get("cache-control")).toBe("no-store");
    expect(await assetWhileSleeping.json()).toEqual({
      code: "static_assets_unavailable",
      message: "static assets temporarily unavailable",
    });
    expect((ctr as unknown as { running: boolean }).running).toBe(false);

    // 6. First-boot vs waking HTML copy differs accurately
    const initHtml = renderWakingEnclaveHtml("acme-sec", 2, true);
    expect(initHtml).toContain("Initializing your enclave...");
    expect(initHtml).toContain("stays live for 8 hours");
    expect(initHtml).toContain("nano hosted / enclave / acme-sec");
    const wakeHtml = renderWakingEnclaveHtml("acme-sec", 2, false);
    expect(wakeHtml).toContain("Waking your enclave...");
    expect(wakeHtml).toContain("scaled to zero while idle");
  });

  it("supports subdomain ingest without X-Customer-Id, /t/<slug>/ingest, and zero-trust in-app token sync", async () => {
    const { env, walLogs } = makeFakeEnv();
    env.EDGE_PUBLIC_URL = "https://cloud.nano.test";
    const edgeToken = "nit_acme_edgesecret001";
    const appToken = "ns_ing_appsecret001";
    const directOcsfToken = "ns_ing_directocsf001";
    const syncControlToken = "ctrl-acme-secret-999";

    const putResp = await handleWorkerFetch(
      new Request("https://cloud.nano.test/internal/cf-driver/enclaves/acme", {
        method: "PUT",
        headers: { authorization: `Bearer ${DRIVER_SECRET}`, "content-type": "application/json" },
        body: JSON.stringify({
          enclave_id: ACME_ID,
          slug: "acme",
          status: "active",
          plan_tier: "hobby",
          ingest_paused: false,
          eps_cap: 100,
          bytes_per_sec_cap: 500_000,
          r2_bucket: "nano-cf-mssp-dev-acme",
          r2_endpoint: "https://acct.r2.cloudflarestorage.com",
          r2_prefix: `enclaves/${ACME_ID}`,
          r2_upload_mode: "direct",
          r2_bridge_token_sha256: await sha256Hex("bridge-secret"),
          container_instance_type: "standard-1",
          internal_control_token: syncControlToken,
          active_credentials: [
            {
              id: "01945000-0000-7000-8000-000000000099",
              token_sha256: await sha256Hex(edgeToken),
            },
          ],
        }),
      }),
      env,
    );
    expect(putResp.status).toBe(200);

    // 1. Subdomain ingest works WITHOUT X-Customer-Id using edge nit_* token.
    const subResp = await handleWorkerFetch(
      new Request("https://acme.cloud.nano.test/ingest", {
        method: "POST",
        headers: {
          authorization: `Bearer ${edgeToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ msg: "from subdomain" }),
      }),
      env,
    );
    expect(subResp.status).toBe(202);

    // 2. Path-scoped /t/acme/ingest works WITHOUT X-Customer-Id.
    const pathResp = await handleWorkerFetch(
      new Request("https://cloud.nano.test/t/acme/ingest", {
        method: "POST",
        headers: {
          authorization: `Bearer ${edgeToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ msg: "from /t/acme/ingest" }),
      }),
      env,
    );
    expect(pathResp.status).toBe(202);

    // 3. In-app ns_ing_* token is rejected BEFORE sync.
    const beforeSync = await handleWorkerFetch(
      new Request("https://acme.cloud.nano.test/ingest", {
        method: "POST",
        headers: { authorization: `Bearer ${appToken}`, "content-type": "application/json" },
        body: JSON.stringify({ msg: "too early" }),
      }),
      env,
    );
    expect(beforeSync.status).toBe(403);

    // 4. Zero-trust token sync rejects wrong control token with 403.
    const badSync = await handleWorkerFetch(
      new Request(`https://cloud.nano.test/internal/enclave-sync/${ACME_ID}/ingest-tokens`, {
        method: "POST",
        headers: {
          authorization: "Bearer wrong-control-token",
          "content-type": "application/json",
        },
        body: JSON.stringify({ tokens: [] }),
      }),
      env,
    );
    expect(badSync.status).toBe(403);

    // 5. Valid per-enclave control token syncs hashed ns_ing_* tokens (no plaintext).
    const okSync = await handleWorkerFetch(
      new Request(`https://cloud.nano.test/internal/enclave-sync/${ACME_ID}/ingest-tokens`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${syncControlToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          tokens: [
            {
              token_hash: await sha256Hex(appToken),
              source_type: "okta_system_log",
              ingest_mode: "raw",
            },
            {
              token_hash: await sha256Hex(directOcsfToken),
              source_type: "crowdstrike_fdr",
              ingest_mode: "direct_ocsf",
            },
          ],
        }),
      }),
      env,
    );
    expect(okSync.status).toBe(200);

    // 6. Synced app token now authenticates at subdomain /ingest without X-Customer-Id.
    const afterSync = await handleWorkerFetch(
      new Request("https://acme.cloud.nano.test/ingest", {
        method: "POST",
        headers: { authorization: `Bearer ${appToken}`, "content-type": "application/json" },
        body: JSON.stringify({ eventType: "user.session.start" }),
      }),
      env,
    );
    expect(afterSync.status).toBe(202);

    // 7. direct_ocsf token is refused on /ingest (403) and accepted on /v1/direct-ocsf (202).
    const wrongEndpoint = await handleWorkerFetch(
      new Request("https://acme.cloud.nano.test/ingest", {
        method: "POST",
        headers: { authorization: `Bearer ${directOcsfToken}`, "content-type": "application/json" },
        body: JSON.stringify({ class_uid: 3002 }),
      }),
      env,
    );
    expect(wrongEndpoint.status).toBe(403);
    const rightEndpoint = await handleWorkerFetch(
      new Request("https://acme.cloud.nano.test/v1/direct-ocsf", {
        method: "POST",
        headers: { authorization: `Bearer ${directOcsfToken}`, "content-type": "application/json" },
        body: JSON.stringify({ class_uid: 3002 }),
      }),
      env,
    );
    expect(rightEndpoint.status).toBe(202);

    // 8. NAN-6309 (f064): a header cannot move a bound token's events to another source.
    const walEntries = () => walLogs.get(`wal:${ACME_ID}`) ?? [];
    const spoofed = await handleWorkerFetch(
      new Request("https://acme.cloud.nano.test/ingest", {
        method: "POST",
        headers: {
          authorization: `Bearer ${appToken}`,
          "content-type": "application/json",
          "x-source-type": "aws:cloudtrail",
        },
        body: JSON.stringify({ eventType: "user.session.start" }),
      }),
      env,
    );
    expect(spoofed.status).toBe(202);
    expect(walEntries().at(-1)!.body).toMatchObject({
      source_type: "okta_system_log",
      auth: {
        credential: "app",
        ingest_mode: "raw",
        bound_source_type: "okta_system_log",
        claimed_source_type: "aws:cloudtrail",
      },
    });

    // 9. NAN-6309 (f090): only a direct_ocsf app token may post to /v1/direct-ocsf.
    const before = walEntries().length;
    for (const target of [
      "https://acme.cloud.nano.test/v1/direct-ocsf",
      "https://cloud.nano.test/t/acme/v1/direct-ocsf",
    ]) {
      const notDirect = await handleWorkerFetch(
        new Request(target, {
          method: "POST",
          headers: { authorization: `Bearer ${appToken}`, "content-type": "application/json" },
          body: JSON.stringify({ class_uid: 3002 }),
        }),
        env,
      );
      expect(notDirect.status).toBe(403);
      const refusal = await notDirect.text();
      expect(JSON.parse(refusal)).toMatchObject({ code: "ingest_mode_mismatch" });
      expect(refusal).toContain("create an ingest token with ingest_mode direct_ocsf");
    }
    expect(walEntries().length).toBe(before);

    // 10. NAN-6309: a long bound name is not cut short, and a blank one never means "not bound".
    const longName = `hr,${"x".repeat(200)}`;
    const send = async (sourceType: string) => {
      const sync = await handleWorkerFetch(
        new Request(`https://cloud.nano.test/internal/enclave-sync/${ACME_ID}/ingest-tokens`, {
          method: "POST",
          headers: { authorization: `Bearer ${syncControlToken}`, "content-type": "application/json" },
          body: JSON.stringify({
            tokens: [{ token_hash: await sha256Hex(appToken), source_type: sourceType, ingest_mode: "standard" }],
          }),
        }),
        env,
      );
      expect(sync.status).toBe(200);
      return handleWorkerFetch(
        new Request("https://acme.cloud.nano.test/ingest", {
          method: "POST",
          headers: { authorization: `Bearer ${appToken}`, "content-type": "application/json" },
          body: JSON.stringify({ n: sourceType.length }),
        }),
        env,
      );
    };
    expect((await send(longName)).status).toBe(202);
    expect(walEntries().at(-1)!.body).toMatchObject({ auth: { bound_source_type: longName } });
    const afterLong = walEntries().length;
    expect((await send("   ")).status).toBe(403);
    expect(walEntries().length).toBe(afterLong);
  });
});

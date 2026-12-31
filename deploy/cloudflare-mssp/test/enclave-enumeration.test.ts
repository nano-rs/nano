/**
 * NAN-6298 (Mythos f028 / FRO-992): the MSSP edge Worker must not tell an unauthenticated
 * caller which enclave slugs/UUIDs exist, what lifecycle state they are in, or how their
 * console/ingest/bridge policies are configured.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { sha256Hex } from "../src/auth.js";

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
    ctx: unknown;
    env: unknown;
    defaultPort = 8080;
    sleepAfter: string | number = "5m";
    enableInternet = true;
    constructor(ctx: unknown, env: unknown) {
      this.ctx = ctx;
      this.env = env;
    }
    async getState() {
      return { status: "running" };
    }
    async startAndWaitForPorts() {}
    async containerFetch() {
      return new Response("console", { status: 200 });
    }
    async stop() {}
    async destroy() {}
    renewActivityTimeout() {}
  },
}));

import { clearRouteCacheForTest, handleWorkerFetch } from "../src/index.js";
import type { CloudflareWorkerEnv, EnclaveConsoleAccessPolicy, EnclaveRouteRecord } from "../src/types.js";

const DRIVER = "d".repeat(40);
const TOKEN = "ingest-token-for-this-enclave";
const MTLS_PINNED_TOKEN = "ingest-mtls-pinned-token-for-enclave";
const MTLS_PINNED_FP = "b".repeat(64);
const MTLS_OTHER_FP = "c".repeat(64);
const APP_DIRECT_OCSF_TOKEN = "ns_ing_direct_ocsf_token_for_this_enclave";
const BRIDGE = "bridge-token-for-this-enclave";
const SYNC_TOKEN = "sync-control-token-for-this-enclave";
const EDGE_HOST = "us-east-01.cloud.nano.test";
const HOST = `https://${EDGE_HOST}`;
const OFFICE = "203.0.113.42";
const OUTSIDER = "192.0.2.9";

const idOf = (n: number) => `99200000-0000-4000-8000-0000000000${String(n).padStart(2, "0")}`;
const UNKNOWN_ID = idOf(99);

const openPolicy: EnclaveConsoleAccessPolicy = {
  mode: "public_opt_in",
  allowed_cidrs: [],
  ingest_allowed_cidrs: [],
  require_mtls: false,
  allowed_mtls_fingerprints: [],
};

async function buildRoutes(): Promise<EnclaveRouteRecord[]> {
  const [tokenSha, mtlsPinnedTokenSha, appDirectOcsfSha, bridgeSha] = await Promise.all([
    sha256Hex(TOKEN),
    sha256Hex(MTLS_PINNED_TOKEN),
    sha256Hex(APP_DIRECT_OCSF_TOKEN),
    sha256Hex(BRIDGE),
  ]);

  const makeRoute = (
    n: number,
    slug: string,
    over: Partial<EnclaveRouteRecord> = {},
  ): EnclaveRouteRecord => {
    const enclaveId = idOf(n);
    return {
      slug,
      enclave_id: enclaveId,
      status: "active",
      plan_tier: "hobby",
      ingest_paused: false,
      eps_cap: 500,
      bytes_per_sec_cap: 1_000_000,
      r2_bucket: `nano-${slug}`,
      r2_endpoint: "https://acct.r2.cloudflarestorage.com",
      r2_prefix: `enclaves/${enclaveId}`,
      r2_upload_mode: "direct",
      r2_bridge_token_sha256: bridgeSha,
      container_instance_type: "standard-1",
      active_credentials: [{ id: "01945000-0000-7000-8000-0000000000c1", token_sha256: tokenSha }],
      app_credentials: [
        {
          id: "app-direct-ocsf",
          token_sha256: appDirectOcsfSha,
          source_type: "aws:cloudtrail",
          ingest_mode: "direct_ocsf",
        },
      ],
      sleep_policy: {
        scale_to_zero: true,
        sleep_after_secs: 60,
        keep_alive: false,
        wal_flush_interval_secs: 60,
        wal_flush_threshold_bytes: 8 * 1024 * 1024,
        max_wal_bytes: 64 * 1024 * 1024,
      },
      console_access: {
        mode: "ip_allowlist",
        allowed_cidrs: [`${OFFICE}/32`],
        ingest_allowed_cidrs: [],
        require_mtls: false,
        allowed_mtls_fingerprints: [],
      },
      updated_at: "2026-12-28T00:00:00.000Z",
      ...over,
    };
  };

  return [
    makeRoute(1, "acme"),
    makeRoute(2, "locked", {
      console_access: {
        mode: "ip_allowlist",
        allowed_cidrs: [],
        ingest_allowed_cidrs: ["198.51.100.0/24"],
        require_mtls: false,
        allowed_mtls_fingerprints: [],
      },
    }),
    makeRoute(3, "tunnel", {
      console_access: {
        mode: "private_tunnel",
        allowed_cidrs: [],
        ingest_allowed_cidrs: [],
        require_mtls: true,
        allowed_mtls_fingerprints: ["a".repeat(64)],
      },
    }),
    makeRoute(4, "paused", { ingest_paused: true }),
    makeRoute(5, "suspended", { status: "suspended" }),
    makeRoute(6, "gone", { status: "offboarded" }),
    makeRoute(7, "goneopen", { status: "offboarded", console_access: openPolicy }),
    makeRoute(8, "open", { console_access: openPolicy }),
    makeRoute(9, "hold", { status: "offboarding_hold" }),
    makeRoute(10, "suspendedopen", { status: "suspended", console_access: openPolicy }),
    makeRoute(11, "offboarding", { status: "offboarding" }),
    makeRoute(12, "nohash", { r2_bridge_token_sha256: "" }),
    makeRoute(13, "mtlsingest", {
      active_credentials: [
        {
          id: "01945000-0000-7000-8000-0000000000c2",
          token_sha256: mtlsPinnedTokenSha,
          cert_fingerprint_sha256: MTLS_PINNED_FP,
        },
      ],
      app_credentials: [],
    }),
  ];
}

const ROUTES = await buildRoutes();

const SYNC_TOKEN_BY_ENCLAVE = new Map<string, string>([
  [idOf(1), SYNC_TOKEN], // acme has a configured sync token
  [idOf(6), SYNC_TOKEN], // gone (offboarded) also had one
  [idOf(11), SYNC_TOKEN], // offboarding also had one
  // nohash (idOf(12)) intentionally has no configured sync token
]);

function makeFakeEnv(
  envOverrides: Partial<CloudflareWorkerEnv> = {},
  opts: { sleepingSlugs?: Set<string> } = {},
) {
  const r2Objects = new Map<string, Uint8Array>();
  const sleepingSlugs = opts.sleepingSlugs ?? new Set<string>();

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

  const registryNs = makeNamespace(async (_name, req) => {
    const pathname = new URL(req.url).pathname;
    if (pathname === "/routes") {
      return Response.json({ routes: ROUTES });
    }
    if (pathname.startsWith("/credentials/sync-app/")) {
      const body = (await req.json()) as { credentials?: unknown[] };
      return Response.json({ loaded: body.credentials?.length ?? 0 });
    }
    if (pathname === "/config/included-ai") {
      return Response.json({});
    }
    const key = decodeURIComponent(pathname.split("/").pop() ?? "");
    const found = ROUTES.find((r) => r.slug === key || r.enclave_id === key);
    return found ? Response.json(found) : new Response(null, { status: 404 });
  });

  const walNs = makeNamespace(async (_name, req) => {
    const pathname = new URL(req.url).pathname;
    if (pathname === "/append") {
      return Response.json({
        accepted: true,
        duplicate: false,
        batch_id: "b-1",
        seq: 1,
        pending_batches: 1,
        pending_bytes: 2,
        flush_triggered: false,
      });
    }
    return Response.json({ ok: true });
  });

  const containerNs = makeNamespace(async (_name, req) => {
    const pathname = new URL(req.url).pathname;
    if (pathname === "/__internal/verify-sync-token") {
      const body = (await req.json().catch(() => null)) as {
        enclave_id?: string;
        token?: string;
      } | null;
      const expected = body?.enclave_id ? SYNC_TOKEN_BY_ENCLAVE.get(body.enclave_id) : undefined;
      if (expected && body?.token === expected) {
        return Response.json({ valid: true }, { status: 200 });
      }
      return Response.json({ valid: false }, { status: 403 });
    }
    if (
      pathname === "/__internal/consume-report-email-quota" ||
      pathname === "/__internal/consume-hosted-ai-quota"
    ) {
      return Response.json({ ok: true }, { status: 200 });
    }
    if (req.headers.get("x-nano-no-wake") === "true") {
      const slug = req.headers.get("x-nano-enclave-slug") ?? "unknown";
      if (sleepingSlugs.has(slug)) {
        return Response.json(
          {
            code: "enclave_sleeping",
            message: `Enclave '${slug}' is sleeping; refusing wake for non-waking request`,
          },
          {
            status: 503,
            headers: { "cache-control": "no-store", "x-nano-enclave-state": "sleeping" },
          },
        );
      }
      if (pathname === "/enclave-assets/probe") {
        return Response.json(
          { code: "enclave_not_found", message: `enclave '${slug}' container is not provisioned` },
          { status: 404, headers: { "x-nano-enclave-state": "awake" } },
        );
      }
      return new Response("icon-bytes", {
        status: 200,
        headers: {
          "content-type": "image/x-icon",
          "x-nano-enclave-state": "awake",
          "x-nano-wake-ms": "42",
        },
      });
    }
    return new Response("console", { status: 200 });
  });

  const env: CloudflareWorkerEnv = {
    ENCLAVE_REGISTRY: registryNs,
    ENCLAVE_WAL: walNs,
    ENCLAVE_CONTAINER: containerNs,
    CF_EDGE_DRIVER_TOKEN: DRIVER,
    EDGE_PUBLIC_URL: HOST,
    ALLOW_SHARED_STAGE_BUCKET_BENCH: "true",
    CLOUDFLARE_EMAIL_ACCOUNT_ID: "0123456789abcdef0123456789abcdef",
    CLOUDFLARE_EMAIL_API_TOKEN: "cf-email-api-token-test-secret",
    EMAIL_FROM: "Nano SIEM <reports@nano.rs>",
    CF_AIG_AUTH_TOKEN: "cf-aig-test-secret",
    CLOUDFLARE_AI_GATEWAY_URL: "https://gateway.ai.cloudflare.com/v1/acct123/nano-gw",
    R2_STAGE_BUCKET: {
      put: async (key: string, value: ArrayBuffer | Uint8Array) => {
        r2Objects.set(key, value instanceof Uint8Array ? value : new Uint8Array(value));
        return {} as R2Object;
      },
      get: async () => null,
    } as unknown as R2Bucket,
    ...envOverrides,
  };

  return { env, r2Objects };
}

type CapturedResponse = { status: number; body: string; headers: string };

async function captureFetch(
  env: CloudflareWorkerEnv,
  path: string,
  init?: RequestInit,
  ctx?: ExecutionContext,
): Promise<CapturedResponse> {
  const response = await handleWorkerFetch(
    new Request(`${HOST}${path}`, init),
    env,
    ctx ?? ({ waitUntil: () => undefined, passThroughOnException: () => undefined } as unknown as ExecutionContext),
  );
  return {
    status: response.status,
    body: await response.text(),
    headers: JSON.stringify([...response.headers].sort()),
  };
}

const fromIp = (ip: string, more: Record<string, string> = {}): RequestInit => ({
  headers: { "cf-connecting-ip": ip, ...more },
});

describe("MSSP edge Worker enclave enumeration hardening (NAN-6298 / Mythos f028)", () => {
  beforeEach(() => {
    clearRouteCacheForTest();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("answers an outsider identically for unknown, locked, tunnel, hold, suspended, and offboarded slugs", async () => {
    const { env } = makeFakeEnv();
    for (const path of ["", "/", "/login", "/api/capabilities", "/health"]) {
      const unknown = await captureFetch(env, `/t/nosuchenclave${path}`, fromIp(OUTSIDER));
      expect(unknown.status).toBe(403);
      expect(unknown.headers).toContain('["cache-control","no-store"]');
      expect(unknown.headers).toContain('["x-nano-access-blocked","edge"]');
      expect(JSON.parse(unknown.body)).toEqual({
        code: "console_access_denied",
        message:
          "console access denied: the enclave does not exist or its access policy does not allow this request",
      });

      for (const slug of [
        "acme",
        "locked",
        "tunnel",
        "hold",
        "suspended",
        "suspendedopen",
        "gone",
        "goneopen",
        "offboarding",
      ]) {
        expect(
          await captureFetch(env, `/t/${slug}${path}`, fromIp(OUTSIDER)),
          `${slug}${path}`,
        ).toEqual(unknown);
      }
    }
  });

  it("still serves allowed callers and reports the enclave's real lifecycle state", async () => {
    const { env } = makeFakeEnv();

    expect((await captureFetch(env, "/t/acme/login", fromIp(OFFICE))).status).toBe(200);
    expect((await captureFetch(env, "/t/hold/login", fromIp(OFFICE))).status).toBe(200);
    expect((await captureFetch(env, "/t/open/login", fromIp(OUTSIDER))).status).toBe(200);

    const bareRedirect = await captureFetch(env, "/t/acme", fromIp(OFFICE));
    expect(bareRedirect.status).toBe(308);
    expect(bareRedirect.headers).toContain('["location","/t/acme/"]');

    const suspended = await captureFetch(env, "/t/suspended/login", fromIp(OFFICE));
    expect(suspended.status).toBe(403);
    expect(JSON.parse(suspended.body)).toMatchObject({ code: "enclave_inactive" });

    const gone = await captureFetch(env, "/t/gone/login", fromIp(OFFICE));
    expect(gone.status).toBe(403);
    expect(JSON.parse(gone.body)).toMatchObject({ code: "enclave_offboarded" });

    const offboarding = await captureFetch(env, "/t/offboarding/login", fromIp(OFFICE));
    expect(offboarding.status).toBe(403);
    expect(JSON.parse(offboarding.body)).toMatchObject({ code: "enclave_offboarded" });
  });

  it("emits real-reason deny telemetry ONLY for reachable enclaves and never leaks decision.reason in HTTP response", async () => {
    const telemetryPayloads: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) => {
      telemetryPayloads.push(String(init?.body ?? ""));
      return new Response("ok", { status: 200 });
    });

    const { env } = makeFakeEnv({
      CELL_ID: "test-cell",
      OPS_TELEMETRY_INGEST_BASE_URL: "https://ingest.kestrel.nano.rs",
      OPS_TELEMETRY_TOKEN: "nit_kestrel_ops_1234567890abcdef",
    });

    const pending: Promise<unknown>[] = [];
    const ctx = {
      waitUntil: (p: Promise<unknown>) => {
        pending.push(p);
      },
      passThroughOnException: () => undefined,
    } as unknown as ExecutionContext;

    // Unknown, suspended, and offboarded slugs must NOT emit deny telemetry.
    await captureFetch(env, "/t/nosuchenclave/", fromIp(OUTSIDER), ctx);
    await captureFetch(env, "/t/suspended/", fromIp(OUTSIDER), ctx);
    await captureFetch(env, "/t/gone/", fromIp(OUTSIDER), ctx);
    await Promise.all(pending);
    expect(telemetryPayloads).toHaveLength(0);

    // Reachable enclaves (active & offboarding_hold) emit telemetry with real policy deny reason,
    // while the HTTP body still returns the fixed generic message.
    const lockedResp = await captureFetch(env, "/t/locked/", fromIp(OUTSIDER), ctx);
    expect(lockedResp.body).not.toContain("locked down");
    const holdResp = await captureFetch(env, "/t/hold/", fromIp(OUTSIDER), ctx);
    expect(holdResp.body).not.toContain("allowlist");
    await Promise.all(pending);

    expect(telemetryPayloads).toHaveLength(2);
    expect(telemetryPayloads[0]).toContain("SIEM console is locked down");
    expect(telemetryPayloads[1]).toContain("source IP is not in this enclave's console IP allowlist");
  });

  it("verifies X-Nano-Edge-Driver-Token BEFORE slug lookup on /internal/enclaves/*", async () => {
    const { env } = makeFakeEnv();

    const missingUnknown = await captureFetch(env, "/internal/enclaves/nosuchenclave/api/x");
    expect(missingUnknown.status).toBe(401);
    for (const slug of ["acme", "suspended", "gone", "offboarding"]) {
      expect(await captureFetch(env, `/internal/enclaves/${slug}/api/x`), `missing:${slug}`).toEqual(
        missingUnknown,
      );
    }

    const wrongDriver = { headers: { "x-nano-edge-driver-token": "wrong-driver-token" } };
    const wrongUnknown = await captureFetch(
      env,
      "/internal/enclaves/nosuchenclave/api/x",
      wrongDriver,
    );
    expect(wrongUnknown.status).toBe(401);
    for (const slug of ["acme", "suspended", "gone", "offboarding"]) {
      expect(
        await captureFetch(env, `/internal/enclaves/${slug}/api/x`, wrongDriver),
        `wrong:${slug}`,
      ).toEqual(wrongUnknown);
    }

    const validDriver = { headers: { "x-nano-edge-driver-token": DRIVER } };
    expect(
      (await captureFetch(env, "/internal/enclaves/nosuchenclave/api/x", validDriver)).status,
    ).toBe(404);
    expect(
      (await captureFetch(env, "/internal/enclaves/gone/api/x", validDriver)).body,
    ).toContain("enclave_offboarded");
    expect(
      (await captureFetch(env, "/internal/enclaves/suspended/api/x", validDriver)).body,
    ).toContain("enclave_inactive");
    expect((await captureFetch(env, "/internal/enclaves/acme/api/x", validDriver)).status).toBe(
      200,
    );
  });

  it("answers a wrong ingest token identically across unknown and every enclave state, while valid tokens get the real reason", async () => {
    const { env } = makeFakeEnv();

    const postPath = (slug: string, token: string) =>
      captureFetch(env, `/t/${slug}/ingest`, {
        method: "POST",
        body: '{"event":"ok"}',
        ...fromIp(OUTSIDER, { authorization: `Bearer ${token}` }),
      });

    const postHeader = (customerId: string, token: string) =>
      captureFetch(env, "/ingest", {
        method: "POST",
        body: '{"event":"ok"}',
        ...fromIp(OUTSIDER, {
          "x-customer-id": customerId,
          authorization: `Bearer ${token}`,
        }),
      });

    const unknownPath = await postPath("nosuchenclave", "wrong-guess");
    expect(unknownPath.status).toBe(403);
    expect(JSON.parse(unknownPath.body)).toEqual({
      code: "forbidden",
      message: "invalid customer or ingest credential",
    });

    for (const { slug, enclave_id } of ROUTES) {
      expect(await postPath(slug, "wrong-guess"), `path:${slug}`).toEqual(unknownPath);
      expect(await postHeader(slug, "wrong-guess"), `hdr-slug:${slug}`).toEqual(unknownPath);
      expect(await postHeader(enclave_id, "wrong-guess"), `hdr-id:${slug}`).toEqual(unknownPath);
    }
    expect(await postHeader(UNKNOWN_ID, "wrong-guess")).toEqual(unknownPath);

    // Revoked mTLS cert fails identically before route lookup for unknown and existing slugs.
    const mkRevokedMtlsReq = (slug: string) => {
      const req = new Request(`${HOST}/t/${slug}/ingest`, {
        method: "POST",
        headers: {
          "cf-connecting-ip": OUTSIDER,
          authorization: `Bearer ${TOKEN}`,
        },
        body: '{"event":"ok"}',
      });
      Object.defineProperty(req, "cf", {
        value: {
          tlsClientAuth: {
            certPresented: "1",
            certVerified: "SUCCESS",
            certRevoked: "1",
            certFingerprintSHA256: "a".repeat(64),
          },
        },
      });
      return req;
    };
    const revokedUnknown = await handleWorkerFetch(mkRevokedMtlsReq("nosuchenclave"), env);
    const revokedAcme = await handleWorkerFetch(mkRevokedMtlsReq("acme"), env);
    expect(revokedUnknown.status).toBe(403);
    expect(revokedAcme.status).toBe(403);
    expect(await revokedAcme.text()).toBe(await revokedUnknown.text());

    // Valid tokens still receive real lifecycle/policy errors and 202 on active enclaves.
    expect((await postPath("acme", TOKEN)).status).toBe(202);

    const paused = await postPath("paused", TOKEN);
    expect(paused.status).toBe(503);
    expect(paused.headers).toContain('["retry-after","30"]');
    expect(JSON.parse(paused.body)).toMatchObject({ code: "ingest_paused" });

    const suspended = await postPath("suspended", TOKEN);
    expect(suspended.status).toBe(503);
    expect(JSON.parse(suspended.body)).toMatchObject({ code: "ingest_paused" });

    const gone = await postPath("gone", TOKEN);
    expect(gone.status).toBe(403);
    expect(JSON.parse(gone.body)).toMatchObject({ code: "enclave_offboarded" });

    const ipDenied = await postPath("locked", TOKEN);
    expect(ipDenied.status).toBe(403);
    expect(JSON.parse(ipDenied.body)).toMatchObject({ code: "ingest_ip_denied" });

    const modeMismatch = await postPath("acme", APP_DIRECT_OCSF_TOKEN);
    expect(modeMismatch.status).toBe(403);
    expect(JSON.parse(modeMismatch.body)).toMatchObject({ code: "ingest_mode_mismatch" });

    // Subdomain ingest, Authorization: Splunk, and X-Ingest-Token share identical 403 on wrong tokens.
    const postSubdomain = async (slug: string, authHeaders: Record<string, string>) => {
      const response = await handleWorkerFetch(
        new Request(`https://${slug}.${EDGE_HOST}/ingest`, {
          method: "POST",
          body: '{"event":"ok"}',
          ...fromIp(OUTSIDER, authHeaders),
        }),
        env,
      );
      return {
        status: response.status,
        body: await response.text(),
        headers: JSON.stringify([...response.headers].sort()),
      };
    };

    const unknownSub = await postSubdomain("nosuchenclave", { authorization: "Bearer wrong-guess" });
    expect(unknownSub).toEqual(unknownPath);
    for (const slug of ["acme", "locked", "paused", "suspended", "gone", "open", "mtlsingest"]) {
      expect(
        await postSubdomain(slug, { authorization: "Bearer wrong-guess" }),
        `subdomain-bearer:${slug}`,
      ).toEqual(unknownPath);
      expect(
        await postSubdomain(slug, { authorization: "Splunk wrong-guess" }),
        `subdomain-splunk:${slug}`,
      ).toEqual(unknownPath);
      expect(
        await postSubdomain(slug, { "x-ingest-token": "wrong-guess" }),
        `subdomain-x-ingest:${slug}`,
      ).toEqual(unknownPath);
    }
    expect((await postSubdomain("acme", { authorization: `Bearer ${TOKEN}` })).status).toBe(202);
    expect((await postSubdomain("acme", { authorization: `Splunk ${TOKEN}` })).status).toBe(202);
    expect((await postSubdomain("acme", { "x-ingest-token": TOKEN })).status).toBe(202);
    expect((await postSubdomain("paused", { authorization: `Splunk ${TOKEN}` })).status).toBe(503);
    expect((await postSubdomain("paused", { "x-ingest-token": TOKEN })).status).toBe(503);

    // mTLS-pinned ingest credential: missing cert or wrong cert fingerprint returns the exact same 403
    // as an unknown enclave (never revealing whether a token matched or whether mTLS pinning is enabled).
    const postMtlsIngest = async (slug: string, token: string, fingerprint?: string) => {
      const req = new Request(`${HOST}/t/${slug}/ingest`, {
        method: "POST",
        headers: {
          "cf-connecting-ip": OUTSIDER,
          authorization: `Bearer ${token}`,
        },
        body: '{"event":"ok"}',
      });
      if (fingerprint) {
        Object.defineProperty(req, "cf", {
          value: {
            tlsClientAuth: {
              certPresented: "1",
              certVerified: "SUCCESS",
              certRevoked: "0",
              certFingerprintSHA256: fingerprint,
            },
          },
        });
      }
      const response = await handleWorkerFetch(req, env);
      return {
        status: response.status,
        body: await response.text(),
        headers: JSON.stringify([...response.headers].sort()),
      };
    };

    expect(await postMtlsIngest("mtlsingest", "wrong-guess")).toEqual(unknownPath);
    expect(await postMtlsIngest("mtlsingest", MTLS_PINNED_TOKEN)).toEqual(unknownPath);
    expect(await postMtlsIngest("mtlsingest", MTLS_PINNED_TOKEN, MTLS_OTHER_FP)).toEqual(unknownPath);
    expect(await postMtlsIngest("nosuchenclave", MTLS_PINNED_TOKEN, MTLS_PINNED_FP)).toEqual(
      unknownPath,
    );
    expect((await postMtlsIngest("mtlsingest", MTLS_PINNED_TOKEN, MTLS_PINNED_FP)).status).toBe(202);
  });

  it("returns uniform 403 across unknown enclave, missing hash, and wrong credential on all bridge endpoints", async () => {
    const { env } = makeFakeEnv();

    // 1. handleEnclaveReportEmail (POST /internal/enclave-email/report-ready)
    const callEmail = (headers: Record<string, string>) =>
      captureFetch(env, "/internal/enclave-email/report-ready", {
        method: "POST",
        headers: { "content-type": "application/json", ...headers },
        body: JSON.stringify({
          recipient_email: "soc@acme.com",
          report_id: "rpt_1",
          report_name: "Daily",
          source_type: "search",
        }),
      });

    const emailUnknown = await callEmail({
      authorization: "Bearer wrong-bridge",
      "x-nano-enclave-slug": "nosuchenclave",
    });
    expect(emailUnknown.status).toBe(403);
    expect(JSON.parse(emailUnknown.body)).toEqual({
      code: "forbidden",
      message: "invalid enclave report email credential",
    });
    for (const [label, hdrs] of [
      ["unknown-id", { authorization: "Bearer wrong-bridge", "x-nano-enclave-id": UNKNOWN_ID }],
      ["missing-hash", { authorization: `Bearer ${BRIDGE}`, "x-nano-enclave-slug": "nohash" }],
      ["wrong-token-active", { authorization: "Bearer wrong-bridge", "x-nano-enclave-slug": "acme" }],
      ["wrong-token-suspended", { authorization: "Bearer wrong-bridge", "x-nano-enclave-slug": "suspended" }],
      ["wrong-token-offboarded", { authorization: "Bearer wrong-bridge", "x-nano-enclave-slug": "gone" }],
      [
        "wrong-token-slug-mismatch",
        {
          authorization: "Bearer wrong-bridge",
          "x-nano-enclave-id": idOf(1),
          "x-nano-enclave-slug": "other",
        },
      ],
    ] as const) {
      expect(await callEmail(hdrs), `email:${label}`).toEqual(emailUnknown);
    }
    // Valid token still reports real slug mismatch and inactive state.
    expect(
      JSON.parse(
        (
          await callEmail({
            authorization: `Bearer ${BRIDGE}`,
            "x-nano-enclave-id": idOf(1),
            "x-nano-enclave-slug": "other",
          })
        ).body,
      ),
    ).toMatchObject({ code: "forbidden", message: "enclave slug mismatch" });
    expect(
      JSON.parse(
        (
          await callEmail({
            authorization: `Bearer ${BRIDGE}`,
            "x-nano-enclave-slug": "suspended",
          })
        ).body,
      ),
    ).toMatchObject({ code: "enclave_not_active" });

    // 2. handleEnclaveIncludedAi (POST /internal/enclave-ai/v1/chat/completions)
    const callAi = (headers: Record<string, string>) =>
      captureFetch(env, "/internal/enclave-ai/v1/chat/completions", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-nano-ai-agent": "query",
          ...headers,
        },
        body: JSON.stringify({ messages: [{ role: "user", content: "hi" }] }),
      });

    const aiUnknown = await callAi({
      authorization: "Bearer wrong-bridge",
      "x-nano-enclave-id": UNKNOWN_ID,
      "x-nano-enclave-slug": "nosuchenclave",
    });
    expect(aiUnknown.status).toBe(403);
    expect(JSON.parse(aiUnknown.body)).toEqual({
      code: "forbidden",
      message: "invalid enclave bridge credential",
    });
    for (const [label, hdrs] of [
      [
        "missing-hash",
        { authorization: `Bearer ${BRIDGE}`, "x-nano-enclave-id": idOf(12), "x-nano-enclave-slug": "nohash" },
      ],
      [
        "wrong-token-active",
        { authorization: "Bearer wrong-bridge", "x-nano-enclave-id": idOf(1), "x-nano-enclave-slug": "acme" },
      ],
      [
        "wrong-token-suspended",
        { authorization: "Bearer wrong-bridge", "x-nano-enclave-id": idOf(5), "x-nano-enclave-slug": "suspended" },
      ],
      [
        "wrong-token-offboarded",
        { authorization: "Bearer wrong-bridge", "x-nano-enclave-id": idOf(6), "x-nano-enclave-slug": "gone" },
      ],
      [
        "wrong-token-slug-mismatch",
        { authorization: "Bearer wrong-bridge", "x-nano-enclave-id": idOf(1), "x-nano-enclave-slug": "other" },
      ],
    ] as const) {
      expect(await callAi(hdrs), `ai:${label}`).toEqual(aiUnknown);
    }
    expect(
      JSON.parse(
        (
          await callAi({
            authorization: `Bearer ${BRIDGE}`,
            "x-nano-enclave-id": idOf(1),
            "x-nano-enclave-slug": "other",
          })
        ).body,
      ),
    ).toMatchObject({ code: "forbidden", message: "enclave identity mismatch" });
    expect(
      JSON.parse(
        (
          await callAi({
            authorization: `Bearer ${BRIDGE}`,
            "x-nano-enclave-id": idOf(5),
            "x-nano-enclave-slug": "suspended",
          })
        ).body,
      ),
    ).toMatchObject({ code: "enclave_not_active" });

    // 3. handleR2UploadBridge (PUT /internal/r2-upload/:enclaveId/enclaves/:enclaveId/seg.seg)
    const callR2 = (enclaveId: string, token: string) =>
      captureFetch(env, `/internal/r2-upload/${enclaveId}/enclaves/${enclaveId}/seg.seg`, {
        method: "PUT",
        headers: { authorization: `Bearer ${token}` },
        body: new Uint8Array([1, 2, 3]),
      });

    const r2Unknown = await callR2(UNKNOWN_ID, "wrong-bridge");
    expect(r2Unknown.status).toBe(403);
    expect(JSON.parse(r2Unknown.body)).toEqual({
      code: "forbidden",
      message: "invalid R2 bridge credential for this enclave",
    });
    expect(await callR2(idOf(12), BRIDGE), "r2:missing-hash").toEqual(r2Unknown);
    expect(await callR2(idOf(1), "wrong-bridge"), "r2:wrong-token").toEqual(r2Unknown);
    expect(await callR2(idOf(6), "wrong-bridge"), "r2:offboarded-wrong").toEqual(r2Unknown);
    expect(await callR2(idOf(6), BRIDGE), "r2:offboarded-valid").toEqual(r2Unknown);
    expect(await callR2(idOf(11), "wrong-bridge"), "r2:offboarding-wrong").toEqual(r2Unknown);
    expect(await callR2(idOf(11), BRIDGE), "r2:offboarding-valid").toEqual(r2Unknown);
    expect((await callR2(idOf(1), BRIDGE)).status).toBe(200);

    // 4. handleEnclaveAppTokenSync (POST /internal/enclave-sync/:enclaveId/ingest-tokens)
    const callSync = (enclaveId: string, token: string) =>
      captureFetch(env, `/internal/enclave-sync/${enclaveId}/ingest-tokens`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-nano-internal-token": token,
        },
        body: JSON.stringify({ tokens: [] }),
      });

    const syncUnknown = await callSync(UNKNOWN_ID, "wrong-sync");
    expect(syncUnknown.status).toBe(403);
    expect(JSON.parse(syncUnknown.body)).toEqual({
      code: "forbidden",
      message: "invalid enclave internal sync token",
    });
    expect(await callSync(idOf(12), SYNC_TOKEN), "sync:missing-configured-token").toEqual(
      syncUnknown,
    );
    expect(await callSync(idOf(1), "wrong-sync"), "sync:wrong-token").toEqual(syncUnknown);
    expect(await callSync(idOf(6), "wrong-sync"), "sync:offboarded-wrong").toEqual(syncUnknown);
    expect(await callSync(idOf(6), SYNC_TOKEN), "sync:offboarded-valid").toEqual(syncUnknown);
    expect(await callSync(idOf(11), "wrong-sync"), "sync:offboarding-wrong").toEqual(syncUnknown);
    expect(await callSync(idOf(11), SYNC_TOKEN), "sync:offboarding-valid").toEqual(syncUnknown);
    expect((await callSync(idOf(1), SYNC_TOKEN)).status).toBe(200);
  });

  it("prevents unauthenticated slug disclosure and Referer-based enumeration on static asset paths", async () => {
    // Scenario 1: First registry enclave (`acme`) is sleeping while locked/tunnel/open/suspended/gone are awake.
    const sleepingEnv = makeFakeEnv({}, { sleepingSlugs: new Set(["acme"]) }).env;

    for (const assetPath of ["/favicon.ico", "/enclave-assets/probe"]) {
      const baseline = await captureFetch(sleepingEnv, assetPath, fromIp(OUTSIDER));
      expect(baseline.status).toBe(503);
      expect(baseline.headers).toContain('["cache-control","no-store"]');
      expect(baseline.headers).not.toContain("x-nano-enclave-state");
      expect(baseline.headers).not.toContain("x-nano-wake-ms");
      expect(JSON.parse(baseline.body)).toEqual({
        code: "static_assets_unavailable",
        message: "static assets temporarily unavailable",
      });
      // Must NEVER disclose any customer slug from the registry fallback!
      for (const { slug } of ROUTES) {
        expect(baseline.body).not.toContain(slug);
      }

      // Cross-origin forged Referer MUST be ignored even when targeting an awake public_opt_in or locked enclave.
      for (const slug of ["nosuchenclave", "acme", "locked", "tunnel", "open", "suspended", "gone"]) {
        expect(
          await captureFetch(
            sleepingEnv,
            assetPath,
            fromIp(OUTSIDER, { referer: `https://evil.test/t/${slug}/` }),
          ),
          `cross-origin:${slug}:${assetPath}`,
        ).toEqual(baseline);
      }

      // Same-origin Referer from an outsider IP MUST NOT steer to locked/tunnel/suspended/offboarded enclaves.
      for (const slug of [
        "nosuchenclave",
        "acme",
        "locked",
        "tunnel",
        "suspended",
        "suspendedopen",
        "gone",
        "goneopen",
        "offboarding",
      ]) {
        expect(
          await captureFetch(
            sleepingEnv,
            assetPath,
            fromIp(OUTSIDER, { referer: `${HOST}/t/${slug}/` }),
          ),
          `same-origin-outsider:${slug}:${assetPath}`,
        ).toEqual(baseline);
      }
    }

    // Scenario 2: Fallback enclave (`acme`) is awake -> 200 strips internal DO headers, and 404 error body is sanitized.
    const awakeEnv = makeFakeEnv({}, { sleepingSlugs: new Set(["locked", "tunnel"]) }).env;

    const okIcon = await captureFetch(awakeEnv, "/favicon.ico", fromIp(OUTSIDER));
    expect(okIcon.status).toBe(200);
    expect(okIcon.body).toBe("icon-bytes");
    expect(okIcon.headers).not.toContain("x-nano-enclave-state");
    expect(okIcon.headers).not.toContain("x-nano-wake-ms");

    const sanitizedMissing = await captureFetch(awakeEnv, "/enclave-assets/probe", fromIp(OUTSIDER));
    expect(sanitizedMissing.status).toBe(404);
    expect(sanitizedMissing.headers).toContain('["cache-control","no-store"]');
    expect(sanitizedMissing.headers).not.toContain("x-nano-enclave-state");
    expect(sanitizedMissing.headers).not.toContain("x-nano-wake-ms");
    expect(JSON.parse(sanitizedMissing.body)).toEqual({
      code: "not_found",
      message: "asset not found",
    });
    expect(sanitizedMissing.body).not.toContain("acme");

    // Outsider with same-origin Referer to sleeping `locked`/`tunnel` still falls back uniformly to awake default (cannot probe sleep state!).
    for (const slug of ["nosuchenclave", "locked", "tunnel", "suspended", "gone"]) {
      expect(
        await captureFetch(
          awakeEnv,
          "/favicon.ico",
          fromIp(OUTSIDER, { referer: `${HOST}/t/${slug}/` }),
        ),
        `awake-fallback:${slug}`,
      ).toEqual(okIcon);
    }

    // Authorized caller (`OFFICE`) with same-origin Referer to awake `acme` succeeds when another enclave (`hold`) is sleeping.
    const mixedEnv = makeFakeEnv({}, { sleepingSlugs: new Set(["acme"]) }).env;
    const allowedHoldIcon = await captureFetch(
      mixedEnv,
      "/favicon.ico",
      fromIp(OFFICE, { referer: `${HOST}/t/hold/alerts` }),
    );
    expect(allowedHoldIcon.status).toBe(200);
    expect(allowedHoldIcon.headers).not.toContain("x-nano-enclave-state");
    expect(allowedHoldIcon.headers).not.toContain("x-nano-wake-ms");
  });
});

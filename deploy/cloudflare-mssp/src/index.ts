import {
  INTERNAL_DO_SECRET_HEADER,
  MAX_IDEMPOTENCY_KEY_LEN,
  MAX_INGEST_BODY_BYTES,
  MAX_R2_BRIDGE_BODY_BYTES,
  bytesToBase64,
  constantTimeEqual,
  estimateEventCount,
  extractBearerToken,
  extractCustomerId,
  extractIngestToken,
  extractSourceType,
  extractVerifiedCloudflareMtlsClient,
  isForbiddenContainerAdminPath,
  isForbiddenPublicEnclavePath,
  isValidContainerInstanceType,
  isValidR2BucketName,
  isValidSha256Hex,
  isValidUuid,
  normalizeSleepPolicy,
  sanitizeForwardHeaders,
  sha256Hex,
  validateEnclaveSlug,
  validateSafeR2Key,
  verifyDriverAuth,
  verifyEnclaveIngestCredential,
} from "./auth.js";
import {
  evaluateConsoleAccess,
  extractEdgeClientIp,
  ipMatchesAnyCidr,
  parseIp,
  validateConsoleAccessPolicy,
} from "./console-access.js";
import {
  DoPlacementConfigError,
  getRegionalDoStub,
  resolveDoPlacement,
  verifyExpectedJurisdiction,
} from "./do-placement.js";
import { captureWorkerExceptionToSentry } from "./sentry.js";
import type {
  CloudflareWorkerEnv,
  ContainerInstanceType,
  EnclaveConsoleAccessPolicy,
  EnclaveIngestCredential,
  EnclaveRouteRecord,
  PersistedContainerConfig,
  PolicyUpdateRequest,
  RegisterEnclaveRequest,
} from "./types.js";

export { EnclaveRegistryDO } from "./enclave-registry-do.js";
export { EnclaveWalDO } from "./enclave-wal-do.js";
export {
  EnclaveContainerDO,
  EnclaveContainerStd1DO,
  EnclaveContainerStd2DO,
  EnclaveContainerStd3DO,
  EnclaveContainerStd4DO,
} from "./enclave-container-do.js";

const INGEST_ENDPOINTS = new Set([
  "/ingest",
  "/v1/direct-ocsf",
  "/services/collector",
  "/services/collector/event",
  "/v1/logs",
  "/otlp/v1/logs",
]);

/** Short-lived isolate route cache reducing scanner pressure on the global EnclaveRegistryDO. */
const ROUTE_CACHE_TTL_MS = 3_000;
const routeCacheBySlug = new Map<string, { fetchedAtMs: number; route: EnclaveRouteRecord | null }>();
const routeCacheById = new Map<string, { fetchedAtMs: number; route: EnclaveRouteRecord | null }>();
/** Per-isolate throttle for interactive awake heartbeats sent to EnclaveWalDO. */
const WAL_AWAKE_SYNC_THROTTLE_MS = 30_000;
const lastWalAwakeSyncByEnclave = new Map<string, number>();

export function clearRouteCacheForTest(): void {
  routeCacheBySlug.clear();
  routeCacheById.clear();
  lastWalAwakeSyncByEnclave.clear();
}

function invalidateRouteCache(slug?: string, enclaveId?: string): void {
  if (slug) routeCacheBySlug.delete(slug);
  if (enclaveId) routeCacheById.delete(enclaveId);
  if (!slug && !enclaveId) {
    routeCacheBySlug.clear();
    routeCacheById.clear();
  }
}

function jsonError(
  status: number,
  code: string,
  message: string,
  extraHeaders?: Record<string, string>,
): Response {
  return Response.json(
    { code, message },
    { status, headers: extraHeaders },
  );
}

function internalDoHeaders(
  env: CloudflareWorkerEnv,
  extra?: Record<string, string>,
): Record<string, string> {
  return {
    [INTERNAL_DO_SECRET_HEADER]: env.CF_EDGE_DRIVER_TOKEN?.trim() ?? "",
    ...(extra ?? {}),
  };
}

function registryStub(env: CloudflareWorkerEnv): DurableObjectStub {
  return getRegionalDoStub(env.ENCLAVE_REGISTRY, "global-enclave-registry", env);
}

function walStub(env: CloudflareWorkerEnv, enclaveId: string): DurableObjectStub {
  return getRegionalDoStub(env.ENCLAVE_WAL, `wal:${enclaveId}`, env);
}

export function resolveContainerNamespace(
  env: CloudflareWorkerEnv,
  instanceType?: ContainerInstanceType,
): DurableObjectNamespace {
  switch (instanceType) {
    case "standard-1":
      return env.ENCLAVE_CONTAINER_STD1 ?? env.ENCLAVE_CONTAINER;
    case "standard-2":
      return env.ENCLAVE_CONTAINER_STD2 ?? env.ENCLAVE_CONTAINER;
    case "standard-3":
      return env.ENCLAVE_CONTAINER_STD3 ?? env.ENCLAVE_CONTAINER;
    case "standard-4":
      return env.ENCLAVE_CONTAINER_STD4 ?? env.ENCLAVE_CONTAINER;
    default:
      return env.ENCLAVE_CONTAINER;
  }
}

/**
 * Returns every unique Container Durable Object namespace bound in `env` (deduplicated by
 * reference so dev configs that only bind `ENCLAVE_CONTAINER` never shred the same DO twice).
 */
export function allContainerNamespaces(env: CloudflareWorkerEnv): DurableObjectNamespace[] {
  const candidates: Array<DurableObjectNamespace | undefined> = [
    env.ENCLAVE_CONTAINER,
    env.ENCLAVE_CONTAINER_STD1,
    env.ENCLAVE_CONTAINER_STD2,
    env.ENCLAVE_CONTAINER_STD3,
    env.ENCLAVE_CONTAINER_STD4,
  ];
  const seen = new Set<DurableObjectNamespace>();
  const unique: DurableObjectNamespace[] = [];
  for (const ns of candidates) {
    if (ns && !seen.has(ns)) {
      seen.add(ns);
      unique.push(ns);
    }
  }
  return unique;
}

function containerStubForNamespace(
  ns: DurableObjectNamespace,
  enclaveId: string,
  env: CloudflareWorkerEnv,
): DurableObjectStub {
  return getRegionalDoStub(ns, `enclave:${enclaveId}`, env);
}

function containerStub(
  env: CloudflareWorkerEnv,
  enclaveId: string,
  instanceType?: ContainerInstanceType,
): DurableObjectStub {
  const ns = resolveContainerNamespace(env, instanceType);
  return containerStubForNamespace(ns, enclaveId, env);
}

async function fetchRouteBySlug(
  env: CloudflareWorkerEnv,
  slug: string,
  bypassCache = false,
): Promise<EnclaveRouteRecord | null> {
  const now = Date.now();
  if (!bypassCache) {
    const cached = routeCacheBySlug.get(slug);
    if (cached && now - cached.fetchedAtMs < ROUTE_CACHE_TTL_MS) {
      return cached.route;
    }
  }
  const resp = await registryStub(env).fetch(
    `https://registry.internal/by-slug/${encodeURIComponent(slug)}`,
  );
  if (resp.status === 404) {
    routeCacheBySlug.set(slug, { fetchedAtMs: now, route: null });
    return null;
  }
  if (!resp.ok) {
    throw new Error(`registry lookup failed HTTP ${resp.status}`);
  }
  const route = (await resp.json()) as EnclaveRouteRecord;
  routeCacheBySlug.set(slug, { fetchedAtMs: now, route });
  routeCacheById.set(route.enclave_id, { fetchedAtMs: now, route });
  return route;
}

async function fetchRouteByCustomerId(
  env: CloudflareWorkerEnv,
  customerId: string,
  bypassCache = false,
): Promise<EnclaveRouteRecord | null> {
  const now = Date.now();
  const isUuid = isValidUuid(customerId);
  if (!bypassCache) {
    const cached = isUuid ? routeCacheById.get(customerId) : routeCacheBySlug.get(customerId);
    if (cached && now - cached.fetchedAtMs < ROUTE_CACHE_TTL_MS) {
      return cached.route;
    }
  }
  const path = `/by-customer/${encodeURIComponent(customerId)}`;
  const resp = await registryStub(env).fetch(`https://registry.internal${path}`);
  if (resp.status === 404) {
    if (isUuid) routeCacheById.set(customerId, { fetchedAtMs: now, route: null });
    else routeCacheBySlug.set(customerId, { fetchedAtMs: now, route: null });
    return null;
  }
  if (!resp.ok) {
    throw new Error(`registry lookup failed HTTP ${resp.status}`);
  }
  const route = (await resp.json()) as EnclaveRouteRecord;
  routeCacheBySlug.set(route.slug, { fetchedAtMs: now, route });
  routeCacheById.set(route.enclave_id, { fetchedAtMs: now, route });
  return route;
}

/**
 * Handles Control Plane -> Cloudflare Edge Driver administrative API:
 *   - PUT    /internal/cf-driver/enclaves/:slug
 *   - PUT    /internal/cf-driver/enclaves/:slug/policy
 *   - PUT    /internal/cf-driver/enclaves/:slug/access
 *   - POST   /internal/cf-driver/enclaves/:slug/credentials
 *   - DELETE /internal/cf-driver/enclaves/:slug/credentials/:credId
 *   - GET    /internal/cf-driver/enclaves/:slug/status
 *   - POST   /internal/cf-driver/enclaves/:slug/flush
 *   - POST   /internal/cf-driver/enclaves/:slug/sleep
 *   - DELETE /internal/cf-driver/enclaves/:slug
 */
async function handleDriverAdmin(
  request: Request,
  env: CloudflareWorkerEnv,
  url: URL,
  ctx?: ExecutionContext,
): Promise<Response> {
  const auth = await verifyDriverAuth(request, env.CF_EDGE_DRIVER_TOKEN);
  if (!auth.ok) {
    return jsonError(auth.status, auth.code, auth.message);
  }
  const jurCheck = verifyExpectedJurisdiction(request, env);
  if (!jurCheck.ok) {
    return jsonError(jurCheck.status, jurCheck.code, jurCheck.message);
  }

  const path = url.pathname;
  if (request.method === "GET" && path === "/internal/cf-driver/enclaves") {
    const resp = await registryStub(env).fetch("https://registry.internal/routes");
    return new Response(resp.body, { status: resp.status, headers: resp.headers });
  }

  const enclaveMatch = path.match(/^\/internal\/cf-driver\/enclaves\/([^/]+)(?:\/(.*))?$/);
  if (!enclaveMatch) {
    return jsonError(404, "not_found", "unknown cf-driver endpoint");
  }
  const slug = enclaveMatch[1]!;
  const action = enclaveMatch[2] ?? "";
  const slugErr = validateEnclaveSlug(slug);
  if (slugErr) {
    return jsonError(400, "invalid_slug", slugErr);
  }

  // PUT /internal/cf-driver/enclaves/:slug — configure WAL + Container DOs FIRST, then Registry LAST!
  if (request.method === "PUT" && action === "") {
    const body = (await request.json().catch(() => null)) as RegisterEnclaveRequest | null;
    if (!body || typeof body !== "object") {
      return jsonError(400, "invalid_json", "expected JSON registration body");
    }
    if (body.slug !== slug) {
      return jsonError(400, "slug_mismatch", "URL slug does not match body.slug");
    }
    if (!isValidUuid(body.enclave_id)) {
      return jsonError(400, "invalid_enclave_id", "enclave_id must be a valid UUID");
    }
    if (!isValidR2BucketName(body.r2_bucket)) {
      return jsonError(400, "invalid_r2_bucket", "invalid R2 bucket name");
    }
    if (!isValidSha256Hex(body.r2_bridge_token_sha256.toLowerCase())) {
      return jsonError(400, "invalid_bridge_token", "r2_bridge_token_sha256 must be 64 lowercase hex chars");
    }
    const instanceType = body.container_instance_type ?? "standard-1";
    if (!isValidContainerInstanceType(instanceType)) {
      return jsonError(
        400,
        "invalid_instance_type",
        `unsupported container_instance_type '${String(instanceType)}' (expected standard-1..standard-4)`,
      );
    }
    if (body.r2_upload_mode === "worker_binding" && env.ALLOW_SHARED_STAGE_BUCKET_BENCH !== "true") {
      return jsonError(
        400,
        "unsupported_r2_upload_mode",
        "r2_upload_mode='worker_binding' is disabled in production to prevent shared-bucket cross-tenant data mixing; use 'direct'",
      );
    }
    for (const cred of body.active_credentials ?? []) {
      if (!isValidUuid(cred.id) || !isValidSha256Hex(cred.token_sha256.toLowerCase())) {
        return jsonError(400, "invalid_credential", "invalid ingest credential id or sha256");
      }
      if (cred.cert_fingerprint_sha256) {
        const fp = cred.cert_fingerprint_sha256.trim().toLowerCase().replace(/:/g, "");
        if (!isValidSha256Hex(fp)) {
          return jsonError(400, "invalid_credential", "cert_fingerprint_sha256 must be 64 hex chars");
        }
      }
    }

    const existingRoute = await fetchRouteBySlug(env, slug, true);
    if (existingRoute && existingRoute.enclave_id !== body.enclave_id) {
      return jsonError(
        409,
        "slug_conflict",
        `slug '${slug}' is already bound to a different enclave_id`,
      );
    }

    const sleepPolicy = normalizeSleepPolicy(body.sleep_policy, body.plan_tier);
    const accessValidation = validateConsoleAccessPolicy(body.console_access);
    if ("error" in accessValidation) {
      return jsonError(400, "invalid_console_access", accessValidation.error);
    }
    const epsCap = Math.max(1, Math.floor(body.eps_cap));
    const bpsCap = Math.max(1, Math.floor(body.bytes_per_sec_cap));
    const retentionDays =
      typeof body.retention_days === "number" && Number.isFinite(body.retention_days)
        ? Math.floor(body.retention_days)
        : existingRoute?.retention_days;
    const dailyGbCap =
      typeof body.daily_gb_cap === "number" && Number.isFinite(body.daily_gb_cap)
        ? Math.floor(body.daily_gb_cap)
        : existingRoute?.daily_gb_cap;
    const routeRecord: EnclaveRouteRecord = {
      enclave_id: body.enclave_id,
      slug: body.slug,
      status: body.status,
      plan_tier: body.plan_tier,
      ingest_paused: Boolean(body.ingest_paused),
      eps_cap: epsCap,
      bytes_per_sec_cap: bpsCap,
      retention_days: retentionDays,
      daily_gb_cap: dailyGbCap,
      r2_bucket: body.r2_bucket,
      r2_endpoint: body.r2_endpoint,
      r2_prefix: body.r2_prefix || `enclaves/${body.enclave_id}`,
      r2_upload_mode: body.r2_upload_mode === "worker_binding" ? "worker_binding" : "direct",
      r2_bridge_token_sha256: body.r2_bridge_token_sha256.toLowerCase(),
      container_instance_type: instanceType,
      sleep_policy: sleepPolicy,
      console_access: accessValidation.policy,
      active_credentials: (body.active_credentials ?? []).map((c) => ({
        id: c.id,
        token_sha256: c.token_sha256.toLowerCase(),
        cert_fingerprint_sha256: c.cert_fingerprint_sha256
          ? c.cert_fingerprint_sha256.trim().toLowerCase().replace(/:/g, "")
          : null,
        cert_san_uri: c.cert_san_uri ?? null,
      })),
      api_image: body.api_image,
      spool_image: body.spool_image,
      updated_at: new Date().toISOString(),
    };

    const edgePublicUrl = env.EDGE_PUBLIC_URL || `${url.protocol}//${url.host}`;
    const oldNs = existingRoute
      ? resolveContainerNamespace(env, existingRoute.container_instance_type)
      : null;
    const newNs = resolveContainerNamespace(env, instanceType);
    const isTierMigration = Boolean(existingRoute && oldNs && oldNs !== newNs);

    // P0-2: Cross-namespace tier migration on re-registration (`standard-1` -> `standard-2`..`4`).
    if (isTierMigration && existingRoute && oldNs) {
      const oldStub = containerStubForNamespace(oldNs, routeRecord.enclave_id, env);
      const newStub = containerStubForNamespace(newNs, routeRecord.enclave_id, env);

      const exportResp = await oldStub.fetch("https://container.internal/__internal/export-config", {
        headers: internalDoHeaders(env),
      });
      let oldCfg: PersistedContainerConfig | null = null;
      if (exportResp.ok) {
        oldCfg = (await exportResp.json().catch(() => null)) as PersistedContainerConfig | null;
      } else if (exportResp.status >= 500) {
        return jsonError(
          502,
          "migration_source_export_failed",
          `failed exporting existing container config (HTTP ${exportResp.status})`,
        );
      } else if (!body.pg_database_url) {
        return jsonError(
          409,
          "migration_source_unconfigured",
          "cannot migrate container tier: source container DO has no persisted config and request lacks pg_database_url",
        );
      }

      const mergedContainerCfg: PersistedContainerConfig = {
        ...(oldCfg ?? {}),
        enclave_id: routeRecord.enclave_id,
        slug: routeRecord.slug,
        plan_tier: routeRecord.plan_tier,
        container_instance_type: instanceType,
        r2_bucket: routeRecord.r2_bucket || oldCfg?.r2_bucket || "",
        r2_endpoint: routeRecord.r2_endpoint || oldCfg?.r2_endpoint || "",
        r2_prefix: routeRecord.r2_prefix || oldCfg?.r2_prefix || `enclaves/${routeRecord.enclave_id}`,
        r2_upload_mode: routeRecord.r2_upload_mode,
        r2_access_key_id: body.r2_access_key_id ?? oldCfg?.r2_access_key_id,
        r2_secret_access_key: body.r2_secret_access_key ?? oldCfg?.r2_secret_access_key,
        r2_bridge_token_plaintext:
          body.r2_bridge_token_plaintext ?? oldCfg?.r2_bridge_token_plaintext,
        pg_database_url: body.pg_database_url ?? oldCfg?.pg_database_url,
        child_lease_jwt: body.child_lease_jwt ?? oldCfg?.child_lease_jwt,
        parent_license_json: body.parent_license_json ?? oldCfg?.parent_license_json,
        jwt_secret: body.jwt_secret ?? oldCfg?.jwt_secret,
        encryption_key: body.encryption_key ?? oldCfg?.encryption_key,
        setup_token: body.setup_token ?? oldCfg?.setup_token,
        spool_ingest_token: body.spool_ingest_token ?? oldCfg?.spool_ingest_token,
        internal_control_token: body.internal_control_token ?? oldCfg?.internal_control_token,
        initial_ingest_token_sha256:
          body.initial_ingest_token_sha256 ?? oldCfg?.initial_ingest_token_sha256,
        mssp_broker_jwks_url: body.mssp_broker_jwks_url ?? oldCfg?.mssp_broker_jwks_url,
        mssp_control_plane_url: body.mssp_control_plane_url ?? oldCfg?.mssp_control_plane_url,
        dek_key_id: body.dek_key_id ?? oldCfg?.dek_key_id,
        retention_days: retentionDays ?? oldCfg?.retention_days,
        daily_gb_cap: dailyGbCap ?? oldCfg?.daily_gb_cap,
        eps_cap: epsCap,
        bytes_per_sec_cap: bpsCap,
        ai_credits_per_month:
          typeof body.ai_credits_per_month === "number" && Number.isFinite(body.ai_credits_per_month)
            ? Math.floor(body.ai_credits_per_month)
            : oldCfg?.ai_credits_per_month,
        require_customer_mfa: body.require_customer_mfa ?? oldCfg?.require_customer_mfa,
        wal_flush_port: body.wal_flush_port ?? oldCfg?.wal_flush_port,
        sleep_policy: sleepPolicy,
        edge_public_url: edgePublicUrl || oldCfg?.edge_public_url,
      };

      const rollbackNewDo = async () => {
        await newStub
          .fetch("https://container.internal/__internal/shred", {
            method: "POST",
            headers: internalDoHeaders(env),
          })
          .catch(() => {});
      };

      const newCfgResp = await newStub.fetch("https://container.internal/__internal/configure", {
        method: "POST",
        headers: internalDoHeaders(env, { "content-type": "application/json" }),
        body: JSON.stringify(mergedContainerCfg),
      });
      if (!newCfgResp.ok) {
        await rollbackNewDo();
        return jsonError(
          502,
          "enclave_do_migration_failed",
          "failed configuring target container DO during tier migration",
        );
      }

      const verifyResp = await newStub.fetch("https://container.internal/__internal/status", {
        headers: internalDoHeaders(env),
      });
      const verifyBody = (await verifyResp.json().catch(() => null)) as
        | { configured?: boolean }
        | null;
      if (!verifyResp.ok || verifyBody?.configured !== true) {
        await rollbackNewDo();
        return jsonError(
          502,
          "enclave_do_migration_verify_failed",
          "target container DO failed readiness verification during tier migration",
        );
      }

      const walResp = await walStub(env, routeRecord.enclave_id).fetch(
        "https://wal.internal/configure",
        {
          method: "POST",
          headers: internalDoHeaders(env, { "content-type": "application/json" }),
          body: JSON.stringify({
            enclave_id: routeRecord.enclave_id,
            slug: routeRecord.slug,
            plan_tier: routeRecord.plan_tier,
            sleep_policy: sleepPolicy,
            eps_cap: epsCap,
            bytes_per_sec_cap: bpsCap,
            container_instance_type: instanceType,
          }),
        },
      );
      if (!walResp.ok) {
        await rollbackNewDo();
        return jsonError(502, "enclave_do_configure_failed", "failed updating WAL DO for migrated tier");
      }

      const regResp = await registryStub(env).fetch(
        `https://registry.internal/by-slug/${encodeURIComponent(slug)}`,
        {
          method: "PUT",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(routeRecord),
        },
      );
      if (!regResp.ok) {
        await Promise.allSettled([
          rollbackNewDo(),
          walStub(env, routeRecord.enclave_id).fetch("https://wal.internal/configure", {
            method: "POST",
            headers: internalDoHeaders(env, { "content-type": "application/json" }),
            body: JSON.stringify({
              enclave_id: existingRoute.enclave_id,
              slug: existingRoute.slug,
              plan_tier: existingRoute.plan_tier,
              sleep_policy: existingRoute.sleep_policy,
              eps_cap: existingRoute.eps_cap,
              bytes_per_sec_cap: existingRoute.bytes_per_sec_cap,
              container_instance_type: existingRoute.container_instance_type,
            }),
          }),
        ]);
        return new Response(regResp.body, { status: regResp.status, headers: regResp.headers });
      }
      invalidateRouteCache(routeRecord.slug, routeRecord.enclave_id);

      const oldShredResp = await oldStub.fetch("https://container.internal/__internal/shred", {
        method: "POST",
        headers: internalDoHeaders(env),
      });
      const oldShredBody = (await oldShredResp.json().catch(() => null)) as
        | { shredded?: boolean; container_stopped?: boolean; error?: string }
        | null;
      const oldShredded =
        oldShredResp.ok &&
        oldShredBody?.shredded === true &&
        oldShredBody?.container_stopped === true;
      if (!oldShredded) {
        console.error(
          `[cf-driver] tier migration old DO shred failed for ${slug} (${existingRoute.container_instance_type} -> ${instanceType}): ${oldShredBody?.error ?? `HTTP ${oldShredResp.status}`}`,
        );
        return Response.json(
          {
            code: "old_container_shred_failed",
            message: oldShredBody?.error ?? `old container DO shred returned HTTP ${oldShredResp.status}`,
            registered: true,
            migrated: true,
            migrated_from: existingRoute.container_instance_type,
            migrated_to: instanceType,
            old_container_shredded: false,
            enclave: routeRecord,
          },
          { status: 502 },
        );
      }

      return Response.json({
        registered: true,
        migrated: true,
        migrated_from: existingRoute.container_instance_type,
        migrated_to: instanceType,
        old_container_shredded: true,
        enclave: routeRecord,
      });
    }

    // Configure per-enclave DO-WAL & Container DO BEFORE publishing the Registry route
    // so a failure never leaves an orphaned slug blocking future retries (Fable P1-4).
    const [walResp, ctrResp] = await Promise.all([
      walStub(env, routeRecord.enclave_id).fetch("https://wal.internal/configure", {
        method: "POST",
        headers: internalDoHeaders(env, { "content-type": "application/json" }),
        body: JSON.stringify({
          enclave_id: routeRecord.enclave_id,
          slug: routeRecord.slug,
          plan_tier: routeRecord.plan_tier,
          sleep_policy: sleepPolicy,
          eps_cap: epsCap,
          bytes_per_sec_cap: bpsCap,
          container_instance_type: instanceType,
        }),
      }),
      containerStub(env, routeRecord.enclave_id, instanceType).fetch(
        "https://container.internal/__internal/configure",
        {
          method: "POST",
          headers: internalDoHeaders(env, { "content-type": "application/json" }),
          body: JSON.stringify({
            enclave_id: routeRecord.enclave_id,
            slug: routeRecord.slug,
            plan_tier: routeRecord.plan_tier,
            container_instance_type: instanceType,
            r2_bucket: routeRecord.r2_bucket,
            r2_endpoint: routeRecord.r2_endpoint,
            r2_prefix: routeRecord.r2_prefix,
            r2_upload_mode: routeRecord.r2_upload_mode,
            r2_access_key_id: body.r2_access_key_id,
            r2_secret_access_key: body.r2_secret_access_key,
            r2_bridge_token_plaintext: body.r2_bridge_token_plaintext,
            pg_database_url: body.pg_database_url,
            child_lease_jwt: body.child_lease_jwt,
            parent_license_json: body.parent_license_json,
            jwt_secret: body.jwt_secret,
            encryption_key: body.encryption_key,
            setup_token: body.setup_token,
            spool_ingest_token: body.spool_ingest_token,
            internal_control_token: body.internal_control_token,
            initial_ingest_token_sha256: body.initial_ingest_token_sha256,
            mssp_broker_jwks_url: body.mssp_broker_jwks_url,
            mssp_control_plane_url: body.mssp_control_plane_url,
            dek_key_id: body.dek_key_id,
            retention_days: retentionDays,
            daily_gb_cap: dailyGbCap,
            eps_cap: epsCap,
            bytes_per_sec_cap: bpsCap,
            ai_credits_per_month:
              typeof body.ai_credits_per_month === "number" &&
              Number.isFinite(body.ai_credits_per_month)
                ? Math.floor(body.ai_credits_per_month)
                : undefined,
            require_customer_mfa: body.require_customer_mfa,
            wal_flush_port: body.wal_flush_port,
            sleep_policy: sleepPolicy,
            edge_public_url: edgePublicUrl,
          }),
        },
      ),
    ]);

    if (!walResp.ok || !ctrResp.ok) {
      // Best-effort undo if this was a brand-new enclave registration.
      if (!existingRoute) {
        await Promise.allSettled([
          walStub(env, routeRecord.enclave_id).fetch("https://wal.internal/shred", {
            method: "POST",
            headers: internalDoHeaders(env, { "x-nano-enclave-id": routeRecord.enclave_id }),
          }),
          containerStub(env, routeRecord.enclave_id, instanceType).fetch(
            "https://container.internal/__internal/shred",
            {
              method: "POST",
              headers: internalDoHeaders(env),
            },
          ),
        ]);
      }
      return jsonError(502, "enclave_do_configure_failed", "failed configuring enclave Durable Objects");
    }

    const regResp = await registryStub(env).fetch(
      `https://registry.internal/by-slug/${encodeURIComponent(slug)}`,
      {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(routeRecord),
      },
    );
    if (!regResp.ok) {
      if (!existingRoute) {
        await Promise.allSettled([
          walStub(env, routeRecord.enclave_id).fetch("https://wal.internal/shred", {
            method: "POST",
            headers: internalDoHeaders(env, { "x-nano-enclave-id": routeRecord.enclave_id }),
          }),
          containerStub(env, routeRecord.enclave_id, instanceType).fetch(
            "https://container.internal/__internal/shred",
            {
              method: "POST",
              headers: internalDoHeaders(env),
            },
          ),
        ]);
      }
      return new Response(regResp.body, { status: regResp.status, headers: regResp.headers });
    }

    invalidateRouteCache(routeRecord.slug, routeRecord.enclave_id);

    // Kick off non-blocking first-boot warm-up immediately upon brand-new signup so
    // initial Postgres schema migrations run in the background right away (and stay
    // live during the 8-hour first-signup grace window).
    if (!existingRoute && ctx) {
      ctx.waitUntil(
        containerStub(env, routeRecord.enclave_id, instanceType)
          .fetch("https://container.internal/__internal/warm", {
            method: "POST",
            headers: internalDoHeaders(env),
          })
          .catch(() => {}),
      );
    }

    return Response.json({
      registered: true,
      enclave: routeRecord,
    });
  }

  const route = await fetchRouteBySlug(env, slug, true);
  if (!route) {
    return jsonError(404, "not_found", `enclave '${slug}' not registered`);
  }

  // PUT /internal/cf-driver/enclaves/:slug/policy
  if (request.method === "PUT" && action === "policy") {
    const patch = (await request.json().catch(() => null)) as PolicyUpdateRequest | null;
    if (!patch || typeof patch !== "object") {
      return jsonError(400, "invalid_json", "expected policy JSON body");
    }
    if (patch.r2_upload_mode === "worker_binding" && env.ALLOW_SHARED_STAGE_BUCKET_BENCH !== "true") {
      return jsonError(
        400,
        "unsupported_r2_upload_mode",
        "r2_upload_mode='worker_binding' is disabled in production; use 'direct'",
      );
    }
    if (
      patch.container_instance_type !== undefined &&
      patch.container_instance_type !== null &&
      !isValidContainerInstanceType(patch.container_instance_type)
    ) {
      return jsonError(400, "invalid_instance_type", "unsupported container_instance_type");
    }
    let validatedConsoleAccess: EnclaveConsoleAccessPolicy | undefined;
    if (patch.console_access !== undefined && patch.console_access !== null) {
      const accessValidation = validateConsoleAccessPolicy(patch.console_access);
      if ("error" in accessValidation) {
        return jsonError(400, "invalid_console_access", accessValidation.error);
      }
      validatedConsoleAccess = accessValidation.policy;
    }

    const nextPlanTier =
      typeof patch.plan_tier === "string" && patch.plan_tier.trim().length > 0
        ? patch.plan_tier
        : route.plan_tier;
    const nextSleepPolicy = patch.sleep_policy
      ? normalizeSleepPolicy(patch.sleep_policy, nextPlanTier)
      : typeof patch.plan_tier === "string" && patch.plan_tier.trim().length > 0
        ? normalizeSleepPolicy(undefined, nextPlanTier)
        : route.sleep_policy;
    const nextInstanceType: ContainerInstanceType =
      patch.container_instance_type ?? route.container_instance_type;
    const nextEpsCap =
      typeof patch.eps_cap === "number" && Number.isFinite(patch.eps_cap)
        ? Math.max(1, Math.floor(patch.eps_cap))
        : route.eps_cap;
    const nextBpsCap =
      typeof patch.bytes_per_sec_cap === "number" && Number.isFinite(patch.bytes_per_sec_cap)
        ? Math.max(1, Math.floor(patch.bytes_per_sec_cap))
        : route.bytes_per_sec_cap;
    const nextDailyGbCap =
      typeof patch.daily_gb_cap === "number" && Number.isFinite(patch.daily_gb_cap)
        ? Math.floor(patch.daily_gb_cap)
        : route.daily_gb_cap;
    const nextRetentionDays =
      typeof patch.retention_days === "number" && Number.isFinite(patch.retention_days)
        ? Math.floor(patch.retention_days)
        : route.retention_days;
    const nextAiCredits =
      typeof patch.ai_credits_per_month === "number" && Number.isFinite(patch.ai_credits_per_month)
        ? Math.floor(patch.ai_credits_per_month)
        : undefined;
    const nextR2UploadMode = patch.r2_upload_mode ?? route.r2_upload_mode;
    const nextStatus = patch.status ?? route.status;
    const nextIngestPaused =
      typeof patch.ingest_paused === "boolean" ? patch.ingest_paused : route.ingest_paused;

    const registryPolicyPatch: PolicyUpdateRequest = {
      status: nextStatus,
      plan_tier: nextPlanTier,
      ingest_paused: nextIngestPaused,
      eps_cap: nextEpsCap,
      bytes_per_sec_cap: nextBpsCap,
      daily_gb_cap: nextDailyGbCap,
      retention_days: nextRetentionDays,
      container_instance_type: nextInstanceType,
      r2_upload_mode: nextR2UploadMode,
      sleep_policy: nextSleepPolicy,
      api_image: patch.api_image ?? route.api_image,
      spool_image: patch.spool_image ?? route.spool_image,
    };

    const oldNs = resolveContainerNamespace(env, route.container_instance_type);
    const newNs = resolveContainerNamespace(env, nextInstanceType);
    const isTierMigration = oldNs !== newNs;

    if (isTierMigration) {
      const oldStub = containerStubForNamespace(oldNs, route.enclave_id, env);
      const newStub = containerStubForNamespace(newNs, route.enclave_id, env);

      // Step 1: Export full existing runtime config (including DATABASE_URL & R2 creds) from old DO.
      const exportResp = await oldStub.fetch("https://container.internal/__internal/export-config", {
        headers: internalDoHeaders(env),
      });
      if (!exportResp.ok) {
        return jsonError(
          exportResp.status === 404 ? 409 : 502,
          "migration_source_config_unavailable",
          `cannot migrate enclave '${slug}' from ${route.container_instance_type} to ${nextInstanceType}: old container DO export-config returned HTTP ${exportResp.status}`,
        );
      }
      const oldCfg = (await exportResp.json().catch(() => null)) as PersistedContainerConfig | null;
      if (!oldCfg || oldCfg.enclave_id !== route.enclave_id) {
        return jsonError(
          500,
          "migration_source_config_invalid",
          "exported container config is missing or mismatched with enclave_id",
        );
      }

      // Step 2: Merge full persisted config with new plan/tier/policy/license/quota fields.
      const mergedContainerCfg: PersistedContainerConfig = {
        ...oldCfg,
        enclave_id: route.enclave_id,
        slug: route.slug,
        plan_tier: nextPlanTier,
        container_instance_type: nextInstanceType,
        r2_upload_mode: nextR2UploadMode,
        sleep_policy: nextSleepPolicy,
        eps_cap: nextEpsCap,
        bytes_per_sec_cap: nextBpsCap,
        daily_gb_cap:
          typeof patch.daily_gb_cap === "number" && Number.isFinite(patch.daily_gb_cap)
            ? Math.floor(patch.daily_gb_cap)
            : oldCfg.daily_gb_cap,
        retention_days:
          typeof patch.retention_days === "number" && Number.isFinite(patch.retention_days)
            ? Math.floor(patch.retention_days)
            : oldCfg.retention_days,
        ai_credits_per_month: nextAiCredits ?? oldCfg.ai_credits_per_month,
        child_lease_jwt: patch.child_lease_jwt ?? oldCfg.child_lease_jwt,
        parent_license_json: patch.parent_license_json ?? oldCfg.parent_license_json,
      };

      const rollbackNewDo = async () => {
        await newStub
          .fetch("https://container.internal/__internal/shred", {
            method: "POST",
            headers: internalDoHeaders(env),
          })
          .catch(() => {});
      };

      // Step 3: Configure NEW DO with COMPLETE merged config and verify status configured=true.
      const newCfgResp = await newStub.fetch("https://container.internal/__internal/configure", {
        method: "POST",
        headers: internalDoHeaders(env, { "content-type": "application/json" }),
        body: JSON.stringify(mergedContainerCfg),
      });
      if (!newCfgResp.ok) {
        await rollbackNewDo();
        return jsonError(
          502,
          "enclave_do_migration_failed",
          "failed configuring target container DO during tier migration",
        );
      }
      const verifyResp = await newStub.fetch("https://container.internal/__internal/status", {
        headers: internalDoHeaders(env),
      });
      const verifyBody = (await verifyResp.json().catch(() => null)) as
        | { configured?: boolean }
        | null;
      if (!verifyResp.ok || verifyBody?.configured !== true) {
        await rollbackNewDo();
        return jsonError(
          502,
          "enclave_do_migration_verify_failed",
          "target container DO failed configured readiness check during tier migration",
        );
      }

      // Step 4: Update WAL DO and atomically patch EnclaveRegistryDO (preserving credentials!).
      const walResp = await walStub(env, route.enclave_id).fetch("https://wal.internal/configure", {
        method: "POST",
        headers: internalDoHeaders(env, { "content-type": "application/json" }),
        body: JSON.stringify({
          enclave_id: route.enclave_id,
          slug: route.slug,
          plan_tier: nextPlanTier,
          sleep_policy: nextSleepPolicy,
          eps_cap: nextEpsCap,
          bytes_per_sec_cap: nextBpsCap,
          container_instance_type: nextInstanceType,
        }),
      });
      if (!walResp.ok) {
        await rollbackNewDo();
        return jsonError(502, "enclave_do_policy_failed", "failed updating WAL DO for migrated tier");
      }

      const regResp = await registryStub(env).fetch(
        `https://registry.internal/patch-policy/${encodeURIComponent(slug)}`,
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(registryPolicyPatch),
        },
      );
      if (!regResp.ok) {
        await Promise.allSettled([
          rollbackNewDo(),
          walStub(env, route.enclave_id).fetch("https://wal.internal/configure", {
            method: "POST",
            headers: internalDoHeaders(env, { "content-type": "application/json" }),
            body: JSON.stringify({
              enclave_id: route.enclave_id,
              slug: route.slug,
              plan_tier: route.plan_tier,
              sleep_policy: route.sleep_policy,
              eps_cap: route.eps_cap,
              bytes_per_sec_cap: route.bytes_per_sec_cap,
              container_instance_type: route.container_instance_type,
            }),
          }),
        ]);
        return new Response(regResp.body, { status: regResp.status, headers: regResp.headers });
      }
      let updatedRoute = (await regResp.json()) as EnclaveRouteRecord;
      if (validatedConsoleAccess) {
        const accResp = await registryStub(env).fetch(
          `https://registry.internal/patch-access/${encodeURIComponent(slug)}`,
          {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(validatedConsoleAccess),
          },
        );
        if (accResp.ok) {
          updatedRoute = (await accResp.json()) as EnclaveRouteRecord;
        }
      }
      invalidateRouteCache(updatedRoute.slug, updatedRoute.enclave_id);

      // Step 5: Shred OLD container DO namespace.
      const oldShredResp = await oldStub.fetch("https://container.internal/__internal/shred", {
        method: "POST",
        headers: internalDoHeaders(env),
      });
      const oldShredBody = (await oldShredResp.json().catch(() => null)) as
        | { shredded?: boolean; container_stopped?: boolean; error?: string }
        | null;
      const oldShredded =
        oldShredResp.ok &&
        oldShredBody?.shredded === true &&
        oldShredBody?.container_stopped === true;
      if (!oldShredded) {
        console.error(
          `[cf-driver] tier migration old DO shred failed for ${slug} (${route.container_instance_type} -> ${nextInstanceType}): ${oldShredBody?.error ?? `HTTP ${oldShredResp.status}`}`,
        );
        return Response.json(
          {
            code: "old_container_shred_failed",
            message: oldShredBody?.error ?? `old container DO shred returned HTTP ${oldShredResp.status}`,
            updated: true,
            migrated: true,
            migrated_from: route.container_instance_type,
            migrated_to: nextInstanceType,
            old_container_shredded: false,
            enclave: updatedRoute,
          },
          { status: 502 },
        );
      }

      return Response.json({
        updated: true,
        migrated: true,
        migrated_from: route.container_instance_type,
        migrated_to: nextInstanceType,
        old_container_shredded: true,
        enclave: updatedRoute,
      });
    }

    // Same namespace: merge policy, license, AI credits, and quotas into existing Container DO config.
    const [walResp, ctrResp] = await Promise.all([
      walStub(env, route.enclave_id).fetch("https://wal.internal/configure", {
        method: "POST",
        headers: internalDoHeaders(env, { "content-type": "application/json" }),
        body: JSON.stringify({
          enclave_id: route.enclave_id,
          slug: route.slug,
          plan_tier: nextPlanTier,
          sleep_policy: nextSleepPolicy,
          eps_cap: nextEpsCap,
          bytes_per_sec_cap: nextBpsCap,
          container_instance_type: nextInstanceType,
        }),
      }),
      containerStubForNamespace(newNs, route.enclave_id, env).fetch(
        "https://container.internal/__internal/configure",
        {
          method: "POST",
          headers: internalDoHeaders(env, { "content-type": "application/json" }),
          body: JSON.stringify({
            enclave_id: route.enclave_id,
            slug: route.slug,
            plan_tier: nextPlanTier,
            container_instance_type: nextInstanceType,
            r2_upload_mode: nextR2UploadMode,
            sleep_policy: nextSleepPolicy,
            eps_cap: nextEpsCap,
            bytes_per_sec_cap: nextBpsCap,
            daily_gb_cap:
              typeof patch.daily_gb_cap === "number" && Number.isFinite(patch.daily_gb_cap)
                ? Math.floor(patch.daily_gb_cap)
                : undefined,
            retention_days:
              typeof patch.retention_days === "number" && Number.isFinite(patch.retention_days)
                ? Math.floor(patch.retention_days)
                : undefined,
            ai_credits_per_month: nextAiCredits,
            child_lease_jwt: patch.child_lease_jwt ?? undefined,
            parent_license_json: patch.parent_license_json ?? undefined,
          }),
        },
      ),
    ]);
    if (!walResp.ok || !ctrResp.ok) {
      return jsonError(502, "enclave_do_policy_failed", "failed propagating policy to enclave DOs");
    }

    // Atomic patch inside EnclaveRegistryDO — NEVER clobbers concurrent credential revocations!
    const regResp = await registryStub(env).fetch(
      `https://registry.internal/patch-policy/${encodeURIComponent(slug)}`,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(registryPolicyPatch),
      },
    );
    if (!regResp.ok) {
      return new Response(regResp.body, { status: regResp.status, headers: regResp.headers });
    }
    let updatedRoute = (await regResp.json()) as EnclaveRouteRecord;
    if (validatedConsoleAccess) {
      const accResp = await registryStub(env).fetch(
        `https://registry.internal/patch-access/${encodeURIComponent(slug)}`,
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(validatedConsoleAccess),
        },
      );
      if (accResp.ok) {
        updatedRoute = (await accResp.json()) as EnclaveRouteRecord;
      }
    }
    invalidateRouteCache(updatedRoute.slug, updatedRoute.enclave_id);
    return Response.json({ updated: true, enclave: updatedRoute });
  }

  // PUT /internal/cf-driver/enclaves/:slug/access (atomic EnclaveRegistryDO patch)
  if (request.method === "PUT" && action === "access") {
    const rawPolicy = (await request.json().catch(() => null)) as
      | Partial<EnclaveConsoleAccessPolicy>
      | null;
    if (!rawPolicy || typeof rawPolicy !== "object") {
      return jsonError(400, "invalid_json", "expected console_access JSON body");
    }
    const validated = validateConsoleAccessPolicy(rawPolicy);
    if ("error" in validated) {
      return jsonError(400, "invalid_console_access", validated.error);
    }
    const regResp = await registryStub(env).fetch(
      `https://registry.internal/patch-access/${encodeURIComponent(slug)}`,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(validated.policy),
      },
    );
    if (!regResp.ok) {
      return new Response(regResp.body, { status: regResp.status, headers: regResp.headers });
    }
    const updated = (await regResp.json()) as EnclaveRouteRecord;
    invalidateRouteCache(updated.slug, updated.enclave_id);
    return Response.json({ updated: true, console_access: updated.console_access });
  }

  // POST /internal/cf-driver/enclaves/:slug/credentials (atomic EnclaveRegistryDO upsert)
  if (request.method === "POST" && action === "credentials") {
    const cred = (await request.json().catch(() => null)) as EnclaveIngestCredential | null;
    if (!cred || !isValidUuid(cred.id) || !isValidSha256Hex(cred.token_sha256.toLowerCase())) {
      return jsonError(400, "invalid_credential", "credential id (UUID) and token_sha256 (64 hex) required");
    }
    let cleanFp: string | null = null;
    if (cred.cert_fingerprint_sha256) {
      cleanFp = cred.cert_fingerprint_sha256.trim().toLowerCase().replace(/:/g, "");
      if (!isValidSha256Hex(cleanFp)) {
        return jsonError(400, "invalid_credential", "cert_fingerprint_sha256 must be 64 hex chars");
      }
    }
    const regResp = await registryStub(env).fetch(
      `https://registry.internal/credentials/add/${encodeURIComponent(slug)}`,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          id: cred.id,
          token_sha256: cred.token_sha256.toLowerCase(),
          cert_fingerprint_sha256: cleanFp,
          cert_san_uri: cred.cert_san_uri ?? null,
        }),
      },
    );
    if (!regResp.ok) {
      return new Response(regResp.body, { status: regResp.status, headers: regResp.headers });
    }
    const body = (await regResp.json()) as { active_credential_count: number };
    invalidateRouteCache(route.slug, route.enclave_id);
    return Response.json({ synced: true, active_credential_count: body.active_credential_count });
  }

  // DELETE /internal/cf-driver/enclaves/:slug/credentials — atomic revoke ALL ingest credentials.
  if (request.method === "DELETE" && action === "credentials") {
    const regResp = await registryStub(env).fetch(
      `https://registry.internal/credentials/all/${encodeURIComponent(slug)}`,
      { method: "DELETE" },
    );
    if (!regResp.ok) {
      return new Response(regResp.body, { status: regResp.status, headers: regResp.headers });
    }
    invalidateRouteCache(route.slug, route.enclave_id);
    return Response.json({ revoked_all: true, active_credential_count: 0 });
  }

  // DELETE /internal/cf-driver/enclaves/:slug/credentials/:credId (atomic single revocation)
  const delCredMatch = action.match(/^credentials\/([^/]+)$/);
  if (request.method === "DELETE" && delCredMatch) {
    const credId = delCredMatch[1]!;
    const regResp = await registryStub(env).fetch(
      `https://registry.internal/credentials/one/${encodeURIComponent(slug)}/${encodeURIComponent(credId)}`,
      { method: "DELETE" },
    );
    if (!regResp.ok) {
      return new Response(regResp.body, { status: regResp.status, headers: regResp.headers });
    }
    const body = (await regResp.json()) as { active_credential_count: number };
    invalidateRouteCache(route.slug, route.enclave_id);
    return Response.json({ revoked: true, active_credential_count: body.active_credential_count });
  }

  // GET /internal/cf-driver/enclaves/:slug/dead-letter
  if (request.method === "GET" && action === "dead-letter") {
    const dlqResp = await walStub(env, route.enclave_id).fetch(
      `https://wal.internal/__internal/dead-letter${url.search}`,
      { headers: internalDoHeaders(env, { "x-nano-enclave-id": route.enclave_id }) },
    );
    return new Response(dlqResp.body, { status: dlqResp.status, headers: dlqResp.headers });
  }

  // POST /internal/cf-driver/enclaves/:slug/dead-letter/replay
  if (request.method === "POST" && action === "dead-letter/replay") {
    const bodyText = await request.text().catch(() => "");
    const replayResp = await walStub(env, route.enclave_id).fetch(
      "https://wal.internal/__internal/dead-letter/replay",
      {
        method: "POST",
        headers: internalDoHeaders(env, {
          "content-type": "application/json",
          "x-nano-enclave-id": route.enclave_id,
        }),
        body: bodyText || "{}",
      },
    );
    return new Response(replayResp.body, {
      status: replayResp.status,
      headers: replayResp.headers,
    });
  }

  // GET /internal/cf-driver/enclaves/:slug/status
  if (request.method === "GET" && action === "status") {
    const [walResp, ctrResp] = await Promise.all([
      walStub(env, route.enclave_id).fetch("https://wal.internal/status", {
        headers: internalDoHeaders(env, { "x-nano-enclave-id": route.enclave_id }),
      }),
      containerStub(env, route.enclave_id, route.container_instance_type).fetch(
        "https://container.internal/__internal/status",
        { headers: internalDoHeaders(env) },
      ),
    ]);
    const wal = walResp.ok ? await walResp.json() : null;
    const container = ctrResp.ok ? await ctrResp.json() : null;
    return Response.json({
      enclave_id: route.enclave_id,
      slug: route.slug,
      status: route.status,
      plan_tier: route.plan_tier,
      container_instance_type: route.container_instance_type,
      ingest_paused: route.ingest_paused,
      sleep_policy: route.sleep_policy,
      console_access: route.console_access,
      active_credential_count: route.active_credentials.length,
      wal,
      container,
    });
  }

  // POST /internal/cf-driver/enclaves/:slug/flush
  if (request.method === "POST" && action === "flush") {
    const flushResp = await walStub(env, route.enclave_id).fetch("https://wal.internal/flush", {
      method: "POST",
      headers: internalDoHeaders(env, { "x-nano-enclave-id": route.enclave_id }),
    });
    return new Response(flushResp.body, { status: flushResp.status, headers: flushResp.headers });
  }

  // POST /internal/cf-driver/enclaves/:slug/sleep
  if (request.method === "POST" && action === "sleep") {
    const sleepResp = await containerStub(
      env,
      route.enclave_id,
      route.container_instance_type,
    ).fetch("https://container.internal/__internal/sleep", {
      method: "POST",
      headers: internalDoHeaders(env),
    });
    return new Response(sleepResp.body, { status: sleepResp.status, headers: sleepResp.headers });
  }

  // POST /internal/cf-driver/enclaves/:slug/warm — non-blocking first-boot / cold warm-up trigger
  if (request.method === "POST" && action === "warm") {
    const warmResp = await containerStub(
      env,
      route.enclave_id,
      route.container_instance_type,
    ).fetch("https://container.internal/__internal/warm", {
      method: "POST",
      headers: internalDoHeaders(env),
    });
    return new Response(warmResp.body, { status: warmResp.status, headers: warmResp.headers });
  }

  // DELETE /internal/cf-driver/enclaves/:slug — honest fail-closed shred across WAL + ALL container DO namespaces:
  // Honors optional `?enclave_id=<uuid>` safety check (409 on mismatch) and shreds WAL + every unique
  // container DO namespace BEFORE deleting the registry route!
  if (request.method === "DELETE" && action === "") {
    const queryEnclaveId = url.searchParams.get("enclave_id")?.trim();
    if (queryEnclaveId && route.enclave_id !== queryEnclaveId) {
      return jsonError(
        409,
        "enclave_id_mismatch",
        `enclave '${slug}' belongs to enclave_id '${route.enclave_id}', not '${queryEnclaveId}'`,
      );
    }

    const walResp = await walStub(env, route.enclave_id).fetch("https://wal.internal/shred", {
      method: "POST",
      headers: internalDoHeaders(env, { "x-nano-enclave-id": route.enclave_id }),
    });
    const walBody = (await walResp.json().catch(() => null)) as
      | { shredded?: boolean; error?: string }
      | null;
    const walShredded = walResp.ok && walBody?.shredded === true;

    const namespaces = allContainerNamespaces(env);
    let namespacesShredded = 0;
    const containerErrors: string[] = [];
    for (const ns of namespaces) {
      const ctrResp = await containerStubForNamespace(ns, route.enclave_id, env).fetch(
        "https://container.internal/__internal/shred",
        {
          method: "POST",
          headers: internalDoHeaders(env),
        },
      );
      const ctrBody = (await ctrResp.json().catch(() => null)) as
        | { shredded?: boolean; container_stopped?: boolean; error?: string }
        | null;
      const ok =
        ctrResp.ok && ctrBody?.shredded === true && ctrBody?.container_stopped === true;
      if (ok) {
        namespacesShredded += 1;
      } else {
        containerErrors.push(ctrBody?.error ?? `HTTP ${ctrResp.status}`);
      }
    }
    const containerShredded = namespaces.length > 0 && namespacesShredded === namespaces.length;

    if (!walShredded || !containerShredded) {
      // Keep the route in `offboarding` state atomically so retries never get a false 404!
      await Promise.allSettled([
        registryStub(env).fetch(
          `https://registry.internal/patch-policy/${encodeURIComponent(slug)}`,
          {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ status: "offboarding", ingest_paused: true }),
          },
        ),
        registryStub(env).fetch(
          `https://registry.internal/credentials/all/${encodeURIComponent(slug)}`,
          { method: "DELETE" },
        ),
      ]);
      invalidateRouteCache(route.slug, route.enclave_id);
      return Response.json(
        {
          shredded: false,
          enclave_id: route.enclave_id,
          slug: route.slug,
          wal_shredded: walShredded,
          container_shredded: containerShredded,
          namespaces_shredded: namespacesShredded,
          namespaces_total: namespaces.length,
          registry_deleted: false,
          wal_error: walShredded ? null : walBody?.error ?? `HTTP ${walResp.status}`,
          container_error: containerShredded ? null : containerErrors.join("; "),
        },
        { status: 502 },
      );
    }

    const regDel = await registryStub(env).fetch(
      `https://registry.internal/by-slug/${encodeURIComponent(slug)}`,
      { method: "DELETE" },
    );
    invalidateRouteCache(route.slug, route.enclave_id);
    if (!regDel.ok) {
      return Response.json(
        {
          shredded: false,
          enclave_id: route.enclave_id,
          slug: route.slug,
          wal_shredded: true,
          container_shredded: true,
          namespaces_shredded: namespacesShredded,
          namespaces_total: namespaces.length,
          registry_deleted: false,
        },
        { status: 502 },
      );
    }

    return Response.json({
      shredded: true,
      enclave_id: route.enclave_id,
      slug: route.slug,
      wal_shredded: true,
      container_shredded: true,
      namespaces_shredded: namespacesShredded,
      namespaces_total: namespaces.length,
      registry_deleted: true,
    });
  }

  return jsonError(404, "not_found", `unsupported action '${action}'`);
}

/**
 * Infers an enclave slug from `<slug>.<edge-host>` when the caller posts directly to their
 * dedicated hosted ingest subdomain (e.g. `https://foozbah.us-east-01.cloud.nano.rs/ingest`)
 * without sending a custom `X-Customer-Id` header.
 */
function extractSubdomainEnclaveSlug(url: URL, env: CloudflareWorkerEnv): string | null {
  const host = url.hostname.toLowerCase();
  const baseHosts: string[] = [];
  if (env.EDGE_PUBLIC_URL) {
    try {
      baseHosts.push(new URL(env.EDGE_PUBLIC_URL).hostname.toLowerCase());
    } catch {
      // ignore invalid EDGE_PUBLIC_URL
    }
  }
  for (const baseHost of baseHosts) {
    const suffix = `.${baseHost}`;
    if (host.endsWith(suffix)) {
      const candidate = host.slice(0, host.length - suffix.length);
      if (candidate && !candidate.includes(".") && validateEnclaveSlug(candidate) === null) {
        return candidate;
      }
    }
  }
  return null;
}

/**
 * Handles public zero-trust telemetry ingestion (`/ingest`, `/v1/direct-ocsf`, HEC, OTLP).
 * Accepts either explicit `X-Customer-Id`, dedicated subdomain (`<slug>.<edge-host>/ingest`),
 * or path-prefixed `/t/<slug>/ingest`.
 */
async function handleIngest(
  request: Request,
  env: CloudflareWorkerEnv,
  url: URL,
  inferredSlug?: string | null,
  effectiveEndpointPath?: string,
): Promise<Response> {
  if (request.method !== "POST") {
    return jsonError(405, "method_not_allowed", "ingest endpoints accept POST only");
  }

  const endpointPath = effectiveEndpointPath ?? url.pathname;
  let customerId: string | null = null;
  if (request.headers.has("x-customer-id")) {
    const custHeader = extractCustomerId(request.headers);
    if (!custHeader.value) {
      return jsonError(400, "missing_customer_id", custHeader.error ?? "X-Customer-Id required");
    }
    customerId = custHeader.value;
  } else {
    customerId = inferredSlug ?? extractSubdomainEnclaveSlug(url, env);
  }
  if (!customerId) {
    return jsonError(
      400,
      "missing_customer_id",
      "X-Customer-Id header (or <slug>.<edge-host> ingest URL) is required",
    );
  }
  const token = extractIngestToken(request.headers);
  if (!token) {
    return jsonError(401, "unauthorized", "missing ingest bearer/HEC token");
  }

  const route = await fetchRouteByCustomerId(env, customerId);
  if (!route) {
    return jsonError(403, "forbidden", "invalid customer or ingest credential");
  }
  if (route.status === "offboarded" || route.status === "offboarding") {
    return jsonError(403, "enclave_offboarded", "enclave has been offboarded");
  }
  if (route.status === "suspended" || route.status === "offboarding_hold" || route.ingest_paused) {
    return jsonError(503, "ingest_paused", "enclave ingestion is currently paused", {
      "retry-after": "30",
    });
  }

  // Optional ingest source CIDR restriction (when customer enables collector IP pinning).
  if (route.console_access?.ingest_allowed_cidrs?.length > 0) {
    const clientIp = extractEdgeClientIp(request);
    if (!clientIp || !ipMatchesAnyCidr(clientIp, route.console_access.ingest_allowed_cidrs)) {
      return jsonError(
        403,
        "ingest_ip_denied",
        "collector source IP is not in this enclave's ingest_allowed_cidrs",
      );
    }
  }

  // Verify real Cloudflare mTLS certificate fields (`certVerified`, `certRevoked === "0"`, `certFingerprintSHA256`).
  const mtls = extractVerifiedCloudflareMtlsClient(request);
  if (mtls.error) {
    return jsonError(403, "mtls_rejected", mtls.error);
  }

  const matchedEdge = await verifyEnclaveIngestCredential(
    route.active_credentials,
    token,
    mtls.fingerprintSha256,
  );
  let matchedAppSourceType: string | null = null;
  if (!matchedEdge) {
    const tokenHash = await sha256Hex(token);
    let matchedApp: { source_type?: string | null; ingest_mode?: string | null } | null = null;
    for (const appCred of route.app_credentials ?? []) {
      if (constantTimeEqual(tokenHash, appCred.token_sha256.toLowerCase())) {
        matchedApp = appCred;
      }
    }
    if (!matchedApp) {
      return jsonError(403, "forbidden", "invalid ingest credential for this enclave");
    }
    if (matchedApp.ingest_mode === "direct_ocsf" && endpointPath !== "/v1/direct-ocsf") {
      return jsonError(
        403,
        "ingest_mode_mismatch",
        "direct_ocsf ingest tokens may only post to /v1/direct-ocsf",
      );
    }
    if (matchedApp.source_type && matchedApp.source_type.trim().length > 0) {
      matchedAppSourceType = matchedApp.source_type.trim();
    }
  }

  const contentLengthRaw = request.headers.get("content-length");
  if (contentLengthRaw) {
    const len = Number(contentLengthRaw);
    if (Number.isFinite(len) && len > MAX_INGEST_BODY_BYTES) {
      return jsonError(
        413,
        "payload_too_large",
        `ingest batch exceeds ${MAX_INGEST_BODY_BYTES} bytes (DO SQLite safe per-batch limit)`,
      );
    }
  }

  const rawIdemKey = (
    request.headers.get("x-idempotency-key") ?? request.headers.get("idempotency-key")
  )?.trim();
  if (rawIdemKey !== undefined && rawIdemKey.length > MAX_IDEMPOTENCY_KEY_LEN) {
    return jsonError(
      400,
      "invalid_idempotency_key",
      `X-Idempotency-Key exceeds maximum ${MAX_IDEMPOTENCY_KEY_LEN} characters`,
    );
  }

  const bodyBytes = new Uint8Array(await request.arrayBuffer());
  if (bodyBytes.byteLength === 0) {
    return jsonError(400, "empty_payload", "ingest payload must not be empty");
  }
  if (bodyBytes.byteLength > MAX_INGEST_BODY_BYTES) {
    return jsonError(
      413,
      "payload_too_large",
      `ingest batch exceeds ${MAX_INGEST_BODY_BYTES} bytes (DO SQLite safe per-batch limit)`,
    );
  }

  const contentType = request.headers.get("content-type") ?? "application/x-ndjson";
  const contentEncoding = request.headers.get("content-encoding") ?? "identity";
  const sourceType = extractSourceType(request.headers) ?? matchedAppSourceType;
  const payloadSha256 = await sha256Hex(bodyBytes);
  const batchId =
    rawIdemKey && rawIdemKey.length > 0 ? rawIdemKey : `b-${crypto.randomUUID()}`;
  const eventCount = estimateEventCount(bodyBytes, contentType);

  const walHeaders: Record<string, string> = { "content-type": "application/json" };
  if (sourceType) {
    walHeaders["x-nano-source-type"] = sourceType;
  }

  const walResp = await walStub(env, route.enclave_id).fetch("https://wal.internal/append", {
    method: "POST",
    headers: internalDoHeaders(env, walHeaders),
    body: JSON.stringify({
      enclave_id: route.enclave_id,
      slug: route.slug,
      batch_id: batchId,
      endpoint: endpointPath,
      content_type: contentType,
      content_encoding: contentEncoding,
      source_type: sourceType,
      event_count: eventCount,
      payload_b64: bytesToBase64(bodyBytes),
      payload_sha256: payloadSha256,
      byte_len: bodyBytes.byteLength,
    }),
  });

  if (!walResp.ok) {
    return new Response(walResp.body, { status: walResp.status, headers: walResp.headers });
  }

  const walResult = (await walResp.json()) as Record<string, unknown>;
  return Response.json(
    {
      ...walResult,
      enclave_id: route.enclave_id,
      durable_wal: "do_sqlite",
    },
    { status: 202, headers: { "x-nano-wal-durable": "sqlite-do" } },
  );
}

/**
 * Dev/benchmark-only Worker-binding R2 upload bridge (explicitly gated by
 * `ALLOW_SHARED_STAGE_BUCKET_BENCH === "true"` so production never mixes tenant data
 * into a shared R2 bucket).
 */
async function handleR2UploadBridge(
  request: Request,
  env: CloudflareWorkerEnv,
  url: URL,
): Promise<Response> {
  if (env.ALLOW_SHARED_STAGE_BUCKET_BENCH !== "true" || !env.R2_STAGE_BUCKET) {
    return jsonError(
      501,
      "r2_bridge_disabled",
      "shared R2 stage bucket bridge is disabled; use per-enclave direct R2 PUT",
    );
  }
  if (request.method !== "PUT" && request.method !== "GET") {
    return jsonError(405, "method_not_allowed", "R2 bridge supports PUT and GET");
  }
  const match = url.pathname.match(/^\/internal\/r2-upload\/([^/]+)\/(.+)$/);
  if (!match) {
    return jsonError(400, "invalid_bridge_path", "expected /internal/r2-upload/<enclave_id>/<key>");
  }
  const enclaveId = match[1]!;
  const objectKey = decodeURIComponent(match[2]!);
  if (!isValidUuid(enclaveId)) {
    return jsonError(400, "invalid_enclave_id", "invalid enclave UUID");
  }
  const keyErr = validateSafeR2Key(enclaveId, objectKey);
  if (keyErr) {
    return jsonError(400, "invalid_r2_key", keyErr);
  }

  const provided = extractBearerToken(request.headers);
  if (!provided) {
    return jsonError(401, "unauthorized", "missing R2 bridge token");
  }
  const route = await fetchRouteByCustomerId(env, enclaveId);
  if (!route || route.enclave_id !== enclaveId || route.status === "offboarded") {
    return jsonError(403, "forbidden", "enclave not authorized for R2 bridge");
  }
  const providedHash = await sha256Hex(provided);
  if (!constantTimeEqual(providedHash, route.r2_bridge_token_sha256)) {
    return jsonError(403, "forbidden", "invalid R2 bridge credential for this enclave");
  }

  if (request.method === "GET") {
    const obj = await env.R2_STAGE_BUCKET.get(objectKey);
    if (!obj) return jsonError(404, "not_found", "object not found");
    return new Response(obj.body, {
      status: 200,
      headers: {
        "content-type": obj.httpMetadata?.contentType ?? "application/octet-stream",
        etag: obj.httpEtag,
      },
    });
  }

  const contentLengthRaw = request.headers.get("content-length");
  if (contentLengthRaw && Number(contentLengthRaw) > MAX_R2_BRIDGE_BODY_BYTES) {
    return jsonError(413, "payload_too_large", "R2 bridge upload exceeds 32 MiB cap");
  }
  const bytes = new Uint8Array(await request.arrayBuffer());
  if (bytes.byteLength > MAX_R2_BRIDGE_BODY_BYTES) {
    return jsonError(413, "payload_too_large", "R2 bridge upload exceeds 32 MiB cap");
  }
  const digest = await sha256Hex(bytes);
  const putStarted = Date.now();
  await env.R2_STAGE_BUCKET.put(objectKey, bytes, {
    httpMetadata: {
      contentType: request.headers.get("content-type") ?? "application/octet-stream",
    },
    customMetadata: {
      enclave_id: enclaveId,
      sha256: digest,
    },
  });
  return Response.json({
    ok: true,
    r2_key: objectKey,
    bytes: bytes.byteLength,
    sha256: digest,
    upload_mode: "worker_binding",
    r2_put_ms: Math.max(0, Date.now() - putStarted),
  });
}

/**
 * Per-enclave zero-trust sync of in-app ingest token SHA-256 hashes from `nanosiem-api`
 * (`POST /internal/enclave-sync/:enclave_id/ingest-tokens`). Authenticated strictly against
 * THAT enclave's `NANO_INTERNAL_CONTROL_TOKEN` inside its isolated `EnclaveContainerDO`, so
 * no enclave can ever modify another customer's credentials.
 */
async function handleEnclaveAppTokenSync(
  request: Request,
  env: CloudflareWorkerEnv,
  url: URL,
): Promise<Response> {
  if (request.method !== "POST") {
    return jsonError(405, "method_not_allowed", "enclave token sync accepts POST only");
  }
  const match = url.pathname.match(/^\/internal\/enclave-sync\/([^/]+)\/ingest-tokens$/);
  if (!match) {
    return jsonError(404, "not_found", "unknown enclave sync endpoint");
  }
  const enclaveId = match[1]!;
  if (!isValidUuid(enclaveId)) {
    return jsonError(400, "invalid_enclave_id", "invalid enclave UUID");
  }
  const syncToken =
    request.headers.get("x-nano-internal-token")?.trim() ||
    extractBearerToken(request.headers) ||
    "";
  if (!syncToken) {
    return jsonError(401, "unauthorized", "missing X-Nano-Internal-Token");
  }
  const route = await fetchRouteByCustomerId(env, enclaveId, true);
  if (!route || route.enclave_id !== enclaveId || route.status === "offboarded") {
    return jsonError(403, "forbidden", "enclave not authorized for token sync");
  }
  const verifyResp = await containerStub(env, route.enclave_id, route.container_instance_type).fetch(
    "https://container.internal/__internal/verify-sync-token",
    {
      method: "POST",
      headers: internalDoHeaders(env, { "content-type": "application/json" }),
      body: JSON.stringify({ enclave_id: enclaveId, token: syncToken }),
    },
  );
  if (!verifyResp.ok) {
    return jsonError(403, "forbidden", "invalid enclave internal sync token");
  }
  const body = (await request.json().catch(() => null)) as {
    tokens?: Array<{
      id?: string;
      token_hash?: string;
      source_type?: string | null;
      enabled?: boolean;
      ingest_mode?: string | null;
    }>;
  } | null;
  if (!body || !Array.isArray(body.tokens)) {
    return jsonError(400, "invalid_json", "expected { tokens: [...] } payload");
  }
  const credentials = body.tokens
    .filter((t) => t && t.enabled !== false && typeof t.token_hash === "string")
    .map((t) => ({
      id: typeof t.id === "string" ? t.id : "",
      token_sha256: t.token_hash!.trim().toLowerCase(),
      source_type: typeof t.source_type === "string" ? t.source_type : null,
      ingest_mode: typeof t.ingest_mode === "string" ? t.ingest_mode : null,
    }));
  const regResp = await registryStub(env).fetch(
    `https://registry.internal/credentials/sync-app/${encodeURIComponent(enclaveId)}`,
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ credentials }),
    },
  );
  if (!regResp.ok) {
    return new Response(regResp.body, { status: regResp.status, headers: regResp.headers });
  }
  invalidateRouteCache(route.slug, route.enclave_id);
  const resBody = (await regResp.json().catch(() => ({ loaded: credentials.length }))) as {
    loaded?: number;
  };
  return Response.json({ loaded: resBody.loaded ?? credentials.length });
}

/**
 * Proxies customer console/API traffic (`/t/<slug>/*`) and internal Control Plane RPCs
 * (`/internal/enclaves/<slug>/*`) strictly to that customer's own `EnclaveContainerDO`.
 */
async function handleEnclaveProxy(
  request: Request,
  env: CloudflareWorkerEnv,
  url: URL,
  slug: string,
  enclavePath: string,
  isControlPlaneRpc: boolean,
  ctx?: ExecutionContext,
): Promise<Response> {
  const slugErr = validateEnclaveSlug(slug);
  if (slugErr) {
    return jsonError(400, "invalid_slug", slugErr);
  }

  // P0-1 DEFENSE: NEVER allow any proxy route to hit EnclaveContainerDO's `/__internal/*`
  // control plane, and NEVER allow public `/t/<slug>/*` callers to hit `/internal/*` or
  // `/api/internal/*`!
  if (isForbiddenContainerAdminPath(enclavePath)) {
    return jsonError(403, "forbidden_internal_path", "access to internal container control routes is denied");
  }
  if (!isControlPlaneRpc && isForbiddenPublicEnclavePath(enclavePath)) {
    return jsonError(403, "forbidden_internal_path", "access to internal enclave endpoints is denied");
  }

  const route = await fetchRouteBySlug(env, slug);
  if (!route) {
    return jsonError(404, "not_found", `enclave '${slug}' not found`);
  }
  if (route.status === "offboarded" || route.status === "offboarding") {
    return jsonError(403, "enclave_offboarded", "enclave has been offboarded");
  }
  if (route.status !== "active" && route.status !== "offboarding_hold") {
    return jsonError(403, "enclave_inactive", `enclave is not accessible (status: ${route.status})`);
  }

  if (isControlPlaneRpc) {
    const driverToken = request.headers.get("x-nano-edge-driver-token")?.trim() ?? "";
    const configured = env.CF_EDGE_DRIVER_TOKEN?.trim() ?? "";
    if (configured.length < 32) {
      return jsonError(503, "driver_auth_unconfigured", "CF_EDGE_DRIVER_TOKEN is not configured");
    }
    if (!driverToken) {
      return jsonError(401, "unauthorized", "missing X-Nano-Edge-Driver-Token for internal enclave RPC");
    }
    const [a, b] = await Promise.all([sha256Hex(driverToken), sha256Hex(configured)]);
    if (!constantTimeEqual(a, b)) {
      return jsonError(401, "unauthorized", "invalid X-Nano-Edge-Driver-Token");
    }
  } else {
    // Enforce Private Console Access (IP allowlist / Cloudflare Access Private Tunnel / mTLS)
    // AT THE EDGE BEFORE waking the customer's Firecracker container ($0 scanner wake cost!).
    const decision = await evaluateConsoleAccess(request, route.console_access);
    if (!decision.allowed) {
      return jsonError(
        403,
        "console_access_denied",
        decision.reason ?? "console access denied by enclave private access policy",
        {
          "cache-control": "no-store",
          "x-nano-access-blocked": "edge",
        },
      );
    }
  }

  // Canonicalize bare `/t/<slug>` -> `/t/<slug>/` on interactive GET/HEAD AFTER console access passes
  // so relative URLs and scoped `/t/<slug>/` cookies match `nginx.mssp.conf` parity.
  if (
    !isControlPlaneRpc &&
    (request.method === "GET" || request.method === "HEAD") &&
    url.pathname === `/t/${slug}`
  ) {
    return new Response(null, {
      status: 308,
      headers: {
        location: `/t/${slug}/${url.search}`,
        "cache-control": "no-store",
      },
    });
  }

  const headers = sanitizeForwardHeaders(request.headers);
  headers.delete("x-nano-edge-driver-token");
  headers.delete(INTERNAL_DO_SECRET_HEADER);
  headers.set("x-nano-enclave-id", route.enclave_id);
  headers.set("x-nano-enclave-slug", route.slug);
  headers.set("x-nano-public-prefix", `/t/${route.slug}`);
  headers.set("x-nano-public-host", url.host);
  if (isControlPlaneRpc) {
    headers.set("x-nano-wait-for-wake", "true");
  }

  const targetUrl = `https://enclave-container.internal${enclavePath}${url.search}`;
  const hasBody = request.method !== "GET" && request.method !== "HEAD";
  const forwarded = new Request(targetUrl, {
    method: request.method,
    headers,
    body: hasBody ? request.body : undefined,
    redirect: "manual",
  });

  const resp = await containerStub(env, route.enclave_id, route.container_instance_type).fetch(
    forwarded,
  );
  if (!isControlPlaneRpc && resp.headers.get("x-nano-enclave-state") === "awake") {
    const now = Date.now();
    const lastSync = lastWalAwakeSyncByEnclave.get(route.enclave_id) ?? 0;
    const wokeNow = Number(resp.headers.get("x-nano-wake-ms") ?? "0") > 0;
    if (wokeNow || now - lastSync >= WAL_AWAKE_SYNC_THROTTLE_MS) {
      lastWalAwakeSyncByEnclave.set(route.enclave_id, now);
      const awakeSecs =
        route.sleep_policy.keep_alive || !route.sleep_policy.scale_to_zero
          ? 600
          : Math.max(30, route.sleep_policy.sleep_after_secs);
      const syncPromise = walStub(env, route.enclave_id)
        .fetch("https://wal.internal/__internal/container-state", {
          method: "POST",
          headers: internalDoHeaders(env, {
            "content-type": "application/json",
            "x-nano-enclave-id": route.enclave_id,
          }),
          body: JSON.stringify({
            enclave_id: route.enclave_id,
            awake: true,
            awake_until_ms: now + awakeSecs * 1000,
            flush_pending: wokeNow || lastSync === 0,
          }),
        })
        .catch(() => {});
      if (ctx) {
        ctx.waitUntil(syncPromise);
      } else {
        await syncPromise;
      }
    }
  }
  return resp;
}

function isStaticEnclaveAssetPath(path: string): boolean {
  if (
    path !== "/logo_small_dark_theme.svg" &&
    path !== "/logo.svg" &&
    path !== "/favicon.ico" &&
    !path.startsWith("/enclave-assets/")
  ) {
    return false;
  }
  const lower = path.toLowerCase();
  if (lower.includes("..") || lower.includes("%2e") || lower.includes("\\") || lower.includes("%5c")) {
    return false;
  }
  return true;
}

async function handleEnclaveStaticAsset(
  request: Request,
  env: CloudflareWorkerEnv,
  url: URL,
  ctx?: ExecutionContext,
): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return jsonError(405, "method_not_allowed", "static assets accept GET or HEAD only");
  }
  if (env.ASSETS) {
    return env.ASSETS.fetch(request);
  }

  const cache = (typeof caches !== "undefined" ? (caches as unknown as { default?: Cache }).default : undefined);
  const cacheKey = new Request(url.toString(), { method: "GET" });
  if (cache) {
    const cached = await cache.match(cacheKey);
    if (cached) return cached;
  }

  // Prefer the already-awake enclave referenced by same-origin Referer (`/t/<slug>/...`),
  // falling back to the first active enclave in the registry (all enclaves serve identical
  // public static `nanosiem-enclave-web` JS/CSS/font bundles).
  let route: EnclaveRouteRecord | null = null;
  const referer = request.headers.get("referer");
  if (referer) {
    try {
      const refUrl = new URL(referer);
      const m = refUrl.pathname.match(/^\/t\/([a-z0-9][a-z0-9-]{0,30}[a-z0-9])(?:\/|$)/);
      if (m && m[1]) {
        const candidate = await fetchRouteBySlug(env, m[1]);
        if (candidate && (candidate.status === "active" || candidate.status === "offboarding_hold")) {
          route = candidate;
        }
      }
    } catch {
      // ignore malformed referer
    }
  }
  if (!route) {
    const listResp = await registryStub(env).fetch("https://registry.internal/routes");
    if (listResp.ok) {
      const listBody = (await listResp.json()) as { routes?: EnclaveRouteRecord[] };
      route =
        (listBody.routes ?? []).find(
          (r) => r.status === "active" || r.status === "offboarding_hold",
        ) ?? null;
    }
  }
  if (!route) {
    return jsonError(404, "not_found", "static assets unavailable");
  }

  const assetReq = new Request(`https://enclave-container.internal${url.pathname}`, {
    method: request.method,
    headers: {
      accept: request.headers.get("accept") ?? "*/*",
      "x-nano-enclave-id": route.enclave_id,
      "x-nano-enclave-slug": route.slug,
      "x-nano-no-wake": "true",
    },
  });
  const resp = await containerStub(env, route.enclave_id, route.container_instance_type).fetch(assetReq);
  if (resp.ok && request.method === "GET" && cache && url.pathname.startsWith("/enclave-assets/assets/")) {
    const toCache = resp.clone();
    if (ctx) {
      ctx.waitUntil(cache.put(cacheKey, toCache).catch(() => {}));
    } else {
      await cache.put(cacheKey, toCache).catch(() => {});
    }
  }
  return resp;
}

export async function handleWorkerFetch(
  request: Request,
  env: CloudflareWorkerEnv,
  ctx?: ExecutionContext,
): Promise<Response> {
  let placement: ReturnType<typeof resolveDoPlacement>;
  try {
    placement = resolveDoPlacement(env);
  } catch (err) {
    if (err instanceof DoPlacementConfigError) {
      return jsonError(500, "invalid_do_placement", err.message);
    }
    throw err;
  }

  const url = new URL(request.url);
  const path = url.pathname;

  if (request.method === "GET" && path === "/health") {
    return Response.json({
      status: "ok",
      service: "nano-cf-mssp-edge",
      version: "2.7.1",
      runtime: "cloudflare-workers-do-containers",
      jurisdiction: placement.jurisdiction ?? "default",
      ...(placement.locationHint ? { location_hint: placement.locationHint } : {}),
    });
  }

  // Helper for 1-click "Allow my current IP" onboarding UX in Nano Cloud console / nano-main.
  if (request.method === "GET" && path === "/api/whoami-ip") {
    const ip = extractEdgeClientIp(request);
    if (!ip) {
      return jsonError(400, "missing_client_ip", "CF-Connecting-IP header is unavailable");
    }
    const parsed = parseIp(ip);
    const cidr = parsed ? `${ip}/${parsed.family === 4 ? 32 : 64}` : ip;
    return Response.json(
      { ip, cidr, family: parsed?.family ?? null },
      { headers: { "cache-control": "no-store" } },
    );
  }

  if (path.startsWith("/internal/cf-driver/")) {
    return handleDriverAdmin(request, env, url, ctx);
  }

  if (path.startsWith("/internal/r2-upload/")) {
    return handleR2UploadBridge(request, env, url);
  }

  if (path.startsWith("/internal/enclave-sync/")) {
    return handleEnclaveAppTokenSync(request, env, url);
  }

  if (path.startsWith("/internal/enclaves/")) {
    const rest = path.slice("/internal/enclaves/".length);
    const slashIdx = rest.indexOf("/");
    const slug = slashIdx >= 0 ? rest.slice(0, slashIdx) : rest;
    const enclavePath = slashIdx >= 0 ? rest.slice(slashIdx) : "/";
    return handleEnclaveProxy(request, env, url, slug, enclavePath, true);
  }

  if (INGEST_ENDPOINTS.has(path)) {
    return handleIngest(request, env, url);
  }

  if (path === "/t" || path.startsWith("/t/")) {
    const rest = path.slice("/t/".length);
    const slashIdx = rest.indexOf("/");
    const slug = slashIdx >= 0 ? rest.slice(0, slashIdx) : rest;
    const enclavePath = slashIdx >= 0 ? rest.slice(slashIdx) : "/";
    if (request.method === "POST" && INGEST_ENDPOINTS.has(enclavePath)) {
      return handleIngest(request, env, url, slug, enclavePath);
    }
    return handleEnclaveProxy(request, env, url, slug, enclavePath, false, ctx);
  }

  // Public compiled SPA assets (`/enclave-assets/*` & logos) served from Workers Static Assets
  // when bound, or edge-cached from the enclave container's embedded `nanosiem-enclave-web` bundle.
  if (isStaticEnclaveAssetPath(path)) {
    return handleEnclaveStaticAsset(request, env, url, ctx);
  }

  // Static UI assets (`nano-mssp-ui` / `nanosiem-web`) served at $0 container compute cost.
  if (env.ASSETS) {
    return env.ASSETS.fetch(request);
  }

  return jsonError(404, "not_found", "route not found");
}

function routePrefixForTelemetry(pathname: string): string {
  const seg = pathname.split("/").filter(Boolean)[0];
  return seg ? `/${seg}` : "/";
}

function isTransientDoDisconnectError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err ?? "");
  return /network connection lost|durable object .* reset|code has been updated/i.test(msg);
}

const worker: ExportedHandler<CloudflareWorkerEnv> = {
  async fetch(request, env, ctx) {
    try {
      return await handleWorkerFetch(request, env, ctx);
    } catch (err) {
      let routePrefix = "/";
      try {
        routePrefix = routePrefixForTelemetry(new URL(request.url).pathname);
      } catch {
        // Ignore malformed URLs during error capture.
      }
      // Cloudflare evicts in-flight Durable Object stubs with `"Network connection lost."`
      // during Worker rollouts and long container env-refresh restarts. Convert those
      // transient `/t/*` disconnects into a clean retryable 503 instead of a 500 + Sentry page.
      if (routePrefix === "/t" && isTransientDoDisconnectError(err)) {
        return Response.json(
          {
            code: "enclave_reconnecting",
            message: "Enclave is reconnecting after an edge update; retry shortly",
            retry_after_secs: 2,
          },
          {
            status: 503,
            headers: {
              "cache-control": "no-store",
              "retry-after": "2",
              "x-nano-enclave-state": "waking",
            },
          },
        );
      }
      ctx.waitUntil(
        captureWorkerExceptionToSentry(env, err, {
          operation: "fetch",
          method: request.method,
          routePrefix,
        }),
      );
      return jsonError(500, "internal_error", "unexpected edge worker error");
    }
  },

  async scheduled(_controller, env, ctx) {
    ctx.waitUntil(
      (async () => {
        try {
          try {
            resolveDoPlacement(env);
          } catch (err) {
            console.error("scheduled skipped due to invalid DO placement:", err);
            return;
          }
          const resp = await registryStub(env).fetch("https://registry.internal/routes");
          if (!resp.ok) return;
          const { routes } = (await resp.json()) as { routes: EnclaveRouteRecord[] };
          const now = Date.now();
          await Promise.allSettled(
            routes
              .filter((r) => r.status === "active" && !r.ingest_paused)
              .map(async (r) => {
                const stResp = await walStub(env, r.enclave_id).fetch("https://wal.internal/status", {
                  headers: internalDoHeaders(env, { "x-nano-enclave-id": r.enclave_id }),
                });
                if (!stResp.ok) return;
                const st = (await stResp.json()) as {
                  pending_batches: number;
                  last_flush_at_ms: number | null;
                  next_retry_at_ms: number | null;
                };
                if (st.next_retry_at_ms !== null && now < st.next_retry_at_ms) {
                  return;
                }
                const intervalMs = Math.max(1000, r.sleep_policy.wal_flush_interval_secs * 1000);
                const due = st.last_flush_at_ms === null || now - st.last_flush_at_ms >= intervalMs;
                if (st.pending_batches > 0 && due) {
                  await walStub(env, r.enclave_id).fetch("https://wal.internal/flush", {
                    method: "POST",
                    headers: internalDoHeaders(env, { "x-nano-enclave-id": r.enclave_id }),
                  });
                }
              }),
          );
        } catch (err) {
          await captureWorkerExceptionToSentry(env, err, { operation: "scheduled" });
          throw err;
        }
      })(),
    );
  },
};

export default worker;

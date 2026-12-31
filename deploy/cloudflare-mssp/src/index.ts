import {
  CLIENT_IP_HEADER,
  CLIENT_IP_PROOF_HEADER,
  clientIpProof,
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
import {
  emitEdgeOpsEvents,
  sendOpsSlackAlert,
  type EdgeOpsEvent,
} from "./ops-telemetry.js";
import {
  MAX_HOSTED_AI_BODY_BYTES,
  forwardHostedAiCompletion,
  parseHostedIncludedAiAgent,
  resolveEffectiveHostedAiPolicy,
  resolveHostedIncludedAiConfig,
  sanitizeHostedAiRequestPayload,
  validateIncludedAiDailyLimit,
  validateIncludedAiModel,
} from "./hosted-ai.js";
import {
  MAX_REPORT_EMAIL_BODY_BYTES,
  renderReportReadyEmail,
  resolveCanonicalReportsUrl,
  resolveHostedReportEmailConfig,
  sendCloudflareReportEmail,
  validateReportEmailPayload,
} from "./report-email.js";
import { captureWorkerExceptionToSentry } from "./sentry.js";
import type {
  CloudflareWorkerEnv,
  ContainerInstanceType,
  EnclaveConsoleAccessPolicy,
  EnclaveIngestCredential,
  EnclaveRouteRecord,
  FleetIncludedAiConfig,
  PersistedContainerConfig,
  PolicyUpdateRequest,
  RegisterEnclaveRequest,
  WalBatchAuth,
  WatchdogCellSummary,
  WatchdogProbeResult,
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
/** Per-isolate throttle for edge console-access deny ops telemetry to prevent scanner floods. */
const CONSOLE_DENY_TELEMETRY_THROTTLE_MS = 10_000;
const lastConsoleDenyTelemetryByEnclave = new Map<string, { sentAtMs: number; suppressed: number }>();

export function clearRouteCacheForTest(): void {
  routeCacheBySlug.clear();
  routeCacheById.clear();
  lastWalAwakeSyncByEnclave.clear();
  lastConsoleDenyTelemetryByEnclave.clear();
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

  if ((request.method === "GET" || request.method === "POST") && path === "/internal/cf-driver/watchdog") {
    const summary = await runCellWatchdogPass(env, { runWalFlush: request.method === "POST" });
    return Response.json(summary, { headers: { "cache-control": "no-store" } });
  }

  if (path === "/internal/cf-driver/config/included-ai") {
    if (request.method === "GET") {
      const resp = await registryStub(env).fetch("https://registry.internal/config/included-ai");
      return new Response(resp.body, {
        status: resp.status,
        headers: { "content-type": "application/json", "cache-control": "no-store" },
      });
    }
    if (request.method === "PUT") {
      const body = (await request.json().catch(() => null)) as FleetIncludedAiConfig | null;
      if (!body || typeof body !== "object" || Array.isArray(body)) {
        return jsonError(400, "invalid_json", "expected JSON included-ai config body");
      }
      const patch: FleetIncludedAiConfig = {};
      if (body.default_model !== undefined) {
        const v = validateIncludedAiModel(body.default_model);
        if (!v.ok) {
          return jsonError(400, "invalid_included_ai_model", v.error);
        }
        patch.default_model = v.value;
      }
      if (body.default_daily_limit !== undefined) {
        const v = validateIncludedAiDailyLimit(body.default_daily_limit);
        if (!v.ok) {
          return jsonError(400, "invalid_included_ai_daily_limit", v.error);
        }
        patch.default_daily_limit = v.value;
      }
      const resp = await registryStub(env).fetch("https://registry.internal/config/included-ai", {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(patch),
      });
      return new Response(resp.body, {
        status: resp.status,
        headers: { "content-type": "application/json", "cache-control": "no-store" },
      });
    }
    return jsonError(405, "method_not_allowed", "config/included-ai accepts GET and PUT only");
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
    let validatedIncludedAiModel: string | null | undefined;
    if (body.included_ai_model !== undefined) {
      const v = validateIncludedAiModel(body.included_ai_model);
      if (!v.ok) {
        return jsonError(400, "invalid_included_ai_model", v.error);
      }
      validatedIncludedAiModel = v.value;
    }
    let validatedIncludedAiDailyLimit: number | null | undefined;
    if (body.included_ai_daily_limit !== undefined) {
      const v = validateIncludedAiDailyLimit(body.included_ai_daily_limit);
      if (!v.ok) {
        return jsonError(400, "invalid_included_ai_daily_limit", v.error);
      }
      validatedIncludedAiDailyLimit = v.value;
    }
    if (
      body.included_ai_enabled !== undefined &&
      typeof body.included_ai_enabled !== "boolean"
    ) {
      return jsonError(400, "invalid_included_ai_enabled", "included_ai_enabled must be a boolean");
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
      ...(validatedIncludedAiModel !== undefined
        ? { included_ai_model: validatedIncludedAiModel }
        : {}),
      ...(validatedIncludedAiDailyLimit !== undefined
        ? { included_ai_daily_limit: validatedIncludedAiDailyLimit }
        : {}),
      ...(typeof body.included_ai_enabled === "boolean"
        ? { included_ai_enabled: body.included_ai_enabled }
        : {}),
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
        ip_allowlist_disabled: oldCfg?.ip_allowlist_disabled,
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

    if (patch.included_ai_model !== undefined) {
      const v = validateIncludedAiModel(patch.included_ai_model);
      if (!v.ok) {
        return jsonError(400, "invalid_included_ai_model", v.error);
      }
      patch.included_ai_model = v.value;
    }
    if (patch.included_ai_daily_limit !== undefined) {
      const v = validateIncludedAiDailyLimit(patch.included_ai_daily_limit);
      if (!v.ok) {
        return jsonError(400, "invalid_included_ai_daily_limit", v.error);
      }
      patch.included_ai_daily_limit = v.value;
    }
    if (
      patch.included_ai_enabled !== undefined &&
      typeof patch.included_ai_enabled !== "boolean"
    ) {
      return jsonError(400, "invalid_included_ai_enabled", "included_ai_enabled must be a boolean");
    }
    if (
      patch.ip_allowlist_disabled !== undefined &&
      typeof patch.ip_allowlist_disabled !== "boolean"
    ) {
      return jsonError(400, "invalid_ip_allowlist_disabled", "ip_allowlist_disabled must be a boolean");
    }
    // Records a change of the break-glass switch once the container DO holds it. `complete` is false
    // when another part of the same policy update failed.
    const recordIpAllowlistSwitch = async (complete: boolean) => {
      const disabled = patch.ip_allowlist_disabled;
      if (disabled === undefined) return;
      const message = `operator turned the enclave's IP allowlist ${disabled ? "off" : "on"}`;
      console.warn(`${message}: enclave ${route.enclave_id}`);
      const sent = await emitEdgeOpsEvents(env, [
        {
          event_type: "ip_allowlist_switch_changed",
          severity: "warn",
          message,
          enclave_id: route.enclave_id,
          enclave_slug: route.slug,
          details: { ip_allowlist_disabled: disabled, policy_update_complete: complete },
        },
      ]);
      if (!sent) {
        console.error(`ip_allowlist_switch_changed not delivered to ops telemetry: enclave ${route.enclave_id}`);
      }
    };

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
      ...(patch.included_ai_model !== undefined
        ? { included_ai_model: patch.included_ai_model }
        : {}),
      ...(patch.included_ai_daily_limit !== undefined
        ? { included_ai_daily_limit: patch.included_ai_daily_limit }
        : {}),
      ...(typeof patch.included_ai_enabled === "boolean"
        ? { included_ai_enabled: patch.included_ai_enabled }
        : {}),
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
        ip_allowlist_disabled: patch.ip_allowlist_disabled ?? oldCfg.ip_allowlist_disabled,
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
      await recordIpAllowlistSwitch(true);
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
            ip_allowlist_disabled: patch.ip_allowlist_disabled,
            child_lease_jwt: patch.child_lease_jwt ?? undefined,
            parent_license_json: patch.parent_license_json ?? undefined,
          }),
        },
      ),
    ]);
    if (!walResp.ok || !ctrResp.ok) {
      if (ctrResp.ok) await recordIpAllowlistSwitch(false);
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
    await recordIpAllowlistSwitch(regResp.ok);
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

  // Verify real Cloudflare mTLS certificate fields (`certVerified`, `certRevoked === "0"`, `certFingerprintSHA256`)
  // BEFORE looking up the enclave so revoked/invalid client certs never act as an existence oracle.
  const mtls = extractVerifiedCloudflareMtlsClient(request);
  if (mtls.error) {
    return jsonError(403, "mtls_rejected", mtls.error);
  }

  const [route, tokenHash] = await Promise.all([
    fetchRouteByCustomerId(env, customerId),
    sha256Hex(token),
  ]);
  const matchedEdge = route
    ? await verifyEnclaveIngestCredential(
        route.active_credentials ?? [],
        token,
        mtls.fingerprintSha256,
        tokenHash,
      )
    : null;
  let matchedApp: { source_type?: string | null; ingest_mode?: string | null } | null = null;
  if (route && !matchedEdge) {
    for (const appCred of route.app_credentials ?? []) {
      if (constantTimeEqual(tokenHash, appCred.token_sha256.toLowerCase())) {
        matchedApp = appCred;
      }
    }
  }
  if (!route || (!matchedEdge && !matchedApp)) {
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

  let matchedAppSourceType: string | null = null;
  if (matchedApp) {
    if (matchedApp.ingest_mode === "direct_ocsf" && endpointPath !== "/v1/direct-ocsf") {
      return jsonError(
        403,
        "ingest_mode_mismatch",
        "direct_ocsf ingest tokens may only post to /v1/direct-ocsf",
      );
    }
    // Same rule as nano-spool: only a direct_ocsf token may send pre-mapped OCSF events.
    if (endpointPath === "/v1/direct-ocsf" && matchedApp.ingest_mode !== "direct_ocsf") {
      return jsonError(
        403,
        "ingest_mode_mismatch",
        "this token's ingest_mode is not direct_ocsf; create an ingest token with ingest_mode direct_ocsf and use it for /v1/direct-ocsf",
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
  const declaredSourceType = extractSourceType(request.headers);
  // A token bound to a source always wins over the sender's header.
  const sourceType = matchedAppSourceType ?? declaredSourceType;
  const auth: WalBatchAuth = matchedApp
    ? { credential: "app", ingest_mode: matchedApp.ingest_mode ?? "standard" }
    : { credential: "edge" };
  if (matchedAppSourceType) {
    auth.bound_source_type = matchedAppSourceType;
    if (declaredSourceType) {
      auth.claimed_source_type = declaredSourceType;
    }
  }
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
      auth,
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
  const expectedHash = route?.r2_bridge_token_sha256?.trim().toLowerCase() ?? "";
  const providedHash = await sha256Hex(provided);
  if (
    !route ||
    route.enclave_id !== enclaveId ||
    route.status === "offboarded" ||
    route.status === "offboarding" ||
    !isValidSha256Hex(expectedHash) ||
    !constantTimeEqual(providedHash, expectedHash)
  ) {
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
  if (
    !route ||
    route.enclave_id !== enclaveId ||
    route.status === "offboarded" ||
    route.status === "offboarding"
  ) {
    return jsonError(403, "forbidden", "invalid enclave internal sync token");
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
 * Zero-trust hosted scheduled report email relay (`POST /internal/enclave-email/report-ready`).
 *
 * Security invariants:
 * - Cloudflare Email Sending credentials (`CLOUDFLARE_EMAIL_ACCOUNT_ID`, `CLOUDFLARE_EMAIL_API_TOKEN`,
 *   `EMAIL_FROM`) live exclusively on this Edge Worker and never enter customer enclave containers.
 * - Authenticated by `X-Nano-Enclave-Slug` (or `X-Nano-Enclave-Id`) + `Authorization: Bearer <r2_bridge_token>`
 *   verified constant-time against `EnclaveRegistryDO`'s `r2_bridge_token_sha256` for an `active` enclave.
 * - Enforces a strict persistent per-enclave rolling rate limit (20 emails / 60 minutes -> 429).
 * - Renders a fixed HTML-escaped body on the Worker linking strictly to `${EDGE_PUBLIC_URL}/t/${slug}/reports`.
 */
async function handleEnclaveReportEmail(
  request: Request,
  env: CloudflareWorkerEnv,
  url: URL,
): Promise<Response> {
  if (url.pathname !== "/internal/enclave-email/report-ready") {
    return jsonError(404, "not_found", "unknown enclave email endpoint");
  }
  if (request.method !== "POST") {
    return jsonError(405, "method_not_allowed", "enclave report email accepts POST only");
  }

  const emailConfig = resolveHostedReportEmailConfig(env);
  if (!emailConfig) {
    return jsonError(
      503,
      "report_email_disabled",
      "hosted report email delivery is not configured or is restricted for this jurisdiction",
    );
  }
  const edgePublicUrl = env.EDGE_PUBLIC_URL?.trim() ?? "";
  if (!resolveCanonicalReportsUrl(edgePublicUrl, "check")) {
    return jsonError(
      503,
      "report_email_unconfigured",
      "EDGE_PUBLIC_URL must be configured for hosted report email links",
    );
  }

  const providedToken = extractBearerToken(request.headers);
  if (!providedToken) {
    return jsonError(401, "unauthorized", "missing Bearer enclave report email token");
  }

  const rawSlug = request.headers.get("x-nano-enclave-slug");
  const rawEnclaveId = request.headers.get("x-nano-enclave-id");
  if ((rawSlug && rawSlug.includes(",")) || (rawEnclaveId && rawEnclaveId.includes(","))) {
    return jsonError(400, "invalid_enclave_header", "duplicate enclave identity headers are not allowed");
  }
  const slugHeader = rawSlug?.trim() || null;
  const enclaveIdHeader = rawEnclaveId?.trim() || null;
  if (!slugHeader && !enclaveIdHeader) {
    return jsonError(
      400,
      "missing_enclave_identity",
      "X-Nano-Enclave-Slug or X-Nano-Enclave-Id header is required",
    );
  }
  if (slugHeader && validateEnclaveSlug(slugHeader) !== null) {
    return jsonError(400, "invalid_enclave_slug", "invalid X-Nano-Enclave-Slug header");
  }
  if (enclaveIdHeader && !isValidUuid(enclaveIdHeader)) {
    return jsonError(400, "invalid_enclave_id", "invalid X-Nano-Enclave-Id header");
  }

  // Always bypass isolate route cache so revoked/suspended enclaves or rotated bridge tokens fail closed immediately.
  const route = enclaveIdHeader
    ? await fetchRouteByCustomerId(env, enclaveIdHeader, true)
    : await fetchRouteBySlug(env, slugHeader!, true);
  const expectedHash = route?.r2_bridge_token_sha256?.trim().toLowerCase() ?? "";
  const providedHash = await sha256Hex(providedToken);
  if (!route || !isValidSha256Hex(expectedHash) || !constantTimeEqual(providedHash, expectedHash)) {
    return jsonError(403, "forbidden", "invalid enclave report email credential");
  }
  if (slugHeader && route.slug !== slugHeader) {
    return jsonError(403, "forbidden", "enclave slug mismatch");
  }
  if (enclaveIdHeader && route.enclave_id !== enclaveIdHeader) {
    return jsonError(403, "forbidden", "enclave id mismatch");
  }
  if (route.status !== "active") {
    return jsonError(403, "enclave_not_active", "enclave must be active to send report emails");
  }

  const contentLengthRaw = request.headers.get("content-length");
  if (contentLengthRaw && Number(contentLengthRaw) > MAX_REPORT_EMAIL_BODY_BYTES) {
    return jsonError(413, "payload_too_large", "report email payload exceeds 16 KiB cap");
  }
  const rawBody = await request.text();
  if (new TextEncoder().encode(rawBody).byteLength > MAX_REPORT_EMAIL_BODY_BYTES) {
    return jsonError(413, "payload_too_large", "report email payload exceeds 16 KiB cap");
  }

  let parsedBody: unknown;
  try {
    parsedBody = JSON.parse(rawBody);
  } catch {
    return jsonError(400, "invalid_json", "request body must be valid JSON");
  }

  const validated = validateReportEmailPayload(parsedBody);
  if (!validated.ok) {
    return jsonError(400, "invalid_payload", validated.error);
  }

  // Enforce persistent per-enclave rate limit (20 report emails / rolling 60m window) in DO SQLite.
  const quotaResp = await containerStub(
    env,
    route.enclave_id,
    route.container_instance_type,
  ).fetch("https://container.internal/__internal/consume-report-email-quota", {
    method: "POST",
    headers: internalDoHeaders(env, { "content-type": "application/json" }),
    body: JSON.stringify({ enclave_id: route.enclave_id }),
  });
  if (quotaResp.status === 429) {
    const retryAfter = quotaResp.headers.get("retry-after") ?? "60";
    return jsonError(
      429,
      "rate_limited",
      "enclave report email hourly rate limit (20/hour) exceeded",
      { "retry-after": retryAfter },
    );
  }
  if (!quotaResp.ok) {
    return jsonError(503, "quota_unavailable", "unable to verify enclave report email quota");
  }

  const rendered = renderReportReadyEmail({
    edgePublicUrl,
    slug: route.slug,
    payload: validated.payload,
  });
  const delivery = await sendCloudflareReportEmail(
    emailConfig,
    validated.payload.recipient_email,
    rendered,
  );
  if (!delivery.ok) {
    return jsonError(delivery.status, "email_delivery_failed", delivery.error);
  }

  return Response.json({
    ok: true,
    delivered: true,
    report_id: validated.payload.report_id,
  });
}

/**
 * Zero-trust hosted included AI bridge (`POST /internal/enclave-ai/v1/chat/completions`).
 *
 * Security invariants:
 * - `CF_AIG_AUTH_TOKEN` and `CLOUDFLARE_AI_GATEWAY_URL` live exclusively on this Edge Worker
 *   and NEVER enter customer enclave containers.
 * - Authenticated strictly by `Authorization: Bearer <r2_bridge_token>` + `X-Nano-Enclave-Id`
 *   + `X-Nano-Enclave-Slug` verified constant-time against `EnclaveRegistryDO` (cache bypassed)
 *   for an `active` enclave.
 * - Strict edge agent allowlist (fail-closed): ONLY `query`, `query_correction`, `parser`, and
 *   `parser_edit` are admitted; missing or any other `X-Nano-Ai-Agent` returns 403 before
 *   consuming quota or calling Cloudflare AI Gateway.
 * - Server-side model pinning overwrites `payload.model`, clamps `max_tokens` /
 *   `max_completion_tokens`, rejects bodies > 256 KiB (413), disables DeepSeek thinking mode
 *   when pinned to `workers-ai/@cf/deepseek-ai/*`, and enforces per-enclave rolling 24h quota
 *   in `EnclaveContainerDO` SQLite.
 */
async function handleEnclaveIncludedAi(
  request: Request,
  env: CloudflareWorkerEnv,
  url: URL,
): Promise<Response> {
  if (url.pathname !== "/internal/enclave-ai/v1/chat/completions") {
    return jsonError(404, "not_found", "unknown enclave AI endpoint");
  }
  if (request.method !== "POST") {
    return jsonError(405, "method_not_allowed", "enclave AI bridge accepts POST only");
  }

  const aiConfig = resolveHostedIncludedAiConfig(env);
  if (!aiConfig) {
    return jsonError(
      503,
      "hosted_ai_unconfigured",
      "hosted included AI bridge is not configured",
    );
  }

  const providedToken = extractBearerToken(request.headers);
  if (!providedToken) {
    return jsonError(401, "unauthorized", "missing Bearer enclave bridge token");
  }

  const rawEnclaveId = request.headers.get("x-nano-enclave-id");
  const rawSlug = request.headers.get("x-nano-enclave-slug");
  if ((rawEnclaveId && rawEnclaveId.includes(",")) || (rawSlug && rawSlug.includes(","))) {
    return jsonError(400, "invalid_enclave_header", "duplicate enclave identity headers are not allowed");
  }
  const enclaveIdHeader = rawEnclaveId?.trim() || null;
  const slugHeader = rawSlug?.trim() || null;
  if (!enclaveIdHeader || !slugHeader) {
    return jsonError(
      400,
      "missing_enclave_identity",
      "X-Nano-Enclave-Id and X-Nano-Enclave-Slug headers are required",
    );
  }
  if (!isValidUuid(enclaveIdHeader)) {
    return jsonError(400, "invalid_enclave_id", "invalid X-Nano-Enclave-Id header");
  }
  if (validateEnclaveSlug(slugHeader) !== null) {
    return jsonError(400, "invalid_enclave_slug", "invalid X-Nano-Enclave-Slug header");
  }

  // Always bypass isolate route cache so revoked/suspended enclaves or rotated bridge tokens fail closed immediately.
  const route = await fetchRouteByCustomerId(env, enclaveIdHeader, true);
  const expectedHash = route?.r2_bridge_token_sha256?.trim().toLowerCase() ?? "";
  const providedHash = await sha256Hex(providedToken);
  if (!route || !isValidSha256Hex(expectedHash) || !constantTimeEqual(providedHash, expectedHash)) {
    return jsonError(403, "forbidden", "invalid enclave bridge credential");
  }
  if (route.enclave_id !== enclaveIdHeader || route.slug !== slugHeader) {
    return jsonError(403, "forbidden", "enclave identity mismatch");
  }
  if (route.status !== "active") {
    return jsonError(403, "enclave_not_active", "enclave must be active to use hosted included AI");
  }

  // Per-enclave kill-switch: MSSP can disable included AI for a single tenant
  // without suspending their enclave.
  if (route.included_ai_enabled === false) {
    return jsonError(
      403,
      "hosted_ai_disabled",
      "Included Nano AI is disabled for this enclave. Connect your own AI provider key in Settings -> AI Providers.",
    );
  }

  // Strict fail-closed agent allowlist BEFORE payload processing, quota consumption, or gateway call.
  const agent = parseHostedIncludedAiAgent(request.headers.get("x-nano-ai-agent"));
  if (!agent) {
    return jsonError(
      403,
      "hosted_ai_agent_not_included",
      "Requested AI agent is not covered by included Nano AI. Add your own AI provider key in Settings -> AI Providers. Included Nano AI covers Search query building, nano/etch, and behavior_triage.",
    );
  }

  // Resolve fleet-wide defaults from EnclaveRegistryDO + per-enclave overrides in strict priority order:
  //   Model:       route.included_ai_model || fleetConfig.default_model || env.HOSTED_INCLUDED_AI_MODEL || default
  //   Daily limit: route.included_ai_daily_limit ?? fleetConfig.default_daily_limit ?? env.HOSTED_INCLUDED_AI_DAILY_LIMIT ?? 200
  let fleetConfig: FleetIncludedAiConfig | null = null;
  const fleetResp = await registryStub(env)
    .fetch("https://registry.internal/config/included-ai")
    .catch(() => null);
  if (fleetResp && fleetResp.ok) {
    fleetConfig = (await fleetResp.json().catch(() => null)) as FleetIncludedAiConfig | null;
  }
  const effectivePolicy = resolveEffectiveHostedAiPolicy(aiConfig, fleetConfig, route);
  if (!effectivePolicy.enabled) {
    return jsonError(
      403,
      "hosted_ai_disabled",
      "Included Nano AI is disabled for this enclave. Connect your own AI provider key in Settings -> AI Providers.",
    );
  }
  const effectiveAiConfig = effectivePolicy.config;

  const contentLengthRaw = request.headers.get("content-length");
  if (contentLengthRaw && Number(contentLengthRaw) > MAX_HOSTED_AI_BODY_BYTES) {
    return jsonError(413, "payload_too_large", "AI request payload exceeds 256 KiB cap");
  }
  const rawBytes = new Uint8Array(await request.arrayBuffer());
  if (rawBytes.byteLength > MAX_HOSTED_AI_BODY_BYTES) {
    return jsonError(413, "payload_too_large", "AI request payload exceeds 256 KiB cap");
  }

  let parsedBody: unknown;
  try {
    parsedBody = JSON.parse(new TextDecoder().decode(rawBytes));
  } catch {
    return jsonError(400, "invalid_json", "request body must be valid JSON");
  }

  const sanitized = sanitizeHostedAiRequestPayload(parsedBody, agent, effectiveAiConfig);
  if (!sanitized.ok) {
    return jsonError(400, "invalid_payload", sanitized.error);
  }

  // Enforce persistent per-enclave rolling 24h rate limit (plus the reserved
  // `behavior_triage` slice so background triage can never starve interactive
  // Search or nano/etch) in EnclaveContainerDO SQLite.
  const quotaResp = await containerStub(
    env,
    route.enclave_id,
    route.container_instance_type,
  ).fetch("https://container.internal/__internal/consume-hosted-ai-quota", {
    method: "POST",
    headers: internalDoHeaders(env, { "content-type": "application/json" }),
    body: JSON.stringify({
      enclave_id: route.enclave_id,
      limit: effectiveAiConfig.dailyLimit,
      agent,
    }),
  });
  if (quotaResp.status === 429) {
    const retryAfter = quotaResp.headers.get("retry-after") ?? "60";
    const quotaBody = (await quotaResp.json().catch(() => null)) as {
      code?: string;
      limit?: number;
    } | null;
    if (quotaBody?.code === "hosted_ai_behavior_triage_quota_exceeded") {
      return jsonError(
        429,
        "hosted_ai_behavior_triage_quota_exceeded",
        `Reserved daily behavior triage slice (${quotaBody.limit ?? 50}/day) reached; interactive Search and nano/etch included AI quota remains available.`,
        { "retry-after": retryAfter },
      );
    }
    return jsonError(
      429,
      "hosted_ai_daily_limit_exceeded",
      `Daily included Nano AI limit (${effectiveAiConfig.dailyLimit}/day) reached. Add your own AI provider key in Settings -> AI Providers.`,
      { "retry-after": retryAfter },
    );
  }
  if (!quotaResp.ok) {
    return jsonError(503, "quota_unavailable", "unable to verify enclave hosted AI quota");
  }

  return forwardHostedAiCompletion(effectiveAiConfig, sanitized.payload, {
    enclaveId: route.enclave_id,
    enclaveSlug: route.slug,
    agent,
    stream: sanitized.stream,
  });
}

function consoleAccessDenied(): Response {
  return jsonError(
    403,
    "console_access_denied",
    "console access denied: the enclave does not exist or its access policy does not allow this request",
    {
      "cache-control": "no-store",
      "x-nano-access-blocked": "edge",
    },
  );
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
  }

  const route = await fetchRouteBySlug(env, slug);
  if (!route) {
    return isControlPlaneRpc
      ? jsonError(404, "not_found", `enclave '${slug}' not found`)
      : consoleAccessDenied();
  }

  const reachable = route.status === "active" || route.status === "offboarding_hold";
  if (!isControlPlaneRpc) {
    // Enforce Private Console Access (IP allowlist / Cloudflare Access Private Tunnel / mTLS)
    // AT THE EDGE BEFORE waking the customer's Firecracker container ($0 scanner wake cost!)
    // and BEFORE revealing enclave existence or lifecycle state to unapproved callers.
    const decision = await evaluateConsoleAccess(request, route.console_access);
    if (!reachable && decision.via === "public_opt_in") {
      return consoleAccessDenied();
    }
    if (!decision.allowed) {
      if (ctx && reachable) {
        const nowMs = Date.now();
        const prev = lastConsoleDenyTelemetryByEnclave.get(route.enclave_id);
        if (!prev || nowMs - prev.sentAtMs >= CONSOLE_DENY_TELEMETRY_THROTTLE_MS) {
          const suppressedSinceLast = prev?.suppressed ?? 0;
          lastConsoleDenyTelemetryByEnclave.set(route.enclave_id, {
            sentAtMs: nowMs,
            suppressed: 0,
          });
          const denyEvent: EdgeOpsEvent = {
            event_type: "console_access_denied",
            severity: "warn",
            message: decision.reason ?? "console access denied by enclave private access policy",
            enclave_id: route.enclave_id,
            enclave_slug: route.slug,
            details: {
              mode: route.console_access.mode,
              method: request.method,
              suppressed_since_last: suppressedSinceLast,
            },
          };
          ctx.waitUntil(emitEdgeOpsEvents(env, [denyEvent]).catch(() => false));
        } else {
          prev.suppressed += 1;
        }
      }
      return consoleAccessDenied();
    }
  }

  if (route.status === "offboarded" || route.status === "offboarding") {
    return jsonError(403, "enclave_offboarded", "enclave has been offboarded");
  }
  if (!reachable) {
    return jsonError(403, "enclave_inactive", `enclave is not accessible (status: ${route.status})`);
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
  // The enclave's IP allowlist and audit log use this address. Without it the enclave sees a
  // placeholder, never its own loopback address (which the allowlist always lets in).
  const clientIp = extractEdgeClientIp(request) ?? "";
  if (clientIp) headers.set(CLIENT_IP_HEADER, clientIp);
  const ipProof = await clientIpProof(env.CF_EDGE_DRIVER_TOKEN, route.enclave_id, clientIp);
  if (ipProof) headers.set(CLIENT_IP_PROOF_HEADER, ipProof);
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

  // Prefer the already-awake enclave referenced by a verified same-origin Referer
  // (`/t/<slug>/...`) ONLY when this caller passes that enclave's console access policy,
  // falling back to the first active/offboarding_hold enclave in the registry (all enclaves
  // serve identical public static `nanosiem-enclave-web` JS/CSS/font bundles).
  let route: EnclaveRouteRecord | null = null;
  const referer = request.headers.get("referer");
  if (referer) {
    try {
      const refUrl = new URL(referer);
      if (refUrl.origin === url.origin) {
        const m = refUrl.pathname.match(/^\/t\/([a-z0-9][a-z0-9-]{0,30}[a-z0-9])(?:\/|$)/);
        if (m && m[1]) {
          const candidate = await fetchRouteBySlug(env, m[1]);
          if (
            candidate &&
            (candidate.status === "active" || candidate.status === "offboarding_hold")
          ) {
            const decision = await evaluateConsoleAccess(request, candidate.console_access);
            if (decision.allowed) {
              route = candidate;
            }
          }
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
    return jsonError(404, "not_found", "asset not found", { "cache-control": "no-store" });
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
  const enclaveState = resp.headers.get("x-nano-enclave-state");
  if (
    resp.status === 503 ||
    enclaveState === "sleeping" ||
    enclaveState === "waking" ||
    enclaveState === "initializing"
  ) {
    void resp.body?.cancel().catch(() => {});
    return jsonError(
      503,
      "static_assets_unavailable",
      "static assets temporarily unavailable",
      { "cache-control": "no-store" },
    );
  }
  if (!resp.ok && resp.status !== 304) {
    void resp.body?.cancel().catch(() => {});
    if (resp.status >= 500) {
      return jsonError(
        503,
        "static_assets_unavailable",
        "static assets temporarily unavailable",
        { "cache-control": "no-store" },
      );
    }
    return jsonError(404, "not_found", "asset not found", {
      "cache-control": "no-store",
    });
  }

  const cleanHeaders = new Headers(resp.headers);
  cleanHeaders.delete("x-nano-enclave-state");
  cleanHeaders.delete("x-nano-wake-ms");
  const sanitizedResp = new Response(resp.body, {
    status: resp.status,
    statusText: resp.statusText,
    headers: cleanHeaders,
  });
  if (
    sanitizedResp.ok &&
    request.method === "GET" &&
    cache &&
    url.pathname.startsWith("/enclave-assets/assets/")
  ) {
    const toCache = sanitizedResp.clone();
    if (ctx) {
      ctx.waitUntil(cache.put(cacheKey, toCache).catch(() => {}));
    } else {
      await cache.put(cacheKey, toCache).catch(() => {});
    }
  }
  return sanitizedResp;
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
      version: "2.7.2",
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

  if (path === "/internal/enclave-email" || path.startsWith("/internal/enclave-email/")) {
    return handleEnclaveReportEmail(request, env, url);
  }

  if (path === "/internal/enclave-ai" || path.startsWith("/internal/enclave-ai/")) {
    return handleEnclaveIncludedAi(request, env, url);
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

/**
 * Runs one bounded proactive health & WAL watchdog sweep across all active enclaves in the cell.
 * - Preserves $0 scale-to-zero: sleeping enclaves without stuck WAL backlogs are never woken.
 * - Auto-recycles wedged containers (bounded by 15m cooldown & 3/hr cap inside EnclaveContainerDO).
 * - Ships zero-PII operational telemetry to Kestrel (`ops_cf_mssp_edge`) and escalates failed or
 *   throttled self-heals to both Sentry and Slack (`OPS_SLACK_WEBHOOK_URL`).
 */
export async function runCellWatchdogPass(
  env: CloudflareWorkerEnv,
  options: { runWalFlush?: boolean; nowMs?: number } = {},
): Promise<WatchdogCellSummary> {
  const runWalFlush = options.runWalFlush ?? true;
  const now = options.nowMs ?? Date.now();
  const cellId = env.CELL_ID?.trim() || "unknown-cell";
  const resp = await registryStub(env).fetch("https://registry.internal/routes");
  if (!resp.ok) {
    throw new Error(`watchdog registry lookup failed HTTP ${resp.status}`);
  }
  const { routes } = (await resp.json()) as { routes: EnclaveRouteRecord[] };
  const activeRoutes = routes.filter((r) => r.status === "active" && !r.ingest_paused);

  const opsEvents: EdgeOpsEvent[] = [];
  const results: WatchdogProbeResult[] = [];
  let healthy = 0;
  let sleeping = 0;
  let degraded = 0;
  let selfHealed = 0;
  let escalated = 0;
  let totalPendingWalBatches = 0;
  let totalDeadLetterBatches = 0;

  await Promise.allSettled(
    activeRoutes.map(async (r) => {
      const stResp = await walStub(env, r.enclave_id).fetch("https://wal.internal/status", {
        headers: internalDoHeaders(env, { "x-nano-enclave-id": r.enclave_id }),
      });
      let pendingBatches = 0;
      let deadLetterBatches = 0;
      let lastError: string | null = null;
      let lastFlushAtMs: number | null = null;
      let nextRetryAtMs: number | null = null;
      if (stResp.ok) {
        const st = (await stResp.json()) as {
          pending_batches?: number;
          dead_letter_batches?: number;
          dead_letter_count?: number;
          last_flush_at_ms?: number | null;
          next_retry_at_ms?: number | null;
          last_error?: string | null;
        };
        pendingBatches = Number(st.pending_batches ?? 0) || 0;
        deadLetterBatches = Number(st.dead_letter_batches ?? st.dead_letter_count ?? 0) || 0;
        lastFlushAtMs = st.last_flush_at_ms ?? null;
        nextRetryAtMs = st.next_retry_at_ms ?? null;
        lastError = st.last_error ?? null;
        totalPendingWalBatches += pendingBatches;
        totalDeadLetterBatches += deadLetterBatches;

        if (runWalFlush && pendingBatches > 0) {
          const retryReady = nextRetryAtMs === null || now >= nextRetryAtMs;
          const intervalMs = Math.max(1000, r.sleep_policy.wal_flush_interval_secs * 1000);
          const due = lastFlushAtMs === null || now - lastFlushAtMs >= intervalMs;
          if (retryReady && due) {
            await walStub(env, r.enclave_id).fetch("https://wal.internal/flush", {
              method: "POST",
              headers: internalDoHeaders(env, { "x-nano-enclave-id": r.enclave_id }),
            });
          }
        }
      }

      const walStuck = pendingBatches > 0 && lastError !== null;
      let probeResp: Response;
      try {
        probeResp = await containerStub(
          env,
          r.enclave_id,
          r.container_instance_type,
        ).fetch("https://container.internal/__internal/watchdog-probe", {
          method: "POST",
          headers: internalDoHeaders(env, {
            "content-type": "application/json",
            "x-nano-enclave-id": r.enclave_id,
          }),
          body: JSON.stringify({
            wal_stuck: walStuck,
            wal_last_error: lastError,
            now_ms: now,
          }),
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        degraded += 1;
        results.push({
          enclave_id: r.enclave_id,
          slug: r.slug,
          status: "degraded",
          action: "observe",
          consecutive_failures: 0,
          heals_last_hour: 0,
          reason: `watchdog DO fetch error: ${msg.slice(0, 160)}`,
        });
        return;
      }
      if (!probeResp.ok) {
        const errBody = await probeResp.text().catch(() => "");
        degraded += 1;
        results.push({
          enclave_id: r.enclave_id,
          slug: r.slug,
          status: "degraded",
          action: "observe",
          consecutive_failures: 0,
          heals_last_hour: 0,
          reason: `watchdog DO HTTP ${probeResp.status}${errBody ? `: ${errBody.slice(0, 120)}` : ""}`,
        });
        return;
      }
      const probe = (await probeResp.json()) as WatchdogProbeResult;
      results.push(probe);

      if (probe.status === "healthy") healthy += 1;
      else if (probe.status === "sleeping") sleeping += 1;
      else if (probe.status === "degraded") degraded += 1;
      else if (probe.action === "self_healed") selfHealed += 1;
      else if (
        probe.action === "escalate_throttled" ||
        probe.action === "escalate_heal_failed"
      ) {
        escalated += 1;
      }

      if (probe.action === "self_healed") {
        opsEvents.push({
          event_type: "enclave_self_healed",
          severity: "warn",
          message: `Auto-recycled wedged enclave '${r.slug}' (${probe.reason ?? "unhealthy"})`,
          enclave_id: r.enclave_id,
          enclave_slug: r.slug,
          details: {
            wake_ms: probe.wake_ms ?? null,
            heals_last_hour: probe.heals_last_hour,
            pending_wal_batches: pendingBatches,
            dead_letter_batches: deadLetterBatches,
          },
        });
        await sendOpsSlackAlert(env, {
          title: "Enclave auto-healed",
          severity: "warn",
          enclaveSlug: r.slug,
          enclaveId: r.enclave_id,
          summary: `Recycled wedged container and verified /health (wake ${probe.wake_ms ?? 0}ms, heals/hr=${probe.heals_last_hour}). Trigger: ${probe.reason ?? "unhealthy"}`,
        });
      } else if (
        probe.action === "escalate_throttled" ||
        probe.action === "escalate_heal_failed"
      ) {
        const errMsg = `Hosted enclave '${r.slug}' requires operator attention (${probe.action}): ${probe.reason ?? "unhealthy"}`;
        opsEvents.push({
          event_type: "enclave_watchdog_escalated",
          severity: "critical",
          message: errMsg,
          enclave_id: r.enclave_id,
          enclave_slug: r.slug,
          details: {
            action: probe.action,
            consecutive_failures: probe.consecutive_failures,
            heals_last_hour: probe.heals_last_hour,
            pending_wal_batches: pendingBatches,
            dead_letter_batches: deadLetterBatches,
          },
        });
        await Promise.allSettled([
          captureWorkerExceptionToSentry(env, new Error(errMsg), {
            operation: "scheduled",
            routePrefix: "/watchdog",
          }),
          sendOpsSlackAlert(env, {
            title: "Hosted enclave unhealthy — self-heal escalation",
            severity: "critical",
            enclaveSlug: r.slug,
            enclaveId: r.enclave_id,
            summary: `${probe.action}: ${probe.reason ?? "unhealthy"} (failures=${probe.consecutive_failures}, heals/hr=${probe.heals_last_hour}, wal_pending=${pendingBatches}, wal_dlq=${deadLetterBatches})`,
          }),
        ]);
      } else if (probe.status === "degraded" || deadLetterBatches > 0) {
        opsEvents.push({
          event_type: probe.status === "degraded" ? "enclave_health_degraded" : "enclave_wal_dead_letter",
          severity: "warn",
          message: probe.reason ?? `Enclave '${r.slug}' has ${deadLetterBatches} dead-letter WAL batches`,
          enclave_id: r.enclave_id,
          enclave_slug: r.slug,
          details: {
            consecutive_failures: probe.consecutive_failures,
            pending_wal_batches: pendingBatches,
            dead_letter_batches: deadLetterBatches,
          },
        });
      }
    }),
  );

  opsEvents.push({
    event_type: "cell_watchdog_cycle",
    severity: escalated > 0 ? "error" : selfHealed > 0 || degraded > 0 ? "warn" : "info",
    message: `Watchdog cycle complete: active=${activeRoutes.length} healthy=${healthy} sleeping=${sleeping} degraded=${degraded} self_healed=${selfHealed} escalated=${escalated}`,
    details: {
      total_active_enclaves: activeRoutes.length,
      healthy,
      sleeping,
      degraded,
      self_healed: selfHealed,
      escalated,
      total_pending_wal_batches: totalPendingWalBatches,
      total_dead_letter_batches: totalDeadLetterBatches,
    },
  });

  await emitEdgeOpsEvents(env, opsEvents);

  return {
    cell_id: cellId,
    checked_at: new Date(now).toISOString(),
    total_active_enclaves: activeRoutes.length,
    healthy,
    sleeping,
    degraded,
    self_healed: selfHealed,
    escalated,
    total_pending_wal_batches: totalPendingWalBatches,
    total_dead_letter_batches: totalDeadLetterBatches,
    results,
  };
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
        Promise.allSettled([
          captureWorkerExceptionToSentry(env, err, {
            operation: "fetch",
            method: request.method,
            routePrefix,
          }),
          emitEdgeOpsEvents(env, [
            {
              event_type: "worker_unhandled_error",
              severity: "error",
              message: err instanceof Error ? err.message : String(err),
              details: { method: request.method, route_prefix: routePrefix },
            },
          ]),
        ]),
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
          await runCellWatchdogPass(env, { runWalFlush: true });
        } catch (err) {
          await captureWorkerExceptionToSentry(env, err, { operation: "scheduled" });
          throw err;
        }
      })(),
    );
  },
};

export default worker;

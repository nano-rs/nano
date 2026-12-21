import { Container } from "@cloudflare/containers";
import {
  isValidContainerInstanceType,
  normalizeSleepPolicy,
  verifyInternalDoSecret,
} from "./auth.js";
import type {
  CloudflareWorkerEnv,
  ContainerInstanceType,
  ContainerStatusSnapshot,
  EnclaveSleepPolicy,
  PersistedContainerConfig,
} from "./types.js";
import { renderWakingEnclaveHtml } from "./waking-page.js";

/**
 * Short post-WAL-flush grace window (seconds) for scale-to-zero enclaves when NO interactive
 * console session is active, ensuring 24/7 trickling logs wake -> flush -> sleep (~7% duty cycle)
 * instead of renewing the full 5m–15m interactive sleep window on every flush.
 */
export const POST_WAL_FLUSH_GRACE_SECS = 15;

/**
 * Per-enclave Cloudflare Container Durable Object (`idFromName("enclave:" + enclave_id)`).
 *
 * Security & lifecycle invariants:
 * - ALL `/__internal/*` admin & WAL-flush endpoints require `X-Nano-Do-Internal-Secret`
 *   matching `env.CF_EDGE_DRIVER_TOKEN` (stripped from all inbound client traffic).
 * - Each customer enclave gets its own isolated Container DO holding ONLY that customer's
 *   scoped R2 credentials, isolated PlanetScale Postgres `DATABASE_URL` (`nano_role_<slug>`
 *   / `nano_cust_<slug>`), and per-enclave runtime secrets (full `DockerEnclaveDriver` parity).
 * - True scale-to-zero: background WAL flushes use a short 15s grace window when no analyst
 *   console session is active, while interactive console traffic uses `sleep_after_secs`,
 *   and Team/Business/Pro tiers enforce `keep_alive: true`.
 * - Honest shred: container `destroy()` errors fail closed instead of faking `container_stopped: true`.
 */
export class EnclaveContainerDO extends Container<CloudflareWorkerEnv> {
  override defaultPort = 8080;
  override sleepAfter: string | number = "5m";
  override enableInternet = true;

  protected readonly containerClassInstanceType: ContainerInstanceType = "standard-1";

  private readonly cfgSql: SqlStorage;
  private tableInitialized = false;
  private wakeCount = 0;
  private lastWakeMs: number | null = null;
  private lastActivityMs: number | null = null;
  private lastConsoleActivityMs: number | null = null;
  private runtimeState: "sleeping" | "waking" | "awake" | "shredded" = "sleeping";
  private wakePromise: Promise<number> | null = null;

  constructor(ctx: DurableObjectState<{}>, env: CloudflareWorkerEnv) {
    super(ctx, env);
    this.cfgSql = ctx.storage.sql;
    this.ensureConfigTable();
    const cfg = this.loadConfig();
    if (cfg) {
      this.applySleepPolicyFields(cfg.sleep_policy, false);
    }
    this.wakeCount = Number(this.getMeta("wake_count") ?? "0") || 0;
    const lastWake = this.getMeta("last_wake_ms");
    this.lastWakeMs = lastWake ? Number(lastWake) : null;
    const lastConsole = this.getMeta("last_console_activity_ms");
    this.lastConsoleActivityMs = lastConsole ? Number(lastConsole) : null;
  }

  private ensureConfigTable(): void {
    if (this.tableInitialized) return;
    this.cfgSql.exec(`
      CREATE TABLE IF NOT EXISTS nano_enclave_container_cfg (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );
    `);
    this.tableInitialized = true;
  }

  private getMeta(key: string): string | null {
    this.ensureConfigTable();
    const rows = this.cfgSql
      .exec<{ value: string }>(
        "SELECT value FROM nano_enclave_container_cfg WHERE key = ? LIMIT 1",
        key,
      )
      .toArray();
    return rows.length > 0 ? rows[0]!.value : null;
  }

  private setMeta(key: string, value: string): void {
    this.ensureConfigTable();
    this.cfgSql.exec(
      `INSERT INTO nano_enclave_container_cfg (key, value) VALUES (?, ?)
       ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
      key,
      value,
    );
  }

  private loadConfig(): PersistedContainerConfig | null {
    const raw = this.getMeta("config_json");
    if (!raw) return null;
    try {
      return JSON.parse(raw) as PersistedContainerConfig;
    } catch {
      return null;
    }
  }

  private isConsoleSessionActive(policy: EnclaveSleepPolicy, nowMs = Date.now()): boolean {
    if (this.lastConsoleActivityMs === null) return false;
    const windowMs = Math.max(30, policy.sleep_after_secs) * 1000;
    return nowMs - this.lastConsoleActivityMs < windowMs;
  }

  private applySleepPolicyFields(policy: EnclaveSleepPolicy, forBackgroundWalFlush: boolean): void {
    if (policy.keep_alive || !policy.scale_to_zero) {
      // Keep warm: check every 10m and renew in onActivityExpired instead of stopping.
      this.sleepAfter = 600;
      return;
    }
    if (forBackgroundWalFlush && !this.isConsoleSessionActive(policy)) {
      this.sleepAfter = POST_WAL_FLUSH_GRACE_SECS;
    } else {
      this.sleepAfter = Math.max(30, policy.sleep_after_secs);
    }
  }

  override async onStart(): Promise<void> {
    this.runtimeState = "awake";
    this.lastActivityMs = Date.now();
  }

  override async onStop(): Promise<void> {
    if (this.runtimeState !== "shredded") {
      this.runtimeState = "sleeping";
    }
  }

  override async onActivityExpired(): Promise<void> {
    const cfg = this.loadConfig();
    if (cfg && (cfg.sleep_policy.keep_alive || !cfg.sleep_policy.scale_to_zero)) {
      this.renewActivityTimeout();
      return;
    }
    await this.stop("SIGTERM");
    this.runtimeState = "sleeping";
  }

  private buildContainerEnvVars(cfg: PersistedContainerConfig): Record<string, string> {
    const envVars: Record<string, string> = {
      API_HOST: "0.0.0.0",
      API_PORT: String(this.defaultPort),
      PORT: String(this.defaultPort),
      AUTH_ENABLED: "true",
      LOOKUP_STORAGE_BACKEND: "postgres",
      NANO_SCHEMA_PROFILE: "ocsf",
      NANO_OCSF_DATA_DIR: "/tmp/nano-spool-data",
      PG_MAX_CONNECTIONS: "5",
      DATABASE_MAX_CONNECTIONS: "5",
      NANO_CATALOG_MAX_CONNECTIONS: "4",
      NANO_ENCLAVE_ID: cfg.enclave_id,
      NANO_TENANT_ID: cfg.enclave_id,
      NANO_ENCLAVE_SLUG: cfg.slug,
      NANO_PLAN_TIER: cfg.plan_tier,
      NANO_PUBLIC_BASE_PATH: `/t/${cfg.slug}`,
      NANO_PUBLIC_PATH_PREFIX: `/t/${cfg.slug}`,
      JWT_AUDIENCE: `enclave:${cfg.enclave_id}`,
      NANO_OCSF_URL: "http://127.0.0.1:18080",
      NANO_SPOOL_INGEST_URL: "http://127.0.0.1:18080",
      NANO_ALLOW_STATIC_KEY_TENANT_HEADER: "true",
      NANO_COLD_TIER_PROVIDER: "r2",
      NANO_COLD_TIER_BUCKET: cfg.r2_bucket,
      NANO_COLD_TIER_ENDPOINT: cfg.r2_endpoint,
      NANO_COLD_TIER_PREFIX: cfg.r2_prefix,
      NANO_COLD_TIER_REGION: "auto",
      NANO_COLD_TIER_PATH_STYLE: "true",
      NANO_R2_UPLOAD_MODE: cfg.r2_upload_mode,
      NANO_CACHE_DIR: "/tmp/nano-lru-cache",
      NANO_CACHE_MAX_BYTES: String(4 * 1024 * 1024 * 1024),
      NANO_OCSF_SCRATCH_DIR: "/tmp/nano-scratch",
      NANO_LICENSE_WITNESS_DIR: "/tmp/nano-license-witness",
      NANO_EXPORTS_DIR: "/tmp/nano-exports",
      NANO_INGEST_PAUSED: "false",
    };
    if (cfg.r2_access_key_id) {
      envVars.AWS_ACCESS_KEY_ID = cfg.r2_access_key_id;
      envVars.NANO_COLD_TIER_ACCESS_KEY_ID = cfg.r2_access_key_id;
    }
    if (cfg.r2_secret_access_key) {
      envVars.AWS_SECRET_ACCESS_KEY = cfg.r2_secret_access_key;
      envVars.NANO_COLD_TIER_SECRET_ACCESS_KEY = cfg.r2_secret_access_key;
    }
    if (cfg.pg_database_url) {
      envVars.DATABASE_URL = cfg.pg_database_url;
      envVars.NANO_CATALOG_URL = cfg.pg_database_url;
    }
    if (cfg.jwt_secret) envVars.JWT_SECRET = cfg.jwt_secret;
    if (cfg.encryption_key) envVars.NANOSIEM_ENCRYPTION_KEY = cfg.encryption_key;
    if (cfg.setup_token) envVars.NANO_SETUP_TOKEN = cfg.setup_token;
    if (cfg.spool_ingest_token) {
      envVars.NANO_SPOOL_INGEST_TOKEN = cfg.spool_ingest_token;
      envVars.NANO_INGEST_TOKEN = cfg.spool_ingest_token;
    }
    if (cfg.internal_control_token) {
      envVars.NANO_INTERNAL_CONTROL_TOKEN = cfg.internal_control_token;
    }
    if (cfg.initial_ingest_token_sha256) {
      envVars.NANO_INITIAL_INGEST_TOKEN_SHA256 = cfg.initial_ingest_token_sha256;
    }
    if (cfg.mssp_broker_jwks_url) {
      envVars.NANO_MSSP_BROKER_JWKS_URL = cfg.mssp_broker_jwks_url;
      if (cfg.mssp_broker_jwks_url.startsWith("http://")) {
        envVars.NANO_MSSP_ALLOW_INSECURE_DEV = "true";
      }
    }
    if (cfg.mssp_control_plane_url) {
      envVars.NANO_MSSP_CONTROL_PLANE_URL = cfg.mssp_control_plane_url;
    }
    if (cfg.dek_key_id) envVars.NANO_DEK_KEY_ID = cfg.dek_key_id;
    if (typeof cfg.retention_days === "number" && Number.isFinite(cfg.retention_days)) {
      envVars.NANO_RETENTION_DAYS = String(cfg.retention_days);
      envVars.NANO_OCSF_RETENTION_DAYS = String(cfg.retention_days);
    }
    if (typeof cfg.daily_gb_cap === "number" && Number.isFinite(cfg.daily_gb_cap)) {
      envVars.NANO_DAILY_GB_CAP = String(cfg.daily_gb_cap);
    }
    if (typeof cfg.eps_cap === "number" && Number.isFinite(cfg.eps_cap)) {
      envVars.NANO_EPS_CAP = String(cfg.eps_cap);
    }
    if (typeof cfg.bytes_per_sec_cap === "number" && Number.isFinite(cfg.bytes_per_sec_cap)) {
      envVars.NANO_BYTES_PER_SEC_CAP = String(cfg.bytes_per_sec_cap);
    }
    if (
      typeof cfg.ai_credits_per_month === "number" &&
      Number.isFinite(cfg.ai_credits_per_month)
    ) {
      envVars.NANO_AI_CREDITS_PER_MONTH = String(cfg.ai_credits_per_month);
    }
    if (typeof cfg.require_customer_mfa === "boolean") {
      envVars.NANO_ENCLAVE_REQUIRE_MFA = cfg.require_customer_mfa ? "true" : "false";
    }
    if (cfg.child_lease_jwt) {
      envVars.NANO_CHILD_LEASE_JWT = cfg.child_lease_jwt;
      envVars.NANO_CHILD_LEASE_FILE = "/tmp/nano-secrets/child-lease.jwt";
    }
    if (cfg.parent_license_json) {
      envVars.NANO_PARENT_LICENSE_JSON = cfg.parent_license_json;
      envVars.NANO_PARENT_LICENSE_FILE = "/tmp/nano-secrets/parent-license.c05.json";
    }
    if (cfg.edge_public_url && cfg.r2_bridge_token_plaintext) {
      envVars.NANO_R2_UPLOAD_BRIDGE_URL = `${cfg.edge_public_url.replace(/\/$/, "")}/internal/r2-upload/${cfg.enclave_id}`;
      envVars.NANO_R2_UPLOAD_BRIDGE_TOKEN = cfg.r2_bridge_token_plaintext;
    }
    return envVars;
  }

  private async isContainerRunning(): Promise<boolean> {
    try {
      const state = await this.getState();
      const running = state.status === "running" || state.status === "healthy";
      if (running) {
        this.runtimeState = "awake";
      } else if (this.runtimeState !== "shredded") {
        this.runtimeState = "sleeping";
      }
      return running;
    } catch {
      return this.runtimeState === "awake";
    }
  }

  private async ensureAwake(
    cfg: PersistedContainerConfig,
    forBackgroundWalFlush: boolean,
  ): Promise<number> {
    this.applySleepPolicyFields(cfg.sleep_policy, forBackgroundWalFlush);
    if (await this.isContainerRunning()) {
      this.lastActivityMs = Date.now();
      this.renewActivityTimeout();
      return 0;
    }
    if (this.wakePromise) {
      return this.wakePromise;
    }
    this.runtimeState = "waking";
    const startedAt = Date.now();
    const walPort = cfg.wal_flush_port ?? this.defaultPort;
    const waitPort = forBackgroundWalFlush ? walPort : this.defaultPort;
    this.wakePromise = (async () => {
      try {
        await this.startAndWaitForPorts(
          waitPort,
          { portReadyTimeoutMS: 60_000, waitInterval: 250 },
          {
            envVars: this.buildContainerEnvVars(cfg),
            enableInternet: true,
          },
        );
        const wakeMs = Math.max(1, Date.now() - startedAt);
        this.runtimeState = "awake";
        this.wakeCount += 1;
        this.lastWakeMs = wakeMs;
        this.lastActivityMs = Date.now();
        this.setMeta("wake_count", String(this.wakeCount));
        this.setMeta("last_wake_ms", String(wakeMs));
        this.applySleepPolicyFields(cfg.sleep_policy, forBackgroundWalFlush);
        this.renewActivityTimeout();
        return wakeMs;
      } catch (err) {
        this.runtimeState = "sleeping";
        throw err;
      } finally {
        this.wakePromise = null;
      }
    })();
    return this.wakePromise;
  }

  override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;

    // --- Internal control endpoints: MUST carry verified X-Nano-Do-Internal-Secret ---
    if (path === "/__internal" || path.startsWith("/__internal/")) {
      if (!(await verifyInternalDoSecret(request, this.env.CF_EDGE_DRIVER_TOKEN))) {
        return Response.json(
          { code: "forbidden", message: "direct access to container control endpoints is denied" },
          { status: 403 },
        );
      }

      if (request.method === "POST" && path === "/__internal/configure") {
        const body = (await request.json()) as Partial<PersistedContainerConfig> & {
          enclave_id: string;
          slug: string;
        };
        const existing = this.loadConfig();
        if (existing && existing.enclave_id !== body.enclave_id) {
          return Response.json({ error: "cross-enclave container bind denied" }, { status: 403 });
        }
        const planTier = body.plan_tier ?? existing?.plan_tier ?? "hobby";
        const sleepPolicy = normalizeSleepPolicy(
          body.sleep_policy ?? existing?.sleep_policy,
          planTier,
        );
        const instType: ContainerInstanceType = isValidContainerInstanceType(
          body.container_instance_type,
        )
          ? body.container_instance_type
          : existing?.container_instance_type ?? this.containerClassInstanceType;
        const merged: PersistedContainerConfig = {
          enclave_id: body.enclave_id,
          slug: body.slug,
          plan_tier: planTier,
          container_instance_type: instType,
          r2_bucket: body.r2_bucket ?? existing?.r2_bucket ?? "",
          r2_endpoint: body.r2_endpoint ?? existing?.r2_endpoint ?? "",
          r2_prefix: body.r2_prefix ?? existing?.r2_prefix ?? `enclaves/${body.enclave_id}`,
          r2_upload_mode: body.r2_upload_mode ?? existing?.r2_upload_mode ?? "direct",
          r2_access_key_id: body.r2_access_key_id ?? existing?.r2_access_key_id,
          r2_secret_access_key: body.r2_secret_access_key ?? existing?.r2_secret_access_key,
          r2_bridge_token_plaintext:
            body.r2_bridge_token_plaintext ?? existing?.r2_bridge_token_plaintext,
          pg_database_url: body.pg_database_url ?? existing?.pg_database_url,
          child_lease_jwt: body.child_lease_jwt ?? existing?.child_lease_jwt,
          parent_license_json: body.parent_license_json ?? existing?.parent_license_json,
          jwt_secret: body.jwt_secret ?? existing?.jwt_secret,
          encryption_key: body.encryption_key ?? existing?.encryption_key,
          setup_token: body.setup_token ?? existing?.setup_token,
          spool_ingest_token: body.spool_ingest_token ?? existing?.spool_ingest_token,
          internal_control_token: body.internal_control_token ?? existing?.internal_control_token,
          initial_ingest_token_sha256:
            body.initial_ingest_token_sha256 ?? existing?.initial_ingest_token_sha256,
          mssp_broker_jwks_url: body.mssp_broker_jwks_url ?? existing?.mssp_broker_jwks_url,
          mssp_control_plane_url: body.mssp_control_plane_url ?? existing?.mssp_control_plane_url,
          dek_key_id: body.dek_key_id ?? existing?.dek_key_id,
          retention_days: body.retention_days ?? existing?.retention_days,
          daily_gb_cap: body.daily_gb_cap ?? existing?.daily_gb_cap,
          eps_cap: body.eps_cap ?? existing?.eps_cap,
          bytes_per_sec_cap: body.bytes_per_sec_cap ?? existing?.bytes_per_sec_cap,
          ai_credits_per_month: body.ai_credits_per_month ?? existing?.ai_credits_per_month,
          require_customer_mfa: body.require_customer_mfa ?? existing?.require_customer_mfa,
          wal_flush_port: body.wal_flush_port ?? existing?.wal_flush_port,
          sleep_policy: sleepPolicy,
          edge_public_url: body.edge_public_url ?? existing?.edge_public_url,
        };
        this.setMeta("config_json", JSON.stringify(merged));
        this.applySleepPolicyFields(sleepPolicy, false);
        if (this.runtimeState === "shredded") {
          this.runtimeState = "sleeping";
        }
        return Response.json({ ok: true, status: await this.buildStatusSnapshot(merged) });
      }

      if (request.method === "GET" && path === "/__internal/export-config") {
        const cfg = this.loadConfig();
        if (!cfg || this.runtimeState === "shredded") {
          return Response.json({ error: "enclave container not configured" }, { status: 404 });
        }
        return Response.json(cfg);
      }

      if (request.method === "GET" && path === "/__internal/status") {
        const cfg = this.loadConfig();
        if (!cfg) {
          return Response.json({ error: "enclave container not configured" }, { status: 404 });
        }
        return Response.json(await this.buildStatusSnapshot(cfg));
      }

      if (request.method === "POST" && path === "/__internal/sleep") {
        try {
          await this.stop("SIGTERM");
        } catch {
          // Already stopped.
        }
        this.runtimeState = "sleeping";
        return Response.json({ ok: true, state: this.runtimeState });
      }

      if (request.method === "POST" && path === "/__internal/shred") {
        const existingCfg = this.loadConfig();
        let stopped = false;
        let destroyErr: string | null = null;
        try {
          const running = await this.isContainerRunning();
          if (running) {
            await this.destroy();
          }
          stopped = true;
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          // Treat explicit already-stopped runtime errors as stopped; fail closed on any other error!
          if (/not running|already stopped|stopped/i.test(msg)) {
            stopped = true;
          } else {
            destroyErr = msg;
            stopped = false;
          }
        }
        if (!stopped) {
          return Response.json(
            {
              shredded: false,
              container_stopped: false,
              error: destroyErr ?? "failed to destroy enclave container",
            },
            { status: 500 },
          );
        }
        this.ensureConfigTable();
        this.cfgSql.exec("DELETE FROM nano_enclave_container_cfg");
        if (typeof this.ctx.storage?.deleteAll === "function") {
          await this.ctx.storage.deleteAll();
          this.tableInitialized = false;
        }
        this.runtimeState = "shredded";
        if (!existingCfg) {
          return Response.json({
            shredded: true,
            container_stopped: true,
            was_unconfigured: true,
          });
        }
        return Response.json({ shredded: true, container_stopped: true });
      }

      if (request.method === "POST" && path === "/__internal/wal-flush") {
        const cfg = this.loadConfig();
        if (!cfg || this.runtimeState === "shredded") {
          return Response.json(
            { code: "enclave_not_found", message: "enclave container is not provisioned" },
            { status: 404 },
          );
        }
        const headerEnclaveId = request.headers.get("x-nano-enclave-id");
        if (headerEnclaveId !== cfg.enclave_id) {
          return Response.json({ code: "forbidden", message: "enclave_id mismatch" }, { status: 403 });
        }
        const wakeMs = await this.ensureAwake(cfg, true);
        const walPort = cfg.wal_flush_port ?? this.defaultPort;
        const bodyText = await request.text();
        const headers: Record<string, string> = {
          "content-type": "application/json",
          "x-nano-enclave-id": cfg.enclave_id,
          "x-nano-enclave-slug": cfg.slug,
        };
        if (cfg.internal_control_token) {
          headers["authorization"] = `Bearer ${cfg.internal_control_token}`;
        }
        // Apply short post-flush grace window BEFORE containerFetch() because containerFetch
        // internally invokes renewActivityTimeout() using `this.sleepAfter`.
        this.applySleepPolicyFields(cfg.sleep_policy, true);
        const resp = await this.containerFetch(
          new Request(`http://container:${walPort}/internal/wal/ingest-batch`, {
            method: "POST",
            headers,
            body: bodyText,
          }),
          walPort,
        );
        this.lastActivityMs = Date.now();
        this.applySleepPolicyFields(cfg.sleep_policy, true);
        this.renewActivityTimeout();
        const outHeaders = new Headers(resp.headers);
        outHeaders.set("x-nano-wake-ms", String(wakeMs));
        return new Response(resp.body, { status: resp.status, headers: outHeaders });
      }

      return Response.json({ code: "not_found", message: "unknown internal route" }, { status: 404 });
    }

    const cfg = this.loadConfig();
    if (!cfg || this.runtimeState === "shredded") {
      return Response.json(
        { code: "enclave_not_found", message: "enclave container is not provisioned" },
        { status: 404 },
      );
    }

    // --- Public /t/<slug>/* or authenticated Control Plane RPC proxy ---
    const isControlPlaneRpc = path.startsWith("/api/internal/mssp/");
    const isSyncWake =
      url.searchParams.get("wake") === "1" ||
      url.searchParams.get("wait") === "1" ||
      request.headers.get("x-nano-wait-for-wake") === "true" ||
      isControlPlaneRpc;

    const alreadyRunning = await this.isContainerRunning();
    if (!alreadyRunning && !isSyncWake) {
      // Trigger non-blocking container boot and serve smooth "Waking your enclave..." UX.
      this.ctx.waitUntil(this.ensureAwake(cfg, false).catch(() => {}));
      const accept = request.headers.get("accept") ?? "";
      if (request.method === "GET" && accept.includes("text/html")) {
        return new Response(renderWakingEnclaveHtml(cfg.slug, 2), {
          status: 503,
          headers: {
            "content-type": "text/html; charset=utf-8",
            "cache-control": "no-store",
            "retry-after": "2",
            "x-nano-enclave-state": "waking",
          },
        });
      }
      return Response.json(
        {
          code: "enclave_waking",
          message: `Enclave '${cfg.slug}' is waking from scale-to-zero; retry shortly`,
          enclave_slug: cfg.slug,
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

    // Interactive console activity restores full configured `sleep_after_secs`.
    const now = Date.now();
    if (!isControlPlaneRpc) {
      this.lastConsoleActivityMs = now;
      this.setMeta("last_console_activity_ms", String(now));
    }
    const wakeMs = await this.ensureAwake(cfg, false);
    const forwardUrl = new URL(request.url);
    forwardUrl.protocol = "http:";
    forwardUrl.hostname = "container";
    forwardUrl.port = String(this.defaultPort);
    const proxiedReq = new Request(forwardUrl.toString(), request);
    const resp = await this.containerFetch(proxiedReq, this.defaultPort);
    this.lastActivityMs = Date.now();
    this.applySleepPolicyFields(cfg.sleep_policy, false);
    this.renewActivityTimeout();
    const outHeaders = new Headers(resp.headers);
    outHeaders.set("x-nano-enclave-state", "awake");
    if (wakeMs > 0) {
      outHeaders.set("x-nano-wake-ms", String(wakeMs));
    }
    return new Response(resp.body, { status: resp.status, headers: outHeaders });
  }

  private async buildStatusSnapshot(
    cfg: PersistedContainerConfig,
  ): Promise<ContainerStatusSnapshot> {
    await this.isContainerRunning();
    return {
      configured: true,
      enclave_id: cfg.enclave_id,
      slug: cfg.slug,
      instance_type: cfg.container_instance_type ?? this.containerClassInstanceType,
      state: this.runtimeState,
      keep_alive: cfg.sleep_policy.keep_alive,
      sleep_after_secs: cfg.sleep_policy.sleep_after_secs,
      wake_count: this.wakeCount,
      last_wake_ms: this.lastWakeMs,
      last_activity_ms: this.lastActivityMs,
      last_console_activity_ms: this.lastConsoleActivityMs,
      r2_bucket: cfg.r2_bucket,
      r2_upload_mode: cfg.r2_upload_mode,
    };
  }
}

/** Per-tier sized Cloudflare Container Durable Object classes (`wrangler.jsonc`). */
export class EnclaveContainerStd1DO extends EnclaveContainerDO {
  protected override readonly containerClassInstanceType: ContainerInstanceType = "standard-1";
}

export class EnclaveContainerStd2DO extends EnclaveContainerDO {
  protected override readonly containerClassInstanceType: ContainerInstanceType = "standard-2";
}

export class EnclaveContainerStd3DO extends EnclaveContainerDO {
  protected override readonly containerClassInstanceType: ContainerInstanceType = "standard-3";
}

export class EnclaveContainerStd4DO extends EnclaveContainerDO {
  protected override readonly containerClassInstanceType: ContainerInstanceType = "standard-4";
}

import { Container } from "@cloudflare/containers";
import {
  INTERNAL_DO_SECRET_HEADER,
  constantTimeEqual,
  isValidContainerInstanceType,
  normalizeSleepPolicy,
  sha256Hex,
  verifyInternalDoSecret,
} from "./auth.js";
import { getRegionalDoStub } from "./do-placement.js";
import { resolveHostedSentryEnv } from "./sentry.js";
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
 * First-signup warm window (8 hours): brand-new enclaves stay live for 8 hours after
 * provisioning so onboarding, log source setup, and initial queries never hit a cold wake.
 * After 8 hours, normal tier scale-to-zero (`sleep_after_secs`) resumes automatically.
 */
export const FIRST_SIGNUP_KEEP_ALIVE_SECS = 8 * 60 * 60;
/** Extended port-readiness timeout (5 minutes) for first-boot Postgres schema migrations. */
export const FIRST_BOOT_PORT_READY_TIMEOUT_MS = 300_000;
/** Standard port-readiness timeout (60 seconds) for subsequent scale-to-zero wakes. */
export const WARM_PORT_READY_TIMEOUT_MS = 60_000;
/** Minimum interval between steady-state awake lease refreshes sent to EnclaveWalDO. */
const WAL_AWAKE_NOTIFY_THROTTLE_MS = 30_000;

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
  private firstBootReady = false;
  private initialKeepAliveUntilMs: number | null = null;
  private lastWakeMs: number | null = null;
  private lastActivityMs: number | null = null;
  private lastConsoleActivityMs: number | null = null;
  private lastWalAwakeNotifyMs = 0;
  private runtimeState: "sleeping" | "waking" | "awake" | "shredded" = "sleeping";
  private wakePromise: Promise<number> | null = null;

  constructor(ctx: DurableObjectState<{}>, env: CloudflareWorkerEnv) {
    super(ctx, env);
    this.cfgSql = ctx.storage.sql;
    this.ensureConfigTable();
    this.wakeCount = Number(this.getMeta("wake_count") ?? "0") || 0;
    const rawFirstBootReady = this.getMeta("first_boot_ready");
    this.firstBootReady =
      rawFirstBootReady === "1" || (rawFirstBootReady === null && this.wakeCount > 0);
    const rawInitialUntil = this.getMeta("initial_keep_alive_until_ms");
    this.initialKeepAliveUntilMs = rawInitialUntil ? Number(rawInitialUntil) || null : null;
    const lastWake = this.getMeta("last_wake_ms");
    this.lastWakeMs = lastWake ? Number(lastWake) : null;
    const lastConsole = this.getMeta("last_console_activity_ms");
    this.lastConsoleActivityMs = lastConsole ? Number(lastConsole) : null;
    const cfg = this.loadConfig();
    if (cfg) {
      this.applySleepPolicyFields(cfg.sleep_policy, false);
    }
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

  private isInInitialKeepAliveGrace(nowMs = Date.now()): boolean {
    return this.initialKeepAliveUntilMs !== null && nowMs < this.initialKeepAliveUntilMs;
  }

  private computeWalAwakeUntilMs(policy: EnclaveSleepPolicy, nowMs = Date.now()): number {
    if (policy.keep_alive || !policy.scale_to_zero) {
      return nowMs + 10 * 60 * 1000;
    }
    if (this.isInInitialKeepAliveGrace(nowMs) && this.initialKeepAliveUntilMs !== null) {
      return this.initialKeepAliveUntilMs;
    }
    return nowMs + Math.max(30, policy.sleep_after_secs) * 1000;
  }

  /**
   * Notifies this enclave's `EnclaveWalDO` whether the container is currently awake for
   * interactive console use / post-signup warm window so incoming logs fast-flush every 5s
   * while awake and revert to the tier's sleep-friendly batching cadence while asleep.
   */
  private notifyWalContainerState(
    cfg: PersistedContainerConfig | null,
    awake: boolean,
    flushPending: boolean,
    force = false,
  ): void {
    if (!cfg || !this.env.ENCLAVE_WAL) return;
    const now = Date.now();
    if (awake && !flushPending && !force && now - this.lastWalAwakeNotifyMs < WAL_AWAKE_NOTIFY_THROTTLE_MS) {
      return;
    }
    this.lastWalAwakeNotifyMs = awake ? now : 0;
    const awakeUntilMs = awake ? this.computeWalAwakeUntilMs(cfg.sleep_policy, now) : 0;
    const internalSecret = this.env.CF_EDGE_DRIVER_TOKEN?.trim() ?? "";
    const stub = getRegionalDoStub(this.env.ENCLAVE_WAL, `wal:${cfg.enclave_id}`, this.env);
    this.ctx.waitUntil(
      stub
        .fetch("https://wal.internal/__internal/container-state", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-nano-enclave-id": cfg.enclave_id,
            [INTERNAL_DO_SECRET_HEADER]: internalSecret,
          },
          body: JSON.stringify({
            enclave_id: cfg.enclave_id,
            awake,
            awake_until_ms: awakeUntilMs,
            flush_pending: flushPending,
          }),
        })
        .catch(() => {}),
    );
  }

  private applySleepPolicyFields(policy: EnclaveSleepPolicy, forBackgroundWalFlush: boolean): void {
    if (policy.keep_alive || !policy.scale_to_zero || this.isInInitialKeepAliveGrace()) {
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
      this.notifyWalContainerState(this.loadConfig(), false, false, true);
    }
  }

  override async onActivityExpired(): Promise<void> {
    const cfg = this.loadConfig();
    if (
      cfg &&
      (cfg.sleep_policy.keep_alive || !cfg.sleep_policy.scale_to_zero || this.isInInitialKeepAliveGrace())
    ) {
      this.renewActivityTimeout();
      this.notifyWalContainerState(cfg, true, false, true);
      return;
    }
    await this.stop("SIGTERM");
    this.runtimeState = "sleeping";
    this.notifyWalContainerState(cfg, false, false, true);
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
      PG_MAX_CONNECTIONS: "8",
      PG_MIN_CONNECTIONS: "0",
      DATABASE_MAX_CONNECTIONS: "8",
      PG_IDLE_TIMEOUT: "60",
      DATABASE_IDLE_TIMEOUT: "60",
      NANO_CATALOG_MAX_CONNECTIONS: "2",
      NANO_SHARED_STATE_MAX_CONNECTIONS: "1",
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
    const rawEdgePublicUrl = cfg.edge_public_url?.trim() || this.env.EDGE_PUBLIC_URL?.trim() || "";
    if (rawEdgePublicUrl) {
      const trimmedEdge = rawEdgePublicUrl.replace(/\/+$/, "");
      try {
        const edgeUrl = new URL(trimmedEdge);
        const edgeOrigin = `${edgeUrl.protocol}//${edgeUrl.host}`;
        envVars.BASE_URL = `${edgeOrigin}/t/${cfg.slug}`;
        envVars.NANO_INGEST_PUBLIC_BASE_URL = `${edgeUrl.protocol}//${cfg.slug}.${edgeUrl.host}`;
        envVars.NANO_INGEST_HEC_SCHEME = edgeUrl.protocol === "http:" ? "http" : "https";
        envVars.NANO_INGEST_HEC_PORT = edgeUrl.protocol === "http:" ? "80" : "443";
        envVars.NANO_HOSTED_INGEST_MODE = "https_edge";
        envVars.NANO_EDGE_TOKEN_SYNC_URL = `${edgeOrigin}/internal/enclave-sync/${cfg.enclave_id}/ingest-tokens`;
      } catch {
        // Ignore malformed edge_public_url override.
      }
      if (cfg.r2_bridge_token_plaintext) {
        envVars.NANO_R2_UPLOAD_BRIDGE_URL = `${trimmedEdge}/internal/r2-upload/${cfg.enclave_id}`;
        envVars.NANO_R2_UPLOAD_BRIDGE_TOKEN = cfg.r2_bridge_token_plaintext;
      }
    }
    const cellId = this.env.CELL_ID?.trim() || "";
    if (cellId) {
      envVars.NANO_CELL_ID = cellId;
    }
    const sentryEnv = resolveHostedSentryEnv(this.env);
    if (sentryEnv) {
      envVars.SENTRY_DSN = sentryEnv.dsn;
      envVars.SENTRY_ENVIRONMENT = sentryEnv.environment;
      if (sentryEnv.release) {
        envVars.SENTRY_RELEASE = sentryEnv.release;
      }
    }
    return envVars;
  }

  private async isContainerRunning(): Promise<boolean> {
    // Check Cloudflare's live runtime container handle first: `@cloudflare/containers`'s
    // `getState()` reads a persisted KV status that can lag behind `ctx.container.running`
    // after `stop("SIGTERM")` or platform eviction, which otherwise deadlocks wake recovery.
    const runtimeContainer = (this.ctx as unknown as { container?: { running?: boolean } }).container;
    if (runtimeContainer && runtimeContainer.running === false) {
      if (this.runtimeState !== "shredded") {
        this.runtimeState = "sleeping";
      }
      return false;
    }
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

  private async computeEnvVarsHash(envVars: Record<string, string>): Promise<string> {
    const canonical = JSON.stringify(
      Object.keys(envVars)
        .sort()
        .map((k) => [k, envVars[k]]),
    );
    return sha256Hex(canonical);
  }

  private async isRunningEnvStale(cfg: PersistedContainerConfig): Promise<boolean> {
    const applied = this.getMeta("last_applied_env_hash");
    const desired = await this.computeEnvVarsHash(this.buildContainerEnvVars(cfg));
    return applied !== desired;
  }

  private async waitForContainerStopped(timeoutMs = 15_000): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      try {
        const state = await this.getState();
        if (
          state.status !== "running" &&
          state.status !== "healthy" &&
          state.status !== "stopping"
        ) {
          return;
        }
      } catch {
        return;
      }
      await new Promise((resolve) => setTimeout(resolve, 250));
    }
    // Graceful SIGTERM did not finish within budget; force-destroy so the next
    // startAndWaitForPorts cannot race against the dying container's open port.
    try {
      await this.destroy();
    } catch {
      // Container may already have exited right before destroy().
    }
    const destroyDeadline = Date.now() + 3_000;
    while (Date.now() < destroyDeadline) {
      try {
        const state = await this.getState();
        if (state.status !== "running" && state.status !== "healthy") {
          return;
        }
      } catch {
        return;
      }
      await new Promise((resolve) => setTimeout(resolve, 200));
    }
  }

  private async ensureAwake(
    cfg: PersistedContainerConfig,
    forBackgroundWalFlush: boolean,
  ): Promise<number> {
    this.applySleepPolicyFields(cfg.sleep_policy, forBackgroundWalFlush);
    const desiredEnvVars = this.buildContainerEnvVars(cfg);
    const desiredEnvHash = await this.computeEnvVarsHash(desiredEnvVars);
    const alreadyRunning = await this.isContainerRunning();
    const appliedEnvHash = this.getMeta("last_applied_env_hash");
    if (alreadyRunning && appliedEnvHash === desiredEnvHash) {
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
    const portReadyTimeoutMS = this.firstBootReady
      ? WARM_PORT_READY_TIMEOUT_MS
      : FIRST_BOOT_PORT_READY_TIMEOUT_MS;
    this.wakePromise = (async () => {
      try {
        if (alreadyRunning) {
          // Worker rollout or /__internal/configure changed container env vars (e.g. public
          // ingest URL, edge token sync mirror, or PG pool sizing) while the VM was already
          // awake — stop cleanly AND wait for the VM to actually exit before starting the
          // replacement, otherwise `startAndWaitForPorts` probes the dying container's open
          // port in ~25ms right before nginx exits, leaving port 8080 dead.
          try {
            await this.stop("SIGTERM");
          } catch {
            // Container may have already stopped during rollout; proceed to verify stopped.
          }
          await this.waitForContainerStopped();
        }
        await this.startAndWaitForPorts(
          waitPort,
          { portReadyTimeoutMS, waitInterval: 250 },
          {
            envVars: desiredEnvVars,
            enableInternet: true,
          },
        );
        const wakeMs = Math.max(1, Date.now() - startedAt);
        this.runtimeState = "awake";
        this.wakeCount += 1;
        this.firstBootReady = true;
        this.lastWakeMs = wakeMs;
        this.lastActivityMs = Date.now();
        this.setMeta("wake_count", String(this.wakeCount));
        this.setMeta("first_boot_ready", "1");
        this.setMeta("last_wake_ms", String(wakeMs));
        this.setMeta("last_applied_env_hash", desiredEnvHash);
        this.applySleepPolicyFields(cfg.sleep_policy, forBackgroundWalFlush);
        this.renewActivityTimeout();
        if (!forBackgroundWalFlush) {
          // Container just woke for interactive console use or first-signup warm window:
          // immediately drain any WAL batches queued while asleep and enable 5s fast-flush.
          this.notifyWalContainerState(cfg, true, true, true);
        }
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
          initial_keep_alive_secs?: number;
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
        if (!existing) {
          this.firstBootReady = false;
          this.setMeta("first_boot_ready", "0");
          const graceSecs =
            typeof body.initial_keep_alive_secs === "number" &&
            Number.isFinite(body.initial_keep_alive_secs)
              ? Math.max(0, Math.floor(body.initial_keep_alive_secs))
              : FIRST_SIGNUP_KEEP_ALIVE_SECS;
          this.initialKeepAliveUntilMs = graceSecs > 0 ? Date.now() + graceSecs * 1000 : null;
          if (this.initialKeepAliveUntilMs !== null) {
            this.setMeta("initial_keep_alive_until_ms", String(this.initialKeepAliveUntilMs));
          }
        } else if (
          typeof body.initial_keep_alive_secs === "number" &&
          Number.isFinite(body.initial_keep_alive_secs)
        ) {
          const graceSecs = Math.max(0, Math.floor(body.initial_keep_alive_secs));
          this.initialKeepAliveUntilMs = graceSecs > 0 ? Date.now() + graceSecs * 1000 : null;
          this.setMeta(
            "initial_keep_alive_until_ms",
            this.initialKeepAliveUntilMs !== null ? String(this.initialKeepAliveUntilMs) : "",
          );
        }
        this.applySleepPolicyFields(sleepPolicy, false);
        if (this.runtimeState === "shredded") {
          this.runtimeState = "sleeping";
        }
        return Response.json({ ok: true, status: await this.buildStatusSnapshot(merged) });
      }

      if (request.method === "POST" && path === "/__internal/warm") {
        const cfg = this.loadConfig();
        if (!cfg || this.runtimeState === "shredded") {
          return Response.json({ error: "enclave container not configured" }, { status: 404 });
        }
        const alreadyRunning = await this.isContainerRunning();
        const envStale = alreadyRunning && (await this.isRunningEnvStale(cfg));
        if (!alreadyRunning || envStale) {
          this.ctx.waitUntil(this.ensureAwake(cfg, false).catch(() => {}));
        } else {
          this.notifyWalContainerState(cfg, true, true, true);
        }
        return Response.json({
          warming: true,
          env_refresh: envStale,
          status: await this.buildStatusSnapshot(cfg),
        });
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

      if (request.method === "POST" && path === "/__internal/verify-sync-token") {
        const cfg = this.loadConfig();
        if (!cfg || this.runtimeState === "shredded" || !cfg.internal_control_token) {
          return Response.json({ valid: false }, { status: 403 });
        }
        const body = (await request.json().catch(() => null)) as {
          enclave_id?: string;
          token?: string;
        } | null;
        if (!body || body.enclave_id !== cfg.enclave_id || typeof body.token !== "string" || !body.token.trim()) {
          return Response.json({ valid: false }, { status: 403 });
        }
        const [a, b] = await Promise.all([
          sha256Hex(body.token.trim()),
          sha256Hex(cfg.internal_control_token.trim()),
        ]);
        const valid = constantTimeEqual(a, b);
        return Response.json({ valid }, { status: valid ? 200 : 403 });
      }

      if (request.method === "POST" && path === "/__internal/sleep") {
        try {
          await this.stop("SIGTERM");
        } catch {
          // Already stopped.
        }
        this.runtimeState = "sleeping";
        this.notifyWalContainerState(this.loadConfig(), false, false, true);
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
    const envStale = alreadyRunning && (await this.isRunningEnvStale(cfg));
    if ((!alreadyRunning || envStale) && !isSyncWake) {
      if (request.headers.get("x-nano-no-wake") === "true") {
        return Response.json(
          {
            code: "enclave_sleeping",
            message: `Enclave '${cfg.slug}' is sleeping; refusing wake for non-waking request`,
          },
          { status: 503, headers: { "cache-control": "no-store", "x-nano-enclave-state": "sleeping" } },
        );
      }
      // Trigger non-blocking container boot and serve smooth "Waking your enclave..." UX.
      this.ctx.waitUntil(this.ensureAwake(cfg, false).catch(() => {}));
      const accept = request.headers.get("accept") ?? "";
      if (request.method === "GET" && accept.includes("text/html")) {
        return new Response(renderWakingEnclaveHtml(cfg.slug, 2, !this.firstBootReady), {
          status: 503,
          headers: {
            "content-type": "text/html; charset=utf-8",
            "cache-control": "no-store",
            "retry-after": "2",
            "x-nano-enclave-state": this.firstBootReady ? "waking" : "initializing",
          },
        });
      }
      return Response.json(
        {
          code: this.firstBootReady ? "enclave_waking" : "enclave_initializing",
          message: this.firstBootReady
            ? `Enclave '${cfg.slug}' is waking from scale-to-zero; retry shortly`
            : `Enclave '${cfg.slug}' is completing first-time initialization; retry shortly`,
          enclave_slug: cfg.slug,
          retry_after_secs: 2,
        },
        {
          status: 503,
          headers: {
            "cache-control": "no-store",
            "retry-after": "2",
            "x-nano-enclave-state": this.firstBootReady ? "waking" : "initializing",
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
    try {
      const wakeMs = await this.ensureAwake(cfg, false);
      const forwardUrl = new URL(request.url);
      forwardUrl.protocol = "http:";
      forwardUrl.hostname = "container";
      forwardUrl.port = String(this.defaultPort);
      const proxiedReq = new Request(forwardUrl.toString(), request);
      const resp = await this.containerFetch(proxiedReq, this.defaultPort);
      // During a Cloudflare Containers rolling image swap or scale-to-zero race, the runtime
      // can tear down the VM right between `getState()` and `containerFetch()`, returning a
      // plain-text 500 `"The container is not running..."` or `"The container is not listening..."`.
      // Convert that into a clean waking 503 instead of surfacing a raw 500.
      if (
        resp.status === 500 &&
        !resp.headers.has("x-request-id") &&
        (resp.headers.get("content-type") ?? "").startsWith("text/plain")
      ) {
        const bodyText = await resp.clone().text().catch(() => "");
        if (/not running|consider calling start|not listening/i.test(bodyText)) {
          this.runtimeState = "sleeping";
          if (isControlPlaneRpc) {
            return Response.json(
              {
                code: "enclave_waking",
                message: bodyText || `Enclave '${cfg.slug}' container is restarting or stopped`,
                enclave_slug: cfg.slug,
              },
              {
                status: 503,
                headers: {
                  "cache-control": "no-store",
                  "x-nano-enclave-state": "waking",
                },
              },
            );
          }
          throw new Error(bodyText || "container not running during rollout");
        }
      }
      this.lastActivityMs = Date.now();
      this.applySleepPolicyFields(cfg.sleep_policy, false);
      this.renewActivityTimeout();
      if (!isControlPlaneRpc) {
        const firstSyncAfterRestart = this.lastWalAwakeNotifyMs === 0;
        this.notifyWalContainerState(cfg, true, wakeMs > 0 || firstSyncAfterRestart, firstSyncAfterRestart);
      }
      const outHeaders = new Headers(resp.headers);
      outHeaders.set("x-nano-enclave-state", "awake");
      if (wakeMs > 0) {
        outHeaders.set("x-nano-wake-ms", String(wakeMs));
      }
      return new Response(resp.body, { status: resp.status, headers: outHeaders });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (!isControlPlaneRpc && /not listening|not running|consider calling start|failed to start container|port .* ready/i.test(msg)) {
        const accept = request.headers.get("accept") ?? "";
        if (!this.wakePromise) {
          const bgWake = this.ensureAwake(cfg, false).catch(() => {});
          this.ctx.waitUntil(bgWake);
        }
        if (request.method === "GET" && accept.includes("text/html")) {
          return new Response(renderWakingEnclaveHtml(cfg.slug, 4, !this.firstBootReady), {
            status: 503,
            headers: {
              "content-type": "text/html; charset=utf-8",
              "cache-control": "no-store",
              "retry-after": "4",
              "x-nano-enclave-state": this.firstBootReady ? "waking" : "initializing",
            },
          });
        }
        return Response.json(
          {
            code: this.firstBootReady ? "enclave_waking" : "enclave_initializing",
            message: `Enclave '${cfg.slug}' is initializing; retry shortly`,
            enclave_slug: cfg.slug,
            retry_after_secs: 4,
          },
          {
            status: 503,
            headers: {
              "cache-control": "no-store",
              "retry-after": "4",
              "x-nano-enclave-state": this.firstBootReady ? "waking" : "initializing",
            },
          },
        );
      }
      throw err;
    }
  }

  private async buildStatusSnapshot(
    cfg: PersistedContainerConfig,
  ): Promise<ContainerStatusSnapshot> {
    const running = await this.isContainerRunning();
    const rawFirstBootReady = this.getMeta("first_boot_ready");
    const ready =
      this.firstBootReady ||
      (rawFirstBootReady === null && (running || this.wakeCount > 0));
    if (ready && !this.firstBootReady) {
      this.firstBootReady = true;
      this.setMeta("first_boot_ready", "1");
    }
    return {
      configured: true,
      enclave_id: cfg.enclave_id,
      slug: cfg.slug,
      instance_type: cfg.container_instance_type ?? this.containerClassInstanceType,
      state: this.runtimeState,
      keep_alive: cfg.sleep_policy.keep_alive || this.isInInitialKeepAliveGrace(),
      sleep_after_secs: cfg.sleep_policy.sleep_after_secs,
      wake_count: this.wakeCount,
      first_boot_ready: ready,
      initial_keep_alive_until_ms: this.initialKeepAliveUntilMs,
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

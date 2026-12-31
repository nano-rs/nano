import { Container } from "@cloudflare/containers";
import {
  CLIENT_IP_HEADER,
  CLIENT_IP_PROOF_HEADER,
  INTERNAL_DO_SECRET_HEADER,
  clientIpProof,
  constantTimeEqual,
  isValidContainerInstanceType,
  normalizeSleepPolicy,
  sha256Hex,
  verifyInternalDoSecret,
} from "./auth.js";
import { getRegionalDoStub } from "./do-placement.js";
import {
  HOSTED_INCLUDED_AI_RATE_LIMIT_WINDOW_MS,
  MAX_INCLUDED_AI_DAILY_LIMIT,
  resolveBehaviorTriageDailyCap,
  resolveHostedIncludedAiConfig,
  resolveHostedIncludedAiDailyLimit,
} from "./hosted-ai.js";
import {
  REPORT_EMAIL_RATE_LIMIT_MAX,
  REPORT_EMAIL_RATE_LIMIT_WINDOW_MS,
  resolveHostedReportEmailConfig,
} from "./report-email.js";
import { resolveHostedSentryEnv } from "./sentry.js";
import type {
  CloudflareWorkerEnv,
  ContainerInstanceType,
  ContainerStatusSnapshot,
  EnclaveSleepPolicy,
  PersistedContainerConfig,
  WatchdogProbeResult,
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
/** Minimum interval between persisting interactive console activity timestamps to SQLite. */
export const CONSOLE_ACTIVITY_PERSIST_THROTTLE_MS = 30_000;
/** Watchdog `/health` probe timeout for already-running containers. */
export const WATCHDOG_HEALTH_TIMEOUT_MS = 5_000;
/** Minimum cooldown between automatic self-heal container recycles (15 minutes). */
export const SELF_HEAL_COOLDOWN_MS = 15 * 60 * 1000;
/** Rolling window for maximum automatic self-heal recycles (1 hour). */
export const SELF_HEAL_WINDOW_MS = 60 * 60 * 1000;
/** Maximum automatic self-heal recycles per enclave per hour before escalating. */
export const SELF_HEAL_MAX_PER_HOUR = 3;
/** Default per-enclave hosted outbound SSRF-guarded egress cap (requests/min). */
export const DEFAULT_HOSTED_OUTBOUND_EGRESS_RPM = 240;
/** Default per-enclave hosted outbound egress burst capacity. */
export const DEFAULT_HOSTED_OUTBOUND_EGRESS_BURST = 60;
/** Default per-enclave hosted SOAR concurrent vendor exchanges cap. */
export const DEFAULT_HOSTED_SOAR_MAX_CONCURRENT_EXCHANGES = 8;

function clampIntEnv(
  raw: string | undefined,
  fallback: number,
  min: number,
  max: number,
): number {
  const n = Number(raw?.trim());
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.floor(n)));
}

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
  private lastConsoleActivityPersistedMs: number | null = null;
  private lastWalAwakeNotifyMs = 0;
  private configVersion = 0;
  private cachedConfig: PersistedContainerConfig | null | undefined = undefined;
  private cachedDesiredEnv: { envVars: Record<string, string>; hash: string } | null = null;
  private cachedAppliedEnvHash: string | null | undefined = undefined;
  private runtimeState: "sleeping" | "waking" | "awake" | "shredded" = "sleeping";
  private shredding = false;
  private wakePromise: Promise<number> | null = null;
  private watchdogPromise: Promise<WatchdogProbeResult> | null = null;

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
    const parsedLastConsole = lastConsole ? Number(lastConsole) : NaN;
    this.lastConsoleActivityMs = Number.isFinite(parsedLastConsole) ? parsedLastConsole : null;
    this.lastConsoleActivityPersistedMs = this.lastConsoleActivityMs;
    this.cachedAppliedEnvHash = this.getMeta("last_applied_env_hash");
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
    if (this.cachedConfig !== undefined) {
      return this.cachedConfig;
    }
    const raw = this.getMeta("config_json");
    if (!raw) {
      this.cachedConfig = null;
      return null;
    }
    try {
      this.cachedConfig = JSON.parse(raw) as PersistedContainerConfig;
      return this.cachedConfig;
    } catch {
      this.cachedConfig = null;
      return null;
    }
  }

  private setConfig(cfg: PersistedContainerConfig): void {
    this.setMeta("config_json", JSON.stringify(cfg));
    this.configVersion += 1;
    this.cachedConfig = cfg;
    this.cachedDesiredEnv = null;
  }

  private getAppliedEnvHash(): string | null {
    if (this.cachedAppliedEnvHash === undefined) {
      this.cachedAppliedEnvHash = this.getMeta("last_applied_env_hash");
    }
    return this.cachedAppliedEnvHash;
  }

  private setAppliedEnvHash(hash: string): void {
    this.setMeta("last_applied_env_hash", hash);
    this.cachedAppliedEnvHash = hash;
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

  private isShredded(): boolean {
    return this.shredding || this.runtimeState === "shredded";
  }

  override async onStart(): Promise<void> {
    if (this.isShredded()) {
      await this.destroy().catch(() => {});
      return;
    }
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

  /** Known to this object and its container only. The container's nginx compares it. */
  private containerIpProofToken(): string {
    let token = this.getMeta("client_ip_proof_token");
    if (!token) {
      token = Array.from(crypto.getRandomValues(new Uint8Array(32)), (b) =>
        b.toString(16).padStart(2, "0"),
      ).join("");
      this.setMeta("client_ip_proof_token", token);
    }
    return token;
  }

  /**
   * Tells the container whether the client address is one the Worker measured. Without that (a
   * request from an older Worker) the container ignores the address and does what it did before.
   */
  private async vouchForClientIp(request: Request, enclaveId: string): Promise<void> {
    const got = request.headers.get(CLIENT_IP_PROOF_HEADER) ?? "";
    const clientIp = request.headers.get(CLIENT_IP_HEADER) ?? "";
    const want = await clientIpProof(this.env.CF_EDGE_DRIVER_TOKEN, enclaveId, clientIp);
    if (want && constantTimeEqual(got, want)) {
      request.headers.set(CLIENT_IP_PROOF_HEADER, this.containerIpProofToken());
    } else {
      request.headers.delete(CLIENT_IP_PROOF_HEADER);
      request.headers.delete(CLIENT_IP_HEADER);
    }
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
      PG_MIN_CONNECTIONS: "1",
      DATABASE_MAX_CONNECTIONS: "8",
      DATABASE_MIN_CONNECTIONS: "1",
      PG_IDLE_TIMEOUT: "45",
      DATABASE_IDLE_TIMEOUT: "45",
      PG_TEST_BEFORE_ACQUIRE: "false",
      DATABASE_TEST_BEFORE_ACQUIRE: "false",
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
    if (cfg.encryption_key) {
      envVars.NANOSIEM_ENCRYPTION_KEY = cfg.encryption_key;
      // Split-key defense on Cloudflare R2: derive a per-enclave 256-bit SSE-C key inside
      // nano-spool via HKDF-SHA256(NANOSIEM_ENCRYPTION_KEY, enclave_id) so a leaked R2 bucket
      // token alone cannot decrypt any newly written .seg object, while keeping pre-upgrade
      // unencrypted legacy segments readable during rollout.
      if (cfg.r2_bucket && cfg.r2_upload_mode === "direct") {
        envVars.NANO_COLD_TIER_SSE_C_MODE = "enclave_hkdf";
        envVars.NANO_COLD_TIER_SSE_C_ALLOW_LEGACY_UNENCRYPTED_READS = "true";
      }
    }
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
    if (cfg.ip_allowlist_disabled) envVars.NANO_IP_ALLOWLIST_DISABLED = "true";
    envVars.NANO_CLIENT_IP_PROOF_TOKEN = this.containerIpProofToken();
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
      let validEdgeOrigin: string | null = null;
      try {
        const edgeUrl = new URL(trimmedEdge);
        if (edgeUrl.protocol === "https:" || edgeUrl.protocol === "http:") {
          validEdgeOrigin = `${edgeUrl.protocol}//${edgeUrl.host}`;
          envVars.BASE_URL = `${validEdgeOrigin}/t/${cfg.slug}`;
          envVars.NANO_INGEST_PUBLIC_BASE_URL = `${edgeUrl.protocol}//${cfg.slug}.${edgeUrl.host}`;
          envVars.NANO_INGEST_HEC_SCHEME = edgeUrl.protocol === "http:" ? "http" : "https";
          envVars.NANO_INGEST_HEC_PORT = edgeUrl.protocol === "http:" ? "80" : "443";
          envVars.NANO_HOSTED_INGEST_MODE = "https_edge";
          envVars.NANO_EDGE_TOKEN_SYNC_URL = `${validEdgeOrigin}/internal/enclave-sync/${cfg.enclave_id}/ingest-tokens`;
        }
      } catch {
        // Ignore malformed edge_public_url override.
      }
      if (cfg.r2_bridge_token_plaintext) {
        envVars.NANO_R2_UPLOAD_BRIDGE_URL = `${trimmedEdge}/internal/r2-upload/${cfg.enclave_id}`;
        envVars.NANO_R2_UPLOAD_BRIDGE_TOKEN = cfg.r2_bridge_token_plaintext;
        // Zero-trust hosted scheduled report email: pass ONLY the Worker relay URL + per-enclave
        // bridge token into the container — Cloudflare Email credentials NEVER enter containers.
        if (validEdgeOrigin && resolveHostedReportEmailConfig(this.env)) {
          envVars.NANO_HOSTED_REPORT_EMAIL_URL = `${validEdgeOrigin}/internal/enclave-email/report-ready`;
          envVars.NANO_HOSTED_REPORT_EMAIL_TOKEN = cfg.r2_bridge_token_plaintext;
        }
        // Zero-trust hosted included AI (Search query building + nano/etch only):
        // pass ONLY the Worker bridge URL into the container (container reuses its existing
        // NANO_R2_UPLOAD_BRIDGE_TOKEN, NANO_ENCLAVE_ID, NANO_ENCLAVE_SLUG — zero new secrets!).
        // CF_AIG_AUTH_TOKEN and CLOUDFLARE_AI_GATEWAY_URL NEVER enter customer containers.
        if (validEdgeOrigin && resolveHostedIncludedAiConfig(this.env)) {
          envVars.NANO_HOSTED_INCLUDED_AI_URL = `${validEdgeOrigin}/internal/enclave-ai/v1`;
        }
      }
    }
    const ssrfBlocked = new Set<string>();
    const addBlockedHost = (rawUrlOrHost: string | undefined): void => {
      const trimmed = rawUrlOrHost?.trim();
      if (!trimmed) return;
      try {
        const parsed = trimmed.includes("://") ? new URL(trimmed) : new URL(`https://${trimmed}`);
        const host = parsed.hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
        if (host && host !== "localhost" && host !== "127.0.0.1" && host !== "::1") {
          ssrfBlocked.add(host);
          const r2AcctMatch = host.match(
            /^([a-f0-9]{32})(?:\.[a-z0-9-]+)?\.r2\.cloudflarestorage\.com$/,
          );
          if (r2AcctMatch) {
            const acct = r2AcctMatch[1];
            ssrfBlocked.add(`${acct}.r2.cloudflarestorage.com`);
            ssrfBlocked.add(`${acct}.eu.r2.cloudflarestorage.com`);
            ssrfBlocked.add(`${acct}.fedramp.r2.cloudflarestorage.com`);
          }
        }
      } catch {
        // Ignore malformed optional URL/host inputs.
      }
    };
    addBlockedHost(this.env.SPIFFE_TRUST_DOMAIN);
    addBlockedHost(rawEdgePublicUrl);
    addBlockedHost(cfg.r2_endpoint);
    addBlockedHost(cfg.pg_database_url);
    addBlockedHost(cfg.mssp_control_plane_url);
    if (ssrfBlocked.size > 0) {
      const blockedCsv = [...ssrfBlocked].sort().join(",");
      envVars.NANO_SSRF_BLOCKED_DOMAINS = blockedCsv;
      envVars.CONNECTOR_EGRESS_DENY_HOSTS = blockedCsv;
    }
    envVars.NANO_CLOUD_PULL_ENABLED = "true";
    // Hosted outbound egress abuse caps (customer webhooks, inputlookup, SOAR, AI, custom feeds).
    envVars.NANO_OUTBOUND_EGRESS_RPM = String(
      clampIntEnv(
        this.env.NANO_OUTBOUND_EGRESS_RPM,
        DEFAULT_HOSTED_OUTBOUND_EGRESS_RPM,
        30,
        10_000,
      ),
    );
    envVars.NANO_OUTBOUND_EGRESS_BURST = String(
      clampIntEnv(
        this.env.NANO_OUTBOUND_EGRESS_BURST,
        DEFAULT_HOSTED_OUTBOUND_EGRESS_BURST,
        5,
        1_000,
      ),
    );
    envVars.SOAR_MAX_CONCURRENT_EXCHANGES = String(
      clampIntEnv(
        this.env.SOAR_MAX_CONCURRENT_EXCHANGES,
        DEFAULT_HOSTED_SOAR_MAX_CONCURRENT_EXCHANGES,
        1,
        64,
      ),
    );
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
    if (runtimeContainer && runtimeContainer.running === true && this.runtimeState === "awake") {
      return true;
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

  private async getDesiredEnv(
    cfg: PersistedContainerConfig,
  ): Promise<{ envVars: Record<string, string>; hash: string }> {
    if (cfg === this.cachedConfig && this.cachedDesiredEnv !== null) {
      return this.cachedDesiredEnv;
    }
    const version = this.configVersion;
    const envVars = this.buildContainerEnvVars(cfg);
    const hash = await this.computeEnvVarsHash(envVars);
    if (cfg === this.cachedConfig && this.configVersion === version) {
      this.cachedDesiredEnv = { envVars, hash };
    }
    return { envVars, hash };
  }

  private async isRunningEnvStale(cfg: PersistedContainerConfig): Promise<boolean> {
    const applied = this.getAppliedEnvHash();
    const { hash: desired } = await this.getDesiredEnv(cfg);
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
    const startVersion = this.configVersion;
    if (this.isShredded()) {
      throw new Error("enclave shredded");
    }
    this.applySleepPolicyFields(cfg.sleep_policy, forBackgroundWalFlush);
    const { envVars: desiredEnvVars, hash: desiredEnvHash } = await this.getDesiredEnv(cfg);
    if (this.isShredded() || this.configVersion !== startVersion) {
      throw new Error(
        this.isShredded()
          ? "enclave shredded during wake"
          : "enclave configuration changed during wake",
      );
    }
    const alreadyRunning = await this.isContainerRunning();
    if (this.isShredded() || this.configVersion !== startVersion) {
      throw new Error(
        this.isShredded()
          ? "enclave shredded during wake"
          : "enclave configuration changed during wake",
      );
    }
    const appliedEnvHash = this.getAppliedEnvHash();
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
        if (this.isShredded() || this.configVersion !== startVersion) {
          throw new Error(
            this.isShredded()
              ? "enclave shredded before container start"
              : "enclave configuration changed before container start",
          );
        }
        await this.startAndWaitForPorts(
          waitPort,
          { portReadyTimeoutMS, waitInterval: 250 },
          {
            envVars: { ...desiredEnvVars },
            enableInternet: true,
          },
        );
        if (this.isShredded() || this.configVersion !== startVersion) {
          await this.destroy().catch(() => {});
          throw new Error(
            this.isShredded()
              ? "enclave shredded during container start"
              : "enclave configuration changed during container start",
          );
        }
        const wakeMs = Math.max(1, Date.now() - startedAt);
        this.runtimeState = "awake";
        this.wakeCount += 1;
        this.firstBootReady = true;
        this.lastWakeMs = wakeMs;
        this.lastActivityMs = Date.now();
        this.setMeta("wake_count", String(this.wakeCount));
        this.setMeta("first_boot_ready", "1");
        this.setMeta("last_wake_ms", String(wakeMs));
        this.setAppliedEnvHash(desiredEnvHash);
        this.applySleepPolicyFields(cfg.sleep_policy, forBackgroundWalFlush);
        this.renewActivityTimeout();
        if (!forBackgroundWalFlush) {
          // Container just woke for interactive console use or first-signup warm window:
          // immediately drain any WAL batches queued while asleep and enable 5s fast-flush.
          this.notifyWalContainerState(cfg, true, true, true);
        }
        return wakeMs;
      } catch (err) {
        if (!this.isShredded()) {
          this.runtimeState = "sleeping";
        }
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
          ip_allowlist_disabled: body.ip_allowlist_disabled ?? existing?.ip_allowlist_disabled,
          wal_flush_port: body.wal_flush_port ?? existing?.wal_flush_port,
          sleep_policy: sleepPolicy,
          edge_public_url: body.edge_public_url ?? existing?.edge_public_url,
        };
        this.setConfig(merged);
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
        if (this.isShredded()) {
          return Response.json({ ok: true, state: "shredded" });
        }
        try {
          await this.stop("SIGTERM");
        } catch {
          // Already stopped.
        }
        if (!this.isShredded()) {
          this.runtimeState = "sleeping";
          this.notifyWalContainerState(this.loadConfig(), false, false, true);
        }
        return Response.json({ ok: true, state: this.runtimeState });
      }

      if (request.method === "POST" && path === "/__internal/shred") {
        const existingCfg = this.loadConfig();
        let stopped = false;
        let destroyErr: string | null = null;
        this.shredding = true;
        try {
          // Always invoke destroy() unconditionally even if runtimeState === "waking" and
          // ctx.container.running is still false; already-stopped errors are handled below.
          try {
            await this.destroy();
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
          this.configVersion += 1;
          this.cachedConfig = null;
          this.cachedDesiredEnv = null;
          this.cachedAppliedEnvHash = null;
          this.wakeCount = 0;
          this.firstBootReady = false;
          this.initialKeepAliveUntilMs = null;
          this.lastWakeMs = null;
          this.lastActivityMs = null;
          this.lastConsoleActivityMs = null;
          this.lastConsoleActivityPersistedMs = null;
          this.runtimeState = "shredded";
        } finally {
          this.shredding = false;
        }
        if (!existingCfg) {
          return Response.json({
            shredded: true,
            container_stopped: true,
            was_unconfigured: true,
          });
        }
        return Response.json({ shredded: true, container_stopped: true });
      }

      if (request.method === "POST" && path === "/__internal/consume-report-email-quota") {
        const cfg = this.loadConfig();
        if (!cfg || this.runtimeState === "shredded") {
          return Response.json(
            { code: "enclave_not_found", message: "enclave container is not provisioned" },
            { status: 404 },
          );
        }
        const body = (await request.json().catch(() => null)) as {
          enclave_id?: string;
          now_ms?: number;
        } | null;
        if (!body || body.enclave_id !== cfg.enclave_id) {
          return Response.json({ code: "forbidden", message: "enclave_id mismatch" }, { status: 403 });
        }
        const nowMs =
          typeof body.now_ms === "number" && Number.isFinite(body.now_ms) && body.now_ms > 0
            ? Math.floor(body.now_ms)
            : Date.now();
        const recent = this.loadRecentReportEmailTimestamps(nowMs);
        if (recent.length >= REPORT_EMAIL_RATE_LIMIT_MAX) {
          const oldestMs = recent[0]!;
          const retryAfterSecs = Math.max(
            1,
            Math.ceil((oldestMs + REPORT_EMAIL_RATE_LIMIT_WINDOW_MS - nowMs) / 1000),
          );
          return Response.json(
            {
              allowed: false,
              count: recent.length,
              limit: REPORT_EMAIL_RATE_LIMIT_MAX,
              retry_after_secs: retryAfterSecs,
            },
            {
              status: 429,
              headers: { "retry-after": String(retryAfterSecs) },
            },
          );
        }
        const updated = [...recent, nowMs];
        this.setMeta("report_email_timestamps_json", JSON.stringify(updated));
        return Response.json({
          allowed: true,
          count: updated.length,
          limit: REPORT_EMAIL_RATE_LIMIT_MAX,
          remaining: REPORT_EMAIL_RATE_LIMIT_MAX - updated.length,
        });
      }

      if (request.method === "POST" && path === "/__internal/consume-hosted-ai-quota") {
        const cfg = this.loadConfig();
        if (!cfg || this.runtimeState === "shredded") {
          return Response.json(
            { code: "enclave_not_found", message: "enclave container is not provisioned" },
            { status: 404 },
          );
        }
        const body = (await request.json().catch(() => null)) as {
          enclave_id?: string;
          now_ms?: number;
          limit?: number;
          agent?: string;
        } | null;
        if (!body || body.enclave_id !== cfg.enclave_id) {
          return Response.json({ code: "forbidden", message: "enclave_id mismatch" }, { status: 403 });
        }
        const nowMs =
          typeof body.now_ms === "number" && Number.isFinite(body.now_ms) && body.now_ms > 0
            ? Math.floor(body.now_ms)
            : Date.now();
        const dailyLimit =
          typeof body.limit === "number" &&
          Number.isSafeInteger(body.limit) &&
          body.limit >= 1 &&
          body.limit <= MAX_INCLUDED_AI_DAILY_LIMIT
            ? body.limit
            : resolveHostedIncludedAiDailyLimit(this.env.HOSTED_INCLUDED_AI_DAILY_LIMIT);
        const isBehaviorTriage = body.agent === "behavior_triage";
        const recentTriage = isBehaviorTriage
          ? this.loadRecentHostedAiTimestampsForKey(
              "hosted_ai_behavior_triage_timestamps_json",
              nowMs,
            )
          : [];
        if (isBehaviorTriage) {
          const triageCap = resolveBehaviorTriageDailyCap(dailyLimit);
          if (recentTriage.length >= triageCap) {
            const oldestMs = recentTriage[0]!;
            const retryAfterSecs = Math.max(
              1,
              Math.ceil((oldestMs + HOSTED_INCLUDED_AI_RATE_LIMIT_WINDOW_MS - nowMs) / 1000),
            );
            return Response.json(
              {
                allowed: false,
                code: "hosted_ai_behavior_triage_quota_exceeded",
                count: recentTriage.length,
                limit: triageCap,
                retry_after_secs: retryAfterSecs,
              },
              {
                status: 429,
                headers: { "retry-after": String(retryAfterSecs) },
              },
            );
          }
        }
        const recent = this.loadRecentHostedAiTimestamps(nowMs);
        if (recent.length >= dailyLimit) {
          const oldestMs = recent[0]!;
          const retryAfterSecs = Math.max(
            1,
            Math.ceil((oldestMs + HOSTED_INCLUDED_AI_RATE_LIMIT_WINDOW_MS - nowMs) / 1000),
          );
          return Response.json(
            {
              allowed: false,
              code: "hosted_ai_daily_limit_exceeded",
              count: recent.length,
              limit: dailyLimit,
              retry_after_secs: retryAfterSecs,
            },
            {
              status: 429,
              headers: { "retry-after": String(retryAfterSecs) },
            },
          );
        }
        const updated = [...recent, nowMs];
        this.setMeta("hosted_ai_timestamps_json", JSON.stringify(updated));
        if (isBehaviorTriage) {
          const updatedTriage = [...recentTriage, nowMs];
          this.setMeta("hosted_ai_behavior_triage_timestamps_json", JSON.stringify(updatedTriage));
        }
        return Response.json({
          allowed: true,
          count: updated.length,
          limit: dailyLimit,
          remaining: dailyLimit - updated.length,
        });
      }

      if (request.method === "POST" && path === "/__internal/watchdog-probe") {
        const cfg = this.loadConfig();
        if (!cfg || this.runtimeState === "shredded") {
          return Response.json(
            { code: "enclave_not_found", message: "enclave container is not provisioned" },
            { status: 404 },
          );
        }
        const body = (await request.json().catch(() => ({}))) as {
          wal_stuck?: boolean;
          wal_last_error?: string | null;
          now_ms?: number;
        };
        const nowMs =
          typeof body.now_ms === "number" && Number.isFinite(body.now_ms)
            ? body.now_ms
            : Date.now();
        const result = await this.runWatchdogProbe(
          cfg,
          Boolean(body.wal_stuck),
          body.wal_last_error ?? null,
          nowMs,
        );
        return Response.json(result);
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
        let wakeMs: number;
        try {
          wakeMs = await this.ensureAwake(cfg, true);
        } catch (err) {
          if (this.isShredded()) {
            return Response.json(
              { code: "enclave_not_found", message: "enclave container is not provisioned" },
              { status: 404 },
            );
          }
          throw err;
        }
        if (this.isShredded()) {
          return Response.json(
            { code: "enclave_not_found", message: "enclave container is not provisioned" },
            { status: 404 },
          );
        }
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
      if (
        this.lastConsoleActivityPersistedMs === null ||
        now < this.lastConsoleActivityPersistedMs ||
        now - this.lastConsoleActivityPersistedMs >= CONSOLE_ACTIVITY_PERSIST_THROTTLE_MS
      ) {
        this.setMeta("last_console_activity_ms", String(now));
        this.lastConsoleActivityPersistedMs = now;
      }
    }
    try {
      const wakeMs = await this.ensureAwake(cfg, false);
      const forwardUrl = new URL(request.url);
      forwardUrl.protocol = "http:";
      forwardUrl.hostname = "container";
      forwardUrl.port = String(this.defaultPort);
      const proxiedReq = new Request(forwardUrl.toString(), request);
      await this.vouchForClientIp(proxiedReq, cfg.enclave_id);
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
      if (this.isShredded()) {
        return Response.json(
          { code: "enclave_not_found", message: "enclave container is not provisioned" },
          { status: 404 },
        );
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
      if (this.isShredded()) {
        return Response.json(
          { code: "enclave_not_found", message: "enclave container is not provisioned" },
          { status: 404 },
        );
      }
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

  private loadRecentHealTimestamps(nowMs: number): number[] {
    const raw = this.getMeta("self_heal_timestamps_json");
    if (!raw) return [];
    try {
      const parsed = JSON.parse(raw) as unknown;
      if (!Array.isArray(parsed)) return [];
      const cutoff = nowMs - SELF_HEAL_WINDOW_MS;
      return parsed
        .filter((v): v is number => typeof v === "number" && Number.isFinite(v) && v >= cutoff)
        .sort((a, b) => a - b);
    } catch {
      return [];
    }
  }

  private loadRecentReportEmailTimestamps(nowMs: number): number[] {
    const raw = this.getMeta("report_email_timestamps_json");
    if (!raw) return [];
    try {
      const parsed = JSON.parse(raw) as unknown;
      if (!Array.isArray(parsed)) return [];
      const cutoff = nowMs - REPORT_EMAIL_RATE_LIMIT_WINDOW_MS;
      return parsed
        .filter((v): v is number => typeof v === "number" && Number.isFinite(v) && v >= cutoff)
        .sort((a, b) => a - b);
    } catch {
      return [];
    }
  }

  private loadRecentHostedAiTimestamps(nowMs: number): number[] {
    return this.loadRecentHostedAiTimestampsForKey("hosted_ai_timestamps_json", nowMs);
  }

  private loadRecentHostedAiTimestampsForKey(metaKey: string, nowMs: number): number[] {
    const raw = this.getMeta(metaKey);
    if (!raw) return [];
    try {
      const parsed = JSON.parse(raw) as unknown;
      if (!Array.isArray(parsed)) return [];
      const cutoff = nowMs - HOSTED_INCLUDED_AI_RATE_LIMIT_WINDOW_MS;
      return parsed
        .filter((v): v is number => typeof v === "number" && Number.isFinite(v) && v >= cutoff)
        .sort((a, b) => a - b);
    } catch {
      return [];
    }
  }

  private async probeContainerHealth(): Promise<{ ok: boolean; reason?: string }> {
    let timerId: ReturnType<typeof setTimeout> | undefined;
    try {
      const healthUrl = `http://container:${this.defaultPort}/health`;
      // Prefer raw `ctx.container.getTcpPort().fetch()` so the 5-minute watchdog never
      // invokes `@cloudflare/containers`'s `containerFetch()` -> `renewActivityTimeout()`
      // (which would keep idle 5m scale-to-zero containers permanently awake) or passes an
      // unsupported AbortSignal across the workerd container TCP bridge.
      const runtimeContainer = (
        this.ctx as unknown as {
          container?: {
            running?: boolean;
            getTcpPort?: (port: number) => { fetch: (url: string, init?: RequestInit) => Promise<Response> };
          };
        }
      ).container;
      const fetchPromise: Promise<Response> =
        runtimeContainer && typeof runtimeContainer.getTcpPort === "function"
          ? runtimeContainer.getTcpPort(this.defaultPort).fetch(healthUrl, { method: "GET" })
          : this.containerFetch(new Request(healthUrl, { method: "GET" }), this.defaultPort);

      const timeoutPromise = new Promise<never>((_, reject) => {
        timerId = setTimeout(
          () => reject(new Error(`health probe timed out after ${WATCHDOG_HEALTH_TIMEOUT_MS}ms`)),
          WATCHDOG_HEALTH_TIMEOUT_MS,
        );
      });
      const resp = await Promise.race([fetchPromise, timeoutPromise]);
      if (resp.ok) {
        await resp.body?.cancel().catch(() => undefined);
        return { ok: true };
      }
      const text = await resp.text().catch(() => "");
      return { ok: false, reason: `HTTP ${resp.status}${text ? `: ${text.slice(0, 120)}` : ""}` };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return { ok: false, reason: msg.slice(0, 160) };
    } finally {
      if (timerId !== undefined) clearTimeout(timerId);
    }
  }

  /**
   * Proactive enclave health check & bounded self-healer:
   * - NEVER wakes an idle sleeping ($0) container unless WAL reports a stuck/failing backlog.
   * - Probes `/health` on already-running containers without extending interactive console lease.
   * - Recycles wedged containers after 2 consecutive unhealthy probes (or stuck WAL backlog),
   *   strictly bounded by a 15-minute cooldown and max 3 auto-heals per rolling hour.
   */
  private async runWatchdogProbe(
    cfg: PersistedContainerConfig,
    walStuck: boolean,
    walLastError: string | null,
    nowMs: number,
  ): Promise<WatchdogProbeResult> {
    if (this.watchdogPromise) {
      return this.watchdogPromise;
    }
    const promise = this.executeWatchdogProbe(cfg, walStuck, walLastError, nowMs).finally(() => {
      this.watchdogPromise = null;
    });
    this.watchdogPromise = promise;
    return promise;
  }

  private async executeWatchdogProbe(
    cfg: PersistedContainerConfig,
    walStuck: boolean,
    walLastError: string | null,
    nowMs: number,
  ): Promise<WatchdogProbeResult> {
    const startVersion = this.configVersion;
    const isStaleOrShredded = (): boolean =>
      this.isShredded() || this.configVersion !== startVersion;
    const shreddedResult = (recentHealCount: number): WatchdogProbeResult => ({
      enclave_id: cfg.enclave_id,
      slug: cfg.slug,
      status: "sleeping",
      action: "none",
      consecutive_failures: 0,
      heals_last_hour: recentHealCount,
      reason: "enclave shredded or reconfigured during watchdog probe",
    });

    if (isStaleOrShredded()) {
      return shreddedResult(0);
    }

    const recentHeals = this.loadRecentHealTimestamps(nowMs);

    // Never kill or mark unhealthy a container that is actively booting/migrating.
    if (this.wakePromise !== null || this.runtimeState === "waking") {
      return {
        enclave_id: cfg.enclave_id,
        slug: cfg.slug,
        status: "healthy",
        action: "none",
        consecutive_failures: 0,
        heals_last_hour: recentHeals.length,
        reason: "container currently waking/initializing",
      };
    }

    const running = await this.isContainerRunning();
    if (isStaleOrShredded()) {
      return shreddedResult(recentHeals.length);
    }

    if (!running && !walStuck) {
      this.setMeta("consecutive_health_failures", "0");
      return {
        enclave_id: cfg.enclave_id,
        slug: cfg.slug,
        status: "sleeping",
        action: "none",
        consecutive_failures: 0,
        heals_last_hour: recentHeals.length,
      };
    }

    let failureReason: string | undefined;
    if (running) {
      const health = await this.probeContainerHealth();
      if (isStaleOrShredded()) {
        return shreddedResult(recentHeals.length);
      }
      if (health.ok && !walStuck) {
        this.setMeta("consecutive_health_failures", "0");
        return {
          enclave_id: cfg.enclave_id,
          slug: cfg.slug,
          status: "healthy",
          action: "none",
          consecutive_failures: 0,
          heals_last_hour: recentHeals.length,
        };
      }
      if (!health.ok) {
        failureReason = `health probe failed: ${health.reason ?? "unhealthy"}`;
      } else if (walStuck) {
        failureReason = `WAL flush backlog stuck${walLastError ? `: ${walLastError.slice(0, 120)}` : ""}`;
      }
    } else if (walStuck) {
      failureReason = `container down with stuck WAL backlog${walLastError ? `: ${walLastError.slice(0, 120)}` : ""}`;
    }

    const prevFailures = Number(this.getMeta("consecutive_health_failures") ?? "0") || 0;
    const consecutiveFailures = prevFailures + 1;
    this.setMeta("consecutive_health_failures", String(consecutiveFailures));

    // Require 2 consecutive unhealthy probes before recycling an interactive container
    // (unless WAL is explicitly stuck in a failure loop).
    if (consecutiveFailures < 2 && !walStuck) {
      return {
        enclave_id: cfg.enclave_id,
        slug: cfg.slug,
        status: "degraded",
        action: "observe",
        consecutive_failures: consecutiveFailures,
        heals_last_hour: recentHeals.length,
        reason: failureReason,
      };
    }

    const lastHealMs = recentHeals.length > 0 ? recentHeals[recentHeals.length - 1]! : null;
    if (recentHeals.length >= SELF_HEAL_MAX_PER_HOUR) {
      return {
        enclave_id: cfg.enclave_id,
        slug: cfg.slug,
        status: "unhealthy",
        action: "escalate_throttled",
        consecutive_failures: consecutiveFailures,
        heals_last_hour: recentHeals.length,
        reason: `${failureReason ?? "unhealthy"} (self-heal hourly cap ${SELF_HEAL_MAX_PER_HOUR}/hr reached)`,
      };
    }
    if (lastHealMs !== null && nowMs - lastHealMs < SELF_HEAL_COOLDOWN_MS) {
      const remainingSecs = Math.ceil((SELF_HEAL_COOLDOWN_MS - (nowMs - lastHealMs)) / 1000);
      return {
        enclave_id: cfg.enclave_id,
        slug: cfg.slug,
        status: "unhealthy",
        action: "escalate_throttled",
        consecutive_failures: consecutiveFailures,
        heals_last_hour: recentHeals.length,
        reason: `${failureReason ?? "unhealthy"} (self-heal cooldown active, ${remainingSecs}s remaining)`,
      };
    }

    // Record heal attempt BEFORE restarting so crash loops cannot bypass the cap.
    const updatedHeals = [...recentHeals, nowMs];
    this.setMeta("self_heal_timestamps_json", JSON.stringify(updatedHeals));
    this.setMeta("last_self_heal_ms", String(nowMs));

    try {
      if (running) {
        try {
          await this.stop("SIGTERM");
        } catch {
          // Container may already have exited; verify stopped next.
        }
        await this.waitForContainerStopped();
      }
      if (isStaleOrShredded()) {
        return shreddedResult(updatedHeals.length);
      }
      const wakeMs = await this.ensureAwake(cfg, !running && walStuck);
      if (isStaleOrShredded()) {
        return shreddedResult(updatedHeals.length);
      }
      const verify = await this.probeContainerHealth();
      if (isStaleOrShredded()) {
        return shreddedResult(updatedHeals.length);
      }
      if (verify.ok) {
        this.setMeta("consecutive_health_failures", "0");
        return {
          enclave_id: cfg.enclave_id,
          slug: cfg.slug,
          status: "recovered",
          action: "self_healed",
          consecutive_failures: 0,
          heals_last_hour: updatedHeals.length,
          wake_ms: wakeMs,
          reason: failureReason,
        };
      }
      return {
        enclave_id: cfg.enclave_id,
        slug: cfg.slug,
        status: "unhealthy",
        action: "escalate_heal_failed",
        consecutive_failures: consecutiveFailures,
        heals_last_hour: updatedHeals.length,
        wake_ms: wakeMs,
        reason: `post-recycle health check still failing: ${verify.reason ?? "unhealthy"} (trigger: ${failureReason ?? "unknown"})`,
      };
    } catch (err) {
      if (isStaleOrShredded()) {
        return shreddedResult(updatedHeals.length);
      }
      const msg = err instanceof Error ? err.message : String(err);
      return {
        enclave_id: cfg.enclave_id,
        slug: cfg.slug,
        status: "unhealthy",
        action: "escalate_heal_failed",
        consecutive_failures: consecutiveFailures,
        heals_last_hour: updatedHeals.length,
        reason: `self-heal restart threw: ${msg.slice(0, 160)} (trigger: ${failureReason ?? "unknown"})`,
      };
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
      ip_allowlist_disabled: cfg.ip_allowlist_disabled === true,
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

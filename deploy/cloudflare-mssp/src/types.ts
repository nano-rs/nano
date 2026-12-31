export type EnclaveStatus =
  | "provisioning"
  | "active"
  | "suspended"
  | "offboarding_hold"
  | "offboarding"
  | "offboarded";

export type ContainerInstanceType =
  | "standard-1"
  | "standard-2"
  | "standard-3"
  | "standard-4";

export type R2UploadMode = "direct" | "worker_binding";

export type ConsoleAccessMode =
  | "ip_allowlist"
  | "private_tunnel"
  | "hybrid_private"
  | "public_opt_in";

export interface EnclaveConsoleAccessPolicy {
  /** Console access control mode. Defaults to fail-closed `ip_allowlist` (never 0.0.0.0/0). */
  mode: ConsoleAccessMode;
  /** IPv4 / IPv6 CIDRs permitted to access `/t/<slug>/*` (evaluated on CF-Connecting-IP). */
  allowed_cidrs: string[];
  /** Optional IPv4 / IPv6 CIDRs restricting ingest endpoints (empty = open to authenticated collectors). */
  ingest_allowed_cidrs: string[];
  /** Cloudflare Access team domain (`<team>.cloudflareaccess.com`) for RS256 JWKS verification. */
  cf_access_team_domain?: string | null;
  /** Cloudflare Access Application audience (`aud`) tag pinned strictly to this enclave. */
  cf_access_aud?: string | null;
  /** Require verified non-revoked client TLS cert matching `allowed_mtls_fingerprints`. */
  require_mtls: boolean;
  /** Required allowed SHA-256 hex client cert fingerprints when `require_mtls=true`. */
  allowed_mtls_fingerprints: string[];
  /** Optional Nano-supplied Cloudflare Tunnel UUID attached to this enclave. */
  cf_tunnel_id?: string | null;
  /** Optional private hostname for `cloudflared access tcp` / WARP private tunnel. */
  cf_tunnel_hostname?: string | null;
}

export interface EnclaveSleepPolicy {
  /** Whether idle containers scale to zero between flushes / analyst sessions. */
  scale_to_zero: boolean;
  /** Seconds of console inactivity before container sleeps (ignored when keep_alive=true). */
  sleep_after_secs: number;
  /** Keep container permanently warm (Team / Business / Pro / Live / Enterprise tiers). */
  keep_alive: boolean;
  /** Maximum seconds DO-WAL buffers trickling logs before batch-waking ingest container. */
  wal_flush_interval_secs: number;
  /** Buffered DO-WAL byte threshold that triggers an immediate batch wake & flush. */
  wal_flush_threshold_bytes: number;
  /** Maximum buffered DO-WAL bytes before returning 503 backpressure. */
  max_wal_bytes: number;
}

export interface EnclaveIngestCredential {
  id: string;
  token_sha256: string;
  /** Optional pinned SHA-256 hex client cert fingerprint (real Cloudflare `cf.tlsClientAuth.certFingerprintSHA256`). */
  cert_fingerprint_sha256?: string | null;
  /** Legacy field accepted as `sha256:<64-hex>` fingerprint pin when `cert_fingerprint_sha256` is absent. */
  cert_san_uri?: string | null;
}

/** In-app ingest token synced from `nanosiem-api` (`POST /internal/ingest/tokens`, SHA-256 hash only). */
export interface EnclaveAppIngestCredential {
  id: string;
  token_sha256: string;
  source_type?: string | null;
  ingest_mode?: string | null;
}

/** Public-safe routing entry stored in EnclaveRegistryDO (zero secrets!). */
export interface EnclaveRouteRecord {
  enclave_id: string;
  slug: string;
  status: EnclaveStatus;
  plan_tier: string;
  ingest_paused: boolean;
  eps_cap: number;
  bytes_per_sec_cap: number;
  retention_days?: number;
  daily_gb_cap?: number;
  r2_bucket: string;
  r2_endpoint: string;
  r2_prefix: string;
  r2_upload_mode: R2UploadMode;
  r2_bridge_token_sha256: string;
  container_instance_type: ContainerInstanceType;
  sleep_policy: EnclaveSleepPolicy;
  console_access: EnclaveConsoleAccessPolicy;
  active_credentials: EnclaveIngestCredential[];
  app_credentials?: EnclaveAppIngestCredential[];
  api_image?: string;
  spool_image?: string;
  /** Optional per-enclave model override for Zero-Trust Hosted Included AI (`null` clears to fleet default). */
  included_ai_model?: string | null;
  /** Optional per-enclave rolling 24h request cap override (`null` clears to fleet default). */
  included_ai_daily_limit?: number | null;
  /** Whether Hosted Included AI is enabled for this enclave (defaults `true`; set `false` to disable per tenant). */
  included_ai_enabled?: boolean;
  updated_at: string;
}

/** Fleet-wide Hosted Included AI defaults stored in EnclaveRegistryDO SQLite (`PUT /internal/cf-driver/config/included-ai`). */
export interface FleetIncludedAiConfig {
  default_model?: string | null;
  default_daily_limit?: number | null;
  updated_at?: string;
}

/** Full enclave registration payload accepted by PUT /internal/cf-driver/enclaves/:slug. */
export interface RegisterEnclaveRequest {
  enclave_id: string;
  slug: string;
  status: EnclaveStatus;
  plan_tier: string;
  ingest_paused: boolean;
  eps_cap: number;
  bytes_per_sec_cap: number;
  r2_bucket: string;
  r2_endpoint: string;
  r2_prefix: string;
  r2_upload_mode: R2UploadMode;
  r2_access_key_id?: string;
  r2_secret_access_key?: string;
  r2_bridge_token_sha256: string;
  r2_bridge_token_plaintext?: string;
  pg_database_url?: string;
  container_instance_type: ContainerInstanceType;
  sleep_policy: EnclaveSleepPolicy;
  console_access?: Partial<EnclaveConsoleAccessPolicy>;
  active_credentials: EnclaveIngestCredential[];
  child_lease_jwt?: string;
  parent_license_json?: string;
  /** Enclave runtime secrets matching DockerEnclaveDriver::render_env_file parity (stored ONLY in EnclaveContainerDO). */
  jwt_secret?: string;
  encryption_key?: string;
  setup_token?: string;
  spool_ingest_token?: string;
  internal_control_token?: string;
  initial_ingest_token_sha256?: string;
  mssp_broker_jwks_url?: string;
  mssp_control_plane_url?: string;
  dek_key_id?: string;
  retention_days?: number;
  daily_gb_cap?: number;
  ai_credits_per_month?: number;
  require_customer_mfa?: boolean;
  /** Container port accepting authenticated POST /internal/wal/ingest-batch (18080 prod nano-spool, 8080 bench). */
  wal_flush_port?: number;
  api_image?: string;
  spool_image?: string;
  included_ai_model?: string | null;
  included_ai_daily_limit?: number | null;
  included_ai_enabled?: boolean;
}

export interface PolicyUpdateRequest {
  status?: EnclaveStatus;
  plan_tier?: string;
  ingest_paused?: boolean;
  eps_cap?: number;
  bytes_per_sec_cap?: number;
  daily_gb_cap?: number;
  retention_days?: number;
  ai_credits_per_month?: number;
  container_instance_type?: ContainerInstanceType;
  sleep_policy?: EnclaveSleepPolicy;
  console_access?: Partial<EnclaveConsoleAccessPolicy>;
  r2_upload_mode?: R2UploadMode;
  child_lease_jwt?: string;
  parent_license_json?: string;
  api_image?: string;
  spool_image?: string;
  included_ai_model?: string | null;
  included_ai_daily_limit?: number | null;
  included_ai_enabled?: boolean;
  /** Break-glass: turns the enclave's own IP allowlist off (`NANO_IP_ALLOWLIST_DISABLED`). */
  ip_allowlist_disabled?: boolean;
}

/** Full persisted per-enclave configuration stored exclusively inside EnclaveContainerDO. */
export interface PersistedContainerConfig {
  enclave_id: string;
  slug: string;
  plan_tier: string;
  container_instance_type: ContainerInstanceType;
  r2_bucket: string;
  r2_endpoint: string;
  r2_prefix: string;
  r2_upload_mode: R2UploadMode;
  r2_access_key_id?: string;
  r2_secret_access_key?: string;
  r2_bridge_token_plaintext?: string;
  pg_database_url?: string;
  child_lease_jwt?: string;
  parent_license_json?: string;
  jwt_secret?: string;
  encryption_key?: string;
  setup_token?: string;
  spool_ingest_token?: string;
  internal_control_token?: string;
  initial_ingest_token_sha256?: string;
  mssp_broker_jwks_url?: string;
  mssp_control_plane_url?: string;
  dek_key_id?: string;
  retention_days?: number;
  daily_gb_cap?: number;
  eps_cap?: number;
  bytes_per_sec_cap?: number;
  ai_credits_per_month?: number;
  require_customer_mfa?: boolean;
  ip_allowlist_disabled?: boolean;
  wal_flush_port?: number;
  sleep_policy: EnclaveSleepPolicy;
  edge_public_url?: string;
}

/**
 * What the edge established about the sender when it accepted a batch. Stored with the batch, because
 * the token may be revoked before the flush. nano-spool enforces it (`WalBatchAuth`).
 */
export interface WalBatchAuth {
  /** `app`: in-app ingest token. `edge`: the enclave-level edge credential. */
  credential: "app" | "edge";
  ingest_mode?: string;
  /** The source the token may write; wins over every sender-declared source. */
  bound_source_type?: string;
  /** What the sender declared in a header, when the token is bound to a source. */
  claimed_source_type?: string;
}

export interface WalAppendRequest {
  enclave_id: string;
  slug: string;
  batch_id: string;
  endpoint: string;
  content_type: string;
  content_encoding: string;
  source_type?: string | null;
  auth?: WalBatchAuth | null;
  event_count: number;
  payload_b64: string;
  payload_sha256: string;
  byte_len: number;
}

export interface WalAppendResult {
  accepted: boolean;
  duplicate: boolean;
  batch_id: string;
  seq: number;
  pending_batches: number;
  pending_bytes: number;
  flush_triggered: boolean;
}

export interface WalFlushBatchItem {
  seq: number;
  batch_id: string;
  endpoint: string;
  content_type: string;
  content_encoding: string;
  source_type?: string;
  /** Absent for batches queued before this field existed. */
  auth?: WalBatchAuth;
  event_count: number;
  payload_b64: string;
  payload_sha256: string;
  byte_len: number;
  created_at_ms: number;
}

export interface WalDeadLetterMetadata {
  id: number;
  seq: number;
  batch_id: string;
  endpoint: string;
  content_type: string;
  content_encoding: string;
  source_type: string | null;
  event_count: number;
  byte_len: number;
  payload_sha256: string;
  attempts: number;
  error_status: number | null;
  reason: string;
  dead_lettered_at_ms: number;
  has_payload: boolean;
}

export interface WalDeadLetterListResponse {
  count: number;
  dead_letter_count: number;
  items: WalDeadLetterMetadata[];
}

export interface WalDeadLetterReplayResponse {
  replayed: number;
  batch_ids: string[];
  remaining_dead_letter: number;
  pending_batches: number;
  pending_bytes: number;
}

export interface ContainerIngestCommitAck {
  committed: boolean;
  segment_id: string;
  r2_key: string;
  sha256: string;
  acked_seqs: number[];
  bytes_written?: number;
  event_count?: number;
  events_committed?: number;
  upload_mode?: R2UploadMode;
  r2_put_ms?: number;
}

export interface WalFlushReport {
  flushed_batches: number;
  flushed_bytes: number;
  pending_batches: number;
  pending_bytes: number;
  dead_lettered?: number;
  segment_id?: string;
  r2_key?: string;
  sha256?: string;
  upload_mode?: R2UploadMode;
  r2_put_ms?: number;
  wake_latency_ms?: number;
  flush_latency_ms: number;
  error?: string;
}

export interface WalStatusSnapshot {
  enclave_id: string;
  slug: string;
  pending_batches: number;
  pending_bytes: number;
  dead_letter_batches: number;
  dead_letter_count: number;
  total_acked_batches: number;
  total_flushed_batches: number;
  total_flushed_bytes: number;
  last_flush_at_ms: number | null;
  last_flush_ms: number | null;
  next_retry_at_ms: number | null;
  last_r2_key: string | null;
  last_error: string | null;
  container_awake: boolean;
  container_awake_until_ms: number | null;
  effective_flush_interval_secs: number;
  sleep_policy: EnclaveSleepPolicy;
}

export interface ContainerStatusSnapshot {
  configured: boolean;
  enclave_id: string;
  slug: string;
  instance_type: ContainerInstanceType;
  state: "sleeping" | "waking" | "awake" | "shredded";
  keep_alive: boolean;
  sleep_after_secs: number;
  wake_count: number;
  first_boot_ready: boolean;
  initial_keep_alive_until_ms: number | null;
  last_wake_ms: number | null;
  last_activity_ms: number | null;
  last_console_activity_ms: number | null;
  r2_bucket: string;
  r2_upload_mode: R2UploadMode;
  ip_allowlist_disabled: boolean;
}

export type WatchdogStatus = "sleeping" | "healthy" | "degraded" | "recovered" | "unhealthy";
export type WatchdogAction =
  | "none"
  | "observe"
  | "self_healed"
  | "escalate_throttled"
  | "escalate_heal_failed";

export interface WatchdogProbeResult {
  enclave_id: string;
  slug: string;
  status: WatchdogStatus;
  action: WatchdogAction;
  consecutive_failures: number;
  heals_last_hour: number;
  wake_ms?: number;
  reason?: string;
}

export interface WatchdogCellSummary {
  cell_id: string;
  checked_at: string;
  total_active_enclaves: number;
  healthy: number;
  sleeping: number;
  degraded: number;
  self_healed: number;
  escalated: number;
  total_pending_wal_batches: number;
  total_dead_letter_batches: number;
  results: WatchdogProbeResult[];
}

export interface CloudflareWorkerEnv {
  /** Shared strongly consistent enclave routing table (SQLite DO). */
  ENCLAVE_REGISTRY: DurableObjectNamespace;
  /** Per-enclave embedded SQLite WAL Durable Object. */
  ENCLAVE_WAL: DurableObjectNamespace;
  /** Default/fallback per-enclave Cloudflare Container Durable Object (`standard-1` or bench). */
  ENCLAVE_CONTAINER: DurableObjectNamespace;
  /** Per-tier sized Container Durable Object namespaces (matching `standard-1` .. `standard-4`). */
  ENCLAVE_CONTAINER_STD1?: DurableObjectNamespace;
  ENCLAVE_CONTAINER_STD2?: DurableObjectNamespace;
  ENCLAVE_CONTAINER_STD3?: DurableObjectNamespace;
  ENCLAVE_CONTAINER_STD4?: DurableObjectNamespace;
  /** Optional static UI asset bundle (nano-mssp-ui / nanosiem-web). */
  ASSETS?: Fetcher;
  /** Dev-only benchmark R2 stage bucket binding (disabled in production unless explicitly opted in). */
  R2_STAGE_BUCKET?: R2Bucket;
  /** Explicit dev-only opt-in enabling shared `R2_STAGE_BUCKET` benchmark mode. MUST NOT be set in prod. */
  ALLOW_SHARED_STAGE_BUCKET_BENCH?: string;
  /** Dedicated >=32-char secret authenticating Control Plane -> Edge Driver API calls and internal DO RPCs. */
  CF_EDGE_DRIVER_TOKEN?: string;
  /** Optional SPIFFE trust domain for legacy URI parsing helpers. */
  SPIFFE_TRUST_DOMAIN?: string;
  /** Public base URL of this Edge Worker (passed to containers for R2 upload bridge). */
  EDGE_PUBLIC_URL?: string;
  /**
   * Optional Durable Object regional location hint (`wnam`, `enam`, `weur`, `eeur`, `apac`, `oc`)
   * for best-effort initial regional placement (e.g. `enam` for US East, `oc` for Australia/Oceania).
   * Must be omitted when `DO_JURISDICTION` is set.
   */
  DO_LOCATION_HINT?: string;
  /** Optional cell identifier (e.g. `prod-us-east-01`) attached to container env & Sentry tags. */
  CELL_ID?: string;
  /** Optional Sentry.io DSN Worker secret forwarded into enclave containers & Worker 5xx hooks (never persisted in DO SQLite). */
  SENTRY_DSN?: string;
  /** Optional Sentry environment override (defaults to `hosted-${CELL_ID}` or `hosted`). */
  SENTRY_ENVIRONMENT?: string;
  /** Optional Sentry release tag forwarded into enclave containers (e.g. `2.7.1`). */
  SENTRY_RELEASE?: string;
  /** Explicit opt-in (`"true"`) required to forward `SENTRY_DSN` on restricted residency jurisdictions (`eu`, `fedramp`). */
  SENTRY_ALLOW_RESTRICTED_JURISDICTION?: string;
  /** Optional Kestrel/ops SIEM ingest base URL (e.g. `https://ingest.kestrel.nano.rs`) for zero-PII platform operational telemetry. */
  OPS_TELEMETRY_INGEST_BASE_URL?: string;
  /** Optional ingest bearer token Worker secret for `OPS_TELEMETRY_INGEST_BASE_URL` (never persisted in DO SQLite or logged). */
  OPS_TELEMETRY_TOKEN?: string;
  /** Optional shared `X-Nano-Relay-Secret` header required by `ingest.kestrel.nano.rs` front door for Cloudflare Worker egress. */
  OPS_TELEMETRY_RELAY_SECRET?: string;
  /** Explicit opt-in (`"true"`) required to ship ops telemetry on restricted residency jurisdictions (`eu`, `fedramp`). */
  OPS_TELEMETRY_ALLOW_RESTRICTED_JURISDICTION?: string;
  /** Optional Slack incoming webhook URL (`https://hooks.slack.com/...`) for critical watchdog/self-heal escalations. */
  OPS_SLACK_WEBHOOK_URL?: string;
  /** Optional per-enclave outbound SSRF-guarded egress cap (req/min, default `240`). */
  NANO_OUTBOUND_EGRESS_RPM?: string;
  /** Optional per-enclave outbound egress burst capacity (default `60`). */
  NANO_OUTBOUND_EGRESS_BURST?: string;
  /** Optional per-enclave SOAR concurrent vendor exchanges cap (default `8`). */
  SOAR_MAX_CONCURRENT_EXCHANGES?: string;
  /** Optional Cloudflare account ID for Cloudflare Email Sending API (Worker-only; NEVER passed to enclave containers). */
  CLOUDFLARE_EMAIL_ACCOUNT_ID?: string;
  /** Optional Cloudflare API token with Email Sending permission (Worker-only secret; NEVER passed to enclave containers). */
  CLOUDFLARE_EMAIL_API_TOKEN?: string;
  /** Optional sender address for hosted scheduled report notifications (Worker-only; e.g. `Nano SIEM <reports@nano.rs>`). */
  EMAIL_FROM?: string;
  /** Explicit opt-in (`"true"`) required to enable hosted report email sending on restricted residency jurisdictions (`eu`, `fedramp`). */
  REPORT_EMAIL_ALLOW_RESTRICTED_JURISDICTION?: string;
  /** Optional Cloudflare AI Gateway auth token for Zero-Trust Hosted Included AI (Worker-only secret; NEVER passed to enclave containers). */
  CF_AIG_AUTH_TOKEN?: string;
  /** Optional Cloudflare AI Gateway base URL (e.g. `https://gateway.ai.cloudflare.com/v1/<acct>/<gw>`) for Hosted Included AI (Worker-only; NEVER passed to enclave containers). */
  CLOUDFLARE_AI_GATEWAY_URL?: string;
  /** Optional server-pinned model override for Hosted Included AI (default `workers-ai/@cf/deepseek-ai/deepseek-v4.1-flash-1214`). */
  HOSTED_INCLUDED_AI_MODEL?: string;
  /** Optional per-enclave rolling 24h request limit for Hosted Included AI (default `200`). */
  HOSTED_INCLUDED_AI_DAILY_LIMIT?: string;
  /**
   * Optional hard Durable Object data-residency jurisdiction (`eu` or `fedramp`). When set,
   * every DO namespace is scoped via `ns.jurisdiction(DO_JURISDICTION)` and every `/internal/cf-driver/*`
   * call must send a matching `x-nano-expected-jurisdiction` header.
   */
  DO_JURISDICTION?: string;
}

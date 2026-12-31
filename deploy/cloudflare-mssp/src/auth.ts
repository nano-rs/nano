import type {
  ContainerInstanceType,
  EnclaveIngestCredential,
  EnclaveSleepPolicy,
} from "./types.js";

const RESERVED_SLUGS = new Set([
  "api",
  "auth",
  "admin",
  "health",
  "metrics",
  "mssp",
  "default",
  "system",
  "internal",
  "static",
  "assets",
  "well-known",
  "login",
  "logout",
  "openapi",
  "swagger",
  "t",
]);

const SLUG_RE = /^[a-z0-9][a-z0-9-]{0,30}[a-z0-9]$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const R2_BUCKET_RE = /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/;

const VALID_INSTANCE_TYPES = new Set<ContainerInstanceType>([
  "standard-1",
  "standard-2",
  "standard-3",
  "standard-4",
]);

/**
 * Cap per-request ingest payloads at 1 MiB so base64/JSON framing stays strictly below
 * Durable Object SQLite's 2 MiB per-value/row limit (rejecting larger payloads with HTTP 413).
 */
export const MAX_INGEST_BODY_BYTES = 1024 * 1024;
export const MAX_R2_BRIDGE_BODY_BYTES = 32 * 1024 * 1024;
export const MAX_IDEMPOTENCY_KEY_LEN = 128;
export const MAX_SOURCE_TYPE_LEN = 128;
export const MIN_DRIVER_TOKEN_LEN = 32;

/**
 * Authoritative Cloudflare Containers platform limits (verified Dec 21, 2026).
 * - Default single-instance limits doubled Dec 17, 2026: 8 vCPU, 24 GiB RAM, 40 GB disk.
 * - Disk-to-memory ratio restriction removed Sep 29, 2026.
 * - Docs: https://developers.cloudflare.com/containers/platform/limits/
 */
export const CF_CONTAINER_PLATFORM_LIMITS = {
  minCustomVcpu: 0.0625,
  maxInstanceVcpu: 8,
  minInstanceMemoryMib: 256,
  maxInstanceMemoryMib: 24 * 1024,
  minInstanceDiskMb: 2_000,
  maxInstanceDiskMb: 40_000,
  maxAccountConcurrentVcpu: 15_000,
  maxAccountConcurrentMemoryGib: 60 * 1024,
  maxAccountConcurrentDiskGb: 300_000,
  maxAccountImageStorageGb: 50,
  maxEnvVarBytes: 16_000,
  maxTotalEnvBytes: 640_000,
  maxOutboundHttpBodyBytes: 100 * 1024 * 1024,
  maxSnapshotGb: 20,
  snapshotRetentionDays: 30,
} as const;

export interface CustomContainerInstanceSpec {
  vcpu: number;
  memoryMib: number;
  diskMb: number;
}

/** Validates a custom container size against Cloudflare's Dec 2026 default single-instance bounds. */
export function validateCustomContainerInstanceSpec(
  spec: CustomContainerInstanceSpec,
): string | null {
  if (
    !Number.isFinite(spec.vcpu) ||
    spec.vcpu < CF_CONTAINER_PLATFORM_LIMITS.minCustomVcpu ||
    spec.vcpu > CF_CONTAINER_PLATFORM_LIMITS.maxInstanceVcpu
  ) {
    return `vcpu ${spec.vcpu} out of default bounds (${CF_CONTAINER_PLATFORM_LIMITS.minCustomVcpu}..=${CF_CONTAINER_PLATFORM_LIMITS.maxInstanceVcpu})`;
  }
  if (
    !Number.isInteger(spec.memoryMib) ||
    spec.memoryMib < CF_CONTAINER_PLATFORM_LIMITS.minInstanceMemoryMib ||
    spec.memoryMib > CF_CONTAINER_PLATFORM_LIMITS.maxInstanceMemoryMib
  ) {
    return `memoryMib ${spec.memoryMib} out of default bounds (${CF_CONTAINER_PLATFORM_LIMITS.minInstanceMemoryMib}..=${CF_CONTAINER_PLATFORM_LIMITS.maxInstanceMemoryMib})`;
  }
  if (
    !Number.isInteger(spec.diskMb) ||
    spec.diskMb < CF_CONTAINER_PLATFORM_LIMITS.minInstanceDiskMb ||
    spec.diskMb > CF_CONTAINER_PLATFORM_LIMITS.maxInstanceDiskMb
  ) {
    return `diskMb ${spec.diskMb} out of default bounds (${CF_CONTAINER_PLATFORM_LIMITS.minInstanceDiskMb}..=${CF_CONTAINER_PLATFORM_LIMITS.maxInstanceDiskMb})`;
  }
  return null;
}

/**
 * Validates `ctx.container.start()` env var UTF-8 byte lengths (`name + value`, excluding `=`)
 * against Cloudflare's 16,000 B per-var and 640,000 B total ceilings.
 */
export function validateContainerEnvBudget(envVars: Record<string, string>): string | null {
  const encoder = new TextEncoder();
  let totalBytes = 0;
  for (const [name, value] of Object.entries(envVars)) {
    const entryBytes = encoder.encode(name).byteLength + encoder.encode(value).byteLength;
    if (entryBytes > CF_CONTAINER_PLATFORM_LIMITS.maxEnvVarBytes) {
      return `env var '${name}' is ${entryBytes} bytes (max ${CF_CONTAINER_PLATFORM_LIMITS.maxEnvVarBytes} bytes)`;
    }
    totalBytes += entryBytes;
    if (totalBytes > CF_CONTAINER_PLATFORM_LIMITS.maxTotalEnvBytes) {
      return `total container env vars exceed ${CF_CONTAINER_PLATFORM_LIMITS.maxTotalEnvBytes} bytes (reached ${totalBytes} bytes at '${name}')`;
    }
  }
  return null;
}

export const INTERNAL_DO_SECRET_HEADER = "x-nano-do-internal-secret";

export const STRIPPED_INBOUND_HEADERS: readonly string[] = [
  "x-nano-enclave-id",
  "x-nano-enclave-slug",
  "x-nano-public-prefix",
  "x-nano-edge-auth",
  "x-nano-edge-credential-id",
  "x-nano-edge-credential-sha256",
  "x-nano-edge-driver-token",
  "x-nano-do-internal-secret",
  "x-nano-wait-for-wake",
  "x-nano-wake-ms",
  "x-nano-enclave-state",
  "x-nano-access-blocked",
  "x-nano-source-type",
  "x-nano-ai-agent",
  // Client address: only the Worker says who is connecting (NAN-6322).
  "x-nano-client-ip",
  "x-nano-client-ip-proof",
  "x-forwarded-for",
  "x-real-ip",
  "true-client-ip",
  "forwarded",
  "x-client-cert",
  "x-client-cert-san",
  "ssl-client-cert",
  "ssl-client-verify",
  "x-mssp-client-verify",
  "x-customer-id",
  "x-ingest-token",
];

export function isValidContainerInstanceType(value: unknown): value is ContainerInstanceType {
  return typeof value === "string" && VALID_INSTANCE_TYPES.has(value as ContainerInstanceType);
}

export function validateEnclaveSlug(slug: string): string | null {
  const s = slug.trim();
  if (s.length < 2 || s.length > 32) {
    return "enclave slug must be between 2 and 32 characters";
  }
  if (!SLUG_RE.test(s) || s.includes("--")) {
    return "enclave slug must be lowercase ASCII alphanumerics and non-consecutive hyphens";
  }
  if (RESERVED_SLUGS.has(s)) {
    return `enclave slug '${s}' is reserved`;
  }
  return null;
}

export function isValidUuid(value: string): boolean {
  return UUID_RE.test(value.trim());
}

export function isValidSha256Hex(value: string): boolean {
  return SHA256_HEX_RE.test(value);
}

export function isValidR2BucketName(name: string): boolean {
  return R2_BUCKET_RE.test(name.trim());
}

export function validateSafeR2Key(enclaveId: string, key: string): string | null {
  const trimmed = key.trim();
  if (!trimmed || trimmed.length > 512) {
    return "R2 object key must be 1..=512 characters";
  }
  if (
    trimmed.startsWith("/") ||
    trimmed.includes("\\") ||
    trimmed.includes("\0") ||
    /[\x00-\x1f\x7f]/.test(trimmed)
  ) {
    return "R2 object key contains forbidden control or path characters";
  }
  const segments = trimmed.split("/");
  if (segments.some((seg) => seg === ".." || seg === "." || seg.length === 0)) {
    return "R2 object key contains invalid path segment";
  }
  const requiredPrefix = `enclaves/${enclaveId}/`;
  if (!trimmed.startsWith(requiredPrefix)) {
    return `R2 object key must stay strictly inside '${requiredPrefix}'`;
  }
  return null;
}

/**
 * Checks whether a customer-supplied enclave proxy path targets forbidden internal routes
 * (`/__internal/*`, `/internal/*`, `/api/internal/*`) after decoding percent-encoding and
 * collapsing slashes.
 */
export function isForbiddenPublicEnclavePath(rawPath: string): boolean {
  let decoded = rawPath;
  try {
    decoded = decodeURIComponent(rawPath);
  } catch {
    return true;
  }
  const normalized = decoded.replace(/\\/g, "/").replace(/\/+/g, "/").toLowerCase();
  return (
    normalized === "/__internal" ||
    normalized.startsWith("/__internal/") ||
    normalized === "/internal" ||
    normalized.startsWith("/internal/") ||
    normalized === "/api/internal" ||
    normalized.startsWith("/api/internal/")
  );
}

/**
 * Checks whether a path targets container DO admin routes (`/__internal/*`), which MUST NEVER
 * be reachable through any proxy path (public or control-plane RPC).
 */
export function isForbiddenContainerAdminPath(rawPath: string): boolean {
  let decoded = rawPath;
  try {
    decoded = decodeURIComponent(rawPath);
  } catch {
    return true;
  }
  const normalized = decoded.replace(/\\/g, "/").replace(/\/+/g, "/").toLowerCase();
  return normalized === "/__internal" || normalized.startsWith("/__internal/");
}

export function defaultSleepPolicyForTier(planTier: string): EnclaveSleepPolicy {
  const tier = planTier.trim().toLowerCase();
  if (tier === "hobby" || tier === "trial" || tier === "free") {
    return {
      scale_to_zero: true,
      sleep_after_secs: 300,
      keep_alive: false,
      wal_flush_interval_secs: 300,
      wal_flush_threshold_bytes: 16 * 1024 * 1024,
      max_wal_bytes: 64 * 1024 * 1024,
    };
  }
  if (tier === "startup") {
    return {
      scale_to_zero: true,
      sleep_after_secs: 600,
      keep_alive: false,
      wal_flush_interval_secs: 120,
      wal_flush_threshold_bytes: 16 * 1024 * 1024,
      max_wal_bytes: 128 * 1024 * 1024,
    };
  }
  if (tier === "growth" || tier === "standard") {
    return {
      scale_to_zero: true,
      sleep_after_secs: 900,
      keep_alive: false,
      wal_flush_interval_secs: 60,
      wal_flush_threshold_bytes: 8 * 1024 * 1024,
      max_wal_bytes: 128 * 1024 * 1024,
    };
  }
  if (tier === "team") {
    return {
      scale_to_zero: false,
      sleep_after_secs: 0,
      keep_alive: true,
      wal_flush_interval_secs: 10,
      wal_flush_threshold_bytes: 4 * 1024 * 1024,
      max_wal_bytes: 192 * 1024 * 1024,
    };
  }
  // `starter` is nano-main's legacy tiers.ts key for Business (50 GB/day, HA/always-on).
  if (
    tier === "business" ||
    tier === "starter" ||
    tier === "pro" ||
    tier === "live" ||
    tier === "enterprise"
  ) {
    return {
      scale_to_zero: false,
      sleep_after_secs: 0,
      keep_alive: true,
      wal_flush_interval_secs: 5,
      wal_flush_threshold_bytes: 4 * 1024 * 1024,
      max_wal_bytes: 256 * 1024 * 1024,
    };
  }
  return {
    scale_to_zero: true,
    sleep_after_secs: 900,
    keep_alive: false,
    wal_flush_interval_secs: 60,
    wal_flush_threshold_bytes: 8 * 1024 * 1024,
    max_wal_bytes: 128 * 1024 * 1024,
  };
}

export function normalizeSleepPolicy(
  raw: Partial<EnclaveSleepPolicy> | undefined,
  planTier: string,
): EnclaveSleepPolicy {
  const base = defaultSleepPolicyForTier(planTier);
  const keepAlive = raw?.keep_alive ?? base.keep_alive;
  const scaleToZero = keepAlive ? false : (raw?.scale_to_zero ?? base.scale_to_zero);
  const sleepAfterSecs = keepAlive
    ? 0
    : clampInt(raw?.sleep_after_secs ?? base.sleep_after_secs, 30, 86_400);
  const walFlushIntervalSecs = clampInt(
    raw?.wal_flush_interval_secs ?? base.wal_flush_interval_secs,
    1,
    3600,
  );
  const walFlushThresholdBytes = clampInt(
    raw?.wal_flush_threshold_bytes ?? base.wal_flush_threshold_bytes,
    64 * 1024,
    64 * 1024 * 1024,
  );
  const maxWalBytes = clampInt(
    raw?.max_wal_bytes ?? base.max_wal_bytes,
    1024 * 1024,
    1024 * 1024 * 1024,
  );
  return {
    scale_to_zero: scaleToZero,
    sleep_after_secs: sleepAfterSecs,
    keep_alive: keepAlive,
    wal_flush_interval_secs: walFlushIntervalSecs,
    wal_flush_threshold_bytes: walFlushThresholdBytes,
    max_wal_bytes: Math.max(maxWalBytes, walFlushThresholdBytes * 2),
  };
}

function clampInt(val: number, min: number, max: number): number {
  if (!Number.isFinite(val)) return min;
  return Math.max(min, Math.min(max, Math.floor(val)));
}

export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  const data = typeof input === "string" ? new TextEncoder().encode(input) : input;
  const digest = await crypto.subtle.digest("SHA-256", data);
  const bytes = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i]!.toString(16).padStart(2, "0");
  }
  return hex;
}

/** Constant-time string comparison (compares full max length to avoid early-exit timing leaks). */
export function constantTimeEqual(a: string, b: string): boolean {
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  const maxLen = Math.max(ab.length, bb.length);
  let diff = ab.length ^ bb.length;
  for (let i = 0; i < maxLen; i++) {
    diff |= (ab[i] ?? 0) ^ (bb[i] ?? 0);
  }
  return diff === 0;
}

export function extractBearerToken(headers: Headers): string | null {
  const auth = headers.get("authorization");
  if (!auth) return null;
  const trimmed = auth.trim();
  const spaceIdx = trimmed.search(/\s/);
  if (spaceIdx <= 0) return null;
  const scheme = trimmed.slice(0, spaceIdx).toLowerCase();
  if (scheme !== "bearer") return null;
  const tok = trimmed.slice(spaceIdx + 1).trim();
  return tok.length > 0 ? tok : null;
}

/** Extracts ingest token from Authorization: Bearer|Splunk <token> or X-Ingest-Token. */
export function extractIngestToken(headers: Headers): string | null {
  const auth = headers.get("authorization");
  if (auth) {
    const trimmed = auth.trim();
    const spaceIdx = trimmed.search(/\s/);
    if (spaceIdx > 0) {
      const scheme = trimmed.slice(0, spaceIdx).toLowerCase();
      if (scheme === "bearer" || scheme === "splunk") {
        const tok = trimmed.slice(spaceIdx + 1).trim();
        if (tok.length > 0) return tok;
      }
    }
  }
  const alt = headers.get("x-ingest-token")?.trim();
  return alt && alt.length > 0 ? alt : null;
}

/** Extracts X-Customer-Id header, rejecting missing, malformed, or comma-joined duplicates. */
export function extractCustomerId(headers: Headers): { value?: string; error?: string } {
  const raw = headers.get("x-customer-id");
  if (!raw) return { error: "X-Customer-Id header is required" };
  if (raw.includes(",")) {
    return { error: "duplicate X-Customer-Id header is not allowed" };
  }
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 128 || /[\s\x00-\x1f\x7f]/.test(trimmed)) {
    return { error: "X-Customer-Id header contains invalid characters" };
  }
  return { value: trimmed };
}

/**
 * Extracts optional collector source type from `X-Source-Type` or `X-Splunk-Sourcetype`
 * (trimmed, printable ASCII 0x20..=0x7e, max 128 chars).
 */
export function extractSourceType(headers: Headers): string | null {
  const candidate =
    headers.get("x-source-type")?.trim() || headers.get("x-splunk-sourcetype")?.trim() || "";
  if (!candidate) return null;
  let cleaned = "";
  for (let i = 0; i < candidate.length && cleaned.length < MAX_SOURCE_TYPE_LEN; i++) {
    const code = candidate.charCodeAt(i);
    if (code >= 0x20 && code <= 0x7e) {
      cleaned += candidate[i]!;
    }
  }
  cleaned = cleaned.trim();
  return cleaned.length > 0 ? cleaned : null;
}

/** Strictly parses spiffe://<trust_domain>/tenant/<enclave_uuid>. */
export function parseSpiffeTenantUri(
  uri: string,
  expectedTrustDomain?: string,
): { trustDomain: string; enclaveId: string } | { error: string } {
  const trimmed = uri.trim();
  if (!trimmed.startsWith("spiffe://")) {
    return { error: "SAN URI does not start with spiffe://" };
  }
  const rest = trimmed.slice("spiffe://".length);
  const slashIdx = rest.indexOf("/");
  if (slashIdx <= 0) {
    return { error: "SPIFFE URI missing path" };
  }
  const trustDomain = rest.slice(0, slashIdx);
  const path = rest.slice(slashIdx + 1);
  if (trustDomain.length > 255 || !/^[a-z0-9._-]+$/.test(trustDomain)) {
    return { error: "invalid SPIFFE trust domain" };
  }
  if (expectedTrustDomain && trustDomain !== expectedTrustDomain) {
    return { error: "SPIFFE trust domain mismatch" };
  }
  if (!path.startsWith("tenant/")) {
    return { error: "SPIFFE URI path does not match /tenant/<uuid>" };
  }
  const enclaveId = path.slice("tenant/".length);
  if (enclaveId.includes("/") || !isValidUuid(enclaveId)) {
    return { error: "invalid SPIFFE tenant UUID" };
  }
  return { trustDomain, enclaveId };
}

/**
 * Extracts verified, non-revoked Cloudflare mTLS client cert SHA-256 fingerprint using
 * Cloudflare Workers' real `request.cf.tlsClientAuth` fields (`certPresented`, `certVerified`,
 * `certRevoked`, `certFingerprintSHA256`).
 */
export function extractVerifiedCloudflareMtlsClient(
  request: Request,
): { fingerprintSha256?: string; subjectCn?: string; error?: string } {
  const cf = (request as Request & { cf?: Record<string, unknown> }).cf;
  const tls = cf?.tlsClientAuth as Record<string, unknown> | undefined;
  if (!tls || tls.certPresented !== "1") {
    return {};
  }
  if (tls.certVerified !== "SUCCESS") {
    return { error: "client TLS certificate failed verification" };
  }
  // Fail closed on revoked or indeterminate certificate revocation state.
  if (tls.certRevoked !== "0") {
    return { error: "client TLS certificate is revoked or revocation status unverified" };
  }
  const rawFp =
    typeof tls.certFingerprintSHA256 === "string"
      ? tls.certFingerprintSHA256.trim().toLowerCase().replace(/:/g, "")
      : "";
  if (!isValidSha256Hex(rawFp)) {
    return { error: "client TLS certificate missing valid SHA-256 fingerprint" };
  }
  const subjectCn =
    typeof tls.certSubjectDNCN === "string" && tls.certSubjectDNCN.trim().length > 0
      ? tls.certSubjectDNCN.trim()
      : undefined;
  return { fingerprintSha256: rawFp, subjectCn };
}

/** Resolves any certificate fingerprint pin configured on an ingest credential. */
export function resolveCredentialPinnedFingerprint(
  cred: EnclaveIngestCredential,
): { pinnedSha256?: string; unsupportedPin?: boolean } {
  if (typeof cred.cert_fingerprint_sha256 === "string" && cred.cert_fingerprint_sha256.trim()) {
    const clean = cred.cert_fingerprint_sha256.trim().toLowerCase().replace(/:/g, "");
    return isValidSha256Hex(clean) ? { pinnedSha256: clean } : { unsupportedPin: true };
  }
  if (typeof cred.cert_san_uri === "string" && cred.cert_san_uri.trim()) {
    const raw = cred.cert_san_uri.trim().toLowerCase();
    if (raw.startsWith("sha256:")) {
      const clean = raw.slice("sha256:".length).replace(/:/g, "");
      return isValidSha256Hex(clean) ? { pinnedSha256: clean } : { unsupportedPin: true };
    }
    // Non-fingerprint SAN pins cannot be verified from Cloudflare's tlsClientAuth object:
    // fail closed rather than silently bypassing certificate pinning.
    return { unsupportedPin: true };
  }
  return {};
}

/**
 * Constant-time verification of an ingest credential across ALL active credentials
 * for a single enclave (scans full list without early exit).
 */
export async function verifyEnclaveIngestCredential(
  activeCredentials: readonly EnclaveIngestCredential[],
  providedToken: string,
  verifiedMtlsFingerprintSha256: string | undefined,
  precomputedTokenSha256?: string,
): Promise<EnclaveIngestCredential | null> {
  const providedHash = precomputedTokenSha256 ?? (await sha256Hex(providedToken));
  let matched: EnclaveIngestCredential | null = null;
  for (const cred of activeCredentials) {
    const tokenOk = constantTimeEqual(providedHash, cred.token_sha256.toLowerCase());
    const pin = resolveCredentialPinnedFingerprint(cred);
    const certOk = pin.unsupportedPin
      ? false
      : pin.pinnedSha256 === undefined ||
        (verifiedMtlsFingerprintSha256 !== undefined &&
          constantTimeEqual(verifiedMtlsFingerprintSha256, pin.pinnedSha256));
    if (tokenOk && certOk && matched === null) {
      matched = cred;
    }
  }
  return matched;
}

/** Verifies Control Plane -> Edge Driver Bearer authentication fail-closed. */
export async function verifyDriverAuth(
  request: Request,
  configuredSecret: string | undefined,
): Promise<{ ok: true } | { ok: false; status: number; code: string; message: string }> {
  const secret = configuredSecret?.trim() ?? "";
  if (secret.length < MIN_DRIVER_TOKEN_LEN) {
    return {
      ok: false,
      status: 503,
      code: "driver_auth_unconfigured",
      message: "CF_EDGE_DRIVER_TOKEN is not configured (>= 32 chars required)",
    };
  }
  const provided = extractBearerToken(request.headers);
  if (!provided) {
    return {
      ok: false,
      status: 401,
      code: "unauthorized",
      message: "missing Bearer driver credential",
    };
  }
  const [a, b] = await Promise.all([sha256Hex(provided), sha256Hex(secret)]);
  if (!constantTimeEqual(a, b)) {
    return {
      ok: false,
      status: 401,
      code: "unauthorized",
      message: "invalid driver credential",
    };
  }
  return { ok: true };
}

/** Verifies Worker-internal DO secret header (`X-Nano-Do-Internal-Secret`) fail-closed. */
export async function verifyInternalDoSecret(
  request: Request,
  configuredSecret: string | undefined,
): Promise<boolean> {
  const secret = configuredSecret?.trim() ?? "";
  if (secret.length < MIN_DRIVER_TOKEN_LEN) return false;
  const provided = request.headers.get(INTERNAL_DO_SECRET_HEADER)?.trim() ?? "";
  if (!provided) return false;
  const [a, b] = await Promise.all([sha256Hex(provided), sha256Hex(secret)]);
  return constantTimeEqual(a, b);
}

/** The client address the Worker measured, and proof that the current Worker measured it. */
export const CLIENT_IP_HEADER = "x-nano-client-ip";
export const CLIENT_IP_PROOF_HEADER = "x-nano-client-ip-proof";

/**
 * What the Worker sends with the client address (NAN-6322). An older Worker passes a client's own
 * `x-nano-client-ip` through, so the enclave must not believe the address without this. It is
 * derived from the shared secret, not the secret itself: an older Durable Object would hand it on
 * to the customer's container. `null` when the secret is not configured.
 */
export async function clientIpProof(
  configuredSecret: string | undefined,
  enclaveId: string,
  clientIp: string,
): Promise<string | null> {
  const secret = configuredSecret?.trim() ?? "";
  if (secret.length < MIN_DRIVER_TOKEN_LEN) return null;
  const enc = new TextEncoder();
  const algorithm = { name: "HMAC", hash: "SHA-256" };
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), algorithm, false, ["sign"]);
  const mac = await crypto.subtle.sign("HMAC", key, enc.encode(`client-ip\n${enclaveId}\n${clientIp}`));
  return Array.from(new Uint8Array(mac), (b) => b.toString(16).padStart(2, "0")).join("");
}

/** Copies inbound headers while stripping all client-spoofable internal/mTLS headers. */
export function sanitizeForwardHeaders(inbound: Headers): Headers {
  const out = new Headers();
  inbound.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (STRIPPED_INBOUND_HEADERS.includes(lower)) return;
    if (lower === "host" || lower === "cf-connecting-ip" || lower === "cf-ray") return;
    out.append(key, value);
  });
  return out;
}

export function estimateEventCount(payload: Uint8Array, contentType: string): number {
  if (payload.byteLength === 0) return 0;
  const ct = contentType.toLowerCase();
  if (ct.includes("ndjson") || ct.includes("text/plain") || ct.includes("json")) {
    let lines = 0;
    let hasNonWsOnLine = false;
    for (let i = 0; i < payload.length; i++) {
      const b = payload[i]!;
      if (b === 0x0a) {
        if (hasNonWsOnLine) lines++;
        hasNonWsOnLine = false;
      } else if (b !== 0x20 && b !== 0x0d && b !== 0x09) {
        hasNonWsOnLine = true;
      }
    }
    if (hasNonWsOnLine) lines++;
    return Math.max(1, lines);
  }
  return 1;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, Math.min(i + chunkSize, bytes.length));
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

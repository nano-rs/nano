import { constantTimeEqual } from "./auth.js";
import type { ConsoleAccessMode, EnclaveConsoleAccessPolicy } from "./types.js";

const VALID_MODES = new Set<ConsoleAccessMode>([
  "ip_allowlist",
  "private_tunnel",
  "hybrid_private",
  "public_opt_in",
]);

/** Single-label Cloudflare Access team domain (`<team>.cloudflareaccess.com`), aligned with Rust. */
const CF_ACCESS_DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.cloudflareaccess\.com$/i;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

/** Minimum CIDR prefix lengths preventing `0.0.0.0/1 + 128.0.0.0/1` wildcard bypasses. */
export const MIN_IPV4_CIDR_PREFIX = 8;
export const MIN_IPV6_CIDR_PREFIX = 32;

export function defaultConsoleAccessPolicy(
  initialAllowedCidrs: string[] = [],
): EnclaveConsoleAccessPolicy {
  return {
    // Fail-closed OOTB: SIEM console is NEVER exposed to 0.0.0.0/0 by default.
    // Empty `allowed_cidrs` blocks all public console traffic with 403 until the customer
    // allowlists their office/VPN IP(s) or attaches a Private Tunnel (Cloudflare Access/WARP/mTLS).
    mode: "ip_allowlist",
    allowed_cidrs: initialAllowedCidrs,
    ingest_allowed_cidrs: [],
    cf_access_team_domain: null,
    cf_access_aud: null,
    require_mtls: false,
    allowed_mtls_fingerprints: [],
    cf_tunnel_id: null,
    cf_tunnel_hostname: null,
  };
}

/** Formats a 32-bit unsigned IPv4 bigint into canonical dotted-quad notation. */
function formatIpv4(v: bigint): string {
  return [
    Number((v >> 24n) & 0xffn),
    Number((v >> 16n) & 0xffn),
    Number((v >> 8n) & 0xffn),
    Number(v & 0xffn),
  ].join(".");
}

/** Parses an IPv4 dotted-quad into a 32-bit unsigned bigint, or returns null. */
export function parseIpv4(raw: string): bigint | null {
  const parts = raw.trim().split(".");
  if (parts.length !== 4) return null;
  let acc = 0n;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith("0")) return null;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    acc = (acc << 8n) | BigInt(n);
  }
  return acc;
}

/** Parses an IPv6 address (supporting `::` compression and embedded IPv4) into a 128-bit bigint. */
export function parseIpv6(raw: string): bigint | null {
  let s = raw.trim().toLowerCase();
  if (s.startsWith("[") && s.endsWith("]")) {
    s = s.slice(1, -1);
  }
  const zoneIdx = s.indexOf("%");
  if (zoneIdx >= 0) s = s.slice(0, zoneIdx);
  if (!s || !s.includes(":")) return null;

  // Handle IPv4-embedded suffix (e.g. ::ffff:203.0.113.5)
  const lastColon = s.lastIndexOf(":");
  const tail = s.slice(lastColon + 1);
  if (tail.includes(".")) {
    const v4 = parseIpv4(tail);
    if (v4 === null) return null;
    const hi = Number((v4 >> 16n) & 0xffffn).toString(16);
    const lo = Number(v4 & 0xffffn).toString(16);
    s = `${s.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const dblSplit = s.split("::");
  if (dblSplit.length > 2) return null;

  const parseGroups = (part: string): number[] | null => {
    if (!part) return [];
    const groups = part.split(":");
    const out: number[] = [];
    for (const g of groups) {
      if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
      out.push(parseInt(g, 16));
    }
    return out;
  };

  let groups: number[];
  if (dblSplit.length === 2) {
    const left = parseGroups(dblSplit[0]!);
    const right = parseGroups(dblSplit[1]!);
    if (!left || !right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...new Array<number>(missing).fill(0), ...right];
  } else {
    const parsed = parseGroups(dblSplit[0]!);
    if (!parsed || parsed.length !== 8) return null;
    groups = parsed;
  }

  let acc = 0n;
  for (const g of groups) {
    acc = (acc << 16n) | BigInt(g);
  }
  return acc;
}

export interface ParsedIp {
  family: 4 | 6;
  value: bigint;
  wasIpv4Mapped?: boolean;
}

export function parseIp(raw: string): ParsedIp | null {
  const trimmed = raw.trim();
  const v4 = parseIpv4(trimmed);
  if (v4 !== null) return { family: 4, value: v4 };
  const v6 = parseIpv6(trimmed);
  if (v6 !== null) {
    // Normalize IPv4-mapped IPv6 (::ffff:0:0/96) to IPv4 so IPv4 allowlists match consistently.
    if (v6 >> 32n === 0xffffn) {
      return { family: 4, value: v6 & 0xffff_ffffn, wasIpv4Mapped: true };
    }
    return { family: 6, value: v6 };
  }
  return null;
}

export interface ParsedCidr {
  family: 4 | 6;
  network: bigint;
  prefixLen: number;
  normalized: string;
}

/**
 * Strictly validates an IPv4 or IPv6 CIDR (or bare IP normalized to `/32` or `/128`).
 * - Normalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d` or `::ffff:a.b.c.d/128`) to canonical IPv4.
 * - Rejects overly broad / wildcard prefixes (`< /8` IPv4, `< /32` IPv6) fail-closed so
 *   `0.0.0.0/0` or split-world `0.0.0.0/1 + 128.0.0.0/1` cannot be smuggled into an allowlist.
 */
export function parseStrictCidr(raw: string): ParsedCidr | { error: string } {
  const s = raw.trim();
  if (!s || s.length > 64 || /[\s\x00-\x1f\x7f]/.test(s)) {
    return { error: `invalid CIDR '${raw}'` };
  }
  const slashIdx = s.indexOf("/");
  const ipPart = slashIdx >= 0 ? s.slice(0, slashIdx) : s;
  const parsedIp = parseIp(ipPart);
  if (!parsedIp) {
    return { error: `invalid IP address in CIDR '${raw}'` };
  }
  const bits = parsedIp.family === 4 ? 32 : 128;
  const minPrefix = parsedIp.family === 4 ? MIN_IPV4_CIDR_PREFIX : MIN_IPV6_CIDR_PREFIX;
  let prefixLen = bits;
  if (slashIdx >= 0) {
    const pfxStr = s.slice(slashIdx + 1);
    if (!/^\d{1,3}$/.test(pfxStr)) {
      return { error: `invalid prefix length in CIDR '${raw}'` };
    }
    prefixLen = Number(pfxStr);
    // Map IPv4-mapped IPv6 prefix lengths (/96..=/128) cleanly into IPv4 (/0..=/32).
    if (parsedIp.wasIpv4Mapped && prefixLen >= 96 && prefixLen <= 128) {
      prefixLen = prefixLen - 96;
    }
    if (prefixLen < minPrefix || prefixLen > bits) {
      return {
        error: `CIDR prefix /${prefixLen} must be in ${minPrefix}..=${bits} (wildcards and overly broad ranges are forbidden in allowlists)`,
      };
    }
  }
  const shift = BigInt(bits - prefixLen);
  const mask = (((1n << BigInt(bits)) - 1n) >> shift) << shift;
  const canonicalHost = parsedIp.family === 4 ? formatIpv4(parsedIp.value) : ipPart.toLowerCase();
  return {
    family: parsedIp.family,
    network: parsedIp.value & mask,
    prefixLen,
    normalized: `${canonicalHost}/${prefixLen}`,
  };
}

export function ipMatchesCidr(ip: ParsedIp, cidr: ParsedCidr): boolean {
  if (ip.family !== cidr.family) return false;
  const bits = ip.family === 4 ? 32 : 128;
  const shift = BigInt(bits - cidr.prefixLen);
  const mask = (((1n << BigInt(bits)) - 1n) >> shift) << shift;
  return (ip.value & mask) === cidr.network;
}

export function ipMatchesAnyCidr(rawIp: string, cidrs: readonly string[]): boolean {
  const ip = parseIp(rawIp);
  if (!ip) return false;
  for (const c of cidrs) {
    const parsed = parseStrictCidr(c);
    if (!("error" in parsed) && ipMatchesCidr(ip, parsed)) {
      return true;
    }
  }
  return false;
}

export function validateConsoleAccessPolicy(
  raw: Partial<EnclaveConsoleAccessPolicy> | undefined,
): { policy: EnclaveConsoleAccessPolicy } | { error: string } {
  if (!raw) {
    return { policy: defaultConsoleAccessPolicy() };
  }
  const mode = raw.mode ?? "ip_allowlist";
  if (!VALID_MODES.has(mode)) {
    return { error: `unsupported console_access.mode '${String(mode)}'` };
  }
  const normalizeCidrs = (list: unknown, field: string): string[] | { error: string } => {
    if (list === undefined || list === null) return [];
    if (!Array.isArray(list)) return { error: `${field} must be an array of CIDRs` };
    if (list.length > 128) return { error: `${field} exceeds maximum 128 entries` };
    const out: string[] = [];
    for (const item of list) {
      if (typeof item !== "string") return { error: `${field} entries must be strings` };
      const parsed = parseStrictCidr(item);
      if ("error" in parsed) return { error: `${field}: ${parsed.error}` };
      if (!out.includes(parsed.normalized)) out.push(parsed.normalized);
    }
    return out;
  };

  const allowedCidrs = normalizeCidrs(raw.allowed_cidrs, "allowed_cidrs");
  if (!Array.isArray(allowedCidrs)) return allowedCidrs;
  const ingestAllowedCidrs = normalizeCidrs(raw.ingest_allowed_cidrs, "ingest_allowed_cidrs");
  if (!Array.isArray(ingestAllowedCidrs)) return ingestAllowedCidrs;

  const teamDomain = raw.cf_access_team_domain?.trim().toLowerCase() || null;
  if (teamDomain && !CF_ACCESS_DOMAIN_RE.test(teamDomain)) {
    return {
      error: "cf_access_team_domain must match single-label <team>.cloudflareaccess.com",
    };
  }
  const aud = raw.cf_access_aud?.trim() || null;
  if (aud && (aud.length < 16 || aud.length > 128 || /[\s\x00-\x1f\x7f]/.test(aud))) {
    return { error: "cf_access_aud must be 16..=128 non-whitespace characters" };
  }
  if ((teamDomain && !aud) || (!teamDomain && aud)) {
    return { error: "cf_access_team_domain and cf_access_aud must both be set together" };
  }

  const fps: string[] = [];
  if (raw.allowed_mtls_fingerprints) {
    if (!Array.isArray(raw.allowed_mtls_fingerprints) || raw.allowed_mtls_fingerprints.length > 64) {
      return { error: "allowed_mtls_fingerprints must be an array of <= 64 SHA-256 hex strings" };
    }
    for (const fp of raw.allowed_mtls_fingerprints) {
      const clean = String(fp).trim().toLowerCase().replace(/:/g, "");
      if (!SHA256_HEX_RE.test(clean)) {
        return { error: `invalid mTLS SHA-256 fingerprint '${String(fp)}'` };
      }
      if (!fps.includes(clean)) fps.push(clean);
    }
  }

  const requireMtls = Boolean(raw.require_mtls);
  if (requireMtls && fps.length === 0) {
    return {
      error:
        "require_mtls=true requires at least one pinned SHA-256 certificate fingerprint in allowed_mtls_fingerprints",
    };
  }
  if (mode === "public_opt_in" && (requireMtls || teamDomain !== null || aud !== null)) {
    return {
      error:
        "mode='public_opt_in' cannot be combined with require_mtls or Cloudflare Access settings",
    };
  }
  if (mode === "private_tunnel" && !teamDomain && !requireMtls) {
    return {
      error:
        "mode='private_tunnel' requires Cloudflare Access (cf_access_team_domain + cf_access_aud) and/or require_mtls=true",
    };
  }

  const cfTunnelId = raw.cf_tunnel_id?.trim() || null;
  if (cfTunnelId && !/^[0-9a-f-]{32,64}$/i.test(cfTunnelId)) {
    return { error: "cf_tunnel_id must be a valid Cloudflare Tunnel UUID" };
  }
  const cfTunnelHostname = raw.cf_tunnel_hostname?.trim().toLowerCase() || null;
  if (cfTunnelHostname && !/^[a-z0-9][a-z0-9.-]{2,252}[a-z0-9]$/.test(cfTunnelHostname)) {
    return { error: "cf_tunnel_hostname must be a valid DNS hostname" };
  }

  return {
    policy: {
      mode,
      allowed_cidrs: allowedCidrs,
      ingest_allowed_cidrs: ingestAllowedCidrs,
      cf_access_team_domain: teamDomain,
      cf_access_aud: aud,
      require_mtls: requireMtls,
      allowed_mtls_fingerprints: fps,
      cf_tunnel_id: cfTunnelId,
      cf_tunnel_hostname: cfTunnelHostname,
    },
  };
}

// ============================================================================
// Cloudflare Zero Trust Access JWT (RS256) Verification + JWKS Cache
// ============================================================================

interface CachedJwks {
  fetchedAtMs: number;
  keys: JsonWebKey[];
}

const jwksCache = new Map<string, CachedJwks>();
const JWKS_TTL_MS = 5 * 60 * 1000;

export function clearAccessJwksCacheForTest(): void {
  jwksCache.clear();
}

function base64UrlToBytes(input: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*={0,2}$/.test(input)) {
    throw new Error("invalid base64url characters");
  }
  const padded =
    input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (input.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

async function fetchAccessJwks(
  teamDomain: string,
  fetcher: typeof fetch = fetch,
  forceRefresh = false,
): Promise<JsonWebKey[]> {
  const now = Date.now();
  const cached = jwksCache.get(teamDomain);
  if (!forceRefresh && cached && now - cached.fetchedAtMs < JWKS_TTL_MS) {
    return cached.keys;
  }
  const resp = await fetcher(`https://${teamDomain}/cdn-cgi/access/certs`, {
    headers: { Accept: "application/json" },
  });
  if (!resp.ok) {
    throw new Error(`failed fetching Cloudflare Access JWKS (HTTP ${resp.status})`);
  }
  const doc = (await resp.json()) as { keys?: JsonWebKey[] };
  const keys = Array.isArray(doc.keys) ? doc.keys : [];
  jwksCache.set(teamDomain, { fetchedAtMs: now, keys });
  return keys;
}

export async function verifyCloudflareAccessJwt(
  jwt: string,
  teamDomain: string,
  expectedAud: string,
  options?: { nowSecs?: number; jwksOverride?: JsonWebKey[]; fetcher?: typeof fetch },
): Promise<{ valid: true; sub?: string; email?: string } | { valid: false; reason: string }> {
  const parts = jwt.trim().split(".");
  if (parts.length !== 3) {
    return { valid: false, reason: "malformed Cloudflare Access JWT" };
  }
  let header: { alg?: string; kid?: string };
  let payload: {
    aud?: string | string[];
    iss?: string;
    exp?: number;
    nbf?: number;
    sub?: string;
    email?: string;
  };
  let signature: Uint8Array;
  try {
    const parsedHeader = JSON.parse(new TextDecoder().decode(base64UrlToBytes(parts[0]!)));
    const parsedPayload = JSON.parse(new TextDecoder().decode(base64UrlToBytes(parts[1]!)));
    if (
      !parsedHeader ||
      typeof parsedHeader !== "object" ||
      Array.isArray(parsedHeader) ||
      !parsedPayload ||
      typeof parsedPayload !== "object" ||
      Array.isArray(parsedPayload)
    ) {
      return { valid: false, reason: "JWT header and payload must be JSON objects" };
    }
    header = parsedHeader as typeof header;
    payload = parsedPayload as typeof payload;
    signature = base64UrlToBytes(parts[2]!);
  } catch {
    return { valid: false, reason: "invalid JWT encoding" };
  }
  if (header.alg !== "RS256") {
    return { valid: false, reason: `unsupported JWT alg '${String(header.alg)}' (RS256 required)` };
  }
  const nowSecs = options?.nowSecs ?? Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== "number" || payload.exp <= nowSecs) {
    return { valid: false, reason: "Cloudflare Access JWT expired" };
  }
  if (typeof payload.nbf === "number" && payload.nbf > nowSecs + 60) {
    return { valid: false, reason: "Cloudflare Access JWT not yet valid" };
  }
  const expectedIss = `https://${teamDomain}`;
  if (payload.iss !== expectedIss) {
    return { valid: false, reason: "Cloudflare Access JWT issuer mismatch" };
  }
  const audList = Array.isArray(payload.aud) ? payload.aud : payload.aud ? [payload.aud] : [];
  if (!audList.includes(expectedAud)) {
    return { valid: false, reason: "Cloudflare Access JWT audience mismatch" };
  }

  let keys: JsonWebKey[];
  try {
    keys = options?.jwksOverride ?? (await fetchAccessJwks(teamDomain, options?.fetcher, false));
  } catch (err) {
    return { valid: false, reason: err instanceof Error ? err.message : "JWKS fetch failed" };
  }

  let candidateKeys = header.kid
    ? keys.filter((k) => (k as { kid?: string }).kid === header.kid)
    : keys;

  // Handle Cloudflare Access signing key rotation gracefully: if a cached JWKS lacks `kid`,
  // perform one forced refetch before failing verification.
  if (header.kid && candidateKeys.length === 0 && !options?.jwksOverride) {
    try {
      keys = await fetchAccessJwks(teamDomain, options?.fetcher, true);
      candidateKeys = keys.filter((k) => (k as { kid?: string }).kid === header.kid);
    } catch {
      // Fall through to verification failure.
    }
  }

  const signingInput = new TextEncoder().encode(`${parts[0]!}.${parts[1]!}`);

  for (const jwk of candidateKeys) {
    try {
      const cryptoKey = await crypto.subtle.importKey(
        "jwk",
        jwk,
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        false,
        ["verify"],
      );
      const ok = await crypto.subtle.verify(
        "RSASSA-PKCS1-v1_5",
        cryptoKey,
        signature,
        signingInput,
      );
      if (ok) {
        return { valid: true, sub: payload.sub, email: payload.email };
      }
    } catch {
      continue;
    }
  }
  return { valid: false, reason: "Cloudflare Access JWT signature verification failed" };
}

/**
 * Authoritatively extracts the connecting client IP from Cloudflare's edge-injected
 * `CF-Connecting-IP` header. Never falls back to spoofable `X-Forwarded-For`.
 */
export function extractEdgeClientIp(request: Request): string | null {
  const raw = request.headers.get("cf-connecting-ip")?.trim();
  if (!raw || raw.includes(",")) return null;
  return parseIp(raw) ? raw : null;
}

function checkVerifiedMtlsForConsole(
  request: Request,
  allowedFingerprints: readonly string[],
): boolean {
  if (allowedFingerprints.length === 0) {
    // Fail closed: require explicit per-enclave certificate fingerprint pins so another tenant's
    // cert trusted by the same Cloudflare zone can NEVER authenticate this enclave.
    return false;
  }
  const cf = (request as Request & { cf?: Record<string, unknown> }).cf;
  const tls = cf?.tlsClientAuth as Record<string, unknown> | undefined;
  if (!tls || tls.certPresented !== "1" || tls.certVerified !== "SUCCESS") {
    return false;
  }
  if (tls.certRevoked !== "0") {
    return false;
  }
  const fp =
    typeof tls.certFingerprintSHA256 === "string"
      ? tls.certFingerprintSHA256.trim().toLowerCase().replace(/:/g, "")
      : "";
  if (fp.length !== 64) {
    return false;
  }
  let matched = false;
  for (const allowed of allowedFingerprints) {
    if (constantTimeEqual(fp, allowed.trim().toLowerCase().replace(/:/g, ""))) {
      matched = true;
    }
  }
  return matched;
}

export interface ConsoleAccessDecision {
  allowed: boolean;
  via?: "public_opt_in" | "ip_allowlist" | "cf_access_tunnel" | "mtls_tunnel";
  reason?: string;
}

/**
 * Evaluates a customer enclave's console access policy AT THE CLOUDFLARE EDGE before waking
 * `EnclaveContainerDO`. Unapproved scanners and public internet traffic are dropped with
 * HTTP 403 at $0 container compute cost.
 */
export async function evaluateConsoleAccess(
  request: Request,
  policy: EnclaveConsoleAccessPolicy | undefined,
  options?: { jwksOverride?: JsonWebKey[]; nowSecs?: number; fetcher?: typeof fetch },
): Promise<ConsoleAccessDecision> {
  const effective = policy ?? defaultConsoleAccessPolicy();
  if (effective.mode === "public_opt_in") {
    return { allowed: true, via: "public_opt_in" };
  }

  const clientIp = extractEdgeClientIp(request);
  const ipOk =
    clientIp !== null &&
    effective.allowed_cidrs.length > 0 &&
    ipMatchesAnyCidr(clientIp, effective.allowed_cidrs);

  let cfAccessOk = false;
  if (effective.cf_access_team_domain && effective.cf_access_aud) {
    const jwt = request.headers.get("cf-access-jwt-assertion")?.trim();
    if (jwt) {
      const verified = await verifyCloudflareAccessJwt(
        jwt,
        effective.cf_access_team_domain,
        effective.cf_access_aud,
        options,
      );
      cfAccessOk = verified.valid;
    }
  }

  const mtlsOk = effective.require_mtls
    ? checkVerifiedMtlsForConsole(request, effective.allowed_mtls_fingerprints)
    : false;

  if (effective.mode === "ip_allowlist") {
    if (!ipOk) {
      return {
        allowed: false,
        reason:
          effective.allowed_cidrs.length === 0
            ? "SIEM console is locked down (no allowed IPs or private tunnel configured yet)"
            : "source IP is not in this enclave's console IP allowlist",
      };
    }
    if (effective.require_mtls && !mtlsOk) {
      return {
        allowed: false,
        reason: "verified non-revoked pinned client mTLS certificate required for this enclave",
      };
    }
    if (effective.cf_access_team_domain && !cfAccessOk) {
      return { allowed: false, reason: "valid Cloudflare Access JWT required for this enclave" };
    }
    return { allowed: true, via: "ip_allowlist" };
  }

  if (effective.mode === "private_tunnel") {
    const hasAccess = Boolean(effective.cf_access_team_domain && effective.cf_access_aud);
    if (hasAccess && !cfAccessOk) {
      return {
        allowed: false,
        reason: "private tunnel access requires a verified Cloudflare Access / WARP session",
      };
    }
    if (effective.require_mtls && !mtlsOk) {
      return {
        allowed: false,
        reason: "private tunnel access requires a verified non-revoked pinned client mTLS certificate",
      };
    }
    if (!hasAccess && !effective.require_mtls) {
      return { allowed: false, reason: "private tunnel authentication is not configured" };
    }
    return { allowed: true, via: hasAccess ? "cf_access_tunnel" : "mtls_tunnel" };
  }

  // hybrid_private: allow EITHER verified private tunnel (CF Access / mTLS) OR allowlisted VPN/office IP.
  if (cfAccessOk) {
    return { allowed: true, via: "cf_access_tunnel" };
  }
  if (effective.require_mtls && mtlsOk) {
    return { allowed: true, via: "mtls_tunnel" };
  }
  if (ipOk) {
    return { allowed: true, via: "ip_allowlist" };
  }
  return {
    allowed: false,
    reason:
      "console access requires either a private tunnel session (Cloudflare Access/WARP/mTLS) or an allowlisted IP",
  };
}

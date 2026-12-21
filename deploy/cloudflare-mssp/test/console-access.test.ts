import { describe, expect, it } from "vitest";
import {
  clearAccessJwksCacheForTest,
  defaultConsoleAccessPolicy,
  evaluateConsoleAccess,
  ipMatchesAnyCidr,
  parseStrictCidr,
  validateConsoleAccessPolicy,
  verifyCloudflareAccessJwt,
} from "../src/console-access.js";

function b64url(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

async function mintTestRs256Jwt(payload: Record<string, unknown>, kid = "test-kid-1") {
  const keyPair = (await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const pubJwk = (await crypto.subtle.exportKey("jwk", keyPair.publicKey)) as JsonWebKey & {
    kid?: string;
  };
  pubJwk.kid = kid;
  const headerB64 = b64url(new TextEncoder().encode(JSON.stringify({ alg: "RS256", typ: "JWT", kid })));
  const payloadB64 = b64url(new TextEncoder().encode(JSON.stringify(payload)));
  const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  const sig = new Uint8Array(
    await crypto.subtle.sign("RSASSA-PKCS1-v1_5", keyPair.privateKey, signingInput),
  );
  return { jwt: `${headerB64}.${payloadB64}.${b64url(sig)}`, pubJwk };
}

describe("Private Console Access (IP allowlist + Cloudflare Access Private Tunnel + mTLS)", () => {
  it("forbids wildcard /0 AND split-world /1../7 IPv4 & < /32 IPv6 bypasses and normalizes IPv4-mapped IPv6", () => {
    expect("error" in parseStrictCidr("0.0.0.0/0")).toBe(true);
    expect("error" in parseStrictCidr("0.0.0.0/1")).toBe(true);
    expect("error" in parseStrictCidr("128.0.0.0/1")).toBe(true);
    expect("error" in parseStrictCidr("10.0.0.0/7")).toBe(true);
    expect("error" in parseStrictCidr("::/0")).toBe(true);
    expect("error" in parseStrictCidr("::/1")).toBe(true);
    expect("error" in parseStrictCidr("2001:db8::/31")).toBe(true);
    expect("error" in parseStrictCidr("203.0.113.5/33")).toBe(true);
    expect("error" in parseStrictCidr("not-an-ip/24")).toBe(true);

    // Valid IPv4-mapped IPv6 CIDR (e.g. from dual-stack Node server) normalizes cleanly to IPv4 /32.
    const mapped = parseStrictCidr("::ffff:203.0.113.5/128");
    expect("error" in mapped).toBe(false);
    if (!("error" in mapped)) {
      expect(mapped.normalized).toBe("203.0.113.5/32");
    }

    expect(ipMatchesAnyCidr("203.0.113.42", ["203.0.113.0/24"])).toBe(true);
    expect(ipMatchesAnyCidr("203.0.114.42", ["203.0.113.0/24"])).toBe(false);
    expect(ipMatchesAnyCidr("::ffff:203.0.113.42", ["203.0.113.0/24"])).toBe(true);
    expect(ipMatchesAnyCidr("2001:db8:abcd::12", ["2001:db8:abcd::/48"])).toBe(true);
    expect(ipMatchesAnyCidr("2001:db8:ffff::12", ["2001:db8:abcd::/48"])).toBe(false);
  });

  it("enforces fail-closed mTLS (requires pinned fingerprints + rejects revoked certs) and rejects invalid combos", async () => {
    // Empty fingerprints with require_mtls=true MUST be rejected at policy validation (Fable P1-10).
    expect("error" in validateConsoleAccessPolicy({ mode: "private_tunnel", require_mtls: true })).toBe(
      true,
    );
    // public_opt_in combined with require_mtls or Access MUST be rejected.
    expect(
      "error" in
        validateConsoleAccessPolicy({
          mode: "public_opt_in",
          require_mtls: true,
          allowed_mtls_fingerprints: ["a".repeat(64)],
        }),
    ).toBe(true);
    // Multi-label team domain rejected.
    expect(
      "error" in
        validateConsoleAccessPolicy({
          mode: "private_tunnel",
          cf_access_team_domain: "a.b.cloudflareaccess.com",
          cf_access_aud: "aud-acme-0123456789abcdef",
        }),
    ).toBe(true);

    const fp = "a".repeat(64);
    const validated = validateConsoleAccessPolicy({
      mode: "private_tunnel",
      require_mtls: true,
      allowed_mtls_fingerprints: [fp],
    });
    expect("policy" in validated).toBe(true);
    if (!("policy" in validated)) return;

    const mkReq = (tlsClientAuth: Record<string, string>) => {
      const req = new Request("https://cloud.nano.rs/t/acme/", {
        headers: { "cf-connecting-ip": "198.51.100.10" },
      });
      Object.defineProperty(req, "cf", { value: { tlsClientAuth } });
      return req;
    };

    // Revoked cert with matching fingerprint MUST be denied!
    expect(
      (
        await evaluateConsoleAccess(
          mkReq({
            certPresented: "1",
            certVerified: "SUCCESS",
            certRevoked: "1",
            certFingerprintSHA256: fp,
          }),
          validated.policy,
        )
      ).allowed,
    ).toBe(false);

    // Different tenant's cert MUST be denied!
    expect(
      (
        await evaluateConsoleAccess(
          mkReq({
            certPresented: "1",
            certVerified: "SUCCESS",
            certRevoked: "0",
            certFingerprintSHA256: "b".repeat(64),
          }),
          validated.policy,
        )
      ).allowed,
    ).toBe(false);

    // Matching non-revoked cert succeeds!
    expect(
      await evaluateConsoleAccess(
        mkReq({
          certPresented: "1",
          certVerified: "SUCCESS",
          certRevoked: "0",
          certFingerprintSHA256: fp,
        }),
        validated.policy,
      ),
    ).toEqual({ allowed: true, via: "mtls_tunnel" });
  });

  it("handles malformed JWT signatures & null payloads gracefully (returns valid:false, never throws) and refetches rotated JWKS kid", async () => {
    clearAccessJwksCacheForTest();
    const nowSecs = 1_800_000_000;
    const teamDomain = "acme-rot.cloudflareaccess.com";
    const aud = "aud-acme-enclave-0123456789abcdef";

    // Malformed signature base64url MUST return valid:false (not throw 500!).
    const badSig = await verifyCloudflareAccessJwt(
      `${b64url(new TextEncoder().encode(JSON.stringify({ alg: "RS256" })))}.${b64url(
        new TextEncoder().encode(JSON.stringify({ aud, iss: `https://${teamDomain}`, exp: nowSecs + 60 })),
      )}.!!!not-base64!!!`,
      teamDomain,
      aud,
      { nowSecs, jwksOverride: [] },
    );
    expect(badSig.valid).toBe(false);

    // JSON `null` payload MUST return valid:false (not throw TypeError!).
    const nullPayload = await verifyCloudflareAccessJwt(
      `${b64url(new TextEncoder().encode(JSON.stringify({ alg: "RS256" })))}.${b64url(
        new TextEncoder().encode("null"),
      )}.AAAA`,
      teamDomain,
      aud,
      { nowSecs, jwksOverride: [] },
    );
    expect(nullPayload.valid).toBe(false);

    // JWKS key rotation: cached JWKS only has kid-1; JWT signed with kid-2 triggers one refetch and succeeds!
    const { pubJwk: oldJwk } = await mintTestRs256Jwt({ aud, iss: `https://${teamDomain}`, exp: nowSecs + 60 }, "kid-1");
    const { jwt: rotatedJwt, pubJwk: newJwk } = await mintTestRs256Jwt(
      { aud: [aud], iss: `https://${teamDomain}`, sub: "u1", email: "soc@acme.test", exp: nowSecs + 600 },
      "kid-2",
    );
    let fetches = 0;
    const mockFetcher = (async () => {
      fetches += 1;
      const keys = fetches === 1 ? [oldJwk] : [oldJwk, newJwk];
      return Response.json({ keys });
    }) as unknown as typeof fetch;

    // Warm cache with kid-1
    await verifyCloudflareAccessJwt(rotatedJwt, teamDomain, aud, { nowSecs, fetcher: mockFetcher });
    expect(fetches).toBe(2);
    const verified = await verifyCloudflareAccessJwt(rotatedJwt, teamDomain, aud, {
      nowSecs,
      fetcher: mockFetcher,
    });
    expect(verified).toMatchObject({ valid: true, email: "soc@acme.test" });
  });

  it("fails closed by default and ignores spoofed X-Forwarded-For", async () => {
    const def = defaultConsoleAccessPolicy();
    expect(def.mode).toBe("ip_allowlist");
    expect(def.allowed_cidrs).toEqual([]);

    const reqPublic = new Request("https://cloud.nano.rs/t/acme/", {
      headers: { "cf-connecting-ip": "198.51.100.10" },
    });
    expect((await evaluateConsoleAccess(reqPublic, def)).allowed).toBe(false);

    const policy = defaultConsoleAccessPolicy(["203.0.113.42/32"]);
    const spoofed = new Request("https://cloud.nano.rs/t/acme/", {
      headers: {
        "cf-connecting-ip": "198.51.100.99",
        "x-forwarded-for": "203.0.113.42",
      },
    });
    expect((await evaluateConsoleAccess(spoofed, policy)).allowed).toBe(false);

    const ok = new Request("https://cloud.nano.rs/t/acme/", {
      headers: { "cf-connecting-ip": "203.0.113.42" },
    });
    expect(await evaluateConsoleAccess(ok, policy)).toEqual({ allowed: true, via: "ip_allowlist" });
  });
});

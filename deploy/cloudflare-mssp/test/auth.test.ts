import { describe, expect, it } from "vitest";
import {
  CF_CONTAINER_PLATFORM_LIMITS,
  MAX_INGEST_BODY_BYTES,
  constantTimeEqual,
  defaultSleepPolicyForTier,
  extractCustomerId,
  extractIngestToken,
  extractSourceType,
  extractVerifiedCloudflareMtlsClient,
  isForbiddenContainerAdminPath,
  isForbiddenPublicEnclavePath,
  parseSpiffeTenantUri,
  sanitizeForwardHeaders,
  sha256Hex,
  validateContainerEnvBudget,
  validateCustomContainerInstanceSpec,
  validateEnclaveSlug,
  validateSafeR2Key,
  verifyDriverAuth,
  verifyEnclaveIngestCredential,
} from "../src/auth.js";

describe("auth & validation invariants", () => {
  it("validates enclave slugs strictly and rejects reserved or traversal slugs", () => {
    expect(validateEnclaveSlug("acme")).toBeNull();
    expect(validateEnclaveSlug("globex-prod-1")).toBeNull();
    expect(validateEnclaveSlug("a")).not.toBeNull();
    expect(validateEnclaveSlug("Acme")).not.toBeNull();
    expect(validateEnclaveSlug("acme--corp")).not.toBeNull();
    expect(validateEnclaveSlug("acme-")).not.toBeNull();
    expect(validateEnclaveSlug("../etc")).not.toBeNull();
    expect(validateEnclaveSlug("admin")).not.toBeNull();
    expect(validateEnclaveSlug("internal")).not.toBeNull();
  });

  it("caps ingest body safely below DO SQLite 2 MiB row limit", () => {
    expect(MAX_INGEST_BODY_BYTES).toBe(1024 * 1024);
  });

  it("enforces Dec 2026 Cloudflare Container single-instance and env var platform limits", () => {
    expect(CF_CONTAINER_PLATFORM_LIMITS.maxInstanceVcpu).toBe(8);
    expect(CF_CONTAINER_PLATFORM_LIMITS.maxInstanceMemoryMib).toBe(24 * 1024);
    expect(CF_CONTAINER_PLATFORM_LIMITS.maxInstanceDiskMb).toBe(40_000);
    expect(CF_CONTAINER_PLATFORM_LIMITS.maxAccountConcurrentVcpu).toBe(15_000);
    expect(CF_CONTAINER_PLATFORM_LIMITS.maxAccountConcurrentMemoryGib).toBe(60 * 1024);
    expect(CF_CONTAINER_PLATFORM_LIMITS.maxAccountConcurrentDiskGb).toBe(300_000);

    // Max ceiling + disk-to-memory ratio removed (1 GiB RAM + 40 GB disk allowed)
    expect(
      validateCustomContainerInstanceSpec({ vcpu: 8, memoryMib: 24 * 1024, diskMb: 40_000 }),
    ).toBeNull();
    expect(
      validateCustomContainerInstanceSpec({ vcpu: 1, memoryMib: 1024, diskMb: 40_000 }),
    ).toBeNull();

    // Out-of-bounds fail closed
    expect(
      validateCustomContainerInstanceSpec({ vcpu: 9, memoryMib: 4096, diskMb: 8000 }),
    ).not.toBeNull();
    expect(
      validateCustomContainerInstanceSpec({ vcpu: 4, memoryMib: 24 * 1024 + 1, diskMb: 8000 }),
    ).not.toBeNull();
    expect(
      validateCustomContainerInstanceSpec({ vcpu: 4, memoryMib: 4096, diskMb: 40_001 }),
    ).not.toBeNull();

    // Container env var budget (16,000 B/var, 640,000 B total)
    expect(validateContainerEnvBudget({ FOO: "bar" })).toBeNull();
    expect(
      validateContainerEnvBudget({ A: "x".repeat(CF_CONTAINER_PLATFORM_LIMITS.maxEnvVarBytes) }),
    ).not.toBeNull();
    const bigEnv: Record<string, string> = {};
    for (let i = 0; i < 45; i++) {
      bigEnv[`VAR_${String(i).padStart(2, "0")}`] = "x".repeat(15_990);
    }
    expect(validateContainerEnvBudget(bigEnv)).not.toBeNull();
  });

  it("blocks /__internal, /internal, and /api/internal on public enclave paths (including percent-encoded & double-slash tricks)", () => {
    expect(isForbiddenPublicEnclavePath("/__internal/shred")).toBe(true);
    expect(isForbiddenPublicEnclavePath("/__internal/configure")).toBe(true);
    expect(isForbiddenPublicEnclavePath("//__internal/status")).toBe(true);
    expect(isForbiddenPublicEnclavePath("/%5f%5finternal/shred")).toBe(true);
    expect(isForbiddenPublicEnclavePath("/internal/wal/ingest-batch")).toBe(true);
    expect(isForbiddenPublicEnclavePath("/api/internal/mssp/quota")).toBe(true);
    expect(isForbiddenPublicEnclavePath("/api/search")).toBe(false);
    expect(isForbiddenPublicEnclavePath("/health")).toBe(false);

    expect(isForbiddenContainerAdminPath("/__internal/configure")).toBe(true);
    expect(isForbiddenContainerAdminPath("/api/internal/mssp/quota")).toBe(false);
  });

  it("enforces strict per-enclave R2 object key prefix and blocks path traversal", () => {
    const acmeId = "01945000-0000-7000-8000-000000000001";
    const globexId = "01945000-0000-7000-8000-000000000002";
    expect(validateSafeR2Key(acmeId, `enclaves/${acmeId}/segments/seg-1.seg`)).toBeNull();
    expect(validateSafeR2Key(acmeId, `enclaves/${globexId}/segments/seg-1.seg`)).not.toBeNull();
    expect(validateSafeR2Key(acmeId, `enclaves/${acmeId}/../${globexId}/seg.seg`)).not.toBeNull();
    expect(validateSafeR2Key(acmeId, `/enclaves/${acmeId}/seg.seg`)).not.toBeNull();
  });

  it("extracts customer id and rejects duplicates or control chars", () => {
    expect(extractCustomerId(new Headers({ "x-customer-id": "acme" }))).toEqual({ value: "acme" });
    expect(extractCustomerId(new Headers()).error).toBeDefined();
    expect(extractCustomerId(new Headers({ "x-customer-id": "acme, globex" })).error).toBeDefined();
    expect(extractCustomerId(new Headers({ "x-customer-id": "acme corp" })).error).toBeDefined();
  });

  it("extracts Bearer, Splunk, and X-Ingest-Token credentials", () => {
    expect(extractIngestToken(new Headers({ authorization: "Bearer nit_acme_secret" }))).toBe(
      "nit_acme_secret",
    );
    expect(extractIngestToken(new Headers({ authorization: "Splunk nit_acme_hec" }))).toBe(
      "nit_acme_hec",
    );
    expect(extractIngestToken(new Headers({ "x-ingest-token": "nit_acme_hdr" }))).toBe(
      "nit_acme_hdr",
    );
    expect(extractIngestToken(new Headers({ authorization: "Basic abc" }))).toBeNull();
  });

  it("extracts X-Source-Type or X-Splunk-Sourcetype safely (trimmed, printable, max 128 chars)", () => {
    expect(extractSourceType(new Headers())).toBeNull();
    expect(extractSourceType(new Headers({ "x-source-type": "  aws:cloudtrail  " }))).toBe(
      "aws:cloudtrail",
    );
    expect(
      extractSourceType(
        new Headers({ "x-source-type": "   ", "x-splunk-sourcetype": "pan:traffic" }),
      ),
    ).toBe("pan:traffic");
    expect(extractSourceType(new Headers({ "x-source-type": "a".repeat(200) }))?.length).toBe(128);
    expect(extractSourceType(new Headers({ "x-source-type": "okta\u0007:sys\u001b" }))).toBe(
      "okta:sys",
    );
  });

  it("verifies SPIFFE SAN URIs and enforces trust domain pinning", () => {
    const id = "01945000-0000-7000-8000-000000000001";
    expect(parseSpiffeTenantUri(`spiffe://cloud.nano.rs/tenant/${id}`, "cloud.nano.rs")).toEqual({
      trustDomain: "cloud.nano.rs",
      enclaveId: id,
    });
    expect("error" in parseSpiffeTenantUri(`spiffe://evil.example/tenant/${id}`, "cloud.nano.rs")).toBe(
      true,
    );
    expect("error" in parseSpiffeTenantUri(`https://cloud.nano.rs/tenant/${id}`)).toBe(true);
  });

  it("enforces real Cloudflare mTLS revocation (`certRevoked === '0'`) and SHA-256 fingerprint pinning", async () => {
    const fpGood = "a".repeat(64);
    const fpOther = "b".repeat(64);
    const mkReq = (tlsClientAuth: Record<string, string>) => {
      const req = new Request("https://cloud.nano.test/v1/direct-ocsf");
      Object.defineProperty(req, "cf", { value: { tlsClientAuth } });
      return req;
    };

    // Revoked cert MUST fail closed even when certVerified === "SUCCESS" (Fable P1-10).
    expect(
      extractVerifiedCloudflareMtlsClient(
        mkReq({
          certPresented: "1",
          certVerified: "SUCCESS",
          certRevoked: "1",
          certFingerprintSHA256: fpGood,
        }),
      ).error,
    ).toBeDefined();

    // Missing certRevoked MUST fail closed.
    expect(
      extractVerifiedCloudflareMtlsClient(
        mkReq({
          certPresented: "1",
          certVerified: "SUCCESS",
          certFingerprintSHA256: fpGood,
        }),
      ).error,
    ).toBeDefined();

    // Valid non-revoked cert succeeds and returns normalized SHA-256 fingerprint.
    expect(
      extractVerifiedCloudflareMtlsClient(
        mkReq({
          certPresented: "1",
          certVerified: "SUCCESS",
          certRevoked: "0",
          certFingerprintSHA256: fpGood.toUpperCase(),
        }),
      ),
    ).toMatchObject({ fingerprintSha256: fpGood });

    const tokenA = "nit_acme_aaaaaaaaaaaaaaaaaaaaaaaa";
    const tokenB = "nit_acme_bbbbbbbbbbbbbbbbbbbbbbbb";
    const tokenC = "nit_acme_cccccccccccccccccccccccc";
    const creds = [
      { id: "01945000-0000-7000-8000-0000000000aa", token_sha256: await sha256Hex(tokenA) },
      {
        id: "01945000-0000-7000-8000-0000000000bb",
        token_sha256: await sha256Hex(tokenB),
        cert_fingerprint_sha256: fpGood,
      },
      {
        id: "01945000-0000-7000-8000-0000000000cc",
        token_sha256: await sha256Hex(tokenC),
        cert_san_uri: `sha256:${fpGood}`,
      },
    ];

    expect((await verifyEnclaveIngestCredential(creds, tokenA, undefined))?.id).toBe(creds[0]!.id);
    expect(await verifyEnclaveIngestCredential(creds, tokenB, undefined)).toBeNull();
    expect(await verifyEnclaveIngestCredential(creds, tokenB, fpOther)).toBeNull();
    expect((await verifyEnclaveIngestCredential(creds, tokenB, fpGood))?.id).toBe(creds[1]!.id);
    expect((await verifyEnclaveIngestCredential(creds, tokenC, fpGood))?.id).toBe(creds[2]!.id);
  });

  it("strips spoofable internal, DO-secret, and mTLS headers before proxying", () => {
    const clean = sanitizeForwardHeaders(
      new Headers({
        "x-nano-enclave-id": "spoofed",
        "x-nano-do-internal-secret": "stolen-secret",
        "x-nano-edge-driver-token": "stolen-driver",
        "x-client-cert-san": "spiffe://evil/tenant/00000000-0000-0000-0000-000000000000",
        "x-customer-id": "globex",
        "x-ingest-token": "secret",
        "x-nano-client-ip": "203.0.113.9",
        "x-nano-client-ip-proof": "claimed",
        "x-forwarded-for": "127.0.0.1",
        "x-real-ip": "127.0.0.1",
        "true-client-ip": "127.0.0.1",
        forwarded: "for=127.0.0.1",
        "content-type": "application/json",
        accept: "text/html",
      }),
    );
    expect(clean.get("x-nano-enclave-id")).toBeNull();
    expect(clean.get("x-nano-do-internal-secret")).toBeNull();
    expect(clean.get("x-nano-edge-driver-token")).toBeNull();
    expect(clean.get("x-client-cert-san")).toBeNull();
    expect(clean.get("x-customer-id")).toBeNull();
    expect(clean.get("x-ingest-token")).toBeNull();
    for (const name of ["x-nano-client-ip", "x-nano-client-ip-proof", "x-forwarded-for", "x-real-ip", "true-client-ip", "forwarded"]) {
      expect(clean.get(name)).toBeNull();
    }
    expect(clean.get("content-type")).toBe("application/json");
    expect(clean.get("accept")).toBe("text/html");
  });

  it("fails closed on driver auth when secret is missing or too short", async () => {
    const req = new Request("https://edge.test/internal/cf-driver/enclaves", {
      headers: { authorization: "Bearer short" },
    });
    expect((await verifyDriverAuth(req, undefined)).ok).toBe(false);
    expect((await verifyDriverAuth(req, "too-short")).ok).toBe(false);

    const secret = "s".repeat(48);
    const badReq = new Request("https://edge.test/internal/cf-driver/enclaves", {
      headers: { authorization: `Bearer ${"x".repeat(48)}` },
    });
    expect(await verifyDriverAuth(badReq, secret)).toMatchObject({ ok: false, status: 401 });

    const goodReq = new Request("https://edge.test/internal/cf-driver/enclaves", {
      headers: { authorization: `Bearer ${secret}` },
    });
    expect(await verifyDriverAuth(goodReq, secret)).toEqual({ ok: true });
    expect(constantTimeEqual("abc", "abc")).toBe(true);
    expect(constantTimeEqual("abc", "abcd")).toBe(false);
  });

  it("maps nano-main plan tiers to scale-to-zero vs keepAlive sleep policies", () => {
    const hobby = defaultSleepPolicyForTier("hobby");
    expect(hobby.scale_to_zero).toBe(true);
    expect(hobby.keep_alive).toBe(false);
    expect(hobby.wal_flush_interval_secs).toBe(300);

    const startup = defaultSleepPolicyForTier("startup");
    expect(startup.scale_to_zero).toBe(true);
    expect(startup.keep_alive).toBe(false);
    expect(startup.wal_flush_interval_secs).toBe(120);

    const team = defaultSleepPolicyForTier("team");
    expect(team.scale_to_zero).toBe(false);
    expect(team.keep_alive).toBe(true);

    // `starter` is nano-main tiers.ts key for Business (50 GB/day, keepAlive).
    const business = defaultSleepPolicyForTier("starter");
    expect(business.scale_to_zero).toBe(false);
    expect(business.keep_alive).toBe(true);
    expect(business.wal_flush_interval_secs).toBe(5);

    const pro = defaultSleepPolicyForTier("pro");
    expect(pro.scale_to_zero).toBe(false);
    expect(pro.keep_alive).toBe(true);
    expect(pro.wal_flush_interval_secs).toBe(5);
  });
});

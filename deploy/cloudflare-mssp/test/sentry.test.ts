import { describe, expect, it, vi } from "vitest";
import {
  captureWorkerExceptionToSentry,
  parseSentryDsn,
  resolveHostedSentryEnv,
  scrubWorkerSentryText,
} from "../src/sentry.js";

describe("Cloudflare MSSP hosted Sentry helper", () => {
  const SAMPLE_DSN = "https://abc123def456@o99999.ingest.us.sentry.io/4500123456";

  it("parses valid Sentry DSNs and rejects malformed or whitespace-bearing values", () => {
    const parsed = parseSentryDsn(SAMPLE_DSN);
    expect(parsed).toEqual({
      publicKey: "abc123def456",
      envelopeUrl: "https://o99999.ingest.us.sentry.io/api/4500123456/envelope/",
      authHeader: "Sentry sentry_version=7, sentry_client=nano-cf-mssp-edge/2.7, sentry_key=abc123def456",
      publicDsn: SAMPLE_DSN,
    });

    expect(parseSentryDsn("")).toBeNull();
    expect(parseSentryDsn("not-a-url")).toBeNull();
    expect(parseSentryDsn("ftp://key@sentry.io/123")).toBeNull();
    expect(parseSentryDsn("https://sentry.io/123")).toBeNull();
    expect(parseSentryDsn("https://key@sentry.io/not-numeric")).toBeNull();
    expect(parseSentryDsn(`${SAMPLE_DSN}\nX-Evil: 1`)).toBeNull();
  });

  it("forwards SENTRY_DSN on default cells and fails closed on EU/FedRAMP jurisdictions unless explicitly opted in", () => {
    expect(
      resolveHostedSentryEnv({
        CELL_ID: "prod-us-east-01",
        SENTRY_DSN: SAMPLE_DSN,
        SENTRY_RELEASE: "2.7.1",
      }),
    ).toEqual({
      dsn: SAMPLE_DSN,
      environment: "hosted-prod-us-east-01",
      release: "2.7.1",
      cellId: "prod-us-east-01",
    });

    // Fail-closed on strict residency jurisdictions without explicit opt-in
    expect(
      resolveHostedSentryEnv({
        CELL_ID: "prod-eu-west-01",
        DO_JURISDICTION: "eu",
        SENTRY_DSN: SAMPLE_DSN,
      }),
    ).toBeNull();
    expect(
      resolveHostedSentryEnv({
        CELL_ID: "prod-gov-01",
        DO_JURISDICTION: "fedramp",
        SENTRY_DSN: SAMPLE_DSN,
      }),
    ).toBeNull();

    // Explicit opt-in (e.g. with EU Sentry ingest host) works cleanly
    expect(
      resolveHostedSentryEnv({
        CELL_ID: "prod-eu-west-01",
        DO_JURISDICTION: "eu",
        SENTRY_DSN: "https://euKey@o99999.ingest.de.sentry.io/4500123456",
        SENTRY_ALLOW_RESTRICTED_JURISDICTION: "true",
      }),
    ).toEqual({
      dsn: "https://euKey@o99999.ingest.de.sentry.io/4500123456",
      environment: "hosted-prod-eu-west-01",
      cellId: "prod-eu-west-01",
    });
  });

  it("scrubs secrets/tokens/JWTs/DB URLs before sending Worker exception envelopes", async () => {
    const raw =
      "failed Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123 " +
      "token nit_foozbah_supersecret123456789 " +
      "db postgres://nano_role:superpass@ps.db:5432/nano_cust_x";
    const scrubbed = scrubWorkerSentryText(raw);
    expect(scrubbed).not.toContain("eyJhbGciOiJIUzI1NiJ9");
    expect(scrubbed).not.toContain("supersecret123456789");
    expect(scrubbed).not.toContain("superpass");
    expect(scrubbed).toContain("nit_[REDACTED]");

    let capturedUrl = "";
    let capturedBody = "";
    let capturedAuth = "";
    const fakeFetch = vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
      capturedUrl = String(url);
      capturedBody = String(init?.body ?? "");
      capturedAuth = String((init?.headers as Record<string, string>)?.["X-Sentry-Auth"] ?? "");
      return new Response("{}", { status: 200 });
    }) as unknown as typeof fetch;

    const ok = await captureWorkerExceptionToSentry(
      { CELL_ID: "prod-us-east-01", SENTRY_DSN: SAMPLE_DSN, SENTRY_RELEASE: "2.7.1" },
      new Error(`boom with nit_foozbah_secret99999999`),
      { operation: "fetch", method: "POST", routePrefix: "/ingest" },
      fakeFetch,
    );
    expect(ok).toBe(true);
    expect(capturedUrl).toBe("https://o99999.ingest.us.sentry.io/api/4500123456/envelope/");
    expect(capturedAuth).toContain("sentry_key=abc123def456");
    expect(capturedBody).not.toContain("secret99999999");

    const lines = capturedBody.trim().split("\n");
    expect(lines).toHaveLength(3);
    const payload = JSON.parse(lines[2]!) as Record<string, any>;
    expect(payload.environment).toBe("hosted-prod-us-east-01");
    expect(payload.release).toBe("2.7.1");
    expect(payload.tags).toMatchObject({
      service: "nano-cf-mssp-edge",
      deployment_model: "hosted",
      cell_id: "prod-us-east-01",
      http_method: "POST",
      route_prefix: "/ingest",
    });
  });
});

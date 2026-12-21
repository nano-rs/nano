import type { CloudflareWorkerEnv } from "./types.js";

/** Header sent by `nano-mssp-control-plane` on every `/internal/cf-driver/*` call to lock R2 & DO residency together. */
export const EXPECTED_JURISDICTION_HEADER = "x-nano-expected-jurisdiction";

/** Exact regional hint set aligned with `cloudflare_driver.rs` and `pulumi/nano-cloud-mssp/config.ts`. */
const VALID_DO_LOCATION_HINTS = new Set<DurableObjectLocationHint>([
  "wnam",
  "enam",
  "weur",
  "eeur",
  "apac",
  "oc",
]);

const VALID_DO_JURISDICTIONS = new Set<DurableObjectJurisdiction>(["eu", "fedramp"]);

export class DoPlacementConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DoPlacementConfigError";
  }
}

export interface ResolvedDoPlacement {
  jurisdiction?: DurableObjectJurisdiction;
  locationHint?: DurableObjectLocationHint;
}

/**
 * Validates cell-wide Durable Object regional placement (`DO_JURISDICTION` / `DO_LOCATION_HINT`)
 * fail-closed so misconfigured cells never silently land in the wrong region.
 *
 * - `DO_LOCATION_HINT` (`wnam | enam | weur | eeur | apac | oc`) provides best-effort initial
 *   regional placement (e.g. `enam` for US East, `oc` for Australia/Oceania). It is NOT a legal
 *   residency boundary and applies only when a Durable Object is first instantiated.
 * - `DO_JURISDICTION` (`eu | fedramp`) scopes every DO binding via `ns.jurisdiction(j)`. Setting
 *   both a non-default `DO_JURISDICTION` and `DO_LOCATION_HINT` is rejected fail-closed.
 */
export function resolveDoPlacement(env: CloudflareWorkerEnv): ResolvedDoPlacement {
  const rawJur = env.DO_JURISDICTION?.trim().toLowerCase() ?? "";
  const rawHint = env.DO_LOCATION_HINT?.trim().toLowerCase() ?? "";

  let jurisdiction: DurableObjectJurisdiction | undefined;
  if (rawJur.length > 0 && rawJur !== "default") {
    if (!VALID_DO_JURISDICTIONS.has(rawJur as DurableObjectJurisdiction)) {
      throw new DoPlacementConfigError(
        `unsupported DO_JURISDICTION '${rawJur}' (expected 'default', 'eu', or 'fedramp')`,
      );
    }
    jurisdiction = rawJur as DurableObjectJurisdiction;
  }

  let locationHint: DurableObjectLocationHint | undefined;
  if (rawHint.length > 0) {
    if (!VALID_DO_LOCATION_HINTS.has(rawHint as DurableObjectLocationHint)) {
      throw new DoPlacementConfigError(
        `unsupported DO_LOCATION_HINT '${rawHint}' (expected wnam, enam, weur, eeur, apac, or oc)`,
      );
    }
    locationHint = rawHint as DurableObjectLocationHint;
  }

  if (jurisdiction && locationHint) {
    throw new DoPlacementConfigError(
      `DO_JURISDICTION '${jurisdiction}' cannot be combined with DO_LOCATION_HINT '${locationHint}' (omit DO_LOCATION_HINT when a jurisdiction is active)`,
    );
  }

  return { jurisdiction, locationHint };
}

export type JurisdictionHandshakeResult =
  | { ok: true; activeJurisdiction: string }
  | { ok: false; status: 400 | 409 | 500; code: string; message: string };

/**
 * Prevents split-brain R2 vs DO residency and silent accidental `wrangler deploy` jurisdiction
 * drops (which would otherwise route `/shred` or new registrations to a different DO namespace):
 *
 * - Validates the Worker's own `DO_JURISDICTION` / `DO_LOCATION_HINT` config fail-closed.
 * - Whenever `x-nano-expected-jurisdiction` is provided by `nano-mssp-control-plane`, requires an
 *   exact match against the Worker's active jurisdiction (`default` | `eu` | `fedramp`).
 * - Whenever this Worker runs under a hard jurisdiction (`eu` | `fedramp`), REQUIRES
 *   `x-nano-expected-jurisdiction` to be present and matching on every admin call.
 */
export function verifyExpectedJurisdiction(
  request: Request,
  env: CloudflareWorkerEnv,
): JurisdictionHandshakeResult {
  let placement: ResolvedDoPlacement;
  try {
    placement = resolveDoPlacement(env);
  } catch (err) {
    return {
      ok: false,
      status: 500,
      code: "invalid_do_placement",
      message: err instanceof Error ? err.message : "invalid DO placement configuration",
    };
  }
  const active = placement.jurisdiction ?? "default";
  const rawExpected = request.headers.get(EXPECTED_JURISDICTION_HEADER)?.trim().toLowerCase() ?? "";
  if (rawExpected.length === 0) {
    if (active !== "default") {
      return {
        ok: false,
        status: 409,
        code: "jurisdiction_mismatch",
        message: `Worker enforces DO_JURISDICTION='${active}', but control plane omitted ${EXPECTED_JURISDICTION_HEADER}`,
      };
    }
    return { ok: true, activeJurisdiction: active };
  }
  if (rawExpected !== "default" && !VALID_DO_JURISDICTIONS.has(rawExpected as DurableObjectJurisdiction)) {
    return {
      ok: false,
      status: 400,
      code: "invalid_expected_jurisdiction",
      message: `unsupported ${EXPECTED_JURISDICTION_HEADER} '${rawExpected}'`,
    };
  }
  if (rawExpected !== active) {
    return {
      ok: false,
      status: 409,
      code: "jurisdiction_mismatch",
      message: `Control plane expects jurisdiction '${rawExpected}', but Worker is configured for '${active}' (refusing to cross DO namespaces)`,
    };
  }
  return { ok: true, activeJurisdiction: active };
}

/**
 * Resolves a Durable Object stub using the cell's regional placement (`DO_JURISDICTION` for hard
 * residency or `DO_LOCATION_HINT` for best-effort regional placement such as US `enam` / AU `oc`).
 */
export function getRegionalDoStub(
  ns: DurableObjectNamespace,
  name: string,
  env: CloudflareWorkerEnv,
): DurableObjectStub {
  const { jurisdiction, locationHint } = resolveDoPlacement(env);
  if (jurisdiction) {
    if (typeof ns.jurisdiction !== "function") {
      throw new DoPlacementConfigError(
        `DurableObjectNamespace binding lacks jurisdiction() required for DO_JURISDICTION='${jurisdiction}'`,
      );
    }
    const scoped = ns.jurisdiction(jurisdiction);
    return scoped.get(scoped.idFromName(name));
  }
  const id = ns.idFromName(name);
  if (locationHint) {
    return ns.get(id, { locationHint });
  }
  return ns.get(id);
}

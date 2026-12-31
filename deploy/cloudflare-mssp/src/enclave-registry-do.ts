import { DurableObject } from "cloudflare:workers";
import type {
  CloudflareWorkerEnv,
  EnclaveAppIngestCredential,
  EnclaveConsoleAccessPolicy,
  EnclaveIngestCredential,
  EnclaveRouteRecord,
  FleetIncludedAiConfig,
  PolicyUpdateRequest,
} from "./types.js";

function normalizeFingerprint(fp?: string | null): string | null {
  if (typeof fp !== "string") return null;
  const clean = fp.trim().toLowerCase().replace(/:/g, "");
  return clean.length > 0 ? clean : null;
}

/**
 * Strongly consistent enclave route registry backed by Durable Object embedded SQLite.
 *
 * Security invariant: stores ONLY non-secret routing & auth-verification metadata
 * (SHA-256 credential hashes, sleep policy, R2 bucket name, plan tier). Per-enclave
 * secrets (`pg_database_url`, scoped R2 S3 keys, `child_lease_jwt`) are NEVER stored
 * here — they live strictly inside each customer's own isolated `EnclaveContainerDO`.
 *
 * Atomicity invariant: policy, console_access, and ingest credential mutations execute
 * as atomic read-modify-write operations inside this single-threaded Durable Object so
 * concurrent updates (e.g. `DELETE /credentials/:id` during `PUT /policy`) can NEVER
 * resurrect a revoked token or clobber unrelated fields.
 */
export class EnclaveRegistryDO extends DurableObject<CloudflareWorkerEnv> {
  private readonly sql: SqlStorage;

  constructor(ctx: DurableObjectState, env: CloudflareWorkerEnv) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS enclaves (
        slug TEXT PRIMARY KEY,
        enclave_id TEXT UNIQUE NOT NULL,
        route_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_enclaves_id ON enclaves (enclave_id);
      CREATE TABLE IF NOT EXISTS fleet_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
    `);
  }

  override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === "GET" && path === "/config/included-ai") {
      const cfg = this.getFleetIncludedAiConfig();
      return Response.json(cfg);
    }

    if (request.method === "PUT" && path === "/config/included-ai") {
      const body = (await request.json().catch(() => null)) as FleetIncludedAiConfig | null;
      if (!body || typeof body !== "object") {
        return Response.json({ error: "invalid_json" }, { status: 400 });
      }
      const existing = this.getFleetIncludedAiConfig();
      const next: FleetIncludedAiConfig = {
        default_model:
          body.default_model !== undefined ? body.default_model : (existing.default_model ?? null),
        default_daily_limit:
          body.default_daily_limit !== undefined
            ? body.default_daily_limit
            : (existing.default_daily_limit ?? null),
        updated_at: new Date().toISOString(),
      };
      this.sql.exec(
        `INSERT INTO fleet_meta (key, value, updated_at)
         VALUES (?, ?, ?)
         ON CONFLICT(key) DO UPDATE SET
           value = excluded.value,
           updated_at = excluded.updated_at`,
        "included_ai_config",
        JSON.stringify(next),
        next.updated_at!,
      );
      return Response.json(next);
    }

    if (request.method === "GET" && path === "/routes") {
      const rows = this.sql
        .exec<{ route_json: string }>("SELECT route_json FROM enclaves ORDER BY slug ASC")
        .toArray();
      const routes = rows.map((r) => JSON.parse(r.route_json) as EnclaveRouteRecord);
      return Response.json({ routes });
    }

    if (request.method === "GET" && path.startsWith("/by-slug/")) {
      const slug = decodeURIComponent(path.slice("/by-slug/".length));
      const row = this.getBySlug(slug);
      if (!row) return Response.json({ error: "not_found" }, { status: 404 });
      return Response.json(row);
    }

    if (
      request.method === "GET" &&
      (path.startsWith("/by-customer/") || path.startsWith("/by-id/"))
    ) {
      const prefix = path.startsWith("/by-customer/") ? "/by-customer/" : "/by-id/";
      const customerId = decodeURIComponent(path.slice(prefix.length));
      const row = this.getByCustomerId(customerId);
      if (!row) return Response.json({ error: "not_found" }, { status: 404 });
      return Response.json(row);
    }

    if (request.method === "PUT" && path.startsWith("/by-slug/")) {
      const route = (await request.json()) as EnclaveRouteRecord;
      const existingBySlug = this.getBySlug(route.slug);
      if (existingBySlug && existingBySlug.enclave_id !== route.enclave_id) {
        return Response.json(
          { error: "slug already bound to a different enclave_id" },
          { status: 409 },
        );
      }
      const mergedRoute: EnclaveRouteRecord = {
        ...route,
        app_credentials: route.app_credentials ?? existingBySlug?.app_credentials ?? [],
        included_ai_model:
          route.included_ai_model !== undefined
            ? route.included_ai_model
            : existingBySlug?.included_ai_model,
        included_ai_daily_limit:
          route.included_ai_daily_limit !== undefined
            ? route.included_ai_daily_limit
            : existingBySlug?.included_ai_daily_limit,
        included_ai_enabled:
          typeof route.included_ai_enabled === "boolean"
            ? route.included_ai_enabled
            : existingBySlug?.included_ai_enabled,
      };
      this.sql.exec(
        `INSERT INTO enclaves (slug, enclave_id, route_json, updated_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(slug) DO UPDATE SET
           route_json = excluded.route_json,
           updated_at = excluded.updated_at`,
        mergedRoute.slug,
        mergedRoute.enclave_id,
        JSON.stringify(mergedRoute),
        mergedRoute.updated_at,
      );
      return Response.json(mergedRoute);
    }

    // Atomic policy patch: updates plan/tier/sleep/quotas/status WITHOUT touching
    // `active_credentials` or `console_access`!
    if (request.method === "POST" && path.startsWith("/patch-policy/")) {
      const slug = decodeURIComponent(path.slice("/patch-policy/".length));
      const existing = this.getBySlug(slug);
      if (!existing) return Response.json({ error: "not_found" }, { status: 404 });
      const patch = (await request.json()) as PolicyUpdateRequest;
      const updated: EnclaveRouteRecord = {
        ...existing,
        status: patch.status ?? existing.status,
        plan_tier: patch.plan_tier ?? existing.plan_tier,
        container_instance_type: patch.container_instance_type ?? existing.container_instance_type,
        sleep_policy: patch.sleep_policy ?? existing.sleep_policy,
        retention_days:
          typeof patch.retention_days === "number" && Number.isFinite(patch.retention_days)
            ? Math.floor(patch.retention_days)
            : existing.retention_days,
        daily_gb_cap:
          typeof patch.daily_gb_cap === "number" && Number.isFinite(patch.daily_gb_cap)
            ? Math.floor(patch.daily_gb_cap)
            : existing.daily_gb_cap,
        eps_cap:
          typeof patch.eps_cap === "number" && Number.isFinite(patch.eps_cap)
            ? Math.max(1, Math.floor(patch.eps_cap))
            : existing.eps_cap,
        bytes_per_sec_cap:
          typeof patch.bytes_per_sec_cap === "number" && Number.isFinite(patch.bytes_per_sec_cap)
            ? Math.max(1, Math.floor(patch.bytes_per_sec_cap))
            : existing.bytes_per_sec_cap,
        ingest_paused:
          typeof patch.ingest_paused === "boolean" ? patch.ingest_paused : existing.ingest_paused,
        r2_upload_mode: patch.r2_upload_mode ?? existing.r2_upload_mode,
        api_image: patch.api_image ?? existing.api_image,
        spool_image: patch.spool_image ?? existing.spool_image,
        included_ai_model:
          patch.included_ai_model !== undefined
            ? patch.included_ai_model
            : existing.included_ai_model,
        included_ai_daily_limit:
          patch.included_ai_daily_limit !== undefined
            ? patch.included_ai_daily_limit
            : existing.included_ai_daily_limit,
        included_ai_enabled:
          typeof patch.included_ai_enabled === "boolean"
            ? patch.included_ai_enabled
            : existing.included_ai_enabled,
        // Preserve active_credentials, app_credentials, and console_access verbatim!
        active_credentials: existing.active_credentials,
        app_credentials: existing.app_credentials ?? [],
        console_access: existing.console_access,
        updated_at: new Date().toISOString(),
      };
      this.saveRoute(slug, updated);
      return Response.json(updated);
    }

    // Atomic console_access patch: updates ONLY `console_access` WITHOUT touching
    // `active_credentials` or `sleep_policy`!
    if (request.method === "POST" && path.startsWith("/patch-access/")) {
      const slug = decodeURIComponent(path.slice("/patch-access/".length));
      const existing = this.getBySlug(slug);
      if (!existing) return Response.json({ error: "not_found" }, { status: 404 });
      const consoleAccess = (await request.json()) as EnclaveConsoleAccessPolicy;
      const updated: EnclaveRouteRecord = {
        ...existing,
        console_access: consoleAccess,
        updated_at: new Date().toISOString(),
      };
      this.saveRoute(slug, updated);
      return Response.json(updated);
    }

    // Atomic credential upsert: preserves `cert_fingerprint_sha256` and leaves policy/access untouched.
    if (request.method === "POST" && path.startsWith("/credentials/add/")) {
      const slug = decodeURIComponent(path.slice("/credentials/add/".length));
      const existing = this.getBySlug(slug);
      if (!existing) return Response.json({ error: "not_found" }, { status: 404 });
      const body = (await request.json()) as EnclaveIngestCredential;
      const updated = this.upsertCredential(slug, existing, body);
      return Response.json({
        synced: true,
        active_credential_count: updated.active_credentials.length,
        route: updated,
      });
    }

    // Atomic single-credential revocation.
    if (request.method === "DELETE" && path.startsWith("/credentials/one/")) {
      const rest = path.slice("/credentials/one/".length);
      const slashIdx = rest.indexOf("/");
      if (slashIdx <= 0 || slashIdx === rest.length - 1) {
        return Response.json({ error: "invalid_credential_path" }, { status: 400 });
      }
      const slug = decodeURIComponent(rest.slice(0, slashIdx));
      const credId = decodeURIComponent(rest.slice(slashIdx + 1));
      const existing = this.getBySlug(slug);
      if (!existing) return Response.json({ error: "not_found" }, { status: 404 });
      const updated: EnclaveRouteRecord = {
        ...existing,
        active_credentials: existing.active_credentials.filter((c) => c.id !== credId),
        updated_at: new Date().toISOString(),
      };
      this.saveRoute(slug, updated);
      return Response.json({
        revoked: true,
        active_credential_count: updated.active_credentials.length,
        route: updated,
      });
    }

    // Atomic app-credential snapshot sync from the enclave's own nanosiem-api (preserves active_credentials!).
    if (request.method === "POST" && path.startsWith("/credentials/sync-app/")) {
      const enclaveId = decodeURIComponent(path.slice("/credentials/sync-app/".length));
      const existing = this.getByCustomerId(enclaveId);
      if (!existing || existing.enclave_id !== enclaveId) {
        return Response.json({ error: "not_found" }, { status: 404 });
      }
      const body = (await request.json().catch(() => null)) as {
        credentials?: EnclaveAppIngestCredential[];
      } | null;
      const incoming = Array.isArray(body?.credentials) ? body.credentials : [];
      const sanitized: EnclaveAppIngestCredential[] = [];
      const seenHashes = new Set<string>();
      for (const item of incoming.slice(0, 512)) {
        if (!item || typeof item.token_sha256 !== "string") continue;
        const hash = item.token_sha256.trim().toLowerCase();
        if (!/^[0-9a-f]{64}$/.test(hash) || seenHashes.has(hash)) continue;
        // Only a missing source_type means "not bound". A blank one is refused, as nano-spool does.
        const boundSource = typeof item.source_type === "string" ? item.source_type.trim() : null;
        if (boundSource === "") continue;
        seenHashes.add(hash);
        sanitized.push({
          id: typeof item.id === "string" && item.id.trim() ? item.id.trim().slice(0, 128) : hash.slice(0, 16),
          token_sha256: hash,
          // Never cut short: a cut name is another source.
          source_type: boundSource,
          ingest_mode:
            typeof item.ingest_mode === "string" && item.ingest_mode.trim()
              ? item.ingest_mode.trim().slice(0, 32)
              : null,
        });
      }
      const updated: EnclaveRouteRecord = {
        ...existing,
        app_credentials: sanitized,
        updated_at: new Date().toISOString(),
      };
      this.saveRoute(existing.slug, updated);
      return Response.json({
        synced: true,
        loaded: sanitized.length,
        slug: existing.slug,
      });
    }

    // Atomic revoke-all credentials.
    if (request.method === "DELETE" && path.startsWith("/credentials/all/")) {
      const slug = decodeURIComponent(path.slice("/credentials/all/".length));
      const existing = this.getBySlug(slug);
      if (!existing) return Response.json({ error: "not_found" }, { status: 404 });
      const updated: EnclaveRouteRecord = {
        ...existing,
        active_credentials: [],
        app_credentials: [],
        updated_at: new Date().toISOString(),
      };
      this.saveRoute(slug, updated);
      return Response.json({
        revoked_all: true,
        active_credential_count: 0,
        route: updated,
      });
    }

    if (request.method === "PATCH" && path.startsWith("/by-slug/")) {
      const slug = decodeURIComponent(path.slice("/by-slug/".length));
      const existing = this.getBySlug(slug);
      if (!existing) return Response.json({ error: "not_found" }, { status: 404 });
      const patch = (await request.json()) as PolicyUpdateRequest;
      const updated: EnclaveRouteRecord = {
        ...existing,
        status: patch.status ?? existing.status,
        plan_tier: patch.plan_tier ?? existing.plan_tier,
        container_instance_type: patch.container_instance_type ?? existing.container_instance_type,
        ingest_paused:
          typeof patch.ingest_paused === "boolean" ? patch.ingest_paused : existing.ingest_paused,
        eps_cap:
          typeof patch.eps_cap === "number" && Number.isFinite(patch.eps_cap)
            ? Math.max(1, Math.floor(patch.eps_cap))
            : existing.eps_cap,
        bytes_per_sec_cap:
          typeof patch.bytes_per_sec_cap === "number" && Number.isFinite(patch.bytes_per_sec_cap)
            ? Math.max(1, Math.floor(patch.bytes_per_sec_cap))
            : existing.bytes_per_sec_cap,
        retention_days:
          typeof patch.retention_days === "number" && Number.isFinite(patch.retention_days)
            ? Math.floor(patch.retention_days)
            : existing.retention_days,
        daily_gb_cap:
          typeof patch.daily_gb_cap === "number" && Number.isFinite(patch.daily_gb_cap)
            ? Math.floor(patch.daily_gb_cap)
            : existing.daily_gb_cap,
        r2_upload_mode: patch.r2_upload_mode ?? existing.r2_upload_mode,
        sleep_policy: patch.sleep_policy ?? existing.sleep_policy,
        console_access:
          (patch.console_access as EnclaveRouteRecord["console_access"]) ?? existing.console_access,
        api_image: patch.api_image ?? existing.api_image,
        spool_image: patch.spool_image ?? existing.spool_image,
        included_ai_model:
          patch.included_ai_model !== undefined
            ? patch.included_ai_model
            : existing.included_ai_model,
        included_ai_daily_limit:
          patch.included_ai_daily_limit !== undefined
            ? patch.included_ai_daily_limit
            : existing.included_ai_daily_limit,
        included_ai_enabled:
          typeof patch.included_ai_enabled === "boolean"
            ? patch.included_ai_enabled
            : existing.included_ai_enabled,
        updated_at: new Date().toISOString(),
      };
      this.saveRoute(slug, updated);
      return Response.json(updated);
    }

    if (request.method === "POST" && path.endsWith("/credentials/sync")) {
      const slug = decodeURIComponent(
        path.slice("/by-slug/".length, path.length - "/credentials/sync".length),
      );
      const existing = this.getBySlug(slug);
      if (!existing) return Response.json({ error: "not_found" }, { status: 404 });
      const body = (await request.json()) as EnclaveIngestCredential;
      const updated = this.upsertCredential(slug, existing, body);
      return Response.json(updated);
    }

    if (request.method === "POST" && path.endsWith("/credentials/revoke")) {
      const slug = decodeURIComponent(
        path.slice("/by-slug/".length, path.length - "/credentials/revoke".length),
      );
      const existing = this.getBySlug(slug);
      if (!existing) return Response.json({ error: "not_found" }, { status: 404 });
      const body = (await request.json()) as { credential_id: string };
      const updated: EnclaveRouteRecord = {
        ...existing,
        active_credentials: existing.active_credentials.filter((c) => c.id !== body.credential_id),
        updated_at: new Date().toISOString(),
      };
      this.saveRoute(slug, updated);
      return Response.json(updated);
    }

    if (request.method === "POST" && path.endsWith("/credentials/revoke-all")) {
      const slug = decodeURIComponent(
        path.slice("/by-slug/".length, path.length - "/credentials/revoke-all".length),
      );
      const existing = this.getBySlug(slug);
      if (!existing) return Response.json({ error: "not_found" }, { status: 404 });
      const updated: EnclaveRouteRecord = {
        ...existing,
        active_credentials: [],
        app_credentials: [],
        updated_at: new Date().toISOString(),
      };
      this.saveRoute(slug, updated);
      return Response.json(updated);
    }

    if (request.method === "DELETE" && path.startsWith("/by-slug/")) {
      const slug = decodeURIComponent(path.slice("/by-slug/".length));
      const existing = this.getBySlug(slug);
      this.sql.exec("DELETE FROM enclaves WHERE slug = ?", slug);
      return Response.json({ deleted: existing !== null, enclave_id: existing?.enclave_id ?? null });
    }

    return Response.json({ error: "not_found" }, { status: 404 });
  }

  private upsertCredential(
    slug: string,
    existing: EnclaveRouteRecord,
    body: EnclaveIngestCredential,
  ): EnclaveRouteRecord {
    const filtered = existing.active_credentials.filter((c) => c.id !== body.id);
    filtered.push({
      id: body.id,
      token_sha256: body.token_sha256.toLowerCase(),
      cert_fingerprint_sha256: normalizeFingerprint(body.cert_fingerprint_sha256),
      cert_san_uri: body.cert_san_uri ?? null,
    });
    const updated: EnclaveRouteRecord = {
      ...existing,
      active_credentials: filtered,
      updated_at: new Date().toISOString(),
    };
    this.saveRoute(slug, updated);
    return updated;
  }

  private saveRoute(slug: string, updated: EnclaveRouteRecord): void {
    this.sql.exec(
      "UPDATE enclaves SET route_json = ?, updated_at = ? WHERE slug = ?",
      JSON.stringify(updated),
      updated.updated_at,
      slug,
    );
  }

  private getFleetIncludedAiConfig(): FleetIncludedAiConfig {
    const rows = this.sql
      .exec<{ value: string }>(
        "SELECT value FROM fleet_meta WHERE key = ? LIMIT 1",
        "included_ai_config",
      )
      .toArray();
    if (rows.length === 0) {
      return { default_model: null, default_daily_limit: null };
    }
    try {
      return JSON.parse(rows[0]!.value) as FleetIncludedAiConfig;
    } catch {
      return { default_model: null, default_daily_limit: null };
    }
  }

  private getBySlug(slug: string): EnclaveRouteRecord | null {
    const rows = this.sql
      .exec<{ route_json: string }>("SELECT route_json FROM enclaves WHERE slug = ? LIMIT 1", slug)
      .toArray();
    if (rows.length === 0) return null;
    return JSON.parse(rows[0]!.route_json) as EnclaveRouteRecord;
  }

  private getByCustomerId(customerId: string): EnclaveRouteRecord | null {
    const rows = this.sql
      .exec<{ route_json: string }>(
        "SELECT route_json FROM enclaves WHERE slug = ? OR enclave_id = ? LIMIT 1",
        customerId,
        customerId,
      )
      .toArray();
    if (rows.length === 0) return null;
    return JSON.parse(rows[0]!.route_json) as EnclaveRouteRecord;
  }
}

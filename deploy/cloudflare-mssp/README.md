# Nano Cloud — Cloudflare-Native MSSP Enclave Runtime (2.7.1)

Production Cloudflare edge + serverless compute bundle for running **Nano Cloud** (Nano-hosted MSSP-as-a-Customer) natively on:

- **Cloudflare Workers + Static Assets** — serves `nano-mssp-ui` & `nanosiem-web` at `$0` container compute cost, handles Bearer / Splunk HEC / OTLP / Direct-OCSF + pinned non-revoked mTLS (`certFingerprintSHA256` + `certRevoked === "0"`) authentication, enforces fail-closed Private Console Access at the edge before waking containers, and renders a smooth `"Waking your enclave..."` interstitial when a scale-to-zero enclave wakes.
- **Per-Enclave Durable Objects SQLite WAL (`EnclaveWalDO`)** — absorbs 24/7 trickling logs at ~$0 container cost while a Hobby/Startup/Growth container sleeps, enforces per-enclave EPS/BPS token buckets (`429`), 1 MiB safe per-batch caps (`413`), SHA-256 idempotency conflict checks (`409`), dead-letter isolation for poison `4xx` batches, and batch-wakes the customer's enclave container to invoke `nano-spool`'s authenticated `POST /internal/wal/ingest-batch` (`VRL parse -> immutable zstd .seg to R2 -> PgSegmentCatalog commit -> delete WAL rows strictly after verified R2+PG commit`).
- **Per-Tier Scale-to-Zero Cloudflare Containers (`EnclaveContainerStd1DO` .. `EnclaveContainerStd4DO`)** — runs each customer's isolated `nanosiem-api` (`API_PORT=8080`) + `nano-spool` (`--role ingest`, `18080`) in stateless R2 + `PgSegmentCatalog` + bounded ephemeral `NvmeLruCache` mode. Uses a short 15-second post-WAL-flush grace window on Hobby/Startup/Growth tiers (so trickling logs wake -> flush -> sleep cleanly) and `keepAlive: true` on Team/Business/Pro tiers.
- **Per-Enclave R2 Buckets + Bucket-Scoped API Tokens** — every customer enclave receives its own R2 bucket (`<prefix><slug>`) and an Account API token named `<prefix><slug>-<enclave_uuid>` scoped strictly to `com.cloudflare.edge.r2.bucket.<account_id>_<jurisdiction>_<bucket>` (`OWN=200 / OTHER=403`), revoked by verified ID + exact scope check on teardown.
- **Shared PlanetScale Postgres (Billed via Cloudflare Credits)** — one shared HA PlanetScale Postgres cluster with per-enclave isolated database (`nano_cust_<slug>`), locked-down non-superuser role (`nano_role_<slug>`), `CONNECTION LIMIT`, `REVOKE ALL ON DATABASE ... FROM PUBLIC`, and `sslmode=require` (reusing `nano-mssp`'s exact `ExternalEnclavePgConfig` isolation model).

---

## 1. One-Step PlanetScale Postgres Provisioning (Cloudflare Credits)

1. In the Cloudflare Dashboard (`<your-cloudflare-account-id>`), navigate to **Storage & Databases → Databases / Hyperdrive → PlanetScale Postgres** and activate the Cloudflare-billed PlanetScale partnership subscription (covered by Cloudflare Startup credits; CLI check: `cf hyperdrive integration planetscale signature`).
2. Provision **one shared HA PlanetScale Postgres cluster** in your primary region (e.g. `aws-us-east-1`), and create:
   - Control-plane DB & role (`nano_mssp_cp`) -> `MSSP_DATABASE_URL`
   - An administrative provisioning role (`CREATEROLE`, `CREATEDB`) -> `MSSP_ENCLAVE_PG_ADMIN_URL` (MUST include `?sslmode=require` or `verify-full`).
3. Configure `nano-mssp-control-plane` with:
   ```bash
   export MSSP_DRIVER=cloudflare
   export MSSP_CF_ACCOUNT_ID="<32-hex-account-id>"
   export MSSP_CF_API_TOKEN="<cf-api-token-with-r2-and-account-tokens-write>"
   export MSSP_CF_EDGE_WORKER_URL="https://cloud.nano.rs"
   export MSSP_CF_EDGE_DRIVER_TOKEN="<random-64-hex-shared-with-worker>"
   export MSSP_CF_R2_BUCKET_PREFIX="nano-enclave-"
   export MSSP_CF_R2_UPLOAD_MODE="direct"
   export MSSP_CONTROL_PLANE_JWKS_URL="https://mssp.nano.rs/.well-known/jwks.json"
   export MSSP_CONTROL_PLANE_BASE_URL="https://mssp.nano.rs"

   export MSSP_ENCLAVE_PG_HOST="<planetscale-host>"
   export MSSP_ENCLAVE_PG_PORT="5432"
   export MSSP_ENCLAVE_PG_SSLMODE="require"
   export MSSP_ENCLAVE_PG_ADMIN_URL="postgres://<admin>:<pw>@<planetscale-host>:5432/postgres?sslmode=require"
   export MSSP_ENCLAVE_PG_ROLE_CONN_LIMIT="20"
   export MSSP_ENCLAVE_PG_ALLOW_SHARED_CONTROL_PLANE_HOST="true"

   # Hosted-SaaS billing webhook secret shared with nano-main (Stripe bridge)
   export MSSP_SAAS_BILLING_WEBHOOK_SECRET="<random-64-hex>"
   ```

Every time `nano-mssp-control-plane` carves a customer enclave, `CloudflareEnclaveDriver` automatically executes:
- `CREATE ROLE "nano_role_<slug>" WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT CONNECTION LIMIT 20 PASSWORD '<64-hex>'`
- `CREATE DATABASE "nano_cust_<slug>" OWNER "nano_role_<slug>"`
- `REVOKE ALL ON DATABASE "nano_cust_<slug>" FROM PUBLIC` + `REVOKE CREATE ON SCHEMA public FROM PUBLIC`
- Installs `pg_trgm`, `pgcrypto`, `uuid-ossp`, and revokes default PUBLIC table privileges.

On offboard/cancellation, `CloudflareEnclaveDriver::offboard_and_shred_with_context` destroys the Container DO, wipes DO-WAL SQLite tables, deletes the verified R2 token by ID + exact resource scope, bulk-empties (`S3 DeleteObjects`, 1,000 keys/call) and deletes the per-enclave R2 bucket derived from `enclave.storage_root`, and terminates backends + drops both the Postgres database and role. *(Note: Cloudflare Durable Object platform point-in-time recovery retains deleted SQLite metadata up to 30 days at the CF platform layer; DO-WAL only holds transient buffered batches for seconds/minutes before flushing to customer-owned R2.)*

---

## 2. Deploying the Edge Worker & Per-Tier Containers

```bash
cd deploy/cloudflare-mssp
npm ci
npm run typecheck
npm test

# Set Worker secrets (never commit secrets to wrangler.jsonc)
wrangler secret put CF_EDGE_DRIVER_TOKEN
wrangler deploy
```

Container image updates are rolled out centrally via `wrangler deploy` (`CloudflareEnclaveDriver` rejects per-enclave runtime image pull RPCs honestly so outdated containers are never falsely reported as upgraded).

The Worker and the containers do not switch at the same moment, and either may be rolled back. The container uses a client address only when the Worker proves that it measured it (`x-nano-client-ip-proof`). Without proof it behaves as before: it ignores the address and does not enforce the enclave's own IP allowlist.

**Customer locked out by their own IP allowlist** (`/api/settings/ip-allowlist`, not the console access list of section 4): set `ip_allowlist_disabled` on the enclave's policy route. Steps: [`docs/administration/ip-allowlist.md`](../../docs/administration/ip-allowlist.md), "Getting back in".

---

## 3. Hosted-SaaS Billing Integration (`nano-main` → `nano-mssp-control-plane`)

`nano-main` signs Stripe lifecycle webhooks with HMAC-SHA256 over `"{unix_timestamp}.{raw_body}"` and sends `X-Nano-Billing-Signature: t=<unix_timestamp>,v1=<hex>` to:

```
POST /api/mssp/internal/saas/billing-events
```

Backed by durable Postgres idempotency & per-subscription monotonic event ordering (`mssp_saas_billing_events`):
- `subscription.created` — applies server-side `HostedPlanDefaults` (`hobby`..`pro` matching `nano-main/packages/shared/src/constants/tiers.ts`), carves an isolated customer enclave with immutable **`require_dual_custody = true`** (zero standing Nano staff access), seeds fail-closed console IP allowlist from `signup_client_ip` (IPv4 `/32` or IPv6 `/64`), and returns `initial_ingest_credential` + `customer_setup_handoff` (replayed idempotently on webhook retries).
- `subscription.updated` — updates `plan_tier` (live toggle between scale-to-zero and `keep_alive: true`, updating container sizing tier + server-side default caps when caps are omitted) and rotated child lease.
- `subscription.paused` / `subscription.resumed` — immediately toggles edge ingest pause (`503 Retry-After: 30`).
- `subscription.canceled` — revokes credentials & grants (storing `NULL` for automated system `revoked_by`), freezes into `offboarding_hold` (default 30d), or executes verified immediate teardown (`offboard_and_shred_with_context`) + Ed25519 `DestructionCertificate` when `immediate_shred: true` and `confirm_slug == slug`.

---

## 4. OOTB Private Console Access (Zero Public SIEM Exposure)

Exposing a SIEM console (`/t/<slug>/*`) to `0.0.0.0/0` is rejected fail-closed. Every Nano Cloud enclave enforces **split-plane access control at the Cloudflare Edge Worker BEFORE waking the customer's Firecracker container**:

- **Console Plane (`/t/<slug>/*`):** Defaults **fail-closed** (`mode: "ip_allowlist"`, rejecting `/0` and overly broad `< /8` IPv4 / `< /32` IPv6 prefixes).
  - **IP Allowlist (`ip_allowlist`, zero client installs):** Customer pins office/VPN IPv4/IPv6 CIDRs (1-click `"Allow my current IP"` via `GET /api/whoami-ip`, read/updated live via `GET/PUT /api/mssp/enclaves/{id}/console-access` with zero container restart).
  - **Nano Private Access (`private_tunnel`):** Zero public console exposure using Cloudflare Access browser SSO / email OTP (still zero WARP install required!) OR optional WARP / `cloudflared access tcp` with RS256 `Cf-Access-Jwt-Assertion` verification (`aud` + `iss` + JWKS rotation refetch) and/or pinned non-revoked client mTLS SHA-256 fingerprints (`require_mtls: true`, `certRevoked === "0"`, `allowed_mtls_fingerprints` non-empty).
  - **Hybrid Private (`hybrid_private`):** Allows EITHER verified Private Access session OR an allowlisted corporate VPN CIDR.
  - Blocked internet scanners receive `403 Forbidden` (`X-Nano-Access-Blocked: edge`) with **`wake_count: 0`** (`$0` container wake cost), and `/t/<slug>/__internal/*`, `/t/<slug>/internal/*`, and `/t/<slug>/api/internal/*` are strictly blocked `403` even for allowlisted console users.
- **Ingest Plane (`/ingest`, `/v1/direct-ocsf`, `/services/collector/event`, `/v1/logs`):** Remains reachable by cloud log collectors authenticated via constant-time SHA-256 Bearer/HEC tokens + optional pinned non-revoked mTLS client cert SHA-256 (`cert_fingerprint_sha256` / `sha256:<hex>`) + optional `ingest_allowed_cidrs`.
- **Internal Control-Plane RPCs (`/internal/enclaves/<slug>/*`):** Require `X-Nano-Edge-Driver-Token` (constant-time SHA-256 check) and still block `/__internal/*` admin routes.

See [`docs/CLOUDFLARE_HOSTED_PRICING_AND_UNIT_ECONOMICS.md`](../../docs/CLOUDFLARE_HOSTED_PRICING_AND_UNIT_ECONOMICS.md) for the full Nano Cloud pricing ladder, live benchmark baseline, COGS breakdown, gross-margin modeling, and `nano-main` Stripe SKU mapping.

---

## 5. Container → R2 Upload Isolation & K2 Evaluation Notes

- **Direct Per-Enclave Container → R2 PUT (`r2_upload_mode: "direct"` — Required in Production):** `nano/spool` compresses raw JSON/XML telemetry **6–10×** into zstd `.seg` blobs and uploads directly to the customer's dedicated R2 bucket using their bucket-scoped R2 API token (`OWN=200 / OTHER=403`). At conservative 6× zstd compression, **~200 GB/day raw across all customers** (`200 GB/d × 30 ÷ 6 = 1,000 GB/mo`) fits inside Cloudflare Containers' **1 TB/mo account free container egress tier**. Shared-bucket `worker_binding` mode is intentionally disabled in production (`CloudflareDriverConfig::validate` and `index.ts`) until Cloudflare supports per-enclave dynamic Worker R2 bindings.
- **Durable Object SQLite WAL vs Cloudflare K2:** Per-enclave `EnclaveWalDO` is the recommended default — pennies per GB with strict per-enclave isolation and commit-then-delete semantics, versus K2's ~$0.08/GB produce+consume pricing at higher daily volumes.

---

## 6. Live Empirical Verification & Guaranteed Teardown

```bash
# Runs live against Cloudflare using strictly `nano-cf-mssp-dev-<run_id>-*` resources
# and automatically tears down 100% of ephemeral resources with a fail-closed zero-leftover audit.
python3 scripts/cf-mssp-live-verify.py run --account-id "<32-hex-account-id>" --report-json /tmp/cf-mssp-report.json
```

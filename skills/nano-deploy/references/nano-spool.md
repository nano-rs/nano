# `nano/spool` and `nano/etch` (v2.6+)

Starting in **nano v2.6**, **`nano/spool`** is nano's native Rust ingest,
storage, and two-gear nPL search engine, paired with **`nano/etch`** for
self-healing OCSF 1.10.0 parsers. It replaces ClickHouse, ClickHouse Keeper,
and Vector with a single memory-safe Rust service while preserving the same
OCSF 1.10.0 schema, nPL query language, detection rules, dashboards, and
PostgreSQL metadata.

> **Existing ClickHouse deployments are not forced to migrate.** Upgrading to
> v2.6 keeps ClickHouse + Vector running until the operator chooses to flip.
> For an existing single-host ClickHouse install cutting over in place, use the
> official [`nano-spool-cutover`](../../nano-spool-cutover/SKILL.md) skill and
> [Cut over from ClickHouse to nano/spool](https://nano.rs/docs/releases/spool-cutover).

Authoritative docs:
- [How nano/spool works](https://nano.rs/docs/concepts/nano-spool)
- [How nano/etch works](https://nano.rs/docs/concepts/nano-etch)
- [Scale architecture and benchmarks](https://nano.rs/docs/concepts/scale-architecture)
- [Cut over from ClickHouse to nano/spool](https://nano.rs/docs/releases/spool-cutover)

---

## Verified sizing tiers (`nano/spool` + `nano/etch`)

Measured live on v2.6 with full in-process `nano/etch` JSON/Sysmon parsing,
Zstd L1/L2 compaction, native `.seg` v3 storage (`84.1%–86.4%` wire
compression / `6.3×–7.4×` reduction), live detections, and interactive analyst
plus concurrent AI agent (`pivt`) queries:

| Daily volume (wire) | Topology | Total SIEM vCPU / RAM | Control plane (`nano-core`) | Data plane (`nano-data`) | Ingest HPA (`min..max`) | Compactor / Search |
|---|---|---|---|---|---|---|
| **Up to `100 GB/day`** | Docker Compose or K8s `singlevm` | `4–8 vCPU` / `16–32 GiB` | Single host | Co-located NVMe + optional object store | `1` | `1` / `1` |
| **`1–3 TB/day`** | K8s `multivm` | `24–32 vCPU` / `96–128 GiB` | `1× 8 vCPU / 32 GiB` | `2× 8–12 vCPU / 32–48 GiB` | `2..4` | `2` / `2` |
| **`5–10 TB/day`** | K8s `multivm` | `64 vCPU` / `256 GiB` *(verified)* | `1× 16 vCPU / 64 GiB` | `3× 16 vCPU / 64 GiB` | `2..6` | `3` / `3` |
| **`20 TB/day` sustained** | K8s `multivm` | `112 vCPU` / `448 GiB` | `1× 16 vCPU / 64 GiB` | `6× 16 vCPU / 64 GiB` | `4..12` | `4–6` / `3–4` |

- **Compute ratio (full in-process `nano/etch` parsing):** `~4.2–6.1 vCPU` and
  `~5.3 GiB RAM` per TB/day all-in.
- **Pre-parsed OCSF pipelines (Cribl, Tenzir, direct OCSF):** roughly `45%–55%`
  of ingest CPU is raw JSON/VRL parsing; upstream OCSF pipelines require
  substantially fewer data-plane vCPUs for the same daily volume.
- **Horizontal scaling past `20 TB/day`:** add stateless `nano-data` nodes and
  raise `nanostore.ingest.autoscaling.maxReplicas`, compactor replicas, and
  search replicas.
- **Cold object storage format:** native `.seg` v3 is the default on both hot
  and cold tiers (`nanostore.objectStore.coldFormat: ""` or `"seg"`), preserving
  bloom/trigram/zone-map pruning and `6.3×–7.4×` compression. Apache Parquet
  (`coldFormat: "parquet"`) is an opt-in toggle when external lakehouse tools
  (Athena, BigQuery, Spark) must read archived partitions directly — warn the
  operator that Parquet causes slower cold-tier queries and roughly 2× larger
  cold object storage than native `.seg`.

---

## Single-node fresh install (Docker Compose)

Follow [single-node.md](single-node.md) Steps 0–8 (bundle verification, host
preflight, staging, enrollment values), and pass `--engine spool` on **both**
the Step 6 prepare run and the Step 8 install run (and set `NANO_RETENTION_DAYS`
if you want a retention window other than the 365-day fresh-install default):

```bash
cd "$HOME/nano"
# Step 6 (prepare only, no containers started)
NANO_PREPARE_ONLY=1 NANO_RETENTION_DAYS=365 ./install.sh --engine spool
# Step 8 (after adding enrollment values to .env)
NANO_RETENTION_DAYS=365 ./install.sh --engine spool
```

(`install.sh` reads `NANO_RETENTION_DAYS` — defaulting to `365` — and writes
`NANO_OCSF_RETENTION_DAYS=$NANO_RETENTION_DAYS` into `.env`. Setting
`NANO_OCSF_RETENTION_DAYS` in the environment of `./install.sh --engine spool`
is ignored; `NANO_OCSF_RETENTION_DAYS` is only used directly in `.env` during
an in-place cutover, where the cutover overlay falls back to `90` days if
neither retention variable is set.)

Key single-node `nano/spool` notes:
- Uses `deploy/compose/docker-compose.nanostore.yml` (services: `nano-spool`,
  `lb`, `nanosiem-search`, `nanosiem-api`, `nanosiem-jobs`; no ClickHouse, no
  ClickHouse Keeper, no Vector).
- **Fresh `--engine spool` ports:** UI/API/Search/AgentLane listen on
  **`:8080`** (`NANO_WEB_PORT:-8080`, which returns `404` on ingest routes),
  and all push ingest (HTTP `/ingest`, Splunk HEC `/services/collector/event`,
  OTLP/HTTP `/otlp/v1/{logs,traces,metrics}`) listens on **`:18080`**
  (`NANO_INGEST_PORT:-18080`). Optional syslog listens on `:514`; Vector native
  v2 gRPC/mTLS (`:6000`) is opt-in via `NANO_VECTOR_NATIVE_ADDRESS=0.0.0.0:6000`
  with mTLS certs under `config/vector-native/`. Raw OTLP/gRPC (`:4317`) is
  ClickHouse/Vector-only.
- **In-place cutover ports differ:** An existing ClickHouse host cut over via
  `nano-spool-cutover` uses `docker-compose.inplace-nanostore.yml` (services:
  `nano-spool`, `nanostore-edge`, `nano-search`, `nano-api`, `nano-jobs`),
  preserving `:80` app and `:8080` / `:8088` / `:4318` ingest via
  `nanostore-edge` (without forwarding `:4317`, `:6000`, or `127.0.0.1:8090`).
- Confirm `NANO_LICENSE_WITNESS_DIR` (or its Docker volume) is on persistent
  storage, never `/tmp` or tmpfs.

---

## Multi-node Kubernetes (Helm `nanostore.topology: multivm`)

For `> 100 GB/day` or HA Kubernetes installs on any cloud or on-prem object
store (AWS S3, Cloudflare R2, Google Cloud Storage, Azure Blob Storage, Oracle
Cloud Object Storage, RustFS), layer the chart's bundled `nano/spool` preset
(`values-nanostore.yaml` plus `values-nanostore-aws.yaml`,
`values-nanostore-gke.yaml`, `values-nanostore-azure.yaml`, or
`values-nanostore-oci.yaml`; Oracle Cloud: [cloud-oci.md](cloud-oci.md)) with your site
overrides:

1. Disable ClickHouse and configure `nano/spool` in your site values (example
   for native AWS S3 with IRSA; adapt `provider`, `endpoint`, `pathStyle`, and
   `serviceAccount.annotations` for GCS, R2, Azure Blob, or RustFS):
   ```yaml
   clickhouse-operator:
     enabled: false

   nanostore:
     enabled: true
     topology: multivm
     serviceAccount:
       create: true
       annotations: {} # IRSA / GKE Workload Identity / Azure Workload Identity annotation
     objectStore:
       provider: s3 # or gcs | r2 | azure | rustfs | oci
       endpoint: "" # leave empty for native AWS S3; set endpoint URL for GCS/R2/RustFS
       region: us-east-1
       pathStyle: false # false for native AWS S3; true for RustFS/MinIO/custom endpoints
       bucket: your-nano-lake-bucket
       prefix: nanostore
       useManagedIdentity: true
       hotDays: 7
       coldFormat: "" # default native .seg; set "parquet" only for external lakehouse interop
       retentionDays: 365
   ```
2. **Critical Kubernetes guardrails (check before `helm upgrade --install`):**
   - **HPA metric:** keep `nanostore.ingest.autoscaling.targetMemoryUtilizationPercentage: 0`
     (CPU-only, `targetCPUUtilizationPercentage: 65`). WAL page cache counts
     toward container memory working set and causes spurious memory-driven
     scaling if enabled.
   - **Zero-loss HPA scale-down:** keep
     `nanostore.ingest.terminationGracePeriodSeconds: 200` (must be
     `>= preStopSeconds + shutdownHttpDrainSecs (30) + shutdownDrainSecs (90) + 50`)
     and keep WAL PVC retention policy `Retain/Retain`.
   - **License witness with `api.replicas > 1`:** set
     `nanostore.licenseWitness.accessMode: ReadWriteMany` backed by an RWX
     StorageClass.
   - **Search fan-out & agent fleets:** set `nanostore.search.ioPoolThreads: 32`
     (on 16 GiB search pods) and give autonomous AI agent fleets distinct
     service accounts/API keys rather than funneling 100 concurrent agents
     through a single user (default per-user concurrency cap is 10 per search
     pod).
   - **PostgreSQL connections:** the chart enforces
     `max_connections <= (memoryLimit - sharedBuffers)/12 - 9` on bundled
     PostgreSQL (ceiling `289` at default `4Gi` / `512MB`). Raising
     `nanostore.postgres.maxConnections: 500` requires also raising
     `nanostore.postgres.memoryLimit` (for example `8Gi` with
     `sharedBuffers: 1GB`, ceiling `588`), or using managed external PostgreSQL
     (`postgresql.mode: external`, recommended for multi-TB/day production).
   - See the complete reference Helm snippet in
     [Scale architecture and benchmarks](https://nano.rs/docs/concepts/scale-architecture#production-helm-configuration).

---

## `nano/etch` self-healing OCSF 1.10.0 parsers

- Unmatched incoming logs quarantine safely as `class_uid=0` with `raw_data`
  intact (never dropped).
- `nano/etch` Auto-Heal is enabled by default on `nano/spool` using the local
  offline synthesizer (`use_ai_provider = false`), gated by all 5 deterministic
  Rust checks (Compile, Runtime, OCSF 1.10.0 Contract, Semantic Linter
  `SEM001`–`SEM006`, Coverage Floor `>= 55%`) plus 100% golden-sample
  regression (with `>= 90%` v1 mapped-field retention) on drift repairs, and
  hot-swapped atomically via `ArcSwap` in `< 1 ms` with 1-click rollback.
- Configure in **Settings → nano/etch Auto-Heal** (`/settings/etch`), or
  hard-lock off cluster-wide with `NANO_ETCH_AUTO_HEAL_ENABLED=false` in `.env`.

---

## Verification, health, and backups on `nano/spool`

- **Health check:** `scripts/cluster-health.py` auto-detects `nano/spool` (or
  pass `--engine spool`) and checks the active `nano/spool` stack (`nano-spool`,
  `lb` / `nanostore-edge`, `nanosiem-search` / `nano-search`, `nanosiem-api` /
  `nano-api`, `nanosiem-jobs` / `nano-jobs`), disk usage, and compaction queue.
- **Support bundle:** `scripts/nano support-bundle --since 24h` (and
  `scripts/support-bundle.py --engine spool`) collects `nanostore.txt` and
  cleanly skips ClickHouse/Vector checks.
- **End-to-end smoke test:** run `scripts/smoke-test.py` with OTLP/HTTP flags
  (`--hec --otlp --otlp-traces --otlp-metrics --otlp-auth-check`, skipping raw
  OTLP/gRPC `:4317`):
  - Fresh `--engine spool`: `--app-url http://localhost:8080 --ingest-url http://localhost:18080`
  - In-place cutover: `--app-url http://localhost`
- **Backups (single-node Compose):** run
  `"$HOME/nano/.nano-generated/nanostore-backup-cron.sh" --cron --include-events`
  for scheduled pruning snapshots (or `--include-events --dest <dir>` for an
  ad-hoc snapshot) and verify with
  `python3 scripts/nano-ocsf-backup.py verify --backup-dir <dir>` (expect
  `Verify OK`, exit `0`).

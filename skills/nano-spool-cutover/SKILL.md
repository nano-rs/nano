---
name: nano-spool-cutover
description: >-
  Guided upgrade and in-place cutover of an existing single-host nano Self-run
  ClickHouse + Vector Docker Compose deployment to nano v2.6 with nano/spool
  and nano/etch. Use when asked to cut over from ClickHouse to nano/spool,
  migrate an existing nano install off ClickHouse + Vector onto the native
  nano/spool lake, run --cutover-preflight or --cutover-to-nanostore, migrate
  ClickHouse lookup tables, verify newest-first backfill and ClickHouse
  decommission, switch backups to nano/spool snapshots, or roll back to
  ClickHouse with --rollback-to-clickhouse.
license: AGPL-3.0-or-later
compatibility: >-
  Runs from the operator's workstation over SSH (or directly on the nano host
  as the non-root install owner). Needs ssh, scp, bash, python3 and curl.
  Targets a single-host nano Self-run Docker Compose deployment migrating from
  ClickHouse + Vector to nano v2.6 nano/spool + nano/etch.
metadata:
  author: nano-rs
  version: "1.0"
  product: nano Self-run (nano/spool + nano/etch)
  tested-with: nano 2.6.x enterprise compose bundle
  docs: https://nano.rs/docs/releases/spool-cutover
---

# ClickHouse to `nano/spool` + `nano/etch` Cutover

Use this skill to move an existing single-host **nano Self-run** ClickHouse +
Vector Docker Compose install onto **nano v2.6** and cut over in place to
**`nano/spool`** (unified Rust ingest, storage, and two-gear nPL search) and
**`nano/etch`** (self-healing OCSF 1.10.0 parsers).

The public guides at
[Cut over from ClickHouse to nano/spool](https://nano.rs/docs/releases/spool-cutover),
[Upgrade a self-hosted deployment](https://nano.rs/docs/releases/upgrading),
[How nano/spool works](https://nano.rs/docs/concepts/nano-spool), and
[How nano/etch works](https://nano.rs/docs/concepts/nano-etch) are the
authority. If this skill and the guide ever differ, follow the guide and tell
the operator.

> **Important:** Upgrading to v2.6 does **not** force a storage migration.
> Phase 1 upgrades the host to v2.6 while ClickHouse + Vector stay live. The
> backend switches only when the operator explicitly approves Phase 3
> (`./install.sh --cutover-to-nanostore`).

---

## Safety rules (always apply)

1. **Secrets never appear in your output, in files you commit, or on a command
   line.** Never print `.env`, `LICENSE_TOKEN`, `NANO_INGEST_TOKEN`, admin
   passwords, API tokens, or backup keys. Show `.env` key names only
   (`cut -d= -f1 .env`).
2. **Run as the install directory owner** (the non-root user that owns
   `$HOME/nano`, typically `nano`). Never run `install.sh` or `scripts/nano`
   with `sudo`.
3. **Read-only first.** Never skip `--dry-run` on `scripts/nano upgrade` and
   never skip `./install.sh --cutover-preflight`. If any check reports `FAIL`,
   stop, report the exact failure and remediation, and wait.
4. **One confirmation per mutating phase.** Show the exact commands, target
   host, and rollback path before each phase and wait for explicit approval:
   - Phase 1 (bundle extract + v2.6 upgrade on ClickHouse)
   - Phase 2 remediation (lookup migration / parser promotion / `.env` edits)
   - Phase 3 (in-place cutover `--cutover-to-nanostore`)
   - Phase 4 (stopping ClickHouse after parity verification + switching backups)
5. **Never weaken safety gates.** Never pass `--skip-cutover-preflight`,
   `--force-cutover`, `--skip-backup-I-understand`,
   `--allow-siem-health-regression`, `NANO_SKIP_IMAGE_VERIFY=1`, or
   `NANO_SKIP_TLS_PREFLIGHT=1`. Pass `--no-backfill` **only** if the operator
   explicitly asks to discard historical ClickHouse logs and stop ClickHouse
   immediately.
6. **Reuse the existing backup operator key.** Never run
   `scripts/nano backup-keygen` before an upgrade — locate the deployment's
   existing `.pem` key first.
7. **Never delete ClickHouse volumes during cutover.** Stopping ClickHouse
   post-parity (`docker compose stop clickhouse clickhouse-netns`) frees RAM
   while preserving one-command rollback (`./install.sh --rollback-to-clickhouse`).
   Removing ClickHouse volumes is a separate destructive action requiring its
   own explicit `"yes"` only after the operator confirms they no longer need
   rollback.

---

## Phase 0 — Read-only intake & pre-flight gotchas

Confirm these facts on the target host before changing anything:

```bash
ssh -o BatchMode=yes "$H" '
  set -e
  id
  test -d "$HOME/nano" && echo "INSTALL_DIR=$HOME/nano"
  grep -E "^(NANO_VERSION|NANO_EDITION|NANO_STORAGE_ENGINE|NANO_RETENTION_DAYS|NANO_OCSF_RETENTION_DAYS|NANO_LICENSE_WITNESS_DIR)=" "$HOME/nano/.env" || true
  docker ps --format "table {{.Names}}\t{{.Status}}"
  df -h /var/lib/docker "$HOME/nano"
'
```

Walk the operator through these **five cutover gotchas** before starting:

| Gotcha | Why it matters | Action before Phase 3 |
|---|---|---|
| **Single-host scope** | `--cutover-to-nanostore` is for single-host Docker Compose installs (cannot be combined with `--role` or `--inventory`). | For multi-node / Kubernetes `nano/spool`, deploy a `multivm` cluster via `nano-deploy` (`references/nano-spool.md`). |
| **Retention default** | ClickHouse defaults to `365` days (`NANO_RETENTION_DAYS`), while the in-place `nano/spool` overlay defaults to `90` days (`NANO_OCSF_RETENTION_DAYS`). | Pin `NANO_OCSF_RETENTION_DAYS=365` (or the operator's desired days) in `$HOME/nano/.env` **before** running `--cutover-to-nanostore`. |
| **Ingest ports** | In-place `nanostore-edge` preserves HTTP (`:8080`), Splunk HEC (`:8088`), and OTLP/HTTP (`:4318` and `/otlp/v1/*`). It does **not** forward raw OTLP/gRPC (`:4317`), Vector native mTLS (`:6000`), or the local Vector enrichment lane (`127.0.0.1:8090`). | Switch any OTLP/gRPC shippers to OTLP/HTTP (`/otlp/v1/logs` or `:4318`) and move `:8090` enrichment VRL to PostgreSQL lookups or `.nanfeed` feeds before cutover. |
| **Dual-engine disk headroom** | ClickHouse remains up read-only while historical logs backfill newest-first into `nano/spool` until `decommission_verified = true`. | Confirm Docker's storage mount has headroom for both stores during the drain (Check 7 measures this automatically). |
| **Persistent C05 license witness** | Enterprise deployments write `.license_witness` for monotonic clock protection and run an automatic one-time witness handoff from ClickHouse on first `nano/spool` boot. | Confirm `NANO_LICENSE_WITNESS_DIR` (or its Docker volume) lives on persistent storage, never `/tmp` or tmpfs. |

If `NANO_STORAGE_ENGINE` is already `nanostore` or `spool`, this host is
already on `nano/spool` — run Phase 1 only (normal upgrade) and skip
Phases 2–4.

**Gate:** Share the intake summary and gotchas table with the operator and
confirm the existing backup `.pem` key path and target v2.6 bundle source.

---

## Phase 1 — Upgrade to v2.6 first (ClickHouse stays live)

Upgrading to v2.6 brings `install.sh`, `scripts/nano-cutover-preflight.py`,
`scripts/nano-ocsf-backup.py`, and
`deploy/compose/docker-compose.inplace-nanostore.yml` into `$HOME/nano` without
touching the storage backend.

### 1.1 Fetch & verify the signed enterprise bundle BEFORE extracting

**Never extract an unverified bundle and never substitute bare `sha256sum -c`**
(`sha256sum -c` checks whichever filename is inside `.sha256`, and extracting
first would let a tampered archive replace `scripts/nano` before verification).

- **For v2.6 GA releases:** fetch and verify on the workstation using
  `nano-deploy`'s `scripts/fetch-bundle.sh` (which verifies the pinned
  `release-signing-v1` Ed25519 key fingerprint, the signature on `.sha256`, the
  exact single-line filename match, and the bundle digest, printing `VERIFIED`),
  then `scp` the three verified files to `$HOME/nano-releases/` on the host.
- **For an operator-supplied pre-GA or offline bundle** (`nano-compose-enterprise-<V>.tar.gz`,
  `.sha256`, `.sha256.sig` placed in `$HOME/nano-releases/`): verify **first**
  using the **already-installed** `$HOME/nano/scripts/nano bundle verify` (or
  OpenSSL 3+ against the pinned `release-signing-v1` public key from
  [Self-run install](https://nano.rs/docs/getting-started/self-run-install) /
  `nano-deploy/scripts/fetch-bundle.sh`):

```bash
cd "$HOME/nano-releases"
BUNDLE="nano-compose-enterprise-<V>.tar.gz"

# 1. Verify Ed25519 signature + exact single-line checksum BEFORE extracting
#    (uses the ALREADY-INSTALLED scripts/nano — never from inside the tarball)
"$HOME/nano/scripts/nano" bundle verify "$HOME/nano-releases/$BUNDLE"
```

If the currently installed release is older than `scripts/nano bundle verify`
support, verify on the workstation with OpenSSL 3+ against the pinned
`release-signing-v1` key (as in `nano-deploy/scripts/fetch-bundle.sh` —
`openssl pkeyutl -verify -pubin -inkey release-signing-v1.pem -rawin -in "${BUNDLE}.sha256" -sigfile "${BUNDLE}.sha256.sig"`,
then confirm `${BUNDLE}.sha256` is one line naming exact `$BUNDLE` and matches
`sha256sum "$BUNDLE"` via `cmp -s`).

Stop immediately if signature or checksum verification fails. **Only after
verification succeeds**, extract the control tree as the install owner (which
preserves `.env`, `.nano-pki`, TLS certificates, and all data volumes without
restarting any container):

```bash
# 2. Extract the verified v2.6 control tree (restarts nothing)
tar -xzf "$HOME/nano-releases/$BUNDLE" --strip-components=1 -C "$HOME/nano"
```

### 1.2 Dry run, then upgrade on ClickHouse

Ask the operator before running `--dry-run`, then again before the real upgrade:

```bash
cd "$HOME/nano"
BUNDLE="$HOME/nano-releases/nano-compose-enterprise-<V>.tar.gz"
BACKUP_KEY="<existing-operator-backup-key.pem>"

# Read-only dry run (zero changes)
scripts/nano upgrade \
  --bundle "$BUNDLE" \
  --backup-key-file "$BACKUP_KEY" \
  --dry-run
```

Confirm every row reports `PASS` (zero `FAIL` rows), then after operator
approval:

```bash
scripts/nano upgrade \
  --bundle "$BUNDLE" \
  --backup-key-file "$BACKUP_KEY"
```

Verify the stack is healthy on v2.6:

```bash
grep -E '^(NANO_VERSION|NANO_EDITION|NANO_STORAGE_ENGINE)=' "$HOME/nano/.env"
docker ps --format 'table {{.Names}}\t{{.Status}}'
```

**Gate:** Confirm v2.6 is healthy on ClickHouse before moving to Phase 2.

---

## Phase 2 — Read-only 9-check cutover preflight & remediation

Run the read-only cutover preflight as the install owner. It changes nothing in
`.env`, containers, or data:

```bash
cd "$HOME/nano"
./install.sh --cutover-preflight
```

To capture structured JSON for review and your work log:

```bash
cd "$HOME/nano"
NANO_CUTOVER_PREFLIGHT_JSON=1 ./install.sh --cutover-preflight > "$HOME/nano/cutover-preflight.json"
```

Exit codes:
- `0` — all checks `PASS` or `WARN` (review `WARN` rows with the operator).
- `2` — one or more blocking `FAIL` rows (`--cutover-to-nanostore` will refuse
  until resolved).
- `1` — runtime, configuration, or database connectivity error.

### Remediating flagged checks (ask before each mutation)

| # | Check | Remediation |
|---|---|---|
| 1 | **Custom Vector-era VRL parsers** | Forge and promote OCSF 1.10.0 parsers with `nano/etch` (see below). Standard OTLP/HTTP sources decode natively into `class_uid=6002` and pass without a forged parser. |
| 2 | **ClickHouse lookup table rows** | Pause lookup writes, run dry-run first, then migrate to PostgreSQL: `python3 scripts/nano-cutover-preflight.py --migrate-lookups --dry-run` followed by `python3 scripts/nano-cutover-preflight.py --migrate-lookups`. |
| 3 | **ClickHouse-dialect raw SQL** | Rewrite flagged detection rules, dashboards, or saved searches in nPL. |
| 4 | **Custom enrichments & dictionaries** | Replace ClickHouse `dictGet*` / `dictHas` usage with PostgreSQL lookups or `.nanfeed` enrichment feeds. |
| 5 | **External shippers & ingest tokens** | `--cutover-to-nanostore` auto-generates `NANO_INGEST_TOKEN`, `NANO_INTERNAL_CONTROL_TOKEN`, and `NANO_INTERNAL_ADMIN_TOKEN` if missing. |
| 6 | **Prevalence & anomaly backfill ETA** | Informational. Live Tier-0/Tier-1 detections run immediately after cutover; prevalence baselines warm during the drain. |
| 7 | **Dual-engine disk space headroom** | Free space or expand Docker's storage volume before cutting over. |
| 8 | **License witness, backup & retention** | Confirm `NANO_LICENSE_WITNESS_DIR` is off tmpfs and pin `NANO_OCSF_RETENTION_DAYS=<days>` in `$HOME/nano/.env` if retaining more than 90 days. |
| 9 | **Legacy `logs` table & custom `source_type`** | Existing `ocsf_logs` rows are already OCSF; legacy `logs` rows without a matching parser migrate safely as OCSF Base Event (`class_uid=0`) with raw payloads preserved in `raw_data`. |

### Forging missing parsers with `nano/etch` (Check 1)

Unmatched incoming log sources are **never dropped** on `nano/spool` — they
quarantine as OCSF Base Event (`class_uid=0`) with the full raw payload in
`raw_data`. Active forged parsers in PostgreSQL reconcile automatically and
hot-swap live via `ArcSwap` in under `1 ms` with zero restarts.

- **UI:** Open **Ingestion → Log Sources → OCSF Forge**, paste 3–12
  representative raw samples, synthesize, verify all 5 deterministic OCSF
  1.10.0 gates pass (Compile, Runtime, OCSF Contract, Semantic Linter
  `SEM001`–`SEM006`, Coverage Floor `>= 55%`), and promote.
- **API (fast deterministic local offline synthesizer, zero external AI call):**

```bash
curl -fsS -X POST "https://<your-nano-host>/api/parsers/forge/synth" \
  -H "Authorization: Bearer $NANO_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "source_hint": "<source_type>",
    "provider": "offline",
    "promote": true,
    "samples": ["<raw log sample 1>", "<raw log sample 2>", "<raw log sample 3>"]
  }'
```

Re-run `./install.sh --cutover-preflight` until exit code is `0` (`FAIL=0`).

**Gate:** Present the clean preflight report (`FAIL=0`), confirm
`NANO_OCSF_RETENTION_DAYS` in `.env`, and get explicit approval before Phase 3.

---

## Phase 3 — Execute the in-place cutover to `nano/spool`

```bash
cd "$HOME/nano"
./install.sh --cutover-to-nanostore
```

What this command does (progress is journaled in `.cutover-state.json`, so an
interrupted run resumes safely):
1. Re-runs all 9 preflight checks.
2. Starts `nano-spool` on its own `nanostore_data` volume, pauses ingest
   briefly, and drains Vector buffers to zero before stopping Vector (and
   `vector-tap` if present).
3. Starts `nanostore-edge` on `vector-netns` (preserving `:8080`, `:8088`, and
   `:4318`).
4. Recreates `nano-api`, `nano-search`, and `nano-jobs` with
   `deploy/compose/docker-compose.inplace-nanostore.yml` and executes the
   automatic one-time sovereign C05 license witness handoff from ClickHouse into
   PostgreSQL + `.license_witness`.
5. Proves live ingest with a canary event, writes
   `NANO_STORAGE_ENGINE=nanostore` into `.env` last, generates
   `.nano-generated/nanostore-backup-cron.sh`, and starts newest-first
   background backfill from ClickHouse while keeping ClickHouse running
   read-only.

### Immediate post-cutover verification (required)

Verify all four before leaving Phase 3:

1. **License state:** `GET /api/license` reports `"state": "active"`,
   `"valid": true`, and a populated bound license (`entitlement` / `license_id`
   / `expires_at` present — confirming automatic C05 witness handoff, not an
   unbound fallback).
2. **Engine health:** Run `cluster-health.py --engine spool` (from
   `nano-deploy/scripts/cluster-health.py` or `docker ps` + `/api/health`) and
   confirm `nano-spool`, `nanostore-edge`, `nano-api`, `nano-search`,
   `nano-jobs` are healthy with zero restarts.
3. **Live ingest + search:** Confirm new events arrive and are searchable in
   `nano/spool` (run `nano-deploy/scripts/smoke-test.py --app-url http://localhost --hec --otlp --otlp-traces --otlp-metrics --otlp-auth-check`
   if available).
4. **`nano/etch` Auto-Heal posture:** Confirm **Settings → nano/etch Auto-Heal**
   (`/settings/etch`) matches the operator's preference. Auto-Heal is enabled by
   default using the local offline synthesizer (`use_ai_provider = false`),
   capped at 2 heals/cycle and 20/day with a 1-hour cooldown, 5 deterministic
   validation gates + 100% golden-sample regression (with `>= 90%` v1 field
   retention), and 1-click rollback. To hard-lock it off cluster-wide, set
   `NANO_ETCH_AUTO_HEAL_ENABLED=false` in `.env`.

**Gate:** Report post-cutover health, license validity, and backfill status.

---

## Phase 4 — Verify backfill parity, stop ClickHouse, and switch backups

### 4.1 Monitor newest-first backfill

Because backfill drains newest-first, the most recent 24 hours become
searchable in `nano/spool` immediately while older UTC days drain in the
background:

- Watch the **Search** page banner or query
  `GET /api/admin/storage-migration/status`.
- Optional operator controls:
  - Pull a specific window forward: `POST /api/admin/storage-migration/prioritize`
  - Adjust rate or pause: `POST /api/admin/storage-migration/{start,pause,throttle}`

### 4.2 Stop ClickHouse only after parity verifies

**Hard gate:** Wait until `GET /api/admin/storage-migration/status` reports
**both**:
- `"status": "completed"`
- `"decommission_verified": true` (per-UTC-day row-count parity verified)

Then ask the operator for approval to stop ClickHouse and reclaim RAM (volumes
stay intact for rollback):

```bash
cd "$HOME/nano"
docker compose --env-file .env -f docker-compose.opensource.yml stop clickhouse clickhouse-netns
```

Immediately re-verify:
- `GET /api/license` still reports `"state": "active"`, `"valid": true`, and
  the bound `entitlement` / `license_id`
- Historical search across pre-cutover dates returns expected events

### 4.3 Switch scheduled backups to `nano/spool` snapshots and verify

Cutover generates `.nano-generated/nanostore-backup-cron.sh`, which reads the
`nanostore_data` and `.license_witness` Docker volumes, captures PostgreSQL via
`pg_dump`, verifies each snapshot before pruning old timestamped snapshots
(default `NANO_BACKUP_RETENTION_COUNT=7` in `.env`, `0` disables pruning), and
hands ownership back to the non-root operator UID:GID.

Ask the operator before running the first snapshot and updating cron/systemd:

```bash
cd "$HOME/nano"
./.nano-generated/nanostore-backup-cron.sh --include-events --dest "$HOME/nano/backups/spool-snapshot"
python3 scripts/nano-ocsf-backup.py verify --backup-dir "$HOME/nano/backups/spool-snapshot"
```

Confirm verification prints `Verify OK` (exit `0`). For scheduled cron/systemd
backups, pass `--cron` (without `--dest`) so snapshots are timestamped and
pruned per `NANO_BACKUP_RETENTION_COUNT`, plus `--include-events` (or set
`NANO_BACKUP_INCLUDE_EVENTS=true` in `.env`) so event segments are included
alongside PostgreSQL and `.license_witness`:

```bash
"$HOME/nano/.nano-generated/nanostore-backup-cron.sh" --cron --include-events
```

Remind the operator to copy snapshots off-host and replace their legacy
ClickHouse scheduled backup job with the command above.

---

## Rollback to ClickHouse

At any point before removing ClickHouse Docker volumes (including after
stopping `clickhouse` and `clickhouse-netns` in Phase 4.2), ask for operator
approval and run:

```bash
cd "$HOME/nano"
./install.sh --rollback-to-clickhouse
```

This pauses backfill, brings `clickhouse-netns` and `clickhouse` back up in
order, restores Vector + ClickHouse ingest and app wiring (restarting
`vector-tap` when configured), stops `nanostore-edge` and `nano-spool`, and
restores `.env` and `NANO_COMPOSE_OVERLAYS` while keeping `nanostore_data`
intact on disk.

---

## Stop and escalate

Stop immediately and collect a redacted support bundle
(`scripts/nano support-bundle --since 24h`) without restarting services if:
- Bundle SHA-256 or Ed25519 signature verification fails;
- `./install.sh --cutover-preflight` exits `1` or a `FAIL` item cannot be
  resolved without altering product files;
- Post-cutover `GET /api/license` reports a clock or witness error instead of
  `"state": "active"`;
- Backfill stalls or `decommission_verified` stays `false` after completion.

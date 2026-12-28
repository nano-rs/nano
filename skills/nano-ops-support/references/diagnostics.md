# Ops endpoints & support CLI reference

API paths under `$NANO_API_URL`. Validated against nano 2.7.4.

## Health

- `GET /health` (public) → `{ status: "ok" }`. `GET /livez` (public) →
  `{ status: "alive" }`. `GET /ready` (public) →
  `{ status: "ready" | "not_ready" }`. `/healthz` exists only on the edge
  nginx, not the API service.
- `GET /health/detailed` **requires auth + `settings:system`** (it leaks
  internal service URLs, topology, latencies and raw backend errors) →
  `{ status, version, database, postgres, clickhouse?, dual_mode_enabled,
  services { ingest, search }, detection, disk }`. `status` rolls up the
  components; a non-"ok" component names the problem (e.g. `postgres`
  unreachable, `disk` low). On a nano/spool install `dual_mode_enabled` is
  `false` and there is no `clickhouse` block.

## Capabilities & license

- `GET /api/capabilities` (no auth) → `{ edition ("open"|"enterprise"),
  version, capabilities {...} }`. Capability flags are camelCase booleans:
  `cases`, `notebooks`, `soar`, `threatIntel`, `iocLists`, `agentLane`,
  `hunts`, `siemHealth`, `storageTiering`, `continuousBaselines`,
  `customEnrichment`, `agentEnrichment`, … Gate feature use on the flag.
- `GET /api/license` (authenticated; enterprise-only — the open edition ships
  no license handler) → `{ state (active | grace_period | locked), valid, tier,
  mode (online | offline | unconfigured), enforcement_enabled, airgap,
  deployment_id?, expires_at?, grace_ends_at?, components[], recovery_required,
  locked_reason? }`. (`unconfigured` is a `mode`, not a `state`.)
- `POST /api/license/renew` (perm `settings:system`) — **installs** a license:
  send the raw signed **C05 license binary** as the request body. `413` on an
  empty or oversized body; `409` on an online-licensed install (C05 is accepted
  only by a deployment without an online license tuple). Not a no-body refresh.
- Other enterprise license routes: `GET /api/license/update` (update status),
  `POST /api/license/import`, `GET /api/license/usage`,
  `GET /api/license/usage/export`, and the `/api/license/clock-recovery*` pair.
  (There is no `/api/license/download-info`.)

## Headroom & admission

- `GET /api/settings/storage/overview` (perm `settings:view`) →
  `{ clickhouse_enabled,
  postgres { total_size_bytes, total_size_pretty, chunk_count,
  compressed_chunks, oldest_log, newest_log, log_count },
  clickhouse? { total_size_bytes, row_count, partition_count, parts_count,
  hot_segments, hot_bytes, cold_segments, cold_bytes },
  disk_pressure { usage_fraction, total_bytes, used_bytes, free_bytes, level,
  ingestion_paused },
  ingestion { paused, source, reason, paused_at, auto_pause_enabled } }`.
  `ingestion` is the cluster-wide **ingestion pause state**, not throughput.
- `GET /api/search/admin/stats` (perm `settings:system` + `search:execute`) →
  `{ active_adhoc, queued, per_user_counts }` where `per_user_counts` is a list
  of `[user_id, count]` pairs. A standing `queued > 0` with `active_adhoc` at
  the cap = admission saturation.
- `GET /api/enrichment/platform-feeds` → `{ installed, available,
  bundle_sha256, source, installed_at, stale_after_days, feeds[], channel,
  sequence, notice? }`. Feed is stale when `installed_at + stale_after_days`
  is in the past.

## Support CLI (github.com/nano-rs/support)

Wraps the in-repo `scripts/nano-support-bundle` so collection and redaction
match the running release. Python 3.9+. Nothing is uploaded anywhere.

```
support collect [--install-dir DIR | --ssh USER@HOST | --kubernetes [-n NS]]
                [--since 24h] [--out-dir DIR] [--no-probes] [--yes]
support diagnose BUNDLE.tar.gz [--json] [--fail-on warning|critical]
support check   BUNDLE.tar.gz            # scan for secret-looking text
support load    BUNDLE.tar.gz            # into a throwaway local store
support query  "SELECT ..."              # query the loaded bundle
support status | support down            # manage the query container
```

- `collect` previews the file list and writes nothing until approved
  (`--yes` to skip the prompt in automation). It never captures raw events,
  query results, IOC contents, secret `.env` values, or private keys. Live
  probes auto-detect the engine (nano/spool vs ClickHouse) so the bundle
  reflects what is actually deployed.
- `diagnose` reads the bundle in memory (no Docker) and prints findings as
  `critical` / `warning` / `info`, each with the subsystem and a remediation
  hint. It reports the detected storage engine and does not raise
  ClickHouse/Vector findings on a nano/spool-only install.
- `load` + `query` spin up a disposable local ClickHouse only to let you query
  the bundle's structured tables; `down` removes it.

### Read-only-first runbook

1. `GET /health/detailed` → is everything up?
2. `GET /api/capabilities` + `GET /api/license` → edition, version, features,
   license state.
3. `storage/overview` + `search/admin/stats` + `platform-feeds` → pressure,
   admission, feed freshness.
4. If still unexplained: `support collect` → `support diagnose` → act on the
   findings. Confirm before any restart/scale/reconfigure. Share only a
   `support check`-clean bundle, kept local.

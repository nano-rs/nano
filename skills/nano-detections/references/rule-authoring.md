# Detection rule authoring reference

Paths under `$NANO_API_URL`, `X-API-Key: $NANO_API_KEY`. Validated against
nano 2.7.7. IDs are TypeIDs (`rule_…`, `alert_…`); raw UUIDs are accepted on
input.

## Create / update

- `POST /api/rules` — `NewDetectionRule`. Required: `name`, `query`,
  `severity` (`informational|low|medium|high|critical`). Optional: `description`,
  `mode` (`staging` default | `live` | `alerting` | `paused`),
  `detection_mode` (`scheduled` default | `real-time`), `dataset`
  (`logs`|`spans`|`metrics`|`risk`|`deviations` — `signals` is rejected `400`),
  `schedule_cron` (5- or 6-field; default `*/5 * * * *`, min interval 5s),
  `lookback_minutes` (**`1–10080`** = 1 min to 7 days; default `15`),
  `realtime_enabled`, `mitre_tactics[]`, `mitre_techniques[]`,
  `risk_score` (`0–100`), `risk_entity_field`, `risk_modifiers[]`,
  `alert_mode` (`grouped`|`per_event`),
  `alert_cooldown_minutes` (**`0–10080`** = `0`/omitted off, up to 7 days;
  scheduled rules only; `PUT` `null` keeps stored value, `0` disables),
  `playbook_selector_mode` (`none`|`specific`|`adaptive`) + `playbook_id`,
  `case_visibility` + `case_group_ids[]`, `source_path` / `source_repo_url`
  (DaC provenance), `baseline_version` (deviations rules). Response =
  `DetectionRule` (+ optional `warning`).
- `GET /api/rules?severity=&mode=&detection_mode=&include_archived=` — list.
- `GET`/`PUT`/`DELETE /api/rules/{id}`.

### Validated field bounds

| Field | Range | Default | Enforcement & notes |
|---|---|---|---|
| `lookback_minutes` | `1` – `10080` (7d) | `15` | `400` outside range (`LookbackMinutesOutOfBounds`). Reducing — or setting on an existing rule whose current `lookback_minutes` is unset (`null`) — requires `detections:promote`; increasing an already-set value requires `detections:edit`. Keep short (schedule + overlap margin) and pair with `\| prevalence` or `dataset="deviations"` instead of scanning multi-day raw logs on every tick. |
| `alert_cooldown_minutes` | `0` – `10080` (7d) | `0` / `null` (off) | `400` outside range (`AlertCooldownOutOfBounds`). Durable per-(rule, entity) throttle in `detection_alert_entity_cooldowns` on scheduled `grouped` and `per_event` paths (survives restarts/failover; not used on real-time rules — ClickHouse MVs and `nano/spool` Tier-0 use `event_hash` dedup). On `PUT`, `null`/omitted preserves existing value; pass `0` to turn off. |
| `schedule_cron` | min 5s interval | `*/5 * * * *` | 5-field or 6-field cron; rejected if tighter than 5s. |
| `risk_score` / modifier `score` | `0` – `100` | severity-based | `400` outside range. |
| `auto_tuning_min_confidence` | `0.0` – `1.0` | `0.8` | Rejects NaN / out-of-bounds. |

## Validate (no save; perm `detections:view`)

`POST /api/rules/validate` `{ query, detection_mode?, dataset? }` →
`{ valid, effective_mode, creates_materialized_view,
mode_reason, realtime_eligible, prevalence_pushdown_safe, warning, errors[],
referenced_fields[] }`.

**Real-time eligibility**: a rule is `real-time` only if the query is a
stateless single-pass match on `logs` (no cross-event state that needs a
window). Aggregations/joins, non-`logs` datasets, and stateful logic fall back
to `scheduled` — `mode_reason` explains why. `creates_materialized_view` is
true when a ClickHouse MV backs it.

## Test (stepped historical backtest)

- `POST /api/rules/test` (ad-hoc; perm `detections:create` + `search:execute`).
- `POST /api/rules/{id}/test` (saved rule; perm `detections:view` +
  `search:execute`).
- Body `TestRuleRequest`: `{ query?, days? (default 7, capped 14),
  time_range? {start,end}, schedule_cron?, lookback_minutes?, dataset? }`.
- **Fast path**: for a stateless single-event query on `dataset="logs"` (the
  `real-time`-eligible shape) the tester runs ONE union scan over
  `[min_start, max_end)` and attributes each matched row to its window — far
  cheaper than per-tick. It falls back automatically to the stepped path on a
  row-cap hit, a missing timestamp, or a query error.
- **Stepped path**: aggregated, stateful or non-`logs` rules enumerate cron
  ticks across the window and run `[tick-lookback, tick]` per tick. Per-user
  concurrency 1 (429 otherwise).
- Response `HistoricalAnalysisResult`: `{ rule_id, rule_name, time_range,
  total_matches, sample_events[], matches_by_day[], matches_by_bucket[],
  bucket_size_seconds, execution_time_ms, failed_windows, error_sample, warning }`.

> `days` defaults to 7 and is capped at 14; it is the test window, not a mode —
> the fast single-pass vs stepped choice is made automatically from the query.
> Note: queries containing `| prevalence` always use the stepped path. On
> `nano/spool`, inline `*_first_seen` conditions are anchored to each backtest
> window's end time against the rolling prevalence snapshot, and `warning`
> explains which fields still reflect current snapshot totals (see below).

## Prevalence rules & "First-seen registered domain" recipe

### `| prevalence` filter fields (`nano/spool` vs ClickHouse)

Syntax: `| prevalence <field> <op> <count | now() - <dur>> [AND <field2> ...] [enrich=true] [window=1h|24h|7d|30d]` (operators: `<`, `<=`, `>`, `>=`, `=`, `!=`; durations accept `s`/`m`/`h`/`d`, bare seconds, or `INTERVAL N UNIT`; bare filter names without `<op> <threshold>` are rejected).

| Entity kind | Count field (aliases) | First-seen field (aliases) | Backend |
|---|---|---|---|
| Registered domain (eTLD+1, PSL) | `registered_domain_prevalence` (`prevalence_registered_domain`) | `registered_domain_first_seen` | `nano/spool` |
| Full domain / FQDN | `domain_prevalence` (`prevalence_domain`, `prevalence_dest_domain`) | `domain_first_seen` | `nano/spool` & ClickHouse |
| File / process hash | `hash_prevalence` (`prevalence_file_hash`, `prevalence_process_hash`) | `hash_first_seen` | `nano/spool` & ClickHouse |
| Destination IP (public) | `ip_prevalence` (`dst_ip_prevalence`, `dest_ip_prevalence`, `prevalence_dst_ip`, `prevalence_dest_ip`) | `ip_first_seen` (`dst_ip_first_seen`, `dest_ip_first_seen`) | `nano/spool` |
| Source IP (non-web, public) | `src_ip_prevalence` (`prevalence_src_ip`) | `src_ip_first_seen` | `nano/spool` |
| Web client IP (public / rightmost XFF) | `web_src_ip_prevalence` (`prevalence_web_src_ip`) | `web_src_ip_first_seen` | `nano/spool` |
| Process basename | `process_prevalence` (`process_name_prevalence`, `prevalence_process_name`) | `process_first_seen` (`process_name_first_seen`) | `nano/spool` |
| Parent→child process pair | `parent_child_prevalence` (`parent_child_process_prevalence`, `prevalence_parent_child`) | `parent_child_first_seen` (`parent_child_process_first_seen`) | `nano/spool` |

- **Semantics on `nano/spool`**: strictly tenant-scoped **30-day rolling snapshot** (`prevalence.snap` + mmap `.prev` disk index; excludes `class_uid=2004` Findings and `class_uid=2099` Deviations). `registered_domain_*` folds hostnames through the Public Suffix List (`a.b.example.co.uk` → `example.co.uk`, skipping single-label hosts, bare TLDs, and IP literals). Valid unseen artifacts evaluate as novel (`host_count=1`, `is_exact=true`, `rarity="novel"`, effective `first_seen=now()`). Filtered stages fail closed on missing artifacts or unavailable/RBAC-withheld snapshots. (`window=` scopes ClickHouse host counts; `nano/spool` always reads the 30-day rolling snapshot.)
- **Emitted columns**:
  - **`nano/spool` native `| prevalence`**: `prevalence_host_count`, `prevalence_is_exact` (`true` for `<= 16` hosts, `false` for HyperLogLog), `prevalence_first_seen_ms` (Unix ms; `0` if unseen-in-snapshot `novel` or `unknown`), `prevalence_last_seen_ms`, `prevalence_rarity` (`novel`|`rare`|`uncommon`|`common`|`unknown`), `host_count`, `is_rare`, `total_occurrences`. Put `enrich=true` **inline** (`| prevalence <cond> enrich=true`) to keep these columns scoped strictly to the filtered entity kind (a second bare `| prevalence enrich=true` re-probes all 8 kinds and overwrites with the rarest across the row).
  - **ClickHouse `| prevalence enrich=true`**: `host_count`, `prevalence_first_seen`, `prevalence_last_seen`, `first_seen`, `last_seen`, `total_occurrences`, `is_rare`, `prevalence_score` (`0–100`), `prevalence_type`, `prevalence_artifact`.
- **Ingest-time stamped columns** (on stored events, distinct from `| prevalence` stage outputs):
  - **`nano/spool`**: `prevalence_dst_ip`, `prevalence_file_hash`, `prevalence_domain`, `prevalence_registered_domain`, `prevalence_src_ip`, `prevalence_web_src_ip`, `prevalence_process_name`, `prevalence_parent_child`, `prevalence_min`.
  - **ClickHouse**: `prevalence_file_hash`, `prevalence_process_hash`, `prevalence_dest_domain`, `prevalence_dest_ip`, `prevalence_min`.

### Recipe: First-seen registered domain (DNS, `nano/spool`)

```json
{
  "name": "first-seen-registered-domain-dns",
  "description": "DNS queries to a registered domain (eTLD+1) first seen in this tenant within the last 65 minutes and absent from Tranco Top 100k",
  "query": "class_uid=4003 | prevalence registered_domain_first_seen > now() - 65m enrich=true | eval regdom = lower(registered_domain(query.hostname)) | where isnotnull(regdom) AND regdom != \"\" | stats count() as queries, dc(device.hostname) as hosts, values(query.hostname) as sample_fqdns, min(prevalence_first_seen_ms) as first_seen_ms, min(prevalence_host_count) as host_count, first(prevalence_rarity) as rarity by regdom | lookup tranco_top_domains regdom AS domain OUTPUT rank CASE_INSENSITIVE | where isnull(rank) OR tonumber(rank) > 100000 | sort -queries",
  "severity": "medium",
  "mode": "staging",
  "detection_mode": "scheduled",
  "schedule_cron": "0 * * * *",
  "lookback_minutes": 65,
  "alert_cooldown_minutes": 1440,
  "risk_entity_field": "regdom",
  "mitre_tactics": ["Command and Control"],
  "mitre_techniques": ["T1071.004"]
}
```

- **Tranco lookup**: install the first-party **`tranco_top_domains`** Marketplace pack (daily `.zip` auto-refresh into `tranco_top_domains`, columns `rank,domain`) or omit `| lookup ... | where ...` to alert on all first-seen registered domains.
- **Popular / shadow SaaS companion rule**: clone with `"severity": "low"` and `| where isnotnull(rank) AND tonumber(rank) <= 100000`.
- **Backtest & backfill**:
  - On `nano/spool`, `POST /api/rules/test` anchors inline `*_first_seen` conditions to each backtest window's end time (`(window.end - dur, window.end]`) against the current rolling snapshot and returns `warning` noting that host/event counts, rarity flags, and downstream `where`/`eval` `now()` expressions reflect current snapshot state rather than point-in-time history.
  - To seed or losslessly merge prevalence from existing historical `.seg`/`.nseg`/`.parquet` segments without waiting for live warm-up, run `nano-spool backfill-prevalence --out-dir <data-dir> [--window-days 30] [--object-store-url <uri>] [--dry-run]`, then call `POST /internal/prevalence/reload` (with `X-Nano-Internal-Token`) to hot-reload live nodes. On a brand-new `nano/spool` deployment with no prior segments yet, bake first-seen rules in **`live`** mode while the 30-day rolling snapshot warms up before promoting to **`alerting`**. ClickHouse v2 populates prevalence automatically via insert-time materialized views on `ocsf_logs`.

## Lifecycle (perm `detections:promote`)

- `POST /api/rules/{id}/promote` | `/demote` | `/pause` | `/resume` — body
  `{ expected_mode: "<current mode>" }` (409 on mismatch). Returns the rule.
- `POST /api/rules/{id}/trigger` → `{ triggered, rule_id, window_start,
  window_end }` (runs now; does not advance `last_run_at`).
- `GET /api/rules/{id}/versions` → `RuleVersionResponse[]`;
  `POST /api/rules/{id}/versions/{version_id}/revert`.
- `POST /api/detections/{id}/circuit-breaker/reset` (perm `detections:edit`).

## Matches / alerts

- `GET /api/rules/{id}/matches?limit=&offset=&start_time=&end_time=` →
  `{ total, matches[DetectionMatch{ id, detected_at, severity, status,
  event_count, events[], reviewed, disposition
  (unclassified|true_positive|false_positive|benign), alert_id? }],
  alerts_total?, hourly_today? }`.
- `GET /api/alerts?status=&severity=&rule_id=&q=&sort=(newest|severity)&limit=&offset=`
  → `Alert[]` (`id, rule_id?, rule_name?, severity, status
  (new|acknowledged|closed), disposition?, matched_event_count?, assigned_to?,
  created_at, case_id?, kind, source_types[]`).
- `GET /api/alerts/{id}`; `GET /api/alerts/counts?kinds=` →
  `{ total, new, acknowledged, closed, by_severity }`.
- `POST /api/alerts/{id}/close` `{ disposition }`;
  `POST /api/alerts/{id}/assign` `{ assigned_to }`;
  `POST /api/alerts/bulk` `{ ids[], action (acknowledge|close|assign),
  disposition?, assigned_to? }`.

## Tuning (enterprise-only)

- `GET /api/tuning/metrics/{rule_id}?limit=` → `RuleMetrics[]`
  (`alert_count_1h/24h/7d, unique_users/hosts/ips, avg_severity,
  execution_time_ms`).
- `GET`/`PUT /api/tuning/settings/{rule_id}` → `{ auto_tuning_enabled,
  auto_tuning_min_confidence (0-1), auto_tuning_critical,
  auto_tuning_disabled_until?, auto_apply_enabled }`.
- `GET /api/tuning/baselines/{rule_id}` → statistical rate baseline
  (`mean/std_dev/percentile_95/99 alerts_per_hour, threshold_breach_level,
  data_points, status`).

## Rule repositories (DaC)

- `GET`/`POST /api/rule-repositories` — `CreateRepositoryRequest{ name, url,
  description?, branch?, rules_path?, rule_format?, auto_sync_enabled?,
  sync_interval_hours? }` → `RuleRepository{ id, slug, last_sync_status,
  last_sync_commit, rule_count, ... }`.
- `POST /{id}/sync` → `{ repository_id, status, message }`;
  `GET /{id}/sync/status`.
- `GET /{id}/folders`, `GET /{id}/rules` (filters: `path_prefix, severity,
  conversion_status, coverage_status, search, has_npl, view, limit, offset`).
- `POST /{id}/rules/import/{*path}` `{ import_type, folder?, name?, severity?,
  mode?, custom_npl?, source_type_mappings? }` → `{ detection_rule_id,
  import_type }`. `POST /{id}/rules/import-batch`, `/remove-all-imported`.
- `GET /api/rule-repositories/coverage`, `POST /coverage/refresh`.

## nanodac CLI (github.com/nano-rs/nanodac)

Detection-as-Code from a working tree against the live API:

- `nanodac init` — scaffold a rules repo (OCSF 1.10.0, nPL).
- `nanodac validate` — lint rules locally.
- `nanodac test` — run rules against the live API over a window.
- `nanodac diff` — compare local rules to what is deployed.

Imported rules carry `source_path` / `source_repo_url`, so AI tuning
proposals open a PR against the real file rather than drifting the live copy.

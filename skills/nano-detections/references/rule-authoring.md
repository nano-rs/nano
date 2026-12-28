# Detection rule authoring reference

Paths under `$NANO_API_URL`, `X-API-Key: $NANO_API_KEY`. Validated against
nano 2.7.4. IDs are TypeIDs (`rule_…`, `alert_…`); raw UUIDs are accepted on
input.

## Create / update

- `POST /api/rules` — `NewDetectionRule`. Required: `name`, `query`,
  `severity` (`informational|low|medium|high|critical`). Optional: `description`,
  `mode` (`staging` default | `live` | `alerting` | `paused`),
  `detection_mode` (`scheduled` default | `real-time`), `dataset`
  (`logs`|`spans`|`metrics`|`risk`|`deviations` — `signals` is rejected `400`),
  `schedule_cron`, `lookback_minutes`,
  `realtime_enabled`, `mitre_tactics[]`, `mitre_techniques[]`, `risk_score`,
  `risk_entity_field`, `risk_modifiers[]`, `alert_mode` (`grouped`|`per_event`),
  `alert_cooldown_minutes`, `playbook_selector_mode` (`none`|`specific`|
  `adaptive`) + `playbook_id`, `case_visibility` + `case_group_ids[]`,
  `source_path` / `source_repo_url` (DaC provenance), `baseline_version`
  (deviations rules). Response = `DetectionRule` (+ optional `warning`).
- `GET /api/rules?severity=&mode=&detection_mode=&include_archived=` — list.
- `GET`/`PUT`/`DELETE /api/rules/{id}`.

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
  bucket_size_seconds, execution_time_ms, failed_windows, error_sample }`.

> `days` defaults to 7 and is capped at 14; it is the test window, not a mode —
> the fast single-pass vs stepped choice is made automatically from the query.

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

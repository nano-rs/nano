# Onboarding API & transports reference

All paths are under `$NANO_API_URL`, authenticated with
`X-API-Key: $NANO_API_KEY`. Field names below are the real wire keys
(validated against nano 2.7.4).

## Ingest endpoint

`GET /api/log-sources/ingest-endpoint` →
`{ base_url, hostname, scheme, nano_https_url (/ingest), direct_ocsf_url
(/v1/direct-ocsf), otlp_logs_url (/otlp/v1/logs), otlp_traces_url,
otlp_metrics_url, hec_url, hec_event_url (/services/collector/event),
hec_health_url, configured, token_delivery }`.

The HEC URL points **straight at the ingest tier** (`nano/spool` `:18080` or
Vector `:8088`), not through the API edge — it can be a different host/port than
the API.

## connect.sh transports

`connect.sh` (github.com/nano-rs/connect) is the push helper. It probes the
server, then ships over the best available transport:

| Transport | Endpoint | Shape |
|---|---|---|
| HEC | `hec_url` → `/services/collector/event` | Splunk-HEC JSON, `Authorization: Splunk <token>` |
| raw NDJSON | `nano_https_url` → `/ingest` | newline-delimited JSON, `Authorization: Bearer nit_...` |
| syslog | the syslog listener | RFC 3164/5424 |
| OTLP | `otlp_logs_url` → `/otlp/v1/logs` | OTLP/HTTP logs |
| direct OCSF | `direct_ocsf_url` → `/v1/direct-ocsf` | events already in OCSF 1.10.0 (token minted with `ingest_mode: "direct_ocsf"`) |

All carry the ingest token. Use `connect.sh preflight` to check reachability
before a real send.

## Log sources

- `GET /api/log-sources` — list. `GET /api/log-sources/{id}`.
- `POST /api/log-sources` — body `NewLogSource`: `name`(req), `source_type`(req
  transport), `parser_vrl`(req), `namespace`(def `default`), `timezone`(def
  `UTC`, IANA or `±HH:MM`), `description`, `category`/`vendor`/`product`/`icon`/
  `color`, `dispatch_source_config_id` (required for fetch transports),
  `match_field`/`match_pattern`/`match_values`, `sampling_ratio`,
  `lifecycle_status` (`draft`|`active`, default active). Response `LogSource`
  adds `id` (TypeID `lsrc_…`), `validated`, `deployed`, `enabled`, timestamps.
- `PUT /api/log-sources/{id}` — `UpdateLogSource` (all optional; `expected_updated_at`
  for optimistic concurrency → 409 on stale). `DELETE /api/log-sources/{id}`.
- Valid `source_type` (the `LogSourceType` enum): `routed` (alias `http`; the
  transport for syslog/file/stdin/OTLP push sources), `splunk_hec`, `vector`,
  `kafka`, `aws_s3` (alias `aws_sqs`, `crowdstrike_fdr`), `gcp_pubsub`,
  `azure_event_hubs`. Other labels (`syslog`, `file`, `stdin`, `otlp`) are
  rejected `422 InvalidSourceType` — send `routed`.

Publish/deploy a parser change: see `nano-parsers-etch`.

## Ingest tokens

- `GET /api/ingest-tokens` → `{ tokens[], install_token, sources[], delivery }`.
  Each `tokens[]`: `credential_id`, `name`, `token_prefix` (`nit_`+8), `state`
  (`active`|`unbound`|`revoked`), `source_id`/`source_name`, `request_count`,
  `last_used_at`, `revocable`, `ingest_mode`.
- `POST /api/ingest-tokens` (perm `settings:system`) — body
  `{ name, source_id, ingest_mode? ("standard"|"direct_ocsf"), skip_enrichment?,
  skip_pipelines? }` → `{ credential, token (shown once), ingest_ready }`.
- `POST /api/ingest-tokens/{id}/bind` `{ source_id }` (one-time; 409 if bound).
- `POST /api/ingest-tokens/{id}/rotate` → new `token`, old one `replaced`.
- `POST /api/ingest-tokens/{id}/revoke`.
- `PUT /api/ingest-tokens/install-token` — the shared install token
  (`{ enabled?, source_id?, mode? }`).

## First-party SaaS connectors

- `GET /api/connector-specs` → specs: `okta_system_log`, `okta_users`,
  `google_workspace`, `entra_directory`, `netskope`, `slack`. Each has
  `kind` (`collector`|`identity`), `config_fields`, `credential_fields`,
  `config_field_info`/`credential_field_info` (label/help/choices), `parsers`.
- `GET /api/connector-feeds` → `ConnectorFeedView[]`: `id` (`cfeed_…`), `name`,
  `connector`, `enabled`, `running`, `schedule`, `next_run_at`, `last_status`,
  `last_error`, `consecutive_failures`, `spec_update_available`.
- `POST /api/connector-feeds/plan` `{ connector, config }` →
  `{ lanes, log_sources[], creates, required_permissions, missing_permissions }`.
- `POST /api/connector-feeds/test` → saved-feed mode `{ feed_id }` or draft mode
  `{ connector, config, credential_id | credentials, max_samples (1..50) }` →
  `{ ok, latency_ms, checks[{id,status,title,detail}],
  sample_events[{raw,parsed,field_mappings[{source_field,nano_field,value}]}],
  estimated_events_per_day, estimated_bytes_per_day,
  diagnosis{headline,summary,fix_steps,missing_permission} }`.
- `POST /api/connector-feeds` `{ name, connector, config, credential_id |
  credentials, schedule?, set_up_log_sources? }` →
  `{ id, credential_id, log_sources[] }`.
- `GET /api/connector-feeds/{id}` (feed + runs + checkpoints), `PATCH` (enable),
  `DELETE`, `POST /{id}/reset` `{ stream }`, `POST /{id}/adopt-spec`.

## Cloud transports (source configurations)

- `GET`/`POST /api/source-configurations`; `GET /api/source-configurations/types`;
  `GET`/`PUT`/`DELETE /{id}`; `POST /{id}/toggle`; `POST /deploy-all`.
- `config_type` ∈ `http, kafka, aws_s3, aws_sqs, crowdstrike_fdr, gcp_pubsub,
  azure_event_hubs, splunk_hec, vector, otlp`.
- `POST /api/source-configurations/test-pull` (perm `source_configs:create|edit`,
  +`credentials:use` for a stored cred) — `{ source_config_id }` or
  `{ config_type, connection_config, credential_id | inline_credential,
  max_samples (1..12) }` → `{ ok, latency_ms, provider, summary, samples[],
  messages_inspected, error, hint }`. (e.g. an `aws_s3` test with no
  `sqs_queue_url` returns `ok:false` with that exact `error`.)

## Health

- `GET /api/log-sources/connect-status` / `/{id}/connect-status` — `state`,
  `last_seen`, `active_tokens`, `token_last_used_at`, `current_rate_per_min`,
  `normal_rate_per_min`, `parsed_pct`, `health_state`, `health_reason`,
  `baseline_days_observed`, `normal_range_ready`.
- `GET /api/log-sources/health-series?hours=1..168` / `/{id}/health-series` —
  `points[]`, and the 24h sparkline `hourly_24h[{ hour_utc, events,
  normal_low, normal_median, normal_high }]`.
- `GET /api/log-sources/delivery-status?generation=<n>` — Vector config
  rollout status across ingest hosts.
- `GET /api/log-sources/{id}/dependents` and
  `/dependents-preview?source_type=` — `{ detections[], saved_searches[],
  detection_count, saved_search_count }`.
- `GET`/`PUT /api/log-sources/{id}/health-alerts` — `{ silent_enabled,
  silent_minutes, volume_anomaly_enabled, parse_failure_enabled,
  parse_failure_pct, notification_channel_id }`.
- `GET /api/log-sources/unassigned` → unassigned route keys + unbound tokens;
  `POST /api/log-sources/unassigned/convert` `{ route_key, name?, credential_id? }`.

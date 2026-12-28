# nano/etch workflow reference

All paths under `$NANO_API_URL`, `X-API-Key: $NANO_API_KEY`. Validated against
nano 2.7.4. Forge compute endpoints return an untyped JSON envelope; the keys
below are the real ones the engine emits.

## Async jobs (synth, repair)

Send `synth` / `repair` with header `Prefer: respond-async` →
`202 Accepted`, header `Preference-Applied: respond-async`, body
`{ job_id, kind, status: "pending", progress, created_at }`. Without the header
they run synchronously and return the final envelope.

Poll `GET /api/parsers/forge/jobs/{job_id}` →
`{ job_id, kind, status (pending|running|completed|failed), progress,
result_status, result, error, error_status, created_at, updated_at }`.
The job is re-authorised against the live caller on each poll (404 cross-owner).

## Forge endpoints

| Method + path | Request | Notes |
|---|---|---|
| POST `/api/parsers/forge/synth` | `{ samples[1..500], source_hint?, fingerprint?, promote?(→parsers:edit), provider?, max_rounds?(1..8), log_source_id?, backparse_recent?, backparse_all_historical? }` | async-capable. Result: `parser_yaml, ir, verification, previews, promoted, persisted, parser_name, source_type, fingerprint, revision, backparse`. Perm `parsers:create` |
| POST `/api/parsers/forge/repair` | `{ existing_yaml, parser_name, drifted_samples?, fingerprint?, promote?, provider?, max_rounds? }` | async-capable; omit `drifted_samples` to auto-collect from drift buffers. Perm `parsers:edit` |
| POST `/api/parsers/forge/validate` | `{ parser_yaml, samples?, min_entity_coverage?(0.55..1.0) }` | 5-gate (compile · holdout+garbage · OCSF 1.10.0 · SIEM semantic linter `SEM001..6` · entity coverage). Returns `200 { passed: false, ... }` on gate fail (NOT 422). Sync. Perm `parsers:view` |
| POST `/api/parsers/forge/promote` | `{ yaml (alias parser_yaml), fingerprint?, source_hint?, samples?, change_reason?, log_source_id?, backparse_recent?, backparse_all_historical? }` | validate-and-persist. Perm `parsers:edit`. Sync |
| POST `/api/parsers/forge/compile-ir` | `{ ir? | recipe_yaml?, samples[1..500], ocsf_auto_normalize?, min_entity_coverage? }` | → `{ ir, parser_yaml, verification, previews }` |
| GET `/api/parsers/forge/schema?class_uid=<n>` | — | OCSF 1.10.0 class catalogue (activities, leaf paths). Perm `parsers:view` |
| POST `/api/parsers/forge/profile` | `{ samples[1..500] }` | structural profile of samples |
| GET `/api/parsers/forge/profiles` | — | loaded forge profiles + `default_sync_url` |
| POST `/api/parsers/forge/profiles/sync` | `{ url?, branch?(main), path?(profiles), local_only? }` | air-gap refuses remote. Perm `parsers:edit` |
| GET `/api/parsers/forge/status` | `?` | `active_provider/model/backend, auto_forged_parsers, auto_heal, drift_policy, drift_telemetry[], forge_control, quarantined_entries[]` |
| GET `/api/parsers/forge/jobs/{job_id}` | — | job status (above) |
| GET `/api/parsers/forge/{name}/revisions` | — | `{ parser_name, current_revision, status, revisions[{revision, change_reason, created_by, created_at, yaml_body, ir_json, fingerprints, verification_json}] }` |
| POST `/api/parsers/forge/{name}/rollback` | `{ revision?, change_reason? }` | default prev revision. Perm `parsers:edit` |
| PATCH `/api/parsers/forge/{name}/status` | `{ status: active|disabled }` | Perm `parsers:edit` |
| DELETE `/api/parsers/forge/{name}` | — | Perm `parsers:edit` |

There is **no** `GET /api/parsers/forge/{name}` — read a parser via
`/{name}/revisions` or `/status`.

## Change proposals (impact analysis + verified migration)

- GET `/api/parsers/forge/proposals?status=&parser_name=&limit=&offset=` →
  `{ proposals[], total, pending_review_count }`.
- POST `/api/parsers/forge/proposals/preview`
  `{ parser_name, source_type?, candidate_yaml, samples? }` →
  `{ field_diff{added_fields, removed_fields, moved_fields, type_changes,
  class_uid_changes}, items[EtchImpactItem], breaking_count, beneficial_count }`.
- GET `/api/parsers/forge/proposals/{id}` → `{ proposal, items }`.
- POST `/.../{id}/migrate` `{ item_id?, use_pivt? }` — auto-rewrite affected
  queries; `all_breaking_validated` reports readiness.
- PUT `/.../{id}/items/{item_id}` `{ proposed_query, proposed_required_fields? }`
  — hand-edit one item.
- POST `/.../{id}/approve` `{ apply_migrations?, force_promote_without_migrations? }`
  → `{ proposal, items, promoted, promoted_revision }`.
- POST `/.../{id}/reject` `{ reason? }`; POST `/.../{id}/rollback` `{ reason? }`.

`EtchImpactItem`: `object_type`, `object_id`, `object_name`,
`impact_severity`, `affected_fields`, `original_query`, `proposed_query`,
`validation_status`, `validation_report{parse_ok, removed_fields_cleared,
live_exec_ok, live_row_count, sample_check_ok, realtime_compat_ok,
projection_ok, errors, warnings}`, `apply_status`.

## VRL test + publish/deploy

- POST `/api/log-sources/validate-vrl` `{ vrl_code }` → `VrlValidationResult`
  (429 if sandbox busy).
- POST `/api/log-sources/test-vrl` `{ vrl_code, sample_log, extension_vrl?,
  validate_ocsf?, ocsf_auto_normalize? }` → `ParserTestResult`
  (`success, output, error, extracted_field_count, schema_validation`).
- POST `/api/log-sources/test-vrl-batch` `{ vrl_code, samples[1..20] }`.
- POST `/api/log-sources/test-live` `{ vrl_code, current_vrl?, source_type,
  limit?(≤20) }` — against real recent events (perm `log_sources:view` +
  `search:execute`).
- POST `/api/log-sources/{id}/publish` `{ ocsf_sample_logs[], acknowledge_unattested?,
  expected_updated_at? }` (perm `log_sources:deploy`) — runs the OCSF gate AND
  deploys live: blocks up to ~270s → `200 DeploymentResult`, or `?wait=false` →
  `202` + `DeployJob`. A production rollout; confirm before calling.
- POST `/api/log-sources/{id}/deploy` (`?wait=false` → 202, else `200 DeploymentResult`) → `DeployJob`
  (`id djob_…, kind, state (queued|running|succeeded|failed|rolled_back),
  phase, message, result, error_status`). Poll
  `GET /api/log-sources/deploy-jobs/{job_id}`. `.../undeploy`, `.../deploy-all`.
- GET `/api/log-sources/{id}/versions`; POST
  `/api/log-sources/{id}/versions/{version_id}/revert`.
- Backparse: GET/POST/DELETE `/api/log-sources/{id}/backparse` (POST → 202
  `BackparseJobSnapshot`: `status (queued|running|completed|cancelled|failed),
  segments_replaced, rows_reparsed, rows_reclassified, remaining_rows`).
  Perm: POST/DELETE need `log_sources:deploy` or `parsers:edit`.

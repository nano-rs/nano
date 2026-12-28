# Deviations & baselines reference

`dataset=deviations` is searched like any dataset (`POST /api/search`, see the
`nano-search` skill). Episode `/api/baselines/*` responses are camelCase, but
`/entity` and `/routes` serialize snake_case. Validated
against nano 2.7.4.

## `deviation.*` columns (OCSF class_uid 2099)

| Field | Meaning |
|---|---|
| `deviation.relation` | the behavior, e.g. `auth.failure_ratio`, `process.host_file_hash` |
| `deviation.subject` | the entity being baselined |
| `deviation.object` | what it acted on |
| `deviation.observed` | measured value this window |
| `deviation.expected` | subject's own learned expectation |
| `deviation.peer_expected` | cohort / peer-group expectation |
| `deviation.surprise_bits` | information-theoretic surprise, clamped 0-40 |
| `deviation.active_days` | distinct days the subject has been observed |
| `deviation.coverage` | `none` (0d) · `thin` (1-2) · `warming` (3-13) · `established` (≥14) |
| `deviation.baseline_version` | pinned formula version, an **integer** `u32` (e.g. `1`); the `bhl-v<n>` string is `metadata.product.version` |
| `deviation.shadow` | Boolean; relation runs in shadow mode (emitted, not escalated) |
| `deviation.privileged` | Boolean; subject/relation is privileged (filter `=true`, not `="true"`) |
| `deviation.privileged_budget_30d` | privileged-op budget signal |
| `deviation.origin_source_type` | the source that produced the observation |
| `deviation.parser_quarantined` | observation involved a quarantined parser |
| `deviation.exemplar_event_uids` | example raw event ids for pivoting |
| `deviation.family` | String relation group (`identity`, `process`, `network`, `cloud_iam`, `web_api`, `file`, `registry`, `custom`) |

Also present: standard OCSF envelope (`class_uid=2099`, `category_uid=2`,
`activity_id=1`, `metadata.product.name="nano_behavior_ledger"`,
`src_endpoint.ip`, `device.hostname`, `timestamp`).

## Relation families

`identity` (`auth.failure_ratio`, `auth.password_spray`,
`auth.credential_stuffing`, `auth.user_asn`, `auth.user_country`,
`auth.user_device`, `auth.user_app`, `auth.user_mfa_method`,
`auth.privileged_group_change`, `auth.src_ip_saas_fanout`);
`process` (`process.host_process`, `process.user_process`,
`process.host_parent_child`, `process.host_cmdline_skeleton`,
`process.host_file_hash`, `process.cadence_automation_burst`);
`network` (`network.host_destination`, `network.host_bytes_out`,
`network.host_internal_lateral`, `network.process_destination`,
`network.host_external_port`; `dns.host_nxdomain_novel`,
`dns.host_rare_query_type`);
`cloud_iam` (`cloud.principal_op_family`, `cloud.principal_service`,
`cloud.principal_region`, `cloud.principal_src_ip`, `cloud.privileged_op`,
`cloud.denied_ops_per_hour`);
`web_api` (`web.principal_route`, `web.route_rate`,
`web.route_status_waf_bot`, `web.route_discarded_id_cardinality`);
`file` (`file.host_sensitive_or_burst`); `registry`
(`registry.host_persistence`); plus `custom.*` relations.

## nPL recipes (validated)

```
# the most surprising deviations right now
class_uid=2099 | sort -deviation.surprise_bits | table deviation.subject, deviation.relation, deviation.coverage, deviation.surprise_bits | head 25

# volume by relation and maturity
* | stats count by deviation.relation, deviation.coverage | sort -count | head 20

# one subject's deviations
class_uid=2099 deviation.subject="jdoe@corp.example" | sort -deviation.surprise_bits | head 20

# only mature baselines (ignore warming noise)
class_uid=2099 deviation.coverage="established" | stats count by deviation.relation | sort -count | head 20

# by cloud IAM family
class_uid=2099 deviation.family="cloud_iam" | table deviation.subject, deviation.relation, deviation.surprise_bits | head 20
```

(All run with `"dataset": "deviations"` in the request body.)

## `/api/baselines/*` endpoints (require `continuousBaselines`; 501 on ClickHouse)

- `GET /api/baselines/health?window_days=30` → `{ windowDays, overall
  { confirmed, benignFp, precisionAtEscalation?, wilsonLowerBound?,
  totalEscalated, totalTriaged, totalAutoSuppressed, escalationRate? },
  byRelation[], byPack[], noisyEntities[], activeChangeWindowsCount,
  activeAgentSuppressionsCount }`.
- `GET /api/baselines/episodes?limit=&offset=&include_shadow=&status=&family=&subject=&subject_exact=&window_hours=`
  → `{ items[], total, shadowCount, baselineVersion, supportsDeviations }`.
  Item: `id, fingerprint, title, primarySubject, primarySubjectKind,
  families[], relations[], deviationCount, maxSurpriseBits, priorityScore,
  coverage, activeDays, shadow, privileged, status, originSourceTypes[],
  firstSeen, lastSeen, caseId?, suggestedRuleId?, entityTier?, entityCohort?`.
- `GET /api/baselines/episodes/{id}` → `{ episode, measurements[],
  hydratedExemplars[], recommendedRuleQuery, recommendedRuleDataset,
  baselineVersion, suggestedMitreTechniques[], proposedSuppression? }`.
- `POST /api/baselines/episodes/{id}/promote-case` `{ title?, severity?, note? }`
  → `{ caseId, episodeId, status }`.
- `POST /api/baselines/episodes/{id}/draft-rule` `{ name?, mode?
  ("staging"|"live"), preferLogsDataset? }` (camelCase) → `{ ruleId, name, dataset,
  baselineVersion, mode, query, mitreTechniques[] }`.
- `POST /api/baselines/episodes/{id}/ruling` `{ verdict
  (true_positive|benign|needs_review), reason?, create_suppression?,
  suppression_ttl_days? (1-90, def 30), suppression_reason?, noise_category? }`
  → `{ episodeId, status, verdict, suppressionId? }`.
- `GET /api/baselines/entity?subject=&limit=` — an entity's baseline.
- `GET /api/baselines/routes?host=<host>` — active relation routes for a host
  (`host` required; snake_case body).
- `GET`/`POST /api/baselines/entity-tags`, `DELETE /{id}` —
  `{ entity_kind, entity_value, tier (tier0|tier1|standard), cohort?, notes? }`.
- `GET`/`POST /api/baselines/change-windows`, `DELETE /{id}` (cancel) —
  `{ title, window_kind?, scope_kind, scope_value?, starts_at, ends_at,
  reason? }`.

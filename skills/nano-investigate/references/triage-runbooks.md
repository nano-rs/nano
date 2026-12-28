# Investigation endpoints & triage runbooks

Paths under `$NANO_API_URL`, `X-API-Key: $NANO_API_KEY`. Validated against
nano 2.7.4.

## Entity dossier

`POST /api/search/asset-dossier` (perm `search:execute`) —
`{ identifier_field, identifier_value, identities?[], time_range{start,end} }`
→ `{ identity, timeline, processes, network, auth, files, dns }`. Pick
`identifier_field` from the OCSF path for the entity (`device.hostname`,
`src_endpoint.ip`, `actor.user.name`, `user.name`). For cloud actors use the
cloud routes: `POST /api/search/cloud-events`, `/cloud-user-timeline`,
`/cloud-entity-pivot`, `/cloud-overview` (and `/cloud-dossier`).

## Identity

`GET /api/identity/resolve?ip=<ip>&timestamp=<iso>` →
`{ ip, match: { hostname, user, department, title, confidence
(high|medium|low|stale), source, last_seen } | null }`.

## Enrichment

- `GET /api/enrichment/lookup/{ip}` (perm `enrichments:view`, internal) →
  `{ ip, found, country, country_code, continent, asn, as_name, as_domain,
  ioc_matches[{ provider, threat_type?, malware?, confidence?, tags[] }] }`.
- `POST /api/enrichment/agent/lookup` `{ artifact, artifact_type? }`
  (**enterprise-only; off-box** — queries VirusTotal/AbuseIPDB/WHOIS, so confirm
  before sending a customer artifact) →
  `{ artifact, artifact_type, results[{ provider_id, is_malicious, confidence,
  reputation_score?, categories[], raw_data, error? }], skipped? }`.
- `GET /api/enrichment/sources` → `{ sources[{ id, name, source_type, enabled,
  last_sync_at?, last_sync_status?, record_count }] }`;
  `POST /api/enrichment/sources/{id}/enable` | `/disable` (perm
  `enrichments:configure`).
- `GET /api/enrichment/stats` → `{ enabled_sources, total_ip_records }`.
- `GET /api/enrichment/platform-feeds` (status); `POST /platform-feeds/check`.
  Providers (GeoIP/ASN via IPinfo Lite, ThreatFox, Tor exit nodes) ship in one
  signed `nano_feeds` bundle; per-provider IOC toggles are no longer configured
  individually.

## Threat intel & IOC lists (enterprise)

- `POST /api/threat-intel/indicator-lookup` `{ artifact, artifact_type? }` —
  **internal only** → `{ artifact, artifact_type, source_count, source_names[],
  searched[{ source, matched }] }` (e.g. `source_names: ["threatfox",
  "tor_exit_nodes"]`).
- `POST /api/threat-intel/lookup` `{ artifact, artifact_type?, providers?[],
  force_refresh?, full_url_acknowledged? }` — queries **external** providers
  (confirm first).
- `GET`/`POST /api/ioc-lists`; `GET /api/ioc-lists/{id}/indicators`;
  `POST /api/ioc-lists/{id}/publish` (202). Create:
  `{ name, description?, threat_type?, <indicators payload> }`.

## Cases (enterprise)

- `POST /api/cases` — `{ title, description?, severity, priority, assigned_to?,
  assigned_group?, grouping_key?, grouping_type?, visibility?
  (public|group|private), group_ids?[] }` (`created_by` from auth).
- `GET /api/cases` (list), `GET /api/cases/{id}`.
- `PUT /api/cases/{id}` — `{ title?, description?, severity?, priority?,
  ai_summary?, ai_recommendations? }` (no status here).
- `POST /api/cases/{id}/status` — move lifecycle; perm `cases:edit` for
  `open`/`in_progress`, `cases:close` for `closed`/`resolved`.

## SOAR Automation Flows (enterprise; perms `soar:manage`/`soar:run`)

- `GET`/`POST /api/soar/flows` (`SoarSaveFlow{ name, definition (OpenFlow doc),
  trigger{on: manual|alert|case_created|...}, status?(draft|live),
  expected_version? }`) → `SoarFlow{ id, name, version, status, trigger, ... }`.
- `PUT`/`GET`/`DELETE /api/soar/flows/{id}`.
- `POST /api/soar/flows/validate` → `{ valid, errors[], warnings[],
  module_count, approval_modules[] }`.
- `POST /api/soar/flows/draft` (AI author); `POST /api/soar/flows/test`
  (unsaved) and `POST /api/soar/flows/{id}/test` → 202 `SoarTestRun`.
- `POST /api/soar/flows/{id}/run` `{ inputs?, case_id?, dry_run }`;
  `/{id}/resume`, `/{id}/restore`.
- `GET /api/soar/runs` (`?limit,offset,case_id,created_after,include_test`),
  `GET /api/soar/runs/{id}`, `/runs/{id}/steps`, `POST /runs/{id}/cancel`.
- `POST /api/soar/actions/run` `{ connection_id, action, inputs, case_id?,
  dry_run }`; approvals under `/api/soar/approvals`.

## Triage runbooks

### Failed-logon spike (possible password spray)
1. `GET /api/alerts/{id}` → note `src_endpoint.ip` / `user.name`.
2. nPL: `class_uid=3002 status_id=2 | stats dc(user.name) as users count by src_endpoint.ip | where users > 10 | sort -users`.
3. `GET /api/enrichment/lookup/{ip}` + `indicator-lookup` on the source IP.
4. `asset-dossier` on the top IP → check `auth` and `network` sections.
5. True positive → open a case, run the credential-reset / block Automation Flow (dry-run first).

### Suspicious process
1. nPL: `class_uid=1007 device.hostname="<host>" | table time, actor.user.name, process.parent_process.name, process.name, process.cmd_line | sort -time`.
2. `| prevalence process.file.hashes.sha256` to see how rare the binary is.
3. `indicator-lookup` (internal) on the hash; if more is needed, `agent/lookup`
   — confirm first, it sends the hash off-box. Dossier the host.

### Beaconing / exfil IP
1. nPL: `class_uid=4001 dst_endpoint.ip="<ip>" | timechart span=1h sum(traffic.bytes_out)`.
2. `enrichment/lookup/{ip}` for ASN/geo/IOC; `resolve_identity` the internal src.
3. Dossier the internal host → `network` section for other peers.

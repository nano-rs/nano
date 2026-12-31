# nPL syntax reference

nPL = a search term, then `|`-separated commands. Runs over OCSF `1.10.0`
events via `POST /api/search`. All examples below were validated against a
live nano 2.7.7 stack.

## Search terms (before the first pipe)

| Form | Example |
|---|---|
| keyword (case-insensitive substring) | `powershell` |
| field equals | `class_uid=3002`, `user.name="jdoe"` |
| not equal | `status_id!=1` |
| comparison | `dst_endpoint.port>1024` |
| regex | `actor.user.name=/admin.*/` |
| boolean | `class_uid=4001 AND (disposition_id=2 OR action_id=2)` |
| quoted phrase | `process.cmd_line="rundll32 shell32"` |

Quoting: wrap values with spaces or special characters in double quotes. In a
`rex`/`regex` pattern that itself contains double quotes, wrap the whole
pattern in single quotes.

## Commands

### Aggregation

```
class_uid=3002 status_id=2 | stats count by user.name, src_endpoint.ip | sort -count | head 25
class_uid=4001 | stats dc(dst_endpoint.ip) as distinct_dsts by src_endpoint.ip
```

`stats` functions: `count`, `dc` (distinct count), `sum`, `avg`, `min`, `max`,
`values`, `first`, `last`. Alias with `as`.

`eventstats` / `streamstats` add aggregate columns alongside each row;
`timechart` buckets over time:

```
class_uid=3002 | timechart span=1h count by status_id
```

`top` / `rare` return a ranked bar:

```
class_uid=4001 | top 10 dst_endpoint.ip
class_uid=3002 | rare 10 user.name
```

### Filtering, shaping, ordering

```
... | where count > 10
... | sort -count          (descending; omit '-' for ascending)
... | head 100 | tail 10
... | table time, device.hostname, actor.user.name, process.cmd_line
... | fields id, timestamp, user.name
... | dedup user.name
... | rename actor.user.name as who
```

### Derive and extract

```
class_uid=4001 | eval internal = if(is_private_ip(src_endpoint.ip), "yes", "no") | stats count by internal
class_uid=4002 | eval dom = extract_domain(http_request.url.url_string) | top 10 dom
class_uid=4003 | eval regdom = lower(registered_domain(query.hostname)) | where isnotnull(regdom) AND regdom != "" | top 10 regdom
class_uid=4001 | where cidr_match(src_endpoint.ip, "10.0.0.0/8")
... | rex field=message '"user":"(?<u>[^"]+)"' | stats count by u
```

Eval functions: `cidr_match`, `is_private_ip`, `extract_domain`,
`registered_domain` (alias `extract_root_domain`, public-suffix-aware eTLD+1),
`extract_subdomain`, `domain_depth`, `extract_tld`, `defang`,
`base64_decode`, `base64_encode`, `urldecode`, `md5`, `sha1`, `sha256`,
`if`, `case`, `coalesce`, `isnull`, `isnotnull`, `lower`, `upper`, `len`,
`substr`, `replace`, `split`, `mvindex`, `mvcount`, `match`, `like`, `round`,
`tostring`, `tonumber`, `strftime`, `now`.

### Enrichment / pivots

```
class_uid=4001 | resolve_identity src_endpoint.ip | table timestamp, src_endpoint.ip, device.hostname
class_uid=1007 | prevalence process.name
class_uid=4003 | prevalence registered_domain_first_seen > now() - 65m enrich=true | eval regdom = lower(registered_domain(query.hostname)) | where isnotnull(regdom) AND regdom != "" | stats count() as queries, dc(device.hostname) as hosts, min(prevalence_first_seen_ms) as first_seen_ms, min(prevalence_host_count) as host_count, first(prevalence_rarity) as rarity by regdom | sort -queries
```

#### `prevalence` (`nano/spool` native vs ClickHouse)

- **Filter syntax**: `| prevalence <field> <op> <count | now() - <dur>> [AND <field2> ...] [enrich=true] [window=1h|24h|7d|30d]` (operators: `<`, `<=`, `>`, `>=`, `=`, `!=`; durations: `s`/`m`/`h`/`d`, bare seconds, or `INTERVAL N UNIT`; bare filter names without `<op> <threshold>` fail parsing).
- **`nano/spool` 8 native entity kinds** (evaluated against the tenant's 30-day rolling snapshot + mmap `.prev` disk index; unseen valid artifacts evaluate as novel with effective `first_seen = now()`; filtered stages fail closed on missing artifacts or unavailable/RBAC-withheld snapshots):
  - `registered_domain_prevalence` / `registered_domain_first_seen` (PSL-aware eTLD+1; `a.b.example.co.uk` → `example.co.uk`)
  - `domain_prevalence` / `domain_first_seen` *(also on ClickHouse)*
  - `hash_prevalence` / `hash_first_seen` *(also on ClickHouse)*
  - `ip_prevalence` (`dst_ip_prevalence`) / `ip_first_seen` (`dst_ip_first_seen`)
  - `src_ip_prevalence` / `src_ip_first_seen` (non-web public source IPs)
  - `web_src_ip_prevalence` / `web_src_ip_first_seen` (public HTTP client IP / rightmost XFF hop)
  - `process_prevalence` (`process_name_prevalence`) / `process_first_seen`
  - `parent_child_prevalence` / `parent_child_first_seen` (`parent->child` basename pair)
- **ClickHouse** `| prevalence` filters support only `hash_prevalence`, `hash_first_seen`, `domain_prevalence`, and `domain_first_seen` (`window=` scopes ClickHouse host counts; `nano/spool` always uses the 30-day rolling snapshot).
- **Emitted columns**:
  - **`nano/spool`**: `prevalence_host_count`, `prevalence_is_exact` (`true` for `<= 16` hosts), `prevalence_first_seen_ms` (`0` if unseen-in-snapshot `novel` or `unknown`), `prevalence_last_seen_ms`, `prevalence_rarity` (`novel`/`rare`/`uncommon`/`common`/`unknown`), `host_count`, `is_rare`, `total_occurrences`. Put `enrich=true` inline (`| prevalence <cond> enrich=true`) to keep columns scoped to the filtered kind.
  - **ClickHouse**: `host_count`, `prevalence_first_seen`, `prevalence_last_seen`, `first_seen`, `last_seen`, `total_occurrences`, `is_rare`, `prevalence_score` (`0–100`), `prevalence_type`, `prevalence_artifact`.
- **Ingest-time prevalence columns** (stamped directly on events):
  - **`nano/spool`**: `prevalence_dst_ip`, `prevalence_file_hash`, `prevalence_domain`, `prevalence_registered_domain`, `prevalence_src_ip`, `prevalence_web_src_ip`, `prevalence_process_name`, `prevalence_parent_child`, `prevalence_min`.
  - **ClickHouse**: `prevalence_file_hash`, `prevalence_process_hash`, `prevalence_dest_domain`, `prevalence_dest_ip`, `prevalence_min`.
- **Lookup syntax**: `| lookup <table> <event_field> [AS <lookup_key_col>] [OUTPUT|OUTPUTNEW <col> [AS <alias>], ...] [CASE_INSENSITIVE]` (e.g., `| lookup tranco_top_domains regdom AS domain OUTPUT rank CASE_INSENSITIVE`). Note: `<event_field> AS <table_column>` is the **reverse** of Splunk's `<lookup_field> AS <event_field>` order.

`join`, `lookup`, `spath`, `bin`, `fillnull`, `transaction`, `chart`,
`eventstats` and `streamstats` are also available; keep joins narrow and
time-bounded. (There is no `convert` command — cast with
`eval ... = tonumber(x)` / `tostring(x)`.)

## Request fields (POST /api/search)

| Field | Meaning |
|---|---|
| `query` | the nPL string (required) |
| `time_range` | `{ "start": ISO8601Z, "end": ISO8601Z }` (required, absolute) |
| `limit` / `offset` | cap rows / aggregate groups; paginate |
| `dataset` | `logs` (default), `signals`, `risk`, `deviations` |
| `table_view` | minimal columns, expand on demand |
| `include_sql` | return `generated_sql` |
| `async_mode` | return a `job_id` to poll at `/api/search/jobs/{id}` |
| `priority` | `interactive` (default) or `analytics` (long hunts) |

## Response fields

`results` (rows), `total_count`, `execution_time_ms`, `server_wall_ms`,
`queue_wait_ms`, `fields` (field stats), `generated_sql`, `display_type`
(`table` / `ranked_bar` / `timechart` / `events`), `column_order`, `truncated`.

## Related endpoints

- `POST /api/search/field-values` — distinct values for a field, body
  `{ "field": "<f>", "query": "*", "start": ISO8601Z, "end": ISO8601Z, "limit": 100 }`
  (e.g. `field: "metadata.log_source"` lists the live sources). Response:
  `values[]` with counts, `returned_value_count`, `may_have_more_values`.
- `POST /api/search/field-inventory` — fields available to search; body
  `{ "query", "start", "end", "bucket"?, "request_id"?, "dataset"? }`.
- `POST /api/search/explain` — explain/plan a query without running it.
- `GET /api/search/jobs`, `GET /api/search/jobs/{id}` — async job list / status.
- `GET /api/search/saved`, `POST /api/search/saved` — saved searches.

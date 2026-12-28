# nPL syntax reference

nPL = a search term, then `|`-separated commands. Runs over OCSF `1.10.0`
events via `POST /api/search`. All examples below were validated against a
live nano 2.7.4 stack.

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
class_uid=4001 | where cidr_match(src_endpoint.ip, "10.0.0.0/8")
... | rex field=message '"user":"(?<u>[^"]+)"' | stats count by u
```

Eval functions: `cidr_match`, `is_private_ip`, `extract_domain`, `defang`,
`base64_decode`, `base64_encode`, `urldecode`, `md5`, `sha1`, `sha256`,
`if`, `case`, `coalesce`, `isnull`, `isnotnull`, `lower`, `upper`, `len`,
`substr`, `replace`, `split`, `mvindex`, `mvcount`, `match`, `like`, `round`,
`tostring`, `tonumber`, `strftime`, `now`.

### Enrichment / pivots

```
class_uid=4001 | resolve_identity src_endpoint.ip | table timestamp, src_endpoint.ip, device.hostname
class_uid=1007 | prevalence process.name
* | prevalence domain_first_seen > now() - 24h window=30d
```

`prevalence` also exposes first-seen filters (`hash_first_seen`,
`domain_first_seen`, …) for "new in the last N" hunts. `join`, `lookup`,
`spath`, `bin`, `fillnull`, `transaction`, `chart`, `eventstats`
and `streamstats` are also available; keep joins narrow and time-bounded.
(There is no `convert` command — cast with `eval ... = tonumber(x)` /
`tostring(x)`.)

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

# OCSF 1.10.0 classes and fields

nano stores events as OCSF `1.10.0`. Scope every query by `class_uid` when the
class is known, and pick fields by class — **field placement is
class-dependent**. Use dotted OCSF paths only; never UDM names like `src_ip`,
`dest_ip`, `user`, `process_name`, `action`, `event_type` or `source_type`
columns.

## Classes (`class_uid`)

| `class_uid` | Class |
|---|---|
| 1001 | File System Activity |
| 1005 | Module Activity |
| 1007 | Process Activity |
| 2004 | Detection Finding |
| 2099 | Behavioral Baseline Deviation (`dataset=deviations`) |
| 3002 | Authentication |
| 3003 | Authorize Session |
| 4001 | Network Activity |
| 4002 | HTTP Activity |
| 4003 | DNS Activity |
| 6003 | API Activity |
| 201001 | Windows Registry Key Activity |
| 201002 | Windows Registry Value Activity |

## Routing / classification

`metadata.log_source` (source name), `class_uid`, `category_uid`,
`activity_id`, `type_uid`.

## Identity — class-dependent (critical)

- **Authentication (3002) / Authorize Session (3003)**: the account is
  `user.name` / `user.uid`. `actor.user.name` is EMPTY on auth events — a
  logon query must use `user.name`.
- **Process (1007), File (1001), Network (4001), API (6003), HTTP (4002)**:
  the initiator is `actor.user.name` / `actor.user.uid` / `actor.user.domain`.
- **Cross-class hunts**: OR both, e.g.
  `actor.user.name="jdoe" OR user.name="jdoe"`.

## Endpoints

`src_endpoint.ip|hostname|port`, `dst_endpoint.ip|hostname|port`,
`device.hostname` / `device.ip` (the reporting host, e.g. Sysmon or Windows
Security).

## Process / file / network / web / DNS / cloud

- Process: `process.name`, `process.cmd_line`, `process.file.path`,
  `process.file.hashes.sha256`, `process.parent_process.name|cmd_line`,
  `actor.process.*`.
- File: `file.path|name|hashes.sha256`.
- Network: `connection_info.protocol_name`, `traffic.bytes_in|out`.
- HTTP: `http_request.http_method|url.hostname|url.url_string|user_agent`,
  `http_response.code`.
- DNS: `query.hostname`.
- API / cloud: `api.operation`, `cloud.account.uid`.

## Enrichment / prevalence

`enrichments.ioc_*`, `*.location.*`, `prevalence_*` materialized columns.

Vendor fields with no OCSF slot live under `unmapped.*` (there is no `ext`
column on OCSF).

## Enum codes — compare by integer

- `status_id`: 1 Success, 2 Failure
- Authentication `activity_id`: 1 Logon, 2 Logoff
- `logon_type_id`: 2 Interactive, 3 Network, 8 Network Cleartext,
  10 Remote Interactive, 11/12 Cached
- `disposition_id`: 1 Allowed, 2 Blocked (also block-like: 3/4/6/25/26)
- `action_id`: 1 Allowed, 2 Denied
- `severity_id`: 1 Informational … 6 Fatal

`activity` / `activity_name` is NOT allow/block — it holds things like HTTP
methods. Always compare semantics by the integer `*_id` code.

## Examples by class

```
# failed logons by account (3002 uses user.name)
class_uid=3002 status_id=2 | stats count by user.name, src_endpoint.ip | sort -count | head 25

# powershell spawning from a parent (1007 uses actor.user.name)
class_uid=1007 process.name="powershell.exe" | table time, device.hostname, actor.user.name, process.parent_process.name, process.cmd_line

# outbound traffic to an IP (4001)
class_uid=4001 dst_endpoint.ip="203.0.113.10" | timechart span=1h sum(traffic.bytes_out)

# blocked web requests (4002 + disposition_id)
class_uid=4002 disposition_id=2 | top 10 http_request.url.hostname
```

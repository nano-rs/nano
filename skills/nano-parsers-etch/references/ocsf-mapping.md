# OCSF 1.10.0 mapping for parser authors

A nano parser maps a raw log into an OCSF `1.10.0` event. Map every field to
its real OCSF path; keep vendor fields that have no OCSF slot under
`unmapped.*`. There is **no `ext` column** on OCSF. Never invent UDM-style
names (`src_ip`, `dest_ip`, `user`, `process_name`, `action`, `event_type`).

## Set the class first

Pick the class and set routing fields so nano classifies the event:

- `metadata.log_source` — the source name (set by the pipeline)
- `class_uid`, `category_uid`, `activity_id`, `type_uid`
- `metadata.product.vendor_name`, `metadata.product.name`,
  `metadata.product.version`, `metadata.version` (= `"1.10.0"`)

| `class_uid` | Class | Typical sources |
|---|---|---|
| 1001 | File System Activity | EDR, Sysmon 11/23 |
| 1005 | Module Activity | Sysmon 7 |
| 1007 | Process Activity | Sysmon 1, EDR |
| 2004 | Detection Finding | AV, EDR alerts |
| 3002 | Authentication | AD, Okta, SSH, VPN |
| 3003 | Authorize Session | Windows 4672/4673 |
| 4001 | Network Activity | Firewall, Zeek conn |
| 4002 | HTTP Activity | Proxy, WAF, CDN |
| 4003 | DNS Activity | Resolver, Zeek dns |
| 6003 | API Activity | CloudTrail, GCP, Okta |
| 201001/201002 | Windows Registry Key/Value | Sysmon 12-14 |

## Field placement is class-dependent

- **Identity**:
  - Authentication (3002) / Authorize Session (3003): the account is
    `user.name` / `user.uid`. Leave `actor.user.*` empty on auth events.
  - Process (1007), File (1001), Network (4001), API (6003), HTTP (4002): the
    initiator is `actor.user.name` / `actor.user.uid` / `actor.user.domain`.
- **Endpoints**: `src_endpoint.ip|hostname|port`,
  `dst_endpoint.ip|hostname|port`; `device.hostname` / `device.ip` is the
  reporting host (Sysmon / Windows Security).
- **Process**: `process.name`, `process.cmd_line`, `process.file.path`,
  `process.file.hashes.sha256`, `process.parent_process.name|cmd_line`,
  `actor.process.*`.
- **File**: `file.path|name|hashes.sha256`.
- **Network**: `connection_info.protocol_name`, `traffic.bytes_in|out`.
- **HTTP**: `http_request.http_method|url.hostname|url.url_string|user_agent`,
  `http_response.code`.
- **DNS**: `query.hostname`. **API/cloud**: `api.operation`,
  `cloud.account.uid`.

## Enum codes — map to the integer

OCSF semantics are integer enums; map the raw value to the code, not a string:

- `status_id`: 1 Success, 2 Failure
- Authentication `activity_id`: 1 Logon, 2 Logoff
- `logon_type_id`: 2 Interactive, 3 Network, 8 Network Cleartext,
  10 Remote Interactive, 11/12 Cached
- `disposition_id`: 1 Allowed, 2 Blocked (also 3/4/6/25/26 block-like)
- `action_id`: 1 Allowed, 2 Denied
- `severity_id`: 1 Informational … 6 Fatal

`activity_name` is a label (e.g. an HTTP method) — it is not allow/block.

## Keep the raw truth — `unmapped.*`

Vendor fields with no OCSF home go under `unmapped.<vendor_key>`, preserved
verbatim. Do not drop them, and do not force them into an unrelated OCSF path.
Parsers never mask or redact — map faithfully; masking is a Nano Pipe opt-in.

## Example skeleton (VRL)

```coffee
# syslog-ish auth line -> OCSF 3002 Authentication
. = parse_syslog!(.message)
.class_uid = 3002
.category_uid = 3
.activity_id = 1                 # Logon
.metadata.product.vendor_name = "acme"
.metadata.version = "1.10.0"
.user.name = .appname            # account on auth events
.src_endpoint.ip = .hostname
.status_id = if .result == "ok" { 1 } else { 2 }
.unmapped.raw_result = .result   # keep the vendor string too
.
```

Validate the result with `POST /api/parsers/forge/validate` or
`POST /api/log-sources/test-vrl` (`validate_ocsf: true`) before promoting.

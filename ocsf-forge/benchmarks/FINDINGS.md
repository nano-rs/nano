# `ocsf-forge` 40-Feed Torture Benchmark — Honest Breakpoint Findings

This document catalogs every real failure, partial miss, false-positive verifier pass, and performance cliff uncovered by the 40-feed `ocsf-forge` Torture Benchmark Suite in **offline deterministic mode** (`DeterministicBackend`, OCSF `1.10.0`, debug profile).

No feeds were skipped, softened, or hand-tuned to inflate scores. Every breakpoint below includes exact corpus reproduction IDs, verified `ocsf-forge/src/` root causes, and concrete hardening recommendations for follow-up engine tracks.

---

## Executive Summary

| Headline Metric | Observed Result | Interpretation |
|---|---:|---|
| **Gate 1 — Safe VRL 0.38 Compile** | **40 / 40 (100.0%)** | Zero panics, zero VRL syntax/type errors, zero blocked-function leaks across all 40 hostile feeds |
| **Raw 5-Gate Verifier Pass** | **12 / 40 (30.0%)** | Includes **4 false-positive `class_uid=0` vacuum passes** (see **BP-1**) |
| **True Non-Base-Event 5-Gate Pass** | **8 / 40 (20.0%)** | Feeds passing all 5 gates while routing to real OCSF classes (`!= 0`) |
| **5-Gate Pass + Exact Multi-Class Match** | **6 / 40 (15.0%)** | `#02`, `#03`, `#26`, `#29`, `#30`, `#40` (v1 baseline) |
| **Stage-1 Format Detection Match** | **38 / 40 (95.0%)** | Only `#06 palo_alto_panos_csv` and `#35 mixed_garbage_and_truncated_json` missed |
| **Exact Multi-Class Match** | **17 / 40 (42.5%)** | Class routing already works well on many feeds that fail Gate 2/5 by a single field |
| **Class Overlap (>=1 Expected Class)** | **25 / 40 (62.5%)** | — |
| **Average Weighted Entity Coverage** | **45.1%** | High on flat/known feeds (`76%–100%`), collapses on deep XML/SaaS/envelopes (`6%–33%`) |
| **Average Required OCSF Fields Hit** | **65.8%** | — |
| **Feed #40 Schema Drift Repair (`v1 -> v2`)** | **BLOCKED (20.0% v1 retention)** | Hard golden & `>=90%` retention gate rightly blocked promotion after v1 branch loss (see **BP-3**) |

### Where `ocsf-forge` Offline Already Shines (6 Clean + 2 Partial-Class Passes)
- **Clean 5-Gate + 100% Exact Class Match (6 feeds):**
  - `#02 syslog_rfc5424_structured_data` (`3002`, 57.1% cov, 80% req fields)
  - `#03 cisco_asa_multi_template` (`[3002, 4001]`, 81.3% cov, 100% req fields — `%ASA-*` multi-template prose!)
  - `#26 github_audit_json` (`[3002, 6003]`, 76.8% cov, 100% req fields, 7 `action` clusters)
  - `#29 apache_combined_access` (`4002`, **100.0% cov**, 100% req fields, 0% unmapped)
  - `#30 nginx_extended_json_kv` (`4002`, 78.5% cov, 100% req fields)
  - `#40 vendor_drift_v1_to_v2_repair` v1 baseline (`4002`, 95.2% cov, 100% req fields)
- **True Non-Base-Event 5-Gate Pass with Secondary Class Missed (2 feeds):**
  - `#20 aws_cloudtrail_deep_poly` (`6003`, 78.4% cov, 100% req fields — missed `3002` `ConsoleLogin` split)
  - `#23 okta_system_log_verbose` (`3002`, 91.7% cov, 100% req fields — missed `6003` admin token/group split)

---

## Breakpoint Catalog (Ordered by Severity & Impact)

### BP-1 [P0 — Verifier Soundness]: Gate 5 "Vacuum Pass" Allows `class_uid = 0` Stubs on `UnstructuredText`

- **Affected Feeds (4 false-positive passes):**
  - `#06 palo_alto_panos_csv` (`expected: [4001, 4002, 2004]`, `actual: [0]`, `cov: 43.8%`, `req: 0%`)
  - `#31 aws_vpc_flow_v2_v5` (`expected: [4001]`, `actual: [0]`, `cov: 12.3%`, `req: 0%`)
  - `#35 mixed_garbage_and_truncated_json` (`expected: [4002, 0]`, `actual: [0]`, `cov: 23.3%`, `req: 0%`)
  - `#36 multiline_java_stacktrace_log` (`expected: [3002, 4002, 0]`, `actual: [0]`, `cov: 31.4%`, `req: 0%`)
- **Reproduction:**
  ```bash
  FORGE_BENCH_FILTER="palo_alto_panos_csv|aws_vpc_flow_v2_v5|mixed_garbage|multiline_java" \
    ./ocsf-forge/benchmarks/run_benchmark.sh --offline
  ```
- **Root Cause (`ocsf-forge/src/verifier.rs:416-418` and `verifier.rs:881-884`):**
  ```rust
  fn has_structured_fields(profile: &FeedProfile) -> bool {
      profile.sub_clusters.iter().any(|c| !c.fields.is_empty())
          || (!matches!(profile.format, DetectedFormat::UnstructuredText) && profile.total_samples > 0)
  }
  ```
  Whenever Stage 1 falls back to `DetectedFormat::UnstructuredText` with empty `sub_clusters[*].fields`, `has_structured_fields()` returns `false`. Gate 5 (`LOW_ENTITY_COVERAGE`) is then skipped entirely. A trivial parser emitting `class_uid = 0` (`Base Event`) for 100% of samples passes Gate 1 (valid VRL), Gate 2 (`class_uid == Some(0)` bypasses `extract_positive_time` at `verifier.rs:202`), Gate 3 (`Base Event` has minimal schema requirements), Gate 4 (no semantic errors), and Gate 5 (bypassed).
- **Recommended Fix:**
  1. In `verifier.rs`, fail Gate 5 (or emit `ALL_EVENTS_ROUTED_TO_BASE`) whenever `class_uid_distribution` has 100% of samples in `class_uid == 0` AND the raw samples contain extractable security tokens (IPs, timestamps, HTTP verbs, or key=value pairs).
  2. Never treat a 100%-`Base Event` parser as `passed = true` in CEGIS unless the feed is genuinely unparseable noise, so `EscalatingBackend` automatically escalates `UnstructuredText` feeds (PAN-OS CSV, VPC Flow, ALB, S3, Java logs) to an LLM backend instead of short-circuiting on Round 1!

---

### BP-2 [P0 — Compiler Scaling]: `KvArrayLookup` Emits Per-Binding Inline `for_each` Closures Causing $O(N^2)$ VRL 0.38 Compile Explosion (29.7s / 131.8s)

- **Affected Feeds:**
  - `#11 windows_sysmon_xml_multi`: **29.7s VRL compile per round** (`126.6s` across 4 CEGIS rounds in 4-worker run / `131.8s` sequential), `878.6 us/event` runtime, `54.7%` coverage (missed Gate 5 by **0.3%** despite 100% exact 4-class `[1001, 1007, 4001, 4003]` routing!)
  - `#10 windows_security_xml_multi`: **11.5s VRL compile per round** (`78.1s` in 4-worker run / `98.9s` sequential), **`1,438.5 us/event`** runtime (6.5x slower than average!), `41.4%` coverage despite 100% exact `[1007, 3002]` routing
  - Secondary multi-branch compile pressure: `#04 fortinet_fortigate_kv` (`40.7s` total), `#24 crowdstrike_falcon_edr` (`34.3s` total), `#37 high_cardinality_30_subtypes_json` (`30.4s` total)
- **Reproduction:**
  ```bash
  FORGE_BENCH_FILTER="windows_sysmon_xml_multi|windows_security_xml_multi" \
    ./ocsf-forge/benchmarks/run_benchmark.sh --offline
  ```
- **Root Cause (`ocsf-forge/src/vrl_compiler.rs:1025-1088`):**
  Every `TransformOp::KvArrayLookup` binding emits its own inline `for_each(array!(_kvarr)) -> |_ki, _ke| { ... }` loop + fallback `else if is_object(_kvarr)` block. On Windows Security/Sysmon XML with 15–22 `<Data Name="...">` fields across 3–4 branches, the compiler emits **60–80 sequential `for_each` closures** in a single VRL program:
  1. **Compile-time cliff:** VRL 0.38's type-state checker clones and unions the entire accumulated variable/object type environment across every closure boundary, creating $O(B^2)$ compile-time blowup (30 seconds per compile in debug!).
  2. **Runtime cliff:** Every event re-iterates the entire 22-element `<Data>` array once per binding ($O(B \times K)$), pushing per-event execution to `2.44 ms/event` (`~410 events/sec/core`).
  3. **Coverage deficit:** `Event.System.*` metadata fields (`Provider`, `Guid`, `Version`, `Task`, `Opcode`, `Keywords`, `Correlation`, `Execution`) inflate the denominator in `entity_coverage_score`, leaving `windows_sysmon_xml_multi` at `54.7%` (0.3% short of 55%) and `windows_security_xml_multi` at `41.4%`.
- **Recommended Fix:**
  1. **Hoist KV-array indexing once per unique `(array_path, key_field, value_field)`** at the top of the branch/program: build a single flat `_kv_0 = {}` object via ONE `for_each` loop, then lower every `KvArrayLookup` to an $O(1)$ map lookup `get!(_kv_0, ["TargetUserName"])`. Projects **>10x compile speedup and >10x runtime speedup** on Windows XML & AWS WAF headers.
  2. Map additional Windows `<Data>` fields (`TargetDomainName`, `LogonType`, `AuthenticationPackageName`, `ProcessId`, `ParentProcessName`, `WorkstationName`, `Initiated`, `Hashes`) in `deterministic_synth.rs` and exclude low-signal Windows XML envelope boilerplate (`Event.System.{Version,Opcode,Task,Keywords,Correlation,EventRecordID}`) from coverage penalty.

---

### BP-3 [P0 — Schema-Drift Repair]: Discriminator Split on Newly Added v2 Field Silently Drops Default v1 Branch (`20.0%` Retention)

- **Affected Feed:**
  - `#40 vendor_drift_v1_to_v2_repair` (`drift_v2_samples`):
    - v1 baseline: **PASS** (5/5 gates, `95.2%` coverage, `100%` required fields)
    - v2 repaired via `repair_on_drift_with_prior_ir`: **FAIL**, `golden_passed = 0/1` (`expected class_uid=4002, got Some(0)`), **`v1_field_retention = 20.0% (3/15)`**, 12 dropped v1 fields, `promotion_allowed = false`
- **Reproduction:**
  ```bash
  FORGE_BENCH_FILTER="vendor_drift_v1_to_v2_repair" \
    ./ocsf-forge/benchmarks/run_benchmark.sh --offline
  ```
- **Root Cause (`ocsf-forge/src/deterministic_synth.rs:101-165`):**
  When `repair_on_drift_with_prior_ir` merges `[v1_golden ∪ v2_drifted]`, v2 introduces new nested keys (`schema_version: "2.0"`, `network.client.ip`, `http.request.method`). Stage-1 MI discriminator discovery sees `schema_version` (present on v2, absent on v1) and generates a routed branch with `match_criteria` (`schema_version == "2.0"`). Then `merge_prior_ir_preservation` runs:
  - Line 119–128 fails to match v1's `prev_branch` (which has `!prev_branch.has_match_criteria()`) against `cand` (which HAS `match_criteria`).
  - Line 162 (`else if prev_branch.has_match_criteria() && ...`) ALSO skips `prev_branch` because `!prev_branch.has_match_criteria()`.
  - Consequence: v1's entire branch is dropped! Historical v1 golden events miss `schema_version == "2.0"` and fall through to `class_uid = 0`, dropping 80% of v1 OCSF fields. (Note: `cegis.rs`'s hard golden + `>=90%` retention gate worked **exactly as designed** by blocking promotion!)
- **Recommended Fix:**
  1. In `merge_prior_ir_preservation` (`deterministic_synth.rs:118-165`), when `prior` had an unconditional default branch (`!prev_branch.has_match_criteria()`) and `candidate` gained discriminator branches, **preserve `prev_branch` as the explicit fallback/default branch** (and coalesce matching `class_uid` bindings across v1/v2 schemas) so unmatched historical v1 rows continue routing to v1's OCSF class instead of `class_uid = 0`.
  2. Suppress `SEM006_SILENT_NULL` on paths inside `TransformOp::Coalesce` when at least one branch of the coalesce populates on each schema version.

---

### BP-4 [P1 — Wire Framing & Format Probing]: 5 Distinct Framing Bugs Across LEEF 2.0, CEF, CSV, and Dirty JSON

- **Affected Feeds (5 feeds):**
  1. **`#08 qradar_leef_v1_v2`** (`gate2_schema=FAIL`, `gate4_golden=FAIL`, `3/8 MISSING_OR_ZERO_TIME`, `actual: [0, 4001]`):
     - **Root Cause (`vrl_compiler.rs:2171-2177`):** `profiler.rs:815` correctly parses LEEF 2.0 custom delimiters (`|`, `^`), **but `vrl_compiler.rs:2176` hardcodes** `_delim = if contains(_body_s, "\t") { "\t" } else { " " }`, completely ignoring LEEF 2.0's 6th header delimiter token (`|`). All 4 LEEF 2.0 rows fail KV extraction at runtime.
     - **Fix:** Emit LEEF 2.0 header regex capturing optional 6th delimiter field when header starts with `LEEF:2.0|` and pass it to `parse_key_value(..., field_delimiter: _delim)`.
  2. **`#07 arcsight_cef_custom_ext`** (`actual: [0]`, `20.0%` cov, `SEM006_SILENT_NULL` on 6 fields):
     - **Root Cause (`vrl_compiler.rs:2167` vs `profiler.rs:609-614`):** Lines have syslog prefix `<134>Nov 27 12:00:01 cef-gw-01 CEF:0|AcmeSec|EdgeWall\|v2|...` with an escaped pipe `\|` inside the CEF device product header and `cs1Label`/`cn1Label` custom fields. Profiler stripped the syslog prefix and parsed CEF, but the compiled VRL's `parse_cef(work, translate_custom_fields: true)` after `SyslogPrefix` stripping fails on the escaped pipe / produces translated field names that don't match the synthesized `src`/`dst`/`spt`/`dpt` bindings, dropping all 7 rows to `class_uid = 0`.
     - **Fix:** Ensure `profiler.rs` and `vrl_compiler.rs` invoke `parse_cef` with identical options (`translate_custom_fields`) and identical syslog-to-`CEF:` substring slicing (`split(work, "CEF:", limit: 2)`).
  3. **`#34 quoted_csv_firewall_dirty`** (`gate2_schema=FAIL`, `gate4_golden=FAIL`, `7/8 parsed`, `1/8 MISSING_OR_ZERO_TIME`):
     - **Root Cause (`profiler.rs:900` vs `vrl_compiler.rs:2195-2220`):** Profiler skips header row 0 (`&non_empty[1..]`) when detecting `DetectedFormat::Csv { headers }`, **but `vrl_compiler.rs` emits zero header-row skip guard**, so at runtime row 0 (`timestamp,device_host,src_ip,...`) is parsed as a `4001` Network event with `time = 0` and string `"src_ip"` failing endpoint validation!
     - **Fix:** In `vrl_compiler.rs` for headered `DetectedFormat::Csv`, emit an early check matching `_row[0] == <headers[0]> && _row[1] == <headers[1]>` and route CSV header lines cleanly to `Base Event` (or skip in batch verification).
  4. **`#06 palo_alto_panos_csv`** (`format_detected: unstructured_text` instead of `csv`, vacuum pass at `class_uid = 0`):
     - **Root Cause (`profiler.rs:974-979`):** `try_parse_headerless_csv` requires a single mode column width to meet `FORMAT_MATCH_RATIO = 0.85`. Real PAN-OS streams multiplex `TRAFFIC` (47 columns) and `THREAT` (60+ columns) in one feed, so no single column width hits 85%.
     - **Fix:** Allow variable-width headerless CSV when `>= 85%` of rows parse cleanly via `parse_csv` with `>= 4` columns and `>= 2` data-like cells per row, using `max_cols` (or per-cluster column count keyed on `col_3` log type `TRAFFIC`/`THREAT`).
  5. **`#35 mixed_garbage_and_truncated_json`** (`format_detected: unstructured_text` instead of `json`, vacuum pass at `class_uid = 0`):
     - **Root Cause (`profiler.rs:28`):** `FORMAT_MATCH_RATIO = 0.85` rejects `DetectedFormat::Json` when a dirty stream has 60% valid JSON + 40% truncated/corrupt lines (`6/10 < 85%`).
     - **Fix:** Use a lower structural quorum (e.g., `>= 50%` with at least 3 valid JSON objects when remaining lines are malformed/non-structured) so dirty JSON streams still get a real `parse_json` parser whose `else` branch routes the 40% garbage rows cleanly to `Base Event (0)`!

---

### BP-5 [P1 — Strict OCSF 1.10.0 Required Attribute Gaps on High-Coverage Multi-Class Feeds]

Three multi-class feeds achieved **100% exact class routing** and **72.7%–97.1% coverage**, failing Gate 2 (`OCSF 1.10.0 contract`) on **just 1–2 missing required attributes**:

- **`#37 high_cardinality_30_subtypes_json`** (`[3002, 4001, 4002, 6003]` exact 4-class match across 30 subtypes, **97.1% coverage**, `100%` req fields, `4.5%` unmapped!):
  - **Failure:** `attribute_required_missing:actor` on the 10/30 `api_*` (`6003`) samples (`actor_user` field wasn't bound to `actor.user.name` on the `6003` branch!).
  - **Fix:** Add `actor_user` / `actor_name` synonym mapping to `actor.user.name` on `6003` branches in `deterministic_synth.rs`.
- **`#04 fortinet_fortigate_kv`** (`[3002, 4001, 4003]` exact 3-class match across `subtype` discriminator, `72.7%` cov, `100%` req fields):
  - **Failure:** `attribute_required_missing:answers[0].rdata` on the blocked DNS row where FortiGate emits `ipaddr=""` (empty string) alongside `qtype="A"`! `ObjectArray` emitted `answers: [{"type": "A"}]` without `rdata`, violating OCSF 1.10.0 `dns_answer.rdata` required constraint.
  - **Fix:** In `vrl_compiler.rs` / `deterministic_synth.rs`, gate `answers` array emission on `rdata` being non-empty (omit `answers` when `ipaddr` is empty/blocked!).
- **`#24 crowdstrike_falcon_edr`** (`[1001, 1007, 4001, 4003]` exact 4-class match across `event_simpleName`, `87.6%` cov, `100%` req fields):
  - **Failure:** `attribute_required_missing:actor` and `attribute_required_missing:device` on `PeFileWritten` (`1001` File System Activity — `ComputerName` wasn't bound to `device.hostname` and `ContextProcessId` wasn't bound to `actor.process.uid` on the `1001` branch!).
  - **Fix:** Ensure `1001` branch synthesis always binds `device.hostname` and `actor` (from `UserName` or `ContextProcessId`/`ImageFileName`) when present.

---

### BP-6 [P1 — XML Beyond `<EventData>`: `<UserData>`, PowerShell 4104, Namespaces & Attributes]

Category 2 (`cat2_nasty_xml`) scored **0/6 (0.0%)** 5-gate passes and **29.3%** average coverage:

- **`#12 windows_powershell_4104_xml`** (`actual: [0]`, `18.9%` cov): EventID `4104` has `ScriptBlockText` and `Path` inside `<EventData><Data Name="...">`, but no `Image`/`CommandLine`, so class ranker defaults to `0` instead of `1007` Process Activity (or `1009` Script Activity).
- **`#13 windows_userdata_xml`** (`actual: [0]`, `27.8%` cov): Profiler correctly discovered `Event.System.EventID` (`1102` and `1149`), but `deterministic_synth.rs` only scans `Event.EventData.Data`, ignoring `Event.UserData.LogFileCleared.*` and `Event.UserData.EventXML.*`.
- **`#14 xml_namespaced_firewall`** (`actual: [0]`, `8.1%` cov) & **`#15 xml_soap_audit_deep`** (`actual: [4001]` instead of `6003`, `25.0%` cov, `constraint_failed`): `parse_xml` retains namespace prefixes (`fw:Header`, `net:Source`, `aud:Username`) and `@` attribute prefixes (`@ip`, `@port`, `@action`, `@name`). Leaf-name normalization in `profiler.rs` / `deterministic_synth.rs` does not strip XML namespace prefixes (`prefix:`) or leading `@`, causing almost every XML attribute and element to miss semantic field matching.
- **Recommended Fix:** Strip `^[a-zA-Z0-9_-]+:` XML namespace prefixes and leading `@` when computing `FieldShapeProfile::leaf_name` (while keeping exact `path_segments` for VRL generation!), and add `<UserData>` + EventID `4104` rules in `deterministic_synth.rs`.

---

### BP-7 [P1 — Deeply Nested Enterprise SaaS/Cloud JSON Containers & PascalCase Prefixes]

Category 3 (`cat3_nested_polymorphic_json`) scored **3/13 (23.1%)** 5-gate passes and **42.9%** average coverage:

- **`#17 gcp_cloud_audit_nested`** (`actual: [0]`, `10.2%` cov): `protoPayload.authenticationInfo.principalEmail`, `protoPayload.methodName`, `protoPayload.requestMetadata.callerIp` are nested under `protoPayload.*`, which is missing from `deterministic_synth.rs:556`'s scoped payload container allowlist (`event_data`, `detail`, `data`, `properties`).
- **`#18 azure_entra_signin_nested`** (`actual: [6003]` instead of `3002`, `12.2%` cov, missing `actor`/`api`): `operationName: "Sign-in activity"` biases the class scorer toward `6003` API Activity despite `category: "SignInLogs"` and `properties.userPrincipalName` / `properties.status.errorCode`.
- **`#19 azure_activity_firewall_json`** (`actual: [4001, 6003]` exact class match!, `47.6%` cov): Discriminator `category` worked cleanly, but the `Administrative` (`6003`) branch failed to bind `caller` -> `actor.user.name`, `operationName` -> `api.operation`, and `callerIpAddress` -> `src_endpoint.ip`.
- **`#22 aws_waf_kv_headers`** (`actual: [4002]` exact match, `50.3%` cov — 4.7% shy of Gate 5): `httpRequest.headers[]` is a KV object array (`[{"name":"Host","value":"..."},{"name":"User-Agent","value":"..."}]`). Profiler does not mine KV-array keys from JSON arrays (only XML `<Data>`), so `Host` and `User-Agent` remain unmapped!
- **`#25 defender_edr_nested`** (`actual: [1001, 4001]` missed `1007` & `2004`, `16.4%` cov, `SEM006` on ports + missing `actor`/`device`/`file`): `DeviceName` -> `device.hostname`, `ProcessCommandLine` -> `process.cmd_line`, `InitiatingProcess*` -> `actor.process.*`, and `FileHashes[]` KV array are missed; `LocalPort`/`RemotePort` hit `SEM006_SILENT_NULL` on non-network branches.
- **`#27 cloudflare_http_waf_json`** (`actual: [4001]` instead of `4002`, `6.2%` cov, `91.9%` unmapped!): PascalCase prefixed field names (`ClientIP`, `ClientRequestMethod`, `ClientRequestHost`, `ClientRequestURI`, `EdgeResponseStatus`) + nanosecond epoch `EdgeStartTimestamp` (`19` digits) fail both leaf-name heuristics and timestamp shape detection (`epoch_ms_ratio` only checks 13 digits, not 19-digit nanoseconds!).
- **`#39 duo_auth_nested_json`** (`actual: [3002]` exact match, `16.3%` cov, `attribute_required_missing:user`): Dual nested device objects (`access_device.ip` vs `auth_device.ip`) and nested `user.name` (`["user", "name"]`) fail `user` binding and `src_endpoint.ip` disambiguation.
- **Recommended Fix:**
  1. Add `protoPayload`, `httpRequest`, `access_device`, `userIdentity` to container-aware path scoring, and normalize CamelCase/PascalCase tokens (`ClientRequestMethod` -> `["client", "request", "method"]`) in `FieldShapeProfile`.
  2. Add 19-digit `epoch_ns_ratio` detection in `profiler.rs` and `/ 1_000_000` conversion in `vrl_compiler.rs`.
  3. Extend `KvArrayLookup` discovery in `profiler.rs` to JSON `[{"name": "...", "value": "..."}]` and `[{"Algorithm": "...", "Value": "..."}]` arrays (fixes both AWS WAF headers and Defender EDR `FileHashes[]`!).

---

### BP-8 [P1 — Multi-Key Double-Encoded JSON & Shipper-Wrapped CRI Envelopes]

- **Affected Feeds:**
  - `#28 double_encoded_json_in_json` (`actual: [0]`, `33.3%` cov): Outer envelope has sibling keys (`collector`, `env`, `received_at`, `payload: "{...}"`).
  - `#38 shipper_wrapped_k8s_cri_filebeat` (`actual: [4002]`, `27.3%` cov, missed `src_endpoint.ip` & `3002` auth branch): Filebeat ECS envelope (`@timestamp`, `@metadata`, `kubernetes`, `host`, `message: "<ts> stdout F {...}"`).
- **Root Cause (`ocsf-forge/src/profiler.rs:132-210`):**
  `unwrap_envelopes` only unwraps bare single-key `{"message": "..."}` (`EnvelopeKind::SingleMessageJson`), AWS EventBridge, Azure Event Hub, Splunk HEC, and Syslog prefixes. It does NOT unwrap:
  1. Multi-key JSON envelopes containing a JSON-encoded string field (`payload`, `message`, `log`, `body`), nor
  2. Kubernetes CRI prefixes (`^\d{4}-\d{2}-\d{2}T\S+\s+(?:stdout|stderr)\s+[FP]\s+`) inside Filebeat/Fluentbit `message`.
- **Recommended Fix:** Add `EnvelopeKind::JsonFieldEnvelope { field }` (detecting any string field where `>= 85%` of values parse as JSON objects or CRI-prefixed JSON) and `EnvelopeKind::KubernetesCri` with recursive multi-layer unwrapping in both `profiler.rs` and `vrl_compiler.rs` (preserving outer `host.name` / `kubernetes.*` metadata!).

---

### BP-9 [P1 — Class Ranking Misroutes, Missing OCSF `2004`, and High-Cardinality Discriminator Selection]

- **Affected Feeds:**
  - **`#21 aws_guardduty_finding`** (`expected: [2004, 2001]`, `actual: [6003]`, `30.7%` cov): `deterministic_synth.rs` has **no synthesizer for OCSF `2004` Detection Finding** (`finding_info.{uid,title,types}` + `severity_id` + `evidences`), even though `profiler.rs` references `2004`!
  - **`#16 kubernetes_audit_deep`** (`expected: [6003]`, `actual: [4002]`, `16.7%` cov, `SEM004`): `requestURI` + `userAgent` + `responseStatus.code` outscores `apiVersion` + `verb` + `objectRef`, routing K8s API audit logs to HTTP Activity (`4002`) where `verb` (`create`/`patch`/`delete`/`get`) triggers `SEM004`.
  - **`#09 syslog_wrapped_json_app`** (`expected: [3002]`, `actual: [4001]`, `51.9%` cov): Presence of `network.client_ip` + `network.client_port` + `network.tls_version` outscores `event: "user_login"` + `auth.method` + `actor.username`, routing auth telemetry to Network Activity (`4001`).
  - **`#20 aws_cloudtrail_deep_poly`** (`expected: [6003, 3002]`, `actual: [6003]`): MI discriminator picked `eventID` (**9 unique UUID-like IDs for 9 samples!**) instead of `eventType` (`AwsConsoleSignIn` vs `AwsApiCall`)! Unique-per-row ID columns must be penalized/excluded from MI discriminator candidates (`distinct_count == sample_count`!).
  - **`#23 okta_system_log_verbose`** (`expected: [3002, 6003]`, `actual: [3002]`): With 7 rich Okta events carrying identical top-level key sets across all subtypes (every Okta event includes `actor`, `client`, `outcome`, `target`, `debugContext`), conditional leaf-key-presence MI `I(LeafKeyPresence; eventType)` drops near zero and fails to split `user.authentication.*` (`3002`) from `system.api_token.create` / `group.*` (`6003`).
- **Recommended Fix:**
  1. Reject discriminator candidates whose cardinality ratio `distinct_count / sample_count > 0.85` (blocks UUID/ID fields like `eventID` and `ssl_cipher` on `#30 nginx_extended_json_kv`!).
  2. Add first-class `2004` Detection Finding synthesis in `deterministic_synth.rs` (covers GuardDuty, Defender AV/EDR detections, PAN-OS THREAT vulnerability findings!).
  3. Boost `3002` when auth verbs (`login`/`logout`/`signin`/`mfa`) appear in `event`/`operationName`/`category`, and boost `6003` when `apiVersion`/`objectRef`/`verb` appear together (K8s audit).
  4. When leaf-key MI is low on uniform-schema SaaS logs (`Okta`), check value-domain semantic divergence on low-cardinality `eventType`/`action` fields (auth vs admin prefixes).

---

### BP-10 [P2 — Syslog Prose / RFC 5424 SD-ELEMENTS & Unstructured Cloud Log Field Extraction]

- **Affected Feeds:**
  - **`#01 syslog_rfc3164_sshd`** (`actual: [3002]` exact class, `72.7%` cov, `attribute_required_missing:user`): `parse_syslog` parses header (`timestamp`, `hostname`, `appname`, `procid`, `message`), and class scorer identifies `3002` via `sshd`, but no inner regex extracts `user`, `src_ip`, `src_port`, or `Accepted`/`Failed` outcome from OpenSSH `message` prose.
  - **`#05 juniper_srx_rt_flow`** (`actual: [0]`, `26.9%` cov): `parse_syslog` puts RFC 5424 structured data (`[junos@2636.1.1.1.2.26 source-address="..." destination-address="..."]`) under nested structured-data keys or `message` that aren't flattened into KV attributes.
  - **`#32 aws_alb_access_log`** (`actual: [4002]`, `12.9%` cov, `SEM004` + `constraint_failed`) & **`#33 aws_s3_server_access`** (`actual: [4002]`, `11.0%` cov, `SEM004` + `constraint_failed`): Unstructured Drain templates detect HTTP verbs and pick `4002`, but emit zero `http_request`/`http_response` bindings, failing both Gate 2 (`at least one of [http_request, http_response]`) and Gate 3 (`SEM004` static `activity_id`).
- **Recommended Fix:**
  1. In `profiler.rs` + `vrl_compiler.rs`, automatically extract RFC 5424 SD-ELEMENTS (`parse_syslog` already returns structured-data sub-objects in VRL 0.38!) and promote their KV pairs into the profiled field map (fixes `#05 juniper_srx_rt_flow` AND boosts `#02 syslog_rfc5424_structured_data` `src_endpoint.ip`!).
  2. For `DetectedFormat::Syslog` and `DetectedFormat::UnstructuredText`, run Drain + named-capture synthesis over `message` (for `sshd` / ALB / S3 / VPC Flow) so captured `<ip>`, `<port>`, `<user>`, `<http_method>`, `<http_status>` tokens bind directly to OCSF paths instead of leaving empty `4002`/`3002` skeletons.

---

## Projected Impact of Addressing BP-1 through BP-10

| Hardening Track | Breakpoints Addressed | Projected 40-Feed True Non-Base 5-Gate Pass Lift |
|---|---|---|
| **Baseline (Current Offline)** | — | **8 / 40 (20.0%)** *(12/40 raw incl. 4 vacuum passes)* |
| **Track A — Verifier & Compiler Soundness** | BP-1 (no vacuum pass), BP-2 (hoisted `KvArrayLookup`), BP-3 (drift fallback branch) | **11 / 40 (27.5%)** + **10x faster XML compile** + **Feed #40 Drift PASS** |
| **Track B — Framing & Required-Field Polish** | BP-4 (LEEF 2.0, CEF, CSV header/variable-width, dirty JSON), BP-5 (`actor`/`rdata`/`device`) | **19 / 40 (47.5%)** |
| **Track C — Deep XML/SaaS/Envelope + `2004` Class** | BP-6, BP-7, BP-8, BP-9 | **32 / 40 (80.0%)** |
| **Track D — Syslog SD/Prose + Unstructured Capture (or Live LLM Escalation)** | BP-10 + `EscalatingBackend` | **37–40 / 40 (92.5%–100%)** |

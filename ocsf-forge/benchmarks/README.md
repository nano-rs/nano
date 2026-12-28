# `ocsf-forge` Torture Benchmark Suite (Core 40 + 120 Committed + 500+ On-Demand Feeds)

A reproducible, zero-PII benchmark harness stress-testing **`ocsf-forge`** (OCSF `1.10.0` → VRL `0.38`) across:

1. **Core 40 Torture Suite (`01_*..40_*`, default `FORGE_BENCH_SUITE=core40`):** 40 hand-crafted authentic and hostile enterprise telemetry feeds spanning 5 categories plus a paired `v1 → v2` schema-drift auto-repair benchmark.
2. **Expanded 120-Feed Committed Suite (`01_*..120_*`, `--all` / `FORGE_BENCH_SUITE=all`):** Core 40 feeds **plus 80 curated real vendor feeds** imported and deterministically sanitized from 4 commit-pinned, license-verified **MIT / Apache-2.0** upstream repositories (`crowdsecurity/hub`, `panther-labs/panther-analysis`, `tenzir/library`, `splunk/attack_data`), compact at **~872 KiB** total (`<= 4 MiB` budget).
3. **Enterprise Hardware / On-Prem / XDR / OT / CWPP / Google SecOps Parity Suite (`enterprise_corpus/001_*..1190_*`, `--enterprise` / `FORGE_BENCH_SUITE=enterprise`):** 1,190 unique zero-PII authentic raw-wire enterprise security feeds covering hardware NGFWs/appliances (Palo Alto, F5, Citrix, Zscaler, Check Point, Fortinet, Juniper, Cisco, MikroTik RouterOS, NetApp, ESXi, mainframes), EDR/XDR/SASE/OT/ICS, eBPF/CWPP/CSPM, hostile wire-format edge cases, and **99.8% parity (`1,036 / 1,038`) with Google SecOps's default parser catalog** (excluding only `MICROSOFT_SENTINEL` and `OCSF`, ~3.9 MiB). Use `--complete` / `FORGE_BENCH_SUITE=complete` to run all **1,310 committed feeds** (`corpus/` + `enterprise_corpus/`).
4. **Full On-Demand External Suite (`--full-external`, 508 Feeds):** Reproducibly materializes **468 external real vendor feeds** (`>= 3` sanitized samples each) + Core 40 (**508 total feeds**, ~1.8 MiB) into `/tmp/forge-full-corpus` directly from the pinned upstream commit SHAs in one command.

See [`EXTERNAL_SOURCES.md`](EXTERNAL_SOURCES.md) for the complete license ledger, pinned commit SHAs, attribution notices, excluded non-compliant repositories, and deterministic PII/secret sanitization rules.

> **Brutal Honesty Principle:** Every real pass, failure, partial multi-class miss, compile cliff, and false-positive verifier pass is recorded verbatim in [`results/deterministic_scorecard.json`](results/deterministic_scorecard.json) and diagnosed down to exact source lines in [`FINDINGS.md`](FINDINGS.md).

---

## Methodology

For every feed in `corpus/*.json`, [`../tests/torture_benchmark.rs`](../tests/torture_benchmark.rs):

1. **Profiles & Synthesizes** the unlabeled raw samples (`ForgeEngine::forge(samples, None)`, zero vendor hints) using either `$0` `DeterministicBackend` or any configured live `SynthesizerBackend` (`OpenAiCompatBackend`, `AnthropicBackend`, `GeminiBackend`, or `EscalatingBackend`).
2. **Evaluates All 5 CEGIS Gates:**
   - **G1 (`gate1_vrl`):** Strict VRL `0.38` compile under `safe_vrl_functions()` (blocks `get_env_var`, `http_request`, `dns_lookup`, etc.).
   - **G2 (`gate2_schema`):** Official embedded OCSF `1.10.0` schema contract validation (`VerificationReport::gate3_contract_ok`).
   - **G3 (`gate3_semantic`):** Adversarial SIEM semantic linter `SEM001..SEM006` (`VerificationReport::gate4_linter_ok`).
   - **G4 (`gate4_golden`):** Holdout runtime execution (`>=98%` parse rate, positive `time`), injected garbage Base Event (`class_uid=0`) fallback, and replay of every stratified golden sample (`VerificationReport::gate2_runtime_ok` + golden verification).
   - **G5 (`gate5_coverage`):** Weighted entity coverage `>= 55%` and unmapped ratio `<= 90%` (`VerificationReport::gate5_coverage_ok`).
3. **Measures Independent Ground-Truth Quality & Performance:**
   - `format_match`: Stage-1 `DetectedFormat` vs `expected_format`.
   - `class_match` / `class_overlap` / `class_recall_pct`: Exact coverage of all `expected_class_uids` (separating true non-Base-Event passes from `class_uid=0` vacuum passes!).
   - `required_fields_hit_pct`: Percentage of feed-specific `required_ocsf_fields` populated across parsed non-Base-Event outputs.
   - `synth_compile_ms` (end-to-end profile + CEGIS synthesis/compile latency) and `exec_us_per_event` (steady-state VRL runtime latency averaged over 5 full passes).
4. **Benchmarks Schema-Drift Auto-Repair (Feed #40):**
   - Synthesizes a `v1` baseline parser on `samples`, then invokes `ForgeEngine::repair_on_drift_with_prior_ir` against `drift_v2_samples` (renamed + newly nested fields), checking the 100% golden-sample gate and the `<= 10%` `v1` mapped-field drop gate (`v1_field_retention_ratio >= 0.90`).

---

## Performance Baseline (`etch-perf.sh`)

The scorecard above judges correctness. [`etch-perf.sh`](etch-perf.sh) measures speed for Etch output and the 64 shipped parsers (`deploy/parsers-ocsf`): time and allocations per event, compile and synthesis latency, the rendered Vector lane, and cold and warm deploys. It takes two to five minutes once built, depending on machine load.

```bash
# Before a change, then after it. The shared cache makes both runs time the same Etch parsers.
ocsf-forge/benchmarks/etch-perf.sh --out /path/before --etch-cache /path/etch-parsers.json
ocsf-forge/benchmarks/etch-perf.sh --out /path/after  --etch-cache /path/etch-parsers.json
python3 -I ocsf-forge/benchmarks/etch_perf_summary.py /path/after /path/before
```

The comparison fails when a parser allocates over 2% more per event, or when compile results, diagnostics or parsed output differ. Time is reported but never fails it: two runs of one build differed by up to 1.33x on a shared machine.

---

## Corpus Breakdown (120 Committed Feeds + 508 On-Demand Full External)

All committed fixtures live in [`corpus/`](corpus/) (**120 feeds, ~872 KiB total**) and use **strictly synthetic or deterministically sanitized data** (RFC 5737 / RFC 1918 / RFC 3849 IPs, RFC 2606 domains, synthetic tokens/hashes/usernames, with zero customer PII or real secrets).

| Category | Core 40 | Curated Imported (`41..120`) | Committed Total | Full-External (`--full-external`) | Coverage Focus |
|---|---:|---:|---:|---:|---|
| `cat1_syslog_network` | 9 | 14 | **23** | **118** | RFC 3164/5424 syslog, Cisco ASA, FortiGate KV, Juniper SRX, PAN-OS CSV, CEF, LEEF, MikroTik, iptables, Charon IPsec, BIND9 DNS, Linux Auditd KV, VMware ESXi, Authelia/Grafana KV, SSHD/Dovecot/Proxmox/PureFTPd |
| `cat2_nasty_xml` | 6 | 2 | **8** | **11** | Windows Security 4624/4625/4688, Sysmon XML (`XmlWinEventLog`), PowerShell 4104, `<UserData>`, namespaced firewall XML, SOAP IAM XML, Tenzir & Splunk Windows Event XML |
| `cat3_nested_polymorphic_json` | 13 | 50 | **63** | **187** | AWS (CloudTrail, GuardDuty, Security Hub, WAF, VPC Flow/DNS, S3, Bedrock, EKS, CloudWatch), Azure, GCP, K8s, Okta, OneLogin, Duo, Teleport, CrowdStrike, SentinelOne, Osquery, Kunai eBPF, Laurel Auditd, Suricata EVE, Zeek, Cloudflare, Cisco Isovalent, GitHub, M365, Google Workspace, Slack, Dropbox, DocuSign, Databricks, MongoDB, Proofpoint, Netskope, Umbrella, Wiz, Caddy/Coraza, OpenAI/Anthropic |
| `cat4_web_cloud_tabular` | 6 | 6 | **12** | **89** | Apache Combined/Error, NGINX / NPM / NGINX Plus KV, ModSecurity, AWS VPC Flow/ALB/S3, dirty RFC 4180 CSV, Cisco Secure Access Firewall CSV, Cisco eStreamer CSV, IIS W3C |
| `cat5_hostile_dirty_drift` | 6 | 8 | **14** | **103** | Dirty/truncated JSON, Java stack traces, 30-subtype JSON, Filebeat+CRI, Duo Auth, paired `v1 -> v2` drift repair, Exim, MariaDB, CouchDB, Supavisor, Vaultwarden, Webmin, Gitea, NPMPlus |
| **Total** | **40** | **80** | **120** | **508** | **Zero third-party Python deps (`import_external_corpus.py`, stdlib only)** |

---

## Reproducing the Benchmark

### 1. Fast 40-Feed Core Deterministic Baseline (Default)

Runs feeds `01_*..40_*` + Feed #40 drift repair in debug profile (zero network, zero API keys, keeps default `cargo test` fast):

```bash
# Run via helper script and refresh results/deterministic_scorecard.json
./ocsf-forge/benchmarks/run_benchmark.sh --offline --write-results

# Or invoke cargo directly (memory-capped)
FORGE_BENCH_WRITE_RESULTS=1 ./scripts/capped-run.sh \
  cargo test --offline -p ocsf-forge --test torture_benchmark -- --nocapture

# Filter to a single feed or category regex
./ocsf-forge/benchmarks/run_benchmark.sh --offline --filter "cat2_nasty_xml"
```

### 2. Expanded 120-Feed Committed Corpus (`--all` / `FORGE_BENCH_SUITE=all`)

Runs all 120 committed feeds (Core 40 + 80 curated MIT/Apache-2.0 real vendor feeds), still 100% offline:

```bash
# Run all 120 committed feeds offline (writes results/deterministic_all_scorecard.json with --write-results)
./ocsf-forge/benchmarks/run_benchmark.sh --offline --all

# Filter to specific upstream vendor sources or categories
FORGE_BENCH_SUITE=all FORGE_BENCH_FILTER="crowdsec|panther|tenzir|splunk" \
  ./scripts/capped-run.sh cargo test --offline -p ocsf-forge --test torture_benchmark -- --nocapture

# Refresh curated feeds (41..120) from pinned upstream SHAs and run all 120 feeds
./ocsf-forge/benchmarks/run_benchmark.sh --offline --import-external
```

### 3. Massive 500+ Feed On-Demand External Corpus (`--full-external`)

Materializes **all 508 feeds** (40 core + 468 sanitized external feeds across `crowdsecurity/hub`, `panther-labs/panther-analysis`, `tenzir/library`, and `splunk/attack_data`) into `/tmp/forge-full-corpus` from the pinned SHAs (auto-cleaning temporary git clones) and executes the full suite in one command:

```bash
# One-command 508-feed offline deterministic benchmark
./ocsf-forge/benchmarks/run_benchmark.sh --offline --full-external

# Or materialize only and run manually via FORGE_BENCH_CORPUS_DIR
python3 ocsf-forge/benchmarks/import_external_corpus.py \
  --full-external --include-core-dir ocsf-forge/benchmarks/corpus --out-dir /tmp/forge-full-corpus
FORGE_BENCH_CORPUS_DIR=/tmp/forge-full-corpus ./scripts/capped-run.sh \
  cargo test --offline -p ocsf-forge --test torture_benchmark -- --nocapture

# Run against any custom external corpus directory
./ocsf-forge/benchmarks/run_benchmark.sh --offline --corpus-dir /tmp/forge-full-corpus --filter "splunk|tenzir"
```

### 4. Live Provider/Model-Agnostic LLM Mode (Works on Core 40, 120-Feed `--all`, and 508-Feed `--full-external`)

The live runner has **zero hardcoded LLM model names**: all provider, endpoint, model, and key choices are supplied via CLI flags or environment variables (`FORGE_BENCH_PROVIDER`, `FORGE_BENCH_MODEL`, `FORGE_BENCH_BASE_URL`, `FORGE_BENCH_API_KEY`, `FORGE_BENCH_FILTER`, `FORGE_BENCH_MAX_ROUNDS`, `FORGE_BENCH_SUITE`, `FORGE_BENCH_CORPUS_DIR`). Results are written to `results/live_<model>_scorecard.json` and compared side-by-side against `results/deterministic_scorecard.json`.

```bash
# Local Ollama / vLLM / llama.cpp OpenAI-compatible server (120 committed feeds)
./ocsf-forge/benchmarks/run_benchmark.sh --live --all \
  --provider openai \
  --base-url http://127.0.0.1:11434/v1 \
  --model "<your-local-model>"

# Full 508-feed external benchmark on a live endpoint
FORGE_BENCH_API_KEY="<your-key>" \
  ./ocsf-forge/benchmarks/run_benchmark.sh --live --full-external \
  --provider openai \
  --base-url "https://<your-gateway-or-api>/v1" \
  --model "<your-model-id>"

# Anthropic or Gemini (reads ANTHROPIC_API_KEY / GEMINI_API_KEY or FORGE_BENCH_API_KEY)
./ocsf-forge/benchmarks/run_benchmark.sh --live \
  --provider anthropic \
  --model "<your-model-id>" \
  --max-rounds 4

# Two-tier EscalatingBackend ($0 offline first -> escalate to LLM only on 5-Gate failure)
FORGE_BENCH_PRIMARY_PROVIDER=offline \
FORGE_BENCH_FALLBACK_PROVIDER=openai \
FORGE_BENCH_FALLBACK_BASE_URL=http://127.0.0.1:11434/v1 \
FORGE_BENCH_FALLBACK_MODEL="<your-fallback-model>" \
  ./ocsf-forge/benchmarks/run_benchmark.sh --live --all --provider escalating
```

---

## Observed 40-Feed Deterministic Scorecard (`ocsf-forge`, OCSF `1.10.0`, Debug Profile)

Generated directly from [`results/deterministic_scorecard.json`](results/deterministic_scorecard.json):

- **Gate 1 (Safe VRL 0.38 Compile):** `40 / 40` (**100.0%**)
- **Raw 5-Gate Verifier Pass:** `12 / 40` (**30.0%**), including **4 Base-Event (`class_uid=[0]`) vacuum passes** (see [`FINDINGS.md#bp-1`](FINDINGS.md))
- **True Non-Base-Event 5-Gate Pass:** `8 / 40` (**20.0%**) | **5-Gate + Exact Class Match:** `6 / 40` (**15.0%**)
- **Gate Breakdown:** `G1_VRL=40/40` | `G2_Schema=25/40` | `G3_Semantic=35/40` | `G4_Golden=38/40` | `G5_Coverage=20/40`
- **Format Detection Match:** `38 / 40` (**95.0%**) | **Exact Multi-Class Match:** `17 / 40` (**42.5%**) | **Class Overlap:** `25 / 40` (**62.5%**)
- **Avg Weighted Coverage:** `45.1%` | **Avg Required Fields Hit:** `65.8%`
- **Avg Synth+Compile Latency (debug, 4 workers):** `11,058.4 ms` (`p95: 40,741.4 ms`, dominated by Windows XML `KvArrayLookup` compile cliff) | **Avg Runtime:** `220.1 us/event`

### Per-Category Summary

| Category | Feeds | Raw 5-Gate Pass | Format Match | Exact Class | Avg Cov % | Req Fields % | Avg Synth ms | Avg Exec us/ev |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `cat1_syslog_network` | 9 | 3/9 (33.3%) | 8/9 | 4/9 | 54.8% | 57.2% | 7840.8 | 167.8 |
| `cat2_nasty_xml` | 6 | 0/6 (0.0%) | 6/6 | 2/6 | 29.3% | 88.9% | 35639.2 | 483.9 |
| `cat3_nested_polymorphic_json` | 13 | 3/13 (23.1%) | 13/13 | 4/13 | 42.9% | 75.6% | 8150.7 | 186.6 |
| `cat4_web_cloud_tabular` | 6 | 3/6 (50.0%) | 6/6 | 4/6 | 47.9% | 50.0% | 2541.5 | 198.1 |
| `cat5_hostile_dirty_drift` | 6 | 3/6 (50.0%) | 5/6 | 3/6 | 48.4% | 50.0% | 6120.7 | 129.4 |

### Full 40-Feed Results

| # | Feed ID | Format (Det/Exp) | Classes (Act/Exp) | G1 | G2 | G3 | G4 | G5 | All5 | Cov% | Req% | ms | us/ev | Primary Failure / Note |
|---:|---|---|---|---|---|---|---|---|---|---|---:|---:|---:|---|
| 1 | `syslog_rfc3164_sshd` | `syslog`/`syslog` | `[3002]`/`[3002]` | PASS | FAIL | PASS | PASS | PASS | **FAIL** | 72.7% | 40.0% | 3471.4 | 105.7 | `attribute_required_missing:user` |
| 2 | `syslog_rfc5424_structured_data` | `syslog`/`syslog` | `[3002]`/`[3002]` | PASS | PASS | PASS | PASS | PASS | **PASS** | 57.1% | 80.0% | 1599.7 | 127.5 | - |
| 3 | `cisco_asa_multi_template` | `syslog`/`syslog` | `[0, 3002, 4001]`/`[3002, 4001]` | PASS | PASS | PASS | PASS | PASS | **PASS** | 81.3% | 100.0% | 6884.1 | 208.1 | - |
| 4 | `fortinet_fortigate_kv` | `key_value`/`key_value` | `[3002, 4001, 4003]`/`[4001, 4003, 3002]` | PASS | FAIL | PASS | PASS | PASS | **FAIL** | 72.7% | 100.0% | 40741.4 | 338.4 | `attribute_required_missing:answers[0].rdata` |
| 5 | `juniper_srx_rt_flow` | `syslog`/`syslog` | `[0]`/`[4001]` | PASS | PASS | PASS | PASS | FAIL | **FAIL** | 26.9% | 20.0% | 3286.8 | 122.6 | `LOW_ENTITY_COVERAGE:$coverage` |
| 6 | `palo_alto_panos_csv` | `unstructured_text`/`csv` | `[0]`/`[4001, 4002, 2004]` | PASS | PASS | PASS | PASS | PASS | **PASS** | 43.8% | 0.0% | 88.1 | 178.0 | *(vacuum `0`)* |
| 7 | `arcsight_cef_custom_ext` | `cef`/`cef` | `[0]`/`[4001]` | PASS | PASS | FAIL | PASS | FAIL | **FAIL** | 20.0% | 0.0% | 5238.5 | 57.5 | `LOW_ENTITY_COVERAGE`, `SEM006_SILENT_NULL` (6x) |
| 8 | `qradar_leef_v1_v2` | `leef`/`leef` | `[0, 4001]`/`[4001, 3002]` | PASS | FAIL | PASS | FAIL | PASS | **FAIL** | 67.1% | 100.0% | 5805.9 | 171.9 | `MISSING_OR_ZERO_TIME:time`, `constraint_failed` |
| 9 | `syslog_wrapped_json_app` | `json`/`json` | `[4001]`/`[3002]` | PASS | PASS | PASS | PASS | FAIL | **FAIL** | 51.9% | 75.0% | 3451.6 | 200.5 | `LOW_ENTITY_COVERAGE:$coverage` |
| 10 | `windows_security_xml_multi` | `xml`/`xml` | `[1007, 3002]`/`[3002, 1007]` | PASS | PASS | PASS | PASS | FAIL | **FAIL** | 41.4% | 100.0% | 78134.7 | 1438.5 | `LOW_ENTITY_COVERAGE:$coverage` |
| 11 | `windows_sysmon_xml_multi` | `xml`/`xml` | `[1001, 1007, 4001, 4003]`/`[1007, 4001, 1001, 4003]` | PASS | PASS | PASS | PASS | FAIL | **FAIL** | 54.7% | 100.0% | 126610.9 | 878.6 | `LOW_ENTITY_COVERAGE:$coverage` |
| 12 | `windows_powershell_4104_xml` | `xml`/`xml` | `[0]`/`[1007]` | PASS | PASS | PASS | PASS | FAIL | **FAIL** | 18.9% | 100.0% | 2302.4 | 167.2 | `LOW_ENTITY_COVERAGE:$coverage` |
| 13 | `windows_userdata_xml` | `xml`/`xml` | `[0]`/`[3002, 6003]` | PASS | PASS | PASS | PASS | FAIL | **FAIL** | 27.8% | 100.0% | 2839.5 | 153.0 | `LOW_ENTITY_COVERAGE:$coverage` |
| 14 | `xml_namespaced_firewall` | `xml`/`xml` | `[0]`/`[4001]` | PASS | PASS | PASS | PASS | FAIL | **FAIL** | 8.1% | 33.3% | 1763.9 | 117.6 | `LOW_ENTITY_COVERAGE:$coverage` |
| 15 | `xml_soap_audit_deep` | `xml`/`xml` | `[4001]`/`[6003, 3002]` | PASS | FAIL | PASS | PASS | FAIL | **FAIL** | 25.0% | 100.0% | 2183.8 | 148.2 | `LOW_ENTITY_COVERAGE`, `constraint_failed` |
| 16 | `kubernetes_audit_deep` | `json`/`json` | `[4002]`/`[6003]` | PASS | PASS | FAIL | PASS | FAIL | **FAIL** | 16.7% | 50.0% | 4218.9 | 235.1 | `LOW_ENTITY_COVERAGE`, `SEM004:activity_id` |
| 17 | `gcp_cloud_audit_nested` | `json`/`json` | `[0]`/`[6003]` | PASS | PASS | PASS | PASS | FAIL | **FAIL** | 10.2% | 33.3% | 2268.2 | 112.2 | `LOW_ENTITY_COVERAGE:$coverage` |
| 18 | `azure_entra_signin_nested` | `json`/`json` | `[6003]`/`[3002]` | PASS | FAIL | PASS | PASS | FAIL | **FAIL** | 12.2% | 75.0% | 2752.7 | 253.7 | `LOW_ENTITY_COVERAGE`, `attribute_required_missing:actor` |
| 19 | `azure_activity_firewall_json` | `json`/`json` | `[4001, 6003]`/`[6003, 4001]` | PASS | FAIL | PASS | PASS | FAIL | **FAIL** | 47.6% | 100.0% | 6712.6 | 121.8 | `LOW_ENTITY_COVERAGE`, `attribute_required_missing:actor` |
| 20 | `aws_cloudtrail_deep_poly` | `json`/`json` | `[6003]`/`[6003, 3002]` | PASS | PASS | PASS | PASS | PASS | **PASS** | 78.4% | 100.0% | 11476.4 | 283.7 | *(missed `3002` ConsoleLogin)* |
| 21 | `aws_guardduty_finding` | `json`/`json` | `[6003]`/`[2004, 2001]` | PASS | FAIL | PASS | PASS | FAIL | **FAIL** | 30.7% | 100.0% | 12461.5 | 179.8 | `LOW_ENTITY_COVERAGE`, `attribute_required_missing:api` |
| 22 | `aws_waf_kv_headers` | `json`/`json` | `[4002]`/`[4002]` | PASS | PASS | PASS | PASS | FAIL | **FAIL** | 50.3% | 100.0% | 4755.9 | 251.1 | `LOW_ENTITY_COVERAGE:$coverage` |
| 23 | `okta_system_log_verbose` | `json`/`json` | `[3002]`/`[3002, 6003]` | PASS | PASS | PASS | PASS | PASS | **PASS** | 91.7% | 100.0% | 3085.6 | 366.7 | *(missed `6003` admin events)* |
| 24 | `crowdstrike_falcon_edr` | `json`/`json` | `[1001, 1007, 4001, 4003]`/`[1007, 4001, 4003, 1001]` | PASS | FAIL | PASS | PASS | PASS | **FAIL** | 87.6% | 100.0% | 34349.3 | 229.0 | `attribute_required_missing:actor`, `device` |
| 25 | `defender_edr_nested` | `json`/`json` | `[1001, 4001]`/`[1007, 4001, 1001, 2004]` | PASS | FAIL | FAIL | PASS | FAIL | **FAIL** | 16.4% | 50.0% | 11329.8 | 111.9 | `LOW_ENTITY_COVERAGE`, `SEM006_SILENT_NULL` |
| 26 | `github_audit_json` | `json`/`json` | `[3002, 6003]`/`[3002, 6003]` | PASS | PASS | PASS | PASS | PASS | **PASS** | 76.8% | 100.0% | 8901.5 | 141.0 | - |
| 27 | `cloudflare_http_waf_json` | `json`/`json` | `[4001]`/`[4002]` | PASS | FAIL | PASS | PASS | FAIL | **FAIL** | 6.2% | 25.0% | 1827.4 | 80.4 | `HIGH_UNMAPPED_RATIO`, `LOW_ENTITY_COVERAGE` |
| 28 | `double_encoded_json_in_json` | `json`/`json` | `[0]`/`[4002, 3002]` | PASS | PASS | PASS | PASS | FAIL | **FAIL** | 33.3% | 50.0% | 1819.1 | 58.8 | `LOW_ENTITY_COVERAGE:$coverage` |
| 29 | `apache_combined_access` | `apache_combined`/`apache_combined` | `[4002]`/`[4002]` | PASS | PASS | PASS | PASS | PASS | **PASS** | 100.0% | 100.0% | 3439.3 | 234.8 | - |
| 30 | `nginx_extended_json_kv` | `key_value`/`key_value` | `[0, 4002]`/`[4002]` | PASS | PASS | PASS | PASS | PASS | **PASS** | 78.5% | 100.0% | 6615.9 | 332.9 | - |
| 31 | `aws_vpc_flow_v2_v5` | `unstructured_text`/`unstructured_text` | `[0]`/`[4001]` | PASS | PASS | PASS | PASS | PASS | **PASS** | 12.3% | 0.0% | 33.1 | 72.0 | *(vacuum `0`)* |
| 32 | `aws_alb_access_log` | `unstructured_text`/`unstructured_text` | `[4002]`/`[4002]` | PASS | FAIL | FAIL | PASS | PASS | **FAIL** | 12.9% | 0.0% | 204.1 | 213.6 | `SEM004:activity_id`, `constraint_failed` |
| 33 | `aws_s3_server_access` | `unstructured_text`/`unstructured_text` | `[4002]`/`[4002, 6003]` | PASS | FAIL | FAIL | PASS | PASS | **FAIL** | 11.0% | 0.0% | 132.6 | 133.4 | `SEM004:activity_id`, `constraint_failed` |
| 34 | `quoted_csv_firewall_dirty` | `csv`/`csv` | `[4001]`/`[4001]` | PASS | FAIL | PASS | FAIL | PASS | **FAIL** | 72.5% | 100.0% | 4823.9 | 202.0 | `MISSING_OR_ZERO_TIME:time`, `constraint_failed` |
| 35 | `mixed_garbage_and_truncated_json` | `unstructured_text`/`json` | `[0]`/`[4002, 0]` | PASS | PASS | PASS | PASS | PASS | **PASS** | 23.3% | 0.0% | 40.5 | 80.3 | *(vacuum `0`)* |
| 36 | `multiline_java_stacktrace_log` | `unstructured_text`/`unstructured_text` | `[0]`/`[3002, 4002, 0]` | PASS | PASS | PASS | PASS | PASS | **PASS** | 31.4% | 0.0% | 31.1 | 60.6 | *(vacuum `0`)* |
| 37 | `high_cardinality_30_subtypes_json` | `json`/`json` | `[3002, 4001, 4002, 6003]`/`[3002, 6003, 4002, 4001]` | PASS | FAIL | PASS | PASS | PASS | **FAIL** | 97.1% | 100.0% | 30379.8 | 181.6 | `attribute_required_missing:actor` |
| 38 | `shipper_wrapped_k8s_cri_filebeat` | `json`/`json` | `[4002]`/`[4002, 3002]` | PASS | PASS | PASS | PASS | FAIL | **FAIL** | 27.3% | 50.0% | 2155.8 | 105.7 | `LOW_ENTITY_COVERAGE:$coverage` |
| 39 | `duo_auth_nested_json` | `json`/`json` | `[3002]`/`[3002]` | PASS | FAIL | PASS | PASS | FAIL | **FAIL** | 16.3% | 50.0% | 1879.9 | 125.0 | `LOW_ENTITY_COVERAGE`, `attribute_required_missing:user` |
| 40 | `vendor_drift_v1_to_v2_repair` | `json`/`json` | `[4002]`/`[4002]` | PASS | PASS | PASS | PASS | PASS | **PASS** | 95.2% | 100.0% | 2237.0 | 223.2 | - |

### Feed #40 Schema-Drift Auto-Repair Scorecard (`vendor_drift_v1_to_v2_repair`)

| Metric | Value |
|---|---|
| `v1` Baseline | **PASS** (5/5 gates, `95.2%` coverage, `100.0%` required fields) |
| `v2` Repaired (`repair_on_drift_with_prior_ir`) | **FAIL** (`64.3%` coverage, `75.0%` v2 required fields, `18,915.3 ms`) |
| Historical Golden Gate | `0 / 1` passed (`expected class_uid=4002, got Some(0)`) |
| `v1` Mapped-Field Retention Gate (`>= 90%`) | **`20.0%` (3/15 retained, 12 dropped): FAIL** |
| Promotion Gate (`promotion_allowed`) | **`false`** *(hard regression gate correctly blocked promotion; see [`FINDINGS.md#bp-3`](FINDINGS.md))* |

---

## Adding a New Vendor Feed

1. Drop a new JSON fixture into `ocsf-forge/benchmarks/corpus/121_<your_feed_id>.json` following the documented schema:
   ```json
   {
     "id": "my_vendor_log",
     "category": "cat3_nested_polymorphic_json",
     "vendor": "My Vendor",
     "description": "Short description of wire structure and edge cases exercised.",
     "expected_format": "json",
     "expected_class_uids": [4002],
     "required_ocsf_fields": ["time", "src_endpoint.ip", "http_request.http_method"],
     "samples": ["... 6 to 12 varied synthetic samples (RFC 5737 IPs / RFC 2606 domains only) ..."],
     "drift_v2_samples": ["... optional v2 drifted samples to benchmark repair_on_drift_with_prior_ir ..."]
   }
   ```
   Supported `expected_format` values match `DetectedFormat` serde tags: `json`, `xml`, `apache_combined`, `apache_common`, `apache_error`, `nginx_combined`, `syslog`, `cef`, `leef`, `key_value`, `csv`, `unstructured_text`.
2. Verify corpus hygiene & run your new feed:
   ```bash
   python3 ocsf-forge/benchmarks/import_external_corpus.py --tier curated --verify-only
   ./ocsf-forge/benchmarks/run_benchmark.sh --offline --all --filter "my_vendor_log"
   ```
3. Re-generate `results/deterministic_scorecard.json` (core 40) or `results/deterministic_all_scorecard.json` (all committed feeds) with `--write-results` and update [`FINDINGS.md`](FINDINGS.md) if new breakpoints appear.

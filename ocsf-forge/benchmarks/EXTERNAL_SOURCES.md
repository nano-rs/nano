# External Log Corpus Sources & License Ledger

Every external telemetry fixture committed under [`corpus/`](corpus/) (`41_*.json` .. `120_*.json`) or materialized on demand via [`import_external_corpus.py`](import_external_corpus.py) (`--tier full`, **508 total feeds** = 40 core synthetic + 468 external vendor feeds) is imported **exclusively from commit-pinned repositories whose root `LICENSE` file has been programmatically verified as MIT or Apache-2.0**.

> **Fail-Closed License & Wire Authenticity Policy:** `import_external_corpus.py` verifies the actual `LICENSE` / `LICENSE.txt` file inside every cloned or offline fixture repository before reading a single sample. Repositories missing a `LICENSE` file, using unpinned branches/tags, or carrying non-MIT/Apache-2.0 terms (ELv2, SSPL, GPL/AGPL, CC-BY-NC, academic-only) are hard-rejected. Post-ingestion SIEM table exports (e.g., Azure Sentinel Log Analytics `_CL` / `*_s`/`*_d` KQL tables and `CommonSecurityLog` JSON rows) are also excluded — only authentic raw vendor wire formats (`SYSLOG`, `CEF`, `LEEF`, `KV`, `CSV`, `XML`, raw vendor `JSON`) are imported.

---

## Verified & Pinned Upstream Repositories

| Source Key | Repository | Verified License | Root License File | Pinned Commit SHA | Curated Feeds (`41..120`) | Full-External Feeds (`--tier full`) | Coverage Focus |
|---|---|---|---|---|---:|---:|---|
| `crowdsec` | [`crowdsecurity/hub`](https://github.com/crowdsecurity/hub) | **MIT** | `LICENSE` | `b4d67079d79e589603eae9728685750d358fe365` | 27 | 312 | Web/Proxy/WAF (Apache2, NGINX, Caddy, Coraza, ModSecurity, Traefik), SSH/Auth (SSHD, Authelia, Vaultwarden, Cowrie, Endlessh), Mail (Dovecot, Exim), DNS (BIND9), Firewalls/VPN (MikroTik, iptables, Charon IPsec), Databases/Apps (MariaDB, CouchDB, Supavisor, Laurel Auditd, SFTPGo, PureFTPd, Proxmox, Webmin, Grafana, Gitea) |
| `panther` | [`panther-labs/panther-analysis`](https://github.com/panther-labs/panther-analysis) | **Apache-2.0** | `LICENSE.txt` | `e9c67b0820fda3031778b116b58bc660bf7f2d03` | 37 | 71 | Cloud IAM/Audit/CSPM (AWS CloudTrail, GuardDuty, Security Hub, WAF, VPC Flow/DNS, S3, Bedrock, EKS; Azure Activity; GCP Audit & HTTP LB; Wiz), Identity/SSO/PAM (Okta, OneLogin, Duo Auth & Admin, Teleport), EDR/Host (CrowdStrike FDR, SentinelOne, Osquery), Email/Proxy/DNS (Proofpoint, Microsoft 365 Exchange, Netskope, Cisco Umbrella), Data/SaaS/AI (Databricks, MongoDB, GitHub, Google Workspace, Slack, Dropbox, DocuSign, Asana, Zendesk, Zoom, OpenAI, Anthropic) |
| `tenzir` | [`tenzir/library`](https://github.com/tenzir/library) | **Apache-2.0** | `LICENSE` | `1833cd32bc6d530eded3e7ef25f3f85db9cf1f5d` | 8 | 31 | Suricata EVE JSON, Zeek Network JSON, Microsoft Windows Event XML, Cloudflare Audit/HTTP JSON, Kunai Linux eBPF EDR, AWS CloudWatch VPC Flow NDJSON, OpenAI & Anthropic OTEL JSON |
| `splunk` | [`splunk/attack_data`](https://github.com/splunk/attack_data) | **Apache-2.0** | `LICENSE` | `dee658ae32f156770a85f1b50395158a961738de` | 8 | 54 | Windows Sysmon XML (`XmlWinEventLog`), Linux Auditd KV, Cisco ASA syslog, Cisco Secure Access Cloud Firewall CSV, Cisco Secure Firewall eStreamer CSV, Cisco Isovalent eBPF JSON, VMware ESXi syslog, NGINX Plus KV (plus IIS, AWS CloudTrail Lake OCSF, Sysmon for Linux, O365, Osquery, Suricata, Zeek in `--tier full`) |
| `azure_sentinel` | [`Azure/Azure-Sentinel`](https://github.com/Azure/Azure-Sentinel) | **MIT** | `LICENSE` | `6b8de9db21bbfa9d43094403b2b603b2d21b6b96` | — | 600+ | Enterprise SIEM vendor telemetry across Abnormal Security, Corelight, Netskope, Infoblox, Mimecast, Group-IB, Recorded Future, Wiz, BitSight, Zimperium, Illumio, Imperva WAF, Cisco ISE/Meraki/Firepower/WSA/ACI, Barracuda WAF, Check Point, Aruba ClearPass, Bitdefender, Citrix NetScaler, Alibaba Cloud, Oracle OCI, Darktrace, Vectra, VMware SASE |
| **Total External** | **5 verified repositories** | **MIT / Apache-2.0** | Verified root files | All 40-hex SHA pinned | **80** | **1,000+** | **Committed curated corpus stays compact (120 feeds / ~872 KiB in git); full 1,000+ feed corpus hosted in `gs://nano-ocsf-corpus`** |

---

## Attribution & Copyright Notices

Per the terms of the MIT and Apache-2.0 licenses, the following upstream notices apply to sanitized test fixtures derived from each repository:

1. **CrowdSecurity Hub (`crowdsecurity/hub`) — MIT License**
   - Copyright (c) 2025 CrowdSecurity
   - Source: `https://github.com/crowdsecurity/hub` @ `b4d67079d79e589603eae9728685750d358fe365`
   - License text verified in upstream `LICENSE`: MIT License (`Permission is hereby granted, free of charge, to any person obtaining a copy...`).
2. **Panther Analysis (`panther-labs/panther-analysis`) — Apache License 2.0**
   - Copyright Panther Labs, Inc. and contributors
   - Source: `https://github.com/panther-labs/panther-analysis` @ `e9c67b0820fda3031778b116b58bc660bf7f2d03`
   - License text verified in upstream `LICENSE.txt`: Apache License, Version 2.0, January 2004.
   - Modification note: Panther enrichment fields (`p_*`) were stripped and all samples underwent deterministic PII/IP/domain/secret sanitization for benchmark fixture use.
3. **Tenzir Library (`tenzir/library`) — Apache License 2.0**
   - Copyright Tenzir GmbH and contributors
   - Source: `https://github.com/tenzir/library` @ `1833cd32bc6d530eded3e7ef25f3f85db9cf1f5d`
   - License text verified in upstream `LICENSE`: Apache License, Version 2.0, January 2004.
   - Modification note: Selected raw vendor test inputs were extracted and sanitized deterministically.
4. **Splunk Attack Data (`splunk/attack_data`) — Apache License 2.0**
   - Copyright Splunk Inc. and contributors
   - Source: `https://github.com/splunk/attack_data` @ `dee658ae32f156770a85f1b50395158a961738de`
   - License text verified in upstream `LICENSE`: Apache License, Version 2.0, January 2004.
   - Modification note: Bounded prefixes of attack telemetry files were sampled and deterministically sanitized.
5. **Azure Sentinel (`Azure/Azure-Sentinel`) — MIT License**
   - Copyright (c) Microsoft Corporation
   - Source: `https://github.com/Azure/Azure-Sentinel` @ `6b8de9db21bbfa9d43094403b2b603b2d21b6b96`
   - License text verified in upstream `LICENSE`: MIT License.
   - Modification note: Sample files under `Sample Data/` and `Solutions/*/Sample Data/` were bounded-sampled (`<= 20` events per feed) and deterministically sanitized.

---

## Excluded / Rejected Sources (License Compliance Audit)

The following repositories were explicitly audited and **excluded** in `EXCLUDED_SOURCES` inside [`import_external_corpus.py`](import_external_corpus.py) (enforced by automated unit tests):

| Repository | Audit Status | Reason for Exclusion |
|---|---|---|
| `elastic/integrations` | **Rejected** | Licensed under Elastic License 2.0 (ELv2) / SSPL — non-OSI / incompatible with MIT/Apache-2.0 allowlist. |
| `logpai/loghub` | **Rejected** | Academic/research-only redistribution terms — not MIT or Apache-2.0. |
| `SEKOIA-IO/intake-formats` | **Rejected** | Audited at commit `27cb44791696a7690d8bbba031c23c7a3c8d9e11`: **no `LICENSE` file exists anywhere in the repository** (GitHub license API returns `null`; zero license grant in `README.md`, `CONTRIBUTING.md`, or `doc/`). Refused under fail-closed compliance policy. |
| `ocsf/examples` | **Rejected** | Audited at commit `ce0589ece917e9b9c018b795c8979ffb42072cad`: **no `LICENSE` file exists anywhere in the repository** (only `README.md` at root; GitHub license API returns `null`). Refused under fail-closed compliance policy. |

---

## Deterministic PII & Secret Sanitization Rules

Every imported raw log line passes through `sanitize_sample()` in [`import_external_corpus.py`](import_external_corpus.py) before serialization:

1. **IPv4 Sanitization (RFC 5737):** All non-private / non-loopback / non-link-local / non-RFC5737 public IPv4 addresses are deterministically hashed (SHA-256) into the three RFC 5737 documentation ranges (`192.0.2.1-253`, `198.51.100.1-253`, `203.0.113.1-253`). RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback, link-local, and existing RFC 5737 addresses are preserved.
2. **IPv6 Sanitization (RFC 3849):** All global unicast IPv6 addresses outside `2001:db8::/32` are deterministically rewritten into `2001:db8:<hash>::<hash>`. Timestamps (`HH:MM:SS`) and MAC addresses (`aa:bb:cc:dd:ee:ff`) are preserved intact.
3. **Email & Domain Redaction (RFC 2606):** Non-RFC2606 emails are deterministically mapped to `user-<hash>@corp-<hash>.example.com`. Non-allowlisted third-party hostnames/domains are mapped to `host-<hash>.example.net`, while technical cloud/schema namespaces (e.g., `amazonaws.com`, `schemas.microsoft.com`, `w3.org`, `example.com`) and file extensions (`.exe`, `.json`, `.dll`, etc.) are preserved so parser classification stays authentic.
4. **Secret & Credential Redaction + Hard Gate:** PEM private keys, AWS access keys (`AKIA*`, `ASIA*`, `ABIA*`, `ACCA*`), AWS account IDs in ARNs (rewritten to `000011112222`), GitHub tokens (`ghp_*`, `github_pat_*`), OpenAI/Anthropic/Stripe keys (`sk-*`), Google API keys (`AIza*`), Slack tokens (`xox*`), JWTs (`eyJ*.eyJ*.*`), `Bearer` / `Basic` authorization headers, and high-entropy credential key-value pairs are replaced with safe synthetic placeholders. A post-sanitization gate (`assert_no_secrets`) rejects any sample or fixture file still matching any forbidden secret pattern.
5. **Size & Clone Hygiene:** Upstream git clones occur strictly inside ephemeral `/tmp` directories (`tempfile.TemporaryDirectory`) and are deleted automatically upon exit. Committed fixtures (`ocsf-forge/benchmarks/corpus/`) stay strictly compact (**~872 KiB** on disk for all 120 feeds, well below the 4 MiB ceiling).

---

## Reproducing & Verifying Imports

```bash
# 1. Verify committed 120-feed corpus (schema, licenses, pinned SHAs, zero secrets, <= 4 MiB)
python3 ocsf-forge/benchmarks/import_external_corpus.py --tier curated --verify-only

# 2. Run stdlib unittest suite (zero network; tests all extractors, sanitizer, license gate, and committed corpus)
python3 -m unittest -v ocsf-forge/benchmarks/tests/test_import_external_corpus.py

# 3. Re-import curated 80 external feeds (41..120) from pinned MIT/Apache-2.0 SHAs
python3 ocsf-forge/benchmarks/import_external_corpus.py --tier curated --clean-imported

# 4. Materialize ALL 1,000+ feeds into /tmp/nano-ocsf-corpus and publish to GCS (`gs://nano-ocsf-corpus`)
python3 ocsf-forge/benchmarks/gcs_corpus.py materialize --out-dir /tmp/nano-ocsf-corpus --max-samples 20
python3 ocsf-forge/benchmarks/gcs_corpus.py publish --corpus-dir /tmp/nano-ocsf-corpus --bucket gs://nano-ocsf-corpus --version v1

# 5. Fetch SHA-256-verified corpus from GCS and run the $0 offline benchmark (release profile)
./ocsf-forge/benchmarks/run_benchmark.sh --offline --gcs gs://nano-ocsf-corpus
```

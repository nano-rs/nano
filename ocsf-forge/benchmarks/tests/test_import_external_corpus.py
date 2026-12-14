#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Stdlib unittest suite for `ocsf-forge/benchmarks/import_external_corpus.py`.

Exercises:
- Offline fixture extraction for all 4 verified MIT/Apache-2.0 upstream adapters
  (CrowdSec Hub, Panther Analysis, Tenzir Library, Splunk Attack Data).
- Deterministic PII & secret sanitization (RFC 5737 IPv4, RFC 3849 IPv6,
  RFC 2606 domains/emails, AWS/GitHub/OpenAI/Google/Slack/JWT/Bearer/PEM keys).
- Strict license allowlist & commit-SHA pinning enforcement (rejecting ELv2,
  SSPL, GPL, academic-only, missing LICENSE, and unpinned SHAs).
- Deterministic byte-identical output and non-mutation of core `01_*..40_*` feeds.
- End-to-end schema, size (<= 4 MiB), license, and zero-PII/secret validation
  of every committed JSON fixture in `ocsf-forge/benchmarks/corpus/`.
"""

from __future__ import annotations

import ipaddress
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

BENCHMARKS_DIR = Path(__file__).resolve().parent.parent
if str(BENCHMARKS_DIR) not in sys.path:
    sys.path.insert(0, str(BENCHMARKS_DIR))

import import_external_corpus as imp  # noqa: E402
import gcs_corpus as gcs  # noqa: E402

MIT_LICENSE_TEXT = """MIT License

Copyright (c) 2025 Example Contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software.
"""

APACHE2_LICENSE_TEXT = """                                 Apache License
                           Version 2.0, January 2004
                        http://www.apache.org/licenses/

   TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION
"""

ELV2_LICENSE_TEXT = """Elastic License 2.0 (ELv2)
Server Side Public License (SSPL) v1
"""

ACADEMIC_LICENSE_TEXT = """This log dataset is released for academic research only and non-commercial use only.
"""


def _write_file(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _build_offline_fixture_tree(root: Path) -> None:
    """Create a realistic offline multi-source fixture tree with valid MIT/Apache-2.0 licenses."""
    # 1. CrowdSec Hub (MIT)
    cs = root / "crowdsec"
    _write_file(cs / "LICENSE", MIT_LICENSE_TEXT)
    _write_file(
        cs / "parsers/s01-parse/crowdsecurity/nginx-demo-logs.yaml",
        'name: crowdsecurity/nginx-demo-logs\ndescription: "Parse demo NGINX access logs"\n',
    )
    cs_lines = "\n".join(
        [
            f'93.43.209.{10 + i} - alice{i}@realcorp.fr [08/Jun/2025:06:49:0{i} +0000] '
            f'"GET /api/v1/items/{i} HTTP/1.1" {200 + (i % 3) * 100} {512 + i * 17} '
            f'"https://portal.realcorp.fr/home" "Mozilla/5.0"'
            for i in range(8)
        ]
    )
    _write_file(cs / ".tests/nginx-demo-logs/nginx.log", cs_lines + "\n")

    # 2. Panther Analysis (Apache-2.0) — both flow JSON with trailing comma AND block YAML
    pa = root / "panther"
    _write_file(pa / "LICENSE.txt", APACHE2_LICENSE_TEXT)
    pa_yml_flow = """AnalysisType: rule
LogTypes:
  - Acme.CloudAudit
Tests:
  - Name: Flow event 1
    ExpectedResult: true
    Log:
      {
        "p_log_type": "Acme.CloudAudit",
        "p_event_time": "2025-01-01 00:00:00",
        "eventTime": "2025-01-01T00:00:01Z",
        "eventName": "CreateAccessKey",
        "sourceIPAddress": "198.18.42.10",
        "accessKeyId": "AKIAIOSFODNN7EXAMPLE",
        "userEmail": "jane.doe@secretcompany.io",
      }
  - Name: Flow event 2
    ExpectedResult: false
    Log:
      {
        "p_log_type": "Acme.CloudAudit",
        "eventTime": "2025-01-01T00:00:02Z",
        "eventName": "DeleteAccessKey",
        "sourceIPAddress": "8.8.4.4",
        "userEmail": "john.smith@secretcompany.io",
      }
  - Name: Flow event 3
    ExpectedResult: false
    Log:
      {
        "p_log_type": "Acme.CloudAudit",
        "eventTime": "2025-01-01T00:00:03Z",
        "eventName": "ListBuckets",
        "sourceIPAddress": "1.1.1.1",
        "userEmail": "ops@secretcompany.io",
      }
"""
    pa_yml_block = """AnalysisType: rule
LogTypes:
  - Acme.CloudAudit
Tests:
  - ExpectedResult: true
    Log:
      eventTime: "2025-01-01T00:00:04Z"
      eventName: UpdatePolicy
      sourceIPAddress: 45.33.32.156
      userEmail: admin@secretcompany.io
      p_any_ip_addresses:
        - 45.33.32.156
    Name: Block event 4
  - ExpectedResult: false
    Log:
      eventTime: "2025-01-01T00:00:05Z"
      eventName: AttachRolePolicy
      sourceIPAddress: 52.94.76.1
      userEmail: dev@secretcompany.io
    Name: Block event 5
  - ExpectedResult: false
    Log:
      eventTime: "2025-01-01T00:00:06Z"
      eventName: DetachRolePolicy
      sourceIPAddress: 104.16.132.229
      userEmail: sec@secretcompany.io
    Name: Block event 6
"""
    _write_file(pa / "rules/acme_rules/rule_flow.yml", pa_yml_flow)
    _write_file(pa / "rules/acme_rules/rule_block.yml", pa_yml_block)

    # 3. Tenzir Library (Apache-2.0) — concatenated multi-doc JSON + XML
    tz = root / "tenzir"
    _write_file(tz / "LICENSE", APACHE2_LICENSE_TEXT)
    suricata_docs = "\n".join(
        json.dumps(
            {
                "timestamp": f"2025-02-01T10:00:0{i}Z",
                "event_type": ["alert", "dns", "http", "tls", "flow", "ssh"][i],
                "src_ip": f"91.198.174.{10 + i}",
                "dest_ip": "10.0.0.5",
                "dest_port": 443 + i,
            },
            indent=2,
        )
        for i in range(6)
    )
    _write_file(tz / "suricata/tests/inputs/eve.json", suricata_docs + "\n")

    xml_events = "\n".join(
        f"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
        f"<System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>{4624 + i}</EventID>"
        f"<TimeCreated SystemTime='2025-02-01T10:00:0{i}Z'/></System>"
        f"<EventData><Data Name='IpAddress'>185.199.108.{10 + i}</Data>"
        f"<Data Name='TargetUserName'>user{i}@realdomain.de</Data></EventData></Event>"
        for i in range(6)
    )
    _write_file(tz / "microsoft/tests/inputs/security_batch.xml", xml_events + "\n")

    # 4. Splunk Attack Data (Apache-2.0) — local plain files (zero network LFS in offline mode)
    sp = root / "splunk"
    _write_file(sp / "LICENSE", APACHE2_LICENSE_TEXT)
    _write_file(
        sp / "datasets/attack_techniques/T1059/demo/demo.yml",
        """author: Demo
datasets:
- name: auditd_demo
  path: /datasets/attack_techniques/T1059/demo/auditd.log
  source: auditd
  sourcetype: auditd
""",
    )
    auditd_lines = "\n".join(
        f'type=SYSCALL msg=audit(173568960{i}.123:{100 + i}): arch=c000003e syscall=59 '
        f'success=yes exit=0 auid=1000 uid=0 comm="curl" exe="/usr/bin/curl" '
        f'addr=209.85.231.{10 + i} key="exec_monitor"'
        for i in range(6)
    )
    _write_file(sp / "datasets/attack_techniques/T1059/demo/auditd.log", auditd_lines + "\n")


class TestLicenseCompliance(unittest.TestCase):
    def test_pinned_sources_manifest_is_valid(self) -> None:
        self.assertGreaterEqual(len(imp.PINNED_SOURCES), 4)
        for src in imp.PINNED_SOURCES.values():
            imp.validate_source_manifest(src)
            self.assertIn(src.license, imp.ALLOWED_LICENSES)
            self.assertRegex(src.commit, r"^[0-9a-f]{40}$")

    def test_rejects_elv2_sspl_academic_and_missing_license(self) -> None:
        with self.assertRaises(imp.LicenseComplianceError):
            imp.detect_license_text(ELV2_LICENSE_TEXT)
        with self.assertRaises(imp.LicenseComplianceError):
            imp.detect_license_text(ACADEMIC_LICENSE_TEXT)
        with self.assertRaises(imp.LicenseComplianceError):
            imp.detect_license_text("GNU General Public License v3.0")

        with tempfile.TemporaryDirectory() as tmp:
            empty_repo = Path(tmp) / "unlicensed"
            empty_repo.mkdir()
            src = imp.UpstreamSource(
                key="unlic",
                repo="example/unlicensed",
                url="https://github.com/example/unlicensed.git",
                commit="a" * 40,
                license="MIT",
                license_file="LICENSE",
                copyright_notice="Example",
                extractor="crowdsec",
            )
            with self.assertRaises(imp.LicenseComplianceError):
                imp.verify_repo_license(empty_repo, src)

    def test_rejects_excluded_repos_and_unpinned_commits(self) -> None:
        for repo in ("elastic/integrations", "logpai/loghub", "SEKOIA-IO/intake-formats", "ocsf/examples"):
            bad_src = imp.UpstreamSource(
                key="bad",
                repo=repo,
                url=f"https://github.com/{repo}.git",
                commit="b" * 40,
                license="MIT",
                license_file="LICENSE",
                copyright_notice="Bad",
                extractor="crowdsec",
            )
            with self.assertRaises(imp.LicenseComplianceError):
                imp.validate_source_manifest(bad_src)

        unpinned = imp.UpstreamSource(
            key="unpinned",
            repo="example/ok",
            url="https://github.com/example/ok.git",
            commit="main",
            license="MIT",
            license_file="LICENSE",
            copyright_notice="Example",
            extractor="crowdsec",
        )
        with self.assertRaises(imp.LicenseComplianceError):
            imp.validate_source_manifest(unpinned)

    def test_detects_mit_and_apache2_accurately(self) -> None:
        self.assertEqual(imp.detect_license_text(MIT_LICENSE_TEXT), "MIT")
        self.assertEqual(imp.detect_license_text(APACHE2_LICENSE_TEXT), "Apache-2.0")


class TestSanitization(unittest.TestCase):
    def test_deterministic_ip_email_domain_and_secret_redaction(self) -> None:
        fake_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        raw = (
            'src=93.43.209.58 dst=10.20.30.40 rfc=198.51.100.7 v6=2606:4700:4700::1111 '
            'ts=12:34:56 mac=aa:bb:cc:dd:ee:ff user=jane.doe@privatecorp.fr '
            'host=vpn.privatecorp.fr aws=AKIAIOSFODNN7EXAMPLE '
            'gh=ghp_1234567890abcdef1234567890abcdef '
            'sk=sk-proj-1234567890abcdef1234567890abcdef '
            f'auth="Bearer {fake_jwt}" '
            'key="-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----" '
            'file=powershell.exe cloud=sts.amazonaws.com'
        )
        san1 = imp.sanitize_sample(raw)
        san2 = imp.sanitize_sample(raw)
        self.assertEqual(san1, san2, "sanitization must be 100% deterministic")
        self.assertEqual(imp.find_secret_violations(san1), [])

        # Public IP rewritten into RFC 5737; private/RFC5737 preserved.
        self.assertNotIn("93.43.209.58", san1)
        self.assertIn("10.20.30.40", san1)
        self.assertIn("198.51.100.7", san1)
        self.assertRegex(san1, r"src=(?:192\.0\.2|198\.51\.100|203\.0\.113)\.\d+")

        # Public IPv6 rewritten to RFC 3849; time & MAC preserved.
        self.assertNotIn("2606:4700:4700::1111", san1)
        self.assertIn("2001:db8:", san1)
        self.assertIn("ts=12:34:56", san1)
        self.assertIn("mac=aa:bb:cc:dd:ee:ff", san1)

        # Emails and private domains rewritten; technical file/cloud names preserved.
        self.assertNotIn("privatecorp.fr", san1)
        self.assertIn(".example.com", san1)
        self.assertIn(".example.net", san1)
        self.assertIn("powershell.exe", san1)
        self.assertIn("sts.amazonaws.com", san1)

        # Secrets stripped.
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", san1)
        self.assertNotIn("ghp_1234567890", san1)
        self.assertNotIn("sk-proj-1234567890", san1)
        self.assertNotIn("BEGIN RSA PRIVATE KEY", san1)
        self.assertNotIn("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", san1)

    def test_assert_no_secrets_rejects_raw_credentials(self) -> None:
        with self.assertRaises(imp.SecretHygieneError):
            imp.assert_no_secrets("token=AKIAIOSFODNN7EXAMPLE")
        with self.assertRaises(imp.SecretHygieneError):
            imp.assert_no_secrets("-----BEGIN OPENSSH PRIVATE KEY-----")


class TestOfflineExtractorsAndDeterminism(unittest.TestCase):
    def test_offline_end_to_end_extraction_and_byte_determinism(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixtures = root / "fixtures"
            _build_offline_fixture_tree(fixtures)

            out1 = root / "out1"
            out2 = root / "out2"
            # Plant a sentinel core feed 01_core.json to ensure clean_imported never touches <=40.
            sentinel = '{"id":"core_sentinel","preserved":true}\n'
            _write_file(out1 / "01_core_sentinel.json", sentinel)
            _write_file(out2 / "01_core_sentinel.json", sentinel)

            res1 = imp.run_import(
                tier="curated",
                out_dir=out1,
                source_keys=["crowdsec", "panther", "tenzir", "splunk"],
                offline_fixtures=fixtures,
                clean_imported=True,
            )
            res2 = imp.run_import(
                tier="curated",
                out_dir=out2,
                source_keys=["crowdsec", "panther", "tenzir", "splunk"],
                offline_fixtures=fixtures,
                clean_imported=True,
            )

            self.assertEqual(res1["written_count"], 5)
            self.assertEqual(res1["written_count"], res2["written_count"])
            self.assertEqual(res1["verified_licenses"], {
                "crowdsecurity/hub": "MIT",
                "panther-labs/panther-analysis": "Apache-2.0",
                "tenzir/library": "Apache-2.0",
                "splunk/attack_data": "Apache-2.0",
            })

            # Core feed untouched.
            self.assertEqual((out1 / "01_core_sentinel.json").read_text(encoding="utf-8"), sentinel)

            # Byte-identical deterministic output across both runs.
            files1 = sorted(p.name for p in out1.glob("*.json"))
            files2 = sorted(p.name for p in out2.glob("*.json"))
            self.assertEqual(files1, files2)
            for name in files1:
                self.assertEqual((out1 / name).read_bytes(), (out2 / name).read_bytes())

            # Inspect Panther feed: p_* stripped, flow + block YAML both parsed, zero secrets.
            panther_files = [p for p in out1.glob("*panther_acme_cloudaudit*.json")]
            self.assertEqual(len(panther_files), 1)
            pdata = json.loads(panther_files[0].read_text(encoding="utf-8"))
            self.assertEqual(pdata["expected_format"], "json")
            self.assertEqual(len(pdata["samples"]), 6)
            for s in pdata["samples"]:
                ev = json.loads(s)
                self.assertFalse(any(k.startswith("p_") for k in ev.keys()))
                self.assertNotIn("secretcompany.io", s)
                self.assertNotIn("AKIA", s)

            # Inspect Tenzir XML & Suricata JSON, CrowdSec Apache Combined, Splunk Auditd KV.
            by_id = {
                json.loads(p.read_text(encoding="utf-8"))["id"]: json.loads(p.read_text(encoding="utf-8"))
                for p in out1.glob("4*.json")
            }
            self.assertEqual(by_id["crowdsec_nginx_demo_logs"]["expected_format"], "apache_combined")
            self.assertEqual(by_id["tenzir_microsoft_windows_xml"]["expected_format"], "xml")
            self.assertEqual(by_id["tenzir_suricata_eve_json"]["expected_format"], "json")
            self.assertEqual(by_id["splunk_auditd"]["expected_format"], "key_value")

    def test_splunk_extractor_blocks_path_traversal_entries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_file(root / "outside_secret.log", "sensitive=line\n" * 10)
            sp = root / "splunk"
            _write_file(sp / "LICENSE", APACHE2_LICENSE_TEXT)
            _write_file(
                sp / "datasets/attack_techniques/T0000/evil/evil.yml",
                """datasets:
- name: traversal
  path: /../../../outside_secret.log
  sourcetype: evil:traversal
""",
            )
            feeds = imp.extract_splunk(
                sp,
                imp.PINNED_SOURCES["splunk"],
                tier="full",
                max_samples=6,
                min_samples=3,
                allow_network_lfs=False,
            )
            self.assertEqual(feeds, [])
            self.assertIsNone(imp._safe_repo_subpath(sp, "../../outside_secret.log"))
            self.assertIsNone(imp._safe_repo_subpath(sp, "datasets/a.log?token=1"))

    def test_azure_sentinel_extractor_handles_json_syslog_cef_and_csv_offline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            az = root / "azure_sentinel"
            _write_file(az / "LICENSE", MIT_LICENSE_TEXT)

            # 1. Native vendor JSON array under Sample Data/Custom
            abnormal_events = [
                {
                    "caseId": 100 + i,
                    "severity": "HIGH",
                    "affectedEmployee": f"victim{i}@realbank.io",
                    "srcIp": f"93.43.209.{10 + i}",
                    "firstObserved": f"2026-01-01T10:00:0{i}Z",
                }
                for i in range(5)
            ]
            _write_file(
                az / "Sample Data/Custom/ABNORMAL_CASES_CL.json",
                json.dumps(abnormal_events, indent=2),
            )

            # 2. Sentinel SyslogMessage wrapper JSON -> unwrapped raw wire logs
            ise_events = [
                {
                    "TenantId": "9143fd29-fe92-43be-93e9-3f0a4bcaeef4",
                    "SourceSystem": "Linux",
                    "HostName": "ciscoise01",
                    "SyslogMessage": (
                        f"35:4{i}.035 +00:00 041853515{i} 5200 NOTICE Passed-Authentication: "
                        f"Device IP Address=10.10.10.{10 + i}, User-Name=user{i}@realbank.io, Protocol=Radius"
                    ),
                }
                for i in range(5)
            ]
            _write_file(az / "Sample Data/Syslog/CiscoISEEvent.json", json.dumps(ise_events))

            # 3. ASIM CSV with RawData CEF column + structured KQL CSV without RawData
            cef_rows = ["TenantId,SourceSystem,RawData"] + [
                f'00000000-0000-0000-0000-000000000000,RestAPI,"<134>Mar  1 16:23:1{i} fw01 CEF:0|Cisco|Firepower|6.0|RNA:1003|CONN|7|src=45.33.32.{10 + i} dst=10.0.0.5 act=Block"'
                for i in range(5)
            ]
            _write_file(az / "Sample Data/ASIM/Cisco_Firepower_IngestedLogs.csv", "\n".join(cef_rows) + "\n")

            kql_rows = ["TenantId,TimeGenerated [UTC],ClientIP_s,Method_s,URL_s,HTTPStatus_s"] + [
                f"00000000-0000-0000-0000-000000000000,2026-01-01T00:00:0{i}Z,8.8.4.{10 + i},GET,/api/v{i},200"
                for i in range(5)
            ]
            _write_file(az / "Sample Data/ASIM/Barracuda_WAF_IngestedLogs.csv", "\n".join(kql_rows) + "\n")

            # Skipped non-telemetry files (Feeds / Watchlists / Schemas)
            _write_file(az / "Sample Data/Feeds/IOC.csv", "ip,score\n1.2.3.4,100\n" * 6)
            _write_file(az / "Sample Data/ASIM/Foo_Schema.csv", "col,type\na,string\n" * 6)

            out = root / "out"
            res = imp.run_import(
                tier="full",
                out_dir=out,
                source_keys=["azure_sentinel"],
                offline_fixtures=root,
                max_samples=10,
            )
            self.assertEqual(res["verified_licenses"], {"Azure/Azure-Sentinel": "MIT"})
            # Authentic raw JSON, unwrapped SyslogMessage, and unwrapped RawData CEF are kept;
            # post-ingestion Sentinel KQL CSV table (`Barracuda_WAF_IngestedLogs.csv`) is excluded.
            self.assertEqual(res["written_count"], 3)

            by_id = {
                json.loads(p.read_text(encoding="utf-8"))["id"]: json.loads(p.read_text(encoding="utf-8"))
                for p in out.glob("*.json")
            }
            self.assertIn("sentinel_abnormal_cases_cl", by_id)
            self.assertEqual(by_id["sentinel_abnormal_cases_cl"]["expected_format"], "json")
            self.assertIn("sentinel_syslog_ciscoiseevent", by_id)
            self.assertIn("Passed-Authentication", by_id["sentinel_syslog_ciscoiseevent"]["samples"][0])
            self.assertIn("sentinel_asim_cisco_firepower_ingestedlogs", by_id)
            self.assertEqual(by_id["sentinel_asim_cisco_firepower_ingestedlogs"]["expected_format"], "cef")
            self.assertNotIn("sentinel_asim_barracuda_waf_ingestedlogs", by_id)

            # Validate GCS manifest + SHA-256 verifier + synthetic feeds emission (4 nightmare + 4 AI/LLM gateway)
            written_nm = gcs.write_nightmare_feeds(out)
            self.assertEqual(len(written_nm), 8)
            manifest = gcs.build_manifest(out, bucket="gs://nano-ocsf-corpus", version="v1")
            self.assertEqual(manifest["total_feeds"], 11)
            gcs.verify_directory_against_manifest(
                out, manifest, [e["filename"] for e in manifest["feeds"]]
            )
            readme = gcs.render_bucket_readme(manifest)
            self.assertIn("gs://nano-ocsf-corpus", readme)
            self.assertIn("Azure/Azure-Sentinel", readme)

    def test_synthetic_nightmare_and_ai_gateway_feeds_materialize_cleanly(self) -> None:
        expected_nightmare_ids = {
            "nightmare_proofpoint_pod_email",
            "nightmare_proofpoint_dlp_itm",
            "nightmare_o365_ual_nested",
            "nightmare_wineventlog_classic_text",
        }
        expected_ai_specs = {
            "ai_litellm_proxy_gateway": [6003],
            "ai_aws_bedrock_invocation": [6003],
            "ai_cloudflare_kong_gateway": [4002, 6003],
            "ai_otel_genai_mcp_agent": [6003],
        }
        expected_all_ids = expected_nightmare_ids | set(expected_ai_specs.keys())

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "synthetic"
            written = gcs.write_nightmare_feeds(out, start_index=1001)
            self.assertEqual(len(written), 8)
            self.assertEqual(len(gcs.NIGHTMARE_SYNTHETIC_FEEDS), 8)
            self.assertEqual(len(gcs.AI_GATEWAY_SYNTHETIC_FEEDS), 4)

            manifest = gcs.build_manifest(out, bucket="gs://nano-ocsf-corpus", version="v1")
            self.assertEqual(manifest["total_feeds"], 8)
            self.assertEqual(manifest["by_source"], {"nano-ocsf-synthetic": 8})
            self.assertEqual(manifest["by_authenticity"], {"native_raw": 8})
            gcs.verify_directory_against_manifest(
                out, manifest, [e["filename"] for e in manifest["feeds"]]
            )

            seen_ids: set[str] = set()
            for fp in written:
                raw_text = fp.read_text(encoding="utf-8")
                imp.assert_no_secrets(raw_text, context=fp.name)
                data = json.loads(raw_text)
                fid = data["id"]
                seen_ids.add(fid)

                self.assertEqual(data["source_repo"], "nano-ocsf-synthetic")
                self.assertEqual(data["source_license"], "Apache-2.0")
                self.assertEqual(data["wire_authenticity"], "native_raw")
                self.assertEqual(gcs.classify_wire_authenticity(data), "native_raw")
                self.assertIn(data["category"], imp.CANONICAL_CATEGORIES)
                self.assertEqual(len(data["samples"]), 6, f"{fid}: expected 6 samples")

                for sample in data["samples"]:
                    self.assertEqual(
                        imp.find_secret_violations(sample),
                        [],
                        f"{fid}: secret violation in sample",
                    )
                    for m in imp.IPV4_RE.finditer(sample):
                        ip = ipaddress.IPv4Address(m.group(1))
                        self.assertTrue(
                            imp._is_safe_ipv4(ip),
                            f"{fid}: unsanitized public IPv4 {ip}",
                        )
                    for m in imp.EMAIL_RE.finditer(sample):
                        dom = m.group(2).lower()
                        self.assertTrue(
                            dom.endswith(("example.com", "example.net", "example.org")),
                            f"{fid}: unsanitized email domain {m.group(0)}",
                        )
                    if data["expected_format"] == "json":
                        parsed = json.loads(sample)
                        self.assertIsInstance(parsed, dict, f"{fid}: sample must be JSON object")

                if fid in expected_ai_specs:
                    self.assertEqual(data["expected_format"], "json")
                    self.assertEqual(data["expected_class_uids"], expected_ai_specs[fid])
                    for sample in data["samples"]:
                        parsed = json.loads(sample)
                        if fid == "ai_otel_genai_mcp_agent":
                            for obj_key in ("gen_ai", "mcp", "guardrail"):
                                self.assertIn(obj_key, parsed, f"{fid}: missing {obj_key}")
                                self.assertIsInstance(parsed[obj_key], dict)
                            self.assertIn("request", parsed["gen_ai"])
                            self.assertIn("agent", parsed["gen_ai"])
                            self.assertIn("tool", parsed["gen_ai"])
                            self.assertRegex(parsed["trace_id"], r"^[0-9a-f]{32}$")
                            self.assertRegex(parsed["span_id"], r"^[0-9a-f]{16}$")
                            self.assertTrue(parsed["src_ip"].startswith("192.0.2."))
                            self.assertTrue(parsed["user"]["email"].endswith(".example.com"))

            self.assertEqual(seen_ids, expected_all_ids)


class TestCommittedCorpusValidation(unittest.TestCase):
    def test_committed_corpus_schema_size_licenses_and_zero_pii(self) -> None:
        corpus_dir = BENCHMARKS_DIR / "corpus"
        summary = imp.verify_corpus_directory(
            corpus_dir,
            min_samples=6,
            max_total_bytes=4 * 1024 * 1024,
        )
        self.assertGreaterEqual(
            summary["total_feeds"],
            100,
            f"expected >= 100 committed feeds (40 core + 60+ imported), got {summary['total_feeds']}",
        )
        self.assertLessEqual(summary["total_bytes"], 4 * 1024 * 1024)
        self.assertEqual(set(summary["categories"].keys()), imp.CANONICAL_CATEGORIES)

        pinned_by_repo = {src.repo: src for src in imp.PINNED_SOURCES.values()}
        ip_re = imp.IPV4_RE
        email_re = imp.EMAIL_RE

        imported_count = 0
        for fp in sorted(corpus_dir.glob("*.json")):
            num = int(fp.name.split("_", 1)[0])
            data = json.loads(fp.read_text(encoding="utf-8"))
            if num <= 40:
                continue
            imported_count += 1
            repo = data.get("source_repo")
            self.assertIn(repo, pinned_by_repo, f"{fp.name}: unapproved source_repo {repo!r}")
            expected_src = pinned_by_repo[repo]
            self.assertEqual(data.get("source_license"), expected_src.license)
            self.assertEqual(data.get("source_commit"), expected_src.commit)

            for sample in data["samples"]:
                self.assertEqual(imp.find_secret_violations(sample), [], f"{fp.name}: secret violation")
                for m in ip_re.finditer(sample):
                    ip = ipaddress.IPv4Address(m.group(1))
                    self.assertTrue(
                        imp._is_safe_ipv4(ip),
                        f"{fp.name}: unsanitized public IPv4 {ip}",
                    )
                for m in email_re.finditer(sample):
                    dom = m.group(2).lower()
                    self.assertTrue(
                        dom.endswith(("example.com", "example.net", "example.org")),
                        f"{fp.name}: unsanitized email domain {m.group(0)}",
                    )

        self.assertGreaterEqual(imported_count, 60)


if __name__ == "__main__":
    unittest.main()

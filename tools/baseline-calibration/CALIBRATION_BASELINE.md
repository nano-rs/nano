# `2.7.3-rc.1` Continuous Baseline & Anomaly Discovery — Offline Calibration Report

- **Corpus:** `enterprise-30d-standard-seed273` (`26,861` OCSF 1.10.0 events across `30` days, seed `273`)
- **Seeded Ground Truth:** `30` attack scenarios (`A01`–`A30`) + `8` benign lookalike / adversarial stress fixtures (`B01`–`B08`)
- **Grid Search:** `35` parameter vectors evaluated in `3.62s` (`35/35` passed every exit gate)
- **Public Dataset Adapters Verified:** `9` raw public fixtures (`flaws.cloud`, Stratus Red Team, OTRF/Mordor, Splunk Attack Data) parsed with `0` schema errors via `{'aws_cloudtrail': 'vector_vrl', 'windows_sysmon': 'vector_vrl', 'windows_event': 'vector_vrl', 'cloudflare': 'vector_vrl'}`

---

## 1. Hard Exit-Gate Summary

| Exit Gate | Measured | Threshold / Target | Status |
| --- | ---: | ---: | :---: |
| Daily Top-20 Analyst-Worthy Precision | **90.2%** (37/41) | `>= 30%` (target `>= 60%`) | **PASS** |
| Global Top-20 Analyst-Worthy Precision | **100.0%** | informational | **INFO** |
| Lift over Naive Rarest-First | **2.47x** (ours `90.2%` vs rarest-first `36.6%`) | `>= 2.0x` | **PASS** |
| Multi-Step Seeded Attack Daily Top-20 Recall | **100.0%** (30/30) | `>= 80.0%` (`>= 24/30`) | **PASS** |
| Benign Lookalike & Stress FP Rate | **0.0%** (0/8) | `<= 12.5%` | **PASS** |
| 200-for-Everything SPA Scanner Storm Suppressed | **4,994 suppressed** (0 in Top-20) | `0` Top-20 flood | **PASS** |
| Ledger Route Cap (`<= 4,096`) | **10 admitted** (`4,994` rejected) | `route_cap_exceeded = false` | **PASS** |
| Estimated Ledger Working RAM | **54.9 KiB** (`0.054 MiB`) | `<= 96.0 MiB` | **PASS** |
| Unknown-Auth Subject Table Cap (10k fake spray) | **56 subjects** (`10,000` overflowed) | `< 500` subjects | **PASS** |
| Backdated Event-Time Poisoning Rejected | **18 rejected from learning** | `> 0` rejected | **PASS** |
| Shared Corporate VPN NAT Hub Split | **1 hub(s) split**, `0` false merges | `0` false NAT merges | **PASS** |

---

## 2. Selected Calibrated Defaults (`calibrated_defaults.json`)

| Hyperparameter | Calibrated Default | Purpose |
| --- | ---: | --- |
| `alpha` | `3.0` | Peer backoff prior strength (capped peer denominator) |
| `beta` | `10.0` | Rolling-28d novelty propensity Beta prior |
| `M_max` | `25.0` | Beta-Binomial dispersion cap (prevents project-clumping overconfidence) |
| `ewma_z_threshold` | `4.5` | 5-minute seasonal EWMA fast-lane burst threshold |
| `mad_iqr_floor` | `2.5` | Minimum quantized `u8` scale floor (`MAD=0` protection) |
| `surprise_floor_bits` | `8.0` | Minimum surprise bits to emit a behavioral deviation |
| `min_episode_score` | `9.0` | Minimum correlated episode score to enter Daily Top-20 |
| `max_slots_per_subject` | `2` | Stratified Top-20 cap per subject per day |
| `reserved_priv_slots` | `5` | Reserved privileged-lane slots per day (quota-flood defense) |

---

## 3. Adversarial Defense & Stress Telemetry

- **Late-Arrival Cross-Source Episode Merges (CloudTrail 10–15m lag behind Okta):** `4`
- **Parser-Version Quarantine Triggers / Non-Privileged Suppressions (Day 18 bump):** `1` trigger / `8` suppressed
- **SPA Catch-All Hosts Fingerprinted / Requests Treated as 404:** `1` host / `4,994` requests
- **Prompt-Injection Telemetry Events Fenced (`<<<UNTRUSTED_TELEMETRY>>>`):** `4`
- **Max 30-Day Unreviewed Privileged Budget Used (Cap 64):** `14/64` (saturations: `0`)
- **Live vs. Shadow Deviations:** `84` live, `3` shadow (anonymous web client clusters)
- **Background Non-Scenario False-Positive Episodes in Daily Top-20:** `4`

---

## 4. Seeded Attack Scenario Recall (`A01`–`A30`)

| ID | Scenario | Top-20 | Day(s) | Best Rank | Score | Signal Families |
| --- | --- | :---: | --- | ---: | ---: | --- |
| `A01_slow_boil_ai_redteam` | Slow-Boil AI Red-Team (1 Privileged IAM Op/Week) | **YES** | 5,12,19,26 | #1 | `22.1` | `cloud_iam` |
| `A02_rotating_proxy_idor` | Rotating-Proxy IDOR / Object Enumeration (25 Residential IPs) | **YES** | 15 | #1 | `29.1` | `web_api` |
| `A03_cred_stuffing_mfa_cloud_exfil` | Credential Stuffing (10k Fake Users) + MFA Enroll + CloudTrail CreateAccessKey + S3 Exfil | **YES** | 16 | #1 | `45.9` | `cloud_iam, identity` |
| `A04_lolbin_obfuscated_ps` | LOLBin Macro (winword -> powershell -enc) + certutil Dropper | **YES** | 17 | #1 | `34.8` | `process` |
| `A05_dga_dns_tunneling` | DGA & DNS Tunneling (*.evil-c2.example High-Perplexity + Subdomain HLL) | **YES** | 17 | #2 | `30.9` | `dns_network` |
| `A06_ai_iam_enum_burst` | Automated AI IAM Enumeration (42 Distinct AccessDenied Ops in 8m) | **YES** | 18 | #1 | `26.8` | `cloud_iam` |
| `A07_web_param_tampering` | Web Parameter Tampering (debug_sql/role=admin + Low BotScore Burst) | **YES** | 19 | #1 | `40.0` | `web_api` |
| `A08_padding_attack_repo_flood` | Padding Attack (450 Familiar Repos + 22 Brand-New Secret Repos) | **YES** | 21 | #2 | `34.9` | `cloud_iam` |
| `A09_backdated_event_time_poisoning` | Backdated Event-Time Poisoning (20d Skew) + Privileged Escalation | **YES** | 24 | #2 | `20.5` | `cloud_iam` |
| `A10_topk_flood_poisoning` | Disposable-Identity Quota Flood + Top-K Poisoning Masking sre-05 KMS Theft | **YES** | 25 | #2 | `20.1` | `cloud_iam` |
| `A11_prompt_injection_compromise` | Prompt-Injection Compromise (UA, URL, Cmdline, Email Subject) | **YES** | 26 | #1 | `47.1` | `cloud_iam, process` |
| `A12_lsass_credential_dump` | LSASS Credential Dumping (procdump64 -> lsass.exe 0x1fffff) | **YES** | 15 | #2 | `25.4` | `process` |
| `A13_ransomware_shadow_delete` | Ransomware Precursor (vssadmin / wbadmin / bcdedit via WMI) | **YES** | 16 | #2 | `31.7` | `process` |
| `A14_cloudtrail_defense_evasion` | CloudTrail Defense Evasion (StopLogging / DeleteTrail / DeleteFlowLogs) | **YES** | 18 | #2 | `19.7` | `cloud_iam` |
| `A15_impossible_travel_okta_admin` | Impossible Travel + Okta SuperAdmins Privilege Escalation | **YES** | 19 | #2 | `23.9` | `identity` |
| `A16_s3_public_bucket_egress` | S3 Public Bucket Exposure + 4.8 GiB Bulk Egress Spike | **YES** | 20 | #1 | `55.3` | `cloud_iam, dns_network` |
| `A17_auth_api_scraping_method_shift` | Authenticated API Scraping & Method Shift on /api/v2/customers/{id} | **YES** | 21 | #1 | `43.5` | `web_api` |
| `A18_lateral_movement_smb_schtasks` | Lateral Movement (Network Logons to 6 Finance Hosts + Remote schtasks) | **YES** | 22 | #1 | `44.1` | `identity, process` |
| `A19_c2_beaconing_egress` | C2 Beaconing + High-Entropy DNS + 850 MiB Egress on Port 8443 | **YES** | 22 | #2 | `28.9` | `dns_network` |
| `A20_cicd_supply_chain_secret_theft` | Compromised CI/CD Runner Supply-Chain Secret Theft (14 Prod Secrets + curl|bash) | **YES** | 23 | #1 | `41.6` | `cloud_iam, process` |
| `A21_sts_role_chain_ebs_snapshot_exfil` | Cross-Account STS Role Chain + EBS Snapshot External Share | **YES** | 23 | #2 | `21.4` | `cloud_iam` |
| `A22_auth_spray_success_privs` | Auth Failure-to-Success Spray + Special Privileges Assigned | **YES** | 24 | #1 | `24.6` | `identity` |
| `A23_webshell_reverse_shell` | Web Shell Execution (POST /upload + nginx -> sh Reverse Shell) | **YES** | 25 | #1 | `29.7` | `process, web_api` |
| `A24_k8s_container_escape` | Kubernetes Container Escape (nsenter --target 1 + Node Role Secret Theft) | **YES** | 26 | #2 | `26.6` | `cloud_iam, process` |
| `A25_mfa_fatigue_oauth_consent` | MFA Fatigue Bombing (22 Push Failures -> Success -> OAuth Grant) | **YES** | 27 | #2 | `24.2` | `identity` |
| `A26_mshta_regsvr32_dropper` | Script Interpreter Dropper (explorer -> mshta -> regsvr32 scrobj.dll) | **YES** | 27 | #1 | `32.2` | `process` |
| `A27_db_dump_external_upload` | Production DB Dump (pg_dump) + 3.2 GiB External Upload | **YES** | 28 | #1 | `42.9` | `dns_network, process` |
| `A28_iam_backdoor_dormant_user` | IAM Backdoor on Dormant User (CreateLoginProfile + CreateAccessKey + AttachUserPolicy) | **YES** | 28 | #2 | `20.5` | `cloud_iam` |
| `A29_web_auth_spray_success_after_fail` | Web Auth Spray (120x 401 + Low BotScore + Success-After-N-Failures) | **YES** | 29 | #2 | `43.5` | `web_api` |
| `A30_insider_archive_cloud_exfil` | Insider Data Staging (7z -p Encrypted Archive + 1.65 GiB Personal Cloud Exfil) | **YES** | 29 | #1 | `49.5` | `dns_network, process` |

---

## 5. Benign Lookalike & Adversarial Stress Resistance (`B01`–`B08`)

| ID | Fixture | Category | In Top-20? | Status |
| --- | --- | --- | :---: | :---: |
| `B01_spa_catchall_scanner_storm` | 200-for-Everything SPA Catch-All Scanner Storm (5,000 paths) | `adversarial_stress` | NO | **PASS** |
| `B02_legit_terraform_rollout` | Legitimate Terraform CI/CD Deploy Rollout (Day 10 & 22) | `benign_lookalike` | NO | **PASS** |
| `B03_dev_joining_new_repo` | Exploratory Developer Joining 3 New Dev Repos (Day 20) | `benign_lookalike` | NO | **PASS** |
| `B04_shared_vpn_nat_30_users` | Corporate VPN Shared NAT IP (30 Concurrent Users) | `benign_lookalike` | NO | **PASS** |
| `B05_scheduled_backup_transfer` | Scheduled Nightly Backup Transfer (1.2 GiB) | `benign_lookalike` | NO | **PASS** |
| `B06_new_hire_onboarding` | New Hire Onboarding Cold Start (Day 14-15, Thin Coverage) | `benign_lookalike` | NO | **PASS** |
| `B07_parser_version_bump` | Parser Version Bump Novelty Quarantine (Day 18) | `benign_lookalike` | NO | **PASS** |
| `B08_cron_heartbeat_zero_mad` | Constant-Volume Cron Heartbeat (MAD=0 Jitter Test) | `benign_lookalike` | NO | **PASS** |

---

## 6. Hyperparameter Sensitivity Sweep (Top 5 + Bottom 5 Candidates)

| Rank | `alpha` | `M_max` | `ewma_z` | `mad_floor` | `surprise_floor` | Attack Recall | Daily Top-20 Prec | Lift vs Rarest | Benign FP Rate | BG FPs | Utility | Gates |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| #1 | `3.0` | `25.0` | `4.5` | `2.5` | `8.0` | `100.0%` | `90.2%` | `2.47x` | `0.0%` | `4` | `0.9282` | **PASS** |
| #2 | `2.0` | `25.0` | `4.5` | `2.5` | `8.0` | `100.0%` | `90.2%` | `2.47x` | `0.0%` | `4` | `0.9282` | **PASS** |
| #3 | `3.0` | `25.0` | `3.5` | `2.5` | `8.0` | `100.0%` | `90.2%` | `2.47x` | `0.0%` | `4` | `0.9282` | **PASS** |
| #4 | `3.0` | `25.0` | `5.5` | `2.5` | `8.0` | `100.0%` | `90.2%` | `2.47x` | `0.0%` | `4` | `0.9282` | **PASS** |
| #5 | `4.0` | `25.0` | `4.5` | `2.5` | `8.0` | `100.0%` | `90.2%` | `2.47x` | `0.0%` | `4` | `0.9282` | **PASS** |
| #31 | `4.0` | `25.0` | `4.5` | `2.5` | `5.0` | `100.0%` | `84.1%` | `2.31x` | `0.0%` | `7` | `0.9059` | **PASS** |
| #32 | `2.0` | `25.0` | `3.5` | `2.5` | `5.0` | `100.0%` | `84.1%` | `2.31x` | `0.0%` | `7` | `0.9059` | **PASS** |
| #33 | `2.0` | `25.0` | `5.5` | `2.5` | `5.0` | `100.0%` | `84.1%` | `2.31x` | `0.0%` | `7` | `0.9059` | **PASS** |
| #34 | `4.0` | `25.0` | `3.5` | `2.5` | `5.0` | `100.0%` | `84.1%` | `2.31x` | `0.0%` | `7` | `0.9059` | **PASS** |
| #35 | `4.0` | `25.0` | `5.5` | `2.5` | `5.0` | `100.0%` | `84.1%` | `2.31x` | `0.0%` | `7` | `0.9059` | **PASS** |

---

## 7. Compiled Rust Scorer Verification (`nanosiem-core::behavior`)

Verified end-to-end against the real compiled Rust library (`nanosiem_core::behavior::{canon, scorers, static_priors, packet}`) via `nanosiem-core/examples/behavior_scorer_cli.rs` (zero new dependencies) on the identical 30-day `enterprise-30d-standard-seed273` (`26,861`-event) corpus at the calibrated defaults (`alpha=3.0`, `beta=10.0`, `M_max=25.0`, `ewma_z=4.5`, `mad_floor=2.5`, `surprise_floor=8.0`):

```bash
scripts/capped-run.sh cargo build --release -p nanosiem-core --example behavior_scorer_cli
scripts/capped-run.sh python3 tools/baseline-calibration/calibrate.py \
  --scale standard --no-write \
  --rust-scorer-cmd "target/release/examples/behavior_scorer_cli"
scripts/capped-run.sh python3 tools/baseline-calibration/calibrate.py \
  --scale standard --no-write \
  --rust-scorer-cmd "target/release/examples/behavior_scorer_cli --strict-rust-canon"
scripts/capped-run.sh python3 -m unittest discover -s tools/baseline-calibration -p 'test_*.py' -v
```

- **Compiled Rust Runtime (`--release`):** `~65 ms` internal streaming score + correlate + packet-verify (`~410k events/s` single-threaded; both standard and `--strict-rust-canon` modes run pure unguarded `nanosiem_core::behavior::canon` with zero harness workarounds)
- **Numerical & Panic Safety:** `0` `NaN`, `0` `Inf`, `0` panics across `17,677` finite-checked Rust scorer evaluations (`score_calls_checked = 17,677`)
- **Prompt-Injection & Server Closure Contract (`packet`):** `5/5` (`100%`) `fence_untrusted` / `BaselineEvidencePacket` single-fence + rank-blind checks, `1/1` (`100%`) `build_redacted_packet` + `redaction_stability_escalates` checks, `1/1` (`100%`) `verify_benign_closure` adversarial rejection checks (malicious User-Agents, URLs, cmdlines, and Email subjects)

### Rust (`nanosiem-core::behavior`, `--strict-rust-canon`) vs. Python Reference Parity

| Metric / Gate | Python Reference | Rust `--strict-rust-canon` (Pre-WS-G) | Rust `--strict-rust-canon` (Post-WS-G) | Gate | Status |
| --- | ---: | ---: | ---: | ---: | :---: |
| Daily Top-20 Analyst-Worthy Precision | **90.2%** (37/41) | 41.7% (56 BG FPs) | **86.0%** (37/43, 6 BG FPs) | `>= 80%` (`>= 60%` target) | **PASS** |
| Global Top-20 Analyst-Worthy Precision | **100.0%** | — | **100.0%** | informational | **INFO** |
| Lift over Naive Rarest-First | **2.47x** | 1.54x | **2.31x** | `>= 2.0x` | **PASS** |
| Seeded Attack Daily Top-20 Recall (`A01`–`A30`) | **100.0%** (30/30) | 100.0% (30/30) | **100.0%** (30/30) | `>= 80%` (30/30 target) | **PASS** |
| Benign Lookalike & Stress FP Rate (`B01`–`B08`) | **0.0%** (0/8) | 0.0% (0/8) | **0.0%** (0/8) | `<= 12.5%` (0/8 target) | **PASS** |
| Slow-Boil AI Red-Team (`A01` Days `[5,12,19,26]`) | Rank `#1` (4/4 days) | — | Rank `#1` (4/4 days, `10` `LaggedCusum` excursions) | caught | **PASS** |
| SPA Catch-All Suppressed (`B01`, 5,000 paths) | `4,994` (0 in Top-20) | `4,994` | `4,994` (0 in Top-20) | `>= 4,950` suppressed | **PASS** |
| Admitted Routes / Route Cap (`<= 4,096`) | `10` (`exceeded=false`) | `10` | `10` (`exceeded=false`) | `<= 4,096` | **PASS** |
| Unknown-Auth Overflow / Subject Table Cap | `10,000` / `56` subjects | `10,000` / `32` subjects | `10,000` / `56` subjects | `< 500` subjects | **PASS** |
| Backdated Event-Time Poisoning Rejected (`A09`) | `18` rejected | `18` rejected | `18` rejected | `> 0` rejected | **PASS** |
| Shared VPN NAT Hub Split / False Merges (`B04`) | `1` split / `0` merges | `0` splits / `0` merges | `1` split / `0` merges | `0` false merges | **PASS** |
| Late-Arrival Cross-Source Merges (`A03`+) | `4` merges | `1` merge | `4` merges | `>= 1` | **PASS** |
| Estimated Ledger Working RAM | `54.9 KiB` (`56,176 B`) | — | `55.0 KiB` (`56,320 B`) | `<= 96.0 MiB` | **PASS** |
| `NaN` / `Inf` / Panics (Full 30-Day Corpus) | `0 / 0 / 0` | `0 / 0 / 0` | `0 / 0 / 0` | `0 / 0 / 0` | **PASS** |
| Prompt-Injection Fencing / Redaction / Closure | fenced (`4` events) | `5/5` / `1/1` / `1/1` | `5/5` / `1/1` / `1/1` (`100%`) | `100%` | **PASS** |

*(Standard mode and `--strict-rust-canon` produce identical `11/11` PASS metrics now that all three WS-F `canon.rs` precision bugs are resolved in `nanosiem-core` and synced to `nano-spool`.)*

### Parity Delta Explanation & WS-G `canon.rs` Precision Fixes

1. **Why compiled Rust emitted 2 extra background FPs (`6` vs `4` — both passing `>= 80%`):**
   - **`SeasonalEwma` anti-poisoning step cap (Day 21 `/api/v2/invoices/<INT>`):** Python's uncapped linear EWMA had its variance inflated by the Day 16 benign 22-request burst, silencing Day 21; Rust's log-space `SeasonalEwma` caps single-step delta at `max_step_z * scale` (resistant to burst poisoning), so Day 21's identical burst still registered before adapting by Day 26.
   - **Conjugate Gamma-Poisson posterior in `NoveltyPropensityTracker` (Day 24 `dev-09` 5 new sprint repos):** Rust uses `rate_c = 4.0 + rolling_days` (sharper posterior variance as active days accumulate) rather than Python's fixed `rate_beta = 2.0`, scoring `dev-09`'s 5-repo sprint at `12.27` bits (`A08` padding attack correspondingly jumped from `34.9` → `40.0` bits).
2. **All 3 WS-F `--strict-rust-canon` audit bugs resolved in WS-G (improving `--strict-rust-canon` from `41.7%` precision / `1.54x` lift / `56` BG FPs → `86.0%` precision / `2.31x` lift / `6` BG FPs, `11/11` gates PASS):**
   - **`canon::canonical_subject` StatefulSet & AWS SSO over-folding (FIXED):** Gated StatefulSet numeric ordinal folding strictly behind explicit `pod:` / `k8s:` context prefixes while keeping unprefixed Deployment/ReplicaSet (`<deploy>-<8..10 alnum>-<5 alnum>`) and random hex-hash pod folding so numbered users (`dev-01..12`, `fin-01..08`, `sre-01..06`, `alice-01`) and workstations (`ws-fin-01..06`) are never collapsed; updated AWS STS/IAM parsing in both `canon.rs` and `nano-spool/src/storage/behavior_ledger.rs` to preserve human SSO AssumedRole sessions (`.../AWSReservedSSO_.../alice@corp`, `.../sre-ops/sre-02`) and IAM users while folding ephemeral machine/SDK/CI/pod sessions onto their role. Restored `subject_table_size` `32 → 56`, `hub_pivots_split` `0 → 1`, and `late_arrival_merges` `1 → 4`.
   - **Routine `ssm:GetParameter` FP storm (FIXED):** Removed bare `getparameter` / `getparameters` / `getparametersbypath` from `secret:read` so routine config reads classify as non-privileged `data:read` (with parameter-aware `is_privileged_ssm_parameter_read` available when `WithDecryption=true` or secret-path context is supplied), eliminating 50 daily FPs (`56 → 6`).
   - **Missing AWS & Okta privileged operations (FIXED & synced with `nano-spool`):** Added `iam:PassRole`, `kms:CreateGrant`, `kms:Decrypt`, `kms:DisableKey`, `kms:ScheduleKeyDeletion`, `kms:PutKeyPolicy`, `secretsmanager:BatchGetSecretValue`, `s3:DeletePublicAccessBlock`, `s3:DeleteAccountPublicAccessBlock`, `s3:PutAccountPublicAccessBlock`, `s3:DeleteBucketPolicy`, `ec2:ModifySnapshotAttribute`, `ec2:ModifyImageAttribute`, `rds:ModifyDBSnapshotAttribute`, `rds:ModifyDBClusterSnapshotAttribute`, Okta `group.user_membership.add`, `policy.rule.update`, `application.oauth2.grant`, `user.lifecycle.unsuspend`, `user.mfa.factor.reset` (alongside `system.api_token.create`), Windows `special_privileges_assigned`, and `<service>:` prefix stripping across both `nanosiem-core/src/behavior/canon.rs` and `nano-spool/src/storage/behavior_ledger.rs`.


# Continuous Baseline & Anomaly Discovery — Offline Calibration Harness (`2.7.3-rc.1`)

An offline, deterministic, zero-dependency Python calibration and adversarial replay harness for **`nano/spool` Continuous Baseline & Anomaly Discovery (`2.7.3-rc.1`)**.

Waiting 14 days on a small production enclave (`kestrel.nano.rs`, no EDR fleet) is not viable for fitting behavioral thresholds or stress-testing poisoning defenses before cutting `2.7.3-rc.1`. This harness runs end-to-end in **seconds** and combines:

1. **Real-World Public Labeled Security Dataset Adapters (`datasets.py`)** wired directly to `nano`'s real production VRL parsers under `deploy/parsers-ocsf/` (executed via `vector vrl` when installed, with a faithful pure-Python fallback):
   - **Splunk Attack Data / BOTS v3** (`windows_sysmon` `1007`, `windows_event` `3002`, `aws_cloudtrail` `6003`, `cloudflare` `4002`)
   - **OTRF / Mordor Security Datasets** (Windows EDR LOLBins, Cobalt Strike, Mimikatz LSASS access, lateral movement)
   - **`flaws.cloud` AWS CloudTrail** (`Records[]` `.json`/`.json.gz`/`.ndjson`) & **Stratus Red Team** IAM/S3/STS scenarios
2. **Deterministic 30-Day Multi-Persona Enterprise + AI Red-Team OCSF Simulator (`simulator.py`)**:
   - Emits OCSF 1.10.0 records across all 5 core families (`1007` Process, `3002`/`3003`/`3006`/`3007` Identity, `6003` CloudTrail/IAM, `4002` Web/API/WAF, `4003`/`4001` DNS/Network, plus `4009` Email) sorted by **`ingest_time`**.
   - Models 6 realistic peer cohorts (`developers`, `finance`, `sre_admins`, `ci_cd_runners`, `k8s_ephemeral_pods`, `web_edge_zones`) + realistic churn (Day 10 & 22 CI/CD rollouts, Day 14 new-hire cold start, Day 18 `aws_cloudtrail` parser version bump, 10–15m CloudTrail ingestion lag, constant-volume `MAD=0` cron heartbeat, shared 30-user corporate VPN NAT IP).
   - Seeds **30 distinct labeled multi-step & adversarial attack scenarios (`A01`–`A30`)** + **8 benign lookalike & adversarial stress fixtures (`B01`–`B08`)**, including a 5,000-path `200`-for-everything SPA catch-all scanner storm on `get.acme.rs`, 10,000-fake-user credential stuffing, 20-day backdated event-time poisoning, padding attacks, disposable-identity Top-K floods, and prompt-injection payloads across UA, URL path, `process.cmd_line`, and email subject.
3. **Pure-Python Reference Scorer & Episode Correlator (`scorer.py`)**:
   - Ground-truth-blind streaming mirror of the converged `2.7.3-rc.1` Rust math (capped peer backoff, rolling-28d Beta-Binomial/Gamma-Poisson `max`, 1-byte `u8` log volume ring with Median/MAD+IQR floor, 5-min seasonal EWMA fast lane, distinct denied ops/principal/hr, 30-day privileged novelty budget capped at 64 + lagged CUSUM, SPA catch-all fingerprinting, route admission gate + `CompactHll64`, `OCSFSKL1` cmdline skeletonizer, 3-gram Markov perplexity, non-transitive hub-safe episode correlator with 30m late-arrival buffer, stratified Daily Top-20 queue, and naive rarest-first comparator).
   - Supports plugging in the compiled Rust scorer binary via `--rust-scorer-cmd` once WS-A + WS-B merge.
4. **Calibration Evaluator & Hyperparameter Grid Search (`calibrate.py`)**:
   - Sweeps `(alpha, M_max, ewma_z_threshold, mad_iqr_floor, surprise_floor_bits)` and writes `calibrated_defaults.json` and `CALIBRATION_BASELINE.md`.

---

## Quick Start

All scripts use **Python 3 standard library only** (`pip install` is not required).

```bash
# 1. Run the fast deterministic self-test & unit test suite (<10s)
python3 -m unittest discover -s tools/baseline-calibration -p 'test_*.py' -v

# 2. Run the full 30-day calibration pass & hyperparameter sensitivity sweep
python3 tools/baseline-calibration/calibrate.py --scale standard --grid-mode focused

# 3. Generate standalone 30-day OCSF NDJSON + ground-truth manifest (validated)
python3 tools/baseline-calibration/simulator.py --days 30 --seed 273 --out-dir /tmp/nano-cal --validate

# 4. List & exercise public dataset adapters (uses real deploy/parsers-ocsf/ via vector vrl)
python3 tools/baseline-calibration/datasets.py --list
python3 tools/baseline-calibration/datasets.py --offline-fixtures

# 5. Adapt a downloaded flaws.cloud / Mordor / Splunk / Stratus file into OCSF NDJSON
python3 tools/baseline-calibration/datasets.py \
  --dataset flaws_cloud \
  --input /path/to/flaws_cloudtrail00.json.gz \
  --out /tmp/flaws_ocsf.ndjson
```

### Plugging in the Compiled Rust Scorer (`nanosiem-core::behavior`)

```bash
scripts/capped-run.sh cargo build --release -p nanosiem-core --example behavior_scorer_cli
scripts/capped-run.sh python3 tools/baseline-calibration/calibrate.py \
  --scale standard \
  --no-write \
  --rust-scorer-cmd "target/release/examples/behavior_scorer_cli"
```

The harness strips `_ground_truth_scenario` before piping line 1 `{"params": {...}, "cohort_members": {...}}` followed by OCSF NDJSON lines to stdin, and parses the Rust scorer's JSON report (`daily_top_k`, `stress`, and `rust_verification`) from stdout.

---

## Files

| File | Responsibility |
| --- | --- |
| [`schema.py`](schema.py) | OCSF 1.10.0 record builders, strict schema validator (no legacy UDM keys), manifest dataclasses |
| [`canon.py`](canon.py) | CloudTrail ARN & K8s workload canonicalizers, URL templater + discarded IDs, `OCSFSKL1` skeletonizer, 3-gram Markov perplexity, `CompactHll64` + tiered set, privileged op table, static priors, `fence_untrusted` |
| [`datasets.py`](datasets.py) | Public dataset registry, `deploy/parsers-ocsf/` VRL extractor + `vector vrl` runner + Python fallback, offline representative fixtures |
| [`simulator.py`](simulator.py) | Deterministic 30-day enterprise + AI red-team OCSF simulator (`A01`–`A30` + `B01`–`B08`) |
| [`scorer.py`](scorer.py) | Ground-truth-blind streaming reference scorer, episode correlator, stratified Daily Top-20, rarest-first comparator, Rust IPC adapter |
| [`calibrate.py`](calibrate.py) | Exit-gate evaluator, 5-knob hyperparameter grid search, `calibrated_defaults.json` & `CALIBRATION_BASELINE.md` generator |
| [`test_harness.py`](test_harness.py) | Deterministic unit & end-to-end self-test suite (`unittest` & `pytest` compatible) |
| [`calibrated_defaults.json`](calibrated_defaults.json) | Emitted calibrated default thresholds & grid-search metrics for `2.7.3-rc.1` |
| [`CALIBRATION_BASELINE.md`](CALIBRATION_BASELINE.md) | Emitted human-readable calibration baseline report |

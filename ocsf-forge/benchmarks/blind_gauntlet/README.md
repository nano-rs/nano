# `ocsf-forge` Held-Out Blind Vendor Gauntlet

This directory contains **20 messy, real-world vendor log feeds** (**10 polymorphic JSON SaaS/cloud-native** + **10 non-JSON/enveloped wire formats**: RFC3164 syslog prose, RFC5424 SD, CEF:0, LEEF:2.0, quoted KV, headerless CSV, pipe-delimited HTTP, multi-EID Windows Sysmon XML, Splunk HEC envelope, Combined Nginx HTTP) designed to catch blind spots that the 1,310-feed training/parity corpus misses:

1. **Nested single-element arrays** (`metadata[0].request[0].headers[0]`, Logflare/Supabase).
2. **Long spaceless discriminator identifiers** (37 to 52 chars, FleetDM/osquery packs).
3. **Non-GCP SaaS distractors** (`project.id`, `config.id`, `actor.type`, `workplace.id`, `environment`).
4. **Top-level `"source"` discriminators & lowercase `"https"` protocols**.
5. **Polymorphic multi-class streams** (`3002` + `6003`, `4002` + `3002` + `6005`, `4001` + `6003`) with 5 to 8+ distinct sub-clusters that exercise automatic sharding and real LLM latency limits.
6. **Semantic correctness assertions** beyond 5-Gate structural validity (`forbidden_values`, `expected_classes`, `expected_activities`, `zero_warnings`, `max_live_latency_secs`).

## Rules of Engagement (Prevent Overfitting!)

- **NEVER** add vendor-name special cases to `profiler.rs` or `deterministic_synth.rs` just to pass a fixture in this directory.
- Every fix triggered by a failure here MUST be a general structural or semantic rule accompanied by a metamorphic property test in [`ocsf-forge/tests/metamorphic_property_suite.rs`](../../tests/metamorphic_property_suite.rs).

## Running the Gauntlet

```bash
# 1. Fast offline deterministic + semantic invariant check (CI-ready, $0)
python3 scripts/run-forge-blind-gauntlet.py --mode offline

# 2. Full live API + real Melod LLM + latency (<120s) + semantic invariant check
python3 scripts/run-forge-blind-gauntlet.py --mode live --api-url http://127.0.0.1:3000

# 3. Add LLM-as-Judge semantic audit on top of live/offline outputs
python3 scripts/run-forge-blind-gauntlet.py --mode live --api-url http://127.0.0.1:3000 --judge
```

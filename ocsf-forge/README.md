# `ocsf-forge`

**Autonomous OCSF 1.10.0 (and 1.9.0 / 2.0+ via `--schema`) → VRL 0.38 Parser Compiler** with an embedded official schema contract oracle, conditional key mutual-information sub-splitting, pure-Rust Drain template mining, adversarial SIEM semantic linting, and a 5-Gate Counterexample-Guided Inductive Synthesis (CEGIS) verification loop.

## Architecture

1. **Stage 1: Deterministic Profiler (`profiler.rs`):**
   - Recursively unwraps outer transport envelopes (AWS EventBridge, Azure Event Hub, Splunk HEC, RFC3164/5424 Syslog prefix, `{"message": "..."}`).
   - Probes native C-speed VRL 0.38 parsers (`parse_apache_log`, `parse_nginx_log`, `parse_syslog`, `parse_cef`, `parse_leef`, `parse_key_value`, `parse_csv`) before falling back to pure-Rust Drain template mining for unstructured text.
   - Discovers multiplexed event discriminators (`event_id`, `eventType`, etc.) via **Conditional Key Mutual Information** $I(\text{LeafKeyPresence}; X_d)$ to automatically split streams like Windows Sysmon (EID 1/3/7/10/22) into routed multi-class branches.
2. **Stage 2: Embedded OCSF Contract Oracle & SIEM Semantic Linter (`contract.rs`, `linter.rs`):**
   - Ships official compiled OCSF `1.10.0` (`88` classes, `201` objects, `16` profiles) and `1.9.0` contracts gzipped (~35 KB) with zero sidecar/network dependencies, plus runtime `--schema <path>` support for any future OCSF version or extension.
   - Runs 6 adversarial SIEM semantic lints (`SEM001..SEM006`) catching bugs schema validation alone misses (external FQDNs on `device.hostname`, auth principal swaps, process lineage direction, static `activity_id` across varying verbs, garbage fallback to Base Event `0`, and silent case-mismatch nulls).
3. **Stage 3: Typed `OcsfParserIr` to Injection-Safe VRL 0.38 Compiler (`ir.rs`, `vrl_compiler.rs`):**
   - Synthesizes a strict JSON-Schema-constrained declarative IR lowered deterministically into compiling VRL 0.38 (`vrl_quote_str`-escaped, auto `metadata.profiles`, auto `type_uid`, `class_uid = 0` parse-error fallback, lossless `unmapped` + `raw_data`).
4. **Stage 4: 5-Gate CEGIS Loop & Golden-Sample Drift Auto-Repair (`verifier.rs`, `cegis.rs`, `backend.rs`):**
   - Pluggable compile-time backends: `$0` offline deterministic synthesizer, local **Ollama / `llama.cpp` / vLLM** (OpenAI-compatible `json_schema`), **OpenAI**, **Anthropic**, and **Gemini**, with zero runtime LLM calls.
   - `repair` verifies 100% pass on every historical golden sample before allowing promotion.

## CLI Quickstart

```bash
# Profile raw logs (format, discriminator MI, candidate OCSF classes)
ocsf-forge profile samples.ndjson --json

# Synthesize + 5-gate verify an OCSF 1.10.0 VRL 0.38 parser (offline or Ollama/BYOK)
ocsf-forge synth samples.ndjson -o parser.yaml --provider offline
ocsf-forge synth samples.ndjson -o parser.yaml --provider ollama --model qwen2.5-coder:14b

# Validate an existing parser.yaml against OCSF 1.10.0 (or custom --schema ocsf-2.0.0-contract.json.gz)
ocsf-forge validate parser.yaml --json

# Auto-repair on vendor schema drift with hard 100% golden-sample regression gating
ocsf-forge repair parser.yaml drifted_samples.ndjson -o parser_v2.yaml

# Print a compact ~500-token OCSF class grounding card
ocsf-forge card 4002
```

## License

Licensed under `AGPL-3.0-or-later`.

// SPDX-License-Identifier: AGPL-3.0-or-later

//! `ocsf-forge` CLI entrypoint.
//! Owned by Worker 4 (`NAN-6006`).

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use ocsf_forge::backend::AutoBackend;
use ocsf_forge::cegis::{parse_parser_yaml, ForgeConfig, ForgeEngine};
use ocsf_forge::contract::OcsfContract;
use ocsf_forge::ir::{ActivityRule, BranchSpec, FramingSpec, OcsfParserIr, RouterSpec};
use ocsf_forge::profiler::profile_samples;
use ocsf_forge::types::{TokenUsage, VerificationReport};
use ocsf_forge::verifier::{
    compile_vrl_safe, execute_vrl_on_sample, verify_parser_with_contract,
    DEFAULT_MIN_ENTITY_COVERAGE,
};
use serde_json::{json, Value};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "ocsf-forge",
    version,
    about = "Autonomous OCSF -> VRL 0.38 parser compiler, 5-Gate verifier, and drift auto-repair CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Synthesize, compile, and 5-Gate verify a VRL 0.38 OCSF parser from raw NDJSON samples.
    Synth {
        /// Path to input NDJSON file (or `-` for stdin).
        input_ndjson: PathBuf,
        /// Output path for generated `parser.yaml` (prints YAML to stdout when omitted).
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
        /// Optional source type hint (e.g. `conduit_proxy`, `windows_sysmon`).
        #[arg(long = "source-type")]
        source_type: Option<String>,
        /// Optional custom OCSF contract JSON or `.json.gz` schema path (defaults to embedded 1.10.0).
        #[arg(long = "schema")]
        schema: Option<PathBuf>,
        /// Synthesis backend provider: offline | auto | ollama | openai | anthropic | gemini.
        #[arg(long = "provider", default_value = "auto")]
        provider: String,
        /// Optional LLM model override for the selected provider.
        #[arg(long = "model")]
        model: Option<String>,
        /// Maximum CEGIS synthesis/repair rounds.
        #[arg(long = "max-rounds", default_value_t = 4)]
        max_rounds: usize,
        /// Emit machine-readable JSON output.
        #[arg(long = "json")]
        json: bool,
    },

    /// Validate an existing `parser.yaml` through the 5-Gate Verification Harness + golden samples.
    Validate {
        /// Path to `parser.yaml` to verify.
        parser_yaml: PathBuf,
        /// Optional external NDJSON samples file (defaults to embedded golden `samples:`).
        #[arg(long = "samples")]
        samples: Option<PathBuf>,
        /// Optional custom OCSF contract JSON or `.json.gz` schema path (defaults to embedded 1.10.0).
        #[arg(long = "schema")]
        schema: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long = "json")]
        json: bool,
    },

    /// Auto-repair an existing `parser.yaml` against schema-drifted samples with a hard 100% golden regression gate.
    Repair {
        /// Path to existing `parser.yaml` carrying historical golden `samples:`.
        existing_parser_yaml: PathBuf,
        /// Path to NDJSON file containing newly drifted log samples.
        drifted_ndjson: PathBuf,
        /// Output path for repaired `parser.yaml` (written only when promotion gate passes unless `--force`).
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
        /// Optional custom OCSF contract JSON or `.json.gz` schema path (defaults to embedded 1.10.0).
        #[arg(long = "schema")]
        schema: Option<PathBuf>,
        /// Synthesis backend provider: offline | auto | ollama | openai | anthropic | gemini.
        #[arg(long = "provider", default_value = "auto")]
        provider: String,
        /// Optional LLM model override for the selected provider.
        #[arg(long = "model")]
        model: Option<String>,
        /// Maximum CEGIS rounds.
        #[arg(long = "max-rounds", default_value_t = 4)]
        max_rounds: usize,
        /// Write `-o` output even if the golden regression gate blocked promotion.
        #[arg(long = "force")]
        force: bool,
        /// Emit machine-readable JSON output.
        #[arg(long = "json")]
        json: bool,
    },

    /// Run Stage-1 deterministic profiler (envelope, native VRL format, MI discriminator, clusters, class candidates).
    Profile {
        /// Path to input NDJSON file (or `-` for stdin).
        input_ndjson: PathBuf,
        /// Emit machine-readable JSON output.
        #[arg(long = "json")]
        json: bool,
    },

    /// Print the compact OCSF grounding card for a class UID (e.g. 4002, 1007, 3002).
    Card {
        /// OCSF class UID.
        class_uid: u32,
        /// Optional custom OCSF contract JSON or `.json.gz` schema path (defaults to embedded 1.10.0).
        #[arg(long = "schema")]
        schema: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long = "json")]
        json: bool,
    },
}

fn load_schema(path: Option<&Path>) -> Result<Option<Arc<OcsfContract>>> {
    let Some(path) = path else {
        return Ok(None);
    };
    let bytes = fs::read(path)
        .with_context(|| format!("failed to read custom OCSF schema file {}", path.display()))?;
    let is_gzip = bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b;
    let contract = if is_gzip {
        OcsfContract::from_gzip_bytes(&bytes)?
    } else {
        OcsfContract::from_json_slice(&bytes)?
    };
    Ok(Some(Arc::new(contract)))
}

fn contract_ref(custom: &Option<Arc<OcsfContract>>) -> &OcsfContract {
    match custom {
        Some(c) => c.as_ref(),
        None => OcsfContract::global(),
    }
}

fn apply_contract(engine: ForgeEngine, custom: Option<Arc<OcsfContract>>) -> ForgeEngine {
    match custom {
        Some(c) => engine.with_contract(c),
        None => engine,
    }
}

fn main() -> Result<()> {
    // A worker for submitted VRL: nothing else may run in that process.
    ocsf_forge::vrl_sandbox::run_worker_if_requested();
    async_main()
}

#[tokio::main]
async fn async_main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .with_writer(io::stderr)
        .init();

    let cli = Cli::parse();
    match cli.command {
        Commands::Synth {
            input_ndjson,
            output,
            source_type,
            schema,
            provider,
            model,
            max_rounds,
            json: as_json,
        } => {
            let custom_contract = load_schema(schema.as_deref())?;
            let samples = load_samples_from_path(&input_ndjson)?;
            if samples.is_empty() {
                bail!("no non-empty log samples found in {}", input_ndjson.display());
            }
            let backend = AutoBackend::from_provider(&provider, model.as_deref())?;
            let engine = apply_contract(
                ForgeEngine::with_backend(
                    ForgeConfig {
                        max_rounds: max_rounds.max(1),
                        ..ForgeConfig::default()
                    },
                    backend,
                ),
                custom_contract,
            );
            let artifact = engine.forge(&samples, source_type.as_deref()).await?;

            if let Some(out_path) = &output {
                fs::write(out_path, &artifact.parser_yaml)
                    .with_context(|| format!("failed to write {}", out_path.display()))?;
            }

            if as_json {
                println!("{}", serde_json::to_string_pretty(&artifact)?);
            } else if let Some(out_path) = &output {
                print_verification_summary(
                    &artifact.parser_name,
                    &artifact.backend_used,
                    artifact.rounds_used,
                    &artifact.ocsf_version,
                    &artifact.verification,
                );
                print_artifact_telemetry(
                    &artifact.token_usage,
                    artifact.shards_synthesized,
                    artifact.distinct_ocsf_paths_mapped,
                );
                println!("wrote: {}", out_path.display());
            } else {
                eprintln!(
                    "# ocsf-forge: parser={} ocsf={} backend={} rounds={} shards={} ocsf_paths={} tokens_in={} tokens_out={} cache_read={} llm_calls={} passed={}",
                    artifact.parser_name,
                    artifact.ocsf_version,
                    artifact.backend_used,
                    artifact.rounds_used,
                    artifact.shards_synthesized,
                    artifact.distinct_ocsf_paths_mapped,
                    artifact.token_usage.input_tokens,
                    artifact.token_usage.output_tokens,
                    artifact.token_usage.cache_read_tokens,
                    artifact.token_usage.llm_calls,
                    artifact.verification.passed
                );
                print!("{}", artifact.parser_yaml);
            }
            Ok(())
        }

        Commands::Validate {
            parser_yaml,
            samples: samples_path,
            schema,
            json: as_json,
        } => {
            let custom_contract = load_schema(schema.as_deref())?;
            let contract = contract_ref(&custom_contract);
            let yaml_text = fs::read_to_string(&parser_yaml)
                .with_context(|| format!("failed to read {}", parser_yaml.display()))?;
            let parsed = parse_parser_yaml(&yaml_text)?;

            let sample_lines = match samples_path {
                Some(path) => load_samples_from_path(&path)?,
                None => parsed
                    .golden_samples
                    .iter()
                    .map(|g| g.raw.clone())
                    .collect(),
            };

            let profile = profile_samples(&sample_lines);
            let synthetic_ir = placeholder_ir_for_validation(&parsed.name, &profile, contract);
            let report = verify_parser_with_contract(
                &profile,
                &synthetic_ir,
                &parsed.parser_vrl,
                &sample_lines,
                DEFAULT_MIN_ENTITY_COVERAGE,
                contract,
            );

            // Also verify embedded golden `expect.class_uid` assertions if present.
            let mut golden_failures = Vec::new();
            let mut golden_passed = 0usize;
            if !parsed.golden_samples.is_empty() {
                if let Ok(compiled) = compile_vrl_safe(&parsed.parser_vrl) {
                    for (idx, g) in parsed.golden_samples.iter().enumerate() {
                        match execute_vrl_on_sample(&compiled, &g.raw) {
                            Ok(out) => {
                                let actual = out.get("class_uid").and_then(Value::as_u64);
                                let validation = contract.validate_event(&out);
                                let class_ok = actual == Some(u64::from(g.expect_class_uid));
                                let contract_ok = validation.valid && validation.errors.is_empty();
                                if class_ok && contract_ok {
                                    golden_passed += 1;
                                } else {
                                    if !class_ok {
                                        golden_failures.push(format!(
                                            "golden[{idx}] expected class_uid={}, got {:?}",
                                            g.expect_class_uid, actual
                                        ));
                                    }
                                    if !contract_ok {
                                        golden_failures.push(format!(
                                            "golden[{idx}] failed OCSF {} contract validation ({} errors)",
                                            contract.version(),
                                            validation.errors.len()
                                        ));
                                    }
                                }
                            }
                            Err(err) => golden_failures.push(format!(
                                "golden[{idx}] runtime error: {err}"
                            )),
                        }
                    }
                }
            }

            let all_ok = report.passed && golden_failures.is_empty();
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "parser_name": parsed.name,
                        "ocsf_version": contract.version(),
                        "passed": all_ok,
                        "golden_total": parsed.golden_samples.len(),
                        "golden_passed": golden_passed,
                        "golden_failures": golden_failures,
                        "verification": report,
                    }))?
                );
            } else {
                print_verification_summary(
                    &parsed.name,
                    "validate",
                    1,
                    contract.version(),
                    &report,
                );
                if !parsed.golden_samples.is_empty() {
                    println!(
                        "golden assertions: {}/{} passed",
                        golden_passed,
                        parsed.golden_samples.len()
                    );
                    for fail in &golden_failures {
                        println!("  [GOLDEN FAIL] {fail}");
                    }
                }
            }

            if !all_ok {
                bail!("parser validation failed");
            }
            Ok(())
        }

        Commands::Repair {
            existing_parser_yaml,
            drifted_ndjson,
            output,
            schema,
            provider,
            model,
            max_rounds,
            force,
            json: as_json,
        } => {
            let custom_contract = load_schema(schema.as_deref())?;
            let existing_yaml = fs::read_to_string(&existing_parser_yaml)
                .with_context(|| format!("failed to read {}", existing_parser_yaml.display()))?;
            let drifted_samples = load_samples_from_path(&drifted_ndjson)?;
            if drifted_samples.is_empty() {
                bail!(
                    "no non-empty drifted samples found in {}",
                    drifted_ndjson.display()
                );
            }

            let backend = AutoBackend::from_provider(&provider, model.as_deref())?;
            let engine = apply_contract(
                ForgeEngine::with_backend(
                    ForgeConfig {
                        max_rounds: max_rounds.max(1),
                        ..ForgeConfig::default()
                    },
                    backend,
                ),
                custom_contract,
            );
            let parsed_existing = parse_parser_yaml(&existing_yaml)?;
            let result = engine
                .repair_on_drift_with_prior_ir(
                    &existing_yaml,
                    &drifted_samples,
                    parsed_existing.ir.as_ref(),
                )
                .await?;

            if let Some(out_path) = &output {
                if result.promotion_allowed || force {
                    fs::write(out_path, &result.artifact.parser_yaml)
                        .with_context(|| format!("failed to write {}", out_path.display()))?;
                }
            }

            if as_json {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                print_verification_summary(
                    &result.artifact.parser_name,
                    &result.artifact.backend_used,
                    result.artifact.rounds_used,
                    &result.artifact.ocsf_version,
                    &result.artifact.verification,
                );
                print_artifact_telemetry(
                    &result.artifact.token_usage,
                    result.artifact.shards_synthesized,
                    result.artifact.distinct_ocsf_paths_mapped,
                );
                println!(
                    "golden regression gate: {}/{} passed | promotion_allowed={}",
                    result.golden_passed, result.golden_total, result.promotion_allowed
                );
                for err in &result.regression_errors {
                    println!("  [REGRESSION] {err}");
                }
                if let Some(out_path) = &output {
                    if result.promotion_allowed || force {
                        println!("wrote: {}", out_path.display());
                    } else {
                        println!(
                            "refused to write {} because promotion_allowed=false (pass --force to override)",
                            out_path.display()
                        );
                    }
                } else if result.promotion_allowed || force {
                    print!("{}", result.artifact.parser_yaml);
                }
            }

            if !result.promotion_allowed {
                bail!("drift repair blocked by golden regression or 5-Gate verification gate");
            }
            Ok(())
        }

        Commands::Profile {
            input_ndjson,
            json: as_json,
        } => {
            let samples = load_samples_from_path(&input_ndjson)?;
            let profile = profile_samples(&samples);
            if as_json {
                println!("{}", serde_json::to_string_pretty(&profile)?);
            } else {
                println!("Stage-1 Feed Profile");
                println!("  samples:       {}", profile.total_samples);
                println!("  envelope:      {:?}", profile.envelope);
                println!("  format:        {:?}", profile.format);
                println!(
                    "  discriminator: {:?} (MI={:.4})",
                    profile.discriminator_path, profile.discriminator_mutual_info
                );
                println!("  sub_clusters:  {}", profile.sub_clusters.len());
                for c in &profile.sub_clusters {
                    println!(
                        "\n  Cluster {} (discriminator={:?}, n={}, fields={})",
                        c.cluster_id,
                        c.discriminator_value,
                        c.sample_count,
                        c.fields.len()
                    );
                    for cand in c.candidate_classes.iter().take(3) {
                        println!(
                            "    candidate: {} {} (score={:.2}) - {}",
                            cand.class_uid, cand.class_name, cand.score, cand.rationale
                        );
                    }
                    for tmpl in c.templates.iter().take(3) {
                        println!(
                            "    template[n={}]: {}",
                            tmpl.sample_count, tmpl.template
                        );
                    }
                }
            }
            Ok(())
        }

        Commands::Card {
            class_uid,
            schema,
            json: as_json,
        } => {
            let custom_contract = load_schema(schema.as_deref())?;
            let contract = contract_ref(&custom_contract);
            let Some(card) = contract.grounding_card(class_uid) else {
                bail!(
                    "OCSF {} grounding card not found for class_uid={class_uid}",
                    contract.version()
                );
            };
            if as_json {
                println!("{}", serde_json::to_string_pretty(&card)?);
            } else if !card.compact_prompt_text.trim().is_empty() {
                println!("{}", card.compact_prompt_text);
            } else {
                println!(
                    "OCSF {} Class {} — {} (Category {}: {})",
                    contract.version(),
                    card.class_uid,
                    card.class_name,
                    card.category_uid,
                    card.category_name
                );
                println!("  required:     {}", card.required_attributes.join(", "));
                println!(
                    "  recommended:  {}",
                    card.recommended_attributes.join(", ")
                );
                if !card.constraints_at_least_one.is_empty() {
                    println!(
                        "  at_least_one: {}",
                        card.constraints_at_least_one.join(" | ")
                    );
                }
                if !card.activity_enums.is_empty() {
                    let acts: Vec<String> = card
                        .activity_enums
                        .iter()
                        .map(|(id, name)| format!("{id}={name}"))
                        .collect();
                    println!("  activities:   {}", acts.join(", "));
                }
            }
            Ok(())
        }
    }
}

fn load_samples_from_path(path: &Path) -> Result<Vec<String>> {
    let content = if path == Path::new("-") {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .context("failed to read samples from stdin")?;
        buf
    } else {
        fs::read_to_string(path)
            .with_context(|| format!("failed to read samples file {}", path.display()))?
    };
    Ok(parse_sample_lines(&content))
}

fn parse_sample_lines(content: &str) -> Vec<String> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    // Convenience: if input is a JSON array of strings or objects, unpack each element cleanly.
    if trimmed.starts_with('[') {
        if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(trimmed) {
            return items
                .into_iter()
                .filter_map(|v| match v {
                    Value::String(s) => (!s.trim().is_empty()).then_some(s),
                    other => serde_json::to_string(&other).ok(),
                })
                .collect();
        }
    }
    content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn placeholder_ir_for_validation(
    name: &str,
    profile: &ocsf_forge::FeedProfile,
    contract: &OcsfContract,
) -> OcsfParserIr {
    OcsfParserIr {
        parser_name: name.to_string(),
        source_type: name.trim_end_matches("_ocsf").to_string(),
        vendor_name: "Unknown".to_string(),
        product_name: name.to_string(),
        ocsf_version: contract.version().to_string(),
        framing: FramingSpec {
            envelope: profile.envelope,
            format: profile.format.clone(),
            regex_templates: Vec::new(),
        },
        router: RouterSpec {
            discriminator_path: profile.discriminator_path.clone(),
            discriminator_normalize: profile.discriminator_normalize.clone(),
            branches: vec![BranchSpec {
                name: "default".to_string(),
                match_values: Vec::new(),
                match_conditions: Vec::new(),
                class_uid: 0,
                class_name: "Base Event".to_string(),
                category_uid: 0,
                category_name: "Uncategorized".to_string(),
                activity: ActivityRule::Constant {
                    activity_id: 0,
                    activity_name: "Unknown".to_string(),
                },
                time: None,
                status: None,
                severity_source: None,
                bindings: Vec::new(),
                explicit_profiles: Vec::new(),
            }],
        },
        golden_samples: Vec::new(),
    }
}

fn print_verification_summary(
    parser_name: &str,
    backend: &str,
    rounds_used: usize,
    ocsf_version: &str,
    v: &VerificationReport,
) {
    let badge = |ok: bool| if ok { "PASS" } else { "FAIL" };
    println!(
        "ocsf-forge | parser={} | ocsf={} | backend={} | rounds={} | verdict={}",
        parser_name,
        ocsf_version,
        backend,
        rounds_used,
        badge(v.passed)
    );
    println!(
        "  Gate 1 (VRL 0.38 compile): {} ({} us)",
        badge(v.gate1_compile_ok),
        v.compile_us
    );
    println!(
        "  Gate 2 (Runtime+Garbage):  {} ({}/{} parsed, garbage_to_base={})",
        badge(v.gate2_runtime_ok),
        v.samples_parsed_ok,
        v.samples_tested,
        v.garbage_routed_to_base
    );
    println!(
        "  Gate 3 (OCSF {} spec): {}",
        ocsf_version,
        badge(v.gate3_contract_ok)
    );
    println!("  Gate 4 (SIEM sem linter):  {}", badge(v.gate4_linter_ok));
    println!(
        "  Gate 5 (Coverage/Unmap):   {} (coverage={:.2}, unmapped={:.2})",
        badge(v.gate5_coverage_ok),
        v.entity_coverage_score,
        v.unmapped_ratio
    );
    if !v.class_uid_distribution.is_empty() {
        println!("  class_uid distribution:    {:?}", v.class_uid_distribution);
    }
    for err in v.errors.iter().take(8) {
        println!(
            "  [ERROR {} | {} | {}] {}",
            err.gate, err.code, err.attribute_path, err.message
        );
    }
}

fn print_artifact_telemetry(
    usage: &TokenUsage,
    shards_synthesized: usize,
    distinct_ocsf_paths_mapped: usize,
) {
    println!(
        "  Telemetry:                 shards={} | ocsf_paths={} | llm_calls={} | tokens_in={} | tokens_out={} | cache_read={} | cache_create={}",
        shards_synthesized,
        distinct_ocsf_paths_mapped,
        usage.llm_calls,
        usage.input_tokens,
        usage.output_tokens,
        usage.cache_read_tokens,
        usage.cache_creation_tokens
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_all_five_subcommands() {
        let synth = Cli::try_parse_from([
            "ocsf-forge",
            "synth",
            "feed.ndjson",
            "-o",
            "parser.yaml",
            "--source-type",
            "conduit_proxy",
            "--schema",
            "ocsf-2.0.0-contract.json.gz",
            "--provider",
            "offline",
            "--model",
            "qwen2.5-coder:14b",
            "--max-rounds",
            "3",
            "--json",
        ])
        .unwrap();
        assert!(matches!(
            synth.command,
            Commands::Synth {
                max_rounds: 3,
                json: true,
                schema: Some(_),
                ..
            }
        ));

        let validate = Cli::try_parse_from([
            "ocsf-forge",
            "validate",
            "parser.yaml",
            "--samples",
            "holdout.ndjson",
            "--schema",
            "ocsf-2.0.0.json",
            "--json",
        ])
        .unwrap();
        assert!(matches!(
            validate.command,
            Commands::Validate {
                json: true,
                schema: Some(_),
                ..
            }
        ));

        let repair = Cli::try_parse_from([
            "ocsf-forge",
            "repair",
            "old.yaml",
            "drifted.ndjson",
            "-o",
            "repaired.yaml",
            "--schema",
            "ocsf-2.0.0-contract.json.gz",
            "--provider",
            "ollama",
        ])
        .unwrap();
        assert!(matches!(
            repair.command,
            Commands::Repair {
                schema: Some(_),
                ..
            }
        ));

        let profile = Cli::try_parse_from(["ocsf-forge", "profile", "feed.ndjson"]).unwrap();
        assert!(matches!(profile.command, Commands::Profile { .. }));

        let card = Cli::try_parse_from([
            "ocsf-forge",
            "card",
            "4002",
            "--schema",
            "ocsf-2.0.0-contract.json.gz",
        ])
        .unwrap();
        assert!(matches!(
            card.command,
            Commands::Card {
                class_uid: 4002,
                schema: Some(_),
                ..
            }
        ));
    }

    #[test]
    fn sample_loader_supports_ndjson_and_json_arrays() {
        let ndjson = "\n{\"a\":1}\n\n{\"a\":2}\n";
        assert_eq!(parse_sample_lines(ndjson), vec!["{\"a\":1}", "{\"a\":2}"]);

        let arr = r#"["line one", "line two"]"#;
        assert_eq!(parse_sample_lines(arr), vec!["line one", "line two"]);
    }
}

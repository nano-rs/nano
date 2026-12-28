//! Log Blaster - Profile-driven SIEM log generator
//!
//! Generates realistic Sysmon, Windows Event, and proxy logs using real
//! telemetry data exported from the Ludus lab. Supports three modes:
//! - **Normal** — steady rate (events per minute).
//! - **Blast** — flat high-throughput stress testing.
//! - **Spike** — multi-rhythm corporate traffic shape driven by a profile
//!   JSON (login surges, AV scans, alert storms, lunch dips).
//!
//! Usage:
//!   log-blaster --vector http://localhost:8080 --rate 30                       # Normal mode
//!   log-blaster --vector http://localhost:8080 --blast --eps 50000             # Blast mode
//!   log-blaster --vector http://ingest/ingest/ --blast --eps 20000 --seed 20261114 \
//!     --tokens-file tokens.json --run-id r1 --summary-json r1.json             # Public benchmark (benchmarks/public)
//!   log-blaster --seed 20261114 --output day.ndjson --events 1000000           # Byte-reproducible offline sample
//!   log-blaster --vector http://localhost:8080 --spike \
//!     --spike-profile tools/log-blaster/profiles/spike_corporate.json          # Spike mode
//!   log-blaster --hec --rate 30                                                # Splunk HEC (default :8088)
//!   log-blaster --hec --vector http://hec.example:8088 --blast --eps 50000    # HEC at custom URL
//!   log-blaster --tenzir --rate 30                                             # Tenzir raw-log lane (default :9095)
//!   log-blaster --tenzir http://tenzir.example:9095 --blast --eps 5000        # Tenzir at custom URL
//!   log-blaster --otlp --otlp-direct --blast --eps 5000 --threads 8 --otlp-batch 50  # OTLP firehose → ClickHouse (10k+ spans/s)
//!   log-blaster --otlp --blast --eps 2000 --threads 4 --otlp-batch 20         # OTLP firehose → Vector :4318
//!   log-blaster --combo-join --combo-join-fraction 0.3 --rate 600 --duration 1 \
//!     --clickhouse-url http://localhost:8123                                   # Spans→otel_spans + correlated auth-failure logs→nanosiem.logs (validate spans↔logs join)

mod bench;
#[cfg(test)]
mod scenario_tests;
mod spike;

use anyhow::{bail, Result};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use clap::Parser;
use rand::{Rng, SeedableRng};
use reqwest::Client;
use serde_json::Value;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::time::{interval, Duration as TokioDuration};
use tracing::{error, info, warn};

use event_core::entity::WorldState;
use event_core::event::Event;
use event_core::generators::{
    generate_attack_needle, generate_realistic_cloudtrail, generate_realistic_proxy,
    generate_realistic_sysmon, generate_realistic_winevt, ApacheGenerator, AwsS3AccessGenerator,
    AwsVpcFlowGenerator, AzureSigninGenerator, CloudflareGenerator, CloudTrailGenerator,
    CrowdStrikeFalconGenerator, EnterpriseDnsGenerator, FortinetGenerator, GithubAuditGenerator,
    KubernetesAuditGenerator, LateralChainGenerator, LinuxAuditdGenerator, LinuxSysmonGenerator,
    Microsoft365Generator, OktaGenerator, PayloadProfile, ProxyGenerator, RealisticBaselineConfig,
    SysmonGenerator, WindowsEventGenerator, ATTACK_SCENARIO_COUNT,
};
use event_core::http::{
    send_batch_with_retry, send_event, send_otlp_with_retry, OtlpSignal, ReadyBatch, SourceBatcher,
    Transport,
};
use event_core::profiles;

/// CLI selector for `--payload-profile`.
#[derive(clap::ValueEnum, Debug, Clone, Copy, PartialEq, Eq, Default)]
enum CliPayloadProfile {
    #[default]
    Standard,
    Enterprise,
}

impl From<CliPayloadProfile> for PayloadProfile {
    fn from(p: CliPayloadProfile) -> Self {
        match p {
            CliPayloadProfile::Standard => PayloadProfile::Standard,
            CliPayloadProfile::Enterprise => PayloadProfile::Enterprise,
        }
    }
}

/// Max buffer age for per-source batch accumulators so low-weight sources never
/// stall for minutes at low EPS while high-rate blasts still fill full batches.
const DEFAULT_BATCH_MAX_AGE: TokioDuration = TokioDuration::from_secs(5);

#[derive(Parser, Debug)]
#[command(name = "log-blaster")]
#[command(about = "Profile-driven SIEM log generator using real telemetry data")]
struct Args {
    /// Vector HTTP endpoint (or HEC base URL when `--hec` is set).
    /// HEC default: `http://localhost:8088`. Path suffix is auto-appended:
    /// `/ingest` (Vector dev mode) or `/services/collector/event` (HEC).
    #[arg(long, default_value = "http://localhost:8080")]
    vector: String,

    /// Auth token. Vector uses Bearer; HEC uses `Authorization: Splunk <token>`.
    /// Falls back to `VECTOR_AUTH_TOKEN` env var, then a dev default.
    #[arg(long)]
    token: Option<String>,

    /// Send events via Splunk HEC instead of Vector HTTP. Targets the OOTB
    /// `splunk_hec_ingest` listener on :8088 with line-delimited JSON
    /// envelopes and the Splunk auth scheme. Use to validate the HEC
    /// routing-rule UI and the hec_normalize transform end-to-end.
    #[arg(long)]
    hec: bool,

    /// Ship RAW events to a Tenzir `accept_http` listener instead of
    /// Vector/HEC (NAN-1402). Tenzir parses the raw payloads to OCSF 1.8.0
    /// and writes directly into ClickHouse `nanosiem.ocsf_logs` — see
    /// `tools/log-blaster/tenzir/` for the pipeline + runner. Takes the
    /// listener URL; bare `--tenzir` targets the default local rig
    /// (`http://localhost:9095`). Mutually exclusive with `--hec`/`--dev`;
    /// `--vector` and `--token` are ignored (the listener has no auth).
    #[arg(
        long,
        conflicts_with_all = ["hec", "dev"],
        num_args = 0..=1,
        default_missing_value = "http://localhost:9095"
    )]
    tenzir: Option<String>,

    /// Events per minute (normal mode)
    #[arg(long, default_value = "30")]
    rate: u32,

    /// Enable blast mode for stress testing
    #[arg(long)]
    blast: bool,

    /// Enable spike mode (multi-rhythm corporate traffic shape).
    /// Requires --spike-profile.
    #[arg(long, requires = "spike_profile")]
    spike: bool,

    /// Path to a SpikeProfile JSON (required when --spike is set)
    #[arg(long)]
    spike_profile: Option<std::path::PathBuf>,

    /// Events per second target (blast mode)
    #[arg(long, default_value = "50000")]
    eps: u32,

    /// Number of sender threads (blast mode)
    #[arg(long, default_value = "8")]
    threads: usize,

    /// Batch size for HTTP requests (blast mode)
    #[arg(long, default_value = "1000")]
    batch_size: usize,

    /// Run duration in minutes (0 = unlimited)
    #[arg(long, default_value = "0")]
    duration: u64,

    /// Number of simulated assets (hosts) to generate
    #[arg(long, default_value = "2000")]
    assets: usize,

    /// Seconds between lateral-movement chains (0 = disabled)
    #[arg(long, default_value = "45")]
    chain_interval_secs: u64,

    /// Max hops per lateral chain
    #[arg(long, default_value = "4")]
    chain_max_hops: usize,

    /// Dev mode — auto-appends `/ingest` to the Vector URL. Convenient for
    /// local docker-compose setups where Vector's HTTP source listens on
    /// `/ingest`. In prod the endpoint is usually passed directly, so leave
    /// this off unless you're hitting a dev stack.
    #[arg(long)]
    dev: bool,

    /// Seed user_registry with identities matching the fleet's users (push
    /// nano_enrich kind=identity source=ad records through the lane), then exit.
    /// Run once before a blast so generated logs enrich via user_registry_dict.
    /// Requires the enrichments/identity/ad parser imported + deployed.
    #[arg(long)]
    seed_identities: bool,

    /// Quiet mode (suppress per-event logs)
    #[arg(short, long)]
    quiet: bool,

    // --- OTLP (OpenTelemetry) mode — NAN-1533 -------------------------------
    /// Generate and ship OTLP signals (traces / metrics / logs) instead of the
    /// raw-log generators. Targets Vector's `opentelemetry` receiver by default
    /// (OTLP/HTTP JSON to :4318); add `--otlp-direct` for the Vector-independent
    /// direct-to-ClickHouse path. Honors --epm/--rate, --blast, --duration.
    #[arg(long, conflicts_with_all = ["hec", "tenzir", "spike", "seed_identities"])]
    otlp: bool,

    /// Which OTLP signals to emit (CSV). Recognised tokens:
    ///   `traces`, `metrics`, `logs` — the app/RED + correlated-log set;
    ///   `infra` — host-fleet system metrics (cpu/mem/load/net) for the Infra tab;
    ///   `rum`   — web-vital metrics + page-view / JS-error spans for the RUM tab.
    /// Default emits the full set so a single run lights up every tab.
    #[arg(
        long,
        default_value = "traces,metrics,logs,infra,rum",
        value_delimiter = ','
    )]
    otlp_signals: Vec<String>,

    /// Use the direct OTLP->ClickHouse path (mirrors Tenzir/Cribl direct
    /// producers) instead of OTLP/HTTP to Vector. Writes raw rows straight into
    /// the otel_spans_raw / otel_metrics_raw Null tables (and the UDM logs lane
    /// for logs) so the derivation MVs run regardless of Vector's OTLP decode.
    #[arg(long)]
    otlp_direct: bool,

    /// ClickHouse HTTP endpoint for `--otlp-direct` (default dev docker-compose).
    #[arg(long, default_value = "http://localhost:8123")]
    clickhouse_url: String,

    /// ClickHouse user for `--otlp-direct`.
    #[arg(long, default_value = "nanosiem")]
    clickhouse_user: String,

    /// ClickHouse password for `--otlp-direct`.
    #[arg(long, default_value = "nanosiem")]
    clickhouse_password: String,

    // --- Combo-join (spans <-> logs correlation) — NAN-1566 -----------------
    /// Emit OTEL spans AND correlated UDM security-signal logs in ONE run so
    /// the cross-dataset spans<->logs correlation can be validated. Spans land
    /// in `otel_spans` (existing OTLP path); a `--combo-join-fraction` slice of
    /// the UDM logs carry a REAL `trace_id` minted by the span side and are
    /// shaped as an auth FAILURE (auth_result=failure + user + src_ip). The
    /// correlated log rows are written DIRECTLY into `nanosiem.logs` via the
    /// ClickHouse HTTP interface (the demo parsers don't carry trace_id through
    /// Vector, so direct-CH is the deterministic delivery path). Implies the
    /// direct-to-ClickHouse path; honors --rate/--blast/--eps/--threads/--duration.
    #[arg(long, conflicts_with_all = ["hec", "tenzir", "spike", "seed_identities"])]
    combo_join: bool,

    /// Fraction (0.0..=1.0) of combo-join UDM logs that carry a real span
    /// `trace_id` (the rest are normal, uncorrelated logs). Default 0.3.
    #[arg(long, default_value = "0.3")]
    combo_join_fraction: f64,

    /// OTLP records generated per tick (NAN-1545 firehose). Each tick sources
    /// ONE fleet entity and generates K full signal sets (K traces, K metric
    /// scrapes, K correlated logs, …), then ships each signal lane as a SINGLE
    /// bulk OTLP POST / ClickHouse insert — the cheapest throughput multiplier
    /// (amortizes one request over K records). Default 1 preserves the original
    /// one-entity-per-tick behavior. Combine with `--blast --eps --threads` to
    /// scale: spans/s ≈ eps × threads × otlp-batch × spans-per-trace.
    #[arg(long, default_value = "1")]
    otlp_batch: usize,

    // --- Deploy-interruption measurement — NAN-5132 -------------------------
    /// Blast mode: retries per batch before it counts as failed (default 3).
    /// Use 0 to measure a config rollout: every refused or timed-out request
    /// is then a counted failure instead of being absorbed by a retry.
    #[arg(long, default_value = "3")]
    max_retries: u32,

    /// Blast mode: append one CSV row per batch,
    /// `start_unix_ms,latency_ms,events,ok,error`, to this file. Lets a
    /// rollout's stall and every rejected batch be read off a timeline.
    #[arg(long)]
    request_log: Option<std::path::PathBuf>,

    // --- Public benchmark (benchmarks/public) -------------------------------
    /// Fixed RNG seed. The same seed gives the same fleet (hosts, users, IPs)
    /// and, per worker, the same event content; with `--output` the file is
    /// byte-for-byte reproducible. Unset = OS randomness (previous behavior).
    #[arg(long)]
    seed: Option<u64>,

    /// JSON object mapping `source_type` to an ingest token. nano v2 binds each
    /// ingest token to one log source, so a mixed-source blast needs one token
    /// per source type (`windows_sysmon`, `windows_event`, `conduit_proxy`,
    /// `apache_access`, `aws_cloudtrail`, plus `bench_marker` for markers).
    /// Blast mode only. Token values are never logged.
    #[arg(long)]
    tokens_file: Option<std::path::PathBuf>,

    /// Benchmark run id. With a `bench_marker` token in --tokens-file, each
    /// batch also carries one sequenced marker record for exactly-once counting.
    #[arg(long)]
    run_id: Option<String>,

    /// Write a JSON summary of what the sender saw (blast and --output modes).
    #[arg(long)]
    summary_json: Option<std::path::PathBuf>,

    /// Blast mode: run for this many seconds (overrides --duration minutes).
    #[arg(long)]
    duration_secs: Option<u64>,

    /// Blast mode: max in-flight HTTP batches per sender thread (1..=1024, default 4).
    #[arg(long, default_value = "4", conflicts_with_all = ["otlp", "combo_join", "spike"])]
    inflight: u32,

    // --- Historical hot/cold backfill & wire-rate pacing (blast mode) -------
    /// Blast mode: replay event timestamps chronologically across the past N
    /// days over the half-open window `[end - N days, end)` where `end`
    /// defaults to run start. Requires either `--backfill-events` or
    /// `--duration`/`--duration-secs`. Disables the wall-clock lateral chain
    /// emitter so older segments keep clean event-time bounds for cold-tier
    /// eligibility (`max_event_time_ms < now - hot_days`).
    #[arg(
        long,
        requires = "blast",
        conflicts_with_all = ["backfill_start", "otlp", "combo_join", "spike"]
    )]
    backfill_days: Option<u32>,

    /// Blast mode: explicit RFC 3339 UTC start timestamp for chronological
    /// backfill over half-open `[start, end)` (adjacent midnight-aligned pods
    /// share no boundary day).
    #[arg(
        long,
        requires = "blast",
        conflicts_with_all = ["backfill_days", "otlp", "combo_join", "spike"]
    )]
    backfill_start: Option<String>,

    /// Blast mode: explicit RFC 3339 UTC end timestamp (exclusive upper bound)
    /// for chronological backfill (defaults to run start `Utc::now()`).
    #[arg(long, requires = "blast", conflicts_with_all = ["otlp", "combo_join", "spike"])]
    backfill_end: Option<String>,

    /// Blast mode (requires `--backfill-days` or `--backfill-start`): target
    /// base data events to dispatch before stopping cleanly and draining
    /// in-flight batches (when `--needle-id` is set, 1 needle event per UTC
    /// day is emitted in addition).
    #[arg(long, requires = "blast", conflicts_with_all = ["otlp", "combo_join", "spike"])]
    backfill_events: Option<u64>,

    /// Blast mode (requires `--backfill-days` or `--backfill-start`): plant
    /// exactly one deterministic searchable `aws_cloudtrail` needle event per
    /// simulated UTC day (`<id>-day-YYYY-MM-DD`, unique RFC 2544 `198.19.x.y`
    /// `sourceIPAddress`) and emit confirmed coordinates in `RunSummary`.
    #[arg(long, requires = "blast", conflicts_with_all = ["otlp", "combo_join", "spike"])]
    needle_id: Option<String>,

    /// Blast mode: pace aggregate wire payload throughput to decimal TB/day
    /// (`1 TB = 1e12 bytes`, `1 TB/day ≈ 11.574 MB/s`). Overrides `--eps` pacing.
    #[arg(
        long,
        requires = "blast",
        conflicts_with_all = ["target_mbps", "otlp", "combo_join", "spike"]
    )]
    target_tb_per_day: Option<f64>,

    /// Blast mode: pace aggregate wire payload throughput to decimal MB/s
    /// (`1 MB = 1e6 bytes`). Overrides `--eps` pacing.
    #[arg(
        long,
        requires = "blast",
        conflicts_with_all = ["target_tb_per_day", "otlp", "combo_join", "spike"]
    )]
    target_mbps: Option<f64>,

    /// Offline mode: write NDJSON envelopes (`message`, `timestamp`,
    /// `source_type`) to this file instead of sending. Single-threaded on a
    /// simulated clock (--start-time, spaced 1/--eps apart); reproducible with --seed.
    #[arg(long, conflicts_with_all = ["hec", "tenzir", "spike", "seed_identities", "otlp", "combo_join", "blast"])]
    output: Option<std::path::PathBuf>,

    /// Number of generated records for --output (lateral chains are extra).
    #[arg(long, default_value = "1000000")]
    events: u64,

    /// Simulated start time for --output (RFC 3339).
    #[arg(long, default_value = "2026-01-01T00:00:00Z")]
    start_time: String,

    // --- 2.7.3 Continuous Baselines & 20 TB/day OOM Stress Testing ----------
    /// Enable realistic 16-source enterprise telemetry for Continuous Baselines
    /// convergence and 20 TB/day OOM stress testing (`cloudflare`,
    /// `windows_sysmon`, `linux_sysmon`, `aws_cloudtrail`, `aws_vpc_flow`,
    /// `cisco_umbrella`, `kubernetes_audit`, `okta`, `windows_event`,
    /// `azure_signin`, `github_audit`, `conduit_proxy`, `aws_s3_access`,
    /// `apache_access`, `microsoft_365`, `linux_auditd`). Off by default so
    /// legacy `--seed` benchmark streams stay 100% byte-identical.
    #[arg(long, conflicts_with_all = ["otlp", "combo_join"])]
    realistic_baselines: bool,

    /// Fraction (`0.0..=0.85`) of events turned into adversarial cardinality &
    /// OOM stressors (spoofed random `Host:` headers, identical-body SPA-200
    /// URL storms, nonexistent failed-login username sprays, ephemeral STS/K8s/CI
    /// churn, 48h backdated skew). Defaults to `0.05` when `--realistic-baselines`
    /// is set; setting `--oom-stress` explicitly also enables realistic baselines.
    #[arg(long, conflicts_with_all = ["otlp", "combo_join"])]
    oom_stress: Option<f64>,

    /// Periodically inject all 14 correlated enterprise attack chains (IIS
    /// webshell, blind SSRF -> OAST, CloudTrail IAM recon, Okta MFA fatigue,
    /// Linux Java RCE + ncat C2, server weird-domain egress + :4352, Kafka RCE
    /// -> IMDS -> EKS, web auth-bypass -> direct SaaS pivot, AI pentest ZZ* DNS
    /// + rogue host, K8s SA token theft, AD Kerberoast -> Domain Admins, GitHub
    /// CI PAT supply chain, endpoint ransomware + dormant S3/M365 exfil, and
    /// routine apache2 -> curl -> ajsd833.tk).
    #[arg(long, conflicts_with_all = ["otlp", "combo_join"])]
    inject_attacks: bool,

    /// Seconds between live correlated attack needle injections when
    /// `--inject-attacks` is set in non-backfill `--blast` mode (default 120).
    #[arg(long, default_value = "120", conflicts_with_all = ["otlp", "combo_join"])]
    attack_interval_secs: u64,

    /// Payload size and richness profile (`standard` keeps existing compact
    /// payloads for 100% backward compatibility; `enterprise` emits varied
    /// 1.2–2.0 KB enterprise telemetry across CrowdStrike Falcon, Windows
    /// Sysmon, FortiGate, Cloudflare, AWS CloudTrail, Windows Security, Okta,
    /// Entra ID, Kubernetes Audit, and Linux Sysmon).
    #[arg(
        long,
        value_enum,
        default_value_t = CliPayloadProfile::Standard,
        conflicts_with_all = ["otlp", "combo_join"]
    )]
    payload_profile: CliPayloadProfile,
}

fn resolve_realistic_config(args: &Args) -> Result<Option<RealisticBaselineConfig>> {
    if let Some(rate) = args.oom_stress {
        if !rate.is_finite() || !(0.0..=0.85).contains(&rate) {
            bail!("--oom-stress must be a finite fraction in 0.0..=0.85 (got {rate})");
        }
        return Ok(Some(RealisticBaselineConfig {
            oom_stress_rate: rate,
        }));
    }
    if args.realistic_baselines {
        return Ok(Some(RealisticBaselineConfig::default()));
    }
    Ok(None)
}

fn resolve_mix(
    payload_profile: PayloadProfile,
    realistic_cfg: Option<RealisticBaselineConfig>,
) -> spike::SourceMix {
    if payload_profile == PayloadProfile::Enterprise {
        spike::ENTERPRISE_HEAVY_MIX
    } else if realistic_cfg.is_some() {
        spike::REALISTIC_BASELINES_MIX
    } else {
        spike::DEFAULT_MIX
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("log_blaster=info".parse()?),
        )
        .init();

    let mut args = Args::parse();

    // Seed before anything draws randomness (the fleet is built below).
    if let Some(seed) = args.seed {
        event_core::rng::set_seed(seed);
        info!("RNG seed: {seed}");
    }

    // HEC and Vector use different default ports / path suffixes. When
    // `--hec` is set and `--vector` was left at its default, switch the
    // base URL to the HEC standard `:8088`. Users who explicitly pass
    // `--vector http://hec.example:8088` keep their override.
    const VECTOR_DEFAULT: &str = "http://localhost:8080";
    const HEC_DEFAULT_BASE: &str = "http://localhost:8088";
    if args.hec && args.vector == VECTOR_DEFAULT {
        args.vector = HEC_DEFAULT_BASE.to_string();
    }

    // OTLP mode is wholly separate from the raw-log transports: it builds its
    // own transport (OtlpHttp -> Vector :4318, or OtlpClickHouse -> :8123) and
    // runs `run_otlp_mode`. Short-circuit the Vector/HEC/Tenzir path-suffix and
    // token resolution below and dispatch directly.
    if args.otlp {
        return run_otlp_entry(args).await;
    }

    // Combo-join (NAN-1566): emit OTEL spans AND correlated UDM security logs in
    // one run, sharing a bounded trace_id pool, so spans<->logs correlation is
    // validatable. Like --otlp it builds its own ClickHouse transport and
    // bypasses the Vector/HEC/Tenzir path-suffix + token plumbing below.
    if args.combo_join {
        return run_combo_join_entry(args).await;
    }

    // Resolve the wire-format-specific path suffix. Idempotent — bails if
    // the user already passed a fully-qualified URL. Tenzir replaces the
    // Vector/HEC target wholesale: the raw NDJSON goes straight to the
    // `accept_http` listener URL, no path suffix.
    if let Some(t) = &args.tenzir {
        args.vector = t.trim_end_matches('/').to_string();
    } else {
        let trimmed = args.vector.trim_end_matches('/').to_string();
        args.vector = if args.hec {
            if trimmed.ends_with("/services/collector/event")
                || trimmed.ends_with("/services/collector/raw")
            {
                trimmed
            } else {
                format!("{trimmed}/services/collector/event")
            }
        } else if args.dev && !trimmed.ends_with("/ingest") {
            format!("{trimmed}/ingest")
        } else {
            trimmed
        };
    }
    info!(
        "Transport: {} → {}",
        if args.tenzir.is_some() {
            "Tenzir"
        } else if args.hec {
            "HEC"
        } else {
            "Vector"
        },
        args.vector
    );

    // Auth token resolution (matches scripts/generate-*.py convention):
    //   --token flag  >  VECTOR_AUTH_TOKEN env  (no built-in default: nano
    //   refuses its old public default token)
    // The token field is shared across the Vector and HEC transports — the
    // OOTB HEC listener also reads `VECTOR_AUTH_TOKEN` (one token to
    // rotate). The Tenzir listener has no auth, so skip resolution there.
    // --output never sends; with --tokens-file every source carries its own
    // token, so the shared one is optional there.
    let token_optional = args.output.is_some() || args.tokens_file.is_some();
    if args.token.is_none() && args.tenzir.is_none() && token_optional {
        args.token = std::env::var("VECTOR_AUTH_TOKEN").ok();
    }
    if args.token.is_none() && args.tenzir.is_none() && !token_optional {
        let resolved = std::env::var("VECTOR_AUTH_TOKEN")
            .unwrap_or_else(|_| {
                eprintln!("set --token or VECTOR_AUTH_TOKEN (an ingest token or the install token)");
                std::process::exit(2)
            });
        info!(
            "Using {} auth token: ***{}",
            if args.hec { "HEC" } else { "Vector" },
            tail4(&resolved)
        );
        args.token = Some(resolved);
    }

    // Force profile loading at startup so errors surface early
    let p = profiles::profiles();
    info!(
        "Profiles loaded: {} process chains, {} file hashes, {} proxy patterns",
        p.process_chains.len(),
        p.file_hashes.len(),
        p.proxy_patterns.len()
    );

    // Build the wire-format-specific transport once. Cheap-to-clone
    // (`Clone`) so each spawned worker carries its own copy without
    // sharing locks.
    let transport = if args.tenzir.is_some() {
        Transport::Tenzir {
            url: args.vector.clone(),
        }
    } else if args.hec {
        // NAN-919: HEC requires the X-Splunk-Request-Channel header when
        // the receiving source has ACK enabled (nano's OOTB config does).
        // `new_hec` generates a fresh per-process UUID for it.
        Transport::new_hec(args.vector.clone(), args.token.clone())
    } else {
        Transport::Vector {
            url: args.vector.clone(),
            token: args.token.clone(),
        }
    };

    let realistic_cfg = resolve_realistic_config(&args)?;
    let payload_profile: PayloadProfile = args.payload_profile.into();

    info!("Initializing World State ({} assets)...", args.assets);
    let world = Arc::new(parking_lot::RwLock::new(WorldState::new(args.assets)));

    {
        let w = world.read();
        println!(
            "\n--- Network Population ({} assets) ---",
            w.entities().len()
        );
        println!("  Workstations: {}", w.workstation_count);
        println!("  Laptops:      {}", w.laptop_count);
        println!("  Servers:      {}", w.server_count);
        println!("  Users:        {}", w.user_count);
        println!("  IP range:     10.1.x.x (endpoints), 10.2.x.x (servers)");
        println!("  Payload:      {}", payload_profile.as_str());
        if payload_profile == PayloadProfile::Enterprise {
            println!(
                "  Source types:  crowdstrike_falcon, windows_sysmon, fortinet, cloudflare, aws_cloudtrail, windows_event, okta, azure_signin, kubernetes_audit, linux_sysmon"
            );
            if let Some(cfg) = realistic_cfg {
                println!(
                    "  OOM stress:    {:.0}% (inject_attacks={}, scenarios={ATTACK_SCENARIO_COUNT})",
                    cfg.oom_stress_rate * 100.0,
                    args.inject_attacks
                );
            } else if args.inject_attacks {
                println!(
                    "  Attacks:       inject_attacks=true (scenarios={ATTACK_SCENARIO_COUNT})"
                );
            }
        } else if let Some(cfg) = realistic_cfg {
            println!(
                "  Source types:  cloudflare, windows_sysmon, linux_sysmon, aws_cloudtrail, aws_vpc_flow, cisco_umbrella, kubernetes_audit, okta, windows_event, azure_signin, github_audit, conduit_proxy, aws_s3_access, apache_access, microsoft_365, linux_auditd"
            );
            println!(
                "  Baselines:     realistic (oom_stress={:.0}%, inject_attacks={}, scenarios={ATTACK_SCENARIO_COUNT})",
                cfg.oom_stress_rate * 100.0,
                args.inject_attacks
            );
        } else {
            println!(
                "  Source types:  windows_sysmon, windows_event, conduit_proxy, apache_access, aws_cloudtrail"
            );
        }
        println!("--------------------------------------\n");
    }

    // Public benchmark: offline, byte-reproducible NDJSON (no network).
    if let Some(path) = args.output.clone() {
        let start = chrono::DateTime::parse_from_rfc3339(&args.start_time)
            .map_err(|e| anyhow::anyhow!("--start-time: {e}"))?
            .with_timezone(&Utc);
        let started = Utc::now();
        let t0 = Instant::now();
        let (written, attacks_injected) = bench::run_output_mode_with_options(
            &world.read(),
            &path,
            args.events,
            args.eps,
            start,
            args.chain_interval_secs,
            args.chain_max_hops,
            bench::OutputModeOptions {
                realistic: realistic_cfg,
                inject_attacks: args.inject_attacks,
                payload_profile,
            },
        )?;
        let elapsed = t0.elapsed().as_secs_f64();
        info!(
            "Wrote {} records ({} attack needles, profile={}) to {} in {:.1}s",
            written,
            attacks_injected,
            payload_profile.as_str(),
            path.display(),
            elapsed
        );
        bench::RunSummary {
            tool: "log-blaster",
            version: env!("CARGO_PKG_VERSION"),
            run_id: args.run_id.clone(),
            seed: args.seed,
            mode: "output",
            target_eps: args.eps,
            threads: 1,
            assets: args.assets,
            started_at: started.to_rfc3339(),
            ended_at: Utc::now().to_rfc3339(),
            elapsed_secs: elapsed,
            events_sent: written,
            achieved_eps: written as f64 / elapsed.max(1e-9),
            attack_needles_injected: attacks_injected,
            payload_profile: Some(payload_profile.as_str()),
            ..Default::default()
        }
        .write(args.summary_json.as_deref())?;
        return Ok(());
    }

    // NAN-1154: seed user_registry with identities matching the fleet's users,
    // then exit. Push nano_enrich kind=identity source=ad records through the
    // lane so a subsequent blast produces logs whose `.user` matches the
    // user_registry_dict key (lower(gen_user(i))) and enriches.
    if args.seed_identities {
        let roster = world.read().identity_roster();
        let client = Client::builder()
            .timeout(TokioDuration::from_secs(30))
            .build()?;
        info!(
            "Seeding {} identities to user_registry via the nano_enrich lane (source=ad)...",
            roster.len()
        );
        let mut sent = 0usize;
        for chunk in roster.chunks(500) {
            event_core::http::send_json_records(&client, &transport, "nano_enrich", chunk).await?;
            sent += chunk.len();
        }
        println!(
            "✓ Seeded {sent} identities (source=ad). Deploy the enrichments/identity/ad parser, \
             then run a blast — logs for those users will enrich via user_registry_dict."
        );
        return Ok(());
    }

    // Spawn a background lateral-movement chain emitter. One task shared
    // across both normal and blast modes — it fires a full chain (3 events
    // per hop × N hops) every `chain_interval_secs` so the `| lateral`
    // aggregate always has something to render.
    //
    // Skip during historical backfill so `Utc::now()` chain events cannot pull
    // backdated segments' `max_event_time_ms` to present time and block cold
    // tiering.
    let backfill_requested = args.backfill_days.is_some()
        || args.backfill_start.is_some()
        || args.backfill_end.is_some();
    let chain_handle = if args.chain_interval_secs > 0 && !backfill_requested {
        let chain_world = world.clone();
        let chain_transport = transport.clone();
        let interval_secs = args.chain_interval_secs;
        let max_hops = args.chain_max_hops;
        Some(tokio::spawn(async move {
            run_chain_emitter(chain_world, chain_transport, interval_secs, max_hops).await;
        }))
    } else {
        if args.chain_interval_secs > 0 && backfill_requested {
            info!(
                "Backfill mode active: disabling wall-clock lateral chain emitter so historical \
                 segments retain clean event-time bounds"
            );
        }
        None
    };

    let result = if args.spike {
        run_spike_mode(args, transport, world).await
    } else if args.blast {
        run_blast_mode(args, transport, world).await
    } else {
        run_normal_mode(args, transport, world).await
    };

    if let Some(h) = chain_handle {
        h.abort();
    }
    result
}

/// Tail characters of a secret for log display (masks most of it).
fn tail4(s: &str) -> String {
    if s.len() <= 4 {
        "***".to_string()
    } else {
        s[s.len() - 4..].to_string()
    }
}

/// Periodically emits a full lateral-movement chain (network + auth + remote
/// exec per hop). Picks a rotating seed across the workstation population so
/// the graph doesn't always center on the same host.
async fn run_chain_emitter(
    world: Arc<parking_lot::RwLock<WorldState>>,
    transport: Transport,
    interval_secs: u64,
    max_hops: usize,
) {
    let client = match Client::builder()
        .connect_timeout(TokioDuration::from_secs(10))
        .timeout(TokioDuration::from_secs(30))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            warn!("chain emitter: failed to build HTTP client: {}", e);
            return;
        }
    };
    let gen = LateralChainGenerator::new();
    let mut rng = event_core::rng::stream_rng(1_000);
    let mut seed_cursor: usize = 0;

    info!(
        "Lateral chain emitter active: every {}s, max {} hops",
        interval_secs, max_hops
    );

    // Prime delay so the first chain fires shortly after startup.
    tokio::time::sleep(TokioDuration::from_secs(5)).await;

    loop {
        let batch = {
            let w = world.read();
            let entities = w.entities();
            if entities.is_empty() {
                break;
            }
            // Rotate across the first N workstations so chains spread. Skip
            // servers (they make poor seeds in a "patient zero" scenario).
            let ws_count = w.workstation_count.max(1);
            let seed_idx = seed_cursor % ws_count.min(entities.len());
            seed_cursor = seed_cursor.wrapping_add(1);
            gen.emit_chain(&w, seed_idx, max_hops, Utc::now(), &mut rng)
        };

        if batch.is_empty() {
            tokio::time::sleep(TokioDuration::from_secs(interval_secs)).await;
            continue;
        }

        let seed_label = batch
            .first()
            .map(|e| e.display_label.clone())
            .unwrap_or_default();
        match send_batch_with_retry(&client, &transport, &batch, 3).await {
            Ok(()) => {
                info!(
                    "[CHAIN] {} events across {} hops (seed: {})",
                    batch.len(),
                    batch.len() / 3,
                    seed_label
                );
            }
            Err(e) => {
                warn!("chain emitter: failed to send batch ({} events): {}", batch.len(), e);
            }
        }

        tokio::time::sleep(TokioDuration::from_secs(interval_secs)).await;
    }
}

/// Bundle of all event generators instantiated per worker thread.
pub(crate) struct EventGenerators {
    pub sysmon: SysmonGenerator,
    pub winevt: WindowsEventGenerator,
    pub proxy: ProxyGenerator,
    pub apache: ApacheGenerator,
    pub cloudtrail: CloudTrailGenerator,
    pub cloudflare: CloudflareGenerator,
    pub okta: OktaGenerator,
    pub linux_sysmon: LinuxSysmonGenerator,
    pub kubernetes_audit: KubernetesAuditGenerator,
    pub github_audit: GithubAuditGenerator,
    pub enterprise_dns: EnterpriseDnsGenerator,
    pub aws_vpc_flow: AwsVpcFlowGenerator,
    pub azure_signin: AzureSigninGenerator,
    pub aws_s3_access: AwsS3AccessGenerator,
    pub microsoft_365: Microsoft365Generator,
    pub linux_auditd: LinuxAuditdGenerator,
    pub crowdstrike_falcon: CrowdStrikeFalconGenerator,
    pub fortinet: FortinetGenerator,
}

impl EventGenerators {
    pub(crate) fn new() -> Self {
        Self {
            sysmon: SysmonGenerator::new(),
            winevt: WindowsEventGenerator::new(),
            proxy: ProxyGenerator::new(),
            apache: ApacheGenerator::new(),
            cloudtrail: CloudTrailGenerator::new(),
            cloudflare: CloudflareGenerator::new(),
            okta: OktaGenerator::new(),
            linux_sysmon: LinuxSysmonGenerator::new(),
            kubernetes_audit: KubernetesAuditGenerator::new(),
            github_audit: GithubAuditGenerator::new(),
            enterprise_dns: EnterpriseDnsGenerator::new(),
            aws_vpc_flow: AwsVpcFlowGenerator::new(),
            azure_signin: AzureSigninGenerator::new(),
            aws_s3_access: AwsS3AccessGenerator::new(),
            microsoft_365: Microsoft365Generator::new(),
            linux_auditd: LinuxAuditdGenerator::new(),
            crowdstrike_falcon: CrowdStrikeFalconGenerator::new(),
            fortinet: FortinetGenerator::new(),
        }
    }
}

/// Choose a realistic target entity for attack scenario `slot` (server for server-egress
/// scenarios, rotating fleet entity otherwise).
pub(crate) fn pick_attack_target(
    slot: usize,
    ents: &[event_core::entity::Entity],
) -> &event_core::entity::Entity {
    if slot % ATTACK_SCENARIO_COUNT == 5 {
        ents.iter()
            .find(|e| e.ip.starts_with("10.2.") || e.hostname.starts_with("SRV-"))
            .unwrap_or(&ents[slot % ents.len().max(1)])
    } else {
        &ents[slot % ents.len().max(1)]
    }
}

/// Generate a single event, sampling source type from `mix` (assumed
/// normalized — caller is responsible). The historical fixed distribution
/// (60/10/12/10/8) lives in [`spike::DEFAULT_MIX`]; the 16-source 2.7.3
/// Continuous Baselines distribution lives in [`spike::REALISTIC_BASELINES_MIX`];
/// the 10-source 1.2–2.0 KB enterprise distribution lives in
/// [`spike::ENTERPRISE_HEAVY_MIX`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn generate_event(
    timestamp: chrono::DateTime<Utc>,
    entity: &event_core::entity::Entity,
    all_entities: &[event_core::entity::Entity],
    gens: &EventGenerators,
    mix: &spike::SourceMix,
    realistic: Option<RealisticBaselineConfig>,
    payload_profile: PayloadProfile,
    rng: &mut impl Rng,
) -> Event {
    let r: f64 = rng.random();
    let oom_rate = realistic.map(|c| c.oom_stress_rate).unwrap_or(0.0);
    let enterprise = payload_profile == PayloadProfile::Enterprise;
    let mut cum = mix.sysmon;
    if r < cum {
        if enterprise {
            return gens
                .sysmon
                .generate_enterprise(timestamp, entity, oom_rate, rng);
        }
        return match realistic {
            Some(cfg) => generate_realistic_sysmon(&gens.sysmon, timestamp, entity, cfg, rng),
            None => gens.sysmon.generate(timestamp, entity, rng),
        };
    }
    cum += mix.winevt;
    if r < cum {
        if enterprise {
            return gens
                .winevt
                .generate_enterprise(timestamp, entity, all_entities, oom_rate, rng);
        }
        return match realistic {
            Some(cfg) => {
                generate_realistic_winevt(&gens.winevt, timestamp, entity, all_entities, cfg, rng)
            }
            None => gens.winevt.generate(timestamp, entity, all_entities, rng),
        };
    }
    cum += mix.proxy;
    if r < cum {
        return match realistic {
            Some(cfg) => generate_realistic_proxy(timestamp, entity, cfg, rng),
            None => gens.proxy.generate(timestamp, entity, rng),
        };
    }
    cum += mix.apache;
    if r < cum {
        return gens.apache.generate(timestamp, entity, rng);
    }
    cum += mix.cloudtrail;
    if r < cum || !mix.has_extended_sources() {
        if enterprise {
            return gens
                .cloudtrail
                .generate_enterprise(timestamp, entity, oom_rate, rng);
        }
        return match realistic {
            Some(cfg) => generate_realistic_cloudtrail(timestamp, entity, cfg, rng),
            None => gens.cloudtrail.generate(timestamp, entity, rng),
        };
    }
    cum += mix.cloudflare;
    if r < cum {
        if enterprise {
            return gens
                .cloudflare
                .generate_enterprise(timestamp, entity, oom_rate, rng);
        }
        return gens.cloudflare.generate(timestamp, entity, oom_rate, rng);
    }
    cum += mix.okta;
    if r < cum {
        if enterprise {
            return gens
                .okta
                .generate_enterprise(timestamp, entity, oom_rate, rng);
        }
        return gens.okta.generate(timestamp, entity, oom_rate, rng);
    }
    cum += mix.linux_sysmon;
    if r < cum {
        return gens.linux_sysmon.generate(timestamp, entity, oom_rate, rng);
    }
    cum += mix.kubernetes_audit;
    if r < cum {
        return gens
            .kubernetes_audit
            .generate(timestamp, entity, oom_rate, rng);
    }
    cum += mix.github_audit;
    if r < cum {
        return gens.github_audit.generate(timestamp, entity, oom_rate, rng);
    }
    cum += mix.cisco_umbrella;
    if r < cum {
        return gens
            .enterprise_dns
            .generate(timestamp, entity, oom_rate, rng);
    }
    cum += mix.aws_vpc_flow;
    if r < cum {
        return gens.aws_vpc_flow.generate(timestamp, entity, rng);
    }
    cum += mix.azure_signin;
    if r < cum {
        if enterprise {
            return gens
                .azure_signin
                .generate_enterprise(timestamp, entity, oom_rate, rng);
        }
        return gens.azure_signin.generate(timestamp, entity, oom_rate, rng);
    }
    cum += mix.aws_s3_access;
    if r < cum {
        return gens.aws_s3_access.generate(timestamp, entity, rng);
    }
    cum += mix.microsoft_365;
    if r < cum {
        return gens.microsoft_365.generate(timestamp, entity, rng);
    }
    cum += mix.linux_auditd;
    if r < cum {
        return gens.linux_auditd.generate(timestamp, entity, rng);
    }
    cum += mix.crowdstrike_falcon;
    if r < cum {
        return gens.crowdstrike_falcon.generate(timestamp, entity, rng);
    }
    cum += mix.fortinet;
    if r < cum || mix.fortinet > 0.0 {
        return gens.fortinet.generate(timestamp, entity, rng);
    }
    if mix.crowdstrike_falcon > 0.0 {
        return gens.crowdstrike_falcon.generate(timestamp, entity, rng);
    }
    gens.linux_auditd.generate(timestamp, entity, rng)
}

async fn run_normal_mode(
    args: Args,
    transport: Transport,
    world: Arc<parking_lot::RwLock<WorldState>>,
) -> Result<()> {
    let client = Client::builder()
        .pool_max_idle_per_host(4)
        .connect_timeout(TokioDuration::from_secs(10))
        .timeout(TokioDuration::from_secs(30))
        .build()?;

    let use_batching = args.rate > 120;
    let batch_interval_ms: u64 = if use_batching { 1000 } else { 0 };
    if use_batching {
        info!("High rate detected ({}epm), using batched sends", args.rate);
    }

    let realistic_cfg = resolve_realistic_config(&args)?;
    let payload_profile: PayloadProfile = args.payload_profile.into();
    let mix = resolve_mix(payload_profile, realistic_cfg);
    let gens = EventGenerators::new();

    let sleep_ms = (60_000.0 / args.rate as f64) as u64;
    info!(
        "Starting simulation (profile={}). Rate: ~{} events/min. {}: {}",
        payload_profile.as_str(),
        args.rate,
        transport.kind(),
        args.vector
    );

    let mut sim_time = Utc::now();
    let start_time = Instant::now();
    let mut rng = rand::rng();
    let mut batcher: SourceBatcher<()> = SourceBatcher::for_transport(500, &transport);
    let max_age = TokioDuration::from_millis(batch_interval_ms.max(1));
    let mut consecutive_errors = 0u32;

    loop {
        // Generate event
        let event = {
            let w = world.read();
            let entity = w.random_entity();
            generate_event(
                sim_time,
                entity,
                w.entities(),
                &gens,
                &mix,
                realistic_cfg,
                payload_profile,
                &mut rng,
            )
        };

        if !args.quiet {
            println!(
                "[BASE] {} {}",
                sim_time.format("%H:%M:%S"),
                event.display_label
            );
        }

        if use_batching {
            let now = Instant::now();
            let mut ready = Vec::new();
            if let Some(full) = batcher.push(event, None, now) {
                ready.push(full);
            }
            ready.extend(batcher.drain_expired(now, max_age));
            for batch in ready {
                let len = batch.events.len();
                match send_batch_with_retry(&client, &transport, &batch.events, 3).await {
                    Ok(()) => {
                        consecutive_errors = 0;
                    }
                    Err(e) => {
                        consecutive_errors += 1;
                        warn!(
                            "Error sending batch ({} events): {:#} (consecutive errors: {})",
                            len,
                            e,
                            consecutive_errors
                        );
                        if consecutive_errors >= 10 {
                            error!("10 consecutive send failures, backing off 10s");
                            tokio::time::sleep(TokioDuration::from_secs(10)).await;
                            consecutive_errors = 0;
                        }
                    }
                }
            }
        } else {
            match send_event(&client, &transport, &event).await {
                Ok(()) => {
                    consecutive_errors = 0;
                }
                Err(e) => {
                    consecutive_errors += 1;
                    warn!(
                        "Error sending event: {:#} (consecutive errors: {})",
                        e, consecutive_errors
                    );
                    if consecutive_errors >= 10 {
                        error!("10 consecutive send failures, backing off 10s");
                        tokio::time::sleep(TokioDuration::from_secs(10)).await;
                        consecutive_errors = 0;
                    }
                }
            }
        }

        // Rate limiting
        let loop_elapsed = sim_time
            .signed_duration_since(Utc::now())
            .num_milliseconds();
        let remaining = (sleep_ms as i64 + loop_elapsed).max(0) as u64;
        if remaining > 0 {
            tokio::time::sleep(TokioDuration::from_millis(remaining)).await;
        }
        sim_time = Utc::now();

        if args.duration > 0 {
            let elapsed = start_time.elapsed().as_secs() / 60;
            if elapsed >= args.duration {
                break;
            }
        }
    }

    for batch in batcher.drain_all() {
        if let Err(e) = send_batch_with_retry(&client, &transport, &batch.events, 3).await {
            warn!("Error flushing final batch: {:#}", e);
        }
    }

    Ok(())
}

/// Wait until every detached send guarded by `semaphore` has released its
/// permit. Counters are updated before permit release, so totals read after
/// this barrier include all requests accepted before shutdown.
async fn wait_for_inflight(semaphore: Arc<tokio::sync::Semaphore>, capacity: usize) {
    let permits = u32::try_from(capacity).expect("in-flight capacity fits in u32");
    if let Ok(all) = semaphore.acquire_many_owned(permits).await {
        drop(all);
    }
}

#[cfg(test)]
mod inflight_shutdown_tests {
    use super::*;

    #[tokio::test]
    async fn shutdown_barrier_waits_for_counter_updates() {
        let semaphore = Arc::new(tokio::sync::Semaphore::new(1));
        let permit = semaphore.clone().acquire_owned().await.unwrap();
        let sent = Arc::new(AtomicU64::new(0));
        let task_sent = sent.clone();
        let task = tokio::spawn(async move {
            tokio::time::sleep(TokioDuration::from_millis(20)).await;
            task_sent.fetch_add(17, Ordering::Relaxed);
            drop(permit);
        });

        wait_for_inflight(semaphore, 1).await;
        assert_eq!(sent.load(Ordering::Relaxed), 17);
        task.await.unwrap();
    }
}

/// RAII guard ensuring `active_workers` is decremented and `workers_done` is
/// notified even if a worker task panics, preventing finite-backfill deadlocks.
struct WorkerExitGuard {
    active_workers: Arc<AtomicUsize>,
    workers_done: Arc<tokio::sync::Notify>,
}

impl Drop for WorkerExitGuard {
    fn drop(&mut self) {
        if self.active_workers.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.workers_done.notify_one();
        }
    }
}

/// Validate and build the chronological [`bench::BackfillSchedule`] for blast
/// mode when `--backfill-days` or `--backfill-start` is set.
fn resolve_blast_backfill(
    args: &Args,
    now: DateTime<Utc>,
    run_secs: u64,
) -> Result<Option<Arc<bench::BackfillSchedule>>> {
    let has_range = args.backfill_days.is_some() || args.backfill_start.is_some();
    if !has_range {
        if args.backfill_end.is_some() {
            bail!("--backfill-end requires --backfill-days or --backfill-start");
        }
        if args.backfill_events.is_some() {
            bail!("--backfill-events requires --backfill-days or --backfill-start");
        }
        if args.needle_id.is_some() {
            bail!("--needle-id requires --backfill-days or --backfill-start");
        }
        return Ok(None);
    }

    let end = match args.backfill_end.as_deref() {
        Some(raw) => DateTime::parse_from_rfc3339(raw)
            .map_err(|e| anyhow::anyhow!("--backfill-end: {e}"))?
            .with_timezone(&Utc),
        None => now,
    };

    let start = match (args.backfill_days, args.backfill_start.as_deref()) {
        (Some(days), None) => {
            if days == 0 {
                bail!("--backfill-days must be > 0");
            }
            if i64::from(days) > bench::BackfillSchedule::MAX_BACKFILL_DAYS {
                bail!(
                    "--backfill-days ({days}) exceeds maximum supported {} days",
                    bench::BackfillSchedule::MAX_BACKFILL_DAYS
                );
            }
            end.checked_sub_signed(ChronoDuration::days(i64::from(days)))
                .ok_or_else(|| anyhow::anyhow!("--backfill-days ({days}) underflows timestamp"))?
        }
        (None, Some(raw)) => DateTime::parse_from_rfc3339(raw)
            .map_err(|e| anyhow::anyhow!("--backfill-start: {e}"))?
            .with_timezone(&Utc),
        _ => bail!("specify at most one of --backfill-days or --backfill-start"),
    };

    let needle_id = match args.needle_id.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty()
                || !trimmed
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            {
                bail!(
                    "--needle-id must be non-empty ASCII alphanumeric with optional '-', '_', or '.'"
                );
            }
            Some(trimmed.to_string())
        }
        None => None,
    };

    let total_duration_secs = (run_secs > 0).then_some(run_secs as f64);
    let schedule = bench::BackfillSchedule::new(
        start,
        end,
        args.backfill_events,
        total_duration_secs,
        needle_id,
    )?;
    Ok(Some(Arc::new(schedule)))
}

/// Shared per-worker dispatch context for spawning semaphore-bounded HTTP POSTs
/// from [`SourceBatcher`] ready batches (both steady-state flushes and final drain).
#[derive(Clone)]
struct BlastSendContext {
    thread_id: usize,
    client: Client,
    router: Arc<bench::Router>,
    backfill: Option<Arc<bench::BackfillSchedule>>,
    marker_run: Option<Arc<String>>,
    marker_seq: Arc<AtomicU64>,
    markers_sent: Arc<AtomicU64>,
    markers_failed: Arc<AtomicU64>,
    sent_totals: Arc<parking_lot::Mutex<(u64, u64)>>,
    wire_bytes_failed: Arc<AtomicU64>,
    response_latencies_us: Arc<parking_lot::Mutex<VecDeque<u64>>>,
    failed_batches: Arc<AtomicU64>,
    failed_events: Arc<AtomicU64>,
    request_log: Option<Arc<parking_lot::Mutex<std::fs::File>>>,
    max_retries: u32,
}

impl BlastSendContext {
    const MAX_LATENCY_SAMPLES: usize = 100_000;

    async fn dispatch(
        &self,
        sem: &Arc<tokio::sync::Semaphore>,
        ready: ReadyBatch<(usize, bench::NeedleRecord)>,
    ) {
        if ready.events.is_empty() {
            return;
        }
        let permit = match sem.clone().acquire_owned().await {
            Ok(p) => p,
            Err(_) => return,
        };
        let batch = ready.events;
        let batch_len = batch.len() as u64;
        let (pending_needle_slots, pending_needle_records): (Vec<usize>, Vec<bench::NeedleRecord>) =
            ready.meta.into_iter().unzip();
        // Keep markers out of the homogeneous data batch so `Router::send` always
        // hits Fast Path 2 (zero HashMap regrouping) even when `--run-id` is set.
        let marker = self.marker_run.as_ref().map(|run| {
            let marker_ts = batch
                .first()
                .and_then(|e| DateTime::parse_from_rfc3339(&e.timestamp).ok())
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(Utc::now);
            let seq = self.marker_seq.fetch_add(1, Ordering::Relaxed);
            bench::marker_event(run, self.thread_id, seq, marker_ts)
        });

        let ctx = self.clone();
        tokio::spawn(async move {
            let request_started = Instant::now();
            let started_unix_ms = Utc::now().timestamp_millis();
            let mut sent = ctx.router.send(&ctx.client, batch, ctx.max_retries).await;
            if let Some(marker_ev) = marker {
                let marker_sent = ctx
                    .router
                    .send(&ctx.client, vec![marker_ev], ctx.max_retries)
                    .await;
                sent.markers_ok += marker_sent.markers_ok;
                sent.markers_failed += marker_sent.markers_failed;
            }
            ctx.markers_sent.fetch_add(sent.markers_ok, Ordering::Relaxed);
            ctx.markers_failed
                .fetch_add(sent.markers_failed, Ordering::Relaxed);
            ctx.wire_bytes_failed
                .fetch_add(sent.wire_bytes_failed, Ordering::Relaxed);
            ctx.failed_events
                .fetch_add(sent.events_failed, Ordering::Relaxed);
            // Update accepted events & wire bytes atomically together before any I/O.
            {
                let mut totals = ctx.sent_totals.lock();
                totals.0 += sent.events_ok;
                totals.1 += sent.wire_bytes_ok;
            }
            // Commit confirmed needles only when the CloudTrail batch succeeded;
            // otherwise unclaim their slots so failed sends never record phantom needles.
            if let Some(sched) = ctx.backfill.as_ref() {
                if !pending_needle_records.is_empty() {
                    if sent.cloudtrail_failed {
                        sched.unclaim_needle_slots(&pending_needle_slots);
                    } else {
                        sched.confirm_needles(pending_needle_records);
                    }
                }
            }
            let outcome: Result<()> = if sent.events_failed == 0 {
                Ok(())
            } else {
                Err(anyhow::anyhow!(
                    "{} of {} events failed",
                    sent.events_failed,
                    batch_len
                ))
            };
            if let Some(log) = ctx.request_log.as_ref() {
                use std::io::Write as _;
                let error = outcome
                    .as_ref()
                    .err()
                    .map(|e| format!("{e:#}").replace([',', '\n'], " "))
                    .unwrap_or_default();
                let _ = writeln!(
                    log.lock(),
                    "{},{:.1},{},{},{}",
                    started_unix_ms,
                    request_started.elapsed().as_secs_f64() * 1000.0,
                    batch_len,
                    outcome.is_ok(),
                    error
                );
            }
            if outcome.is_err() {
                ctx.failed_batches.fetch_add(1, Ordering::Relaxed);
            }
            match outcome {
                Ok(()) => {
                    let mut latencies = ctx.response_latencies_us.lock();
                    if latencies.len() == Self::MAX_LATENCY_SAMPLES {
                        latencies.pop_front();
                    }
                    latencies.push_back(request_started.elapsed().as_micros() as u64);
                }
                Err(e) => {
                    error!(
                        "Thread {}: Error sending batch after retries: {:#}",
                        ctx.thread_id, e
                    );
                }
            }
            drop(permit);
        });
    }
}

async fn run_blast_mode(
    args: Args,
    transport: Transport,
    world: Arc<parking_lot::RwLock<WorldState>>,
) -> Result<()> {
    const MAX_INFLIGHT_PER_THREAD: u32 = 1024;
    if args.threads == 0 {
        bail!("--threads must be > 0");
    }
    if args.inflight == 0 || args.inflight > MAX_INFLIGHT_PER_THREAD {
        bail!("--inflight must be in 1..={MAX_INFLIGHT_PER_THREAD}");
    }

    let run_secs = args
        .duration_secs
        .unwrap_or(args.duration.saturating_mul(60));
    let run_started_at = Utc::now();
    let realistic_cfg = resolve_realistic_config(&args)?;
    let payload_profile: PayloadProfile = args.payload_profile.into();
    let blast_mix = resolve_mix(payload_profile, realistic_cfg);
    let inject_attacks = args.inject_attacks;
    let attack_interval_secs = args.attack_interval_secs;
    let backfill = resolve_blast_backfill(&args, run_started_at, run_secs)?;
    let target_bps = bench::resolve_target_bytes_per_sec(args.target_tb_per_day, args.target_mbps)?;
    let per_thread_bps = target_bps.map(|bps| bps / args.threads as f64);
    let transport_template = transport.clone();

    let eps_per_thread_raw = if target_bps.is_some() {
        0
    } else {
        args.eps / args.threads as u32
    };
    let max_sleep_ms: u64 = 1000;
    let est_bytes_per_event = payload_profile.estimated_bytes_per_event();
    let effective_batch_size = if let Some(bps) = per_thread_bps {
        bench::resolve_wire_batch_size(args.batch_size, bps, est_bytes_per_event)
    } else if eps_per_thread_raw > 0 {
        let ideal = args.batch_size;
        let max_batch_for_sleep = (eps_per_thread_raw as u64 * max_sleep_ms / 1000) as usize;
        ideal.min(max_batch_for_sleep).max(1)
    } else {
        args.batch_size.max(1)
    };
    let est_per_thread_eps = if let Some(bps) = per_thread_bps {
        Some(bps / est_bytes_per_event)
    } else if eps_per_thread_raw > 0 {
        Some(eps_per_thread_raw as f64)
    } else {
        None
    };
    let batcher_batch_size = bench::resolve_per_source_batch_size(
        effective_batch_size,
        est_per_thread_eps,
        blast_mix.active_source_count(),
        transport_template.requires_per_source_batching(),
    );

    if let Some(bps) = target_bps {
        let mbps = bps / 1_000_000.0;
        let tb_day = bps * 86_400.0 / 1_000_000_000_000.0;
        info!(
            "BLAST MODE (profile={}): Target {:.2} MB/s ({:.2} TB/day wire) with {} threads, inflight {}, batch size {} (requested {})",
            payload_profile.as_str(),
            mbps,
            tb_day,
            args.threads,
            args.inflight,
            effective_batch_size,
            args.batch_size
        );
    } else {
        info!(
            "BLAST MODE (profile={}): Target {} EPS with {} threads, inflight {}, batch size {} (requested {})",
            payload_profile.as_str(),
            args.eps,
            args.threads,
            args.inflight,
            effective_batch_size,
            args.batch_size
        );
    }
    if let Some(ref sched) = backfill {
        info!(
            "BACKFILL WINDOW: [{} .. {}) ({})",
            sched.start().to_rfc3339(),
            sched.end().to_rfc3339(),
            if let Some(n) = args.backfill_events {
                format!("{n} target base events")
            } else {
                format!("{run_secs}s wall-clock ramp")
            }
        );
    }

    // Public benchmark: one ingest token per source type, plus sequenced
    // markers when a run id and a marker token are given.
    let router = Arc::new(bench::Router::new(
        &args.vector,
        transport,
        args.tokens_file.as_deref(),
    )?);
    let marker_run = match (&args.run_id, router.has_marker_lane()) {
        (Some(run), true) => Some(Arc::new(run.clone())),
        (Some(_), false) => {
            warn!(
                "--run-id given but no `{}` token in --tokens-file: no markers",
                bench::MARKER_SOURCE
            );
            None
        }
        _ => None,
    };
    let marker_seq = Arc::new(AtomicU64::new(0));
    let markers_sent = Arc::new(AtomicU64::new(0));
    let markers_failed = Arc::new(AtomicU64::new(0));
    let run_t0 = Instant::now();

    // Paired `(events_ok, wire_bytes_ok)` updated under a single lock with zero
    // I/O so wire-rate pacing and 1Hz stats never observe torn bytes/event ratios.
    let sent_totals = Arc::new(parking_lot::Mutex::new((0u64, 0u64)));
    let wire_bytes_failed = Arc::new(AtomicU64::new(0));
    // NAN-5004: source acknowledgements move response completion to the disk
    // buffer commit point. Keep request-level latency samples so the 3k EPS
    // durability proof reports the cost as well as accepted throughput. Retain
    // only the latest bounded window so an unbounded blast cannot grow memory.
    let response_latencies_us = Arc::new(parking_lot::Mutex::new(VecDeque::<u64>::new()));
    // Level-triggered stop signal: prevents missed wakeups between loop check
    // and pacing sleep (`tokio::sync::watch` remembers `true` once sent).
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let active_workers = Arc::new(AtomicUsize::new(args.threads));
    let workers_done = Arc::new(tokio::sync::Notify::new());

    let inflight_per_thread = args.inflight as usize;
    let max_retries = args.max_retries;
    let failed_batches = Arc::new(AtomicU64::new(0));
    let failed_events = Arc::new(AtomicU64::new(0));
    let attack_needles_injected = Arc::new(AtomicU64::new(0));
    // For backfill + `--inject-attacks`, claim each of the 13 scenarios once
    // when simulated time crosses 87%..=99% of `[start, end)`.
    let backfill_attack_slots: Arc<[AtomicBool; ATTACK_SCENARIO_COUNT]> =
        Arc::new(std::array::from_fn(|_| AtomicBool::new(false)));
    let request_log = match args.request_log.as_ref() {
        Some(path) => {
            let mut file = std::fs::OpenOptions::new().create(true).append(true).open(path)?;
            use std::io::Write as _;
            writeln!(file, "start_unix_ms,latency_ms,events,ok,error")?;
            Some(Arc::new(parking_lot::Mutex::new(file)))
        }
        None => None,
    };

    // Live (non-backfill) periodic correlated attack needle emitter routed
    // through `bench::Router` so per-source tokens (`cloudflare`, `okta`,
    // `linux_sysmon`, `windows_sysmon`, `aws_cloudtrail`) work cleanly.
    let attack_handle = if inject_attacks && backfill.is_none() && attack_interval_secs > 0 {
        let atk_world = world.clone();
        let atk_router = router.clone();
        let atk_totals = sent_totals.clone();
        let atk_wire_failed = wire_bytes_failed.clone();
        let atk_events_failed = failed_events.clone();
        let atk_count = attack_needles_injected.clone();
        let mut atk_stop = stop_rx.clone();
        Some(tokio::spawn(async move {
            let client = match Client::builder()
                .connect_timeout(TokioDuration::from_secs(10))
                .timeout(TokioDuration::from_secs(30))
                .build()
            {
                Ok(c) => c,
                Err(e) => {
                    warn!("attack emitter: failed to build HTTP client: {e}");
                    return;
                }
            };
            let cf = CloudflareGenerator::new();
            let okta = OktaGenerator::new();
            let linux = LinuxSysmonGenerator::new();
            let mut rng = event_core::rng::stream_rng(2_000);
            let mut seq = 0u64;
            info!(
                "Correlated attack needle emitter active: every {}s ({} real attack chains)",
                attack_interval_secs, ATTACK_SCENARIO_COUNT
            );
            let prime = attack_interval_secs.min(5);
            tokio::select! {
                _ = tokio::time::sleep(TokioDuration::from_secs(prime)) => {}
                _ = atk_stop.wait_for(|&s| s) => return,
            }
            while !*atk_stop.borrow() {
                let (name, evs) = {
                    let w = atk_world.read();
                    let ents = w.entities();
                    if ents.is_empty() {
                        break;
                    }
                    let target = pick_attack_target(seq as usize, ents);
                    generate_attack_needle(seq, Utc::now(), target, &cf, &okta, &linux, &mut rng)
                };
                let sent = atk_router.send(&client, evs, max_retries).await;
                {
                    let mut totals = atk_totals.lock();
                    totals.0 += sent.events_ok;
                    totals.1 += sent.wire_bytes_ok;
                }
                atk_wire_failed.fetch_add(sent.wire_bytes_failed, Ordering::Relaxed);
                atk_events_failed.fetch_add(sent.events_failed, Ordering::Relaxed);
                if sent.events_ok > 0 {
                    atk_count.fetch_add(1, Ordering::Relaxed);
                    info!(
                        "[ATTACK_NEEDLE] scenario={} seq={} events_ok={} events_failed={}",
                        name, seq, sent.events_ok, sent.events_failed
                    );
                }
                seq = seq.wrapping_add(1);
                tokio::select! {
                    _ = tokio::time::sleep(TokioDuration::from_secs(attack_interval_secs)) => {}
                    _ = atk_stop.wait_for(|&s| s) => break,
                }
            }
        }))
    } else {
        None
    };

    let mut handles = Vec::new();
    for thread_id in 0..args.threads {
        let router = router.clone();
        let transport_template = transport_template.clone();
        let marker_run = marker_run.clone();
        let marker_seq = marker_seq.clone();
        let markers_sent = markers_sent.clone();
        let markers_failed = markers_failed.clone();
        let sent_totals = sent_totals.clone();
        let wire_bytes_failed = wire_bytes_failed.clone();
        let response_latencies_us = response_latencies_us.clone();
        let stop_tx_worker = stop_tx.clone();
        let mut stop_rx_worker = stop_rx.clone();
        let active_workers = active_workers.clone();
        let workers_done = workers_done.clone();
        let backfill = backfill.clone();
        let backfill_attack_slots = backfill_attack_slots.clone();
        let attack_needles_injected = attack_needles_injected.clone();
        let worker_world = world.clone();
        let batch_size = effective_batch_size;
        let per_source_batch_size = batcher_batch_size;
        let worker_seed = args.seed;
        // Stagger per-thread max_age slightly (5.0s..6.3s) so even low-weight
        // tail buckets across threads don't fire synchronized expiry bursts.
        let worker_max_age =
            DEFAULT_BATCH_MAX_AGE + TokioDuration::from_millis((thread_id as u64 % 8) * 187);
        let max_inflight = inflight_per_thread;
        let failed_batches = failed_batches.clone();
        let failed_events = failed_events.clone();
        let request_log = request_log.clone();

        let handle = tokio::spawn(async move {
            let _exit_guard = WorkerExitGuard {
                active_workers,
                workers_done,
            };
            let client = Client::builder()
                .pool_max_idle_per_host(max_inflight + 2)
                .connect_timeout(TokioDuration::from_secs(10))
                .timeout(TokioDuration::from_secs(30))
                .build()
                .expect("Failed to create HTTP client");

            let gens = EventGenerators::new();
            // Seeded per worker when --seed is set (OS-seeded otherwise).
            let mut rng = match worker_seed {
                Some(s) => event_core::rng::stream_rng_seeded(s, thread_id as u64 + 1),
                None => event_core::rng::stream_rng(thread_id as u64 + 1),
            };

            let sem = Arc::new(tokio::sync::Semaphore::new(max_inflight));
            let mut pacer = per_thread_bps
                .map(|bps| bench::WirePacer::new(bps, tokio::time::Instant::now()));
            let mut batcher: SourceBatcher<(usize, bench::NeedleRecord)> =
                SourceBatcher::for_transport(per_source_batch_size, &transport_template);
            let send_ctx = BlastSendContext {
                thread_id,
                client,
                router,
                backfill: backfill.clone(),
                marker_run,
                marker_seq,
                markers_sent,
                markers_failed,
                sent_totals: sent_totals.clone(),
                wire_bytes_failed,
                response_latencies_us,
                failed_batches,
                failed_events,
                request_log,
                max_retries,
            };

            while !*stop_rx_worker.borrow() {
                // Claim finite backfill range before generating so workers exit
                // cleanly as soon as target events are exhausted.
                let (claimed_start_idx, this_batch_size) = match backfill.as_ref() {
                    Some(sched) if sched.is_event_bounded() => {
                        match sched.claim_event_batch(batch_size) {
                            Some(slice) => (Some(slice.0), slice.1),
                            None => {
                                // Wake any peer workers sleeping inside pacing loops.
                                let _ = stop_tx_worker.send(true);
                                break;
                            }
                        }
                    }
                    _ => (None, batch_size),
                };

                let batch_fallback_ts = match (backfill.as_ref(), claimed_start_idx) {
                    (Some(_), Some(_)) => None,
                    (Some(sched), None) => {
                        Some(sched.timestamp_for_elapsed(run_t0.elapsed().as_secs_f64()))
                    }
                    (None, _) => Some(Utc::now()),
                };
                let now = Instant::now();
                let mut ready_batches: Vec<ReadyBatch<(usize, bench::NeedleRecord)>> = Vec::new();
                let mut generated_wire_bytes = 0u64;
                let mut generated_events = 0u64;
                let use_sim_day = backfill.is_some();

                {
                    let w = worker_world.read();
                    for offset in 0..this_batch_size {
                        let sim_time = match (backfill.as_ref(), claimed_start_idx) {
                            (Some(sched), Some(first_idx)) => {
                                sched.timestamp_for_index(first_idx + offset as u64)
                            }
                            _ => batch_fallback_ts.expect("non-event-bounded mode sets fallback"),
                        };
                        let sim_day = sim_time.timestamp().div_euclid(86_400);

                        let mut push_event =
                            |ev: Event,
                             meta: Option<(usize, bench::NeedleRecord)>,
                             ev_sim_day: i64| {
                                if pacer.is_some() {
                                    generated_wire_bytes += transport_template
                                        .estimate_batch_wire_bytes(std::slice::from_ref(&ev))
                                        + u64::from(matches!(
                                            transport_template,
                                            Transport::Vector { .. }
                                        ));
                                }
                                generated_events += 1;
                                if use_sim_day {
                                    ready_batches.extend(
                                        batcher.push_with_sim_day(ev, meta, ev_sim_day, now),
                                    );
                                } else if let Some(ready) = batcher.push(ev, meta, now) {
                                    ready_batches.push(ready);
                                }
                            };

                        if let Some(sched) = backfill.as_ref() {
                            for (slot, needle_ev, needle_rec) in sched.claim_due_needles(sim_time) {
                                let needle_day = DateTime::parse_from_rfc3339(&needle_ev.timestamp)
                                    .map(|dt| dt.timestamp().div_euclid(86_400))
                                    .unwrap_or(sim_day);
                                push_event(needle_ev, Some((slot, needle_rec)), needle_day);
                            }
                            if inject_attacks {
                                let span_ms = (sched.end() - sched.start()).num_milliseconds().max(1);
                                let pos_ms = (sim_time - sched.start()).num_milliseconds().max(0);
                                let pct = (pos_ms.saturating_mul(100)) / span_ms;
                                for slot in 0..ATTACK_SCENARIO_COUNT {
                                    let threshold = 87i64 + slot as i64;
                                    if pct >= threshold
                                        && !backfill_attack_slots[slot].load(Ordering::Relaxed)
                                        && !backfill_attack_slots[slot].swap(true, Ordering::AcqRel)
                                    {
                                        let ents = w.entities();
                                        let target = pick_attack_target(slot, ents);
                                        let (name, evs) = generate_attack_needle(
                                            slot as u64,
                                            sim_time,
                                            target,
                                            &gens.cloudflare,
                                            &gens.okta,
                                            &gens.linux_sysmon,
                                            &mut rng,
                                        );
                                        info!(
                                            "[ATTACK_NEEDLE:backfill] scenario={} ts={} events={}",
                                            name,
                                            sim_time.to_rfc3339(),
                                            evs.len()
                                        );
                                        for ev in evs {
                                            let ev_day = DateTime::parse_from_rfc3339(&ev.timestamp)
                                                .map(|dt| dt.timestamp().div_euclid(86_400))
                                                .unwrap_or(sim_day);
                                            push_event(ev, None, ev_day);
                                        }
                                        attack_needles_injected.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            }
                        }
                        let entity = w.random_entity();
                        let event = generate_event(
                            sim_time,
                            entity,
                            w.entities(),
                            &gens,
                            &blast_mix,
                            realistic_cfg,
                            payload_profile,
                            &mut rng,
                        );
                        push_event(event, None, sim_day);
                    }
                }

                // Periodically flush aged partial per-source buffers so low-rate
                // sources don't stall for minutes under low EPS.
                ready_batches.extend(batcher.drain_expired(now, worker_max_age));

                for ready in ready_batches {
                    send_ctx.dispatch(&sem, ready).await;
                }

                // Skip trailing pacing sleep once an event-bounded backfill is exhausted.
                if backfill.as_ref().is_some_and(|s| s.is_exhausted()) {
                    let _ = stop_tx_worker.send(true);
                    break;
                }

                let pace_deadline = if let Some(ref mut p) = pacer {
                    let paced_bytes = if matches!(transport_template, Transport::Vector { .. }) {
                        generated_wire_bytes as f64
                    } else {
                        let (obs_ev, obs_bytes) = *sent_totals.lock();
                        if obs_ev >= generated_events && obs_bytes > 0 {
                            (obs_bytes as f64 / obs_ev as f64) * (generated_events as f64)
                        } else {
                            generated_wire_bytes as f64
                        }
                    };
                    p.advance(paced_bytes, tokio::time::Instant::now())
                } else if eps_per_thread_raw > 0 {
                    let sleep_ms = (this_batch_size as f64 / eps_per_thread_raw as f64) * 1000.0;
                    Some(tokio::time::Instant::now() + TokioDuration::from_millis(sleep_ms as u64))
                } else {
                    None
                };
                if let Some(pace_deadline) = pace_deadline {
                    while !*stop_rx_worker.borrow() {
                        let now_tokio = tokio::time::Instant::now();
                        if now_tokio >= pace_deadline {
                            break;
                        }
                        let expiry_wake = batcher
                            .next_expiry(worker_max_age)
                            .map(tokio::time::Instant::from_std);
                        let wake = expiry_wake.map_or(pace_deadline, |e| e.min(pace_deadline));
                        tokio::select! {
                            _ = tokio::time::sleep_until(wake) => {}
                            _ = stop_rx_worker.wait_for(|&s| s) => break,
                        }
                        if expiry_wake.is_some_and(|e| e <= wake) {
                            for ready in batcher.drain_expired(Instant::now(), worker_max_age) {
                                send_ctx.dispatch(&sem, ready).await;
                            }
                        }
                    }
                }
            }
            // Flush every remaining partial per-source buffer cleanly on exit/shutdown.
            for ready in batcher.drain_all() {
                send_ctx.dispatch(&sem, ready).await;
            }
            wait_for_inflight(sem, max_inflight).await;
        });
        handles.push(handle);
    }

    // Stats reporter
    let stats_totals = sent_totals.clone();
    let stats_stop_rx = stop_rx.clone();
    let stats_handle = tokio::spawn(async move {
        let mut interval = interval(TokioDuration::from_secs(1));
        let mut last_count = 0u64;
        let mut last_bytes = 0u64;
        let start = Instant::now();

        while !*stats_stop_rx.borrow() {
            interval.tick().await;
            let (current, cur_bytes) = *stats_totals.lock();
            let delta = current - last_count;
            let delta_bytes = cur_bytes - last_bytes;
            let elapsed = start.elapsed().as_secs_f64();
            let avg_eps = if elapsed >= 1.0 {
                current as f64 / elapsed
            } else {
                delta as f64
            };
            let inst_mbps = delta_bytes as f64 / 1_000_000.0;
            let avg_mbps = if elapsed >= 1.0 {
                cur_bytes as f64 / elapsed / 1_000_000.0
            } else {
                inst_mbps
            };
            let proj_tb_day = avg_mbps * 86_400.0 / 1_000_000.0;

            info!(
                "EPS: {} (avg: {:.0}) | Wire: {:.2} MB/s (avg: {:.2} MB/s, {:.2} TB/day) | Total: {} ({:.2} GB) | Elapsed: {:.1}s",
                delta,
                avg_eps,
                inst_mbps,
                avg_mbps,
                proj_tb_day,
                current,
                cur_bytes as f64 / 1_000_000_000.0,
                elapsed
            );
            last_count = current;
            last_bytes = cur_bytes;
        }
    });

    let finite_events = backfill.as_ref().is_some_and(|s| s.is_event_bounded());
    if run_secs > 0 {
        tokio::select! {
            _ = workers_done.notified(), if finite_events => {}
            _ = tokio::time::sleep(TokioDuration::from_secs(run_secs)) => {}
            _ = tokio::signal::ctrl_c() => info!("Interrupted; draining in-flight batches..."),
        }
        let _ = stop_tx.send(true);
    } else if finite_events {
        tokio::select! {
            _ = workers_done.notified() => {}
            _ = tokio::signal::ctrl_c() => info!("Interrupted; draining in-flight batches..."),
        }
        let _ = stop_tx.send(true);
    } else {
        tokio::signal::ctrl_c().await?;
        info!("Shutting down...");
        let _ = stop_tx.send(true);
    }

    for handle in handles {
        handle.await?;
    }
    if let Some(h) = attack_handle {
        let _ = h.await;
    }
    stats_handle.abort();

    let (total, total_wire_bytes) = *sent_totals.lock();
    let total_wire_failed = wire_bytes_failed.load(Ordering::Relaxed);
    let elapsed = run_t0.elapsed().as_secs_f64();
    let achieved_mbps = total_wire_bytes as f64 / elapsed.max(1e-9) / 1_000_000.0;
    let projected_tb_per_day = achieved_mbps * 86_400.0 / 1_000_000.0;
    let needles = backfill
        .as_ref()
        .map(|s| s.needles())
        .unwrap_or_default();
    bench::RunSummary {
        tool: "log-blaster",
        version: env!("CARGO_PKG_VERSION"),
        run_id: args.run_id.clone(),
        seed: args.seed,
        mode: "blast",
        target_eps: if target_bps.is_some() { 0 } else { args.eps },
        threads: args.threads,
        batch_size: effective_batch_size,
        assets: args.assets,
        started_at: run_started_at.to_rfc3339(),
        ended_at: Utc::now().to_rfc3339(),
        elapsed_secs: elapsed,
        events_sent: total,
        events_failed: failed_events.load(Ordering::Relaxed),
        wire_bytes_sent: total_wire_bytes,
        wire_bytes_failed: total_wire_failed,
        markers_sent: markers_sent.load(Ordering::Relaxed),
        markers_failed: markers_failed.load(Ordering::Relaxed),
        achieved_eps: total as f64 / elapsed.max(1e-9),
        achieved_mbps,
        projected_tb_per_day,
        target_mbps: args.target_mbps,
        target_tb_per_day: args.target_tb_per_day,
        backfill_start: backfill.as_ref().map(|s| s.start().to_rfc3339()),
        backfill_end: backfill.as_ref().map(|s| s.end().to_rfc3339()),
        needles,
        attack_needles_injected: attack_needles_injected.load(Ordering::Relaxed),
        payload_profile: Some(payload_profile.as_str()),
    }
    .write(args.summary_json.as_deref())?;
    info!(
        "Total events sent: {} | Wire: {:.2} GB ({:.2} MB/s, {:.2} TB/day)",
        total,
        total_wire_bytes as f64 / 1_000_000_000.0,
        achieved_mbps,
        projected_tb_per_day
    );
    info!(
        "Failed batches: {} ({} events, {} wire bytes) after {} retr(ies) each",
        failed_batches.load(Ordering::Relaxed),
        failed_events.load(Ordering::Relaxed),
        total_wire_failed,
        max_retries
    );
    let mut latencies: Vec<u64> = response_latencies_us.lock().iter().copied().collect();
    latencies.sort_unstable();
    if !latencies.is_empty() {
        let percentile = |pct: f64| {
            let index = ((latencies.len() - 1) as f64 * pct).round() as usize;
            latencies[index] as f64 / 1000.0
        };
        info!(
            "HTTP batch response latency ({} successful requests): p50={:.2}ms p95={:.2}ms p99={:.2}ms max={:.2}ms",
            latencies.len(),
            percentile(0.50),
            percentile(0.95),
            percentile(0.99),
            *latencies.last().expect("non-empty latency samples") as f64 / 1000.0,
        );
    }

    Ok(())
}

// =============================================================================
// OTLP (OpenTelemetry) mode — NAN-1533
// =============================================================================

/// Content selectors parsed from `--otlp-signals`. These describe WHAT to
/// generate; each maps onto a wire-level [`OtlpSignal`] (Metrics/Traces/Logs)
/// when shipped. `Infra` and `Rum` are new content kinds (NAN-1537) that ride
/// the existing metrics/traces lanes — host-fleet system metrics and RUM
/// web-vitals + page-view/JS-error spans respectively.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OtlpContent {
    Traces,
    Metrics,
    Logs,
    Infra,
    Rum,
}

/// Parse `--otlp-signals` into the set of [`OtlpContent`] selectors to emit.
/// Unknown tokens are warned-and-skipped; an empty/all-unknown set defaults to
/// traces so a typo doesn't silently send nothing.
fn parse_otlp_signals(raw: &[String]) -> Vec<OtlpContent> {
    let mut signals = Vec::new();
    for s in raw {
        match s.trim().to_lowercase().as_str() {
            "traces" | "trace" | "spans" => signals.push(OtlpContent::Traces),
            "metrics" | "metric" => signals.push(OtlpContent::Metrics),
            "logs" | "log" => signals.push(OtlpContent::Logs),
            "infra" | "hosts" | "host" => signals.push(OtlpContent::Infra),
            "rum" => signals.push(OtlpContent::Rum),
            "" => {}
            other => warn!("unknown --otlp-signals token '{}' (skipped)", other),
        }
    }
    signals.dedup();
    if signals.is_empty() {
        warn!("no valid --otlp-signals; defaulting to traces");
        signals.push(OtlpContent::Traces);
    }
    signals
}

/// Resolve the OTLP/HTTP bearer token: explicit `--token` takes precedence,
/// falling back to the `VECTOR_AUTH_TOKEN` environment variable (matching
/// HEC/Vector mode) without printing token values.
fn resolve_otlp_token_with(
    cli_token: Option<String>,
    env_lookup: impl FnOnce(&str) -> Option<String>,
) -> Option<String> {
    cli_token
        .filter(|t| !t.trim().is_empty())
        .or_else(|| env_lookup("VECTOR_AUTH_TOKEN").filter(|t| !t.trim().is_empty()))
}

/// Build the OTLP transport and run the generator loop. Separated from `main`
/// so the OTLP path doesn't share the raw-log transports' URL/token plumbing.
async fn run_otlp_entry(args: Args) -> Result<()> {
    let signals = parse_otlp_signals(&args.otlp_signals);

    // Default the OtlpHttp base to :4318 unless the user explicitly pointed
    // `--vector` somewhere; we treat a non-default `--vector` as the receiver
    // base so `--otlp --vector http://collector:4318` works.
    const VECTOR_DEFAULT: &str = "http://localhost:8080";
    let otlp_http_base = if args.vector == VECTOR_DEFAULT {
        "http://localhost:4318".to_string()
    } else {
        args.vector.clone()
    };

    let transport = if args.otlp_direct {
        Transport::OtlpClickHouse {
            url: args.clickhouse_url.clone(),
            user: args.clickhouse_user.clone(),
            password: args.clickhouse_password.clone(),
        }
    } else {
        let token = resolve_otlp_token_with(args.token.clone(), |k| std::env::var(k).ok());
        Transport::OtlpHttp {
            base_url: otlp_http_base,
            token,
        }
    };

    info!(
        "OTLP MODE [{}] signals={:?} → {}",
        transport.kind(),
        signals
            .iter()
            .map(|s| format!("{s:?}"))
            .collect::<Vec<_>>()
            .join(","),
        transport_target(&transport),
    );

    info!("Initializing World State ({} assets)...", args.assets);
    let world = Arc::new(parking_lot::RwLock::new(WorldState::new(args.assets)));

    if args.blast {
        run_otlp_blast_mode(args, transport, world, signals).await
    } else {
        run_otlp_mode(args, transport, world, signals).await
    }
}

/// Which OTLP content kinds this run emits, precomputed from the parsed
/// `--otlp-signals` selectors so the hot generate loop avoids re-scanning the
/// `Vec<OtlpContent>` on every tick. Shared by the normal and blast loops.
#[derive(Clone, Copy)]
struct OtlpWants {
    traces: bool,
    metrics: bool,
    logs: bool,
    infra: bool,
    rum: bool,
}

impl OtlpWants {
    fn from(signals: &[OtlpContent]) -> Self {
        Self {
            traces: signals.contains(&OtlpContent::Traces),
            metrics: signals.contains(&OtlpContent::Metrics),
            logs: signals.contains(&OtlpContent::Logs),
            infra: signals.contains(&OtlpContent::Infra),
            rum: signals.contains(&OtlpContent::Rum),
        }
    }
}

/// Generate ONE tick's worth of OTLP content and accumulate it into the three
/// wire lanes. A tick produces `batch` independent signal sets (each set =
/// one trace + one metric scrape + one correlated log + optional infra/rum),
/// all appended into the SAME `spans` / `metrics` / `logs` buffers so the caller
/// ships each lane as a single bulk request. `tick_seed` drives the
/// deterministic ~1-in-4 convergence-entity selection (NAN-1542); each of the
/// `batch` sets uses `tick_seed + i` so a batched tick spreads across the seed
/// pool rather than hammering one entity.
///
/// Returns `(spans, metrics, logs)`. Holds the world read-lock only for the
/// generation (no awaits inside) — callers ship outside the lock.
fn generate_otlp_tick(
    world: &parking_lot::RwLock<WorldState>,
    wants: OtlpWants,
    batch: usize,
    tick_seed: u64,
    rng: &mut impl Rng,
) -> (Vec<Value>, Vec<Value>, Vec<Value>) {
    let mut spans = Vec::new();
    let mut metrics = Vec::new();
    let mut logs = Vec::new();

    let w = world.read();
    for i in 0..batch.max(1) {
        let seed = tick_seed.wrapping_add(i as u64);
        // NAN-1542 convergence: ~1-in-4 sets source the entity from the
        // lateral-chain seed pool (where security detections concentrate) so
        // the trace's host.name / client.address overlaps a host with security
        // signals — the join the service-detail security cross-link uses. The
        // rest stay uniform-random so the service fleet still looks broad.
        let entity = if seed % 4 == 0 {
            w.convergence_entity(seed as usize)
                .unwrap_or_else(|| w.random_entity())
        } else {
            w.random_entity()
        };

        let set_spans_start = spans.len();
        if wants.traces {
            spans.extend(event_core::otlp::gen_trace(entity, rng));
        }
        if wants.rum {
            spans.extend(event_core::otlp::gen_rum_spans(rng));
        }
        if wants.metrics {
            metrics.extend(event_core::otlp::gen_metrics(rng));
        }
        if wants.infra {
            metrics.extend(event_core::otlp::gen_host_metrics(rng));
        }
        if wants.rum {
            metrics.extend(event_core::otlp::gen_rum_metrics(rng));
        }
        if wants.logs {
            // Correlate the log to THIS set's app-trace root span (the first
            // span emitted for this iteration; RUM spans are appended after).
            let corr = spans.get(set_spans_start).map(|s| {
                (
                    s["traceId"].as_str().unwrap_or("").to_string(),
                    s["spanId"].as_str().unwrap_or("").to_string(),
                )
            });
            let corr_ref = corr.as_ref().map(|(t, s)| (t.as_str(), s.as_str()));
            logs.push(event_core::otlp::gen_log(entity, corr_ref, rng));
        }
    }

    (spans, metrics, logs)
}

/// Ship the three accumulated OTLP lanes (each as ONE bulk request). Returns
/// the first error encountered (lanes after a failure are skipped so a retry
/// at the call site re-sends the whole tick). Empty lanes no-op.
async fn ship_otlp_lanes(
    client: &Client,
    transport: &Transport,
    spans: &[Value],
    metrics: &[Value],
    logs: &[Value],
) -> Result<()> {
    if !spans.is_empty() {
        send_otlp_with_retry(client, transport, OtlpSignal::Traces, spans, 3).await?;
    }
    if !metrics.is_empty() {
        send_otlp_with_retry(client, transport, OtlpSignal::Metrics, metrics, 3).await?;
    }
    if !logs.is_empty() {
        send_otlp_with_retry(client, transport, OtlpSignal::Logs, logs, 3).await?;
    }
    Ok(())
}

/// Human-readable target for OTLP log lines.
fn transport_target(t: &Transport) -> String {
    match t {
        Transport::OtlpHttp { base_url, .. } => base_url.clone(),
        Transport::OtlpClickHouse { url, .. } => url.clone(),
        _ => "?".to_string(),
    }
}

/// OTLP generator loop (normal / non-blast). One "tick" generates the selected
/// signals for `--otlp-batch` fleet entities (each a full trace, a per-service
/// metric scrape, a correlated log) and ships each signal lane as ONE bulk
/// OTLP request. Rate is driven by `--rate` (epm); `--duration` bounds the run
/// (0 = until ctrl-c). Single-threaded and readable — for high throughput use
/// `--blast` (see [`run_otlp_blast_mode`]).
async fn run_otlp_mode(
    args: Args,
    transport: Transport,
    world: Arc<parking_lot::RwLock<WorldState>>,
    signals: Vec<OtlpContent>,
) -> Result<()> {
    let client = Client::builder()
        .pool_max_idle_per_host(4)
        .connect_timeout(TokioDuration::from_secs(10))
        .timeout(TokioDuration::from_secs(30))
        .build()?;

    let sleep_ms: u64 = (60_000.0 / (args.rate.max(1) as f64)) as u64;
    let batch = args.otlp_batch.max(1);
    info!(
        "Starting OTLP simulation (normal). {} record-set(s)/tick every ~{}ms.",
        batch,
        sleep_ms.max(1),
    );

    let wants = OtlpWants::from(&signals);
    let mut rng = rand::rngs::StdRng::from_os_rng();
    let start_time = Instant::now();
    let mut ticks: u64 = 0;
    let mut consecutive_errors = 0u32;

    loop {
        // Generate one tick of signals for `batch` entities (lock held only for
        // generation), then ship each lane as a single bulk request.
        let (spans, metrics, logs) =
            generate_otlp_tick(&world, wants, batch, ticks.wrapping_mul(batch as u64), &mut rng);

        match ship_otlp_lanes(&client, &transport, &spans, &metrics, &logs).await {
            Ok(()) => {
                consecutive_errors = 0;
                if !args.quiet {
                    println!(
                        "[OTLP] tick {} — {} spans, {} metric points, {} logs",
                        ticks,
                        spans.len(),
                        metrics.len(),
                        logs.len(),
                    );
                }
            }
            Err(e) => {
                consecutive_errors += 1;
                warn!(
                    "Error shipping OTLP tick {}: {} (consecutive: {})",
                    ticks, e, consecutive_errors
                );
                if consecutive_errors >= 10 {
                    error!("10 consecutive OTLP send failures, backing off 10s");
                    tokio::time::sleep(TokioDuration::from_secs(10)).await;
                    consecutive_errors = 0;
                }
            }
        }

        ticks += 1;

        // --duration 0 loops until ctrl-c; bound by --duration (minutes) when set.
        if args.duration > 0 {
            let elapsed_min = start_time.elapsed().as_secs() / 60;
            if elapsed_min >= args.duration {
                break;
            }
        }

        if sleep_ms > 0 {
            tokio::time::sleep(TokioDuration::from_millis(sleep_ms)).await;
        }
    }

    info!("OTLP simulation complete: {} ticks shipped.", ticks);
    Ok(())
}

/// OTLP firehose (`--otlp --blast`) — NAN-1545. Mirrors [`run_blast_mode`]'s
/// worker model for the OTLP lanes: spawns `--threads` worker tasks, each
/// running its own generate→ship loop with a semaphore-bounded inflight window
/// so requests overlap. Each tick a worker generates `--otlp-batch` signal sets
/// and ships each lane as ONE bulk OTLP POST / ClickHouse insert. Throughput
/// scales as `threads × otlp-batch × spans-per-set` per tick, paced so each
/// worker targets `eps / threads` ticks/sec.
///
/// Stats report SPANS/sec (the firehose unit), not ticks — a single set yields
/// several spans (root + downstream + RUM), so spans/s is the meaningful rate.
async fn run_otlp_blast_mode(
    args: Args,
    transport: Transport,
    world: Arc<parking_lot::RwLock<WorldState>>,
    signals: Vec<OtlpContent>,
) -> Result<()> {
    let wants = OtlpWants::from(&signals);
    let batch = args.otlp_batch.max(1);
    let threads = args.threads.max(1);
    // --eps is interpreted as TICKS/sec (each tick = `batch` signal sets), so
    // the per-thread tick rate is eps / threads.
    let ticks_per_sec_per_thread = (args.eps.max(1) as f64) / threads as f64;

    info!(
        "OTLP BLAST: {} threads × {} record-set(s)/tick, target {} ticks/s ({:.0}/thread). \
         Each lane ships as ONE bulk request.",
        threads, batch, args.eps, ticks_per_sec_per_thread,
    );

    // GLOBAL inflight cap across ALL workers. ClickHouse limits concurrent
    // inserts (max_concurrent_insert_queries, ~20 → Code 202
    // TOO_MANY_SIMULTANEOUS_QUERIES); per-thread semaphores let threads×inflight
    // blow past it. One shared semaphore keeps total in-flight inserts under the
    // cap regardless of --threads, so the firehose self-throttles instead of
    // tripping the limit. ship_otlp_lanes sends each lane sequentially, so one
    // permit ≈ one concurrent insert.
    const GLOBAL_MAX_INFLIGHT_INSERTS: usize = 16;
    let global_inflight = Arc::new(tokio::sync::Semaphore::new(GLOBAL_MAX_INFLIGHT_INSERTS));

    let spans_sent = Arc::new(AtomicU64::new(0));
    let records_sent = Arc::new(AtomicU64::new(0));
    let running = Arc::new(AtomicBool::new(true));

    let inflight_per_thread: usize = 4;
    let mut handles = Vec::new();
    for thread_id in 0..threads {
        let transport = transport.clone();
        let spans_sent = spans_sent.clone();
        let records_sent = records_sent.clone();
        let running = running.clone();
        let worker_world = world.clone();
        let max_inflight = inflight_per_thread;
        let global_inflight = global_inflight.clone();

        let handle = tokio::spawn(async move {
            let client = match Client::builder()
                .pool_max_idle_per_host(max_inflight + 2)
                .connect_timeout(TokioDuration::from_secs(10))
                .timeout(TokioDuration::from_secs(30))
                .build()
            {
                Ok(c) => c,
                Err(e) => {
                    error!("OTLP worker {}: failed to build HTTP client: {}", thread_id, e);
                    return;
                }
            };

            let mut rng = rand::rngs::StdRng::from_os_rng();
            // Per-worker tick seed namespace so convergence selection spreads
            // across threads instead of every worker hitting the same entities.
            let mut tick: u64 = thread_id as u64;

            // Per-tick sleep to pace the worker toward its target tick rate.
            let sleep_ms: u64 = if ticks_per_sec_per_thread > 0.0 {
                (1000.0 / ticks_per_sec_per_thread) as u64
            } else {
                0
            };

            while running.load(Ordering::Relaxed) {
                let permit = match global_inflight.clone().acquire_owned().await {
                    Ok(p) => p,
                    Err(_) => break,
                };

                let (spans, metrics, logs) = generate_otlp_tick(
                    &worker_world,
                    wants,
                    batch,
                    tick.wrapping_mul(threads as u64).wrapping_add(thread_id as u64),
                    &mut rng,
                );
                tick = tick.wrapping_add(1);

                let n_spans = spans.len() as u64;
                let n_records = (spans.len() + metrics.len() + logs.len()) as u64;
                let client = client.clone();
                let transport = transport.clone();
                let spans_sent = spans_sent.clone();
                let records_sent = records_sent.clone();
                tokio::spawn(async move {
                    match ship_otlp_lanes(&client, &transport, &spans, &metrics, &logs).await {
                        Ok(()) => {
                            spans_sent.fetch_add(n_spans, Ordering::Relaxed);
                            records_sent.fetch_add(n_records, Ordering::Relaxed);
                        }
                        Err(e) => {
                            error!(
                                "OTLP worker {}: error shipping tick after retries: {}",
                                thread_id, e
                            );
                        }
                    }
                    drop(permit);
                });

                if sleep_ms > 0 {
                    tokio::time::sleep(TokioDuration::from_millis(sleep_ms)).await;
                }
            }
        });
        handles.push(handle);
    }

    // Stats reporter — spans/s is the firehose headline; total records covers
    // metric points + logs too.
    let stats_spans = spans_sent.clone();
    let stats_records = records_sent.clone();
    let stats_running = running.clone();
    let stats_handle = tokio::spawn(async move {
        let mut interval = interval(TokioDuration::from_secs(1));
        let mut last_spans = 0u64;
        let start = Instant::now();
        while stats_running.load(Ordering::Relaxed) {
            interval.tick().await;
            let spans = stats_spans.load(Ordering::Relaxed);
            let records = stats_records.load(Ordering::Relaxed);
            let delta = spans - last_spans;
            let elapsed = start.elapsed().as_secs_f64().max(0.001);
            info!(
                "spans/s: {} (avg: {:.0}) | total spans: {} | total records: {} | elapsed: {:.1}s",
                delta,
                spans as f64 / elapsed,
                spans,
                records,
                elapsed,
            );
            last_spans = spans;
        }
    });

    if args.duration > 0 {
        tokio::time::sleep(TokioDuration::from_secs(args.duration * 60)).await;
        running.store(false, Ordering::Relaxed);
    } else {
        tokio::signal::ctrl_c().await?;
        info!("Shutting down...");
        running.store(false, Ordering::Relaxed);
    }

    for handle in handles {
        handle.await?;
    }
    wait_for_inflight(global_inflight, GLOBAL_MAX_INFLIGHT_INSERTS).await;
    stats_handle.abort();

    info!(
        "OTLP firehose complete: {} spans, {} total records shipped.",
        spans_sent.load(Ordering::Relaxed),
        records_sent.load(Ordering::Relaxed),
    );
    Ok(())
}

// =============================================================================
// Combo-join (spans <-> logs correlation) — NAN-1566
// =============================================================================

use event_core::http::{insert_combo_log_rows, ComboLogRow};
use std::collections::VecDeque;

/// Cap on the shared trace_id pool. Bounded so a long run doesn't grow the
/// VecDeque unboundedly — the log side pulls recent ids, the span side pushes,
/// and the oldest ids age out. ~5000 keeps a healthy window of correlatable
/// traces without retaining the whole run.
const COMBO_POOL_CAP: usize = 5000;

/// Shared bounded pool of recently-minted span trace_ids. The span generator
/// pushes the trace_ids it emits; the UDM-log generator pops a real one for the
/// `combo-join-fraction` of logs that should correlate. parking_lot::Mutex (no
/// awaits held across the lock) keeps contention cheap.
type TraceIdPool = Arc<parking_lot::Mutex<VecDeque<String>>>;

/// Push a trace_id into the bounded pool, evicting the oldest if at capacity.
fn pool_push(pool: &TraceIdPool, trace_id: String) {
    let mut p = pool.lock();
    if p.len() >= COMBO_POOL_CAP {
        p.pop_front();
    }
    p.push_back(trace_id);
}

/// Pop a recent trace_id from the pool (back = most recently minted, so the log
/// correlates to a fresh span). `None` if the pool hasn't been primed yet.
fn pool_pop_recent(pool: &TraceIdPool) -> Option<String> {
    pool.lock().pop_back()
}

/// Build the combo-join ClickHouse transport and run the span + log lanes
/// together. combo-join ALWAYS uses the direct-to-ClickHouse path: spans ride
/// the OTLP-direct lane into `otel_spans`, and the correlated security logs are
/// inserted directly into `nanosiem.logs` (the demo source-type parsers don't
/// carry trace_id through Vector, so direct-CH is the only deterministic
/// delivery for a validatable spans<->logs overlap).
async fn run_combo_join_entry(args: Args) -> Result<()> {
    let fraction = args.combo_join_fraction.clamp(0.0, 1.0);
    let transport = Transport::OtlpClickHouse {
        url: args.clickhouse_url.clone(),
        user: args.clickhouse_user.clone(),
        password: args.clickhouse_password.clone(),
    };

    info!(
        "COMBO-JOIN MODE → {} (spans→otel_spans, {:.0}% of logs carry a span trace_id → nanosiem.logs)",
        args.clickhouse_url,
        fraction * 100.0,
    );
    info!("Initializing World State ({} assets)...", args.assets);
    let world = Arc::new(parking_lot::RwLock::new(WorldState::new(args.assets)));

    let pool: TraceIdPool = Arc::new(parking_lot::Mutex::new(VecDeque::with_capacity(
        COMBO_POOL_CAP,
    )));

    run_combo_join_mode(args, transport, world, pool, fraction).await
}

/// Run the span side and the UDM-log side concurrently, sharing the trace_id
/// pool. Two tasks: the span task generates OTLP traces (shipping each tick's
/// spans to `otel_spans` via the OTLP-direct lane) and pushes the trace_ids it
/// minted into the pool; the log task generates UDM security logs where
/// `fraction` of them pop a real trace_id from the pool. `--rate` paces the log
/// lane (epm); the span lane runs at the same tick cadence. `--duration`
/// (minutes) bounds the run (0 = until ctrl-c).
async fn run_combo_join_mode(
    args: Args,
    transport: Transport,
    world: Arc<parking_lot::RwLock<WorldState>>,
    pool: TraceIdPool,
    fraction: f64,
) -> Result<()> {
    let sleep_ms: u64 = (60_000.0 / (args.rate.max(1) as f64)) as u64;
    let batch = args.otlp_batch.max(1);
    // In --blast scale the per-tick batch up so the firehose isn't paced by the
    // epm sleep alone; otherwise honor --otlp-batch.
    let log_batch = if args.blast { args.batch_size.max(1) } else { batch };
    let duration = args.duration;
    let quiet = args.quiet;

    let spans_sent = Arc::new(AtomicU64::new(0));
    let logs_sent = Arc::new(AtomicU64::new(0));
    let correlated_sent = Arc::new(AtomicU64::new(0));
    let running = Arc::new(AtomicBool::new(true));

    // --- Span lane: generate traces, ship to otel_spans, push trace_ids -------
    let span_task = {
        let transport = transport.clone();
        let world = world.clone();
        let pool = pool.clone();
        let running = running.clone();
        let spans_sent = spans_sent.clone();
        let span_batch = batch;
        tokio::spawn(async move {
            let client = match Client::builder()
                .pool_max_idle_per_host(4)
                .connect_timeout(TokioDuration::from_secs(10))
                .timeout(TokioDuration::from_secs(30))
                .build()
            {
                Ok(c) => c,
                Err(e) => {
                    error!("combo-join span lane: failed to build HTTP client: {}", e);
                    return;
                }
            };
            let mut rng = rand::rngs::StdRng::from_os_rng();
            let mut consecutive_errors = 0u32;

            while running.load(Ordering::Relaxed) {
                // Generate `span_batch` traces (lock held only for generation).
                let spans: Vec<Value> = {
                    let w = world.read();
                    let mut acc = Vec::new();
                    for _ in 0..span_batch {
                        let entity = w.random_entity();
                        acc.extend(event_core::otlp::gen_trace(entity, &mut rng));
                    }
                    acc
                };

                // Mint the pool entries: one trace_id per ROOT span (the first of
                // each trace). gen_trace returns spans in DAG order (root first),
                // and every span in a trace shares the trace_id, so de-dup.
                let mut seen = std::collections::HashSet::new();
                for s in &spans {
                    if let Some(tid) = s["traceId"].as_str() {
                        if seen.insert(tid.to_string()) {
                            pool_push(&pool, tid.to_string());
                        }
                    }
                }

                match send_otlp_with_retry(&client, &transport, OtlpSignal::Traces, &spans, 3).await
                {
                    Ok(()) => {
                        consecutive_errors = 0;
                        spans_sent.fetch_add(spans.len() as u64, Ordering::Relaxed);
                    }
                    Err(e) => {
                        consecutive_errors += 1;
                        warn!(
                            "combo-join span lane: ship error: {} (consecutive: {})",
                            e, consecutive_errors
                        );
                        if consecutive_errors >= 10 {
                            error!("combo-join span lane: 10 consecutive failures, backing off 10s");
                            tokio::time::sleep(TokioDuration::from_secs(10)).await;
                            consecutive_errors = 0;
                        }
                    }
                }

                if sleep_ms > 0 {
                    tokio::time::sleep(TokioDuration::from_millis(sleep_ms)).await;
                }
            }
        })
    };

    // --- Log lane: generate UDM security logs, pull pool trace_ids ------------
    let log_task = {
        let transport = transport.clone();
        let world = world.clone();
        let pool = pool.clone();
        let running = running.clone();
        let logs_sent = logs_sent.clone();
        let correlated_sent = correlated_sent.clone();
        tokio::spawn(async move {
            let client = match Client::builder()
                .pool_max_idle_per_host(4)
                .connect_timeout(TokioDuration::from_secs(10))
                .timeout(TokioDuration::from_secs(30))
                .build()
            {
                Ok(c) => c,
                Err(e) => {
                    error!("combo-join log lane: failed to build HTTP client: {}", e);
                    return;
                }
            };
            let mut rng = rand::rngs::StdRng::from_os_rng();
            let mut consecutive_errors = 0u32;
            // Small head-start so the span lane primes the pool before the log
            // lane starts pulling correlated ids.
            tokio::time::sleep(TokioDuration::from_millis(250)).await;

            while running.load(Ordering::Relaxed) {
                let rows: Vec<ComboLogRow> = {
                    let w = world.read();
                    let mut acc = Vec::with_capacity(log_batch);
                    for _ in 0..log_batch {
                        let entity = w.random_entity();
                        // `fraction` of rows correlate: pull a real span trace_id
                        // from the pool. If the pool is empty (not yet primed) or
                        // this row isn't selected, emit a normal uncorrelated log.
                        let want_corr = rng.random_bool(fraction);
                        let trace_id = if want_corr {
                            pool_pop_recent(&pool).unwrap_or_default()
                        } else {
                            String::new()
                        };
                        acc.push(ComboLogRow {
                            trace_id,
                            user: entity.user.clone(),
                            src_ip: entity.ip.clone(),
                            // Correlated rows are auth FAILURES (the meaningful
                            // security pivot); uncorrelated rows mix success too.
                            failure: want_corr || rng.random_bool(0.4),
                        });
                    }
                    acc
                };

                let n_corr = rows.iter().filter(|r| !r.trace_id.is_empty()).count() as u64;

                match insert_combo_log_rows(&client, &transport, &rows).await {
                    Ok(()) => {
                        consecutive_errors = 0;
                        logs_sent.fetch_add(rows.len() as u64, Ordering::Relaxed);
                        correlated_sent.fetch_add(n_corr, Ordering::Relaxed);
                    }
                    Err(e) => {
                        consecutive_errors += 1;
                        warn!(
                            "combo-join log lane: insert error: {} (consecutive: {})",
                            e, consecutive_errors
                        );
                        if consecutive_errors >= 10 {
                            error!("combo-join log lane: 10 consecutive failures, backing off 10s");
                            tokio::time::sleep(TokioDuration::from_secs(10)).await;
                            consecutive_errors = 0;
                        }
                    }
                }

                if sleep_ms > 0 {
                    tokio::time::sleep(TokioDuration::from_millis(sleep_ms)).await;
                }
            }
        })
    };

    // --- Stats reporter -------------------------------------------------------
    let stats_handle = {
        let spans_sent = spans_sent.clone();
        let logs_sent = logs_sent.clone();
        let correlated_sent = correlated_sent.clone();
        let running = running.clone();
        tokio::spawn(async move {
            let mut tick = interval(TokioDuration::from_secs(1));
            let start = Instant::now();
            while running.load(Ordering::Relaxed) {
                tick.tick().await;
                if quiet {
                    continue;
                }
                info!(
                    "[COMBO] spans: {} | logs: {} ({} correlated) | elapsed: {:.1}s",
                    spans_sent.load(Ordering::Relaxed),
                    logs_sent.load(Ordering::Relaxed),
                    correlated_sent.load(Ordering::Relaxed),
                    start.elapsed().as_secs_f64(),
                );
            }
        })
    };

    if duration > 0 {
        tokio::time::sleep(TokioDuration::from_secs(duration * 60)).await;
        running.store(false, Ordering::Relaxed);
    } else {
        tokio::signal::ctrl_c().await?;
        info!("Shutting down...");
        running.store(false, Ordering::Relaxed);
    }

    let _ = span_task.await;
    let _ = log_task.await;
    stats_handle.abort();

    info!(
        "Combo-join complete: {} spans, {} logs ({} correlated to a span trace_id).",
        spans_sent.load(Ordering::Relaxed),
        logs_sent.load(Ordering::Relaxed),
        correlated_sent.load(Ordering::Relaxed),
    );
    Ok(())
}

/// Spike mode: profile-driven multi-rhythm traffic.
///
/// Architecture is similar to blast mode (N worker threads, semaphore-bounded
/// inflight sends, async batch dispatch), but a single scheduler task ticks
/// at 1Hz, advances rhythm state, and publishes the current target EPS and
/// source-type mix to all workers via `Arc<parking_lot::RwLock<...>>`.
///
/// Each worker recomputes its per-thread EPS from the shared target on every
/// batch, so a ramp-up from 500 → 15000 EPS over 30s is reflected in worker
/// sleep intervals within ~250ms of each tick.
async fn run_spike_mode(
    args: Args,
    transport: Transport,
    world: Arc<parking_lot::RwLock<WorldState>>,
) -> Result<()> {
    // Clap's `requires = "spike_profile"` on the --spike flag guarantees this
    // is set before we reach this function.
    let profile_path = args
        .spike_profile
        .as_ref()
        .expect("clap requires guarantees --spike-profile is present");
    let mut profile = spike::SpikeProfile::load(profile_path)?;
    let realistic_cfg = resolve_realistic_config(&args)?;
    let payload_profile: PayloadProfile = args.payload_profile.into();
    if profile.baseline_mix.is_none()
        && (payload_profile == PayloadProfile::Enterprise || realistic_cfg.is_some())
    {
        profile.baseline_mix = Some(resolve_mix(payload_profile, realistic_cfg));
    }

    info!(
        "SPIKE MODE: baseline {:.0} EPS, {} rhythms (profile: {})",
        profile.baseline_eps,
        profile.rhythms.len(),
        profile_path.display()
    );
    for r in &profile.rhythms {
        info!(
            "  rhythm '{}' peak={:.0} eps shape={}+{}+{}s",
            r.name,
            r.peak_eps,
            r.envelope.ramp_up_secs,
            r.envelope.plateau_secs,
            r.envelope.ramp_down_secs
        );
    }

    // Shared spike state — scheduler writes, workers + stats read.
    let target_state = Arc::new(parking_lot::RwLock::new(spike::Snapshot {
        effective_eps: profile.baseline_eps.max(0.0),
        mix: profile
            .baseline_mix
            .unwrap_or(spike::DEFAULT_MIX)
            .normalized(),
        active: Vec::new(),
    }));

    let events_sent = Arc::new(AtomicU64::new(0));
    let running = Arc::new(AtomicBool::new(true));

    // Scheduler tick — 1Hz is fine; envelope curves resolve at sub-1s
    // granularity through worker EPS recomputation.
    let sched_state = target_state.clone();
    let sched_running = running.clone();
    let sched_handle = tokio::spawn(async move {
        let mut rng = rand::rngs::StdRng::from_os_rng();
        let mut scheduler = spike::Scheduler::new(profile, Utc::now(), &mut rng);
        let mut tick = interval(TokioDuration::from_secs(1));
        while sched_running.load(Ordering::Relaxed) {
            tick.tick().await;
            let snap = scheduler.tick(Utc::now(), &mut rng);
            *sched_state.write() = snap;
        }
    });

    let inflight_per_thread: usize = 4;
    // Workers refresh target EPS every ~250ms.
    let worker_period_ms: u64 = 250;
    // Cap each HTTP POST at args.batch_size; split a tick's events across
    // multiple sends if needed. Mirrors blast-mode's batch sizing so a
    // profile with extreme peak_eps doesn't produce oversized payloads.
    let batch_size_cap = args.batch_size.max(1);
    let mut handles = Vec::new();
    for thread_id in 0..args.threads {
        let transport = transport.clone();
        let events_sent = events_sent.clone();
        let running = running.clone();
        let worker_world = world.clone();
        let target_state = target_state.clone();
        let max_inflight = inflight_per_thread;
        let thread_count = args.threads.max(1);

        let handle = tokio::spawn(async move {
            let client = Client::builder()
                .pool_max_idle_per_host(max_inflight + 2)
                .connect_timeout(TokioDuration::from_secs(10))
                .timeout(TokioDuration::from_secs(30))
                .build()
                .expect("Failed to create HTTP client");

            let gens = EventGenerators::new();
            let mut rng = rand::rngs::StdRng::from_os_rng();

            let sem = Arc::new(tokio::sync::Semaphore::new(max_inflight));
            let mut batcher: SourceBatcher<()> =
                SourceBatcher::for_transport(batch_size_cap, &transport);

            let dispatch_spike = |sem: &Arc<tokio::sync::Semaphore>,
                                  client: &Client,
                                  transport: &Transport,
                                  events_sent: &Arc<AtomicU64>,
                                  ready: ReadyBatch<()>| {
                let sem = sem.clone();
                let client = client.clone();
                let transport = transport.clone();
                let events_sent = events_sent.clone();
                async move {
                    if ready.events.is_empty() {
                        return;
                    }
                    let permit = match sem.acquire_owned().await {
                        Ok(p) => p,
                        Err(_) => return,
                    };
                    let batch = ready.events;
                    let batch_len = batch.len() as u64;
                    tokio::spawn(async move {
                        match send_batch_with_retry(&client, &transport, &batch, 3).await {
                            Ok(()) => {
                                events_sent.fetch_add(batch_len, Ordering::Relaxed);
                            }
                            Err(e) => {
                                error!(
                                    "Thread {}: Error sending spike batch after retries: {:#}",
                                    thread_id, e
                                );
                            }
                        }
                        drop(permit);
                    });
                }
            };

            while running.load(Ordering::Relaxed) {
                let (target_eps, mix) = {
                    let s = target_state.read();
                    (s.effective_eps, s.mix)
                };
                // Target events for this thread for one worker_period_ms slice.
                let per_thread_eps = target_eps / thread_count as f64;
                let events_this_tick =
                    ((per_thread_eps * worker_period_ms as f64) / 1000.0).round() as usize;

                let now = Instant::now();
                let mut ready_batches = Vec::new();
                if events_this_tick > 0 {
                    let sim_time = Utc::now();
                    let w = worker_world.read();
                    for _ in 0..events_this_tick {
                        let entity = w.random_entity();
                        let event = generate_event(
                            sim_time,
                            entity,
                            w.entities(),
                            &gens,
                            &mix,
                            realistic_cfg,
                            payload_profile,
                            &mut rng,
                        );
                        if let Some(full) = batcher.push(event, None, now) {
                            ready_batches.push(full);
                        }
                    }
                }
                ready_batches.extend(batcher.drain_expired(now, DEFAULT_BATCH_MAX_AGE));

                for ready in ready_batches {
                    dispatch_spike(&sem, &client, &transport, &events_sent, ready).await;
                }

                tokio::time::sleep(TokioDuration::from_millis(worker_period_ms)).await;
            }
            for ready in batcher.drain_all() {
                dispatch_spike(&sem, &client, &transport, &events_sent, ready).await;
            }
            wait_for_inflight(sem, max_inflight).await;
        });
        handles.push(handle);
    }

    // Stats reporter — shows baseline, active rhythms, target vs actual EPS.
    let stats_events = events_sent.clone();
    let stats_running = running.clone();
    let stats_target = target_state.clone();
    let stats_handle = tokio::spawn(async move {
        let mut tick = interval(TokioDuration::from_secs(1));
        let mut last_count = 0u64;
        let start = Instant::now();
        while stats_running.load(Ordering::Relaxed) {
            tick.tick().await;
            let current = stats_events.load(Ordering::Relaxed);
            let delta = current - last_count;
            let elapsed = start.elapsed().as_secs_f64();
            // `interval` fires immediately on the first tick, so elapsed
            // can be ~0 — `current / elapsed` would render as `inf`. Show
            // the instantaneous delta until we have at least one full second.
            let avg_eps = if elapsed >= 1.0 {
                current as f64 / elapsed
            } else {
                delta as f64
            };
            let snap = stats_target.read().clone();
            let active = if snap.active.is_empty() {
                "idle".to_string()
            } else {
                snap.active
                    .iter()
                    .map(|a| format!("{}:{:+.0}", a.name, a.contribution_eps))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            info!(
                "target={:.0} eps | actual={} eps (avg {:.0}) | rhythms=[{}] | total={}",
                snap.effective_eps, delta, avg_eps, active, current
            );
            last_count = current;
        }
    });

    if args.duration > 0 {
        tokio::time::sleep(TokioDuration::from_secs(args.duration * 60)).await;
        running.store(false, Ordering::Relaxed);
    } else {
        tokio::signal::ctrl_c().await?;
        info!("Shutting down...");
        running.store(false, Ordering::Relaxed);
    }

    for handle in handles {
        handle.await?;
    }
    sched_handle.abort();
    stats_handle.abort();

    let total = events_sent.load(Ordering::Relaxed);
    info!("Total events sent: {}", total);

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn otlp_token_prefers_cli_flag_and_falls_back_to_vector_auth_token() {
        assert_eq!(
            resolve_otlp_token_with(Some("cli-secret".to_string()), |_| Some(
                "env-secret".to_string()
            )),
            Some("cli-secret".to_string())
        );
        assert_eq!(
            resolve_otlp_token_with(None, |k| {
                assert_eq!(k, "VECTOR_AUTH_TOKEN");
                Some("env-secret".to_string())
            }),
            Some("env-secret".to_string())
        );
        assert_eq!(
            resolve_otlp_token_with(None, |_| Some("   ".to_string())),
            None
        );
        assert_eq!(resolve_otlp_token_with(None, |_| None), None);
    }

    #[test]
    fn resolve_blast_backfill_validates_flags_conflicts_and_needle_id() {
        let now = DateTime::parse_from_rfc3339("2026-12-09T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let ok = Args::try_parse_from([
            "log-blaster",
            "--blast",
            "--backfill-days",
            "30",
            "--backfill-events",
            "1000",
            "--needle-id",
            "cold-bench_01",
        ])
        .unwrap();
        let sched = resolve_blast_backfill(&ok, now, 0).unwrap().unwrap();
        assert_eq!(sched.end(), now);
        assert_eq!(sched.start(), now - ChronoDuration::days(30));
        assert!(sched.is_event_bounded());

        // Huge --backfill-days rejected safely without panic
        let huge_days = Args::try_parse_from([
            "log-blaster",
            "--blast",
            "--backfill-days",
            "100000000",
            "--backfill-events",
            "10",
        ])
        .unwrap();
        assert!(resolve_blast_backfill(&huge_days, now, 0).is_err());

        // Missing finite bound rejected
        let unbounded = Args::try_parse_from([
            "log-blaster",
            "--blast",
            "--backfill-days",
            "30",
        ])
        .unwrap();
        assert!(resolve_blast_backfill(&unbounded, now, 0).is_err());

        // Invalid needle_id rejected
        let bad_needle = Args::try_parse_from([
            "log-blaster",
            "--blast",
            "--backfill-days",
            "7",
            "--backfill-events",
            "100",
            "--needle-id",
            "bad needle\"quote",
        ])
        .unwrap();
        assert!(resolve_blast_backfill(&bad_needle, now, 0).is_err());

        // --needle-id without backfill rejected
        let orphan_needle = Args::try_parse_from([
            "log-blaster",
            "--blast",
            "--needle-id",
            "orphan",
        ])
        .unwrap();
        assert!(resolve_blast_backfill(&orphan_needle, now, 0).is_err());

        // Blast-only flags reject --otlp / --combo-join / --spike at parse time
        assert!(Args::try_parse_from([
            "log-blaster",
            "--otlp",
            "--blast",
            "--target-mbps",
            "5",
        ])
        .is_err());
        assert!(Args::try_parse_from([
            "log-blaster",
            "--spike",
            "--spike-profile",
            "p.json",
            "--blast",
            "--backfill-days",
            "7",
        ])
        .is_err());
    }

    async fn spawn_capture_server(
        status_line: &'static str,
    ) -> (
        String,
        Arc<AtomicU64>,
        Arc<parking_lot::Mutex<Vec<String>>>,
        tokio::task::JoinHandle<()>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let received_bytes = Arc::new(AtomicU64::new(0));
        let received_bodies = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let rx_bytes = received_bytes.clone();
        let rx_bodies = received_bodies.clone();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let rx_bytes = rx_bytes.clone();
                let rx_bodies = rx_bodies.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        let Ok(n) = sock.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let headers = String::from_utf8_lossy(&buf[..pos]);
                            let content_len: usize = headers
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    if k.eq_ignore_ascii_case("content-length") {
                                        v.trim().parse().ok()
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or(0);
                            let body_start = pos + 4;
                            while buf.len() < body_start + content_len {
                                let Ok(m) = sock.read(&mut chunk).await else {
                                    return;
                                };
                                if m == 0 {
                                    break;
                                }
                                buf.extend_from_slice(&chunk[..m]);
                            }
                            rx_bytes.fetch_add(content_len as u64, Ordering::Relaxed);
                            rx_bodies.lock().push(
                                String::from_utf8_lossy(&buf[body_start..body_start + content_len])
                                    .into_owned(),
                            );
                            let resp = format!(
                                "{status_line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.shutdown().await;
                            return;
                        }
                    }
                });
            }
        });
        (format!("http://{addr}/ingest"), received_bytes, received_bodies, handle)
    }

    #[tokio::test]
    async fn blast_backfill_delivers_backdated_payloads_needles_wire_bytes_and_paces() {
        let (url, received_bytes, received_bodies, server) =
            spawn_capture_server("HTTP/1.1 200 OK").await;

        let summary_path =
            std::env::temp_dir().join(format!("lb-backfill-summary-{}.json", std::process::id()));
        let args = Args::try_parse_from([
            "log-blaster",
            "--seed",
            "6236",
            "--vector",
            &url,
            "--blast",
            "--threads",
            "2",
            "--batch-size",
            "10",
            "--target-mbps",
            "10",
            "--backfill-start",
            "2026-11-10T00:00:00Z",
            "--backfill-end",
            "2026-11-13T00:00:00Z",
            "--backfill-events",
            "25",
            "--needle-id",
            "smoke",
            "--summary-json",
            summary_path.to_str().unwrap(),
            "--max-retries",
            "0",
        ])
        .unwrap();

        let world = Arc::new(parking_lot::RwLock::new(WorldState::new(20)));
        let transport = Transport::Vector {
            url,
            token: Some("test-tok".to_string()),
        };

        tokio::time::timeout(
            TokioDuration::from_secs(10),
            run_blast_mode(args, transport, world),
        )
        .await
        .expect("event-bounded backfill must finish without hanging")
        .unwrap();

        server.abort();

        let summary_raw = std::fs::read_to_string(&summary_path).unwrap();
        let _ = std::fs::remove_file(&summary_path);
        let summary: serde_json::Value = serde_json::from_str(&summary_raw).unwrap();

        // Half-open [Nov 10 00:00Z, Nov 13 00:00Z) -> 3 UTC days (Nov 10, 11, 12)
        // 25 base events + 3 daily needles = 28 total events
        let needles = summary["needles"].as_array().unwrap();
        assert_eq!(needles.len(), 3);
        assert_eq!(needles[0]["day"], "2026-11-10");
        assert_eq!(needles[2]["day"], "2026-11-12");
        assert!(needles[0]["src_ip"].as_str().unwrap().starts_with("198.19."));
        assert_eq!(summary["events_sent"].as_u64().unwrap(), 28);
        assert_eq!(summary["events_failed"].as_u64().unwrap(), 0);
        assert_eq!(
            summary["wire_bytes_sent"].as_u64().unwrap(),
            received_bytes.load(Ordering::Relaxed)
        );
        assert_eq!(summary["target_mbps"].as_f64().unwrap(), 10.0);
        assert!(summary["achieved_mbps"].as_f64().unwrap() > 0.0);
        assert!(summary["projected_tb_per_day"].as_f64().unwrap() > 0.0);

        // Verify received wire bodies contain all 3 backdated needle tokens & 2026-11 dates
        let all_bodies = received_bodies.lock().join("\n");
        for day in ["2026-11-10", "2026-11-11", "2026-11-12"] {
            assert!(
                all_bodies.contains(&format!("smoke-day-{day}")),
                "missing wire needle for {day}"
            );
        }
    }

    #[tokio::test]
    async fn blast_backfill_does_not_record_phantom_needles_on_send_failure() {
        let (url, _, _, server) = spawn_capture_server("HTTP/1.1 500 Internal Server Error").await;

        let summary_path = std::env::temp_dir().join(format!(
            "lb-backfill-fail-summary-{}.json",
            std::process::id()
        ));
        let args = Args::try_parse_from([
            "log-blaster",
            "--seed",
            "6236",
            "--vector",
            &url,
            "--blast",
            "--threads",
            "1",
            "--batch-size",
            "10",
            "--backfill-start",
            "2026-11-10T00:00:00Z",
            "--backfill-end",
            "2026-11-12T00:00:00Z",
            "--backfill-events",
            "10",
            "--needle-id",
            "phantom",
            "--summary-json",
            summary_path.to_str().unwrap(),
            "--max-retries",
            "0",
        ])
        .unwrap();

        let world = Arc::new(parking_lot::RwLock::new(WorldState::new(10)));
        let transport = Transport::Vector {
            url,
            token: Some("test-tok".to_string()),
        };

        tokio::time::timeout(
            TokioDuration::from_secs(10),
            run_blast_mode(args, transport, world),
        )
        .await
        .expect("failed backfill must still finish cleanly")
        .unwrap();

        server.abort();

        let summary_raw = std::fs::read_to_string(&summary_path).unwrap();
        let _ = std::fs::remove_file(&summary_path);
        let summary: serde_json::Value = serde_json::from_str(&summary_raw).unwrap();

        assert_eq!(summary["events_sent"].as_u64().unwrap(), 0);
        assert!(summary["events_failed"].as_u64().unwrap() >= 10);
        assert!(summary["wire_bytes_failed"].as_u64().unwrap() > 0);
        assert!(
            summary.get("needles").is_none(),
            "failed CloudTrail batches must never emit phantom needles into RunSummary"
        );
    }

    #[test]
    fn resolve_realistic_config_validates_oom_stress_bounds() {
        let default_args = Args::try_parse_from(["log-blaster", "--blast"]).unwrap();
        assert!(resolve_realistic_config(&default_args).unwrap().is_none());

        let realistic =
            Args::try_parse_from(["log-blaster", "--blast", "--realistic-baselines"]).unwrap();
        let cfg = resolve_realistic_config(&realistic).unwrap().unwrap();
        assert!((cfg.oom_stress_rate - 0.05).abs() < 1e-9);

        let custom = Args::try_parse_from([
            "log-blaster",
            "--blast",
            "--realistic-baselines",
            "--oom-stress",
            "0.25",
            "--inject-attacks",
        ])
        .unwrap();
        let cfg2 = resolve_realistic_config(&custom).unwrap().unwrap();
        assert!((cfg2.oom_stress_rate - 0.25).abs() < 1e-9);
        assert!(custom.inject_attacks);

        let too_high =
            Args::try_parse_from(["log-blaster", "--blast", "--oom-stress", "0.95"]).unwrap();
        assert!(resolve_realistic_config(&too_high).is_err());

        let negative =
            Args::try_parse_from(["log-blaster", "--blast", "--oom-stress=-0.1"]).unwrap();
        assert!(resolve_realistic_config(&negative).is_err());
    }

    #[test]
    fn payload_profile_cli_defaults_to_standard_and_parses_enterprise() {
        let default_args = Args::try_parse_from(["log-blaster", "--blast"]).unwrap();
        assert_eq!(
            PayloadProfile::from(default_args.payload_profile),
            PayloadProfile::Standard
        );

        let ent_args = Args::try_parse_from([
            "log-blaster",
            "--blast",
            "--payload-profile",
            "enterprise",
        ])
        .unwrap();
        assert_eq!(
            PayloadProfile::from(ent_args.payload_profile),
            PayloadProfile::Enterprise
        );

        assert!(Args::try_parse_from([
            "log-blaster",
            "--blast",
            "--payload-profile",
            "unknown",
        ])
        .is_err());
    }

    async fn spawn_request_capture_server() -> (
        String,
        Arc<parking_lot::Mutex<Vec<(Option<String>, usize, usize)>>>,
        tokio::task::JoinHandle<()>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(parking_lot::Mutex::new(Vec::<(Option<String>, usize, usize)>::new()));
        let rx = captured.clone();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let rx = rx.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 8192];
                    loop {
                        let Ok(n) = sock.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let headers = String::from_utf8_lossy(&buf[..pos]).into_owned();
                            let mut content_len: usize = 0;
                            let mut source_type: Option<String> = None;
                            for l in headers.lines() {
                                if let Some((k, v)) = l.split_once(':') {
                                    if k.eq_ignore_ascii_case("content-length") {
                                        content_len = v.trim().parse().unwrap_or(0);
                                    } else if k.eq_ignore_ascii_case("x-source-type") {
                                        source_type = Some(v.trim().to_string());
                                    }
                                }
                            }
                            let body_start = pos + 4;
                            while buf.len() < body_start + content_len {
                                let Ok(m) = sock.read(&mut chunk).await else {
                                    return;
                                };
                                if m == 0 {
                                    break;
                                }
                                buf.extend_from_slice(&chunk[..m]);
                            }
                            let body_end = (body_start + content_len).min(buf.len());
                            let body = String::from_utf8_lossy(&buf[body_start..body_end]);
                            let line_count = body.lines().filter(|l| !l.is_empty()).count();
                            rx.lock().push((source_type, line_count, body_end - body_start));
                            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.shutdown().await;
                            return;
                        }
                    }
                });
            }
        });
        (format!("http://{addr}/ingest"), captured, handle)
    }

    #[tokio::test]
    async fn blast_multi_source_vector_emits_full_per_source_batches_and_drains_tails() {
        let (url, captured, server) = spawn_request_capture_server().await;

        // Single simulated day so day-boundary flushes don't split full batches;
        // 4,000 events across 10 enterprise sources at batch_size=200 must emit
        // full 200-event homogeneous per-source POSTs plus <=10 partial tails
        // (~25–30 total POSTs instead of 20 * 10 = 200 fragmented POSTs!).
        let args = Args::try_parse_from([
            "log-blaster",
            "--seed",
            "6236",
            "--vector",
            &url,
            "--blast",
            "--payload-profile",
            "enterprise",
            "--threads",
            "1",
            "--batch-size",
            "200",
            "--eps",
            "500000",
            "--backfill-start",
            "2026-12-10T00:00:00Z",
            "--backfill-end",
            "2026-12-10T12:00:00Z",
            "--backfill-events",
            "4000",
            "--max-retries",
            "0",
        ])
        .unwrap();

        let world = Arc::new(parking_lot::RwLock::new(WorldState::new(40)));
        let transport = Transport::Vector {
            url,
            token: Some("test-tok".to_string()),
        };

        tokio::time::timeout(
            TokioDuration::from_secs(15),
            run_blast_mode(args, transport, world),
        )
        .await
        .expect("enterprise multi-source blast must finish cleanly")
        .unwrap();

        server.abort();

        let reqs = captured.lock().clone();
        let total_lines: usize = reqs.iter().map(|(_, n, _)| *n).sum();
        assert_eq!(total_lines, 4_000, "zero events dropped across all per-source POSTs");

        let full_posts = reqs.iter().filter(|(_, n, _)| *n == 200).count();
        let partial_posts = reqs.iter().filter(|(_, n, _)| *n < 200).count();
        assert!(
            full_posts >= 14,
            "expected majority of HTTP POSTs to be full 200-event per-source batches; got full={full_posts}, partial={partial_posts}, reqs={reqs:?}"
        );
        assert!(
            partial_posts <= 10,
            "expected at most 1 partial tail flush per source (<=10); got {partial_posts}"
        );
        assert!(
            reqs.len() <= 30,
            "expected <=30 total HTTP POSTs (not 200 fragmented slivers); got {}",
            reqs.len()
        );
        assert!(
            reqs.iter().all(|(src, n, _)| src.is_some() && *n <= 200),
            "every Vector POST must carry X-Source-Type and respect batch_size"
        );
    }

    #[tokio::test]
    async fn blast_hec_mode_ships_mixed_full_batches_in_single_posts() {
        let (url, captured, server) = spawn_request_capture_server().await;

        let args = Args::try_parse_from([
            "log-blaster",
            "--hec",
            "--vector",
            &url,
            "--blast",
            "--payload-profile",
            "enterprise",
            "--threads",
            "1",
            "--batch-size",
            "200",
            "--eps",
            "500000",
            "--backfill-start",
            "2026-12-10T00:00:00Z",
            "--backfill-end",
            "2026-12-10T12:00:00Z",
            "--backfill-events",
            "600",
            "--max-retries",
            "0",
        ])
        .unwrap();

        let world = Arc::new(parking_lot::RwLock::new(WorldState::new(20)));
        let transport = Transport::new_hec(url, Some("hec-tok".to_string()));

        tokio::time::timeout(
            TokioDuration::from_secs(15),
            run_blast_mode(args, transport, world),
        )
        .await
        .expect("HEC blast must finish cleanly")
        .unwrap();

        server.abort();

        let reqs = captured.lock().clone();
        let total_lines: usize = reqs.iter().map(|(_, n, _)| *n).sum();
        assert_eq!(total_lines, 600);
        // 600 events / 200 batch_size = exactly 3 mixed HEC HTTP POSTs!
        assert_eq!(
            reqs.len(),
            3,
            "HEC mode must send full 200-event mixed batches without per-source splitting; got {reqs:?}"
        );
    }

    #[tokio::test]
    async fn router_hec_fast_path_accounts_markers_separately_from_data_events() {
        let (url, captured, server) = spawn_request_capture_server().await;
        let router = bench::Router::new(
            &url,
            Transport::new_hec(url.clone(), Some("hec-tok".to_string())),
            None,
        )
        .unwrap();
        let client = Client::new();
        let now = Utc::now();
        let batch = vec![
            Event {
                message: r#"{"a":1}"#.to_string(),
                timestamp: now.to_rfc3339(),
                source_type: "okta".to_string(),
                display_label: "okta".to_string(),
            },
            Event {
                message: "k=v".to_string(),
                timestamp: now.to_rfc3339(),
                source_type: "fortinet".to_string(),
                display_label: "fortinet".to_string(),
            },
            bench::marker_event("run-hec-marker", 0, 1, now),
        ];

        let out = router.send(&client, batch, 0).await;
        server.abort();

        assert_eq!(out.events_ok, 2);
        assert_eq!(out.events_failed, 0);
        assert_eq!(out.markers_ok, 1);
        assert_eq!(out.markers_failed, 0);
        assert!(out.wire_bytes_ok > 0);
        // 1 mixed POST for the 2 data events + 1 separate POST for the marker
        let reqs = captured.lock().clone();
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[0].1, 2);
        assert_eq!(reqs[1].1, 1);
    }

    #[tokio::test]
    async fn blast_backfill_multi_day_isolates_utc_days_across_all_sources_and_catchup_needles() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        type CapturedBody = (Option<String>, String);
        let captured: Arc<parking_lot::Mutex<Vec<CapturedBody>>> =
            Arc::new(parking_lot::Mutex::new(Vec::new()));
        let rx = captured.clone();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let rx = rx.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::with_capacity(65_536);
                    let mut chunk = [0u8; 8192];
                    loop {
                        let Ok(n) = sock.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let headers = String::from_utf8_lossy(&buf[..pos]).into_owned();
                            let mut content_len: usize = 0;
                            let mut source_type: Option<String> = None;
                            for l in headers.lines() {
                                if let Some((k, v)) = l.split_once(':') {
                                    if k.eq_ignore_ascii_case("content-length") {
                                        content_len = v.trim().parse().unwrap_or(0);
                                    } else if k.eq_ignore_ascii_case("x-source-type") {
                                        source_type = Some(v.trim().to_string());
                                    }
                                }
                            }
                            let body_start = pos + 4;
                            while buf.len() < body_start + content_len {
                                let Ok(m) = sock.read(&mut chunk).await else {
                                    return;
                                };
                                if m == 0 {
                                    break;
                                }
                                buf.extend_from_slice(&chunk[..m]);
                            }
                            let body_end = (body_start + content_len).min(buf.len());
                            let body =
                                String::from_utf8_lossy(&buf[body_start..body_end]).into_owned();
                            rx.lock().push((source_type, body));
                            let resp =
                                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.shutdown().await;
                            return;
                        }
                    }
                });
            }
        });

        let summary_path = std::env::temp_dir().join(format!(
            "lb-multiday-summary-{}.json",
            std::process::id()
        ));
        let url = format!("http://{addr}/ingest");
        let args = Args::try_parse_from([
            "log-blaster",
            "--seed",
            "6236",
            "--vector",
            &url,
            "--blast",
            "--payload-profile",
            "enterprise",
            "--threads",
            "1",
            "--batch-size",
            "100",
            "--eps",
            "500000",
            "--backfill-start",
            "2026-12-10T00:00:00Z",
            "--backfill-end",
            "2026-12-13T00:00:00Z",
            "--backfill-events",
            "900",
            "--needle-id",
            "dayiso",
            "--summary-json",
            summary_path.to_str().unwrap(),
            "--max-retries",
            "0",
        ])
        .unwrap();

        let world = Arc::new(parking_lot::RwLock::new(WorldState::new(30)));
        let transport = Transport::Vector {
            url,
            token: Some("tok".to_string()),
        };
        tokio::time::timeout(
            TokioDuration::from_secs(15),
            run_blast_mode(args, transport, world),
        )
        .await
        .expect("multi-day backfill blast must finish cleanly")
        .unwrap();
        server.abort();

        let summary: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&summary_path).unwrap()).unwrap();
        let _ = std::fs::remove_file(&summary_path);
        assert_eq!(summary["needles"].as_array().map(|a| a.len()), Some(3));

        // Every single HTTP POST must contain events from at most ONE UTC calendar day!
        let reqs = captured.lock().clone();
        assert!(!reqs.is_empty());
        for (src, body) in &reqs {
            let mut days_in_post = std::collections::HashSet::new();
            for line in body.lines().filter(|l| !l.trim().is_empty()) {
                let day_opt: Option<String> = if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
                    // Check common RFC3339 / epoch timestamp fields across all JSON sources
                    let ts_str = v["eventTime"]
                        .as_str()
                        .or_else(|| v["published"].as_str())
                        .or_else(|| v["time"].as_str())
                        .or_else(|| v["requestReceivedTimestamp"].as_str())
                        .or_else(|| v["UtcTime"].as_str())
                        .or_else(|| v["TimeCreated"].as_str());
                    if let Some(s) = ts_str {
                        Some(s.chars().take(10).collect())
                    } else if let Some(ms_str) = v["timestamp"].as_str() {
                        ms_str.parse::<i64>().ok().and_then(|ms| {
                            DateTime::from_timestamp_millis(ms)
                                .map(|dt| dt.format("%Y-%m-%d").to_string())
                        })
                    } else if let Some(ns) = v["EdgeStartTimestamp"].as_i64().or_else(|| v["Timestamp"].as_i64()) {
                        DateTime::from_timestamp_nanos(ns)
                            .format("%Y-%m-%d")
                            .to_string()
                            .into()
                    } else {
                        None
                    }
                } else if let Some(idx) = line.find("date=") {
                    Some(line[idx + 5..idx + 15].to_string())
                } else {
                    line.find("SystemTime='")
                        .map(|idx| line[idx + 12..idx + 22].to_string())
                };
                if let Some(d) = day_opt {
                    days_in_post.insert(d);
                }
            }
            assert!(
                days_in_post.len() <= 1,
                "HTTP POST for source {:?} mixed events across UTC days {:?}!",
                src,
                days_in_post
            );
        }
    }

    #[tokio::test]
    async fn blast_run_id_markers_keep_homogeneous_vector_batches_fast_and_count_separately() {
        let (url, captured, server) = spawn_request_capture_server().await;
        let tokens_path = std::env::temp_dir().join(format!(
            "lb-marker-tokens-{}.json",
            std::process::id()
        ));
        let summary_path = std::env::temp_dir().join(format!(
            "lb-marker-summary-{}.json",
            std::process::id()
        ));
        std::fs::write(
            &tokens_path,
            r#"{"bench_marker":"tok-marker","windows_sysmon":"tok-sysmon"}"#,
        )
        .unwrap();

        let args = Args::try_parse_from([
            "log-blaster",
            "--seed",
            "6236",
            "--vector",
            &url,
            "--blast",
            "--payload-profile",
            "enterprise",
            "--run-id",
            "run-p24",
            "--tokens-file",
            tokens_path.to_str().unwrap(),
            "--summary-json",
            summary_path.to_str().unwrap(),
            "--threads",
            "1",
            "--batch-size",
            "100",
            "--eps",
            "500000",
            "--backfill-start",
            "2026-12-10T00:00:00Z",
            "--backfill-end",
            "2026-12-10T12:00:00Z",
            "--backfill-events",
            "400",
            "--max-retries",
            "0",
        ])
        .unwrap();

        let world = Arc::new(parking_lot::RwLock::new(WorldState::new(20)));
        let transport = Transport::Vector {
            url,
            token: Some("tok-default".to_string()),
        };
        tokio::time::timeout(
            TokioDuration::from_secs(15),
            run_blast_mode(args, transport, world),
        )
        .await
        .expect("run-id marker blast must finish cleanly")
        .unwrap();
        server.abort();

        let summary: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&summary_path).unwrap()).unwrap();
        let _ = std::fs::remove_file(&tokens_path);
        let _ = std::fs::remove_file(&summary_path);

        assert_eq!(summary["events_sent"].as_u64(), Some(400));
        let markers_sent = summary["markers_sent"].as_u64().unwrap_or(0);
        let reqs = captured.lock().clone();
        let data_posts = reqs
            .iter()
            .filter(|(s, _, _)| s.as_deref() != Some(bench::MARKER_SOURCE))
            .count();
        let marker_posts = reqs
            .iter()
            .filter(|(s, _, _)| s.as_deref() == Some(bench::MARKER_SOURCE))
            .count();
        assert_eq!(markers_sent as usize, marker_posts);
        assert_eq!(marker_posts, data_posts, "one separate marker POST per data batch");
    }
}

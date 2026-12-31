// SPDX-License-Identifier: AGPL-3.0-or-later

//! Parser deployment to active Vector configuration.
//!
//! Handles deploying parser configs, generating combiner and pipeline configs,
//! cleaning up orphaned files, and reloading Vector.

use std::path::Path;

use tokio::fs;
use tokio::process::Command;

use super::router_layout::RouterLayout;
use super::VectorConfigError;
use super::VectorConfigManager;
use crate::parsers::types::Parser;

/// Byte range and text of one top-level sink, including its nested
/// buffer/request sections. The next unrelated TOML section ends the block.
fn sink_block<'a>(content: &'a str, name: &str) -> Option<(usize, usize, &'a str)> {
    let header = format!("[sinks.{name}]");
    let start = content.find(&header)?;
    let nested_prefix = format!("[sinks.{name}.");
    let after_header = start + header.len();
    let mut cursor = after_header;
    let mut end = content.len();
    for line in content[after_header..].split_inclusive('\n') {
        let trimmed = line.trim_start();
        if trimmed.starts_with('[') && !trimmed.starts_with(&nested_prefix) {
            end = cursor;
            break;
        }
        cursor += line.len();
    }
    Some((start, end, &content[start..end]))
}

/// NAN-1128/1150: report any enrichment sink in the shipped topology — the
/// static base sources/router/combiner/pipeline plus the *candidate* enrichment
/// lane TOML — that backpressures a shared ingest source. NAN-5004 deliberately
/// exempts the durable event sinks and the dedicated enrichment source: success
/// waits for their disk buffers and a full buffer must block rather than
/// silently finalize Dropped as Delivered. The enrichment source remains an
/// independent backpressure domain from every log source.
///
/// Shared by the build-time `shared_ingest_source_sinks_must_not_backpressure`
/// test (passing the committed `enrichment_lane_content()`) and the deploy-time
/// guard in `write_enrichment_config` (passing the freshly-generated lane), so
/// the same invariant gates both `cargo test` and every live reload.
/// Why a reload-and-verify failed, and whether the previous config was actually
/// put back.
///
/// NAN-2300 follow-up: the caller used to record `rolled_back` for EVERY error
/// out of this path — including a reload that failed before any restore was
/// attempted, a restore that itself failed, and a first deploy with no backup to
/// restore. The deployment history then claimed a recovery that never happened,
/// which is the same misleading-success shape that made NAN-2296 take hours to
/// find. The caller cannot infer this from an error string, so it is returned.

/// NAN-5678: why [`VectorConfigManager::deploy_and_reload_locked_graded`]
/// failed, and whether the tree it wrote stayed in place.
#[derive(Debug)]
pub struct DeployReloadFailure {
    pub error: VectorConfigError,
    /// The new tree is still on disk and may be live (the reload was not
    /// confirmed). `false`: nothing changed for Vector (the write failed, or
    /// Vector refused the tree and the snapshot was restored).
    pub tree_kept: bool,
}

#[derive(Debug)]
pub struct VerifyFailure {
    pub error: VectorConfigError,
    /// True only when the previous config was successfully restored on disk.
    /// Says nothing about whether Vector is healthy on it — that is logged.
    pub rolled_back: bool,
}

impl std::fmt::Display for VerifyFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.error)
    }
}

/// Default endpoint for Vector's internal-metrics Prometheus exporter.
///
/// `vector` is the compose SERVICE name in every shipped topology
/// (docker-compose.yml, docker-compose.opensource.yml,
/// docker-compose.siem-only.yml) — the api container already addresses Vector by
/// that name for ingest (`VECTOR_INGEST_URL: http://vector:8080/`). The exporter
/// itself is `[sinks.prometheus_metrics]` in config/vector/92-metrics.toml.
const DEFAULT_VECTOR_METRICS_URL: &str = "http://vector:9598/metrics";

/// Vector 0.61's exact lower bound for one on-disk buffer stage.
///
/// This is 256 MiB plus Vector's 32-byte internal framing allowance. Using a
/// rounded 256 MiB default makes the entire topology fail to build before any
/// source can listen.
pub(super) const VECTOR_DISK_BUFFER_MIN_BYTES: i64 = 268_435_488;

/// Canonical rendered disk-buffer inventory. Compose reads this file directly;
/// Helm consumes the copy produced by `scripts/sync-files.sh`. Keeping the Rust
/// renderer on the same manifest makes an added generated sink fail closed
/// instead of silently multiplying the filesystem commitment.
const VECTOR_DISK_BUFFER_BUDGET_MANIFEST: &str =
    include_str!("../../../../config/vector/disk-buffer-budget.env");

fn vector_disk_buffer_contract_value(key: &str) -> usize {
    VECTOR_DISK_BUFFER_BUDGET_MANIFEST
        .lines()
        .find_map(|line| {
            let (candidate, value) = line.split_once('=')?;
            (candidate == key).then(|| value.parse::<usize>().ok()).flatten()
        })
        .unwrap_or_else(|| panic!("disk-buffer manifest is missing a numeric {key}"))
}

/// NAN-5287: when a disk buffer acknowledges a record a source waits on
/// (nano-rs/vector 0.61.0-nano.10+): `fsync` (default) syncs it to disk first;
/// `page_cache` acknowledges once it is in the page cache (about 1.7–2.2x the
/// request rate, but a host crash can lose up to ~500 ms of acknowledged
/// events).
///
/// Rendered as a LITERAL from the rendering process's environment, not as a
/// Vector-side `${...}`: Vector cannot deserialize an interpolated string
/// anywhere in a `buffer` table ("data did not match any variant of untagged
/// enum BufferConfig", nano.8 and nano.10 alike). Rendering it here also makes
/// it consistent across ingest hosts by construction: every host installs the
/// same published generation. Compose sets it for nano-api and nano-jobs from
/// the shared `.env`; Helm from `vector.ackDurability`.
pub const ACK_DURABILITY_ENV: &str = "NANO_INGEST_ACK_DURABILITY";

/// The configured mode. Anything but `fsync` or `page_cache` renders `fsync`
/// (the durable choice) and logs an error; the installer and the chart refuse
/// such a value before it gets here.
pub(super) fn ack_durability() -> &'static str {
    #[cfg(test)]
    if let Some(forced) = ACK_DURABILITY_FORCED.with(|f| f.get()) {
        return forced;
    }
    ack_durability_from(std::env::var(ACK_DURABILITY_ENV).ok().as_deref())
}

#[cfg(test)]
thread_local! {
    /// Tests only: the mode [`ack_durability`] returns on this thread (env
    /// writes race across parallel tests).
    pub(super) static ACK_DURABILITY_FORCED: std::cell::Cell<Option<&'static str>> =
        const { std::cell::Cell::new(None) };
}

pub(super) fn ack_durability_from(value: Option<&str>) -> &'static str {
    match value.map(str::trim) {
        None | Some("") | Some("fsync") => "fsync",
        Some("page_cache") => "page_cache",
        Some(other) => {
            tracing::error!(
                value = other,
                "{ACK_DURABILITY_ENV} must be fsync or page_cache; rendering fsync"
            );
            "fsync"
        }
    }
}

/// The line a disk buffer carries for `mode`. `fsync` is the fork's default
/// and renders NOTHING: the default config stays byte-identical to before
/// NAN-5287, and a Vector older than nano.10 (which rejects the key) still
/// loads it.
pub(super) fn ack_durability_line(mode: &str) -> String {
    if mode == "fsync" {
        String::new()
    } else {
        format!("acknowledgement_durability = \"{mode}\"\n")
    }
}

/// `nano_owned` (never tenant text) with [`ack_durability_line`] after every
/// blocking disk buffer's `when_full` line.
pub(super) fn with_ack_durability(nano_owned: &str, mode: &str) -> String {
    let line = ack_durability_line(mode);
    if line.is_empty() {
        return nano_owned.to_string();
    }
    let mut out = String::with_capacity(nano_owned.len() + 256);
    for chunk in nano_owned.split_inclusive('\n') {
        out.push_str(chunk);
        if chunk.trim_end() == "when_full = \"block\"" {
            out.push_str(&line);
        }
    }
    out
}

fn disk_buffer_component_count(content: &str) -> usize {
    // NAN-5899: TOML, or the static YAML sinks (`type: disk`).
    content
        .lines()
        .map(str::trim)
        .filter(|line| *line == "type = \"disk\"" || *line == "type: disk")
        .count()
}

/// Seconds to wait for Vector to acknowledge a reload before calling it dead.
///
/// Matches the `VECTOR_RELOAD_ACK_TIMEOUT_SECS` default used by
/// `deploy/scripts/s3-config-sync.sh` and the k8s config-sync sidecar, so the
/// two implementations of this protocol cannot drift.
///
/// It must stay comfortably above `scrape_interval_secs` on
/// `[sources.internal_metrics]` (1s in 92-metrics.toml since NAN-5132, 10s
/// before; Vector's own reload, O(deployed parsers), is what this mostly
/// waits for now): the counters below are
/// only *exported* when that source next scrapes, so a timeout near the scrape
/// interval reports "Vector never acknowledged" for reloads that in fact
/// succeeded — and the caller reacts to that by rolling back a good config.
const DEFAULT_RELOAD_ACK_TIMEOUT_SECS: u64 = 45;

/// NAN-5298: the hard ceiling on one acknowledgement wait
/// (`VECTOR_RELOAD_ACK_MAX_SECS`). The window above is only the *quiet*
/// window: it is stretched to fit how long this Vector's reloads have been
/// taking ([`ReloadDurations`]), and extended while Vector is visibly working
/// through earlier reloads (see [`ReloadAckProbe::await_marker`]). A reload of
/// a large parser library takes ~40 s on 2 vCPUs, and a fixed 45 s rolled
/// back configs Vector went on to accept. This cap is what still bounds a
/// Vector that never reloads at all, so a deploy cannot hold the deploy lock
/// forever.
///
/// NAN-5298 follow-up: 180 s, not 600. Every wait here runs under the deploy
/// lock and, for the synchronous routes (source-configuration deploys, a
/// log-source deploy with `wait=true`), inside the edge's 300 s
/// `proxy_read_timeout` and the web's 310 s give-up, after up to 90 s of
/// isolation `vector validate`. It also keeps one forward wait plus a rollback
/// (which only gets the base window, [`ReloadAckProbe::for_rollback`]) far
/// inside the web's 15-minute deploy-job poll and `config_lock.rs`'s 300 s
/// give-up. The slowest reload measured (Vector held to 0.15 CPU, 5 OCSF
/// sources) acknowledged in about 100 s.
pub const DEFAULT_RELOAD_ACK_MAX_SECS: u64 = 180;

/// NAN-5298 follow-up: how long the metrics endpoint may stay unreadable
/// during a wait (`VECTOR_RELOAD_ACK_UNREADABLE_SECS`) before the wait ends.
/// A baseline was read just before the reload, so continuous silence this
/// long means Vector exited, restarted or lost its exporter, not that it is
/// compiling: a busy Vector still answers its metrics listener. Ends a
/// delivered (open-ended) wait on a dead Vector, which would otherwise hold
/// the deploy lock to the ceiling.
const DEFAULT_RELOAD_ACK_UNREADABLE_SECS: u64 = 60;

/// NAN-5298 follow-up: the smallest tree size a measured reload rate is
/// computed over. A reload's fixed overhead (the watcher's debounce, the 1 s
/// metrics scrape) divided by a tiny tree reads as a huge per-MiB rate that
/// would stretch every later window to the ceiling.
const RATE_MEASUREMENT_FLOOR_BYTES: u64 = 256 * 1024;

/// The acknowledgement window is at least this multiple of the slowest
/// recent reload this process has measured.
const RELOAD_ACK_HEADROOM: u32 = 2;

/// NAN-5298 follow-up: how long Vector is assumed to need per MiB of the config
/// tree it loads, until this process has measured a reload of its own.
///
/// A reload compiles EVERY remap program in the tree, not only the changed
/// one, so its cost is O(loaded VRL), and a fixed window cannot hold for a
/// large tree on a small host: the v2.0.20 Compose upgrade lane (6 cores,
/// 5 OCSF sources, about 340 KiB of rendered parsers) took 67 s from publish
/// to "Vector has reloaded" for Microsoft Sysmon, and the 45 s window rolled
/// back the config Vector was about to accept. 512 s per MiB (2 KiB/s) is
/// deliberately pessimistic, about 2.5x that measurement (a Vector held to a
/// quarter core needed more than 130 s for the same tree): until a reload has
/// been timed on this host, a late acknowledgement costs a rollback while a
/// long wait only delays the verdict on a dead Vector. This only governs a
/// reload whose signal could not be confirmed delivered; a delivered one waits
/// for Vector's outcome ([`ReloadAckProbe::expect_outcome`]).
const DEFAULT_RELOAD_MS_PER_MIB: u64 = 512_000;

/// Bytes in one MiB, for the per-size reload rate.
const MIB: u128 = 1024 * 1024;

/// NAN-5298: how long this Vector's reloads actually take, as measured by
/// this process (delivery to acknowledgement), so the next window is sized to
/// the reload in front of it rather than to a constant.
///
/// A decaying maximum: a slower reload raises it at once, and every faster
/// one lets it fall by a quarter, so one outlier does not pin every later
/// window at its size. Reload cost is O(deployed parsers), so this tracks a
/// growing library on its own. Process-local and best effort: a fresh
/// process starts from the configured window.
///
/// NAN-5298 follow-up: it also keeps the slowest recent reload RATE (ms per
/// MiB of loaded config), the same decaying way, so a deploy that grows the
/// tree gets a window sized to the tree it is about to load instead of to the
/// smaller tree the last reload compiled. Before the first measurement the
/// rate is [`DEFAULT_RELOAD_MS_PER_MIB`].
pub(super) struct ReloadDurations {
    slowest_recent_ms: std::sync::atomic::AtomicU64,
    /// 0 = not measured yet.
    slowest_recent_ms_per_mib: std::sync::atomic::AtomicU64,
    /// NAN-5298 follow-up circuit breaker: a delivered (open-ended) wait ran to
    /// the ceiling with Vector answering and producing no outcome at all. Until
    /// Vector shows any reload outcome again, delivered waits use the quiet
    /// window, so a wedged Vector does not hold the deploy lock for the full
    /// ceiling on every queued deploy.
    outcome_wait_tripped: std::sync::atomic::AtomicBool,
}

/// Raise `cell` to `sample` at once, or let it fall by a quarter.
fn decaying_max(cell: &std::sync::atomic::AtomicU64, sample: u64) {
    let _ = cell.fetch_update(
        std::sync::atomic::Ordering::Relaxed,
        std::sync::atomic::Ordering::Relaxed,
        |old| Some(sample.max(old - old / 4)),
    );
}

impl ReloadDurations {
    pub(super) const fn new() -> Self {
        Self {
            slowest_recent_ms: std::sync::atomic::AtomicU64::new(0),
            slowest_recent_ms_per_mib: std::sync::atomic::AtomicU64::new(0),
            outcome_wait_tripped: std::sync::atomic::AtomicBool::new(false),
        }
    }

    pub(super) fn outcome_wait_tripped(&self) -> bool {
        self.outcome_wait_tripped.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn set_outcome_wait_tripped(&self, tripped: bool) {
        let was = self
            .outcome_wait_tripped
            .swap(tripped, std::sync::atomic::Ordering::Relaxed);
        if tripped && !was {
            tracing::warn!(
                "Vector produced no reload outcome before the acknowledgement ceiling although the \
                 reload signal was delivered; later deploys wait only the quiet window until \
                 Vector reports a reload outcome again"
            );
        } else if !tripped && was {
            tracing::info!("Vector reported a reload outcome again; delivered reloads wait for their outcome");
        }
    }

    pub(super) fn record(&self, took: std::time::Duration) {
        self.record_reload(took, 0);
    }

    /// Record one reload that took `took` to compile a tree of `loaded_bytes`
    /// (0 = size unknown: only the duration is recorded).
    pub(super) fn record_reload(&self, took: std::time::Duration, loaded_bytes: u64) {
        let took_ms = u64::try_from(took.as_millis()).unwrap_or(u64::MAX);
        decaying_max(&self.slowest_recent_ms, took_ms);
        if loaded_bytes > 0 {
            let per_mib = u128::from(took_ms) * MIB
                / u128::from(loaded_bytes.max(RATE_MEASUREMENT_FLOOR_BYTES));
            decaying_max(
                &self.slowest_recent_ms_per_mib,
                u64::try_from(per_mib).unwrap_or(u64::MAX).max(1),
            );
        }
    }

    /// `base`, stretched to [`RELOAD_ACK_HEADROOM`] x the slowest recent
    /// reload, never above `cap`.
    pub(super) fn window(&self, base: std::time::Duration, cap: std::time::Duration) -> std::time::Duration {
        self.window_for(base, cap, 0)
    }

    /// [`Self::window`], also stretched to the estimated compile cost of a
    /// `loaded_bytes` tree: [`RELOAD_ACK_HEADROOM`] x the slowest measured
    /// rate, or [`DEFAULT_RELOAD_MS_PER_MIB`] before any measurement. Never
    /// above `cap` (which never undercuts `base`).
    pub(super) fn window_for(
        &self,
        base: std::time::Duration,
        cap: std::time::Duration,
        loaded_bytes: u64,
    ) -> std::time::Duration {
        let slowest = std::time::Duration::from_millis(
            self.slowest_recent_ms.load(std::sync::atomic::Ordering::Relaxed),
        );
        let measured = self.slowest_recent_ms_per_mib.load(std::sync::atomic::Ordering::Relaxed);
        let per_mib = if measured == 0 {
            u128::from(DEFAULT_RELOAD_MS_PER_MIB)
        } else {
            u128::from(measured) * u128::from(RELOAD_ACK_HEADROOM)
        };
        let by_size = std::time::Duration::from_millis(
            u64::try_from(per_mib * u128::from(loaded_bytes) / MIB).unwrap_or(u64::MAX),
        );
        base.max(slowest.saturating_mul(RELOAD_ACK_HEADROOM))
            .max(by_size)
            .min(cap.max(base))
    }
}

/// NAN-5298 follow-up: bytes of config Vector compiles on a reload of the tree
/// at `config_dir`: the root plus every directory it is launched with
/// ([`super::staging::STAGED_CONFIG_SUBDIRS`]), top level only, as Vector
/// loads them. Dotfiles (in-flight temp files) are skipped. Unreadable
/// entries count as 0: the estimate only ever widens the window.
pub(super) fn loaded_config_bytes(config_dir: &Path) -> u64 {
    let dirs = std::iter::once(config_dir.to_path_buf()).chain(
        super::staging::STAGED_CONFIG_SUBDIRS
            .iter()
            .map(|subdir| config_dir.join(subdir)),
    );
    dirs.filter_map(|dir| std::fs::read_dir(dir).ok())
        .flat_map(|entries| entries.flatten())
        .filter(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            !name.starts_with('.')
                && (name.ends_with(".toml") || name.ends_with(".yaml") || name.ends_with(".json"))
        })
        .filter_map(|entry| entry.metadata().ok())
        .filter(|meta| meta.is_file())
        .map(|meta| meta.len())
        .sum()
}

static RELOAD_DURATIONS: ReloadDurations = ReloadDurations::new();

/// Parse a seconds knob; `None` when unset or empty (compose passes an unset
/// `${VAR:-}` through as ""), a warning plus `None` when garbage.
fn env_secs(name: &str) -> Option<u64> {
    let raw = std::env::var(name).ok().filter(|raw| !raw.trim().is_empty())?;
    match raw.trim().parse::<u64>() {
        Ok(secs) => Some(secs),
        Err(_) => {
            tracing::warn!(value = %raw, "{name} is not a number of seconds; using the default");
            None
        }
    }
}

/// Vector's own answer to "did you accept the config I just published?".
///
/// NAN-2305: nothing on the Rust deploy path used to ask. `reload_vector`
/// returned `Ok(())` whether or not it had managed to signal Vector at all, and
/// the post-deploy probe accepted "a process named vector exists" as proof. A
/// Vector that REJECTS a new graph keeps serving the previous one and stays
/// alive, so it passed both checks: the deployment was recorded successful, the
/// rollback branch was unreachable, and the newly added source received zero
/// events. That is the NAN-2296 shape — seven hours of a frozen pipeline behind
/// a green deploy.
///
/// The one signal that separates the two cases is Vector's own internal
/// counters, which `deploy/scripts/s3-config-sync.sh` has compared across a
/// reload since the S3 generation sync shipped. This is the same protocol, with
/// the same metric names and the same env knob, so the shell and Rust halves
/// cannot come to disagree about what "accepted" means.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct ReloadCounters {
    /// `*reloaded_total` — one increment per topology Vector successfully
    /// applied, including a reload that resolves to an unchanged topology.
    pub reloads: f64,
    /// `*component_errors_total{error_type="configuration_failed"}` — Vector
    /// refused a config. It goes on running the PREVIOUS topology, which is
    /// precisely why every liveness probe stays green through this.
    pub config_failures: f64,
}

/// Sum the two reload counters out of a Prometheus text-format exposition.
///
/// Mirrors the awk in `deploy/scripts/s3-config-sync.sh:read_reload_metrics`.
/// The metric name is matched on its SUFFIX because the exporter prefixes the
/// `internal_metrics` namespace (`nanosiem_vector_` in 92-metrics.toml, plain
/// `vector_` on a stock config). Pinning the full name would stop matching the
/// moment a deployment renames the namespace — and a counter that never matches
/// is indistinguishable from a Vector that never acknowledged, i.e. it would
/// turn every deploy into a rollback.
pub(super) fn parse_reload_counters(body: &str) -> ReloadCounters {
    let mut counters = ReloadCounters {
        reloads: 0.0,
        config_failures: 0.0,
    };

    for line in body.lines() {
        let line = line.trim();
        // `# HELP` / `# TYPE` metadata.
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let Some(series) = fields.next() else {
            continue;
        };
        // Field 3, when present, is a Prometheus timestamp — ignored.
        let Some(value) = fields.next().and_then(|v| v.parse::<f64>().ok()) else {
            continue;
        };
        let name = series.split('{').next().unwrap_or(series);

        if name.ends_with("reloaded_total") {
            counters.reloads += value;
        } else if name.ends_with("component_errors_total")
            && series.contains(r#"error_type="configuration_failed""#)
        {
            counters.config_failures += value;
        }
    }

    counters
}

/// Did `now` see a reload that `before` had not?
///
/// Not simply `now > before`. Vector's metrics registry drops series that stop
/// being updated, and both of these are one-shot counters — they tick once per
/// reload and are then untouched, so they age out and REAPPEAR FROM 1 rather
/// than resuming their old total. Measured against a live collector: a Vector
/// up six days, having reloaded at least five times, exported no
/// `reloaded_total` at all; one SIGHUP later it exported
/// `nanosiem_vector_reloaded_total{host="…"} 1`.
///
/// So a counter that came back LOWER than the snapshot is not a counter going
/// backwards — it is a new series, and any positive value on it was necessarily
/// counted after the snapshot was taken, which is to say after our reload. Plain
/// `>` reads that as "no acknowledgement" and rolls back a config Vector
/// accepted. The window is narrow (the snapshot has to land just before the
/// series ages out) but it is on the deploy path for every tenant, and its
/// failure mode is the expensive direction. `deploy/scripts/s3-config-sync.sh`
/// compares with a plain `>` and has the same latent gap.
fn counter_advanced(before: f64, now: f64) -> bool {
    now > before || (now > 0.0 && now < before)
}

/// NAN-5298 follow-up (review): a forward reload may wait for a delivered
/// signal's outcome; a rollback's reload only gets the base window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReloadMode {
    Forward,
    Rollback,
}

/// What Vector said about the reload we just triggered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReloadAck {
    /// The success counter moved: Vector built and swapped in a new topology.
    Accepted,
    /// The failure counter moved and no success followed: Vector refused the
    /// config and is still running the previous topology.
    Rejected,
    /// The counters were readable and neither moved before the deadline. Vector
    /// never even attempted the reload (no signal reached it, or its config
    /// watcher is not watching what we wrote).
    NotAcknowledged,
    /// The metrics endpoint could not be read, so there is no evidence either
    /// way. Never treated as success on its own.
    Unverifiable,
    /// Acceptance checking was switched off for this deployment
    /// (`VECTOR_RELOAD_ACK_TIMEOUT_SECS=0`).
    VerificationDisabled,
}

/// One shared client for every metrics scrape.
///
/// `from_env` is called per deploy AND per health-poll iteration (20 of those
/// in a 10s window), and building a `reqwest::Client` sets up a fresh
/// connection pool and TLS root store each time. Cloning is an `Arc` bump.
///
/// The per-request timeout is deliberately short: every one of these runs while
/// the shared deploy mutex is held, so a hung scrape must not eat the
/// acknowledgement window it is supposed to be measuring.
fn metrics_client() -> Option<&'static reqwest::Client> {
    static CLIENT: std::sync::OnceLock<Option<reqwest::Client>> = std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(3))
                .build()
                .map_err(|e| tracing::error!("Could not build the Vector metrics client: {e}"))
                .ok()
        })
        .as_ref()
}

/// Reads Vector's reload counters over HTTP and waits for one of them to move.
pub(super) struct ReloadAckProbe {
    url: String,
    client: reqwest::Client,
    /// The configured quiet window (`VECTOR_RELOAD_ACK_TIMEOUT_SECS`), before
    /// any stretching. What a wait gets after Vector refuses a config, and all
    /// a rollback's reload gets.
    base: std::time::Duration,
    /// The quiet window: how long to wait with no sign of progress.
    timeout: std::time::Duration,
    /// NAN-5298: the hard ceiling, however much progress Vector shows.
    max_wait: std::time::Duration,
    /// NAN-5298: where measured reload durations are recorded (the process
    /// global in production; a private instance in tests).
    durations: &'static ReloadDurations,
    /// NAN-5298 follow-up: size of the config tree this reload compiles
    /// (0 = unknown), so the window covers its compile cost and the measured
    /// duration becomes a per-size rate for the next deploy.
    loaded_bytes: u64,
    /// NAN-5298 follow-up: the reload signal was DELIVERED (SIGHUP to the
    /// Vector process, or the validation-volume responder's HUP), so Vector
    /// will produce an outcome; see [`Self::expect_outcome`].
    expect_outcome: bool,
    /// How long the metrics endpoint may stay unreadable before the wait
    /// ends ([`DEFAULT_RELOAD_ACK_UNREADABLE_SECS`]).
    unreadable_grace: std::time::Duration,
    poll_interval: std::time::Duration,
}

/// NAN-5298 follow-up: what a wait is doing right now, for the deploy job's
/// sub-status ([`current_reload_wait`]). One deploy runs at a time (the
/// deploy lock), so one process-wide slot is enough.
#[derive(Debug, Clone)]
pub struct ReloadWaitStatus {
    pub started: std::time::Instant,
    /// Waiting for a delivered reload's outcome (up to the ceiling) rather
    /// than a quiet window.
    pub awaiting_outcome: bool,
    pub limit: std::time::Duration,
    pub loaded_bytes: u64,
}

impl ReloadWaitStatus {
    /// One line for an operator.
    pub fn describe(&self) -> String {
        let waited = self.started.elapsed().as_secs();
        let kib = self.loaded_bytes / 1024;
        if self.awaiting_outcome {
            format!(
                "Vector is compiling the new config ({kib} KiB); waited {waited}s of up to {}s for its verdict",
                self.limit.as_secs()
            )
        } else {
            format!(
                "Waiting for Vector to acknowledge the reload ({kib} KiB config); {waited}s of {}s",
                self.limit.as_secs()
            )
        }
    }
}

static RELOAD_WAIT: std::sync::Mutex<Option<ReloadWaitStatus>> = std::sync::Mutex::new(None);

/// The reload wait in progress in this process, if any.
pub fn current_reload_wait() -> Option<ReloadWaitStatus> {
    RELOAD_WAIT.lock().unwrap_or_else(|p| p.into_inner()).clone()
}

/// Clears [`RELOAD_WAIT`] when a wait ends, however it ends.
struct ReloadWaitSlot;

impl ReloadWaitSlot {
    fn set(status: ReloadWaitStatus) -> Self {
        *RELOAD_WAIT.lock().unwrap_or_else(|p| p.into_inner()) = Some(status);
        Self
    }
}

impl Drop for ReloadWaitSlot {
    fn drop(&mut self) {
        *RELOAD_WAIT.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }
}

/// Per-series `configuration_failed` counters (the full series text, labels
/// included, to its value).
pub(super) fn failure_series(body: &str) -> std::collections::BTreeMap<String, f64> {
    let mut series = std::collections::BTreeMap::new();
    for line in body.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let (Some(name_labels), Some(value)) = (fields.next(), fields.next()) else {
            continue;
        };
        let name = name_labels.split('{').next().unwrap_or(name_labels);
        if name.ends_with("component_errors_total")
            && name_labels.contains(r#"error_type="configuration_failed""#)
        {
            if let Ok(value) = value.parse::<f64>() {
                *series.entry(name_labels.to_string()).or_insert(0.0) += value;
            }
        }
    }
    series
}

/// NAN-5298 follow-up: did Vector refuse a config since the baseline?
///
/// Never on a DECREASE. `configuration_failed` series are one-shot counters
/// that Vector's registry expires, so the summed total can fall mid-wait
/// without any new refusal; reading that as a rejection collapsed a delivered
/// wait and rolled back a config Vector went on to accept. A refusal is the
/// sum rising above the baseline, or any single series rising (or appearing)
/// between two scrapes in the wait, which also catches a refusal whose series
/// restarted from 1 below an expired baseline.
pub(super) struct RejectionWatch {
    baseline_sum: f64,
    previous: Option<std::collections::BTreeMap<String, f64>>,
}

impl RejectionWatch {
    pub(super) fn new(before: ReloadCounters) -> Self {
        Self {
            baseline_sum: before.config_failures,
            previous: None,
        }
    }

    pub(super) fn observe(&mut self, body: &str) -> bool {
        let now = failure_series(body);
        let sum: f64 = now.values().sum();
        let rose = self.previous.as_ref().is_some_and(|previous| {
            now.iter()
                .any(|(series, value)| *value > previous.get(series).copied().unwrap_or(0.0))
        });
        self.previous = Some(now);
        sum > self.baseline_sum || rose
    }
}

impl ReloadAckProbe {
    /// `None` when the operator has switched acceptance checking off.
    ///
    /// The kill switch exists because this gate is on the path that ships
    /// config to every tenant's collector: a deployment where the api genuinely
    /// cannot reach Vector's metrics port needs a way to keep deploying while
    /// that is fixed, rather than having every deploy roll itself back. It is
    /// deliberately loud — see `reload_outcome`.
    pub(super) fn from_env() -> Option<Self> {
        Self::with_loaded_bytes(0)
    }

    /// [`Self::from_env`] for a reload of the tree at `config_dir`: the quiet
    /// window also covers the estimated compile cost of that tree
    /// ([`ReloadDurations::window_for`]).
    pub(super) fn from_env_for(config_dir: &Path) -> Option<Self> {
        Self::with_loaded_bytes(loaded_config_bytes(config_dir))
    }

    fn with_loaded_bytes(loaded_bytes: u64) -> Option<Self> {
        let timeout_secs = match env_secs("VECTOR_RELOAD_ACK_TIMEOUT_SECS") {
            Some(0) => return None,
            Some(secs) => secs,
            None => DEFAULT_RELOAD_ACK_TIMEOUT_SECS,
        };
        // The cap never undercuts an explicitly configured window.
        let max_secs = env_secs("VECTOR_RELOAD_ACK_MAX_SECS")
            .unwrap_or(DEFAULT_RELOAD_ACK_MAX_SECS)
            .max(timeout_secs);
        let max_wait = std::time::Duration::from_secs(max_secs);

        let url = std::env::var("VECTOR_METRICS_URL")
            .unwrap_or_else(|_| DEFAULT_VECTOR_METRICS_URL.to_string());

        let base = std::time::Duration::from_secs(timeout_secs);
        let unreadable_grace = std::time::Duration::from_secs(
            env_secs("VECTOR_RELOAD_ACK_UNREADABLE_SECS")
                .filter(|secs| *secs > 0)
                .unwrap_or(DEFAULT_RELOAD_ACK_UNREADABLE_SECS),
        );
        Some(Self {
            url,
            client: metrics_client()?.clone(),
            base,
            unreadable_grace,
            timeout: RELOAD_DURATIONS.window_for(
                std::time::Duration::from_secs(timeout_secs),
                max_wait,
                loaded_bytes,
            ),
            max_wait,
            durations: &RELOAD_DURATIONS,
            loaded_bytes,
            expect_outcome: false,
            poll_interval: std::time::Duration::from_secs(1),
        })
    }

    /// NAN-5298 follow-up: the reload signal was delivered, so Vector WILL
    /// either apply the change or refuse it; the only open question is when.
    /// Silence then means "still compiling", not "never asked", so the wait
    /// runs to the ceiling (`VECTOR_RELOAD_ACK_MAX_SECS`) instead of the quiet
    /// window. A refusal seen in the wait shrinks it back to one quiet window,
    /// so a rejected config still rolls back promptly (a half-written tree can
    /// be refused before the complete one is applied).
    ///
    /// Circuit breaker: after a delivered wait ran to the ceiling with no
    /// outcome, this is ignored (quiet window) until Vector reports any
    /// reload outcome again ([`ReloadDurations::outcome_wait_tripped`]).
    pub(super) fn expect_outcome(&mut self) {
        if self.durations.outcome_wait_tripped() {
            tracing::warn!(
                "reload signal delivered, but the last delivered wait got no outcome from Vector; \
                 waiting only the quiet window"
            );
            return;
        }
        self.expect_outcome = true;
    }

    /// Arm the outcome wait only for a FORWARD reload whose signal was
    /// confirmed delivered (NAN-5298 review).
    pub(super) fn arm_for_delivery(&mut self, delivered: bool, mode: ReloadMode) {
        if delivered && mode == ReloadMode::Forward {
            self.expect_outcome();
        }
    }

    /// NAN-5298 follow-up (review): the probe for a ROLLBACK's reload. It waits
    /// only the configured base window and never for an outcome: the deploy
    /// already spent its budget on the forward reload, and a wedged Vector must
    /// not hold the deploy lock for a second ceiling.
    pub(super) fn for_rollback() -> Option<Self> {
        let mut probe = Self::from_env()?;
        probe.timeout = probe.base;
        probe.max_wait = probe.base;
        Some(probe)
    }

    /// Re-size the quiet window for the tree at `config_dir` as it is NOW
    /// (after every file of the change was written).
    pub(super) fn resize_for(&mut self, config_dir: &Path) {
        self.loaded_bytes = loaded_config_bytes(config_dir);
        self.timeout = self.durations.window_for(self.base, self.max_wait, self.loaded_bytes);
    }

    fn wait_status(&self, limit: std::time::Duration) -> ReloadWaitSlot {
        ReloadWaitSlot::set(ReloadWaitStatus {
            started: std::time::Instant::now(),
            awaiting_outcome: self.expect_outcome,
            limit,
            loaded_bytes: self.loaded_bytes,
        })
    }

    /// Marker mode without a counter baseline (the pre-reload scrape failed):
    /// a marker that goes live is still proof of acceptance. The first
    /// readable scrape becomes the baseline for the rest of the wait.
    pub(super) async fn await_marker_unbaselined(&self, component_id: &str) -> ReloadAck {
        let started = tokio::time::Instant::now();
        // The quiet window only (a rollback's is the base window), so a dead
        // Vector releases the deploy lock inside the entrypoint's flock wait.
        let deadline = started + self.timeout;
        loop {
            if let Some(body) = self.read_body().await {
                if marker_is_live(&body, component_id) {
                    return ReloadAck::Accepted;
                }
                return self.await_marker(parse_reload_counters(&body), component_id).await;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return ReloadAck::Unverifiable;
            }
            tokio::time::sleep(remaining.min(self.poll_interval)).await;
        }
    }

    /// Read the counters once. `None` means the endpoint is unreadable, which is
    /// "no evidence", never "no reload".
    pub(super) async fn read(&self) -> Option<ReloadCounters> {
        self.read_body().await.map(|body| parse_reload_counters(&body))
    }

    /// The raw exposition, or `None` when unreadable.
    pub(super) async fn read_body(&self) -> Option<String> {
        match self.client.get(&self.url).send().await {
            Ok(response) if response.status().is_success() => match response.text().await {
                Ok(body) => Some(body),
                Err(e) => {
                    tracing::debug!(url = %self.url, "Vector metrics body unreadable: {e}");
                    None
                }
            },
            Ok(response) => {
                tracing::debug!(url = %self.url, status = %response.status(), "Vector metrics endpoint returned an error status");
                None
            }
            Err(e) => {
                tracing::debug!(url = %self.url, "Vector metrics endpoint unreachable: {e}");
                None
            }
        }
    }

    /// Poll until one of the counters passes the pre-reload snapshot.
    pub(super) async fn await_ack(&self, before: ReloadCounters) -> ReloadAck {
        let started = tokio::time::Instant::now();
        let ceiling = started + self.max_wait.max(self.timeout);
        let mut deadline = if self.expect_outcome {
            ceiling
        } else {
            (started + self.timeout).min(ceiling)
        };
        let _status = self.wait_status(deadline - started);
        let mut saw_rejection = false;
        let mut rejections = RejectionWatch::new(before);
        let mut unreadable_since: Option<tokio::time::Instant> = None;

        loop {
            if let Some(body) = self.read_body().await {
                unreadable_since = None;
                let now = parse_reload_counters(&body);
                // A success anywhere in the window outranks a failure seen
                // earlier in it. One deploy writes many files, and a
                // `--watch-config` Vector can fire on a half-written tree and
                // reject it before firing again on the complete one. Whatever
                // Vector did LAST is what it is running now, so bailing at the
                // first rejection would roll back a config it went on to
                // accept.
                if rejections.observe(&body) && !saw_rejection {
                    saw_rejection = true;
                    // Vector answered: one BASE window for a reload already in
                    // flight, however large the tree's estimate.
                    deadline = deadline.min(tokio::time::Instant::now() + self.base);
                }
                // NAN-4936: a reload counter that came back LOWER than the
                // snapshot is only presumed to be a restarted series when
                // nothing in the window says Vector refused the config. With a
                // rejection on record, a lower number is not evidence of an
                // acceptance, and treating it as one reported a parser publish
                // live while every reload was failing (the NAN-4920 run). A
                // genuine increment still wins over an earlier rejection.
                if now.reloads > before.reloads
                    || (!saw_rejection && counter_advanced(before.reloads, now.reloads))
                {
                    self.durations.record_reload(started.elapsed(), self.loaded_bytes);
                    self.durations.set_outcome_wait_tripped(false);
                    return ReloadAck::Accepted;
                }
            } else if unreadable_since
                .get_or_insert_with(tokio::time::Instant::now)
                .elapsed()
                >= self.unreadable_grace
            {
                tracing::warn!(
                    unreadable_secs = self.unreadable_grace.as_secs(),
                    "Vector's metrics endpoint stopped answering during the reload wait; treating \
                     the reload as not acknowledged"
                );
                break;
            }

            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            tokio::time::sleep(remaining.min(self.poll_interval)).await;
        }

        if saw_rejection {
            self.durations.set_outcome_wait_tripped(false);
            ReloadAck::Rejected
        } else {
            if self.expect_outcome && unreadable_since.is_none() && tokio::time::Instant::now() >= ceiling {
                self.durations.set_outcome_wait_tripped(true);
            }
            ReloadAck::NotAcknowledged
        }
    }

    /// Correlated acknowledgement (NAN-4936): wait for the named marker
    /// component to be running. A configuration failure seen in the window, with
    /// the marker never appearing, is a rejection of this change.
    ///
    /// NAN-5298: the window is a QUIET window, not a fixed one. Vector runs
    /// reloads one after another, so ours can be queued behind others (the
    /// watcher's reload of the promoted files, a duplicate SIGHUP, an earlier
    /// deploy's rollback), each O(deployed parsers). Every reload Vector
    /// completes without our marker is proof it is alive and working through
    /// that queue, so it restarts the window, up to `max_wait` in total. Giving
    /// up while Vector was still applying the queue rolled back configs it went
    /// on to accept, and the rollback's own reload then queued in front of the
    /// next deploy, which timed out in turn.
    pub(super) async fn await_marker(&self, before: ReloadCounters, component_id: &str) -> ReloadAck {
        let started = tokio::time::Instant::now();
        let ceiling = started + self.max_wait.max(self.timeout);
        let mut deadline = if self.expect_outcome {
            ceiling
        } else {
            (started + self.timeout).min(ceiling)
        };
        let _status = self.wait_status(deadline - started);
        let mut last_reloads = before.reloads;
        // When the last reload that was NOT ours completed: what follows it is
        // our own reload, the duration the quiet window has to cover.
        let mut last_progress = started;
        let mut saw_rejection = false;
        let mut saw_progress = false;
        let mut rejections = RejectionWatch::new(before);
        let mut readable = false;
        let mut unreadable_since: Option<tokio::time::Instant> = None;
        loop {
            if let Some(body) = self.read_body().await {
                readable = true;
                unreadable_since = None;
                if marker_is_live(&body, component_id) {
                    // Record OUR reload's duration, not the whole wait: time
                    // spent queued behind other reloads is already covered by
                    // the progress extensions, and counting it would inflate
                    // the next quiet window (a 145 s queued wait would make a
                    // rejecting or dead Vector take 290 s to roll back).
                    self.durations.record_reload(last_progress.elapsed(), self.loaded_bytes);
                    self.durations.set_outcome_wait_tripped(false);
                    if started.elapsed() > self.timeout {
                        tracing::info!(
                            waited_secs = started.elapsed().as_secs(),
                            window_secs = self.timeout.as_secs(),
                            awaiting_outcome = self.expect_outcome,
                            "Vector applied the change after its quiet window"
                        );
                    }
                    return ReloadAck::Accepted;
                }
                let now = parse_reload_counters(&body);
                if rejections.observe(&body) && !saw_rejection {
                    saw_rejection = true;
                    // A delivered signal's open-ended wait ends here: Vector
                    // answered, so only a reload already in flight (the
                    // complete tree after a half-written one) gets one BASE
                    // window, however large the tree's estimate.
                    deadline = deadline.min(tokio::time::Instant::now() + self.base);
                }
                if counter_advanced(last_reloads, now.reloads) {
                    // A reload finished, but not one containing our change:
                    // Vector is making progress. Give ours a fresh window.
                    // (Also after a rejection: the watcher can reject a
                    // half-written tree and then load the complete one; the
                    // verdict at the deadline is still Rejected if the marker
                    // never runs.)
                    saw_progress = true;
                    last_progress = tokio::time::Instant::now();
                    deadline = if self.expect_outcome && !saw_rejection {
                        ceiling
                    } else if saw_rejection {
                        (last_progress + self.base).min(ceiling)
                    } else {
                        (last_progress + self.timeout).min(ceiling)
                    };
                }
                last_reloads = now.reloads;
            } else if unreadable_since
                .get_or_insert_with(tokio::time::Instant::now)
                .elapsed()
                >= self.unreadable_grace
            {
                // The baseline was read just before the reload: continuous
                // silence this long is a dead or restarted Vector.
                tracing::warn!(
                    unreadable_secs = self.unreadable_grace.as_secs(),
                    "Vector's metrics endpoint stopped answering during the reload wait; treating \
                     the reload as not acknowledged"
                );
                return if saw_rejection {
                    ReloadAck::Rejected
                } else {
                    ReloadAck::NotAcknowledged
                };
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            tokio::time::sleep(remaining.min(self.poll_interval)).await;
        }
        if saw_rejection || saw_progress {
            // Vector reported an outcome of SOME reload: it is not wedged.
            self.durations.set_outcome_wait_tripped(false);
        } else if self.expect_outcome && readable && unreadable_since.is_none() {
            // Delivered, answering, and silent to the ceiling: a wedge.
            self.durations.set_outcome_wait_tripped(true);
        }
        match (saw_rejection, readable) {
            (true, _) => ReloadAck::Rejected,
            (false, true) => ReloadAck::NotAcknowledged,
            (false, false) => ReloadAck::Unverifiable,
        }
    }
}

/// Turn "what we managed to send" plus "what Vector said" into a verdict.
///
/// NAN-2305: the rule this encodes is that success has to be *evidenced*. The
/// old code returned `Ok(())` from the bottom of `reload_vector` on the theory
/// that `--watch-config` would cover an undelivered signal. That theory is
/// untestable at the point it is made, and when it was wrong the caller had no
/// way to find out — which made the rollback branch in log-source deploy
/// unreachable in practice.
///
/// `delivered` names the mechanism that accepted the reload signal, or `None`
/// when no explicit method worked (the normal case for the open-edition compose
/// topology, where the api image has no docker CLI and Vector reloads from its
/// own config watcher).
pub(super) fn reload_outcome(
    delivered: Option<&str>,
    ack: ReloadAck,
) -> Result<(), VectorConfigError> {
    match ack {
        ReloadAck::Accepted => {
            tracing::info!(
                delivery = delivered.unwrap_or("config watcher"),
                "Vector acknowledged the config reload"
            );
            Ok(())
        }
        ReloadAck::Rejected => Err(VectorConfigError::ReloadFailed(
            "Vector refused the new configuration (its configuration_failed error counter moved). \
             It is still running the PREVIOUS topology, so anything this deploy added is receiving \
             no events. Check `docker logs` / the vector pod for the rejected component."
                .to_string(),
        )),
        ReloadAck::NotAcknowledged => Err(VectorConfigError::ReloadFailed(format!(
            "Vector never acknowledged the config reload: neither its reload-success nor its \
             config-failure counter moved within the acknowledgement window. The reload signal \
             did not reach it (delivery: {}), or its config watcher is not watching the directory \
             this config was written to. If Vector is only slow to reload, raise \
             VECTOR_RELOAD_ACK_TIMEOUT_SECS (quiet window, default {}s) or \
             VECTOR_RELOAD_ACK_MAX_SECS (ceiling, default {}s).",
            delivered.unwrap_or("none — relied on Vector's config watcher"),
            DEFAULT_RELOAD_ACK_TIMEOUT_SECS,
            DEFAULT_RELOAD_ACK_MAX_SECS,
        ))),
        ReloadAck::Unverifiable => match delivered {
            // A delivered SIGHUP is real evidence that a reload was requested;
            // we just cannot see the outcome. Downgrading this to an error would
            // roll back working deploys on every host that cannot reach the
            // metrics port, so it stays a success — a loud one.
            Some(method) => {
                tracing::warn!(
                    delivery = method,
                    "Reload signalled but NOT verified — Vector's metrics endpoint was unreadable, \
                     so a rejected config would look exactly like this. Set VECTOR_METRICS_URL to \
                     Vector's internal-metrics exporter to close this gap."
                );
                Ok(())
            }
            // Nothing sent, nothing observed. This is the case that used to
            // return Ok(()) and manufacture a successful deployment out of
            // an assumption.
            None => Err(VectorConfigError::ReloadFailed(
                "No reload was delivered to Vector and its metrics endpoint could not be read, so \
                 there is no evidence the new configuration was ever loaded. Refusing to report \
                 this deploy as live. Check that Vector is running and that VECTOR_METRICS_URL / \
                 VECTOR_CONTAINER_NAME point at it."
                    .to_string(),
            )),
        },
        ReloadAck::VerificationDisabled => {
            tracing::warn!(
                delivery = delivered.unwrap_or("none — relied on Vector's config watcher"),
                "Reload acceptance checking is disabled (VECTOR_RELOAD_ACK_TIMEOUT_SECS=0) — this \
                 deploy is reported successful without any evidence Vector loaded it (NAN-2305)"
            );
            Ok(())
        }
    }
}

/// What Vector did with a config change made by a caller that writes straight
/// into the watched tree (source-configuration deploys).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActivationOutcome {
    /// Vector applied a topology containing the change.
    Accepted,
    /// Vector refused the config and is still running the previous topology.
    Rejected,
    /// No evidence either way (metrics unreadable, nothing acknowledged in the
    /// window, or checking switched off). The string says which.
    Unconfirmed(String),
    /// NAN-5267: Kubernetes (`NANO_VECTOR_LOCAL_RELOAD=off`). The change was
    /// published as a Vector config generation that the Vector pods' consumers
    /// pull and install; there is no local Vector to verify against. Reported
    /// as a success with "verification disabled", like a parser deploy's
    /// `ReloadAck::VerificationDisabled`.
    Published(String),
}

/// NAN-4936: the reload-acknowledgement protocol for callers that write into the
/// live tree (source-configuration deploys, undeploys and quarantines).
///
/// Two modes:
///
/// * **Correlated marker** (codex P1): when Vector reads the same tree the api
///   writes (the shared-volume topology, signalled by `VECTOR_VALIDATION_DIR`),
///   [`Self::outcome`] writes a uniquely named marker component
///   (`nano_activation_<id>`, a 1/s `demo_logs` source into a blackhole) next to
///   the change. The marker can only be running if Vector loaded a tree that
///   contains this change, so "marker running" proves THIS change is live, and
///   an unrelated concurrent reload can never satisfy it. Rejection is the
///   `configuration_failed` counter moving while the marker never appears.
/// * **Global counters** (legacy, e.g. Kubernetes where the api's tree is not
///   what Vector reads): any reload-success increment counts. Callers serialize
///   the whole baseline/write/signal/ack window under the shared deploy lock so
///   at least nano's own writers cannot interleave.
///
/// Take the baseline with [`Self::begin`] BEFORE the first write, then ask
/// [`Self::outcome`] after the last one, without releasing the deploy lock in
/// between.
pub struct ReloadWatch {
    probe: Option<ReloadAckProbe>,
    before: Option<ReloadCounters>,
    marker: Option<ActivationMarker>,
    /// Re-measured at [`Self::outcome`]: the change is written AFTER `begin`.
    config_dir: std::path::PathBuf,
    /// NAN-5611: the tree's fingerprint at `begin`, before the change.
    tree_before: Option<String>,
}

/// The per-change marker of [`ReloadWatch`]'s correlated mode.
#[derive(Debug, Clone)]
pub(super) struct ActivationMarker {
    pub(super) id: String,
    pub(super) path: std::path::PathBuf,
    /// NAN-5611: [`super::tree_write::tree_fingerprint`] of the tree this
    /// marker was written with (filled in just before it is written).
    pub(super) tree: Option<String>,
}

/// NAN-5611: the line of the marker that records its tree's fingerprint.
const MARKER_TREE_PREFIX: &str = "# nano-tree: ";

/// File (in `sources/configs`) that holds the current activation marker. One
/// file, rewritten per change, so markers never accumulate.
pub(super) const ACTIVATION_MARKER_FILE: &str = "_nano_activation.toml";

impl ActivationMarker {
    pub(super) fn component_id(&self) -> String {
        format!("nano_activation_{}", self.id)
    }

    /// NAN-5611: line 1 is the env-escape mark (the marker holds no `$`), so
    /// the Vector entrypoint's start-up migration never rewrites it.
    pub(super) fn toml(&self) -> String {
        let id = self.component_id();
        let header = nanosiem_core::vector_env::ENV_ESCAPED_HEADER;
        let tree = self
            .tree
            .as_deref()
            .map(|tree| format!("{MARKER_TREE_PREFIX}{tree}\n"))
            .unwrap_or_default();
        format!(
            "{header}\n\
             # NAN-4936 activation marker: proves which change Vector has loaded.\n\
             # Rewritten by nano-api on every source deploy; DO NOT EDIT.\n\
             {tree}\
             [sources.{id}]\n\
             type = \"demo_logs\"\n\
             format = \"shuffle\"\n\
             lines = [\"nano activation marker\"]\n\
             interval = 1.0\n\n\
             [sinks.{id}_sink]\n\
             type = \"blackhole\"\n\
             inputs = [\"{id}\"]\n\
             print_interval_secs = 0\n"
        )
    }
}

/// NAN-5611: the component id and recorded tree fingerprint of a marker file.
pub(super) fn parse_marker(text: &str) -> Option<(String, Option<String>)> {
    let component = text.lines().find_map(|line| {
        line.trim()
            .strip_prefix("[sources.")
            .and_then(|rest| rest.strip_suffix(']'))
            .filter(|id| id.starts_with("nano_activation_"))
            .map(str::to_string)
    })?;
    let tree = text
        .lines()
        .find_map(|line| line.strip_prefix(MARKER_TREE_PREFIX))
        .map(|tree| tree.trim().to_string())
        .filter(|tree| !tree.is_empty());
    Some((component, tree))
}

/// NAN-5611: may a render skip the reload? Only on evidence that Vector
/// already runs exactly this tree and the render changed nothing:
/// * the tree's fingerprint now equals `before` (taken before the render
///   wrote anything): no file was written or removed, so `--watch-config`
///   saw nothing either;
/// * the marker on disk recorded that same fingerprint when it was written
///   (after its tree); and
/// * that marker's component is running in Vector (its own metrics).
///
/// Anything else (no baseline, no marker mode, a marker from before
/// NAN-5611, a changed tree, metrics unreadable) is `false`, and the caller
/// reloads as before.
pub(super) async fn vector_runs_unchanged_tree(config_dir: &std::path::Path, before: Option<&str>) -> bool {
    if before.is_none() || !activation_marker_enabled() {
        return false;
    }
    let Some(probe) = ReloadAckProbe::from_env_for(config_dir) else {
        return false;
    };
    vector_runs_unchanged_tree_with(config_dir, before, &probe).await
}

pub(super) async fn vector_runs_unchanged_tree_with(
    config_dir: &std::path::Path,
    before: Option<&str>,
    probe: &ReloadAckProbe,
) -> bool {
    let Some(before) = before else {
        return false;
    };
    let path = config_dir.join("sources").join("configs").join(ACTIVATION_MARKER_FILE);
    let Ok(text) = tokio::fs::read_to_string(&path).await else {
        return false;
    };
    let Some((component, Some(recorded))) = parse_marker(&text) else {
        return false;
    };
    if recorded != before {
        return false;
    }
    if super::tree_write::tree_fingerprint(config_dir).await.as_deref() != Some(before) {
        return false;
    }
    probe.read_body().await.is_some_and(|body| marker_is_live(&body, &component))
}

/// NAN-5611 review: a write to the tree that sends no reload with a new
/// marker (a restore after a failed deploy) can leave Vector on a tree the
/// marker never recorded (a watching Vector loaded the partial write and
/// missed the restore). Drop the marker's fingerprint, so the next render
/// reloads instead of trusting it. Best effort.
pub(super) async fn forget_marker_tree(config_dir: &std::path::Path) {
    let path = config_dir.join("sources").join("configs").join(ACTIVATION_MARKER_FILE);
    let Ok(text) = tokio::fs::read_to_string(&path).await else {
        return;
    };
    if !text.lines().any(|line| line.starts_with(MARKER_TREE_PREFIX)) {
        return;
    }
    let kept: String = text
        .split_inclusive('\n')
        .filter(|line| !line.starts_with(MARKER_TREE_PREFIX))
        .collect();
    if let Err(error) = super::tree_write::replace_atomically(&path, kept.as_bytes()).await {
        tracing::warn!(%error, path = %path.display(), "could not invalidate the activation marker's tree record; the next unchanged render may skip its reload");
    }
}

/// Is the correlated marker mode on? Only where Vector reads the tree the api
/// writes; `VECTOR_ACTIVATION_MARKER=off` disables it.
fn activation_marker_enabled() -> bool {
    if matches!(
        std::env::var("VECTOR_ACTIVATION_MARKER").as_deref(),
        Ok("off") | Ok("false") | Ok("0")
    ) {
        return false;
    }
    std::env::var("VECTOR_VALIDATION_DIR").is_ok_and(|v| !v.trim().is_empty())
}

/// Is the marker component running, by Vector's own metrics? Its source series
/// (`component_sent_events_total{component_id="nano_activation_<id>"}`) only
/// exists once a topology containing it was built.
pub(super) fn marker_is_live(body: &str, component_id: &str) -> bool {
    let needle = format!("component_id=\"{component_id}\"");
    body.lines().map(str::trim).filter(|l| !l.starts_with('#')).any(|line| {
        let mut fields = line.split_whitespace();
        let (Some(series), Some(value)) = (fields.next(), fields.next()) else {
            return false;
        };
        let name = series.split('{').next().unwrap_or(series);
        name.ends_with("component_sent_events_total")
            && series.contains(&needle)
            && value.parse::<f64>().is_ok_and(|v| v > 0.0)
    })
}

impl ReloadWatch {
    /// `config_dir` is the api's VECTOR_CONFIG_DIR (the marker goes in its
    /// `sources/configs`).
    pub async fn begin(config_dir: &std::path::Path) -> Self {
        let probe = ReloadAckProbe::from_env_for(config_dir);
        let before = match probe.as_ref() {
            Some(probe) => probe.read().await,
            None => None,
        };
        let tree_before = super::tree_write::tree_fingerprint(config_dir).await;
        let marker = activation_marker_enabled().then(|| ActivationMarker {
            id: uuid::Uuid::new_v4().simple().to_string(),
            path: config_dir
                .join("sources")
                .join("configs")
                .join(ACTIVATION_MARKER_FILE),
            tree: None,
        });
        Self {
            probe,
            before,
            marker,
            config_dir: config_dir.to_path_buf(),
            tree_before,
        }
    }

    pub async fn outcome(self) -> ActivationOutcome {
        // NAN-5133: role split. No Vector reads this tree; the ingest hosts'
        // consumers install the published generation and report on it.
        if let Some(publisher) = super::remote_delivery::active_publisher() {
            let result = super::remote_delivery::deliver(publisher.as_ref()).await;
            return match super::remote_delivery::grade_delivery(&result) {
                super::remote_delivery::Graded::Live => ActivationOutcome::Accepted,
                super::remote_delivery::Graded::Rejected(_) => ActivationOutcome::Rejected,
                super::remote_delivery::Graded::Unconfirmed(message) => {
                    ActivationOutcome::Unconfirmed(message)
                }
            };
        }
        // NAN-5267: Kubernetes. Nothing local to signal; the change is
        // published and the Vector pods' consumers apply it asynchronously.
        if local_reload_disabled() {
            return ActivationOutcome::Published(format!("verification disabled: {PULL_DELIVERY_NOTE}"));
        }
        // NAN-5611: nothing changed since the tree Vector is running (a
        // redeploy of the same config): no marker rewrite, no reload signal.
        if vector_runs_unchanged_tree(&self.config_dir, self.tree_before.as_deref()).await {
            tracing::info!("Vector already runs this config (unchanged); no reload signal");
            return ActivationOutcome::Accepted;
        }
        let mut marker = self.marker;
        if let Some(marker) = marker.as_mut() {
            marker.tree = super::tree_write::tree_fingerprint(&self.config_dir).await;
            if let Err(error) = write_marker(marker).await {
                return ActivationOutcome::Unconfirmed(format!(
                    "could not write the activation marker: {error}"
                ));
            }
        }
        // Let the filesystem settle (Docker volume mounts), then signal Vector
        // explicitly; the watcher alone is not reliable on every mount.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let delivery = deliver_reload_signal().await;
        let mut probe = self.probe;
        if let Some(probe) = probe.as_mut() {
            // Sized for the tree as written now, not as it was at `begin`.
            probe.resize_for(&self.config_dir);
            probe.arm_for_delivery(delivery.is_ok(), ReloadMode::Forward);
        }
        let ack = match (probe.as_ref(), self.before, marker.as_ref()) {
            (Some(probe), Some(before), Some(marker)) => {
                probe.await_marker(before, &marker.component_id()).await
            }
            // No baseline (a transient scrape failure at `begin`): the marker
            // going live is still proof.
            (Some(probe), None, Some(marker)) => {
                probe.await_marker_unbaselined(&marker.component_id()).await
            }
            (Some(probe), Some(before), None) => probe.await_ack(before).await,
            (Some(_), None, None) => ReloadAck::Unverifiable,
            (None, _, _) => ReloadAck::VerificationDisabled,
        };
        match ack {
            ReloadAck::Accepted => ActivationOutcome::Accepted,
            ReloadAck::Rejected => ActivationOutcome::Rejected,
            ReloadAck::NotAcknowledged => ActivationOutcome::Unconfirmed(match &delivery {
                Ok(_) => "Vector did not load the change within the acknowledgement window".to_string(),
                Err(reason) => format!(
                    "Vector did not load the change within the acknowledgement window; {reason}"
                ),
            }),
            ReloadAck::Unverifiable => ActivationOutcome::Unconfirmed(format!(
                "Vector's metrics endpoint (VECTOR_METRICS_URL) was unreadable (reload signal: {})",
                match &delivery {
                    Ok(method) => (*method).to_string(),
                    Err(reason) => reason.clone(),
                }
            )),
            ReloadAck::VerificationDisabled => ActivationOutcome::Unconfirmed(
                "reload acknowledgement is disabled (VECTOR_RELOAD_ACK_TIMEOUT_SECS=0)".to_string(),
            ),
        }
    }
}

/// Atomically replace the marker file (dotfile temp + rename: Vector's loader
/// skips dotfiles, so it never reads a half-written marker).
async fn write_marker(marker: &ActivationMarker) -> std::io::Result<()> {
    let dir = marker
        .path
        .parent()
        .ok_or_else(|| std::io::Error::other("marker path has no parent"))?;
    tokio::fs::create_dir_all(dir).await?;
    let tmp = dir.join(format!(".{ACTIVATION_MARKER_FILE}.tmp-{}", marker.id));
    tokio::fs::write(&tmp, marker.toml()).await?;
    tokio::fs::rename(&tmp, &marker.path).await
}

/// The Vector container a reload signal may target: `VECTOR_CONTAINER_NAME`, or
/// the historical default. A single named container, never a name pattern.
fn vector_container_name() -> String {
    std::env::var("VECTOR_CONTAINER_NAME")
        .ok()
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| "nanosiem-vector".to_string())
}

/// argv for signalling the Vector container: `docker kill --signal HUP <name>`.
///
/// NAN-4936: this used to be `docker exec <name> pkill -HUP vector` with a
/// host-wide `pkill -HUP vector` fallback. `pkill` matches by NAME, so the
/// fallback SIGHUP-killed any process whose name contained "vector" (it took
/// down an unrelated test binary named `*ingest_tokens*vector*`), and inside
/// the container it also hit the isolation responder's `vector validate`.
/// `docker kill` signals exactly the container's PID 1, which is the Vector
/// process (`exec /usr/bin/vector` in every shipped topology), and fails
/// loudly when that container does not exist or is not running.
pub(super) fn reload_signal_argv(container: &str) -> Vec<String> {
    vec![
        "kill".to_string(),
        "--signal".to_string(),
        "HUP".to_string(),
        container.to_string(),
    ]
}

/// Send Vector a reload signal: only to the configured container, never by
/// process-name pattern. `Ok(method)` when the container accepted it,
/// `Err(reason)` otherwise; the reason is surfaced in the reload outcome
/// (Vector may still reload from its `--watch-config` watcher, which the
/// acknowledgement check confirms or denies, but a deploy that is not
/// acknowledged says why no signal was sent).
/// NAN-5267: `NANO_VECTOR_LOCAL_RELOAD=off` (set by the Helm chart). No Vector
/// shares this process's config tree: Vector pods pull every change as a
/// published config generation through their consumer sidecar, so there is
/// nothing to signal. Without it, every deploy on Kubernetes tried `docker
/// kill` and the validation-volume responder and logged "Failed to deploy
/// Vector pipeline configs ... docker unavailable" while ingest worked.
pub(super) const LOCAL_RELOAD_ENV: &str = "NANO_VECTOR_LOCAL_RELOAD";

pub(super) fn local_reload_disabled() -> bool {
    local_reload_disabled_from(std::env::var(LOCAL_RELOAD_ENV).ok().as_deref())
}

pub(super) fn local_reload_disabled_from(value: Option<&str>) -> bool {
    value.is_some_and(|v| v.trim().eq_ignore_ascii_case("off"))
}

/// What a deploy reports when Vector pulls published generations.
pub(super) const PULL_DELIVERY_NOTE: &str =
    "published as a Vector config generation; each Vector pod's config consumer installs it";

async fn deliver_reload_signal() -> Result<&'static str, String> {
    // NAN-5387: open-core Compose ships no docker CLI in the api image, so
    // trying `docker kill` first logged "could not signal the Vector container
    // (docker unavailable)" on every deploy before the responder delivered the
    // reload. When the responder is alive (fresh heartbeat on the shared
    // validation volume) it is the configured path: use it first.
    if let Some(root) = validation_dir() {
        if responder_heartbeat_fresh(&root, std::time::SystemTime::now()).await {
            match request_reload_in(&root, RESPONDER_RELOAD_TIMEOUT).await {
                Ok(method) => return Ok(method),
                Err(responder) => {
                    return deliver_via_docker()
                        .await
                        .map_err(|docker| format!("{responder}; {docker}"));
                }
            }
        }
    }
    let docker = deliver_via_docker().await;
    if docker.is_ok() {
        return docker;
    }
    // NAN-4936: the open-compose api image has no docker CLI. The Vector
    // container's responder (config/vector/.nano/vector-entrypoint.sh) carries
    // reload requests over the shared validation volume and SIGHUPs PID 1 after
    // checking it is the Vector binary.
    match request_reload_via_responder().await {
        Ok(method) => Ok(method),
        Err(responder) => Err(match docker {
            Err(docker) => format!("{docker}; {responder}"),
            Ok(_) => responder,
        }),
    }
}

/// How long to wait for the responder to act on a reload request (it polls
/// every second).
const RESPONDER_RELOAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// NAN-5564: does a local Vector answer its metrics? `true` whenever that
/// cannot be told (Kubernetes, role split, checking switched off), so callers
/// keep their normal reload path there.
async fn local_vector_running() -> bool {
    if local_reload_disabled() || super::remote_delivery::active_publisher().is_some() {
        return true;
    }
    match ReloadAckProbe::from_env() {
        Some(probe) => probe.read_body().await.is_some(),
        None => true,
    }
}

/// The shared validation volume (`VECTOR_VALIDATION_DIR`), when configured.
fn validation_dir() -> Option<std::path::PathBuf> {
    std::env::var("VECTOR_VALIDATION_DIR")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(std::path::PathBuf::from)
}

/// The responder rewrites `<validation dir>/.responder` (epoch seconds) about
/// every 30 s; a validation it runs can delay that by up to 90 s.
pub(super) const RESPONDER_HEARTBEAT_MAX_AGE: std::time::Duration =
    std::time::Duration::from_secs(150);

/// NAN-5387: is the Vector container's responder alive? Reads the heartbeat
/// it writes (config/vector/.nano/vector-entrypoint.sh).
pub(super) async fn responder_heartbeat_fresh(
    root: &std::path::Path,
    now: std::time::SystemTime,
) -> bool {
    let Ok(text) = tokio::fs::read_to_string(root.join(".responder")).await else {
        return false;
    };
    let Ok(beat) = text.trim().parse::<u64>() else {
        return false;
    };
    let Ok(now) = now.duration_since(std::time::UNIX_EPOCH) else {
        return false;
    };
    // A heartbeat slightly in the future (clock granularity) counts as fresh.
    now.as_secs().saturating_sub(beat) <= RESPONDER_HEARTBEAT_MAX_AGE.as_secs()
}

/// Ask the Vector container's responder to SIGHUP Vector. `Err` when no
/// validation volume is configured or nothing answered.
pub(super) async fn request_reload_via_responder() -> Result<&'static str, String> {
    let Some(root) = validation_dir() else {
        return Err("no validation volume (VECTOR_VALIDATION_DIR) to carry a reload request".to_string());
    };
    request_reload_in(&root, RESPONDER_RELOAD_TIMEOUT).await
}

pub(crate) async fn request_reload_in(
    root: &std::path::Path,
    timeout: std::time::Duration,
) -> Result<&'static str, String> {
    let dir = root.join("reload");
    let id = uuid::Uuid::new_v4().simple().to_string();
    let io = |e: std::io::Error| format!("could not write a reload request to {}: {e}", dir.display());
    tokio::fs::create_dir_all(&dir).await.map_err(io)?;
    let tmp = dir.join(format!(".{id}.tmp"));
    tokio::fs::write(&tmp, b"HUP\n").await.map_err(io)?;
    tokio::fs::rename(&tmp, dir.join(format!("{id}.request")))
        .await
        .map_err(io)?;
    let deadline = tokio::time::Instant::now() + timeout;
    let outcome = loop {
        if tokio::fs::try_exists(dir.join(format!("{id}.done"))).await.unwrap_or(false) {
            break Ok("validation-volume reload request");
        }
        if tokio::fs::try_exists(dir.join(format!("{id}.refused"))).await.unwrap_or(false) {
            break Err("the Vector container refused the reload request (PID 1 is not the Vector binary)".to_string());
        }
        if tokio::time::Instant::now() >= deadline {
            break Err("no responder answered the reload request".to_string());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    };
    for suffix in ["request", "done", "refused"] {
        let _ = tokio::fs::remove_file(dir.join(format!("{id}.{suffix}"))).await;
    }
    if let Err(reason) = &outcome {
        tracing::warn!(%reason, "reload request via the validation volume failed");
    } else {
        tracing::info!("Vector reloaded via the validation-volume responder");
    }
    outcome
}

async fn deliver_via_docker() -> Result<&'static str, String> {
    let container = vector_container_name();
    let mut cmd = Command::new("docker");
    cmd.args(reload_signal_argv(&container));
    match run_bounded(
        cmd,
        std::time::Duration::from_secs(15),
        "docker kill --signal HUP <vector container> (reload)",
    )
    .await
    {
        Ok(output) if output.status.success() => {
            tracing::info!(%container, "Sent SIGHUP to the Vector container");
            Ok("docker kill --signal HUP")
        }
        Ok(output) => {
            let reason = format!(
                "the Vector container '{container}' did not accept the reload signal: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
            tracing::warn!("{reason}");
            Err(reason)
        }
        Err(error) => {
            let reason = format!(
                "could not signal the Vector container '{container}' (docker unavailable: {error})"
            );
            tracing::warn!("{reason}");
            Err(reason)
        }
    }
}

/// Fold the undelivered-signal reason into a failed reload outcome, so a
/// deploy that Vector never acknowledged says that no signal reached it.
fn with_delivery_reason(
    result: Result<(), VectorConfigError>,
    delivery: &Result<&'static str, String>,
) -> Result<(), VectorConfigError> {
    match (result, delivery) {
        (Err(VectorConfigError::ReloadFailed(message)), Err(reason)) => Err(
            VectorConfigError::ReloadFailed(format!("{message} Reload signal not delivered: {reason}.")),
        ),
        (other, _) => other,
    }
}

/// Run a subprocess under a hard deadline, killing it if it overruns.
///
/// NAN-2297: every one of these runs while the deploy mutex is held — and that
/// is now a SINGLE mutex shared by parser, log-source and source-config
/// deploys. An unbounded `docker exec` against a wedged daemon would hold it
/// forever and block every deploy in the process, with no API-level timeout
/// behind it. A deadline turns "the platform stops deploying until restart"
/// into "this deploy failed".
///
/// `kill_on_drop` matters as much as the timeout: without it the child keeps
/// running after we stop waiting, and a pile of stuck `docker exec`s
/// accumulates across retries.
pub(super) async fn run_bounded(
    mut command: Command,
    deadline: std::time::Duration,
    what: &str,
) -> std::io::Result<std::process::Output> {
    command.kill_on_drop(true);
    match tokio::time::timeout(deadline, command.output()).await {
        Ok(result) => result,
        Err(_) => {
            tracing::error!(
                "{what} exceeded {}s and was killed — the deploy lock is held across this, \
                 so an unbounded wait would stall every deploy",
                deadline.as_secs(),
            );
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("{what} timed out after {}s", deadline.as_secs()),
            ))
        }
    }
}

pub(super) fn enrichment_lane_backpressure_violations(
    candidate_enrichment_toml: &str,
) -> Vec<String> {
    use std::collections::{HashMap, HashSet};

    // NAN-1572: `opentelemetry` is the Vector source `type` of the OOTB OTLP
    // ingest source (`otlp_ingest`, config/vector/03-otlp-source.toml). It's a
    // shared LOG ingest source like http/vector/hec, so an enrichment-lane sink
    // that backpressures into it would stall OTLP ingestion (NAN-1120 class).
    const INGEST_SOURCE_TYPES: &[&str] = &["http_server", "vector", "splunk_hec", "opentelemetry"];
    // Sources with their own backpressure domain.
    const DEDICATED_ENRICHMENT_SOURCES: &[&str] = &["enrichment_ingest"];

    // Mirror Vector's `${VAR:-default}` substitution (value after `:-`, else
    // empty) so a raw config reads as Vector sees it. NAN-5810: the current
    // files quote every placeholder; a bare one (an older release's) substitutes
    // to a bare number and parses too.
    // NAN-4953: one implementation of Vector's grammar, `$$` included.
    fn substitute_env(raw: &str) -> String {
        nanosiem_core::vector_env::substitute_like_vector(raw)
    }

    fn input_list(def: &toml::Value) -> Vec<String> {
        def.get("inputs")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    }

    // Strip the named-output suffix: "source_router.generic" -> "source_router".
    fn base(name: &str) -> String {
        name.split('.').next().unwrap_or(name).to_string()
    }

    struct SinkInfo {
        #[allow(dead_code)]
        ty: String,
        inputs: Vec<String>,
        blocks: bool,
        acks: bool,
    }

    let docs: [(&str, &str); 9] = [
        (
            "00-base.toml",
            include_str!("../../../../config/vector/00-base.toml"),
        ),
        (
            "01-vector-source.toml",
            include_str!("../../../../config/vector/01-vector-source.toml"),
        ),
        (
            "02-hec-source.toml",
            include_str!("../../../../config/vector/02-hec-source.toml"),
        ),
        (
            "04-enrichment-source.toml",
            include_str!("../../../../config/vector/04-enrichment-source.toml"),
        ),
        (
            "92-metrics.toml",
            include_str!("../../../../config/vector/92-metrics.toml"),
        ),
        (
            "_router.toml",
            include_str!("../../../../config/vector/sources/parsers/_router.toml"),
        ),
        (
            "_combiner.toml",
            include_str!("../../../../config/vector/sources/parsers/_combiner.toml"),
        ),
        (
            "pipeline_config_content()",
            VectorConfigManager::pipeline_config_content(),
        ),
        ("candidate _enrichment.toml", candidate_enrichment_toml),
    ];

    let mut sources: HashMap<String, String> = HashMap::new();
    let mut transforms: HashMap<String, Vec<String>> = HashMap::new();
    let mut sinks: HashMap<String, SinkInfo> = HashMap::new();

    for (label, raw) in docs {
        let doc: toml::Table = match toml::from_str(&substitute_env(raw)) {
            Ok(d) => d,
            // A candidate that doesn't even parse is caught by `vector validate`
            // downstream; here we only police backpressure on what parses.
            Err(_) => return vec![format!("{label}: TOML parse failed")],
        };
        if let Some(tbl) = doc.get("sources").and_then(|v| v.as_table()) {
            for (name, def) in tbl {
                let ty = def.get("type").and_then(|v| v.as_str()).unwrap_or_default();
                sources.insert(name.clone(), ty.to_string());
            }
        }
        if let Some(tbl) = doc.get("transforms").and_then(|v| v.as_table()) {
            for (name, def) in tbl {
                transforms.insert(name.clone(), input_list(def));
            }
        }
        if let Some(tbl) = doc.get("sinks").and_then(|v| v.as_table()) {
            for (name, def) in tbl {
                let blocks = def
                    .get("buffer")
                    .and_then(|b| b.get("when_full"))
                    .and_then(|v| v.as_str())
                    == Some("block");
                let acks = def
                    .get("acknowledgements")
                    .and_then(|a| a.get("enabled"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                sinks.insert(
                    name.clone(),
                    SinkInfo {
                        ty: def
                            .get("type")
                            .and_then(|v| v.as_str())
                            .unwrap_or_default()
                            .to_string(),
                        inputs: input_list(def),
                        blocks,
                        acks,
                    },
                );
            }
        }
    }

    // Walk a sink's inputs back to the source terminals it can reach.
    fn reach(
        inputs: &[String],
        sources: &HashMap<String, String>,
        transforms: &HashMap<String, Vec<String>>,
        ingest_types: &[&str],
        dedicated: &[&str],
    ) -> (Vec<String>, bool) {
        let mut seen: HashSet<String> = HashSet::new();
        let mut stack: Vec<String> = inputs.iter().map(|i| base(i)).collect();
        let mut shared: Vec<String> = Vec::new();
        let mut unresolved = false;
        while let Some(node) = stack.pop() {
            if !seen.insert(node.clone()) {
                continue;
            }
            if let Some(ty) = sources.get(&node) {
                if ingest_types.contains(&ty.as_str()) && !dedicated.contains(&node.as_str()) {
                    shared.push(node);
                }
            } else if let Some(ins) = transforms.get(&node) {
                for i in ins {
                    stack.push(base(i));
                }
            } else {
                unresolved = true;
            }
        }
        shared.sort();
        shared.dedup();
        (shared, unresolved)
    }

    let mut violations: Vec<String> = Vec::new();
    for (name, sink) in &sinks {
        if matches!(
            name.as_str(),
            "clickhouse_logs" | "clickhouse_parser_health" | "clickhouse_ocsf_logs"
        ) {
            continue;
        }
        if !sink.blocks && !sink.acks {
            continue;
        }
        let (shared, unresolved) = reach(
            &sink.inputs,
            &sources,
            &transforms,
            INGEST_SOURCE_TYPES,
            DEDICATED_ENRICHMENT_SOURCES,
        );
        if shared.is_empty() && !unresolved {
            continue;
        }
        let mut why = Vec::new();
        if sink.blocks {
            why.push("buffer.when_full=\"block\"");
        }
        if sink.acks {
            why.push("acknowledgements.enabled=true");
        }
        let reaches = if shared.is_empty() {
            "an unresolved upstream (treated as shared)".to_string()
        } else {
            format!("shared ingest source(s): {}", shared.join(", "))
        };
        violations.push(format!(
            "sink `{name}` sets {} but reaches {reaches}",
            why.join(" + ")
        ));
    }
    violations.sort();
    violations
}

/// NAN-1197: a ClickHouse table identifier, optionally `db.table`-qualified.
/// `target_table` is interpolated raw into the generated sink's `table = "{…}"`
/// value, so anything outside this set could break out of the TOML string.
fn is_valid_ch_table_ident(s: &str) -> bool {
    fn is_ident(part: &str) -> bool {
        let mut chars = part.chars();
        match chars.next() {
            Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
            _ => return false,
        }
        chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    }
    match s.split_once('.') {
        Some((db, table)) => is_ident(db) && is_ident(table),
        None => is_ident(s),
    }
}

/// NAN-1197: a safe enrichment-source discriminator. `enrich_source` is
/// interpolated into the router VRL comparison literal, so restrict it to a
/// token charset that cannot terminate the string or inject VRL.
fn is_safe_enrich_source(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

/// NAN-1197: assert the generated enrichment lane contains only the components
/// `generate_enrichment_lane` is supposed to emit. This is the defense-in-depth
/// backstop to the per-parser source-text checks: even if a future escaping bug
/// let a value slip through, an injected `[sinks.*]` of a non-ClickHouse type
/// (http/socket/file exfil) or a non-remap transform (exec/lua) is rejected
/// here before the config is written. Only the GENERATED path calls this — the
/// committed static fallback is trusted.
fn assert_enrichment_lane_topology(toml_str: &str) -> Result<(), String> {
    // Install-owned sink limits are Vector environment expressions, quoted for
    // Vector 0.62 (NAN-5810). Mirror Vector's interpolation before inspecting
    // the topology, so the check reads the values Vector will.
    let interpolated = nanosiem_core::vector_env::substitute_like_vector(toml_str);
    let doc: toml::Table = toml::from_str(&interpolated)
        .map_err(|e| format!("candidate TOML parse failed after environment substitution: {e}"))?;

    // The lane must not introduce sources.
    if doc.contains_key("sources") {
        return Err("enrichment lane must not declare [sources]".to_string());
    }

    if let Some(transforms) = doc.get("transforms").and_then(|v| v.as_table()) {
        for (name, def) in transforms {
            if !name.starts_with("enrichment_normalize_")
                && name != "enrichment_dead_letter_record"
            {
                return Err(format!("unexpected transform '{name}'"));
            }
            let ty = def.get("type").and_then(|v| v.as_str()).unwrap_or_default();
            if ty != "remap" {
                return Err(format!("transform '{name}' has unexpected type '{ty}'"));
            }
        }
    }

    if let Some(sinks) = doc.get("sinks").and_then(|v| v.as_table()) {
        for (name, def) in sinks {
            let ty = def.get("type").and_then(|v| v.as_str()).unwrap_or_default();
            let ok = (name.starts_with("clickhouse_") || name == "enrichment_dead_letter")
                && ty == "clickhouse";
            if !ok {
                return Err(format!("unexpected sink '{name}' (type '{ty}')"));
            }
        }
    }

    Ok(())
}

/// Threads that check parsers at once. A compile takes one core for up to
/// seconds and the API serves requests meanwhile, so this stays small.
const RENDER_WORKERS: usize = 4;

/// `f` over `items` on up to [`RENDER_WORKERS`] threads, never more than the
/// host has cores; results in the order of `items`.
fn in_order<T: Sync, R: Send + Sync>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    let workers = RENDER_WORKERS.min(cores).min(items.len());
    if workers <= 1 {
        return items.iter().map(f).collect();
    }
    let results: Vec<std::sync::OnceLock<R>> = items.iter().map(|_| Default::default()).collect();
    let next = AtomicUsize::new(0);
    // Tests pin these per thread; the render reads them.
    #[cfg(test)]
    let pinned = (
        super::fanin_slots::forced_for_test(),
        nanosiem_core::schema::active_profile_from_env().map(|p| p.id()).ok(),
    );
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                #[cfg(test)]
                super::fanin_slots::force_for_test(pinned.0);
                #[cfg(test)]
                let _schema = pinned.1.map(nanosiem_core::schema::pin_active_schema_for_test);
                while let Some(i) = Some(next.fetch_add(1, Ordering::Relaxed)).filter(|i| *i < items.len()) {
                    let _ = results[i].set(f(&items[i]));
                }
            });
        }
    });
    results
        .into_iter()
        .map(|result| result.into_inner().expect("a worker filled every index"))
        .collect()
}

impl VectorConfigManager {
    /// Remove a parser's config file from the parsers directory
    ///
    /// This is called when a parser is deleted to clean up its config file.
    /// The combiner and router configs should be regenerated separately via deploy_parsers.
    pub async fn remove_parser_config(&self, parser_name: &str) -> Result<(), VectorConfigError> {
        let filename = format!("{}.toml", Self::safe_name(parser_name));
        let filepath = self.parsers_dir.join(&filename);

        if filepath.exists() {
            fs::remove_file(&filepath).await?;
            tracing::info!("Removed parser config file: {}", filepath.display());
        } else {
            tracing::debug!(
                "Parser config file not found (already removed?): {}",
                filepath.display()
            );
        }

        Ok(())
    }

    /// Generate and write Vector config for all enabled parsers
    /// Each parser gets its own file, disabled parsers have their files removed
    /// Also generates the dynamic router config for routed parsers
    pub async fn deploy_parsers(&self, parsers: &[Parser]) -> Result<(), VectorConfigError> {
        // NAN-5012 / NAN-5033 / NAN-5057: degrade any source whose stored VRL
        // fails the allowlist check BEFORE anything is rendered, so one bad
        // row costs only its own sampling / extension / parsing, never the
        // whole publication.
        let safe_parsers = self.render_safe_parsers(parsers);
        let parsers = safe_parsers.as_slice();
        // Ensure directories exist
        fs::create_dir_all(&self.parsers_dir).await?;
        fs::create_dir_all(&self.credentials_dir).await?;

        // Track which files should exist
        let mut expected_files: std::collections::HashSet<String> =
            std::collections::HashSet::new();

        // NAN-1149: enrichment parsers (kind = "enrichment") are not log sources —
        // they don't get a per-parser source TOML or a source_router route. They
        // generate the push enrichment lane (normalize + sink) instead. Split them
        // out here; the per-parser loop, combiner, and router below operate on log
        // parsers only.
        let enrichment_parsers: Vec<Parser> = parsers
            .iter()
            .filter(|p| p.kind == "enrichment")
            .cloned()
            .collect();
        let log_parsers: Vec<Parser> = parsers
            .iter()
            .filter(|p| p.kind != "enrichment")
            .cloned()
            .collect();
        // NAN-4956: a fetch parser whose source-config route is not on disk
        // is rendered as disabled (no file, no claim), never as a filter on a
        // missing component.
        let log_parsers = self.without_unroutable_parsers(&log_parsers).await;

        // NAN-2247: refuse before touching disk. Two enabled parsers claiming
        // one source_type on the same lane double-write every matching event,
        // silently — the class NAN-857/930/1442 each fixed from the wiring side,
        // reachable here from the data side because nothing validated the claims
        // themselves. Failing the deploy leaves the running config untouched, so
        // an operator is never worse off than before they tried.
        let collisions = super::router::find_source_type_collisions(&log_parsers);
        if !collisions.is_empty() {
            let detail = super::router::describe_collisions(&collisions);
            tracing::error!(collisions = collisions.len(), "{}", detail);
            return Err(VectorConfigError::ValidationFailed(detail));
        }

        // NAN-2305: refuse before touching disk when two parsers collapse to
        // one `safe_name`. Distinct from the NAN-2247 check above, which
        // guards the source_type CLAIM: that one only catches this pair when
        // neither carries match_values (the claim then falls back to
        // safe_name). With match_values set the claims differ, the check
        // passes, and the loop below still writes both to one
        // `<safe_name>.toml` — and its disabled branch DELETES that same path,
        // so an enabled source's config is removed by a disabled namesake
        // purely on iteration order. The whole set is checked, not just the
        // enabled parsers, because the delete branch is what makes a disabled
        // row dangerous.
        let identity_collisions = nanosiem_core::vector_naming::find_identity_collisions(
            log_parsers
                .iter()
                .map(|p| (p.id, Self::safe_name(&p.name), p.name.clone())),
        );
        if !identity_collisions.is_empty() {
            let detail = nanosiem_core::vector_naming::describe_identity_collisions(
                "log source",
                &identity_collisions,
            );
            tracing::error!(collisions = identity_collisions.len(), "{}", detail);
            return Err(VectorConfigError::ValidationFailed(detail));
        }

        let layout = RouterLayout::of(self, &log_parsers);
        for parser in &log_parsers {
            let filename = format!("{}.toml", Self::safe_name(&parser.name));
            let filepath = self.parsers_dir.join(&filename);

            if parser.enabled {
                // NAN-2126: remove any secret files left by the retired
                // parser-owned transport path. Modern credentials are emitted
                // exclusively by source_configurations.
                self.remove_legacy_parser_credential_files(parser).await?;

                // Write config for enabled parser
                let config = self.guarded_parser_config_in(parser, layout)?;
                // NAN-5611: unchanged files are not rewritten (no reload).
                let written = super::tree_write::write_if_changed(&filepath, &config).await?;
                expected_files.insert(filename);
                if written {
                    tracing::info!(
                        "Deployed parser '{}' to {}",
                        parser.name,
                        filepath.display()
                    );
                }
            } else {
                // Remove config for disabled parser if it exists
                if filepath.exists() {
                    fs::remove_file(&filepath).await?;
                    tracing::info!(
                        "Removed disabled parser '{}' from {}",
                        parser.name,
                        filepath.display()
                    );
                }
                self.remove_legacy_parser_credential_files(parser).await?;
            }
        }

        // Clean up orphaned parser TOML files that aren't in expected_files
        // This handles renames (e.g., "Apache" -> "Apache HTTP Server") where the old
        // file would persist as "apache.toml" alongside "apache_http_server.toml"
        let mut dir_entries = fs::read_dir(&self.parsers_dir).await?;
        while let Some(entry) = dir_entries.next_entry().await? {
            let file_name = entry.file_name().to_string_lossy().to_string();
            // Skip special files (router, combiner, pipeline, gitkeep)
            if file_name.starts_with('_') || file_name.starts_with('.') {
                continue;
            }
            if file_name.ends_with(".toml") && !expected_files.contains(&file_name) {
                fs::remove_file(entry.path()).await?;
                tracing::warn!(
                    "Removed orphaned parser config '{}' (not in expected files)",
                    file_name
                );
            }
        }

        // Write the combiner config that unions all parser outputs
        self.write_combiner_config(&log_parsers).await?;

        // Write the dynamic router config for routed parsers. Enrichment
        // parsers are passed too so the enrichment_router emits a per-source
        // route for each (NAN-1151).
        self.write_router_config(&log_parsers, &enrichment_parsers)
            .await?;

        // NAN-1246: write the shared OCSF ingestion sink (only under
        // NANO_SCHEMA_PROFILE=ocsf) wired to every parser's generated `_ocsf_prepare`
        // fork, and drop the superseded hand-written `_ocsf.toml`. No-op under UDM.
        self.write_ocsf_sink_config(&log_parsers).await?;

        // Write the static pipeline config (generic parser, mapping, sink)
        // In distributed deployments, these must be in parsers_dir to get S3-synced
        // to Vector pods alongside the dynamic router and parser configs.
        self.write_pipeline_config().await?;

        // Write the push enrichment lane (NAN-1124/NAN-1149): when enrichment
        // parsers are deployed, the per-kind normalize transforms are generated
        // from their `normalize_vrl`; otherwise the committed static lane is kept
        // verbatim (behaviour-preserving for deployments that haven't adopted
        // dynamic enrichment parsers).
        self.write_enrichment_config(&enrichment_parsers).await?;

        let enabled_count = log_parsers.iter().filter(|p| p.enabled).count();
        tracing::info!(
            "Deployed {} parser(s) to {}",
            enabled_count,
            self.parsers_dir.display()
        );

        Ok(())
    }

    /// NAN-1246: write the shared OCSF ingestion sink, and remove the superseded
    /// hand-written `_ocsf.toml` (the apache-only Phase-6a stopgap). Under
    /// NANO_SCHEMA_PROFILE=ocsf every enabled log parser's generated
    /// `{name}_ocsf_prepare` fork feeds `nanosiem.ocsf_logs`; the sink config
    /// mirrors the UDM `clickhouse_logs` sink. Under UDM (or with no parsers) it
    /// writes nothing and clears any stale sink, so the config stays byte-identical.
    pub(super) async fn write_ocsf_sink_config(
        &self,
        log_parsers: &[Parser],
    ) -> Result<(), VectorConfigError> {
        // The Phase-6a hand-written apache-only lane is superseded by generated config.
        let legacy = self.parsers_dir.join("_ocsf.toml");
        if legacy.exists() {
            fs::remove_file(&legacy).await?;
        }

        let sink_path = self.parsers_dir.join("_ocsf_sink.toml");

        let inputs = Self::ocsf_sink_inputs(log_parsers);

        // No OCSF sink under UDM, or before any parser is deployed.
        if inputs.is_empty() {
            if sink_path.exists() {
                fs::remove_file(&sink_path).await?;
            }
            return Ok(());
        }

        let content = Self::shard_route_clickhouse_sinks(
            Self::ocsf_sink_content(&inputs),
            &Self::clickhouse_shard_endpoints(),
        );
        if super::tree_write::write_if_changed(&sink_path, content).await? {
            tracing::info!(
                "Wrote OCSF ingestion sink ({} parser fork(s)) to {}",
                inputs.len(),
                sink_path.display()
            );
        }
        Ok(())
    }

    /// NAN-1584: compute the `clickhouse_ocsf_logs` sink inputs from the deployed
    /// parsers. Shared by the active writer ([`Self::write_ocsf_sink_config`]) and
    /// the staged writer ([`super::VectorConfigManager::write_staged_ocsf_sink_config`])
    /// so the two paths cannot byte-drift. Empty under UDM.
    pub(super) fn ocsf_sink_inputs(parsers: &[Parser]) -> Vec<String> {
        Self::ocsf_sink_inputs_for(Self::ocsf_mode(), parsers)
    }

    /// Pure variant of [`Self::ocsf_sink_inputs`] with the OCSF gate passed in
    /// explicitly, so it is testable without the env-racy `ocsf_mode` read.
    pub(super) fn ocsf_sink_inputs_for(ocsf: bool, parsers: &[Parser]) -> Vec<String> {
        Self::ocsf_sink_inputs_with(ocsf, super::fanin_slots::enabled(), parsers)
    }

    /// [`Self::ocsf_sink_inputs_for`] with the fan-in slot switch passed in.
    pub(super) fn ocsf_sink_inputs_with(ocsf: bool, slots: bool, parsers: &[Parser]) -> Vec<String> {
        if !ocsf {
            return Vec::new();
        }
        let mut v: Vec<String> = if slots {
            // NAN-5132: the sink reads the fixed OCSF slots (defined in
            // `_combiner.toml`, see `fanin_slots`), never the parsers directly,
            // so adding or removing a source does not rebuild this
            // disk-buffered sink.
            let k = super::fanin_slots::assign(parsers).len();
            super::fanin_slots::fanin_inputs(k, &[super::fanin_slots::Family::Ocsf])
        } else {
            parsers
                .iter()
                .filter(|p| p.enabled && p.kind != "enrichment")
                .map(|p| format!("\"{}_ocsf_prepare\"", Self::safe_name(&p.name)))
                .collect()
        };
        // NAN-1325: the generic Base Event lane always feeds ocsf_logs under OCSF
        // — even with zero deployed parsers — so unconfigured/unknown source types
        // are searchable (parity with the UDM `logs` unknown bucket). The
        // `generic_ocsf_prepare` transform is emitted by `full_pipeline_config_content`.
        v.push("\"generic_ocsf_prepare\"".to_string());
        v
    }

    /// NAN-1584: render the `clickhouse_ocsf_logs` sink TOML for the given inputs.
    /// Shared by the active and staged writers.
    pub(super) fn ocsf_sink_content(inputs: &[String]) -> String {
        format!(
            "# Auto-generated OCSF ingestion sink (NAN-1246)\n\
             # DO NOT EDIT - regenerated on every parser deploy.\n\
             # Each parser's generated `_ocsf_prepare` fork feeds nanosiem.ocsf_logs.\n\
             # Emitted only under NANO_SCHEMA_PROFILE=ocsf; mirrors clickhouse_logs.\n\
             # Durability ACK (NAN-1406): the server-side profile sets\n\
             # wait_for_async_insert=1, so HTTP 200 means the flush succeeded —\n\
             # a flush failure (NAN-1404 class) is a visible, retryable sink\n\
             # error instead of a silently discarded pre-ACKed batch.\n\
             # NAN-1728 (C4/W10): the OCSF ingest lane writes the ENGINE=Null\n\
             # `ocsf_logs_raw` table; a ClickHouse MV maps it into the Replicated\n\
             # `ocsf_logs`. It is deliberately NOT routed to `ocsf_logs_distributed`\n\
             # — the raw table carries the JSON `event` shape, not the mapped\n\
             # columns, so writing the wrapper would bypass the MV. Cross-shard\n\
             # retry dedup on this lane relies on the query settings below (plus the\n\
             # server-side deduplicate_blocks_in_dependent_materialized_views=1);\n\
             # this reduces but cannot fully eliminate dupes when a retry lands on a\n\
             # different shard (at-least-once on the raw lane, documented).\n\
             [sinks.clickhouse_ocsf_logs]\n\
             type = \"clickhouse\"\n\
             inputs = [{inputs}]\n\
             endpoint = \"${{CLICKHOUSE_URL:-http://clickhouse:8123}}\"\n\
             database = \"${{CLICKHOUSE_DATABASE:-nanosiem}}\"\n\
             table = \"${{CLICKHOUSE_OCSF_LOGS_TABLE:-ocsf_logs_raw}}\"\n\
             auth.strategy = \"basic\"\n\
             auth.user = \"${{CLICKHOUSE_USER:-nanosiem}}\"\n\
             auth.password = \"${{CLICKHOUSE_PASSWORD:-nanosiem}}\"\n\
             compression = \"gzip\"\n\
             date_time_best_effort = true\n\
             skip_unknown_fields = true\n\
             \n\
             # NAN-1728 (C4/W10): async_insert_deduplicate=1 for the raw lane.\n\
             [sinks.clickhouse_ocsf_logs.query_settings.async_insert_settings]\n\
             deduplicate = true\n\
             \n\
             # NAN-5004: disk + block — HTTP/OTLP success must never cover a\n\
             # drop_newest finalizer (Vector folds Dropped into Delivered).\n\
             [sinks.clickhouse_ocsf_logs.buffer]\n\
             type = \"disk\"\n\
             max_size = \"${{VECTOR_DISK_BUFFER_MAX_BYTES:-268435488}}\"\n\
             when_full = \"block\"\n\
             {ack}\
             \n\
             [sinks.clickhouse_ocsf_logs.acknowledgements]\n\
             enabled = false\n\
             \n\
             [sinks.clickhouse_ocsf_logs.batch]\n\
             max_bytes = \"${{VECTOR_BATCH_MAX_BYTES:-52428800}}\"\n\
             max_events = \"${{VECTOR_BATCH_MAX_EVENTS:-50000}}\"\n\
             timeout_secs = \"${{VECTOR_BATCH_TIMEOUT_SECS:-10}}\"\n\
             \n\
             [sinks.clickhouse_ocsf_logs.request]\n\
             concurrency = \"${{VECTOR_CLICKHOUSE_REQUEST_CONCURRENCY:-6}}\"\n\
             timeout_secs = 120\n\
             retry_initial_backoff_secs = 1\n\
             retry_max_duration_secs = 300\n",
            inputs = inputs.join(", "),
            ack = ack_durability_line(ack_durability()),
        )
    }

    /// Write the combiner config that unions all enabled parser outputs
    pub(super) async fn write_combiner_config(
        &self,
        parsers: &[Parser],
    ) -> Result<(), VectorConfigError> {
        let combiner_path = self.parsers_dir.join("_combiner.toml");
        let config = Self::combiner_config_content_for(parsers, Self::ocsf_mode());
        super::tree_write::write_if_changed(&combiner_path, &config).await?;
        Ok(())
    }

    /// Build the shared persisted-log combiner plus a narrow pre-sampling health
    /// branch. The latter sees every parser output, including recovered failures
    /// and native OCSF successes, before optional sampling can skew the health
    /// denominator.
    pub(super) fn combiner_config_content_for(parsers: &[Parser], ocsf: bool) -> String {
        Self::combiner_config_content_with(parsers, ocsf, super::fanin_slots::enabled())
    }

    /// [`Self::combiner_config_content_for`] with the fan-in slot switch
    /// passed in (`VECTOR_FANIN_SLOTS`, see [`super::fanin_slots::enabled`]).
    pub(super) fn combiner_config_content_with(parsers: &[Parser], ocsf: bool, slots: bool) -> String {
        use super::fanin_slots::{assign, fanin_inputs, slots_toml, Family};

        let mut config = String::from(
            "# Auto-generated combiner for all DB parsers\n\
             # DO NOT EDIT - changes will be overwritten\n\n",
        );

        let (persisted_inputs, health_inputs) = if slots {
            // NAN-5132: the fan-ins read fixed slot filters (see
            // `fanin_slots`); with no parsers every slot is parked, so the
            // shape is the same for zero and N sources and adding one never
            // rebuilds a fan-in.
            let table = assign(parsers);
            let families: &[Family] = if ocsf { &[Family::Ocsf] } else { &[Family::Out, Family::Kept] };
            config.push_str(&slots_toml(&table, families));
            let k = table.len();
            if ocsf {
                // NAN-5346: an OCSF parser has no UDM `_output`; every record,
                // parse failures included, leaves through `_ocsf_prepare`.
                // Nothing a parser emits feeds the UDM `logs` stream.
                let parked = vec![format!("\"{}\"", super::fanin_slots::PARKED)];
                (parked, fanin_inputs(k, &[Family::Ocsf]))
            } else {
                // The persisted stream honors each parser's optional sample
                // step. Health consumes the unsampled UDM output.
                (fanin_inputs(k, &[Family::Kept]), fanin_inputs(k, &[Family::Out]))
            }
        } else if ocsf {
            // NAN-5346: see the slot branch. `db_parsers_combined` reads the
            // never-matching filter (Vector rejects `inputs = []`).
            config.push_str(&format!(
                "[transforms.{parked}]\ntype = \"filter\"\ninputs = [\"prepare_output\"]\ncondition = \"false\"\n\n",
                parked = super::fanin_slots::PARKED
            ));
            let parked = vec![format!("\"{}\"", super::fanin_slots::PARKED)];
            let health: Vec<String> = parsers
                .iter()
                .filter(|p| p.enabled && p.kind != "enrichment")
                .map(|p| format!("\"{}\"", Family::Ocsf.input_for(p)))
                .collect();
            let health = if health.is_empty() { parked.clone() } else { health };
            (parked, health)
        } else {
            // Slots off: the fan-ins list every parser (pre-NAN-5132 shape).
            let enabled: Vec<&Parser> = parsers.iter().filter(|p| p.enabled).collect();
            if enabled.is_empty() {
                // Vector rejects `inputs = []`: read a never-matching filter.
                config.push_str(&format!(
                    "[transforms.{parked}]\ntype = \"filter\"\ninputs = [\"prepare_output\"]\ncondition = \"false\"\n\n",
                    parked = super::fanin_slots::PARKED
                ));
                let parked = vec![format!("\"{}\"", super::fanin_slots::PARKED)];
                (parked.clone(), parked)
            } else {
                let persisted = enabled
                    .iter()
                    .map(|p| format!("\"{}\"", Family::Kept.input_for(p)))
                    .collect();
                let health: Vec<String> = enabled
                    .iter()
                    .map(|p| format!("\"{}\"", Family::Out.input_for(p)))
                    .collect();
                (persisted, health)
            }
        };
        {
            config.push_str(&format!(
                "[transforms.db_parsers_combined]\n\
                 type = \"remap\"\n\
                 inputs = [{}]\n\
                 source = '''\n. = .\n'''\n\
                 \n\
                 # NAN-2164: reduce every pre-sampling parser attempt to a tiny\n\
                 # health row. The ClickHouse ingress table is ENGINE=Null; only\n\
                 # its five-minute aggregate survives.\n\
                 [transforms.db_parser_health]\n\
                 type = \"remap\"\n\
                 inputs = [{}]\n\
                 drop_on_abort = true\n\
                 drop_on_error = true\n\
                 source = '''\n\
                 metadata_val, metadata_err = parse_json(.metadata)\n\
                 if metadata_err != null || !is_object(metadata_val) {{ metadata_val = {{}} }}\n\
                 parser_id = to_string(._nano_parser_id) ?? \"\"\n\
                 if parser_id == \"\" {{ parser_id = to_string(metadata_val.parser_id) ?? \"\" }}\n\
                 if parser_id == \"\" {{ abort }}\n\
                 source_type = downcase(to_string(.source_type) ?? \"unknown\")\n\
                 if source_type == \"\" {{ source_type = \"unknown\" }}\n\
                 failed = to_bool(._nano_parser_failure) ?? false\n\
                 parse_failure = if failed {{ 1 }} else {{ 0 }}\n\
                 # NAN-5264: a degraded (fallback) parse that is not a failure.\n\
                 fell_back = to_bool(._nano_parser_fallback) ?? false\n\
                 parse_fallback = if fell_back && !failed {{ 1 }} else {{ 0 }}\n\
                 # NAN-5264: the sender declared a source its token is not bound\n\
                 # to; the token won and the claim was ignored (NAN-4912 stash).\n\
                 claimed = to_string(%nano_claimed_source_type) ?? \"\"\n\
                 source_claim_ignored = if claimed != \"\" {{ 1 }} else {{ 0 }}\n\
                 . = {{\n\
                     \"parser_id\": parser_id,\n\
                     \"source_type\": source_type,\n\
                     \"observed_at\": now(),\n\
                     \"parse_failure\": parse_failure,\n\
                     \"parse_fallback\": parse_fallback,\n\
                     \"source_claim_ignored\": source_claim_ignored\n\
                 }}\n\
                 '''\n",
                persisted_inputs.join(", "),
                health_inputs.join(", ")
            ));
        }

        config
    }

    /// Returns the static pipeline config content (generic parser, normalization, clickhouse mapping, sink).
    /// Shared between write_pipeline_config (deploy) and write_staged_pipeline_config (staged deploy).
    pub(super) fn pipeline_config_content() -> &'static str {
        concat!(
            r#"# Auto-generated static pipeline config
# DO NOT EDIT - regenerated by deploy_parsers
# Contains: generic parser, normalization, clickhouse mapping, clickhouse sink

# =============================================================================
# Generic Parser (handles unmatched source types)
# =============================================================================
[transforms.generic_parser]
type = "remap"
inputs = ["source_router.generic"]
drop_on_abort = false
drop_on_error = false
source = '''
"#,
            hec_record_view_vrl!(),
            r#"if !is_object(.metadata) {
    .metadata = {}
}
.metadata.parser_type = "generic"

original_source_type = "unknown"
if exists(.source_type) && is_string(.source_type) {
    original_source_type = to_string!(.source_type)
}
.metadata.original_source_type = original_source_type

has_parse_error = exists(.parse_error) || exists(.metadata.parse_error)
if has_parse_error {
    parse_error = "Unknown parse error"
    if exists(.parse_error) {
        parse_error = to_string(.parse_error) ?? "Unknown parse error"
    }
    if exists(.metadata.parse_error) {
        parse_error = to_string(.metadata.parse_error) ?? parse_error
    }
    log("Parser failure for source_type=" + original_source_type + ": " + parse_error, level: "warn")
    .metadata.parse_failure = true
    .metadata.parse_error = parse_error
    .source_type = "parse_failure"
    .metadata.failure_timestamp = to_string(now())
}
'''

# =============================================================================
# Normalization - Extract UDM fields from metadata
# =============================================================================
[transforms.normalize]
type = "remap"
inputs = ["placeholder_combiner", "generic_parser"]
source = '''
.udm = {}
.udm.src_ip = .metadata.src_ip
.udm.dest_ip = .metadata.dest_ip
.udm.src_host = .metadata.src_host
.udm.dest_host = .metadata.dest_host
.udm.src_port = .metadata.src_port
.udm.dest_port = .metadata.dest_port
.udm.protocol = .metadata.protocol
.udm.src_user = .metadata.src_user
.udm.dest_user = .metadata.dest_user
.udm.user = .metadata.user
# NAN-659: prefer event_type (canonical) over action (legacy synonym).
# Plain field access is infallible in VRL, so `??` is rejected (E651) —
# use an explicit null check instead.
.udm.action = if .metadata.event_type != null { .metadata.event_type } else { .metadata.action }
.udm.status = .metadata.status
.udm.process_name = .metadata.process_name
.udm.process_id = .metadata.process_id
.udm.command_line = .metadata.command_line
.udm.file_path = .metadata.file_path
.udm.file_name = .metadata.file_name
.udm.file_hash = .metadata.file_hash

ts = .metadata.timestamp
if ts == null { ts = .timestamp }
if ts == null { ts = now() }
if is_string(ts) {
    raw_ts = to_string(ts) ?? ""
    parsed_ts, ts_err = parse_timestamp(raw_ts, "%+")
    if ts_err != null {
        # Parsers overwhelmingly emit "YYYY-MM-DD HH:MM:SS[.fff]" — a space,
        # no zone. `%+` needs the T AND an offset, so every one of those failed,
        # fell through to now(), and shipped INGEST time as the log time
        # (NAN-2275). It also made the dedupe transform below inert, since its
        # key includes timestamp and now() never repeats.
        #
        # Parsed as UTC explicitly rather than by re-formatting: a bare
        # parse_timestamp reads a zone-less string in the HOST timezone, which
        # measured 4h off on a UTC-4 machine. The container runs UTC today, but
        # Vector defaults to local and nothing pins it.
        candidate_ts = replace(raw_ts, " ", "T")
        if !match(candidate_ts, r'(Z|[+-]\d{2}:?\d{2})$') {
            candidate_ts = candidate_ts + "Z"
        }
        parsed_ts, ts_err = parse_timestamp(candidate_ts, "%+")
    }
    if ts_err == null { ts = parsed_ts }
}
if !is_timestamp(ts) {
    # Marked, not silent. The previous version fell back with no error, no
    # metric and no field, so a whole source read as "live" for five days
    # before anyone noticed the timestamps were ingest time.
    if !is_object(.metadata) { .metadata = {} }
    .metadata.timestamp_fallback = true
    ts = now()
}
.udm.timestamp = format_timestamp!(ts, "%+")
'''

# =============================================================================
# Deduplication - only protocols without a durable per-request success contract
# =============================================================================
# NAN-5004: Vector's dedupe transform finalizes a duplicate as Dropped, and the
# source acknowledgement aggregator treats Dropped as Delivered. HTTP and OTLP
# must therefore bypass dedupe: every record covered by a successful response
# continues to a durable sink. Those protocols are at-least-once; a retry after
# an ambiguous response can produce a duplicate.
[transforms.durable_delivery_route]
type = "route"
inputs = ["normalize"]

[transforms.durable_delivery_route.route]
durable = 'includes(["http", "otlp"], to_string(.metadata.forwarded_via) ?? "")'
dedupe = '!includes(["http", "otlp"], to_string(.metadata.forwarded_via) ?? "")'

[transforms.dedupe]
type = "dedupe"
inputs = ["durable_delivery_route.dedupe"]

[transforms.dedupe.fields]
match = ["message", "source_type", "timestamp"]

[transforms.dedupe.cache]
num_events = 5000

# =============================================================================
# Output Preparation
# =============================================================================
[transforms.prepare_output]
type = "remap"
inputs = ["durable_delivery_route.durable", "dedupe"]
source = '''
# NAN-5891: an HEC object record whose line hec_normalize lifted into
# `.message` is kept whole in `raw_content` on this no-parser lane (BEFORE
# the credential redaction below). The HEC metadata ends here.
nano_hec_whole = to_string(%nano_hec_record.text) ?? ""
if nano_hec_whole != "" && .raw_content == null { .raw_content = nano_hec_whole }
del(%nano_hec_record)
del(%nano_hec_event)
del(%nano_hec)
"#,
            credential_field_redaction_vrl!(),
            ingest_transport_strip_vrl!(),
            r#"src_type = .source_type
if src_type == null { src_type = "unknown" }

raw_message = .message
if raw_message == null { raw_message = "" }

# NAN-1556: carry OTLP-mapped fields through the `. = {...}` rebuild below.
# otlp_logs_prep (config/vector/03-otlp-source.toml) sets these at the top
# level; without capturing them here the reset would drop them on the generic
# path (the lane OTLP logs ride with no deployed parser). Null/empty for every
# non-OTLP source, so behavior for HTTP/HEC/Vector/parsers is unchanged.
otlp_severity = .severity
otlp_ext = .ext
otlp_trace_id = .trace_id
otlp_span_id = .span_id
# NAN-4912: a token-bound event that takes this generic lane (its source's
# parser is not published yet) keeps the type the sender declared, when it
# differs from the token's source, as `claimed_source_type` (clickhouse_mapping
# moves it into `ext`). Without this the rebuild below dropped it, so the
# attribution evidence existed only for parsed sources.
claimed_source_type = .claimed_source_type
if claimed_source_type == null { claimed_source_type = %nano_claimed_source_type }

. = {
    "timestamp": .udm.timestamp,
    "claimed_source_type": claimed_source_type,
    "severity": otlp_severity,
    "ext": otlp_ext,
    "trace_id": otlp_trace_id,
    "span_id": otlp_span_id,
    "message": raw_message,
    "raw_content": .raw_content,
    "metadata": encode_json(.metadata),
    "source_type": src_type,
    "src_ip": .udm.src_ip,
    "dest_ip": .udm.dest_ip,
    "src_host": .udm.src_host,
    "dest_host": .udm.dest_host,
    "src_port": .udm.src_port,
    "dest_port": .udm.dest_port,
    "protocol": .udm.protocol,
    "src_user": .udm.src_user,
    "dest_user": .udm.dest_user,
    "user": .udm.user,
    "action": .udm.action,
    "status": .udm.status,
    "status_code": .udm.status_code,
    "process_name": .udm.process_name,
    "process_id": .udm.process_id,
    "process_path": .udm.process_path,
    "process_guid": .udm.process_guid,
    "process_hash": .udm.process_hash,
    "parent_command_line": .udm.parent_command_line,
    "parent_process_id": .udm.parent_process_id,
    "parent_process_path": .udm.parent_process_path,
    "command_line": .udm.command_line,
    "file_path": .udm.file_path,
    "file_name": .udm.file_name,
    "file_hash": .udm.file_hash,
    "url": .udm.url,
    "url_domain": .udm.url_domain,
    "uri_path": .udm.uri_path,
    "http_method": .udm.http_method,
    "http_user_agent": .udm.http_user_agent,
    "http_referrer": .udm.http_referrer,
    "http_content_type": .udm.http_content_type,
    "registry_path": .udm.registry_path,
    "registry_value_data": .udm.registry_value_data,
    "query": .udm.query,
    "query_type": .udm.query_type,
    "session_id": .udm.session_id,
    "duration": .udm.duration,
    "bytes_in": .udm.bytes_in,
    "bytes_out": .udm.bytes_out,
    "user_agent": .udm.user_agent
}
'''

# =============================================================================
# ClickHouse Field Mapping & Normalization
# =============================================================================
[transforms.clickhouse_mapping]
type = "remap"
inputs = ["prepare_output", "db_parsers_combined"]
source = '''
.id = uuid_v7()
# Internal marker exists only long enough for the per-parser sample transform
# to retain failures. The durable diagnostic lives in metadata.parse_error.
del(._nano_parser_failure)
# NAN-5004: per-parser sampling reads this transient protocol marker. Never
# persist it after it has served that routing decision.
del(._nano_durable_ingest)
"#,
            credential_field_redaction_vrl!(),
            ingest_transport_strip_vrl!(),
            reserved_source_type_guard_vrl!(),
            r#"# Protected transport identity survives parser/root rebuilds in
# metadata. Remove every event-supplied copy now; the canonical values are
# inserted into ext at the storage boundary below.
nano_ingest_client_ip = to_string(%nano_ingest_client_ip) ?? ""
nano_ingest_peer = to_string(%nano_ingest_peer) ?? ""
del(.client_ip)
del(.ingest_client_ip)
del(.ingest_peer)
ts_fell_back = false
event_ts = now()
original_ts = ""
if !exists(.timestamp) {
    ts_fell_back = true
} else if is_string(.timestamp) {
    raw_ts = to_string(.timestamp) ?? ""
    ts, err = parse_timestamp(raw_ts, "%+")
    if err != null {
        # The SECOND copy of this parse (NAN-2276). `normalize` has the same
        # logic, but only `placeholder_combiner` and `generic_parser` feed it —
        # DB-backed parsers arrive via `db_parsers_combined` and land HERE, so
        # fixing normalize alone left every real parser still mis-stamped.
        #
        # Parsers emit "YYYY-MM-DD HH:MM:SS[.fff]"; `%+` needs the T and an
        # offset, so every one of them fell through to now() and shipped INGEST
        # time as the log time. Parsed as UTC explicitly rather than bare: a
        # zone-less parse reads in the HOST timezone (4h off on UTC-4).
        candidate_ts = replace(raw_ts, " ", "T")
        if !match(candidate_ts, r'(Z|[+-]\d{2}:?\d{2})$') {
            candidate_ts = candidate_ts + "Z"
        }
        ts, err = parse_timestamp(candidate_ts, "%+")
    }
    if err == null {
        event_ts = ts
        original_ts = raw_ts
    } else {
        ts_fell_back = true
    }
} else if is_timestamp(.timestamp) {
    event_ts = .timestamp
    original_ts = format_timestamp!(event_ts, "%+")
} else {
    ts_fell_back = true
}

# NAN-4939: future timestamps make retention and time-window queries miss live
# events. Clamp only beyond the configured tolerance and keep the sender's
# original value in an explicit repair/audit column.
skew_seconds = to_int(get_env_var("NANO_FUTURE_TIMESTAMP_SKEW_SECONDS") ?? "86400") ?? 86400
if skew_seconds < 0 { skew_seconds = 86400 }
now_ts = now()
event_seconds = to_unix_timestamp!(event_ts)
now_seconds = to_unix_timestamp!(now_ts)
if event_seconds > now_seconds + skew_seconds {
    .original_timestamp = if original_ts != "" { original_ts } else { format_timestamp!(event_ts, "%+") }
    event_ts = now_ts
} else {
    .original_timestamp = ""
}
.timestamp = format_timestamp!(event_ts, format: "%Y-%m-%d %H:%M:%S")
# Marked, not silent. Written before `.metadata` is JSON-encoded below, and
# guarded because a parser can leave `.metadata` as a non-object.
if ts_fell_back {
    if !is_object(.metadata) { .metadata = {} }
    .metadata.timestamp_fallback = true
}
.message = to_string(.message) ?? ""
if is_object(.metadata) {
    .metadata = encode_json(.metadata)
} else if is_string(.metadata) {
    .metadata = to_string!(.metadata)
} else {
    .metadata = "{}"
}
.source_type = to_string(.source_type) ?? "unknown"
.namespace = to_string(.namespace) ?? "default"
.src_ip = downcase(to_string(.src_ip) ?? "")
.dest_ip = downcase(to_string(.dest_ip) ?? "")
.src_host = downcase(to_string(.src_host) ?? "")
.dest_host = downcase(to_string(.dest_host) ?? "")
.src_port = to_int(.src_port) ?? 0
.dest_port = to_int(.dest_port) ?? 0
.protocol = downcase(to_string(.protocol) ?? "")
.bytes_in = to_int(.bytes_in) ?? 0
.bytes_out = to_int(.bytes_out) ?? 0
.src_user = downcase(to_string(.src_user) ?? "")
.dest_user = to_string(.dest_user) ?? ""
.user = downcase(to_string(.user) ?? "")
# NAN-659: parsers may emit .event_type (canonical) or .action (legacy) after udm flattening.
# Both route to the action ClickHouse column (event_type is a read-only ALIAS for action).
event_type_str = to_string(.event_type) ?? ""
action_str = to_string(.action) ?? ""
if event_type_str != "" { action_str = event_type_str }
.action = downcase(action_str)
del(.event_type)
.status = to_string(.status) ?? ""
.status_code = to_int(.status_code) ?? 0
.auth_type = to_string(.auth_type) ?? ""
.auth_result = to_string(.auth_result) ?? ""
.session_id = to_string(.session_id) ?? ""
.process_name = to_string(.process_name) ?? ""
.process_id = to_int(.process_id) ?? 0
.process_path = to_string(.process_path) ?? ""
# NAN-1415: hex hash case is encoding noise - canonicalize to lowercase at
# ingest so new rows compare raw and the enrichment dicts that key on
# lower hashes join consistently. History stays mixed-case, so query codegen
# still emits the lower form - served by the migration-132 expression blooms.
# process_guid needs no line here: the logs column is MATERIALIZED from a
# lower hex expression in ClickHouse, so it is lowercase by construction.
.process_hash = downcase(to_string(.process_hash) ?? "")
cmd_val = .command_line
if cmd_val == null || cmd_val == "" { cmd_val = .process }
.command_line = to_string(cmd_val) ?? ""
pcmd_val = .parent_command_line
if pcmd_val == null || pcmd_val == "" { pcmd_val = .parent_process }
.parent_command_line = to_string(pcmd_val) ?? ""
.parent_process_name = to_string(.parent_process_name) ?? ""
.parent_process_id = to_int(.parent_process_id) ?? 0
.parent_process_path = to_string(.parent_process_path) ?? ""
.file_path = to_string(.file_path) ?? ""
.file_name = to_string(.file_name) ?? ""
.file_hash = downcase(to_string(.file_hash) ?? "")
.file_action = to_string(.file_action) ?? ""
.url = to_string(.url) ?? ""
.url_domain = to_string(.url_domain) ?? ""
.uri_path = to_string(.uri_path) ?? ""
.http_method = to_string(.http_method) ?? ""
.http_user_agent = to_string(.http_user_agent) ?? ""
.http_referrer = to_string(.http_referrer) ?? ""
.http_content_type = to_string(.http_content_type) ?? ""
.registry_path = to_string(.registry_path) ?? ""
.registry_value_data = to_string(.registry_value_data) ?? ""
.query = to_string(.query) ?? ""
.query_type = to_string(.query_type) ?? ""
.duration = to_int(.duration) ?? 0
.response_time = to_int(.response_time) ?? 0
.user_agent = to_string(.user_agent) ?? ""
.sender = to_string(.sender) ?? ""
.sender_domain = to_string(.sender_domain) ?? ""
.recipient = to_string(.recipient) ?? ""
.recipient_domain = to_string(.recipient_domain) ?? ""
.subject = to_string(.subject) ?? ""
.message_id = to_string(.message_id) ?? ""
.packets_in = to_int(.packets_in) ?? 0
.packets_out = to_int(.packets_out) ?? 0
.direction = to_string(.direction) ?? ""
.src_mac = downcase(to_string(.src_mac) ?? "")
.dest_mac = downcase(to_string(.dest_mac) ?? "")
.vlan = to_string(.vlan) ?? ""
.user_id = to_string(.user_id) ?? ""
.user_name = to_string(.user_name) ?? ""
.user_domain = downcase(to_string(.user_domain) ?? "")
.user_type = to_string(.user_type) ?? ""
.result = to_string(.result) ?? ""
.severity = to_string(.severity) ?? ""
# NAN-1556: OTLP log correlation ids (set by otlp_logs_prep, carried through
# prepare_output). Downcased to match the lower(col) convention; empty for
# non-correlated logs. Listed in explicit_columns below so they map to their
# own columns instead of being swept into ext.
.trace_id = downcase(to_string(.trace_id) ?? "")
.span_id = downcase(to_string(.span_id) ?? "")
.category = to_string(.category) ?? ""
.authentication_method = to_string(.authentication_method) ?? ""
.file_size = to_int(.file_size) ?? 0
.registry_key_name = to_string(.registry_key_name) ?? ""
.registry_value_name = to_string(.registry_value_name) ?? ""
.answer = to_string(.answer) ?? ""
.dns_answers = to_string(.dns_answers) ?? ""
.record_type = to_string(.record_type) ?? ""
.signature = to_string(.signature) ?? ""
.signature_id = to_string(.signature_id) ?? ""
.cve = to_string(.cve) ?? ""
.mitre_technique_id = to_string(.mitre_technique_id) ?? ""
.rule_id = to_string(.rule_id) ?? ""
.rule_name = to_string(.rule_name) ?? ""
.vendor = to_string(.vendor) ?? ""
.product = to_string(.product) ?? ""
.vendor_product = to_string(.vendor_product) ?? ""
.risk_entity = to_string(.risk_entity) ?? ""
.risk_score = to_float(.risk_score) ?? 0.0
.risk_level = to_string(.risk_level) ?? ""
.dvc = to_string(.dvc) ?? ""
# NAN-1646: downcase on the same lane as src_ip/dest_ip so dvc_ip can join
# LOWERCASE_NORMALIZED_FIELDS and equality hunts engage the raw bloom index.
# Only affects IPv6 hex case - IPv4 is case-free.
.dvc_ip = downcase(to_string(.dvc_ip) ?? "")
.dvc_mac = to_string(.dvc_mac) ?? ""

# Build ext JSON with all non-explicit fields
explicit_columns = [
    "id", "timestamp", "original_timestamp", "message", "metadata", "source_type", "namespace", "ingest_time", "_inserted_at",
    "src_ip", "dest_ip", "src_host", "dest_host", "src_port", "dest_port", "protocol",
    "bytes_in", "bytes_out", "packets_in", "packets_out", "direction", "src_mac", "dest_mac", "vlan",
    "user", "src_user", "dest_user", "user_id", "user_name", "user_domain", "user_type",
    "action", "status", "status_code", "result", "severity", "category",
    "trace_id", "span_id",
    "auth_type", "auth_result", "session_id", "authentication_method",
    "process_name", "process_id", "process_path", "process_hash",
    "command_line", "parent_command_line", "parent_process_name", "parent_process_id", "parent_process_path",
    "file_path", "file_name", "file_hash", "file_size", "file_action",
    "registry_path", "registry_key_name", "registry_value_name", "registry_value_data",
    "url", "url_domain", "uri_path", "http_method", "http_user_agent", "http_referrer", "http_content_type",
    "query", "query_type", "answer", "dns_answers", "record_type",
    "sender", "sender_domain", "recipient", "recipient_domain", "subject", "message_id",
    "signature", "signature_id", "cve", "mitre_technique_id", "rule_id", "rule_name", "vendor", "product", "vendor_product",
    "risk_entity", "risk_score", "risk_level",
    "dvc", "dvc_ip", "dvc_mac",
    "duration", "response_time",
    "user_agent"
]

ext_existing = .ext
if !is_object(ext_existing) {
    ext_existing = {}
}
for_each(keys(.)) -> |_idx, key| {
    if !includes(explicit_columns, key) && key != "ext" {
        val = get!(., [key])
        if val != null {
            val_str = to_string(val) ?? ""
            if val_str != "" && val_str != "0" && val_str != "0.0" {
                ext_existing = set!(ext_existing, [key], val)
            }
        }
    }
}
# NAN-4907: the ingest token the sender authenticated with, stamped by the
# nano-rs/vector `valid_tokens_file` check (or the OTLP edge). Only the
# canonical credential id is stored, never the token. A value a sender or
# parser put in the event is dropped so attribution cannot be forged.
ext_existing = remove!(ext_existing, ["nano_credential_id"])
nano_sender_credential = downcase(to_string(%nano_credential_id) ?? "")
if match(nano_sender_credential, r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') {
    ext_existing = set!(ext_existing, ["nano_credential_id"], nano_sender_credential)
}
# Sender/parser copies are untrusted even when nested in a pre-existing ext.
ext_existing = remove!(ext_existing, ["client_ip"])
ext_existing = remove!(ext_existing, ["ingest_client_ip"])
ext_existing = remove!(ext_existing, ["ingest_peer"])
if nano_ingest_client_ip != "" {
    ext_existing = set!(ext_existing, ["client_ip"], nano_ingest_client_ip)
    ext_existing = set!(ext_existing, ["ingest_client_ip"], nano_ingest_client_ip)
}
if nano_ingest_peer != "" {
    ext_existing = set!(ext_existing, ["ingest_peer"], nano_ingest_peer)
}
"#,
            nesting_depth_limit_vrl!("ext_existing", r#"["nano_nesting_truncated"]"#),
            r#".ext = ext_existing

.ingest_time = format_timestamp!(now(), format: "%Y-%m-%d %H:%M:%S.%f")
'''

# =============================================================================
# ClickHouse Sink
#
# Durability ACK (NAN-1406): the server-side profile sets async_insert=1 +
# wait_for_async_insert=1, so ClickHouse's HTTP 200 means the async-insert
# FLUSH succeeded (rows durably written), not merely buffered. A flush failure
# (e.g. FAILED enrichment dict, NAN-1404) comes back as a sink error Vector
# retries and surfaces in metrics, instead of a silently discarded pre-ACKed
# batch. Measured: zero throughput cost at 5k eps.
#
# NAN-2253: the event sink buffer is DISK (was memory, max_events=100000 —
# which silently shed everything past ~100k events during a ClickHouse memory
# wedge (NAN-2251) while sources ACKed 200, and a Vector restart evaporated
# the rest; only ~4k of ~180k survived a real wedge). Disk survives restarts
# under VECTOR_DATA_DIR and holds a bounded 2 GiB backlog. NAN-5004 changes
# when_full to block: HTTP/OTLP success waits for this buffer, and Vector folds
# a drop_newest finalizer into Delivered. A full buffer must backpressure the
# sender instead of returning a false success. The host sizer inventories the
# fully shard-expanded graph and assigns one share of its filesystem-level
# total to every disk buffer.
#
# Cluster routing contract (NAN-4988): generated multi-shard configs stable-hash
# events into direct shard sinks; this committed config is the single-node form.
# Never set CLICKHOUSE_LOGS_TABLE=logs_distributed or use a generic cross-shard
# Service for this local-table sink.
# =============================================================================
[sinks.clickhouse_logs]
type = "clickhouse"
inputs = ["clickhouse_mapping"]

endpoint = "${CLICKHOUSE_URL:-http://clickhouse:8123}"
database = "${CLICKHOUSE_DATABASE:-nanosiem}"
table = "${CLICKHOUSE_LOGS_TABLE:-logs_ingest}"

auth.strategy = "basic"
auth.user = "${CLICKHOUSE_USER:-nanosiem}"
auth.password = "${CLICKHOUSE_PASSWORD:-nanosiem}"

compression = "gzip"
date_time_best_effort = true
skip_unknown_fields = true

# NAN-1728 (C4/W10): async-insert block dedup — `deduplicate = true` emits the
# ClickHouse query setting `async_insert_deduplicate=1` so an identical batch
# re-POSTed after an HTTP timeout is dropped, not re-inserted. Harmless on
# single-shard. The MV-cascade companion
# `deduplicate_blocks_in_dependent_materialized_views=1` is not expressible from
# the Vector clickhouse sink and lives in the server-side profile (query_limits.xml).
[sinks.clickhouse_logs.query_settings.async_insert_settings]
deduplicate = true

[sinks.clickhouse_logs.buffer]
type = "disk"
max_size = "${VECTOR_DISK_BUFFER_MAX_BYTES:-268435488}"
when_full = "block"

[sinks.clickhouse_logs.acknowledgements]
enabled = false

[sinks.clickhouse_logs.batch]
max_bytes = "${VECTOR_BATCH_MAX_BYTES:-52428800}"
max_events = "${VECTOR_BATCH_MAX_EVENTS:-50000}"
timeout_secs = "${VECTOR_BATCH_TIMEOUT_SECS:-10}"

[sinks.clickhouse_logs.request]
concurrency = "${VECTOR_CLICKHOUSE_REQUEST_CONCURRENCY:-6}"
timeout_secs = 120
retry_initial_backoff_secs = 1
retry_max_duration_secs = 300

# =============================================================================
# Parser Health Sink (NAN-2164)
#
# `db_parser_health` sees parser output before optional sampling and reduces
# each attempt to parser_id/source_type/observed_at/failure. The destination is
# ENGINE=Null; its materialized view retains only five-minute aggregates.
#
# NAN-4976: disk-buffered like clickhouse_logs. Every parsed event also takes
# this branch, and Vector finalizes an event (HEC indexer ackId, connector
# cursor) only when ALL its sinks have. A memory buffer held the ack until
# this telemetry INSERT, and a ClickHouse outage past retry_max_duration_secs
# expired it Errored: the ack never resolved although the event sat safely in
# clickhouse_logs' disk buffer, so senders re-sent (duplicates). With both
# buffers on disk an ackId means one thing on every lane: committed to the
# durable buffer in front of ClickHouse. 268435488 is Vector's disk minimum.
# =============================================================================
[sinks.clickhouse_parser_health]
type = "clickhouse"
inputs = ["db_parser_health"]

endpoint = "${CLICKHOUSE_URL:-http://clickhouse:8123}"
database = "${CLICKHOUSE_DATABASE:-nanosiem}"
table = "${CLICKHOUSE_PARSER_HEALTH_TABLE:-parser_health_ingest}"

auth.strategy = "basic"
auth.user = "${CLICKHOUSE_USER:-nanosiem}"
auth.password = "${CLICKHOUSE_PASSWORD:-nanosiem}"

compression = "gzip"
date_time_best_effort = true
skip_unknown_fields = true

[sinks.clickhouse_parser_health.query_settings.async_insert_settings]
deduplicate = true

[sinks.clickhouse_parser_health.buffer]
type = "disk"
max_size = "${VECTOR_DISK_BUFFER_MAX_BYTES:-268435488}"
when_full = "block"

[sinks.clickhouse_parser_health.acknowledgements]
enabled = false

[sinks.clickhouse_parser_health.batch]
max_bytes = "${VECTOR_BATCH_MAX_BYTES:-52428800}"
max_events = "${VECTOR_BATCH_MAX_EVENTS:-50000}"
timeout_secs = "${VECTOR_BATCH_TIMEOUT_SECS:-10}"

[sinks.clickhouse_parser_health.request]
concurrency = "${VECTOR_CLICKHOUSE_REQUEST_CONCURRENCY:-6}"
timeout_secs = 120
retry_initial_backoff_secs = 1
retry_max_duration_secs = 300
"#
        )
    }

    /// NAN-1325: generic OCSF **Base Event** lane. Under `NANO_SCHEMA_PROFILE=ocsf`,
    /// events from source types with NO deployed parser fall through to
    /// `generic_parser`, which sets `source_type`/metadata but never a `class_uid` —
    /// so the per-parser `_ocsf_split` (`exists(.class_uid)`) never forks them, and
    /// they reach the UDM `logs` table but never `ocsf_logs`. Since OCSF search reads
    /// `ocsf_logs`, that unconfigured/early/unknown data was silently invisible
    /// (UDM keeps it searchable in its `unknown` bucket). This transform forks off
    /// `generic_parser` and shapes a minimal Base Event (`class_uid = 0`, the raw
    /// record preserved in `event`, a `message`, `source_type`, `timestamp`) — the
    /// row shape `clickhouse_ocsf_logs` expects (mirrors `OCSF_PREPARE_VRL`). The
    /// sink wires `generic_ocsf_prepare` into its inputs. Appended only under OCSF
    /// (UDM deployments get the static config verbatim — byte-identical).
    const GENERIC_OCSF_PREPARE_BLOCK: &'static str = concat!(
        r#"
# =============================================================================
# Generic OCSF Base Event lane (NAN-1325) — unparsed/unknown source types still
# land searchable in ocsf_logs as a class_uid=0 Base Event. OCSF deployments only.
# =============================================================================
[transforms.generic_ocsf_prepare]
type = "remap"
inputs = ["generic_parser"]
drop_on_abort = false
drop_on_error = false
source = '''
# NAN-5891: an HEC object record keeps EVERY key on this no-parser lane,
# whether or not hec_normalize lifted a line into `.message`: each record key
# the root lacks is added (its own `id`, `sourcetype`, null values, ...);
# one the root holds with the same value is not repeated; one the root holds
# with a different value (the record's own `timestamp`, `host`, `metadata`,
# an object `message`, a key an indexed field also names) goes under
# `hec_record`, or the first such name the record does not use. BEFORE the
# credential redaction below, which then covers them. The HEC metadata ends
# here (not carried into the disk buffer). Only for an object record
# (`%nano_hec_record`): a string event is handled as before NAN-5891.
nano_hec_rest = {}
if is_object(%nano_hec_record) {
    nano_hec_rest = object(parse_json(to_string(%nano_hec_record.text) ?? "") ?? {}) ?? {}
}
nano_root_keys = keys(.)
nano_hec_add = {}
nano_hec_kept = {}
nano_root = .
for_each(nano_hec_rest) -> |nano_key, nano_value| {
    if !includes(nano_root_keys, nano_key) {
        nano_hec_add = set!(nano_hec_add, [nano_key], nano_value)
    } else if (get(nano_root, [nano_key]) ?? null) != nano_value {
        nano_hec_kept = set!(nano_hec_kept, [nano_key], nano_value)
    }
}
. = merge(., nano_hec_add)
if length(nano_hec_kept) > 0 {
    nano_after_keys = keys(.)
    nano_hec_slot = "hec_record"
    if includes(nano_after_keys, nano_hec_slot) { nano_hec_slot = "hec_record_kept" }
    if includes(nano_after_keys, nano_hec_slot) { nano_hec_slot = "hec_record_kept_" + to_string(length(nano_after_keys)) }
    . = merge(., set!({}, [nano_hec_slot], nano_hec_kept))
}
del(%nano_hec_record)
del(%nano_hec_event)
del(%nano_hec)
"#,
        credential_field_redaction_vrl!(),
        ingest_transport_strip_vrl!(),
        r#"# NAN-5846: every root key is the sender's record. nano's ingest addresses
# never reach the root (they stay in metadata) and are written below under
# unmapped.nano.ingest, so a body `client_ip` is kept verbatim.
raw_record = .
src_type = downcase(to_string(.metadata.original_source_type) ?? to_string(.source_type) ?? "unknown")
if src_type == "" { src_type = "unknown" }
"#,
        reserved_ocsf_source_type_guard_vrl!(),
        r#"msg = to_string(.message) ?? ""
if msg == "" { msg = encode_json(raw_record) }
# NAN-4903: the unparsed record is vendor data, not OCSF — it goes under
# `unmapped` (queried as `unmapped.<key>` or the bare key) so arbitrary keys
# never spend the `event` column's dynamic-path budget.
ocsf_event = { "class_uid": 0, "category_uid": 0, "message": msg, "metadata": { "log_source": src_type }, "unmapped": raw_record }
"#,
        ingest_provenance_vrl!(),
        r#"# NAN-5346: a source-flagged parse failure (generic_parser set
# metadata.parse_error) is findable as `unmapped.parse_error`, like a parser's.
nano_generic_error = to_string(.metadata.parse_error) ?? ""
if nano_generic_error != "" { ocsf_event.unmapped.parse_error = nano_generic_error }

# NAN-1556: OTLP LogRecords (source_type=otlp_log) reach this generic lane with
# canonical fields already set by otlp_logs_prep (.severity, .metadata.src_host
# from resource service.name, .trace_id/.span_id). Promote them to OCSF Base
# Event keys inside `event` so the ocsf_logs promoted columns
# (severity_id / severity / src_endpoint.hostname / trace.uid / time, derived
# from `event` by ocsf_logs_raw_mv) populate. Each map is gated on presence, so non-OTLP parserless
# events are byte-unchanged (their severity/src_host are unset).
sev_str = to_string(.severity) ?? ""
if sev_str != "" {
    ocsf_event.severity = sev_str
    sl = downcase(sev_str)
    ocsf_event.severity_id = if sl == "fatal" { 6 } else if sl == "critical" { 5 } else if sl == "error" { 4 } else if sl == "warn" || sl == "warning" { 3 } else if sl == "info" || sl == "informational" || sl == "debug" || sl == "trace" { 1 } else { 0 }
}
otlp_host = to_string(.metadata.src_host) ?? ""
if otlp_host != "" {
    # Object literals are typed exactly in VRL, so a nested assignment onto an
    # absent key is a compile error (E642); merge a sub-object instead.
    ocsf_event = merge(ocsf_event, { "src_endpoint": { "hostname": downcase(otlp_host) } }, deep: true)
}
otlp_trace = to_string(.trace_id) ?? ""
if otlp_trace != "" {
    trace_obj = { "uid": downcase(otlp_trace) }
    otlp_span = to_string(.span_id) ?? ""
    if otlp_span != "" { trace_obj = merge(trace_obj, { "span": { "uid": downcase(otlp_span) } }) }
    ocsf_event = merge(ocsf_event, { "trace": trace_obj }, deep: true)
}
otlp_time = to_string(.timestamp) ?? ""
if otlp_time != "" {
    ocsf_event.time = otlp_time
}
"#,
        nesting_depth_limit_vrl!("ocsf_event", r#"["unmapped", "nano_nesting_truncated"]"#),
        json_path_collision_vrl!("ocsf_event"),
        r#"
skew_seconds = to_int(get_env_var("NANO_FUTURE_TIMESTAMP_SKEW_SECONDS") ?? "86400") ?? 86400
if skew_seconds < 0 { skew_seconds = 86400 }
. = { "event": ocsf_event, "timestamp": format_timestamp!(now(), "%Y-%m-%d %H:%M:%S%.3f"), "source_type": src_type, "future_timestamp_skew_seconds": skew_seconds }
'''
"#
    );

    /// The pipeline config for the active schema. A multi-shard deployment sets
    /// `VECTOR_CLICKHOUSE_SHARD_ENDPOINTS` to a comma-separated list of direct
    /// shard Services. Every ClickHouse sink is then expanded into a stable-hash
    /// route and one sink per shard; retries remain pinned to the same shard.
    /// With zero/one endpoint the single-node config is byte-identical.
    pub(super) fn full_pipeline_config_content() -> String {
        Self::pipeline_config_content_for(Self::ocsf_mode())
    }

    /// [`Self::full_pipeline_config_content`] for an explicit schema profile,
    /// so both renders are testable without the env-racy `ocsf_mode` gate.
    pub(super) fn pipeline_config_content_for(ocsf: bool) -> String {
        let mut content = with_ack_durability(Self::pipeline_config_content(), ack_durability());
        if ocsf {
            // NAN-5346: an unparsed event is written once, to `ocsf_logs`.
            // `generic_parser` feeds only `generic_ocsf_prepare`; the UDM
            // `normalize` → `logs` chain keeps its (empty) placeholder input
            // so the static topology, and the disk-buffered `clickhouse_logs`
            // sink, stay unchanged.
            debug_assert!(
                content.contains(Self::UDM_NORMALIZE_INPUTS),
                "pipeline_config_content: normalize inputs moved"
            );
            content = content.replacen(Self::UDM_NORMALIZE_INPUTS, Self::OCSF_NORMALIZE_INPUTS, 1);
            content.push_str(Self::GENERIC_OCSF_PREPARE_BLOCK);
        }
        let endpoints = Self::clickhouse_shard_endpoints();
        Self::shard_route_clickhouse_sinks(content, &endpoints)
    }

    /// The UDM `normalize` inputs in [`Self::pipeline_config_content`].
    const UDM_NORMALIZE_INPUTS: &'static str =
        "[transforms.normalize]\ntype = \"remap\"\ninputs = [\"placeholder_combiner\", \"generic_parser\"]\n";
    /// NAN-5346: the OCSF `normalize` inputs (no `generic_parser`).
    const OCSF_NORMALIZE_INPUTS: &'static str =
        "[transforms.normalize]\ntype = \"remap\"\ninputs = [\"placeholder_combiner\"]\n";

    pub(super) fn clickhouse_shard_endpoints() -> Vec<String> {
        std::env::var("VECTOR_CLICKHOUSE_SHARD_ENDPOINTS")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|endpoint| !endpoint.is_empty())
            .map(str::to_owned)
            .collect()
    }

    pub(super) fn shard_route_clickhouse_sinks(
        mut content: String,
        endpoints: &[String],
    ) -> String {
        if endpoints.len() <= 1 {
            return content;
        }

        // Snapshot names before rewriting. A top-level sink header has exactly
        // `sinks.<name>`; nested buffer/request headers contain another dot.
        let names: Vec<String> = content
            .lines()
            .filter_map(|line| {
                let inner = line.strip_prefix("[sinks.")?.strip_suffix(']')?;
                (!inner.contains('.')).then(|| inner.to_owned())
            })
            .filter(|name| {
                sink_block(&content, name)
                    .is_some_and(|(_, _, block)| block.lines().any(|line| line.trim() == "type = \"clickhouse\""))
            })
            .collect();

        for name in names {
            let Some((start, end, block)) = sink_block(&content, &name) else {
                continue;
            };
            let Some(inputs) = block
                .lines()
                .find(|line| line.trim_start().starts_with("inputs = "))
                .map(str::trim)
            else {
                continue;
            };
            let inputs = inputs.trim_start_matches("inputs = ");
            let route_name = format!("{name}_shard_route");
            let mut replacement = format!(
                "[transforms.{route_name}]\ntype = \"route\"\ninputs = {inputs}\n"
            );
            for shard in 0..endpoints.len() {
                replacement.push_str(&format!(
                    "route.shard_{shard} = 'mod(to_int!(xxhash(encode_json(.), \"XXH32\")), {}) == {shard}'\n",
                    endpoints.len()
                ));
            }
            replacement.push('\n');

            for (shard, endpoint) in endpoints.iter().enumerate() {
                let shard_name = format!("{name}_shard_{shard}");
                let mut shard_block = block.replace(
                    &format!("sinks.{name}"),
                    &format!("sinks.{shard_name}"),
                );
                shard_block = shard_block.replacen(
                    &format!("inputs = {inputs}"),
                    &format!("inputs = [\"{route_name}.shard_{shard}\"]"),
                    1,
                );
                if let Some(endpoint_line) = shard_block
                    .lines()
                    .find(|line| line.trim_start().starts_with("endpoint = "))
                    .map(str::to_owned)
                {
                    shard_block = shard_block.replacen(
                        &endpoint_line,
                        &format!("endpoint = \"{endpoint}\""),
                        1,
                    );
                }
                // Every disk buffer uses the one per-component allocation from
                // the shared inventory contract. Keeping the expression intact
                // makes shard expansion consume one declared share per sink.
                replacement.push_str(&shard_block);
                if !replacement.ends_with('\n') {
                    replacement.push('\n');
                }
            }
            content.replace_range(start..end, &replacement);
        }
        content
    }

    /// Write the static pipeline config (generic parser, normalization, clickhouse mapping, sink)
    ///
    /// In distributed deployments (K8s), the base ConfigMap only has sources/auth/source_type_extract.
    /// The entire routing->parsing->normalization->sink pipeline must be in the S3-synced directory
    /// so it arrives on Vector pods alongside the dynamic router and parser configs.
    pub(super) async fn write_pipeline_config(&self) -> Result<(), VectorConfigError> {
        let pipeline_path = self.parsers_dir.join("_pipeline.toml");
        if super::tree_write::write_if_changed(&pipeline_path, Self::full_pipeline_config_content()).await? {
            tracing::info!(
                "Generated static pipeline config at {}",
                pipeline_path.display()
            );
        }
        Ok(())
    }

    /// Returns the push enrichment lane config (NAN-1124): per-kind normalize
    /// transforms + dedicated ClickHouse sinks consuming the
    /// `enrichment_router.<kind>` outputs. Single source of truth is the
    /// committed `_enrichment.toml`, embedded via `include_str!` so it ships in
    /// the binary and reaches every deployment (dev/compose mounted, self-managed k8s
    /// GCS-synced, SaaS dynamic ConfigMap) through the same path as
    /// `_pipeline.toml`. No drift: the const IS the file.
    pub(super) fn enrichment_lane_content() -> &'static str {
        include_str!("../../../../config/vector/sources/parsers/_enrichment.toml")
    }

    /// Write the push enrichment lane config alongside the static pipeline.
    /// Must land in parsers_dir so distributed deploys sync it to Vector pods
    /// alongside the dynamic router + pipeline (NAN-1124).
    ///
    /// NAN-1149: when one or more enabled enrichment parsers are deployed, the
    /// lane is GENERATED from their `normalize_vrl` (the mapping is no longer
    /// hard-coded in the binary). With no enrichment parsers it falls back to the
    /// committed static lane verbatim — so deployments that haven't adopted
    /// dynamic enrichment parsers keep the identity lane exactly as before.
    pub(super) async fn write_enrichment_config(
        &self,
        enrichment_parsers: &[Parser],
    ) -> Result<(), VectorConfigError> {
        let enrichment_path = self.parsers_dir.join("_enrichment.toml");
        let content = Self::enrichment_lane_config(enrichment_parsers);

        // NAN-1150: deploy-time guardrails — reject a malformed enrichment lane
        // BEFORE Vector reloads, so a bad parser can never corrupt the dict and
        // halt logs ingestion (NAN-1120 class).
        Self::guard_enrichment_lane(enrichment_parsers, &content).await?;

        let content = Self::shard_route_clickhouse_sinks(
            content,
            &Self::clickhouse_shard_endpoints(),
        );
        if super::tree_write::write_if_changed(&enrichment_path, &content).await? {
            tracing::info!(
                "Generated push enrichment lane config at {} ({} enrichment parser(s))",
                enrichment_path.display(),
                enrichment_parsers.iter().filter(|p| p.enabled).count()
            );
        }
        Ok(())
    }

    /// NAN-1150 deploy-time guardrails for the generated enrichment lane:
    /// (1) each enabled parser's `normalize_vrl` must pass the source-text
    /// security checks (`'''` / TOML-header / blocked-function breakout) AND
    /// compile + satisfy the `user_registry` encoding contract (NAN-1123),
    /// (2) `target_table` / `enrich_source` are interpolated into the generated
    /// TOML/VRL, so they must be safe identifiers (NAN-1197), (3) the generated
    /// lane's component topology must be exactly what the generator intended —
    /// no injected transform/sink (NAN-1197), and (4) the candidate lane TOML
    /// must keep every blocking sink on the dedicated enrichment source rather
    /// than a shared log source (NAN-1114/1128). Returns `ValidationFailed` with a clear, parser-named
    /// reason on the first violation.
    pub(super) async fn guard_enrichment_lane(
        enrichment_parsers: &[Parser],
        candidate_toml: &str,
    ) -> Result<(), VectorConfigError> {
        let validator = crate::parsers::validator::VrlValidator::new();
        for p in enrichment_parsers.iter().filter(|p| p.enabled) {
            let vrl = p.normalize_vrl.as_deref().unwrap_or("");

            // NAN-1197: `normalize_vrl` is embedded verbatim into the lane's
            // `source = '''…'''` TOML literal. Reject a `'''` / TOML-header /
            // blocked-function breakout BEFORE it can append a sink/transform —
            // the encoding contract below only compiles + checks output shape.
            validator.check_normalize_vrl_safety(vrl).map_err(|e| {
                VectorConfigError::ValidationFailed(format!(
                    "enrichment parser '{}' rejected at deploy: unsafe normalize VRL: {e}",
                    p.name
                ))
            })?;

            // NAN-1197: `target_table` is interpolated raw into `table = "{…}"`
            // and the sink component id — require a ClickHouse identifier
            // (optionally db-qualified) so it can't break the TOML string.
            if let Some(table) = p.target_table.as_deref() {
                if !is_valid_ch_table_ident(table) {
                    return Err(VectorConfigError::ValidationFailed(format!(
                        "enrichment parser '{}' rejected at deploy: invalid target_table {table:?} \
                         (expected a ClickHouse identifier, optionally db-qualified)",
                        p.name
                    )));
                }
            }

            // NAN-1197: `enrich_source` is interpolated into the router VRL
            // comparison literal; require a safe discriminator token.
            if let Some(src) = p.enrich_source.as_deref() {
                if !src.is_empty() && !is_safe_enrich_source(src) {
                    return Err(VectorConfigError::ValidationFailed(format!(
                        "enrichment parser '{}' rejected at deploy: unsafe enrich_source {src:?}",
                        p.name
                    )));
                }
            }

            let kind = p.enrich_kind.as_deref().unwrap_or("identity");
            // In a worker process: this runs the program (NAN-6314).
            crate::parsers::validator::check_enrichment_encoding_contract(kind, vrl)
                .await
                .map_err(|e| {
                    VectorConfigError::ValidationFailed(format!(
                        "enrichment parser '{}' rejected at deploy: {e}",
                        p.name
                    ))
                })?;
        }

        // NAN-1197: defense-in-depth — on the GENERATED path, assert the lane's
        // component topology matches exactly what `generate_enrichment_lane`
        // emits (only `enrichment_normalize_*` remaps and ClickHouse/blackhole
        // sinks). Skipped for the trusted committed static fallback (no enabled
        // parsers), whose shape is fixed at build time.
        if enrichment_parsers.iter().any(|p| p.enabled) {
            assert_enrichment_lane_topology(candidate_toml).map_err(|e| {
                VectorConfigError::ValidationFailed(format!(
                    "enrichment lane failed topology check (NAN-1197): {e}"
                ))
            })?;
        }

        let enrichment_buffer_limit = vector_disk_buffer_contract_value(
            "VECTOR_DISK_BUFFER_ENRICHMENT_SHARDED_COUNT",
        );
        let enrichment_buffer_count = disk_buffer_component_count(candidate_toml);
        if enrichment_buffer_count > enrichment_buffer_limit {
            return Err(VectorConfigError::ValidationFailed(format!(
                "enrichment lane renders {enrichment_buffer_count} disk buffers, exceeding the shared filesystem budget inventory of {enrichment_buffer_limit}; increase the declared inventory and rerun host sizing before deploying this parser"
            )));
        }

        let backpressure = enrichment_lane_backpressure_violations(candidate_toml);
        if !backpressure.is_empty() {
            return Err(VectorConfigError::ValidationFailed(format!(
                "enrichment lane would backpressure shared ingest (NAN-1114): {}",
                backpressure.join("; ")
            )));
        }
        Ok(())
    }

    /// The enrichment lane TOML for a set of enrichment parsers: generated
    /// per-source from the enabled ones, or the committed static lane verbatim
    /// when none are enabled (behaviour-preserving fallback). NAN-1151: shared by
    /// the active writer (`write_enrichment_config`) and the staging writer
    /// (`staging::write_staged_enrichment_config`) so the stage→promote path
    /// deploys the SAME dynamic lane as startup `deploy_to_vector` — without this
    /// the `/deploy` endpoint promoted the static lane and silently reverted
    /// per-source enrichment parsers.
    ///
    /// NAN-4953: this file keeps nano's own `${CLICKHOUSE_*}` references, so it
    /// cannot be escaped wholesale. Each normalize VRL body is escaped where it
    /// is embedded ([`Self::normalize_transform_block`]) and line 1 carries
    /// [`nanosiem_core::vector_env::ENV_ESCAPED_TENANT_HEADER`], which tells the Vector
    /// entrypoint not to touch it. A header-less (pre-upgrade) copy gets its
    /// `'''` VRL bodies escaped by the entrypoint before Vector starts.
    pub(super) fn enrichment_lane_config(enrichment_parsers: &[Parser]) -> String {
        let enabled: Vec<&Parser> = enrichment_parsers.iter().filter(|p| p.enabled).collect();
        let lane = if enabled.is_empty() {
            Self::static_enrichment_lane()
        } else {
            // NAN-3483: plus a built-in normalizer for every identity source
            // no enabled parser covers (the router emits the same set).
            let effective = super::router::effective_enrichment_parsers(&enabled);
            let effective: Vec<&Parser> = effective.iter().collect();
            Self::generate_enrichment_lane(&effective)
        };
        format!("{}\n{lane}", nanosiem_core::vector_env::ENV_ESCAPED_TENANT_HEADER)
    }

    /// One per-source normalize remap consuming `enrichment_router.<route>`.
    /// Aborts/errors are rerouted to `.dropped` (the dead-letter sink).
    ///
    /// NAN-4953: `vrl` is tenant-authored for an enrichment parser and lands in
    /// a file Vector env-interpolates, so its `$` are doubled here (Vector reads
    /// `$$` back as `$`; see [`nanosiem_core::vector_env`]).
    fn normalize_transform_block(transform: &str, route: &str, vrl: &str) -> String {
        let vrl = nanosiem_core::vector_env::escape_fragment(vrl);
        format!(
            "[transforms.{transform}]\n\
             type = \"remap\"\n\
             inputs = [\"enrichment_router.{route}\"]\n\
             drop_on_abort = true\n\
             drop_on_error = true\n\
             reroute_dropped = true\n\
             source = '''\n{vrl}\n'''\n\n"
        )
    }

    fn unrouted_identity_transform_name() -> String {
        format!(
            "enrichment_normalize_{}",
            super::router::UNROUTED_IDENTITY_ROUTE
        )
    }

    /// NAN-3483: consumes `enrichment_router.unrouted_identity` (identity
    /// records whose `.source` has no normalizer) and dead-letters each with an
    /// error naming the source, instead of the router dropping it silently or
    /// another source's normalizer mis-mapping it.
    fn unrouted_identity_transform_block() -> String {
        Self::normalize_transform_block(
            &Self::unrouted_identity_transform_name(),
            super::router::UNROUTED_IDENTITY_ROUTE,
            "source = to_string(.source) ?? \"\"\n\
             log(\"nano_enrich identity record has no normalizer for source '\" + source + \"'; dead-lettering\", level: \"error\")\n\
             abort",
        )
    }

    /// The unrouted transform always aborts; both outputs go to the
    /// dead-letter sink so neither is left unconsumed.
    fn unrouted_identity_dead_letter_inputs() -> [String; 2] {
        let name = Self::unrouted_identity_transform_name();
        [format!("\"{name}\""), format!("\"{name}.dropped\"")]
    }

    /// Built-in identity normalizers the static lane adds beside its legacy AD
    /// transform (which keeps the `identity` route): `(transform, block)`.
    fn static_builtin_identity_transforms() -> Vec<(String, String)> {
        nanosiem_core::identity::normalizers::BUILTIN_IDENTITY_NORMALIZERS
            .iter()
            .filter(|b| b.source != "ad")
            .map(|b| {
                let route = super::router::enrichment_route_name(b.source);
                let transform = format!("enrichment_normalize_{route}");
                let block = Self::normalize_transform_block(&transform, &route, b.normalize_vrl);
                (transform, block)
            })
            .collect()
    }

    /// The lane deployed when no enrichment parser is enabled: the committed
    /// static lane (AD identity + custom ip_context, routed per kind) plus,
    /// since NAN-3483, a built-in normalizer per other identity source and the
    /// unrouted-identity dead-letter, all feeding the same ClickHouse sinks.
    /// Before NAN-3483 an Okta/Entra/Google/Workday pull with
    /// no imported parser went to the AD normalizer and every record was
    /// dead-lettered.
    pub(super) fn static_enrichment_lane() -> String {
        let builtins = Self::static_builtin_identity_transforms();
        let mut identity_inputs = vec!["\"enrichment_normalize_ad\"".to_string()];
        identity_inputs.extend(builtins.iter().map(|(t, _)| format!("\"{t}\"")));
        let mut dead_letter_inputs = vec![
            "\"enrichment_ingest_prepare.dropped\"".to_string(),
            "\"enrichment_router._unmatched\"".to_string(),
            "\"enrichment_router.ioc\"".to_string(),
            "\"enrichment_router.asset\"".to_string(),
            "\"enrichment_normalize_ad.dropped\"".to_string(),
            "\"enrichment_normalize_custom.dropped\"".to_string(),
        ];
        dead_letter_inputs.extend(builtins.iter().map(|(t, _)| format!("\"{t}.dropped\"")));
        dead_letter_inputs.extend(Self::unrouted_identity_dead_letter_inputs());

        let source = with_ack_durability(Self::enrichment_lane_content(), ack_durability());
        let sink_inputs = "[sinks.clickhouse_user_registry]\ntype = \"clickhouse\"\ninputs = [\"enrichment_normalize_ad\"]";
        assert_eq!(
            source.matches(sink_inputs).count(),
            1,
            "static enrichment lane lost its user_registry sink inputs"
        );
        let dead_letter = "[transforms.enrichment_dead_letter_record]\ntype = \"remap\"\ninputs = [\"enrichment_ingest_prepare.dropped\", \"enrichment_router._unmatched\", \"enrichment_router.ioc\", \"enrichment_router.asset\", \"enrichment_normalize_ad.dropped\", \"enrichment_normalize_custom.dropped\"]";
        assert_eq!(
            source.matches(dead_letter).count(),
            1,
            "static enrichment lane lost its dead-letter sink inputs"
        );
        let mut out = source
            .replacen(
                sink_inputs,
                &format!(
                    "[sinks.clickhouse_user_registry]\ntype = \"clickhouse\"\ninputs = [{}]",
                    identity_inputs.join(", ")
                ),
                1,
            )
            .replacen(
                dead_letter,
                &format!(
                    "[transforms.enrichment_dead_letter_record]\ntype = \"remap\"\ninputs = [{}]",
                    dead_letter_inputs.join(", ")
                ),
                1,
            );
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(
            "\n# NAN-3483: built-in identity normalizers (one per provider source)\n\
             # and the dead-letter for identity sources without one.\n",
        );
        for (_, block) in &builtins {
            out.push_str(block);
        }
        out.push_str(&Self::unrouted_identity_transform_block());
        out
    }

    /// Generate the push enrichment lane from deployed enrichment parsers
    /// (NAN-1149). One `[transforms.enrichment_normalize_<enrich_kind>]` per
    /// parser (keyed by `enrich_kind`; P1 assumes one parser per kind), each
    /// feeding a dedicated ClickHouse sink per `target_table`, plus a persistent
    /// dead-letter sink unioning every rejected output. Every sink uses a
    /// blocking disk buffer and acknowledges at buffer acceptance. The
    /// dedicated `enrichment_ingest` source keeps that backpressure completely
    /// separate from shared log ingestion. Shape mirrors the committed
    /// `_enrichment.toml` so a single identity parser regenerates an equivalent
    /// lane.
    fn generate_enrichment_lane(parsers: &[&Parser]) -> String {
        use std::collections::BTreeMap;

        let mut out = String::from(
            "# =============================================================================\n\
             # NAN-1149: Push enrichment lane (GENERATED from deployed enrichment parsers)\n\
             # DO NOT EDIT - regenerated on every parser deploy.\n\
             # =============================================================================\n\n",
        );

        // target_table -> normalize transforms feeding its sink.
        let mut by_table: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut dropped_inputs: Vec<String> = vec![
            "\"enrichment_ingest_prepare.dropped\"".to_string(),
            "\"enrichment_router._unmatched\"".to_string(),
        ];
        let mut seen_sources: std::collections::HashSet<String> = std::collections::HashSet::new();

        for p in parsers {
            // NAN-1151: one normalize transform per `enrich_source`, so multiple
            // sources of the same kind (e.g. `ad` + `entra`, both identity) each
            // carry their own VRL. The route name + transform suffix go through
            // the same `enrichment_route_name` the router uses, so the
            // `enrichment_router.<source>` input always resolves. MUST key on the
            // same field the router emits routes for (`enrich_source`) — a parser
            // without one produces neither a route nor a transform here, so a
            // missing source can't strand a transform on a dangling router input.
            let source = match p.enrich_source.as_deref().filter(|s| !s.is_empty()) {
                Some(s) => s,
                None => {
                    tracing::warn!(
                        parser = %p.name,
                        "enrichment parser has no enrich_source; skipping (no lane route)"
                    );
                    continue;
                }
            };
            let route = super::router::enrichment_route_name(source);
            // Skip duplicate sources rather than emit a duplicate transform name
            // that would break the Vector reload.
            if !seen_sources.insert(route.clone()) {
                continue;
            }
            let transform = format!("enrichment_normalize_{route}");
            let vrl = p.normalize_vrl.as_deref().unwrap_or("");
            let table = p
                .target_table
                .as_deref()
                .unwrap_or("user_registry")
                .to_string();

            out.push_str(&Self::normalize_transform_block(&transform, &route, vrl));

            by_table
                .entry(table)
                .or_default()
                .push(format!("\"{transform}\""));
            dropped_inputs.push(format!("\"{transform}.dropped\""));
        }

        for (table, inputs) in &by_table {
            // Sanitize the sink component id (a db-qualified or hyphenated
            // target_table would otherwise produce an invalid Vector component
            // name). `user_registry` is unchanged; the `table =` value stays raw.
            let sink = format!("clickhouse_{}", Self::safe_name(table));
            out.push_str(&format!(
                "[sinks.{sink}]\n\
                 type = \"clickhouse\"\n\
                 inputs = [{inputs}]\n\
                 endpoint = \"${{CLICKHOUSE_URL:-http://clickhouse:8123}}\"\n\
                 database = \"${{CLICKHOUSE_DATABASE:-nanosiem}}\"\n\
                 table = \"{table}\"\n\
                 auth.strategy = \"basic\"\n\
                 auth.user = \"${{CLICKHOUSE_USER:-nanosiem}}\"\n\
                 auth.password = \"${{CLICKHOUSE_PASSWORD:-nanosiem}}\"\n\
                 compression = \"gzip\"\n\
                 date_time_best_effort = true\n\
                 skip_unknown_fields = true\n\n\
                 [sinks.{sink}.buffer]\n\
                 type = \"disk\"\n\
                 max_size = \"${{VECTOR_DISK_BUFFER_MAX_BYTES:-268435488}}\"\n\
                 when_full = \"block\"\n\
                 {ack}\n\
                 [sinks.{sink}.acknowledgements]\n\
                 enabled = false\n\n\
                 [sinks.{sink}.batch]\n\
                 max_events = 1000\n\
                 timeout_secs = 5\n\n\
                 [sinks.{sink}.request]\n\
                 concurrency = \"${{VECTOR_CLICKHOUSE_REQUEST_CONCURRENCY:-6}}\"\n\
                 timeout_secs = 60\n\
                 retry_initial_backoff_secs = 1\n\
                 retry_max_duration_secs = 60\n\n",
                inputs = inputs.join(", "),
                ack = ack_durability_line(ack_durability()),
            ));
        }

        // NAN-3483: identity records whose source has no normalizer.
        out.push_str(&Self::unrouted_identity_transform_block());
        dropped_inputs.extend(Self::unrouted_identity_dead_letter_inputs());
        out.push_str(&format!(
            "[transforms.enrichment_dead_letter_record]\n\
             type = \"remap\"\n\
             inputs = [{}]\n\
             source = '''\n\
             raw_content = encode_json(.)\n\
             source_info = encode_json({{\n\
                 \"source\": to_string(.source) ?? \"\",\n\
                 \"kind\": to_string(.kind) ?? \"\"\n\
             }})\n\
             . = {{\n\
                 \"id\": uuid_v7(),\n\
                 \"timestamp\": now(),\n\
                 \"error_type\": \"enrichment_dead_letter\",\n\
                 \"error_message\": \"push-enrichment record rejected by decoding, routing, or normalization\",\n\
                 \"raw_content\": raw_content,\n\
                 \"source_info\": source_info\n\
             }}\n\
             '''\n\n\
             [sinks.enrichment_dead_letter]\n\
             type = \"clickhouse\"\n\
             inputs = [\"enrichment_dead_letter_record\"]\n\
             endpoint = \"${{CLICKHOUSE_URL:-http://clickhouse:8123}}\"\n\
             database = \"${{CLICKHOUSE_DATABASE:-nanosiem}}\"\n\
             table = \"ingestion_errors\"\n\
             auth.strategy = \"basic\"\n\
             auth.user = \"${{CLICKHOUSE_USER:-nanosiem}}\"\n\
             auth.password = \"${{CLICKHOUSE_PASSWORD:-nanosiem}}\"\n\
             compression = \"gzip\"\n\
             date_time_best_effort = true\n\
             skip_unknown_fields = true\n\n\
             [sinks.enrichment_dead_letter.buffer]\n\
             type = \"disk\"\n\
             max_size = \"${{VECTOR_DISK_BUFFER_MAX_BYTES:-{VECTOR_DISK_BUFFER_MIN_BYTES}}}\"\n\
             when_full = \"block\"\n\
             {}\n\
             [sinks.enrichment_dead_letter.acknowledgements]\n\
             enabled = false\n\n\
             [sinks.enrichment_dead_letter.batch]\n\
             max_events = 1000\n\
             timeout_secs = 5\n\n\
             [sinks.enrichment_dead_letter.request]\n\
             concurrency = \"${{VECTOR_CLICKHOUSE_REQUEST_CONCURRENCY:-6}}\"\n\
             timeout_secs = 60\n\
             retry_initial_backoff_secs = 1\n\
             retry_max_duration_secs = 60\n",
            dropped_inputs.join(", "),
            ack_durability_line(ack_durability()),
        ));

        out
    }

    /// Send Vector a reload signal, best effort.
    ///
    /// Returns the mechanism that accepted the signal, or `None` when no
    /// explicit method worked — which is the NORMAL case for the open-edition
    /// compose topology, where the api image ships without a docker CLI and
    /// Vector reloads from its own `--watch-config` watcher. `None` therefore
    /// is not a failure on its own; it only becomes one when nothing
    /// acknowledges the reload either (see [`reload_outcome`]).
    async fn deliver_reload_signal(&self) -> Result<&'static str, String> {
        deliver_reload_signal().await
    }

    /// Signal Vector to reload its configuration and confirm that it did.
    ///
    /// NAN-2305: this used to end in an unconditional `Ok(())` with the comment
    /// "Vector will auto-reload if using --watch-config". That made a failed
    /// reload indistinguishable from a successful one, which in turn made the
    /// rollback branches in the log-source and parser deploy paths unreachable.
    /// The verdict now comes from Vector itself — see [`ReloadCounters`] for the
    /// protocol and [`reload_outcome`] for how the cases are graded.
    pub async fn reload_vector(&self) -> Result<(), VectorConfigError> {
        self.reload_vector_graded().await.1
    }

    /// NAN-5298 follow-up (review): the reload after RESTORING a previous
    /// config (a rollback). It waits only the configured base window and
    /// never for a delivered reload's outcome, so a wedged Vector cannot hold
    /// the deploy lock for a second ceiling on top of the forward wait.
    pub async fn reload_vector_after_rollback(&self) -> Result<(), VectorConfigError> {
        self.reload_vector_graded_as(ReloadMode::Rollback, None).await.1
    }

    /// [`Self::reload_vector`] plus the raw acknowledgement, so a caller can
    /// tell a definitive refusal ([`ReloadAck::Rejected`]: roll back) from an
    /// unconfirmed reload (Vector down or slow: keep what was written).
    ///
    /// NAN-4952: where Vector reads the tree the api writes (the shared-volume
    /// topology, see [`activation_marker_enabled`]) this uses NAN-4936's
    /// correlated activation marker: a uniquely named component is written next
    /// to the change, and only a topology that contains THIS change can run it.
    /// Parser deploys used to grade the global reload counters only, which a
    /// concurrent unrelated reload (a source-config deploy, the watcher picking
    /// up an earlier write) can satisfy or spoil. The marker is written after
    /// the baseline is taken, so a reload the watcher already attempted on the
    /// promoted files does not count either way: only the marker's reload does.
    async fn reload_vector_graded(&self) -> (ReloadAck, Result<(), VectorConfigError>) {
        self.reload_vector_graded_as(ReloadMode::Forward, None).await
    }

    /// `tree_before`: NAN-5611, the tree's fingerprint before the caller's
    /// writes; with it, a render that changed nothing Vector already runs
    /// sends no reload ([`vector_runs_unchanged_tree`]).
    async fn reload_vector_graded_as(
        &self,
        mode: ReloadMode,
        tree_before: Option<&str>,
    ) -> (ReloadAck, Result<(), VectorConfigError>) {
        // NAN-5133: role split grades by the ingest hosts, never by a local
        // signal (there is no local Vector to signal or scrape).
        if let Some(publisher) = super::remote_delivery::active_publisher() {
            let result = super::remote_delivery::deliver(publisher.as_ref()).await;
            return match super::remote_delivery::grade_delivery(&result) {
                super::remote_delivery::Graded::Live => (ReloadAck::Accepted, Ok(())),
                super::remote_delivery::Graded::Rejected(message) => {
                    (ReloadAck::Rejected, Err(VectorConfigError::ReloadFailed(message)))
                }
                // Not a success, and not a rollback either: the generation is
                // published and hosts may still apply it.
                super::remote_delivery::Graded::Unconfirmed(message) => (
                    ReloadAck::NotAcknowledged,
                    Err(VectorConfigError::ReloadUnconfirmed(message)),
                ),
            };
        }
        // NAN-5267: Kubernetes. The api only renders and publishes; Vector
        // pods pull the generation. No signal to send, nothing local to grade.
        if local_reload_disabled() {
            tracing::info!("Vector config {PULL_DELIVERY_NOTE}");
            return (ReloadAck::VerificationDisabled, Ok(()));
        }
        let probe = match mode {
            ReloadMode::Forward => ReloadAckProbe::from_env_for(&self.config_dir),
            ReloadMode::Rollback => ReloadAckProbe::for_rollback(),
        };
        // NAN-5611: a render that left the tree as Vector runs it (every api
        // restart without a config change) sends no reload. Forward only: a
        // rollback always reloads.
        if mode == ReloadMode::Forward && vector_runs_unchanged_tree(&self.config_dir, tree_before).await {
            tracing::info!("Vector already runs this config (unchanged); no reload signal");
            return (ReloadAck::Accepted, Ok(()));
        }
        let marker = activation_marker_enabled().then(|| ActivationMarker {
            id: uuid::Uuid::new_v4().simple().to_string(),
            path: self
                .config_dir
                .join("sources")
                .join("configs")
                .join(ACTIVATION_MARKER_FILE),
            tree: None,
        });

        // Snapshot BEFORE anything else, including the filesystem-sync sleep.
        // The config is already on disk by the time this is called and a
        // `--watch-config` Vector can pick it up unprompted, so every
        // millisecond between the write and this read is a window in which the
        // acknowledgement we are about to wait for has already been counted.
        // (Vector debounces config-file events by ~1s and `internal_metrics`
        // only exports every `scrape_interval_secs`, so in practice the
        // snapshot lands first — reading early is the only defence available
        // from here, and it costs nothing.)
        let before = match probe.as_ref() {
            Some(probe) => probe.read().await,
            None => None,
        };

        // The marker goes in whenever acknowledgement is checked: even with
        // no counter baseline (a transient scrape failure), the marker going
        // live is proof of acceptance (NAN-5298 review).
        let marker = match (marker, probe.as_ref()) {
            (Some(mut marker), Some(_)) => {
                marker.tree = super::tree_write::tree_fingerprint(&self.config_dir).await;
                match write_marker(&marker).await {
                    Ok(()) => Some(marker),
                    Err(error) => {
                        tracing::warn!(%error, "could not write the activation marker; grading this reload by the global counters");
                        None
                    }
                }
            }
            _ => None,
        };

        // Give the filesystem a moment to sync (helps with Docker volume mounts)
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        let delivery = self.deliver_reload_signal().await;
        let mut probe = probe;
        if let Some(probe) = probe.as_mut() {
            probe.arm_for_delivery(delivery.is_ok(), mode);
        }

        let ack = match (probe.as_ref(), before, marker.as_ref()) {
            (Some(probe), Some(before), Some(marker)) => {
                probe.await_marker(before, &marker.component_id()).await
            }
            (Some(probe), None, Some(marker)) => {
                probe.await_marker_unbaselined(&marker.component_id()).await
            }
            (Some(probe), Some(before), None) => probe.await_ack(before).await,
            // Configured but unreadable: no baseline means no comparison, and a
            // missing baseline must not be read as a missing reload.
            (Some(_), None, None) => ReloadAck::Unverifiable,
            (None, _, _) => ReloadAck::VerificationDisabled,
        };

        (
            ack,
            with_delivery_reason(reload_outcome(delivery.as_ref().ok().copied(), ack), &delivery),
        )
    }

    /// Deploy parsers and reload Vector (serialized via deploy lock)
    ///
    /// Acquires the deploy mutex to prevent concurrent deploys from corrupting
    /// config or overwriting each other's backups. All config files are written
    /// atomically before a single reload signal is sent.
    ///
    /// Note the shape: unlike `LogSourceService::deploy` /
    /// `ParserService::deploy_parser`, this writes STRAIGHT INTO the active tree
    /// with no staging, no `vector validate`, and no backup to roll back to. The
    /// reload gate (NAN-2305) now at least reports when Vector refuses the
    /// result, but the previous config is gone by then. Callers that can afford
    /// the full pipeline should use the staged path.
    /// Callers that must take the lock BEFORE their first mutation of the
    /// active tree (log-source deletion, NAN-2305) drive `deploy_parsers` and
    /// `reload_vector` themselves under a [`Self::lock_deploys`] guard — the
    /// mutex is not reentrant, so this wrapper would deadlock there.
    ///
    /// NAN-4952: no longer without a way back. The active tree is snapshotted
    /// first; a write that fails partway, or a config Vector definitively
    /// REFUSES, is restored from that snapshot, so the rejected files never stay
    /// in the watched directory to poison every later reload. An unconfirmed
    /// reload (Vector down or still starting, e.g. at boot) keeps the new tree:
    /// it may well be loaded, and reverting it would undo upgrades such as the
    /// NAN-4953 re-render.
    pub async fn deploy_and_reload(&self, parsers: &[Parser]) -> Result<(), VectorConfigError> {
        let _guard = self.lock_deploys().await;
        self.deploy_and_reload_locked(parsers).await
    }

    /// [`Self::deploy_and_reload`] for a caller that already holds the guard
    /// from [`Self::lock_deploys`] (NAN-5132: undeploy and deploy-all take the
    /// lock before they read the enabled set). The mutex is not reentrant.
    pub async fn deploy_and_reload_locked(
        &self,
        parsers: &[Parser],
    ) -> Result<(), VectorConfigError> {
        self.deploy_and_reload_locked_graded(parsers).await.map_err(|failure| failure.error)
    }

    /// NAN-5678: [`Self::deploy_and_reload_locked`], saying whether the new
    /// tree stayed in place after a failure. `tree_kept: false` means this
    /// deploy did not take effect: the write failed, or Vector refused the
    /// tree and the snapshot was put back. `tree_kept: true` means it may well
    /// be live (Vector down, slow, or not confirming), which a caller that
    /// pairs the render with a database change must not treat as a refusal.
    pub async fn deploy_and_reload_locked_graded(
        &self,
        parsers: &[Parser],
    ) -> Result<(), DeployReloadFailure> {
        // NAN-5611: the tree as it was before this render (backups and
        // staging are outside it).
        let tree_before = super::tree_write::tree_fingerprint(&self.config_dir).await;
        let backup = match self.backup_current().await {
            Ok(generation) => Some(generation),
            Err(error) => {
                tracing::warn!(%error, "could not snapshot the active Vector config; this deploy cannot roll back");
                None
            }
        };
        // NAN-5564: a change to a running disk-buffered sink is applied by a
        // controlled restart, never a hot reload (see `pipeline_gate`). The
        // hold keeps the restarted Vector waiting until the tree is written.
        let hold = self.stop_vector_for_buffer_change(parsers).await;
        let restarting = hold.is_some();
        let identity_recorded = self
            .write_tree_under_hold(
                parsers,
                backup.as_ref(),
                hold,
                super::pipeline_gate::pipeline_identity(),
            )
            .await
            .map_err(|error| DeployReloadFailure { error, tree_kept: false })?;
        // A gated or restarting Vector starts on this tree; there is no reload
        // to wait for. Waiting would hold the deploy lock that the entrypoint
        // takes before it starts Vector, delaying the reopen by the whole wait.
        if (identity_recorded || restarting) && !local_vector_running().await {
            tracing::info!("Vector is not running (gated or restarting); it starts on the config just written");
            self.refresh_backup_after_change(tree_before.as_deref()).await;
            return Ok(());
        }
        let (ack, result) = self
            .reload_vector_graded_as(ReloadMode::Forward, tree_before.as_deref())
            .await;
        let rejected = result.is_err() && ack == ReloadAck::Rejected;
        if rejected {
            if identity_recorded {
                // The restored tree is another identity's: gate it again.
                super::pipeline_gate::clear_identity(&self.config_dir).await;
            }
            self.restore_after_failed_deploy(backup.as_ref(), true).await;
        }
        if result.is_ok() {
            self.refresh_backup_after_change(tree_before.as_deref()).await;
        }
        result.map_err(|error| DeployReloadFailure { error, tree_kept: !rejected })
    }

    /// NAN-5611: after a deploy that CHANGED the tree went live, snapshot the
    /// new tree now, while Vector is taking the change anyway. Vector watches
    /// the whole dynamic volume (backups included), so leaving the snapshot one
    /// deploy behind made the next unchanged render (the next api restart)
    /// rewrite it and Vector reload for nothing. Only after the change is live:
    /// until then the snapshot must stay the pre-deploy tree (the rollback
    /// target). Best effort; the next deploy snapshots again as before.
    async fn refresh_backup_after_change(&self, tree_before: Option<&str>) {
        if tree_before.is_some()
            && super::tree_write::tree_fingerprint(&self.config_dir).await.as_deref() == tree_before
        {
            return;
        }
        if let Err(error) = self.backup_current().await {
            tracing::warn!(%error, "could not refresh the Vector config snapshot after the deploy; the next deploy takes it");
        }
    }

    /// NAN-5564: the order a gated or held Vector depends on: write the tree
    /// (restoring the snapshot when that fails), record the identity it was
    /// rendered for, and only THEN release the hold, so a Vector starting the
    /// moment the hold goes always finds a complete tree. `Ok(true)` when the
    /// recorded identity changed.
    pub(super) async fn write_tree_under_hold(
        &self,
        parsers: &[Parser],
        backup: Option<&super::backup::BackupGeneration>,
        hold: Option<super::pipeline_gate::VectorHold>,
        identity: Option<String>,
    ) -> Result<bool, VectorConfigError> {
        if let Err(error) = self.deploy_parsers(parsers).await {
            self.restore_after_failed_deploy(backup, false).await;
            drop(hold);
            return Err(error);
        }
        let recorded = match identity {
            Some(identity) => self.record_pipeline_identity(&identity).await,
            None => false,
        };
        drop(hold);
        Ok(recorded)
    }

    /// NAN-5564 release review (P2-2): the parsers a full render can keep when
    /// some of them cannot be rendered. Leaves out every parser that makes
    /// `deploy_parsers` refuse the whole tree: both sides of a source_type
    /// claim collision or of a generated-identifier collision, and a parser
    /// whose generated config fails the guard. Returns the kept parsers and
    /// the names of the left-out ones (sorted).
    pub(crate) fn renderable_subset(&self, parsers: &[Parser]) -> (Vec<Parser>, Vec<String>) {
        let safe = self.render_safe_parsers(parsers);
        let log_parsers: Vec<Parser> = safe.iter().filter(|p| p.kind != "enrichment").cloned().collect();
        let mut skipped: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for collision in super::router::find_source_type_collisions(&log_parsers) {
            skipped.extend(collision.parsers);
        }
        for collision in nanosiem_core::vector_naming::find_identity_collisions(
            log_parsers.iter().map(|p| (p.id, Self::safe_name(&p.name), p.name.clone())),
        ) {
            skipped.extend(collision.names);
        }
        for parser in log_parsers.iter().filter(|p| p.enabled) {
            if self.guarded_parser_config(parser).is_err() {
                skipped.insert(parser.name.clone());
            }
        }
        let kept = safe.into_iter().filter(|p| !skipped.contains(&p.name)).collect();
        (kept, skipped.into_iter().collect())
    }

    /// NAN-5564 release review: after the api's boot render wrote the tree,
    /// make the identity marker name this api's identity (never before the
    /// tree). NAN-5611: written only when it does not already say exactly
    /// that; a failure is returned so the boot retry can report it.
    pub async fn rewrite_pipeline_identity(&self) -> std::io::Result<()> {
        if let Some(identity) = super::pipeline_gate::pipeline_identity() {
            if let Err(error) = super::pipeline_gate::rewrite_identity(&self.config_dir, &identity).await {
                tracing::error!(
                    %error,
                    errno = error.raw_os_error(),
                    path = %self.pipeline_identity_path().display(),
                    %identity,
                    "could not rewrite the pipeline identity after the boot render"
                );
                return Err(error);
            }
            // NAN-5657: recorded, so any stall record (beside it or in the
            // data directory, from this or an earlier release) is resolved.
            nanosiem_core::siem_health::vector_pipeline_gate::clear_stall(&self.pipeline_identity_path()).await;
        }
        Ok(())
    }

    /// NAN-5611: the identity this api renders for (`NANO_PIPELINE_IDENTITY`).
    pub fn pipeline_identity(&self) -> Option<String> {
        super::pipeline_gate::pipeline_identity()
    }

    /// NAN-5611: the file the Vector entrypoint's pipeline gate reads.
    pub fn pipeline_identity_path(&self) -> std::path::PathBuf {
        super::pipeline_gate::identity_path(&self.config_dir)
    }

    /// NAN-5564 review: is a gated Vector still waiting for this api to render
    /// the tree for its pipeline identity? `false` when no identity is set.
    pub async fn pipeline_identity_pending(&self) -> bool {
        match super::pipeline_gate::pipeline_identity() {
            Some(identity) => {
                super::pipeline_gate::recorded_identity(&self.config_dir).await.as_deref()
                    != Some(identity.as_str())
            }
            None => false,
        }
    }

    /// NAN-5564: record the pipeline identity this api rendered the tree for,
    /// so the Vector entrypoint's gate lets a Vector of the same identity
    /// start. `true` when the recorded identity changed.
    async fn record_pipeline_identity(&self, identity: &str) -> bool {
        match super::pipeline_gate::record_identity(&self.config_dir, identity).await {
            Ok(changed) => {
                if changed {
                    tracing::info!(%identity, "Vector config rendered for this pipeline identity; a gated Vector may start");
                }
                // NAN-5657: the identity is recorded; no stall record stands.
                nanosiem_core::siem_health::vector_pipeline_gate::clear_stall(&self.pipeline_identity_path()).await;
                changed
            }
            Err(error) => {
                tracing::error!(%error, %identity, "could not record the pipeline identity; a gated Vector keeps refusing ingest until a deploy records it");
                false
            }
        }
    }

    /// NAN-5564: when this deploy would change the buffer settings of a
    /// disk-buffered sink that a local Vector is running, stop that Vector
    /// gracefully first and hold its restart. `None` means "deliver as
    /// before" (a hot reload): no local Vector, no buffer change, or a Vector
    /// container whose responder predates the stop request.
    async fn stop_vector_for_buffer_change(
        &self,
        parsers: &[Parser],
    ) -> Option<super::pipeline_gate::VectorHold> {
        use super::pipeline_gate as gate;
        if local_reload_disabled() || super::remote_delivery::active_publisher().is_some() {
            return None;
        }
        let root = validation_dir()?;
        if !responder_heartbeat_fresh(&root, std::time::SystemTime::now()).await {
            return None;
        }
        // Buffer settings only change with the rendered identity (release,
        // ack durability, fan-in slots). Without an identity (dev compose)
        // every deploy is checked.
        if let Some(identity) = gate::pipeline_identity() {
            if gate::recorded_identity(&self.config_dir).await.as_deref() == Some(identity.as_str()) {
                return None;
            }
        }
        let probe = ReloadAckProbe::from_env()?;
        probe.read_body().await?; // no running Vector holds a buffer lock
        let changed = match self.candidate_buffer_changes(parsers).await {
            Ok(changed) => changed,
            Err(error) => {
                tracing::warn!(%error, "could not render a candidate to compare sink buffers; delivering as a reload");
                return None;
            }
        };
        if changed.is_empty() {
            return None;
        }
        let hold = match gate::VectorHold::place(&root).await {
            Ok(hold) => hold,
            Err(error) => {
                tracing::warn!(%error, ?changed, "could not hold Vector's restart; delivering the buffer change as a reload");
                return None;
            }
        };
        if let Err(reason) = gate::request_stop_in(&root, gate::STOP_REQUEST_TIMEOUT).await {
            tracing::warn!(%reason, ?changed, "Vector cannot be restarted for this buffer change; delivering it as a reload, which Vector may fail to apply (it then restarts)");
            return None;
        }
        tracing::info!(?changed, "sink buffer settings change: stopping Vector gracefully and restarting it on the new config instead of a hot reload");
        let deadline = tokio::time::Instant::now() + gate::STOP_WAIT;
        while probe.read_body().await.is_some() {
            if tokio::time::Instant::now() >= deadline {
                tracing::warn!(?changed, "Vector did not stop within {:?}; writing the new config anyway", gate::STOP_WAIT);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        Some(hold)
    }

    /// Disk-buffered sinks whose buffer settings this deploy would change,
    /// from a render of `parsers` into a scratch tree.
    pub(super) async fn candidate_buffer_changes(&self, parsers: &[Parser]) -> Result<Vec<String>, VectorConfigError> {
        use super::pipeline_gate as gate;
        let scratch = tempfile::tempdir()?;
        // Fetch parsers render only when their source-config route exists.
        let configs = scratch.path().join("sources").join("configs");
        fs::create_dir_all(&configs).await?;
        if let Ok(mut entries) = fs::read_dir(self.config_dir.join("sources").join("configs")).await {
            while let Ok(Some(entry)) = entries.next_entry().await {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) == Some("toml") {
                    let _ = fs::copy(&path, configs.join(entry.file_name())).await;
                }
            }
        }
        let candidate = VectorConfigManager::new(scratch.path());
        candidate.deploy_parsers(parsers).await?;
        let live = gate::buffer_sections_in(&self.parsers_dir).await;
        let next = gate::buffer_sections_in(&candidate.parsers_dir).await;
        Ok(gate::changed_disk_buffers(&live, &next))
    }

    /// Put the snapshot taken for this attempt back (and reload Vector onto it
    /// when it was signalled). Best effort and loud: the caller already returns
    /// the deploy's own error.
    async fn restore_after_failed_deploy(
        &self,
        backup: Option<&super::backup::BackupGeneration>,
        reload: bool,
    ) {
        let Some(backup) = backup else {
            tracing::error!("deploy failed and no snapshot was taken; the active Vector config was NOT rolled back");
            return;
        };
        match self.restore_backup(backup).await {
            Ok(()) => {
                tracing::warn!("deploy failed; restored the previous Vector config");
                if reload {
                    if let Err(error) = self.reload_vector_after_rollback().await {
                        tracing::error!(%error, "reload after restoring the previous Vector config failed");
                    }
                }
            }
            Err(error) => tracing::error!(%error, "deploy failed and restoring the previous Vector config also failed"),
        }
    }

    /// Hold the deploy mutex across a caller-owned sequence.
    ///
    /// NAN-2297: the stage → validate → backup → promote → reload sequences in
    /// `LogSourceService::deploy` and `ParserService::deploy_parser` are a single
    /// critical section, but each step used to take (or skip) the lock on its
    /// own. Two concurrent deploys therefore shared one staging directory and
    /// could clean, promote, or — since NAN-2296 — DELETE each other's files.
    ///
    /// Returns an owned guard so callers can hold it across their whole
    /// sequence. The mutex is not reentrant: anything called while holding this
    /// must be a `*_locked` variant, never the public self-locking wrapper.
    ///
    /// NAN-4953: also holds the cross-process config-dir lock shared with the
    /// Vector entrypoint's migration (see `config_lock`).
    pub async fn lock_deploys(&self) -> super::config_lock::DeployGuard {
        super::config_lock::DeployGuard::acquire(self.deploy_lock.clone(), &self.config_dir).await
    }

    /// Every source as it is safe to render, logging each degraded part
    /// ([`Self::render_safe_parser`]). Persisting the operator-facing note is
    /// the caller's job (it owns the database; see `ParserService`).
    ///
    /// NAN-6180: a cold render compiles every parser here, so the checks run on
    /// up to [`RENDER_WORKERS`] threads. Each source is checked on its own; the
    /// sources and their notes come out in the order they went in.
    pub(crate) fn render_safe_parsers(&self, parsers: &[Parser]) -> Vec<Parser> {
        in_order(parsers, |parser| self.render_safe_parser(parser))
            .into_iter()
            .zip(parsers)
            .map(|((safe, notes), parser)| {
                for note in &notes {
                    tracing::warn!(
                        target: "security",
                        log_source_id = %parser.id,
                        log_source = %parser.name,
                        "{note}"
                    );
                }
                safe
            })
            .collect()
    }

    /// One source as it is safe to render, plus the operator-facing notes.
    ///
    /// Two layers, so the deploy guard can never fail the whole render because
    /// of one tenant source (NAN-5057):
    ///
    /// 1. [`crate::parsers::vrl_safety::quarantine`] checks the STORED text
    ///    (allowlist compile, read-only condition) and degrades the failing
    ///    part.
    /// 2. The result is RENDERED and run through the same deploy guard the
    ///    writer uses. Anything the guard still refuses (a pattern the guard
    ///    rejects that the validator accepts, a plan the runtime cannot run,
    ///    a renderer rewrite) quarantines the whole source; if even that
    ///    document is refused, the source is not rendered at all.
    pub(crate) fn render_safe_parser(&self, parser: &Parser) -> (Parser, Vec<String>) {
        use crate::parsers::vrl_safety::{quarantine, quarantined_whole, shorten};
        let (safe, mut notes) = quarantine(parser);
        if safe.kind == "enrichment" || !safe.enabled {
            return (safe, notes);
        }
        let Err(reason) = self.guarded_parser_config(&safe) else {
            return (safe, notes);
        };
        let whole = quarantined_whole(&safe);
        notes.push(format!(
            "Parser quarantined: the generated config failed the deploy check ({}). Events are stored unparsed as parse failures until the source is fixed and published.",
            shorten(&reason.to_string())
        ));
        match self.guarded_parser_config(&whole) {
            Ok(_) => (whole, notes),
            Err(reason) => {
                let mut off = whole;
                off.enabled = false;
                notes.push(format!(
                    "Source not deployed: even its quarantined config failed the deploy check ({}).",
                    shorten(&reason.to_string())
                ));
                (off, notes)
            }
        }
    }

    /// Render a complete parser tree without signaling a live Vector process.
    /// Used by the DB-backed publication reconciler, which renders into an
    /// isolated directory before the revision CAS makes it visible.
    pub async fn render_parsers(&self, parsers: &[Parser]) -> Result<(), VectorConfigError> {
        let _guard = self.lock_deploys().await;
        self.deploy_parsers(parsers).await
    }

    /// Is Vector alive? LIVENESS ONLY — this says nothing about which config it
    /// is running.
    ///
    /// NAN-2305: read that limitation literally. Every probe below is satisfied
    /// by a Vector that REJECTED the config this deploy just published and kept
    /// serving the previous topology — rejection is not a crash, the process
    /// stays up and its endpoints stay green. Treating a pass here as "the
    /// deploy is live" is what let a frozen pipeline sit behind a successful
    /// deployment record. Acceptance is proven separately, and only, by the
    /// reload-counter gate in [`Self::reload_vector`]; this answers the
    /// narrower question that follows it — "did applying the config kill
    /// Vector?".
    pub async fn check_vector_health(&self) -> bool {
        // Method 1: the internal-metrics exporter. Preferred over the two
        // process checks because it proves Vector is still *serving*, not just
        // that a PID exists, and over the curl below because it needs no curl
        // binary in the api image and its URL is the one deployments already
        // have to configure for the reload gate.
        if let Some(probe) = ReloadAckProbe::from_env() {
            if probe.read().await.is_some() {
                return true;
            }
        }

        // Method 2: Check Vector's API health endpoint (requires --api flag)
        let api_url = std::env::var("VECTOR_API_URL")
            .unwrap_or_else(|_| "http://localhost:8686/health".to_string());

        // curl's own --max-time bounds the request, but not a curl that never
        // execs or wedges before the transfer starts, so it gets a deadline too.
        let mut curl = Command::new("curl");
        curl.args(["-sf", "--max-time", "2", &api_url]);
        if let Ok(output) = run_bounded(
            curl,
            std::time::Duration::from_secs(5),
            "curl vector health endpoint",
        )
        .await
        {
            if output.status.success() {
                return true;
            }
        }

        // Method 2: Check if Vector process exists (Docker)
        let container_name = std::env::var("VECTOR_CONTAINER_NAME")
            .unwrap_or_else(|_| "nanosiem-vector".to_string());

        let mut docker_health = Command::new("docker");
        docker_health.args(["exec", &container_name, "pgrep", "-x", "vector"]);
        if let Ok(output) = run_bounded(
            docker_health,
            std::time::Duration::from_secs(10),
            "docker exec pgrep vector (health)",
        )
            .await
        {
            if output.status.success() {
                return true;
            }
        }

        // Method 3: Check local process
        #[cfg(unix)]
        {
            let mut pgrep = Command::new("pgrep");
            pgrep.args(["-x", "vector"]);
            if let Ok(output) = run_bounded(
                pgrep,
                std::time::Duration::from_secs(5),
                "pgrep vector (health)",
            )
            .await
            {
                if output.status.success() {
                    return true;
                }
            }
        }

        false
    }

    /// Deploy parsers with post-deploy health verification and auto-rollback.
    ///
    /// After reload, polls Vector health for up to 10 seconds. If Vector becomes
    /// unhealthy (crash from bad config at runtime), automatically restores the
    /// backup config and reloads.
    /// Reload Vector, verify health, and roll back to the existing backup if it
    /// does not come up healthy.
    ///
    /// NAN-2300: this deliberately does NOT take a backup, and does NOT write
    /// config. It replaced `deploy_and_verify`, which did both — and did them in
    /// the wrong order relative to its caller. `ParserService::deploy_parser`
    /// promoted the staged tree and only then called that helper, whose first
    /// act was `backup_current()`. The backup therefore captured the config that
    /// had just been published, so a failed health check "rolled back" to the
    /// deployment that was failing. It also re-ran `deploy_parsers`, rewriting
    /// the tree promotion had already published from the validated staging
    /// snapshot.
    ///
    /// Splitting those responsibilities out makes the ordering the caller's, and
    /// visible: back up BEFORE promoting, then call this. The old helper is gone
    /// rather than deprecated so the broken sequence cannot be reintroduced by
    /// reaching for a convenient-looking method.
    ///
    /// Assumes the caller holds the guard from [`Self::lock_deploys`] — the
    /// mutex is not reentrant.
    /// `backup` is the generation returned by the caller's `backup_current`, or
    /// `None` when that snapshot failed. `None` means no rollback is attempted:
    /// restoring a leftover from an earlier attempt is not a rollback, and when
    /// that leftover is an empty first-install backup it deletes a live config.
    pub async fn reload_and_verify_locked(
        &self,
        backup: Option<&super::backup::BackupGeneration>,
    ) -> Result<(), VerifyFailure> {
        // Single reload after all files are in place (fixes multi-file race).
        // A reload that fails outright also warrants a rollback — the promoted
        // config is on disk and Vector may pick it up later (--watch-config).
        // This used to `?` straight out, leaving the new tree live while the
        // caller recorded a rollback that never ran.
        if let Err(reload_err) = self.reload_vector().await {
            // NAN-5133 review M2: role split, published but unconfirmed. The
            // API's own tree is not what Vector runs, so restoring it would
            // change nothing on the hosts; report it as not live instead.
            if matches!(reload_err, VectorConfigError::ReloadUnconfirmed(_)) {
                return Err(VerifyFailure {
                    error: reload_err,
                    rolled_back: false,
                });
            }
            tracing::error!("Vector reload failed — rolling back to previous config");
            let Some(backup) = backup else {
                tracing::error!(
                    "No snapshot was taken for this deploy — not rolling back. The promoted \
                     config is live and manual intervention is required."
                );
                return Err(VerifyFailure {
                    error: reload_err,
                    rolled_back: false,
                });
            };
            let rolled_back = match self.restore_backup(backup).await {
                Ok(()) => {
                    let _ = self.reload_vector_after_rollback().await;
                    true
                }
                Err(restore_err) => {
                    tracing::error!(
                        "Rollback after failed reload also failed: {}. Manual intervention required.",
                        restore_err
                    );
                    false
                }
            };
            return Err(VerifyFailure {
                error: reload_err,
                rolled_back,
            });
        }

        // NAN-5133: in role split the consumers already proved Vector loaded
        // the generation on each ingest host; there is no local Vector to poll,
        // and polling one would "fail" and roll back an installed deploy.
        if super::remote_delivery::active_publisher().is_some() {
            return Ok(());
        }

        // Post-deploy health polling: check every 500ms for 10 seconds.
        //
        // NAN-5132: the first check runs immediately. The reload was just
        // acknowledged through Vector's own metrics endpoint (with the
        // activation marker, only after the new topology had run long enough
        // to emit an event), so a live Vector answers at once and the fixed
        // 500ms sleep before the first check only added latency to every
        // deploy. As before, the loop ends at the first healthy answer and a
        // Vector that is down keeps failing it until the rollback below.
        let mut healthy = false;
        for attempt in 0..20 {
            if attempt > 0 {
                tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;
            }
            if self.check_vector_health().await {
                healthy = true;
                tracing::debug!("Vector health check passed (attempt {})", attempt + 1);
                break;
            }
            tracing::debug!("Vector health check failed (attempt {}/20)", attempt + 1);
        }

        if !healthy {
            tracing::error!("Vector unhealthy after deploy — auto-rolling back to previous config");

            // Restore backup — only the one taken for this attempt.
            let Some(backup) = backup else {
                tracing::error!(
                    "Vector unhealthy after deploy, and no snapshot was taken for this attempt — \
                     not rolling back. Manual intervention required."
                );
                return Err(VerifyFailure {
                    error: VectorConfigError::ReloadFailed(
                        "Vector became unhealthy after config deploy, and no rollback target was recorded for this attempt. Check Vector logs and config manually.".to_string()
                    ),
                    rolled_back: false,
                });
            };
            if let Err(restore_err) = self.restore_backup(backup).await {
                tracing::error!(
                    "Auto-rollback failed: {}. Manual intervention required.",
                    restore_err
                );
                return Err(VerifyFailure {
                    error: VectorConfigError::ReloadFailed(
                        "Vector unhealthy after deploy and auto-rollback failed. Check Vector logs and config manually.".to_string()
                    ),
                    rolled_back: false,
                });
            }

            // Reload with restored config
            if let Err(reload_err) = self.reload_vector_after_rollback().await {
                tracing::error!("Reload after rollback failed: {}", reload_err);
            }

            // Verify rollback restored health
            tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;
            if self.check_vector_health().await {
                tracing::info!("Auto-rollback successful — Vector is healthy with previous config");
            } else {
                tracing::error!(
                    "Vector still unhealthy after rollback — manual intervention required"
                );
            }

            return Err(VerifyFailure {
                error: VectorConfigError::ReloadFailed(
                    "Vector became unhealthy after config deploy. Configuration has been automatically rolled back to the previous config.".to_string()
                ),
                rolled_back: true,
            });
        }

        tracing::info!("Deploy verified — Vector is healthy with new config");
        Ok(())
    }

    /// Get the path to the parsers directory
    pub fn parsers_dir(&self) -> &Path {
        &self.parsers_dir
    }
}

#[cfg(test)]
mod deletion_tests;
#[cfg(test)]
mod future_timestamp_tests;
#[cfg(test)]
mod reload_tests;
#[cfg(test)]
mod responder_signal_tests;
#[cfg(test)]
mod reload_window_tests;
#[cfg(test)]
mod reload_compile_budget_tests;
#[cfg(test)]
mod reload_scaling_render_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod credential_header_tests;
#[cfg(test)]
mod raw_data_credential_tests;
#[cfg(test)]
mod transport_header_tests;
#[cfg(test)]
mod ingest_provenance_tests;
#[cfg(test)]
mod render_contract_tests;
#[cfg(test)]
mod render_safety_tests;
#[cfg(test)]
mod route_prune_tests;
#[cfg(test)]
mod hec_ack_contract_tests;
#[cfg(test)]
mod http_durability_contract_tests;
#[cfg(test)]
mod buffer_budget_contract_tests;
#[cfg(test)]
mod json_ingest_contract_tests;
#[cfg(test)]
mod metrics_scrape_contract_tests;
#[cfg(test)]
mod ack_durability_contract_tests;
#[cfg(test)]
mod placeholder_quoting_contract_tests;

#[cfg(test)]
#[path = "deploy/render_workers_tests.rs"]
mod render_workers_tests;

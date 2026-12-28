// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-2305 — a reload is only "done" when Vector says it is.
//!
//! Every test here pins one half of the same rule: a deploy may report success
//! only on EVIDENCE that Vector loaded the config, never on the assumption that
//! it probably did. Before this, `reload_vector` ended in an unconditional
//! `Ok(())` — so a Vector that rejected the new graph, or that never saw the
//! reload at all, was indistinguishable from one running it.

use super::*;

use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// A Prometheus exposition as Vector's exporter renders it, with the
/// `nanosiem_vector_` namespace from config/vector/92-metrics.toml.
fn metrics_body(reloads: u64, config_failures: u64) -> String {
    format!(
        "# HELP nanosiem_vector_reloaded_total reloaded_total\n\
         # TYPE nanosiem_vector_reloaded_total counter\n\
         nanosiem_vector_reloaded_total{{config_paths=\"/etc/vector\"}} {reloads}\n\
         # TYPE nanosiem_vector_component_errors_total counter\n\
         nanosiem_vector_component_errors_total{{error_type=\"configuration_failed\",stage=\"processing\"}} {config_failures}\n\
         nanosiem_vector_component_errors_total{{error_type=\"writer_failed\",stage=\"sending\"}} 17\n\
         nanosiem_vector_started_total 1\n"
    )
}

/// Probe pointed at a mock server, with timings compressed so a test that has
/// to reach the deadline still finishes in well under a second.
fn probe_for(server: &MockServer) -> ReloadAckProbe {
    probe_at(format!("{}/metrics", server.uri()))
}

fn probe_at(url: String) -> ReloadAckProbe {
    ReloadAckProbe {
        url,
        client: reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(2))
            .build()
            .expect("client"),
        timeout: std::time::Duration::from_millis(300),
        base: std::time::Duration::from_millis(300),
        unreadable_grace: std::time::Duration::from_secs(60),
        max_wait: std::time::Duration::from_millis(300),
        durations: Box::leak(Box::new(ReloadDurations::new())),
        loaded_bytes: 0,
        expect_outcome: false,
        poll_interval: std::time::Duration::from_millis(25),
    }
}

// ---------------------------------------------------------------------------
// Counter parsing
// ---------------------------------------------------------------------------

/// The exporter prefixes the `internal_metrics` namespace, so the names are
/// `nanosiem_vector_*`, not `vector_*`. Matching on the full name would make
/// the counters permanently invisible — which reads exactly like "Vector never
/// acknowledged" and would turn every deploy into a rollback.
#[test]
fn counters_are_matched_by_suffix_under_the_configured_namespace() {
    let counters = parse_reload_counters(&metrics_body(4, 2));
    assert_eq!(counters.reloads, 4.0);
    assert_eq!(counters.config_failures, 2.0);
}

/// Stock Vector (no `namespace =`) exports the same counters unprefixed. Both
/// spellings have to work: the api does not know how the collector it is
/// talking to was configured.
#[test]
fn counters_are_matched_without_a_namespace_prefix() {
    let body = "vector_reloaded_total 9\n\
                vector_component_errors_total{error_type=\"configuration_failed\"} 3\n";
    let counters = parse_reload_counters(body);
    assert_eq!(counters.reloads, 9.0);
    assert_eq!(counters.config_failures, 3.0);
}

/// `component_errors_total` is emitted for every kind of component failure.
/// Only `error_type="configuration_failed"` means "I refused this config" —
/// counting a sink's send errors as a config rejection would roll back healthy
/// deploys whenever ClickHouse hiccuped.
#[test]
fn only_configuration_failures_count_as_a_rejection() {
    let body = "nanosiem_vector_component_errors_total{error_type=\"writer_failed\"} 400\n\
                nanosiem_vector_component_errors_total{error_type=\"parser_failed\"} 12\n";
    let counters = parse_reload_counters(body);
    assert_eq!(counters.config_failures, 0.0);
}

/// `# HELP` / `# TYPE` metadata lines start with the metric name too. Reading a
/// value off them would either panic on the parse or, worse, sum garbage.
#[test]
fn metadata_lines_and_trailing_timestamps_do_not_corrupt_the_counts() {
    let body = "# HELP vector_reloaded_total reloaded_total\n\
                # TYPE vector_reloaded_total counter\n\
                vector_reloaded_total 2 1717171717000\n";
    assert_eq!(parse_reload_counters(body).reloads, 2.0);
}

/// A Vector that has never reloaded exports no `reloaded_total` at all, so the
/// baseline for a first deploy is an absent counter, not a zero one. Reading
/// that as anything but zero breaks the 0 → 1 comparison, which is the ONLY
/// comparison a first-ever deploy gets to make.
#[tokio::test]
async fn the_first_ever_reload_registers_against_an_absent_counter() {
    let fresh = "nanosiem_vector_started_total 1\n";
    let before = parse_reload_counters(fresh);
    assert_eq!(before.reloads, 0.0);
    assert_eq!(before.config_failures, 0.0);

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/metrics"))
        .respond_with(ResponseTemplate::new(200).set_body_string(metrics_body(1, 0)))
        .mount(&server)
        .await;

    assert_eq!(probe_for(&server).await_ack(before).await, ReloadAck::Accepted);
}

// ---------------------------------------------------------------------------
// Acknowledgement
// ---------------------------------------------------------------------------

/// The success counter passing its pre-reload value is the ONLY positive proof
/// that the config we just published is the one Vector is running.
#[tokio::test]
async fn a_moved_success_counter_is_an_acceptance() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/metrics"))
        .respond_with(ResponseTemplate::new(200).set_body_string(metrics_body(5, 0)))
        .mount(&server)
        .await;

    let before = ReloadCounters {
        reloads: 4.0,
        config_failures: 0.0,
    };
    assert_eq!(probe_for(&server).await_ack(before).await, ReloadAck::Accepted);
}

/// Vector answering, staying up, and doing nothing is the exact failure this
/// issue is about: the reload never reached it (or its watcher is not watching
/// what we wrote), and every liveness probe stays green throughout.
#[tokio::test]
async fn silence_from_both_counters_is_not_an_acceptance() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/metrics"))
        .respond_with(ResponseTemplate::new(200).set_body_string(metrics_body(4, 0)))
        .mount(&server)
        .await;

    let before = ReloadCounters {
        reloads: 4.0,
        config_failures: 0.0,
    };
    assert_eq!(
        probe_for(&server).await_ack(before).await,
        ReloadAck::NotAcknowledged
    );
}

/// A moved `configuration_failed` counter means Vector read the config and
/// refused it — it is still serving the PREVIOUS topology, so whatever this
/// deploy added is receiving nothing.
#[tokio::test]
async fn a_moved_failure_counter_is_a_rejection() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/metrics"))
        .respond_with(ResponseTemplate::new(200).set_body_string(metrics_body(4, 1)))
        .mount(&server)
        .await;

    let before = ReloadCounters {
        reloads: 4.0,
        config_failures: 0.0,
    };
    assert_eq!(probe_for(&server).await_ack(before).await, ReloadAck::Rejected);
}

/// One promotion writes many files, and a `--watch-config` Vector can fire on a
/// half-written tree, reject it, then fire again on the complete one. The
/// counters are cumulative, so the later success is the authoritative statement
/// about what is running — treating the earlier rejection as final would roll
/// back a config Vector had already accepted.
#[tokio::test]
async fn a_success_after_a_rejection_wins() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/metrics"))
        .respond_with(ResponseTemplate::new(200).set_body_string(metrics_body(4, 1)))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/metrics"))
        .respond_with(ResponseTemplate::new(200).set_body_string(metrics_body(5, 1)))
        .mount(&server)
        .await;

    let before = ReloadCounters {
        reloads: 4.0,
        config_failures: 0.0,
    };
    assert_eq!(probe_for(&server).await_ack(before).await, ReloadAck::Accepted);
}

/// Vector ages out counters that stop being updated, and these tick once per
/// reload, so the series disappears and comes back FROM 1 instead of resuming.
/// Measured on a live collector: six days up, five-plus reloads in the log, no
/// `reloaded_total` exported at all; one SIGHUP later,
/// `nanosiem_vector_reloaded_total{host="…"} 1`.
///
/// A snapshot taken just before the series ages out therefore holds a number
/// HIGHER than everything that follows it. Comparing with a plain `>` calls
/// that "never acknowledged" and rolls back a config Vector accepted.
#[tokio::test]
async fn a_counter_that_aged_out_and_restarted_is_still_an_acceptance() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/metrics"))
        .respond_with(ResponseTemplate::new(200).set_body_string(metrics_body(1, 0)))
        .mount(&server)
        .await;

    // Snapshot caught the old series at 3; the reload restarted it at 1.
    let before = ReloadCounters {
        reloads: 3.0,
        config_failures: 0.0,
    };
    assert_eq!(probe_for(&server).await_ack(before).await, ReloadAck::Accepted);
}

/// The other half: a series that is alive and unchanged is NOT an
/// acknowledgement. Without this, "any positive value" would accept a stale
/// counter that has not moved since the previous deploy — which is the blind
/// spot this whole gate exists to close.
#[tokio::test]
async fn a_live_unchanged_counter_is_still_not_an_acceptance() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/metrics"))
        .respond_with(ResponseTemplate::new(200).set_body_string(metrics_body(3, 0)))
        .mount(&server)
        .await;

    let before = ReloadCounters {
        reloads: 3.0,
        config_failures: 0.0,
    };
    assert_eq!(
        probe_for(&server).await_ack(before).await,
        ReloadAck::NotAcknowledged
    );
}

/// The counters are only *exported* when `internal_metrics` next scrapes (10s
/// in 92-metrics.toml), so the acknowledgement routinely arrives several polls
/// late. Giving up on the first unchanged read would report a rollback-worthy
/// failure for a reload that succeeded.
#[tokio::test]
async fn acknowledgement_is_awaited_across_scrape_lag() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/metrics"))
        .respond_with(ResponseTemplate::new(200).set_body_string(metrics_body(4, 0)))
        .up_to_n_times(3)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/metrics"))
        .respond_with(ResponseTemplate::new(200).set_body_string(metrics_body(5, 0)))
        .mount(&server)
        .await;

    let before = ReloadCounters {
        reloads: 4.0,
        config_failures: 0.0,
    };
    assert_eq!(probe_for(&server).await_ack(before).await, ReloadAck::Accepted);
}

/// An endpoint that stops answering mid-window (Vector died applying the
/// config) is not an acceptance either.
#[tokio::test]
async fn an_endpoint_that_stops_answering_is_not_an_acceptance() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/metrics"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;

    let before = ReloadCounters {
        reloads: 4.0,
        config_failures: 0.0,
    };
    assert_eq!(
        probe_for(&server).await_ack(before).await,
        ReloadAck::NotAcknowledged
    );
}

/// A pre-reload snapshot is the baseline the whole comparison rests on, so an
/// endpoint that cannot be reached has to report "no evidence" rather than hand
/// back zeroes. Zeroes would be worse than useless: a baseline of 0/0 against a
/// Vector we cannot see turns every deploy into `NotAcknowledged`, i.e. into a
/// rollback of a config that was probably fine.
#[tokio::test]
async fn an_unreachable_endpoint_reads_as_no_evidence() {
    // Port 1 is reserved and never listening — a deterministic connect refusal,
    // unlike a shut-down mock server, which answers 404 for a moment first.
    let probe = probe_at("http://127.0.0.1:1/metrics".to_string());
    assert!(probe.read().await.is_none());
}

// ---------------------------------------------------------------------------
// Verdict
// ---------------------------------------------------------------------------

/// THE regression this issue exists for. `reload_vector` used to fall out of
/// the bottom with `Ok(())` after every explicit method failed, on the theory
/// that `--watch-config` would cover it. Nothing was sent, nothing was
/// observed, and the deploy was recorded live — which is why the rollback
/// branch in log-source deploy was unreachable in practice.
#[test]
fn nothing_delivered_and_nothing_observed_is_a_failure() {
    let outcome = reload_outcome(None, ReloadAck::Unverifiable);
    let err = outcome.expect_err("a reload with no delivery and no evidence must not report success");
    assert!(
        matches!(err, VectorConfigError::ReloadFailed(_)),
        "expected ReloadFailed, got {err:?}"
    );
}

/// Vector saying "no" has to reach the caller, or the rollback it triggers
/// never runs.
#[test]
fn a_rejected_config_is_a_failure() {
    assert!(reload_outcome(Some("docker exec SIGHUP"), ReloadAck::Rejected).is_err());
}

/// "The signal went out and nothing happened" is a failure too — the config on
/// disk is not the config being run.
#[test]
fn an_unacknowledged_reload_is_a_failure() {
    assert!(reload_outcome(Some("local SIGHUP"), ReloadAck::NotAcknowledged).is_err());
}

/// The open-edition compose topology delivers no explicit signal at all (the
/// api image has no docker CLI); Vector reloads from its own config watcher.
/// The acknowledgement is the proof there, and it must stand on its own.
#[test]
fn a_watcher_driven_reload_that_is_acknowledged_succeeds() {
    assert!(reload_outcome(None, ReloadAck::Accepted).is_ok());
}

/// The one best-effort case that survives: a SIGHUP demonstrably reached Vector
/// but its metrics endpoint is unreadable. Failing here would roll back working
/// deploys on every host that cannot reach the metrics port, so it stays a
/// success — the warning is the mitigation, not the verdict.
#[test]
fn a_delivered_but_unverifiable_reload_still_succeeds() {
    assert!(reload_outcome(Some("docker exec SIGHUP"), ReloadAck::Unverifiable).is_ok());
}

/// The kill switch has to actually switch the gate off, including in the case
/// the gate was added for — otherwise an operator who hits an unforeseen
/// topology has no way to keep deploying.
#[test]
fn the_kill_switch_restores_best_effort_behaviour() {
    assert!(reload_outcome(None, ReloadAck::VerificationDisabled).is_ok());
}

/// `VECTOR_RELOAD_ACK_TIMEOUT_SECS=0` is the documented off switch, and it is
/// the only value that disables the gate — a missing or malformed setting must
/// leave verification ON, since silently degrading to best-effort is the
/// behaviour being removed.
#[test]
fn only_an_explicit_zero_disables_verification() {
    // Serialized against the other env-reading test in this file; the vars are
    // process-global.
    let _guard = env_lock().lock().unwrap_or_else(|e| e.into_inner());
    let restore = EnvRestore::capture(&["VECTOR_RELOAD_ACK_TIMEOUT_SECS", "VECTOR_METRICS_URL"]);

    std::env::set_var("VECTOR_RELOAD_ACK_TIMEOUT_SECS", "0");
    assert!(
        ReloadAckProbe::from_env().is_none(),
        "0 must disable acceptance checking"
    );

    std::env::set_var("VECTOR_RELOAD_ACK_TIMEOUT_SECS", "not-a-number");
    let probe = ReloadAckProbe::from_env().expect("a malformed timeout must not disable the gate");
    assert_eq!(
        probe.timeout,
        std::time::Duration::from_secs(DEFAULT_RELOAD_ACK_TIMEOUT_SECS)
    );

    std::env::remove_var("VECTOR_RELOAD_ACK_TIMEOUT_SECS");
    let probe = ReloadAckProbe::from_env().expect("verification is on by default");
    assert_eq!(
        probe.timeout,
        std::time::Duration::from_secs(DEFAULT_RELOAD_ACK_TIMEOUT_SECS)
    );

    drop(restore);
}

/// The default endpoint has to be the one the shipped topologies actually
/// serve: `vector` is the compose service name in all three compose files and
/// 9598 is the `prometheus_exporter` address in 92-metrics.toml. A wrong
/// default is not a cosmetic mistake here — it makes every deploy unverifiable.
#[test]
fn the_default_metrics_url_matches_the_shipped_exporter() {
    let _guard = env_lock().lock().unwrap_or_else(|e| e.into_inner());
    let restore = EnvRestore::capture(&["VECTOR_RELOAD_ACK_TIMEOUT_SECS", "VECTOR_METRICS_URL"]);

    std::env::remove_var("VECTOR_METRICS_URL");
    std::env::remove_var("VECTOR_RELOAD_ACK_TIMEOUT_SECS");
    let probe = ReloadAckProbe::from_env().expect("probe");
    assert_eq!(probe.url, "http://vector:9598/metrics");

    std::env::set_var("VECTOR_METRICS_URL", "http://elsewhere:1234/m");
    let probe = ReloadAckProbe::from_env().expect("probe");
    assert_eq!(probe.url, "http://elsewhere:1234/m");

    drop(restore);
}

fn env_lock() -> &'static std::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
}

/// Puts the captured vars back exactly as they were, including "was not set".
struct EnvRestore(Vec<(String, Option<String>)>);

impl EnvRestore {
    fn capture(keys: &[&str]) -> Self {
        Self(
            keys.iter()
                .map(|k| ((*k).to_string(), std::env::var(k).ok()))
                .collect(),
        )
    }
}

impl Drop for EnvRestore {
    fn drop(&mut self) {
        for (key, value) in &self.0 {
            match value {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }
    }
}

/// NAN-4936: a reload counter BELOW the snapshot is only presumed to be a
/// restarted series when no rejection was seen in the window. With a rejection
/// on record it is not evidence of an acceptance: the NAN-4920 run reported a
/// parser publish live while every Vector reload was failing.
#[tokio::test]
async fn a_lower_reload_counter_after_a_rejection_is_not_an_acceptance() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/metrics"))
        .respond_with(ResponseTemplate::new(200).set_body_string(metrics_body(1, 3)))
        .mount(&server)
        .await;

    let before = ReloadCounters {
        reloads: 3.0,
        config_failures: 2.0,
    };
    assert_eq!(probe_for(&server).await_ack(before).await, ReloadAck::Rejected);
}

/// The genuine increment still wins over a rejection seen earlier in the
/// window (a half-written tree rejected, then the complete one accepted).
#[tokio::test]
async fn a_real_increment_after_a_rejection_is_still_an_acceptance() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/metrics"))
        .respond_with(ResponseTemplate::new(200).set_body_string(metrics_body(4, 3)))
        .mount(&server)
        .await;

    let before = ReloadCounters {
        reloads: 3.0,
        config_failures: 2.0,
    };
    assert_eq!(probe_for(&server).await_ack(before).await, ReloadAck::Accepted);
}

// ---------------------------------------------------------------------------
// NAN-4936: reload signals target one named container, never a name pattern
// ---------------------------------------------------------------------------

/// The reload signal goes to exactly the configured container's PID 1 via
/// `docker kill`; no `pkill`/`killall` (which match any process whose NAME
/// contains "vector": an unrelated `*ingest_tokens*vector*` test binary was
/// SIGHUP-killed by the old host-wide fallback).
#[test]
fn the_reload_signal_targets_the_named_container_only() {
    assert_eq!(
        reload_signal_argv("nano-vector"),
        vec!["kill", "--signal", "HUP", "nano-vector"]
    );
    let argv = reload_signal_argv("nano-vector").join(" ");
    assert!(!argv.contains("pkill") && !argv.contains("killall") && !argv.contains("exec"));
}

/// An undelivered signal is not silent: a reload Vector never acknowledged
/// carries the reason no signal reached it. A success stays a success.
#[test]
fn an_undelivered_signal_is_reported_in_a_failed_reload() {
    let failed = with_delivery_reason(
        reload_outcome(None, ReloadAck::NotAcknowledged),
        &Err("the Vector container 'nano-vector' did not accept the reload signal: No such container".to_string()),
    );
    let message = failed.unwrap_err().to_string();
    assert!(message.contains("Reload signal not delivered"), "{message}");
    assert!(message.contains("No such container"), "{message}");

    assert!(with_delivery_reason(
        reload_outcome(None, ReloadAck::Accepted),
        &Err("unreachable".to_string()),
    )
    .is_ok());
}

/// Guard: no product code path signals processes by name.
#[test]
fn no_product_code_signals_processes_by_name() {
    let parsers_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let core_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../nanosiem-core/src");
    assert!(core_root.is_dir(), "nanosiem-core/src must exist");
    let mut offenders = Vec::new();
    let mut stack = vec![parsers_root, core_root];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs")
                && !path.to_string_lossy().ends_with("reload_tests.rs")
            {
                let text = std::fs::read_to_string(&path).unwrap();
                for needle in ["Command::new(\"pkill\")", "Command::new(\"killall\")", "\"pkill\", \"-HUP\""] {
                    if text.contains(needle) {
                        offenders.push(format!("{}: {needle}", path.display()));
                    }
                }
            }
        }
    }
    assert!(offenders.is_empty(), "name-pattern signalling in product code: {offenders:?}");
}

// ---------------------------------------------------------------------------
// NAN-4936 (codex P1): correlated acknowledgement via a per-change marker
// ---------------------------------------------------------------------------

fn metrics_with_marker(reloads: u64, failures: u64, marker: Option<(&str, u64)>) -> String {
    let mut body = metrics_body(reloads, failures);
    if let Some((id, sent)) = marker {
        body.push_str(&format!(
            "nanosiem_vector_component_sent_events_total{{component_id=\"{id}\",component_kind=\"source\",component_type=\"demo_logs\",host=\"h\",output=\"_default\"}} {sent}\n"
        ));
    }
    body
}

#[test]
fn a_marker_is_live_only_with_its_own_component_id_and_events() {
    let body = metrics_with_marker(1, 0, Some(("nano_activation_abc", 3)));
    assert!(marker_is_live(&body, "nano_activation_abc"));
    assert!(!marker_is_live(&body, "nano_activation_other"));
    assert!(!marker_is_live(&metrics_with_marker(1, 0, Some(("nano_activation_abc", 0))), "nano_activation_abc"));
    // A prefix of another marker's id never matches.
    assert!(!marker_is_live(&body, "nano_activation_ab"));
}

#[test]
fn the_marker_file_is_a_valid_standalone_component_pair() {
    let marker = ActivationMarker {
        id: "abc".to_string(),
        path: std::path::PathBuf::from("/x/_nano_activation.toml"),
        tree: Some("abc123".to_string()),
    };
    let text = marker.toml();
    // NAN-5611: the entrypoint's start-up migration skips a file whose first
    // line is the env-escape mark, so it never rewrites the marker.
    assert_eq!(text.lines().next(), Some(nanosiem_core::vector_env::ENV_ESCAPED_HEADER));
    assert!(!text.contains('$'));
    assert_eq!(parse_marker(&text), Some(("nano_activation_abc".to_string(), Some("abc123".to_string()))));
    let parsed: toml::Value = toml::from_str(&text).unwrap();
    assert_eq!(parsed["sources"]["nano_activation_abc"]["type"].as_str(), Some("demo_logs"));
    assert_eq!(
        parsed["sinks"]["nano_activation_abc_sink"]["inputs"][0].as_str(),
        Some("nano_activation_abc")
    );
}

/// The concurrent-deploy hazard: another change's reload moves the global
/// reload counter while THIS change is rejected. The counter protocol calls
/// that an acceptance; the marker protocol does not.
#[tokio::test]
async fn another_changes_reload_cannot_acknowledge_this_one() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/metrics"))
        .respond_with(ResponseTemplate::new(200).set_body_string(metrics_with_marker(5, 1, None)))
        .mount(&server)
        .await;
    let before = ReloadCounters { reloads: 4.0, config_failures: 0.0 };
    let probe = probe_for(&server);
    assert_eq!(probe.await_ack(before).await, ReloadAck::Accepted, "the old, uncorrelated verdict");
    assert_eq!(
        probe.await_marker(before, "nano_activation_mine").await,
        ReloadAck::Rejected,
        "correlated: this change's marker never ran and a refusal was seen"
    );
}

#[tokio::test]
async fn a_running_marker_is_an_acceptance_and_silence_is_not() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/metrics"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(metrics_with_marker(4, 0, Some(("nano_activation_mine", 2)))),
        )
        .mount(&server)
        .await;
    let before = ReloadCounters { reloads: 4.0, config_failures: 0.0 };
    let probe = probe_for(&server);
    assert_eq!(probe.await_marker(before, "nano_activation_mine").await, ReloadAck::Accepted);
    assert_eq!(
        probe.await_marker(before, "nano_activation_someone_else").await,
        ReloadAck::NotAcknowledged
    );
}

#[tokio::test]
async fn a_reload_request_with_no_responder_fails_loudly() {
    let dir = tempfile::tempdir().unwrap();
    let err = request_reload_in(dir.path(), std::time::Duration::from_millis(300))
        .await
        .unwrap_err();
    assert!(err.contains("no responder"), "{err}");
    // The unanswered request is withdrawn, so a late responder cannot act on it.
    let leftovers: Vec<_> = std::fs::read_dir(dir.path().join("reload")).unwrap().flatten().collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

/// NAN-5267: on Kubernetes (`NANO_VECTOR_LOCAL_RELOAD=off`) Vector pods pull
/// published generations; the api has no Vector to signal.
#[test]
fn local_reload_switch_is_off_only_when_explicitly_off() {
    assert!(local_reload_disabled_from(Some("off")));
    assert!(local_reload_disabled_from(Some(" OFF ")));
    assert!(!local_reload_disabled_from(None));
    assert!(!local_reload_disabled_from(Some("")));
    assert!(!local_reload_disabled_from(Some("on")));
    assert!(!local_reload_disabled_from(Some("generation")));
}

// ---------------------------------------------------------------------------
// NAN-5611: an unchanged tree that Vector already runs is not reloaded
// ---------------------------------------------------------------------------

async fn tree_with_marker(id: &str, record_tree: bool) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("sources/configs")).unwrap();
    std::fs::create_dir_all(dir.path().join("sources/parsers")).unwrap();
    std::fs::write(dir.path().join("sources/parsers/apache.toml"), "a = 1\n").unwrap();
    let tree = if record_tree {
        super::super::tree_write::tree_fingerprint(dir.path()).await
    } else {
        None
    };
    let marker = ActivationMarker {
        id: id.to_string(),
        path: dir.path().join("sources/configs").join(ACTIVATION_MARKER_FILE),
        tree,
    };
    write_marker(&marker).await.unwrap();
    dir
}

async fn fp(dir: &tempfile::TempDir) -> Option<String> {
    super::super::tree_write::tree_fingerprint(dir.path()).await
}

async fn metrics_server(marker: Option<(&str, u64)>) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/metrics"))
        .respond_with(ResponseTemplate::new(200).set_body_string(metrics_with_marker(3, 0, marker)))
        .mount(&server)
        .await;
    server
}

#[tokio::test]
async fn an_unchanged_tree_whose_marker_runs_needs_no_reload() {
    let dir = tree_with_marker("same", true).await;
    let server = metrics_server(Some(("nano_activation_same", 4))).await;
    assert!(vector_runs_unchanged_tree_with(dir.path(), fp(&dir).await.as_deref(), &probe_for(&server)).await);
}

#[tokio::test]
async fn a_changed_tree_is_reloaded_even_with_its_marker_running() {
    let dir = tree_with_marker("same", true).await;
    let before = fp(&dir).await;
    std::fs::write(dir.path().join("sources/parsers/apache.toml"), "a = 2\n").unwrap();
    let server = metrics_server(Some(("nano_activation_same", 4))).await;
    assert!(!vector_runs_unchanged_tree_with(dir.path(), before.as_deref(), &probe_for(&server)).await);
    // Drift on disk that this render put back is still a write (a watching
    // Vector may have loaded the drift): reload.
    let drifted = fp(&dir).await;
    std::fs::write(dir.path().join("sources/parsers/apache.toml"), "a = 1\n").unwrap();
    assert!(!vector_runs_unchanged_tree_with(dir.path(), drifted.as_deref(), &probe_for(&server)).await);
    // No baseline: no evidence.
    assert!(!vector_runs_unchanged_tree_with(dir.path(), None, &probe_for(&server)).await);
}

#[tokio::test]
async fn a_marker_vector_is_not_running_means_reload() {
    let dir = tree_with_marker("same", true).await;
    // Vector runs another (older) marker, or none at all.
    let server = metrics_server(Some(("nano_activation_older", 4))).await;
    assert!(!vector_runs_unchanged_tree_with(dir.path(), fp(&dir).await.as_deref(), &probe_for(&server)).await);
    let silent = metrics_server(None).await;
    assert!(!vector_runs_unchanged_tree_with(dir.path(), fp(&dir).await.as_deref(), &probe_for(&silent)).await);
    // Metrics unreadable: no evidence.
    assert!(!vector_runs_unchanged_tree_with(dir.path(), fp(&dir).await.as_deref(), &probe_at("http://127.0.0.1:9/metrics".to_string())).await);
}

#[tokio::test]
async fn a_marker_from_before_nan_5611_means_reload() {
    // No recorded fingerprint: the first deploy after the upgrade reloads.
    let dir = tree_with_marker("old", false).await;
    let server = metrics_server(Some(("nano_activation_old", 4))).await;
    assert!(!vector_runs_unchanged_tree_with(dir.path(), fp(&dir).await.as_deref(), &probe_for(&server)).await);
}

#[tokio::test]
async fn a_restore_makes_the_next_unchanged_render_reload() {
    // A restore without a new marker: a watching Vector may run a tree the
    // marker never recorded, so the marker stops vouching for it.
    let dir = tree_with_marker("same", true).await;
    let server = metrics_server(Some(("nano_activation_same", 4))).await;
    assert!(vector_runs_unchanged_tree_with(dir.path(), fp(&dir).await.as_deref(), &probe_for(&server)).await);
    forget_marker_tree(dir.path()).await;
    let marker = std::fs::read_to_string(dir.path().join("sources/configs").join(ACTIVATION_MARKER_FILE)).unwrap();
    assert!(!marker.contains(MARKER_TREE_PREFIX), "{marker}");
    assert!(marker.contains("[sources.nano_activation_same]"), "the component stays");
    assert!(!vector_runs_unchanged_tree_with(dir.path(), fp(&dir).await.as_deref(), &probe_for(&server)).await);
}

// SPDX-License-Identifier: AGPL-3.0-or-later

//! Periodic and on-demand one-turn canary probe (`"Reply with exactly: ok"`),
//! verifying BOTH live auth validity AND JSON stream parser compatibility.

use std::path::PathBuf;
use std::time::Duration;

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::adapters::{
    build_adapter, AdapterConfig, AgentEngine, DiscoveredCliModel, OneShotRequest,
};
use crate::lifecycle::auth::{inspect_engine_auth, sync_mounted_auth_to_state};
use crate::lifecycle::{AuthStatus, EngineHealthSnapshot, EngineHealthState};
use crate::sandbox::AuthMode;

/// Default canary probe timeout.
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(30);

/// Default periodic background probe cadence (15 minutes).
pub const DEFAULT_PROBE_INTERVAL: Duration = Duration::from_secs(15 * 60);

/// Result of running a canary probe against one engine or staged candidate binary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeOutcome {
    pub engine: AgentEngine,
    pub ok: bool,
    pub auth_mode: AuthMode,
    pub auth_status: AuthStatus,
    pub cli_version: Option<String>,
    pub reply_preview: Option<String>,
    pub error: Option<String>,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub discovered_models: Vec<DiscoveredCliModel>,
}

/// Run a one-turn `"Reply with exactly: ok"` canary probe against `engine`
/// (optionally overriding the binary path for canary-gated updates or an API key override).
pub async fn run_engine_probe(
    engine: AgentEngine,
    base_config: &AdapterConfig,
    binary_override: Option<PathBuf>,
    timeout: Duration,
) -> ProbeOutcome {
    run_engine_probe_with_key(engine, base_config, binary_override, None, timeout).await
}

/// Variant of [`run_engine_probe`] that accepts an optional authenticated `X-Nano-Harness-Api-Key`.
pub async fn run_engine_probe_with_key(
    engine: AgentEngine,
    base_config: &AdapterConfig,
    binary_override: Option<PathBuf>,
    api_key_override: Option<String>,
    timeout: Duration,
) -> ProbeOutcome {
    let started = std::time::Instant::now();
    let mut config = base_config.clone();
    if binary_override.is_some() {
        config.binary_override = binary_override;
    }

    let (auth_mode, _) = config.resolve_auth_mode_and_key(engine, api_key_override.as_deref());
    let auth_meta = inspect_engine_auth(engine, &config);
    let adapter = build_adapter(engine, config.clone());
    let cli_version = adapter.cli_version().await.ok();

    let mut req = OneShotRequest::simple_probe(timeout);
    // Use the fast lightweight Haiku alias for Claude canary probes when no explicit model is
    // requested so `Test Connection` completes in ~1-2s instead of ~10-15s.
    if engine == AgentEngine::Claude && req.model.is_none() {
        req.model = Some("haiku".to_string());
    }
    req.api_key_override = api_key_override;
    match adapter.run_one_shot(&req, None).await {
        Ok(resp) => {
            let discovered_models = resp.discovered_models;
            let normalized = resp
                .content
                .trim()
                .trim_matches(|c: char| matches!(c, '.' | '!' | '"' | '\'' | '`'))
                .to_ascii_lowercase();
            let contract_ok = !resp.raw_frames.is_empty()
                && (normalized == "ok" || normalized.starts_with("ok "));
            if !contract_ok {
                return ProbeOutcome {
                    engine,
                    ok: false,
                    auth_mode,
                    auth_status: AuthStatus::CliIncompatible,
                    cli_version,
                    reply_preview: Some(resp.content.chars().take(120).collect()),
                    error: Some(format!(
                        "probe contract failed: expected 'ok' with valid JSON frames, got '{}'",
                        resp.content.trim().chars().take(80).collect::<String>()
                    )),
                    duration_ms: started.elapsed().as_millis() as u64,
                    discovered_models,
                };
            }

            let final_status = match auth_mode {
                AuthMode::ApiKey => AuthStatus::Healthy,
                AuthMode::OAuth => match auth_meta.status {
                    AuthStatus::ExpiringSoon => AuthStatus::ExpiringSoon,
                    _ => AuthStatus::Healthy,
                },
            };

            ProbeOutcome {
                engine,
                ok: true,
                auth_mode,
                auth_status: final_status,
                cli_version,
                reply_preview: Some(resp.content.trim().to_string()),
                error: None,
                duration_ms: started.elapsed().as_millis() as u64,
                discovered_models,
            }
        }
        Err(err) => {
            let msg = err.to_string();
            let classified = classify_probe_error(&msg, auth_meta.status);
            ProbeOutcome {
                engine,
                ok: false,
                auth_mode,
                auth_status: classified,
                cli_version,
                reply_preview: None,
                error: Some(msg),
                duration_ms: started.elapsed().as_millis() as u64,
                discovered_models: Vec::new(),
            }
        }
    }
}

fn classify_probe_error(err: &str, auth_meta_status: AuthStatus) -> AuthStatus {
    let lower = err.to_ascii_lowercase();
    if lower.contains("no such file")
        || lower.contains("os error 2")
        || lower.contains("not found")
        || lower.contains("permission denied")
    {
        return AuthStatus::Unconfigured;
    }
    if lower.contains("unauthorized")
        || lower.contains("401")
        || lower.contains("403")
        || lower.contains("expired")
        || lower.contains("invalid_grant")
        || lower.contains("login required")
        || lower.contains("not authenticated")
        || lower.contains("invalid token")
        || auth_meta_status == AuthStatus::Expired
    {
        return AuthStatus::Expired;
    }
    if lower.contains("no valid")
        || lower.contains("unknown option")
        || lower.contains("unrecognized")
        || lower.contains("unexpected argument")
        || lower.contains("json")
        || lower.contains("timed out")
    {
        return AuthStatus::CliIncompatible;
    }
    AuthStatus::CliIncompatible
}

/// Probe every configured engine in `state.engine_order` and update shared health snapshots.
pub async fn probe_all_engines(state: &EngineHealthState, timeout: Duration) -> Vec<ProbeOutcome> {
    probe_all_engines_with_key(state, None, timeout).await
}

/// Probe every configured engine, optionally using an authenticated `X-Nano-Harness-Api-Key`.
pub async fn probe_all_engines_with_key(
    state: &EngineHealthState,
    api_key_override: Option<&str>,
    timeout: Duration,
) -> Vec<ProbeOutcome> {
    if let Err(e) = sync_mounted_auth_to_state(&state.adapter_config) {
        tracing::warn!(error = %e, "auth sync before probe failed");
    }

    let primary_engine = state.engine_order.first().copied();
    let mut outcomes = Vec::with_capacity(state.engine_order.len());
    for engine in &state.engine_order {
        let auth_meta = inspect_engine_auth(*engine, &state.adapter_config);
        // Never spray a single vendor API key across unrelated vendors during multi-engine probes!
        let scoped_key = api_key_override.and_then(|key| {
            let compatible = crate::bridge::api_key_compatible_with_engine(key, *engine);
            let known_vendor_prefix = crate::bridge::infer_engine_from_api_key(key).is_some();
            if compatible && (known_vendor_prefix || primary_engine == Some(*engine)) {
                Some(key.to_string())
            } else {
                None
            }
        });

        // Fast-skip unconfigured engines (0ms) that have neither a mounted OAuth credential
        // file nor a compatible API key, instead of spawning a headless CLI that blocks waiting
        // for interactive `/login` for 30s!
        if auth_meta.status == AuthStatus::Unconfigured && scoped_key.is_none() {
            let outcome = ProbeOutcome {
                engine: *engine,
                ok: false,
                auth_mode: auth_meta.auth_mode,
                auth_status: AuthStatus::Unconfigured,
                cli_version: None,
                reply_preview: None,
                error: Some(auth_meta.detail.clone()),
                duration_ms: 0,
                discovered_models: Vec::new(),
            };
            let snapshot = EngineHealthSnapshot {
                id: engine.id().to_string(),
                auth_mode: outcome.auth_mode,
                auth_status: AuthStatus::Unconfigured,
                auth_expires_at: None,
                cli_version: None,
                last_probe_at: Some(Utc::now()),
                last_error: outcome.error.clone(),
            };
            state.update_engine(*engine, snapshot);
            outcomes.push(outcome);
            continue;
        }

        let outcome = run_engine_probe_with_key(
            *engine,
            &state.adapter_config,
            None,
            scoped_key,
            timeout,
        )
        .await;
        let auth_expires_at = match outcome.auth_mode {
            AuthMode::ApiKey => None,
            AuthMode::OAuth => auth_meta.expires_at,
        };
        let snapshot = EngineHealthSnapshot {
            id: engine.id().to_string(),
            auth_mode: outcome.auth_mode,
            auth_status: outcome.auth_status,
            auth_expires_at,
            cli_version: outcome.cli_version.clone(),
            last_probe_at: Some(Utc::now()),
            last_error: outcome.error.clone(),
        };
        state.update_engine(*engine, snapshot);
        state.update_discovered_models(*engine, outcome.discovered_models.clone());
        outcomes.push(outcome);
    }
    outcomes
}

/// Spawn a periodic background probe task that refreshes auth metadata and probes all engines.
pub fn spawn_periodic_probe_loop(
    state: EngineHealthState,
    interval: Duration,
    timeout: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // First tick fires immediately upon startup.
        loop {
            tick.tick().await;
            let outcomes = probe_all_engines(&state, timeout).await;
            for o in outcomes {
                if o.ok {
                    tracing::info!(
                        engine = %o.engine,
                        status = %o.auth_status,
                        cli_version = ?o.cli_version,
                        duration_ms = o.duration_ms,
                        "CLI harness probe passed"
                    );
                } else {
                    tracing::warn!(
                        engine = %o.engine,
                        status = %o.auth_status,
                        error = ?o.error,
                        "CLI harness probe failed"
                    );
                }
            }
        }
    })
}

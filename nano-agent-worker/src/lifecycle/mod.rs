// SPDX-License-Identifier: AGPL-3.0-or-later

//! Engine lifecycle management: auth metadata & refresh, periodic `--probe`
//! health canaries, ordered failover, and canary-gated staged CLI updates.

pub mod auth;
pub mod failover;
pub mod probe;
pub mod updater;

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::adapters::{AdapterConfig, AgentEngine, DiscoveredCliModel};
use crate::sandbox::{AuthMode, SandboxRuntime};

/// Health classification for one CLI harness engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthStatus {
    Healthy,
    ExpiringSoon,
    Expired,
    CliIncompatible,
    Unconfigured,
}

impl AuthStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            AuthStatus::Healthy => "healthy",
            AuthStatus::ExpiringSoon => "expiring_soon",
            AuthStatus::Expired => "expired",
            AuthStatus::CliIncompatible => "cli_incompatible",
            AuthStatus::Unconfigured => "unconfigured",
        }
    }

    /// True if this engine is currently eligible to serve completions or hunt sweeps.
    pub fn is_usable(self) -> bool {
        matches!(self, AuthStatus::Healthy | AuthStatus::ExpiringSoon)
    }
}

impl std::fmt::Display for AuthStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Live health snapshot for a single engine (returned by `GET /v1/health` and heartbeats).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineHealthSnapshot {
    pub id: String,
    pub auth_mode: AuthMode,
    pub auth_status: AuthStatus,
    pub auth_expires_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cli_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_probe_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

impl EngineHealthSnapshot {
    pub fn initial(engine: AgentEngine) -> Self {
        Self {
            id: engine.id().to_string(),
            auth_mode: AuthMode::OAuth,
            auth_status: AuthStatus::Unconfigured,
            auth_expires_at: None,
            cli_version: None,
            last_probe_at: None,
            last_error: None,
        }
    }
}

/// Shared concurrent health registry for all CLI engines in the enclave.
#[derive(Clone)]
pub struct EngineHealthState {
    inner: Arc<RwLock<EngineHealthInner>>,
    pub engine_order: Vec<AgentEngine>,
    pub failover_enabled: bool,
    pub sandbox_runtime: SandboxRuntime,
    pub adapter_config: AdapterConfig,
}

struct EngineHealthInner {
    engines: HashMap<AgentEngine, EngineHealthSnapshot>,
    discovered_models: HashMap<AgentEngine, Vec<DiscoveredCliModel>>,
}

impl EngineHealthState {
    pub fn new(
        engine_order: Vec<AgentEngine>,
        failover_enabled: bool,
        sandbox_runtime: SandboxRuntime,
        adapter_config: AdapterConfig,
    ) -> Self {
        let mut engines = HashMap::new();
        for eng in AgentEngine::ALL {
            engines.insert(eng, EngineHealthSnapshot::initial(eng));
        }
        Self {
            inner: Arc::new(RwLock::new(EngineHealthInner {
                engines,
                discovered_models: HashMap::new(),
            })),
            engine_order,
            failover_enabled,
            sandbox_runtime,
            adapter_config,
        }
    }

    pub fn update_engine(&self, engine: AgentEngine, snapshot: EngineHealthSnapshot) {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.engines.insert(engine, snapshot);
    }

    /// Cache CLI-harvested models for `engine` when non-empty (preserving any previously
    /// harvested catalog when a subsequent invocation did not refresh the cache).
    pub fn update_discovered_models(&self, engine: AgentEngine, models: Vec<DiscoveredCliModel>) {
        if models.is_empty() {
            return;
        }
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.discovered_models.insert(engine, models);
    }

    /// Return the latest CLI-harvested model catalog cached for `engine`.
    pub fn get_discovered_models(&self, engine: AgentEngine) -> Vec<DiscoveredCliModel> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .discovered_models
            .get(&engine)
            .cloned()
            .unwrap_or_default()
    }

    pub fn get_engine(&self, engine: AgentEngine) -> EngineHealthSnapshot {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .engines
            .get(&engine)
            .cloned()
            .unwrap_or_else(|| EngineHealthSnapshot::initial(engine))
    }

    pub fn snapshots_in_order(&self) -> Vec<EngineHealthSnapshot> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut out = Vec::with_capacity(AgentEngine::ALL.len());
        for eng in &self.engine_order {
            if let Some(snap) = guard.engines.get(eng) {
                out.push(snap.clone());
            }
        }
        for eng in AgentEngine::ALL {
            if !self.engine_order.contains(&eng) {
                if let Some(snap) = guard.engines.get(&eng) {
                    out.push(snap.clone());
                }
            }
        }
        out
    }

    /// Return the first healthy/usable engine in `engine_order`, if any.
    pub fn active_engine(&self) -> Option<AgentEngine> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.engine_order.iter().copied().find(|eng| {
            guard
                .engines
                .get(eng)
                .is_some_and(|s| s.auth_status.is_usable())
        })
    }

    /// Return a consolidated `unavailable_reason` when NO engine is usable.
    pub fn unavailable_reason(&self) -> Option<String> {
        if self.active_engine().is_some() {
            return None;
        }
        let snaps = self.snapshots_in_order();
        let parts: Vec<String> = snaps
            .iter()
            .map(|s| match &s.last_error {
                Some(err) if !err.trim().is_empty() => {
                    format!("{}: {} ({})", s.id, s.auth_status, err)
                }
                _ => format!("{}: {}", s.id, s.auth_status),
            })
            .collect();
        Some(format!("no healthy CLI engines available [{}]", parts.join("; ")))
    }
}

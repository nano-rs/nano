// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-3282: memory budgets for product-view assembly.
//!
//! The Asset / Cloud / tree / prevalence views read ClickHouse answers into
//! the search process and decode them to `serde_json::Value`. A single
//! busy-host view (or a UI polling the same view while earlier answers are
//! still in flight) must never be able to OOM the process.
//!
//! Two bounds, both charged as ClickHouse response bytes are *received*
//! (before they are decoded):
//!
//! 1. **Per request** — a [`ViewMemoryLedger`] accumulates every byte read on
//!    behalf of one view request. Past its budget the read stops with
//!    [`SearchError::ViewTooLarge`] (HTTP 413, "narrow the window").
//! 2. **Process wide** — every ledger reserves its bytes from one shared
//!    [`Semaphore`] whose permits are MiB. Concurrent views therefore cannot
//!    hold more than the global budget at once; a request that cannot reserve
//!    within the wait window fails with [`SearchError::ViewMemoryBusy`]
//!    (HTTP 503, retryable). Reservations are released when the ledger drops,
//!    i.e. when the request (or the background snapshot build) finishes.
//!
//! The ledger is carried as a task-local, so the ClickHouse executor accounts
//! every response read inside a scoped view without each call site threading
//! it through. Reads outside a scope (ordinary searches, jobs) are unaffected.
//!
//! Wire bytes are charged times [`DECODE_AMPLIFICATION`]: the raw body and its
//! decoded `serde_json::Value` tree are resident together, and a JSON row
//! decodes to a few times its wire size.

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use futures::future::BoxFuture;
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};

use super::SearchError;

pub const MIB: u64 = 1024 * 1024;

/// Resident bytes charged per wire byte (raw body + decoded value tree).
pub const DECODE_AMPLIFICATION: u64 = 3;

/// Share of the container memory limit all in-flight views may hold.
const GLOBAL_SHARE_PERCENT: u64 = 40;
/// Global budget when no cgroup limit is readable (dev hosts, unlimited pods).
const FALLBACK_GLOBAL_BYTES: u64 = 384 * MIB;
/// One request may hold at most this share of the global budget, so a few
/// views can always proceed side by side.
const REQUEST_SHARE_DIVISOR: u64 = 3;
/// Neither budget goes below this (tiny limits or overrides stay usable).
const MIN_BUDGET_BYTES: u64 = 16 * MIB;
/// How long a view waits for global headroom before a retryable 503.
const DEFAULT_WAIT: Duration = Duration::from_secs(5);
/// Charge the ledger at most once per this many wire bytes while streaming.
/// Executor reads charge the ledger at most once per this many wire bytes.
pub const CHARGE_STEP_BYTES: u64 = 256 * 1024;

pub const ENV_GLOBAL_MIB: &str = "NANO_SEARCH_VIEW_MEMORY_MIB";
pub const ENV_REQUEST_MIB: &str = "NANO_SEARCH_VIEW_REQUEST_MIB";
pub const ENV_WAIT_MS: &str = "NANO_SEARCH_VIEW_MEMORY_WAIT_MS";

/// Parse a cgroup memory limit file (`memory.max` on v2,
/// `memory.limit_in_bytes` on v1). `max`, empty, garbage and the v1
/// "unlimited" sentinel (a page-aligned value near `i64::MAX`) are `None`.
pub fn parse_cgroup_memory_limit(contents: &str) -> Option<u64> {
    nano_budget::parse_cgroup_memory_limit(contents)
}

/// The derived budgets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewMemoryConfig {
    /// All in-flight views together.
    pub global_bytes: u64,
    /// One view request (never more than `global_bytes`).
    pub request_bytes: u64,
    /// Longest wait for global headroom.
    pub wait: Duration,
}

impl ViewMemoryConfig {
    /// Derive the budgets from an explicit container limit or fallback constant
    /// (retained for backwards-compatible deterministic callers and unit tests).
    pub fn derive(
        cgroup_limit_bytes: Option<u64>,
        global_override_mib: Option<u64>,
        request_override_mib: Option<u64>,
        wait_override_ms: Option<u64>,
    ) -> Self {
        let global_bytes = global_override_mib
            .map(|mib| mib.saturating_mul(MIB))
            .or_else(|| cgroup_limit_bytes.map(|limit| limit / 100 * GLOBAL_SHARE_PERCENT))
            .unwrap_or(FALLBACK_GLOBAL_BYTES)
            .max(MIN_BUDGET_BYTES);
        let request_bytes = request_override_mib
            .map(|mib| mib.saturating_mul(MIB))
            .unwrap_or(global_bytes / REQUEST_SHARE_DIVISOR)
            .max(MIN_BUDGET_BYTES)
            .min(global_bytes);
        let wait = wait_override_ms.map(Duration::from_millis).unwrap_or(DEFAULT_WAIT);
        Self { global_bytes, request_bytes, wait }
    }

    /// Derive the budgets from a resolved [`nano_budget::RuntimeResourceBudget`]:
    /// explicit overrides win; otherwise global = `max(35% RAM, 64 MiB)` and
    /// per-request = `clamp(global / 3, 32 MiB, 4 GiB)` across K8s pods,
    /// `--cgroupns=host` containers, bare-metal Linux VMs, and macOS hosts.
    pub fn from_budget(
        budget: &nano_budget::RuntimeResourceBudget,
        global_override_mib: Option<u64>,
        request_override_mib: Option<u64>,
        wait_override_ms: Option<u64>,
    ) -> Self {
        let global_bytes = global_override_mib
            .map(|mib| mib.saturating_mul(MIB))
            .unwrap_or(budget.view_memory_global_bytes() as u64)
            .max(MIN_BUDGET_BYTES);
        let request_bytes = request_override_mib
            .map(|mib| mib.saturating_mul(MIB))
            .unwrap_or_else(|| {
                if global_override_mib.is_some() {
                    global_bytes / REQUEST_SHARE_DIVISOR
                } else {
                    budget.view_memory_request_bytes() as u64
                }
            })
            .max(MIN_BUDGET_BYTES)
            .min(global_bytes);
        let wait = wait_override_ms.map(Duration::from_millis).unwrap_or(DEFAULT_WAIT);
        Self { global_bytes, request_bytes, wait }
    }

    /// From the process environment and [`nano_budget::RuntimeResourceBudget::detect`].
    pub fn from_environment() -> Self {
        Self::from_env_with_budget(
            nano_budget::RuntimeResourceBudget::detect(),
            |name| std::env::var(name).ok(),
        )
    }

    /// Alias for [`Self::from_environment`].
    pub fn from_env() -> Self {
        Self::from_environment()
    }

    /// Pure deterministic env+budget resolver for unit tests.
    pub fn from_env_with_budget<F>(
        budget: &nano_budget::RuntimeResourceBudget,
        lookup: F,
    ) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let env_u64 = |name: &str| {
            lookup(name)
                .filter(|value| !nano_budget::is_auto_or_empty(value))
                .and_then(|value| value.trim().parse::<u64>().ok())
                .filter(|value| *value > 0)
        };
        Self::from_budget(
            budget,
            env_u64(ENV_GLOBAL_MIB),
            env_u64(ENV_REQUEST_MIB),
            env_u64(ENV_WAIT_MS),
        )
    }
}

/// The process-wide budget every view ledger reserves from.
#[derive(Debug)]
pub struct ViewMemoryBudget {
    config: ViewMemoryConfig,
    semaphore: Arc<Semaphore>,
    total_mib: u32,
}

static GLOBAL: OnceLock<Arc<ViewMemoryBudget>> = OnceLock::new();

impl ViewMemoryBudget {
    pub fn new(config: ViewMemoryConfig) -> Arc<Self> {
        let total_mib = u32::try_from(config.global_bytes / MIB)
            .unwrap_or(u32::MAX)
            .clamp(1, Semaphore::MAX_PERMITS as u32);
        Arc::new(Self { config, semaphore: Arc::new(Semaphore::new(total_mib as usize)), total_mib })
    }

    /// The process budget, derived once from the environment.
    pub fn global() -> &'static Arc<Self> {
        GLOBAL.get_or_init(|| {
            let hw = nano_budget::RuntimeResourceBudget::detect();
            let budget = Self::new(ViewMemoryConfig::from_environment());
            tracing::info!(
                memory_source = %hw.memory_source,
                effective_memory_mib = hw.memory_mib(),
                global_mib = budget.config.global_bytes / MIB,
                request_mib = budget.config.request_bytes / MIB,
                wait_ms = budget.config.wait.as_millis() as u64,
                "product-view memory budget configured"
            );
            budget
        })
    }

    pub fn config(&self) -> ViewMemoryConfig {
        self.config
    }

    /// MiB currently free for new reservations.
    pub fn available_mib(&self) -> u32 {
        self.semaphore.available_permits() as u32
    }

    pub fn total_mib(&self) -> u32 {
        self.total_mib
    }

    /// A fresh per-request ledger for `view`.
    pub fn ledger(self: &Arc<Self>, view: &str) -> Arc<ViewMemoryLedger> {
        Arc::new(ViewMemoryLedger {
            budget: self.clone(),
            view: view.to_string(),
            charged: AtomicU64::new(0),
            reservation: Mutex::new(Reservation::default()),
        })
    }
}

#[derive(Debug, Default)]
struct Reservation {
    mib: u32,
    permit: Option<OwnedSemaphorePermit>,
}

/// Bytes read on behalf of one view request, reserved from the global budget.
/// Dropping it releases the reservation.
#[derive(Debug)]
pub struct ViewMemoryLedger {
    budget: Arc<ViewMemoryBudget>,
    view: String,
    charged: AtomicU64,
    reservation: Mutex<Reservation>,
}

impl ViewMemoryLedger {
    pub fn view(&self) -> &str {
        &self.view
    }

    /// Resident bytes charged so far.
    pub fn charged_bytes(&self) -> u64 {
        self.charged.load(Ordering::Relaxed)
    }

    /// MiB reserved from the global budget.
    pub async fn reserved_mib(&self) -> u32 {
        self.reservation.lock().await.mib
    }

    /// Charge `bytes` of resident memory: refuse past the request budget,
    /// then reserve the covering MiB from the global budget, waiting at most
    /// the configured window for headroom.
    pub async fn charge(&self, bytes: u64) -> Result<(), SearchError> {
        let config = self.budget.config;
        let mut reservation = self.reservation.lock().await;
        let needed = self.charged.load(Ordering::Relaxed).saturating_add(bytes);
        if needed > config.request_bytes {
            tracing::warn!(
                view = %self.view,
                needed_bytes = needed,
                budget_bytes = config.request_bytes,
                "product view refused: over its per-request memory budget"
            );
            return Err(SearchError::ViewTooLarge {
                view: self.view.clone(),
                needed_bytes: needed,
                budget_bytes: config.request_bytes,
            });
        }
        let needed_mib = u32::try_from(needed.div_ceil(MIB)).unwrap_or(u32::MAX);
        if needed_mib > reservation.mib {
            let extra = needed_mib - reservation.mib;
            let started = std::time::Instant::now();
            let acquired = tokio::time::timeout(
                config.wait,
                self.budget.semaphore.clone().acquire_many_owned(extra),
            )
            .await;
            let permit = match acquired {
                Ok(Ok(permit)) => permit,
                Ok(Err(_closed)) => {
                    return Err(SearchError::ViewMemoryBusy {
                        view: self.view.clone(),
                        waited_ms: 0,
                    })
                }
                Err(_elapsed) => {
                    let waited_ms = started.elapsed().as_millis() as u64;
                    tracing::warn!(
                        view = %self.view,
                        wanted_mib = extra,
                        held_mib = reservation.mib,
                        available_mib = self.budget.available_mib(),
                        waited_ms,
                        "product view refused: process-wide view memory budget is busy"
                    );
                    return Err(SearchError::ViewMemoryBusy { view: self.view.clone(), waited_ms });
                }
            };
            match reservation.permit.as_mut() {
                Some(held) => held.merge(permit),
                None => reservation.permit = Some(permit),
            }
            reservation.mib = needed_mib;
        }
        self.charged.store(needed, Ordering::Relaxed);
        Ok(())
    }
}

tokio::task_local! {
    static LEDGER: Arc<ViewMemoryLedger>;
}

/// Run `future` with `ledger` accounting every ClickHouse response it reads.
pub async fn scope<F: Future>(ledger: Arc<ViewMemoryLedger>, future: F) -> F::Output {
    LEDGER.scope(ledger, future).await
}

/// Run `future` under a fresh ledger from the process budget.
pub async fn scoped<F: Future>(view: &str, future: F) -> F::Output {
    scope(ViewMemoryBudget::global().ledger(view), future).await
}

/// Like [`scoped`], but an enclosing view keeps its own ledger (its budget
/// already covers this work; a nested ledger would double-reserve).
pub async fn scoped_if_absent<F: Future>(view: &str, future: F) -> F::Output {
    match current() {
        Some(_) => future.await,
        None => scoped(view, future).await,
    }
}

/// The ledger of the current view, if any.
pub fn current() -> Option<Arc<ViewMemoryLedger>> {
    LEDGER.try_with(Arc::clone).ok()
}

/// Charge `wire_bytes` of a ClickHouse response (amplified for its decoded
/// form) to the current view; a no-op outside a view scope.
///
/// Boxed (type-erased): this sits deep inside every executor read, and
/// callers such as meloD tool futures are already near rustc's layout query
/// depth limit.
pub fn charge_wire_bytes(wire_bytes: u64) -> BoxFuture<'static, Result<(), SearchError>> {
    Box::pin(async move {
        match current() {
            Some(ledger) => ledger.charge(wire_bytes.saturating_mul(DECODE_AMPLIFICATION)).await,
            None => Ok(()),
        }
    })
}

#[cfg(test)]
#[path = "view_memory_tests.rs"]
mod tests;

#[cfg(test)]
mod budget_scaling_tests {
    use super::*;
    use nano_budget::{BudgetSource, RuntimeResourceBudget, GIB};

    #[test]
    fn bare_metal_vm_and_host_ram_scale_via_nano_budget_not_128mib_wall() {
        // Uncapped 256 GiB VM (no cgroup limit) must NOT throttle to 128 MiB!
        let b256 = RuntimeResourceBudget::detect_with(None, Some(256 * GIB), None, 64, |_| None);
        assert_eq!(b256.memory_source, BudgetSource::HostRam);
        let cfg256 = ViewMemoryConfig::from_env_with_budget(&b256, |_| None);
        assert_eq!(cfg256.global_bytes, b256.view_memory_global_bytes() as u64);
        assert_eq!(cfg256.request_bytes, 4 * GIB);

        // 4 GiB pod -> ~1.4 GiB global, ~478 MiB per request (well above 128 MiB wall).
        let b4 = RuntimeResourceBudget::for_testing(4 * GIB, 4);
        let cfg4 = ViewMemoryConfig::from_env_with_budget(&b4, |_| None);
        assert_eq!(cfg4.global_bytes, b4.view_memory_global_bytes() as u64);
        assert_eq!(cfg4.request_bytes, b4.view_memory_request_bytes() as u64);
        assert!(cfg4.request_bytes > 400 * MIB);

        // "auto" env values fall through to nano-budget; explicit env values still win.
        let cfg_auto = ViewMemoryConfig::from_env_with_budget(&b256, |k| match k {
            ENV_GLOBAL_MIB | ENV_REQUEST_MIB => Some("auto".to_string()),
            _ => None,
        });
        assert_eq!(cfg_auto, cfg256);

        let cfg_override = ViewMemoryConfig::from_env_with_budget(&b256, |k| match k {
            ENV_GLOBAL_MIB => Some("2048".to_string()),
            ENV_REQUEST_MIB => Some("512".to_string()),
            ENV_WAIT_MS => Some("1500".to_string()),
            _ => None,
        });
        assert_eq!(cfg_override.global_bytes, 2048 * MIB);
        assert_eq!(cfg_override.request_bytes, 512 * MIB);
        assert_eq!(cfg_override.wait, Duration::from_millis(1500));
    }
}

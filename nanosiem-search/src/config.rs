// SPDX-License-Identifier: AGPL-3.0-or-later

//! Configuration for the Search Service
//!
//! Loads configuration from environment variables.

use std::path::PathBuf;
use std::time::Duration;

/// Default maximum Tokio blocking worker threads for `nanosiem-search` (NAN-5995 / FP-11).
///
/// Tokio's default is `512`, and each thread inherits `RUNTIME_THREAD_STACK_SIZE` (8 MiB),
/// inflating macOS `libmalloc` virtual arenas and idle thread counts. `64` provides headroom
/// for concurrent ad-hoc search + sidebar + control-plane blocking workloads under burst while
/// retiring idle threads after `DEFAULT_BLOCKING_KEEP_ALIVE_SECS`.
pub const DEFAULT_MAX_BLOCKING_THREADS: usize = 64;

/// Default maximum Tokio blocking worker threads on small (`<= 5 GiB`) containers, keeping
/// blocking-thread stacks and concurrent scan arenas bounded inside a 4 GiB cgroup limit.
pub const SMALL_CONTAINER_MAX_BLOCKING_THREADS: usize = 24;

/// Pure cgroup-RAM-aware default Tokio blocking thread cap: `24` on `<= 5_120 MiB`,
/// `64` on `<= 20_480 MiB`, `128` above.
#[inline]
pub fn default_max_blocking_threads_for_mem_mib(mem_mib: u64) -> usize {
    if mem_mib <= 5_120 {
        SMALL_CONTAINER_MAX_BLOCKING_THREADS
    } else if mem_mib <= 20_480 {
        DEFAULT_MAX_BLOCKING_THREADS
    } else {
        128
    }
}

/// Default Tokio blocking thread cap sized to effective container RAM.
#[inline]
pub fn default_max_blocking_threads() -> usize {
    default_max_blocking_threads_for_mem_mib(
        nano_budget::RuntimeResourceBudget::detect().memory_mib(),
    )
}

/// Default idle timeout (seconds) before Tokio retires unused blocking threads.
pub const DEFAULT_BLOCKING_KEEP_ALIVE_SECS: u64 = 10;

/// Tokio runtime sizing configuration for `nanosiem-search` (NAN-5995 / FP-11).
///
/// Keeps idle OS threads and RSS lean while preserving the 8 MiB stack
/// required by recursive nPL AST evaluation (NAN-4917).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchRuntimeConfig {
    /// Tokio async worker threads (`NANO_SEARCH_WORKER_THREADS`, default: `cpus.clamp(2, 8)`).
    pub worker_threads: usize,
    /// Upper bound on Tokio `spawn_blocking` threads (`NANO_SEARCH_MAX_BLOCKING_THREADS`,
    /// default: `24` on `<= 5 GiB` containers, `64` above).
    pub max_blocking_threads: usize,
    /// Idle keep-alive duration in seconds for blocking threads
    /// (`NANO_SEARCH_BLOCKING_KEEP_ALIVE_SECS`, default: `10`).
    pub thread_keep_alive_secs: u64,
    /// Stack size per Tokio thread (NAN-4917).
    pub thread_stack_size: usize,
}

impl SearchRuntimeConfig {
    /// Load bounded Tokio runtime settings from process environment variables and
    /// [`nano_budget::RuntimeResourceBudget::detect`] (cgroup-CPU and host-RAM aware).
    pub fn from_env() -> Self {
        let budget = nano_budget::RuntimeResourceBudget::detect();
        Self::from_lookup_with_cpus_and_mem_mib(
            |key| std::env::var(key).ok(),
            budget.effective_cpus,
            budget.memory_mib(),
        )
    }

    /// Deterministic constructor using a caller-supplied env lookup and CPU count (unit-testable).
    pub fn from_lookup_with_cpus<F>(lookup: F, available_cpus: usize) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        Self::from_lookup_with_cpus_and_mem_mib(
            lookup,
            available_cpus,
            nano_budget::RuntimeResourceBudget::detect().memory_mib(),
        )
    }

    /// Deterministic constructor using explicit env lookup, CPU count, and container RAM (MiB).
    pub fn from_lookup_with_cpus_and_mem_mib<F>(
        lookup: F,
        available_cpus: usize,
        mem_mib: u64,
    ) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let budget = nano_budget::RuntimeResourceBudget::for_testing(
            mem_mib.saturating_mul(nano_budget::MIB),
            available_cpus.max(1),
        );
        let default_workers = budget.search_worker_threads();
        let worker_threads = lookup("NANO_SEARCH_WORKER_THREADS")
            .filter(|s| !nano_budget::is_auto_or_empty(s))
            .and_then(|s| s.trim().parse::<usize>().ok())
            .filter(|&n| n > 0)
            .map(|n| n.clamp(1, 64))
            .unwrap_or(default_workers);

        let default_blocking = default_max_blocking_threads_for_mem_mib(mem_mib);
        let max_blocking_threads = lookup("NANO_SEARCH_MAX_BLOCKING_THREADS")
            .filter(|s| !nano_budget::is_auto_or_empty(s))
            .and_then(|s| s.trim().parse::<usize>().ok())
            .filter(|&n| n > 0)
            .map(|n| n.clamp(4, 256))
            .unwrap_or(default_blocking);

        let thread_keep_alive_secs = lookup("NANO_SEARCH_BLOCKING_KEEP_ALIVE_SECS")
            .filter(|s| !nano_budget::is_auto_or_empty(s))
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&n| n > 0)
            .map(|n| n.clamp(1, 300))
            .unwrap_or(DEFAULT_BLOCKING_KEEP_ALIVE_SECS);

        Self {
            worker_threads,
            max_blocking_threads,
            thread_keep_alive_secs,
            thread_stack_size: nanosiem_core::query::complexity::RUNTIME_THREAD_STACK_SIZE,
        }
    }

    /// Build the multi-threaded Tokio runtime with bounded worker/blocking pools and stack size.
    pub fn build_runtime(&self) -> std::io::Result<tokio::runtime::Runtime> {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(self.worker_threads)
            .max_blocking_threads(self.max_blocking_threads)
            .thread_keep_alive(Duration::from_secs(self.thread_keep_alive_secs))
            .thread_stack_size(self.thread_stack_size)
            .thread_name("nanosiem-search-worker")
            .build()
    }
}

/// Deployment role for `nanosiem-search` (`--role all|search|agentlane` / `NANO_SEARCH_ROLE`).
///
/// Enables multi-VM deployments to spin up dedicated Agent Lane query nodes (`--role agentlane`)
/// with zero shared CPU/RAM with interactive human UI search (`--role search`), while single-VM
/// installs default to `All` (both planes mounted, still isolated via separate concurrency/QPM pools).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SearchServiceRole {
    /// Serve both interactive human search (`/api/search/*`) and native Agent Lane (`/api/agentlane/*`).
    #[default]
    All,
    /// Serve interactive human search (`/api/search/*`, `/api/identity/*`) only.
    Search,
    /// Dedicated Agent Lane VM serving `/api/agentlane/{npl,sql,schema}` + health/metrics only.
    AgentLane,
}

impl SearchServiceRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Search => "search",
            Self::AgentLane => "agentlane",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "all" => Some(Self::All),
            "search" => Some(Self::Search),
            "agentlane" | "agent-lane" | "agent_lane" => Some(Self::AgentLane),
            _ => None,
        }
    }

    pub fn serves_search(self) -> bool {
        matches!(self, Self::All | Self::Search)
    }

    pub fn serves_agentlane(self) -> bool {
        matches!(self, Self::All | Self::AgentLane)
    }

    /// Resolve role from CLI arguments (`--role <val>` or `--role=<val>`) with `NANO_SEARCH_ROLE`
    /// env fallback (default `All`). Returns an error only if an explicit invalid value was passed.
    pub fn from_args_and_env<I, S, F>(args: I, lookup: F) -> Result<Self, String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
        F: Fn(&str) -> Option<String>,
    {
        let mut iter = args.into_iter();
        let mut cli_role: Option<String> = None;
        while let Some(arg) = iter.next() {
            let s = arg.as_ref();
            if s == "--role" {
                let Some(val) = iter.next() else {
                    return Err("Missing value after `--role` (expected `all`, `search`, or `agentlane`)".to_string());
                };
                cli_role = Some(val.as_ref().to_string());
            } else if let Some(val) = s.strip_prefix("--role=") {
                cli_role = Some(val.to_string());
            }
        }

        if let Some(raw) = cli_role {
            return Self::parse(&raw).ok_or_else(|| {
                format!("Invalid --role `{raw}` (expected `all`, `search`, or `agentlane`)")
            });
        }
        if let Some(raw) = lookup("NANO_SEARCH_ROLE").filter(|s| !s.trim().is_empty()) {
            return Self::parse(&raw).ok_or_else(|| {
                format!(
                    "Invalid NANO_SEARCH_ROLE `{raw}` (expected `all`, `search`, or `agentlane`)"
                )
            });
        }
        Ok(Self::All)
    }
}

/// Configuration for the Search Service
#[derive(Debug, Clone)]
pub struct SearchConfig {
    /// Port to listen on (default: 3002)
    pub port: u16,
    /// Allowed CORS origins (comma-separated list, or "*" for all - NOT recommended for production)
    pub cors_origins: Vec<String>,
    /// Optional data directory for stateless `nano-ocsf` backend mode (`NANO_OCSF_DATA_DIR`).
    /// When `None`, `nanosiem-search` runs 100% unchanged against ClickHouse.
    pub nano_ocsf_data_dir: Option<PathBuf>,
    /// Standalone zero-DB mode (`NANO_OCSF_STANDALONE=1|true`). When paired with
    /// `NANO_OCSF_DATA_DIR` and `AUTH_ENABLED=false`, boots with zero ClickHouse and
    /// zero PostgreSQL dependencies.
    pub nano_ocsf_standalone: bool,
    /// Service role (`all`, `search`, or `agentlane`) for multi-VM isolation (NAN-6024).
    pub role: SearchServiceRole,
}

impl Default for SearchConfig {
    fn default() -> Self {
        Self {
            port: 3002,
            cors_origins: vec![],
            nano_ocsf_data_dir: None,
            nano_ocsf_standalone: false,
            role: SearchServiceRole::All,
        }
    }
}

impl SearchConfig {
    /// Load configuration from environment variables
    ///
    /// Environment variables:
    /// - `SEARCH_PORT`: Port to listen on (default: 3002)
    /// - `CORS_ORIGINS`: Comma-separated list of allowed origins (default: none - requires explicit config)
    /// - `NANO_OCSF_DATA_DIR`: Optional directory containing `OCSF-Seg v1` segments & manifest
    /// - `NANO_OCSF_STANDALONE`: Set `1` or `true` (with `AUTH_ENABLED=false`) for zero-DB standalone mode
    /// - `NANO_SEARCH_ROLE`: `all|search|agentlane` (default `all`; overridden by `--role`)
    pub fn from_env() -> Self {
        let role = SearchServiceRole::from_args_and_env(std::iter::empty::<&str>(), |k| {
            std::env::var(k).ok()
        })
        .unwrap_or(SearchServiceRole::All);
        Self::from_env_with_role(role)
    }

    /// Load configuration from CLI arguments (`--role`) and environment variables.
    pub fn from_args_and_env<I, S>(args: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let role = SearchServiceRole::from_args_and_env(args, |k| std::env::var(k).ok())?;
        Ok(Self::from_env_with_role(role))
    }

    fn from_env_with_role(role: SearchServiceRole) -> Self {
        let port = std::env::var("SEARCH_PORT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(3002);

        // Parse CORS origins from environment - empty by default (secure default)
        let cors_origins = std::env::var("CORS_ORIGINS")
            .ok()
            .map(|s| {
                s.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();

        let nano_ocsf_data_dir = std::env::var("NANO_OCSF_DATA_DIR")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                // Multi-VM catalog mode (P0-7): if `NANO_CATALOG_URL` is configured without an
                // explicit `NANO_OCSF_DATA_DIR`, boot in nano-ocsf mode using the scratch dir.
                std::env::var("NANO_CATALOG_URL")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .map(|_| {
                        std::env::var("NANO_OCSF_SCRATCH_DIR")
                            .ok()
                            .filter(|s| !s.trim().is_empty())
                            .map(PathBuf::from)
                            .unwrap_or_else(|| {
                                PathBuf::from("/tmp")
                                    .join("nanostore-scratch")
                                    .join(std::process::id().to_string())
                            })
                    })
            });

        let nano_ocsf_standalone = std::env::var("NANO_OCSF_STANDALONE")
            .map(|v| {
                let v = v.trim();
                v == "1" || v.eq_ignore_ascii_case("true")
            })
            .unwrap_or(false);

        Self {
            port,
            cors_origins,
            nano_ocsf_data_dir,
            nano_ocsf_standalone,
            role,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn runtime_config_defaults_are_bounded_and_preserve_stack_size() {
        let cfg = SearchRuntimeConfig::from_lookup_with_cpus(|_| None, 16);
        assert_eq!(cfg.worker_threads, 16);
        assert_eq!(DEFAULT_MAX_BLOCKING_THREADS, 64);
        assert_eq!(cfg.max_blocking_threads, default_max_blocking_threads());
        assert_eq!(cfg.thread_keep_alive_secs, DEFAULT_BLOCKING_KEEP_ALIVE_SECS);
        assert_eq!(
            cfg.thread_stack_size,
            nanosiem_core::query::complexity::RUNTIME_THREAD_STACK_SIZE
        );
        // High-core hosts cap default worker threads at 32 (`nano-budget` search_worker_threads)
        let big_cpu = SearchRuntimeConfig::from_lookup_with_cpus(|_| None, 64);
        assert_eq!(big_cpu.worker_threads, 32);

        // 4 GiB container caps default blocking threads to 24; 16 GiB keeps 64; 64 GiB unlocks 128.
        let small_mem =
            SearchRuntimeConfig::from_lookup_with_cpus_and_mem_mib(|_| None, 16, 4 * 1024);
        assert_eq!(small_mem.max_blocking_threads, 24);
        let large_mem =
            SearchRuntimeConfig::from_lookup_with_cpus_and_mem_mib(|_| None, 16, 16 * 1024);
        assert_eq!(large_mem.max_blocking_threads, DEFAULT_MAX_BLOCKING_THREADS);
        let xl_mem =
            SearchRuntimeConfig::from_lookup_with_cpus_and_mem_mib(|_| None, 32, 64 * 1024);
        assert_eq!(xl_mem.max_blocking_threads, 128);

        // Low-core host clamps worker_threads to minimum 2
        let small = SearchRuntimeConfig::from_lookup_with_cpus(|_| None, 1);
        assert_eq!(small.worker_threads, 2);
    }

    #[test]
    fn runtime_config_honors_env_overrides_and_clamps_extremes() {
        let env: HashMap<&str, &str> = [
            ("NANO_SEARCH_WORKER_THREADS", "6"),
            ("NANO_SEARCH_MAX_BLOCKING_THREADS", "48"),
            ("NANO_SEARCH_BLOCKING_KEEP_ALIVE_SECS", "15"),
        ]
        .into_iter()
        .collect();
        let cfg = SearchRuntimeConfig::from_lookup_with_cpus(
            |k| env.get(k).map(|v| (*v).to_string()),
            16,
        );
        assert_eq!(cfg.worker_threads, 6);
        assert_eq!(cfg.max_blocking_threads, 48);
        assert_eq!(cfg.thread_keep_alive_secs, 15);

        // Extreme values are safely clamped; zero/invalid fall back to defaults
        let extremes: HashMap<&str, &str> = [
            ("NANO_SEARCH_WORKER_THREADS", "999"),
            ("NANO_SEARCH_MAX_BLOCKING_THREADS", "1"),
            ("NANO_SEARCH_BLOCKING_KEEP_ALIVE_SECS", "not-a-number"),
        ]
        .into_iter()
        .collect();
        let clamped = SearchRuntimeConfig::from_lookup_with_cpus(
            |k| extremes.get(k).map(|v| (*v).to_string()),
            12,
        );
        assert_eq!(clamped.worker_threads, 64);
        assert_eq!(clamped.max_blocking_threads, 4);
        assert_eq!(
            clamped.thread_keep_alive_secs,
            DEFAULT_BLOCKING_KEEP_ALIVE_SECS
        );
    }

    #[test]
    fn runtime_config_builds_working_bounded_tokio_runtime() {
        let cfg = SearchRuntimeConfig::from_lookup_with_cpus(
            |k| match k {
                "NANO_SEARCH_WORKER_THREADS" => Some("2".to_string()),
                "NANO_SEARCH_MAX_BLOCKING_THREADS" => Some("8".to_string()),
                "NANO_SEARCH_BLOCKING_KEEP_ALIVE_SECS" => Some("2".to_string()),
                _ => None,
            },
            8,
        );
        let rt = cfg.build_runtime().expect("build bounded tokio runtime");
        let out = rt.block_on(async {
            tokio::task::spawn_blocking(|| 40usize + 2usize)
                .await
                .expect("blocking join")
        });
        assert_eq!(out, 42);
    }

    #[test]
    fn search_service_role_parses_cli_and_env_with_cli_precedence() {
        assert_eq!(
            SearchServiceRole::from_args_and_env(["nanosiem-search"], |_| None).unwrap(),
            SearchServiceRole::All
        );
        assert_eq!(
            SearchServiceRole::from_args_and_env(
                ["nanosiem-search"],
                |k| (k == "NANO_SEARCH_ROLE").then(|| "agentlane".to_string())
            )
            .unwrap(),
            SearchServiceRole::AgentLane
        );
        assert_eq!(
            SearchServiceRole::from_args_and_env(
                ["nanosiem-search", "--role", "search"],
                |k| (k == "NANO_SEARCH_ROLE").then(|| "agentlane".to_string())
            )
            .unwrap(),
            SearchServiceRole::Search
        );
        assert_eq!(
            SearchServiceRole::from_args_and_env(
                ["nanosiem-search", "--role=agentlane"],
                |_| None
            )
            .unwrap(),
            SearchServiceRole::AgentLane
        );
        assert!(SearchServiceRole::from_args_and_env(
            ["nanosiem-search", "--role", "bogus"],
            |_| None
        )
        .is_err());
    }
}

// SPDX-License-Identifier: AGPL-3.0-or-later

//! Consistent-Hash (HRW / Rendezvous) Peer NVMe Cache Mesh for Multi-VM Search Pods (NAN-6210).
//!
//! Across `N` Multi-VM search pods, each immutable segment (`object_key`) is owned on local NVMe
//! by **one** deterministic HRW owner pod (`argmax_{peer in ring} xxh3_64_with_seed(object_key, peer.id_hash)`).
//! Non-owner pods fetch ranges over the pod LAN (`GET /internal/cache/range`) and cache them in
//! their bounded RAM tier only — writing **zero bytes** to non-owner NVMe — turning `N` independent
//! NVMe caches into **`~N×` aggregate NVMe hot cache** transparently to Gear-1, Gear-2 DuckDB,
//! RBAC, and GDPR.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use tokio::sync::watch;
use xxhash_rust::xxh3::{xxh3_64, xxh3_64_with_seed};

use crate::storage::multivm::{NANO_INTERNAL_CONTROL_TOKEN_ENV, NANO_INTERNAL_TOKEN_HEADER};
use crate::storage::object_store::{run_s3_async, s3_http_runtime};

/// Headless Service DNS name (`host:port`) resolved every 5s via `A`/`AAAA` lookups
/// (e.g. `<fn>-search-ready-headless.<ns>.svc.cluster.local:3002`).
pub const NANO_SEARCH_PEERS_DNS_ENV: &str = "NANO_SEARCH_PEERS_DNS";
/// Pod's own canonical `host:port` address (e.g. `$(POD_IP):3002`) used to identify self in ring.
pub const NANO_SEARCH_SELF_ADDR_ENV: &str = "NANO_SEARCH_SELF_ADDR";
/// Optional comma-separated additional self `host:port` addresses (e.g. dual-stack self IDs).
pub const NANO_SEARCH_SELF_ADDRS_ENV: &str = "NANO_SEARCH_SELF_ADDRS";
/// Optional Kubernetes Downward API `status.podIPs` comma-separated IP list (dual-stack self IDs).
pub const POD_IPS_ENV: &str = "POD_IPS";
/// Optional comma-separated static `host:port` peer list (Compose / local multi-node / tests).
pub const NANO_SEARCH_PEERS_ENV: &str = "NANO_SEARCH_PEERS";
/// Explicit boolean toggle (`true` by default whenever DNS or static peers are configured;
/// `false`/`0`/`no`/`off` disables).
pub const NANO_SEARCH_PEER_CACHE_ENABLED_ENV: &str = "NANO_SEARCH_PEER_CACHE_ENABLED";
/// Optional URL scheme override (`http` default, or `https` when search listeners terminate TLS).
pub const NANO_SEARCH_PEERS_SCHEME_ENV: &str = "NANO_SEARCH_PEERS_SCHEME";

/// Hop-count header attached to every peer range-cache request (`1` = single-hop leaf).
pub const NANO_PEER_HOP_HEADER: &str = "x-nano-peer-hop";
/// Per-process unique peer node identity header used to fail-fast self-calls with `508 Loop Detected`
/// before entering `spawn_blocking` / singleflight (P0-3).
pub const NANO_PEER_NODE_ID_HEADER: &str = "x-nano-peer-node-id";
/// Response header set by the owner endpoint (`HIT` when served from owner RAM/NVMe, `MISS` on
/// owner cold ObjectStore fill).
pub const NANO_CACHE_STATUS_HEADER: &str = "x-nano-cache";

/// Stable per-process random UUID identifying this search process on peer-cache requests.
pub fn process_peer_node_id() -> &'static str {
    static NODE_ID: OnceLock<String> = OnceLock::new();
    NODE_ID.get_or_init(|| uuid::Uuid::new_v4().to_string())
}

/// Maximum single byte-range transferred over `/internal/cache/range` (`32 MiB`).
pub const MAX_PEER_CACHE_RANGE_BYTES: usize = 32 * 1024 * 1024;

/// Default peer HTTP connect timeout (`250ms` — fast failover over pod LAN).
pub const DEFAULT_PEER_CONNECT_TIMEOUT: Duration = Duration::from_millis(250);
/// Default peer HTTP request timeout (`2s`).
pub const DEFAULT_PEER_REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
/// Default DNS refresh cadence (`5s`) for `NANO_SEARCH_PEERS_DNS`.
pub const DEFAULT_PEER_DNS_REFRESH_INTERVAL: Duration = Duration::from_secs(5);
/// Consecutive peer transport / 5xx failures before opening the per-peer circuit breaker.
pub const DEFAULT_PEER_CIRCUIT_FAILURE_THRESHOLD: u32 = 3;
/// Bypass cooldown once a peer's circuit breaker opens (`15s`).
pub const DEFAULT_PEER_CIRCUIT_COOLDOWN: Duration = Duration::from_secs(15);

const DEFAULT_SEARCH_PEER_PORT: u16 = 3002;
const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_CONSECUTIVE_DNS_ERRORS_BEFORE_CLEAR: u32 = 3;
const MAX_TRACKED_BREAKER_PEERS: usize = 1_024;

/// Configuration for [`PeerRangeCacheClient`].
#[derive(Debug, Clone)]
pub struct PeerCacheConfig {
    /// Optional headless DNS `host:port` resolved periodically.
    pub peers_dns: Option<String>,
    /// Canonical `host:port` representing this pod (matches resolved DNS IP or static peer entry).
    pub self_addr: Option<String>,
    /// Optional additional canonical `host:port` self addresses (e.g. dual-stack `POD_IPS`).
    pub extra_self_addrs: Vec<String>,
    /// Optional static peer list (`host:port`, comma-separated in env).
    pub static_peers: Vec<String>,
    /// URL scheme (`"http"` or `"https"`).
    pub scheme: String,
    /// Shared `NANO_INTERNAL_CONTROL_TOKEN` sent via `X-Nano-Internal-Token`.
    pub internal_token: String,
    /// Optional explicit peer node identity (defaults to [`process_peer_node_id`]; overridden in
    /// multi-node in-process tests so each simulated node has a distinct ID).
    pub node_id: Option<String>,
    /// TCP connect timeout to peer search pods (default `250ms`).
    pub connect_timeout: Duration,
    /// End-to-end request timeout to peer search pods (default `2s`).
    pub request_timeout: Duration,
    /// Background DNS refresh interval (default `5s`).
    pub dns_refresh_interval: Duration,
    /// Consecutive failures to open a peer's circuit breaker (default `3`).
    pub circuit_failure_threshold: u32,
    /// Open-circuit bypass cooldown duration (default `15s`).
    pub circuit_cooldown: Duration,
}

impl Default for PeerCacheConfig {
    fn default() -> Self {
        Self {
            peers_dns: None,
            self_addr: None,
            extra_self_addrs: Vec::new(),
            static_peers: Vec::new(),
            scheme: "http".to_string(),
            internal_token: String::new(),
            node_id: None,
            connect_timeout: DEFAULT_PEER_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_PEER_REQUEST_TIMEOUT,
            dns_refresh_interval: DEFAULT_PEER_DNS_REFRESH_INTERVAL,
            circuit_failure_threshold: DEFAULT_PEER_CIRCUIT_FAILURE_THRESHOLD,
            circuit_cooldown: DEFAULT_PEER_CIRCUIT_COOLDOWN,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IpFamily {
    V4,
    V6,
}

/// One validated member in the deterministic [`PeerRing`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerEntry {
    /// Canonical `host:port` (or `[ipv6]:port`) authority string.
    pub addr: String,
    /// Deterministic 64-bit peer seed: `xxh3_64(addr.as_bytes())`.
    pub id_hash: u64,
    /// `true` when this entry matches this node's `self_addr`.
    pub is_self: bool,
}

/// Immutable, deterministically sorted HRW ring snapshot swapped atomically via [`ArcSwap`].
#[derive(Debug, Clone, Default)]
pub struct PeerRing {
    peers: Vec<PeerEntry>,
}

/// Result of resolving the HRW NVMe cache owner for an `object_key`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerOwner {
    /// This pod owns the segment's NVMe cache slot (or the ring has `<= 1` peer).
    SelfOwned,
    /// Another ready search pod owns the segment's NVMe cache slot.
    Remote(String),
}

impl PeerRing {
    /// Build a deterministically sorted, deduplicated ring from raw peer address strings.
    /// Invalid peer strings are discarded cleanly.
    pub fn from_addrs<I, S>(addrs: I, self_addr: Option<&str>) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut self_set = HashSet::new();
        if let Some(s) = self_addr {
            if let Ok((_, canonical)) = normalize_peer_authority(s) {
                self_set.insert(canonical);
            }
        }
        Self::from_addrs_with_self_set(addrs, &self_set)
    }

    /// Build a deterministically sorted, deduplicated ring matching any of `self_addrs` as self
    /// (supporting dual-stack `POD_IPS`).
    pub fn from_addrs_with_self_set<I, S>(addrs: I, self_addrs: &HashSet<String>) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut unique: Vec<String> = Vec::new();
        for raw in addrs {
            if let Ok((_, canonical)) = normalize_peer_authority(raw.as_ref()) {
                unique.push(canonical);
            }
        }
        unique.sort();
        unique.dedup();
        let peers = unique
            .into_iter()
            .map(|addr| {
                let is_self = self_addrs.contains(&addr);
                let id_hash = xxh3_64(addr.as_bytes());
                PeerEntry {
                    addr,
                    id_hash,
                    is_self,
                }
            })
            .collect();
        Self { peers }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.peers.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }

    pub fn peers(&self) -> &[PeerEntry] {
        &self.peers
    }

    /// Rendezvous / HRW owner selection keyed **strictly by `object_key`** so every byte range
    /// (footer, filters, columns) of a segment hashes to the exact same NVMe owner pod:
    /// `argmax_{peer in ring} xxh3_64_with_seed(object_key.as_bytes(), peer.id_hash)`.
    pub fn select_owner(&self, object_key: &str) -> Option<&PeerEntry> {
        let mut best: Option<(u64, &PeerEntry)> = None;
        let key_bytes = object_key.as_bytes();
        for peer in &self.peers {
            let score = xxh3_64_with_seed(key_bytes, peer.id_hash);
            match best {
                None => best = Some((score, peer)),
                Some((best_score, best_peer)) => {
                    if score > best_score || (score == best_score && peer.addr > best_peer.addr) {
                        best = Some((score, peer));
                    }
                }
            }
        }
        best.map(|(_, p)| p)
    }

    /// Resolve whether `object_key` is owned locally or by a remote peer.
    /// Returns [`PeerOwner::SelfOwned`] whenever `self.len() <= 1`.
    pub fn resolve_owner(&self, object_key: &str) -> PeerOwner {
        if self.peers.len() <= 1 {
            return PeerOwner::SelfOwned;
        }
        match self.select_owner(object_key) {
            Some(owner) if !owner.is_self => PeerOwner::Remote(owner.addr.clone()),
            _ => PeerOwner::SelfOwned,
        }
    }
}

/// Snapshot of peer range-cache telemetry counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PeerCacheMetricsSnapshot {
    pub hits: u64,
    pub misses: u64,
    pub fallbacks: u64,
    pub ring_size: usize,
}

/// Outcome of a single peer range-cache fetch attempt.
#[derive(Debug, PartialEq, Eq)]
pub enum PeerFetchOutcome {
    /// Owner returned exact requested bytes (`200 OK`, `bytes.len() == len`).
    Hit(Vec<u8>),
    /// Owner reported HTTP `410 Gone` (GDPR/tombstone-retired segment): caller MUST invalidate
    /// its own local cache for this key and return `NotFound` without falling back to ObjectStore
    /// or populating RAM (`P0-04` / Fable P0-1).
    Retired,
    /// Peer unavailable, timed out, circuit open, `404`, or non-200: caller should fall back
    /// seamlessly to `ObjectStore::get_range` + RAM-only cache.
    Fallback,
}

#[derive(Debug, Default)]
struct PeerBreakerState {
    consecutive_failures: u32,
    open_until: Option<Instant>,
}

struct PeerCircuitBreakers {
    threshold: u32,
    cooldown: Duration,
    states: Mutex<HashMap<String, PeerBreakerState>>,
}

impl PeerCircuitBreakers {
    fn new(threshold: u32, cooldown: Duration) -> Self {
        Self {
            threshold: threshold.max(1),
            cooldown,
            states: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `true` when `peer` is currently in an open-circuit bypass window.
    /// When cooldown has elapsed, enters half-open by pushing `open_until` forward for one probe
    /// window so concurrent callers do not stampede a recovering peer.
    fn should_bypass(&self, peer: &str) -> bool {
        let Ok(mut map) = self.states.lock() else {
            return false;
        };
        let Some(st) = map.get_mut(peer) else {
            return false;
        };
        let Some(until) = st.open_until else {
            return false;
        };
        let now = Instant::now();
        if now < until {
            return true;
        }
        // Half-open: allow this single caller through as a probe; hold other concurrent callers
        // bypassed until either `record_success` closes the breaker or the probe fails/times out.
        st.open_until = Some(now + self.cooldown);
        false
    }

    fn record_success(&self, peer: &str) {
        if let Ok(mut map) = self.states.lock() {
            if let Some(st) = map.get_mut(peer) {
                st.consecutive_failures = 0;
                st.open_until = None;
            }
        }
    }

    /// Record a transport/timeout/5xx failure for `peer`. Returns `true` on the transition that
    /// opens the circuit breaker.
    fn record_failure(&self, peer: &str) -> bool {
        let Ok(mut map) = self.states.lock() else {
            return false;
        };
        if !map.contains_key(peer) && map.len() >= MAX_TRACKED_BREAKER_PEERS {
            // Evict expired/healthy entries first to bound memory strictly across pod IP churn.
            let now = Instant::now();
            map.retain(|_, st| st.open_until.is_some_and(|u| u > now));
            if map.len() >= MAX_TRACKED_BREAKER_PEERS {
                if let Some(first_key) = map.keys().next().cloned() {
                    map.remove(&first_key);
                }
            }
        }
        let st = map.entry(peer.to_string()).or_default();
        st.consecutive_failures = st.consecutive_failures.saturating_add(1);
        if st.consecutive_failures >= self.threshold {
            let was_open = st.open_until.is_some_and(|u| u > Instant::now());
            st.open_until = Some(Instant::now() + self.cooldown);
            return !was_open;
        }
        false
    }

    fn prune_absent_peers(&self, ring: &PeerRing) {
        if let Ok(mut map) = self.states.lock() {
            map.retain(|addr, _| ring.peers().iter().any(|p| p.addr == *addr));
        }
    }
}

struct PeerRangeCacheInner {
    self_addr: Option<String>,
    self_addrs: HashSet<String>,
    preferred_ip_family: Option<IpFamily>,
    node_id: String,
    scheme: String,
    internal_token: String,
    client: reqwest::Client,
    ring: ArcSwap<PeerRing>,
    breakers: PeerCircuitBreakers,
    hits: AtomicU64,
    misses: AtomicU64,
    fallbacks: AtomicU64,
    shutdown: AtomicBool,
}

/// Consistent-hash (HRW) peer NVMe range-cache client shared across [`CachedObjectSource`]
/// handles on a Multi-VM search pod.
pub struct PeerRangeCacheClient {
    inner: Arc<PeerRangeCacheInner>,
    shutdown_tx: watch::Sender<bool>,
}

impl std::fmt::Debug for PeerRangeCacheClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerRangeCacheClient")
            .field("self_addr", &self.inner.self_addr)
            .field("scheme", &self.inner.scheme)
            .field("metrics", &self.metrics())
            .finish()
    }
}

impl Drop for PeerRangeCacheClient {
    fn drop(&mut self) {
        self.inner.shutdown.store(true, Ordering::Release);
        let _ = self.shutdown_tx.send(true);
    }
}

impl PeerRangeCacheClient {
    /// Construct from standard Multi-VM environment variables:
    /// - `NANO_SEARCH_PEERS_DNS`
    /// - `NANO_SEARCH_SELF_ADDR`
    /// - `NANO_SEARCH_PEERS`
    /// - `NANO_SEARCH_PEER_CACHE_ENABLED`
    /// - `NANO_SEARCH_PEERS_SCHEME`
    /// - `NANO_INTERNAL_CONTROL_TOKEN`
    ///
    /// Returns `None` when peer caching is disabled, neither DNS nor static peers are set, or
    /// `NANO_INTERNAL_CONTROL_TOKEN` is missing (fail-closed).
    pub fn from_env() -> Option<Arc<Self>> {
        Self::from_env_with_token_override(None)
    }

    /// Construct from standard Multi-VM environment variables, optionally overriding the internal
    /// auth token (used by standalone `StatelessSearchNode` to pass the effective
    /// `InternalTokenScope::Admin` token when `NANO_INTERNAL_ADMIN_TOKEN` is configured, while
    /// keeping `nanosiem-search` on `NANO_INTERNAL_CONTROL_TOKEN` — `R2 P2-1`).
    pub fn from_env_with_token_override(token_override: Option<String>) -> Option<Arc<Self>> {
        Self::from_env_lookup_with_token_override(|k| std::env::var(k).ok(), token_override)
    }

    pub(crate) fn from_env_lookup<F>(env: F) -> Option<Arc<Self>>
    where
        F: Fn(&str) -> Option<String>,
    {
        Self::from_env_lookup_with_token_override(env, None)
    }

    pub(crate) fn from_env_lookup_with_token_override<F>(
        env: F,
        token_override: Option<String>,
    ) -> Option<Arc<Self>>
    where
        F: Fn(&str) -> Option<String>,
    {
        let peers_dns = env(NANO_SEARCH_PEERS_DNS_ENV)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let static_peers: Vec<String> = env(NANO_SEARCH_PEERS_ENV)
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();

        if peers_dns.is_none() && static_peers.is_empty() {
            return None;
        }

        if let Some(raw_enabled) = env(NANO_SEARCH_PEER_CACHE_ENABLED_ENV) {
            if is_env_false(&raw_enabled) {
                tracing::info!(
                    "Multi-VM search peer NVMe cache mesh explicitly disabled via {NANO_SEARCH_PEER_CACHE_ENABLED_ENV}"
                );
                return None;
            }
        }

        let internal_token = token_override
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                env(NANO_INTERNAL_CONTROL_TOKEN_ENV)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            });
        let Some(internal_token) = internal_token else {
            tracing::warn!(
                "Search peer NVMe cache mesh configured but {NANO_INTERNAL_CONTROL_TOKEN_ENV} is empty; disabling peer mesh (fail-closed)"
            );
            return None;
        };

        let self_addr = env(NANO_SEARCH_SELF_ADDR_ENV)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let default_port = self_addr
            .as_deref()
            .and_then(extract_port_from_authority)
            .or_else(|| {
                peers_dns
                    .as_deref()
                    .and_then(|raw| parse_dns_target(raw).ok().map(|(_, _, p)| p))
            })
            .unwrap_or(DEFAULT_SEARCH_PEER_PORT);

        let mut extra_self_addrs: Vec<String> = env(NANO_SEARCH_SELF_ADDRS_ENV)
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        if let Some(pod_ips) = env(POD_IPS_ENV) {
            for ip_raw in pod_ips.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if let Ok(ip) = ip_raw.parse::<IpAddr>() {
                    extra_self_addrs.push(format_socket_addr_canonical(SocketAddr::new(
                        ip,
                        default_port,
                    )));
                } else if normalize_peer_authority(ip_raw).is_ok() {
                    extra_self_addrs.push(ip_raw.to_string());
                }
            }
        }

        let scheme_override = env(NANO_SEARCH_PEERS_SCHEME_ENV)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| s == "http" || s == "https");

        let inferred_scheme = peers_dns
            .as_deref()
            .and_then(|raw| parse_dns_target(raw).ok().and_then(|(s, _, _)| s))
            .or_else(|| {
                static_peers
                    .first()
                    .and_then(|raw| normalize_peer_authority(raw).ok().and_then(|(s, _)| s))
            });

        let scheme = scheme_override
            .or(inferred_scheme)
            .unwrap_or_else(|| "http".to_string());

        let cfg = PeerCacheConfig {
            peers_dns,
            self_addr,
            extra_self_addrs,
            static_peers,
            scheme,
            internal_token,
            ..Default::default()
        };

        match Self::new(cfg) {
            Ok(client) => {
                tracing::info!(
                    self_addr = ?client.inner.self_addr,
                    scheme = %client.inner.scheme,
                    ring_size = client.ring_size(),
                    "Multi-VM consistent-hash (HRW) peer NVMe cache mesh initialized"
                );
                Some(client)
            }
            Err(err) => {
                tracing::warn!(
                    error = %format!("{err:#}"),
                    "Failed to initialize search peer NVMe cache mesh; falling back to local NVMe cache only"
                );
                None
            }
        }
    }

    /// Build a new [`PeerRangeCacheClient`] from explicit [`PeerCacheConfig`].
    pub fn new(config: PeerCacheConfig) -> anyhow::Result<Arc<Self>> {
        let scheme = match config.scheme.trim().to_ascii_lowercase().as_str() {
            "http" => "http".to_string(),
            "https" => "https".to_string(),
            other => anyhow::bail!("unsupported peer cache URL scheme {other:?} (expected http or https)"),
        };

        let normalized_self = match config.self_addr.as_deref() {
            Some(raw) if !raw.trim().is_empty() => {
                let (_, canonical) = normalize_peer_authority(raw)?;
                Some(canonical)
            }
            _ => None,
        };
        let preferred_ip_family = normalized_self
            .as_deref()
            .and_then(|a| a.parse::<SocketAddr>().ok())
            .map(|sa| match sa.ip() {
                IpAddr::V4(_) => IpFamily::V4,
                IpAddr::V6(_) => IpFamily::V6,
            });
        let mut self_addrs = HashSet::new();
        if let Some(ref s) = normalized_self {
            self_addrs.insert(s.clone());
        }
        for extra in &config.extra_self_addrs {
            if let Ok((_, canonical)) = normalize_peer_authority(extra) {
                self_addrs.insert(canonical);
            }
        }
        let node_id = config
            .node_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| process_peer_node_id().to_string());

        let parsed_dns = match config.peers_dns.as_deref() {
            Some(raw) if !raw.trim().is_empty() => {
                let (_, host, port) = parse_dns_target(raw)?;
                Some((host, port))
            }
            _ => None,
        };

        // Build persistent keep-alive HTTP client inside `s3_http_runtime()` with redirects
        // strictly disabled and `.no_proxy()` so pod-LAN internal requests never traverse
        // `HTTP_PROXY` or follow attacker-controlled redirects.
        let client = {
            let _guard = s3_http_runtime().enter();
            let base = reqwest::Client::builder()
                .connect_timeout(config.connect_timeout)
                .timeout(config.request_timeout)
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .tcp_nodelay(true)
                .tcp_keepalive(Duration::from_secs(30))
                .pool_max_idle_per_host(32)
                .pool_idle_timeout(Duration::from_secs(60));

            let builder = match crate::internal_tls::apply_client_tls(base) {
                Ok(b) => b,
                Err(err) if scheme == "https" => {
                    return Err(err.context("apply internal TLS client config for HTTPS peer cache"));
                }
                Err(err) => {
                    tracing::warn!(
                        error = %format!("{err:#}"),
                        "Internal TLS client files failed to load while peer cache scheme is http; continuing with plain HTTP client"
                    );
                    reqwest::Client::builder()
                        .connect_timeout(config.connect_timeout)
                        .timeout(config.request_timeout)
                        .redirect(reqwest::redirect::Policy::none())
                        .no_proxy()
                        .tcp_nodelay(true)
                        .tcp_keepalive(Duration::from_secs(30))
                        .pool_max_idle_per_host(32)
                        .pool_idle_timeout(Duration::from_secs(60))
                }
            };
            builder
                .build()
                .map_err(|e| anyhow::anyhow!("failed to build peer cache reqwest client: {e}"))?
        };

        let initial_ring =
            PeerRing::from_addrs_with_self_set(&config.static_peers, &self_addrs);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let inner = Arc::new(PeerRangeCacheInner {
            self_addr: normalized_self,
            self_addrs,
            preferred_ip_family,
            node_id,
            scheme,
            internal_token: config.internal_token,
            client,
            ring: ArcSwap::from_pointee(initial_ring),
            breakers: PeerCircuitBreakers::new(
                config.circuit_failure_threshold,
                config.circuit_cooldown,
            ),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            fallbacks: AtomicU64::new(0),
            shutdown: AtomicBool::new(false),
        });

        if let Some((host, port)) = parsed_dns {
            let weak_inner = Arc::downgrade(&inner);
            let refresh_interval = config.dns_refresh_interval.max(Duration::from_millis(200));
            s3_http_runtime().spawn(async move {
                run_peer_dns_refresh_loop(weak_inner, host, port, refresh_interval, shutdown_rx)
                    .await;
            });
        }

        Ok(Arc::new(Self { inner, shutdown_tx }))
    }

    /// Unique peer node identity sent on `X-Nano-Peer-Node-Id` (used by `/internal/cache/range`
    /// to reject accidental self-calls immediately with `508 Loop Detected`).
    #[inline]
    pub fn node_id(&self) -> &str {
        &self.inner.node_id
    }

    /// Atomically replace the peer ring (useful for tests or external service discovery hooks).
    pub fn update_peers<I, S>(&self, addrs: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let new_ring = PeerRing::from_addrs_with_self_set(addrs, &self.inner.self_addrs);
        self.inner.breakers.prune_absent_peers(&new_ring);
        self.inner.ring.store(Arc::new(new_ring));
    }

    /// Snapshot the current [`PeerRing`] wait-free.
    #[inline]
    pub fn ring(&self) -> Arc<PeerRing> {
        self.inner.ring.load_full()
    }

    /// Number of ready peers currently in the HRW ring.
    #[inline]
    pub fn ring_size(&self) -> usize {
        self.inner.ring.load().len()
    }

    /// Resolve HRW owner for `object_key`.
    #[inline]
    pub fn resolve_owner(&self, object_key: &str) -> PeerOwner {
        self.inner.ring.load().resolve_owner(object_key)
    }

    /// Return `Some(remote_peer_addr)` iff `ring.len() > 1` and `object_key`'s HRW owner is a
    /// remote peer (not self).
    #[inline]
    pub fn remote_owner_for(&self, object_key: &str) -> Option<String> {
        match self.resolve_owner(object_key) {
            PeerOwner::SelfOwned => None,
            PeerOwner::Remote(addr) => Some(addr),
        }
    }

    /// Snapshot Prometheus counters & ring size.
    pub fn metrics(&self) -> PeerCacheMetricsSnapshot {
        PeerCacheMetricsSnapshot {
            hits: self.inner.hits.load(Ordering::Relaxed),
            misses: self.inner.misses.load(Ordering::Relaxed),
            fallbacks: self.inner.fallbacks.load(Ordering::Relaxed),
            ring_size: self.ring_size(),
        }
    }

    /// Render peer NVMe cache mesh Prometheus counters & gauge (`text/plain; version=0.0.4`),
    /// emitting zeroed series when `mesh` is `None` (single-node / disabled) so dashboards and
    /// alert rules always find the metrics cleanly.
    pub fn render_prometheus_metrics_or_zero(mesh: Option<&Self>) -> String {
        match mesh {
            Some(m) => m.render_prometheus_metrics(),
            None => Self::render_prometheus_metrics_for(PeerCacheMetricsSnapshot::default()),
        }
    }

    /// Render peer NVMe cache mesh Prometheus counters & gauge (`text/plain; version=0.0.4`).
    pub fn render_prometheus_metrics(&self) -> String {
        Self::render_prometheus_metrics_for(self.metrics())
    }

    fn render_prometheus_metrics_for(m: PeerCacheMetricsSnapshot) -> String {
        use std::fmt::Write as FmtWrite;
        let mut out = String::with_capacity(512);
        let _ = writeln!(
            out,
            "# HELP nanostore_search_peer_cache_hits_total Peer NVMe cache mesh range requests served from owner RAM/NVMe (X-Nano-Cache: HIT)."
        );
        let _ = writeln!(out, "# TYPE nanostore_search_peer_cache_hits_total counter");
        let _ = writeln!(out, "nanostore_search_peer_cache_hits_total {}", m.hits);

        let _ = writeln!(
            out,
            "# HELP nanostore_search_peer_cache_misses_total Peer NVMe cache mesh range requests filled by owner from ObjectStore (X-Nano-Cache: MISS)."
        );
        let _ = writeln!(out, "# TYPE nanostore_search_peer_cache_misses_total counter");
        let _ = writeln!(out, "nanostore_search_peer_cache_misses_total {}", m.misses);

        let _ = writeln!(
            out,
            "# HELP nanostore_search_peer_cache_fallbacks_total Peer NVMe cache mesh requests that fell back directly to ObjectStore (timeout, 5xx, 404, or open circuit)."
        );
        let _ = writeln!(
            out,
            "# TYPE nanostore_search_peer_cache_fallbacks_total counter"
        );
        let _ = writeln!(
            out,
            "nanostore_search_peer_cache_fallbacks_total {}",
            m.fallbacks
        );

        let _ = writeln!(
            out,
            "# HELP nanostore_search_peer_ring_size Number of ready search peers in the HRW NVMe cache ring."
        );
        let _ = writeln!(out, "# TYPE nanostore_search_peer_ring_size gauge");
        let _ = writeln!(out, "nanostore_search_peer_ring_size {}", m.ring_size);
        out
    }

    /// Synchronously fetch `[offset .. offset + len)` from the specified remote HRW owner peer.
    ///
    /// - Validates `peer_addr` via [`normalize_peer_authority`] to prevent URL/host injection (P2-3).
    /// - Enforces per-peer circuit breaker (bypass -> `Fallback` immediately).
    /// - Enforces `len > 0 && len <= MAX_PEER_CACHE_RANGE_BYTES`.
    /// - Sends `X-Nano-Internal-Token`, `X-Nano-Peer-Hop: 1`, and `X-Nano-Peer-Node-Id`.
    /// - Returns [`PeerFetchOutcome::Retired`] on HTTP `410 Gone` so callers invalidate local cache
    ///   without falling back to ObjectStore (`P0-04`).
    pub fn fetch_range(
        &self,
        peer_addr: &str,
        key: &str,
        etag: &str,
        offset: u64,
        len: usize,
        size: u64,
    ) -> PeerFetchOutcome {
        if len == 0 || len > MAX_PEER_CACHE_RANGE_BYTES {
            return PeerFetchOutcome::Fallback;
        }
        let Ok((_, canonical_peer)) = normalize_peer_authority(peer_addr) else {
            self.inner.fallbacks.fetch_add(1, Ordering::Relaxed);
            return PeerFetchOutcome::Fallback;
        };
        if self.inner.breakers.should_bypass(&canonical_peer) {
            self.inner.fallbacks.fetch_add(1, Ordering::Relaxed);
            return PeerFetchOutcome::Fallback;
        }

        let inner = Arc::clone(&self.inner);
        let key_owned = key.to_string();
        let etag_owned = etag.to_string();
        run_s3_async(async move {
            fetch_range_async(
                &inner,
                &canonical_peer,
                &key_owned,
                &etag_owned,
                offset,
                len,
                size,
            )
            .await
        })
    }

    /// Async variant of [`Self::fetch_range`] for async callers/tests.
    pub async fn fetch_range_async(
        &self,
        peer_addr: &str,
        key: &str,
        etag: &str,
        offset: u64,
        len: usize,
        size: u64,
    ) -> PeerFetchOutcome {
        if len == 0 || len > MAX_PEER_CACHE_RANGE_BYTES {
            return PeerFetchOutcome::Fallback;
        }
        let Ok((_, canonical_peer)) = normalize_peer_authority(peer_addr) else {
            self.inner.fallbacks.fetch_add(1, Ordering::Relaxed);
            return PeerFetchOutcome::Fallback;
        };
        if self.inner.breakers.should_bypass(&canonical_peer) {
            self.inner.fallbacks.fetch_add(1, Ordering::Relaxed);
            return PeerFetchOutcome::Fallback;
        }
        fetch_range_async(&self.inner, &canonical_peer, key, etag, offset, len, size).await
    }
}

async fn fetch_range_async(
    inner: &PeerRangeCacheInner,
    peer_addr: &str,
    key: &str,
    etag: &str,
    offset: u64,
    len: usize,
    size: u64,
) -> PeerFetchOutcome {
    let url = format!("{}://{peer_addr}/internal/cache/range", inner.scheme);
    let offset_str = offset.to_string();
    let len_str = len.to_string();
    let size_str = size.to_string();

    let mut req = inner
        .client
        .get(&url)
        .query(&[
            ("key", key),
            ("etag", etag),
            ("offset", offset_str.as_str()),
            ("len", len_str.as_str()),
            ("size", size_str.as_str()),
        ])
        .header(NANO_PEER_HOP_HEADER, "1")
        .header(NANO_PEER_NODE_ID_HEADER, inner.node_id.as_str());
    if !inner.internal_token.is_empty() {
        req = req.header(NANO_INTERNAL_TOKEN_HEADER, inner.internal_token.as_str());
    }

    let resp = match req.send().await {
        Ok(r) => r,
        Err(err) => {
            let opened = inner.breakers.record_failure(peer_addr);
            inner.fallbacks.fetch_add(1, Ordering::Relaxed);
            let chain = format!("{:#}", anyhow::Error::new(err));
            if opened {
                tracing::warn!(
                    peer = %peer_addr,
                    key = %key,
                    offset,
                    len,
                    error = %chain,
                    "Search peer NVMe cache circuit breaker opened after consecutive failures; falling back to ObjectStore"
                );
            } else {
                tracing::debug!(
                    peer = %peer_addr,
                    key = %key,
                    offset,
                    len,
                    error = %chain,
                    "Search peer NVMe cache request failed; falling back to ObjectStore"
                );
            }
            return PeerFetchOutcome::Fallback;
        }
    };

    let status = resp.status();
    if status == reqwest::StatusCode::GONE {
        // P0-1: GDPR / tombstone retirement from a healthy peer: NEVER fall back to ObjectStore!
        inner.breakers.record_success(peer_addr);
        return PeerFetchOutcome::Retired;
    }
    if status == reqwest::StatusCode::NOT_FOUND {
        // Healthy peer does not have this segment in its active catalog yet (e.g. <2s mirror lag):
        // do NOT trip breaker, fall back cleanly to ObjectStore.
        inner.breakers.record_success(peer_addr);
        inner.fallbacks.fetch_add(1, Ordering::Relaxed);
        return PeerFetchOutcome::Fallback;
    }

    if status != reqwest::StatusCode::OK {
        let opened = inner.breakers.record_failure(peer_addr);
        inner.fallbacks.fetch_add(1, Ordering::Relaxed);
        if opened {
            tracing::warn!(
                peer = %peer_addr,
                key = %key,
                status = status.as_u16(),
                "Search peer NVMe cache circuit breaker opened on non-200 status; falling back to ObjectStore"
            );
        } else {
            tracing::debug!(
                peer = %peer_addr,
                key = %key,
                status = status.as_u16(),
                "Search peer NVMe cache returned non-200; falling back to ObjectStore"
            );
        }
        return PeerFetchOutcome::Fallback;
    }

    if let Some(cl) = resp.content_length() {
        if cl != len as u64 {
            let _ = inner.breakers.record_failure(peer_addr);
            inner.fallbacks.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(
                peer = %peer_addr,
                key = %key,
                expected_len = len,
                content_length = cl,
                "Search peer NVMe cache Content-Length mismatch; falling back to ObjectStore"
            );
            return PeerFetchOutcome::Fallback;
        }
    }

    let cache_hdr_is_hit = resp
        .headers()
        .get(NANO_CACHE_STATUS_HEADER)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("HIT"));

    // Read body in bounded chunks capped strictly at `len` bytes so a misbehaving peer using
    // chunked transfer encoding without `Content-Length` can never amplify memory usage.
    let mut resp = resp;
    let mut buf = Vec::with_capacity(len.min(1024 * 1024));
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if buf.len().saturating_add(chunk.len()) > len {
                    let _ = inner.breakers.record_failure(peer_addr);
                    inner.fallbacks.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        peer = %peer_addr,
                        key = %key,
                        expected_len = len,
                        "Search peer NVMe cache streamed more bytes than requested; aborting and falling back to ObjectStore"
                    );
                    return PeerFetchOutcome::Fallback;
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(err) => {
                let _ = inner.breakers.record_failure(peer_addr);
                inner.fallbacks.fetch_add(1, Ordering::Relaxed);
                let chain = format!("{:#}", anyhow::Error::new(err));
                tracing::debug!(
                    peer = %peer_addr,
                    key = %key,
                    offset,
                    len,
                    error = %chain,
                    "Search peer NVMe cache body read failed; falling back to ObjectStore"
                );
                return PeerFetchOutcome::Fallback;
            }
        }
    }

    if buf.len() != len {
        let _ = inner.breakers.record_failure(peer_addr);
        inner.fallbacks.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(
            peer = %peer_addr,
            key = %key,
            expected_len = len,
            actual_len = buf.len(),
            "Search peer NVMe cache body length mismatch; falling back to ObjectStore"
        );
        return PeerFetchOutcome::Fallback;
    }

    inner.breakers.record_success(peer_addr);
    if cache_hdr_is_hit {
        inner.hits.fetch_add(1, Ordering::Relaxed);
    } else {
        inner.misses.fetch_add(1, Ordering::Relaxed);
    }
    PeerFetchOutcome::Hit(buf)
}

async fn run_peer_dns_refresh_loop(
    weak: Weak<PeerRangeCacheInner>,
    host: String,
    port: u16,
    interval: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut consecutive_errors: u32 = 0;
    loop {
        if *shutdown_rx.borrow() {
            return;
        }
        let Some(inner) = weak.upgrade() else {
            return;
        };
        if inner.shutdown.load(Ordering::Acquire) {
            return;
        }

        match tokio::time::timeout(DNS_LOOKUP_TIMEOUT, tokio::net::lookup_host((host.as_str(), port)))
            .await
        {
            Ok(Ok(iter)) => {
                consecutive_errors = 0;
                let resolved: Vec<SocketAddr> = iter.collect();
                let addrs = filter_dns_addrs_for_ring(&resolved, inner.preferred_ip_family);
                if !addrs.is_empty() {
                    let new_ring = PeerRing::from_addrs_with_self_set(&addrs, &inner.self_addrs);
                    let prev_len = inner.ring.load().len();
                    let new_len = new_ring.len();
                    inner.breakers.prune_absent_peers(&new_ring);
                    inner.ring.store(Arc::new(new_ring));
                    if prev_len != new_len {
                        tracing::info!(
                            dns = %host,
                            port,
                            prev_ring_size = prev_len,
                            ring_size = new_len,
                            "Updated search peer NVMe cache HRW ring from headless DNS"
                        );
                    }
                }
            }
            Ok(Err(err)) => {
                consecutive_errors = consecutive_errors.saturating_add(1);
                let chain = format!("{:#}", anyhow::Error::new(err));
                if consecutive_errors == 1 || consecutive_errors == MAX_CONSECUTIVE_DNS_ERRORS_BEFORE_CLEAR
                {
                    tracing::warn!(
                        dns = %host,
                        port,
                        consecutive_errors,
                        error = %chain,
                        "Search peer NVMe cache DNS lookup failed"
                    );
                }
                if consecutive_errors >= MAX_CONSECUTIVE_DNS_ERRORS_BEFORE_CLEAR
                    && !inner.ring.load().is_empty()
                {
                    let empty = PeerRing::default();
                    inner.breakers.prune_absent_peers(&empty);
                    inner.ring.store(Arc::new(empty));
                }
            }
            Err(_) => {
                consecutive_errors = consecutive_errors.saturating_add(1);
                if consecutive_errors == 1 || consecutive_errors == MAX_CONSECUTIVE_DNS_ERRORS_BEFORE_CLEAR
                {
                    tracing::warn!(
                        dns = %host,
                        port,
                        consecutive_errors,
                        "Search peer NVMe cache DNS lookup timed out"
                    );
                }
                // P2-1: Mirror Ok(Err(_)): clear stale ring after consecutive DNS timeouts so
                // persistent CoreDNS/service outages don't keep dialing stale pod IPs indefinitely.
                if consecutive_errors >= MAX_CONSECUTIVE_DNS_ERRORS_BEFORE_CLEAR
                    && !inner.ring.load().is_empty()
                {
                    let empty = PeerRing::default();
                    inner.breakers.prune_absent_peers(&empty);
                    inner.ring.store(Arc::new(empty));
                }
            }
        }

        if inner.shutdown.load(Ordering::Acquire) {
            return;
        }
        drop(inner);

        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return;
                }
            }
        }
    }
}

#[inline]
fn is_env_false(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "no" | "off"
    )
}

#[inline]
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

#[inline]
fn format_socket_addr_canonical(sa: SocketAddr) -> String {
    match canonical_ip(sa.ip()) {
        IpAddr::V4(v4) => format!("{v4}:{}", sa.port()),
        IpAddr::V6(v6) => format!("[{v6}]:{}", sa.port()),
    }
}

/// Filter DNS `A`/`AAAA` answers for dual-stack Kubernetes headless Services so each dual-stack
/// pod appears ONCE in the HRW ring (matching `preferred_family` when both families exist, P0-3).
pub(crate) fn filter_dns_addrs_for_ring(
    resolved: &[SocketAddr],
    preferred_family: Option<IpFamily>,
) -> Vec<String> {
    if let Some(fam) = preferred_family {
        let filtered: Vec<String> = resolved
            .iter()
            .filter(|sa| {
                matches!(
                    (canonical_ip(sa.ip()), fam),
                    (IpAddr::V4(_), IpFamily::V4) | (IpAddr::V6(_), IpFamily::V6)
                )
            })
            .copied()
            .map(format_socket_addr_canonical)
            .collect();
        if !filtered.is_empty() {
            return filtered;
        }
    }
    resolved
        .iter()
        .copied()
        .map(format_socket_addr_canonical)
        .collect()
}

fn extract_port_from_authority(raw: &str) -> Option<u16> {
    let (_, rest) = strip_optional_scheme(raw).ok()?;
    let (_, port_str) = rest.rsplit_once(':')?;
    let port = port_str.parse::<u16>().ok()?;
    (port > 0).then_some(port)
}

fn strip_optional_scheme(raw: &str) -> anyhow::Result<(Option<String>, &str)> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("http://") {
        Ok((Some("http".to_string()), rest))
    } else if let Some(rest) = trimmed.strip_prefix("https://") {
        Ok((Some("https".to_string()), rest))
    } else if trimmed.contains("://") {
        anyhow::bail!("unsupported scheme in peer address {raw:?} (only http/https allowed)");
    } else {
        Ok((None, trimmed))
    }
}

fn validate_peer_hostname(host: &str) -> anyhow::Result<String> {
    let host = host.trim_end_matches('.');
    if host.is_empty() || host.len() > 253 {
        anyhow::bail!("invalid peer hostname {host:?}");
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        anyhow::bail!("peer hostname {host:?} contains disallowed characters");
    }
    for label in host.split('.') {
        if label.is_empty() || label.starts_with('-') || label.ends_with('-') {
            anyhow::bail!("invalid DNS label in peer hostname {host:?}");
        }
    }
    Ok(host.to_ascii_lowercase())
}

/// Strictly validate and canonicalize a peer authority (`ip:port`, `[ipv6]:port`, unbracketed
/// `ipv6:port` from Kubernetes `$(POD_IP):port`, or `host:port`, optionally prefixed with
/// `http://` or `https://`). Rejects paths, query strings, userinfo, whitespace, control
/// characters, and port 0.
pub(crate) fn normalize_peer_authority(raw: &str) -> anyhow::Result<(Option<String>, String)> {
    let (scheme, rest) = strip_optional_scheme(raw)?;
    if rest.is_empty()
        || rest
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || matches!(b, b'/' | b'\\' | b'?' | b'#' | b'@'))
    {
        anyhow::bail!("invalid peer authority {raw:?}");
    }
    if let Ok(sa) = rest.parse::<SocketAddr>() {
        if sa.port() == 0 {
            anyhow::bail!("peer port must be non-zero in {raw:?}");
        }
        return Ok((scheme, format_socket_addr_canonical(sa)));
    }
    let (host, port_str) = rest
        .rsplit_once(':')
        .ok_or_else(|| anyhow::anyhow!("peer authority {raw:?} must include :port"))?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid peer port in {raw:?}"))?;
    if port == 0 {
        anyhow::bail!("peer port must be non-zero in {raw:?}");
    }
    // P0-3: Kubernetes `$(POD_IP):3002` on IPv6 pods expands to unbracketed `fd00::5:3002`.
    if let Ok(v6) = host.parse::<Ipv6Addr>() {
        return Ok((
            scheme,
            format_socket_addr_canonical(SocketAddr::new(IpAddr::V6(v6), port)),
        ));
    }
    let norm_host = validate_peer_hostname(host)?;
    Ok((scheme, format!("{norm_host}:{port}")))
}

fn parse_dns_target(raw: &str) -> anyhow::Result<(Option<String>, String, u16)> {
    let (scheme, rest) = strip_optional_scheme(raw)?;
    if rest.is_empty()
        || rest
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || matches!(b, b'/' | b'\\' | b'?' | b'#' | b'@'))
    {
        anyhow::bail!("invalid DNS target {raw:?}");
    }
    let (host_raw, port) = match rest.rsplit_once(':') {
        Some((h, p)) => {
            let parsed_port: u16 = p
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid port in DNS target {raw:?}"))?;
            if parsed_port == 0 {
                anyhow::bail!("DNS target port must be non-zero in {raw:?}");
            }
            (h, parsed_port)
        }
        None => (rest, DEFAULT_SEARCH_PEER_PORT),
    };
    let host = validate_peer_hostname(host_raw)?;
    Ok((scheme, host, port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::object_store::{
        CachedObjectSource, InMemoryObjectStore, NvmeRangeCache, ObjectStore, SegmentByteSource,
        SimulatedS3Store,
    };
    use axum::extract::{Query, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::get;
    use axum::Router;
    use serde::Deserialize;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn hrw_ring_key_stability_and_minimal_movement_on_add_remove() {
        let initial_peers = vec![
            "10.0.0.1:3002",
            "10.0.0.2:3002",
            "10.0.0.3:3002",
            "10.0.0.4:3002",
        ];
        // Input order must not affect ring determinism.
        let reversed_peers = vec![
            "10.0.0.4:3002",
            "10.0.0.2:3002",
            "10.0.0.1:3002",
            "10.0.0.3:3002",
        ];
        let ring4_a = PeerRing::from_addrs(&initial_peers, Some("10.0.0.1:3002"));
        let ring4_b = PeerRing::from_addrs(&reversed_peers, Some("10.0.0.2:3002"));
        assert_eq!(ring4_a.len(), 4);
        assert_eq!(ring4_b.len(), 4);

        let keys: Vec<String> = (0..2_000)
            .map(|i| format!("segments/day=2026-12-26/seg_{i:06}.seg"))
            .collect();

        // Both pods MUST pick the exact same owner for 100% of keys.
        let mut counts: HashMap<String, usize> = HashMap::new();
        let mut owners4: Vec<String> = Vec::with_capacity(keys.len());
        for k in &keys {
            let oa = ring4_a.select_owner(k).unwrap().addr.clone();
            let ob = ring4_b.select_owner(k).unwrap().addr.clone();
            assert_eq!(oa, ob, "owner mismatch for key {k}");
            *counts.entry(oa.clone()).or_default() += 1;
            owners4.push(oa);
        }

        // Balance: each of the 4 peers should own ~25% (+/- 5%) of 2,000 keys.
        for peer in &initial_peers {
            let c = counts.get(*peer).copied().unwrap_or(0);
            assert!(
                (400..=600).contains(&c),
                "peer {peer} owned {c}/2000 keys (expected ~500)"
            );
        }

        // Scale up 4 -> 5 pods: ideal HRW movement is 1/5 = 20%; verify <= 24% and EVERY moved
        // key moved exclusively to the new 5th pod!
        let peers5 = vec![
            "10.0.0.1:3002",
            "10.0.0.2:3002",
            "10.0.0.3:3002",
            "10.0.0.4:3002",
            "10.0.0.5:3002",
        ];
        let ring5 = PeerRing::from_addrs(&peers5, Some("10.0.0.1:3002"));
        let mut moved_on_add = 0usize;
        for (k, old_owner) in keys.iter().zip(&owners4) {
            let new_owner = &ring5.select_owner(k).unwrap().addr;
            if new_owner != old_owner {
                moved_on_add += 1;
                assert_eq!(
                    new_owner, "10.0.0.5:3002",
                    "HRW invariant violated: key {k} moved from {old_owner} to existing peer {new_owner}"
                );
            }
        }
        let move_add_ratio = moved_on_add as f64 / keys.len() as f64;
        assert!(
            (0.16..=0.24).contains(&move_add_ratio),
            "unexpected add movement ratio: {move_add_ratio:.3} ({moved_on_add}/2000)"
        );

        // Scale down 4 -> 3 pods (remove 10.0.0.4): ONLY keys previously owned by 10.0.0.4 move!
        let peers3 = vec!["10.0.0.1:3002", "10.0.0.2:3002", "10.0.0.3:3002"];
        let ring3 = PeerRing::from_addrs(&peers3, Some("10.0.0.1:3002"));
        let mut moved_on_remove = 0usize;
        for (k, old_owner) in keys.iter().zip(&owners4) {
            let new_owner = &ring3.select_owner(k).unwrap().addr;
            if new_owner != old_owner {
                moved_on_remove += 1;
                assert_eq!(
                    old_owner, "10.0.0.4:3002",
                    "HRW invariant violated: surviving peer {old_owner} lost key {k} to {new_owner}"
                );
            }
        }
        assert_eq!(moved_on_remove, counts["10.0.0.4:3002"]);
    }

    #[test]
    fn peer_authority_validation_rejects_injection_and_normalizes_ipv6_and_dual_stack() {
        assert_eq!(
            normalize_peer_authority("10.244.1.5:3002").unwrap(),
            (None, "10.244.1.5:3002".to_string())
        );
        assert_eq!(
            normalize_peer_authority("[::ffff:10.244.1.5]:3002").unwrap(),
            (None, "10.244.1.5:3002".to_string())
        );
        // P0-3: unbracketed IPv6 from Kubernetes `$(POD_IP):3002` canonicalizes to bracketed form.
        assert_eq!(
            normalize_peer_authority("fd00::5:3002").unwrap(),
            (None, "[fd00::5]:3002".to_string())
        );
        assert_eq!(
            normalize_peer_authority("[fd00::5]:3002").unwrap(),
            (None, "[fd00::5]:3002".to_string())
        );
        assert_eq!(
            normalize_peer_authority("::ffff:10.244.1.5:3002").unwrap(),
            (None, "10.244.1.5:3002".to_string())
        );
        assert_eq!(
            normalize_peer_authority("https://Search-0.Headless.Svc:3002").unwrap(),
            (Some("https".to_string()), "search-0.headless.svc:3002".to_string())
        );

        // P0-3: Dual-stack DNS filtering retains only the self IP family so each pod appears once.
        let dual_dns: Vec<SocketAddr> = vec![
            "10.244.1.5:3002".parse().unwrap(),
            "[fd00::5]:3002".parse().unwrap(),
            "10.244.1.6:3002".parse().unwrap(),
            "[fd00::6]:3002".parse().unwrap(),
        ];
        assert_eq!(
            filter_dns_addrs_for_ring(&dual_dns, Some(IpFamily::V4)),
            vec!["10.244.1.5:3002".to_string(), "10.244.1.6:3002".to_string()]
        );
        assert_eq!(
            filter_dns_addrs_for_ring(&dual_dns, Some(IpFamily::V6)),
            vec!["[fd00::5]:3002".to_string(), "[fd00::6]:3002".to_string()]
        );
        // IPv6 self-ID matches canonicalized ring entry cleanly.
        let ring_v6 = PeerRing::from_addrs(["[fd00::5]:3002", "[fd00::6]:3002"], Some("fd00::5:3002"));
        assert!(ring_v6.peers().iter().any(|p| p.addr == "[fd00::5]:3002" && p.is_self));

        for bad in [
            "",
            "10.0.0.1:0",
            "10.0.0.1:3002/evil",
            "user@10.0.0.1:3002",
            "10.0.0.1:3002?x=1",
            "10.0.0.1:3002#frag",
            "ftp://10.0.0.1:3002",
            "10.0.0.1:3002\r\nX-Injected: 1",
        ] {
            assert!(
                normalize_peer_authority(bad).is_err(),
                "expected invalid peer authority {bad:?} to fail"
            );
        }
    }

    #[test]
    fn self_vs_remote_routing_and_single_peer_bypass() {
        let single = PeerRing::from_addrs(["10.0.0.1:3002"], Some("10.0.0.1:3002"));
        assert_eq!(single.resolve_owner("seg/a.seg"), PeerOwner::SelfOwned);

        let dual = PeerRing::from_addrs(["10.0.0.1:3002", "10.0.0.2:3002"], Some("10.0.0.1:3002"));
        let mut self_cnt = 0usize;
        let mut remote_cnt = 0usize;
        for i in 0..100 {
            match dual.resolve_owner(&format!("seg/{i}.seg")) {
                PeerOwner::SelfOwned => self_cnt += 1,
                PeerOwner::Remote(addr) => {
                    assert_eq!(addr, "10.0.0.2:3002");
                    remote_cnt += 1;
                }
            }
        }
        assert!(self_cnt > 25 && remote_cnt > 25);
    }

    #[test]
    fn from_env_lookup_respects_enable_flag_and_fail_closed_token() {
        // Missing token -> fail-closed None.
        let none_no_token = PeerRangeCacheClient::from_env_lookup(|k| match k {
            NANO_SEARCH_PEERS_ENV => Some("127.0.0.1:3002,127.0.0.1:3003".into()),
            _ => None,
        });
        assert!(none_no_token.is_none());

        // Explicit disable -> None even with token + peers.
        let disabled = PeerRangeCacheClient::from_env_lookup(|k| match k {
            NANO_SEARCH_PEERS_ENV => Some("127.0.0.1:3002,127.0.0.1:3003".into()),
            NANO_INTERNAL_CONTROL_TOKEN_ENV => Some("secret".into()),
            NANO_SEARCH_PEER_CACHE_ENABLED_ENV => Some("false".into()),
            _ => None,
        });
        assert!(disabled.is_none());

        // Valid static peers + token -> active client.
        let active = PeerRangeCacheClient::from_env_lookup(|k| match k {
            NANO_SEARCH_PEERS_ENV => Some("127.0.0.1:3002,127.0.0.1:3003".into()),
            NANO_SEARCH_SELF_ADDR_ENV => Some("127.0.0.1:3002".into()),
            NANO_INTERNAL_CONTROL_TOKEN_ENV => Some("secret".into()),
            _ => None,
        })
        .expect("peer cache client should initialize");
        assert_eq!(active.ring_size(), 2);
        assert_eq!(active.inner.internal_token, "secret");

        // R2 P2-1: Explicit admin token override supersedes NANO_INTERNAL_CONTROL_TOKEN and works
        // even when NANO_INTERNAL_CONTROL_TOKEN is unset; empty override still falls back cleanly.
        let overridden = PeerRangeCacheClient::from_env_lookup_with_token_override(
            |k| match k {
                NANO_SEARCH_PEERS_ENV => Some("127.0.0.1:3002,127.0.0.1:3003".into()),
                NANO_INTERNAL_CONTROL_TOKEN_ENV => Some("ctrl-secret".into()),
                _ => None,
            },
            Some("admin-only-secret".into()),
        )
        .expect("override token should initialize");
        assert_eq!(overridden.inner.internal_token, "admin-only-secret");

        let admin_only = PeerRangeCacheClient::from_env_lookup_with_token_override(
            |k| match k {
                NANO_SEARCH_PEERS_ENV => Some("127.0.0.1:3002,127.0.0.1:3003".into()),
                _ => None,
            },
            Some("admin-only-secret".into()),
        )
        .expect("admin-only override should initialize without control token");
        assert_eq!(admin_only.inner.internal_token, "admin-only-secret");
    }

    #[derive(Deserialize)]
    struct MockRangeQuery {
        key: String,
        offset: u64,
        len: usize,
    }

    #[tokio::test]
    async fn circuit_breaker_opens_half_opens_and_recovers() {
        let mode = Arc::new(AtomicUsize::new(0)); // 0 = 500 error, 1 = 200 OK
        let hits = Arc::new(AtomicUsize::new(0));
        let mode_cl = Arc::clone(&mode);
        let hits_cl = Arc::clone(&hits);

        let app = Router::new()
            .route(
                "/internal/cache/range",
                get(
                    move |Query(q): Query<MockRangeQuery>, headers: HeaderMap| {
                        let mode = Arc::clone(&mode_cl);
                        let hits = Arc::clone(&hits_cl);
                        async move {
                            hits.fetch_add(1, Ordering::Relaxed);
                            assert_eq!(
                                headers
                                    .get(NANO_PEER_HOP_HEADER)
                                    .and_then(|v| v.to_str().ok()),
                                Some("1")
                            );
                            if mode.load(Ordering::Acquire) == 0 {
                                (StatusCode::INTERNAL_SERVER_ERROR, Vec::new()).into_response()
                            } else {
                                let payload = vec![0xABu8; q.len];
                                let _ = (q.key, q.offset);
                                (
                                    StatusCode::OK,
                                    [(NANO_CACHE_STATUS_HEADER, "HIT")],
                                    payload,
                                )
                                    .into_response()
                            }
                        }
                    },
                ),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap().to_string();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = PeerRangeCacheClient::new(PeerCacheConfig {
            self_addr: Some("127.0.0.1:1".into()),
            static_peers: vec!["127.0.0.1:1".into(), peer_addr.clone()],
            internal_token: "tok-cb".into(),
            circuit_failure_threshold: 3,
            circuit_cooldown: Duration::from_millis(120),
            ..Default::default()
        })
        .unwrap();

        // 3 consecutive 500s trip the breaker.
        for _ in 0..3 {
            assert!(matches!(
                client
                    .fetch_range_async(&peer_addr, "seg/a.seg", "e1", 0, 16, 64)
                    .await,
                PeerFetchOutcome::Fallback
            ));
        }
        assert_eq!(hits.load(Ordering::Relaxed), 3);

        // While open, calls bypass immediately WITHOUT hitting the peer server!
        assert!(matches!(
            client
                .fetch_range_async(&peer_addr, "seg/a.seg", "e1", 0, 16, 64)
                .await,
            PeerFetchOutcome::Fallback
        ));
        assert_eq!(
            hits.load(Ordering::Relaxed),
            3,
            "open breaker must bypass peer without network call"
        );

        // Wait for cooldown -> half-open probe succeeds -> breaker closes!
        tokio::time::sleep(Duration::from_millis(150)).await;
        mode.store(1, Ordering::Release);
        match client
            .fetch_range_async(&peer_addr, "seg/a.seg", "e1", 0, 16, 64)
            .await
        {
            PeerFetchOutcome::Hit(bytes) => assert_eq!(bytes, vec![0xABu8; 16]),
            other => panic!("half-open probe should succeed, got {other:?}"),
        }
        assert_eq!(hits.load(Ordering::Relaxed), 4);
        let m = client.metrics();
        assert_eq!(m.hits, 1);
        assert_eq!(m.fallbacks, 4);

        // P2-3: Invalid peer_addr is rejected at fetch_range_async entry without network call.
        assert_eq!(
            client
                .fetch_range_async("127.0.0.1:3002/evil?x=1", "seg/a.seg", "e1", 0, 16, 64)
                .await,
            PeerFetchOutcome::Fallback
        );
        assert_eq!(hits.load(Ordering::Relaxed), 4);

        srv.abort();
    }

    #[tokio::test]
    async fn p0_1_peer_410_gone_invalidates_caller_cache_and_never_falls_back_to_object_store() {
        let gone_app = Router::new().route(
            "/internal/cache/range",
            get(|| async { (StatusCode::GONE, "object retired") }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gone_addr = listener.local_addr().unwrap().to_string();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, gone_app).await;
        });

        let store = Arc::new(
            SimulatedS3Store::new(Arc::new(InMemoryObjectStore::new()), Duration::ZERO)
                .with_real_sleep(false),
        );
        let ring = PeerRing::from_addrs(["127.0.0.1:1", gone_addr.as_str()], Some("127.0.0.1:1"));
        let key = (0..1000)
            .map(|i| format!("segments/gdpr_erased_{i}.seg"))
            .find(|k| ring.resolve_owner(k) == PeerOwner::Remote(gone_addr.clone()))
            .unwrap();
        let payload = vec![0xEEu8; 1024];
        let meta = store.put(&key, &payload).unwrap();

        let tmp = tempfile::tempdir().unwrap();
        let local_cache = Arc::new(NvmeRangeCache::open(tmp.path(), 4 * 1024 * 1024).unwrap());
        let mesh = PeerRangeCacheClient::new(PeerCacheConfig {
            self_addr: Some("127.0.0.1:1".into()),
            static_peers: vec!["127.0.0.1:1".into(), gone_addr.clone()],
            internal_token: "tok".into(),
            ..Default::default()
        })
        .unwrap();

        let src = CachedObjectSource::from_meta(
            Arc::clone(&store) as Arc<dyn ObjectStore>,
            Some(Arc::clone(&local_cache)),
            meta,
        )
        .with_peer_mesh(Some(Arc::clone(&mesh)));

        let err = tokio::task::spawn_blocking(move || src.read_range(0, 128))
            .await
            .unwrap()
            .expect_err("410 Gone from peer MUST return NotFound without ObjectStore fallback");
        assert!(
            matches!(err, crate::storage::StorageError::NotFound { .. }),
            "expected NotFound on 410 Gone, got {err:?}"
        );
        assert_eq!(
            store.snapshot().range_gets + store.snapshot().full_gets,
            0,
            "410 Gone MUST NEVER fall back to ObjectStore"
        );
        assert!(
            local_cache.is_key_retired_since(&key, 0),
            "410 Gone MUST immediately retire key in caller local NvmeRangeCache"
        );
        assert_eq!(
            local_cache.metrics().bytes_written,
            0,
            "410 Gone MUST NOT write anything to caller NVMe"
        );
        assert_eq!(
            mesh.metrics().fallbacks,
            0,
            "410 Gone is semantic retirement, not a fallback"
        );

        srv.abort();
    }

    #[tokio::test]
    async fn timeout_falls_back_to_object_store_and_non_owner_writes_zero_nvme_bytes() {
        // Peer server that sleeps past request_timeout (100ms) -> forces timeout fallback.
        let slow_app = Router::new().route(
            "/internal/cache/range",
            get(|| async {
                tokio::time::sleep(Duration::from_millis(400)).await;
                (StatusCode::OK, vec![0u8; 32])
            }),
        );
        let slow_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slow_addr = slow_listener.local_addr().unwrap().to_string();
        let slow_srv = tokio::spawn(async move {
            let _ = axum::serve(slow_listener, slow_app).await;
        });

        // Fast healthy peer server returning payload directly from owner.
        #[derive(Clone)]
        struct FastState {
            payload: Arc<Vec<u8>>,
            reqs: Arc<AtomicUsize>,
        }
        let payload = Arc::new((0..4096u32).map(|i| (i % 251) as u8).collect::<Vec<u8>>());
        let fast_reqs = Arc::new(AtomicUsize::new(0));
        let fast_state = FastState {
            payload: Arc::clone(&payload),
            reqs: Arc::clone(&fast_reqs),
        };
        let fast_app = Router::new()
            .route(
                "/internal/cache/range",
                get(|State(st): State<FastState>, Query(q): Query<MockRangeQuery>| async move {
                    st.reqs.fetch_add(1, Ordering::Relaxed);
                    let start = q.offset as usize;
                    let slice = st.payload[start..start + q.len].to_vec();
                    (StatusCode::OK, [(NANO_CACHE_STATUS_HEADER, "HIT")], slice)
                }),
            )
            .with_state(fast_state);
        let fast_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fast_addr = fast_listener.local_addr().unwrap().to_string();
        let fast_srv = tokio::spawn(async move {
            let _ = axum::serve(fast_listener, fast_app).await;
        });

        let store = Arc::new(
            SimulatedS3Store::new(Arc::new(InMemoryObjectStore::new()), Duration::ZERO)
                .with_real_sleep(false),
        );
        // Find a key owned by `fast_addr` and a key owned by `slow_addr` (self is `127.0.0.1:1`).
        let ring_fast = PeerRing::from_addrs(["127.0.0.1:1", fast_addr.as_str()], Some("127.0.0.1:1"));
        let remote_key = (0..1000)
            .map(|i| format!("segments/mesh_{i}.seg"))
            .find(|k| ring_fast.resolve_owner(k) == PeerOwner::Remote(fast_addr.clone()))
            .unwrap();
        let meta_fast = store.put(&remote_key, &payload).unwrap();

        let ring_slow = PeerRing::from_addrs(["127.0.0.1:1", slow_addr.as_str()], Some("127.0.0.1:1"));
        let timeout_key = (0..1000)
            .map(|i| format!("segments/slow_{i}.seg"))
            .find(|k| ring_slow.resolve_owner(k) == PeerOwner::Remote(slow_addr.clone()))
            .unwrap();
        let meta_slow = store.put(&timeout_key, &payload).unwrap();

        let tmp = tempfile::tempdir().unwrap();
        // >= 1 MiB so RAM tier is enabled on the non-owner!
        let local_cache = Arc::new(NvmeRangeCache::open(tmp.path(), 4 * 1024 * 1024).unwrap());

        // 1. Remote healthy peer hit -> serves exact bytes, 0 S3 GETs, 0 NVMe disk bytes written,
        //    and repeat read hits local RAM (0 additional peer requests!).
        let mesh_fast = PeerRangeCacheClient::new(PeerCacheConfig {
            self_addr: Some("127.0.0.1:1".into()),
            static_peers: vec!["127.0.0.1:1".into(), fast_addr.clone()],
            internal_token: "tok".into(),
            ..Default::default()
        })
        .unwrap();
        let src_fast = CachedObjectSource::from_meta(
            Arc::clone(&store) as Arc<dyn ObjectStore>,
            Some(Arc::clone(&local_cache)),
            meta_fast,
        )
        .with_peer_mesh(Some(Arc::clone(&mesh_fast)));

        let r1 = tokio::task::spawn_blocking({
            let src = Arc::new(src_fast);
            let src2 = Arc::clone(&src);
            move || {
                let first = src.read_range(128, 256).unwrap();
                let second = src2.read_range(128, 256).unwrap();
                (first, second)
            }
        })
        .await
        .unwrap();
        assert_eq!(r1.0, payload[128..384]);
        assert_eq!(r1.1, payload[128..384]);
        assert_eq!(
            fast_reqs.load(Ordering::Relaxed),
            1,
            "second read on non-owner must hit local RAM tier with 0 extra peer requests"
        );
        assert_eq!(
            store.snapshot().range_gets + store.snapshot().full_gets,
            0,
            "peer cache hit must incur 0 ObjectStore GETs"
        );
        assert_eq!(
            local_cache.metrics().current_bytes,
            0,
            "non-owner MUST write 0 bytes to local NVMe disk"
        );
        assert_eq!(
            local_cache.metrics().bytes_written,
            0,
            "non-owner MUST write 0 bytes to local NVMe disk"
        );
        assert_eq!(mesh_fast.metrics().hits, 1);

        // 2. Remote peer timeout -> falls back seamlessly to ObjectStore AND still writes 0 NVMe bytes!
        let mesh_slow = PeerRangeCacheClient::new(PeerCacheConfig {
            self_addr: Some("127.0.0.1:1".into()),
            static_peers: vec!["127.0.0.1:1".into(), slow_addr.clone()],
            internal_token: "tok".into(),
            request_timeout: Duration::from_millis(100),
            ..Default::default()
        })
        .unwrap();
        let src_slow = CachedObjectSource::from_meta(
            Arc::clone(&store) as Arc<dyn ObjectStore>,
            Some(Arc::clone(&local_cache)),
            meta_slow,
        )
        .with_peer_mesh(Some(Arc::clone(&mesh_slow)));

        let fallback_bytes = tokio::task::spawn_blocking(move || src_slow.read_range(64, 128).unwrap())
            .await
            .unwrap();
        assert_eq!(fallback_bytes, payload[64..192]);
        assert_eq!(store.snapshot().range_gets + store.snapshot().full_gets, 1);
        assert_eq!(mesh_slow.metrics().fallbacks, 1);
        assert_eq!(
            local_cache.metrics().current_bytes,
            0,
            "timeout fallback on non-owner MUST NOT pollute non-owner NVMe"
        );

        // 3. `read_full_segment_cached`, `read_range_uncached`, and `cache_range_hint` on non-owner
        //    also route through peer mesh and NEVER write to non-owner NVMe disk!
        let meta_fast2 = store.head(&remote_key).unwrap();
        let src_fast2 = CachedObjectSource::from_meta(
            Arc::clone(&store) as Arc<dyn ObjectStore>,
            Some(Arc::clone(&local_cache)),
            meta_fast2,
        )
        .with_peer_mesh(Some(Arc::clone(&mesh_fast)));
        let (full_got, uncached_got) = tokio::task::spawn_blocking(move || {
            let full = src_fast2.read_full_segment_cached().unwrap();
            let span = src_fast2.read_range_uncached(512, 256).unwrap();
            src_fast2.cache_range_hint(512, &span);
            (full, span)
        })
        .await
        .unwrap();
        assert_eq!(full_got, *payload);
        assert_eq!(uncached_got, payload[512..768]);
        assert_eq!(
            store.snapshot().range_gets + store.snapshot().full_gets,
            1,
            "full-segment and uncached span reads on non-owner must hit peer mesh (0 extra S3 GETs)"
        );
        assert_eq!(
            local_cache.metrics().bytes_written,
            0,
            "read_full_segment_cached + cache_range_hint on non-owner MUST write 0 NVMe bytes"
        );

        slow_srv.abort();
        fast_srv.abort();
    }
}

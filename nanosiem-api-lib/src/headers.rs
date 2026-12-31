//! HTTP header extraction helpers shared between open-core and enterprise
//! handlers.
//!
//! `extract_client_ip` carries non-trivial security semantics (trusted-proxy
//! CIDR enforcement) — the configuration is loaded once at process start
//! from the `TRUSTED_PROXY_CIDRS` environment variable, and the addresses of
//! the proxies named in `TRUSTED_PROXY_HOSTS` are kept current. Keeping a single
//! implementation here avoids drift between handler tiers.

use axum::http::{header, HeaderMap};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::{Arc, LazyLock, OnceLock, RwLock};
use std::time::{Duration, Instant};

/// A CIDR range parsed from `TRUSTED_PROXY_CIDRS`.
struct CidrRange {
    network: IpAddr,
    prefix_len: u8,
}

impl CidrRange {
    /// Parse a CIDR string like "10.0.0.0/8" or "::1/128".
    fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        let (addr_str, prefix_str) = s.split_once('/')?;
        let network: IpAddr = addr_str.parse().ok()?;
        let prefix_len: u8 = prefix_str.parse().ok()?;
        let max_bits = if network.is_ipv4() { 32 } else { 128 };
        if prefix_len > max_bits {
            return None;
        }
        Some(Self {
            network,
            prefix_len,
        })
    }

    /// Check whether `addr` falls within this CIDR range.
    fn contains(&self, addr: IpAddr) -> bool {
        let addr = match addr {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
            v4 => v4,
        };
        match (self.network, addr) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = u32::MAX
                    .checked_shl(32 - self.prefix_len as u32)
                    .unwrap_or(0);
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = u128::MAX
                    .checked_shl(128 - self.prefix_len as u32)
                    .unwrap_or(0);
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false, // v4/v6 mismatch
        }
    }
}

/// SECURITY: Trusted proxy CIDRs, loaded once from the `TRUSTED_PROXY_CIDRS`
/// environment variable (comma-separated, e.g. "10.0.0.0/8,172.16.0.0/12").
///
/// When this list is **non-empty**, proxy headers (`X-Forwarded-For`,
/// `CF-Connecting-IP`, `True-Client-IP`) are only trusted if the direct
/// connection IP (`connect_info`) falls within one of these CIDRs. If the
/// connection comes from an untrusted IP, we ignore all proxy headers and
/// use the socket address directly. This prevents attackers who connect
/// directly (bypassing the load balancer) from spoofing their IP via headers.
///
/// When **unset or empty**, proxy headers are NOT trusted — the socket
/// address is used directly. This is the secure default. Set this variable
/// to the CIDRs of your load balancer / reverse proxy (e.g. GKE, Cloudflare)
/// to enable proxy header trust in production.
static TRUSTED_PROXY_CIDRS: LazyLock<Vec<CidrRange>> = LazyLock::new(|| {
    std::env::var("TRUSTED_PROXY_CIDRS")
        .unwrap_or_default()
        .split(',')
        .filter_map(|s| {
            let s = s.trim();
            if s.is_empty() {
                return None;
            }
            match CidrRange::parse(s) {
                Some(cidr) => Some(cidr),
                None => {
                    tracing::error!("Invalid CIDR in TRUSTED_PROXY_CIDRS: {:?} — skipping", s);
                    None
                }
            }
        })
        .collect()
});

/// The proxies named in `TRUSTED_PROXY_HOSTS` (NAN-6322). Unset when none is named.
static TRUSTED_PROXY_HOSTS: OnceLock<Arc<ProxyHosts>> = OnceLock::new();

const PROXY_HOST_REFRESH: Duration = Duration::from_secs(5);
/// Shortest time between two lookups when requests from unknown peers ask for one.
const PROXY_HOST_MIN_REFRESH: Duration = Duration::from_secs(1);
/// How long the last known address outlives a failing lookup, so a DNS blip does not lock users
/// out, but an address the proxy has given up is not trusted for long.
const PROXY_HOST_STALE_AFTER: Duration = Duration::from_secs(60);
/// How long an address stays trusted once DNS no longer lists it: a proxy that is shutting down
/// leaves DNS first and then finishes the requests it still has.
const PROXY_HOST_DRAIN: Duration = Duration::from_secs(20);

/// Trust the bundled proxy by NAME: `TRUSTED_PROXY_HOSTS` is a comma-separated list of DNS names
/// (a Compose service, a headless Kubernetes Service). Exactly the addresses behind those names
/// are trusted, so a chart need not guess a pod or bridge range, and nothing else on that
/// network can claim a client address. Call once at startup; does nothing when unset.
pub fn start_trusted_proxy_host_resolver() {
    let hosts: Vec<String> = std::env::var("TRUSTED_PROXY_HOSTS")
        .unwrap_or_default()
        .split(',')
        .map(|host| host.trim().to_owned())
        .filter(|host| !host.is_empty())
        .collect();
    if hosts.is_empty() {
        return;
    }
    tracing::info!(?hosts, "trusting forwarded client addresses from these proxies");
    match ProxyHosts::start(hosts, |host| {
        Ok((host, 0).to_socket_addrs()?.map(|addr| addr.ip()).collect())
    }) {
        Ok(proxies) => drop(TRUSTED_PROXY_HOSTS.set(proxies)),
        Err(error) => {
            tracing::error!(%error, "cannot resolve TRUSTED_PROXY_HOSTS; no proxy is trusted by name");
        }
    }
}

/// Current addresses of the named proxies, kept up to date by a background thread.
struct ProxyHosts {
    ips: RwLock<HashSet<IpAddr>>,
    lookup_now: SyncSender<()>,
}

impl ProxyHosts {
    fn start(
        hosts: Vec<String>,
        resolve: impl Fn(&str) -> std::io::Result<Vec<IpAddr>> + Send + 'static,
    ) -> std::io::Result<Arc<Self>> {
        let (lookup_now, asked) = sync_channel(1);
        let proxies = Arc::new(Self { ips: RwLock::default(), lookup_now });
        let current = Arc::downgrade(&proxies);
        std::thread::Builder::new().name("trusted-proxy-dns".into()).spawn(move || {
            let mut resolved = ResolvedProxyHosts::default();
            loop {
                let ips = resolved.refresh(&hosts, Instant::now(), &resolve);
                let Some(proxies) = current.upgrade() else {
                    return;
                };
                if let Ok(mut known) = proxies.ips.write() {
                    if *known != ips {
                        tracing::info!(?ips, "trusted proxy addresses changed");
                        *known = ips;
                    }
                }
                drop(proxies);
                std::thread::sleep(PROXY_HOST_MIN_REFRESH);
                let _ = asked.recv_timeout(PROXY_HOST_REFRESH - PROXY_HOST_MIN_REFRESH);
            }
        })?;
        Ok(proxies)
    }

    fn contains(&self, ip: IpAddr) -> bool {
        self.ips.read().is_ok_and(|ips| ips.contains(&ip.to_canonical()))
    }

    /// An unknown peer that forwards a client address may be a proxy that has just started, so
    /// look again soon. The peer stays untrusted until DNS lists it.
    fn saw_unknown_forwarder(&self, peer: IpAddr) {
        if is_internal(peer.to_canonical()) {
            let _ = self.lookup_now.try_send(());
        }
    }
}

/// An address only reachable from inside a private network.
fn is_internal(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let carrier_grade_nat = ip.octets()[0] == 100 && ip.octets()[1] & 0xc0 == 64;
            ip.is_private() || ip.is_link_local() || carrier_grade_nat
        }
        IpAddr::V6(ip) => ip.is_unique_local() || ip.is_unicast_link_local(),
    }
}

/// When each address was last seen, per host.
#[derive(Default)]
struct ResolvedProxyHosts(HashMap<String, HostAnswers>);

struct HostAnswers {
    last_answer: Instant,
    last_seen: HashMap<IpAddr, Instant>,
}

impl ResolvedProxyHosts {
    fn refresh(
        &mut self,
        hosts: &[String],
        now: Instant,
        resolve: impl Fn(&str) -> std::io::Result<Vec<IpAddr>>,
    ) -> HashSet<IpAddr> {
        for host in hosts {
            match resolve(host) {
                Ok(ips) if !ips.is_empty() => {
                    let known = self.0.entry(host.clone()).or_insert_with(|| HostAnswers {
                        last_answer: now,
                        last_seen: HashMap::new(),
                    });
                    known.last_answer = now;
                    known.last_seen.extend(ips.into_iter().map(|ip| (ip.to_canonical(), now)));
                }
                _ => tracing::debug!(%host, "trusted proxy name does not resolve right now"),
            }
        }
        for HostAnswers { last_answer, last_seen } in self.0.values_mut() {
            last_seen.retain(|_, seen| {
                let in_last_answer = seen == last_answer;
                let keep = if in_last_answer { PROXY_HOST_STALE_AFTER } else { PROXY_HOST_DRAIN };
                now.duration_since(*seen) < keep
            });
        }
        self.0.values().flat_map(|known| known.last_seen.keys().copied()).collect()
    }
}

/// Returns `true` if `addr` is inside a configured trusted proxy CIDR or is the current address
/// of a trusted proxy host. Returns `false` when neither is configured (secure default — never
/// trust proxy headers) and when there is no socket address.
fn is_trusted_proxy(addr: Option<&SocketAddr>) -> bool {
    let Some(ip) = addr.map(SocketAddr::ip) else {
        return false;
    };
    TRUSTED_PROXY_CIDRS.iter().any(|cidr| cidr.contains(ip))
        || TRUSTED_PROXY_HOSTS.get().is_some_and(|proxies| proxies.contains(ip))
}

/// The forwarded-client headers an operator may choose to trust, in the order
/// they are consulted. Parsed once from `TRUSTED_CLIENT_IP_HEADERS`
/// (comma-separated, case-insensitive). NAN-5015.
///
/// Default: `x-forwarded-for` only. `CF-Connecting-IP` / `True-Client-IP` are
/// set by a CDN edge, and nano's own nginx edges pass them through from the
/// client untouched, so trusting them by default let anyone reaching a trusted
/// proxy claim any address (`CF-Connecting-IP: 127.0.0.1` got the loopback
/// allowlist pass and escaped per-IP lockout). A deployment that really sits
/// behind Cloudflare / Akamai opts in with e.g.
/// `TRUSTED_CLIENT_IP_HEADERS=cf-connecting-ip,x-forwarded-for`.
static TRUSTED_CLIENT_IP_HEADERS: LazyLock<Vec<ClientIpHeader>> =
    LazyLock::new(|| parse_trusted_client_ip_headers(std::env::var("TRUSTED_CLIENT_IP_HEADERS").ok().as_deref()));

/// A forwarded-client header [`extract_client_ip`] can be configured to trust.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientIpHeader {
    CfConnectingIp,
    TrueClientIp,
    /// Rightmost entry only (the one the trusted proxy appended).
    XForwardedFor,
    XRealIp,
}

impl ClientIpHeader {
    fn name(self) -> &'static str {
        match self {
            ClientIpHeader::CfConnectingIp => "CF-Connecting-IP",
            ClientIpHeader::TrueClientIp => "True-Client-IP",
            ClientIpHeader::XForwardedFor => "X-Forwarded-For",
            ClientIpHeader::XRealIp => "X-Real-IP",
        }
    }
}

/// Parse a `TRUSTED_CLIENT_IP_HEADERS` value. Unknown names are logged and
/// skipped; an unset or empty value (or one with no valid names) yields the
/// default, `x-forwarded-for` only.
pub fn parse_trusted_client_ip_headers(raw: Option<&str>) -> Vec<ClientIpHeader> {
    let mut out = Vec::new();
    for name in raw.unwrap_or_default().split(',') {
        let name = name.trim().to_ascii_lowercase();
        let header = match name.as_str() {
            "" => continue,
            "cf-connecting-ip" => ClientIpHeader::CfConnectingIp,
            "true-client-ip" => ClientIpHeader::TrueClientIp,
            "x-forwarded-for" => ClientIpHeader::XForwardedFor,
            "x-real-ip" => ClientIpHeader::XRealIp,
            other => {
                tracing::error!("Unknown header in TRUSTED_CLIENT_IP_HEADERS: {other:?} — skipping");
                continue;
            }
        };
        if !out.contains(&header) {
            out.push(header);
        }
    }
    if out.is_empty() {
        out.push(ClientIpHeader::XForwardedFor);
    }
    out
}

/// Where a client address came from (NAN-5015).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientIp {
    pub ip: String,
    /// `true` when the address is the TCP peer itself, `false` when it was
    /// read from a forwarded header (an address a proxy vouched for, not one
    /// this process observed). Only a socket-derived loopback address is
    /// "local".
    pub from_socket: bool,
}

/// SECURITY: Extract the client IP (NAN-5015).
///
/// **Trust model**: forwarded-client headers are consulted only when the TCP
/// peer is inside `TRUSTED_PROXY_CIDRS` or is a `TRUSTED_PROXY_HOSTS` proxy, and only the headers listed in
/// `TRUSTED_CLIENT_IP_HEADERS` (default: `X-Forwarded-For`), in that order.
/// With no trusted proxy configured, no header is trusted and the
/// socket address is used — the secure default.
///
/// For `X-Forwarded-For` the RIGHTMOST entry is used: the leftmost entries are
/// client-controlled; the rightmost is the one the trusted proxy appended.
pub fn extract_client_ip_origin(
    headers: &HeaderMap,
    connect_info: Option<&SocketAddr>,
) -> Option<ClientIp> {
    let trusted = is_trusted_proxy(connect_info);
    if let (false, Some(peer), Some(proxies)) = (trusted, connect_info, TRUSTED_PROXY_HOSTS.get()) {
        if TRUSTED_CLIENT_IP_HEADERS.iter().any(|header| headers.contains_key(header.name())) {
            proxies.saw_unknown_forwarder(peer.ip());
        }
    }
    extract_client_ip_with(headers, connect_info, &TRUSTED_CLIENT_IP_HEADERS, trusted)
}

/// [`extract_client_ip_origin`] with explicit configuration (unit-testable).
pub fn extract_client_ip_with(
    headers: &HeaderMap,
    connect_info: Option<&SocketAddr>,
    trusted_headers: &[ClientIpHeader],
    peer_is_trusted_proxy: bool,
) -> Option<ClientIp> {
    if peer_is_trusted_proxy {
        let mut saw_trusted_header = false;
        for header in trusted_headers {
            // Carbon-21 P0-1 / Carbon-39 P1-2: inspect the LAST header entry when proxies append
            // duplicate header lines, and operate on raw bytes for `X-Forwarded-For` so leading
            // client-controlled non-ASCII (`obs-text`) bytes cannot poison `to_str()` and trigger
            // a `from_socket: true` fallback to a loopback proxy IP.
            let Some(last_value) = headers.get_all(header.name()).iter().next_back() else {
                continue;
            };
            saw_trusted_header = true;
            let raw_slice: &[u8] = match header {
                ClientIpHeader::XForwardedFor => last_value
                    .as_bytes()
                    .rsplit(|&b| b == b',')
                    .map(|part| part.trim_ascii())
                    .find(|part| !part.is_empty())
                    .unwrap_or(&[]),
                _ => last_value.as_bytes().trim_ascii(),
            };
            if let Ok(candidate) = std::str::from_utf8(raw_slice) {
                if let Ok(parsed_ip) = candidate.parse::<IpAddr>() {
                    return Some(ClientIp {
                        ip: parsed_ip.to_string(),
                        from_socket: false,
                    });
                }
            }
        }
        // Fail closed when a trusted proxy sent a forwarding header we could not parse as a valid
        // IP address: never fall back to `connect_info` with `from_socket: true` (loopback bypass).
        if saw_trusted_header {
            return None;
        }
    } else {
        tracing::debug!(
            "Connection from untrusted proxy — ignoring proxy headers, using socket IP"
        );
    }

    connect_info.map(|addr| ClientIp {
        ip: addr.ip().to_string(),
        from_socket: true,
    })
}

/// The client IP as a string (see [`extract_client_ip_origin`] for the trust
/// model). Kept for the many audit / rate-limit callers that need only the
/// address.
pub fn extract_client_ip(headers: &HeaderMap, connect_info: Option<&SocketAddr>) -> Option<String> {
    extract_client_ip_origin(headers, connect_info).map(|c| c.ip)
}

/// Extract user agent string from request headers.
pub fn extract_user_agent(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

#[cfg(test)]
#[path = "headers_tests.rs"]
mod headers_tests;

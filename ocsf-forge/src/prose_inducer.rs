// SPDX-License-Identifier: AGPL-3.0-or-later

//! General, zero-vendor-hardcoding Drain-style multi-sample prose template inducer
//! and local preposition/context slot binder.
//!
//! Operates blindly on arbitrary unseen network appliances, syslog daemons, firewalls,
//! VPN gateways, bastions, NAC/switches, mail relays, and unstructured security prose:
//! 1. Detects & strips common syslog / timestamp / hostname / program preambles.
//! 2. Tokenizes message bodies while preserving structural delimiters (` `, `:`, `/`,
//!    `=`, `->`, `=>`, `<=>`, `[]`, `()`, `<>`, `,`, `;`, `|`) and classifying typed
//!    variable atoms (IPv4, IPv6, `ip:port`, `ip/port`, MAC, email, URL, hex/hash,
//!    integer, quoted string, timestamp).
//! 3. Clusters message bodies via Drain-style structural grouping plus conservative
//!    LCS cross-length optional-clause merging so multi-variant appliances emit one
//!    clean template per structural log variant.
//! 4. Deterministically assigns canonical semantic slot names (`src_ip`, `src_port`,
//!    `dst_ip`, `dst_port`, `user`, `action`, `protocol`, `src_intf`, `dst_intf`,
//!    `src_zone`, `dst_zone`, `rule_name`, `src_mac`, `dst_mac`, `sender`, `recipient`,
//!    `bytes`, `vlan`, `url`, `auth_protocol`, `timestamp`, `message`, etc.) from local
//!    preposition and label cues.
//! 5. Emits anchored, linear-time, ReDoS-safe, `<= 1024`-byte Rust/VRL named-capture
//!    regex templates verified with `regex_syntax` and `RegexBuilder` size caps so
//!    Stage-1 profiling and Stage-3 VRL `parse_regex` stay 100% in sync.

use regex::{Regex, RegexBuilder};
use serde_json::{Map as JsonMap, Value as JsonValue};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::OnceLock;

/// Strict upper bound matching `crate::ir::MAX_REGEX_PATTERN_LEN` (`1024` bytes).
const MAX_INDUCED_REGEX_LEN: usize = 1024;
/// Maximum number of body tokens analyzed per line (bounds DP LCS cost to microseconds).
const MAX_BODY_TOKENS: usize = 64;
/// Maximum Drain clusters maintained per batch.
const MAX_CLUSTERS: usize = 32;
/// Maximum induced regex templates emitted into `FramingSpec.regex_templates`.
const MAX_EMITTED_TEMPLATES: usize = 12;
/// Minimum same-length Drain token similarity required to merge into an existing cluster.
const DRAIN_SIM_THRESHOLD: f64 = 0.50;
/// Minimum cross-length LCS Dice similarity required to merge two clusters with optional spans.
const LCS_MERGE_MIN_SIM: f64 = 0.62;
/// Maximum tokens in a single optional gap created by LCS merging.
const MAX_OPTIONAL_GAP_LEN: usize = 6;
/// Maximum example lines stored per template.
const MAX_EXAMPLES: usize = 5;

/// Detected consistent preamble stripped before body tokenization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreambleKind {
    /// `<PRI>1 2026-11-30T21:15:01Z host app pid msgid sd body`
    Rfc5424,
    /// `[<PRI>]Nov 28 14:22:01 host app[pid]: body`
    Rfc3164App,
    /// `2026-11-28T14:22:01Z host app[pid]: body` or `2026-11-28 14:22:01 host app[pid]: body`
    IsoHostApp,
    /// `[<PRI>]Nov 28 14:22:01 host body`
    Rfc3164HostBody,
    /// `2026-11-28T14:22:01Z host body`
    IsoHostBody,
    /// `[2024-03-07 21:19:30.450-0700] body`
    BracketTimestampBody,
    /// `2026-11-28T14:22:01Z body` or `2026-11-28 14:22:01 body`
    TimestampBody,
    /// No uniform preamble detected; entire line is parsed as body.
    None,
}

/// One induced, linear-time named-capture template for a structural prose variant.
#[derive(Debug, Clone)]
pub struct InducedTemplate {
    pub template_id: usize,
    pub display_template: String,
    pub regex_pattern: String,
    pub slot_names: Vec<String>,
    pub sample_count: usize,
    pub preposition_bound_count: usize,
    pub has_high_signal_entity: bool,
    pub example_lines: Vec<String>,
    literal_count: usize,
}

/// Complete output of Stage-1 Drain prose induction over a sample batch.
#[derive(Debug, Clone)]
pub struct ProseInductionResult {
    pub preamble: PreambleKind,
    pub templates: Vec<InducedTemplate>,
    pub extracted_rows: Vec<JsonMap<String, JsonValue>>,
    pub matched_indices: Vec<usize>,
    pub coverage_ratio: f64,
    pub total_preposition_bound_slots: usize,
    pub has_auth_cue: bool,
    pub has_network_flow_cue: bool,
}

// ============================================================================
// 1. Preamble Detection & Stripping
// ============================================================================

struct PreambleMatch<'a> {
    body: &'a str,
}

fn re_rfc5424_preamble() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^\s*<\d{1,3}>\d+\s+(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))\s+(?P<hostname>\S+)\s+(?P<appname>\S+)(?:\s+(?P<procid>\S+))?(?:\s+\S+)?(?:\s+(?:-|(?:\[[^\]]+\])+))?\s+(?P<body>.+)$",
        )
        .expect("valid rfc5424 preamble regex")
    })
}

fn re_rfc3164_app_preamble() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^\s*(?:<\d{1,3}>)?(?P<timestamp>(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+(?P<hostname>[A-Za-z0-9_.\-:]+)\s+(?P<appname>[A-Za-z0-9_.,\-/]+)(?:\[(?P<procid>\d+)\])?:\s+(?P<body>.+)$",
        )
        .expect("valid rfc3164 app preamble regex")
    })
}

fn re_iso_host_app_preamble() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^\s*(?P<timestamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<hostname>[A-Za-z0-9_.\-:]+)\s+(?P<appname>[A-Za-z0-9_.,\-/]+)(?:\[(?P<procid>\d+)\])?:\s+(?P<body>.+)$",
        )
        .expect("valid iso host app preamble regex")
    })
}

fn re_rfc3164_host_body_preamble() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^\s*(?:<\d{1,3}>)?(?P<timestamp>(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+(?P<hostname>[A-Za-z0-9_.\-:]+)\s+(?P<body>.+)$",
        )
        .expect("valid rfc3164 host body preamble regex")
    })
}

fn re_iso_host_body_preamble() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^\s*(?P<timestamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<hostname>[A-Za-z0-9_.\-:]+)\s+(?P<body>.+)$",
        )
        .expect("valid iso host body preamble regex")
    })
}

fn re_bracket_ts_preamble() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^\s*\[(?P<timestamp>\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\]\s*(?P<body>.+)$",
        )
        .expect("valid bracket ts preamble regex")
    })
}

fn re_ts_body_preamble() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^\s*(?P<timestamp>\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<body>.+)$",
        )
        .expect("valid ts body preamble regex")
    })
}

fn is_non_hostname_token(tok: &str) -> bool {
    let lower = tok.to_ascii_lowercase();
    tok.contains('=')
        || is_log_level(&lower)
        || is_verdict_verb(&lower)
        || is_protocol_word(&lower)
        || matches!(
            lower.as_str(),
            "from"
                | "to"
                | "for"
                | "via"
                | "in"
                | "out"
                | "user"
                | "username"
                | "client"
                | "server"
                | "peer"
                | "rule"
                | "policy"
                | "proto"
                | "protocol"
                | "login"
                | "auth"
                | "session"
                | "connection"
                | "message"
                | "endpoint"
                | "source"
                | "target"
                | "src"
                | "dst"
                | "dest"
        )
}

fn match_preamble(kind: PreambleKind, line: &str) -> Option<PreambleMatch<'_>> {
    match kind {
        PreambleKind::Rfc5424 => {
            let caps = re_rfc5424_preamble().captures(line)?;
            let body = caps.name("body")?.as_str().trim();
            (!body.is_empty()).then_some(PreambleMatch { body })
        }
        PreambleKind::Rfc3164App => {
            let caps = re_rfc3164_app_preamble().captures(line)?;
            let host = caps.name("hostname")?.as_str();
            if is_non_hostname_token(host) {
                return None;
            }
            let body = caps.name("body")?.as_str().trim();
            (!body.is_empty()).then_some(PreambleMatch { body })
        }
        PreambleKind::IsoHostApp => {
            let caps = re_iso_host_app_preamble().captures(line)?;
            let host = caps.name("hostname")?.as_str();
            if is_non_hostname_token(host) {
                return None;
            }
            let body = caps.name("body")?.as_str().trim();
            (!body.is_empty()).then_some(PreambleMatch { body })
        }
        PreambleKind::Rfc3164HostBody => {
            let caps = re_rfc3164_host_body_preamble().captures(line)?;
            let host = caps.name("hostname")?.as_str();
            if is_non_hostname_token(host) {
                return None;
            }
            let body = caps.name("body")?.as_str().trim();
            (!body.is_empty()).then_some(PreambleMatch { body })
        }
        PreambleKind::IsoHostBody => {
            let caps = re_iso_host_body_preamble().captures(line)?;
            let host = caps.name("hostname")?.as_str();
            if is_non_hostname_token(host) {
                return None;
            }
            let body = caps.name("body")?.as_str().trim();
            (!body.is_empty()).then_some(PreambleMatch { body })
        }
        PreambleKind::BracketTimestampBody => {
            let caps = re_bracket_ts_preamble().captures(line)?;
            let body = caps.name("body")?.as_str().trim();
            (!body.is_empty()).then_some(PreambleMatch { body })
        }
        PreambleKind::TimestampBody => {
            let caps = re_ts_body_preamble().captures(line)?;
            let body = caps.name("body")?.as_str().trim();
            (!body.is_empty()).then_some(PreambleMatch { body })
        }
        PreambleKind::None => Some(PreambleMatch { body: line.trim() }),
    }
}

fn preamble_regex_prefix(kind: PreambleKind) -> (&'static str, &'static [&'static str]) {
    match kind {
        PreambleKind::Rfc5424 => (
            r"^\s*<\d{1,3}>\d+\s+(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))\s+(?P<hostname>\S+)\s+(?P<appname>\S+)(?:\s+\S+){0,2}(?:\s+(?:-|(?:\[[^\]]+\])+))?\s+",
            &["timestamp", "hostname", "appname"],
        ),
        PreambleKind::Rfc3164App => (
            r"^\s*(?:<\d{1,3}>)?(?P<timestamp>(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+(?P<hostname>[A-Za-z0-9_.\-:]+)\s+(?P<appname>[A-Za-z0-9_.,\-/]+)(?:\[(?P<procid>\d+)\])?:\s+",
            &["timestamp", "hostname", "appname", "procid"],
        ),
        PreambleKind::IsoHostApp => (
            r"^\s*(?P<timestamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<hostname>[A-Za-z0-9_.\-:]+)\s+(?P<appname>[A-Za-z0-9_.,\-/]+)(?:\[(?P<procid>\d+)\])?:\s+",
            &["timestamp", "hostname", "appname", "procid"],
        ),
        PreambleKind::Rfc3164HostBody => (
            r"^\s*(?:<\d{1,3}>)?(?P<timestamp>(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+(?P<hostname>[A-Za-z0-9_.\-:]+)\s+",
            &["timestamp", "hostname"],
        ),
        PreambleKind::IsoHostBody => (
            r"^\s*(?P<timestamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<hostname>[A-Za-z0-9_.\-:]+)\s+",
            &["timestamp", "hostname"],
        ),
        PreambleKind::BracketTimestampBody => (
            r"^\s*\[(?P<timestamp>\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\]\s*",
            &["timestamp"],
        ),
        PreambleKind::TimestampBody => (
            r"^\s*(?P<timestamp>\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+",
            &["timestamp"],
        ),
        PreambleKind::None => (r"^\s*", &[]),
    }
}

fn detect_preamble(lines: &[&str]) -> PreambleKind {
    if lines.is_empty() {
        return PreambleKind::None;
    }
    let candidates = [
        PreambleKind::Rfc5424,
        PreambleKind::Rfc3164App,
        PreambleKind::IsoHostApp,
        PreambleKind::Rfc3164HostBody,
        PreambleKind::IsoHostBody,
        PreambleKind::BracketTimestampBody,
        PreambleKind::TimestampBody,
    ];
    let min_strict = ((lines.len() as f64) * 0.85).ceil() as usize;
    for &kind in &candidates {
        let hits = lines
            .iter()
            .filter(|l| match_preamble(kind, l).is_some())
            .count();
        if hits >= min_strict {
            return kind;
        }
    }
    let min_relaxed = ((lines.len() as f64) * 0.70).ceil() as usize;
    for &kind in &candidates {
        let hits = lines
            .iter()
            .filter(|l| match_preamble(kind, l).is_some())
            .count();
        if hits >= min_relaxed {
            return kind;
        }
    }
    PreambleKind::None
}

// ============================================================================
// 2. Delimiter-Preserving Body Lexer & Typed Token Classifier
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum AtomKind {
    Ip,
    IpPortColon,
    IpPortSlash,
    Mac,
    Email,
    Url,
    Timestamp,
    HexHash,
    Integer,
    QuotedDouble,
    QuotedSingle,
    AngleToken,
    ParenGroup,
    BracketGroup,
    Word,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum LexKind {
    Delim,
    Atom(AtomKind),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LexToken {
    kind: LexKind,
    raw: String,
    value: String,
    space_before: bool,
}

fn is_log_level(lower: &str) -> bool {
    matches!(
        lower,
        "trace"
            | "debug"
            | "info"
            | "inf"
            | "notice"
            | "warn"
            | "warning"
            | "err"
            | "error"
            | "crit"
            | "critical"
            | "alert"
            | "emerg"
            | "fatal"
            | "audit"
    )
}

fn is_verdict_verb(lower: &str) -> bool {
    matches!(
        lower,
        "allow"
            | "allowed"
            | "permit"
            | "permitted"
            | "accept"
            | "accepted"
            | "built"
            | "opened"
            | "established"
            | "pass"
            | "passed"
            | "deny"
            | "denied"
            | "drop"
            | "dropped"
            | "block"
            | "blocked"
            | "reject"
            | "rejected"
            | "teardown"
            | "closed"
            | "disconnected"
            | "fail"
            | "failed"
            | "failure"
            | "invalid"
            | "refused"
            | "succeeded"
            | "success"
            | "successful"
            | "throttled"
            | "quarantined"
            | "banned"
    )
}

fn is_protocol_word(lower: &str) -> bool {
    matches!(
        lower,
        "tcp" | "udp" | "icmp" | "icmp6" | "icmpv6" | "sctp" | "gre" | "esp" | "ah" | "igmp"
    )
}

fn is_auth_protocol_word(lower: &str) -> bool {
    matches!(
        lower,
        "ssh"
            | "ssh2"
            | "pam"
            | "ldap"
            | "ldaps"
            | "radius"
            | "tacacs"
            | "kerberos"
            | "ntlm"
            | "oauth"
            | "oauth2"
            | "oidc"
            | "saml"
            | "mfa"
            | "totp"
            | "password"
            | "publickey"
            | "keyboard-interactive"
            | "winbox"
            | "webfig"
            | "rdp"
            | "telnet"
            | "ftp"
            | "sftp"
            | "imap"
            | "pop3"
            | "smtp"
            | "https"
            | "http"
            | "ikev2"
            | "wireguard"
            | "openvpn"
            | "ipsec"
            | "web"
            | "console"
            | "api"
            | "cli"
            | "gui"
            | "portal"
            | "sso"
            | "vpn"
            | "mtls"
            | "tls"
            | "passkey"
            | "webauthn"
            | "fido2"
    )
}

fn is_valid_port_str(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 5
        && s.bytes().all(|b| b.is_ascii_digit())
        && s.parse::<u16>().is_ok_and(|p| p > 0)
}

fn is_valid_ipv4_str(s: &str) -> bool {
    s.parse::<Ipv4Addr>().is_ok()
}

fn is_valid_mac_str(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() == 17 {
        let sep = bytes[2];
        if (sep == b':' || sep == b'-')
            && bytes[5] == sep
            && bytes[8] == sep
            && bytes[11] == sep
            && bytes[14] == sep
        {
            return bytes
                .iter()
                .enumerate()
                .all(|(i, &b)| if i % 3 == 2 { b == sep } else { b.is_ascii_hexdigit() });
        }
    }
    if bytes.len() == 14 && bytes[4] == b'.' && bytes[9] == b'.' {
        return bytes
            .iter()
            .enumerate()
            .all(|(i, &b)| if i == 4 || i == 9 { b == b'.' } else { b.is_ascii_hexdigit() });
    }
    false
}

fn is_valid_email_str(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-'))
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        && domain
            .rsplit_once('.')
            .is_some_and(|(_, tld)| tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
}

fn is_hex_or_uuid_str(s: &str) -> bool {
    if let Some(rest) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return rest.len() >= 2 && rest.bytes().all(|b| b.is_ascii_hexdigit());
    }
    if s.len() == 36
        && s.as_bytes()[8] == b'-'
        && s.as_bytes()[13] == b'-'
        && s.as_bytes()[18] == b'-'
        && s.as_bytes()[23] == b'-'
        && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
    {
        return true;
    }
    s.len() >= 8
        && s.bytes().all(|b| b.is_ascii_hexdigit())
        && s.bytes().any(|b| b.is_ascii_digit())
        && s.bytes().any(|b| b.is_ascii_alphabetic())
}

fn is_interface_like_word(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    if lower.contains('/')
        && s.bytes().any(|b| b.is_ascii_alphabetic())
        && s.bytes().any(|b| b.is_ascii_digit())
    {
        return true;
    }
    if matches!(
        lower.as_str(),
        "inside" | "outside" | "internal" | "external" | "trust" | "untrust" | "mgmt" | "dmz"
            | "wan" | "lan" | "lo"
    ) {
        return true;
    }
    const PREFIXES: &[&str] = &[
        "eth", "ens", "enp", "eno", "em", "wlan", "wlp", "wg", "tun", "tap", "br", "vmbr",
        "fwbr", "vlan", "bond", "ether", "wan", "lan", "dmz", "lo", "ge-", "xe-", "et-", "ae",
        "gi", "fa", "te", "hu", "po", "swp", "veth", "docker", "cni", "port", "nic", "mgmt",
    ];
    PREFIXES.iter().any(|p| {
        if let Some(rest) = lower.strip_prefix(p) {
            rest.is_empty()
                || rest.starts_with(|c: char| c.is_ascii_digit() || c == '-' || c == '_' || c == '.')
        } else {
            false
        }
    })
}

/// True when a token looks like a DNS hostname / FQDN (e.g. `zone-a.example.com`, `db01.corp.local`)
/// rather than a username, preventing generic `for <domain>` prepositions from binding FQDNs into
/// `user` / `actor.user.name`.
fn looks_like_domain_or_fqdn(s: &str) -> bool {
    if s.contains('@') || !s.contains('.') || s.contains(' ') {
        return false;
    }
    let labels: Vec<&str> = s.split('.').collect();
    if labels.len() < 2
        || labels.iter().any(|l| {
            l.is_empty()
                || l.starts_with('-')
                || l.ends_with('-')
                || !l
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
    {
        return false;
    }
    let tld = labels.last().copied().unwrap_or("").to_ascii_lowercase();
    if labels.len() >= 3 && tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return true;
    }
    matches!(
        tld.as_str(),
        "com" | "net" | "org" | "io" | "edu" | "gov" | "mil" | "int" | "info" | "biz" | "co"
            | "dev" | "app" | "cloud" | "ai" | "local" | "internal" | "lan" | "corp" | "home"
            | "arpa" | "example" | "test" | "invalid" | "localhost"
    )
}

fn re_body_timestamp_prefix() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(?:\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)",
        )
        .expect("valid body ts prefix regex")
    })
}

fn re_body_url_prefix() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"^https?://[^\s,;'"<>\]\)]+"#).expect("valid url prefix regex"))
}

fn re_body_bracketed_ipv6_prefix() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^\[(?P<ip>[0-9a-fA-F:]+:[0-9a-fA-F:.]*)\](?::(?P<port>\d{1,5}))?")
            .expect("valid bracketed ipv6 regex")
    })
}

fn re_body_ipv4_prefix() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(?P<mapped>::ffff:)?(?P<ip>\d{1,3}(?:\.\d{1,3}){3})(?:(?P<sep>[:/])(?P<port>\d{1,5}))?",
        )
        .expect("valid body ipv4 regex")
    })
}

fn re_body_mac_prefix() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(?:(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}|(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4})",
        )
        .expect("valid body mac regex")
    })
}

fn re_body_ipv6_prefix() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(?P<ip>[0-9a-fA-F:]*:[0-9a-fA-F:]*:[0-9a-fA-F:]*(?:\.\d{1,3}){0,3})")
            .expect("valid body ipv6 regex")
    })
}

/// Tokenize a message body left-to-right preserving structural delimiters and typed atoms.
fn tokenize_body(body: &str) -> Vec<LexToken> {
    let mut tokens = Vec::new();
    let bytes = body.as_bytes();
    let n = bytes.len();
    let mut pos = 0usize;

    while pos < n && tokens.len() < MAX_BODY_TOKENS {
        let mut space_before = false;
        while pos < n && bytes[pos].is_ascii_whitespace() {
            space_before = true;
            pos += 1;
        }
        if pos >= n {
            break;
        }
        let rest = &body[pos..];

        // 1. Multi-char flow arrows (`<=>`, `->`, `=>`)
        if rest.starts_with("<=>") {
            tokens.push(LexToken {
                kind: LexKind::Delim,
                raw: "<=>".to_string(),
                value: "<=>".to_string(),
                space_before,
            });
            pos += 3;
            continue;
        }
        if rest.starts_with("->") || rest.starts_with("=>") {
            let arrow = &rest[..2];
            tokens.push(LexToken {
                kind: LexKind::Delim,
                raw: arrow.to_string(),
                value: arrow.to_string(),
                space_before,
            });
            pos += 2;
            continue;
        }

        // 2. Quoted strings (`"..."` or `'...'`)
        if bytes[pos] == b'"' || bytes[pos] == b'\'' {
            let q = bytes[pos];
            let mut end = pos + 1;
            let mut escaped = false;
            let mut found = false;
            while end < n && end - pos <= 256 {
                let b = bytes[end];
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == q {
                    found = true;
                    break;
                }
                end += 1;
            }
            if found {
                let raw = &body[pos..=end];
                let inner = &body[pos + 1..end];
                let kind = if q == b'"' {
                    AtomKind::QuotedDouble
                } else {
                    AtomKind::QuotedSingle
                };
                tokens.push(LexToken {
                    kind: LexKind::Atom(kind),
                    raw: raw.to_string(),
                    value: inner.to_string(),
                    space_before,
                });
                pos = end + 1;
                continue;
            }
        }

        // 3. Embedded ISO/space timestamp
        if bytes[pos].is_ascii_digit() {
            if let Some(m) = re_body_timestamp_prefix().find(rest) {
                let s = m.as_str();
                tokens.push(LexToken {
                    kind: LexKind::Atom(AtomKind::Timestamp),
                    raw: s.to_string(),
                    value: s.to_string(),
                    space_before,
                });
                pos += m.end();
                continue;
            }
        }

        // 4. URLs (`http://...`, `https://...`)
        if rest.starts_with("http://") || rest.starts_with("https://") {
            if let Some(m) = re_body_url_prefix().find(rest) {
                let s = m.as_str();
                tokens.push(LexToken {
                    kind: LexKind::Atom(AtomKind::Url),
                    raw: s.to_string(),
                    value: s.to_string(),
                    space_before,
                });
                pos += m.end();
                continue;
            }
        }

        // 5. Bracketed IPv6 (`[2001:db8::1]:17850` or `[::1]`)
        if bytes[pos] == b'[' {
            if let Some(caps) = re_body_bracketed_ipv6_prefix().captures(rest) {
                let ip = caps.name("ip").map(|m| m.as_str()).unwrap_or("");
                if ip.parse::<IpAddr>().is_ok() {
                    let full = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                    let kind = if caps
                        .name("port")
                        .is_some_and(|p| is_valid_port_str(p.as_str()))
                    {
                        AtomKind::IpPortColon
                    } else {
                        AtomKind::Ip
                    };
                    tokens.push(LexToken {
                        kind: LexKind::Atom(kind),
                        raw: full.to_string(),
                        value: full.to_string(),
                        space_before,
                    });
                    pos += full.len();
                    continue;
                }
            }
        }

        // 6. Simple delimited groups: `<...>`, `(...)`, `[...]` (when short & non-nested)
        if matches!(bytes[pos], b'<' | b'(' | b'[') {
            let (open, close, akind) = match bytes[pos] {
                b'<' => (b'<', b'>', AtomKind::AngleToken),
                b'(' => (b'(', b')', AtomKind::ParenGroup),
                _ => (b'[', b']', AtomKind::BracketGroup),
            };
            let mut end = pos + 1;
            let mut nested = false;
            let mut found = false;
            while end < n && end - pos <= 80 {
                let b = bytes[end];
                if b == open {
                    nested = true;
                    break;
                }
                if b == close {
                    found = true;
                    break;
                }
                end += 1;
            }
            if found && !nested {
                let raw = &body[pos..=end];
                let inner = &body[pos + 1..end];
                // If `[192.0.2.1]:443` or `(10.1.2.3)` wraps a pure IPv4, don't hide it inside
                // a generic group — emit delimiters or let IP parser see it if needed.
                let wraps_ipv4 = is_valid_ipv4_str(inner);
                if !wraps_ipv4 {
                    tokens.push(LexToken {
                        kind: LexKind::Atom(akind),
                        raw: raw.to_string(),
                        value: inner.to_string(),
                        space_before,
                    });
                    pos = end + 1;
                    continue;
                }
            }
        }

        // 7. Single-char structural delimiters: `,`, `;`, `:`, `=`, `|`, `(`, `)`, `[`, `]`
        //    Wait: check `::` first so unbracketed IPv6 (`::1`, `::ffff:172.21.10.2`) is NOT split at `:`!
        if matches!(
            bytes[pos],
            b',' | b';' | b'=' | b'|' | b'(' | b')' | b'[' | b']'
        ) || (bytes[pos] == b':' && !rest.starts_with("::"))
        {
            let ch = &body[pos..pos + 1];
            tokens.push(LexToken {
                kind: LexKind::Delim,
                raw: ch.to_string(),
                value: ch.to_string(),
                space_before,
            });
            pos += 1;
            continue;
        }

        // 8. MAC address (checked BEFORE IPv6 because MAC contains `:` + hex digits!)
        if bytes[pos].is_ascii_hexdigit() {
            if let Some(m) = re_body_mac_prefix().find(rest) {
                let s = m.as_str();
                let next_ok = rest
                    .as_bytes()
                    .get(m.end())
                    .is_none_or(|&b| !b.is_ascii_hexdigit() && b != b':' && b != b'.' && b != b'-');
                if next_ok && is_valid_mac_str(s) {
                    tokens.push(LexToken {
                        kind: LexKind::Atom(AtomKind::Mac),
                        raw: s.to_string(),
                        value: s.to_string(),
                        space_before,
                    });
                    pos += m.end();
                    continue;
                }
            }
        }

        // 9. IPv4 / `::ffff:IPv4` / `IPv4:port` / `IPv4/port`
        if bytes[pos].is_ascii_digit() || rest.starts_with("::ffff:") {
            if let Some(caps) = re_body_ipv4_prefix().captures(rest) {
                let ip = caps.name("ip").map(|m| m.as_str()).unwrap_or("");
                let full_m = caps.get(0).map(|m| m.end()).unwrap_or(0);
                let next_after_full = rest.as_bytes().get(full_m).copied();
                let boundary_ok = next_after_full.is_none_or(|b| {
                    !b.is_ascii_alphanumeric() && b != b':' && b != b'/'
                        && !(b == b'.'
                            && rest
                                .as_bytes()
                                .get(full_m + 1)
                                .is_some_and(|nb| nb.is_ascii_alphanumeric()))
                });
                if boundary_ok && is_valid_ipv4_str(ip) {
                    let full = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                    let sep = caps.name("sep").map(|m| m.as_str());
                    let port = caps.name("port").map(|m| m.as_str());
                    let (raw_len, kind) = match (sep, port) {
                        (Some(":"), Some(p)) if is_valid_port_str(p) => {
                            (full.len(), AtomKind::IpPortColon)
                        }
                        (Some("/"), Some(p)) if is_valid_port_str(p) => {
                            // Distinguish `ip/port` from CIDR `net/24` only when not preceded by cidr/subnet/prefix/network
                            let prev_is_cidr_cue = tokens.last().is_some_and(|t| {
                                matches!(
                                    t.value.to_ascii_lowercase().as_str(),
                                    "cidr" | "subnet" | "prefix" | "network" | "net"
                                )
                            });
                            if !prev_is_cidr_cue {
                                (full.len(), AtomKind::IpPortSlash)
                            } else {
                                let ip_end = caps.name("ip").map(|m| m.end()).unwrap_or(full.len());
                                (ip_end, AtomKind::Ip)
                            }
                        }
                        _ => {
                            let ip_end = caps.name("ip").map(|m| m.end()).unwrap_or(full.len());
                            (ip_end, AtomKind::Ip)
                        }
                    };
                    let slice = &rest[..raw_len];
                    tokens.push(LexToken {
                        kind: LexKind::Atom(kind),
                        raw: slice.to_string(),
                        value: slice.to_string(),
                        space_before,
                    });
                    pos += raw_len;
                    continue;
                }
            }
        }

        // 10. Unbracketed IPv6 (`2001:db8:8084:7f8f::d012`, `::1`, `fe80::1`)
        if bytes[pos].is_ascii_hexdigit() || rest.starts_with("::") {
            if let Some(caps) = re_body_ipv6_prefix().captures(rest) {
                let ip = caps.name("ip").map(|m| m.as_str()).unwrap_or("");
                let next_ok = rest
                    .as_bytes()
                    .get(ip.len())
                    .is_none_or(|&b| !b.is_ascii_hexdigit() && b != b':');
                // Reject `HH:MM:SS` wall-clock times (3 colon-separated 2-digit decimal chunks)
                let looks_like_hms = ip.len() == 8
                    && ip.as_bytes()[2] == b':'
                    && ip.as_bytes()[5] == b':'
                    && ip.bytes().filter(|&b| b == b':').count() == 2;
                if next_ok && !looks_like_hms && ip.parse::<IpAddr>().is_ok() {
                    tokens.push(LexToken {
                        kind: LexKind::Atom(AtomKind::Ip),
                        raw: ip.to_string(),
                        value: ip.to_string(),
                        space_before,
                    });
                    pos += ip.len();
                    continue;
                }
            }
        }

        // 11. Word / Email / Integer / HexHash up to next whitespace or delimiter
        let start = pos;
        while pos < n {
            let b = bytes[pos];
            if b.is_ascii_whitespace()
                || matches!(
                    b,
                    b',' | b';' | b'=' | b'|' | b':' | b'(' | b')' | b'[' | b']' | b'"' | b'\''
                )
                || bytes[pos..].starts_with(b"->")
                || bytes[pos..].starts_with(b"=>")
                || bytes[pos..].starts_with(b"<=>")
            {
                break;
            }
            pos += 1;
        }
        // Handle trailing sentence period `.` on an email or word ONLY if followed by space/EOL
        // (never strip dots from `Gi1/0/14` or `1.2` or `corp.example`).
        if pos == start {
            // Unmatched single char (e.g., stray quote or `<`): emit as delim to guarantee progress.
            let ch_len = rest.chars().next().map_or(1, char::len_utf8);
            let ch = &body[pos..pos + ch_len];
            tokens.push(LexToken {
                kind: LexKind::Delim,
                raw: ch.to_string(),
                value: ch.to_string(),
                space_before,
            });
            pos += ch_len;
            continue;
        }
        let mut word = &body[start..pos];
        if word.len() > 1 && word.ends_with('.') && (pos == n || bytes[pos].is_ascii_whitespace()) {
            word = &word[..word.len() - 1];
            pos -= 1;
        }
        let akind = if is_valid_email_str(word) {
            AtomKind::Email
        } else if word.bytes().all(|b| b.is_ascii_digit()) {
            AtomKind::Integer
        } else if is_hex_or_uuid_str(word) {
            AtomKind::HexHash
        } else {
            AtomKind::Word
        };
        tokens.push(LexToken {
            kind: LexKind::Atom(akind),
            raw: word.to_string(),
            value: word.to_string(),
            space_before,
        });
    }

    tokens
}

// ============================================================================
// 3. Drain-Style Clustering & Conservative LCS Cross-Length Merging
// ============================================================================

#[derive(Debug, Clone)]
enum TemplateElem {
    Literal {
        text: String,
        is_delim: bool,
        space_before: bool,
    },
    Slot {
        kinds: BTreeSet<AtomKind>,
        samples: Vec<String>,
        space_before: bool,
        is_verdict: bool,
        is_proto: bool,
        assigned_name: Option<String>,
        assigned_port_name: Option<String>,
    },
    Optional {
        elems: Vec<TemplateElem>,
    },
    MultiSpan {
        space_before: bool,
        stop_delim: Option<char>,
        samples: Vec<String>,
        assigned_name: Option<String>,
    },
}

impl TemplateElem {
    fn from_token(tok: &LexToken, force_slot: bool) -> Self {
        match tok.kind {
            LexKind::Delim => Self::Literal {
                text: tok.raw.clone(),
                is_delim: true,
                space_before: tok.space_before,
            },
            LexKind::Atom(ak) => {
                let lower = tok.value.to_ascii_lowercase();
                let is_verdict = ak == AtomKind::Word && is_verdict_verb(&lower);
                let is_proto = ak == AtomKind::Word && is_protocol_word(&lower);
                let typed_var = ak != AtomKind::Word || is_verdict || is_proto || force_slot;
                if typed_var {
                    let mut kinds = BTreeSet::new();
                    kinds.insert(ak);
                    Self::Slot {
                        kinds,
                        samples: vec![tok.value.clone()],
                        space_before: tok.space_before,
                        is_verdict,
                        is_proto,
                        assigned_name: None,
                        assigned_port_name: None,
                    }
                } else {
                    Self::Literal {
                        text: tok.raw.clone(),
                        is_delim: false,
                        space_before: tok.space_before,
                    }
                }
            }
        }
    }

    fn drain_mask(&self) -> String {
        match self {
            Self::Literal { text, is_delim, .. } => {
                if *is_delim {
                    text.clone()
                } else {
                    text.to_ascii_lowercase()
                }
            }
            Self::Slot {
                kinds,
                is_verdict,
                is_proto,
                ..
            } => {
                if *is_verdict {
                    "<VERDICT>".to_string()
                } else if *is_proto {
                    "<PROTO>".to_string()
                } else if kinds.contains(&AtomKind::IpPortColon) {
                    "<IP_PORT_COLON>".to_string()
                } else if kinds.contains(&AtomKind::IpPortSlash) {
                    "<IP_PORT_SLASH>".to_string()
                } else if kinds.contains(&AtomKind::Ip) {
                    "<IP>".to_string()
                } else if kinds.contains(&AtomKind::Mac) {
                    "<MAC>".to_string()
                } else if kinds.contains(&AtomKind::Email) {
                    "<EMAIL>".to_string()
                } else if kinds.contains(&AtomKind::Url) {
                    "<URL>".to_string()
                } else if kinds.contains(&AtomKind::Timestamp) {
                    "<TS>".to_string()
                } else if kinds.contains(&AtomKind::Integer) && kinds.len() == 1 {
                    "<INT>".to_string()
                } else if kinds.contains(&AtomKind::HexHash) && kinds.len() == 1 {
                    "<HEX>".to_string()
                } else {
                    "<*>".to_string()
                }
            }
            Self::Optional { .. } => "<OPT>".to_string(),
            Self::MultiSpan { .. } => "<SPAN>".to_string(),
        }
    }

    fn is_ip_like(&self) -> bool {
        matches!(
            self,
            Self::Slot { kinds, .. }
                if kinds.contains(&AtomKind::Ip)
                    || kinds.contains(&AtomKind::IpPortColon)
                    || kinds.contains(&AtomKind::IpPortSlash)
        )
    }

    fn is_static_keyword(&self) -> bool {
        matches!(self, Self::Literal { is_delim: false, .. })
    }

    fn is_typed_slot(&self) -> bool {
        matches!(
            self,
            Self::Slot { kinds, is_verdict, is_proto, .. }
                if *is_verdict
                    || *is_proto
                    || kinds.iter().any(|k| !matches!(k, AtomKind::Word))
        )
    }
}

/// Detect whether token at index `i` is a cue-governed value that should always be treated as a
/// variable slot (even if all samples in a small batch happen to share the same value, e.g.
/// `via wg0` or `proto UDP` or `user 'root@pam'` or `rule default-allow`).
fn is_cue_governed_value_pos(tokens: &[LexToken], idx: usize) -> bool {
    let tok = &tokens[idx];
    let LexKind::Atom(ak) = tok.kind else {
        return false;
    };
    if ak != AtomKind::Word {
        return true;
    }
    let lower = tok.value.to_ascii_lowercase();
    if is_cue_keyword(&lower) || is_verdict_verb(&lower) || is_protocol_word(&lower) {
        return false;
    }
    // Look 1 token left (skipping `=` or `:`)
    let prev_word = prev_keyword(tokens, idx);
    let Some((kw, via_kv_delim)) = prev_word else {
        return false;
    };
    if via_kv_delim {
        // Explicit `key=val` or `key:val` with known semantic keys
        return matches!(
            kw.as_str(),
            "user"
                | "username"
                | "user_name"
                | "account"
                | "acct"
                | "login"
                | "in"
                | "out"
                | "iface"
                | "interface"
                | "src_intf"
                | "dst_intf"
                | "zone"
                | "src_zone"
                | "dst_zone"
                | "proto"
                | "protocol"
                | "rule"
                | "policy"
                | "acl"
                | "action"
                | "status"
                | "rhost"
                | "src"
                | "dst"
                | "client"
                | "server"
                | "peer"
                | "msg"
                | "reason"
                | "connection-state"
                | "state"
        );
    }
    // Space-separated preposition/label cue
    matches!(
        kw.as_str(),
        "user"
            | "username"
            | "user_name"
            | "account"
            | "acct"
            | "principal"
            | "via"
            | "iface"
            | "interface"
            | "in"
            | "out"
            | "zone"
            | "src_zone"
            | "dst_zone"
            | "proto"
            | "protocol"
            | "rule"
            | "policy"
            | "acl"
    ) || (kw == "for"
        && !matches!(
            lower.as_str(),
            "user"
                | "username"
                | "account"
                | "invalid"
                | "unknown"
                | "authenticating"
                | "message"
                | "tunnel"
                | "session"
                | "connection"
                | "token"
                | "client"
                | "peer"
                | "host"
                | "the"
                | "a"
                | "an"
        )
        && has_auth_keyword_anywhere(tokens))
        || (kw == "on" && is_interface_like_word(&tok.value))
}

fn is_cue_keyword(lower: &str) -> bool {
    matches!(
        lower,
        "from"
            | "to"
            | "for"
            | "by"
            | "via"
            | "on"
            | "in"
            | "out"
            | "src"
            | "source"
            | "dst"
            | "dest"
            | "destination"
            | "target"
            | "client"
            | "server"
            | "peer"
            | "rhost"
            | "remote"
            | "local"
            | "iface"
            | "interface"
            | "zone"
            | "user"
            | "username"
            | "account"
            | "acct"
            | "proto"
            | "protocol"
            | "port"
            | "rule"
            | "policy"
            | "acl"
            | "len"
            | "length"
            | "bytes"
            | "vlan"
            | "msg"
            | "reason"
            | "endpoint"
    )
}

fn has_auth_keyword_anywhere(tokens: &[LexToken]) -> bool {
    tokens.iter().any(|t| {
        matches!(
            t.value.to_ascii_lowercase().as_str(),
            "auth"
                | "authentication"
                | "authenticated"
                | "login"
                | "logon"
                | "logout"
                | "signin"
                | "sign-in"
                | "password"
                | "publickey"
                | "credential"
                | "credentials"
                | "mfa"
                | "totp"
                | "ssh"
                | "ssh2"
                | "pam"
                | "token"
                | "session"
                | "user"
                | "username"
                | "account"
        )
    })
}

fn prev_keyword(tokens: &[LexToken], idx: usize) -> Option<(String, bool)> {
    if idx == 0 {
        return None;
    }
    let prev = &tokens[idx - 1];
    if prev.kind == LexKind::Delim && (prev.raw == "=" || prev.raw == ":") {
        if idx >= 2 && tokens[idx - 2].kind == LexKind::Atom(AtomKind::Word) {
            return Some((tokens[idx - 2].value.to_ascii_lowercase(), true));
        }
        return None;
    }
    if prev.kind == LexKind::Atom(AtomKind::Word) {
        return Some((prev.value.to_ascii_lowercase(), false));
    }
    None
}

#[derive(Debug, Clone)]
struct ProseCluster {
    elems: Vec<TemplateElem>,
    sample_indices: Vec<usize>,
    example_lines: Vec<String>,
}

fn is_auth_cue_word(lower: &str) -> bool {
    matches!(
        lower,
        "auth"
            | "authentication"
            | "authenticated"
            | "login"
            | "logon"
            | "signin"
            | "password"
            | "publickey"
            | "credential"
            | "credentials"
            | "mfa"
            | "totp"
            | "pam"
    )
}

impl ProseCluster {
    fn ip_slot_count(&self) -> usize {
        self.elems.iter().filter(|e| e.is_ip_like()).count()
    }

    fn has_flow_arrow(&self) -> bool {
        self.elems.iter().any(|e| {
            matches!(
                e,
                TemplateElem::Literal {
                    is_delim: true,
                    text,
                    ..
                } if text == "->" || text == "=>" || text == "<=>"
            )
        })
    }

    fn has_auth_word(&self) -> bool {
        self.elems.iter().any(|e| match e {
            TemplateElem::Literal {
                is_delim: false,
                text,
                ..
            } => is_auth_cue_word(&text.to_ascii_lowercase()),
            _ => false,
        })
    }
}

fn token_mask_for_drain(tok: &LexToken, force_slot: bool) -> String {
    match tok.kind {
        LexKind::Delim => tok.raw.clone(),
        LexKind::Atom(ak) => {
            let lower = tok.value.to_ascii_lowercase();
            if ak == AtomKind::Word {
                if is_verdict_verb(&lower) {
                    "<VERDICT>".to_string()
                } else if is_protocol_word(&lower) {
                    "<PROTO>".to_string()
                } else if force_slot {
                    "<*>".to_string()
                } else {
                    lower
                }
            } else {
                TemplateElem::from_token(tok, force_slot).drain_mask()
            }
        }
    }
}

fn same_len_similarity(cluster: &ProseCluster, tokens: &[LexToken], force_flags: &[bool]) -> f64 {
    if cluster.elems.len() != tokens.len() || tokens.is_empty() {
        return 0.0;
    }
    let mut matches = 0usize;
    let mut static_present = 0usize;
    let mut static_matches = 0usize;
    for (i, (elem, tok)) in cluster.elems.iter().zip(tokens.iter()).enumerate() {
        let cm = elem.drain_mask();
        let tm = token_mask_for_drain(tok, force_flags[i]);
        let is_lit = matches!(elem, TemplateElem::Literal { .. });
        if is_lit {
            static_present += 1;
        }
        // Never match a delimiter against a non-delimiter!
        let elem_is_delim = matches!(elem, TemplateElem::Literal { is_delim: true, .. });
        let tok_is_delim = tok.kind == LexKind::Delim;
        if elem_is_delim != tok_is_delim {
            return 0.0;
        }
        if cm == tm || cm == "<*>" {
            matches += 1;
            if is_lit && cm == tm {
                static_matches += 1;
            }
        } else if (elem.is_ip_like()
            && matches!(
                tok.kind,
                LexKind::Atom(AtomKind::Ip | AtomKind::IpPortColon | AtomKind::IpPortSlash)
            ))
            || (matches!(elem, TemplateElem::Slot { .. })
                && matches!(
                    tok.kind,
                    LexKind::Atom(
                        AtomKind::Word
                            | AtomKind::QuotedSingle
                            | AtomKind::QuotedDouble
                            | AtomKind::ParenGroup
                            | AtomKind::BracketGroup
                            | AtomKind::AngleToken
                    )
                ))
        {
            matches += 1;
        }
    }
    if static_present > 0 && static_matches == 0 {
        return 0.0;
    }
    matches as f64 / tokens.len() as f64
}

fn push_unique_sample(samples: &mut Vec<String>, val: String) {
    if samples.len() < 16 && !samples.contains(&val) {
        samples.push(val);
    }
}

fn merge_elem_with_token(elem: &mut TemplateElem, tok: &LexToken) {
    match elem {
        TemplateElem::Literal {
            text,
            is_delim,
            space_before,
        } => {
            if *is_delim {
                return;
            }
            if !text.eq_ignore_ascii_case(&tok.raw) {
                let mut kinds = BTreeSet::new();
                kinds.insert(AtomKind::Word);
                if let LexKind::Atom(ak) = tok.kind {
                    kinds.insert(ak);
                }
                let is_verdict = is_verdict_verb(&text.to_ascii_lowercase())
                    && is_verdict_verb(&tok.value.to_ascii_lowercase());
                let is_proto = is_protocol_word(&text.to_ascii_lowercase())
                    && is_protocol_word(&tok.value.to_ascii_lowercase());
                let mut samples = vec![text.clone()];
                push_unique_sample(&mut samples, tok.value.clone());
                *elem = TemplateElem::Slot {
                    kinds,
                    samples,
                    space_before: *space_before,
                    is_verdict,
                    is_proto,
                    assigned_name: None,
                    assigned_port_name: None,
                };
            }
        }
        TemplateElem::Slot {
            kinds,
            samples,
            is_verdict,
            is_proto,
            ..
        } => {
            if let LexKind::Atom(ak) = tok.kind {
                kinds.insert(ak);
                let lower = tok.value.to_ascii_lowercase();
                if *is_verdict && !is_verdict_verb(&lower) {
                    *is_verdict = false;
                }
                if *is_proto && !is_protocol_word(&lower) {
                    *is_proto = false;
                }
                push_unique_sample(samples, tok.value.clone());
            }
        }
        TemplateElem::Optional { .. } | TemplateElem::MultiSpan { .. } => {}
    }
}

fn elems_lcs_compatible(a: &TemplateElem, b: &TemplateElem) -> bool {
    match (a, b) {
        (
            TemplateElem::Literal {
                text: ta,
                is_delim: da,
                ..
            },
            TemplateElem::Literal {
                text: tb,
                is_delim: db,
                ..
            },
        ) => {
            if *da != *db {
                return false;
            }
            if *da {
                ta == tb
            } else {
                ta.eq_ignore_ascii_case(tb)
            }
        }
        (
            TemplateElem::Slot {
                kinds: ka,
                is_verdict: va,
                is_proto: pa,
                ..
            },
            TemplateElem::Slot {
                kinds: kb,
                is_verdict: vb,
                is_proto: pb,
                ..
            },
        ) => {
            if *va != *vb || *pa != *pb {
                return false;
            }
            if *va && *vb {
                return true;
            }
            if *pa && *pb {
                return true;
            }
            if a.is_ip_like() && b.is_ip_like() {
                return true;
            }
            if ka.contains(&AtomKind::Mac) && kb.contains(&AtomKind::Mac) {
                return true;
            }
            if ka.contains(&AtomKind::Email) && kb.contains(&AtomKind::Email) {
                return true;
            }
            if ka.contains(&AtomKind::Url) && kb.contains(&AtomKind::Url) {
                return true;
            }
            if ka.contains(&AtomKind::Integer)
                && kb.contains(&AtomKind::Integer)
                && ka.len() == 1
                && kb.len() == 1
            {
                return true;
            }
            // In cross-length LCS, require compatible text/group atom families so a parenthesized
            // clause like `('toor@pam')` never falsely aligns with a bare word in a prose tail.
            let is_paren_or_bracket = |ks: &BTreeSet<AtomKind>| {
                ks.len() == 1
                    && (ks.contains(&AtomKind::ParenGroup)
                        || ks.contains(&AtomKind::BracketGroup)
                        || ks.contains(&AtomKind::AngleToken))
            };
            if is_paren_or_bracket(ka) || is_paren_or_bracket(kb) {
                return ka == kb;
            }
            let text_like = |ks: &BTreeSet<AtomKind>| {
                ks.iter().all(|k| {
                    matches!(
                        k,
                        AtomKind::Word
                            | AtomKind::QuotedSingle
                            | AtomKind::QuotedDouble
                            | AtomKind::ParenGroup
                            | AtomKind::BracketGroup
                            | AtomKind::AngleToken
                    )
                })
            };
            text_like(ka) && text_like(kb)
        }
        (TemplateElem::Optional { elems: ea }, TemplateElem::Optional { elems: eb }) => {
            ea.len() == eb.len()
                && ea
                    .iter()
                    .zip(eb.iter())
                    .all(|(xa, xb)| elems_lcs_compatible(xa, xb))
        }
        _ => false,
    }
}

fn merge_two_elems(a: &TemplateElem, b: &TemplateElem) -> Option<TemplateElem> {
    match (a, b) {
        (
            TemplateElem::Literal {
                text: ta,
                is_delim: da,
                space_before: sa,
            },
            TemplateElem::Literal {
                text: tb,
                is_delim: db,
                ..
            },
        ) if *da == *db && (*da && ta == tb || !*da && ta.eq_ignore_ascii_case(tb)) => {
            Some(TemplateElem::Literal {
                text: ta.clone(),
                is_delim: *da,
                space_before: *sa,
            })
        }
        (
            TemplateElem::Slot {
                kinds: ka,
                samples: sa,
                space_before,
                is_verdict: va,
                is_proto: pa,
                ..
            },
            TemplateElem::Slot {
                kinds: kb,
                samples: sb,
                is_verdict: vb,
                is_proto: pb,
                ..
            },
        ) => {
            let mut kinds = ka.clone();
            kinds.extend(kb.iter().copied());
            let mut samples = sa.clone();
            for s in sb {
                push_unique_sample(&mut samples, s.clone());
            }
            Some(TemplateElem::Slot {
                kinds,
                samples,
                space_before: *space_before,
                is_verdict: *va && *vb,
                is_proto: *pa && *pb,
                assigned_name: None,
                assigned_port_name: None,
            })
        }
        (
            TemplateElem::Literal {
                text,
                is_delim: false,
                space_before,
            },
            TemplateElem::Slot {
                kinds,
                samples,
                is_verdict,
                is_proto,
                ..
            },
        )
        | (
            TemplateElem::Slot {
                kinds,
                samples,
                space_before,
                is_verdict,
                is_proto,
                ..
            },
            TemplateElem::Literal {
                text,
                is_delim: false,
                ..
            },
        ) => {
            let mut merged_kinds = kinds.clone();
            merged_kinds.insert(AtomKind::Word);
            let mut merged_samples = samples.clone();
            push_unique_sample(&mut merged_samples, text.clone());
            let lower = text.to_ascii_lowercase();
            Some(TemplateElem::Slot {
                kinds: merged_kinds,
                samples: merged_samples,
                space_before: *space_before,
                is_verdict: *is_verdict && is_verdict_verb(&lower),
                is_proto: *is_proto && is_protocol_word(&lower),
                assigned_name: None,
                assigned_port_name: None,
            })
        }
        (
            TemplateElem::Literal {
                text: ta,
                is_delim: false,
                space_before,
            },
            TemplateElem::Literal {
                text: tb,
                is_delim: false,
                ..
            },
        ) => {
            let mut kinds = BTreeSet::new();
            kinds.insert(AtomKind::Word);
            let mut samples = vec![ta.clone()];
            push_unique_sample(&mut samples, tb.clone());
            Some(TemplateElem::Slot {
                kinds,
                samples,
                space_before: *space_before,
                is_verdict: is_verdict_verb(&ta.to_ascii_lowercase())
                    && is_verdict_verb(&tb.to_ascii_lowercase()),
                is_proto: is_protocol_word(&ta.to_ascii_lowercase())
                    && is_protocol_word(&tb.to_ascii_lowercase()),
                assigned_name: None,
                assigned_port_name: None,
            })
        }
        (TemplateElem::Optional { elems: ea }, TemplateElem::Optional { elems: eb })
            if ea.len() == eb.len() =>
        {
            let mut merged_inner = Vec::with_capacity(ea.len());
            for (xa, xb) in ea.iter().zip(eb.iter()) {
                merged_inner.push(merge_two_elems(xa, xb)?);
            }
            Some(TemplateElem::Optional {
                elems: merged_inner,
            })
        }
        _ => None,
    }
}

fn compute_lcs_anchors(a: &[TemplateElem], b: &[TemplateElem]) -> Vec<(usize, usize)> {
    let m = a.len();
    let n = b.len();
    let mut dp = vec![vec![0u16; n + 1]; m + 1];
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            if elems_lcs_compatible(&a[i], &b[j]) {
                dp[i][j] = dp[i + 1][j + 1] + 1;
            } else {
                dp[i][j] = dp[i + 1][j].max(dp[i][j + 1]);
            }
        }
    }
    let mut anchors = Vec::new();
    let (mut i, mut j) = (0usize, 0usize);
    while i < m && j < n {
        if elems_lcs_compatible(&a[i], &b[j]) && dp[i][j] == dp[i + 1][j + 1] + 1 {
            anchors.push((i, j));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            i += 1;
        } else {
            j += 1;
        }
    }
    anchors
}

fn has_nested_optional(elems: &[TemplateElem]) -> bool {
    elems
        .iter()
        .any(|e| matches!(e, TemplateElem::Optional { .. } | TemplateElem::MultiSpan { .. }))
}

fn try_lcs_merge_clusters(
    a: &ProseCluster,
    b: &ProseCluster,
    preamble: PreambleKind,
    all_lines: &[(usize, &str)],
) -> Option<ProseCluster> {
    // Never merge a 2-IP flow cluster with a 0/1-IP cluster, or a flow-arrow cluster with a non-arrow cluster.
    let a_ips = a.ip_slot_count();
    let b_ips = b.ip_slot_count();
    if (a_ips >= 2) != (b_ips >= 2) {
        return None;
    }
    if a.has_flow_arrow() != b.has_flow_arrow() {
        return None;
    }
    if a.has_auth_word() != b.has_auth_word() && (a_ips >= 2 || b_ips >= 2) {
        return None;
    }

    let anchors = compute_lcs_anchors(&a.elems, &b.elems);
    if anchors.is_empty() {
        return None;
    }
    let sim = (2.0 * anchors.len() as f64) / ((a.elems.len() + b.elems.len()) as f64);
    let aligned_keywords = anchors
        .iter()
        .filter(|&&(i, _)| a.elems[i].is_static_keyword())
        .count();
    let aligned_typed = anchors
        .iter()
        .filter(|&&(i, _)| a.elems[i].is_typed_slot())
        .count();

    // Allow merging when either:
    // (a) strong overall LCS similarity (>= 0.62) + strong anchors, OR
    // (b) shared prefix ending at a `=` / `:` delimiter with >= 3 aligned keywords/typed slots
    //     followed by differing trailing message prose (e.g. `msg=Authentication failure` vs `msg=no such user ('toor@pam')`).
    let shared_kv_prefix = anchors.len() >= 5
        && aligned_keywords >= 2
        && aligned_typed >= 1
        && anchors.iter().enumerate().all(|(k, &(ai, bi))| ai == k && bi == k)
        && anchors.last().is_some_and(|&(ai, _)| {
            matches!(
                &a.elems[ai],
                TemplateElem::Literal {
                    is_delim: true,
                    text,
                    ..
                } if text == "=" || text == ":"
            )
        });

    let strong_overlap = sim >= LCS_MERGE_MIN_SIM
        && (aligned_keywords >= 2 || (aligned_keywords >= 1 && aligned_typed >= 2));

    if !strong_overlap && !shared_kv_prefix {
        return None;
    }

    let mut merged: Vec<TemplateElem> = Vec::new();
    let mut prev_a = 0usize;
    let mut prev_b = 0usize;

    for &(ai, bi) in &anchors {
        let gap_a = &a.elems[prev_a..ai];
        let gap_b = &b.elems[prev_b..bi];
        if !gap_a.is_empty() || !gap_b.is_empty() {
            let next_delim_char = match &a.elems[ai] {
                TemplateElem::Literal {
                    is_delim: true,
                    text,
                    ..
                } if text.len() == 1 => text.chars().next(),
                _ => None,
            };
            if gap_a.is_empty() {
                if let [TemplateElem::Optional { elems }] = gap_b {
                    merged.push(TemplateElem::Optional {
                        elems: elems.clone(),
                    });
                } else {
                    if gap_b.len() > MAX_OPTIONAL_GAP_LEN || has_nested_optional(gap_b) {
                        return None;
                    }
                    merged.push(TemplateElem::Optional {
                        elems: gap_b.to_vec(),
                    });
                }
            } else if gap_b.is_empty() {
                if let [TemplateElem::Optional { elems }] = gap_a {
                    merged.push(TemplateElem::Optional {
                        elems: elems.clone(),
                    });
                } else {
                    if gap_a.len() > MAX_OPTIONAL_GAP_LEN || has_nested_optional(gap_a) {
                        return None;
                    }
                    merged.push(TemplateElem::Optional {
                        elems: gap_a.to_vec(),
                    });
                }
            } else if let ([TemplateElem::Optional { elems: opt_e }], other)
            | (other, [TemplateElem::Optional { elems: opt_e }]) = (gap_a, gap_b)
            {
                if opt_e.len() == other.len()
                    && opt_e
                        .iter()
                        .zip(other.iter())
                        .all(|(x, y)| elems_lcs_compatible(x, y))
                {
                    let mut inner = Vec::with_capacity(opt_e.len());
                    for (x, y) in opt_e.iter().zip(other.iter()) {
                        inner.push(merge_two_elems(x, y)?);
                    }
                    merged.push(TemplateElem::Optional { elems: inner });
                } else {
                    return None;
                }
            } else if gap_a.len() == 1 && gap_b.len() == 1 {
                merged.push(merge_two_elems(&gap_a[0], &gap_b[0])?);
            } else {
                let dch = next_delim_char?;
                // Both sides have differing multi-token text right before a single-char delimiter
                // (e.g. `drop-in input:` vs `forward:` -> `[^:]+:`).
                let space_before = first_space_before(gap_a)
                    .or_else(|| first_space_before(gap_b))
                    .unwrap_or(false);
                let mut samples = vec![render_gap_text(gap_a)];
                push_unique_sample(&mut samples, render_gap_text(gap_b));
                merged.push(TemplateElem::MultiSpan {
                    space_before,
                    stop_delim: Some(dch),
                    samples,
                    assigned_name: None,
                });
            }
        }
        merged.push(merge_two_elems(&a.elems[ai], &b.elems[bi])?);
        prev_a = ai + 1;
        prev_b = bi + 1;
    }

    // Trailing gap after the last LCS anchor
    let tail_a = &a.elems[prev_a..];
    let tail_b = &b.elems[prev_b..];
    if !tail_a.is_empty() || !tail_b.is_empty() {
        if tail_a.is_empty() {
            if tail_b.len() <= MAX_OPTIONAL_GAP_LEN && !has_nested_optional(tail_b) {
                merged.push(TemplateElem::Optional {
                    elems: tail_b.to_vec(),
                });
            } else {
                let sb = first_space_before(tail_b).unwrap_or(true);
                merged.push(TemplateElem::Optional {
                    elems: vec![TemplateElem::MultiSpan {
                        space_before: sb,
                        stop_delim: None,
                        samples: vec![render_gap_text(tail_b)],
                        assigned_name: None,
                    }],
                });
            }
        } else if tail_b.is_empty() {
            if tail_a.len() <= MAX_OPTIONAL_GAP_LEN && !has_nested_optional(tail_a) {
                merged.push(TemplateElem::Optional {
                    elems: tail_a.to_vec(),
                });
            } else {
                let sb = first_space_before(tail_a).unwrap_or(true);
                merged.push(TemplateElem::Optional {
                    elems: vec![TemplateElem::MultiSpan {
                        space_before: sb,
                        stop_delim: None,
                        samples: vec![render_gap_text(tail_a)],
                        assigned_name: None,
                    }],
                });
            }
        } else if tail_a.len() == 1 && tail_b.len() == 1 {
            if let Some(m) = merge_two_elems(&tail_a[0], &tail_b[0]) {
                merged.push(m);
            } else {
                let sb = first_space_before(tail_a).unwrap_or(false);
                let mut samples = vec![render_gap_text(tail_a)];
                push_unique_sample(&mut samples, render_gap_text(tail_b));
                merged.push(TemplateElem::MultiSpan {
                    space_before: sb,
                    stop_delim: None,
                    samples,
                    assigned_name: None,
                });
            }
        } else {
            let sb = first_space_before(tail_a)
                .or_else(|| first_space_before(tail_b))
                .unwrap_or(false);
            let mut samples = vec![render_gap_text(tail_a)];
            push_unique_sample(&mut samples, render_gap_text(tail_b));
            merged.push(TemplateElem::MultiSpan {
                space_before: sb,
                stop_delim: None,
                samples,
                assigned_name: None,
            });
        }
    }

    // Coalesce trailing `[Slot(Word), MultiSpan { stop_delim: None }]` after `msg=`/`reason=`/`detail=`
    // into a single clean `MultiSpan` so the full trailing prose message is captured intact.
    if merged.len() >= 4 {
        let n = merged.len();
        let is_trailing_unbounded_span = matches!(
            &merged[n - 1],
            TemplateElem::MultiSpan {
                stop_delim: None,
                ..
            }
        );
        let prev_is_word_slot = matches!(
            &merged[n - 2],
            TemplateElem::Slot {
                kinds,
                is_verdict: false,
                is_proto: false,
                ..
            } if kinds.len() == 1 && kinds.contains(&AtomKind::Word)
        );
        let before_is_kv_msg = matches!(
            &merged[n - 3],
            TemplateElem::Literal {
                is_delim: true,
                text,
                ..
            } if text == "=" || text == ":"
        ) && matches!(
            &merged[n - 4],
            TemplateElem::Literal {
                is_delim: false,
                text,
                ..
            } if matches!(
                text.to_ascii_lowercase().as_str(),
                "msg" | "message" | "detail" | "details" | "reason" | "error" | "err"
            )
        );
        if is_trailing_unbounded_span && prev_is_word_slot && before_is_kv_msg {
            let tail_span = merged.pop();
            let head_slot = merged.pop();
            if let (
                Some(TemplateElem::Slot {
                    space_before,
                    samples: mut hs,
                    ..
                }),
                Some(TemplateElem::MultiSpan {
                    samples: ts, ..
                }),
            ) = (head_slot, tail_span)
            {
                for s in ts {
                    push_unique_sample(&mut hs, s);
                }
                merged.push(TemplateElem::MultiSpan {
                    space_before,
                    stop_delim: None,
                    samples: hs,
                    assigned_name: None,
                });
            }
        }
    }

    let mut sample_indices = a.sample_indices.clone();
    sample_indices.extend(b.sample_indices.iter().copied());
    sample_indices.sort_unstable();
    sample_indices.dedup();

    let mut example_lines = a.example_lines.clone();
    for ex in &b.example_lines {
        if example_lines.len() < MAX_EXAMPLES && !example_lines.contains(ex) {
            example_lines.push(ex.clone());
        }
    }

    let mut candidate = ProseCluster {
        elems: merged,
        sample_indices,
        example_lines,
    };

    // Soundness check: verify merged cluster compiles to a valid linear-time regex <= 1024 bytes
    // and matches 100% of both source clusters' lines!
    let mut test_elems = candidate.elems.clone();
    let (_, preamble_names) = preamble_regex_prefix(preamble);
    let mut used: BTreeSet<String> = preamble_names.iter().map(|s| (*s).to_string()).collect();
    assign_slot_names(&mut test_elems, &mut used);
    let (pat, _, _) = compile_cluster_regex(preamble, &test_elems)?;
    let re = validate_and_compile_regex(&pat)?;
    for &orig_idx in &candidate.sample_indices {
        let Some(&(_, line)) = all_lines.iter().find(|&&(i, _)| i == orig_idx) else {
            continue;
        };
        if !re.is_match(line) {
            return None;
        }
    }
    candidate.elems = test_elems;
    Some(candidate)
}

fn first_space_before(elems: &[TemplateElem]) -> Option<bool> {
    elems.first().map(|e| match e {
        TemplateElem::Literal { space_before, .. }
        | TemplateElem::Slot { space_before, .. }
        | TemplateElem::MultiSpan { space_before, .. } => *space_before,
        TemplateElem::Optional { elems } => first_space_before(elems).unwrap_or(false),
    })
}

fn render_gap_text(elems: &[TemplateElem]) -> String {
    let mut out = String::new();
    for (idx, e) in elems.iter().enumerate() {
        let sb = match e {
            TemplateElem::Literal { space_before, .. }
            | TemplateElem::Slot { space_before, .. }
            | TemplateElem::MultiSpan { space_before, .. } => *space_before,
            TemplateElem::Optional { elems } => first_space_before(elems).unwrap_or(false),
        };
        if idx > 0 && sb {
            out.push(' ');
        }
        match e {
            TemplateElem::Literal { text, .. } => out.push_str(text),
            TemplateElem::Slot { samples, .. } | TemplateElem::MultiSpan { samples, .. } => {
                if let Some(first) = samples.first() {
                    out.push_str(first);
                }
            }
            TemplateElem::Optional { elems } => out.push_str(&render_gap_text(elems)),
        }
    }
    out
}

// ============================================================================
// 4. Local Preposition / Context Semantic Slot Binder
// ============================================================================

/// Collect up to 3 nearest preceding literal words and the immediately preceding delimiter
/// looking backwards from index `idx` in `elems`.
struct LocalContext {
    /// Immediate preceding keyword (skipping `=` or `:`), lowercased
    prev1: Option<String>,
    /// Second preceding keyword, lowercased
    prev2: Option<String>,
    /// Third preceding keyword, lowercased
    prev3: Option<String>,
    /// Immediate preceding delimiter (e.g. `->`, `=>`, `=`, `:`)
    prev_delim: Option<String>,
    /// Immediate following delimiter (e.g. `->`, `=>`)
    next_delim: Option<String>,
    /// Whether any recent token (within 5 elems left) was a `src_ip` or source preposition
    near_src: bool,
    /// Whether any recent token (within 5 elems left) was a `dst_ip` or dest preposition
    near_dst: bool,
}

fn inspect_local_context(elems: &[TemplateElem], idx: usize) -> LocalContext {
    let mut words: Vec<String> = Vec::new();
    let mut prev_delim: Option<String> = None;
    let mut near_src = false;
    let mut near_dst = false;

    if idx > 0 {
        if let TemplateElem::Literal {
            is_delim: true,
            text,
            ..
        } = &elems[idx - 1]
        {
            prev_delim = Some(text.clone());
        }
    }
    let next_delim = elems.get(idx + 1).and_then(|e| match e {
        TemplateElem::Literal {
            is_delim: true,
            text,
            ..
        } => Some(text.clone()),
        _ => None,
    });

    let start = idx.saturating_sub(5);
    for j in (start..idx).rev() {
        match &elems[j] {
            TemplateElem::Literal {
                is_delim: false,
                text,
                ..
            } => {
                let lw = text.to_ascii_lowercase();
                if words.len() < 3 {
                    words.push(lw.clone());
                }
                if matches!(
                    lw.as_str(),
                    "from" | "src" | "source" | "client" | "peer" | "rhost" | "remote" | "orig"
                ) && !near_dst
                {
                    near_src = true;
                } else if matches!(
                    lw.as_str(),
                    "to" | "dst" | "dest" | "destination" | "target" | "server" | "local"
                ) && !near_src
                {
                    near_dst = true;
                }
            }
            TemplateElem::Literal {
                is_delim: true,
                text,
                ..
            } => {
                if matches!(text.as_str(), "," | ";") {
                    // Clause boundary: stop collecting cues across clauses!
                    break;
                }
                if matches!(text.as_str(), "->" | "=>") && !near_src {
                    near_dst = true;
                }
            }
            TemplateElem::Slot {
                assigned_name: Some(nm),
                ..
            } => {
                if nm == "src_ip" && !near_dst {
                    near_src = true;
                } else if nm == "dst_ip" && !near_src {
                    near_dst = true;
                }
            }
            _ => {}
        }
    }

    LocalContext {
        prev1: words.first().cloned(),
        prev2: words.get(1).cloned(),
        prev3: words.get(2).cloned(),
        prev_delim,
        next_delim,
        near_src,
        near_dst,
    }
}

fn is_src_ip_cue(w: &str) -> bool {
    matches!(
        w,
        "from"
            | "src"
            | "source"
            | "src_ip"
            | "srcip"
            | "src_addr"
            | "client"
            | "client_ip"
            | "peer"
            | "rhost"
            | "remote"
            | "remote_ip"
            | "remote_addr"
            | "orig"
            | "initiator"
            | "caller"
    )
}

fn is_dst_ip_cue(w: &str) -> bool {
    matches!(
        w,
        "to" | "dst"
            | "dest"
            | "destination"
            | "dst_ip"
            | "dstip"
            | "dst_addr"
            | "target"
            | "server"
            | "server_ip"
            | "local"
            | "local_ip"
            | "responder"
            | "vip"
            | "backend"
            | "relay"
    )
}

fn claim(used: &mut BTreeSet<String>, name: &str) -> Option<String> {
    if used.insert(name.to_string()) {
        Some(name.to_string())
    } else {
        None
    }
}

fn is_user_stopword(val: &str) -> bool {
    let l = val.to_ascii_lowercase();
    l.is_empty()
        || val.parse::<IpAddr>().is_ok()
        || val.bytes().all(|b| b.is_ascii_digit())
        || matches!(
            l.as_str(),
            "user"
                | "username"
                | "account"
                | "invalid"
                | "unknown"
                | "from"
                | "to"
                | "via"
                | "with"
                | "for"
                | "by"
                | "ip"
                | "port"
                | "the"
                | "failed"
                | "password"
                | "login"
                | "auth"
                | "message"
                | "tunnel"
                | "session"
                | "connection"
                | "token"
                | "client"
                | "server"
                | "peer"
        )
}

fn assign_slot_names(elems: &mut [TemplateElem], used: &mut BTreeSet<String>) -> usize {
    let mut prep_bound = 0usize;

    // Detect cluster-level signals for disambiguating `via ssh` (auth) vs `via eth0` (interface)
    // and `from email` (mail sender vs auth user).
    let cluster_has_auth_cue = elems.iter().any(|e| match e {
        TemplateElem::Literal {
            is_delim: false,
            text,
            ..
        } => is_auth_cue_word(&text.to_ascii_lowercase()),
        _ => false,
    });
    let cluster_has_http_cue = elems.iter().any(|e| match e {
        TemplateElem::Literal {
            is_delim: false,
            text,
            ..
        } => matches!(
            text.to_ascii_lowercase().as_str(),
            "http" | "https" | "get" | "post" | "put" | "delete" | "head" | "patch" | "options"
                | "uri" | "url" | "request" | "response" | "http_status" | "referer" | "referrer"
        ),
        TemplateElem::Slot { kinds, .. } => kinds.contains(&AtomKind::Url),
        _ => false,
    });
    let cluster_ip_count = elems.iter().filter(|e| e.is_ip_like()).count();
    let cluster_email_count = elems
        .iter()
        .filter(|e| matches!(e, TemplateElem::Slot { kinds, .. } if kinds.contains(&AtomKind::Email)))
        .count();

    // First pass: assign names to top-level slots left-to-right so downstream ports can see `src_ip`/`dst_ip`.
    for idx in 0..elems.len() {
        let ctx = inspect_local_context(elems, idx);

        // Recurse into Optional clauses with their own context + shared `used` set.
        if let TemplateElem::Optional { .. } = &elems[idx] {
            if let TemplateElem::Optional { elems: inner } = &mut elems[idx] {
                prep_bound += assign_slot_names(inner, used);
            }
            continue;
        }

        if let TemplateElem::MultiSpan {
            samples,
            assigned_name,
            stop_delim,
            ..
        } = &mut elems[idx]
        {
            let p1 = ctx.prev1.as_deref().unwrap_or("");
            if matches!(p1, "msg" | "message" | "detail" | "details") {
                if let Some(n) = claim(used, "message") {
                    *assigned_name = Some(n);
                    prep_bound += 1;
                }
            } else if matches!(p1, "reason" | "error" | "err") {
                if let Some(n) = claim(used, "reason") {
                    *assigned_name = Some(n);
                    prep_bound += 1;
                }
            } else if matches!(p1, "rule" | "policy" | "acl") {
                if let Some(n) = claim(used, "rule_name") {
                    *assigned_name = Some(n);
                    prep_bound += 1;
                }
            } else if *stop_delim == Some(':') && !samples.is_empty() {
                // Prefix label before `:` (e.g. `drop-in input:` / `forward:`)
                if let Some(n) = claim(used, "rule_name") {
                    *assigned_name = Some(n);
                }
            } else if stop_delim.is_none() {
                if let Some(n) = claim(used, "message") {
                    *assigned_name = Some(n);
                }
            }
            continue;
        }

        let TemplateElem::Slot {
            kinds,
            samples,
            is_verdict,
            is_proto,
            assigned_name,
            assigned_port_name,
            ..
        } = &mut elems[idx]
        else {
            continue;
        };

        let p1 = ctx.prev1.as_deref().unwrap_or("");
        let p2 = ctx.prev2.as_deref().unwrap_or("");
        let p3 = ctx.prev3.as_deref().unwrap_or("");

        // 1. Verdict verb -> `action`
        if *is_verdict {
            if let Some(n) = claim(used, "action") {
                *assigned_name = Some(n);
                prep_bound += 1;
            }
            continue;
        }

        // 2. Embedded timestamp -> `timestamp`
        if kinds.contains(&AtomKind::Timestamp) {
            if let Some(n) = claim(used, "timestamp") {
                *assigned_name = Some(n);
            }
            continue;
        }

        // 3. URL -> `url`
        if kinds.contains(&AtomKind::Url) {
            if let Some(n) = claim(used, "url") {
                *assigned_name = Some(n);
                prep_bound += 1;
            }
            continue;
        }

        // 4. Protocol (`TCP|UDP|ICMP...` or preceded by `proto`/`protocol`)
        if *is_proto || matches!(p1, "proto" | "protocol" | "transport") {
            if let Some(n) = claim(used, "protocol") {
                *assigned_name = Some(n);
                prep_bound += 1;
            }
            continue;
        }

        // 5. IP / IP:port / IP/port
        let is_compound_port =
            kinds.contains(&AtomKind::IpPortColon) || kinds.contains(&AtomKind::IpPortSlash);
        if kinds.contains(&AtomKind::Ip) || is_compound_port {
            // Directional preposition (`to`/`into`/`toward` or `from`) immediately before a role
            // noun (`peer`, `client`, `host`, `remote`, `local`, `server`, `target`) overrides the
            // noun's default source/dest bias (e.g. `connecting to peer 203.0.113.9` -> `dst_ip`).
            let prep_overrides_dst = matches!(p2, "to" | "into" | "toward" | "towards")
                && matches!(
                    p1,
                    "peer" | "client" | "host" | "endpoint" | "node" | "remote" | "rhost"
                        | "server" | "local" | "target"
                );
            let prep_overrides_src = p2 == "from"
                && matches!(
                    p1,
                    "peer" | "client" | "host" | "endpoint" | "node" | "remote" | "rhost"
                        | "server" | "local" | "target"
                );

            let explicit_dst = !prep_overrides_src
                && (matches!(ctx.prev_delim.as_deref(), Some("->" | "=>"))
                    || prep_overrides_dst
                    || is_dst_ip_cue(p1)
                    || (is_dst_ip_cue(p2) && !is_src_ip_cue(p1)));
            let explicit_src = !prep_overrides_dst
                && (matches!(ctx.next_delim.as_deref(), Some("->" | "=>"))
                    || prep_overrides_src
                    || is_src_ip_cue(p1)
                    || (is_src_ip_cue(p2) && !is_dst_ip_cue(p1)));

            let (ip_key, port_key, was_cued) = if explicit_dst && !used.contains("dst_ip") {
                ("dst_ip", "dst_port", true)
            } else if explicit_src && !used.contains("src_ip") {
                ("src_ip", "src_port", true)
            } else if !used.contains("src_ip") {
                ("src_ip", "src_port", explicit_src)
            } else if !used.contains("dst_ip") {
                ("dst_ip", "dst_port", explicit_dst)
            } else {
                continue;
            };

            if let Some(n) = claim(used, ip_key) {
                *assigned_name = Some(n);
                if was_cued || cluster_ip_count == 1 {
                    prep_bound += 1;
                }
                if is_compound_port {
                    *assigned_port_name = claim(used, port_key);
                }
            }
            continue;
        }

        // 6. MAC address
        if kinds.contains(&AtomKind::Mac) {
            let dst_mac = matches!(p1, "dst" | "dest" | "dst-mac" | "dst_mac" | "target" | "to");
            let key = if dst_mac && !used.contains("dst_mac") {
                "dst_mac"
            } else if !used.contains("src_mac") {
                "src_mac"
            } else if !used.contains("dst_mac") {
                "dst_mac"
            } else {
                continue;
            };
            if let Some(n) = claim(used, key) {
                *assigned_name = Some(n);
                prep_bound += 1;
            }
            continue;
        }

        // 7. Email address (`user` vs `sender` / `recipient`)
        if kinds.contains(&AtomKind::Email) {
            let user_cued = matches!(
                p1,
                "user" | "username" | "user_name" | "account" | "acct" | "login" | "principal" | "by"
            ) || (p1 == "for" && cluster_email_count < 2)
                || matches!(p2, "user" | "username" | "account" | "acct");
            let sender_cued =
                matches!(p1, "from" | "sender" | "mail_from" | "mailfrom" | "envelope_from");
            let rcpt_cued = matches!(p1, "to" | "rcpt" | "recipient" | "rcpt_to" | "envelope_to");

            let key = if user_cued && !used.contains("user") {
                "user"
            } else if sender_cued && !used.contains("sender") {
                "sender"
            } else if rcpt_cued && !used.contains("recipient") {
                "recipient"
            } else if !used.contains("user") && !used.contains("sender") {
                "user"
            } else if !used.contains("recipient") && used.contains("sender") {
                "recipient"
            } else {
                continue;
            };
            if let Some(n) = claim(used, key) {
                *assigned_name = Some(n);
                prep_bound += 1;
            }
            continue;
        }

        // 8. Pure integer slots (`port`, `len`/`bytes`, `vlan`, `pid`, `http_status`)
        if kinds.len() == 1 && kinds.contains(&AtomKind::Integer) {
            if matches!(p1, "spt" | "src_port" | "srcport" | "sport" | "client_port") {
                if let Some(n) = claim(used, "src_port") {
                    *assigned_name = Some(n);
                    prep_bound += 1;
                }
            } else if matches!(p1, "dpt" | "dst_port" | "dstport" | "dport" | "server_port") {
                if let Some(n) = claim(used, "dst_port") {
                    *assigned_name = Some(n);
                    prep_bound += 1;
                }
            } else if p1 == "port" {
                let pick_src = (ctx.near_src && !ctx.near_dst)
                    || (cluster_ip_count == 1 && !ctx.near_dst);
                let key = if pick_src && !used.contains("src_port") {
                    "src_port"
                } else if !used.contains("dst_port") {
                    "dst_port"
                } else if !used.contains("src_port") {
                    "src_port"
                } else {
                    continue;
                };
                if let Some(n) = claim(used, key) {
                    *assigned_name = Some(n);
                    prep_bound += 1;
                }
            } else if matches!(p1, "len" | "length" | "bytes" | "size") {
                let key = if matches!(p2, "sent" | "out" | "tx") {
                    "bytes_out"
                } else if matches!(p2, "rcvd" | "recv" | "in" | "rx") {
                    "bytes_in"
                } else {
                    "bytes"
                };
                if let Some(n) = claim(used, key) {
                    *assigned_name = Some(n);
                    prep_bound += 1;
                }
            } else if matches!(p1, "vlan" | "vlan_id") {
                if let Some(n) = claim(used, "vlan") {
                    *assigned_name = Some(n);
                    prep_bound += 1;
                }
            } else if matches!(p1, "pid" | "procid") {
                if let Some(n) = claim(used, "pid") {
                    *assigned_name = Some(n);
                    prep_bound += 1;
                }
            } else if (matches!(p1, "http_status" | "resp_code" | "response_code" | "status_code")
                || (matches!(p1, "status" | "code")
                    && cluster_has_http_cue
                    && !cluster_has_auth_cue
                    && !matches!(p2, "exit" | "return" | "ret" | "rc" | "signal" | "err" | "error" | "errno")))
                && samples
                    .iter()
                    .all(|v| v.parse::<u16>().is_ok_and(|c| (100..=599).contains(&c)))
            {
                if let Some(n) = claim(used, "http_status") {
                    *assigned_name = Some(n);
                    prep_bound += 1;
                }
            }
            continue;
        }

        // 9. User / account cues (`user`, `username`, `account`, `acct`, `by`, `for`, `login`, `auth`)
        let all_domain_like =
            !samples.is_empty() && samples.iter().all(|s| looks_like_domain_or_fqdn(s));
        let explicit_user_cue = matches!(
            p1,
            "user" | "username" | "user_name" | "account" | "acct" | "principal" | "usr"
        ) || (matches!(p1, "by" | "for" | "login")
            && (p1 == "login" || cluster_has_auth_cue)
            && !all_domain_like
            && !matches!(p2, "zone" | "domain" | "host" | "transfer" | "cluster" | "node" | "service" | "bucket" | "table")
            && !samples.iter().all(|s| is_user_stopword(s)))
            || (matches!(p1, "invalid" | "unknown" | "authenticating")
                && matches!(p2, "for" | "user" | "by"));
        if explicit_user_cue && !samples.iter().all(|s| is_user_stopword(s)) {
            if let Some(n) = claim(used, "user") {
                *assigned_name = Some(n);
                prep_bound += 1;
            }
            continue;
        }

        // 10. Zone cues (`src_zone` / `dst_zone` / `zone`)
        if matches!(p1, "src_zone" | "in_zone" | "from_zone" | "ingress_zone") {
            if let Some(n) = claim(used, "src_zone") {
                *assigned_name = Some(n);
                prep_bound += 1;
            }
            continue;
        }
        if matches!(p1, "dst_zone" | "out_zone" | "to_zone" | "egress_zone") {
            if let Some(n) = claim(used, "dst_zone") {
                *assigned_name = Some(n);
                prep_bound += 1;
            }
            continue;
        }
        if p1 == "zone" {
            let key = if ctx.near_dst && !used.contains("dst_zone") {
                "dst_zone"
            } else if !used.contains("src_zone") {
                "src_zone"
            } else if !used.contains("dst_zone") {
                "dst_zone"
            } else {
                continue;
            };
            if let Some(n) = claim(used, key) {
                *assigned_name = Some(n);
                prep_bound += 1;
            }
            continue;
        }

        // 11. Interface cues (`via`, `on`, `in`, `out`, `iface`, `interface`, `dev`)
        if matches!(p1, "out" | "egress" | "out_iface" | "out_interface" | "dst_intf") {
            if let Some(n) = claim(used, "dst_intf") {
                *assigned_name = Some(n);
                prep_bound += 1;
            }
            continue;
        }
        if matches!(
            p1,
            "in" | "ingress" | "in_iface" | "in_interface" | "src_intf" | "iface" | "interface" | "dev"
        ) || (p1 == "on" && samples.iter().any(|s| is_interface_like_word(s)))
            || (p1 == "via" && !samples.is_empty())
        {
            // Distinguish `via ssh` / `via winbox` / `via web` in an auth log -> `auth_protocol`
            let all_auth_proto = p1 == "via"
                && (cluster_has_auth_cue || cluster_ip_count <= 1)
                && samples
                    .iter()
                    .all(|s| is_auth_protocol_word(&s.to_ascii_lowercase()));
            if all_auth_proto {
                if let Some(n) = claim(used, "auth_protocol") {
                    *assigned_name = Some(n);
                    prep_bound += 1;
                }
                continue;
            }
            // For generic `via <tok>`, require interface-like tokens (`eth0`, `wg0`, `wan0`, `inside`,
            // `Gi1/0/14`, etc.) so words like `via web` / `via console` / `via api` never pollute
            // `src_endpoint.interface_name`.
            if p1 == "via" && !samples.iter().any(|s| is_interface_like_word(s)) {
                continue;
            }
            let key = if !used.contains("src_intf") {
                "src_intf"
            } else if !used.contains("dst_intf") {
                "dst_intf"
            } else {
                continue;
            };
            if let Some(n) = claim(used, key) {
                *assigned_name = Some(n);
                prep_bound += 1;
            }
            continue;
        }

        // 12. Rule / policy / ACL cues
        if matches!(p1, "rule" | "policy" | "acl" | "filter" | "chain")
            || (p1 == "name" && matches!(p2, "rule" | "policy" | "acl"))
        {
            if let Some(n) = claim(used, "rule_name") {
                *assigned_name = Some(n);
                prep_bound += 1;
            }
            continue;
        }

        // 13. Trailing message / reason / auth_method cues
        if matches!(p1, "msg" | "message" | "detail") {
            if let Some(n) = claim(used, "message") {
                *assigned_name = Some(n);
                prep_bound += 1;
            }
            continue;
        }
        if matches!(p1, "reason" | "error" | "err") {
            if let Some(n) = claim(used, "reason") {
                *assigned_name = Some(n);
                prep_bound += 1;
            }
            continue;
        }
        if p1 == "auth" || (matches!(p1, "method" | "type") && p2 == "auth")
            || (p2 == "auth" && matches!(p3, "for" | "by"))
        {
            if samples
                .iter()
                .all(|s| is_auth_protocol_word(&s.to_ascii_lowercase()))
            {
                if let Some(n) = claim(used, "auth_protocol") {
                    *assigned_name = Some(n);
                    prep_bound += 1;
                }
            }
            continue;
        }
        if p1 == "status" || p1 == "action" || p1 == "verdict" || p1 == "result" || p1 == "outcome" {
            if let Some(n) = claim(used, "action") {
                *assigned_name = Some(n);
                prep_bound += 1;
            }
            continue;
        }
    }

    prep_bound
}

// ============================================================================
// 5. Linear-Time, ReDoS-Safe Regex Compiler
// ============================================================================

fn emit_ip_regex(ip_name: Option<&str>, port_name: Option<&str>, kinds: &BTreeSet<AtomKind>) -> String {
    let ip_core = r"(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]+:[0-9a-fA-F:]*";
    let ip_group = match ip_name {
        Some(nm) => format!(r"(?P<{nm}>{ip_core})"),
        None => format!(r"(?:{ip_core})"),
    };
    let has_colon = kinds.contains(&AtomKind::IpPortColon);
    let has_slash = kinds.contains(&AtomKind::IpPortSlash);
    let has_bare = kinds.contains(&AtomKind::Ip);

    if has_colon && has_slash {
        let port_part = match port_name {
            Some(pn) => format!(r"[:/](?P<{pn}>\d{{1,5}})"),
            None => r"[:/]\d{1,5}".to_string(),
        };
        if has_bare {
            format!(r"(?:::ffff:)?\[?{ip_group}\]?(?:{port_part})?")
        } else {
            format!(r"(?:::ffff:)?\[?{ip_group}\]?{port_part}")
        }
    } else if has_colon {
        let port_part = match port_name {
            Some(pn) => format!(r":(?P<{pn}>\d{{1,5}})"),
            None => r":\d{1,5}".to_string(),
        };
        if has_bare {
            format!(r"(?:::ffff:)?\[?{ip_group}\]?(?:{port_part})?")
        } else {
            format!(r"(?:::ffff:)?\[?{ip_group}\]?{port_part}")
        }
    } else if has_slash {
        let port_part = match port_name {
            Some(pn) => format!(r"/(?P<{pn}>\d{{1,5}})"),
            None => r"/\d{1,5}".to_string(),
        };
        if has_bare {
            format!(r"(?:::ffff:)?{ip_group}(?:{port_part})?")
        } else {
            format!(r"(?:::ffff:)?{ip_group}{port_part}")
        }
    } else {
        format!(r"(?:::ffff:)?\[?{ip_group}\]?")
    }
}

fn emit_elem_regex(
    elem: &TemplateElem,
    is_first_in_body: bool,
    next_elem: Option<&TemplateElem>,
    out: &mut String,
    slot_names: &mut Vec<String>,
    literal_count: &mut usize,
) {
    let next_delim_char = match next_elem {
        Some(TemplateElem::Literal {
            is_delim: true,
            text,
            space_before: false,
        }) if text.len() == 1 => text.chars().next(),
        _ => None,
    };

    match elem {
        TemplateElem::Literal {
            text,
            is_delim,
            space_before,
        } => {
            if !is_first_in_body {
                if *space_before {
                    out.push_str(r"\s+");
                } else if *is_delim && matches!(text.as_str(), "->" | "=>" | "<=>") {
                    out.push_str(r"\s*");
                }
            }
            if *is_delim {
                out.push_str(&regex::escape(text));
            } else {
                *literal_count += 1;
                out.push_str(&regex::escape(text));
            }
        }
        TemplateElem::Slot {
            kinds,
            space_before,
            is_verdict,
            is_proto,
            assigned_name,
            assigned_port_name,
            ..
        } => {
            if !is_first_in_body && *space_before {
                out.push_str(r"\s+");
            }
            if let Some(nm) = assigned_name {
                slot_names.push(nm.clone());
            }
            if let Some(pn) = assigned_port_name {
                slot_names.push(pn.clone());
            }

            let wrap = |inner: &str| -> String {
                match assigned_name.as_deref() {
                    Some(nm) => format!("(?P<{nm}>{inner})"),
                    None if inner.contains('|') => format!("(?:{inner})"),
                    None => inner.to_string(),
                }
            };

            if kinds.contains(&AtomKind::Ip)
                || kinds.contains(&AtomKind::IpPortColon)
                || kinds.contains(&AtomKind::IpPortSlash)
            {
                out.push_str(&emit_ip_regex(
                    assigned_name.as_deref(),
                    assigned_port_name.as_deref(),
                    kinds,
                ));
            } else if kinds.contains(&AtomKind::Mac) {
                out.push_str(&wrap(
                    r"(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}|(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}",
                ));
            } else if kinds.contains(&AtomKind::Timestamp) {
                out.push_str(&wrap(
                    r"\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?",
                ));
            } else if kinds.contains(&AtomKind::Url) {
                out.push_str(&wrap(r#"https?://[^\s,;'"<>\]\)]+"#));
            } else if kinds.contains(&AtomKind::Email) && kinds.len() == 1 {
                out.push_str(&wrap(r#"[^\s,;<>'"]+@[^\s,;<>'"]+"#));
            } else if kinds.len() == 1 && kinds.contains(&AtomKind::Integer) {
                out.push_str(&wrap(r"\d+"));
            } else if kinds.len() == 1 && kinds.contains(&AtomKind::QuotedSingle) {
                out.push('\'');
                out.push_str(&wrap(r"[^']*"));
                out.push('\'');
            } else if kinds.len() == 1 && kinds.contains(&AtomKind::QuotedDouble) {
                out.push('"');
                out.push_str(&wrap(r#"[^"]*"#));
                out.push('"');
            } else if kinds.len() == 1 && kinds.contains(&AtomKind::AngleToken) {
                out.push('<');
                out.push_str(&wrap(r"[^>]*"));
                out.push('>');
            } else if kinds.len() == 1 && kinds.contains(&AtomKind::ParenGroup) {
                out.push_str(r"\(");
                out.push_str(&wrap(r"[^)]*"));
                out.push_str(r"\)");
            } else if kinds.len() == 1 && kinds.contains(&AtomKind::BracketGroup) {
                out.push_str(r"\[");
                out.push_str(&wrap(r"[^\]]*"));
                out.push_str(r"\]");
            } else if *is_verdict {
                out.push_str(&wrap(r"[A-Za-z][A-Za-z0-9_-]*"));
            } else if *is_proto {
                out.push_str(&wrap(r"[A-Za-z0-9_/-]+"));
            } else if kinds.contains(&AtomKind::ParenGroup) {
                // Mixed `Word | ParenGroup` (e.g. `out:(unknown 0)` vs `out:LAN`)
                if let Some(dch) = next_delim_char {
                    let esc = escape_char_class(dch);
                    out.push_str(&wrap(&format!("[^{esc}]+")));
                } else {
                    out.push_str(&wrap(r"\([^)]*\)|[^\s,;]+"));
                }
            } else if kinds.contains(&AtomKind::QuotedSingle)
                || kinds.contains(&AtomKind::QuotedDouble)
            {
                out.push_str(r#"['"]?"#);
                out.push_str(&wrap(r#"[^\s,'";]+"#));
                out.push_str(r#"['"]?"#);
            } else if let Some(dch) = next_delim_char {
                let esc = escape_char_class(dch);
                out.push_str(&wrap(&format!(r"[^\s{esc}]+")));
            } else {
                out.push_str(&wrap(r"[^\s,;]+"));
            }
        }
        TemplateElem::Optional { elems } => {
            if elems.is_empty() {
                return;
            }
            out.push_str("(?:");
            for (i, sub) in elems.iter().enumerate() {
                let next_sub = elems.get(i + 1).or(next_elem);
                // Keep leading `\s+` INSIDE the optional group when `sub` had `space_before == true`!
                let inner_first = is_first_in_body && i == 0;
                emit_elem_regex(sub, inner_first, next_sub, out, slot_names, literal_count);
            }
            out.push_str(")?");
        }
        TemplateElem::MultiSpan {
            space_before,
            stop_delim,
            assigned_name,
            ..
        } => {
            if !is_first_in_body && *space_before {
                out.push_str(r"\s+");
            }
            if let Some(nm) = assigned_name {
                slot_names.push(nm.clone());
            }
            let core = match stop_delim {
                Some(dch) => format!("[^{}]+", escape_char_class(*dch)),
                None => r"[^\r\n]+".to_string(),
            };
            match assigned_name.as_deref() {
                Some(nm) => out.push_str(&format!("(?P<{nm}>{core})")),
                None => out.push_str(&core),
            }
        }
    }
}

fn escape_char_class(c: char) -> String {
    match c {
        '\\' | ']' | '[' | '^' | '-' => format!("\\{c}"),
        _ => c.to_string(),
    }
}

fn compile_cluster_regex(
    preamble: PreambleKind,
    elems: &[TemplateElem],
) -> Option<(String, Vec<String>, usize)> {
    let (prefix, preamble_names) = preamble_regex_prefix(preamble);
    let mut out = String::from(prefix);
    let mut slot_names: Vec<String> = preamble_names.iter().map(|s| (*s).to_string()).collect();
    let mut literal_count = 0usize;

    for (i, elem) in elems.iter().enumerate() {
        emit_elem_regex(
            elem,
            i == 0,
            elems.get(i + 1),
            &mut out,
            &mut slot_names,
            &mut literal_count,
        );
    }
    let ml_suffix = r"\s*(?:\r?\n[\s\S]*)?$";
    if out.len() + ml_suffix.len() <= MAX_INDUCED_REGEX_LEN {
        out.push_str(ml_suffix);
    } else {
        out.push_str(r"\s*$");
    }

    if out.len() > MAX_INDUCED_REGEX_LEN || slot_names.is_empty() {
        return None;
    }
    Some((out, slot_names, literal_count))
}

fn validate_and_compile_regex(pattern: &str) -> Option<Regex> {
    if pattern.is_empty() || pattern.len() > MAX_INDUCED_REGEX_LEN {
        return None;
    }
    regex_syntax::Parser::new().parse(pattern).ok()?;
    let re = RegexBuilder::new(pattern)
        .size_limit(1 << 20)
        .dfa_size_limit(1 << 20)
        .build()
        .ok()?;
    re.capture_names().flatten().next()?;
    Some(re)
}

fn render_display_template(elems: &[TemplateElem]) -> String {
    let mut parts = Vec::new();
    for elem in elems {
        match elem {
            TemplateElem::Literal { text, .. } => parts.push(text.clone()),
            TemplateElem::Slot {
                assigned_name,
                assigned_port_name,
                ..
            } => match (assigned_name.as_deref(), assigned_port_name.as_deref()) {
                (Some(a), Some(b)) => parts.push(format!("<{a}>:<{b}>")),
                (Some(a), None) => parts.push(format!("<{a}>")),
                _ => parts.push("<*>".to_string()),
            },
            TemplateElem::Optional { elems } => {
                parts.push(format!("[{}?]", render_display_template(elems)));
            }
            TemplateElem::MultiSpan { assigned_name, .. } => match assigned_name.as_deref() {
                Some(nm) => parts.push(format!("<{nm}...>")),
                None => parts.push("<*...>".to_string()),
            },
        }
    }
    parts.join(" ")
}

fn has_high_signal_slot(slot_names: &[String]) -> bool {
    slot_names.iter().any(|s| {
        matches!(
            s.as_str(),
            "src_ip"
                | "dst_ip"
                | "user"
                | "src_mac"
                | "dst_mac"
                | "sender"
                | "recipient"
                | "url"
                | "protocol"
                | "rule_name"
                | "src_intf"
                | "dst_intf"
        )
    })
}

fn cluster_has_body_entity(slot_names: &[String], preamble_names: &[&str]) -> bool {
    let pre: BTreeSet<&str> = preamble_names.iter().copied().collect();
    slot_names.iter().any(|s| {
        !pre.contains(s.as_str())
            && matches!(
                s.as_str(),
                "src_ip"
                    | "dst_ip"
                    | "src_port"
                    | "dst_port"
                    | "user"
                    | "src_mac"
                    | "dst_mac"
                    | "sender"
                    | "recipient"
                    | "url"
                    | "action"
                    | "protocol"
                    | "auth_protocol"
                    | "rule_name"
                    | "src_intf"
                    | "dst_intf"
                    | "src_zone"
                    | "dst_zone"
            )
    })
}

// ============================================================================
// 6. Main Entry Point
// ============================================================================

/// Induce linear-time, semantically named prose templates over a batch of raw/unwrapped lines.
///
/// Works on single-line syslog/prose streams (and extracts first-line headers/entities on
/// multiline streams while avoiding anchored full-line regex emission when lines carry `\n`).
pub fn induce_prose_templates(samples: &[String]) -> Option<ProseInductionResult> {
    let non_empty: Vec<(usize, &str)> = samples
        .iter()
        .enumerate()
        .filter_map(|(i, s)| {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                None
            } else {
                // For multiline logs (e.g. Java stacktraces), inspect the header line only.
                let first_line = trimmed.split('\n').next().unwrap_or(trimmed).trim_end_matches('\r');
                if first_line.is_empty() {
                    None
                } else {
                    Some((i, first_line))
                }
            }
        })
        .collect();
    if non_empty.is_empty() {
        return None;
    }

    let raw_lines: Vec<&str> = non_empty.iter().map(|&(_, l)| l).collect();
    let preamble = detect_preamble(&raw_lines);
    let (_, preamble_names) = preamble_regex_prefix(preamble);

    // Pass 1: Same-length Drain clustering over tokenized message bodies.
    let mut clusters: Vec<ProseCluster> = Vec::new();
    for &(orig_idx, line) in &non_empty {
        let Some(pm) = match_preamble(preamble, line) else {
            continue;
        };
        let tokens = tokenize_body(pm.body);
        if tokens.is_empty() {
            continue;
        }
        let force_flags: Vec<bool> = (0..tokens.len())
            .map(|i| is_cue_governed_value_pos(&tokens, i))
            .collect();

        let mut best_cid: Option<usize> = None;
        let mut best_sim = 0.0_f64;
        for (cid, cluster) in clusters.iter().enumerate() {
            let sim = same_len_similarity(cluster, &tokens, &force_flags);
            if sim >= DRAIN_SIM_THRESHOLD && sim > best_sim {
                best_sim = sim;
                best_cid = Some(cid);
            }
        }

        if let Some(cid) = best_cid {
            let cluster = &mut clusters[cid];
            for (elem, tok) in cluster.elems.iter_mut().zip(tokens.iter()) {
                merge_elem_with_token(elem, tok);
            }
            cluster.sample_indices.push(orig_idx);
            if cluster.example_lines.len() < MAX_EXAMPLES {
                cluster.example_lines.push(line.to_string());
            }
        } else if clusters.len() < MAX_CLUSTERS {
            let elems: Vec<TemplateElem> = tokens
                .iter()
                .enumerate()
                .map(|(i, t)| TemplateElem::from_token(t, force_flags[i]))
                .collect();
            clusters.push(ProseCluster {
                elems,
                sample_indices: vec![orig_idx],
                example_lines: vec![line.to_string()],
            });
        }
    }

    if clusters.is_empty() {
        return None;
    }

    // Sort clusters deterministically by sample count descending before LCS merging.
    clusters.sort_by(|a, b| {
        b.sample_indices
            .len()
            .cmp(&a.sample_indices.len())
            .then_with(|| a.elems.len().cmp(&b.elems.len()))
            .then_with(|| a.example_lines.first().cmp(&b.example_lines.first()))
    });

    // Pass 2: Conservative iterative cross-length LCS optional-clause merging.
    let mut merged = true;
    while merged && clusters.len() > 1 {
        merged = false;
        'outer: for i in 0..clusters.len() {
            for j in (i + 1)..clusters.len() {
                if let Some(combined) =
                    try_lcs_merge_clusters(&clusters[i], &clusters[j], preamble, &non_empty)
                {
                    clusters[i] = combined;
                    clusters.remove(j);
                    merged = true;
                    break 'outer;
                }
            }
        }
    }

    // Pass 3: Bind preposition/context slot names and compile validated linear-time regexes.
    let mut induced: Vec<(InducedTemplate, Regex)> = Vec::new();
    let mut total_prep_bound = 0usize;
    let mut has_auth_cue = false;
    let mut has_network_flow_cue = false;

    for cluster in &mut clusters {
        let mut used: BTreeSet<String> = preamble_names.iter().map(|s| (*s).to_string()).collect();
        let prep_bound = assign_slot_names(&mut cluster.elems, &mut used);

        let Some((pattern, slot_names, literal_count)) =
            compile_cluster_regex(preamble, &cluster.elems)
        else {
            continue;
        };

        let high_signal = has_high_signal_slot(&slot_names);
        let has_body_ent = cluster_has_body_entity(&slot_names, preamble_names);
        let sample_count = cluster.sample_indices.len();

        // Keep clusters with >= 2 samples (when they extract at least one useful field)
        // OR high-signal single-sample prose containing typed network/auth entities.
        let keep = if sample_count >= 2 {
            has_body_ent || preamble != PreambleKind::None
        } else {
            high_signal && has_body_ent && (prep_bound >= 1 || cluster.ip_slot_count() >= 1)
        };
        if !keep {
            continue;
        }

        let Some(re) = validate_and_compile_regex(&pattern) else {
            continue;
        };

        if cluster.has_auth_word() {
            has_auth_cue = true;
        }
        if cluster.ip_slot_count() >= 2 || cluster.has_flow_arrow() {
            has_network_flow_cue = true;
        }
        total_prep_bound += prep_bound;

        induced.push((
            InducedTemplate {
                template_id: 0,
                display_template: render_display_template(&cluster.elems),
                regex_pattern: pattern,
                slot_names,
                sample_count,
                preposition_bound_count: prep_bound,
                has_high_signal_entity: high_signal,
                example_lines: cluster.example_lines.clone(),
                literal_count,
            },
            re,
        ));
    }

    if induced.is_empty() {
        return None;
    }

    // Order templates most-specific first (most literals + named captures, then sample count)
    // so VRL's first-match loop never lets a short generic pattern shadow a richer one.
    induced.sort_by(|(a, _), (b, _)| {
        (b.literal_count + b.slot_names.len())
            .cmp(&(a.literal_count + a.slot_names.len()))
            .then_with(|| b.sample_count.cmp(&a.sample_count))
            .then_with(|| a.regex_pattern.cmp(&b.regex_pattern))
    });
    induced.truncate(MAX_EMITTED_TEMPLATES);
    for (idx, (tpl, _)) in induced.iter_mut().enumerate() {
        tpl.template_id = idx + 1;
    }

    // Pass 4: Execute the exact induced regexes against every FULL trimmed sample (1:1 VRL parity,
    // including multiline logs with trailing stacktraces!).
    let mut extracted_rows: Vec<JsonMap<String, JsonValue>> = Vec::new();
    let mut matched_indices: Vec<usize> = Vec::new();
    for &(orig_idx, _) in &non_empty {
        let full_line = samples[orig_idx].trim();
        for (_, re) in &induced {
            if let Some(caps) = re.captures(full_line) {
                let mut map = JsonMap::new();
                for name in re.capture_names().flatten() {
                    if let Some(m) = caps.name(name) {
                        let val = m.as_str().trim();
                        if !val.is_empty() {
                            map.insert(name.to_string(), JsonValue::String(val.to_string()));
                        }
                    }
                }
                if !map.is_empty() {
                    extracted_rows.push(map);
                    matched_indices.push(orig_idx);
                }
                break;
            }
        }
    }

    if extracted_rows.is_empty() {
        return None;
    }

    let coverage_ratio = extracted_rows.len() as f64 / non_empty.len() as f64;
    let templates = induced.into_iter().map(|(t, _)| t).collect();

    Some(ProseInductionResult {
        preamble,
        templates,
        extracted_rows,
        matched_indices,
        coverage_ratio,
        total_preposition_bound_slots: total_prep_bound,
        has_auth_cue,
        has_network_flow_cue,
    })
}

/// Inspect whether a slice of non-empty lines looks like one of the dedicated unstructured domain
/// grammars already handled by `deterministic_synth.rs` (`is_timestamped_app_kv_log` or
/// `synthesize_unstructured_domain_ir`), so `profiler.rs` enriches their `FieldShapeProfile`s
/// (e.g. `timestamp`) WITHOUT emitting `positional_regex:` hints that would bypass those routers.
pub fn matches_existing_unstructured_domain_grammar(samples: &[String]) -> bool {
    let lines: Vec<&str> = samples
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if lines.is_empty() {
        return false;
    }
    let min_hits = lines.len().div_ceil(2);

    // Cisco ASA / PIX / FWSM / FTD
    if lines.iter().any(|s| {
        s.contains("%ASA-")
            || s.contains("%PIX-")
            || s.contains("%FWSM-")
            || (s.contains("%FTD-") && !s.contains("SrcIP:") && !s.contains("DeviceUUID:"))
    }) {
        return true;
    }

    // Timestamped app KV / multiline Java stacktrace log
    static RE_APP_HDR: OnceLock<Regex> = OnceLock::new();
    static RE_APP_KV: OnceLock<Regex> = OnceLock::new();
    let re_app_hdr = RE_APP_HDR.get_or_init(|| {
        Regex::new(
            r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+(?:TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL)\s+",
        )
        .expect("valid app hdr regex")
    });
    let re_app_kv = RE_APP_KV.get_or_init(|| {
        Regex::new(r"\b(?:user|ip|method|uri|status|reason)=\S+").expect("valid app kv regex")
    });
    if lines.iter().filter(|s| re_app_hdr.is_match(s)).count() * 2 >= lines.len()
        && lines.iter().filter(|s| re_app_kv.is_match(s)).count() * 2 >= lines.len()
    {
        return true;
    }

    // Domain regexes mirroring `deterministic_synth::synthesize_unstructured_domain_ir`
    static DOMAIN_RES: OnceLock<Vec<Regex>> = OnceLock::new();
    let domain_res = DOMAIN_RES.get_or_init(|| {
        [
            // Web CLF / NPM / NPMplus / Nginx error / Apache error
            r#"^(?:(?:\S+)\s+)?(?:\d{1,3}\.){3}\d{1,3}\s+\S+\s+\S+\s+\[[^\]]+\]\s+"[A-Z]+\s+\S+"#,
            r#"^\[[^\]]+\]\s+(?:-\s+)?\d{3}\s+(?:\d{3}\s+)?-\s+[A-Z]+\s+https?\s+"#,
            r#"^\[[^\]]+\]\s+\S+\s+(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]+)\s+[\d.]+\s+"[A-Z]+\s+"#,
            r#"^\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}\s+\[\w+\]\s+\d+#\d+:\s+.*?,\s*client:\s*"#,
            r#"^\[[A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+\d{4}\]\s+\[[^:\]]*:[^\]]+\].*?\[client\s+"#,
            // BIND9
            r#"^\d{2}-[A-Z][a-z]{2}-\d{4}\s+\d{2}:\d{2}:\d{2}\.\d+\s+.*?client\s+(?:@\S+\s+)?\S+#\d+"#,
            // Exim mainlog / auth
            r#"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+(?:\S+\s+authenticator failed for|H=)"#,
            // MariaDB / MySQL
            r#"^(?:\d{4}-\d{2}-\d{2}|\d{6})\s+\d{1,2}:\d{2}:\d{2}\s+(?:\d+\s+)?\[\w+\]\s+Access denied for user '"#,
            // Time-of-day KV [level]
            r#"^\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+(?:[a-z_]+=\S+\s+)*\[(?:debug|info|warn|warning|error)\]\s+"#,
            // Bracketed [ts][module][LEVEL] (Vaultwarden / fern)
            r#"^\[\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{4}|Z)?\]\[[^\]]+\]\[(?:TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL)\]\s+"#,
            // Epoch-prefixed [D/Mon/YYYY HH:MM:SS] (Webmin)
            r#"^\d+(?:\.\d+)*\s+\[\d{1,2}/[A-Z][a-z]{2}/\d{4}\s+\d{2}:\d{2}:\d{2}\]\s+\S+\s+-\s+\S+"#,
            // Go-style YYYY/MM/DD HH:MM:SS loc [I|W|E] ... for <user> from <ip>
            r#"^\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+\[[A-Z]\]\s+.*?\bfor\s+\S+\s+from\s+"#,
        ]
        .iter()
        .map(|p| Regex::new(p).expect("valid domain guard regex"))
        .collect()
    });

    for re in domain_res {
        if lines.iter().filter(|l| re.is_match(l)).count() >= min_hits {
            return true;
        }
    }
    false
}

/// Check whether a raw syslog message body contains an IPv4 or IPv6 address.
pub fn body_contains_ip(body: &str) -> bool {
    tokenize_body(body).iter().any(|t| {
        matches!(
            t.kind,
            LexKind::Atom(AtomKind::Ip | AtomKind::IpPortColon | AtomKind::IpPortSlash)
        )
    })
}

/// Summarize key field names extracted by `ProseInductionResult` for diagnostics & profiling.
pub fn extracted_field_names(result: &ProseInductionResult) -> BTreeMap<String, usize> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for row in &result.extracted_rows {
        for k in row.keys() {
            *counts.entry(k.clone()).or_default() += 1;
        }
    }
    counts
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn induces_unseen_firewall_syslog_with_preposition_slots() {
        let samples = vec![
            "<134>Nov 28 14:22:01 fw-edge-01 netguard[4412]: ALLOW rule corp-web-out proto TCP from 10.24.1.15:52341 to 198.51.100.44:443 via eth0".to_string(),
            "<134>Nov 28 14:22:05 fw-edge-01 netguard[4412]: DENY rule block-telnet proto TCP from 203.0.113.77:60123 to 10.24.1.15:23 via eth1".to_string(),
            "<134>Nov 28 14:22:09 fw-edge-01 netguard[4412]: DROP rule bogon-in proto UDP from 198.51.100.99:53100 to 10.24.1.53:53 via wan0".to_string(),
        ];
        let res = induce_prose_templates(&samples).expect("should induce firewall template");
        assert_eq!(res.preamble, PreambleKind::Rfc3164App);
        assert_eq!(res.templates.len(), 1);
        assert!((res.coverage_ratio - 1.0).abs() < 1e-9);
        assert_eq!(res.extracted_rows.len(), 3);

        let r0 = &res.extracted_rows[0];
        assert_eq!(r0.get("timestamp").and_then(JsonValue::as_str), Some("Nov 28 14:22:01"));
        assert_eq!(r0.get("hostname").and_then(JsonValue::as_str), Some("fw-edge-01"));
        assert_eq!(r0.get("appname").and_then(JsonValue::as_str), Some("netguard"));
        assert_eq!(r0.get("action").and_then(JsonValue::as_str), Some("ALLOW"));
        assert_eq!(r0.get("rule_name").and_then(JsonValue::as_str), Some("corp-web-out"));
        assert_eq!(r0.get("protocol").and_then(JsonValue::as_str), Some("TCP"));
        assert_eq!(r0.get("src_ip").and_then(JsonValue::as_str), Some("10.24.1.15"));
        assert_eq!(r0.get("src_port").and_then(JsonValue::as_str), Some("52341"));
        assert_eq!(r0.get("dst_ip").and_then(JsonValue::as_str), Some("198.51.100.44"));
        assert_eq!(r0.get("dst_port").and_then(JsonValue::as_str), Some("443"));
        assert_eq!(r0.get("src_intf").and_then(JsonValue::as_str), Some("eth0"));
    }

    #[test]
    fn merges_optional_clauses_across_ipv4_and_ipv6_arrow_flows() {
        let samples = vec![
            "2023-03-18T20:35:05.734637+01:00 10.120.127.1 firewall,info drop-in input: in:ether1-WAN out:(unknown 0), connection-state:new src-mac 00:17:10:88:bc:02, proto UDP, 203.0.113.18:44355->198.51.100.182:53, len 65".to_string(),
            "2023-03-18T20:36:59.594792+01:00 10.120.127.1 firewall,info drop-tcp input: in:ether1-WAN out:(unknown 0), connection-state:new src-mac 00:17:10:88:bc:02, proto TCP (SYN), 198.51.100.209:59388->198.51.100.182:23, len 40".to_string(),
            "2026-05-31T00:00:18.676257+02:00 gw firewall,info forward: in:WAN out:LAN, connection-state:new src-mac e4:41:64:93:a8:0f, proto UDP, [2001:db8:1234::1]:17850->[2001:db8:1234::2]:51413, len 112".to_string(),
            "2026-05-31T11:53:54.575688+02:00 gw firewall,info input: in:WAN out:(unknown 0), connection-state:new proto TCP (SYN), 192.0.2.1:56282->192.0.2.2:36228, len 52".to_string(),
        ];
        let res = induce_prose_templates(&samples).expect("should induce merged flow template");
        assert_eq!(
            res.templates.len(),
            1,
            "expected all 4 variants to merge into 1 general template, got {:?}",
            res.templates.iter().map(|t| &t.display_template).collect::<Vec<_>>()
        );
        // Verify unseen held-out IPv6 + src-mac + (SYN) combination matches the single induced template!
        let unseen = "2026-05-31T00:04:27.696749+02:00 gw firewall,info input: in:WAN out:(unknown 0), connection-state:new src-mac e4:41:64:93:a8:0f, proto TCP (SYN), [2001:db8:1234::1]:40384->[2001:db8:1234::2]:20461, len 24";
        let re = Regex::new(&res.templates[0].regex_pattern).expect("valid regex");
        let caps = re.captures(unseen).expect("unseen held-out variant must match!");
        assert_eq!(caps.name("src_ip").map(|m| m.as_str()), Some("2001:db8:1234::1"));
        assert_eq!(caps.name("src_port").map(|m| m.as_str()), Some("40384"));
        assert_eq!(caps.name("dst_ip").map(|m| m.as_str()), Some("2001:db8:1234::2"));
        assert_eq!(caps.name("dst_port").map(|m| m.as_str()), Some("20461"));
        assert_eq!(caps.name("protocol").map(|m| m.as_str()), Some("TCP"));
        assert_eq!(caps.name("src_mac").map(|m| m.as_str()), Some("e4:41:64:93:a8:0f"));
    }

    #[test]
    fn binds_rhost_ipv4_mapped_and_single_sample_auth_success() {
        let samples = vec![
            "Jan  4 17:34:03 hypervisor pvedaemon[2891825]: <root@pam> successful auth for user 'root@pam'".to_string(),
            "Jan  4 17:34:07 hypervisor pvedaemon[3483744]: authentication failure; rhost=::ffff:172.21.10.2 user=root@pam msg=Authentication failure".to_string(),
            "Jan  4 17:34:08 hypervisor pvedaemon[3663339]: authentication failure; rhost=::ffff:172.21.10.2 user=toor@pam msg=no such user ('toor@pam')".to_string(),
            "Jan  4 17:34:02 hypervisor pvedaemon[3483744]: authentication failure; rhost=2001:db8:8084:7f8f::d012 user=root@pam msg=Authentication failure".to_string(),
        ];
        let res = induce_prose_templates(&samples).expect("should induce auth templates");
        assert_eq!(res.extracted_rows.len(), 4);
        assert_eq!(res.extracted_rows[0].get("user").and_then(JsonValue::as_str), Some("root@pam"));
        assert_eq!(res.extracted_rows[1].get("src_ip").and_then(JsonValue::as_str), Some("172.21.10.2"));
        assert_eq!(res.extracted_rows[2].get("user").and_then(JsonValue::as_str), Some("toor@pam"));
        assert_eq!(
            res.extracted_rows[3].get("src_ip").and_then(JsonValue::as_str),
            Some("2001:db8:8084:7f8f::d012")
        );
    }

    #[test]
    fn binds_unlabeled_single_ip_in_auth_prose_to_src_ip() {
        let samples = vec![
            "2026-11-28T14:30:01Z portal-01 idmgate[501]: Login rejected account charlie 203.0.113.55".to_string(),
            "2026-11-28T14:30:09Z portal-01 idmgate[501]: Login accepted account diana 198.51.100.12".to_string(),
        ];
        let res = induce_prose_templates(&samples).expect("should induce auth prose");
        assert_eq!(res.extracted_rows.len(), 2);
        assert_eq!(res.extracted_rows[0].get("src_ip").and_then(JsonValue::as_str), Some("203.0.113.55"));
        assert_eq!(res.extracted_rows[0].get("user").and_then(JsonValue::as_str), Some("charlie"));
        assert_eq!(res.extracted_rows[0].get("action").and_then(JsonValue::as_str), Some("rejected"));
    }

    #[test]
    fn handles_multibyte_utf8_tokens_without_panicking() {
        let samples = vec![
            "2026-11-28T14:30:01Z gw-01 appd[10]: ALLOW user josé from 198.51.100.10 to 10.0.0.5 latency 413µs".to_string(),
            "2026-11-28T14:30:02Z gw-01 appd[10]: DENY user 管理者 from 203.0.113.20 to 10.0.0.5 latency 920µs".to_string(),
        ];
        let res = induce_prose_templates(&samples).expect("must handle UTF-8 cleanly");
        assert_eq!(res.extracted_rows.len(), 2);
        assert_eq!(res.extracted_rows[0].get("user").and_then(JsonValue::as_str), Some("josé"));
        assert_eq!(res.extracted_rows[1].get("user").and_then(JsonValue::as_str), Some("管理者"));
        assert_eq!(res.extracted_rows[0].get("src_ip").and_then(JsonValue::as_str), Some("198.51.100.10"));
    }
}

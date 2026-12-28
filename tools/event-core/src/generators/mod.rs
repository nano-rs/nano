//! Profile-driven event generators
//!
//! Each generator produces events that match the real format
//! Vector expects, using profile data from the Ludus lab.

pub mod apache;
pub mod aws_vpc_flow;
pub mod azure_signin;
pub mod baseline_realistic;
pub mod cloudflare;
pub mod cloudtrail;
pub mod crowdstrike_falcon;
pub mod enterprise_data;
pub mod enterprise_dns;
pub mod fortinet;
pub mod github_audit;
pub mod kubernetes_audit;
pub mod lateral_chain;
pub mod linux_sysmon;
pub mod okta;
pub mod proxy;
pub mod sysmon;
pub mod winevt;

pub use apache::ApacheGenerator;
pub use aws_vpc_flow::AwsVpcFlowGenerator;
pub use azure_signin::AzureSigninGenerator;
pub use baseline_realistic::{
    generate_attack_needle, generate_realistic_cloudtrail, generate_realistic_proxy,
    generate_realistic_sysmon, generate_realistic_winevt, RealisticBaselineConfig,
    ATTACK_SCENARIO_COUNT, ATTACK_SCENARIO_NAMES,
};
pub use cloudflare::CloudflareGenerator;
pub use cloudtrail::CloudTrailGenerator;
pub use crowdstrike_falcon::CrowdStrikeFalconGenerator;
pub use enterprise_data::{AwsS3AccessGenerator, LinuxAuditdGenerator, Microsoft365Generator};
pub use enterprise_dns::EnterpriseDnsGenerator;
pub use fortinet::FortinetGenerator;
pub use github_audit::GithubAuditGenerator;
pub use kubernetes_audit::KubernetesAuditGenerator;
pub use lateral_chain::LateralChainGenerator;
pub use linux_sysmon::LinuxSysmonGenerator;
pub use okta::OktaGenerator;
pub use proxy::{ProxyGenerator, ScriptedProxyEvent};
pub use sysmon::SysmonGenerator;
pub use winevt::WindowsEventGenerator;

/// Payload richness profile for log generation.
///
/// `Standard` keeps existing compact wire payloads 100% unchanged so legacy
/// seeded benchmarks, unit tests, and attack-needle scripts stay byte-identical.
/// `Enterprise` produces realistic 1.2–2.0 KB varied enterprise telemetry
/// payloads across Windows EDR/Security, CrowdStrike Falcon, FortiGate,
/// CloudTrail, Cloudflare, Okta, Entra ID, Kubernetes, and Linux Sysmon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PayloadProfile {
    #[default]
    Standard,
    Enterprise,
}

impl PayloadProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            PayloadProfile::Standard => "standard",
            PayloadProfile::Enterprise => "enterprise",
        }
    }

    /// Representative average raw payload size (bytes/event) used for wire-rate
    /// batch sizing so `--target-mbps` / `--target-tb-per-day` stays calibrated
    /// across both `standard` (~500 B) and `enterprise` (~1,600 B) profiles.
    pub fn estimated_bytes_per_event(self) -> f64 {
        match self {
            PayloadProfile::Standard => 500.0,
            PayloadProfile::Enterprise => 1_600.0,
        }
    }
}

/// Format a deterministic RFC 4122 version-4 UUID string drawn from `rng` so
/// generators never leak thread-local RNG state across seeded runs.
pub(crate) fn format_uuid_v4(rng: &mut impl rand::Rng) -> String {
    format!(
        "{:08x}-{:04x}-4{:03x}-{:x}{:03x}-{:012x}",
        rng.random::<u32>(),
        rng.random::<u16>(),
        rng.random::<u16>() & 0x0fff,
        0x8u8 | (rng.random::<u8>() & 0x3),
        rng.random::<u16>() & 0x0fff,
        rng.random::<u64>() & 0x0000_ffff_ffff_ffff
    )
}

/// Deterministic 64-bit FNV-1a hash used by realistic baseline generators to
/// assign each entity/user to stable home networks, repos, and server roles.
pub(crate) fn stable_hash(s: &str) -> usize {
    let mut h: u64 = 14695981039346656037;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(1099511628211);
    }
    h as usize
}

/// Deterministic lowercase hex digest of length `hex_len` (up to 64 chars)
/// derived from SHA-256 of `input`. Used by enterprise EDR/Sysmon generators
/// to emit realistic, stable MD5 (32), SHA-1 (40), SHA-256 (64), and IMPHASH (32)
/// hashes without runtime overhead or hardcoded all-zero placeholders.
pub(crate) fn deterministic_hex_digest(input: &str, hex_len: usize) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(input.as_bytes());
    let byte_len = hex_len.div_ceil(2).min(digest.len());
    let mut out = String::with_capacity(byte_len * 2);
    for b in &digest[..byte_len] {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out.truncate(hex_len);
    out
}

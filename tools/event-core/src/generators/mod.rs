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
pub mod enterprise_data;
pub mod enterprise_dns;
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
pub use enterprise_data::{AwsS3AccessGenerator, LinuxAuditdGenerator, Microsoft365Generator};
pub use enterprise_dns::EnterpriseDnsGenerator;
pub use github_audit::GithubAuditGenerator;
pub use kubernetes_audit::KubernetesAuditGenerator;
pub use lateral_chain::LateralChainGenerator;
pub use linux_sysmon::LinuxSysmonGenerator;
pub use okta::OktaGenerator;
pub use proxy::{ProxyGenerator, ScriptedProxyEvent};
pub use sysmon::SysmonGenerator;
pub use winevt::WindowsEventGenerator;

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

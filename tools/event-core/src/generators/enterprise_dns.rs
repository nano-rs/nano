//! Enterprise DNS generator (`source_type = "cisco_umbrella"`).
//!
//! Emits exact Cisco Umbrella DNS CSV lines accepted by
//! `deploy/parsers-ocsf/cisco_umbrella/parser.yaml` (`match_values: ["cisco_umbrella"]`)
//! -> OCSF 1.10.0 DNS Activity (`class_uid = 4003`, `activity_id = 2` Response)
//! with populated `query.hostname`, `query.type`, `rcode`, `rcode_id` (`0` NOERROR /
//! `3` NXDOMAIN), `src_endpoint.ip`, `src_endpoint.hostname`, and `actor.user.name`.

use chrono::{DateTime, Utc};
use rand::Rng;

use crate::entity::Entity;
use crate::event::Event;
use crate::generators::stable_hash;

const CORP_DOMAINS: &[(&str, &str, &str)] = &[
    ("salesforce.com", "A", "Business Services"),
    ("acme-prod.my.salesforce.com", "A", "Business Services"),
    ("github.com", "A", "Software/Technology"),
    ("api.github.com", "AAAA", "Software/Technology"),
    ("login.microsoftonline.com", "A", "Business Services"),
    ("graph.microsoft.com", "AAAA", "Business Services"),
    ("outlook.office365.com", "A", "Business Services"),
    ("acme.service-now.com", "A", "Business Services"),
    ("splunk.corp.local", "A", "Corporate"),
    ("dc01.corp.local", "A", "Corporate"),
    ("intranet.corp.local", "A", "Corporate"),
    ("_ldap._tcp.dc._msdcs.corp.local", "SRV", "Corporate"),
    ("_kerberos._tcp.corp.local", "SRV", "Corporate"),
    ("s3.us-east-1.amazonaws.com", "A", "Cloud Infrastructure"),
];

const CORP_EGRESS_IPS: &[&str] = &["73.162.10.50", "73.162.10.51", "107.142.20.50"];

#[derive(Default)]
pub struct EnterpriseDnsGenerator;

impl EnterpriseDnsGenerator {
    pub fn new() -> Self {
        Self
    }

    /// Generate a routine enterprise DNS `A`/`AAAA`/`SRV` `NOERROR` lookup
    /// (`rcode_id = 0`) to corporate/SaaS domains across all fleet hosts.
    pub fn generate(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        _oom_stress_rate: f64,
        rng: &mut impl Rng,
    ) -> Event {
        let user_base = entity
            .user
            .split('\\')
            .next_back()
            .unwrap_or(&entity.user)
            .to_ascii_lowercase();
        let identity = format!("{user_base}@corp.example");
        let h = stable_hash(&entity.hostname);
        let ext_ip = CORP_EGRESS_IPS[h % CORP_EGRESS_IPS.len()];
        let (domain, qtype, category) = CORP_DOMAINS[rng.random_range(0..CORP_DOMAINS.len())];

        self.generate_scripted_dns(
            ts,
            &identity,
            &entity.hostname,
            &entity.ip,
            ext_ip,
            "Allowed",
            qtype,
            "NOERROR",
            domain,
            category,
        )
    }

    /// Build a parser-compatible Cisco Umbrella DNS CSV event.
    ///
    /// Format (15 CSV fields, aligned with `deploy/parsers-ocsf/cisco_umbrella/parser.yaml`):
    /// `"timestamp","identity","device","internal_ip","external_ip","action","qtype","rcode","domain","cat1","","","cat3","identity_id","policy"`
    #[allow(clippy::too_many_arguments)]
    pub fn generate_scripted_dns(
        &self,
        ts: DateTime<Utc>,
        identity: &str,
        device_hostname: &str,
        internal_ip: &str,
        external_ip: &str,
        action: &str,
        query_type: &str,
        rcode: &str,
        domain: &str,
        category: &str,
    ) -> Event {
        let csv_ts = ts.format("%Y-%m-%d %H:%M:%S").to_string();
        let line = format!(
            "\"{csv_ts}\",\"{identity}\",\"{device_hostname}\",\"{internal_ip}\",\"{external_ip}\",\"{action}\",\"{query_type}\",\"{rcode}\",\"{domain}\",\"{category}\",\"\",\"\",\"\",\"0123abcd\",\"Corporate DNS Policy\""
        );
        Event {
            message: line,
            timestamp: ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "cisco_umbrella".to_string(),
            display_label: format!("[dns] {device_hostname} {query_type} {domain} {rcode}"),
        }
    }
}

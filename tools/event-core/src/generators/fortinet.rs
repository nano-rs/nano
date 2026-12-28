//! Fortinet FortiGate FortiOS KV syslog generator (`source_type = "fortinet"`).
//!
//! Emits authentic FortiGate `key=value` syslog lines accepted by
//! `deploy/parsers-ocsf/fortinet/parser.yaml` (`match_values: ["fortinet"]`):
//! - `type="traffic" subtype="forward"` -> OCSF 1.10.0 Network Activity (`class_uid = 4001`)
//! - `type="utm" subtype="webfilter"` -> OCSF 1.10.0 HTTP Activity (`class_uid = 4002`)
//! - `type="utm" subtype="dns"` -> OCSF 1.10.0 DNS Activity (`class_uid = 4003`)
//! - `type="utm" subtype="ips"` -> OCSF 1.10.0 Detection Finding (`class_uid = 2004`)
//! - `type="event" subtype="vpn"` -> OCSF 1.10.0 Authentication (`class_uid = 3002`)
//!
//! Natural payload size spans ~700–1,000 B per event, matching real FortiOS 7.4
//! perimeter/DC firewall telemetry.

use chrono::{DateTime, Utc};
use rand::Rng;

use crate::entity::Entity;
use crate::event::Event;
use crate::generators::{format_uuid_v4, stable_hash};

const FIREWALL_APPLIANCES: &[(&str, &str, &str)] = &[
    ("FGT-DC1-EDGE01", "FG200F5Q21904812", "198.51.100.7"),
    ("FGT-DC1-EDGE02", "FG200F5Q21904813", "198.51.100.8"),
    ("FGT-HQ-PERIM01", "FG600E5Q20819204", "203.0.113.12"),
    ("FGT-EU-EDGE01", "FG200F5Q21905120", "198.51.100.44"),
];

const TRAFFIC_TARGETS: &[(&str, u16, &str, u32, &str, &str, &str)] = &[
    ("52.96.165.130", 443, "HTTPS", 40568, "Microsoft.Office.365", "Collaboration", "US"),
    ("140.82.114.6", 443, "HTTPS", 37412, "GitHub", "Cloud.IT", "US"),
    ("54.187.205.235", 443, "HTTPS", 40568, "HTTPS.BROWSER", "Web.Client", "US"),
    ("34.120.50.10", 443, "HTTPS", 48219, "Datadog", "Network.Service", "US"),
    ("104.18.24.11", 443, "HTTPS", 40568, "Cloudflare.CDN", "Web.Client", "US"),
    ("10.2.30.1", 5432, "PostgreSQL", 16012, "PostgreSQL", "Database", "Reserved"),
    ("10.2.0.10", 389, "LDAP", 16210, "Active.Directory.LDAP", "Network.Service", "Reserved"),
    ("199.91.137.45", 443, "HTTPS", 44109, "ServiceNow", "Business", "US"),
];

const WEBFILTER_SITES: &[(&str, &str, &str, u16, &str, bool)] = &[
    ("portal.office.com", "52.96.165.130", "/api/v2/workspace/navigation?tenant=corp", 52, "Information Technology", false),
    ("acme.service-now.com", "199.91.137.45", "/nav_to.do?uri=%2Fincident_list.do", 52, "Information Technology", false),
    ("github.com", "140.82.114.6", "/acme-corp/platform-core/pulls", 52, "Information Technology", false),
    ("docs.google.com", "142.250.190.46", "/document/d/1x9k2m8p4q/edit", 41, "Search Engines and Portals", false),
    ("downloads.suspicious-mirror.example", "185.220.101.44", "/releases/installer_bundle.exe", 26, "Malicious Websites", true),
    ("paste-drop.untrusted.example", "45.155.205.88", "/raw/8a4f9c2e1b", 61, "Newly Observed Domain", true),
];

const DNS_DOMAINS: &[(&str, &str, &str, u16, &str)] = &[
    ("login.microsoftonline.com", "A", "20.190.159.4", 52, "Information Technology"),
    ("api.github.com", "A", "140.82.114.6", 52, "Information Technology"),
    ("s3.us-east-1.amazonaws.com", "A", "52.217.136.40", 52, "Information Technology"),
    ("acme-prod.my.salesforce.com", "A", "13.110.54.8", 49, "Business"),
    ("http-intake.logs.datadoghq.com", "A", "34.120.50.10", 52, "Information Technology"),
    ("packages.corp.example", "A", "10.2.20.14", 52, "Information Technology"),
];

const IPS_SIGNATURES: &[(&str, u32, &str, &str, u16, &str)] = &[
    ("HTTP.URI.SQL.Injection.Attempt", 49123, "CVE-2024-21762", "high", 443, "HTTPS"),
    ("Apache.Log4j.Error.Log.Remote.Code.Execution", 51006, "CVE-2021-44228", "critical", 8443, "HTTPS"),
    ("OpenSSH.Auth.Brute.Force.Detected", 38412, "CVE-2024-6387", "medium", 22, "SSH"),
    ("MS.SMB.Server.Trans.Peeking.Data.Information.Disclosure", 30810, "CVE-2017-0144", "critical", 445, "SMB"),
];

#[derive(Default)]
pub struct FortinetGenerator;

impl FortinetGenerator {
    pub fn new() -> Self {
        Self
    }

    /// Generate a realistic FortiGate KV syslog event (~700–1,000 B).
    pub fn generate(&self, ts: DateTime<Utc>, entity: &Entity, rng: &mut impl Rng) -> Event {
        let r: f64 = rng.random();
        if r < 0.55 {
            self.traffic_forward(ts, entity, rng)
        } else if r < 0.75 {
            self.utm_webfilter(ts, entity, rng)
        } else if r < 0.90 {
            self.utm_dns(ts, entity, rng)
        } else if r < 0.95 {
            self.utm_ips(ts, entity, rng)
        } else {
            self.event_vpn(ts, entity, rng)
        }
    }

    fn common_prefix(ts: DateTime<Utc>, entity: &Entity) -> (String, &'static str, &'static str) {
        let h = stable_hash(&entity.hostname);
        let (devname, devid, nat_ip) = FIREWALL_APPLIANCES[h % FIREWALL_APPLIANCES.len()];
        let date = ts.format("%Y-%m-%d");
        let time = ts.format("%H:%M:%S");
        let eventtime_ns = ts
            .timestamp_nanos_opt()
            .unwrap_or_else(|| ts.timestamp_millis().saturating_mul(1_000_000));
        let prefix = format!(
            "<189>date={date} time={time} devname=\"{devname}\" devid=\"{devid}\" eventtime={eventtime_ns} tz=\"+0000\""
        );
        (prefix, devname, nat_ip)
    }

    fn short_user(entity: &Entity) -> &str {
        entity.user.split('\\').next_back().unwrap_or(&entity.user)
    }

    fn traffic_forward(&self, ts: DateTime<Utc>, entity: &Entity, rng: &mut impl Rng) -> Event {
        let (prefix, devname, nat_ip) = Self::common_prefix(ts, entity);
        let (dst_ip, dst_port, service, app_id, app_name, app_cat, dst_cc) =
            TRAFFIC_TARGETS[rng.random_range(0..TRAFFIC_TARGETS.len())];
        let src_port = rng.random_range(49152u16..65000);
        let nat_port = rng.random_range(20000u16..60000);
        let session_id = rng.random_range(100_000_000u32..999_999_999);
        let (action, level, policy_id, policy_name, sent_b, rcvd_b, duration) =
            match rng.random_range(0u8..20) {
                0 => (
                    "deny",
                    "warning",
                    0u32,
                    "Implicit-Deny-Egress",
                    60u64,
                    0u64,
                    0u32,
                ),
                1 => (
                    "client-rst",
                    "notice",
                    12u32,
                    "CORP-LAN-TO-WAN-HTTPS",
                    rng.random_range(512u64..4096),
                    rng.random_range(512u64..8192),
                    rng.random_range(1u32..30),
                ),
                2..=4 => (
                    "close",
                    "notice",
                    12u32,
                    "CORP-LAN-TO-WAN-HTTPS",
                    rng.random_range(1_024u64..65_536),
                    rng.random_range(4_096u64..524_288),
                    rng.random_range(10u32..300),
                ),
                _ => (
                    "accept",
                    "notice",
                    12u32,
                    "CORP-LAN-TO-WAN-HTTPS",
                    rng.random_range(1_024u64..65_536),
                    rng.random_range(4_096u64..262_144),
                    rng.random_range(5u32..180),
                ),
            };
        let sent_pkt = (sent_b / 512).max(1);
        let rcvd_pkt = if rcvd_b == 0 { 0 } else { (rcvd_b / 1024).max(1) };
        let user = Self::short_user(entity);
        let poluuid = format_uuid_v4(rng);

        let line = format!(
            "{prefix} logid=\"0000000013\" type=\"traffic\" subtype=\"forward\" level=\"{level}\" vd=\"root\" srcip={} srcname=\"{}\" srcport={src_port} srcintf=\"port2\" srcintfrole=\"lan\" srcmac=\"{}\" dstip={dst_ip} dstport={dst_port} dstintf=\"port1\" dstintfrole=\"wan\" srccountry=\"Reserved\" dstcountry=\"{dst_cc}\" sessionid={session_id} proto=6 action=\"{action}\" policyid={policy_id} policytype=\"policy\" poluuid=\"{poluuid}\" policyname=\"{policy_name}\" service=\"{service}\" trandisp=\"snat\" transip={nat_ip} transport={nat_port} appid={app_id} app=\"{app_name}\" appcat=\"{app_cat}\" apprisk=\"elevated\" applist=\"corp-app-ctrl-strict\" duration={duration} sentbyte={sent_b} rcvdbyte={rcvd_b} sentpkt={sent_pkt} rcvdpkt={rcvd_pkt} direction=\"outgoing\" utmaction=\"allow\" countapp=1 devtype=\"Workstation\" osname=\"Windows\" osversion=\"11\" user=\"{user}\" group=\"CORP-Employees\" authserver=\"AD-LDAPS-01\"",
            entity.ip, entity.hostname, entity.mac
        );

        Event {
            message: line,
            timestamp: ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "fortinet".to_string(),
            display_label: format!(
                "[fortinet:traffic] {devname} {} -> {dst_ip}:{dst_port} {action}",
                entity.ip
            ),
        }
    }

    fn utm_webfilter(&self, ts: DateTime<Utc>, entity: &Entity, rng: &mut impl Rng) -> Event {
        let (prefix, devname, _) = Self::common_prefix(ts, entity);
        let (hostname, dst_ip, url_path, cat, catdesc, blocked) =
            WEBFILTER_SITES[rng.random_range(0..WEBFILTER_SITES.len())];
        let src_port = rng.random_range(49152u16..65000);
        let session_id = rng.random_range(100_000_000u32..999_999_999);
        let user = Self::short_user(entity);
        let method = if rng.random_bool(0.80) { "GET" } else { "POST" };
        let (eventtype, level, action, msg) = if blocked {
            (
                "ftgd_blk",
                "warning",
                "blocked",
                "URL belongs to a denied category in corporate security policy",
            )
        } else {
            (
                "ftgd_allow",
                "notice",
                "passthrough",
                "URL belongs to an allowed category in corporate webfilter policy",
            )
        };
        let sent_b = rng.random_range(380u64..4096);
        let rcvd_b = if blocked {
            0
        } else {
            rng.random_range(1_024u64..131_072)
        };

        let line = format!(
            "{prefix} logid=\"0316013056\" type=\"utm\" subtype=\"webfilter\" eventtype=\"{eventtype}\" level=\"{level}\" vd=\"root\" policyid=12 policyname=\"CORP-LAN-TO-WAN-HTTPS\" sessionid={session_id} srcip={} srcname=\"{}\" srcport={src_port} srcintf=\"port2\" srcintfrole=\"lan\" dstip={dst_ip} dstport=443 dstintf=\"port1\" dstintfrole=\"wan\" proto=6 service=\"HTTPS\" hostname=\"{hostname}\" profile=\"corp-webfilter-strict\" action=\"{action}\" reqtype=\"direct\" url=\"{url_path}\" method=\"{method}\" agent=\"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0\" sentbyte={sent_b} rcvdbyte={rcvd_b} direction=\"outgoing\" cat={cat} catdesc=\"{catdesc}\" user=\"{user}\" group=\"CORP-Employees\" msg=\"{msg}\"",
            entity.ip, entity.hostname
        );

        Event {
            message: line,
            timestamp: ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "fortinet".to_string(),
            display_label: format!("[fortinet:webfilter] {devname} {hostname} {action}"),
        }
    }

    fn utm_dns(&self, ts: DateTime<Utc>, entity: &Entity, rng: &mut impl Rng) -> Event {
        let (prefix, devname, _) = Self::common_prefix(ts, entity);
        let (qname, qtype, ipaddr, cat, catdesc) =
            DNS_DOMAINS[rng.random_range(0..DNS_DOMAINS.len())];
        let src_port = rng.random_range(49152u16..65000);
        let session_id = rng.random_range(100_000_000u32..999_999_999);
        let xid = rng.random_range(1000u16..65000);
        let user = Self::short_user(entity);

        let line = format!(
            "{prefix} logid=\"1501054802\" type=\"utm\" subtype=\"dns\" eventtype=\"dns-response\" level=\"notice\" vd=\"root\" policyid=18 policyname=\"CORP-DNS-RESOLVER-OUTBOUND\" sessionid={session_id} srcip={} srcname=\"{}\" srcport={src_port} srcintf=\"port2\" srcintfrole=\"lan\" dstip=10.2.0.10 dstport=53 dstintf=\"port3\" dstintfrole=\"dmz\" proto=17 service=\"DNS\" direction=\"outgoing\" profile=\"corp-dns-filter-strict\" xid={xid} qname=\"{qname}\" qtype=\"{qtype}\" qtypeval=1 qclass=\"IN\" ipaddr=\"{ipaddr}\" action=\"pass\" cat={cat} catdesc=\"{catdesc}\" user=\"{user}\" group=\"CORP-Employees\" msg=\"Domain is allowed by FortiGuard DNS filtering profile\"",
            entity.ip, entity.hostname
        );

        Event {
            message: line,
            timestamp: ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "fortinet".to_string(),
            display_label: format!("[fortinet:dns] {devname} {qname}"),
        }
    }

    fn utm_ips(&self, ts: DateTime<Utc>, entity: &Entity, rng: &mut impl Rng) -> Event {
        let (prefix, devname, _) = Self::common_prefix(ts, entity);
        let (attack, attack_id, cve, severity, dst_port, service) =
            IPS_SIGNATURES[rng.random_range(0..IPS_SIGNATURES.len())];
        let attacker_ip = format!(
            "185.220.{}.{}",
            rng.random_range(100u8..110),
            rng.random_range(1u8..254)
        );
        let src_port = rng.random_range(30000u16..65000);
        let session_id = rng.random_range(100_000_000u32..999_999_999);
        let incident_serial = rng.random_range(10_000_000u32..99_999_999);

        let line = format!(
            "{prefix} logid=\"0419016384\" type=\"utm\" subtype=\"ips\" eventtype=\"signature\" level=\"alert\" vd=\"root\" severity=\"{severity}\" srcip={attacker_ip} srccountry=\"NL\" dstip={} dstname=\"{}\" dstcountry=\"US\" srcintf=\"port1\" srcintfrole=\"wan\" dstintf=\"port3\" dstintfrole=\"dmz\" policyid=14 policyname=\"WAN-TO-DMZ-PROTECTED-APPS\" sessionid={session_id} action=\"dropped\" proto=6 service=\"{service}\" srcport={src_port} dstport={dst_port} direction=\"incoming\" attackid={attack_id} profile=\"corp-ips-prevent-high\" ref=\"http://www.fortinet.com/ids/VID{attack_id}\" attack=\"{attack}\" incidentserialno={incident_serial} msg=\"applications: {attack} blocked by perimeter IPS sensor\" crscore=50 crlevel=\"{severity}\" cve=\"{cve}\"",
            entity.ip, entity.hostname
        );

        Event {
            message: line,
            timestamp: ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "fortinet".to_string(),
            display_label: format!("[fortinet:ips] {devname} {attack} dropped"),
        }
    }

    fn event_vpn(&self, ts: DateTime<Utc>, entity: &Entity, rng: &mut impl Rng) -> Event {
        let (prefix, devname, _) = Self::common_prefix(ts, entity);
        let user = Self::short_user(entity);
        let rem_ip = format!(
            "73.162.{}.{}",
            rng.random_range(10u8..80),
            rng.random_range(1u8..254)
        );
        let tunnel_ip = format!(
            "10.212.{}.{}",
            rng.random_range(128u8..140),
            rng.random_range(2u8..250)
        );
        let tunnel_id = rng.random_range(100_000u32..9_999_999);
        let is_up = rng.random_bool(0.75);
        let (action, logdesc, msg, duration) = if is_up {
            (
                "tunnel-up",
                "SSL VPN tunnel up",
                "SSL tunnel established for authenticated corporate user via SAML EntraID MFA",
                0u32,
            )
        } else {
            (
                "tunnel-down",
                "SSL VPN tunnel down",
                "SSL tunnel closed normally after corporate remote work session",
                rng.random_range(600u32..28_800),
            )
        };
        let sent_b = rng.random_range(65_536u64..8_388_608);
        let rcvd_b = rng.random_range(131_072u64..16_777_216);
        let poluuid = format_uuid_v4(rng);

        let line = format!(
            "{prefix} logid=\"0101039424\" type=\"event\" subtype=\"vpn\" level=\"notice\" vd=\"root\" logdesc=\"{logdesc}\" action=\"{action}\" status=\"success\" tunneltype=\"ssl-tunnel\" tunnelid={tunnel_id} vpntunnel=\"CORP-SSLVPN-ROOT\" srcintf=\"port1\" srcintfrole=\"wan\" dstintf=\"port2\" dstintfrole=\"lan\" policyid=24 poluuid=\"{poluuid}\" remip={rem_ip} srccountry=\"US\" tunnelip={tunnel_ip} assignip={tunnel_ip} user=\"{user}\" xauthuser=\"{user}\" group=\"CORP-VPN-MFA\" dst_host=\"vpn.corp.example\" authproto=\"SAML-EntraID\" devtype=\"Workstation\" osname=\"Windows 11\" client_version=\"FortiClient 7.4.1\" duration={duration} sentbyte={sent_b} rcvdbyte={rcvd_b} reason=\"N/A\" msg=\"{msg}\""
        );

        Event {
            message: line,
            timestamp: ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "fortinet".to_string(),
            display_label: format!("[fortinet:vpn] {devname} {user} {action}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entity::WorldState;

    #[test]
    fn fortinet_events_are_single_line_kv_in_expected_byte_range() {
        crate::rng::set_seed(623_602);
        crate::rng::reseed_thread(0);
        let world = WorldState::new(30);
        let gen = FortinetGenerator::new();
        let mut rng = crate::rng::stream_rng(12);
        let ts = Utc::now();

        let mut total_bytes = 0usize;
        let mut saw_traffic = false;
        let mut saw_web = false;
        let mut saw_dns = false;
        let mut saw_ips = false;
        let mut saw_vpn = false;
        for _ in 0..300 {
            let ev = gen.generate(ts, world.random_entity(), &mut rng);
            assert_eq!(ev.source_type, "fortinet");
            assert!(!ev.message.contains('\n') && !ev.message.contains('\r'));
            assert!(ev.message.starts_with("<189>date="));
            if ev.message.contains("type=\"traffic\"") {
                saw_traffic = true;
            } else if ev.message.contains("subtype=\"webfilter\"") {
                saw_web = true;
            } else if ev.message.contains("subtype=\"dns\"") {
                saw_dns = true;
            } else if ev.message.contains("subtype=\"ips\"") {
                saw_ips = true;
            } else if ev.message.contains("subtype=\"vpn\"") {
                saw_vpn = true;
            }
            assert!(
                (620..=1_150).contains(&ev.message.len()),
                "FortiGate line size out of range: {} bytes ({})",
                ev.message.len(),
                ev.message
            );
            total_bytes += ev.message.len();
        }
        assert!(saw_traffic && saw_web && saw_dns && saw_ips && saw_vpn);
        let avg = total_bytes / 300;
        assert!(
            (700..=1_000).contains(&avg),
            "expected FortiGate avg in 700..=1000 B, got {avg}"
        );
    }
}

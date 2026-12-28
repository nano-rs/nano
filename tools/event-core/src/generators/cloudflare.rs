//! Cloudflare Logpush HTTP (4002) & DNS (4003) event generator.
//!
//! Emits exact Cloudflare Logpush JSON accepted by
//! `deploy/parsers-ocsf/cloudflare/parser.yaml` (`match_values: ["cloudflare"]`).
//!
//! Supports both realistic multi-vhost enterprise web traffic (Zipfian admitted
//! REST routes with dynamic UUID/numeric IDs, query params, bimodal `BotScore`,
//! `JA3Hash`, `ClientASN`, `OriginResponseTime`) and adversarial OOM / cardinality
//! stress modes (random-URL scanner storms, identical-body SPA catch-all 200 floods,
//! and spoofed random `Host:` headers) to test `WebRouteBaseline`, `SpaCatchAllState`,
//! and `ROUTE_OVERFLOW_KEY` bounds at 20 TB/day.

use chrono::{DateTime, Utc};
use rand::Rng;

use crate::entity::Entity;
use crate::event::Event;
use crate::generators::stable_hash;

const VHOSTS: &[&str] = &[
    "api.corp.example",
    "billing.corp.example",
    "portal.corp.example",
    "shop.corp.example",
    "auth.corp.example",
    "blah.auth.company.com",
    "admin.corp.example",
    "checkout.corp.example",
    "accounts.corp.example",
    "reports.corp.example",
    "search.corp.example",
    "cdn-api.corp.example",
    "uploads.corp.example",
    "webhooks.corp.example",
    "partners.corp.example",
    "mobile.corp.example",
    "payments.corp.example",
    "inventory.corp.example",
    "support.corp.example",
    "status.corp.example",
    "docs.corp.example",
    "graphql.corp.example",
    "sso.corp.example",
    "metrics.corp.example",
    "export.corp.example",
];

const ADMITTED_ROUTE_KINDS: &[(&str, &str, &str)] = &[
    ("GET", "/api/v1/orders/", "application/json"),
    ("GET", "/api/v2/invoices/", "application/json"),
    ("POST", "/api/v2/preview", "application/json"),
    ("POST", "/login", "application/json"),
    ("GET", "/api/v1/users/", "application/json"),
    ("GET", "/api/v1/products/", "application/json"),
    ("POST", "/api/v1/checkout", "application/json"),
    ("GET", "/dashboard", "text/html"),
    ("GET", "/reports/export", "application/pdf"),
    ("GET", "/health", "text/plain"),
    ("POST", "/api/v1/search", "application/json"),
    ("PUT", "/api/v1/profile/", "application/json"),
];

const QUERY_PARAMS: &[&str] = &["page", "limit", "sort", "tab", "filter", "locale", "cursor"];

const HUMAN_ASNS: &[(u32, &str, &str, &str)] = &[
    (7922, "COMCAST-7922", "us", "73.162"),
    (7018, "ATT-INTERNET4", "us", "107.142"),
    (15169, "GOOGLE", "us", "35.190"),
    (209, "CENTURYLINK-US-LEGACY-QWEST", "us", "67.42"),
    (3320, "DTAG", "de", "84.132"),
    (5089, "NTL", "gb", "82.14"),
    (12322, "PROXAD", "fr", "88.164"),
    (4766, "KIXS-AS-KR", "kr", "112.164"),
    (17676, "GIGAINFRA", "jp", "126.15"),
    (577, "BACOM", "ca", "70.52"),
];

const SCANNER_ASNS: &[(u32, &str, &str, &str)] = &[
    (49870, "ALSYCON-BV", "nl", "45.155"),
    (14061, "DIGITALOCEAN-ASN", "us", "167.99"),
    (24940, "HETZNER-AS", "de", "116.203"),
    (16276, "OVH", "fr", "51.68"),
    (205100, "TOR-EXIT-NET", "nl", "185.220"),
];

const HUMAN_UAS: &[&str] = &[
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
    "AcmeMobileApp/4.12.0 (iOS 18.1)",
];

const SCANNER_UAS: &[&str] = &[
    "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)",
    "Mozilla/5.0 (compatible; CensysInspect/1.1; +https://about.censys.io/)",
    "zgrab/0.x",
    "python-requests/2.32.3",
    "curl/8.7.1",
];

const HUMAN_JA3: &[&str] = &[
    "771,4865-4866-4867-49195,0-23-65281,29-23-24,0",
    "771,4865-4866-4867-49196,0-11-10-35,29-23-24,0",
    "771,4865-4867-4866-49195,0-10-11-13,29-23-24,0",
];

const COLOS: &[&str] = &["IAD", "EWR", "ORD", "DFW", "SJC", "LHR", "FRA", "NRT", "SIN"];

pub struct CloudflareGenerator;

impl CloudflareGenerator {
    pub fn new() -> Self {
        Self
    }

    /// Generate a realistic Cloudflare Logpush HTTP (92%) or DNS (8%) event.
    ///
    /// `oom_stress_rate` (`0.0..=1.0`) controls the share of adversarial cardinality-explosion
    /// requests (random-URL 403/404 scans, SPA-200 catch-all floods, spoofed random `Host:` headers).
    pub fn generate(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        oom_stress_rate: f64,
        rng: &mut impl Rng,
    ) -> Event {
        let r: f64 = rng.random();
        if r < oom_stress_rate.clamp(0.0, 0.85) {
            return self.generate_oom_stress_http(ts, rng);
        }
        if r > 0.92 {
            return self.generate_dns(ts, rng);
        }
        self.generate_normal_http(ts, entity, rng)
    }

    fn generate_normal_http(&self, ts: DateTime<Utc>, entity: &Entity, rng: &mut impl Rng) -> Event {
        // Zipf-skewed vhost choice so hot vhosts rapidly pass route admission
        let vhost_idx = if rng.random_bool(0.65) {
            rng.random_range(0..6)
        } else {
            rng.random_range(0..VHOSTS.len())
        };
        let vhost = VHOSTS[vhost_idx];
        let (method, base_path, ct) =
            ADMITTED_ROUTE_KINDS[rng.random_range(0..ADMITTED_ROUTE_KINDS.len())];

        // Dynamic REST IDs exercise `canonicalize_route_template` & `discarded_id_sketch`
        let uri = if base_path.ends_with('/') {
            let id_kind = rng.random_range(0u8..3);
            let qp = QUERY_PARAMS[rng.random_range(0..QUERY_PARAMS.len())];
            let qv = rng.random_range(1u32..50);
            match id_kind {
                0 => format!(
                    "{base_path}{}?{qp}={qv}",
                    rng.random_range(10_000u64..9_999_999)
                ),
                1 => format!(
                    "{base_path}{:08x}-{:04x}-4{:03x}-a{:03x}-{:012x}?{qp}={qv}",
                    rng.random::<u32>(),
                    rng.random::<u16>(),
                    rng.random::<u16>() & 0x0fff,
                    rng.random::<u16>() & 0x0fff,
                    rng.random::<u64>() & 0x0000_ffff_ffff_ffff
                ),
                _ => format!("{base_path}{}/pdf", rng.random_range(100_000u64..9_999_999)),
            }
        } else {
            let qp = QUERY_PARAMS[rng.random_range(0..QUERY_PARAMS.len())];
            let qv = rng.random_range(1u32..20);
            format!("{base_path}?{qp}={qv}")
        };

        let (asn, asn_desc, country, prefix16) =
            HUMAN_ASNS[rng.random_range(0..HUMAN_ASNS.len())];
        let client_ip = format!(
            "{prefix16}.{}.{}",
            rng.random_range(1u8..250),
            rng.random_range(1u8..254)
        );
        let status: u16 = match rng.random_range(0u8..100) {
            0..=89 => 200,
            90..=94 => 304,
            95..=97 => 404,
            98 => 401,
            _ => 502,
        };
        let resp_bytes = if status == 304 {
            0u32
        } else {
            rng.random_range(512u32..48_000)
        };
        let req_bytes = rng.random_range(240u32..2_400);
        let bot_score = rng.random_range(68u8..=99);
        let ua = HUMAN_UAS[rng.random_range(0..HUMAN_UAS.len())];
        let ja3 = HUMAN_JA3[rng.random_range(0..HUMAN_JA3.len())];
        let colo = COLOS[rng.random_range(0..COLOS.len())];
        let ray_id = format!("{:016x}-{colo}", rng.random::<u64>());
        let origin_ns = rng.random_range(8_000_000u64..180_000_000);

        let payload = serde_json::json!({
            "EdgeStartTimestamp": ts.timestamp_nanos_opt().unwrap_or_else(|| ts.timestamp_millis() * 1_000_000),
            "ClientIP": client_ip,
            "ClientSrcPort": rng.random_range(10240u16..65000),
            "ClientASN": asn,
            "ClientASNDescription": asn_desc,
            "ClientCountry": country,
            "ClientRequestHost": vhost,
            "ClientRequestScheme": "https",
            "ClientRequestMethod": method,
            "ClientRequestURI": uri,
            "ClientRequestProtocol": "HTTP/2",
            "ClientRequestUserAgent": ua,
            "ClientRequestBytes": req_bytes,
            "EdgeResponseStatus": status,
            "EdgeResponseBytes": resp_bytes,
            "EdgeResponseContentType": ct,
            "OriginIP": entity.ip,
            "OriginResponseTime": origin_ns,
            "EdgeServerIP": "104.18.24.11",
            "EdgeColoCode": colo,
            "Action": "allow",
            "BotScore": bot_score,
            "BotScoreSrc": "Machine Learning",
            "JA3Hash": ja3,
            "RayID": ray_id,
            "ZoneName": "corp.example",
            "CacheCacheStatus": if status == 304 { "hit" } else { "dynamic" },
        });

        Event {
            message: serde_json::to_string(&payload).unwrap(),
            timestamp: ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "cloudflare".to_string(),
            display_label: format!("[cf] {vhost} {method} {status}"),
        }
    }

    /// Adversarial high-cardinality HTTP flood designed to expose OOMs in `web_routes`,
    /// `spa_catch_alls`, and `WebClientClusterRoute`:
    /// 1. Random-path WAF/404 scanner storm
    /// 2. Random-path identical-body SPA catch-all 200 flood (`1536 B text/html`)
    /// 3. Spoofed random `Host:` header flood (`spoof-<hex>.evil.invalid`)
    fn generate_oom_stress_http(&self, ts: DateTime<Utc>, rng: &mut impl Rng) -> Event {
        let mode = rng.random_range(0u8..3);
        let (asn, asn_desc, country, prefix16) =
            SCANNER_ASNS[rng.random_range(0..SCANNER_ASNS.len())];
        let client_ip = format!(
            "{prefix16}.{}.{}",
            rng.random_range(1u8..250),
            rng.random_range(1u8..254)
        );
        let rand_hex: u64 = rng.random();
        let colo = COLOS[rng.random_range(0..COLOS.len())];
        let ua = SCANNER_UAS[rng.random_range(0..SCANNER_UAS.len())];
        let (vhost, uri, status, resp_bytes, ct, action) = match mode {
            // Mode 0: random-path WAF block / 404 scanner storm
            0 => {
                let vh = VHOSTS[rng.random_range(0..6)];
                let blocked = rng.random_bool(0.5);
                (
                    vh.to_string(),
                    format!("/probe-{rand_hex:012x}/wp-login.php?x={}", rng.random::<u32>()),
                    if blocked { 403u16 } else { 404u16 },
                    if blocked { 512u32 } else { 320u32 },
                    "text/html",
                    if blocked { "block" } else { "allow" },
                )
            }
            // Mode 1: SPA catch-all 200 probe storm (identical 1536 B text/html shell!)
            1 => {
                let vh = VHOSTS[rng.random_range(0..4)];
                (
                    vh.to_string(),
                    format!("/spa-fuzz-{rand_hex:016x}/admin"),
                    200u16,
                    1536u32,
                    "text/html",
                    "allow",
                )
            }
            // Mode 2: Spoofed random `Host:` header attack trying to bypass per-host caps!
            _ => (
                format!("spoof-{rand_hex:012x}.evil.invalid"),
                format!("/rand-{:08x}/index.php", rng.random::<u32>()),
                if rng.random_bool(0.5) { 200u16 } else { 404u16 },
                1536u32,
                "text/html",
                "allow",
            ),
        };

        let payload = serde_json::json!({
            "EdgeStartTimestamp": ts.timestamp_nanos_opt().unwrap_or_else(|| ts.timestamp_millis() * 1_000_000),
            "ClientIP": client_ip,
            "ClientSrcPort": rng.random_range(10240u16..65000),
            "ClientASN": asn,
            "ClientASNDescription": asn_desc,
            "ClientCountry": country,
            "ClientRequestHost": vhost,
            "ClientRequestScheme": "https",
            "ClientRequestMethod": "GET",
            "ClientRequestURI": uri,
            "ClientRequestProtocol": "HTTP/1.1",
            "ClientRequestUserAgent": ua,
            "ClientRequestBytes": 310,
            "EdgeResponseStatus": status,
            "EdgeResponseBytes": resp_bytes,
            "EdgeResponseContentType": ct,
            "OriginResponseTime": 12_000_000u64,
            "EdgeColoCode": colo,
            "Action": action,
            "BotScore": rng.random_range(1u8..=18),
            "BotScoreSrc": "Heuristics",
            "JA3Hash": format!("scanner-{:08x}", rng.random_range(0u32..16)),
            "RayID": format!("{rand_hex:016x}-{colo}"),
            "ZoneName": "corp.example",
        });

        Event {
            message: serde_json::to_string(&payload).unwrap(),
            timestamp: ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "cloudflare".to_string(),
            display_label: format!("[cf:stress] {status} {action}"),
        }
    }

    fn generate_dns(&self, ts: DateTime<Utc>, rng: &mut impl Rng) -> Event {
        const DOMAINS: &[&str] = &[
            "api.corp.example",
            "portal.corp.example",
            "login.microsoftonline.com",
            "api.github.com",
            "s3.us-east-1.amazonaws.com",
            "telemetry.datadoghq.com",
        ];
        let qname = if rng.random_bool(0.25) {
            // Benign high-cardinality Azure/CDN subdomain churn
            format!("{:016x}{:016x}.azr.footprintdns.com", rng.random::<u64>(), rng.random::<u64>())
        } else {
            DOMAINS[rng.random_range(0..DOMAINS.len())].to_string()
        };
        let colo = COLOS[rng.random_range(0..COLOS.len())];
        let payload = serde_json::json!({
            "Timestamp": ts.timestamp_nanos_opt().unwrap_or_else(|| ts.timestamp_millis() * 1_000_000),
            "SourceIP": format!("10.{}.{}.{}", rng.random_range(0u8..8), rng.random_range(0u8..32), rng.random_range(1u8..250)),
            "QueryName": qname,
            "QueryType": 1,
            "ResponseCode": 0,
            "ColoCode": colo,
            "RayID": format!("{:016x}-{colo}", rng.random::<u64>()),
        });
        Event {
            message: serde_json::to_string(&payload).unwrap(),
            timestamp: ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "cloudflare".to_string(),
            display_label: "[cf:dns]".to_string(),
        }
    }

    /// Generate an explicit attack-correlated Cloudflare HTTP request (for `--inject-attacks`).
    #[allow(clippy::too_many_arguments)]
    pub fn generate_scripted_http(
        &self,
        ts: DateTime<Utc>,
        vhost: &str,
        method: &str,
        uri: &str,
        client_ip: &str,
        client_asn: u32,
        origin_ip: &str,
        status: u16,
        origin_duration_ms: u64,
        bot_score: u8,
        ray_id: &str,
    ) -> Event {
        let payload = serde_json::json!({
            "EdgeStartTimestamp": ts.timestamp_nanos_opt().unwrap_or_else(|| ts.timestamp_millis() * 1_000_000),
            "ClientIP": client_ip,
            "ClientSrcPort": 49152,
            "ClientASN": client_asn,
            "ClientASNDescription": "EXTERNAL-NET",
            "ClientCountry": "nl",
            "ClientRequestHost": vhost,
            "ClientRequestScheme": "https",
            "ClientRequestMethod": method,
            "ClientRequestURI": uri,
            "ClientRequestProtocol": "HTTP/1.1",
            "ClientRequestUserAgent": "python-requests/2.32.3",
            "ClientRequestBytes": 640,
            "EdgeResponseStatus": status,
            "EdgeResponseBytes": 2048,
            "EdgeResponseContentType": "application/json",
            "OriginIP": origin_ip,
            "OriginResponseTime": origin_duration_ms.saturating_mul(1_000_000),
            "EdgeServerIP": "104.18.24.11",
            "EdgeColoCode": "IAD",
            "Action": "allow",
            "BotScore": bot_score,
            "BotScoreSrc": "Heuristics",
            "JA3Hash": "attacker-ja3-0001",
            "RayID": ray_id,
            "ZoneName": "corp.example",
        });
        Event {
            message: serde_json::to_string(&payload).unwrap(),
            timestamp: ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "cloudflare".to_string(),
            display_label: format!("[cf:atk] {vhost} {method} {uri}"),
        }
    }

    /// Generate an enterprise-weight Cloudflare Logpush HTTP (94%) or Gateway DNS (6%)
    /// JSON event (~1.2–1.6 KB) for `--payload-profile enterprise`.
    ///
    /// Includes realistic HTTP `RequestHeaders`/`ResponseHeaders`, WAF rule & firewall
    /// match metadata, TLS protocol/cipher, BotScore, JA3/JA4/JA4Signals, and edge
    /// timing breakdowns accepted by `deploy/parsers-ocsf/cloudflare/parser.yaml`.
    pub fn generate_enterprise(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        oom_stress_rate: f64,
        rng: &mut impl Rng,
    ) -> Event {
        let r: f64 = rng.random();
        if r > 0.94 {
            return self.generate_enterprise_dns(ts, entity, rng);
        }
        let is_stress = r < oom_stress_rate.clamp(0.0, 0.85);
        let (asn, asn_desc, country, prefix16) = if is_stress {
            SCANNER_ASNS[rng.random_range(0..SCANNER_ASNS.len())]
        } else {
            HUMAN_ASNS[rng.random_range(0..HUMAN_ASNS.len())]
        };
        let client_ip = format!(
            "{prefix16}.{}.{}",
            rng.random_range(1u8..250),
            rng.random_range(1u8..254)
        );
        let colo = COLOS[rng.random_range(0..COLOS.len())];
        let rand_hex: u64 = rng.random();
        let ray_id = format!("{rand_hex:016x}-{colo}");
        let start_ns = ts
            .timestamp_nanos_opt()
            .unwrap_or_else(|| ts.timestamp_millis().saturating_mul(1_000_000));
        let origin_ms = rng.random_range(8u64..180);
        let end_ns = start_ns.saturating_add((origin_ms + 4) as i64 * 1_000_000);

        let (vhost, method, path, query, ct, ua, status, action, waf_action, waf_rule_id, waf_msg, bot_score) =
            if is_stress {
                let vh = VHOSTS[rng.random_range(0..6)];
                let blocked = rng.random_bool(0.65);
                (
                    vh,
                    "GET",
                    format!("/probe-{rand_hex:012x}/wp-login.php"),
                    format!("attempt={}", rng.random_range(1u32..5000)),
                    "text/html",
                    SCANNER_UAS[rng.random_range(0..SCANNER_UAS.len())],
                    if blocked { 403u16 } else { 404u16 },
                    if blocked { "block" } else { "allow" },
                    if blocked { "block" } else { "log" },
                    "100001a2b3c4d5e6f7890123456789ab",
                    "OWASP Inbound Anomaly Score Exceeded - Automated Vulnerability Scanner",
                    rng.random_range(1u8..=18),
                )
            } else {
                let vh = VHOSTS[rng.random_range(0..VHOSTS.len())];
                let (m, base_path, content_type) =
                    ADMITTED_ROUTE_KINDS[rng.random_range(0..ADMITTED_ROUTE_KINDS.len())];
                let qp = QUERY_PARAMS[rng.random_range(0..QUERY_PARAMS.len())];
                let qv = rng.random_range(1u32..50);
                let p = if base_path.ends_with('/') {
                    format!("{base_path}{}", rng.random_range(10_000u64..9_999_999))
                } else {
                    base_path.to_string()
                };
                let st: u16 = match rng.random_range(0u8..100) {
                    0..=89 => 200,
                    90..=94 => 304,
                    95..=97 => 404,
                    98 => 401,
                    _ => 502,
                };
                (
                    vh,
                    m,
                    p,
                    format!("{qp}={qv}&locale=en-US"),
                    content_type,
                    HUMAN_UAS[rng.random_range(0..HUMAN_UAS.len())],
                    st,
                    "allow",
                    "unknown",
                    "",
                    "",
                    rng.random_range(72u8..=99),
                )
            };

        let uri = format!("{path}?{query}");
        let req_bytes = rng.random_range(480u32..3_600);
        let resp_bytes = if status == 304 {
            0u32
        } else {
            rng.random_range(1_024u32..64_000)
        };
        let ja3 = HUMAN_JA3[rng.random_range(0..HUMAN_JA3.len())];
        let fw_actions = if is_stress && action == "block" {
            serde_json::json!(["block"])
        } else {
            serde_json::json!(["allow"])
        };
        let fw_rules = if !waf_rule_id.is_empty() {
            serde_json::json!([waf_rule_id])
        } else {
            serde_json::json!([])
        };

        let req_headers = serde_json::json!({
            "accept": "application/json, */*",
            "accept-encoding": "gzip, br",
            "x-forwarded-proto": "https"
        });
        let resp_headers = serde_json::json!({
            "cache-control": "private, no-cache",
            "x-content-type-options": "nosniff"
        });

        let mut payload = serde_json::json!({
            "EdgeStartTimestamp": start_ns,
            "EdgeEndTimestamp": end_ns,
            "ClientIP": client_ip,
            "ClientSrcPort": rng.random_range(10240u16..65000),
            "ClientASN": asn,
            "ClientASNDescription": asn_desc,
            "ClientCountry": country,
            "ClientDeviceType": if ua.contains("iPhone") { "mobile" } else { "desktop" },
            "ClientRequestHost": vhost,
            "ClientRequestScheme": "https",
            "ClientRequestMethod": method,
            "ClientRequestURI": uri,
            "ClientRequestPath": path,
            "ClientRequestProtocol": "HTTP/2",
            "ClientRequestUserAgent": ua,
            "ClientRequestBytes": req_bytes,
            "ClientSSLProtocol": "TLSv1.3",
            "ClientSSLCipher": "AEAD-AES128-GCM-SHA256",
            "EdgeResponseStatus": status,
            "EdgeResponseBytes": resp_bytes,
            "EdgeResponseContentType": ct,
            "EdgeTimeToFirstByteMs": origin_ms + 3,
            "OriginIP": entity.ip,
            "OriginResponseStatus": status,
            "OriginResponseTime": origin_ms.saturating_mul(1_000_000),
        });
        let extra = serde_json::json!({
            "EdgeColoCode": colo,
            "Action": action,
            "WAFAction": waf_action,
            "FirewallMatchesActions": fw_actions,
            "FirewallMatchesRuleIDs": fw_rules,
            "BotScore": bot_score,
            "BotScoreSrc": if is_stress { "Heuristics" } else { "Machine Learning" },
            "JA3Hash": ja3,
            "JA4": "t13d1516h2_8daaf6152771_e5627efa2ab1",
            "RequestHeaders": req_headers,
            "ResponseHeaders": resp_headers,
            "RayID": ray_id,
            "CacheCacheStatus": if status == 304 { "hit" } else { "dynamic" },
        });
        if let (Some(dst), Some(src)) = (payload.as_object_mut(), extra.as_object()) {
            for (k, v) in src {
                dst.insert(k.clone(), v.clone());
            }
        }
        if !waf_rule_id.is_empty() {
            payload["WAFRuleID"] = serde_json::json!(waf_rule_id);
            payload["WAFRuleMessage"] = serde_json::json!(waf_msg);
        }

        Event {
            message: serde_json::to_string(&payload).unwrap(),
            timestamp: ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "cloudflare".to_string(),
            display_label: format!("[cf:ent] {vhost} {method} {status}"),
        }
    }

    fn generate_enterprise_dns(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        rng: &mut impl Rng,
    ) -> Event {
        const DOMAINS: &[(&str, &str)] = &[
            ("api.corp.example", "104.18.24.11"),
            ("portal.corp.example", "104.18.24.12"),
            ("login.microsoftonline.com", "20.190.159.4"),
            ("api.github.com", "140.82.114.6"),
            ("s3.us-east-1.amazonaws.com", "52.217.136.40"),
            ("telemetry.datadoghq.com", "34.120.50.10"),
        ];
        let (qname, rdata) = DOMAINS[rng.random_range(0..DOMAINS.len())];
        let colo = COLOS[rng.random_range(0..COLOS.len())];
        let short_user = entity
            .user
            .split('\\')
            .next_back()
            .unwrap_or("jdoe")
            .to_ascii_lowercase();
        let payload = serde_json::json!({
            "Timestamp": ts.timestamp_nanos_opt().unwrap_or_else(|| ts.timestamp_millis() * 1_000_000),
            "SourceIP": entity.ip,
            "SrcPort": rng.random_range(49152u16..65000),
            "DstIP": "172.64.36.1",
            "DstPort": 443,
            "Protocol": "DoH",
            "TLSVersion": "TLSv1.3",
            "CipherSuite": "AEAD-AES128-GCM-SHA256",
            "QueryName": qname,
            "QueryType": 1,
            "QuerySize": rng.random_range(42u16..96),
            "ResponseCode": 0,
            "ResponseSize": rng.random_range(64u16..180),
            "Authoritative": false,
            "RData": [{"data": rdata, "type": 1}],
            "ColoCode": colo,
            "EDNSSubnet": "73.162.10.0/24",
            "ResolverDecision": "allowed",
            "PolicyID": "pol-zt-dns-001a2b3c4d5e",
            "PolicyName": "Corp-ZeroTrust-DNS-Default",
            "CategoryNames": ["Business", "Information Technology"],
            "LocationID": "loc-hq-bos-01",
            "LocationName": "HQ-Boston-Office",
            "DeviceID": format!("warp-{:012x}", stable_hash(&entity.hostname) as u64),
            "DeviceName": entity.hostname,
            "DeviceOS": "Windows 11",
            "UserID": format!("uid-{:012x}", stable_hash(&short_user) as u64),
            "Email": format!("{short_user}@corp.example"),
            "RayID": format!("{:016x}-{colo}", rng.random::<u64>()),
        });
        Event {
            message: serde_json::to_string(&payload).unwrap(),
            timestamp: ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "cloudflare".to_string(),
            display_label: format!("[cf:ent:dns] {qname}"),
        }
    }
}

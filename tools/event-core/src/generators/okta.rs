//! Okta System Log JSON generator (`source_type = "okta"`).
//!
//! Emits exact Okta `/api/v1/logs` JSON accepted by
//! `deploy/parsers-ocsf/okta/parser.yaml` (`match_values: ["okta"]`).
//!
//! Each fleet `Entity` deterministically maps to a stable home ASN, country,
//! browser/OS, habitual SaaS app set, and habitual MFA method so Continuous
//! Baselines converge cleanly over multi-day soaks. Under `oom_stress_rate`,
//! blasts unbounded random attacker-controlled failed-login usernames to
//! stress-test `AUTH_FAILED_OVERFLOW_SUBJECT` and `max_spray_buckets`.

use chrono::{DateTime, Utc};
use rand::Rng;

use crate::entity::Entity;
use crate::event::Event;
use crate::generators::stable_hash;

const HOME_NETWORKS: &[(u32, &str, &str, &str)] = &[
    (7922, "US", "73.162.10", "Comcast Cable"),
    (7018, "US", "107.142.20", "AT&T Services"),
    (209, "US", "67.42.30", "CenturyLink"),
    (577, "CA", "70.52.40", "Bell Canada"),
    (5089, "GB", "82.14.50", "Virgin Media"),
    (3320, "DE", "84.132.60", "Deutsche Telekom"),
    (12322, "FR", "88.164.70", "Free SAS"),
    (17676, "JP", "126.15.80", "SoftBank"),
];

const HABITUAL_APPS: &[(&str, &str)] = &[
    ("0oa1m365corp", "Microsoft Office 365"),
    ("0oa2slackcorp", "Slack"),
    ("0oa3githubcorp", "GitHub Enterprise"),
    ("0oa4jiracorp", "Atlassian Jira"),
    ("0oa5awssso", "AWS IAM Identity Center"),
    ("0oa6sfdccorp", "Salesforce"),
    ("0oa7snowcorp", "ServiceNow"),
    ("0oa8splunkcorp", "Splunk"),
];

/// Featured corporate SSO accounts that establish a strong 15-day SAML/OIDC + MFA
/// baseline into ServiceNow, Splunk, and Corp-Admin-Portal from established corporate
/// egress ASN 7922 (`73.162.10.50`).
const FEATURED_SSO_PROFILES: &[(&str, &str, &str, &str)] = &[
    ("svc_snow_sync@corp.example", "0oa7snowcorp", "ServiceNow", "SAML"),
    ("svc_splunk_admin@corp.example", "0oa8splunkcorp", "Splunk", "OIDC"),
    ("jroberts@corp.example", "0oa9admincorp", "Corp-Admin-Portal", "SAML"),
    ("jroberts@corp.example", "0oa7snowcorp", "ServiceNow", "SAML"),
];

const HOME_MFA_METHODS: &[&str] = &["SIGNED_NONCE", "WEBAUTHN", "PUSH"];

const USER_AGENTS: &[(&str, &str, &str)] = &[
    (
        "CHROME",
        "Mac OS X",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
    ),
    (
        "CHROME",
        "Windows 11",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
    ),
    (
        "SAFARI",
        "Mac OS X",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 Version/18.0 Safari/605.1.15",
    ),
    (
        "FIREFOX",
        "Ubuntu",
        "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0",
    ),
];

pub struct OktaGenerator;

impl OktaGenerator {
    pub fn new() -> Self {
        Self
    }

    pub fn generate(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        oom_stress_rate: f64,
        rng: &mut impl Rng,
    ) -> Event {
        // Adversarial failed-login random-username storm (tests Fable anti-explosion guard!)
        if rng.random::<f64>() < oom_stress_rate.clamp(0.0, 0.85) {
            return self.generate_spray_storm_failure(ts, rng);
        }

        // Featured ServiceNow / Splunk / Corp-Admin-Portal SSO + MFA baseline accounts
        if rng.random_bool(0.25) {
            let (email, app_id, app_name, sso_proto) =
                FEATURED_SSO_PROFILES[rng.random_range(0..FEATURED_SSO_PROFILES.len())];
            let h = stable_hash(email);
            let (event_type, cred_type) = if rng.random_bool(0.65) {
                ("user.authentication.sso", sso_proto)
            } else {
                ("user.authentication.auth_via_mfa", "WEBAUTHN")
            };
            return self.build_okta_event(
                ts,
                event_type,
                "SUCCESS",
                email,
                &format!("00u{:012x}", h as u64),
                "73.162.10.50",
                7922,
                "Comcast Cable",
                "US",
                "CHROME",
                "Windows 11",
                USER_AGENTS[1].2,
                cred_type,
                app_id,
                app_name,
                rng,
            );
        }

        let user_base = entity
            .user
            .split('\\')
            .next_back()
            .unwrap_or(&entity.user)
            .to_ascii_lowercase();
        let email = format!("{user_base}@corp.example");
        let h = stable_hash(&email);

        let (asn, country, ip_prefix, isp) = HOME_NETWORKS[h % HOME_NETWORKS.len()];
        let (browser, os, raw_ua) = USER_AGENTS[(h / 7) % USER_AGENTS.len()];
        let mfa_cred = HOME_MFA_METHODS[(h / 13) % HOME_MFA_METHODS.len()];
        // Each user stably uses 3 habitual SaaS apps
        let app_offset = (h % 3) + rng.random_range(0..3);
        let (app_id, app_name) = HABITUAL_APPS[app_offset % HABITUAL_APPS.len()];

        let client_ip = format!("{ip_prefix}.{}", (h % 200) + 10);
        let is_sso = rng.random_bool(0.75);
        let event_type = if is_sso {
            "user.session.start"
        } else {
            "user.authentication.auth_via_mfa"
        };
        // Small benign 1% fat-finger password typo rate
        let failed = rng.random_bool(0.01);
        let outcome = if failed { "FAILURE" } else { "SUCCESS" };

        self.build_okta_event(
            ts,
            event_type,
            outcome,
            &email,
            &format!("00u{:012x}", h as u64),
            &client_ip,
            asn,
            isp,
            country,
            browser,
            os,
            raw_ua,
            mfa_cred,
            app_id,
            app_name,
            rng,
        )
    }

    /// Blasts random attacker-invented nonexistent usernames (`spray_<hex>@invalid.example`)
    /// from rotating botnet IPs to verify `AUTH_FAILED_OVERFLOW_SUBJECT` never lets failed
    /// logins create unbounded subject profiles or OOM the Behavior Ledger!
    fn generate_spray_storm_failure(&self, ts: DateTime<Utc>, rng: &mut impl Rng) -> Event {
        let rand_u: u64 = rng.random();
        let bogus_user = format!("spray_{rand_u:012x}@invalid.example");
        let bot_ip = format!(
            "185.220.{}.{}",
            rng.random_range(100u8..105),
            rng.random_range(1u8..254)
        );
        self.build_okta_event(
            ts,
            "user.session.start",
            "FAILURE",
            &bogus_user,
            "unknown",
            &bot_ip,
            205100,
            "TOR-EXIT",
            "NL",
            "UNKNOWN",
            "Linux",
            "python-requests/2.32.3",
            "PASSWORD",
            "0oa1m365corp",
            "Microsoft Office 365",
            rng,
        )
    }

    /// Explicit Okta event for scripted attack needles (MFA fatigue + new-ASN/country/MFA switch).
    #[allow(clippy::too_many_arguments)]
    pub fn generate_scripted_auth(
        &self,
        ts: DateTime<Utc>,
        email: &str,
        event_type: &str,
        outcome: &str,
        client_ip: &str,
        asn: u32,
        country: &str,
        mfa_cred: &str,
        app_name: &str,
        rng: &mut impl Rng,
    ) -> Event {
        let h = stable_hash(email);
        let app_id = match app_name {
            "ServiceNow" => "0oa7snowcorp",
            "Splunk" => "0oa8splunkcorp",
            "Corp-Admin-Portal" => "0oa9admincorp",
            "AWS IAM Identity Center" => "0oa5awssso",
            _ => "0oa1m365corp",
        };
        self.build_okta_event(
            ts,
            event_type,
            outcome,
            email,
            &format!("00u{:012x}", h as u64),
            client_ip,
            asn,
            "EXTERNAL-HOSTING",
            country,
            "CHROME",
            "Linux",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0",
            mfa_cred,
            app_id,
            app_name,
            rng,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_okta_event(
        &self,
        ts: DateTime<Utc>,
        event_type: &str,
        outcome: &str,
        email: &str,
        actor_id: &str,
        client_ip: &str,
        asn: u32,
        isp: &str,
        country: &str,
        browser: &str,
        os: &str,
        raw_ua: &str,
        cred_type: &str,
        app_id: &str,
        app_name: &str,
        rng: &mut impl Rng,
    ) -> Event {
        let uuid_str = format!(
            "{:08x}-{:04x}-4{:03x}-a{:03x}-{:012x}",
            rng.random::<u32>(),
            rng.random::<u16>(),
            rng.random::<u16>() & 0x0fff,
            rng.random::<u16>() & 0x0fff,
            rng.random::<u64>() & 0x0000_ffff_ffff_ffff
        );
        let payload = serde_json::json!({
            "uuid": uuid_str,
            "published": ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            "eventType": event_type,
            "version": "0",
            "severity": if outcome == "FAILURE" { "WARN" } else { "INFO" },
            "displayMessage": if outcome == "FAILURE" { "User login to Okta failed" } else { "User login to Okta" },
            "actor": {
                "id": actor_id,
                "type": "User",
                "alternateId": email,
                "displayName": email,
            },
            "client": {
                "ipAddress": client_ip,
                "userAgent": {
                    "rawUserAgent": raw_ua,
                    "os": os,
                    "browser": browser,
                },
                "geographicalContext": {
                    "country": country,
                    "city": "Metro",
                },
                "device": "Computer",
            },
            "securityContext": {
                "asNumber": asn,
                "asOrg": isp,
                "isp": isp,
                "isProxy": false,
            },
            "authenticationContext": {
                "credentialType": cred_type,
                "externalSessionId": format!("idx{:016x}", rng.random::<u64>()),
            },
            "outcome": {
                "result": outcome,
                "reason": if outcome == "FAILURE" { "VERIFICATION_ERROR" } else { "" },
            },
            "target": [
                {
                    "id": app_id,
                    "type": "AppInstance",
                    "alternateId": app_name,
                    "displayName": app_name,
                }
            ]
        });

        Event {
            message: serde_json::to_string(&payload).unwrap(),
            timestamp: ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "okta".to_string(),
            display_label: format!("[okta] {email} {event_type} {outcome}"),
        }
    }
}

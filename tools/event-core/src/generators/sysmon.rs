//! Sysmon event generator using real process chains and file hashes
//!
//! Produces Windows Event JSON matching the format the Vector Sysmon parser expects.
//! The `message` field contains a JSON object with `event_id`, `event_data`, `host`,
//! `channel`, `provider_name`, etc. — matching what the Windows Event Log agent produces.

use chrono::{DateTime, Utc};
use rand::Rng;
use sha2::{Digest, Sha256};

use crate::entity::{Entity, Process};
use crate::event::Event;
use crate::generators::{deterministic_hex_digest, format_uuid_v4, stable_hash};
use crate::profiles::{self, ProcessChain, ProfileData};

pub struct SysmonGenerator;

impl SysmonGenerator {
    pub fn new() -> Self {
        Self
    }

    /// Generate a Sysmon event weighted by the real event type distribution
    pub fn generate(&self, timestamp: DateTime<Utc>, entity: &Entity, rng: &mut impl Rng) -> Event {
        let profiles = profiles::profiles();
        let event_type = profiles.sample_sysmon_event(rng);

        match event_type.signature_id.as_str() {
            "1" => self.process_create(timestamp, entity, profiles, rng),
            "3" => self.network_connect(timestamp, entity, profiles, rng),
            "5" => self.process_terminate(timestamp, entity, rng),
            "7" => self.image_load(timestamp, entity, profiles, rng),
            "10" => self.process_access(timestamp, entity, profiles, rng),
            "11" => self.file_create(timestamp, entity, profiles, rng),
            "12" | "13" => {
                self.registry_event(timestamp, entity, profiles, rng, &event_type.signature_id)
            }
            "22" => self.dns_query(timestamp, entity, rng),
            "23" => self.file_delete(timestamp, entity, profiles, rng),
            _ => self.image_load(timestamp, entity, profiles, rng), // fallback to most common
        }
    }

    /// Event ID 1: Process Create — uses real process chains
    fn process_create(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        profiles: &ProfileData,
        rng: &mut impl Rng,
    ) -> Event {
        let chain = profiles.sample_process_chain(rng);
        let (child, parent) = self.spawn_from_chain(entity, chain);

        let event_data = serde_json::json!({
            "RuleName": "ProcessCreate",
            "UtcTime": ts.format("%Y-%m-%d %H:%M:%S.%3f").to_string(),
            "ProcessGuid": format!("{{{}}}", child.guid),
            "ProcessId": child.pid.to_string(),
            "Image": child.path,
            "FileVersion": "-",
            "Description": "-",
            "Product": "-",
            "Company": "-",
            "OriginalFileName": child.name,
            "CommandLine": child.cmdline,
            "CurrentDirectory": r"C:\Windows\system32\",
            "User": format!("{}\\{}", entity.domain.to_uppercase(), entity.user.split('\\').last().unwrap_or(&entity.user)),
            "LogonGuid": format!("{{{}}}", crate::rng::uuid()),
            "LogonId": format!("0x{:X}", rng.random_range(0x10000u32..0xFFFFF)),
            "TerminalSessionId": "1",
            "IntegrityLevel": "Medium",
            "Hashes": format!("SHA256={}", chain.process_hash),
            "ParentProcessGuid": format!("{{{}}}", parent.guid),
            "ParentProcessId": parent.pid.to_string(),
            "ParentImage": parent.path,
            "ParentCommandLine": parent.cmdline,
            "ParentUser": format!("{}\\{}", entity.domain.to_uppercase(), entity.user.split('\\').last().unwrap_or(&entity.user)),
        });

        self.build_event(ts, entity, 1, "Process Create", event_data, &child.name)
    }

    /// Event ID 1: Process Create — from explicit (child, parent) pair.
    ///
    /// NAN-1058: counterpart to `process_create` that does NOT sample a random
    /// chain. Used by the injector's scripted attack scenarios, where each step
    /// constructs a specific (process_name, path, command_line) via
    /// `Entity::spawn_process` and needs the resulting wire event to actually
    /// carry those values so detection rules can match. Prior to this helper,
    /// every scripted step called `generate(ts, entity, rng)` and the spawned
    /// (child, parent) tuple was thrown away — events sailed past the wire with
    /// completely unrelated profile-sampled command lines.
    ///
    /// `process_hash` lets a caller pass a real published binary hash for a
    /// scripted LOLBin (comsvcs.dll, certutil.exe, etc.) so prevalence /
    /// signature-based hunts can hit. When `None`, a deterministic SHA-256 is
    /// derived from `path|name` — same binary across runs hashes consistently,
    /// which the prevalence pipeline needs to age into the dictionary.
    pub fn process_create_from(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        child: &Process,
        parent: &Process,
        process_hash: Option<&str>,
    ) -> Event {
        let hash = process_hash
            .map(str::to_string)
            .unwrap_or_else(|| deterministic_process_hash(&child.path, &child.name));
        self.process_create_from_hash(ts, entity, child, parent, Some(&hash))
    }

    /// Event ID 1 for a scripted process whose executable should look exactly
    /// like normal log-blaster traffic. The most common matching profile hash is
    /// reused. If the normal profile has no observation for this executable, the
    /// hash is omitted instead of inventing a novel value that would make a
    /// legitimate wrapper appear compromised through low prevalence.
    pub fn process_create_from_profile(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        child: &Process,
        parent: &Process,
    ) -> Event {
        let hash = profiles::profiles().process_hash_for(&child.path, &child.name);
        self.process_create_from_hash(ts, entity, child, parent, hash)
    }

    fn process_create_from_hash(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        child: &Process,
        parent: &Process,
        process_hash: Option<&str>,
    ) -> Event {
        let mut rng = crate::rng::rng();
        let event_data = serde_json::json!({
            "RuleName": "ProcessCreate",
            "UtcTime": ts.format("%Y-%m-%d %H:%M:%S.%3f").to_string(),
            "ProcessGuid": format!("{{{}}}", child.guid),
            "ProcessId": child.pid.to_string(),
            "Image": child.path,
            "FileVersion": "-",
            "Description": "-",
            "Product": "-",
            "Company": "-",
            "OriginalFileName": child.name,
            "CommandLine": child.cmdline,
            "CurrentDirectory": r"C:\Windows\system32\",
            "User": format!("{}\\{}", entity.domain.to_uppercase(), entity.user.split('\\').last().unwrap_or(&entity.user)),
            "LogonGuid": format!("{{{}}}", crate::rng::uuid()),
            "LogonId": format!("0x{:X}", rng.random_range(0x10000u32..0xFFFFF)),
            "TerminalSessionId": "1",
            "IntegrityLevel": "Medium",
            "Hashes": process_hash.map(|hash| format!("SHA256={hash}")).unwrap_or_default(),
            "ParentProcessGuid": format!("{{{}}}", parent.guid),
            "ParentProcessId": parent.pid.to_string(),
            "ParentImage": parent.path,
            "ParentCommandLine": parent.cmdline,
            "ParentUser": format!("{}\\{}", entity.domain.to_uppercase(), entity.user.split('\\').last().unwrap_or(&entity.user)),
        });

        self.build_event(ts, entity, 1, "Process Create", event_data, &child.name)
    }

    /// Event ID 11: an explicit file written by a known process.
    pub fn file_create_from(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        actor: &Process,
        target_filename: &str,
        file_hash: Option<&str>,
    ) -> Event {
        let event_data = serde_json::json!({
            "RuleName": "-",
            "UtcTime": ts.format("%Y-%m-%d %H:%M:%S.%3f").to_string(),
            "ProcessGuid": format!("{{{}}}", actor.guid),
            "ProcessId": actor.pid.to_string(),
            "Image": actor.path,
            "TargetFilename": target_filename,
            "CreationUtcTime": ts.format("%Y-%m-%d %H:%M:%S.%3f").to_string(),
            "Hashes": file_hash.map(|hash| format!("SHA256={hash}")).unwrap_or_default(),
            "User": entity.user,
        });

        self.build_event(ts, entity, 11, "File created", event_data, target_filename)
    }

    /// Event ID 22: an explicit DNS query from a campaign process.
    pub fn dns_query_from(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        actor: &Process,
        query_name: &str,
        result_ip: &str,
    ) -> Event {
        let event_data = serde_json::json!({
            "RuleName": "-",
            "UtcTime": ts.format("%Y-%m-%d %H:%M:%S.%3f").to_string(),
            "ProcessGuid": format!("{{{}}}", actor.guid),
            "ProcessId": actor.pid.to_string(),
            "QueryName": query_name,
            "QueryStatus": "0",
            "QueryResults": format!("type:  1 {result_ip}"),
            "Image": actor.path,
            "User": entity.user,
        });

        self.build_event(ts, entity, 22, "Dns query", event_data, query_name)
    }

    /// Event ID 3: an explicit outbound connection from a campaign process.
    pub fn network_connect_from(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        actor: &Process,
        destination_hostname: &str,
        destination_ip: &str,
        destination_port: u16,
    ) -> Event {
        let mut rng = crate::rng::rng();
        let event_data = serde_json::json!({
            "RuleName": "NetworkConnect",
            "UtcTime": ts.format("%Y-%m-%d %H:%M:%S.%3f").to_string(),
            "ProcessGuid": format!("{{{}}}", actor.guid),
            "ProcessId": actor.pid.to_string(),
            "Image": actor.path,
            "User": entity.user,
            "Protocol": "tcp",
            "Initiated": "true",
            "SourceIsIpv6": "false",
            "SourceIp": entity.ip,
            "SourceHostname": entity.fqdn(),
            "SourcePort": rng.random_range(49152u16..65535).to_string(),
            "SourcePortName": "-",
            "DestinationIsIpv6": "false",
            "DestinationIp": destination_ip,
            "DestinationHostname": destination_hostname,
            "DestinationPort": destination_port.to_string(),
            "DestinationPortName": if destination_port == 443 { "https" } else { "-" },
        });

        self.build_event(
            ts,
            entity,
            3,
            "Network connection detected",
            event_data,
            &format!(
                "{}→{}:{}",
                actor.name, destination_hostname, destination_port
            ),
        )
    }

    /// Event ID 3: Network Connection
    fn network_connect(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        profiles: &ProfileData,
        rng: &mut impl Rng,
    ) -> Event {
        let chain = profiles.sample_process_chain(rng);
        let dest_ip = format!(
            "{}.{}.{}.{}",
            rng.random_range(1u8..255),
            rng.random_range(0u8..255),
            rng.random_range(0u8..255),
            rng.random_range(1u8..255)
        );
        let dest_port = [80, 443, 8080, 8443, 53, 445, 3389, 5985][rng.random_range(0..8)];
        let src_port = rng.random_range(49152u16..65535);

        let event_data = serde_json::json!({
            "RuleName": "NetworkConnect",
            "UtcTime": ts.format("%Y-%m-%d %H:%M:%S.%3f").to_string(),
            "ProcessGuid": format!("{{{}}}", crate::rng::uuid()),
            "ProcessId": rng.random_range(1000u32..30000).to_string(),
            "Image": chain.process_path,
            "User": format!("{}\\{}", entity.domain.to_uppercase(), entity.user.split('\\').last().unwrap_or(&entity.user)),
            "Protocol": "tcp",
            "Initiated": "true",
            "SourceIsIpv6": "false",
            "SourceIp": entity.ip,
            "SourceHostname": entity.fqdn(),
            "SourcePort": src_port.to_string(),
            "SourcePortName": "-",
            "DestinationIsIpv6": "false",
            "DestinationIp": dest_ip,
            "DestinationHostname": "-",
            "DestinationPort": dest_port.to_string(),
            "DestinationPortName": if dest_port == 443 { "https" } else if dest_port == 80 { "http" } else { "-" },
        });

        self.build_event(
            ts,
            entity,
            3,
            "Network connection detected",
            event_data,
            &format!("{}→{}:{}", chain.process_name, dest_ip, dest_port),
        )
    }

    /// Event ID 5: Process Terminate
    fn process_terminate(&self, ts: DateTime<Utc>, entity: &Entity, rng: &mut impl Rng) -> Event {
        let chain = profiles::profiles().sample_process_chain(rng);

        let event_data = serde_json::json!({
            "RuleName": "-",
            "UtcTime": ts.format("%Y-%m-%d %H:%M:%S.%3f").to_string(),
            "ProcessGuid": format!("{{{}}}", crate::rng::uuid()),
            "ProcessId": rng.random_range(1000u32..30000).to_string(),
            "Image": chain.process_path,
            "User": format!("{}\\{}", entity.domain.to_uppercase(), entity.user.split('\\').last().unwrap_or(&entity.user)),
        });

        self.build_event(
            ts,
            entity,
            5,
            "Process terminated",
            event_data,
            &chain.process_name,
        )
    }

    /// Event ID 7: Image Loaded — most common event (~70%)
    fn image_load(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        profiles: &ProfileData,
        rng: &mut impl Rng,
    ) -> Event {
        let chain = profiles.sample_process_chain(rng);
        // Use file hash data for the loaded image
        let file = profiles.sample_file_hash(rng);

        let event_data = serde_json::json!({
            "RuleName": "ImageLoad",
            "UtcTime": ts.format("%Y-%m-%d %H:%M:%S.%3f").to_string(),
            "ProcessGuid": format!("{{{}}}", crate::rng::uuid()),
            "ProcessId": rng.random_range(1000u32..30000).to_string(),
            "Image": chain.process_path,
            "ImageLoaded": if file.file_path.is_empty() { r"C:\Windows\System32\kernel32.dll".to_string() } else { file.file_path.clone() },
            "FileVersion": "10.0.22621.1 (WinBuild.160101.0800)",
            "Description": "-",
            "Product": "Microsoft Windows Operating System",
            "Company": "Microsoft Corporation",
            "OriginalFileName": if file.file_name.is_empty() { "kernel32.dll".to_string() } else { file.file_name.clone() },
            "Hashes": format!("SHA256={}", if file.file_hash.is_empty() { &chain.process_hash } else { &file.file_hash }),
            "Signed": "true",
            "Signature": "Microsoft Windows",
            "SignatureStatus": "Valid",
            "User": format!("{}\\{}", entity.domain.to_uppercase(), entity.user.split('\\').last().unwrap_or(&entity.user)),
        });

        self.build_event(
            ts,
            entity,
            7,
            "Image loaded (rule: ImageLoad)",
            event_data,
            &chain.process_name,
        )
    }

    /// Event ID 10: Process Access
    fn process_access(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        profiles: &ProfileData,
        rng: &mut impl Rng,
    ) -> Event {
        let source = profiles.sample_process_chain(rng);
        let target = profiles.sample_process_chain(rng);

        let event_data = serde_json::json!({
            "RuleName": "ProcessAccess",
            "UtcTime": ts.format("%Y-%m-%d %H:%M:%S.%3f").to_string(),
            "SourceProcessGUID": format!("{{{}}}", crate::rng::uuid()),
            "SourceProcessId": rng.random_range(1000u32..30000).to_string(),
            "SourceThreadId": rng.random_range(1000u32..10000).to_string(),
            "SourceImage": source.process_path,
            "TargetProcessGUID": format!("{{{}}}", crate::rng::uuid()),
            "TargetProcessId": rng.random_range(1000u32..30000).to_string(),
            "TargetImage": target.process_path,
            "GrantedAccess": "0x1000",
            "CallTrace": "C:\\Windows\\SYSTEM32\\ntdll.dll+9d4c4",
            "SourceUser": format!("{}\\{}", entity.domain.to_uppercase(), entity.user.split('\\').last().unwrap_or(&entity.user)),
            "TargetUser": r"NT AUTHORITY\SYSTEM",
        });

        self.build_event(
            ts,
            entity,
            10,
            "Process accessed",
            event_data,
            &format!("{}→{}", source.process_name, target.process_name),
        )
    }

    /// Event ID 11: File Create
    fn file_create(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        profiles: &ProfileData,
        rng: &mut impl Rng,
    ) -> Event {
        let chain = profiles.sample_process_chain(rng);

        let event_data = serde_json::json!({
            "RuleName": "-",
            "UtcTime": ts.format("%Y-%m-%d %H:%M:%S.%3f").to_string(),
            "ProcessGuid": format!("{{{}}}", crate::rng::uuid()),
            "ProcessId": rng.random_range(1000u32..30000).to_string(),
            "Image": chain.process_path,
            "TargetFilename": format!(r"C:\Users\{}\AppData\Local\Temp\tmp{:08x}.tmp", entity.user.split('\\').last().unwrap_or("user"), rng.random::<u32>()),
            "CreationUtcTime": ts.format("%Y-%m-%d %H:%M:%S.%3f").to_string(),
            "User": format!("{}\\{}", entity.domain.to_uppercase(), entity.user.split('\\').last().unwrap_or(&entity.user)),
        });

        self.build_event(
            ts,
            entity,
            11,
            "File created",
            event_data,
            &chain.process_name,
        )
    }

    /// Event ID 12/13: Registry Event
    fn registry_event(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        profiles: &ProfileData,
        rng: &mut impl Rng,
        event_id: &str,
    ) -> Event {
        let chain = profiles.sample_process_chain(rng);
        let hives = [
            "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion",
            "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            "HKLM\\SYSTEM\\CurrentControlSet\\Services",
        ];
        let hive = hives[rng.random_range(0..hives.len())];

        let mut event_data = serde_json::json!({
            "RuleName": if event_id == "12" { "RegistryEvent (Object create and delete)" } else { "RegistryEvent (Value Set)" },
            "EventType": if event_id == "12" { "CreateKey" } else { "SetValue" },
            "UtcTime": ts.format("%Y-%m-%d %H:%M:%S.%3f").to_string(),
            "ProcessGuid": format!("{{{}}}", crate::rng::uuid()),
            "ProcessId": rng.random_range(1000u32..30000).to_string(),
            "Image": chain.process_path,
            "TargetObject": format!("{}\\{}", hive, chain.process_name.replace(".exe", "")),
            "User": format!("{}\\{}", entity.domain.to_uppercase(), entity.user.split('\\').last().unwrap_or(&entity.user)),
        });

        if event_id == "13" {
            event_data["Details"] = serde_json::json!("DWORD (0x00000001)");
        }

        let eid: u16 = event_id.parse().unwrap_or(12);
        self.build_event(
            ts,
            entity,
            eid,
            if eid == 12 {
                "Registry object added or deleted"
            } else {
                "Registry value set"
            },
            event_data,
            &chain.process_name,
        )
    }

    /// Event ID 22: DNS Query
    fn dns_query(&self, ts: DateTime<Utc>, entity: &Entity, rng: &mut impl Rng) -> Event {
        let domains = [
            "google.com",
            "microsoft.com",
            "github.com",
            "amazonaws.com",
            "cloudflare.com",
            "office365.com",
            "windows.net",
            "akamaized.net",
            "login.microsoftonline.com",
            "cdn.jsdelivr.net",
        ];
        let domain = domains[rng.random_range(0..domains.len())];

        let event_data = serde_json::json!({
            "RuleName": "-",
            "UtcTime": ts.format("%Y-%m-%d %H:%M:%S.%3f").to_string(),
            "ProcessGuid": format!("{{{}}}", crate::rng::uuid()),
            "ProcessId": rng.random_range(1000u32..30000).to_string(),
            "QueryName": domain,
            "QueryStatus": "0",
            "QueryResults": format!("type:  5 {};type:  1 {}.{}.{}.{}", domain, rng.random_range(1u8..255), rng.random_range(0u8..255), rng.random_range(0u8..255), rng.random_range(1u8..255)),
            "Image": r"C:\Windows\System32\svchost.exe",
            "User": r"NT AUTHORITY\NETWORK SERVICE",
        });

        self.build_event(ts, entity, 22, "Dns query", event_data, domain)
    }

    /// Event ID 23: File Delete
    fn file_delete(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        profiles: &ProfileData,
        rng: &mut impl Rng,
    ) -> Event {
        let file = profiles.sample_file_hash(rng);
        let chain = profiles.sample_process_chain(rng);

        let event_data = serde_json::json!({
            "RuleName": "-",
            "UtcTime": ts.format("%Y-%m-%d %H:%M:%S.%3f").to_string(),
            "ProcessGuid": format!("{{{}}}", crate::rng::uuid()),
            "ProcessId": rng.random_range(1000u32..30000).to_string(),
            "Image": chain.process_path,
            "TargetFilename": if file.file_path.is_empty() { format!(r"C:\Users\{}\AppData\Local\Temp\tmp{:08x}.tmp", entity.user.split('\\').last().unwrap_or("user"), rng.random::<u32>()) } else { file.file_path.clone() },
            "Hashes": if file.file_hash.is_empty() { format!("SHA256={}", chain.process_hash) } else { format!("SHA256={}", file.file_hash) },
            "IsExecutable": "false",
            "User": format!("{}\\{}", entity.domain.to_uppercase(), entity.user.split('\\').last().unwrap_or(&entity.user)),
        });

        self.build_event(
            ts,
            entity,
            23,
            "File Delete",
            event_data,
            &chain.process_name,
        )
    }

    /// Spawn a process using a real chain, adapting entity fields
    fn spawn_from_chain(
        &self,
        entity: &Entity,
        chain: &ProcessChain,
    ) -> (crate::entity::Process, crate::entity::Process) {
        let cmdline = if chain.command_line.is_empty() {
            format!("\"{}\"", chain.process_path)
        } else {
            chain.command_line.clone()
        };

        entity.spawn_process(&chain.process_name, &chain.process_path, &cmdline, None)
    }

    /// Build the final Event with the Windows Event JSON envelope
    fn build_event(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        event_id: u16,
        task_name: &str,
        event_data: serde_json::Value,
        label: &str,
    ) -> Event {
        let mut rng = crate::rng::rng();
        let message = serde_json::json!({
            "channel": "Microsoft-Windows-Sysmon/Operational",
            "computer": entity.fqdn(),
            "event_data": event_data,
            "event_id": event_id,
            "host": entity.fqdn(),
            "keywords": "0x8000000000000000",
            "level": "Information",
            "level_value": 4,
            "process_id": rng.random_range(1000u32..10000),
            "provider_guid": "{5770385f-c22a-43e0-bf4c-06f5698ffbd9}",
            "provider_name": "Microsoft-Windows-Sysmon",
            "record_id": rng.random_range(100000u32..999999),
            "task": event_id,
            "task_name": task_name,
            "thread_id": rng.random_range(1000u32..10000),
            "timestamp": ts.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string(),
            "user_id": "S-1-5-18",
            "user_name": r"NT AUTHORITY\SYSTEM",
            "version": 3,
        });

        Event {
            message: serde_json::to_string(&message).unwrap(),
            timestamp: ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "windows_sysmon".to_string(),
            display_label: format!("[sysmon:{}] {} {}", event_id, entity.hostname, label),
        }
    }

    /// Generate an enterprise-weight Windows Sysmon JSON event (~1.4–2.2 KB)
    /// for `--payload-profile enterprise`.
    ///
    /// Emits rich GPO/PowerShell/Java/dotnet command lines, multi-algorithm PE
    /// hashes (`MD5=...,SHA1=...,SHA256=...,IMPHASH=...`), authentic PE version
    /// metadata (`OriginalFileName`, `Company`, `Product`, `Description`,
    /// `FileVersion`), `LogonGuid`/`IntegrityLevel`, and full Windows Event Log
    /// envelope fields accepted by `deploy/parsers-ocsf/windows_sysmon/parser.yaml`.
    pub fn generate_enterprise(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        oom_stress_rate: f64,
        rng: &mut impl Rng,
    ) -> Event {
        let eff_ts = if oom_stress_rate > 0.0
            && rng.random::<f64>() < oom_stress_rate.clamp(0.0, 0.85) * 0.1
        {
            ts - chrono::Duration::hours(48)
        } else {
            ts
        };
        let r: f64 = rng.random();
        if r < 0.45 {
            self.enterprise_process_create(eff_ts, entity, rng)
        } else if r < 0.65 {
            self.enterprise_image_load(eff_ts, entity, rng)
        } else if r < 0.80 {
            self.enterprise_network_connect(eff_ts, entity, rng)
        } else if r < 0.90 {
            self.enterprise_dns_query(eff_ts, entity, rng)
        } else if r < 0.95 {
            self.enterprise_file_create(eff_ts, entity, rng)
        } else {
            self.enterprise_registry_value(eff_ts, entity, rng)
        }
    }

    fn format_guid(rng: &mut impl Rng) -> String {
        format!("{{{}}}", format_uuid_v4(rng))
    }

    fn multi_hash_string(image_path: &str) -> String {
        let md5 = deterministic_hex_digest(&format!("md5|{image_path}"), 32).to_uppercase();
        let sha1 = deterministic_hex_digest(&format!("sha1|{image_path}"), 40).to_uppercase();
        let sha256 = deterministic_hex_digest(&format!("sha256|{image_path}"), 64).to_uppercase();
        let imphash = deterministic_hex_digest(&format!("imphash|{image_path}"), 32).to_uppercase();
        format!("MD5={md5},SHA1={sha1},SHA256={sha256},IMPHASH={imphash}")
    }

    #[allow(clippy::too_many_arguments)]
    fn build_enterprise_event(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        event_id: u16,
        task_name: &str,
        rendered_message: String,
        event_data: serde_json::Value,
        label: &str,
        rng: &mut impl Rng,
    ) -> Event {
        let fqdn = entity.fqdn();
        let message = serde_json::json!({
            "channel": "Microsoft-Windows-Sysmon/Operational",
            "computer": fqdn,
            "event_data": event_data,
            "event_id": event_id,
            "host": fqdn,
            "keywords": "0x8000000000000000",
            "level": "Information",
            "level_value": 4,
            "message": rendered_message,
            "opcode": "Info",
            "process_id": rng.random_range(1200u32..16000),
            "provider_guid": "{5770385f-c22a-43e0-bf4c-06f5698ffbd9}",
            "provider_name": "Microsoft-Windows-Sysmon",
            "record_id": rng.random_range(100_000u64..99_999_999),
            "task": event_id,
            "task_name": task_name,
            "thread_id": rng.random_range(1000u32..16000),
            "timestamp": ts.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string(),
            "user_id": "S-1-5-18",
            "user_name": r"NT AUTHORITY\SYSTEM",
            "version": 5,
        });

        Event {
            message: serde_json::to_string(&message).unwrap(),
            timestamp: ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "windows_sysmon".to_string(),
            display_label: format!("[sysmon:ent:{event_id}] {} {label}", entity.hostname),
        }
    }

    fn enterprise_process_create(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        rng: &mut impl Rng,
    ) -> Event {
        struct EntProc {
            rule: &'static str,
            image: &'static str,
            orig_name: &'static str,
            file_ver: &'static str,
            desc: &'static str,
            product: &'static str,
            company: &'static str,
            cur_dir: &'static str,
            integrity: &'static str,
            parent_image: &'static str,
            parent_cmd: &'static str,
        }
        const PROCS: &[EntProc] = &[
            EntProc {
                rule: "technique_id=T1059.001,technique_name=PowerShell-GPO-Compliance",
                image: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                orig_name: "PowerShell.EXE",
                file_ver: "10.0.22621.4317 (WinBuild.160101.0800)",
                desc: "Windows PowerShell",
                product: "Microsoft Windows Operating System",
                company: "Microsoft Corporation",
                cur_dir: r"C:\Windows\CCM\ScriptStore\",
                integrity: "System",
                parent_image: r"C:\Windows\CCM\CcmExec.exe",
                parent_cmd: r"C:\Windows\CCM\CcmExec.exe -Service",
            },
            EntProc {
                rule: "ProcessCreate-Enterprise-Java",
                image: r"C:\Program Files\Java\jdk-21.0.5\bin\java.exe",
                orig_name: "java.exe",
                file_ver: "21.0.5.11",
                desc: "OpenJDK Platform binary",
                product: "OpenJDK Platform 21",
                company: "Eclipse Adoptium",
                cur_dir: r"C:\Apps\BillingService\",
                integrity: "High",
                parent_image: r"C:\Windows\System32\services.exe",
                parent_cmd: r"C:\Windows\system32\services.exe",
            },
            EntProc {
                rule: "ProcessCreate-Enterprise-DotNet",
                image: r"C:\Program Files\dotnet\dotnet.exe",
                orig_name: "dotnet.exe",
                file_ver: "8.0.1124.51707",
                desc: ".NET Host",
                product: "Microsoft .NET Host",
                company: "Microsoft Corporation",
                cur_dir: r"C:\inetpub\wwwroot\CorpBillingApi\",
                integrity: "High",
                parent_image: r"C:\Windows\System32\inetsrv\w3wp.exe",
                parent_cmd: r#"c:\windows\system32\inetsrv\w3wp.exe -ap "CorpBillingPool" -v "v4.0" -l "webengine4.dll" -h "C:\inetpub\temp\apppools\CorpBillingPool\CorpBillingPool.config""#,
            },
            EntProc {
                rule: "ProcessCreate-Enterprise-GPO-MSI",
                image: r"C:\Windows\System32\msiexec.exe",
                orig_name: "msiexec.exe",
                file_ver: "5.0.22621.4317 (WinBuild.160101.0800)",
                desc: "Windows installer",
                product: "Windows Installer - Unicode",
                company: "Microsoft Corporation",
                cur_dir: r"C:\Windows\System32\",
                integrity: "System",
                parent_image: r"C:\Windows\servicing\TiWorker.exe",
                parent_cmd: r"C:\Windows\winsxs\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.22621.4310_none\TiWorker.exe -Embedding",
            },
            EntProc {
                rule: "ProcessCreate-Enterprise-Browser",
                image: r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                orig_name: "chrome.exe",
                file_ver: "131.0.6778.140",
                desc: "Google Chrome",
                product: "Google Chrome",
                company: "Google LLC",
                cur_dir: r"C:\Program Files\Google\Chrome\Application\",
                integrity: "Medium",
                parent_image: r"C:\Windows\explorer.exe",
                parent_cmd: r"C:\Windows\Explorer.EXE",
            },
        ];

        let p = &PROCS[rng.random_range(0..PROCS.len())];
        let short_user = entity.user.split('\\').next_back().unwrap_or(&entity.user);
        let dom_user = format!("{}\\{}", entity.domain.to_uppercase(), short_user);
        let job_id = rng.random_range(10_000u32..999_999);
        let sess_hex = format!("{:08x}", rng.random::<u32>());
        let cmdline = match p.orig_name {
            "PowerShell.EXE" => format!(
                r#""C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "\\corp.local\SysVol\corp.local\Policies\{{31B2F340-016D-11D2-945F-00C04FB984F9}}\Machine\Scripts\Startup\EndpointPosture_{job_id}.ps1" -ComputerName "{}" -OutputPath "C:\ProgramData\CorpIT\Posture\posture_{sess_hex}.json""#,
                entity.fqdn()
            ),
            "java.exe" => format!(
                r#""C:\Program Files\Java\jdk-21.0.5\bin\java.exe" -Xms2g -Xmx8g -XX:+UseG1GC -Dspring.profiles.active=prod -Djava.io.tmpdir=C:\ProgramData\CorpApp\tmp\jvm_{sess_hex} -cp "C:\Apps\BillingService\lib\spring-boot-3.3.5.jar;C:\Apps\BillingService\lib\jackson-databind-2.18.1.jar;C:\Apps\BillingService\lib\billing-core-4.12.0.jar" com.corp.billing.WorkerMain --node={} --job={job_id}"#,
                entity.hostname
            ),
            "dotnet.exe" => format!(
                r#""C:\Program Files\dotnet\dotnet.exe" exec "C:\inetpub\wwwroot\CorpBillingApi\Corp.Billing.Api.dll" --environment Production --urls "https://0.0.0.0:8443" --contentRoot "C:\inetpub\wwwroot\CorpBillingApi" --instance-id "{sess_hex}""#
            ),
            "msiexec.exe" => format!(
                r#"C:\Windows\System32\msiexec.exe /i "\\corp.local\SysVol\corp.local\Policies\{{6AC1786C-016F-11D2-945F-00C04FB984F9}}\Machine\Applications\SecurityPatch_KB{job_id}.msi" /qn /norestart ALLUSERS=1 /L*v "C:\Windows\Temp\gpo_msi_{sess_hex}.log""#
            ),
            _ => format!(
                r#""C:\Program Files\Google\Chrome\Application\chrome.exe" --type=renderer --user-data-dir="C:\Users\{short_user}\AppData\Local\Google\Chrome\User Data" --lang=en-US --device-scale-factor=1 --num-raster-threads=4 --renderer-client-id={} --field-trial-handle=1844,{sess_hex},9912"#,
                rng.random_range(10u32..500)
            ),
        };
        let pid = rng.random_range(1_200u32..48_000);
        let ppid = rng.random_range(300u32..1_199);
        let hashes = Self::multi_hash_string(p.image);
        let utc_time = ts.format("%Y-%m-%d %H:%M:%S.%3f").to_string();
        let proc_guid = Self::format_guid(rng);
        let parent_guid = Self::format_guid(rng);
        let logon_guid = Self::format_guid(rng);

        let event_data = serde_json::json!({
            "RuleName": p.rule,
            "UtcTime": utc_time,
            "ProcessGuid": proc_guid,
            "ProcessId": pid.to_string(),
            "Image": p.image,
            "FileVersion": p.file_ver,
            "Description": p.desc,
            "Product": p.product,
            "Company": p.company,
            "OriginalFileName": p.orig_name,
            "CommandLine": cmdline,
            "CurrentDirectory": p.cur_dir,
            "User": dom_user,
            "LogonGuid": logon_guid,
            "LogonId": format!("0x{:X}", rng.random_range(0x10000u32..0xFFFFFF)),
            "TerminalSessionId": "1",
            "IntegrityLevel": p.integrity,
            "Hashes": hashes,
            "ParentProcessGuid": parent_guid,
            "ParentProcessId": ppid.to_string(),
            "ParentImage": p.parent_image,
            "ParentCommandLine": p.parent_cmd,
            "ParentUser": dom_user,
        });
        let rendered = format!(
            "Process Create: RuleName={} UtcTime={} ProcessId={} Image={} User={} ParentImage={}",
            p.rule, utc_time, pid, p.image, dom_user, p.parent_image
        );
        self.build_enterprise_event(ts, entity, 1, "Process Create", rendered, event_data, p.orig_name, rng)
    }

    fn enterprise_image_load(&self, ts: DateTime<Utc>, entity: &Entity, rng: &mut impl Rng) -> Event {
        const MODULES: &[(&str, &str, &str, &str, &str, &str, &str)] = &[
            (
                r"C:\Program Files\dotnet\dotnet.exe",
                r"C:\Program Files\dotnet\shared\Microsoft.NETCore.App\8.0.11\coreclr.dll",
                "coreclr.dll",
                "8.0.1124.51707",
                "Microsoft .NET Runtime",
                "Microsoft Corporation",
                "Microsoft Windows",
            ),
            (
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                r"C:\Windows\System32\amsi.dll",
                "amsi.dll",
                "10.0.22621.3527 (WinBuild.160101.0800)",
                "Anti-Malware Scan Interface",
                "Microsoft Corporation",
                "Microsoft Windows",
            ),
            (
                r"C:\Program Files\Java\jdk-21.0.5\bin\java.exe",
                r"C:\Program Files\Java\jdk-21.0.5\bin\server\jvm.dll",
                "jvm.dll",
                "21.0.5.11",
                "OpenJDK 64-Bit Server VM",
                "Eclipse Adoptium",
                "Eclipse Foundation, Inc.",
            ),
            (
                r"C:\Windows\System32\inetsrv\w3wp.exe",
                r"C:\Windows\System32\inetsrv\rewrite.dll",
                "rewrite.dll",
                "7.1.1993.2351",
                "IIS URL Rewrite Module",
                "Microsoft Corporation",
                "Microsoft Corporation",
            ),
        ];
        let (img, loaded, orig, ver, desc, company, signer) =
            MODULES[rng.random_range(0..MODULES.len())];
        let short_user = entity.user.split('\\').next_back().unwrap_or(&entity.user);
        let dom_user = format!("{}\\{}", entity.domain.to_uppercase(), short_user);
        let pid = rng.random_range(1_200u32..48_000);
        let utc_time = ts.format("%Y-%m-%d %H:%M:%S.%3f").to_string();
        let hashes = Self::multi_hash_string(loaded);

        let event_data = serde_json::json!({
            "RuleName": "ImageLoad-Enterprise-SignedRuntime",
            "UtcTime": utc_time,
            "ProcessGuid": Self::format_guid(rng),
            "ProcessId": pid.to_string(),
            "Image": img,
            "ImageLoaded": loaded,
            "FileVersion": ver,
            "Description": desc,
            "Product": desc,
            "Company": company,
            "OriginalFileName": orig,
            "Hashes": hashes,
            "Signed": "true",
            "Signature": signer,
            "SignatureStatus": "Valid",
            "User": dom_user,
        });
        let rendered = format!(
            "Image loaded: UtcTime={utc_time} ProcessId={pid} Image={img} ImageLoaded={loaded} Signature={signer} SignatureStatus=Valid"
        );
        self.build_enterprise_event(
            ts,
            entity,
            7,
            "Image loaded (rule: ImageLoad)",
            rendered,
            event_data,
            orig,
            rng,
        )
    }

    fn enterprise_network_connect(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        rng: &mut impl Rng,
    ) -> Event {
        const TARGETS: &[(&str, &str, &str, u16, &str)] = &[
            (r"C:\Program Files\dotnet\dotnet.exe", "10.2.30.1", "db-prod-01.corp.local", 5432, "postgresql"),
            (r"C:\Program Files\Java\jdk-21.0.5\bin\java.exe", "54.187.205.235", "api.stripe.com", 443, "https"),
            (r"C:\Program Files\Google\Chrome\Application\chrome.exe", "52.96.165.130", "outlook.office365.com", 443, "https"),
            (r"C:\Windows\System32\svchost.exe", "10.2.0.10", "dc01.corp.local", 389, "ldap"),
            (r"C:\Windows\CCM\CcmExec.exe", "10.2.10.25", "sccm-mp01.corp.local", 443, "https"),
        ];
        let (img, dst_ip, dst_host, dst_port, port_name) =
            TARGETS[rng.random_range(0..TARGETS.len())];
        let short_user = entity.user.split('\\').next_back().unwrap_or(&entity.user);
        let dom_user = format!("{}\\{}", entity.domain.to_uppercase(), short_user);
        let pid = rng.random_range(1_200u32..48_000);
        let src_port = rng.random_range(49152u16..65000);
        let utc_time = ts.format("%Y-%m-%d %H:%M:%S.%3f").to_string();

        let event_data = serde_json::json!({
            "RuleName": "NetworkConnect-Enterprise-Outbound",
            "UtcTime": utc_time,
            "ProcessGuid": Self::format_guid(rng),
            "ProcessId": pid.to_string(),
            "Image": img,
            "User": dom_user,
            "Protocol": "tcp",
            "Initiated": "true",
            "SourceIsIpv6": "false",
            "SourceIp": entity.ip,
            "SourceHostname": entity.fqdn(),
            "SourcePort": src_port.to_string(),
            "SourcePortName": "-",
            "DestinationIsIpv6": "false",
            "DestinationIp": dst_ip,
            "DestinationHostname": dst_host,
            "DestinationPort": dst_port.to_string(),
            "DestinationPortName": port_name,
        });
        let rendered = format!(
            "Network connection detected: UtcTime={utc_time} ProcessId={pid} Image={img} User={dom_user} SourceIp={}:{src_port} DestinationIp={dst_ip}:{dst_port} ({dst_host})",
            entity.ip
        );
        self.build_enterprise_event(
            ts,
            entity,
            3,
            "Network connection detected",
            rendered,
            event_data,
            &format!("{dst_host}:{dst_port}"),
            rng,
        )
    }

    fn enterprise_dns_query(&self, ts: DateTime<Utc>, entity: &Entity, rng: &mut impl Rng) -> Event {
        const QUERIES: &[(&str, &str, &str)] = &[
            (r"C:\Program Files\Google\Chrome\Application\chrome.exe", "login.microsoftonline.com", "type:  5 www.tm.ak.prd.aadg.trafficmanager.net;type:  1 20.190.159.4;type:  1 20.190.159.5;"),
            (r"C:\Program Files\Java\jdk-21.0.5\bin\java.exe", "s3.us-east-1.amazonaws.com", "type:  5 s3-1-w.amazonaws.com;type:  1 52.217.136.40;type:  1 54.231.196.16;"),
            (r"C:\Windows\System32\svchost.exe", "v10.events.data.microsoft.com", "type:  5 v10-win.vortex.data.microsoft.com.akadns.net;type:  1 20.190.161.18;"),
            (r"C:\Program Files\dotnet\dotnet.exe", "api.corp.example", "type:  5 api-edge.corp.example;type:  1 104.18.24.11;type:  1 104.18.25.11;"),
        ];
        let (img, qname, results) = QUERIES[rng.random_range(0..QUERIES.len())];
        let short_user = entity.user.split('\\').next_back().unwrap_or(&entity.user);
        let dom_user = format!("{}\\{}", entity.domain.to_uppercase(), short_user);
        let pid = rng.random_range(1_200u32..48_000);
        let utc_time = ts.format("%Y-%m-%d %H:%M:%S.%3f").to_string();

        let event_data = serde_json::json!({
            "RuleName": "DnsQuery-Enterprise-Resolution",
            "UtcTime": utc_time,
            "ProcessGuid": Self::format_guid(rng),
            "ProcessId": pid.to_string(),
            "QueryName": qname,
            "QueryStatus": "0",
            "QueryResults": results,
            "Image": img,
            "User": dom_user,
        });
        let rendered = format!(
            "Dns query: UtcTime={utc_time} ProcessId={pid} Image={img} User={dom_user} QueryName={qname} QueryStatus=0 QueryResults={results}"
        );
        self.build_enterprise_event(ts, entity, 22, "Dns query", rendered, event_data, qname, rng)
    }

    fn enterprise_file_create(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        rng: &mut impl Rng,
    ) -> Event {
        let short_user = entity.user.split('\\').next_back().unwrap_or(&entity.user);
        let dom_user = format!("{}\\{}", entity.domain.to_uppercase(), short_user);
        let pid = rng.random_range(1_200u32..48_000);
        let utc_time = ts.format("%Y-%m-%d %H:%M:%S.%3f").to_string();
        let seq = rng.random_range(100_000u32..999_999);
        let h = stable_hash(&entity.hostname);
        let (img, target) = if h.is_multiple_of(2) {
            (
                r"C:\Windows\CCM\CcmExec.exe",
                format!(r"C:\Windows\CCM\ScriptStore\ComplianceOutput_{seq:06}.json"),
            )
        } else {
            (
                r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE",
                format!(r"C:\Users\{short_user}\AppData\Local\Microsoft\Office\16.0\OfficeFileCache\Q4_Ledger_{seq:06}.xlsx"),
            )
        };
        let hashes = Self::multi_hash_string(&target);

        let event_data = serde_json::json!({
            "RuleName": "FileCreate-Enterprise-Audit",
            "UtcTime": utc_time,
            "ProcessGuid": Self::format_guid(rng),
            "ProcessId": pid.to_string(),
            "Image": img,
            "TargetFilename": target,
            "CreationUtcTime": utc_time,
            "Hashes": hashes,
            "User": dom_user,
        });
        let rendered = format!(
            "File created: UtcTime={utc_time} ProcessId={pid} Image={img} TargetFilename={target} User={dom_user}"
        );
        self.build_enterprise_event(ts, entity, 11, "File created", rendered, event_data, &target, rng)
    }

    fn enterprise_registry_value(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        rng: &mut impl Rng,
    ) -> Event {
        let pid = rng.random_range(1_200u32..48_000);
        let utc_time = ts.format("%Y-%m-%d %H:%M:%S.%3f").to_string();
        let target_obj = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\GroupPolicy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}\GPOLastAppliedUtc";
        let details = format!(
            "Applied GPO Baseline v2026.12 at {} on {}",
            ts.format("%Y-%m-%dT%H:%M:%SZ"),
            entity.fqdn()
        );
        let event_data = serde_json::json!({
            "RuleName": "RegistryEvent-Enterprise-PolicyAudit",
            "EventType": "SetValue",
            "UtcTime": utc_time,
            "ProcessGuid": Self::format_guid(rng),
            "ProcessId": pid.to_string(),
            "Image": r"C:\Windows\System32\svchost.exe",
            "TargetObject": target_obj,
            "Details": details,
            "User": r"NT AUTHORITY\SYSTEM",
        });
        let rendered = format!(
            "Registry value set: UtcTime={utc_time} ProcessId={pid} Image=C:\\Windows\\System32\\svchost.exe TargetObject={target_obj} Details={details}"
        );
        self.build_enterprise_event(
            ts,
            entity,
            13,
            "Registry value set",
            rendered,
            event_data,
            "GPOLastAppliedUtc",
            rng,
        )
    }
}

/// NAN-1058: deterministic SHA-256 from a binary's path + name.
///
/// Used as the `Hashes` field when a scripted scenario step doesn't supply a
/// real published binary hash. Determinism matters because the prevalence
/// pipeline ages identifiers into a dictionary; if every run hashed the same
/// binary differently, prevalence-based detections would never converge.
fn deterministic_process_hash(path: &str, name: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(path.as_bytes());
    hasher.update(b"|");
    hasher.update(name.as_bytes());
    // sha2 0.11 returns a GenericArray; UpperHex/LowerHex aren't derived on it,
    // so format the bytes directly. Result matches `sha256sum`-style uppercase
    // hex used by Sysmon's `Hashes` field.
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{:02X}", byte));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entity::WorldState;

    #[test]
    fn deterministic_hash_is_stable_across_calls() {
        let h1 = deterministic_process_hash(r"C:\Windows\System32\comsvcs.dll", "comsvcs.dll");
        let h2 = deterministic_process_hash(r"C:\Windows\System32\comsvcs.dll", "comsvcs.dll");
        assert_eq!(h1, h2, "same path|name must produce the same hash on repeat calls");
        assert_eq!(h1.len(), 64, "SHA-256 hex must be 64 chars; got {}: {h1}", h1.len());
    }

    #[test]
    fn deterministic_hash_differs_between_binaries() {
        let a = deterministic_process_hash(r"C:\Windows\System32\comsvcs.dll", "comsvcs.dll");
        let b = deterministic_process_hash(r"C:\Windows\System32\certutil.exe", "certutil.exe");
        assert_ne!(a, b, "different binaries must hash to different values");
    }

    /// Critical NAN-1058 regression: process_create_from must put the SPAWNED
    /// command line on the wire, not a random profile-sampled one. The prior
    /// code path threw away the (child, parent) pair and emitted noise that no
    /// detection rule could match.
    #[test]
    fn process_create_from_carries_spawned_command_line_to_wire() {
        let world = WorldState::new(1);
        let entity = world.entities().first().expect("WorldState::new(1) yields one entity");
        let (child, parent) = entity.spawn_process(
            "rundll32.exe",
            r"C:\Windows\System32\rundll32.exe",
            r"rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 624 C:\temp\lsass.dmp full",
            None,
        );
        let gen = SysmonGenerator::new();
        let event = gen.process_create_from(Utc::now(), entity, &child, &parent, None);

        assert!(
            event.message.contains("comsvcs"),
            "wire payload missing scripted comsvcs token: {}",
            event.message
        );
        assert!(
            event.message.contains("MiniDump"),
            "wire payload missing scripted MiniDump token: {}",
            event.message
        );
        assert!(
            event.message.contains("rundll32.exe"),
            "wire payload missing scripted process name: {}",
            event.message
        );
        assert_eq!(event.source_type, "windows_sysmon");
    }

    #[test]
    fn process_create_from_uses_explicit_hash_when_provided() {
        let world = WorldState::new(1);
        let entity = world.entities().first().expect("WorldState::new(1) yields one entity");
        let (child, parent) = entity.spawn_process(
            "certutil.exe",
            r"C:\Windows\System32\certutil.exe",
            "certutil",
            None,
        );
        let known_hash = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

        let gen = SysmonGenerator::new();
        let event = gen.process_create_from(Utc::now(), entity, &child, &parent, Some(known_hash));

        assert!(
            event.message.to_lowercase().contains(known_hash),
            "wire payload should include the explicitly-supplied LOLBin hash: {}",
            event.message
        );
    }
}

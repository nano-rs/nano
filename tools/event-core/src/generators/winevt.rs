//! Windows Event generator for Security log events
//!
//! Produces Windows Security event JSON matching what the Vector agent collects.
//! Covers: 4624/4625 (logon), 4634 (logoff), 4688 (process create), 4672 (special privs).

use chrono::{DateTime, Utc};
use rand::Rng;

use crate::entity::Entity;
use crate::event::Event;
use crate::generators::{format_uuid_v4, stable_hash};

pub struct WindowsEventGenerator;

impl WindowsEventGenerator {
    pub fn new() -> Self {
        Self
    }

    /// Generate a Windows Security event with realistic distribution
    pub fn generate(
        &self,
        timestamp: DateTime<Utc>,
        entity: &Entity,
        all_entities: &[Entity],
        rng: &mut impl Rng,
    ) -> Event {
        let r: f64 = rng.random();
        if r < 0.45 {
            self.logon_success(timestamp, entity, all_entities, rng)
        } else if r < 0.55 {
            self.logon_failure(timestamp, entity, all_entities, rng)
        } else if r < 0.75 {
            self.logoff(timestamp, entity, rng)
        } else if r < 0.90 {
            self.special_privileges(timestamp, entity, rng)
        } else {
            self.process_create_4688(timestamp, entity, rng)
        }
    }

    /// Event ID 4624: Successful logon
    fn logon_success(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        all_entities: &[Entity],
        rng: &mut impl Rng,
    ) -> Event {
        let logon_type = self.random_logon_type(rng);
        let src = self.pick_remote_source(entity, all_entities, rng);
        let protocol = ["Kerberos", "NTLM", "Negotiate"][rng.random_range(0..3)];

        let event_data = serde_json::json!({
            "AuthenticationPackageName": protocol,
            "ElevatedToken": "%%1842",
            "ImpersonationLevel": "%%1833",
            "IpAddress": src.0,
            "IpPort": rng.random_range(49152u16..65535).to_string(),
            "KeyLength": "0",
            "LmPackageName": "-",
            "LogonGuid": format!("{{{}}}", crate::rng::uuid()),
            "LogonProcessName": protocol,
            "LogonType": logon_type.to_string(),
            "ProcessId": "0x0",
            "ProcessName": "-",
            "SubjectDomainName": "-",
            "SubjectLogonId": "0x0",
            "SubjectUserName": "-",
            "SubjectUserSid": "S-1-0-0",
            "TargetDomainName": entity.domain.to_uppercase(),
            "TargetLogonId": format!("0x{:X}", rng.random_range(0x10000u32..0xFFFFF)),
            "TargetUserName": entity.user.split('\\').last().unwrap_or(&entity.user),
            "TargetUserSid": format!("S-1-5-21-{}-{}-{}-{}", rng.random_range(1000000000u32..4000000000), rng.random_range(1000000000u32..4000000000), rng.random_range(1000000000u32..4000000000), rng.random_range(1000u32..9999)),
            "WorkstationName": src.1,
        });

        self.build_event(
            ts,
            entity,
            4624,
            "Logon",
            "An account was successfully logged on.",
            event_data,
            &["Audit Success"],
            &format!("logon {} from {}", entity.user, src.0),
        )
    }

    /// Event ID 4625: Failed logon
    fn logon_failure(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        all_entities: &[Entity],
        rng: &mut impl Rng,
    ) -> Event {
        let logon_type = self.random_logon_type(rng);
        let src = self.pick_remote_source(entity, all_entities, rng);
        let failure_reasons = [
            ("%%2313", "Unknown user name or bad password."),
            ("%%2304", "Account locked out."),
            ("%%2311", "Logon attempt after hours."),
        ];
        let (status, reason) = failure_reasons[rng.random_range(0..failure_reasons.len())];

        let event_data = serde_json::json!({
            "AuthenticationPackageName": "NTLM",
            "FailureReason": reason,
            "IpAddress": src.0,
            "IpPort": rng.random_range(49152u16..65535).to_string(),
            "LogonType": logon_type.to_string(),
            "Status": status,
            "SubStatus": "0xC000006A",
            "SubjectDomainName": "-",
            "SubjectLogonId": "0x0",
            "SubjectUserName": "-",
            "TargetDomainName": entity.domain.to_uppercase(),
            "TargetUserName": entity.user.split('\\').last().unwrap_or(&entity.user),
            "WorkstationName": src.1,
        });

        self.build_event(
            ts,
            entity,
            4625,
            "Logon",
            "An account failed to log on.",
            event_data,
            &["Audit Failure"],
            &format!("failed logon {} from {}", entity.user, src.0),
        )
    }

    /// Event ID 4634: Logoff
    fn logoff(&self, ts: DateTime<Utc>, entity: &Entity, rng: &mut impl Rng) -> Event {
        let event_data = serde_json::json!({
            "LogonType": "3",
            "TargetDomainName": entity.domain.to_uppercase(),
            "TargetLogonId": format!("0x{:X}", rng.random_range(0x10000u32..0xFFFFF)),
            "TargetUserName": entity.user.split('\\').last().unwrap_or(&entity.user),
            "TargetUserSid": format!("S-1-5-21-{}-{}", rng.random_range(1000000000u32..4000000000), rng.random_range(1000u32..9999)),
        });

        self.build_event(
            ts,
            entity,
            4634,
            "Logoff",
            "An account was logged off.",
            event_data,
            &["Audit Success"],
            &format!("logoff {}", entity.user),
        )
    }

    /// Event ID 4672: Special privileges assigned
    fn special_privileges(&self, ts: DateTime<Utc>, entity: &Entity, rng: &mut impl Rng) -> Event {
        let event_data = serde_json::json!({
            "SubjectDomainName": entity.domain.to_uppercase(),
            "SubjectLogonId": format!("0x{:X}", rng.random_range(0x10000u32..0xFFFFF)),
            "SubjectUserName": entity.user.split('\\').last().unwrap_or(&entity.user),
            "SubjectUserSid": format!("S-1-5-21-{}-{}", rng.random_range(1000000000u32..4000000000), rng.random_range(1000u32..9999)),
            "PrivilegeList": "SeSecurityPrivilege\n\t\t\tSeBackupPrivilege\n\t\t\tSeRestorePrivilege\n\t\t\tSeTakeOwnershipPrivilege\n\t\t\tSeDebugPrivilege\n\t\t\tSeSystemEnvironmentPrivilege\n\t\t\tSeLoadDriverPrivilege\n\t\t\tSeImpersonatePrivilege\n\t\t\tSeDelegateSessionUserImpersonatePrivilege\n\t\t\tSeEnableDelegationPrivilege",
        });

        self.build_event(
            ts,
            entity,
            4672,
            "Special Logon",
            "Special privileges assigned to new logon.",
            event_data,
            &["Audit Success"],
            &format!("privs {}", entity.user),
        )
    }

    /// Event ID 4688: Process creation (Security log version)
    fn process_create_4688(&self, ts: DateTime<Utc>, entity: &Entity, rng: &mut impl Rng) -> Event {
        let profiles = crate::profiles::profiles();
        let chain = profiles.sample_process_chain(rng);

        let event_data = serde_json::json!({
            "CommandLine": if chain.command_line.is_empty() { format!("\"{}\"", chain.process_path) } else { chain.command_line.clone() },
            "MandatoryLabel": "S-1-16-8192",
            "NewProcessId": format!("0x{:X}", rng.random_range(1000u32..30000)),
            "NewProcessName": chain.process_path,
            "ParentProcessName": chain.parent_process_path,
            "ProcessId": format!("0x{:X}", rng.random_range(1000u32..30000)),
            "SubjectDomainName": entity.domain.to_uppercase(),
            "SubjectLogonId": format!("0x{:X}", rng.random_range(0x10000u32..0xFFFFF)),
            "SubjectUserName": entity.user.split('\\').last().unwrap_or(&entity.user),
            "SubjectUserSid": format!("S-1-5-21-{}-{}", rng.random_range(1000000000u32..4000000000), rng.random_range(1000u32..9999)),
            "TokenElevationType": "%%1938",
        });

        self.build_event(
            ts,
            entity,
            4688,
            "Process Creation",
            "A new process has been created.",
            event_data,
            &["Audit Success"],
            &chain.process_name,
        )
    }

    fn random_logon_type(&self, rng: &mut impl Rng) -> u8 {
        let r: f64 = rng.random();
        if r < 0.35 {
            3
        }
        // Network
        else if r < 0.60 {
            2
        }
        // Interactive
        else if r < 0.75 {
            5
        }
        // Service
        else if r < 0.87 {
            10
        }
        // RemoteInteractive
        else if r < 0.95 {
            11
        }
        // CachedInteractive
        else {
            4
        } // Batch
    }

    fn pick_remote_source<'a>(
        &self,
        entity: &'a Entity,
        all_entities: &'a [Entity],
        rng: &mut impl Rng,
    ) -> (String, String) {
        if entity.neighbor_indices.is_empty() || all_entities.is_empty() {
            return (entity.ip.clone(), entity.hostname.clone());
        }
        let idx = entity.neighbor_indices[rng.random_range(0..entity.neighbor_indices.len())];
        if idx < all_entities.len() {
            (
                all_entities[idx].ip.clone(),
                all_entities[idx].hostname.clone(),
            )
        } else {
            (entity.ip.clone(), entity.hostname.clone())
        }
    }

    fn build_event(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        event_id: u16,
        task_name: &str,
        description: &str,
        event_data: serde_json::Value,
        keywords: &[&str],
        label: &str,
    ) -> Event {
        let mut rng = crate::rng::rng();
        let message = serde_json::json!({
            "channel": "Security",
            "computer": entity.fqdn(),
            "event_data": event_data,
            "event_id": event_id,
            "host": entity.fqdn(),
            "keyword_names": keywords,
            "keywords": "0x8020000000000000",
            "level": "Information",
            "level_value": 0,
            "message": description,
            "process_id": rng.random_range(500u32..5000),
            "provider_guid": "{54849625-5478-4994-a5ba-3e3b0328c30d}",
            "provider_name": "Microsoft-Windows-Security-Auditing",
            "record_id": rng.random_range(10000u32..999999),
            "task": 12544,
            "task_name": task_name,
            "thread_id": rng.random_range(1000u32..10000),
            "timestamp": ts.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string(),
            "version": 2,
        });

        Event {
            message: serde_json::to_string(&message).unwrap(),
            timestamp: ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "windows_event".to_string(),
            display_label: format!("[winevt:{}] {} {}", event_id, entity.hostname, label),
        }
    }

    /// Build a Windows Security event targeting an explicit computer FQDN (e.g. `DC-01.corp.local`).
    #[allow(clippy::too_many_arguments)]
    fn build_raw_event(
        &self,
        ts: DateTime<Utc>,
        computer: &str,
        event_id: u16,
        task_name: &str,
        description: &str,
        event_data: serde_json::Value,
        keywords: &[&str],
        label: &str,
        rng: &mut impl Rng,
    ) -> Event {
        let message = serde_json::json!({
            "channel": "Security",
            "computer": computer,
            "event_data": event_data,
            "event_id": event_id,
            "host": computer,
            "keyword_names": keywords,
            "keywords": "0x8020000000000000",
            "level": "Information",
            "level_value": 0,
            "message": description,
            "process_id": rng.random_range(500u32..5000),
            "provider_guid": "{54849625-5478-4994-a5ba-3e3b0328c30d}",
            "provider_name": "Microsoft-Windows-Security-Auditing",
            "record_id": rng.random_range(10000u32..9999999),
            "task": 12544,
            "task_name": task_name,
            "thread_id": rng.random_range(1000u32..10000),
            "timestamp": ts.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string(),
            "version": 2,
        });

        Event {
            message: serde_json::to_string(&message).unwrap(),
            timestamp: ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "windows_event".to_string(),
            display_label: format!("[winevt:{event_id}] {computer} {label}"),
        }
    }

    /// Event ID 4769: Kerberos Service Ticket (TGS) Request.
    ///
    /// Parsed by `deploy/parsers-ocsf/windows_event/parser.yaml` into OCSF `3002`
    /// (`activity_id = 4` Service Ticket Request, `auth_protocol = "Kerberos"`,
    /// `unmapped.ticket_encryption_type`, `unmapped.service_name`).
    #[allow(clippy::too_many_arguments)]
    pub fn generate_kerberos_tgs_4769(
        &self,
        ts: DateTime<Utc>,
        dc_computer: &str,
        target_user: &str,
        target_domain: &str,
        service_name: &str,
        ticket_enc_type: &str,
        client_ip: &str,
        workstation_name: &str,
        rng: &mut impl Rng,
    ) -> Event {
        let event_data = serde_json::json!({
            "TargetUserName": target_user,
            "TargetDomainName": target_domain,
            "ServiceName": service_name,
            "ServiceSid": format!("S-1-5-21-3623811015-3361044348-30300820-{}", rng.random_range(2000u32..9000)),
            "TicketOptions": "0x40810000",
            "TicketEncryptionType": ticket_enc_type,
            "IpAddress": format!("::ffff:{client_ip}"),
            "IpPort": rng.random_range(49152u16..65535).to_string(),
            "WorkstationName": workstation_name,
            "Status": "0x0",
            "LogonGuid": format!("{{{}}}", crate::rng::uuid()),
        });

        self.build_raw_event(
            ts,
            dc_computer,
            4769,
            "Kerberos Service Ticket Operations",
            "A Kerberos service ticket was requested.",
            event_data,
            &["Audit Success"],
            &format!("tgs {target_user} -> {service_name} ({ticket_enc_type})"),
            rng,
        )
    }

    /// Event ID 4728: A member was added to a security-enabled global group (`class_uid = 3006`).
    #[allow(clippy::too_many_arguments)]
    pub fn generate_group_member_add_4728(
        &self,
        ts: DateTime<Utc>,
        dc_computer: &str,
        actor_user: &str,
        group_name: &str,
        member_dn: &str,
        domain: &str,
        rng: &mut impl Rng,
    ) -> Event {
        let event_data = serde_json::json!({
            "SubjectUserSid": "S-1-5-21-3623811015-3361044348-30300820-2105",
            "SubjectUserName": actor_user,
            "SubjectDomainName": domain,
            "SubjectLogonId": format!("0x{:X}", rng.random_range(0x10000u32..0xFFFFF)),
            "TargetUserName": group_name,
            "TargetDomainName": domain,
            "TargetSid": "S-1-5-21-3623811015-3361044348-30300820-512",
            "MemberName": member_dn,
            "MemberSid": "S-1-5-21-3623811015-3361044348-30300820-9104",
        });

        self.build_raw_event(
            ts,
            dc_computer,
            4728,
            "Security Group Management",
            "A member was added to a security-enabled global group.",
            event_data,
            &["Audit Success"],
            &format!("group_add {group_name} += {member_dn}"),
            rng,
        )
    }

    /// Event ID 4663: An attempt was made to access an object (`class_uid = 1001`).
    #[allow(clippy::too_many_arguments)]
    pub fn generate_file_access_4663(
        &self,
        ts: DateTime<Utc>,
        computer: &str,
        actor_user: &str,
        domain: &str,
        object_path: &str,
        process_name: &str,
        access_mask: &str,
        rng: &mut impl Rng,
    ) -> Event {
        let event_data = serde_json::json!({
            "SubjectUserSid": "S-1-5-21-3623811015-3361044348-30300820-1105",
            "SubjectUserName": actor_user,
            "SubjectDomainName": domain,
            "SubjectLogonId": format!("0x{:X}", rng.random_range(0x10000u32..0xFFFFF)),
            "ObjectServer": "Security",
            "ObjectType": "File",
            "ObjectName": object_path,
            "ProcessId": format!("0x{:X}", rng.random_range(1200u32..40000)),
            "ProcessName": process_name,
            "AccessMask": access_mask,
        });

        self.build_raw_event(
            ts,
            computer,
            4663,
            "File System",
            "An attempt was made to access an object.",
            event_data,
            &["Audit Success"],
            &format!("file_access {object_path}"),
            rng,
        )
    }

    /// Event ID 4625: Scripted failed logon (`class_uid = 3002`, `status_id = 2`) with explicit
    /// target username, source IP, and workstation name (e.g. rogue pentest hosts).
    #[allow(clippy::too_many_arguments)]
    pub fn generate_scripted_logon_failure_4625(
        &self,
        ts: DateTime<Utc>,
        computer: &str,
        target_user: &str,
        target_domain: &str,
        src_ip: &str,
        workstation_name: &str,
        rng: &mut impl Rng,
    ) -> Event {
        let event_data = serde_json::json!({
            "AuthenticationPackageName": "NTLM",
            "FailureReason": "Unknown user name or bad password.",
            "IpAddress": src_ip,
            "IpPort": rng.random_range(49152u16..65535).to_string(),
            "LogonType": "3",
            "Status": "0xC000006D",
            "SubStatus": "0xC0000064",
            "SubjectDomainName": "-",
            "SubjectLogonId": "0x0",
            "SubjectUserName": "-",
            "TargetDomainName": target_domain,
            "TargetUserName": target_user,
            "WorkstationName": workstation_name,
        });

        self.build_raw_event(
            ts,
            computer,
            4625,
            "Logon",
            "An account failed to log on.",
            event_data,
            &["Audit Failure"],
            &format!("failed_logon {target_user} from {workstation_name} ({src_ip})"),
            rng,
        )
    }

    /// Event ID 4672: Scripted special privileges assigned (`class_uid = 3003`).
    pub fn generate_scripted_special_privs_4672(
        &self,
        ts: DateTime<Utc>,
        computer: &str,
        subject_user: &str,
        domain: &str,
        rng: &mut impl Rng,
    ) -> Event {
        let event_data = serde_json::json!({
            "SubjectDomainName": domain,
            "SubjectLogonId": format!("0x{:X}", rng.random_range(0x10000u32..0xFFFFF)),
            "SubjectUserName": subject_user,
            "SubjectUserSid": "S-1-5-21-3623811015-3361044348-30300820-2105",
            "PrivilegeList": "SeSecurityPrivilege SeBackupPrivilege SeRestorePrivilege SeDebugPrivilege SeImpersonatePrivilege",
        });

        self.build_raw_event(
            ts,
            computer,
            4672,
            "Special Logon",
            "Special privileges assigned to new logon.",
            event_data,
            &["Audit Success"],
            &format!("privs {subject_user}"),
            rng,
        )
    }

    /// Generate an enterprise-weight Windows Security Event Log record (~1.4–2.1 KB)
    /// for `--payload-profile enterprise`, with full Active Directory SIDs,
    /// `LogonGuid`, `ElevatedToken`, `ImpersonationLevel`, realistic enterprise
    /// process command lines (4688), Kerberos TGS metadata (4769), and rendered
    /// Windows Event Log audit descriptions.
    pub fn generate_enterprise(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        all_entities: &[Entity],
        oom_stress_rate: f64,
        rng: &mut impl Rng,
    ) -> Event {
        let eff_ts = if oom_stress_rate > 0.0
            && rng.random::<f64>() < oom_stress_rate.clamp(0.0, 0.85) * 0.05
        {
            ts - chrono::Duration::hours(48)
        } else {
            ts
        };
        let r: f64 = rng.random();
        if r < 0.35 {
            self.enterprise_logon_4624(eff_ts, entity, all_entities, rng)
        } else if r < 0.45 {
            self.enterprise_logon_failure_4625(eff_ts, entity, all_entities, rng)
        } else if r < 0.70 {
            self.enterprise_process_create_4688(eff_ts, entity, rng)
        } else if r < 0.85 {
            self.enterprise_kerberos_tgs_4769(eff_ts, entity, rng)
        } else if r < 0.95 {
            self.enterprise_special_privs_4672(eff_ts, entity, rng)
        } else {
            self.enterprise_logoff_4634(eff_ts, entity, rng)
        }
    }

    fn format_guid(rng: &mut impl Rng) -> String {
        format!("{{{}}}", format_uuid_v4(rng))
    }

    fn sid_for(seed: &str) -> String {
        format!(
            "S-1-5-21-3623811015-3361044348-30300820-{}",
            1100 + (stable_hash(seed) % 8500)
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_enterprise_event(
        &self,
        ts: DateTime<Utc>,
        computer: &str,
        event_id: u16,
        task_id: u32,
        task_name: &str,
        rendered_message: String,
        event_data: serde_json::Value,
        keywords: &[&str],
        label: &str,
        rng: &mut impl Rng,
    ) -> Event {
        let message = serde_json::json!({
            "channel": "Security",
            "computer": computer,
            "event_data": event_data,
            "event_id": event_id,
            "host": computer,
            "keyword_names": keywords,
            "keywords": "0x8020000000000000",
            "level": "Information",
            "level_value": 0,
            "message": rendered_message,
            "opcode": "Info",
            "process_id": rng.random_range(500u32..5000),
            "provider_guid": "{54849625-5478-4994-a5ba-3e3b0328c30d}",
            "provider_name": "Microsoft-Windows-Security-Auditing",
            "record_id": rng.random_range(100_000u64..99_999_999),
            "activity_id": Self::format_guid(rng),
            "task": task_id,
            "task_name": task_name,
            "thread_id": rng.random_range(1000u32..16000),
            "timestamp": ts.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string(),
            "version": 2,
        });

        Event {
            message: serde_json::to_string(&message).unwrap(),
            timestamp: ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "windows_event".to_string(),
            display_label: format!("[winevt:ent:{event_id}] {computer} {label}"),
        }
    }

    fn enterprise_logon_4624(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        all_entities: &[Entity],
        rng: &mut impl Rng,
    ) -> Event {
        let logon_type = self.random_logon_type(rng);
        let (src_ip, src_ws) = self.pick_remote_source(entity, all_entities, rng);
        let protocol = ["Kerberos", "Negotiate", "NTLM"][rng.random_range(0..3)];
        let short_user = entity.user.split('\\').next_back().unwrap_or(&entity.user);
        let domain = entity.domain.to_uppercase();
        let target_sid = Self::sid_for(short_user);
        let logon_guid = Self::format_guid(rng);
        let target_logon_id = format!("0x{:X}", rng.random_range(0x100000u32..0xFFFFFFF));
        let src_port = rng.random_range(49152u16..65535);
        let elevated = if rng.random_bool(0.35) { "%%1842" } else { "%%1843" };

        let event_data = serde_json::json!({
            "AuthenticationPackageName": protocol,
            "ElevatedToken": elevated,
            "ImpersonationLevel": "%%1833",
            "IpAddress": src_ip,
            "IpPort": src_port.to_string(),
            "KeyLength": if protocol == "NTLM" { "128" } else { "0" },
            "LmPackageName": if protocol == "NTLM" { "NTLM V2" } else { "-" },
            "LogonGuid": logon_guid,
            "LogonProcessName": if protocol == "Kerberos" { "Kerberos" } else { "NtLmSsp " },
            "LogonType": logon_type.to_string(),
            "ProcessId": "0x2c4",
            "ProcessName": r"C:\Windows\System32\lsass.exe",
            "RestrictedAdminMode": "-",
            "SubjectDomainName": domain,
            "SubjectLogonId": "0x3E7",
            "SubjectUserName": format!("{}$", entity.hostname),
            "SubjectUserSid": "S-1-5-18",
            "TargetDomainName": domain,
            "TargetLinkedLogonId": "0x0",
            "TargetLogonId": target_logon_id,
            "TargetOutboundDomainName": "-",
            "TargetOutboundUserName": "-",
            "TargetUserName": short_user,
            "TargetUserSid": target_sid,
            "TransmittedServices": "-",
            "VirtualAccount": "%%1843",
            "WorkstationName": src_ws,
        });
        let rendered = format!(
            "An account was successfully logged on. Subject: Security ID=S-1-5-18 Account Name={}$ Account Domain={domain} Logon ID=0x3E7. New Logon: Security ID={target_sid} Account Name={short_user} Account Domain={domain} Logon ID={target_logon_id} Logon GUID={logon_guid} Logon Type={logon_type} Elevated Token={elevated} Source Network Address={src_ip}:{src_port} Workstation={src_ws} AuthPackage={protocol}.",
            entity.hostname
        );
        self.build_enterprise_event(
            ts,
            &entity.fqdn(),
            4624,
            12544,
            "Logon",
            rendered,
            event_data,
            &["Audit Success"],
            &format!("logon {short_user} from {src_ip}"),
            rng,
        )
    }

    fn enterprise_logon_failure_4625(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        all_entities: &[Entity],
        rng: &mut impl Rng,
    ) -> Event {
        let logon_type = self.random_logon_type(rng);
        let (src_ip, src_ws) = self.pick_remote_source(entity, all_entities, rng);
        let short_user = entity.user.split('\\').next_back().unwrap_or(&entity.user);
        let domain = entity.domain.to_uppercase();
        let src_port = rng.random_range(49152u16..65535);
        let (status, sub_status, reason) = match rng.random_range(0u8..3) {
            0 => ("0xC000006D", "0xC000006A", "Unknown user name or bad password."),
            1 => ("0xC0000234", "0x0", "Account currently locked out."),
            _ => ("0xC000006F", "0x0", "User logon outside authorized hours."),
        };

        let event_data = serde_json::json!({
            "AuthenticationPackageName": "NTLM",
            "FailureReason": reason,
            "IpAddress": src_ip,
            "IpPort": src_port.to_string(),
            "KeyLength": "0",
            "LmPackageName": "-",
            "LogonProcessName": "NtLmSsp ",
            "LogonType": logon_type.to_string(),
            "ProcessId": "0x2c4",
            "ProcessName": r"C:\Windows\System32\lsass.exe",
            "Status": status,
            "SubStatus": sub_status,
            "SubjectDomainName": domain,
            "SubjectLogonId": "0x3E7",
            "SubjectUserName": format!("{}$", entity.hostname),
            "SubjectUserSid": "S-1-5-18",
            "TargetDomainName": domain,
            "TargetUserName": short_user,
            "TargetUserSid": "S-1-0-0",
            "TransmittedServices": "-",
            "WorkstationName": src_ws,
        });
        let rendered = format!(
            "An account failed to log on. Account For Which Logon Failed: Account Name={short_user} Account Domain={domain} Logon Type={logon_type} Failure Reason={reason} Status={status} SubStatus={sub_status} Caller Process=C:\\Windows\\System32\\lsass.exe Workstation={src_ws} Source Network Address={src_ip}:{src_port}."
        );
        self.build_enterprise_event(
            ts,
            &entity.fqdn(),
            4625,
            12544,
            "Logon",
            rendered,
            event_data,
            &["Audit Failure"],
            &format!("failed logon {short_user} from {src_ip}"),
            rng,
        )
    }

    fn enterprise_process_create_4688(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        rng: &mut impl Rng,
    ) -> Event {
        let short_user = entity.user.split('\\').next_back().unwrap_or(&entity.user);
        let domain = entity.domain.to_uppercase();
        let subj_sid = Self::sid_for(short_user);
        let job_id = rng.random_range(10_000u32..999_999);
        let sess_hex = format!("{:08x}", rng.random::<u32>());
        let (proc_path, parent_path, cmdline) = match rng.random_range(0u8..4) {
            0 => (
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                r"C:\Windows\CCM\CcmExec.exe",
                format!(
                    r#""C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "\\corp.local\SysVol\corp.local\Policies\{{31B2F340-016D-11D2-945F-00C04FB984F9}}\Machine\Scripts\Compliance_{job_id}.ps1" -Host "{}" -Session "{sess_hex}""#,
                    entity.fqdn()
                ),
            ),
            1 => (
                r"C:\Program Files\dotnet\dotnet.exe",
                r"C:\Windows\System32\inetsrv\w3wp.exe",
                format!(
                    r#""C:\Program Files\dotnet\dotnet.exe" exec "C:\inetpub\wwwroot\CorpOrderService\Corp.Orders.Worker.dll" --environment Production --urls "https://0.0.0.0:8443" --worker-id "{sess_hex}""#
                ),
            ),
            2 => (
                r"C:\Program Files\Java\jdk-21.0.5\bin\java.exe",
                r"C:\Windows\System32\services.exe",
                format!(
                    r#""C:\Program Files\Java\jdk-21.0.5\bin\java.exe" -Xms2g -Xmx8g -XX:+UseG1GC -cp "C:\Apps\Ledger\lib\spring-boot-3.3.5.jar;C:\Apps\Ledger\lib\ledger-core-2.9.0.jar" com.corp.ledger.BatchProcessor --job-id={job_id} --host={}"#,
                    entity.hostname
                ),
            ),
            _ => (
                r"C:\Windows\System32\gpupdate.exe",
                r"C:\Windows\System32\svchost.exe",
                r"C:\Windows\System32\gpupdate.exe /target:computer /wait:0 /force /logoff:false"
                    .to_string(),
            ),
        };
        let new_pid = format!("0x{:X}", rng.random_range(1_200u32..48_000));
        let parent_pid = format!("0x{:X}", rng.random_range(300u32..1_199));
        let logon_id = format!("0x{:X}", rng.random_range(0x100000u32..0xFFFFFFF));

        let event_data = serde_json::json!({
            "CommandLine": cmdline,
            "MandatoryLabel": "S-1-16-12288",
            "NewProcessId": new_pid,
            "NewProcessName": proc_path,
            "ParentProcessName": parent_path,
            "ProcessId": parent_pid,
            "SubjectDomainName": domain,
            "SubjectLogonId": logon_id,
            "SubjectUserName": short_user,
            "SubjectUserSid": subj_sid,
            "TargetDomainName": "-",
            "TargetLogonId": "0x0",
            "TargetUserName": "-",
            "TargetUserSid": "S-1-0-0",
            "TokenElevationType": "%%1937",
        });
        let rendered = format!(
            "A new process has been created. Creator Subject: Security ID={subj_sid} Account Name={short_user} Account Domain={domain} Logon ID={logon_id}. Process Information: New Process ID={new_pid} New Process Name={proc_path} Token Elevation Type=%%1937 Mandatory Label=S-1-16-12288 Creator Process ID={parent_pid} Creator Process Name={parent_path}."
        );
        self.build_enterprise_event(
            ts,
            &entity.fqdn(),
            4688,
            13312,
            "Process Creation",
            rendered,
            event_data,
            &["Audit Success"],
            proc_path.rsplit('\\').next().unwrap_or(proc_path),
            rng,
        )
    }

    fn enterprise_kerberos_tgs_4769(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        rng: &mut impl Rng,
    ) -> Event {
        const SPNS: &[&str] = &[
            "HTTP/intranet.corp.local",
            "cifs/SRV-FILE01.corp.local",
            "MSSQLSvc/SRV-DB01.corp.local:1433",
            "LDAP/DC-01.corp.local",
            "HOST/SRV-APP01.corp.local",
        ];
        let short_user = entity.user.split('\\').next_back().unwrap_or(&entity.user);
        let spn = SPNS[rng.random_range(0..SPNS.len())];
        let service_sid = Self::sid_for(spn);
        let logon_guid = Self::format_guid(rng);
        let src_port = rng.random_range(49152u16..65535);
        let dc = "DC-01.corp.local";

        let event_data = serde_json::json!({
            "TargetUserName": format!("{short_user}@CORP.LOCAL"),
            "TargetDomainName": "CORP.LOCAL",
            "ServiceName": spn,
            "ServiceSid": service_sid,
            "TicketOptions": "0x40810000",
            "TicketEncryptionType": "0x12",
            "IpAddress": format!("::ffff:{}", entity.ip),
            "IpPort": src_port.to_string(),
            "WorkstationName": entity.hostname,
            "Status": "0x0",
            "LogonGuid": logon_guid,
            "TransmittedServices": "-",
        });
        let rendered = format!(
            "A Kerberos service ticket was requested. Account Information: Account Name={short_user}@CORP.LOCAL Account Domain=CORP.LOCAL Logon GUID={logon_guid}. Service Information: Service Name={spn} Service ID={service_sid}. Network Information: Client Address=::ffff:{} Client Port={src_port}. Ticket Options=0x40810000 Ticket Encryption Type=0x12 Failure Code=0x0.",
            entity.ip
        );
        self.build_enterprise_event(
            ts,
            dc,
            4769,
            14337,
            "Kerberos Service Ticket Operations",
            rendered,
            event_data,
            &["Audit Success"],
            &format!("tgs {short_user} -> {spn}"),
            rng,
        )
    }

    fn enterprise_special_privs_4672(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        rng: &mut impl Rng,
    ) -> Event {
        let short_user = entity.user.split('\\').next_back().unwrap_or(&entity.user);
        let domain = entity.domain.to_uppercase();
        let subj_sid = Self::sid_for(short_user);
        let logon_id = format!("0x{:X}", rng.random_range(0x100000u32..0xFFFFFFF));
        let privs = "SeSecurityPrivilege SeBackupPrivilege SeRestorePrivilege SeTakeOwnershipPrivilege SeDebugPrivilege SeSystemEnvironmentPrivilege SeLoadDriverPrivilege SeImpersonatePrivilege SeDelegateSessionUserImpersonatePrivilege SeEnableDelegationPrivilege";

        let event_data = serde_json::json!({
            "SubjectDomainName": domain,
            "SubjectLogonId": logon_id,
            "SubjectUserName": short_user,
            "SubjectUserSid": subj_sid,
            "PrivilegeList": privs,
        });
        let rendered = format!(
            "Special privileges assigned to new logon. Subject: Security ID={subj_sid} Account Name={short_user} Account Domain={domain} Logon ID={logon_id}. Privileges: {privs}."
        );
        self.build_enterprise_event(
            ts,
            &entity.fqdn(),
            4672,
            12548,
            "Special Logon",
            rendered,
            event_data,
            &["Audit Success"],
            &format!("privs {short_user}"),
            rng,
        )
    }

    fn enterprise_logoff_4634(
        &self,
        ts: DateTime<Utc>,
        entity: &Entity,
        rng: &mut impl Rng,
    ) -> Event {
        let short_user = entity.user.split('\\').next_back().unwrap_or(&entity.user);
        let domain = entity.domain.to_uppercase();
        let target_sid = Self::sid_for(short_user);
        let target_logon_id = format!("0x{:X}", rng.random_range(0x100000u32..0xFFFFFFF));

        let event_data = serde_json::json!({
            "LogonType": "3",
            "TargetDomainName": domain,
            "TargetLogonId": target_logon_id,
            "TargetUserName": short_user,
            "TargetUserSid": target_sid,
        });
        let rendered = format!(
            "An account was logged off. Subject: Security ID={target_sid} Account Name={short_user} Account Domain={domain} Logon ID={target_logon_id} Logon Type=3. This event is generated when a logon session is destroyed on {}.",
            entity.fqdn()
        );
        self.build_enterprise_event(
            ts,
            &entity.fqdn(),
            4634,
            12545,
            "Logoff",
            rendered,
            event_data,
            &["Audit Success"],
            &format!("logoff {short_user}"),
            rng,
        )
    }
}

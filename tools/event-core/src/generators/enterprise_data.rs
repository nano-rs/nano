//! Enterprise S3 Server Access, Microsoft 365, and Linux auditd generators.
//!
//! Each generator emits exact wire payloads accepted by the production VRL parsers:
//! - `AwsS3AccessGenerator` (`source_type = "aws_s3_access"`) -> `deploy/parsers-ocsf/aws_s3_access/parser.yaml` (OCSF `6003`)
//! - `Microsoft365Generator` (`source_type = "microsoft_365"`) -> `deploy/parsers-ocsf/microsoft_365/parser.yaml` (OCSF `6006` / `6003`)
//! - `LinuxAuditdGenerator` (`source_type = "linux_auditd"`) -> `deploy/parsers-ocsf/linux_auditd/parser.yaml` (OCSF `1001` / `1007`)
//!
//! **Dormant-account invariant**: `svc_legacy_archive` NEVER appears in any baseline
//! event produced by these generators — it remains silent across multi-day backfills
//! and only wakes up in Scenario 12 (`endpoint_persistence_ransomware_and_s3_exfil`).

use chrono::{DateTime, Utc};
use rand::Rng;

use crate::entity::Entity;
use crate::event::Event;

// =============================================================================
// AWS S3 Server Access Logs (`aws_s3_access` -> OCSF 6003)
// =============================================================================

const S3_BUCKET_OWNER: &str = "79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be";

const S3_ROUTINE_CALLS: &[(&str, &str, &str, &str, &str)] = &[
    (
        "acme-prod-data",
        "arn:aws:iam::811596193553:role/billing-app",
        "10.2.20.1",
        "REST.GET.OBJECT",
        "reports/daily/summary.csv",
    ),
    (
        "acme-prod-data",
        "arn:aws:iam::811596193553:role/billing-app",
        "10.2.20.2",
        "REST.PUT.OBJECT",
        "reports/daily/invoice_batch.parquet",
    ),
    (
        "acme-artifacts",
        "arn:aws:iam::811596193553:role/deploy-pipeline",
        "10.2.20.4",
        "REST.GET.OBJECT",
        "releases/app-v2.7.tar.gz",
    ),
    (
        "acme-audit-logs",
        "arn:aws:iam::811596193553:role/log-shipper",
        "10.2.20.5",
        "REST.PUT.OBJECT",
        "logs/2026/app.ndjson.gz",
    ),
];

#[derive(Default)]
pub struct AwsS3AccessGenerator;

impl AwsS3AccessGenerator {
    pub fn new() -> Self {
        Self
    }

    /// Generate a routine low-volume S3 Server Access log event (`class_uid = 6003`).
    pub fn generate(&self, ts: DateTime<Utc>, _entity: &Entity, rng: &mut impl Rng) -> Event {
        let (bucket, requester, remote_ip, operation, key) =
            S3_ROUTINE_CALLS[rng.random_range(0..S3_ROUTINE_CALLS.len())];
        let method = if operation.contains("PUT") {
            "PUT"
        } else {
            "GET"
        };
        let bytes = rng.random_range(2_048u64..131_072);
        self.generate_scripted(
            ts,
            bucket,
            remote_ip,
            requester,
            operation,
            key,
            method,
            200,
            bytes,
            "aws-sdk-go/1.50.0",
            rng,
        )
    }

    /// Build a space-delimited S3 Server Access Log line matching `aws_s3_access/parser.yaml`.
    #[allow(clippy::too_many_arguments)]
    pub fn generate_scripted(
        &self,
        ts: DateTime<Utc>,
        bucket: &str,
        remote_ip: &str,
        requester: &str,
        operation: &str,
        key: &str,
        http_method: &str,
        http_status: u16,
        bytes_sent: u64,
        user_agent: &str,
        rng: &mut impl Rng,
    ) -> Event {
        let s3_time = ts.format("%d/%b/%Y:%H:%M:%S +0000").to_string();
        let req_id = format!("{:016X}", rng.random::<u64>());
        let total_ms = rng.random_range(12u32..140);
        let tat_ms = total_ms.saturating_sub(2);
        let line = format!(
            "{S3_BUCKET_OWNER} {bucket} [{s3_time}] {remote_ip} {requester} {req_id} {operation} {key} \"{http_method} /{key} HTTP/1.1\" {http_status} - {bytes_sent} {bytes_sent} {total_ms} {tat_ms} \"-\" \"{user_agent}\" -"
        );
        Event {
            message: line,
            timestamp: ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "aws_s3_access".to_string(),
            display_label: format!("[s3_access] {operation} {bucket}/{key}"),
        }
    }
}

// =============================================================================
// Microsoft 365 Management Activity (`microsoft_365` -> OCSF 6006 / 6003)
// =============================================================================

const M365_ORG_ID: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";

const M365_ROUTINE_FILES: &[(&str, &str, &str, &str)] = &[
    (
        "SharePoint",
        "FileAccessed",
        "Quarterly_Roadmap.docx",
        "docx",
    ),
    (
        "SharePoint",
        "FileModified",
        "Team_Schedule.xlsx",
        "xlsx",
    ),
    (
        "OneDrive",
        "FileUploaded",
        "Architecture_Notes.pdf",
        "pdf",
    ),
    (
        "SharePoint",
        "FileDownloaded",
        "Onboarding_Guide.pdf",
        "pdf",
    ),
];

#[derive(Default)]
pub struct Microsoft365Generator;

impl Microsoft365Generator {
    pub fn new() -> Self {
        Self
    }

    /// Generate a routine low-volume SharePoint/OneDrive/Exchange event.
    pub fn generate(&self, ts: DateTime<Utc>, entity: &Entity, rng: &mut impl Rng) -> Event {
        let user_base = entity
            .user
            .split('\\')
            .next_back()
            .unwrap_or("jdoe")
            .to_ascii_lowercase();
        let upn = format!("{user_base}@corp.example");

        if rng.random_bool(0.20) {
            return self.generate_exchange_access(ts, &upn, "73.162.10.50", rng);
        }

        let (workload, op, fname, ext) =
            M365_ROUTINE_FILES[rng.random_range(0..M365_ROUTINE_FILES.len())];
        self.generate_scripted_file(
            ts,
            workload,
            op,
            &upn,
            "73.162.10.50",
            fname,
            ext,
            "https://acme.sharepoint.com/sites/engineering/",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0",
            rng,
        )
    }

    /// Build a SharePoint/OneDrive file event (`class_uid = 6006`).
    #[allow(clippy::too_many_arguments)]
    pub fn generate_scripted_file(
        &self,
        ts: DateTime<Utc>,
        workload: &str,
        operation: &str,
        user_id: &str,
        client_ip: &str,
        file_name: &str,
        file_ext: &str,
        site_url: &str,
        user_agent: &str,
        rng: &mut impl Rng,
    ) -> Event {
        let evt_id = format!(
            "{:08x}-{:04x}-4{:03x}-8{:03x}-{:012x}",
            rng.random::<u32>(),
            rng.random::<u16>(),
            rng.random::<u16>() & 0x0fff,
            rng.random::<u16>() & 0x0fff,
            rng.random::<u64>() & 0x0000_ffff_ffff_ffff
        );
        let obj_id = format!("{site_url}Shared Documents/{file_name}");
        let payload = serde_json::json!({
            "CreationTime": ts.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            "Id": evt_id,
            "Operation": operation,
            "OrganizationId": M365_ORG_ID,
            "RecordType": 6,
            "ResultStatus": "Succeeded",
            "UserKey": format!("i:0h.f|membership|{user_id}"),
            "UserType": 0,
            "Version": 1,
            "Workload": workload,
            "ClientIP": client_ip,
            "ObjectId": obj_id,
            "UserId": user_id,
            "EventSource": workload,
            "ItemType": "File",
            "SourceFileName": file_name,
            "SourceFileExtension": file_ext,
            "SourceRelativeUrl": "Shared Documents",
            "SiteUrl": site_url,
            "UserAgent": user_agent,
        });

        Event {
            message: serde_json::to_string(&payload).unwrap(),
            timestamp: ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "microsoft_365".to_string(),
            display_label: format!("[m365] {user_id} {operation} {file_name}"),
        }
    }

    fn generate_exchange_access(
        &self,
        ts: DateTime<Utc>,
        user_id: &str,
        client_ip: &str,
        rng: &mut impl Rng,
    ) -> Event {
        let evt_id = format!(
            "{:08x}-{:04x}-4{:03x}-9{:03x}-{:012x}",
            rng.random::<u32>(),
            rng.random::<u16>(),
            rng.random::<u16>() & 0x0fff,
            rng.random::<u16>() & 0x0fff,
            rng.random::<u64>() & 0x0000_ffff_ffff_ffff
        );
        let payload = serde_json::json!({
            "CreationTime": ts.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            "Id": evt_id,
            "Operation": "MailItemsAccessed",
            "OrganizationId": M365_ORG_ID,
            "RecordType": 50,
            "ResultStatus": "Succeeded",
            "UserKey": format!("10032000{:08X}", rng.random::<u32>()),
            "UserType": 0,
            "Workload": "Exchange",
            "ClientIP": client_ip,
            "ObjectId": format!("corp.example/Users/{user_id}"),
            "UserId": user_id,
            "MailboxOwnerUPN": user_id,
            "ExternalAccess": false,
            "ClientInfoString": "Client=REST;Client=RESTSystem",
        });

        Event {
            message: serde_json::to_string(&payload).unwrap(),
            timestamp: ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "microsoft_365".to_string(),
            display_label: format!("[m365] {user_id} MailItemsAccessed"),
        }
    }
}

// =============================================================================
// Linux auditd (`linux_auditd` -> OCSF 1001 / 1007)
// =============================================================================

const ROUTINE_AUDIT_PATHS: &[(&str, &str)] = &[
    ("/etc/hosts", "NORMAL"),
    ("/etc/resolv.conf", "NORMAL"),
    ("/var/log/syslog", "NORMAL"),
    ("/opt/app/config/application.yml", "NORMAL"),
    ("/tmp/healthcheck.tmp", "CREATE"),
];

#[derive(Default)]
pub struct LinuxAuditdGenerator;

impl LinuxAuditdGenerator {
    pub fn new() -> Self {
        Self
    }

    /// Generate a routine Linux auditd `type=PATH` (`class_uid = 1001`) event.
    pub fn generate(&self, ts: DateTime<Utc>, _entity: &Entity, rng: &mut impl Rng) -> Event {
        let host_num = rng.random_range(1u32..=16);
        let node = format!("app-lnx-{host_num:03}.corp.local");
        let (path, nametype) =
            ROUTINE_AUDIT_PATHS[rng.random_range(0..ROUTINE_AUDIT_PATHS.len())];
        self.generate_path_event(ts, &node, path, nametype, rng)
    }

    /// Build a `linux_auditd` `type=PATH` event (`class_uid = 1001` File System Activity).
    pub fn generate_path_event(
        &self,
        ts: DateTime<Utc>,
        node: &str,
        path: &str,
        nametype: &str,
        rng: &mut impl Rng,
    ) -> Event {
        let epoch = ts.timestamp();
        let ms = ts.timestamp_subsec_millis();
        let serial = rng.random_range(1000u32..999_999);
        let inode = rng.random_range(1000u32..999_999);
        let line = format!(
            "node={node} type=PATH msg=audit({epoch}.{ms:03}:{serial}): item=0 name=\"{path}\" inode={inode} dev=fd:01 mode=0100640 ouid=0 ogid=0 rdev=00:00 nametype={nametype}"
        );
        Event {
            message: line,
            timestamp: ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "linux_auditd".to_string(),
            display_label: format!("[auditd:PATH] {node} {path}"),
        }
    }

    /// Build a `linux_auditd` `type=SYSCALL` event (`class_uid = 1007` Process Activity).
    #[allow(clippy::too_many_arguments)]
    pub fn generate_syscall_event(
        &self,
        ts: DateTime<Utc>,
        node: &str,
        syscall: u32,
        pid: u32,
        ppid: u32,
        auid: u32,
        comm: &str,
        exe: &str,
        key: &str,
        rng: &mut impl Rng,
    ) -> Event {
        let epoch = ts.timestamp();
        let ms = ts.timestamp_subsec_millis();
        let serial = rng.random_range(1000u32..999_999);
        let line = format!(
            "node={node} type=SYSCALL msg=audit({epoch}.{ms:03}:{serial}): arch=c000003e syscall={syscall} success=yes exit=3 items=1 ppid={ppid} pid={pid} auid={auid} uid=1000 gid=1000 euid=1000 tty=(none) ses=4 comm=\"{comm}\" exe=\"{exe}\" key=\"{key}\""
        );
        Event {
            message: line,
            timestamp: ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            source_type: "linux_auditd".to_string(),
            display_label: format!("[auditd:SYSCALL] {node} {comm}"),
        }
    }
}

// SPDX-License-Identifier: AGPL-3.0-or-later

//! Native `nanostore` Agent Lane Executor, SQL Sandbox & Live OCSF 1.10.0 Skill Pack (NAN-6024).
//!
//! Provides an isolated execution lane for automated AI agents (Claude Code, Codex, MCP clients)
//! querying `NanoOcsfBackend` directly over `OCSF-Seg v1` segments with ZERO ClickHouse dependency:
//!
//! 1. **Resource Isolation (`AgentLaneExecutor` + `AgentLaneQuota`)**:
//!    - Dedicated bounded concurrency semaphore (`max_concurrent_queries`), completely isolated from
//!      the interactive human search `AdmissionController` so runaway agents can NEVER starve UI users.
//!    - Sliding-window per-token QPM rate limiter (`max_queries_per_minute` -> `429 Too Many Requests`).
//!    - Hard row cap (`max_rows`), hard query timeout (`timeout_secs`), and DuckDB memory/thread caps
//!      (`max_memory_mb`, `duckdb_threads`).
//!    - Clean mapping to Enterprise `QuotaTier` presets (`Low`, `Standard`, `Elevated`, `High`, `Custom`).
//! 2. **Strictly Read-Only DuckDB SQL Sandbox (`validate_agentlane_sql` + `execute_sql`)**:
//!    - Token-aware SQL guard rejecting DDL/DML/session/extension keywords (`INSERT`, `UPDATE`, `DELETE`,
//!      `DROP`, `ALTER`, `CREATE`, `ATTACH`, `COPY`, `PRAGMA`, `SET`, `LOAD`, `INSTALL`, `CALL`, etc.),
//!      comments, multi-statement `;`, external file/URL table functions (`read_csv`, `read_parquet`,
//!      `httpfs`, `glob`, `ocsf_stream_arrow`, etc.), replacement-scan file paths, and non-allowlisted
//!      tables/schemas.
//!    - Executes inside a locked-down in-memory MIT DuckDB instance (`enable_external_access = false`,
//!      capped `memory_limit`, capped `threads`, isolated NVMe spill directory) over materialized
//!      OCSF `1.10.0` views (`ocsf_events` + per-class views) with fail-closed `ScopeSet` RBAC.
//! 3. **Live OCSF `1.10.0` Schema & Agent Skill Pack (`build_live_schema`)**:
//!    - Header-only `O(segments)` inspection of live `nanostore` segments reporting active `source_types`,
//!      active OCSF `1.10.0` `class_uid`s & row counts, time coverage, promoted hot columns, DuckDB
//!      view catalog, active quota caps, and a ready-to-drop `SKILL.md` + JSON examples pack.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use nano_spool::arrow::datatypes::{DataType, Field, Schema};
use nano_spool::query::gear2_duckdb::{
    ensure_cold_parquet_cached_pinned_gated, global_duckdb_concurrency_gate, prune_cold_segments,
    shared_cold_lru_cache, stream_cold_parquet_records, trim_duckdb_allocator,
    DuckDbExecutionPermit,
};
use nano_spool::query::{
    build_arrow_batch, record_batches_to_rows_limited, ColumnBuffer, DuckDbConfig, DuckDbExecutor,
};
use nano_spool::storage::entity_directory::{
    configured_entity_dir_max_lease_age_ms, is_fdr_aidmaster_source_name, ExportedIdentityLease,
    ExportedSensorBinding,
};
use nano_spool::storage::live_store::read_stripe_records;
use nano_spool::storage::{LiveStoreSnapshot, SegmentReader};
use nano_spool::types::{OcsfRecord, RbacScope};
use nanosiem_core::auth::ScopeSet;
use nanosiem_core::search::QueryWarningOutput;
use nanosiem_core::{SearchRequest, SearchResponse, TimeRangeInput};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;
use tokio::sync::Semaphore;

use super::adapter::{
    finding_origin_visible_record, resolve_time_range_ms,
};
use super::backend::NanoOcsfBackend;
use super::fields::format_epoch_ms_rfc3339;

/// Schema format version for native Agent Lane schema & skill pack responses.
pub const AGENTLANE_SCHEMA_FORMAT: &str = "nano-agentlane-native-schema/1";

/// Canonical OCSF version advertised by the native Agent Lane & Skill Pack.
pub const AGENTLANE_OCSF_VERSION: &str = "1.10.0";

/// Default maximum rows materialized from `nanostore` segments into one isolated DuckDB SQL query.
pub const DEFAULT_MAX_SQL_SCAN_ROWS: usize = 250_000;

/// Maximum dynamic scalar columns added on top of the canonical promoted OCSF `1.10.0` columns.
const MAX_EXTRA_DYNAMIC_COLUMNS: usize = 128;

/// Maximum characters allowed in a single Agent Lane SQL query payload.
const MAX_SQL_LENGTH_BYTES: usize = 32 * 1024;

/// Maximum distinct principal buckets tracked in the sliding-window rate limiter before stale pruning.
const MAX_TRACKED_PRINCIPALS: usize = 4096;

/// Canonical OCSF `1.10.0` view definitions materialized inside the locked-down DuckDB sandbox.
#[derive(Debug, Clone, Copy)]
pub struct OcsfViewDef {
    pub name: &'static str,
    pub class_uid: Option<u32>,
    pub class_name: &'static str,
    pub description: &'static str,
    pub key_fields: &'static [&'static str],
}

pub const OCSF_VIEWS: &[OcsfViewDef] = &[
    OcsfViewDef {
        name: "ocsf_events",
        class_uid: None,
        class_name: "All OCSF Events",
        description: "Unified read-only view of all RBAC-permitted OCSF 1.10.0 events across every class",
        key_fields: &[
            "timestamp",
            "class_uid",
            "category_uid",
            "activity_id",
            "severity_id",
            "status_id",
            "source_type",
            "device.hostname",
            "actor.user.name",
            "user.name",
            "src_endpoint.ip",
            "dst_endpoint.ip",
        ],
    },
    OcsfViewDef {
        name: "ocsf_file_activity",
        class_uid: Some(1001),
        class_name: "File System Activity",
        description: "File create/read/modify/delete events (OCSF class_uid = 1001)",
        key_fields: &[
            "device.hostname",
            "actor.user.name",
            "actor.process.name",
            "file.name",
            "file.path",
            "file.hashes.sha256",
            "activity_id",
        ],
    },
    OcsfViewDef {
        name: "ocsf_module_activity",
        class_uid: Some(1005),
        class_name: "Module Activity",
        description: "DLL / shared library load events (OCSF class_uid = 1005)",
        key_fields: &[
            "device.hostname",
            "actor.user.name",
            "process.name",
            "file.path",
            "file.hashes.sha256",
        ],
    },
    OcsfViewDef {
        name: "ocsf_process_activity",
        class_uid: Some(1007),
        class_name: "Process Activity",
        description: "Process launch/terminate/inject events (OCSF class_uid = 1007)",
        key_fields: &[
            "device.hostname",
            "actor.user.name",
            "process.name",
            "process.pid",
            "process.cmd_line",
            "process.file.path",
            "process.file.hashes.sha256",
            "process.parent_process.name",
            "process.parent_process.cmd_line",
        ],
    },
    OcsfViewDef {
        name: "ocsf_detection_finding",
        class_uid: Some(2004),
        class_name: "Detection Finding",
        description: "SIEM detection alerts and security findings (OCSF class_uid = 2004)",
        key_fields: &[
            "finding_info.uid",
            "finding_info.title",
            "severity_id",
            "status_id",
            "risk_score",
            "device.hostname",
            "actor.user.name",
            "src_endpoint.ip",
        ],
    },
    OcsfViewDef {
        name: "ocsf_authentication",
        class_uid: Some(3002),
        class_name: "Authentication",
        description: "Logon, logoff, and auth failure events (OCSF class_uid = 3002; account is user.name)",
        key_fields: &[
            "user.name",
            "user.uid",
            "user.domain",
            "status_id",
            "activity_id",
            "logon_type_id",
            "src_endpoint.ip",
            "dst_endpoint.ip",
            "device.hostname",
        ],
    },
    OcsfViewDef {
        name: "ocsf_authorize_session",
        class_uid: Some(3003),
        class_name: "Authorize Session",
        description: "Session / privilege / group authorization events (OCSF class_uid = 3003)",
        key_fields: &[
            "user.name",
            "user.uid",
            "status_id",
            "src_endpoint.ip",
            "device.hostname",
        ],
    },
    OcsfViewDef {
        name: "ocsf_network_activity",
        class_uid: Some(4001),
        class_name: "Network Activity",
        description: "Network flow and firewall connection events (OCSF class_uid = 4001)",
        key_fields: &[
            "src_endpoint.ip",
            "src_endpoint.port",
            "dst_endpoint.ip",
            "dst_endpoint.port",
            "connection_info.protocol_name",
            "connection_info.direction_id",
            "disposition_id",
            "action_id",
            "traffic.bytes_in",
            "traffic.bytes_out",
        ],
    },
    OcsfViewDef {
        name: "ocsf_http_activity",
        class_uid: Some(4002),
        class_name: "HTTP Activity",
        description: "HTTP/HTTPS web proxy and server events (OCSF class_uid = 4002)",
        key_fields: &[
            "src_endpoint.ip",
            "dst_endpoint.ip",
            "http_request.http_method",
            "http_request.url.hostname",
            "http_request.url.url_string",
            "http_request.user_agent",
            "http_response.code",
            "disposition_id",
        ],
    },
    OcsfViewDef {
        name: "ocsf_dns_activity",
        class_uid: Some(4003),
        class_name: "DNS Activity",
        description: "DNS queries and responses (OCSF class_uid = 4003)",
        key_fields: &[
            "src_endpoint.ip",
            "dst_endpoint.ip",
            "query.hostname",
            "query.type",
            "rcode_id",
            "disposition_id",
        ],
    },
    OcsfViewDef {
        name: "ocsf_api_activity",
        class_uid: Some(6003),
        class_name: "API Activity",
        description: "Cloud / SaaS control-plane API audit events (OCSF class_uid = 6003)",
        key_fields: &[
            "actor.user.name",
            "api.operation",
            "api.service.name",
            "cloud.provider",
            "cloud.region",
            "cloud.account.uid",
            "src_endpoint.ip",
            "status_id",
        ],
    },
    OcsfViewDef {
        name: "ocsf_registry_key_activity",
        class_uid: Some(201001),
        class_name: "Windows Registry Key Activity",
        description: "Windows registry key creation/modification/deletion (OCSF class_uid = 201001)",
        key_fields: &[
            "device.hostname",
            "actor.user.name",
            "actor.process.name",
            "activity_id",
        ],
    },
    OcsfViewDef {
        name: "ocsf_registry_value_activity",
        class_uid: Some(201002),
        class_name: "Windows Registry Value Activity",
        description: "Windows registry value modification events (OCSF class_uid = 201002)",
        key_fields: &[
            "device.hostname",
            "actor.user.name",
            "actor.process.name",
            "activity_id",
        ],
    },
];

/// Read-only Entity Directory DuckDB view name for priority-resolved IP lease timelines
/// (requires `enrichments:view`; RBAC-filtered and GDPR-redacted).
pub const ENTITY_DIRECTORY_LEASES_VIEW: &str = "entity_directory_leases";

/// Read-only Entity Directory DuckDB view name for endpoint sensor / CrowdStrike FDR aidmaster
/// bindings (requires `enrichments:view`; RBAC-filtered and GDPR-redacted).
pub const ENTITY_DIRECTORY_SENSORS_VIEW: &str = "entity_directory_sensors";

/// Read-only Entity Directory views materialized from `EntityDirectorySnapshot` inside the
/// locked-down Agent Lane DuckDB sandbox (gated on `enrichments:view`).
pub const ENTITY_DIRECTORY_VIEWS: &[OcsfViewDef] = &[
    OcsfViewDef {
        name: ENTITY_DIRECTORY_LEASES_VIEW,
        class_uid: None,
        class_name: "Entity Directory IP Leases",
        description: "RBAC-filtered, GDPR-redacted time-versioned IP-to-host/user lease eras with non-DHCP [-20m, +20m] reassignment confidence (requires enrichments:view)",
        key_fields: &[
            "ip",
            "hostname",
            "user",
            "source",
            "identity_source",
            "identity_confidence",
            "reassignment_suspected",
            "identity_gap_secs",
            "priority",
            "lease_start_ms",
            "valid_to_ms",
        ],
    },
    OcsfViewDef {
        name: ENTITY_DIRECTORY_SENSORS_VIEW,
        class_uid: None,
        class_name: "Entity Directory Sensors",
        description: "RBAC-filtered, GDPR-redacted endpoint sensor / CrowdStrike FDR aidmaster bindings (requires enrichments:view)",
        key_fields: &[
            "sensor_id",
            "hostname",
            "fqdn",
            "os_name",
            "source",
            "observed_at_ms",
            "is_fdr_aidmaster",
        ],
    },
];

/// Canonical promoted OCSF `1.10.0` column specification materialized in DuckDB `ocsf_events`.
#[derive(Debug, Clone, Copy)]
struct PromotedColSpec {
    name: &'static str,
    kind: PromotedColKind,
    category: &'static str,
    description: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PromotedColKind {
    Utf8,
    Int64,
    OptInt64,
}

impl PromotedColKind {
    fn duckdb_type(self) -> &'static str {
        match self {
            Self::Utf8 => "VARCHAR",
            Self::Int64 | Self::OptInt64 => "BIGINT",
        }
    }
}

const CANONICAL_PROMOTED_COLUMNS: &[PromotedColSpec] = &[
    PromotedColSpec {
        name: "id",
        kind: PromotedColKind::Utf8,
        category: "Envelope",
        description: "Canonical RFC 9562 UUIDv8 event identifier",
    },
    PromotedColSpec {
        name: "timestamp",
        kind: PromotedColKind::Utf8,
        category: "Time",
        description: "Event timestamp in ISO-8601 UTC (RFC 3339)",
    },
    PromotedColSpec {
        name: "event_time_ms",
        kind: PromotedColKind::Int64,
        category: "Time",
        description: "Event timestamp in Unix epoch milliseconds",
    },
    PromotedColSpec {
        name: "ingest_time_ms",
        kind: PromotedColKind::Int64,
        category: "Time",
        description: "Server ingest timestamp in Unix epoch milliseconds",
    },
    PromotedColSpec {
        name: "class_uid",
        kind: PromotedColKind::Int64,
        category: "Taxonomy",
        description: "OCSF 1.10.0 event class UID (e.g., 1007 Process, 3002 Auth, 4001 Network)",
    },
    PromotedColSpec {
        name: "category_uid",
        kind: PromotedColKind::OptInt64,
        category: "Taxonomy",
        description: "OCSF 1.10.0 category UID",
    },
    PromotedColSpec {
        name: "activity_id",
        kind: PromotedColKind::OptInt64,
        category: "Taxonomy",
        description: "OCSF 1.10.0 class-specific activity enum ID",
    },
    PromotedColSpec {
        name: "type_uid",
        kind: PromotedColKind::OptInt64,
        category: "Taxonomy",
        description: "OCSF 1.10.0 composite type UID (class_uid * 100 + activity_id)",
    },
    PromotedColSpec {
        name: "severity_id",
        kind: PromotedColKind::OptInt64,
        category: "Taxonomy",
        description: "OCSF 1.10.0 severity enum ID (1 Info .. 5 Critical, 6 Fatal)",
    },
    PromotedColSpec {
        name: "status_id",
        kind: PromotedColKind::OptInt64,
        category: "Outcome",
        description: "OCSF 1.10.0 status enum ID (1 Success, 2 Failure)",
    },
    PromotedColSpec {
        name: "disposition_id",
        kind: PromotedColKind::OptInt64,
        category: "Outcome",
        description: "OCSF 1.10.0 security control disposition ID (1 Allowed, 2 Blocked)",
    },
    PromotedColSpec {
        name: "action_id",
        kind: PromotedColKind::OptInt64,
        category: "Outcome",
        description: "OCSF 1.10.0 action enum ID (1 Allowed, 2 Denied)",
    },
    PromotedColSpec {
        name: "source_type",
        kind: PromotedColKind::Utf8,
        category: "Routing",
        description: "Logical ingestion parser / log source type",
    },
    PromotedColSpec {
        name: "ocsf_version",
        kind: PromotedColKind::Utf8,
        category: "Routing",
        description: "OCSF schema version stored in the segment (e.g. 1.10.0)",
    },
    PromotedColSpec {
        name: "metadata.log_source",
        kind: PromotedColKind::Utf8,
        category: "Routing",
        description: "OCSF metadata.log_source label",
    },
    PromotedColSpec {
        name: "metadata.product.name",
        kind: PromotedColKind::Utf8,
        category: "Routing",
        description: "Originating product name",
    },
    PromotedColSpec {
        name: "metadata.product.vendor_name",
        kind: PromotedColKind::Utf8,
        category: "Routing",
        description: "Originating product vendor",
    },
    PromotedColSpec {
        name: "metadata.uid",
        kind: PromotedColKind::Utf8,
        category: "Routing",
        description: "OCSF metadata.uid",
    },
    PromotedColSpec {
        name: "message",
        kind: PromotedColKind::Utf8,
        category: "Text",
        description: "Optional human-readable event message",
    },
    PromotedColSpec {
        name: "device.hostname",
        kind: PromotedColKind::Utf8,
        category: "Device",
        description: "Reporting endpoint hostname",
    },
    PromotedColSpec {
        name: "device.ip",
        kind: PromotedColKind::Utf8,
        category: "Device",
        description: "Reporting endpoint IP address",
    },
    PromotedColSpec {
        name: "device.os.name",
        kind: PromotedColKind::Utf8,
        category: "Device",
        description: "Reporting endpoint OS name",
    },
    PromotedColSpec {
        name: "actor.user.name",
        kind: PromotedColKind::Utf8,
        category: "Identity",
        description: "Initiating user on process/file/network/API events (NOT populated on class_uid=3002 auth)",
    },
    PromotedColSpec {
        name: "actor.user.uid",
        kind: PromotedColKind::Utf8,
        category: "Identity",
        description: "Initiating user UID / SID",
    },
    PromotedColSpec {
        name: "actor.user.domain",
        kind: PromotedColKind::Utf8,
        category: "Identity",
        description: "Initiating user domain",
    },
    PromotedColSpec {
        name: "actor.process.name",
        kind: PromotedColKind::Utf8,
        category: "Process",
        description: "Acting process name",
    },
    PromotedColSpec {
        name: "actor.process.cmd_line",
        kind: PromotedColKind::Utf8,
        category: "Process",
        description: "Acting process command line",
    },
    PromotedColSpec {
        name: "user.name",
        kind: PromotedColKind::Utf8,
        category: "Identity",
        description: "Target account name on Authentication (3002) and Authorize Session (3003) events",
    },
    PromotedColSpec {
        name: "user.uid",
        kind: PromotedColKind::Utf8,
        category: "Identity",
        description: "Target account UID / SID",
    },
    PromotedColSpec {
        name: "user.domain",
        kind: PromotedColKind::Utf8,
        category: "Identity",
        description: "Target account domain",
    },
    PromotedColSpec {
        name: "actor.user.email_addr",
        kind: PromotedColKind::Utf8,
        category: "Identity",
        description: "Acting user email address",
    },
    PromotedColSpec {
        name: "user.email_addr",
        kind: PromotedColKind::Utf8,
        category: "Identity",
        description: "Target account email address",
    },
    PromotedColSpec {
        name: "logon_type_id",
        kind: PromotedColKind::OptInt64,
        category: "Authentication",
        description: "OCSF logon type ID (2 Interactive, 3 Network, 8 Cleartext, 10 Remote Interactive)",
    },
    PromotedColSpec {
        name: "process.name",
        kind: PromotedColKind::Utf8,
        category: "Process",
        description: "Process executable name",
    },
    PromotedColSpec {
        name: "process.pid",
        kind: PromotedColKind::OptInt64,
        category: "Process",
        description: "Process OS PID",
    },
    PromotedColSpec {
        name: "process.cmd_line",
        kind: PromotedColKind::Utf8,
        category: "Process",
        description: "Full process command line",
    },
    PromotedColSpec {
        name: "process.file.path",
        kind: PromotedColKind::Utf8,
        category: "Process",
        description: "Process executable file path",
    },
    PromotedColSpec {
        name: "process.file.hashes.sha256",
        kind: PromotedColKind::Utf8,
        category: "Process",
        description: "Process executable SHA-256 hash",
    },
    PromotedColSpec {
        name: "process.file.hashes.md5",
        kind: PromotedColKind::Utf8,
        category: "Process",
        description: "Process executable MD5 hash",
    },
    PromotedColSpec {
        name: "process.file.hashes.sha1",
        kind: PromotedColKind::Utf8,
        category: "Process",
        description: "Process executable SHA-1 hash",
    },
    PromotedColSpec {
        name: "actor.process.file.hashes.sha256",
        kind: PromotedColKind::Utf8,
        category: "Process",
        description: "Acting process executable SHA-256 hash",
    },
    PromotedColSpec {
        name: "actor.process.file.hashes.md5",
        kind: PromotedColKind::Utf8,
        category: "Process",
        description: "Acting process executable MD5 hash",
    },
    PromotedColSpec {
        name: "actor.process.file.hashes.sha1",
        kind: PromotedColKind::Utf8,
        category: "Process",
        description: "Acting process executable SHA-1 hash",
    },
    PromotedColSpec {
        name: "process.parent_process.name",
        kind: PromotedColKind::Utf8,
        category: "Process",
        description: "Parent process executable name",
    },
    PromotedColSpec {
        name: "process.parent_process.cmd_line",
        kind: PromotedColKind::Utf8,
        category: "Process",
        description: "Parent process command line",
    },
    PromotedColSpec {
        name: "file.name",
        kind: PromotedColKind::Utf8,
        category: "File",
        description: "Target file basename",
    },
    PromotedColSpec {
        name: "file.path",
        kind: PromotedColKind::Utf8,
        category: "File",
        description: "Target file full path",
    },
    PromotedColSpec {
        name: "file.hashes.sha256",
        kind: PromotedColKind::Utf8,
        category: "File",
        description: "Target file SHA-256 hash",
    },
    PromotedColSpec {
        name: "file.hashes.md5",
        kind: PromotedColKind::Utf8,
        category: "File",
        description: "Target file MD5 hash",
    },
    PromotedColSpec {
        name: "file.hashes.sha1",
        kind: PromotedColKind::Utf8,
        category: "File",
        description: "Target file SHA-1 hash",
    },
    PromotedColSpec {
        name: "file.hashes.sha512",
        kind: PromotedColKind::Utf8,
        category: "File",
        description: "Target file SHA-512 hash",
    },
    PromotedColSpec {
        name: "file.hashes.value",
        kind: PromotedColKind::Utf8,
        category: "File",
        description: "Target file hash value (first of any algorithm)",
    },
    PromotedColSpec {
        name: "email.from",
        kind: PromotedColKind::Utf8,
        category: "Email",
        description: "Email sender address",
    },
    PromotedColSpec {
        name: "email.to",
        kind: PromotedColKind::Utf8,
        category: "Email",
        description: "Email recipient addresses (comma-separated)",
    },
    PromotedColSpec {
        name: "src_endpoint.ip",
        kind: PromotedColKind::Utf8,
        category: "Network",
        description: "Source endpoint IP address",
    },
    PromotedColSpec {
        name: "src_endpoint.hostname",
        kind: PromotedColKind::Utf8,
        category: "Network",
        description: "Source endpoint hostname",
    },
    PromotedColSpec {
        name: "src_endpoint.port",
        kind: PromotedColKind::OptInt64,
        category: "Network",
        description: "Source endpoint port",
    },
    PromotedColSpec {
        name: "dst_endpoint.ip",
        kind: PromotedColKind::Utf8,
        category: "Network",
        description: "Destination endpoint IP address",
    },
    PromotedColSpec {
        name: "dst_endpoint.hostname",
        kind: PromotedColKind::Utf8,
        category: "Network",
        description: "Destination endpoint hostname",
    },
    PromotedColSpec {
        name: "dst_endpoint.port",
        kind: PromotedColKind::OptInt64,
        category: "Network",
        description: "Destination endpoint port",
    },
    PromotedColSpec {
        name: "connection_info.protocol_name",
        kind: PromotedColKind::Utf8,
        category: "Network",
        description: "Transport protocol name (tcp, udp, icmp, ...)",
    },
    PromotedColSpec {
        name: "connection_info.direction_id",
        kind: PromotedColKind::OptInt64,
        category: "Network",
        description: "Connection direction ID (1 Inbound, 2 Outbound, 3 Lateral)",
    },
    PromotedColSpec {
        name: "traffic.bytes_in",
        kind: PromotedColKind::OptInt64,
        category: "Network",
        description: "Inbound bytes transferred",
    },
    PromotedColSpec {
        name: "traffic.bytes_out",
        kind: PromotedColKind::OptInt64,
        category: "Network",
        description: "Outbound bytes transferred",
    },
    PromotedColSpec {
        name: "http_request.http_method",
        kind: PromotedColKind::Utf8,
        category: "HTTP",
        description: "HTTP method (GET, POST, ...)",
    },
    PromotedColSpec {
        name: "http_request.url.hostname",
        kind: PromotedColKind::Utf8,
        category: "HTTP",
        description: "Requested HTTP URL hostname",
    },
    PromotedColSpec {
        name: "http_request.url.url_string",
        kind: PromotedColKind::Utf8,
        category: "HTTP",
        description: "Full requested HTTP URL string",
    },
    PromotedColSpec {
        name: "http_request.user_agent",
        kind: PromotedColKind::Utf8,
        category: "HTTP",
        description: "HTTP User-Agent header",
    },
    PromotedColSpec {
        name: "http_response.code",
        kind: PromotedColKind::OptInt64,
        category: "HTTP",
        description: "HTTP response status code",
    },
    PromotedColSpec {
        name: "query.hostname",
        kind: PromotedColKind::Utf8,
        category: "DNS",
        description: "DNS queried domain/hostname",
    },
    PromotedColSpec {
        name: "query.type",
        kind: PromotedColKind::Utf8,
        category: "DNS",
        description: "DNS record query type (A, AAAA, TXT, CNAME, ...)",
    },
    PromotedColSpec {
        name: "rcode_id",
        kind: PromotedColKind::OptInt64,
        category: "DNS",
        description: "DNS response code ID (0 NoError, 3 NXDomain, ...)",
    },
    PromotedColSpec {
        name: "api.operation",
        kind: PromotedColKind::Utf8,
        category: "Cloud/API",
        description: "Cloud / SaaS API operation name (e.g. AssumeRole, CreateAccessKey)",
    },
    PromotedColSpec {
        name: "api.service.name",
        kind: PromotedColKind::Utf8,
        category: "Cloud/API",
        description: "Cloud / SaaS API service name (e.g. sts, iam, s3)",
    },
    PromotedColSpec {
        name: "cloud.provider",
        kind: PromotedColKind::Utf8,
        category: "Cloud/API",
        description: "Cloud provider name (AWS, GCP, Azure, ...)",
    },
    PromotedColSpec {
        name: "cloud.region",
        kind: PromotedColKind::Utf8,
        category: "Cloud/API",
        description: "Cloud region identifier",
    },
    PromotedColSpec {
        name: "cloud.account.uid",
        kind: PromotedColKind::Utf8,
        category: "Cloud/API",
        description: "Cloud account / project / subscription identifier",
    },
    PromotedColSpec {
        name: "finding_info.uid",
        kind: PromotedColKind::Utf8,
        category: "Finding",
        description: "Detection rule or finding unique ID",
    },
    PromotedColSpec {
        name: "finding_info.title",
        kind: PromotedColKind::Utf8,
        category: "Finding",
        description: "Detection rule or finding title",
    },
    PromotedColSpec {
        name: "risk_score",
        kind: PromotedColKind::OptInt64,
        category: "Finding",
        description: "Numeric risk score on security findings",
    },
    PromotedColSpec {
        name: "raw_event_json",
        kind: PromotedColKind::Utf8,
        category: "Payload",
        description: "Complete nested OCSF 1.10.0 JSON document (query unpromoted fields via json_extract_string)",
    },
];

// ============================================================================
// Quota & Error Contracts
// ============================================================================

/// Enterprise-aligned quota tiers for the native Agent Lane executor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgentLaneQuotaTier {
    Low,
    #[default]
    Standard,
    Elevated,
    High,
}

impl AgentLaneQuotaTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Standard => "standard",
            Self::Elevated => "elevated",
            Self::High => "high",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "low" => Some(Self::Low),
            "standard" => Some(Self::Standard),
            "elevated" => Some(Self::Elevated),
            "high" => Some(Self::High),
            _ => None,
        }
    }

    /// Resolve the concrete resource budget for this preset tier.
    pub fn quota(self) -> AgentLaneQuota {
        match self {
            Self::Low => AgentLaneQuota {
                tier_name: "low".to_string(),
                max_concurrent_queries: 1,
                max_queries_per_minute: 10,
                max_rows: 500,
                timeout_secs: 15,
                max_memory_mb: 128,
                duckdb_threads: 1,
                max_scan_rows: 100_000,
            },
            Self::Standard => AgentLaneQuota {
                tier_name: "standard".to_string(),
                max_concurrent_queries: 2,
                max_queries_per_minute: 30,
                max_rows: 2_000,
                timeout_secs: 30,
                max_memory_mb: 256,
                duckdb_threads: 2,
                max_scan_rows: DEFAULT_MAX_SQL_SCAN_ROWS,
            },
            Self::Elevated => AgentLaneQuota {
                tier_name: "elevated".to_string(),
                max_concurrent_queries: 4,
                max_queries_per_minute: 60,
                max_rows: 5_000,
                timeout_secs: 45,
                max_memory_mb: 512,
                duckdb_threads: 2,
                max_scan_rows: 500_000,
            },
            Self::High => AgentLaneQuota {
                tier_name: "high".to_string(),
                max_concurrent_queries: 6,
                max_queries_per_minute: 120,
                max_rows: 10_000,
                timeout_secs: 60,
                max_memory_mb: 1024,
                duckdb_threads: 4,
                max_scan_rows: 1_000_000,
            },
        }
    }
}

#[cfg(feature = "enterprise")]
impl From<nanosiem_enterprise::agentlane::sql::QuotaTier> for AgentLaneQuotaTier {
    fn from(tier: nanosiem_enterprise::agentlane::sql::QuotaTier) -> Self {
        match tier {
            nanosiem_enterprise::agentlane::sql::QuotaTier::Low => Self::Low,
            nanosiem_enterprise::agentlane::sql::QuotaTier::Standard => Self::Standard,
            nanosiem_enterprise::agentlane::sql::QuotaTier::High => Self::High,
        }
    }
}

/// Bounded resource budget enforced by [`AgentLaneExecutor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AgentLaneQuota {
    /// Preset tier label (`low`, `standard`, `elevated`, `high`, or `custom`).
    pub tier_name: String,
    /// Hard concurrency ceiling enforced by the isolated Agent Lane semaphore.
    pub max_concurrent_queries: usize,
    /// Sliding-window 60-second query rate limit per token / credential principal.
    pub max_queries_per_minute: u32,
    /// Hard result-row ceiling for both nPL and DuckDB SQL queries.
    pub max_rows: usize,
    /// Hard wall-clock timeout in seconds per query.
    pub timeout_secs: u64,
    /// DuckDB `SET memory_limit = '<N>MB'` cap per isolated SQL execution.
    pub max_memory_mb: usize,
    /// DuckDB `SET threads = <N>` cap so agent analytics never starve interactive CPU cores.
    pub duckdb_threads: usize,
    /// Maximum source rows materialized into DuckDB per SQL query.
    pub max_scan_rows: usize,
}

impl Default for AgentLaneQuota {
    fn default() -> Self {
        AgentLaneQuotaTier::Standard.quota()
    }
}

impl AgentLaneQuota {
    /// Build a custom quota preset with safe non-zero bounds.
    pub fn custom(
        max_concurrent_queries: usize,
        max_queries_per_minute: u32,
        max_rows: usize,
        timeout_secs: u64,
        max_memory_mb: usize,
    ) -> Self {
        Self {
            tier_name: "custom".to_string(),
            max_concurrent_queries: max_concurrent_queries.clamp(1, 32),
            max_queries_per_minute: max_queries_per_minute.clamp(1, 6_000),
            max_rows: max_rows.clamp(1, 50_000),
            timeout_secs: timeout_secs.clamp(1, 300),
            max_memory_mb: max_memory_mb.clamp(32, 8192),
            duckdb_threads: 2,
            max_scan_rows: DEFAULT_MAX_SQL_SCAN_ROWS,
        }
    }

    /// Compute the safe maximum pre-DuckDB SQL scan rows for a container with `mem_mib` RAM
    /// so Phase-1 `OcsfRecord` materialization cannot blow past 2 GiB / 4 GiB cgroup ceilings
    /// (Carbon #480 #1).
    pub fn max_scan_rows_for_mem_mib(mem_mib: u64) -> usize {
        if mem_mib <= 2_560 {
            50_000
        } else if mem_mib <= 5_120 {
            100_000
        } else if mem_mib <= 10_240 {
            250_000
        } else if mem_mib <= 20_480 {
            500_000
        } else {
            1_000_000
        }
    }

    /// Compute the safe global SQL concurrency cap for `sizing` (bounded to
    /// `max_concurrent_duckdb * 2`, clamped `1..=16`).
    pub fn sized_global_sql_concurrency(
        requested: usize,
        sizing: &nano_spool::sizing::AutoSizedOcsfConfig,
    ) -> usize {
        let ceiling = sizing.max_concurrent_duckdb.saturating_mul(2).clamp(1, 16);
        requested.clamp(1, ceiling)
    }

    /// Clamp `max_memory_mb`, `max_scan_rows`, `max_concurrent_queries`, and `duckdb_threads`
    /// to fit strictly inside `sizing` (Carbon #480 #1).
    pub fn clamped_to_sizing(mut self, sizing: &nano_spool::sizing::AutoSizedOcsfConfig) -> Self {
        let mem_cap = (sizing.duckdb_memory_limit_mib as usize).max(64);
        let scan_cap = Self::max_scan_rows_for_mem_mib(sizing.profile.memory_mib());
        let conc_cap = sizing.max_concurrent_duckdb.max(1);
        let threads_cap = sizing.duckdb_threads.clamp(1, 8);
        self.max_memory_mb = self.max_memory_mb.min(mem_cap).max(32);
        self.max_scan_rows = self.max_scan_rows.min(scan_cap).max(1);
        self.max_concurrent_queries = self.max_concurrent_queries.min(conc_cap).max(1);
        self.duckdb_threads = self.duckdb_threads.min(threads_cap).max(1);
        self
    }

    /// Clamp this quota against the current container's cgroup/host hardware sizing.
    pub fn clamped_to_container_sizing(self) -> Self {
        let sizing = nano_spool::sizing::resolve_current_auto_sized_config();
        self.clamped_to_sizing(&sizing)
    }

    /// Load default tier and optional fine-grained overrides from environment variables.
    ///
    /// Environment variables:
    /// - `NANO_AGENTLANE_QUOTA_TIER`: `low|standard|elevated|high` (default `standard`)
    /// - `NANO_AGENTLANE_MAX_CONCURRENT`: override `max_concurrent_queries` (`auto` = cgroup-scaled)
    /// - `NANO_AGENTLANE_MAX_QPM`: override `max_queries_per_minute`
    /// - `NANO_AGENTLANE_MAX_ROWS`: override `max_rows`
    /// - `NANO_AGENTLANE_TIMEOUT_SECS`: override `timeout_secs`
    /// - `NANO_AGENTLANE_MAX_MEMORY_MB`: override `max_memory_mb` (`auto` = cgroup-scaled)
    /// - `NANO_AGENTLANE_DUCKDB_THREADS`: override `duckdb_threads` (`auto` = cgroup-scaled)
    /// - `NANO_AGENTLANE_MAX_SCAN_ROWS`: override `max_scan_rows` (`auto` = cgroup-scaled)
    pub fn from_env() -> Self {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    pub fn from_lookup<F>(lookup: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let sizing = nano_spool::sizing::resolve_current_auto_sized_config();
        Self::from_lookup_with_sizing(lookup, &sizing)
    }

    /// Pure env-lookup constructor with explicit hardware `sizing` so `"auto"` resolves
    /// deterministically in unit tests without reading host cgroups.
    pub fn from_lookup_with_sizing<F>(
        lookup: F,
        sizing: &nano_spool::sizing::AutoSizedOcsfConfig,
    ) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let base_tier = lookup("NANO_AGENTLANE_QUOTA_TIER")
            .as_deref()
            .and_then(AgentLaneQuotaTier::parse)
            .unwrap_or_default();
        let mut q = base_tier.quota();
        let mut customized = false;

        let is_auto = |s: &str| s.trim().eq_ignore_ascii_case("auto");

        if let Some(raw) = lookup("NANO_AGENTLANE_MAX_CONCURRENT") {
            if is_auto(&raw) {
                q.max_concurrent_queries = sizing.max_concurrent_duckdb.clamp(1, 32);
                customized = true;
            } else if let Some(v) = raw.trim().parse::<usize>().ok().filter(|&n| n > 0) {
                q.max_concurrent_queries = v.clamp(1, 32);
                customized = true;
            }
        }
        if let Some(v) = lookup("NANO_AGENTLANE_MAX_QPM")
            .and_then(|s| s.trim().parse::<u32>().ok())
            .filter(|&n| n > 0)
        {
            q.max_queries_per_minute = v.clamp(1, 6_000);
            customized = true;
        }
        if let Some(v) = lookup("NANO_AGENTLANE_MAX_ROWS")
            .and_then(|s| s.trim().parse::<usize>().ok())
            .filter(|&n| n > 0)
        {
            q.max_rows = v.clamp(1, 50_000);
            customized = true;
        }
        if let Some(v) = lookup("NANO_AGENTLANE_TIMEOUT_SECS")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&n| n > 0)
        {
            q.timeout_secs = v.clamp(1, 300);
            customized = true;
        }
        if let Some(raw) = lookup("NANO_AGENTLANE_MAX_MEMORY_MB") {
            if is_auto(&raw) {
                q.max_memory_mb = (sizing.duckdb_memory_limit_mib as usize).clamp(128, 8192);
                customized = true;
            } else if let Some(v) = raw.trim().parse::<usize>().ok().filter(|&n| n > 0) {
                q.max_memory_mb = v.clamp(32, 8192);
                customized = true;
            }
        }
        if let Some(raw) = lookup("NANO_AGENTLANE_DUCKDB_THREADS") {
            if is_auto(&raw) {
                q.duckdb_threads = sizing.duckdb_threads.clamp(1, 8);
                customized = true;
            } else if let Some(v) = raw.trim().parse::<usize>().ok().filter(|&n| n > 0) {
                q.duckdb_threads = v.clamp(1, 8);
                customized = true;
            }
        }
        if let Some(raw) = lookup("NANO_AGENTLANE_MAX_SCAN_ROWS") {
            if is_auto(&raw) {
                q.max_scan_rows = Self::max_scan_rows_for_mem_mib(sizing.profile.memory_mib());
                customized = true;
            } else if let Some(v) = raw.trim().parse::<usize>().ok().filter(|&n| n > 0) {
                q.max_scan_rows = v.clamp(1_000, 2_000_000);
                customized = true;
            }
        }
        if customized {
            q.tier_name = "custom".to_string();
        }
        q
    }

    /// Resolve an interactive SQL quota (`POST /api/search/sql`) on `nano/spool`:
    /// honors any explicit numeric `NANO_AGENTLANE_*` env overrides while defaulting unset or
    /// `"auto"` sizing knobs (`MAX_CONCURRENT`, `MAX_MEMORY_MB`, `DUCKDB_THREADS`, `MAX_SCAN_ROWS`)
    /// to container cgroup auto-sizing instead of the hardcoded 256 MiB / 100k-row `standard` tier.
    pub fn for_interactive_sql_from_lookup_with_sizing<F>(
        lookup: F,
        sizing: &nano_spool::sizing::AutoSizedOcsfConfig,
    ) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        Self::from_lookup_with_sizing(
            |k| match k {
                "NANO_AGENTLANE_MAX_CONCURRENT"
                | "NANO_AGENTLANE_MAX_MEMORY_MB"
                | "NANO_AGENTLANE_DUCKDB_THREADS"
                | "NANO_AGENTLANE_MAX_SCAN_ROWS" => match lookup(k) {
                    Some(v) if !v.trim().is_empty() => Some(v),
                    _ => Some("auto".to_string()),
                },
                _ => lookup(k),
            },
            sizing,
        )
    }

    /// Resolve interactive SQL quota from process env + detected container cgroup sizing.
    pub fn for_interactive_sql_from_env() -> Self {
        let sizing = nano_spool::sizing::resolve_current_auto_sized_config();
        Self::for_interactive_sql_from_lookup_with_sizing(|k| std::env::var(k).ok(), &sizing)
    }
}

/// Errors produced by the isolated Agent Lane executor & SQL sandbox.
#[derive(Debug, Error)]
pub enum AgentLaneError {
    #[error(
        "Agent Lane rate limit exceeded ({limit_per_minute} queries/min per token); retry after {retry_after_secs}s"
    )]
    RateLimited {
        limit_per_minute: u32,
        retry_after_secs: u64,
    },

    #[error(
        "Agent Lane query pool is saturated ({max_concurrent} concurrent agent queries active); retry shortly"
    )]
    PoolBusy { max_concurrent: usize },

    #[error("Agent Lane SQL rejected: {0}")]
    SqlRejected(String),

    #[error("Agent Lane query timed out after {timeout_secs}s")]
    QueryTimeout { timeout_secs: u64 },

    #[error("Native Agent Lane requires nano-ocsf mode (NANO_OCSF_DATA_DIR not configured)")]
    BackendUnavailable,

    #[error("Invalid request: {0}")]
    BadRequest(String),

    #[error("Query execution failed: {0}")]
    QueryFailed(String),

    #[error("Internal Agent Lane error: {0}")]
    Internal(String),
}

// ============================================================================
// Request / Response Wire Types
// ============================================================================

/// Request payload for `POST /api/agentlane/npl`.
#[derive(Debug, Clone, Deserialize, Serialize, utoipa::ToSchema)]
pub struct AgentLaneNplRequest {
    /// nPL query using OCSF 1.10.0 dotted field paths.
    pub query: String,
    /// Optional explicit time range; defaults to the last 24 hours when omitted.
    #[serde(default)]
    pub time_range: Option<TimeRangeInput>,
    /// Optional result row cap (strictly clamped to `quota.max_rows`).
    #[serde(default)]
    pub limit: Option<usize>,
    /// Optional dataset selector (`logs`, `signals`, `risk`, `spans`, `metrics`).
    #[serde(default)]
    pub dataset: Option<String>,
}

/// Response payload for `POST /api/agentlane/npl`.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AgentLaneNplResponse {
    pub storage_backend: String,
    pub ocsf_version: String,
    pub results: Vec<Value>,
    pub row_count: usize,
    pub total_count: u64,
    pub truncated: bool,
    /// True when the scan ran against degraded/incomplete inputs (e.g. corrupt or unreadable
    /// segments, stale catalog snapshot, or partial cold tier coverage).
    #[serde(default)]
    pub partial: bool,
    /// Typed completeness, truncation, and degradation warnings propagated from query execution.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<QueryWarningOutput>,
    pub execution_time_ms: f64,
    pub quota: AgentLaneQuota,
}

/// Request payload for `POST /api/agentlane/sql`.
#[derive(Debug, Clone, Deserialize, Serialize, utoipa::ToSchema)]
pub struct AgentLaneSqlRequest {
    /// Strictly read-only DuckDB `SELECT` / `WITH ... SELECT` query over OCSF `1.10.0` views.
    pub sql: String,
    /// Optional time range used to prune `nanostore` segments before DuckDB materialization.
    #[serde(default)]
    pub time_range: Option<TimeRangeInput>,
    /// Optional result row cap (strictly clamped to `quota.max_rows`).
    #[serde(default)]
    pub limit: Option<usize>,
}

/// Response payload for `POST /api/agentlane/sql`.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AgentLaneSqlResponse {
    pub storage_backend: String,
    pub ocsf_version: String,
    pub columns: Vec<String>,
    pub rows: Vec<BTreeMap<String, Value>>,
    pub row_count: usize,
    pub truncated: bool,
    /// True when the underlying segment scan was degraded (e.g. unreadable segments or stale catalog).
    #[serde(default)]
    pub partial: bool,
    /// Typed completeness, truncation, and degradation warnings from execution.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<QueryWarningOutput>,
    pub rows_scanned: usize,
    pub segments_scanned: usize,
    pub execution_time_ms: f64,
    pub quota: AgentLaneQuota,
}

/// Live time coverage across all RBAC-visible `nanostore` segments.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, utoipa::ToSchema)]
pub struct LiveTimeCoverage {
    pub min_event_time_ms: Option<i64>,
    pub max_event_time_ms: Option<i64>,
    pub min_time: Option<String>,
    pub max_time: Option<String>,
}

/// Live active `source_type` summary built strictly from `nanostore` segment headers.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, utoipa::ToSchema)]
pub struct LiveSourceTypeInfo {
    pub source_type: String,
    pub row_count: u64,
    pub segment_count: usize,
    pub class_uids: Vec<u32>,
    pub min_time: Option<String>,
    pub max_time: Option<String>,
}

/// Live active OCSF `1.10.0` class summary built strictly from `nanostore` segment headers.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, utoipa::ToSchema)]
pub struct LiveOcsfClassInfo {
    pub class_uid: u32,
    pub class_name: String,
    pub view_name: String,
    pub row_count: u64,
    pub segment_count: usize,
    pub ocsf_versions: Vec<String>,
    pub key_fields: Vec<String>,
}

/// DuckDB materialized view descriptor advertised to external agents.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, utoipa::ToSchema)]
pub struct AgentLaneViewInfo {
    pub name: String,
    pub class_uid: Option<u32>,
    pub description: String,
    pub row_count: u64,
}

/// Column catalog entry for DuckDB OCSF `1.10.0` views.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, utoipa::ToSchema)]
pub struct AgentLaneColumnSpec {
    pub name: String,
    pub duckdb_type: String,
    pub category: String,
    pub description: String,
}

/// Ready-to-run query example shipped inside the live Agent Skill Pack.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, utoipa::ToSchema)]
pub struct AgentLaneQueryExample {
    pub title: String,
    pub mode: String,
    pub query: String,
    pub description: String,
}

/// Ready-to-drop OCSF `1.10.0` Agent Skill Pack (`SKILL.md` + JSON examples).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, utoipa::ToSchema)]
pub struct AgentLaneSkillPack {
    pub name: String,
    pub ocsf_version: String,
    pub skill_markdown: String,
    pub examples: Vec<AgentLaneQueryExample>,
}

/// Complete live schema + OCSF `1.10.0` Agent Skill Pack returned by `GET /api/agentlane/schema`.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AgentLaneLiveSchema {
    pub format: String,
    pub storage_backend: String,
    pub ocsf_version: String,
    pub generated_at: DateTime<Utc>,
    pub endpoints: AgentLaneEndpoints,
    pub total_segments: usize,
    pub total_rows: u64,
    pub store_generation: u64,
    pub time_coverage: LiveTimeCoverage,
    pub active_source_types: Vec<LiveSourceTypeInfo>,
    pub active_classes: Vec<LiveOcsfClassInfo>,
    pub views: Vec<AgentLaneViewInfo>,
    pub promoted_columns: Vec<AgentLaneColumnSpec>,
    pub quota: AgentLaneQuota,
    pub skill_pack: AgentLaneSkillPack,
}

/// Endpoint paths exposed by the native Agent Lane service.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, utoipa::ToSchema)]
pub struct AgentLaneEndpoints {
    pub npl: String,
    pub sql: String,
    pub schema: String,
}

/// Runtime observability snapshot of the isolated Agent Lane pool.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentLaneExecutorStats {
    pub active_queries: usize,
    /// Default per-token concurrency limit configured on this executor.
    pub max_concurrent_queries: usize,
    /// Effective global concurrency pool ceiling across all principals/tokens (P3-01).
    #[serde(default)]
    pub global_max_concurrent_queries: usize,
    pub queries_total: u64,
    pub rejected_rate_limit: u64,
    pub rejected_busy: u64,
    pub rejected_sql: u64,
    pub timed_out: u64,
}

// ============================================================================
// Sliding-Window Rate Limiter
// ============================================================================

struct SlidingWindowLimiter {
    window: Duration,
    buckets: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl SlidingWindowLimiter {
    fn new(window: Duration) -> Self {
        Self {
            window,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Check whether `principal` currently has rate-limit budget remaining without recording a hit.
    fn check_only(&self, principal: &str, max_per_window: u32, now: Instant) -> Result<(), u64> {
        let mut guard = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let cutoff = now.checked_sub(self.window);
        if let Some(queue) = guard.get_mut(principal) {
            if let Some(c) = cutoff {
                while queue.front().is_some_and(|&ts| ts <= c) {
                    queue.pop_front();
                }
            }
            if queue.len() >= max_per_window as usize {
                let retry_after = queue
                    .front()
                    .map(|&oldest| {
                        let elapsed = now.saturating_duration_since(oldest);
                        self.window
                            .saturating_sub(elapsed)
                            .as_secs()
                            .saturating_add(1)
                    })
                    .unwrap_or(1)
                    .max(1);
                return Err(retry_after);
            }
        }
        Ok(())
    }

    fn check_and_record(&self, principal: &str, max_per_window: u32, now: Instant) -> Result<(), u64> {
        let mut guard = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let cutoff = now.checked_sub(self.window);

        if guard.len() > MAX_TRACKED_PRINCIPALS {
            guard.retain(|_, q| {
                if let Some(c) = cutoff {
                    while q.front().is_some_and(|&ts| ts <= c) {
                        q.pop_front();
                    }
                }
                !q.is_empty()
            });
        }

        let queue = guard.entry(principal.to_string()).or_default();
        if let Some(c) = cutoff {
            while queue.front().is_some_and(|&ts| ts <= c) {
                queue.pop_front();
            }
        }
        if queue.len() >= max_per_window as usize {
            let retry_after = queue
                .front()
                .map(|&oldest| {
                    let elapsed = now.saturating_duration_since(oldest);
                    self.window
                        .saturating_sub(elapsed)
                        .as_secs()
                        .saturating_add(1)
                })
                .unwrap_or(1)
                .max(1);
            return Err(retry_after);
        }
        queue.push_back(now);
        Ok(())
    }
}

// ============================================================================
// Strictly Read-Only DuckDB SQL Sandbox Validator
// ============================================================================

/// Token produced by our deterministic SQL lexical scanner.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SqlToken {
    /// Unquoted identifier or SQL keyword (original text preserved).
    Word(String),
    /// Double-quoted or backtick-quoted identifier (unquoted content).
    QuotedIdent(String),
    /// Single-quoted or dollar-quoted string literal (content never matched as code).
    StringLit,
    /// Numeric literal.
    Number,
    /// Left parenthesis `(`.
    LParen,
    /// Right parenthesis `)`.
    RParen,
    /// Comma `,`.
    Comma,
    /// Dot `.`.
    Dot,
    /// Semicolon `;`.
    Semicolon,
    /// Other single/multi-char operator punctuation.
    Other(String),
}

/// Strictly prohibited DDL/DML/session/extension keywords anywhere in non-literal code.
const FORBIDDEN_KEYWORDS: &[&str] = &[
    "INSERT",
    "UPDATE",
    "DELETE",
    "DROP",
    "ALTER",
    "CREATE",
    "ATTACH",
    "DETACH",
    "COPY",
    "PRAGMA",
    "SET",
    "RESET",
    "LOAD",
    "INSTALL",
    "CALL",
    "EXPORT",
    "IMPORT",
    "EXEC",
    "EXECUTE",
    "PREPARE",
    "DEALLOCATE",
    "TRANSACTION",
    "BEGIN",
    "COMMIT",
    "ROLLBACK",
    "CHECKPOINT",
    "VACUUM",
    "ANALYZE",
    "GRANT",
    "REVOKE",
    "MERGE",
    "TRUNCATE",
    "USE",
    "SHOW",
    "DESCRIBE",
    "EXPLAIN",
    "SUMMARIZE",
    "INTO",
    "SECRET",
    "MACRO",
    "PIVOT",
    "UNPIVOT",
    "FORCE",
    "COMMENT",
    "UESCAPE",
    "TABLE",
];

/// Prohibited file/URL/external/system/introspection functions (matched case-insensitively on `NAME(`
/// or bare identifiers in FROM/JOIN).
const FORBIDDEN_FUNCTIONS: &[&str] = &[
    "read_csv",
    "read_csv_auto",
    "read_parquet",
    "parquet_scan",
    "parquet_metadata",
    "parquet_schema",
    "parquet_file_metadata",
    "parquet_kv_metadata",
    "read_json",
    "read_json_auto",
    "read_json_objects",
    "read_json_objects_auto",
    "read_ndjson",
    "read_ndjson_auto",
    "read_ndjson_objects",
    "read_text",
    "read_blob",
    "read_xlsx",
    "sniff_csv",
    "glob",
    "iceberg_scan",
    "iceberg_metadata",
    "iceberg_snapshots",
    "delta_scan",
    "sqlite_scan",
    "sqlite_attach",
    "postgres_scan",
    "postgres_query",
    "mysql_scan",
    "mysql_query",
    "odbc_scan",
    "httpfs",
    "http_get",
    "http_post",
    "http_put",
    "http_head",
    "s3",
    "url",
    "remote",
    "file",
    "hdfs",
    "azure",
    "gcs",
    "current_setting",
    "getenv",
    "version",
    "platform",
    "sleep",
    "pg_sleep",
    "pg_read_file",
    "pg_read_binary_file",
    "ocsf_stream_arrow",
    "duckdb_settings",
    "duckdb_secrets",
    "duckdb_memory",
    "duckdb_databases",
    "duckdb_tables",
    "duckdb_views",
    "duckdb_functions",
    "test_all_types",
    "test_vector_types",
    "which_secret",
];

const FORBIDDEN_SCHEMAS: &[&str] = &[
    "system",
    "information_schema",
    "pg_catalog",
    "duckdb_internal",
    "temp",
    "memory",
];

/// Tokenize SQL while strictly rejecting SQL comments (`--`, `/* */`) and unterminated literals.
fn tokenize_sql_strict(sql: &str) -> Result<Vec<SqlToken>, AgentLaneError> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut tokens = Vec::new();

    while i < len {
        let b = bytes[i];
        // Skip ASCII whitespace
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Reject line comments `--`
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            return Err(AgentLaneError::SqlRejected(
                "SQL line comments (--) are not allowed in Agent Lane queries".to_string(),
            ));
        }
        // Reject block comments `/* ... */`
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            return Err(AgentLaneError::SqlRejected(
                "SQL block comments (/* ... */) are not allowed in Agent Lane queries".to_string(),
            ));
        }
        // Reject `#` comments (MySQL-style)
        if b == b'#' {
            return Err(AgentLaneError::SqlRejected(
                "SQL comments (#) are not allowed in Agent Lane queries".to_string(),
            ));
        }
        // Standard SQL single-quoted string literal (P0-1: DuckDB uses
        // `standard_conforming_strings = true`, so `\` is NEVER an escape character inside `'...'`;
        // ONLY `''` escapes a quote!).
        if b == b'\'' {
            i += 1;
            let mut closed = false;
            while i < len {
                if bytes[i] == b'\'' {
                    if i + 1 < len && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(AgentLaneError::SqlRejected(
                    "Unterminated single-quoted string literal".to_string(),
                ));
            }
            tokens.push(SqlToken::StringLit);
            continue;
        }
        // Reject ALL dollar-quoted strings `$tag$...$tag$` / `$$...$$` and unquoted `$` parameters (P0-1).
        if b == b'$' {
            return Err(AgentLaneError::SqlRejected(
                "Dollar-quoted strings ($tag$...$tag$) and $ tokens are not allowed in Agent Lane SQL"
                    .to_string(),
            ));
        }
        // Reject backtick-quoted identifiers (NEW-P2-1): DuckDB parses backticks as quoted
        // identifiers, so reject them explicitly rather than letting dialect quirks slip past.
        if b == b'`' {
            return Err(AgentLaneError::SqlRejected(
                "Backtick-quoted identifiers (`...`) are not allowed in Agent Lane SQL; use standard double quotes (\"...\")"
                    .to_string(),
            ));
        }
        // Standard SQL double-quoted identifier
        if b == b'"' {
            let quote = b;
            i += 1;
            let mut ident = String::new();
            let mut closed = false;
            while i < len {
                if bytes[i] == quote {
                    if i + 1 < len && bytes[i + 1] == quote {
                        ident.push(quote as char);
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                // Decode valid UTF-8 char
                let ch = sql[i..].chars().next().ok_or_else(|| {
                    AgentLaneError::SqlRejected("Invalid UTF-8 in SQL identifier".to_string())
                })?;
                ident.push(ch);
                i += ch.len_utf8();
            }
            if !closed {
                return Err(AgentLaneError::SqlRejected(
                    "Unterminated quoted SQL identifier".to_string(),
                ));
            }
            tokens.push(SqlToken::QuotedIdent(ident));
            continue;
        }
        // Punctuation
        match b {
            b'(' => {
                i += 1;
                tokens.push(SqlToken::LParen);
                continue;
            }
            b')' => {
                i += 1;
                tokens.push(SqlToken::RParen);
                continue;
            }
            b',' => {
                i += 1;
                tokens.push(SqlToken::Comma);
                continue;
            }
            b'.' => {
                i += 1;
                tokens.push(SqlToken::Dot);
                continue;
            }
            b';' => {
                i += 1;
                tokens.push(SqlToken::Semicolon);
                continue;
            }
            _ => {}
        }
        // Number literal
        if b.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'.') {
                i += 1;
            }
            let _ = &sql[start..i];
            tokens.push(SqlToken::Number);
            continue;
        }
        // Unquoted identifier / keyword
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &sql[start..i];
            // P0-1: reject ALL prefixed string/identifier literals (`E'...'`, `U&'...'`,
            // `U&"..."`, `B'...'`, `X'...'`, `N'...'`) to prevent escape/Unicode lexer desyncs!
            if word.eq_ignore_ascii_case("U") && bytes.get(i) == Some(&b'&') {
                return Err(AgentLaneError::SqlRejected(
                    "Unicode-escaped literals/identifiers (U&'...' / U&\"...\") are not allowed in Agent Lane SQL"
                        .to_string(),
                ));
            }
            if bytes.get(i) == Some(&b'\'')
                && matches!(
                    word.to_ascii_uppercase().as_str(),
                    "E" | "B" | "X" | "N" | "U"
                )
            {
                return Err(AgentLaneError::SqlRejected(format!(
                    "Prefixed string literal ({word}'...') is not allowed in Agent Lane SQL"
                )));
            }
            tokens.push(SqlToken::Word(word.to_string()));
            continue;
        }
        // Single-char operator/symbol
        let ch = sql[i..].chars().next().ok_or_else(|| {
            AgentLaneError::SqlRejected("Invalid UTF-8 in SQL query".to_string())
        })?;
        i += ch.len_utf8();
        tokens.push(SqlToken::Other(ch.to_string()));
    }

    Ok(tokens)
}

fn is_forbidden_function_name(name_lower: &str) -> bool {
    if FORBIDDEN_FUNCTIONS.contains(&name_lower) {
        return true;
    }
    name_lower.starts_with("duckdb_")
        || name_lower.starts_with("pragma_")
        || name_lower.starts_with("read_")
        || name_lower.starts_with("http_")
        || name_lower.starts_with("parquet_")
        || name_lower.starts_with("iceberg_")
        || name_lower.starts_with("sqlite_")
        || name_lower.starts_with("postgres_")
        || name_lower.starts_with("mysql_")
        || name_lower.ends_with("_scan")
        || name_lower.ends_with("_attach")
        || name_lower.contains("httpfs")
}

fn is_allowed_view_name(name_lower: &str) -> bool {
    OCSF_VIEWS.iter().any(|v| v.name == name_lower)
        || ENTITY_DIRECTORY_VIEWS.iter().any(|v| v.name == name_lower)
}

/// Extract CTE names declared in a leading `WITH [RECURSIVE] cte1 AS (...), cte2 AS (...) SELECT ...`.
fn extract_cte_names(tokens: &[SqlToken]) -> BTreeSet<String> {
    let mut ctes = BTreeSet::new();
    let Some(SqlToken::Word(first)) = tokens.first() else {
        return ctes;
    };
    if !first.eq_ignore_ascii_case("WITH") {
        return ctes;
    }
    let mut i = 1usize;
    if matches!(tokens.get(i), Some(SqlToken::Word(w)) if w.eq_ignore_ascii_case("RECURSIVE")) {
        i += 1;
    }
    while i < tokens.len() {
        let name = match tokens.get(i) {
            Some(SqlToken::Word(w)) | Some(SqlToken::QuotedIdent(w)) => w.to_ascii_lowercase(),
            _ => break,
        };
        i += 1;
        // Optional column list `cte(col1, col2)`
        if matches!(tokens.get(i), Some(SqlToken::LParen)) {
            let mut depth = 0usize;
            while i < tokens.len() {
                match tokens[i] {
                    SqlToken::LParen => depth += 1,
                    SqlToken::RParen => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            i += 1;
                            break;
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
        }
        // Expect `AS`
        if !matches!(tokens.get(i), Some(SqlToken::Word(w)) if w.eq_ignore_ascii_case("AS")) {
            break;
        }
        i += 1;
        // Optional `[NOT] MATERIALIZED`
        if matches!(tokens.get(i), Some(SqlToken::Word(w)) if w.eq_ignore_ascii_case("NOT")) {
            i += 1;
        }
        if matches!(tokens.get(i), Some(SqlToken::Word(w)) if w.eq_ignore_ascii_case("MATERIALIZED")) {
            i += 1;
        }
        // Expect `(` ... `)` body
        if !matches!(tokens.get(i), Some(SqlToken::LParen)) {
            break;
        }
        ctes.insert(name);
        let mut depth = 0usize;
        while i < tokens.len() {
            match tokens[i] {
                SqlToken::LParen => depth += 1,
                SqlToken::RParen => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        i += 1;
                        break;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        // Another CTE follows if `,`
        if matches!(tokens.get(i), Some(SqlToken::Comma)) {
            i += 1;
            continue;
        }
        break;
    }
    ctes
}

fn validate_relation_target(
    tokens: &[SqlToken],
    target_idx: usize,
    clause_label: &str,
    cte_names: &BTreeSet<String>,
) -> Result<(), AgentLaneError> {
    let Some(next_tok) = tokens.get(target_idx) else {
        return Err(AgentLaneError::SqlRejected(format!(
            "Missing table or view name after `{clause_label}`"
        )));
    };
    match next_tok {
        // Subquery `(SELECT ...)` — validated recursively by the same token scan
        SqlToken::LParen => Ok(()),
        // String literal replacement scan like `FROM '/etc/passwd'` or `FROM ocsf_events, 'a.parquet'`
        SqlToken::StringLit => Err(AgentLaneError::SqlRejected(
            "Direct file or URL path scans in FROM/JOIN are forbidden".to_string(),
        )),
        SqlToken::Word(target) | SqlToken::QuotedIdent(target) => {
            let target_lower = target.to_ascii_lowercase();
            // Table function in FROM/JOIN (e.g. `FROM read_parquet(...)`, `FROM range(...)`)
            if matches!(tokens.get(target_idx + 1), Some(SqlToken::LParen)) {
                return Err(AgentLaneError::SqlRejected(format!(
                    "Table function `{target}()` is not allowed in FROM/JOIN; query materialized OCSF views instead"
                )));
            }
            if target.contains('/')
                || target.contains('\\')
                || target.contains("://")
                || target_lower.ends_with(".parquet")
                || target_lower.ends_with(".csv")
                || target_lower.ends_with(".json")
                || target_lower.ends_with(".db")
            {
                return Err(AgentLaneError::SqlRejected(format!(
                    "File path `{target}` is forbidden in FROM/JOIN"
                )));
            }
            if matches!(tokens.get(target_idx + 1), Some(SqlToken::Dot)) {
                return Err(AgentLaneError::SqlRejected(format!(
                    "Cross-schema table reference `{target}.*` is forbidden; query OCSF views directly (e.g. `ocsf_events`, `ocsf_process_activity`)"
                )));
            }
            if !cte_names.contains(&target_lower) && !is_allowed_view_name(&target_lower) {
                return Err(AgentLaneError::SqlRejected(format!(
                    "Unknown or disallowed table `{target}`; query materialized OCSF 1.10.0 views (`ocsf_events`, `ocsf_process_activity`, `ocsf_network_activity`, `ocsf_http_activity`, `ocsf_dns_activity`, `ocsf_authentication`, `ocsf_api_activity`, `ocsf_detection_finding`)"
                )));
            }
            Ok(())
        }
        _ => Err(AgentLaneError::SqlRejected(format!(
            "Invalid relation target after `{clause_label}`"
        ))),
    }
}

fn is_from_clause_terminator(word_upper: &str) -> bool {
    matches!(
        word_upper,
        "WHERE"
            | "GROUP"
            | "HAVING"
            | "ORDER"
            | "LIMIT"
            | "OFFSET"
            | "UNION"
            | "INTERSECT"
            | "EXCEPT"
            | "WINDOW"
            | "QUALIFY"
            | "FETCH"
            | "FOR"
    )
}

/// Context-sensitive FROM-clause terminator check (`W10-P2-2`):
/// NEVER pop `from_depth_stack` when a terminator keyword (such as `OFFSET`, `LIMIT`, `ORDER`,
/// `WINDOW`, `FOR`) appears as a qualified column (`a.offset`), table alias (`AS offset` or bare
/// alias immediately before `,`), or expression operand inside `JOIN ... ON a.offset = b.offset`!
fn is_from_clause_terminator_at(tokens: &[SqlToken], idx: usize, word_upper: &str) -> bool {
    if !is_from_clause_terminator(word_upper) {
        return false;
    }
    // A comma immediately after the keyword means it cannot be starting a trailing clause
    // (e.g., `FROM ocsf_events AS offset, evil_table` or `ON a.offset = b.offset, evil_table`).
    if matches!(tokens.get(idx + 1), Some(SqlToken::Comma)) {
        return false;
    }
    if idx > 0 {
        match &tokens[idx - 1] {
            SqlToken::Dot | SqlToken::Other(_) | SqlToken::LParen | SqlToken::Comma => {
                return false;
            }
            SqlToken::Word(prev) => {
                let prev_up = prev.to_ascii_uppercase();
                if matches!(
                    prev_up.as_str(),
                    "AS" | "ON"
                        | "AND"
                        | "OR"
                        | "NOT"
                        | "IS"
                        | "IN"
                        | "LIKE"
                        | "ILIKE"
                        | "BETWEEN"
                        | "CASE"
                        | "WHEN"
                        | "THEN"
                        | "ELSE"
                        | "USING"
                        | "BY"
                ) {
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

/// Strictly validate an Agent Lane DuckDB SQL query as a single read-only `SELECT` (or `WITH ... SELECT`)
/// over materialized OCSF `1.10.0` views. Returns a clean SQL string with any single trailing semicolon
/// stripped.
pub fn validate_agentlane_sql(sql: &str) -> Result<String, AgentLaneError> {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return Err(AgentLaneError::SqlRejected(
            "SQL query must not be empty".to_string(),
        ));
    }
    if trimmed.len() > MAX_SQL_LENGTH_BYTES {
        return Err(AgentLaneError::SqlRejected(format!(
            "SQL query exceeds maximum length of {MAX_SQL_LENGTH_BYTES} bytes"
        )));
    }
    if trimmed.contains('\0') {
        return Err(AgentLaneError::SqlRejected(
            "NUL bytes are not allowed in SQL queries".to_string(),
        ));
    }

    let mut tokens = tokenize_sql_strict(trimmed)?;
    if tokens.is_empty() {
        return Err(AgentLaneError::SqlRejected(
            "SQL query must not be empty".to_string(),
        ));
    }

    // Reject multi-statement `;` anywhere; allow at most one single trailing `;` (stripped before execution).
    let had_trailing_semi = matches!(tokens.last(), Some(SqlToken::Semicolon));
    if had_trailing_semi {
        tokens.pop();
    }
    if tokens.iter().any(|t| matches!(t, SqlToken::Semicolon)) {
        return Err(AgentLaneError::SqlRejected(
            "Multi-statement SQL (;) is strictly forbidden".to_string(),
        ));
    }
    if tokens.is_empty() {
        return Err(AgentLaneError::SqlRejected(
            "SQL query must contain a SELECT statement".to_string(),
        ));
    }

    // Must start with `SELECT` or `WITH`
    let first_word = match &tokens[0] {
        SqlToken::Word(w) => w.to_ascii_uppercase(),
        _ => {
            return Err(AgentLaneError::SqlRejected(
                "Only SELECT or WITH ... SELECT read-only queries are allowed".to_string(),
            ));
        }
    };
    if first_word != "SELECT" && first_word != "WITH" {
        return Err(AgentLaneError::SqlRejected(format!(
            "Disallowed statement `{first_word}`: only SELECT / WITH ... SELECT read-only queries are allowed"
        )));
    }

    // Check balanced parentheses and require at least one top-level SELECT when starting with WITH.
    let mut depth: i32 = 0;
    let mut saw_top_level_select = first_word == "SELECT";
    for (idx, tok) in tokens.iter().enumerate() {
        match tok {
            SqlToken::LParen => depth += 1,
            SqlToken::RParen => {
                depth -= 1;
                if depth < 0 {
                    return Err(AgentLaneError::SqlRejected(
                        "Unbalanced closing parenthesis in SQL query".to_string(),
                    ));
                }
            }
            SqlToken::Word(w) => {
                let upper = w.to_ascii_uppercase();
                let lower = w.to_ascii_lowercase();
                if depth == 0 && upper == "SELECT" {
                    saw_top_level_select = true;
                }
                if FORBIDDEN_KEYWORDS.contains(&upper.as_str()) {
                    return Err(AgentLaneError::SqlRejected(format!(
                        "Keyword `{upper}` is forbidden in read-only Agent Lane SQL"
                    )));
                }
                // `REPLACE` is allowed as scalar string function `replace(a, b, c)` but NEVER as DDL/DML
                if upper == "REPLACE" && !matches!(tokens.get(idx + 1), Some(SqlToken::LParen)) {
                    return Err(AgentLaneError::SqlRejected(
                        "Statement keyword `REPLACE` is forbidden in read-only Agent Lane SQL"
                            .to_string(),
                    ));
                }
                // Reject `httpfs` anywhere in code tokens
                if lower == "httpfs" {
                    return Err(AgentLaneError::SqlRejected(
                        "Extension/function `httpfs` is forbidden in Agent Lane SQL".to_string(),
                    ));
                }
                // Reject forbidden function calls `NAME(`
                if matches!(tokens.get(idx + 1), Some(SqlToken::LParen))
                    && is_forbidden_function_name(&lower)
                {
                    return Err(AgentLaneError::SqlRejected(format!(
                        "Function `{w}()` is forbidden in the read-only Agent Lane sandbox"
                    )));
                }
                // Reject forbidden system schemas (`system.*`, `information_schema.*`, `pg_catalog.*`)
                if FORBIDDEN_SCHEMAS.contains(&lower.as_str())
                    && matches!(tokens.get(idx + 1), Some(SqlToken::Dot))
                {
                    return Err(AgentLaneError::SqlRejected(format!(
                        "Access to schema `{lower}` is forbidden in Agent Lane SQL"
                    )));
                }
                if lower == "information_schema" || lower == "pg_catalog" {
                    return Err(AgentLaneError::SqlRejected(format!(
                        "Access to schema `{lower}` is forbidden in Agent Lane SQL"
                    )));
                }
                // P0-1 defense-in-depth: also reject whitespace-separated `U & '...'` / `U & "..."`.
                if upper == "U"
                    && matches!(tokens.get(idx + 1), Some(SqlToken::Other(op)) if op == "&")
                    && matches!(
                        tokens.get(idx + 2),
                        Some(SqlToken::StringLit) | Some(SqlToken::QuotedIdent(_))
                    )
                {
                    return Err(AgentLaneError::SqlRejected(
                        "Unicode-escaped literals/identifiers (U&'...' / U&\"...\") are not allowed in Agent Lane SQL"
                            .to_string(),
                    ));
                }
            }
            SqlToken::QuotedIdent(ident) => {
                let lower = ident.to_ascii_lowercase();
                if matches!(tokens.get(idx + 1), Some(SqlToken::LParen))
                    && is_forbidden_function_name(&lower)
                {
                    return Err(AgentLaneError::SqlRejected(format!(
                        "Function `{ident}()` is forbidden in the read-only Agent Lane sandbox"
                    )));
                }
                if FORBIDDEN_SCHEMAS.contains(&lower.as_str())
                    && matches!(tokens.get(idx + 1), Some(SqlToken::Dot))
                {
                    return Err(AgentLaneError::SqlRejected(format!(
                        "Access to schema `{lower}` is forbidden in Agent Lane SQL"
                    )));
                }
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(AgentLaneError::SqlRejected(
            "Unbalanced opening parenthesis in SQL query".to_string(),
        ));
    }
    if !saw_top_level_select {
        return Err(AgentLaneError::SqlRejected(
            "WITH CTE query must terminate with a top-level SELECT".to_string(),
        ));
    }

    // Validate every `FROM` / `JOIN` (including comma-join `FROM a, b`) relation target:
    // - Reject DuckDB string replacement scans (`FROM '/etc/passwd'`, `FROM ocsf_events, 'file.parquet'`)
    // - Reject schema-qualified targets (`foo.bar`) and table functions (`range(...)`, `read_parquet(...)`)
    // - Require every table identifier to be either a CTE declared in this query or an allowlisted OCSF view!
    let cte_names = extract_cte_names(&tokens);
    let mut paren_stack: Vec<bool> = Vec::new(); // true when inside EXTRACT/SUBSTRING/TRIM(...)
    let mut from_depth_stack: Vec<usize> = Vec::new(); // paren depth of active FROM clauses
    for idx in 0..tokens.len() {
        let cur_depth = paren_stack.len();
        match &tokens[idx] {
            SqlToken::LParen => {
                let is_extract_like = idx > 0
                    && matches!(
                        &tokens[idx - 1],
                        SqlToken::Word(w)
                            if w.eq_ignore_ascii_case("EXTRACT")
                                || w.eq_ignore_ascii_case("SUBSTRING")
                                || w.eq_ignore_ascii_case("TRIM")
                    );
                paren_stack.push(is_extract_like);
            }
            SqlToken::RParen => {
                // Closing a subquery closes any FROM clause active at its inner depth.
                while from_depth_stack.last().is_some_and(|&d| d >= cur_depth) {
                    from_depth_stack.pop();
                }
                paren_stack.pop();
            }
            SqlToken::Comma => {
                if from_depth_stack.last() == Some(&cur_depth) {
                    validate_relation_target(&tokens, idx + 1, "FROM ,", &cte_names)?;
                }
            }
            SqlToken::Word(w) => {
                let upper = w.to_ascii_uppercase();
                if from_depth_stack.last() == Some(&cur_depth)
                    && is_from_clause_terminator_at(&tokens, idx, &upper)
                {
                    from_depth_stack.pop();
                }
                if upper == "FROM" {
                    // Ignore `FROM` inside `EXTRACT(HOUR FROM ts)` / `SUBSTRING(s FROM 1 FOR 3)` / `TRIM(BOTH 'x' FROM s)`
                    if paren_stack.last().copied().unwrap_or(false) {
                        continue;
                    }
                    validate_relation_target(&tokens, idx + 1, "FROM", &cte_names)?;
                    if from_depth_stack.last() != Some(&cur_depth) {
                        from_depth_stack.push(cur_depth);
                    }
                } else if upper == "JOIN" {
                    validate_relation_target(&tokens, idx + 1, "JOIN", &cte_names)?;
                }
            }
            _ => {}
        }
    }

    let cleaned = if had_trailing_semi {
        trimmed.trim_end_matches(';').trim().to_string()
    } else {
        trimmed.to_string()
    };
    Ok(cleaned)
}

/// Extract all allowlisted OCSF view names referenced in `FROM`/`JOIN` (including comma-joins)
/// of a validated SQL query.
fn extract_referenced_ocsf_views(tokens: &[SqlToken]) -> BTreeSet<String> {
    let cte_names = extract_cte_names(tokens);
    let mut views = BTreeSet::new();
    let mut paren_stack: Vec<bool> = Vec::new();
    let mut from_depth_stack: Vec<usize> = Vec::new();

    let mut record_target = |target_idx: usize| {
        if let Some(SqlToken::Word(target) | SqlToken::QuotedIdent(target)) = tokens.get(target_idx)
        {
            let lower = target.to_ascii_lowercase();
            if !cte_names.contains(&lower) && is_allowed_view_name(&lower) {
                views.insert(lower);
            }
        }
    };

    for idx in 0..tokens.len() {
        let cur_depth = paren_stack.len();
        match &tokens[idx] {
            SqlToken::LParen => {
                let is_extract_like = idx > 0
                    && matches!(
                        &tokens[idx - 1],
                        SqlToken::Word(w)
                            if w.eq_ignore_ascii_case("EXTRACT")
                                || w.eq_ignore_ascii_case("SUBSTRING")
                                || w.eq_ignore_ascii_case("TRIM")
                    );
                paren_stack.push(is_extract_like);
            }
            SqlToken::RParen => {
                while from_depth_stack.last().is_some_and(|&d| d >= cur_depth) {
                    from_depth_stack.pop();
                }
                paren_stack.pop();
            }
            SqlToken::Comma => {
                if from_depth_stack.last() == Some(&cur_depth) {
                    record_target(idx + 1);
                }
            }
            SqlToken::Word(w) => {
                let upper = w.to_ascii_uppercase();
                if from_depth_stack.last() == Some(&cur_depth)
                    && is_from_clause_terminator_at(tokens, idx, &upper)
                {
                    from_depth_stack.pop();
                }
                if upper == "FROM" {
                    if paren_stack.last().copied().unwrap_or(false) {
                        continue;
                    }
                    record_target(idx + 1);
                    if from_depth_stack.last() != Some(&cur_depth) {
                        from_depth_stack.push(cur_depth);
                    }
                } else if upper == "JOIN" {
                    record_target(idx + 1);
                }
            }
            _ => {}
        }
    }
    views
}

/// Returns `true` when `sql` explicitly references the `ocsf_detection_finding` view (`class_uid = 2004`).
/// Used by `/api/agentlane/sql` to enforce `detections:view` fail-closed (P0-9).
pub fn sql_references_detection_finding(sql: &str) -> Result<bool, AgentLaneError> {
    let cleaned = validate_agentlane_sql(sql)?;
    let tokens = tokenize_sql_strict(&cleaned)?;
    let views = extract_referenced_ocsf_views(&tokens);
    Ok(views.contains("ocsf_detection_finding"))
}

/// Returns `true` when `sql` references `entity_directory_leases` or `entity_directory_sensors`.
/// Used to enforce `enrichments:view` fail-closed before touching `EntityDirectorySnapshot`.
pub fn sql_references_entity_directory(sql: &str) -> Result<bool, AgentLaneError> {
    let cleaned = validate_agentlane_sql(sql)?;
    let (leases, sensors) = referenced_entity_directory_views(&cleaned);
    Ok(leases || sensors)
}

fn referenced_entity_directory_views(validated_sql: &str) -> (bool, bool) {
    let Ok(tokens) = tokenize_sql_strict(validated_sql) else {
        return (false, false);
    };
    let views = extract_referenced_ocsf_views(&tokens);
    (
        views.contains(ENTITY_DIRECTORY_LEASES_VIEW),
        views.contains(ENTITY_DIRECTORY_SENSORS_VIEW),
    )
}

/// Derive the exact set of OCSF `class_uid`s required by a validated Agent Lane SQL query (P1-11).
///
/// - Returns `None` when the unified `ocsf_events` view is referenced (all classes eligible).
/// - Returns `Some(set)` when only class-specific `ocsf_*` views are referenced (or empty set
///   for constant queries like `SELECT 1`), enabling segment pre-pruning across hot & cold storage
///   before hitting `quota.max_scan_rows`!
fn referenced_class_uids_for_sql(validated_sql: &str) -> Option<BTreeSet<u32>> {
    let tokens = tokenize_sql_strict(validated_sql).ok()?;
    let views = extract_referenced_ocsf_views(&tokens);
    if views.contains("ocsf_events") {
        return None;
    }
    let mut classes = BTreeSet::new();
    for view_name in views {
        if let Some(cid) = OCSF_VIEWS
            .iter()
            .find(|v| v.name == view_name)
            .and_then(|v| v.class_uid)
        {
            classes.insert(cid);
        }
    }
    Some(classes)
}

// ============================================================================
// Isolated AgentLaneExecutor
// ============================================================================

/// RAII concurrency guard holding both the per-token permit and the global pool permit (P2-6).
#[derive(Debug)]
struct AgentLanePermitGuard {
    _principal_permit: tokio::sync::OwnedSemaphorePermit,
    _global_permit: tokio::sync::OwnedSemaphorePermit,
}

type AgentLaneInterruptSlot = Arc<Mutex<Option<Box<dyn Fn() + Send + Sync>>>>;

/// RAII guard that disarms an [`AgentLaneCancelToken`] interrupt callback on drop so subsequent
/// registrations prune it immediately instead of retaining stale closures for the request lifetime
/// (Carbon #482 #6).
pub struct AgentLaneInterruptGuard {
    slot: AgentLaneInterruptSlot,
}

impl Drop for AgentLaneInterruptGuard {
    fn drop(&mut self) {
        *self.slot.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

/// Cooperative & interrupt-hooked cancellation token for Agent Lane SQL execution.
///
/// Signals active hot/cold segment scans to stop immediately on timeout and triggers any
/// registered native DuckDB interrupt handle so timed-out queries abort cleanly and never
/// permanently wedge the `AgentLaneExecutor` concurrency semaphore.
pub struct AgentLaneCancelToken {
    cancelled: Arc<AtomicBool>,
    interrupt_cbs: Mutex<Vec<AgentLaneInterruptSlot>>,
}

impl Default for AgentLaneCancelToken {
    fn default() -> Self {
        Self::new()
    }
}

impl AgentLaneCancelToken {
    pub fn new() -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            interrupt_cbs: Mutex::new(Vec::new()),
        }
    }

    /// Returns `true` once [`Self::cancel`] has been triggered.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    /// Underlying atomic cancel flag (suitable for `DuckDbConcurrencyGate::acquire_timeout_for_async`).
    pub fn cancel_flag(&self) -> &AtomicBool {
        &self.cancelled
    }

    /// Cloneable handle to the underlying atomic cancel flag (suitable for `StreamArrowVTab` / `FederatedCancel`).
    pub fn cancel_flag_arc(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancelled)
    }

    /// Number of currently retained interrupt callback slots (diagnostics / tests).
    pub fn retained_interrupt_count(&self) -> usize {
        self.interrupt_cbs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// Register a scoped native interrupt callback that disarms on drop and is pruned on the next
    /// registration (matching `gear1::QueryCancelContext::register_interrupt_handle`).
    pub fn register_scoped_interrupt<F>(&self, cb: F) -> AgentLaneInterruptGuard
    where
        F: Fn() + Send + Sync + 'static,
    {
        let entry: AgentLaneInterruptSlot = Arc::new(Mutex::new(Some(Box::new(cb))));
        let mut slots = self.interrupt_cbs.lock().unwrap_or_else(|e| e.into_inner());
        if self.is_cancelled() {
            drop(slots);
            let cb_opt = entry.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(f) = cb_opt {
                f();
            }
            return AgentLaneInterruptGuard { slot: entry };
        }
        slots.retain(|s| s.lock().unwrap_or_else(|e| e.into_inner()).is_some());
        slots.push(Arc::clone(&entry));
        AgentLaneInterruptGuard { slot: entry }
    }

    /// Register a native interrupt callback (e.g. DuckDB `InterruptHandle::interrupt`).
    /// Supports multiple callbacks (e.g. cold scan + outer pushdown) and fires `cb` immediately
    /// if the token was already cancelled prior to registration.
    pub fn register_interrupt<F>(&self, cb: F)
    where
        F: Fn() + Send + Sync + 'static,
    {
        let mut slots = self.interrupt_cbs.lock().unwrap_or_else(|e| e.into_inner());
        if self.is_cancelled() {
            drop(slots);
            cb();
            return;
        }
        slots.retain(|s| s.lock().unwrap_or_else(|e| e.into_inner()).is_some());
        slots.push(Arc::new(Mutex::new(Some(Box::new(cb)))));
    }

    /// Mark cancelled and invoke every registered native interrupt callback at most once.
    pub fn cancel(&self) {
        if !self.cancelled.swap(true, Ordering::AcqRel) {
            let slots = {
                let mut guard = self.interrupt_cbs.lock().unwrap_or_else(|e| e.into_inner());
                std::mem::take(&mut *guard)
            };
            for slot in slots {
                let cb_opt = slot.lock().unwrap_or_else(|e| e.into_inner()).take();
                if let Some(f) = cb_opt {
                    f();
                }
            }
        }
    }
}

struct PermitSlotRelease(Arc<Mutex<Option<AgentLanePermitGuard>>>);

impl Drop for PermitSlotRelease {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.0.lock() {
            guard.take();
        }
    }
}

/// Isolated execution pool & query runner for the native `nanostore` Agent Lane.
pub struct AgentLaneExecutor {
    quota: AgentLaneQuota,
    global_max_concurrent: usize,
    semaphore: Arc<Semaphore>,
    per_principal_semaphores: Mutex<HashMap<String, (usize, Arc<Semaphore>)>>,
    rate_limiter: SlidingWindowLimiter,
    queries_total: AtomicU64,
    rejected_rate_limit: AtomicU64,
    rejected_busy: AtomicU64,
    rejected_sql: AtomicU64,
    timed_out: AtomicU64,
}

pub(crate) fn is_degraded_warning_code(code: &str) -> bool {
    code == "PARTIAL_RESULTS_DEGRADED" || code.contains("DEGRADED") || code.contains("PARTIAL")
}

pub(crate) fn is_truncation_warning_code(code: &str) -> bool {
    matches!(
        code,
        "RESULT_LIMIT_TRUNCATED"
            | "POST_PIPELINE_SCAN_TRUNCATED"
            | "RESULT_BYTES_TRUNCATED"
            | "COLD_RESULTS_TRUNCATED"
            | "JOIN_SUBSEARCH_TRUNCATED"
    ) || code.contains("TRUNCATED")
}

/// Capture the caller's task-local security & isolation context (`request_actor`, `query_class`,
/// `wait_budget`, `denied_source_audit`, `search_audit_caller`, tracing span, and `gdpr_tenant`)
/// and re-bind it inside a `tokio::spawn`-ed Agent Lane worker task so GDPR redaction, audit
/// attribution, and `QueryClass::Agent` enforcement never silently drop across task boundaries.
fn inherit_agentlane_task_locals<F>(
    future: F,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = F::Output> + Send>>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    let gdpr_tenant = nanosiem_core::search::external_executor::current_gdpr_tenant();
    let wrapped: std::pin::Pin<Box<dyn std::future::Future<Output = F::Output> + Send>> =
        match gdpr_tenant {
            Some(tenant) => Box::pin(async move {
                nanosiem_core::search::external_executor::with_gdpr_tenant(tenant, future).await
            }),
            None => Box::pin(future),
        };
    nanosiem_core::search::request_actor::inherit(wrapped)
}

impl AgentLaneExecutor {
    /// Construct an isolated executor with the given [`AgentLaneQuota`].
    pub fn new(quota: AgentLaneQuota) -> Self {
        let permits = quota.max_concurrent_queries.max(1);
        Self::with_global_concurrency(quota, permits)
    }

    /// Construct an isolated executor with separate default per-token quota and global pool ceiling.
    pub fn with_global_concurrency(quota: AgentLaneQuota, global_max_concurrent: usize) -> Self {
        let global_permits = global_max_concurrent.max(quota.max_concurrent_queries.max(1));
        Self {
            quota,
            global_max_concurrent: global_permits,
            semaphore: Arc::new(Semaphore::new(global_permits)),
            per_principal_semaphores: Mutex::new(HashMap::new()),
            rate_limiter: SlidingWindowLimiter::new(Duration::from_secs(60)),
            queries_total: AtomicU64::new(0),
            rejected_rate_limit: AtomicU64::new(0),
            rejected_busy: AtomicU64::new(0),
            rejected_sql: AtomicU64::new(0),
            timed_out: AtomicU64::new(0),
        }
    }

    /// Construct an executor from a preset [`AgentLaneQuotaTier`].
    pub fn for_tier(tier: AgentLaneQuotaTier) -> Self {
        Self::new(tier.quota())
    }

    /// Construct an executor configured from environment variables (`NANO_AGENTLANE_*`),
    /// with a multi-token global pool ceiling clamped to the active container sizing budget
    /// so distinct tokens enforce their own per-token concurrency & QPM limits without
    /// noisy-neighbor starvation or OOM overcommit (P2-6 + Carbon #480 #1).
    pub fn from_env() -> Self {
        let sizing = nano_spool::sizing::resolve_current_auto_sized_config();
        let quota = AgentLaneQuota::from_env().clamped_to_sizing(&sizing);
        let requested_global = std::env::var("NANO_AGENTLANE_GLOBAL_MAX_CONCURRENT")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .filter(|&n| n > 0)
            .map(|n| n.clamp(1, 128))
            .unwrap_or_else(|| (quota.max_concurrent_queries.saturating_mul(4)).clamp(4, 32));
        let global_max =
            AgentLaneQuota::sized_global_sql_concurrency(requested_global, &sizing);
        Self::with_global_concurrency(quota, global_max)
    }

    /// Active default quota configuration enforced by this executor.
    pub fn quota(&self) -> &AgentLaneQuota {
        &self.quota
    }

    /// Effective global concurrency pool capacity across all principals (P3-01).
    pub fn global_max_concurrent(&self) -> usize {
        self.global_max_concurrent
    }

    /// Runtime snapshot of concurrency & rejection counters.
    pub fn stats(&self) -> AgentLaneExecutorStats {
        let per_token_max = self.quota.max_concurrent_queries.max(1);
        let global_max = self.global_max_concurrent.max(1);
        let available = self.semaphore.available_permits();
        AgentLaneExecutorStats {
            active_queries: global_max.saturating_sub(available.min(global_max)),
            max_concurrent_queries: per_token_max,
            global_max_concurrent_queries: global_max,
            queries_total: self.queries_total.load(Ordering::Relaxed),
            rejected_rate_limit: self.rejected_rate_limit.load(Ordering::Relaxed),
            rejected_busy: self.rejected_busy.load(Ordering::Relaxed),
            rejected_sql: self.rejected_sql.load(Ordering::Relaxed),
            timed_out: self.timed_out.load(Ordering::Relaxed),
        }
    }

    fn principal_semaphore(&self, principal_id: &str, max_concurrent: usize) -> Arc<Semaphore> {
        let limit = max_concurrent.max(1);
        let mut map = self
            .per_principal_semaphores
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if map.len() > MAX_TRACKED_PRINCIPALS {
            map.retain(|_, (cap, sem)| sem.available_permits() < *cap);
        }
        match map.get(principal_id) {
            Some((existing_cap, sem)) if *existing_cap == limit => Arc::clone(sem),
            _ => {
                let sem = Arc::new(Semaphore::new(limit));
                map.insert(principal_id.to_string(), (limit, Arc::clone(&sem)));
                sem
            }
        }
    }

    /// Enforce per-token sliding-window QPM and acquire both per-token and global concurrency
    /// permits (P0-5 + P2-6). Checks QPM first (without recording), then acquires concurrency
    /// permits, then records the QPM hit so a `503 PoolBusy` rejection never wastes QPM budget.
    fn acquire_budget(
        &self,
        principal_id: &str,
        quota: &AgentLaneQuota,
    ) -> Result<AgentLanePermitGuard, AgentLaneError> {
        let now = Instant::now();
        let max_qpm = quota.max_queries_per_minute.max(1);
        let per_token_concurrent = quota.max_concurrent_queries.max(1);
        if let Err(retry_after_secs) = self.rate_limiter.check_only(principal_id, max_qpm, now) {
            self.rejected_rate_limit.fetch_add(1, Ordering::Relaxed);
            return Err(AgentLaneError::RateLimited {
                limit_per_minute: max_qpm,
                retry_after_secs,
            });
        }
        let principal_sem = self.principal_semaphore(principal_id, per_token_concurrent);
        let principal_permit = match principal_sem.try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                self.rejected_busy.fetch_add(1, Ordering::Relaxed);
                return Err(AgentLaneError::PoolBusy {
                    max_concurrent: per_token_concurrent,
                });
            }
        };
        let global_permit = match Arc::clone(&self.semaphore).try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                drop(principal_permit);
                self.rejected_busy.fetch_add(1, Ordering::Relaxed);
                return Err(AgentLaneError::PoolBusy {
                    max_concurrent: self.global_max_concurrent,
                });
            }
        };
        if let Err(retry_after_secs) = self
            .rate_limiter
            .check_and_record(principal_id, max_qpm, now)
        {
            drop(global_permit);
            drop(principal_permit);
            self.rejected_rate_limit.fetch_add(1, Ordering::Relaxed);
            return Err(AgentLaneError::RateLimited {
                limit_per_minute: max_qpm,
                retry_after_secs,
            });
        }
        self.queries_total.fetch_add(1, Ordering::Relaxed);
        Ok(AgentLanePermitGuard {
            _principal_permit: principal_permit,
            _global_permit: global_permit,
        })
    }

    /// Execute an nPL query over [`NanoOcsfBackend`] inside the isolated semaphore, QPM rate
    /// limiter, hard timeout, and `max_rows` budget with fail-closed `ScopeSet` RBAC.
    pub async fn execute_npl(
        &self,
        backend: &Arc<NanoOcsfBackend>,
        principal_id: &str,
        req: &AgentLaneNplRequest,
        scope: &ScopeSet,
    ) -> Result<AgentLaneNplResponse, AgentLaneError> {
        self.execute_npl_with_quota(backend, principal_id, req, scope, None)
            .await
    }

    /// Execute an nPL query enforcing an explicit per-token [`AgentLaneQuota`] override (P0-5/P2-6).
    pub async fn execute_npl_with_quota(
        &self,
        backend: &Arc<NanoOcsfBackend>,
        principal_id: &str,
        req: &AgentLaneNplRequest,
        scope: &ScopeSet,
        quota_override: Option<&AgentLaneQuota>,
    ) -> Result<AgentLaneNplResponse, AgentLaneError> {
        let query = req.query.trim();
        if query.is_empty() {
            return Err(AgentLaneError::BadRequest(
                "nPL query must not be empty".to_string(),
            ));
        }

        let eff_quota = quota_override.unwrap_or(&self.quota);
        let permit = self.acquire_budget(principal_id, eff_quota)?;
        let started = Instant::now();

        let effective_limit = req
            .limit
            .unwrap_or(eff_quota.max_rows)
            .clamp(1, eff_quota.max_rows);
        let time_range = req.time_range.clone().unwrap_or_else(|| {
            let now = Utc::now();
            TimeRangeInput::new(now - chrono::Duration::hours(24), now)
        });
        time_range
            .validate()
            .map_err(|e| AgentLaneError::BadRequest(e.to_string()))?;

        // Request one extra row when below hard cap so we detect truncation accurately.
        let fetch_limit = effective_limit.saturating_add(1);
        let search_req = SearchRequest {
            query: query.to_string(),
            time_range,
            limit: Some(fetch_limit),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: None,
            dataset: req.dataset.clone(),
        };

        // NEW-P1-8 + P2-07: Wire AgentLaneCancelToken + DuckDB InterruptHandle and move BOTH
        // concurrency permits exclusively into the spawned worker task (matching SQL!) so a
        // timeout or client disconnect NEVER releases per-token or global permits while a
        // blocking object read or scan is still unwinding in the background.
        let timeout_secs = eff_quota.timeout_secs.max(1);
        let cancel = Arc::new(AgentLaneCancelToken::new());
        let mut drop_cancel = crate::nano_ocsf::CancelTokenDropGuard::new(Some(Arc::clone(&cancel)));
        let worker_cancel = Arc::clone(&cancel);
        let backend_clone = Arc::clone(backend);
        let scope_clone = scope.clone();

        let mut handle = tokio::spawn(inherit_agentlane_task_locals(async move {
            let _permit_guard = permit;
            backend_clone
                .execute_search_with_cancel(&search_req, &scope_clone, Some(worker_cancel))
                .await
        }));

        let resp: SearchResponse =
            match tokio::time::timeout(Duration::from_secs(timeout_secs), &mut handle).await {
                Ok(Ok(Ok(r))) => {
                    drop_cancel.disarm();
                    r
                }
                Ok(Ok(Err(e))) => {
                    drop_cancel.disarm();
                    return Err(match e {
                        crate::error::SearchError::BadRequest(m)
                        | crate::error::SearchError::ParseError(m) => AgentLaneError::BadRequest(m),
                        crate::error::SearchError::StructuredParseError { formatted, .. } => {
                            AgentLaneError::BadRequest(formatted)
                        }
                        other => AgentLaneError::QueryFailed(other.to_string()),
                    });
                }
                Ok(Err(join_err)) => {
                    drop_cancel.disarm();
                    return Err(AgentLaneError::Internal(format!(
                        "Agent Lane nPL worker panicked: {join_err}"
                    )));
                }
                Err(_) => {
                    cancel.cancel();
                    let cancel_started = Instant::now();
                    // Allow a short grace period for cooperative unwind, but leave both permits
                    // exclusively owned by the spawned worker until it actually exits (P2-07).
                    if tokio::time::timeout(Duration::from_millis(250), &mut handle)
                        .await
                        .is_err()
                    {
                        tracing::warn!(
                            principal = %principal_id,
                            timeout_secs,
                            grace_ms = cancel_started.elapsed().as_millis() as u64,
                            "Agent Lane nPL worker outlived timeout grace; holding concurrency permits until exit"
                        );
                    }
                    self.timed_out.fetch_add(1, Ordering::Relaxed);
                    return Err(AgentLaneError::QueryTimeout { timeout_secs });
                }
            };

        let warnings = resp.warnings.unwrap_or_default();
        let partial = warnings
            .iter()
            .any(|w| is_degraded_warning_code(&w.code));
        let warning_truncated = warnings
            .iter()
            .any(|w| is_truncation_warning_code(&w.code));

        let mut results = resp.results;
        let truncated = results.len() > effective_limit
            || resp.total_count > effective_limit as u64
            || warning_truncated;
        if results.len() > effective_limit {
            results.truncate(effective_limit);
        }
        let row_count = results.len();

        Ok(AgentLaneNplResponse {
            storage_backend: "nanostore".to_string(),
            ocsf_version: AGENTLANE_OCSF_VERSION.to_string(),
            results,
            row_count,
            total_count: resp.total_count,
            truncated,
            partial,
            warnings,
            execution_time_ms: started.elapsed().as_secs_f64() * 1000.0,
            quota: eff_quota.clone(),
        })
    }

    /// Execute a standard `/api/search` nPL request inside the isolated Agent Lane pool
    /// (per-principal QPM rate limit, per-principal + global concurrency permits, hard
    /// timeout, `max_rows` clamp, and `QueryLane::Background` isolation) while preserving
    /// the full [`SearchResponse`] wire shape for `/api/search` callers.
    pub async fn execute_npl_search_response(
        &self,
        backend: &Arc<NanoOcsfBackend>,
        principal_id: &str,
        req: &SearchRequest,
        scope: &ScopeSet,
        cancel_override: Option<Arc<AgentLaneCancelToken>>,
        quota_override: Option<&AgentLaneQuota>,
    ) -> Result<SearchResponse, AgentLaneError> {
        let query = req.query.trim();
        if query.is_empty() {
            return Err(AgentLaneError::BadRequest(
                "nPL query must not be empty".to_string(),
            ));
        }
        req.time_range
            .validate()
            .map_err(|e| AgentLaneError::BadRequest(e.to_string()))?;

        let eff_quota = quota_override.unwrap_or(&self.quota);
        let permit = self.acquire_budget(principal_id, eff_quota)?;

        let effective_limit = req
            .limit
            .unwrap_or(eff_quota.max_rows)
            .clamp(1, eff_quota.max_rows);
        let mut bounded_req = req.clone();
        bounded_req.limit = Some(effective_limit);
        bounded_req.async_mode = false;
        bounded_req.priority = Some("background".to_string());

        let timeout_secs = eff_quota.timeout_secs.max(1);
        let cancel = cancel_override.unwrap_or_else(|| Arc::new(AgentLaneCancelToken::new()));
        let mut drop_cancel = crate::nano_ocsf::CancelTokenDropGuard::new(Some(Arc::clone(&cancel)));
        let worker_cancel = Arc::clone(&cancel);
        let backend_clone = Arc::clone(backend);
        let scope_clone = scope.clone();

        let mut handle = tokio::spawn(inherit_agentlane_task_locals(async move {
            let _permit_guard = permit;
            backend_clone
                .execute_search_with_cancel(&bounded_req, &scope_clone, Some(worker_cancel))
                .await
        }));

        match tokio::time::timeout(Duration::from_secs(timeout_secs), &mut handle).await {
            Ok(Ok(Ok(resp))) => {
                drop_cancel.disarm();
                Ok(resp)
            }
            Ok(Ok(Err(e))) => {
                drop_cancel.disarm();
                Err(match e {
                    crate::error::SearchError::BadRequest(m)
                    | crate::error::SearchError::ParseError(m) => AgentLaneError::BadRequest(m),
                    crate::error::SearchError::StructuredParseError { formatted, .. } => {
                        AgentLaneError::BadRequest(formatted)
                    }
                    other => AgentLaneError::QueryFailed(other.to_string()),
                })
            }
            Ok(Err(join_err)) => {
                drop_cancel.disarm();
                Err(AgentLaneError::Internal(format!(
                    "Agent Lane nPL worker panicked: {join_err}"
                )))
            }
            Err(_) => {
                cancel.cancel();
                let cancel_started = Instant::now();
                if tokio::time::timeout(Duration::from_millis(250), &mut handle)
                    .await
                    .is_err()
                {
                    tracing::warn!(
                        principal = %principal_id,
                        timeout_secs,
                        grace_ms = cancel_started.elapsed().as_millis() as u64,
                        "Agent Lane /api/search nPL worker outlived timeout grace; holding concurrency permits until exit"
                    );
                }
                self.timed_out.fetch_add(1, Ordering::Relaxed);
                Err(AgentLaneError::QueryTimeout { timeout_secs })
            }
        }
    }

    /// Execute a strictly read-only DuckDB SQL query over materialized OCSF `1.10.0` views
    /// backed by `nanostore` segments inside an isolated locked-down DuckDB sandbox.
    ///
    /// Fails closed on `entity_directory_*` views (`allow_entity_directory = false`);
    /// callers that have verified `enrichments:view` must call
    /// [`Self::execute_sql_with_quota_and_enrichment_access`] explicitly.
    pub async fn execute_sql(
        &self,
        backend: &Arc<NanoOcsfBackend>,
        principal_id: &str,
        req: &AgentLaneSqlRequest,
        scope: &ScopeSet,
    ) -> Result<AgentLaneSqlResponse, AgentLaneError> {
        self.execute_sql_with_quota(backend, principal_id, req, scope, None)
            .await
    }

    /// Execute a strictly read-only DuckDB SQL query enforcing an explicit per-token
    /// [`AgentLaneQuota`] override (P0-5/P2-6).
    ///
    /// Fails closed on `entity_directory_*` views (`allow_entity_directory = false`).
    pub async fn execute_sql_with_quota(
        &self,
        backend: &Arc<NanoOcsfBackend>,
        principal_id: &str,
        req: &AgentLaneSqlRequest,
        scope: &ScopeSet,
        quota_override: Option<&AgentLaneQuota>,
    ) -> Result<AgentLaneSqlResponse, AgentLaneError> {
        self.execute_sql_with_quota_and_enrichment_access(
            backend,
            principal_id,
            req,
            scope,
            quota_override,
            false,
        )
        .await
    }

    /// Execute a strictly read-only DuckDB SQL query with explicit `enrichments:view` gating
    /// for `entity_directory_leases` and `entity_directory_sensors`.
    pub async fn execute_sql_with_quota_and_enrichment_access(
        &self,
        backend: &Arc<NanoOcsfBackend>,
        principal_id: &str,
        req: &AgentLaneSqlRequest,
        scope: &ScopeSet,
        quota_override: Option<&AgentLaneQuota>,
        allow_entity_directory: bool,
    ) -> Result<AgentLaneSqlResponse, AgentLaneError> {
        let validated_sql = match validate_agentlane_sql(&req.sql) {
            Ok(s) => s,
            Err(e) => {
                self.rejected_sql.fetch_add(1, Ordering::Relaxed);
                return Err(e);
            }
        };

        let (needs_ed_leases, needs_ed_sensors) =
            referenced_entity_directory_views(&validated_sql);
        if !allow_entity_directory && (needs_ed_leases || needs_ed_sensors) {
            self.rejected_sql.fetch_add(1, Ordering::Relaxed);
            return Err(AgentLaneError::SqlRejected(
                "Permission 'enrichments:view' is required to query entity_directory_leases or entity_directory_sensors"
                    .to_string(),
            ));
        }

        if let Some(ref tr) = req.time_range {
            tr.validate()
                .map_err(|e| AgentLaneError::BadRequest(e.to_string()))?;
        }

        let gdpr_ctx = if allow_entity_directory && (needs_ed_leases || needs_ed_sensors) {
            crate::load_gdpr_redaction_context(backend.tenant_filter()).await
        } else {
            None
        };

        let eff_quota = quota_override
            .unwrap_or(&self.quota)
            .clone()
            .clamped_to_container_sizing();
        let permit = self.acquire_budget(principal_id, &eff_quota)?;
        let started = Instant::now();

        let effective_limit = req
            .limit
            .unwrap_or(eff_quota.max_rows)
            .clamp(1, eff_quota.max_rows);
        let timeout_secs = eff_quota.timeout_secs.max(1);
        let quota = eff_quota.clone();
        let backend_clone = Arc::clone(backend);
        let scope_clone = scope.clone();
        let time_range = req.time_range.clone();
        let tenant_for_gate = backend.tenant_filter().map(str::to_string);

        let cancel = Arc::new(AgentLaneCancelToken::new());
        let mut drop_cancel = crate::nano_ocsf::CancelTokenDropGuard::new(Some(Arc::clone(&cancel)));
        let deadline = started + Duration::from_secs(timeout_secs);

        // Phase 0 (pure async — Carbon #480 #1): Acquire BOTH the `QueryLanePermit` AND the
        // `global_duckdb_concurrency_gate()` BEFORE Phase-1 record materialization so bursty SQL
        // dashboards can NEVER materialize 12–32 × 250k Rust DOMs ahead of a 1-slot DuckDB gate!
        let remaining_for_lane = deadline.saturating_duration_since(Instant::now());
        if remaining_for_lane.is_zero() {
            cancel.cancel();
            self.timed_out.fetch_add(1, Ordering::Relaxed);
            return Err(AgentLaneError::QueryTimeout { timeout_secs });
        }
        let lane_permit = match backend
            .lane_controller()
            .acquire_with_timeout(
                super::lanes::QueryLane::Interactive,
                Some(remaining_for_lane),
                Some(cancel.as_ref()),
            )
            .await
        {
            Ok(p) => p,
            Err(crate::error::SearchError::AdmissionDenied(_)) => {
                cancel.cancel();
                self.rejected_busy.fetch_add(1, Ordering::Relaxed);
                return Err(AgentLaneError::PoolBusy {
                    max_concurrent: self.global_max_concurrent,
                });
            }
            Err(_) => {
                cancel.cancel();
                self.timed_out.fetch_add(1, Ordering::Relaxed);
                return Err(AgentLaneError::QueryTimeout { timeout_secs });
            }
        };

        let remaining_for_gate = deadline.saturating_duration_since(Instant::now());
        if remaining_for_gate.is_zero() {
            cancel.cancel();
            self.timed_out.fetch_add(1, Ordering::Relaxed);
            return Err(AgentLaneError::QueryTimeout { timeout_secs });
        }
        let duck_permit = match global_duckdb_concurrency_gate()
            .acquire_timeout_for_async(
                tenant_for_gate.as_deref(),
                remaining_for_gate,
                Some(cancel.cancel_flag()),
            )
            .await
        {
            Ok(p) => p,
            Err(_) => {
                cancel.cancel();
                self.timed_out.fetch_add(1, Ordering::Relaxed);
                return Err(AgentLaneError::QueryTimeout { timeout_secs });
            }
        };

        // Move `permit`, `lane_permit`, and `duck_permit` INSIDE the active `spawn_blocking`
        // closure so client disconnects or timeouts NEVER release concurrency slots before the
        // blocking worker has actually unwound and freed its RAM (Carbon #480 #1)!
        let permit_slot = Arc::new(Mutex::new(Some(permit)));
        let worker_permit_release = PermitSlotRelease(Arc::clone(&permit_slot));
        let worker_cancel = Arc::clone(&cancel);
        let mut handle = tokio::task::spawn_blocking(move || {
            let _permit_guard = worker_permit_release;
            let _lane_permit = lane_permit;
            let materialized = materialize_agentlane_records_sync(
                &backend_clone,
                &validated_sql,
                time_range.as_ref(),
                &scope_clone,
                &quota,
                &worker_cancel,
                allow_entity_directory,
                gdpr_ctx.as_ref(),
            )?;
            execute_materialized_duckdb_sql_sync(
                &backend_clone,
                &validated_sql,
                materialized,
                &quota,
                effective_limit,
                &worker_cancel,
                duck_permit,
            )
        });

        let exec_out = match tokio::time::timeout(
            deadline.saturating_duration_since(Instant::now()),
            &mut handle,
        )
        .await
        {
            Ok(Ok(res)) => {
                drop_cancel.disarm();
                res?
            }
            Ok(Err(join_err)) => {
                drop_cancel.disarm();
                return Err(AgentLaneError::Internal(format!(
                    "Agent Lane SQL worker panicked: {join_err}"
                )));
            }
            Err(_) => {
                cancel.cancel();
                // Allow a short grace period for the cancelled scan / interrupted DuckDB statement
                // to unwind; the permit stays held by `worker_permit_release` until the worker
                // actually exits so reconnect loops cannot stack unbounded zombie scans.
                let _ = tokio::time::timeout(Duration::from_millis(250), &mut handle).await;
                self.timed_out.fetch_add(1, Ordering::Relaxed);
                return Err(AgentLaneError::QueryTimeout { timeout_secs });
            }
        };

        Ok(AgentLaneSqlResponse {
            storage_backend: "nanostore".to_string(),
            ocsf_version: AGENTLANE_OCSF_VERSION.to_string(),
            columns: exec_out.columns,
            rows: exec_out.rows,
            row_count: exec_out.row_count,
            truncated: exec_out.truncated,
            partial: exec_out.partial,
            warnings: exec_out.warnings,
            rows_scanned: exec_out.rows_scanned,
            segments_scanned: exec_out.segments_scanned,
            execution_time_ms: started.elapsed().as_secs_f64() * 1000.0,
            quota: eff_quota.clone(),
        })
    }

    /// Async wrapper for [`Self::build_live_schema`] that offloads segment header refresh
    /// onto a blocking worker thread so HTTP handlers never perform synchronous disk I/O on
    /// Tokio async workers.
    pub async fn build_live_schema_async(
        &self,
        backend: &Arc<NanoOcsfBackend>,
        scope: &ScopeSet,
    ) -> Result<AgentLaneLiveSchema, AgentLaneError> {
        self.build_live_schema_async_with_quota(backend, scope, None)
            .await
    }

    /// Async live schema builder with explicit per-token quota metadata (`W10-P1-7`: uses
    /// lightweight catalog metadata + bounded per-class column sampling instead of opening every
    /// remote `.seg` footer cluster-wide!). Fails closed on `entity_directory_*` views.
    pub async fn build_live_schema_async_with_quota(
        &self,
        backend: &Arc<NanoOcsfBackend>,
        scope: &ScopeSet,
        quota_override: Option<&AgentLaneQuota>,
    ) -> Result<AgentLaneLiveSchema, AgentLaneError> {
        self.build_live_schema_async_with_quota_and_enrichment_access(
            backend,
            scope,
            quota_override,
            false,
        )
        .await
    }

    /// Async live schema builder with explicit `enrichments:view` gating for entity directory views.
    pub async fn build_live_schema_async_with_quota_and_enrichment_access(
        &self,
        backend: &Arc<NanoOcsfBackend>,
        scope: &ScopeSet,
        quota_override: Option<&AgentLaneQuota>,
        allow_entity_directory: bool,
    ) -> Result<AgentLaneLiveSchema, AgentLaneError> {
        let backend = Arc::clone(backend);
        let scope = scope.clone();
        let quota = quota_override.unwrap_or(&self.quota).clone();
        tokio::task::spawn_blocking(move || {
            build_live_schema_for_backend(
                &backend,
                &scope,
                &quota,
                Utc::now(),
                allow_entity_directory,
            )
        })
        .await
        .map_err(|e| AgentLaneError::Internal(format!("Agent Lane schema worker failed: {e}")))
    }

    /// Inspect live `nanostore` metadata (0 unpruned remote `.seg` footer storm — `W10-P1-7`)
    /// under fail-closed `ScopeSet` RBAC to produce the live OCSF `1.10.0` schema & Skill Pack.
    /// Fails closed on `entity_directory_*` views (`allow_entity_directory = false`).
    pub fn build_live_schema(
        &self,
        backend: &NanoOcsfBackend,
        scope: &ScopeSet,
    ) -> AgentLaneLiveSchema {
        build_live_schema_for_backend(backend, scope, &self.quota, Utc::now(), false)
    }

    /// Synchronous live schema builder with explicit `enrichments:view` gating.
    pub fn build_live_schema_with_enrichment_access(
        &self,
        backend: &NanoOcsfBackend,
        scope: &ScopeSet,
        allow_entity_directory: bool,
    ) -> AgentLaneLiveSchema {
        build_live_schema_for_backend(
            backend,
            scope,
            &self.quota,
            Utc::now(),
            allow_entity_directory,
        )
    }
}

// ============================================================================
// Sandboxed DuckDB Materialization & Execution
// ============================================================================

struct SqlExecOutput {
    columns: Vec<String>,
    rows: Vec<BTreeMap<String, Value>>,
    row_count: usize,
    truncated: bool,
    partial: bool,
    warnings: Vec<QueryWarningOutput>,
    rows_scanned: usize,
    segments_scanned: usize,
}

struct MaterializedAgentLaneRecords {
    records: Vec<OcsfRecord>,
    extra_col_list: Vec<String>,
    segments_scanned: usize,
    scan_capped: bool,
    warnings: Vec<QueryWarningOutput>,
    entity_dir_leases: Vec<ExportedIdentityLease>,
    entity_dir_sensors: Vec<ExportedSensorBinding>,
}

type GdprRedactionContext = (
    String,
    Vec<nanosiem_core::search::external_executor::GdprTombstone>,
    Option<String>,
);

#[cfg(test)]
fn execute_sandboxed_duckdb_sql_sync(
    backend: &NanoOcsfBackend,
    validated_sql: &str,
    time_range: Option<&TimeRangeInput>,
    scope: &ScopeSet,
    quota: &AgentLaneQuota,
    effective_limit: usize,
    cancel: &AgentLaneCancelToken,
) -> Result<SqlExecOutput, AgentLaneError> {
    execute_sandboxed_duckdb_sql_sync_with_options(
        backend,
        validated_sql,
        time_range,
        scope,
        quota,
        effective_limit,
        cancel,
        true,
        None,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn execute_sandboxed_duckdb_sql_sync_with_options(
    backend: &NanoOcsfBackend,
    validated_sql: &str,
    time_range: Option<&TimeRangeInput>,
    scope: &ScopeSet,
    quota: &AgentLaneQuota,
    effective_limit: usize,
    cancel: &AgentLaneCancelToken,
    allow_entity_directory: bool,
    gdpr_ctx: Option<&GdprRedactionContext>,
) -> Result<SqlExecOutput, AgentLaneError> {
    let (needs_ed_leases, needs_ed_sensors) = referenced_entity_directory_views(validated_sql);
    if !allow_entity_directory && (needs_ed_leases || needs_ed_sensors) {
        return Err(AgentLaneError::SqlRejected(
            "Permission 'enrichments:view' is required to query entity_directory_leases or entity_directory_sensors"
                .to_string(),
        ));
    }
    let timeout_secs = quota.timeout_secs.max(1);
    let quota = quota.clone().clamped_to_container_sizing();
    // Acquire the DuckDB gate BEFORE Phase-1 record materialization (Carbon #480 #1).
    let duck_permit = global_duckdb_concurrency_gate()
        .acquire_timeout_for(
            backend.tenant_filter(),
            Duration::from_secs(timeout_secs),
            Some(cancel.cancel_flag()),
        )
        .map_err(|_| AgentLaneError::QueryTimeout { timeout_secs })?;
    let materialized = materialize_agentlane_records_sync(
        backend,
        validated_sql,
        time_range,
        scope,
        &quota,
        cancel,
        allow_entity_directory,
        gdpr_ctx,
    )?;
    execute_materialized_duckdb_sql_sync(
        backend,
        validated_sql,
        materialized,
        &quota,
        effective_limit,
        cancel,
        duck_permit,
    )
}

#[allow(clippy::too_many_arguments)]
fn materialize_agentlane_records_sync(
    backend: &NanoOcsfBackend,
    validated_sql: &str,
    time_range: Option<&TimeRangeInput>,
    scope: &ScopeSet,
    quota: &AgentLaneQuota,
    cancel: &AgentLaneCancelToken,
    allow_entity_directory: bool,
    gdpr_ctx: Option<&GdprRedactionContext>,
) -> Result<MaterializedAgentLaneRecords, AgentLaneError> {
    let timeout_secs = quota.timeout_secs.max(1);
    let check_cancelled = || -> Result<(), AgentLaneError> {
        if cancel.is_cancelled() {
            Err(AgentLaneError::QueryTimeout { timeout_secs })
        } else {
            Ok(())
        }
    };
    check_cancelled()?;
    let mut warnings: Vec<QueryWarningOutput> = Vec::new();
    let (snap, degraded_snapshot_warn) = backend
        .refresh_metadata_snapshot_checked()
        .map_err(|e| AgentLaneError::QueryFailed(e.to_string()))?;
    if let Some(msg) = degraded_snapshot_warn {
        warnings.push(QueryWarningOutput {
            severity: "warning".to_string(),
            code: "PARTIAL_RESULTS_DEGRADED".to_string(),
            message: msg,
            suggestion: Some(
                "Retry once the catalog or storage backend is healthy to confirm complete coverage"
                    .to_string(),
            ),
            impact: Some("Query evaluated against a stale or incomplete metadata snapshot".to_string()),
        });
    }
    let rbac = backend.scope_set_to_rbac_for_snapshot(scope, &snap);
    let referenced_classes = referenced_class_uids_for_sql(validated_sql);

    let now_ms = Utc::now().timestamp_millis();
    let (start_ms, end_ms) =
        resolve_time_range_ms(time_range, now_ms).map_err(AgentLaneError::BadRequest)?;

    // P1-11 + P0-9 + NEW-P0-7 + P1-22: Pre-prune & lazily open ONLY hot segments matching
    // referenced `ocsf_*` view `class_uid`s, `detections:view` (`!scope.signals_denied()`), RBAC,
    // and time bounds, preserving skipped/corrupt segment warnings instead of silently dropping them.
    let mut skipped_corrupt_total = 0usize;
    let mut failed_seg_ids: Vec<String> = Vec::new();
    let mut matching_segments: Vec<Arc<SegmentReader>> = match referenced_classes {
        Some(ref wanted_classes) => {
            let mut out = Vec::new();
            for &cls in wanted_classes {
                if scope.signals_denied() && cls == 2004 {
                    continue;
                }
                let opened = backend
                    .resolve_segments_for_query_with_hints_and_cancel(
                        &snap,
                        &rbac,
                        Some(cls),
                        None,
                        start_ms,
                        end_ms,
                        Some(cancel),
                    )
                    .map_err(|e| {
                        if matches!(e, crate::error::SearchError::Cancelled) || cancel.is_cancelled() {
                            AgentLaneError::QueryTimeout { timeout_secs }
                        } else {
                            AgentLaneError::QueryFailed(e.to_string())
                        }
                    })?;
                skipped_corrupt_total += opened.skipped_corrupt_segments;
                failed_seg_ids.extend(opened.failed_segment_ids);
                out.extend(opened.segments);
            }
            out
        }
        None => {
            let opened = backend
                .resolve_segments_for_query_with_hints_and_cancel(
                    &snap,
                    &rbac,
                    None,
                    None,
                    start_ms,
                    end_ms,
                    Some(cancel),
                )
                .map_err(|e| {
                    if matches!(e, crate::error::SearchError::Cancelled) || cancel.is_cancelled() {
                        AgentLaneError::QueryTimeout { timeout_secs }
                    } else {
                        AgentLaneError::QueryFailed(e.to_string())
                    }
                })?;
            skipped_corrupt_total += opened.skipped_corrupt_segments;
            failed_seg_ids.extend(opened.failed_segment_ids);
            let mut out = opened.segments;
            if scope.signals_denied() {
                out.retain(|seg| seg.meta().class_uid != 2004);
            }
            out
        }
    };
    if skipped_corrupt_total > 0 {
        let sample = failed_seg_ids
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        warnings.push(QueryWarningOutput {
            severity: "warning".to_string(),
            code: "PARTIAL_RESULTS_DEGRADED".to_string(),
            message: format!(
                "{skipped_corrupt_total} segment(s) could not be opened and were skipped ({sample}); results are partial"
            ),
            suggestion: Some("Inspect storage health for unreadable or missing segments".to_string()),
            impact: Some("One or more matching segments were omitted from SQL execution".to_string()),
        });
    }
    matching_segments.sort_by(|a, b| b.meta().max_event_time_ms.cmp(&a.meta().max_event_time_ms));

    // P1-11 + P0-9: Pre-prune cold Parquet segments by referenced `class_uid`s, `signals_denied`,
    // RBAC, and time bounds, newest first.
    let (mut matching_cold, _) = prune_cold_segments(
        &snap.cold_segments,
        None,
        (start_ms, end_ms),
        &rbac,
    );
    matching_cold.retain(|cref| {
        if scope.signals_denied() && cref.class_uid == 2004 {
            return false;
        }
        if let Some(ref wanted_classes) = referenced_classes {
            if !wanted_classes.contains(&cref.class_uid) {
                return false;
            }
        }
        true
    });
    matching_cold.sort_by(|a, b| b.max_event_time_ms.cmp(&a.max_event_time_ms));

    // Read RBAC- and provenance-filtered records up to `quota.max_scan_rows` and a cgroup-scaled
    // wire byte ceiling, tracking `scan_capped`.
    let max_wire_bytes: usize = {
        let mem_mib = nano_spool::sizing::effective_container_memory_mib();
        if mem_mib <= 5_120 {
            48 * 1024 * 1024
        } else if mem_mib <= 10_240 {
            96 * 1024 * 1024
        } else {
            192 * 1024 * 1024
        }
    };
    let mut records: Vec<OcsfRecord> = Vec::new();
    let mut accumulated_wire_bytes: usize = 0;
    let mut segments_scanned = 0usize;
    let mut scan_capped = false;
    let mut extra_cols: BTreeSet<String> = BTreeSet::new();
    let canonical_names: BTreeSet<&str> = CANONICAL_PROMOTED_COLUMNS
        .iter()
        .map(|c| c.name)
        .collect();

    for seg in &matching_segments {
        check_cancelled()?;
        if records.len() >= quota.max_scan_rows || accumulated_wire_bytes >= max_wire_bytes {
            if seg.meta().row_count > 0 {
                scan_capped = true;
            }
            break;
        }
        segments_scanned += 1;
        for col in seg.scalar_columns() {
            if !canonical_names.contains(col.as_str())
                && !is_internal_segment_col(col)
                && extra_cols.len() < MAX_EXTRA_DYNAMIC_COLUMNS
            {
                extra_cols.insert(col.clone());
            }
        }
        for s_idx in 0..seg.stripe_count() {
            check_cancelled()?;
            if records.len() >= quota.max_scan_rows || accumulated_wire_bytes >= max_wire_bytes {
                scan_capped = true;
                break;
            }
            let stripe_records = read_stripe_records(seg, s_idx).map_err(|e| {
                AgentLaneError::QueryFailed(format!("Failed reading nano/spool segment stripe: {e}"))
            })?;
            for (rec_idx, rec) in stripe_records.into_iter().enumerate() {
                if rec_idx & 1023 == 0 {
                    check_cancelled()?;
                }
                if !rbac.allows(rec.source_type_id) {
                    continue;
                }
                if rec.class_uid == 2004 {
                    if scope.signals_denied() {
                        continue;
                    }
                    if scope.is_restricted()
                        && !finding_origin_visible_record(&rec.source_type, &rec.payload, scope)
                    {
                        continue;
                    }
                }
                if let Some(s) = start_ms {
                    if rec.event_time_ms < s {
                        continue;
                    }
                }
                if let Some(e) = end_ms {
                    if rec.event_time_ms > e {
                        continue;
                    }
                }
                let rec_bytes = rec.wire_bytes.max(128);
                if records.len() >= quota.max_scan_rows
                    || (!records.is_empty()
                        && accumulated_wire_bytes.saturating_add(rec_bytes) > max_wire_bytes)
                {
                    scan_capped = true;
                    break;
                }
                accumulated_wire_bytes = accumulated_wire_bytes.saturating_add(rec_bytes);
                records.push(rec);
            }
        }
    }

    // P1-11 + NEW-P1-5 + Carbon #480 #1 / #482 #5: Also materialize overlapping cold Parquet
    // segments behind `cold_fetch_gate()` via `stream_cold_parquet_records`, stopping early on
    // `quota.max_scan_rows` or `max_wire_bytes` and dropping each `PinnedSegmentFile` immediately.
    if !matching_cold.is_empty() {
        if records.len() >= quota.max_scan_rows || accumulated_wire_bytes >= max_wire_bytes {
            if matching_cold.iter().any(|c| c.row_count > 0) {
                scan_capped = true;
            }
        } else if let Some(cold_store) = backend.effective_cold_store() {
            let cache_dir = backend.cold_cache_dir();
            let cold_lru_cache = shared_cold_lru_cache(&cache_dir).map_err(|e| {
                AgentLaneError::QueryFailed(format!("Failed opening cold Parquet LRU cache: {e}"))
            })?;
            for cref in matching_cold {
                check_cancelled()?;
                if records.len() >= quota.max_scan_rows || accumulated_wire_bytes >= max_wire_bytes
                {
                    if cref.row_count > 0 {
                        scan_capped = true;
                    }
                    break;
                }
                let pinned = ensure_cold_parquet_cached_pinned_gated(
                    cref,
                    cold_store.as_ref(),
                    cold_lru_cache.as_ref(),
                    rbac.tenant_id.as_deref(),
                    Some(cancel.cancel_flag()),
                )
                .map_err(|e| {
                    if cancel.is_cancelled() {
                        AgentLaneError::QueryTimeout { timeout_secs }
                    } else {
                        AgentLaneError::QueryFailed(format!(
                            "Failed caching cold Parquet segment {}: {e}",
                            cref.segment_id
                        ))
                    }
                })?;
                segments_scanned += 1;
                let remaining_rows = quota.max_scan_rows.saturating_sub(records.len());
                // For restricted 2004 cold segments, hidden rows are filtered inside the callback,
                // so avoid pushing a tight SQL LIMIT before row-level provenance checks.
                let cold_max_rows = if cref.class_uid == 2004 && scope.is_restricted() {
                    None
                } else {
                    Some(remaining_rows.saturating_add(1))
                };
                let mut seen_cold_rows = 0usize;
                let mut cancelled_in_stream = false;
                let stream_stats = stream_cold_parquet_records(
                    pinned.path(),
                    (start_ms, end_ms),
                    &rbac,
                    cold_max_rows,
                    None,
                    |crow| {
                        if seen_cold_rows & 1023 == 0 && cancel.is_cancelled() {
                            cancelled_in_stream = true;
                            return Ok(false);
                        }
                        seen_cold_rows += 1;
                        if !rbac.allows(crow.source_type_id) {
                            return Ok(true);
                        }
                        if let Some(s) = start_ms {
                            if crow.event_time_ms < s {
                                return Ok(true);
                            }
                        }
                        if let Some(e) = end_ms {
                            if crow.event_time_ms > e {
                                return Ok(true);
                            }
                        }
                        let payload: Value = serde_json::from_str(&crow.ocsf_json)
                            .unwrap_or_else(|_| Value::Object(Map::new()));
                        if crow.class_uid == 2004 {
                            if scope.signals_denied() {
                                return Ok(true);
                            }
                            if scope.is_restricted()
                                && !finding_origin_visible_record(
                                    &crow.source_type,
                                    &payload,
                                    scope,
                                )
                            {
                                return Ok(true);
                            }
                        }
                        let rec_bytes = crow.ocsf_json.len().max(128);
                        if records.len() >= quota.max_scan_rows
                            || (!records.is_empty()
                                && accumulated_wire_bytes.saturating_add(rec_bytes)
                                    > max_wire_bytes)
                        {
                            scan_capped = true;
                            return Ok(false);
                        }
                        accumulated_wire_bytes = accumulated_wire_bytes.saturating_add(rec_bytes);
                        let id_bytes = uuid::Uuid::parse_str(crow.id.trim())
                            .map(|u| *u.as_bytes())
                            .unwrap_or([0u8; 16]);
                        records.push(OcsfRecord {
                            id: id_bytes,
                            event_time_ms: crow.event_time_ms,
                            ingest_time_ms: crow.ingest_time_ms,
                            class_uid: crow.class_uid,
                            ocsf_version: crow.ocsf_version,
                            source_type_id: crow.source_type_id,
                            source_type: crow.source_type,
                            payload,
                            wire_bytes: crow.ocsf_json.len(),
                            matched_rule_ids: Vec::new(),
                        });
                        Ok(true)
                    },
                )
                .map_err(|e| {
                    AgentLaneError::QueryFailed(format!(
                        "Failed reading cold Parquet segment {}: {e}",
                        cref.segment_id
                    ))
                })?;
                drop(pinned);
                if cancelled_in_stream || cancel.is_cancelled() {
                    return Err(AgentLaneError::QueryTimeout { timeout_secs });
                }
                if stream_stats.truncated {
                    scan_capped = true;
                }
            }
        } else if matching_cold.iter().any(|c| c.row_count > 0) {
            warnings.push(QueryWarningOutput {
                severity: "warning".to_string(),
                code: "PARTIAL_RESULTS_DEGRADED".to_string(),
                message: format!(
                    "{} overlapping cold segment(s) could not be read because no cold object store is configured",
                    matching_cold.len()
                ),
                suggestion: Some("Verify cold object store configuration for historical coverage".to_string()),
                impact: Some("Historical cold-tier rows were omitted from SQL execution".to_string()),
            });
        }
    }

    let mut entity_dir_leases: Vec<ExportedIdentityLease> = Vec::new();
    let mut entity_dir_sensors: Vec<ExportedSensorBinding> = Vec::new();
    let (needs_ed_leases, needs_ed_sensors) = referenced_entity_directory_views(validated_sql);
    if allow_entity_directory && (needs_ed_leases || needs_ed_sensors) {
        if let Some(ed) = snap.entity_directory.as_deref() {
            let eff_tenant = backend
                .tenant_filter()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("default");
            let scope_allows_src = |src: &str| -> bool {
                let lc = src.trim().to_ascii_lowercase();
                if lc.is_empty() {
                    return !scope.is_restricted();
                }
                !scope.deny_set().contains(&lc)
            };
            let hits_tombstone = |v: &str| -> bool {
                if let Some((_, tombstones, salt)) = gdpr_ctx {
                    super::pipes::value_matches_gdpr_tombstone(v, tombstones, salt.as_deref())
                } else {
                    false
                }
            };
            // P3-9: Share one `quota.max_scan_rows` budget across event rows + directory views
            // so a query joining `ocsf_events`, `entity_directory_leases`, and
            // `entity_directory_sensors` never materializes 3x `max_scan_rows`.
            let mut remaining_scan_rows = quota.max_scan_rows.saturating_sub(records.len());
            if needs_ed_leases {
                let max_age_ms = configured_entity_dir_max_lease_age_ms();
                let lease_min = start_ms.unwrap_or_else(|| now_ms.saturating_sub(30 * 86_400_000));
                let lease_max = end_ms.unwrap_or(now_ms);
                let mut exported = ed.export_priority_resolved_leases(
                    eff_tenant,
                    lease_min,
                    lease_max,
                    max_age_ms,
                    Some(&rbac),
                );
                exported.retain(|l| scope_allows_src(&l.source));
                // Fable R2-6: Drop the ENTIRE lease row whenever any identity field matches a
                // GDPR Art. 17 tombstone (matching `cutover.rs` and `/api/identity/resolve`) so
                // an erased subject's IP-to-host binding is never leaked in SQL views.
                if gdpr_ctx.is_some() {
                    exported.retain(|l| {
                        !(hits_tombstone(&l.ip)
                            || hits_tombstone(&l.hostname)
                            || hits_tombstone(&l.user))
                    });
                }
                if exported.len() > remaining_scan_rows {
                    exported.truncate(remaining_scan_rows);
                    scan_capped = true;
                }
                remaining_scan_rows = remaining_scan_rows.saturating_sub(exported.len());
                entity_dir_leases = exported;
            }
            if needs_ed_sensors {
                let mut sensors = ed.export_sensor_bindings(eff_tenant, Some(&rbac));
                sensors.retain(|s| scope_allows_src(&s.source));
                // Fable R2-6: Drop the ENTIRE sensor row whenever any identity field matches a
                // GDPR Art. 17 tombstone so sensor-to-host bindings of an erased subject are
                // completely omitted from SQL views.
                if gdpr_ctx.is_some() {
                    sensors.retain(|s| {
                        !(hits_tombstone(&s.sensor_id)
                            || hits_tombstone(&s.hostname)
                            || s.fqdn.as_deref().is_some_and(&hits_tombstone))
                    });
                }
                if sensors.len() > remaining_scan_rows {
                    sensors.truncate(remaining_scan_rows);
                    scan_capped = true;
                }
                entity_dir_sensors = sensors;
            }
        }
    }

    let extra_col_list: Vec<String> = extra_cols.into_iter().collect();
    Ok(MaterializedAgentLaneRecords {
        records,
        extra_col_list,
        segments_scanned,
        scan_capped,
        warnings,
        entity_dir_leases,
        entity_dir_sensors,
    })
}

fn execute_materialized_duckdb_sql_sync(
    backend: &NanoOcsfBackend,
    validated_sql: &str,
    materialized: MaterializedAgentLaneRecords,
    quota: &AgentLaneQuota,
    effective_limit: usize,
    cancel: &AgentLaneCancelToken,
    _duck_permit: DuckDbExecutionPermit,
) -> Result<SqlExecOutput, AgentLaneError> {
    let timeout_secs = quota.timeout_secs.max(1);
    let check_cancelled = || -> Result<(), AgentLaneError> {
        if cancel.is_cancelled() {
            Err(AgentLaneError::QueryTimeout { timeout_secs })
        } else {
            Ok(())
        }
    };
    let MaterializedAgentLaneRecords {
        records,
        extra_col_list,
        segments_scanned,
        scan_capped,
        mut warnings,
        entity_dir_leases,
        entity_dir_sensors,
    } = materialized;
    let rows_scanned = records
        .len()
        .saturating_add(entity_dir_leases.len())
        .saturating_add(entity_dir_sensors.len());

    /// RAII guard ensuring sandboxed DuckDB C++ arenas are released via `malloc_trim(0)` on EVERY
    /// return/error/unwind path (Carbon #480 #1).
    struct SandboxedExecutorGuard(Option<DuckDbExecutor>);
    impl Drop for SandboxedExecutorGuard {
        fn drop(&mut self) {
            if let Some(exec) = self.0.take() {
                drop(exec);
                trim_duckdb_allocator();
            }
        }
    }

    // Open a dedicated, locked-down in-memory MIT DuckDB instance (`enable_external_access = false`,
    // capped `memory_limit` and `threads`, per-query scoped spill dir under writable
    // `NANO_OCSF_SCRATCH_DIR` so `:ro` mounts never hit `EROFS` and concurrent queries never share
    // a temp_directory — P0-7 + P2-6).
    let spill_guard = backend.alloc_spill_dir("agentlane_duckdb");
    let duck_cfg = DuckDbConfig {
        memory_limit: format!("{}MB", quota.max_memory_mb.max(32)),
        temp_directory: Some(spill_guard.path().to_path_buf()),
        threads: quota.duckdb_threads.clamp(1, 8),
        preserve_insertion_order: false,
        ..DuckDbConfig::default()
    };
    check_cancelled()?;
    let executor_guard = SandboxedExecutorGuard(Some(
        DuckDbExecutor::open_sandboxed(duck_cfg)
            .map_err(|e| AgentLaneError::Internal(format!("Failed opening sandboxed DuckDB: {e}")))?
            .with_result_limit(effective_limit.saturating_add(1)),
    ));
    let executor = executor_guard.0.as_ref().expect("sandboxed executor live");

    // Wire DuckDB's native InterruptHandle with a scoped guard so callbacks are pruned cleanly
    // and disarmed BEFORE `executor_guard` drops (Carbon #482 #6).
    let interrupt_handle = executor.interrupt_handle();
    let _ih_guard = cancel.register_scoped_interrupt(move || interrupt_handle.interrupt());
    check_cancelled()?;

    // Build Arrow schema + batch(es) and stream into `ocsf_events`, DRAINING & freeing Rust
    // `OcsfRecord` DOMs progressively in `8,192`-row chunks (NEVER holding all 250k+ ASTs live
    // alongside DuckDB `:memory:` buffers during load or SQL execution — Carbon #480 #1).
    // Disambiguate extra column names ASCII case-insensitively against `CANONICAL_PROMOTED_COLUMNS`
    // and each other (e.g., Linux `auditd` `unmapped.auid` + `unmapped.AUID`) while reading each
    // column from its exact case-sensitive `source_path` so zero values are dropped.
    let extra_bindings = plan_extra_ocsf_columns(&extra_col_list);
    let schema = build_ocsf_events_schema(&extra_bindings);
    if records.is_empty() {
        let stream = executor
            .begin_table_stream("ocsf_events", &schema)
            .map_err(|e| AgentLaneError::Internal(format!("Failed creating ocsf_events table: {e}")))?;
        stream
            .finish()
            .map_err(|e| AgentLaneError::Internal(format!("Failed finalizing empty table: {e}")))?;
    } else {
        const CHUNK_ROWS: usize = 8_192;
        let mut record_queue = VecDeque::from(records);
        let mut stream = executor
            .begin_table_stream("ocsf_events", &schema)
            .map_err(|e| AgentLaneError::Internal(format!("Failed creating ocsf_events table: {e}")))?;
        while !record_queue.is_empty() {
            check_cancelled()?;
            let take = record_queue.len().min(CHUNK_ROWS);
            let chunk: Vec<OcsfRecord> = record_queue.drain(..take).collect();
            let batch = records_to_arrow_batch(&chunk, &extra_bindings).map_err(|e| {
                AgentLaneError::Internal(format!("Failed materializing Arrow batch: {e}"))
            })?;
            drop(chunk);
            stream.append_batch(batch).map_err(|e| {
                AgentLaneError::Internal(format!("Failed appending Arrow batch to DuckDB: {e}"))
            })?;
            if record_queue.capacity() > CHUNK_ROWS * 4
                && record_queue.len().saturating_mul(2) <= record_queue.capacity()
            {
                record_queue.shrink_to_fit();
            }
        }
        drop(record_queue);
        stream
            .finish()
            .map_err(|e| AgentLaneError::Internal(format!("Failed flushing DuckDB appender: {e}")))?;
    }

    // Materialize per-class OCSF 1.10.0 views on top of `ocsf_events`.
    for view in OCSF_VIEWS {
        if let Some(cid) = view.class_uid {
            let ddl = format!(
                "CREATE OR REPLACE VIEW \"{}\" AS SELECT * FROM \"ocsf_events\" WHERE \"class_uid\" = {}",
                view.name, cid
            );
            executor.query_arrow_batches(&ddl).map_err(|e| {
                AgentLaneError::Internal(format!(
                    "Failed registering OCSF view `{}`: {e}",
                    view.name
                ))
            })?;
        }
    }

    // Materialize RBAC-filtered, GDPR-redacted Entity Directory read-only tables
    // (`entity_directory_leases` and `entity_directory_sensors`).
    materialize_entity_directory_tables(executor, entity_dir_leases, entity_dir_sensors, check_cancelled)?;

    // P0-1: FAIL CLOSED on `SET lock_configuration = true;` so no query can ever mutate settings.
    executor
        .query_arrow_batches("SET lock_configuration = true")
        .map_err(|e| {
            AgentLaneError::Internal(format!(
                "Failed locking DuckDB sandbox configuration: {e}"
            ))
        })?;

    check_cancelled()?;
    // Execute the validated read-only SQL query with `effective_limit + 1` to detect truncation.
    let batches = executor
        .query_arrow_batches_limited(validated_sql, effective_limit.saturating_add(1))
        .map_err(|e| {
            if cancel.is_cancelled() {
                AgentLaneError::QueryTimeout { timeout_secs }
            } else {
                AgentLaneError::QueryFailed(format!("DuckDB SQL execution error: {e}"))
            }
        })?;

    let total_fetched: usize = batches.iter().map(|b| b.num_rows()).sum();
    let result_bytes_capped = executor.take_result_bytes_capped();
    if scan_capped {
        warnings.push(QueryWarningOutput {
            severity: "warning".to_string(),
            code: "POST_PIPELINE_SCAN_TRUNCATED".to_string(),
            message: format!(
                "Agent Lane SQL scan reached its input row or wire-byte budget after {rows_scanned} row(s); results may be incomplete"
            ),
            suggestion: Some("Narrow time_range or query a class-specific OCSF view".to_string()),
            impact: Some("Not all matching rows were scanned before SQL evaluation".to_string()),
        });
    }
    if result_bytes_capped {
        warnings.push(QueryWarningOutput {
            severity: "warning".to_string(),
            code: "RESULT_BYTES_TRUNCATED".to_string(),
            message: "Agent Lane SQL output exceeded the result byte budget and was truncated".to_string(),
            suggestion: Some("Reduce projected columns or add a tighter LIMIT / aggregation".to_string()),
            impact: Some("Result set was truncated at the memory ceiling".to_string()),
        });
    }
    // P1-11 + P1-22: report `truncated = true` whenever output rows, pre-DuckDB scan, or result bytes hit a cap!
    let truncated = (total_fetched > effective_limit) || scan_capped || result_bytes_capped;
    let partial = warnings
        .iter()
        .any(|w| is_degraded_warning_code(&w.code));
    let (columns, rows) = record_batches_to_rows_limited(&batches, effective_limit);
    let row_count = rows.len();

    Ok(SqlExecOutput {
        columns,
        rows,
        row_count,
        truncated,
        partial,
        warnings,
        rows_scanned,
        segments_scanned,
    })
}

fn is_internal_segment_col(col: &str) -> bool {
    matches!(
        col,
        "_id" | "_json_meta" | "unmapped_tail" | "source_type_id"
    )
}

fn build_entity_directory_leases_schema() -> Schema {
    Schema::new(vec![
        Field::new("ip", DataType::Utf8, false),
        Field::new("hostname", DataType::Utf8, false),
        Field::new("user", DataType::Utf8, false),
        Field::new("source", DataType::Utf8, false),
        Field::new("identity_source", DataType::Utf8, false),
        Field::new("identity_confidence", DataType::Utf8, false),
        Field::new("reassignment_suspected", DataType::Boolean, false),
        Field::new("identity_gap_secs", DataType::Int64, true),
        Field::new("priority", DataType::Int64, false),
        Field::new("lease_start_ms", DataType::Int64, false),
        Field::new("valid_to_ms", DataType::Int64, false),
    ])
}

fn build_entity_directory_sensors_schema() -> Schema {
    Schema::new(vec![
        Field::new("sensor_id", DataType::Utf8, false),
        Field::new("hostname", DataType::Utf8, false),
        Field::new("fqdn", DataType::Utf8, false),
        Field::new("os_name", DataType::Utf8, false),
        Field::new("source", DataType::Utf8, false),
        Field::new("observed_at_ms", DataType::Int64, false),
        Field::new("is_fdr_aidmaster", DataType::Boolean, false),
    ])
}

fn materialize_entity_directory_tables<F>(
    executor: &DuckDbExecutor,
    leases: Vec<ExportedIdentityLease>,
    sensors: Vec<ExportedSensorBinding>,
    check_cancelled: F,
) -> Result<(), AgentLaneError>
where
    F: Fn() -> Result<(), AgentLaneError>,
{
    const CHUNK_ROWS: usize = 8_192;

    let leases_schema = build_entity_directory_leases_schema();
    let mut lease_stream = executor
        .begin_table_stream(ENTITY_DIRECTORY_LEASES_VIEW, &leases_schema)
        .map_err(|e| {
            AgentLaneError::Internal(format!(
                "Failed creating {ENTITY_DIRECTORY_LEASES_VIEW} table: {e}"
            ))
        })?;
    if !leases.is_empty() {
        let mut queue = VecDeque::from(leases);
        while !queue.is_empty() {
            check_cancelled()?;
            let take = queue.len().min(CHUNK_ROWS);
            let chunk: Vec<ExportedIdentityLease> = queue.drain(..take).collect();
            let n = chunk.len();
            let mut ips = Vec::with_capacity(n);
            let mut hostnames = Vec::with_capacity(n);
            let mut users = Vec::with_capacity(n);
            let mut sources = Vec::with_capacity(n);
            let mut id_sources = Vec::with_capacity(n);
            let mut id_confs = Vec::with_capacity(n);
            let mut reassigned = Vec::with_capacity(n);
            let mut gap_secs = Vec::with_capacity(n);
            let mut priorities = Vec::with_capacity(n);
            let mut lease_starts = Vec::with_capacity(n);
            let mut valid_tos = Vec::with_capacity(n);
            for l in chunk {
                ips.push(l.ip);
                hostnames.push(l.hostname);
                users.push(l.user);
                sources.push(l.source);
                id_sources.push(l.identity_source);
                id_confs.push(l.identity_confidence);
                reassigned.push(l.reassignment_suspected);
                gap_secs.push(l.identity_gap_secs);
                priorities.push(i64::from(l.priority));
                lease_starts.push(l.lease_start_ms);
                valid_tos.push(l.valid_to_ms);
            }
            let batch = build_arrow_batch(vec![
                ("ip".to_string(), ColumnBuffer::Utf8(ips)),
                ("hostname".to_string(), ColumnBuffer::Utf8(hostnames)),
                ("user".to_string(), ColumnBuffer::Utf8(users)),
                ("source".to_string(), ColumnBuffer::Utf8(sources)),
                ("identity_source".to_string(), ColumnBuffer::Utf8(id_sources)),
                ("identity_confidence".to_string(), ColumnBuffer::Utf8(id_confs)),
                ("reassignment_suspected".to_string(), ColumnBuffer::Bool(reassigned)),
                ("identity_gap_secs".to_string(), ColumnBuffer::OptInt64(gap_secs)),
                ("priority".to_string(), ColumnBuffer::Int64(priorities)),
                ("lease_start_ms".to_string(), ColumnBuffer::Int64(lease_starts)),
                ("valid_to_ms".to_string(), ColumnBuffer::Int64(valid_tos)),
            ])
            .map_err(|e| {
                AgentLaneError::Internal(format!(
                    "Failed building Arrow batch for {ENTITY_DIRECTORY_LEASES_VIEW}: {e}"
                ))
            })?;
            lease_stream.append_batch(batch).map_err(|e| {
                AgentLaneError::Internal(format!(
                    "Failed appending batch to {ENTITY_DIRECTORY_LEASES_VIEW}: {e}"
                ))
            })?;
        }
    }
    lease_stream.finish().map_err(|e| {
        AgentLaneError::Internal(format!(
            "Failed finalizing {ENTITY_DIRECTORY_LEASES_VIEW} table: {e}"
        ))
    })?;

    let sensors_schema = build_entity_directory_sensors_schema();
    let mut sensor_stream = executor
        .begin_table_stream(ENTITY_DIRECTORY_SENSORS_VIEW, &sensors_schema)
        .map_err(|e| {
            AgentLaneError::Internal(format!(
                "Failed creating {ENTITY_DIRECTORY_SENSORS_VIEW} table: {e}"
            ))
        })?;
    if !sensors.is_empty() {
        let mut queue = VecDeque::from(sensors);
        while !queue.is_empty() {
            check_cancelled()?;
            let take = queue.len().min(CHUNK_ROWS);
            let chunk: Vec<ExportedSensorBinding> = queue.drain(..take).collect();
            let n = chunk.len();
            let mut sensor_ids = Vec::with_capacity(n);
            let mut hostnames = Vec::with_capacity(n);
            let mut fqdns = Vec::with_capacity(n);
            let mut os_names = Vec::with_capacity(n);
            let mut sources = Vec::with_capacity(n);
            let mut observed_ats = Vec::with_capacity(n);
            let mut is_fdrs = Vec::with_capacity(n);
            for s in chunk {
                let is_fdr = is_fdr_aidmaster_source_name(&s.source);
                sensor_ids.push(s.sensor_id);
                hostnames.push(s.hostname);
                fqdns.push(s.fqdn.unwrap_or_default());
                os_names.push(s.os_name.unwrap_or_default());
                sources.push(s.source);
                observed_ats.push(s.observed_at_ms);
                is_fdrs.push(is_fdr);
            }
            let batch = build_arrow_batch(vec![
                ("sensor_id".to_string(), ColumnBuffer::Utf8(sensor_ids)),
                ("hostname".to_string(), ColumnBuffer::Utf8(hostnames)),
                ("fqdn".to_string(), ColumnBuffer::Utf8(fqdns)),
                ("os_name".to_string(), ColumnBuffer::Utf8(os_names)),
                ("source".to_string(), ColumnBuffer::Utf8(sources)),
                ("observed_at_ms".to_string(), ColumnBuffer::Int64(observed_ats)),
                ("is_fdr_aidmaster".to_string(), ColumnBuffer::Bool(is_fdrs)),
            ])
            .map_err(|e| {
                AgentLaneError::Internal(format!(
                    "Failed building Arrow batch for {ENTITY_DIRECTORY_SENSORS_VIEW}: {e}"
                ))
            })?;
            sensor_stream.append_batch(batch).map_err(|e| {
                AgentLaneError::Internal(format!(
                    "Failed appending batch to {ENTITY_DIRECTORY_SENSORS_VIEW}: {e}"
                ))
            })?;
        }
    }
    sensor_stream.finish().map_err(|e| {
        AgentLaneError::Internal(format!(
            "Failed finalizing {ENTITY_DIRECTORY_SENSORS_VIEW} table: {e}"
        ))
    })?;

    Ok(())
}

/// Binding between an ASCII-case-insensitively unique DuckDB column name on `ocsf_events`
/// and the exact case-sensitive JSON field path read from each `OcsfRecord.payload`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ExtraColBinding {
    duckdb_name: String,
    source_path: String,
}

fn plan_extra_ocsf_columns(extra_cols: &[String]) -> Vec<ExtraColBinding> {
    let canonical_names: Vec<&str> = CANONICAL_PROMOTED_COLUMNS.iter().map(|c| c.name).collect();
    let duckdb_names =
        nano_spool::query::gear2_duckdb::disambiguate_duckdb_column_names_with_reserved(
            extra_cols,
            &canonical_names,
        );
    extra_cols
        .iter()
        .zip(duckdb_names)
        .map(|(source_path, duckdb_name)| ExtraColBinding {
            duckdb_name,
            source_path: source_path.clone(),
        })
        .collect()
}

fn build_ocsf_events_schema(extra_cols: &[ExtraColBinding]) -> Schema {
    let mut fields = Vec::with_capacity(CANONICAL_PROMOTED_COLUMNS.len() + extra_cols.len());
    for spec in CANONICAL_PROMOTED_COLUMNS {
        let (dt, nullable) = match spec.kind {
            PromotedColKind::Utf8 => (DataType::Utf8, false),
            PromotedColKind::Int64 => (DataType::Int64, false),
            PromotedColKind::OptInt64 => (DataType::Int64, true),
        };
        fields.push(Field::new(spec.name, dt, nullable));
    }
    for col in extra_cols {
        fields.push(Field::new(&col.duckdb_name, DataType::Utf8, false));
    }
    Schema::new(fields)
}

fn records_to_arrow_batch(
    records: &[OcsfRecord],
    extra_cols: &[ExtraColBinding],
) -> anyhow::Result<nano_spool::arrow::array::RecordBatch> {
    let n = records.len();
    let mut columns: Vec<(String, ColumnBuffer)> =
        Vec::with_capacity(CANONICAL_PROMOTED_COLUMNS.len() + extra_cols.len());

    for spec in CANONICAL_PROMOTED_COLUMNS {
        match spec.kind {
            PromotedColKind::Utf8 => {
                let mut vals = Vec::with_capacity(n);
                for rec in records {
                    let s = match spec.name {
                        "id" => uuid::Uuid::from_bytes(rec.id).to_string(),
                        "timestamp" => format_epoch_ms_rfc3339(rec.event_time_ms),
                        "source_type" => rec.source_type.clone(),
                        "ocsf_version" => rec.ocsf_version.as_str().to_string(),
                        "raw_event_json" => serde_json::to_string(&rec.payload).unwrap_or_default(),
                        path => extract_json_str(&rec.payload, path),
                    };
                    vals.push(s);
                }
                columns.push((spec.name.to_string(), ColumnBuffer::Utf8(vals)));
            }
            PromotedColKind::Int64 => {
                let mut vals = Vec::with_capacity(n);
                for rec in records {
                    let v = match spec.name {
                        "event_time_ms" => rec.event_time_ms,
                        "ingest_time_ms" => rec.ingest_time_ms,
                        "class_uid" => i64::from(rec.class_uid),
                        path => extract_json_i64(&rec.payload, path).unwrap_or(0),
                    };
                    vals.push(v);
                }
                columns.push((spec.name.to_string(), ColumnBuffer::Int64(vals)));
            }
            PromotedColKind::OptInt64 => {
                let mut vals = Vec::with_capacity(n);
                for rec in records {
                    vals.push(extract_json_i64(&rec.payload, spec.name));
                }
                columns.push((spec.name.to_string(), ColumnBuffer::OptInt64(vals)));
            }
        }
    }

    for col in extra_cols {
        let mut vals = Vec::with_capacity(n);
        for rec in records {
            vals.push(extract_json_str(&rec.payload, &col.source_path));
        }
        columns.push((col.duckdb_name.clone(), ColumnBuffer::Utf8(vals)));
    }

    build_arrow_batch(columns)
}

fn lookup_nested_json<'a>(doc: &'a Value, dotted: &str) -> Option<&'a Value> {
    // Check flat dotted key first, then nested path traversal.
    if let Some(obj) = doc.as_object() {
        if let Some(v) = obj.get(dotted) {
            return Some(v);
        }
    }
    let mut cur = doc;
    for part in dotted.split('.') {
        match cur {
            Value::Object(map) => {
                cur = map.get(part)?;
            }
            _ => return None,
        }
    }
    Some(cur)
}

fn extract_json_str(doc: &Value, path: &str) -> String {
    // A `*.hashes.<algo>` / `*.hashes.value` path reads the OCSF `hashes[]`
    // array (or a flat `hashes.<algo>` key, matched first above).
    let hash_algo = hash_algorithm_suffix(path);
    match lookup_nested_json(doc, path) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Array(arr)) => {
            if hash_algo.is_some() {
                return extract_hash_from_hashes_array(doc, path);
            }
            // A scalar array (`email.to`) reads as plain comma-separated
            // values, not as JSON with brackets and quotes.
            join_scalar_array(arr).unwrap_or_else(|| serde_json::to_string(arr).unwrap_or_default())
        }
        Some(Value::Object(_)) => serde_json::to_string(lookup_nested_json(doc, path).unwrap_or(&Value::Null)).unwrap_or_default(),
        None | Some(Value::Null) => {
            if hash_algo.is_some() {
                extract_hash_from_hashes_array(doc, path)
            } else {
                String::new()
            }
        }
    }
}

fn join_scalar_array(arr: &[Value]) -> Option<String> {
    let mut parts = Vec::with_capacity(arr.len());
    for v in arr {
        match v {
            Value::String(s) => parts.push(s.clone()),
            Value::Number(n) => parts.push(n.to_string()),
            Value::Bool(b) => parts.push(b.to_string()),
            Value::Null => {}
            _ => return None,
        }
    }
    Some(parts.join(","))
}

/// OCSF `hash.algorithm_id` per path suffix (`None` = any algorithm, the
/// `.value` column).
fn hash_algorithm_suffix(path: &str) -> Option<Option<i64>> {
    let (prefix, algo) = path.rsplit_once('.')?;
    if !prefix.ends_with("hashes") {
        return None;
    }
    match algo {
        "md5" => Some(Some(1)),
        "sha1" => Some(Some(2)),
        "sha256" => Some(Some(3)),
        "sha512" => Some(Some(4)),
        "value" => Some(None),
        _ => None,
    }
}

/// Extract a hash stored either as `*.hashes.<algo>` or in OCSF `*.hashes[]`
/// (matched on `algorithm_id`, or the `algorithm` name).
fn extract_hash_from_hashes_array(doc: &Value, path: &str) -> String {
    let Some((hashes_path, algo_name)) = path.rsplit_once('.') else {
        return String::new();
    };
    let Some(wanted) = hash_algorithm_suffix(path) else {
        return String::new();
    };
    let Some(Value::Array(items)) = lookup_nested_json(doc, hashes_path) else {
        return String::new();
    };
    let names: &[&str] = match algo_name {
        "md5" => &["md5"],
        "sha1" => &["sha-1", "sha1"],
        "sha256" => &["sha-256", "sha256"],
        "sha512" => &["sha-512", "sha512"],
        _ => &[],
    };
    for item in items {
        let Some(obj) = item.as_object() else { continue };
        let matches = match wanted {
            None => true,
            Some(id) => {
                obj.get("algorithm_id").and_then(Value::as_i64) == Some(id)
                    || obj
                        .get("algorithm")
                        .and_then(Value::as_str)
                        .is_some_and(|a| names.iter().any(|n| a.eq_ignore_ascii_case(n)))
            }
        };
        if matches {
            if let Some(val) = obj.get("value").and_then(Value::as_str) {
                return val.to_string();
            }
        }
    }
    String::new()
}

fn extract_json_i64(doc: &Value, path: &str) -> Option<i64> {
    match lookup_nested_json(doc, path)? {
        Value::Number(n) => n.as_i64().or_else(|| n.as_u64().and_then(|u| i64::try_from(u).ok())),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

// ============================================================================
// Live OCSF 1.10.0 Schema & Agent Skill Pack Builder (Header-Only O(segments))
// ============================================================================

/// Look up canonical OCSF `1.10.0` class name and DuckDB view name for a `class_uid`.
pub fn ocsf_class_metadata(class_uid: u32) -> (&'static str, &'static str, &'static [&'static str]) {
    for v in OCSF_VIEWS {
        if v.class_uid == Some(class_uid) {
            return (v.class_name, v.name, v.key_fields);
        }
    }
    match class_uid {
        0 => ("Base Event", "ocsf_events", &["timestamp", "source_type", "message"]),
        _ => ("OCSF Custom/Extended Event", "ocsf_events", &["timestamp", "class_uid", "source_type"]),
    }
}

/// Build the live OCSF 1.10.0 Agent Lane schema from lightweight catalog metadata + local
/// segments + cold Parquet refs (`W10-P1-7`), lazily sampling AT MOST 1 newest RBAC-allowed
/// remote `.seg` footer per distinct `class_uid` (capped at 16) for dynamic column discovery
/// instead of triggering an unpruned cluster-wide `.seg` footer `Range` storm!
fn build_live_schema_for_backend(
    backend: &NanoOcsfBackend,
    scope: &ScopeSet,
    quota: &AgentLaneQuota,
    now: DateTime<Utc>,
    allow_entity_directory: bool,
) -> AgentLaneLiveSchema {
    let meta_snap = backend.refresh_metadata_snapshot();
    let rbac = backend.scope_set_to_rbac_for_snapshot(scope, &meta_snap);
    let remote_catalog = backend.multi_vm_hot_catalog();
    if remote_catalog.is_empty() {
        return build_live_schema_from_snapshot(
            &meta_snap,
            &rbac,
            scope,
            quota,
            now,
            allow_entity_directory,
        );
    }

    // Start from local-only segments + cold segments (0 remote `.seg` reads!), then merge
    // lightweight Multi-VM hot catalog metadata and bounded per-class column samples.
    let mut base = build_live_schema_from_snapshot(
        &meta_snap,
        &rbac,
        scope,
        quota,
        now,
        allow_entity_directory,
    );
    let local_ids: BTreeSet<String> = meta_snap
        .segments
        .iter()
        .map(|s| s.meta().segment_id.clone())
        .collect();

    struct SourceAcc {
        row_count: u64,
        segment_count: usize,
        class_uids: BTreeSet<u32>,
        min_ms: Option<i64>,
        max_ms: Option<i64>,
    }
    struct ClassAcc {
        row_count: u64,
        segment_count: usize,
        versions: BTreeSet<String>,
    }

    let mut source_map: BTreeMap<String, SourceAcc> = BTreeMap::new();
    for st in base.active_source_types {
        source_map.insert(
            st.source_type,
            SourceAcc {
                row_count: st.row_count,
                segment_count: st.segment_count,
                class_uids: st.class_uids.into_iter().collect(),
                min_ms: st
                    .min_time
                    .as_deref()
                    .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                    .map(|dt| dt.timestamp_millis()),
                max_ms: st
                    .max_time
                    .as_deref()
                    .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                    .map(|dt| dt.timestamp_millis()),
            },
        );
    }
    let mut class_map: BTreeMap<u32, ClassAcc> = BTreeMap::new();
    for cls in base.active_classes {
        class_map.insert(
            cls.class_uid,
            ClassAcc {
                row_count: cls.row_count,
                segment_count: cls.segment_count,
                versions: cls.ocsf_versions.into_iter().collect(),
            },
        );
    }

    let mut total_segments = base.total_segments;
    let mut total_rows = base.total_rows;
    let mut global_min = base.time_coverage.min_event_time_ms;
    let mut global_max = base.time_coverage.max_event_time_ms;

    // Pick at most 1 newest RBAC-allowed remote segment per distinct class_uid for dynamic column sampling.
    let mut newest_sample_by_class: BTreeMap<u32, &nano_spool::storage::CatalogSegmentRecord> =
        BTreeMap::new();

    for rec in &remote_catalog {
        if local_ids.contains(&rec.segment_id) {
            continue;
        }
        if rec.class_uid == 2004 && (scope.signals_denied() || scope.is_restricted()) {
            // Fail closed without fetching remote 2004 segment stripes on schema discovery.
            continue;
        }
        if !rec.allows_rbac(&rbac) {
            continue;
        }
        let allowed_ids: Vec<u16> = rec
            .source_type_ids
            .iter()
            .copied()
            .filter(|&id| rbac.allows(id))
            .collect();
        if allowed_ids.is_empty() && (rbac.is_source_restricted() || rec.row_count == 0) {
            continue;
        }

        let per_src = if allowed_ids.is_empty() {
            rec.row_count
        } else {
            (rec.row_count / allowed_ids.len() as u64).max(1)
        };
        for stid in &allowed_ids {
            let name = rec
                .source_type_names
                .get(stid)
                .cloned()
                .unwrap_or_else(|| format!("source_type_{stid}"));
            let acc = source_map.entry(name).or_insert_with(|| SourceAcc {
                row_count: 0,
                segment_count: 0,
                class_uids: BTreeSet::new(),
                min_ms: None,
                max_ms: None,
            });
            acc.row_count = acc.row_count.saturating_add(per_src);
            acc.segment_count += 1;
            acc.class_uids.insert(rec.class_uid);
            acc.min_ms = Some(
                acc.min_ms
                    .map_or(rec.min_event_time_ms, |m| m.min(rec.min_event_time_ms)),
            );
            acc.max_ms = Some(
                acc.max_ms
                    .map_or(rec.max_event_time_ms, |m| m.max(rec.max_event_time_ms)),
            );
        }

        total_segments += 1;
        total_rows = total_rows.saturating_add(rec.row_count);
        global_min = Some(
            global_min.map_or(rec.min_event_time_ms, |m| m.min(rec.min_event_time_ms)),
        );
        global_max = Some(
            global_max.map_or(rec.max_event_time_ms, |m| m.max(rec.max_event_time_ms)),
        );

        let c_acc = class_map.entry(rec.class_uid).or_insert_with(|| ClassAcc {
            row_count: 0,
            segment_count: 0,
            versions: BTreeSet::new(),
        });
        c_acc.row_count = c_acc.row_count.saturating_add(rec.row_count);
        c_acc.segment_count += 1;
        c_acc.versions.insert(rec.ocsf_version.as_str().to_string());

        // Only sample dynamic columns from segments containing zero denied sources (fail-closed!).
        if !rec.source_type_ids.iter().any(|&id| !rbac.allows(id)) {
            newest_sample_by_class
                .entry(rec.class_uid)
                .and_modify(|prev| {
                    if rec.max_event_time_ms > prev.max_event_time_ms {
                        *prev = rec;
                    }
                })
                .or_insert(rec);
        }
    }

    let base_col_names: Vec<String> = base
        .promoted_columns
        .iter()
        .map(|c| c.name.clone())
        .collect();
    let base_col_set: BTreeSet<&str> = base_col_names.iter().map(String::as_str).collect();
    let mut dynamic_cols: BTreeSet<String> = BTreeSet::new();
    for (_, rec) in newest_sample_by_class.into_iter().take(16) {
        if dynamic_cols.len() >= 256 {
            break;
        }
        if let Some(reader) = backend.open_remote_catalog_segment(rec) {
            for col in reader.scalar_columns() {
                if !is_internal_segment_col(col)
                    && !base_col_set.contains(col.as_str())
                    && dynamic_cols.len() < 256
                {
                    dynamic_cols.insert(col.clone());
                }
            }
        }
    }
    let dynamic_raw: Vec<String> = dynamic_cols.into_iter().collect();
    let dynamic_duckdb_names =
        nano_spool::query::gear2_duckdb::disambiguate_duckdb_column_names_with_reserved(
            &dynamic_raw,
            &base_col_names,
        );
    for col in dynamic_duckdb_names {
        base.promoted_columns.push(AgentLaneColumnSpec {
            name: col,
            duckdb_type: "VARCHAR".to_string(),
            category: "Live Segment Field".to_string(),
            description: "Observed scalar OCSF column in active nano/spool segments".to_string(),
        });
    }

    let active_source_types: Vec<LiveSourceTypeInfo> = source_map
        .into_iter()
        .map(|(source_type, acc)| LiveSourceTypeInfo {
            source_type,
            row_count: acc.row_count,
            segment_count: acc.segment_count,
            class_uids: acc.class_uids.into_iter().collect(),
            min_time: acc.min_ms.map(format_epoch_ms_rfc3339),
            max_time: acc.max_ms.map(format_epoch_ms_rfc3339),
        })
        .collect();

    let active_classes: Vec<LiveOcsfClassInfo> = class_map
        .iter()
        .map(|(&class_uid, acc)| {
            let (class_name, view_name, key_fields) = ocsf_class_metadata(class_uid);
            LiveOcsfClassInfo {
                class_uid,
                class_name: class_name.to_string(),
                view_name: view_name.to_string(),
                row_count: acc.row_count,
                segment_count: acc.segment_count,
                ocsf_versions: acc.versions.iter().cloned().collect(),
                key_fields: key_fields.iter().map(|s| (*s).to_string()).collect(),
            }
        })
        .collect();

    let mut views: Vec<AgentLaneViewInfo> = OCSF_VIEWS
        .iter()
        .filter(|v| !(scope.signals_denied() && v.class_uid == Some(2004)))
        .map(|v| {
            let row_count = match v.class_uid {
                None => total_rows,
                Some(cid) => class_map.get(&cid).map_or(0, |a| a.row_count),
            };
            AgentLaneViewInfo {
                name: v.name.to_string(),
                class_uid: v.class_uid,
                description: v.description.to_string(),
                row_count,
            }
        })
        .collect();
    if allow_entity_directory {
        append_entity_directory_view_infos(&mut views, &meta_snap, &rbac, scope, now.timestamp_millis());
    }

    let time_coverage = LiveTimeCoverage {
        min_event_time_ms: global_min,
        max_event_time_ms: global_max,
        min_time: global_min.map(format_epoch_ms_rfc3339),
        max_time: global_max.map(format_epoch_ms_rfc3339),
    };
    let skill_pack = build_ocsf_1_10_skill_pack_with_enrichment_access(
        &active_source_types,
        &active_classes,
        &time_coverage,
        quota,
        allow_entity_directory,
    );

    base.total_segments = total_segments;
    base.total_rows = total_rows;
    base.store_generation = meta_snap.generation;
    base.time_coverage = time_coverage;
    base.active_source_types = active_source_types;
    base.active_classes = active_classes;
    base.views = views;
    base.skill_pack = skill_pack;
    base
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct EntityDirViewCountCacheKey {
    snapshot_sha256: String,
    revision: String,
    built_at_ms: i64,
    erasure_generation: u64,
    total_entries: usize,
    tenant_id: String,
    max_age_ms: i64,
    minute_bucket: i64,
}

fn cached_entity_directory_view_counts(
    ed: &nano_spool::storage::entity_directory::EntityDirectorySnapshot,
    eff_tenant: &str,
    rbac: &RbacScope,
    now_ms: i64,
) -> (u64, u64) {
    // Fast path: empty directory needs zero export allocations.
    if ed.is_empty() {
        return (0, 0);
    }
    let max_age_ms = configured_entity_dir_max_lease_age_ms();
    let cacheable =
        rbac.allowed_source_type_ids.is_none() && rbac.denied_source_type_ids.is_empty();
    let cache_key = cacheable.then(|| EntityDirViewCountCacheKey {
        snapshot_sha256: ed.snapshot_sha256().to_string(),
        revision: ed.revision().to_string(),
        built_at_ms: ed.built_at_ms(),
        erasure_generation: ed.erasure_generation(),
        total_entries: ed.total_entries(),
        tenant_id: eff_tenant.to_string(),
        max_age_ms,
        minute_bucket: now_ms.div_euclid(60_000),
    });

    static COUNT_CACHE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<EntityDirViewCountCacheKey, (u64, u64)>>,
    > = std::sync::OnceLock::new();
    const MAX_COUNT_CACHE_ENTRIES: usize = 256;

    if let Some(ref key) = cache_key {
        let cache = COUNT_CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
        if let Ok(guard) = cache.lock() {
            if let Some(&counts) = guard.get(key) {
                return counts;
            }
        }
    }

    let lease_min = now_ms.saturating_sub(30 * 86_400_000);
    let leases = ed
        .export_priority_resolved_leases(eff_tenant, lease_min, now_ms, max_age_ms, Some(rbac))
        .len() as u64;
    let sensors = ed.export_sensor_bindings(eff_tenant, Some(rbac)).len() as u64;
    let counts = (leases, sensors);

    if let Some(key) = cache_key {
        let cache = COUNT_CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
        if let Ok(mut guard) = cache.lock() {
            if guard.len() >= MAX_COUNT_CACHE_ENTRIES {
                guard.clear();
            }
            guard.insert(key, counts);
        }
    }

    counts
}

fn append_entity_directory_view_infos(
    views: &mut Vec<AgentLaneViewInfo>,
    snap: &LiveStoreSnapshot,
    rbac: &RbacScope,
    scope: &ScopeSet,
    now_ms: i64,
) {
    // P3-7: Compute per-view row counts strictly from the caller's tenant slice (never
    // `ed.total_entries()` across all tenants), cached per content-addressed snapshot + tenant
    // so repeated schema introspection avoids exporting/cloning the full tenant directory.
    // Keep 0 for source-restricted principals.
    let (leases_count, sensors_count) = if !scope.is_restricted() {
        if let Some(ed) = snap.entity_directory.as_deref() {
            let eff_tenant = rbac
                .tenant_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("default");
            cached_entity_directory_view_counts(ed, eff_tenant, rbac, now_ms)
        } else {
            (0, 0)
        }
    } else {
        (0, 0)
    };
    for v in ENTITY_DIRECTORY_VIEWS {
        let row_count = match v.name {
            ENTITY_DIRECTORY_LEASES_VIEW => leases_count,
            ENTITY_DIRECTORY_SENSORS_VIEW => sensors_count,
            _ => 0,
        };
        views.push(AgentLaneViewInfo {
            name: v.name.to_string(),
            class_uid: v.class_uid,
            description: v.description.to_string(),
            row_count,
        });
    }
}

fn build_live_schema_from_snapshot(
    snap: &LiveStoreSnapshot,
    rbac: &RbacScope,
    scope: &ScopeSet,
    quota: &AgentLaneQuota,
    now: DateTime<Utc>,
    allow_entity_directory: bool,
) -> AgentLaneLiveSchema {
    struct SourceAcc {
        row_count: u64,
        segment_count: usize,
        class_uids: BTreeSet<u32>,
        min_ms: Option<i64>,
        max_ms: Option<i64>,
    }
    struct ClassAcc {
        row_count: u64,
        segment_count: usize,
        versions: BTreeSet<String>,
    }

    let mut source_map: BTreeMap<String, SourceAcc> = BTreeMap::new();
    let mut class_map: BTreeMap<u32, ClassAcc> = BTreeMap::new();
    let mut live_dynamic_cols: BTreeSet<String> = BTreeSet::new();
    let mut total_segments = 0usize;
    let mut total_rows = 0u64;
    let mut global_min: Option<i64> = None;
    let mut global_max: Option<i64> = None;

    for seg in &snap.segments {
        let meta = seg.meta();
        if scope.signals_denied() && meta.class_uid == 2004 {
            continue;
        }
        if !rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids) {
            continue;
        }
        let mut seg_allowed_rows = 0u64;
        let mut seg_has_allowed = false;

        // P0-9: for restricted callers, count ONLY origin-visible `class_uid = 2004` findings
        // via columnar provenance classification (0 `OcsfRecord` allocations, ~1–5 MiB peak!).
        if meta.class_uid == 2004 && scope.is_restricted() {
            if let Ok(reader) = seg.open() {
                let visible_count = super::adapter::count_visible_2004_rows_reader(
                    &reader, &rbac, scope, true, None,
                )
                .ok()
                .flatten()
                .unwrap_or(0);
                if visible_count > 0 {
                    seg_has_allowed = true;
                    seg_allowed_rows = visible_count;
                    let acc = source_map
                        .entry("detection_finding".to_string())
                        .or_insert_with(|| SourceAcc {
                            row_count: 0,
                            segment_count: 0,
                            class_uids: BTreeSet::new(),
                            min_ms: None,
                            max_ms: None,
                        });
                    acc.row_count = acc.row_count.saturating_add(visible_count);
                    acc.segment_count += 1;
                    acc.class_uids.insert(2004);
                    acc.min_ms = Some(
                        acc.min_ms
                            .map_or(meta.min_event_time_ms, |m| m.min(meta.min_event_time_ms)),
                    );
                    acc.max_ms = Some(
                        acc.max_ms
                            .map_or(meta.max_event_time_ms, |m| m.max(meta.max_event_time_ms)),
                    );
                }
            }
        } else if !meta.source_type_counts.is_empty() {
            for (&stid, &cnt) in &meta.source_type_counts {
                if !rbac.allows(stid) {
                    continue;
                }
                seg_has_allowed = true;
                seg_allowed_rows = seg_allowed_rows.saturating_add(cnt);
                let name = meta
                    .source_type_names
                    .get(&stid)
                    .cloned()
                    .unwrap_or_else(|| format!("source_type_{stid}"));
                let acc = source_map.entry(name).or_insert_with(|| SourceAcc {
                    row_count: 0,
                    segment_count: 0,
                    class_uids: BTreeSet::new(),
                    min_ms: None,
                    max_ms: None,
                });
                acc.row_count = acc.row_count.saturating_add(cnt);
                acc.segment_count += 1;
                acc.class_uids.insert(meta.class_uid);
                acc.min_ms = Some(
                    acc.min_ms
                        .map_or(meta.min_event_time_ms, |m| m.min(meta.min_event_time_ms)),
                );
                acc.max_ms = Some(
                    acc.max_ms
                        .map_or(meta.max_event_time_ms, |m| m.max(meta.max_event_time_ms)),
                );
            }
        } else {
            // Fallback when a segment only recorded `source_type_ids`
            let allowed_ids: Vec<u16> = meta
                .source_type_ids
                .iter()
                .copied()
                .filter(|&id| rbac.allows(id))
                .collect();
            if !allowed_ids.is_empty() || (!rbac.is_source_restricted() && meta.row_count > 0) {
                seg_has_allowed = true;
                seg_allowed_rows = meta.row_count;
                let per_src = if allowed_ids.is_empty() {
                    meta.row_count
                } else {
                    (meta.row_count / allowed_ids.len() as u64).max(1)
                };
                for stid in allowed_ids {
                    let name = meta
                        .source_type_names
                        .get(&stid)
                        .cloned()
                        .unwrap_or_else(|| format!("source_type_{stid}"));
                    let acc = source_map.entry(name).or_insert_with(|| SourceAcc {
                        row_count: 0,
                        segment_count: 0,
                        class_uids: BTreeSet::new(),
                        min_ms: None,
                        max_ms: None,
                    });
                    acc.row_count = acc.row_count.saturating_add(per_src);
                    acc.segment_count += 1;
                    acc.class_uids.insert(meta.class_uid);
                    acc.min_ms = Some(
                        acc.min_ms
                            .map_or(meta.min_event_time_ms, |m| m.min(meta.min_event_time_ms)),
                    );
                    acc.max_ms = Some(
                        acc.max_ms
                            .map_or(meta.max_event_time_ms, |m| m.max(meta.max_event_time_ms)),
                    );
                }
            }
        }

        if !seg_has_allowed {
            continue;
        }

        total_segments += 1;
        total_rows = total_rows.saturating_add(seg_allowed_rows);
        global_min = Some(
            global_min.map_or(meta.min_event_time_ms, |m| m.min(meta.min_event_time_ms)),
        );
        global_max = Some(
            global_max.map_or(meta.max_event_time_ms, |m| m.max(meta.max_event_time_ms)),
        );

        let c_acc = class_map.entry(meta.class_uid).or_insert_with(|| ClassAcc {
            row_count: 0,
            segment_count: 0,
            versions: BTreeSet::new(),
        });
        c_acc.row_count = c_acc.row_count.saturating_add(seg_allowed_rows);
        c_acc.segment_count += 1;
        c_acc.versions.insert(meta.ocsf_version.as_str().to_string());

        for col in &seg.schema().scalar_columns {
            if !is_internal_segment_col(col) && live_dynamic_cols.len() < 256 {
                live_dynamic_cols.insert(col.clone());
            }
        }
    }

    // P1-11: Also include RBAC-permitted cold Parquet segments in live schema coverage!
    let (allowed_cold, _) = prune_cold_segments(&snap.cold_segments, None, (None, None), rbac);
    for cref in allowed_cold {
        if cref.class_uid == 2004 && (scope.signals_denied() || scope.is_restricted()) {
            // Fail closed: skip cold 2004 header stats when caller lacks detections:view or is
            // source-restricted (cannot verify row-level origin provenance from headers alone).
            continue;
        }
        let mut cref_allowed_rows = 0u64;
        let mut cref_has_allowed = false;
        if !cref.source_type_counts.is_empty() {
            for (&stid, &cnt) in &cref.source_type_counts {
                if !rbac.allows(stid) {
                    continue;
                }
                cref_has_allowed = true;
                cref_allowed_rows = cref_allowed_rows.saturating_add(cnt);
                let name = cref
                    .source_type_names
                    .get(&stid)
                    .cloned()
                    .unwrap_or_else(|| format!("source_type_{stid}"));
                let acc = source_map.entry(name).or_insert_with(|| SourceAcc {
                    row_count: 0,
                    segment_count: 0,
                    class_uids: BTreeSet::new(),
                    min_ms: None,
                    max_ms: None,
                });
                acc.row_count = acc.row_count.saturating_add(cnt);
                acc.segment_count += 1;
                acc.class_uids.insert(cref.class_uid);
                acc.min_ms = Some(
                    acc.min_ms
                        .map_or(cref.min_event_time_ms, |m| m.min(cref.min_event_time_ms)),
                );
                acc.max_ms = Some(
                    acc.max_ms
                        .map_or(cref.max_event_time_ms, |m| m.max(cref.max_event_time_ms)),
                );
            }
        } else {
            let allowed_ids: Vec<u16> = cref
                .source_type_ids
                .iter()
                .copied()
                .filter(|&id| rbac.allows(id))
                .collect();
            if !allowed_ids.is_empty() || (!rbac.is_source_restricted() && cref.row_count > 0) {
                cref_has_allowed = true;
                cref_allowed_rows = cref.row_count;
                let per_src = if allowed_ids.is_empty() {
                    cref.row_count
                } else {
                    (cref.row_count / allowed_ids.len() as u64).max(1)
                };
                for stid in allowed_ids {
                    let name = cref
                        .source_type_names
                        .get(&stid)
                        .cloned()
                        .unwrap_or_else(|| format!("source_type_{stid}"));
                    let acc = source_map.entry(name).or_insert_with(|| SourceAcc {
                        row_count: 0,
                        segment_count: 0,
                        class_uids: BTreeSet::new(),
                        min_ms: None,
                        max_ms: None,
                    });
                    acc.row_count = acc.row_count.saturating_add(per_src);
                    acc.segment_count += 1;
                    acc.class_uids.insert(cref.class_uid);
                    acc.min_ms = Some(
                        acc.min_ms
                            .map_or(cref.min_event_time_ms, |m| m.min(cref.min_event_time_ms)),
                    );
                    acc.max_ms = Some(
                        acc.max_ms
                            .map_or(cref.max_event_time_ms, |m| m.max(cref.max_event_time_ms)),
                    );
                }
            }
        }
        if !cref_has_allowed {
            continue;
        }
        total_segments += 1;
        total_rows = total_rows.saturating_add(cref_allowed_rows);
        global_min = Some(
            global_min.map_or(cref.min_event_time_ms, |m| m.min(cref.min_event_time_ms)),
        );
        global_max = Some(
            global_max.map_or(cref.max_event_time_ms, |m| m.max(cref.max_event_time_ms)),
        );
        let c_acc = class_map.entry(cref.class_uid).or_insert_with(|| ClassAcc {
            row_count: 0,
            segment_count: 0,
            versions: BTreeSet::new(),
        });
        c_acc.row_count = c_acc.row_count.saturating_add(cref_allowed_rows);
        c_acc.segment_count += 1;
        c_acc.versions.insert(cref.ocsf_version.as_str().to_string());
    }

    let active_source_types: Vec<LiveSourceTypeInfo> = source_map
        .into_iter()
        .map(|(source_type, acc)| LiveSourceTypeInfo {
            source_type,
            row_count: acc.row_count,
            segment_count: acc.segment_count,
            class_uids: acc.class_uids.into_iter().collect(),
            min_time: acc.min_ms.map(format_epoch_ms_rfc3339),
            max_time: acc.max_ms.map(format_epoch_ms_rfc3339),
        })
        .collect();

    let active_classes: Vec<LiveOcsfClassInfo> = class_map
        .iter()
        .map(|(&class_uid, acc)| {
            let (class_name, view_name, key_fields) = ocsf_class_metadata(class_uid);
            LiveOcsfClassInfo {
                class_uid,
                class_name: class_name.to_string(),
                view_name: view_name.to_string(),
                row_count: acc.row_count,
                segment_count: acc.segment_count,
                ocsf_versions: acc.versions.iter().cloned().collect(),
                key_fields: key_fields.iter().map(|s| (*s).to_string()).collect(),
            }
        })
        .collect();

    let mut views: Vec<AgentLaneViewInfo> = OCSF_VIEWS
        .iter()
        .filter(|v| !(scope.signals_denied() && v.class_uid == Some(2004)))
        .map(|v| {
            let row_count = match v.class_uid {
                None => total_rows,
                Some(cid) => class_map.get(&cid).map_or(0, |a| a.row_count),
            };
            AgentLaneViewInfo {
                name: v.name.to_string(),
                class_uid: v.class_uid,
                description: v.description.to_string(),
                row_count,
            }
        })
        .collect();
    if allow_entity_directory {
        append_entity_directory_view_infos(&mut views, snap, rbac, scope, now.timestamp_millis());
    }

    let mut seen_cols = BTreeSet::new();
    let mut promoted_columns: Vec<AgentLaneColumnSpec> = CANONICAL_PROMOTED_COLUMNS
        .iter()
        .map(|c| {
            seen_cols.insert(c.name.to_string());
            AgentLaneColumnSpec {
                name: c.name.to_string(),
                duckdb_type: c.kind.duckdb_type().to_string(),
                category: c.category.to_string(),
                description: c.description.to_string(),
            }
        })
        .collect();
    let dynamic_raw: Vec<String> = live_dynamic_cols
        .into_iter()
        .filter(|col| !seen_cols.contains(col))
        .collect();
    for col in plan_extra_ocsf_columns(&dynamic_raw) {
        promoted_columns.push(AgentLaneColumnSpec {
            name: col.duckdb_name,
            duckdb_type: "VARCHAR".to_string(),
            category: "Live Segment Field".to_string(),
            description: "Observed scalar OCSF column in active nano/spool segments".to_string(),
        });
    }

    let time_coverage = LiveTimeCoverage {
        min_event_time_ms: global_min,
        max_event_time_ms: global_max,
        min_time: global_min.map(format_epoch_ms_rfc3339),
        max_time: global_max.map(format_epoch_ms_rfc3339),
    };

    let skill_pack = build_ocsf_1_10_skill_pack_with_enrichment_access(
        &active_source_types,
        &active_classes,
        &time_coverage,
        quota,
        allow_entity_directory,
    );

    AgentLaneLiveSchema {
        format: AGENTLANE_SCHEMA_FORMAT.to_string(),
        storage_backend: "nanostore".to_string(),
        ocsf_version: AGENTLANE_OCSF_VERSION.to_string(),
        generated_at: now,
        endpoints: AgentLaneEndpoints {
            npl: "/api/agentlane/npl".to_string(),
            sql: "/api/agentlane/sql".to_string(),
            schema: "/api/agentlane/schema".to_string(),
        },
        total_segments,
        total_rows,
        store_generation: snap.generation,
        time_coverage,
        active_source_types,
        active_classes,
        views,
        promoted_columns,
        quota: quota.clone(),
        skill_pack,
    }
}

/// Generate a concise, ready-to-drop OCSF `1.10.0` `SKILL.md` + JSON query examples pack
/// grounded in the live `nanostore` inventory.
///
/// Fails closed on `entity_directory_*` views (`allow_entity_directory = false`).
pub fn build_ocsf_1_10_skill_pack(
    active_source_types: &[LiveSourceTypeInfo],
    active_classes: &[LiveOcsfClassInfo],
    time_coverage: &LiveTimeCoverage,
    quota: &AgentLaneQuota,
) -> AgentLaneSkillPack {
    build_ocsf_1_10_skill_pack_with_enrichment_access(
        active_source_types,
        active_classes,
        time_coverage,
        quota,
        false,
    )
}

/// Generate the OCSF `1.10.0` `SKILL.md` + JSON query examples pack, conditionally including the
/// `entity_directory_*` views section & example ONLY when `allow_entity_directory` is `true`
/// (Fable R1 P3-8).
pub fn build_ocsf_1_10_skill_pack_with_enrichment_access(
    active_source_types: &[LiveSourceTypeInfo],
    active_classes: &[LiveOcsfClassInfo],
    time_coverage: &LiveTimeCoverage,
    quota: &AgentLaneQuota,
    allow_entity_directory: bool,
) -> AgentLaneSkillPack {
    let mut md = String::with_capacity(3072);
    md.push_str("---\n");
    md.push_str("name: nano-agentlane-ocsf-1.10\n");
    md.push_str("description: Query NanoSIEM nano/spool OCSF 1.10.0 security telemetry safely over /api/agentlane/{npl,sql,schema}\n");
    md.push_str("---\n\n");
    md.push_str("# NanoSIEM Native Agent Lane (OCSF 1.10.0 / nano/spool)\n\n");
    md.push_str("Use NanoSIEM's isolated Agent Lane HTTP endpoints to hunt and analyze OCSF 1.10.0 security telemetry without impacting interactive SOC analysts.\n\n");

    md.push_str("## Endpoints & Authentication\n\n");
    md.push_str("- `GET  /api/agentlane/schema` — Live active `source_types`, OCSF `1.10.0` classes, views, columns, and quota caps.\n");
    md.push_str("- `POST /api/agentlane/npl`    — Fast piped nPL hunts (`{\"query\": \"...\", \"limit\": 200}`).\n");
    md.push_str("- `POST /api/agentlane/sql`    — Strictly read-only DuckDB `SELECT` / `WITH ... SELECT` analytics (`{\"sql\": \"...\", \"limit\": 200}`).\n");
    md.push_str("- Auth header: `Authorization: Bearer <token>` or `X-API-Key: <key>` (requires `search:execute`).\n\n");

    md.push_str("## Live Store Coverage\n\n");
    if let (Some(min_t), Some(max_t)) = (&time_coverage.min_time, &time_coverage.max_time) {
        md.push_str(&format!("- **Time window**: `{min_t}` .. `{max_t}`\n"));
    } else {
        md.push_str("- **Time window**: no events indexed yet\n");
    }
    md.push_str(&format!(
        "- **Quota tier**: `{}` (`max_concurrent_queries={}`, `max_queries_per_minute={}`, `max_rows={}`, `timeout_secs={}s`, `max_memory_mb={}MB`)\n\n",
        quota.tier_name,
        quota.max_concurrent_queries,
        quota.max_queries_per_minute,
        quota.max_rows,
        quota.timeout_secs,
        quota.max_memory_mb,
    ));

    md.push_str("### Active Source Types\n\n");
    if active_source_types.is_empty() {
        md.push_str("- *(none visible in current RBAC scope)*\n");
    } else {
        for st in active_source_types.iter().take(25) {
            let classes: Vec<String> = st.class_uids.iter().map(ToString::to_string).collect();
            md.push_str(&format!(
                "- `{}` — {} events ({} segments, classes: [{}])\n",
                st.source_type,
                st.row_count,
                st.segment_count,
                classes.join(", ")
            ));
        }
    }
    md.push('\n');

    md.push_str("### Active OCSF 1.10.0 Classes & DuckDB Views\n\n");
    if active_classes.is_empty() {
        md.push_str("- Unified view `ocsf_events` + per-class views `ocsf_process_activity` (1007), `ocsf_authentication` (3002), `ocsf_network_activity` (4001), `ocsf_http_activity` (4002), `ocsf_dns_activity` (4003), `ocsf_api_activity` (6003), `ocsf_detection_finding` (2004).\n");
    } else {
        for cls in active_classes {
            md.push_str(&format!(
                "- `class_uid={}` (**{}**) -> view `{}` ({} events) — key fields: `{}`\n",
                cls.class_uid,
                cls.class_name,
                cls.view_name,
                cls.row_count,
                cls.key_fields.join("`, `")
            ));
        }
    }
    md.push('\n');

    md.push_str("## OCSF 1.10.0 Query Rules\n\n");
    md.push_str("1. **Use OCSF 1.10.0 dotted paths only** (never legacy UDM field names). In DuckDB SQL, wrap dotted column names in double quotes: `\"src_endpoint.ip\"`, `\"process.cmd_line\"`, `\"actor.user.name\"`.\n");
    md.push_str("2. **Class-aware identity placement**: Authentication (`class_uid=3002`, `ocsf_authentication`) stores the account in `user.name`; Process (`1007`), File (`1001`), Network (`4001`), and API (`6003`) store the initiator in `actor.user.name`.\n");
    md.push_str("3. **Compare OCSF enums by integer code**: `status_id` (`1` Success, `2` Failure), `disposition_id` (`1` Allowed, `2` Blocked), `action_id` (`1` Allowed, `2` Denied), `logon_type_id` (`2` Interactive, `3` Network, `10` Remote Interactive).\n");
    if allow_entity_directory {
        md.push_str("4. **Read-only SQL sandbox**: Single `SELECT` or `WITH ... SELECT` only against materialized `ocsf_*` and `entity_directory_*` views. No DDL/DML, no `;` multi-statements, no comments, no file/URL table functions (`read_parquet`, `read_csv`, `httpfs`). Always pass `time_range` and `LIMIT`.\n");
    } else {
        md.push_str("4. **Read-only SQL sandbox**: Single `SELECT` or `WITH ... SELECT` only against materialized `ocsf_*` views. No DDL/DML, no `;` multi-statements, no comments, no file/URL table functions (`read_parquet`, `read_csv`, `httpfs`). Always pass `time_range` and `LIMIT`.\n");
    }
    md.push_str("5. **Unpromoted fields**: Extract arbitrary nested OCSF attributes via `json_extract_string(raw_event_json, '$.path.to.field')`.\n\n");

    if allow_entity_directory {
        md.push_str("### Entity Directory Views (`enrichments:view`)\n\n");
        md.push_str("RBAC-filtered, GDPR-redacted read-only views backed by `EntityDirectorySnapshot`:\n");
        md.push_str("- `entity_directory_leases`: `(ip, hostname, user, source, identity_source, identity_confidence, reassignment_suspected, identity_gap_secs, priority, lease_start_ms, valid_to_ms)` — time-versioned IP-to-host/user leases.\n");
        md.push_str("- `entity_directory_sensors`: `(sensor_id, hostname, fqdn, os_name, source, observed_at_ms, is_fdr_aidmaster)` — endpoint sensor & CrowdStrike FDR `aidmaster` bindings.\n");
        md.push_str("- **Non-DHCP IP reassignment guard (`[-20m, +20m]`)**: Non-DHCP observations (`fdr_aidmaster`, `edr_observed`, `auth_observed`, `network_observed`) are NOT real-time lease grants like DHCP. Whenever `reassignment_suspected = true` or `identity_confidence` is `'ambiguous'` / `'low'`, inspect `entity_directory_leases` across `[T - 20m, T + 20m]` (or `identity_candidates` from `| resolve_identity`) and corroborate with process/auth/sensor evidence before attributing an event to a single host.\n");
    }

    let mut examples = vec![
        AgentLaneQueryExample {
            title: "Top failed authentications by account and source IP (nPL)".to_string(),
            mode: "npl".to_string(),
            query: "class_uid=3002 status_id=2 | stats count by user.name, src_endpoint.ip | sort -count | head 25".to_string(),
            description: "Finds brute-force / password-spray targets using OCSF 1.10.0 Authentication (3002) paths.".to_string(),
        },
        AgentLaneQueryExample {
            title: "Process execution summary by executable & actor (DuckDB SQL)".to_string(),
            mode: "sql".to_string(),
            query: "SELECT \"process.name\", \"actor.user.name\", COUNT(*) AS execs FROM ocsf_process_activity GROUP BY 1, 2 ORDER BY execs DESC LIMIT 50".to_string(),
            description: "Analytical GROUP BY over the materialized OCSF Process Activity (1007) view.".to_string(),
        },
        AgentLaneQueryExample {
            title: "Blocked outbound network destinations (DuckDB SQL)".to_string(),
            mode: "sql".to_string(),
            query: "SELECT \"src_endpoint.ip\", \"dst_endpoint.ip\", \"dst_endpoint.port\", COUNT(*) AS hits FROM ocsf_network_activity WHERE \"disposition_id\" = 2 GROUP BY 1, 2, 3 ORDER BY hits DESC LIMIT 50".to_string(),
            description: "Groups blocked connections (`disposition_id = 2`) over `ocsf_network_activity` (4001).".to_string(),
        },
        AgentLaneQueryExample {
            title: "Suspicious DNS queries by hostname (DuckDB SQL)".to_string(),
            mode: "sql".to_string(),
            query: "SELECT \"query.hostname\", \"rcode_id\", COUNT(*) AS queries FROM ocsf_dns_activity GROUP BY 1, 2 ORDER BY queries DESC LIMIT 50".to_string(),
            description: "Highlights top queried domains and NXDOMAIN bursts (`rcode_id = 3`) over `ocsf_dns_activity` (4003).".to_string(),
        },
        AgentLaneQueryExample {
            title: "Cloud API mutations across providers (DuckDB SQL)".to_string(),
            mode: "sql".to_string(),
            query: "SELECT \"cloud.provider\", \"api.service.name\", \"api.operation\", \"actor.user.name\", COUNT(*) AS calls FROM ocsf_api_activity GROUP BY 1, 2, 3, 4 ORDER BY calls DESC LIMIT 50".to_string(),
            description: "Audits cloud control-plane calls over `ocsf_api_activity` (6003).".to_string(),
        },
    ];
    if allow_entity_directory {
        examples.push(AgentLaneQueryExample {
            title: "Audit IP leases and suspected non-DHCP reassignments (DuckDB SQL)".to_string(),
            mode: "sql".to_string(),
            query: "SELECT ip, hostname, user, identity_source, identity_confidence, reassignment_suspected, identity_gap_secs FROM entity_directory_leases ORDER BY lease_start_ms DESC LIMIT 50".to_string(),
            description: "Inspects RBAC-filtered, GDPR-redacted Entity Directory IP leases with non-DHCP [-20m, +20m] reassignment confidence flags (requires enrichments:view).".to_string(),
        });
    }

    AgentLaneSkillPack {
        name: "nano-agentlane-ocsf-1.10".to_string(),
        ocsf_version: AGENTLANE_OCSF_VERSION.to_string(),
        skill_markdown: md,
        examples,
    }
}

/// Build an ordered JSON object summary of an error for HTTP responses.
pub fn error_payload(code: &str, message: impl Into<String>) -> Value {
    let mut m = Map::new();
    m.insert("code".to_string(), Value::String(code.to_string()));
    m.insert("message".to_string(), Value::String(message.into()));
    let mut root = Map::new();
    root.insert("error".to_string(), Value::Object(m));
    Value::Object(root)
}

// ============================================================================
// Unit & Integration Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration as ChronoDuration;
    use nano_spool::ingest::deterministic_source_type_id;
    use nano_spool::storage::live_store::{
        write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
    };
    use nano_spool::storage::writer::WriterConfig;
    use nano_spool::types::{mint_uuidv8, OcsfVersion};
    use serde_json::json;
    use std::path::PathBuf;

    fn make_temp_dir(prefix: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "nanosiem_agentlane_{prefix}_{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn write_test_store(prefix: &str) -> (PathBuf, Arc<NanoOcsfBackend>, i64) {
        let dir = make_temp_dir(prefix);
        let now_ms = Utc::now().timestamp_millis();

        let proc_stid = deterministic_source_type_id("edr_process_ocsf");
        let auth_stid = deterministic_source_type_id("windows_security_ocsf");
        let audit_stid = deterministic_source_type_id("audit");

        let proc_records = vec![
            OcsfRecord {
                id: mint_uuidv8(now_ms - 60_000, 1007, 1, 1),
                event_time_ms: now_ms - 60_000,
                ingest_time_ms: now_ms,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: proc_stid,
                source_type: "edr_process_ocsf".to_string(),
                payload: json!({
                    "class_uid": 1007,
                    "category_uid": 1,
                    "activity_id": 1,
                    "severity_id": 2,
                    "status_id": 1,
                    "device": { "hostname": "wks-01", "ip": "10.0.1.10" },
                    "actor": { "user": { "name": "alice" } },
                    "process": {
                        "name": "powershell.exe",
                        "pid": 4242,
                        "cmd_line": "powershell.exe -enc SQBFAFgA -- DROP TABLE demo",
                        "parent_process": { "name": "winword.exe" }
                    }
                }),
                wire_bytes: 320,
                matched_rule_ids: Vec::new(),
            },
            OcsfRecord {
                id: mint_uuidv8(now_ms - 45_000, 1007, 1, 2),
                event_time_ms: now_ms - 45_000,
                ingest_time_ms: now_ms,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: proc_stid,
                source_type: "edr_process_ocsf".to_string(),
                payload: json!({
                    "class_uid": 1007,
                    "category_uid": 1,
                    "activity_id": 1,
                    "severity_id": 1,
                    "status_id": 1,
                    "device": { "hostname": "wks-02", "ip": "10.0.1.11" },
                    "actor": { "user": { "name": "alice" } },
                    "process": {
                        "name": "powershell.exe",
                        "pid": 4243,
                        "cmd_line": "powershell.exe Get-Process",
                        "parent_process": { "name": "explorer.exe" }
                    }
                }),
                wire_bytes: 280,
                matched_rule_ids: Vec::new(),
            },
            OcsfRecord {
                id: mint_uuidv8(now_ms - 30_000, 1007, 1, 3),
                event_time_ms: now_ms - 30_000,
                ingest_time_ms: now_ms,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: proc_stid,
                source_type: "edr_process_ocsf".to_string(),
                payload: json!({
                    "class_uid": 1007,
                    "category_uid": 1,
                    "activity_id": 1,
                    "severity_id": 1,
                    "status_id": 1,
                    "device": { "hostname": "wks-03", "ip": "10.0.1.12" },
                    "actor": { "user": { "name": "bob" } },
                    "process": {
                        "name": "curl",
                        "pid": 9001,
                        "cmd_line": "curl https://example.com/health"
                    }
                }),
                wire_bytes: 240,
                matched_rule_ids: Vec::new(),
            },
        ];

        let auth_records = vec![
            OcsfRecord {
                id: mint_uuidv8(now_ms - 25_000, 3002, 1, 4),
                event_time_ms: now_ms - 25_000,
                ingest_time_ms: now_ms,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: auth_stid,
                source_type: "windows_security_ocsf".to_string(),
                payload: json!({
                    "class_uid": 3002,
                    "category_uid": 3,
                    "activity_id": 1,
                    "status_id": 2,
                    "logon_type_id": 3,
                    "user": { "name": "jdoe", "domain": "CORP" },
                    "src_endpoint": { "ip": "198.51.100.42" },
                    "device": { "hostname": "dc-01" }
                }),
                wire_bytes: 220,
                matched_rule_ids: Vec::new(),
            },
            OcsfRecord {
                id: mint_uuidv8(now_ms - 15_000, 3002, 1, 5),
                event_time_ms: now_ms - 15_000,
                ingest_time_ms: now_ms,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: auth_stid,
                source_type: "windows_security_ocsf".to_string(),
                payload: json!({
                    "class_uid": 3002,
                    "category_uid": 3,
                    "activity_id": 1,
                    "status_id": 1,
                    "logon_type_id": 10,
                    "user": { "name": "admin", "domain": "CORP" },
                    "src_endpoint": { "ip": "10.0.0.5" },
                    "device": { "hostname": "dc-01" }
                }),
                wire_bytes: 220,
                matched_rule_ids: Vec::new(),
            },
        ];

        // Sensitive internal audit event — must be hidden when caller lacks `audit:view`!
        let audit_records = vec![OcsfRecord {
            id: mint_uuidv8(now_ms - 10_000, 6003, 1, 6),
            event_time_ms: now_ms - 10_000,
            ingest_time_ms: now_ms,
            class_uid: 6003,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: audit_stid,
            source_type: "audit".to_string(),
            payload: json!({
                "class_uid": 6003,
                "category_uid": 6,
                "activity_id": 1,
                "status_id": 1,
                "actor": { "user": { "name": "superadmin" } },
                "api": { "operation": "RotateMasterKey", "service": { "name": "nanosiem" } }
            }),
            wire_bytes: 200,
            matched_rule_ids: Vec::new(),
        }];

        let coord = ManifestCoordinator::open(&dir).expect("open manifest");
        for (name, recs) in [
            ("seg_proc", proc_records),
            ("seg_auth", auth_records),
            ("seg_audit", audit_records),
        ] {
            let file_name = format!("{name}.seg");
            let (meta, _) = write_segment_atomic_with_sidecar(
                &dir.join(&file_name),
                recs,
                WriterConfig {
                    segment_id: name.into(),
                    ..Default::default()
                },
            )
            .expect("write segment");
            coord
                .commit_segment(ManifestSegmentEntry::from_meta(&meta, file_name, "l0"), None)
                .expect("commit segment");
        }

        let backend = Arc::new(NanoOcsfBackend::open(&dir).expect("open backend"));
        (dir, backend, now_ms)
    }

    #[test]
    fn sql_sandbox_rejects_ddl_dml_external_functions_and_injections() {
        let forbidden_queries = [
            "",
            "   ",
            "DROP TABLE ocsf_events",
            "DELETE FROM ocsf_events WHERE class_uid = 1007",
            "INSERT INTO ocsf_events VALUES (1)",
            "UPDATE ocsf_events SET message = 'pwn'",
            "ALTER TABLE ocsf_events ADD COLUMN x INT",
            "CREATE TABLE evil AS SELECT 1",
            "ATTACH '/tmp/evil.db' AS evil",
            "COPY ocsf_events TO '/tmp/exfil.csv'",
            "PRAGMA database_list",
            "SET enable_external_access = true",
            "LOAD httpfs",
            "INSTALL httpfs",
            "CALL pragma_version()",
            "SELECT * FROM ocsf_events; DROP TABLE ocsf_events",
            "SELECT 1; SELECT 2",
            "SELECT * FROM read_parquet('/etc/passwd')",
            "SELECT * FROM read_csv('/etc/passwd')",
            "SELECT * FROM read_csv_auto('/etc/hosts')",
            "SELECT * FROM read_json('/etc/passwd')",
            "SELECT * FROM glob('/etc/*')",
            "SELECT * FROM '/etc/passwd'",
            "SELECT * FROM 's3://bucket/secret.parquet'",
            "SELECT * FROM ocsf_stream_arrow(12345)",
            "SELECT * FROM duckdb_secrets()",
            "SELECT * FROM duckdb_settings()",
            "SELECT current_setting('temp_directory')",
            "SELECT getenv('DATABASE_URL')",
            "SELECT * FROM system.tables",
            "SELECT * FROM information_schema.tables",
            "SELECT * FROM pg_catalog.pg_tables",
            "SELECT * FROM ocsf_events -- trailing comment",
            "SELECT /* hidden */ * FROM ocsf_events",
            "SELECT * FROM unknown_secret_table",
            "SELECT * FROM ocsf_events, '/etc/passwd'",
            "SELECT * FROM ocsf_events, range(1000000)",
            "SELECT * FROM ocsf_events, secret_table",
            "WITH x AS (SELECT * FROM read_parquet('/etc/passwd')) SELECT * FROM x",
            "SELECT * INTO evil FROM ocsf_events",
            "REPLACE INTO ocsf_events VALUES (1)",
        ];

        for q in forbidden_queries {
            assert!(
                validate_agentlane_sql(q).is_err(),
                "expected SQL sandbox to reject: {q:?}"
            );
        }
    }

    #[test]
    fn sql_sandbox_allows_legitimate_readonly_selects_and_ctes() {
        let allowed_queries = [
            "SELECT COUNT(*) AS total FROM ocsf_events",
            "SELECT \"process.name\", COUNT(*) AS cnt FROM ocsf_process_activity GROUP BY 1 ORDER BY cnt DESC LIMIT 20;",
            "SELECT \"process.cmd_line\" FROM ocsf_process_activity WHERE \"process.cmd_line\" LIKE '%DROP TABLE%' AND \"process.cmd_line\" NOT LIKE '%read_parquet%'",
            "WITH failed_auth AS (SELECT \"user.name\" AS acct, \"src_endpoint.ip\" AS ip FROM ocsf_authentication WHERE \"status_id\" = 2) SELECT acct, ip, COUNT(*) AS attempts FROM failed_auth GROUP BY 1, 2 ORDER BY attempts DESC LIMIT 10",
            "SELECT EXTRACT(HOUR FROM CAST(\"timestamp\" AS TIMESTAMP)) AS hr, COUNT(*) FROM ocsf_events GROUP BY 1",
            "SELECT replace(\"process.name\", '.exe', '') AS base_name FROM ocsf_process_activity LIMIT 5",
            "SELECT 1 + 1 AS two",
        ];

        for q in allowed_queries {
            let res = validate_agentlane_sql(q);
            assert!(
                res.is_ok(),
                "expected SQL sandbox to allow `{q}`, got err: {res:?}"
            );
            assert!(
                !res.unwrap().ends_with(';'),
                "trailing semicolon should be stripped"
            );
        }
    }

    #[tokio::test]
    async fn duckdb_sql_executes_analytical_queries_and_enforces_rbac_and_max_rows() {
        let (dir, backend, _now_ms) = write_test_store("duckdb_analytics");
        let exec = AgentLaneExecutor::new(AgentLaneQuota::custom(2, 60, 2, 30, 128));

        // 1. GROUP BY on `ocsf_process_activity` view
        let resp = exec
            .execute_sql(
                &backend,
                "token-1",
                &AgentLaneSqlRequest {
                    sql: "SELECT \"process.name\" AS proc, COUNT(*) AS cnt FROM ocsf_process_activity GROUP BY 1 ORDER BY cnt DESC, proc ASC".to_string(),
                    time_range: None,
                    limit: None,
                },
                &ScopeSet::unrestricted(),
            )
            .await
            .expect("process group by");
        assert_eq!(resp.storage_backend, "nanostore");
        assert_eq!(resp.ocsf_version, "1.10.0");
        assert_eq!(resp.row_count, 2);
        assert_eq!(resp.rows[0]["proc"], json!("powershell.exe"));
        assert_eq!(resp.rows[0]["cnt"], json!(2));
        assert_eq!(resp.rows[1]["proc"], json!("curl"));
        assert_eq!(resp.rows[1]["cnt"], json!(1));

        // 2. String literal containing `DROP TABLE` is allowed and matches the powershell row
        let drop_literal = exec
            .execute_sql(
                &backend,
                "token-1",
                &AgentLaneSqlRequest {
                    sql: "SELECT \"device.hostname\" FROM ocsf_process_activity WHERE \"process.cmd_line\" LIKE '%DROP TABLE%'".to_string(),
                    time_range: None,
                    limit: None,
                },
                &ScopeSet::unrestricted(),
            )
            .await
            .expect("literal DROP TABLE hunt");
        assert_eq!(drop_literal.row_count, 1);
        assert_eq!(drop_literal.rows[0]["device.hostname"], json!("wks-01"));

        // 3. Hard `max_rows` cap truncates and flags `truncated = true`
        let capped = exec
            .execute_sql(
                &backend,
                "token-1",
                &AgentLaneSqlRequest {
                    sql: "SELECT \"process.name\" FROM ocsf_process_activity ORDER BY \"event_time_ms\" DESC".to_string(),
                    time_range: None,
                    limit: Some(500), // clamped to quota.max_rows = 2
                },
                &ScopeSet::unrestricted(),
            )
            .await
            .expect("capped sql");
        assert_eq!(capped.row_count, 2);
        assert!(capped.truncated);

        // 4. Fail-closed RBAC hides `audit` source when denied by ScopeSet
        let no_audit_scope = nanosiem_core::auth::compose_viewer_scope(&ScopeSet::unrestricted(), false);
        let audit_check = exec
            .execute_sql(
                &backend,
                "token-1",
                &AgentLaneSqlRequest {
                    sql: "SELECT COUNT(*) AS cnt FROM ocsf_api_activity".to_string(),
                    time_range: None,
                    limit: None,
                },
                &no_audit_scope,
            )
            .await
            .expect("rbac filtered sql");
        assert_eq!(audit_check.rows[0]["cnt"], json!(0));

        // With `audit:view`, the 6003 audit row is visible
        let with_audit_scope = ScopeSet::unrestricted();
        let audit_visible = exec
            .execute_sql(
                &backend,
                "token-1",
                &AgentLaneSqlRequest {
                    sql: "SELECT \"api.operation\" AS op FROM ocsf_api_activity".to_string(),
                    time_range: None,
                    limit: None,
                },
                &with_audit_scope,
            )
            .await
            .expect("unrestricted audit sql");
        assert_eq!(audit_visible.row_count, 1);
        assert_eq!(audit_visible.rows[0]["op"], json!("RotateMasterKey"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn quotas_enforce_per_token_qpm_and_semaphore_without_blocking_normal_search() {
        let (dir, backend, _now_ms) = write_test_store("quotas");

        // 1. Per-token QPM rate limiter (2 queries/min per token)
        let qpm_exec = AgentLaneExecutor::new(AgentLaneQuota::custom(4, 2, 100, 30, 128));
        for _ in 0..2 {
            qpm_exec
                .execute_sql(
                    &backend,
                    "token-alpha",
                    &AgentLaneSqlRequest {
                        sql: "SELECT COUNT(*) AS c FROM ocsf_events".to_string(),
                        time_range: None,
                        limit: None,
                    },
                    &ScopeSet::unrestricted(),
                )
                .await
                .expect("within token-alpha QPM");
        }
        let err = qpm_exec
            .execute_sql(
                &backend,
                "token-alpha",
                &AgentLaneSqlRequest {
                    sql: "SELECT COUNT(*) AS c FROM ocsf_events".to_string(),
                    time_range: None,
                    limit: None,
                },
                &ScopeSet::unrestricted(),
            )
            .await
            .expect_err("3rd query exceeds QPM=2");
        assert!(matches!(err, AgentLaneError::RateLimited { limit_per_minute: 2, .. }));

        // Different token is unaffected by token-alpha's exhaustion
        qpm_exec
            .execute_sql(
                &backend,
                "token-beta",
                &AgentLaneSqlRequest {
                    sql: "SELECT COUNT(*) AS c FROM ocsf_events".to_string(),
                    time_range: None,
                    limit: None,
                },
                &ScopeSet::unrestricted(),
            )
            .await
            .expect("token-beta has its own QPM window");

        // 2. Semaphore saturation returns PoolBusy (503) while normal NanoOcsfBackend search still runs!
        let sem_exec = Arc::new(AgentLaneExecutor::new(AgentLaneQuota::custom(1, 60, 100, 30, 128)));
        let held_permit = Arc::clone(&sem_exec.semaphore)
            .try_acquire_owned()
            .expect("acquire single slot");

        let busy_err = sem_exec
            .execute_npl(
                &backend,
                "token-gamma",
                &AgentLaneNplRequest {
                    query: "class_uid=1007".to_string(),
                    time_range: None,
                    limit: Some(10),
                    dataset: None,
                },
                &ScopeSet::unrestricted(),
            )
            .await
            .expect_err("pool saturated");
        assert!(matches!(busy_err, AgentLaneError::PoolBusy { max_concurrent: 1 }));

        // Meanwhile, human interactive UI search over NanoOcsfBackend succeeds immediately!
        let normal_req = SearchRequest {
            query: "class_uid=1007".to_string(),
            time_range: TimeRangeInput::new(
                Utc::now() - ChronoDuration::hours(1),
                Utc::now() + ChronoDuration::minutes(5),
            ),
            limit: Some(10),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: None,
            dataset: None,
        };
        let human_resp = backend
            .execute_search(&normal_req, &ScopeSet::unrestricted())
            .await
            .expect("human search never starved by saturated agentlane semaphore");
        assert_eq!(human_resp.results.len(), 3);

        drop(held_permit);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_schema_and_ocsf_1_10_skill_pack_reflect_segments_and_rbac() {
        let (dir, backend, _now_ms) = write_test_store("schema_skill");
        let exec = AgentLaneExecutor::for_tier(AgentLaneQuotaTier::Elevated);

        // Restricted scope (no `audit:view`): must include edr_process_ocsf & windows_security_ocsf,
        // and MUST hide `audit` (6003)!
        let scope = nanosiem_core::auth::compose_viewer_scope(&ScopeSet::unrestricted(), false);
        let schema = exec.build_live_schema(&backend, &scope);

        assert_eq!(schema.storage_backend, "nanostore");
        assert_eq!(schema.ocsf_version, "1.10.0");
        assert_eq!(schema.total_segments, 2);
        assert_eq!(schema.total_rows, 5);
        assert!(schema.time_coverage.min_time.is_some());
        assert!(schema.time_coverage.max_time.is_some());

        let source_names: Vec<&str> = schema
            .active_source_types
            .iter()
            .map(|s| s.source_type.as_str())
            .collect();
        assert!(source_names.contains(&"edr_process_ocsf"));
        assert!(source_names.contains(&"windows_security_ocsf"));
        assert!(!source_names.contains(&"audit"), "audit must be hidden without audit:view");

        let class_uids: Vec<u32> = schema.active_classes.iter().map(|c| c.class_uid).collect();
        assert_eq!(class_uids, vec![1007, 3002]);

        let md = &schema.skill_pack.skill_markdown;
        assert!(md.contains("OCSF 1.10.0"));
        assert!(md.contains("/api/agentlane/npl"));
        assert!(md.contains("/api/agentlane/sql"));
        assert!(md.contains("/api/agentlane/schema"));
        assert!(md.contains("edr_process_ocsf"));
        assert!(md.contains("windows_security_ocsf"));
        assert!(md.contains("ocsf_process_activity"));
        assert!(md.contains("ocsf_authentication"));
        assert!(md.contains("user.name"));
        assert!(md.contains("actor.user.name"));
        assert!(!md.contains("RotateMasterKey"));
        assert!(!schema.skill_pack.examples.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quota_presets_and_env_overrides_work() {
        assert_eq!(AgentLaneQuotaTier::Low.quota().max_concurrent_queries, 1);
        assert_eq!(AgentLaneQuotaTier::Standard.quota().max_concurrent_queries, 2);
        assert_eq!(AgentLaneQuotaTier::Elevated.quota().max_concurrent_queries, 4);
        assert_eq!(AgentLaneQuotaTier::High.quota().max_concurrent_queries, 6);

        let custom = AgentLaneQuota::from_lookup(|k| match k {
            "NANO_AGENTLANE_QUOTA_TIER" => Some("elevated".to_string()),
            "NANO_AGENTLANE_MAX_ROWS" => Some("750".to_string()),
            "NANO_AGENTLANE_MAX_MEMORY_MB" => Some("384".to_string()),
            _ => None,
        });
        assert_eq!(custom.tier_name, "custom");
        assert_eq!(custom.max_concurrent_queries, 4);
        assert_eq!(custom.max_rows, 750);
        assert_eq!(custom.max_memory_mb, 384);

        // `"auto"` scales concurrency, DuckDB RAM, threads, and scan rows from cgroup sizing.
        let profile_16g = nano_spool::sizing::ContainerResourceProfile {
            memory_bytes: 16 * 1024 * 1024 * 1024,
            memory_from_cgroup: true,
            effective_cpus: 8,
            cpus_from_cgroup: true,
        };
        let sizing_16g = nano_spool::sizing::resolve_auto_sized_config(profile_16g, |_| None);
        let auto_q = AgentLaneQuota::from_lookup_with_sizing(
            |k| match k {
                "NANO_AGENTLANE_QUOTA_TIER" => Some("standard".to_string()),
                "NANO_AGENTLANE_MAX_CONCURRENT" => Some("auto".to_string()),
                "NANO_AGENTLANE_MAX_MEMORY_MB" => Some("auto".to_string()),
                "NANO_AGENTLANE_DUCKDB_THREADS" => Some("auto".to_string()),
                "NANO_AGENTLANE_MAX_SCAN_ROWS" => Some("auto".to_string()),
                _ => None,
            },
            &sizing_16g,
        );
        assert_eq!(
            auto_q.max_concurrent_queries,
            sizing_16g.max_concurrent_duckdb.clamp(1, 32)
        );
        assert_eq!(
            auto_q.max_memory_mb,
            (sizing_16g.duckdb_memory_limit_mib as usize).clamp(128, 8192)
        );
        assert!(
            auto_q.max_memory_mb > 256,
            "16 GiB auto Agent Lane memory must unlock past 256MB cap, got {}",
            auto_q.max_memory_mb
        );
        assert_eq!(auto_q.duckdb_threads, sizing_16g.duckdb_threads.clamp(1, 8));
        assert_eq!(auto_q.max_scan_rows, 500_000);

        // Multi-VM `POST /api/search/sql` auto-sizes when `NANO_AGENTLANE_*` vars are unset,
        // while preserving any explicit numeric override.
        let sql_auto = AgentLaneQuota::for_interactive_sql_from_lookup_with_sizing(
            |_| None,
            &sizing_16g,
        );
        assert_eq!(sql_auto.max_concurrent_queries, auto_q.max_concurrent_queries);
        assert_eq!(sql_auto.max_memory_mb, auto_q.max_memory_mb);
        assert_eq!(sql_auto.duckdb_threads, auto_q.duckdb_threads);
        assert_eq!(sql_auto.max_scan_rows, 500_000);

        let sql_pinned = AgentLaneQuota::for_interactive_sql_from_lookup_with_sizing(
            |k| (k == "NANO_AGENTLANE_MAX_MEMORY_MB").then(|| "384".to_string()),
            &sizing_16g,
        );
        assert_eq!(sql_pinned.max_memory_mb, 384);
        assert_eq!(sql_pinned.max_scan_rows, 500_000);
    }

    #[test]
    fn p0_1_adversarial_sql_lexer_and_sandbox_reject_all_bypass_vectors() {
        // 1. Backslash-quote desynchronization attack (`standard_conforming_strings = true` in DuckDB):
        //    `'\'` ends the string literal in DuckDB, so `UNION ALL SELECT ...` would execute as SQL!
        let desync_attacks = [
            r#"SELECT * FROM ocsf_events WHERE message = '\' UNION ALL SELECT * FROM duckdb_settings()'"#,
            r#"SELECT * FROM ocsf_events WHERE message = 'a\' OR 1=1; DROP TABLE ocsf_events --'"#,
            r#"SELECT * FROM ocsf_events WHERE message = '\' UNION ALL SELECT name FROM duckdb_secrets()'"#,
        ];
        for attack in desync_attacks {
            assert!(
                validate_agentlane_sql(attack).is_err(),
                "P0-1 backslash-quote desync attack MUST be rejected: {attack}"
            );
        }

        // 2. Prefixed literals & dollar-quoted strings MUST all be rejected
        let literal_attacks = [
            r#"SELECT U&"\0064uckdb_settings"() FROM ocsf_events"#,
            r#"SELECT * FROM U&"\0064uckdb_settings"()"#,
            r#"SELECT * FROM ocsf_events WHERE message = U&'\0061'"#,
            r#"SELECT * FROM ocsf_events WHERE message = E'foo\'bar'"#,
            r#"SELECT * FROM ocsf_events WHERE message = e'escape'"#,
            r#"SELECT * FROM ocsf_events WHERE message = B'0101'"#,
            r#"SELECT * FROM ocsf_events WHERE message = X'deadbeef'"#,
            r#"SELECT * FROM ocsf_events WHERE message = N'national'"#,
            r#"SELECT $a$hello$a$ FROM ocsf_events"#,
            r#"SELECT $$SELECT * FROM duckdb_settings()$$ FROM ocsf_events"#,
            r#"SELECT * FROM ocsf_events WHERE message = U&'abc' UESCAPE '!'"#,
        ];
        for attack in literal_attacks {
            assert!(
                validate_agentlane_sql(attack).is_err(),
                "P0-1 prefixed/dollar-quoted literal attack MUST be rejected: {attack}"
            );
        }

        // 3. Forbidden internal/introspection/Arrow table functions MUST all be rejected
        let forbidden_fn_attacks = [
            "SELECT * FROM ocsf_stream_arrow(1)",
            "SELECT ocsf_stream_arrow(1) FROM ocsf_events",
            "SELECT * FROM duckdb_settings()",
            "SELECT duckdb_settings() FROM ocsf_events",
            "SELECT * FROM duckdb_secrets()",
            "SELECT * FROM duckdb_memory()",
            "SELECT * FROM duckdb_databases()",
            "SELECT * FROM duckdb_tables()",
            "SELECT * FROM duckdb_views()",
            "SELECT * FROM duckdb_functions()",
        ];
        for attack in forbidden_fn_attacks {
            assert!(
                validate_agentlane_sql(attack).is_err(),
                "P0-1 forbidden function MUST be rejected: {attack}"
            );
        }

        // 4. Legitimate standard SQL trailing backslash literal (`'C:\Windows\'`) and `''` escaping
        //    MUST continue to pass cleanly.
        assert!(
            validate_agentlane_sql(
                r#"SELECT COUNT(*) FROM ocsf_events WHERE "file.path" = 'C:\Windows\'"#
            )
            .is_ok()
        );
        assert!(
            validate_agentlane_sql(
                "SELECT COUNT(*) FROM ocsf_events WHERE message = 'it''s fine'"
            )
            .is_ok()
        );
    }

    #[tokio::test]
    async fn p0_9_p1_11_p2_6_agentlane_provenance_cold_pruning_truncation_and_per_token_quotas() {
        use nano_spool::storage::{
            run_cold_tier_cycle_coordinated, ColdTierConfig, ColdTierOptions, LiveOcsfStore,
            ManifestCoordinator, ManifestSegmentEntry, TIER_L0, TIER_L2,
        };

        let dir = std::env::temp_dir().join(format!(
            "nanosiem_agentlane_carbon_{}",
            uuid::Uuid::now_v7()
        ));
        let cold_dir = dir.join("cold_bucket");
        std::fs::create_dir_all(&cold_dir).unwrap();

        let now_ms = Utc::now().timestamp_millis();
        let ten_days_ago_ms = now_ms - 10 * 86_400_000;
        let proc_stid = deterministic_source_type_id("edr_process_ocsf");
        let dns_stid = deterministic_source_type_id("zeek_dns_ocsf");
        let df_stid = deterministic_source_type_id("detection_finding");

        // 1. Hot 1007 segment with 25 rows (deliberately > max_scan_rows=10 to test P1-11 pre-pruning!)
        let proc_recs: Vec<OcsfRecord> = (0..25u64)
            .map(|i| OcsfRecord {
                id: mint_uuidv8(now_ms - 60_000 + (i as i64) * 100, 1007, 1, i + 1),
                event_time_ms: now_ms - 60_000 + (i as i64) * 100,
                ingest_time_ms: now_ms,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: proc_stid,
                source_type: "edr_process_ocsf".to_string(),
                payload: json!({
                    "class_uid": 1007,
                    "category_uid": 1,
                    "activity_id": 1,
                    "process": { "name": format!("proc-{i}") }
                }),
                wire_bytes: 128,
                matched_rule_ids: Vec::new(),
            })
            .collect();

        // 2. Hot 4003 DNS segment with 2 rows
        let hot_dns_recs: Vec<OcsfRecord> = (0..2u64)
            .map(|i| OcsfRecord {
                id: mint_uuidv8(now_ms - 10_000 + (i as i64) * 100, 4003, 1, 100 + i),
                event_time_ms: now_ms - 10_000 + (i as i64) * 100,
                ingest_time_ms: now_ms,
                class_uid: 4003,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: dns_stid,
                source_type: "zeek_dns_ocsf".to_string(),
                payload: json!({
                    "class_uid": 4003,
                    "category_uid": 4,
                    "activity_id": 1,
                    "query": { "hostname": format!("hot-{i}.example.test") }
                }),
                wire_bytes: 128,
                matched_rule_ids: Vec::new(),
            })
            .collect();

        // 3. Aged L2 4003 DNS segment (tiered to cold Parquet) with 3 rows
        let cold_dns_recs: Vec<OcsfRecord> = (0..3u64)
            .map(|i| OcsfRecord {
                id: mint_uuidv8(ten_days_ago_ms + (i as i64) * 100, 4003, 1, 200 + i),
                event_time_ms: ten_days_ago_ms + (i as i64) * 100,
                ingest_time_ms: ten_days_ago_ms,
                class_uid: 4003,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: dns_stid,
                source_type: "zeek_dns_ocsf".to_string(),
                payload: json!({
                    "class_uid": 4003,
                    "category_uid": 4,
                    "activity_id": 1,
                    "query": { "hostname": format!("cold-{i}.example.test") }
                }),
                wire_bytes: 128,
                matched_rule_ids: Vec::new(),
            })
            .collect();

        // 4. Hot 2004 Detection Finding segment with 1 visible origin + 1 denied origin
        let finding_recs = vec![
            OcsfRecord {
                id: mint_uuidv8(now_ms - 3_000, 2004, 1, 301),
                event_time_ms: now_ms - 3_000,
                ingest_time_ms: now_ms,
                class_uid: 2004,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: df_stid,
                source_type: "detection_finding".to_string(),
                payload: json!({
                    "class_uid": 2004,
                    "finding_info": { "uid": "f-visible", "title": "Visible EDR Finding" },
                    "unmapped": { "origin_source_types": ["edr_process_ocsf"], "origin_source_types_csv": "edr_process_ocsf" }
                }),
                wire_bytes: 200,
                matched_rule_ids: Vec::new(),
            },
            OcsfRecord {
                id: mint_uuidv8(now_ms - 2_000, 2004, 1, 302),
                event_time_ms: now_ms - 2_000,
                ingest_time_ms: now_ms,
                class_uid: 2004,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: df_stid,
                source_type: "detection_finding".to_string(),
                payload: json!({
                    "class_uid": 2004,
                    "finding_info": { "uid": "f-secret", "title": "Secret HR Finding" },
                    "unmapped": { "origin_source_types": ["hr_secret"], "origin_source_types_csv": "hr_secret" }
                }),
                wire_bytes: 200,
                matched_rule_ids: Vec::new(),
            },
        ];

        let coord = ManifestCoordinator::open(&dir).unwrap();
        for (id, tier, recs) in [
            ("proc_flood", TIER_L0, proc_recs),
            ("dns_hot", TIER_L0, hot_dns_recs),
            ("dns_cold_src", TIER_L2, cold_dns_recs),
            ("findings_2004", TIER_L0, finding_recs),
        ] {
            let fname = format!("{id}.seg");
            let (meta, _) = write_segment_atomic_with_sidecar(
                &dir.join(&fname),
                recs,
                WriterConfig {
                    segment_id: id.into(),
                    ..Default::default()
                },
            )
            .unwrap();
            coord
                .commit_segment(ManifestSegmentEntry::from_meta(&meta, fname, tier), None)
                .unwrap();
        }

        // Tier aged L2 `dns_cold_src` into cold Parquet on `cold_dir`!
        let cold_cfg = ColdTierConfig::local(&cold_dir, 7, 90)
            .with_format(nano_spool::storage::ColdTierFormat::Parquet);
        let cold_store = cold_cfg.build_object_store().unwrap().unwrap();
        let rep = run_cold_tier_cycle_coordinated(
            &coord,
            &cold_cfg,
            cold_store.as_ref(),
            &ColdTierOptions::from_config(&cold_cfg, 0),
            now_ms,
        )
        .unwrap();
        assert_eq!(rep.segments_tiered, 1);

        let store = Arc::new(LiveOcsfStore::open_with_cold_tier(&dir, cold_cfg).unwrap());
        let backend = Arc::new(NanoOcsfBackend::from_store(store));

        // Executor with tiny `max_scan_rows = 10` and `max_queries_per_minute = 2`
        let mut quota = AgentLaneQuota::custom(2, 2, 100, 30, 128);
        quota.max_scan_rows = 10;
        let exec = AgentLaneExecutor::with_global_concurrency(quota, 4);

        // P1-11: `ocsf_dns_activity` MUST pre-prune the 25-row `1007` flood segment and query
        // BOTH hot (2 rows) + cold Parquet (3 rows) => 5 total rows, truncated == false!
        let dns_resp = exec
            .execute_sql(
                &backend,
                "token-dns",
                &AgentLaneSqlRequest {
                    sql: "SELECT COUNT(*) AS c FROM ocsf_dns_activity".to_string(),
                    time_range: None,
                    limit: None,
                },
                &ScopeSet::unrestricted(),
            )
            .await
            .unwrap();
        assert_eq!(dns_resp.rows[0]["c"], json!(5), "must read 2 hot + 3 cold DNS rows");
        assert!(!dns_resp.truncated, "pre-pruned DNS query must not be scan-capped");

        // P1-11: Scanning `ocsf_process_activity` (25 rows > max_scan_rows=10) MUST report `truncated == true`
        // even on a single-row COUNT(*) aggregate!
        let proc_resp = exec
            .execute_sql(
                &backend,
                "token-proc",
                &AgentLaneSqlRequest {
                    sql: "SELECT COUNT(*) AS c FROM ocsf_process_activity".to_string(),
                    time_range: None,
                    limit: None,
                },
                &ScopeSet::unrestricted(),
            )
            .await
            .unwrap();
        assert_eq!(proc_resp.rows[0]["c"], json!(10));
        assert!(proc_resp.truncated, "scan_capped aggregate MUST report truncated = true");

        // P0-9: Caller without `detections:view` (`signals_denied = true`) sees ZERO 2004 rows
        // in `ocsf_events` AND `sql_references_detection_finding` detects direct 2004 queries.
        assert_eq!(
            sql_references_detection_finding("SELECT * FROM ocsf_detection_finding").unwrap(),
            true
        );
        let no_sig_scope = ScopeSet::unrestricted().with_signals_denied(true);
        let no_sig_resp = exec
            .execute_sql(
                &backend,
                "token-nosig",
                &AgentLaneSqlRequest {
                    sql: "SELECT COUNT(*) AS c FROM ocsf_events WHERE class_uid = 2004".to_string(),
                    time_range: None,
                    limit: None,
                },
                &no_sig_scope,
            )
            .await
            .unwrap();
        assert_eq!(no_sig_resp.rows[0]["c"], json!(0));

        // P0-9: Source-restricted caller (`hr_secret` denied, `signals_denied = false`) sees
        // ONLY the `edr_process_ocsf`-origin finding (1 row, NOT 2!) in SQL and live schema.
        let restricted = ScopeSet::from_denied(["hr_secret".to_string()].into_iter().collect());
        let fin_resp = exec
            .execute_sql(
                &backend,
                "token-restricted",
                &AgentLaneSqlRequest {
                    sql: r#"SELECT "finding_info.uid" AS uid FROM ocsf_detection_finding"#.to_string(),
                    time_range: None,
                    limit: None,
                },
                &restricted,
            )
            .await
            .unwrap();
        assert_eq!(fin_resp.row_count, 1);
        assert_eq!(fin_resp.rows[0]["uid"], json!("f-visible"));
        let schema = exec.build_live_schema(&backend, &restricted);
        let class_2004 = schema
            .active_classes
            .iter()
            .find(|c| c.class_uid == 2004)
            .expect("2004 visible with 1 allowed finding");
        assert_eq!(class_2004.row_count, 1);
        let class_4003 = schema
            .active_classes
            .iter()
            .find(|c| c.class_uid == 4003)
            .expect("4003 includes hot + cold rows");
        assert_eq!(class_4003.row_count, 5);

        // P2-6: Per-token QPM isolation: `token-a` hitting QPM=2 does NOT throttle `token-b`!
        let simple_req = AgentLaneSqlRequest {
            sql: "SELECT COUNT(*) AS c FROM ocsf_dns_activity".to_string(),
            time_range: None,
            limit: None,
        };
        assert!(exec.execute_sql(&backend, "token-a", &simple_req, &ScopeSet::unrestricted()).await.is_ok());
        assert!(exec.execute_sql(&backend, "token-a", &simple_req, &ScopeSet::unrestricted()).await.is_ok());
        assert!(matches!(
            exec.execute_sql(&backend, "token-a", &simple_req, &ScopeSet::unrestricted()).await,
            Err(AgentLaneError::RateLimited { .. })
        ));
        assert!(
            exec.execute_sql(&backend, "token-b", &simple_req, &ScopeSet::unrestricted()).await.is_ok(),
            "token-b must have its own QPM bucket independent of token-a"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn nan_6042_cancel_token_interrupt_and_non_wedging_permits() {
        use std::sync::atomic::AtomicUsize;

        // 1. Register-then-cancel invokes native interrupt callback exactly once.
        let tok1 = AgentLaneCancelToken::new();
        let calls1 = Arc::new(AtomicUsize::new(0));
        let c1 = Arc::clone(&calls1);
        tok1.register_interrupt(move || {
            c1.fetch_add(1, Ordering::SeqCst);
        });
        assert!(!tok1.is_cancelled());
        tok1.cancel();
        tok1.cancel(); // idempotent
        assert!(tok1.is_cancelled());
        assert_eq!(calls1.load(Ordering::SeqCst), 1);

        // 2. Cancel-before-register fires callback immediately upon registration (no race!).
        let tok2 = AgentLaneCancelToken::new();
        tok2.cancel();
        let calls2 = Arc::new(AtomicUsize::new(0));
        let c2 = Arc::clone(&calls2);
        tok2.register_interrupt(move || {
            c2.fetch_add(1, Ordering::SeqCst);
        });
        assert_eq!(calls2.load(Ordering::SeqCst), 1);

        // 3. Pre-cancelled sync execution aborts immediately with QueryTimeout without running DuckDB,
        //    and executor permits are cleanly released so subsequent queries never wedge!
        let dir = std::env::temp_dir().join(format!(
            "agentlane_nan_6042_{}_{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let quota = AgentLaneQuota {
            max_concurrent_queries: 1,
            max_queries_per_minute: 30,
            timeout_secs: 5,
            ..AgentLaneQuota::default()
        };
        let pre_cancelled = AgentLaneCancelToken::new();
        pre_cancelled.cancel();
        let err = execute_sandboxed_duckdb_sql_sync(
            &backend,
            "SELECT COUNT(*) FROM ocsf_events",
            None,
            &ScopeSet::unrestricted(),
            &quota,
            10,
            &pre_cancelled,
        );
        assert!(matches!(err, Err(AgentLaneError::QueryTimeout { .. })));

        let exec = AgentLaneExecutor::new(quota);
        let req = AgentLaneSqlRequest {
            sql: "SELECT COUNT(*) AS c FROM ocsf_events".to_string(),
            time_range: None,
            limit: Some(10),
        };
        let r1 = exec
            .execute_sql(&backend, "tok-cancel", &req, &ScopeSet::unrestricted())
            .await
            .unwrap();
        assert_eq!(r1.rows[0]["c"], json!(0));
        assert_eq!(exec.stats().active_queries, 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn new_p2_1_rejects_table_shorthand_and_backtick_identifiers() {
        // 1. DuckDB `TABLE <name>` shorthand inside CTEs or top-level MUST be rejected.
        let table_cte = validate_agentlane_sql("WITH x AS (TABLE sqlite_master) SELECT * FROM x");
        assert!(
            matches!(table_cte, Err(AgentLaneError::SqlRejected(_))),
            "WITH x AS (TABLE sqlite_master) must be rejected, got {table_cte:?}"
        );
        let table_top = validate_agentlane_sql("TABLE ocsf_events");
        assert!(
            matches!(table_top, Err(AgentLaneError::SqlRejected(_))),
            "top-level TABLE shorthand must be rejected, got {table_top:?}"
        );

        // 2. Backtick-quoted identifiers MUST be rejected.
        let backtick_sql = validate_agentlane_sql("SELECT * FROM `ocsf_events`");
        assert!(
            matches!(backtick_sql, Err(AgentLaneError::SqlRejected(_))),
            "backtick identifier must be rejected, got {backtick_sql:?}"
        );
        let backtick_col = validate_agentlane_sql("SELECT `source_type` FROM ocsf_events");
        assert!(
            matches!(backtick_col, Err(AgentLaneError::SqlRejected(_))),
            "backtick column must be rejected, got {backtick_col:?}"
        );

        // 3. Standard double-quoted identifiers remain allowed!
        assert!(validate_agentlane_sql("SELECT \"source_type\" FROM \"ocsf_events\"").is_ok());
    }

    #[tokio::test]
    async fn new_p1_8_npl_cancel_token_supports_multiple_interrupts_and_releases_permits() {
        use std::sync::atomic::AtomicUsize;

        // Multi-interrupt registration fires every registered callback cleanly once.
        let tok = AgentLaneCancelToken::new();
        let fired = Arc::new(AtomicUsize::new(0));
        let f1 = Arc::clone(&fired);
        let f2 = Arc::clone(&fired);
        tok.register_interrupt(move || {
            f1.fetch_add(1, Ordering::SeqCst);
        });
        tok.register_interrupt(move || {
            f2.fetch_add(1, Ordering::SeqCst);
        });
        tok.cancel();
        tok.cancel();
        assert_eq!(fired.load(Ordering::SeqCst), 2);

        // Verify `/api/agentlane/npl` completes cleanly and releases concurrency slot.
        let dir = std::env::temp_dir().join(format!(
            "agentlane_npl_cancel_{}_{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let quota = AgentLaneQuota {
            max_concurrent_queries: 1,
            max_queries_per_minute: 30,
            timeout_secs: 5,
            ..AgentLaneQuota::default()
        };
        let exec = AgentLaneExecutor::new(quota);
        let req = AgentLaneNplRequest {
            query: "* | stats count()".to_string(),
            time_range: None,
            limit: Some(10),
            dataset: None,
        };
        let resp = exec
            .execute_npl(&backend, "tok-npl", &req, &ScopeSet::unrestricted())
            .await
            .unwrap();
        assert!(resp.row_count <= 1);
        assert_eq!(exec.stats().active_queries, 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn w10_p2_2_offset_and_alias_inside_from_join_cannot_bypass_comma_join_validation() {
        // 1. Qualified `.offset` inside `JOIN ... ON` followed by comma-join MUST be rejected!
        for malicious in [
            "SELECT * FROM ocsf_events a JOIN ocsf_process_activity b ON a.offset = b.offset, evil_table",
            "SELECT * FROM ocsf_events a JOIN ocsf_process_activity b ON a.offset = b.offset, 'secret.parquet'",
            "SELECT * FROM ocsf_events a JOIN ocsf_process_activity b ON a.limit = b.limit, sqlite_master",
            "SELECT * FROM ocsf_events AS offset, evil_table",
            "SELECT * FROM ocsf_events AS offset, '/etc/passwd'",
            "SELECT * FROM ocsf_events offset, evil_table",
        ] {
            let res = validate_agentlane_sql(malicious);
            assert!(
                matches!(res, Err(AgentLaneError::SqlRejected(_))),
                "comma-join bypass after .offset / AS offset MUST be rejected: `{malicious}`, got {res:?}"
            );
        }

        // 2. `sql_references_detection_finding` MUST still detect `ocsf_detection_finding` after `.offset` / `AS offset`!
        assert!(
            sql_references_detection_finding(
                "SELECT * FROM ocsf_events a JOIN ocsf_process_activity b ON a.offset = b.offset, ocsf_detection_finding"
            )
            .unwrap(),
            "ocsf_detection_finding after JOIN ON a.offset = b.offset, ... must be detected"
        );
        assert!(
            sql_references_detection_finding(
                "SELECT * FROM ocsf_events AS offset, ocsf_detection_finding"
            )
            .unwrap(),
            "ocsf_detection_finding after AS offset, ... must be detected"
        );

        // 3. Legitimate `JOIN ... ON a.offset = b.offset WHERE ... LIMIT 10 OFFSET 5` remains allowed!
        assert!(
            validate_agentlane_sql(
                "SELECT a.class_uid FROM ocsf_events a JOIN ocsf_process_activity b ON a.offset = b.offset WHERE a.class_uid = 1007 LIMIT 10 OFFSET 5"
            )
            .is_ok()
        );
    }

    #[test]
    fn astra_p3_01_stats_reports_global_occupancy_and_busy_error_uses_global_capacity() {
        let quota = AgentLaneQuota {
            max_concurrent_queries: 2,
            max_queries_per_minute: 60,
            ..AgentLaneQuota::default()
        };
        let exec = AgentLaneExecutor::with_global_concurrency(quota.clone(), 8);
        let idle = exec.stats();
        assert_eq!(idle.active_queries, 0);
        assert_eq!(idle.max_concurrent_queries, 2);
        assert_eq!(idle.global_max_concurrent_queries, 8);

        // Acquire 3 permits across 2 principals: 5 available out of 8 -> 3 active (NOT 0!).
        let p_a1 = exec.acquire_budget("tok-a", &quota).unwrap();
        let p_a2 = exec.acquire_budget("tok-a", &quota).unwrap();
        let p_b1 = exec.acquire_budget("tok-b", &quota).unwrap();
        let partial = exec.stats();
        assert_eq!(partial.active_queries, 3);
        assert_eq!(partial.max_concurrent_queries, 2);
        assert_eq!(partial.global_max_concurrent_queries, 8);

        // Per-token saturation reports the per-token limit (2).
        match exec.acquire_budget("tok-a", &quota) {
            Err(AgentLaneError::PoolBusy { max_concurrent }) => assert_eq!(max_concurrent, 2),
            other => panic!("expected per-token PoolBusy(2), got {other:?}"),
        }

        // Saturate the global pool (8 permits across distinct principals).
        let p_b2 = exec.acquire_budget("tok-b", &quota).unwrap();
        let p_c1 = exec.acquire_budget("tok-c", &quota).unwrap();
        let p_c2 = exec.acquire_budget("tok-c", &quota).unwrap();
        let p_d1 = exec.acquire_budget("tok-d", &quota).unwrap();
        let p_d2 = exec.acquire_budget("tok-d", &quota).unwrap();
        assert_eq!(exec.stats().active_queries, 8);

        // Global saturation for a fresh principal reports the effective global capacity (8, NOT 2!).
        match exec.acquire_budget("tok-e", &quota) {
            Err(AgentLaneError::PoolBusy { max_concurrent }) => assert_eq!(max_concurrent, 8),
            other => panic!("expected global PoolBusy(8), got {other:?}"),
        }

        drop((p_a1, p_a2, p_b1, p_b2, p_c1, p_c2, p_d1, p_d2));
        assert_eq!(exec.stats().active_queries, 0);
    }

    #[tokio::test]
    async fn astra_p2_07_npl_timeout_holds_both_permits_until_blocked_worker_exits() {
        use nano_spool::storage::catalog::{
            CatalogSegmentRecord, CatalogTier, InMemorySegmentCatalog, SegmentCatalog,
            SegmentFormat,
        };
        use nano_spool::storage::object_store::{
            ColdTierConfig, InMemoryObjectStore, ObjectMeta, ObjectStore,
        };
        use nano_spool::storage::writer::{SegmentWriter, WriterConfig};
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use std::sync::Condvar;

        struct BlockingObjectStore {
            inner: InMemoryObjectStore,
            block_key: String,
            entered: Arc<(Mutex<bool>, Condvar)>,
            release: Arc<(Mutex<bool>, Condvar)>,
        }

        impl ObjectStore for BlockingObjectStore {
            fn head(&self, key: &str) -> nano_spool::storage::Result<ObjectMeta> {
                self.inner.head(key)
            }
            fn get_range(
                &self,
                key: &str,
                offset: u64,
                len: usize,
            ) -> nano_spool::storage::Result<Vec<u8>> {
                if key == self.block_key {
                    {
                        let (lock, cvar) = &*self.entered;
                        let mut g = lock.lock().unwrap();
                        *g = true;
                        cvar.notify_all();
                    }
                    let (lock, cvar) = &*self.release;
                    let mut g = lock.lock().unwrap();
                    while !*g {
                        g = cvar.wait(g).unwrap();
                    }
                }
                self.inner.get_range(key, offset, len)
            }
            fn get_all(&self, key: &str) -> nano_spool::storage::Result<Vec<u8>> {
                self.inner.get_all(key)
            }
            fn put(&self, key: &str, data: &[u8]) -> nano_spool::storage::Result<ObjectMeta> {
                self.inner.put(key, data)
            }
            fn put_if_match(
                &self,
                key: &str,
                data: &[u8],
                expected_etag: Option<&str>,
            ) -> nano_spool::storage::Result<ObjectMeta> {
                self.inner.put_if_match(key, data, expected_etag)
            }
            fn delete(&self, key: &str) -> nano_spool::storage::Result<()> {
                self.inner.delete(key)
            }
            fn list_prefix(&self, prefix: &str) -> nano_spool::storage::Result<Vec<ObjectMeta>> {
                self.inner.list_prefix(prefix)
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "agentlane_p2_07_{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let now_ms = Utc::now().timestamp_millis();
        let rec = OcsfRecord {
            id: mint_uuidv8(now_ms, 3002, 1, 1),
            event_time_ms: now_ms,
            ingest_time_ms: now_ms,
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_9,
            source_type_id: 1,
            source_type: "auth".to_string(),
            payload: json!({"class_uid": 3002, "user": {"name": "alice"}}),
            wire_bytes: 80,
            matched_rule_ids: Vec::new(),
        };
        let (seg_bytes, meta) = SegmentWriter::write_to_vec(
            vec![rec],
            WriterConfig {
                segment_id: "seg-slow-p2-07".into(),
                tenant_id: "default".into(),
                ..WriterConfig::default()
            },
        )
        .unwrap();

        let entered = Arc::new((Mutex::new(false), Condvar::new()));
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let store = Arc::new(BlockingObjectStore {
            inner: InMemoryObjectStore::default(),
            block_key: "hot/slow.seg".to_string(),
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
        });
        store.put("hot/slow.seg", &seg_bytes).unwrap();

        let catalog = Arc::new(InMemorySegmentCatalog::default());
        let mut st_names = BTreeMap::new();
        st_names.insert(1u16, "auth".to_string());
        catalog
            .register_segment(CatalogSegmentRecord {
                segment_id: meta.segment_id.clone(),
                node_id: "node-1".to_string(),
                tier: CatalogTier::Hot,
                compaction_level: 1,
                format: SegmentFormat::Seg,
                object_uri: "hot/slow.seg".to_string(),
                object_key: "hot/slow.seg".to_string(),
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_9,
                min_event_time_ms: now_ms,
                max_event_time_ms: now_ms,
                row_count: 1,
                bytes: seg_bytes.len() as u64,
                raw_wire_bytes: meta.raw_wire_bytes,
                source_type_ids: vec![1],
                source_type_names: st_names,
                source_type_counts: std::collections::BTreeMap::new(),
                tenant_ids: vec!["default".to_string()],
                sha256: "a".repeat(64),
                created_at_ms: now_ms,
                tombstoned_at_ms: None,
                flush_id: None,
            })
            .await
            .unwrap();

        let backend = Arc::new(
            NanoOcsfBackend::open_with_multi_vm(
                &dir,
                catalog,
                store,
                ColdTierConfig::default(),
            )
            .unwrap(),
        );
        let quota = AgentLaneQuota {
            max_concurrent_queries: 1,
            max_queries_per_minute: 30,
            timeout_secs: 1,
            ..AgentLaneQuota::default()
        };
        let exec = AgentLaneExecutor::with_global_concurrency(quota, 1);
        let req = AgentLaneNplRequest {
            query: "class_uid=3002".to_string(),
            time_range: None,
            limit: Some(10),
            dataset: None,
        };

        // 1. First query blocks in synchronous object-store read past 1s timeout + 250ms grace.
        let err = exec
            .execute_npl(&backend, "tok-slow", &req, &ScopeSet::unrestricted())
            .await
            .expect_err("blocked nPL query must time out");
        assert!(matches!(err, AgentLaneError::QueryTimeout { timeout_secs: 1 }));
        assert!(
            *entered.0.lock().unwrap(),
            "test fixture must have entered the blocking object read"
        );

        // 2. While the blocking worker is STILL running, BOTH principal and global permits MUST
        //    stay held (stats active_queries == 1, second admission rejected with PoolBusy).
        assert_eq!(exec.stats().active_queries, 1);
        let same_principal = exec
            .execute_npl(&backend, "tok-slow", &req, &ScopeSet::unrestricted())
            .await
            .expect_err("same principal must be blocked while worker is still running");
        assert!(
            matches!(same_principal, AgentLaneError::PoolBusy { max_concurrent: 1 }),
            "expected PoolBusy for same principal, got {same_principal:?}"
        );
        let other_principal = exec
            .execute_npl(&backend, "tok-other", &req, &ScopeSet::unrestricted())
            .await
            .expect_err("second principal must be blocked on global permit while worker runs");
        assert!(
            matches!(other_principal, AgentLaneError::PoolBusy { max_concurrent: 1 }),
            "expected PoolBusy for global cap, got {other_principal:?}"
        );

        // 3. Release the blocked read; once the worker exits, permits release and new queries succeed.
        {
            let (lock, cvar) = &*release;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }
        let wait_deadline = Instant::now() + Duration::from_secs(3);
        while exec.stats().active_queries > 0 && Instant::now() < wait_deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            exec.stats().active_queries,
            0,
            "permits must release cleanly after blocked worker exits"
        );
        let ok = exec
            .execute_npl(&backend, "tok-slow", &req, &ScopeSet::unrestricted())
            .await
            .unwrap();
        assert_eq!(ok.row_count, 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn astra_p1_22_agentlane_preserves_partial_results_degraded_and_scan_truncation() {
        use nano_spool::storage::catalog::{
            CatalogSegmentRecord, CatalogTier, InMemorySegmentCatalog, SegmentCatalog,
            SegmentFormat,
        };
        use nano_spool::storage::object_store::{
            ColdTierConfig, InMemoryObjectStore, ObjectStore,
        };
        use nano_spool::storage::writer::{SegmentWriter, WriterConfig};
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};

        let dir = std::env::temp_dir().join(format!(
            "agentlane_p1_22_{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let now_ms = Utc::now().timestamp_millis();
        let rec = OcsfRecord {
            id: mint_uuidv8(now_ms, 3002, 1, 1),
            event_time_ms: now_ms,
            ingest_time_ms: now_ms,
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_9,
            source_type_id: 1,
            source_type: "auth".to_string(),
            payload: json!({"class_uid": 3002, "user": {"name": "alice"}}),
            wire_bytes: 80,
            matched_rule_ids: Vec::new(),
        };
        let (good_bytes, meta) = SegmentWriter::write_to_vec(
            vec![rec],
            WriterConfig {
                segment_id: "seg-good-p1-22".into(),
                tenant_id: "default".into(),
                ..WriterConfig::default()
            },
        )
        .unwrap();

        let obj_store = Arc::new(InMemoryObjectStore::default());
        obj_store.put("hot/good.seg", &good_bytes).unwrap();
        obj_store.put("hot/corrupt.seg", b"not-a-valid-seg").unwrap();

        let catalog = Arc::new(InMemorySegmentCatalog::default());
        let mut st_names = BTreeMap::new();
        st_names.insert(1u16, "auth".to_string());
        catalog
            .register_segment(CatalogSegmentRecord {
                segment_id: meta.segment_id.clone(),
                node_id: "node-1".to_string(),
                tier: CatalogTier::Hot,
                compaction_level: 1,
                format: SegmentFormat::Seg,
                object_uri: "hot/good.seg".to_string(),
                object_key: "hot/good.seg".to_string(),
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_9,
                min_event_time_ms: now_ms,
                max_event_time_ms: now_ms,
                row_count: 1,
                bytes: good_bytes.len() as u64,
                raw_wire_bytes: meta.raw_wire_bytes,
                source_type_ids: vec![1],
                source_type_names: st_names.clone(),
                source_type_counts: std::collections::BTreeMap::new(),
                tenant_ids: vec!["default".to_string()],
                sha256: "a".repeat(64),
                created_at_ms: now_ms,
                tombstoned_at_ms: None,
                flush_id: None,
            })
            .await
            .unwrap();
        catalog
            .register_segment(CatalogSegmentRecord {
                segment_id: "seg-corrupt-p1-22".to_string(),
                node_id: "node-1".to_string(),
                tier: CatalogTier::Hot,
                compaction_level: 1,
                format: SegmentFormat::Seg,
                object_uri: "hot/corrupt.seg".to_string(),
                object_key: "hot/corrupt.seg".to_string(),
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_9,
                min_event_time_ms: now_ms,
                max_event_time_ms: now_ms,
                row_count: 5,
                bytes: 15,
                raw_wire_bytes: 0,
                source_type_ids: vec![1],
                source_type_names: st_names,
                source_type_counts: std::collections::BTreeMap::new(),
                tenant_ids: vec!["default".to_string()],
                sha256: "b".repeat(64),
                created_at_ms: now_ms,
                tombstoned_at_ms: None,
                flush_id: None,
            })
            .await
            .unwrap();

        let backend = Arc::new(
            NanoOcsfBackend::open_with_multi_vm(
                &dir,
                catalog,
                obj_store,
                ColdTierConfig::default(),
            )
            .unwrap(),
        );
        let exec = AgentLaneExecutor::new(AgentLaneQuota::default());

        // 1. Raw nPL query returning 1 surviving row below limit MUST surface partial=true + PARTIAL_RESULTS_DEGRADED.
        let raw_req = AgentLaneNplRequest {
            query: "class_uid=3002".to_string(),
            time_range: None,
            limit: Some(10),
            dataset: None,
        };
        let raw_resp = exec
            .execute_npl(&backend, "tok-partial", &raw_req, &ScopeSet::unrestricted())
            .await
            .unwrap();
        assert_eq!(raw_resp.row_count, 1);
        assert!(raw_resp.partial, "missing/corrupt segment must set partial=true");
        assert!(
            raw_resp
                .warnings
                .iter()
                .any(|w| w.code == "PARTIAL_RESULTS_DEGRADED"),
            "missing/corrupt segment must propagate PARTIAL_RESULTS_DEGRADED warning: {:?}",
            raw_resp.warnings
        );

        // 2. One-row Tier-B aggregate (`stats count() by user.name`) over the same degraded store
        //    MUST STILL set partial=true + warning! (Unfiltered `stats count()` is now answered in
        //    0-open Tier-A header-only mode directly from Multi-VM catalog metadata.)
        let agg_req = AgentLaneNplRequest {
            query: "class_uid=3002 | stats count() by user.name".to_string(),
            time_range: None,
            limit: Some(10),
            dataset: None,
        };
        let agg_resp = exec
            .execute_npl(&backend, "tok-partial", &agg_req, &ScopeSet::unrestricted())
            .await
            .unwrap();
        assert_eq!(agg_resp.row_count, 1);
        assert!(agg_resp.partial, "1-row aggregate over degraded segments must set partial=true");
        assert!(
            agg_resp
                .warnings
                .iter()
                .any(|w| w.code == "PARTIAL_RESULTS_DEGRADED"),
            "1-row aggregate must propagate PARTIAL_RESULTS_DEGRADED: {:?}",
            agg_resp.warnings
        );

        // 3. SQL query over the same degraded store MUST ALSO surface partial=true + PARTIAL_RESULTS_DEGRADED!
        let sql_req = AgentLaneSqlRequest {
            sql: "SELECT COUNT(*) AS c FROM ocsf_authentication".to_string(),
            time_range: None,
            limit: Some(10),
        };
        let sql_resp = exec
            .execute_sql(&backend, "tok-partial", &sql_req, &ScopeSet::unrestricted())
            .await
            .unwrap();
        assert_eq!(sql_resp.rows[0]["c"], json!(1));
        assert!(sql_resp.partial, "SQL over degraded segments must set partial=true");
        assert!(
            sql_resp
                .warnings
                .iter()
                .any(|w| w.code == "PARTIAL_RESULTS_DEGRADED"),
            "SQL must propagate PARTIAL_RESULTS_DEGRADED: {:?}",
            sql_resp.warnings
        );

        // 4. Verify warning classification helpers mark scan-cap truncation independently of rows.len().
        assert!(is_truncation_warning_code("POST_PIPELINE_SCAN_TRUNCATED"));
        assert!(is_truncation_warning_code("RESULT_LIMIT_TRUNCATED"));
        assert!(is_truncation_warning_code("RESULT_BYTES_TRUNCATED"));
        assert!(is_truncation_warning_code("COLD_RESULTS_TRUNCATED"));
        assert!(is_truncation_warning_code("JOIN_SUBSEARCH_TRUNCATED"));
        assert!(is_degraded_warning_code("PARTIAL_RESULTS_DEGRADED"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod hunt_entity_column_tests {
    use super::*;

    /// Every column a hunt entity probe names on nano/spool must ALWAYS exist
    /// on `ocsf_events`: a dynamic (data-dependent) column would make the
    /// DuckDB probe fail on a spool that never carried it. Enterprise-only
    /// because `nanosiem_core::hunts` is.
    #[cfg(feature = "enterprise")]
    #[test]
    fn every_hunt_entity_column_is_a_canonical_promoted_column() {
        let canonical: BTreeSet<&str> = CANONICAL_PROMOTED_COLUMNS.iter().map(|c| c.name).collect();
        for entity_type in ["ip", "host", "user", "domain", "hash", "process", "file", "url", "email"] {
            for col in nanosiem_hunts::evidence::nanostore_entity_columns(entity_type) {
                assert!(canonical.contains(col), "{entity_type}: `{col}` is not a canonical ocsf_events column");
            }
        }
    }

    #[test]
    fn hash_and_scalar_array_columns_read_cleanly() {
        let doc = serde_json::json!({
            "file": { "hashes": [
                { "algorithm_id": 1, "value": "m5" },
                { "algorithm_id": 2, "value": "s1" },
                { "algorithm_id": 3, "value": "s256" },
                { "algorithm": "SHA-512", "value": "s512" }
            ]},
            "email": { "to": ["a@x.test", "b@x.test"], "from": "c@x.test" }
        });
        assert_eq!(extract_json_str(&doc, "file.hashes.md5"), "m5");
        assert_eq!(extract_json_str(&doc, "file.hashes.sha1"), "s1");
        assert_eq!(extract_json_str(&doc, "file.hashes.sha256"), "s256");
        assert_eq!(extract_json_str(&doc, "file.hashes.sha512"), "s512");
        assert_eq!(extract_json_str(&doc, "file.hashes.value"), "m5");
        assert_eq!(extract_json_str(&doc, "email.to"), "a@x.test,b@x.test");
        assert_eq!(extract_json_str(&doc, "email.from"), "c@x.test");
        assert_eq!(extract_json_str(&doc, "process.file.hashes.md5"), "");
    }

    #[test]
    fn carbon_480_agentlane_quota_clamps_to_container_sizing_and_prunes_interrupts() {
        use nano_spool::sizing::{resolve_auto_sized_config, ContainerResourceProfile};

        // 1. 2 GiB container profile: huge requested quota (1024 MiB, 500k rows, 16 concurrent)
        //    must be clamped tightly to the auto-sized budget!
        let p2g = ContainerResourceProfile {
            memory_bytes: 2 * 1024 * 1024 * 1024,
            memory_from_cgroup: true,
            effective_cpus: 2,
            cpus_from_cgroup: true,
        };
        let s2g = resolve_auto_sized_config(p2g, |_| None);
        let raw = AgentLaneQuota::custom(16, 6000, 10_000, 60, 1024);
        let c2g = raw.clone().clamped_to_sizing(&s2g);
        assert!(
            c2g.max_memory_mb <= s2g.duckdb_memory_limit_mib as usize,
            "2GiB max_memory_mb={} exceeded sizing={}",
            c2g.max_memory_mb,
            s2g.duckdb_memory_limit_mib
        );
        assert_eq!(c2g.max_scan_rows, 50_000);
        assert!(c2g.max_concurrent_queries <= s2g.max_concurrent_duckdb.max(1));
        assert!(c2g.duckdb_threads <= s2g.duckdb_threads.max(1));
        assert!(AgentLaneQuota::sized_global_sql_concurrency(32, &s2g) <= 2);

        // 2. 4 GiB container profile clamps scan rows to 100k and global concurrency cleanly.
        let p4g = ContainerResourceProfile {
            memory_bytes: 4 * 1024 * 1024 * 1024,
            memory_from_cgroup: true,
            effective_cpus: 4,
            cpus_from_cgroup: true,
        };
        let s4g = resolve_auto_sized_config(p4g, |_| None);
        let c4g = raw.clamped_to_sizing(&s4g);
        assert_eq!(c4g.max_scan_rows, 100_000);
        assert!(c4g.max_memory_mb <= s4g.duckdb_memory_limit_mib as usize);
        assert!(AgentLaneQuota::sized_global_sql_concurrency(32, &s4g) <= 4);

        // 3. `register_scoped_interrupt` prunes disarmed callbacks so repeated registrations never leak!
        let tok = AgentLaneCancelToken::new();
        for _ in 0..64 {
            let guard = tok.register_scoped_interrupt(|| {});
            drop(guard);
        }
        let active = tok.register_scoped_interrupt(|| {});
        assert_eq!(
            tok.retained_interrupt_count(),
            1,
            "disarmed interrupt callbacks must be pruned on registration"
        );
        drop(active);
    }

    #[test]
    fn entity_directory_duckdb_views_enforce_permissions_rbac_and_gdpr_redaction() {
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::entity_directory::{
            save_entity_directory_snapshot, EntityDirectoryBuilder, IdentityIpIntervalObservation,
            IdentitySensorObservation, SegmentIdentitySidecar, ENTITY_DIR_PRIORITY_EDR_DEVICE,
            FDR_AIDMASTER_SOURCE_NAME,
        };

        let dir = std::env::temp_dir().join(format!(
            "nano_agentlane_ed_views_{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let t_now = Utc::now().timestamp_millis();
        let mut builder = EntityDirectoryBuilder::new(30);
        let fdr_stid = deterministic_source_type_id(FDR_AIDMASTER_SOURCE_NAME);
        let secret_stid = deterministic_source_type_id("hr_secret_edr");
        let mut names = BTreeMap::new();
        names.insert(fdr_stid, FDR_AIDMASTER_SOURCE_NAME.to_string());
        names.insert(secret_stid, "hr_secret_edr".to_string());
        let sidecar = SegmentIdentitySidecar {
            segment_id: "seg-al-ed".to_string(),
            tenant_id: "default".to_string(),
            min_event_time_ms: t_now - 3_600_000,
            max_event_time_ms: t_now,
            source_type_names: names,
            sid_bindings: Vec::new(),
            sensor_bindings: vec![
                IdentitySensorObservation {
                    sensor_id: "aid-pub-01".to_string(),
                    hostname: "wkstn-erased".to_string(),
                    fqdn: Some("wkstn-erased.corp.local".to_string()),
                    os_name: Some("Windows 11".to_string()),
                    source_type_id: fdr_stid,
                    observed_at_ms: t_now - 60_000,
                },
                IdentitySensorObservation {
                    sensor_id: "aid-pub-clean".to_string(),
                    hostname: "wkstn-bob".to_string(),
                    fqdn: Some("wkstn-bob.corp.local".to_string()),
                    os_name: Some("Windows 11".to_string()),
                    source_type_id: fdr_stid,
                    observed_at_ms: t_now - 45_000,
                },
                IdentitySensorObservation {
                    sensor_id: "aid-secret-02".to_string(),
                    hostname: "hr-vault-01".to_string(),
                    fqdn: None,
                    os_name: Some("Linux".to_string()),
                    source_type_id: secret_stid,
                    observed_at_ms: t_now - 30_000,
                },
            ],
            ip_intervals: vec![
                IdentityIpIntervalObservation {
                    ip: "10.44.1.10".parse().unwrap(),
                    hostname: Some("wkstn-erased".to_string()),
                    user: Some("alice.erased".to_string()),
                    source_type_id: fdr_stid,
                    priority: ENTITY_DIR_PRIORITY_EDR_DEVICE,
                    valid_from_ms: t_now - 600_000,
                    valid_to_ms: t_now - 600_000,
                },
                IdentityIpIntervalObservation {
                    ip: "10.44.1.10".parse().unwrap(),
                    hostname: Some("wkstn-bob".to_string()),
                    user: Some("bob".to_string()),
                    source_type_id: fdr_stid,
                    priority: ENTITY_DIR_PRIORITY_EDR_DEVICE,
                    valid_from_ms: t_now - 120_000,
                    valid_to_ms: t_now - 120_000,
                },
                IdentityIpIntervalObservation {
                    ip: "10.44.9.9".parse().unwrap(),
                    hostname: Some("hr-vault-01".to_string()),
                    user: Some("hr_admin".to_string()),
                    source_type_id: secret_stid,
                    priority: ENTITY_DIR_PRIORITY_EDR_DEVICE,
                    valid_from_ms: t_now - 120_000,
                    valid_to_ms: t_now - 120_000,
                },
            ],
        };
        builder.fold_sidecar(&sidecar);
        let snap = builder.build_snapshot(t_now, 0, "rev-al-ed".to_string());
        save_entity_directory_snapshot(&dir, &snap).unwrap();

        let backend = NanoOcsfBackend::open(&dir).unwrap();
        let quota = AgentLaneQuota::default();
        let cancel = AgentLaneCancelToken::new();

        // 1. SQL detection helper & enrichments:view gating fail closed!
        let lease_sql = "SELECT ip, hostname, user, identity_source, identity_confidence, reassignment_suspected FROM entity_directory_leases ORDER BY lease_start_ms ASC LIMIT 10";
        assert!(sql_references_entity_directory(lease_sql).unwrap());
        assert!(!sql_references_entity_directory("SELECT * FROM ocsf_events LIMIT 5").unwrap());
        let denied = execute_sandboxed_duckdb_sql_sync_with_options(
            &backend,
            lease_sql,
            None,
            &ScopeSet::unrestricted(),
            &quota,
            10,
            &cancel,
            false,
            None,
        );
        assert!(matches!(denied, Err(AgentLaneError::SqlRejected(_))));

        // 2. RBAC filters out denied source `hr_secret_edr` AND GDPR redacts erased PII before DuckDB!
        let restricted = ScopeSet::from_denied(["hr_secret_edr".to_string()].into_iter().collect());
        let gdpr_ctx: GdprRedactionContext = (
            "default".to_string(),
            vec![
                nanosiem_core::search::external_executor::GdprTombstone {
                    tenant_id: "default".to_string(),
                    subject_identifier: "wkstn-erased".to_string(),
                    subject_hash: None,
                    subject_type: "hostname".to_string(),
                    request_id: uuid::Uuid::nil(),
                },
                nanosiem_core::search::external_executor::GdprTombstone {
                    tenant_id: "default".to_string(),
                    subject_identifier: "alice.erased".to_string(),
                    subject_hash: None,
                    subject_type: "username".to_string(),
                    request_id: uuid::Uuid::nil(),
                },
            ],
            None,
        );
        let tr = TimeRangeInput::new(
            DateTime::<Utc>::from_timestamp_millis(t_now - 3_600_000).unwrap(),
            DateTime::<Utc>::from_timestamp_millis(t_now + 60_000).unwrap(),
        );
        let out = execute_sandboxed_duckdb_sql_sync_with_options(
            &backend,
            lease_sql,
            Some(&tr),
            &restricted,
            &quota,
            10,
            &cancel,
            true,
            Some(&gdpr_ctx),
        )
        .unwrap();
        assert_eq!(
            out.row_count, 1,
            "both denied hr_secret_edr lease and GDPR-tombstoned lease must be omitted completely: {:?}",
            out.rows
        );
        assert!(
            out.rows
                .iter()
                .all(|r| r.get("ip").and_then(Value::as_str) != Some("10.44.9.9")),
            "denied source IP must not leak into entity_directory_leases"
        );
        assert!(
            out.rows.iter().all(|r| {
                r.get("hostname").and_then(Value::as_str) != Some("wkstn-erased")
                    && r.get("user").and_then(Value::as_str) != Some("alice.erased")
            }),
            "GDPR erased hostname/user row must be dropped completely before DuckDB materialization"
        );
        assert!(
            out.rows
                .iter()
                .any(|r| r.get("reassignment_suspected") == Some(&Value::Bool(true))
                    && r.get("identity_source").and_then(Value::as_str) == Some("fdr_aidmaster")),
            "expected reassignment_suspected=true with identity_source=fdr_aidmaster, got {:?}",
            out.rows
        );

        // 3. Sensor view returns FDR aidmaster flag, filters RBAC, and drops GDPR-tombstoned rows!
        let sensor_sql =
            "SELECT sensor_id, hostname, is_fdr_aidmaster FROM entity_directory_sensors LIMIT 10";
        let sout = execute_sandboxed_duckdb_sql_sync_with_options(
            &backend,
            sensor_sql,
            Some(&tr),
            &restricted,
            &quota,
            10,
            &cancel,
            true,
            Some(&gdpr_ctx),
        )
        .unwrap();
        assert_eq!(sout.row_count, 1);
        assert_eq!(
            sout.rows[0].get("sensor_id").and_then(Value::as_str),
            Some("aid-pub-clean")
        );
        assert_eq!(
            sout.rows[0].get("is_fdr_aidmaster"),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            sout.rows[0].get("hostname").and_then(Value::as_str),
            Some("wkstn-bob")
        );

        // 4. Schema fails closed by default (P1-1 / P3-8) and documents both views in
        // `views`, `skill_pack.skill_markdown`, and `skill_pack.examples` ONLY when
        // `allow_entity_directory = true`.
        let exec = AgentLaneExecutor::new(quota);
        let default_schema = exec.build_live_schema(&backend, &ScopeSet::unrestricted());
        assert!(!default_schema
            .views
            .iter()
            .any(|v| v.name == ENTITY_DIRECTORY_LEASES_VIEW || v.name == ENTITY_DIRECTORY_SENSORS_VIEW));
        assert!(!default_schema
            .skill_pack
            .skill_markdown
            .contains("entity_directory_leases"));
        assert!(!default_schema
            .skill_pack
            .examples
            .iter()
            .any(|e| e.query.contains("entity_directory_leases")));

        let schema =
            exec.build_live_schema_with_enrichment_access(&backend, &ScopeSet::unrestricted(), true);
        assert!(schema
            .views
            .iter()
            .any(|v| v.name == ENTITY_DIRECTORY_LEASES_VIEW));
        assert!(schema
            .views
            .iter()
            .any(|v| v.name == ENTITY_DIRECTORY_SENSORS_VIEW));
        assert!(schema
            .skill_pack
            .skill_markdown
            .contains("entity_directory_leases"));
        assert!(schema
            .skill_pack
            .skill_markdown
            .contains("entity_directory_sensors"));
        assert!(schema
            .skill_pack
            .examples
            .iter()
            .any(|e| e.query.contains("entity_directory_leases")));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fable_p1_1_p3_7_p3_9_default_wrappers_fail_closed_tenant_row_counts_and_shared_scan_budget() {
        use nano_spool::storage::entity_directory::{
            save_entity_directory_snapshot, EntityDirectoryBuilder, IdentityIpIntervalObservation,
            IdentitySensorObservation, SegmentIdentitySidecar, ENTITY_DIR_PRIORITY_DHCP,
            FDR_AIDMASTER_SOURCE_NAME,
        };

        let dir = std::env::temp_dir().join(format!(
            "fable_ed_security_{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let now_ms = Utc::now().timestamp_millis();
        let dhcp_id = 1u16;
        let fdr_id = 2u16;

        let mut builder = EntityDirectoryBuilder::new(90);
        // Tenant A: 2 leases + 1 sensor
        builder.fold_sidecar(&SegmentIdentitySidecar {
            tenant_id: "tenant_a".to_string(),
            source_type_names: BTreeMap::from([
                (dhcp_id, "dhcp".to_string()),
                (fdr_id, FDR_AIDMASTER_SOURCE_NAME.to_string()),
            ]),
            ip_intervals: vec![
                IdentityIpIntervalObservation {
                    ip: "10.1.0.1".parse().unwrap(),
                    hostname: Some("a-host-1".to_string()),
                    user: Some("alice".to_string()),
                    source_type_id: dhcp_id,
                    priority: ENTITY_DIR_PRIORITY_DHCP,
                    valid_from_ms: now_ms - 60_000,
                    valid_to_ms: now_ms,
                },
                IdentityIpIntervalObservation {
                    ip: "10.1.0.2".parse().unwrap(),
                    hostname: Some("a-host-2".to_string()),
                    user: Some("aaron".to_string()),
                    source_type_id: dhcp_id,
                    priority: ENTITY_DIR_PRIORITY_DHCP,
                    valid_from_ms: now_ms - 60_000,
                    valid_to_ms: now_ms,
                },
            ],
            sensor_bindings: vec![IdentitySensorObservation {
                sensor_id: "aid-a-1".to_string(),
                hostname: "a-host-1".to_string(),
                fqdn: None,
                os_name: Some("Linux".to_string()),
                source_type_id: fdr_id,
                observed_at_ms: now_ms,
            }],
            ..Default::default()
        });
        // Tenant B: 3 leases + 2 sensors
        builder.fold_sidecar(&SegmentIdentitySidecar {
            tenant_id: "tenant_b".to_string(),
            source_type_names: BTreeMap::from([
                (dhcp_id, "dhcp".to_string()),
                (fdr_id, FDR_AIDMASTER_SOURCE_NAME.to_string()),
            ]),
            ip_intervals: vec![
                IdentityIpIntervalObservation {
                    ip: "10.2.0.1".parse().unwrap(),
                    hostname: Some("b-host-1".to_string()),
                    user: Some("bob".to_string()),
                    source_type_id: dhcp_id,
                    priority: ENTITY_DIR_PRIORITY_DHCP,
                    valid_from_ms: now_ms - 60_000,
                    valid_to_ms: now_ms,
                },
                IdentityIpIntervalObservation {
                    ip: "10.2.0.2".parse().unwrap(),
                    hostname: Some("b-host-2".to_string()),
                    user: Some("beth".to_string()),
                    source_type_id: dhcp_id,
                    priority: ENTITY_DIR_PRIORITY_DHCP,
                    valid_from_ms: now_ms - 60_000,
                    valid_to_ms: now_ms,
                },
                IdentityIpIntervalObservation {
                    ip: "10.2.0.3".parse().unwrap(),
                    hostname: Some("b-host-3".to_string()),
                    user: Some("ben".to_string()),
                    source_type_id: dhcp_id,
                    priority: ENTITY_DIR_PRIORITY_DHCP,
                    valid_from_ms: now_ms - 60_000,
                    valid_to_ms: now_ms,
                },
            ],
            sensor_bindings: vec![
                IdentitySensorObservation {
                    sensor_id: "aid-b-1".to_string(),
                    hostname: "b-host-1".to_string(),
                    fqdn: None,
                    os_name: None,
                    source_type_id: fdr_id,
                    observed_at_ms: now_ms,
                },
                IdentitySensorObservation {
                    sensor_id: "aid-b-2".to_string(),
                    hostname: "b-host-2".to_string(),
                    fqdn: None,
                    os_name: None,
                    source_type_id: fdr_id,
                    observed_at_ms: now_ms,
                },
            ],
            ..Default::default()
        });
        let snap = builder.build_snapshot(now_ms, 0, "rev1".to_string());
        save_entity_directory_snapshot(&dir, &snap).unwrap();

        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let backend_a = backend.for_tenant(Some("tenant_a".to_string()));
        let backend_b = backend.for_tenant(Some("tenant_b".to_string()));
        let backend_c = backend.for_tenant(Some("tenant_c".to_string()));
        let exec = AgentLaneExecutor::new(AgentLaneQuota::from_env());

        let tr = TimeRangeInput::new(
            DateTime::<Utc>::from_timestamp_millis(now_ms - 3_600_000).unwrap(),
            DateTime::<Utc>::from_timestamp_millis(now_ms + 60_000).unwrap(),
        );
        let req = AgentLaneSqlRequest {
            sql: "SELECT ip, hostname FROM entity_directory_leases LIMIT 10".to_string(),
            time_range: Some(tr.clone()),
            limit: Some(10),
        };

        // P1-1: default `execute_sql` and `execute_sql_with_quota` MUST fail closed!
        assert!(matches!(
            exec.execute_sql(&backend_a, "u1", &req, &ScopeSet::unrestricted()).await,
            Err(AgentLaneError::SqlRejected(ref m)) if m.contains("enrichments:view")
        ));
        assert!(matches!(
            exec.execute_sql_with_quota(&backend_a, "u1", &req, &ScopeSet::unrestricted(), None).await,
            Err(AgentLaneError::SqlRejected(ref m)) if m.contains("enrichments:view")
        ));
        // Explicit `allow_entity_directory = true` succeeds and returns tenant_a rows only.
        let allowed_resp = exec
            .execute_sql_with_quota_and_enrichment_access(
                &backend_a,
                "u1",
                &req,
                &ScopeSet::unrestricted(),
                None,
                true,
            )
            .await
            .unwrap();
        assert_eq!(allowed_resp.row_count, 2);

        // P3-7: schema `row_count` is strictly tenant-scoped (never `ed.total_entries()`).
        let schema_a = exec
            .build_live_schema_async_with_quota_and_enrichment_access(
                &backend_a,
                &ScopeSet::unrestricted(),
                None,
                true,
            )
            .await
            .unwrap();
        let leases_a = schema_a
            .views
            .iter()
            .find(|v| v.name == ENTITY_DIRECTORY_LEASES_VIEW)
            .unwrap()
            .row_count;
        let sensors_a = schema_a
            .views
            .iter()
            .find(|v| v.name == ENTITY_DIRECTORY_SENSORS_VIEW)
            .unwrap()
            .row_count;
        assert_eq!(leases_a, 2);
        assert_eq!(sensors_a, 1);

        let schema_b = exec.build_live_schema_with_enrichment_access(
            &backend_b,
            &ScopeSet::unrestricted(),
            true,
        );
        assert_eq!(
            schema_b
                .views
                .iter()
                .find(|v| v.name == ENTITY_DIRECTORY_LEASES_VIEW)
                .unwrap()
                .row_count,
            3
        );
        assert_eq!(
            schema_b
                .views
                .iter()
                .find(|v| v.name == ENTITY_DIRECTORY_SENSORS_VIEW)
                .unwrap()
                .row_count,
            2
        );

        let schema_c = exec.build_live_schema_with_enrichment_access(
            &backend_c,
            &ScopeSet::unrestricted(),
            true,
        );
        assert_eq!(
            schema_c
                .views
                .iter()
                .find(|v| v.name == ENTITY_DIRECTORY_LEASES_VIEW)
                .unwrap()
                .row_count,
            0
        );
        assert_eq!(
            schema_c
                .views
                .iter()
                .find(|v| v.name == ENTITY_DIRECTORY_SENSORS_VIEW)
                .unwrap()
                .row_count,
            0
        );

        // P3-9: shared `max_scan_rows` budget across leases + sensors (budget=4 vs 3 leases + 2 sensors).
        let mut tight_quota = AgentLaneQuota::from_env();
        tight_quota.max_scan_rows = 4;
        let cancel = AgentLaneCancelToken::new();
        let join_sql = "SELECT l.ip, s.sensor_id FROM entity_directory_leases l CROSS JOIN entity_directory_sensors s LIMIT 20";
        let out = execute_sandboxed_duckdb_sql_sync_with_options(
            &backend_b,
            join_sql,
            Some(&tr),
            &ScopeSet::unrestricted(),
            &tight_quota,
            20,
            &cancel,
            true,
            None,
        )
        .unwrap();
        assert!(
            out.rows_scanned <= 4,
            "shared max_scan_rows budget must cap total scanned rows to 4, got {}",
            out.rows_scanned
        );
        assert!(
            out.partial || out.truncated,
            "expected partial/truncated when leases+sensors exceed max_scan_rows"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fable_r2_6_tombstoned_lease_and_sensor_rows_are_completely_omitted_from_sql_views() {
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::entity_directory::{
            save_entity_directory_snapshot, EntityDirectoryBuilder, IdentityIpIntervalObservation,
            IdentitySensorObservation, SegmentIdentitySidecar, ENTITY_DIR_PRIORITY_DHCP,
            FDR_AIDMASTER_SOURCE_NAME,
        };

        let dir = std::env::temp_dir().join(format!("fable_r2_6_gdpr_{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let t_now = Utc::now().timestamp_millis();
        let dhcp_id = deterministic_source_type_id("dhcp");
        let fdr_id = deterministic_source_type_id(FDR_AIDMASTER_SOURCE_NAME);

        let mut builder = EntityDirectoryBuilder::new(90);
        builder.fold_sidecar(&SegmentIdentitySidecar {
            tenant_id: "default".to_string(),
            source_type_names: BTreeMap::from([
                (dhcp_id, "dhcp".to_string()),
                (fdr_id, FDR_AIDMASTER_SOURCE_NAME.to_string()),
            ]),
            sensor_bindings: vec![
                IdentitySensorObservation {
                    sensor_id: "sensor-erased".to_string(),
                    hostname: "host-erased-01".to_string(),
                    fqdn: Some("host-erased-01.corp.local".to_string()),
                    os_name: Some("Linux".to_string()),
                    source_type_id: fdr_id,
                    observed_at_ms: t_now - 60_000,
                },
                IdentitySensorObservation {
                    sensor_id: "sensor-clean".to_string(),
                    hostname: "host-clean-01".to_string(),
                    fqdn: Some("host-clean-01.corp.local".to_string()),
                    os_name: Some("Linux".to_string()),
                    source_type_id: fdr_id,
                    observed_at_ms: t_now - 60_000,
                },
            ],
            ip_intervals: vec![
                // Only `user` is tombstoned — its `ip` and `hostname` are NOT tombstoned, yet the
                // ENTIRE row MUST be omitted so the erased subject's IP-to-host binding never leaks!
                IdentityIpIntervalObservation {
                    ip: "10.55.0.10".parse().unwrap(),
                    hostname: Some("laptop-linked-to-erased-user".to_string()),
                    user: Some("erased.subject".to_string()),
                    source_type_id: dhcp_id,
                    priority: ENTITY_DIR_PRIORITY_DHCP,
                    valid_from_ms: t_now - 120_000,
                    valid_to_ms: t_now,
                },
                IdentityIpIntervalObservation {
                    ip: "10.55.0.20".parse().unwrap(),
                    hostname: Some("laptop-clean".to_string()),
                    user: Some("clean.user".to_string()),
                    source_type_id: dhcp_id,
                    priority: ENTITY_DIR_PRIORITY_DHCP,
                    valid_from_ms: t_now - 120_000,
                    valid_to_ms: t_now,
                },
            ],
            ..Default::default()
        });
        let snap = builder.build_snapshot(t_now, 0, "rev-r26".to_string());
        save_entity_directory_snapshot(&dir, &snap).unwrap();

        let backend = NanoOcsfBackend::open(&dir).unwrap();
        let quota = AgentLaneQuota::default();
        let cancel = AgentLaneCancelToken::new();
        let tr = TimeRangeInput::new(
            DateTime::<Utc>::from_timestamp_millis(t_now - 3_600_000).unwrap(),
            DateTime::<Utc>::from_timestamp_millis(t_now + 60_000).unwrap(),
        );
        let gdpr_ctx: GdprRedactionContext = (
            "default".to_string(),
            vec![
                nanosiem_core::search::external_executor::GdprTombstone {
                    tenant_id: "default".to_string(),
                    subject_identifier: "erased.subject".to_string(),
                    subject_hash: None,
                    subject_type: "username".to_string(),
                    request_id: uuid::Uuid::nil(),
                },
                nanosiem_core::search::external_executor::GdprTombstone {
                    tenant_id: "default".to_string(),
                    subject_identifier: "host-erased-01".to_string(),
                    subject_hash: None,
                    subject_type: "hostname".to_string(),
                    request_id: uuid::Uuid::nil(),
                },
            ],
            None,
        );

        let lease_out = execute_sandboxed_duckdb_sql_sync_with_options(
            &backend,
            "SELECT ip, hostname, user FROM entity_directory_leases ORDER BY ip ASC LIMIT 10",
            Some(&tr),
            &ScopeSet::unrestricted(),
            &quota,
            10,
            &cancel,
            true,
            Some(&gdpr_ctx),
        )
        .unwrap();
        assert_eq!(
            lease_out.row_count, 1,
            "tombstoned lease row must be dropped completely, not field-redacted: {:?}",
            lease_out.rows
        );
        assert_eq!(lease_out.rows[0]["ip"], "10.55.0.20");
        assert_eq!(lease_out.rows[0]["hostname"], "laptop-clean");
        assert!(
            lease_out
                .rows
                .iter()
                .all(|r| r["ip"] != "10.55.0.10" && r["hostname"] != "laptop-linked-to-erased-user"),
            "erased subject's IP-to-host binding must never appear in entity_directory_leases"
        );

        let sensor_out = execute_sandboxed_duckdb_sql_sync_with_options(
            &backend,
            "SELECT sensor_id, hostname, fqdn FROM entity_directory_sensors ORDER BY sensor_id ASC LIMIT 10",
            Some(&tr),
            &ScopeSet::unrestricted(),
            &quota,
            10,
            &cancel,
            true,
            Some(&gdpr_ctx),
        )
        .unwrap();
        assert_eq!(
            sensor_out.row_count, 1,
            "tombstoned sensor row must be dropped completely, not field-redacted: {:?}",
            sensor_out.rows
        );
        assert_eq!(sensor_out.rows[0]["sensor_id"], "sensor-clean");
        assert!(
            sensor_out.rows.iter().all(|r| r["sensor_id"] != "sensor-erased"),
            "erased host's sensor_id binding must never appear in entity_directory_sensors"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sql_search_handles_case_colliding_auditd_unmapped_columns() {
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::OcsfVersion;

        let dir = std::env::temp_dir().join(format!(
            "nano_agentlane_auditd_ci_cols_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let t_now = chrono::Utc::now().timestamp_millis();
        // Write >= 2 rows so `SegmentWriter` shreds BOTH `unmapped.auid` and `unmapped.AUID`
        // (plus `unmapped.uid` and `unmapped.UID`) into promoted `seg.scalar_columns()`,
        // reproducing the exact RC4 live E2E Catalog Error crash path!
        let make_auditd_rec = |seq: u8, ts: i64, auid: &str, auid_name: &str, uid: &str, uid_name: &str| {
            let mut id = [0u8; 16];
            id[15] = seq;
            OcsfRecord {
                id,
                event_time_ms: ts,
                ingest_time_ms: ts + 500,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "linux_auditd".to_string(),
                payload: serde_json::json!({
                    "class_uid": 1007,
                    "activity_id": 1,
                    "message": "canon-msg",
                    "Message": "alt-msg",
                    "device": { "hostname": "prod-linux-01" },
                    "process": { "name": "sudo", "pid": 4242 },
                    "unmapped": {
                        "auid": auid,
                        "AUID": auid_name,
                        "uid": uid,
                        "UID": uid_name
                    }
                }),
                wire_bytes: 256,
                matched_rule_ids: Vec::new(),
            }
        };
        let recs = vec![
            make_auditd_rec(1, t_now - 2_000, "1000", "opsadmin", "0", "root"),
            make_auditd_rec(2, t_now - 1_000, "1001", "deploy", "1001", "deploy"),
        ];
        let coord = ManifestCoordinator::open(&dir).expect("open manifest");
        let file_name = "seg_auditd_ci.seg".to_string();
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.join(&file_name),
            recs,
            WriterConfig {
                segment_id: "seg_auditd_ci".into(),
                ..WriterConfig::default()
            },
        )
        .expect("write auditd segment");
        let seg_reader = nano_spool::storage::SegmentReader::open_local(&dir.join(&file_name))
            .expect("open written auditd segment");
        assert!(
            seg_reader.scalar_columns().iter().any(|p| p == "unmapped.auid")
                && seg_reader.scalar_columns().iter().any(|p| p == "unmapped.AUID"),
            "segment must shred BOTH unmapped.auid and unmapped.AUID to reproduce Catalog Error: {:?}",
            seg_reader.scalar_columns()
        );
        coord
            .commit_segment(ManifestSegmentEntry::from_meta(&meta, file_name, "l0"), None)
            .expect("commit segment");

        let backend = NanoOcsfBackend::open(&dir).unwrap();
        let quota = AgentLaneQuota::default();
        let cancel = AgentLaneCancelToken::new();
        let tr = TimeRangeInput::new(
            DateTime::<Utc>::from_timestamp_millis(t_now - 3_600_000).unwrap(),
            DateTime::<Utc>::from_timestamp_millis(t_now + 60_000).unwrap(),
        );

        // 1. `SELECT *` on `ocsf_events` must succeed with zero Catalog Error!
        let all_out = execute_sandboxed_duckdb_sql_sync_with_options(
            &backend,
            "SELECT * FROM ocsf_events ORDER BY event_time_ms ASC LIMIT 10",
            Some(&tr),
            &ScopeSet::unrestricted(),
            &quota,
            10,
            &cancel,
            false,
            None,
        )
        .expect("SELECT * from ocsf_events with colliding unmapped.auid + unmapped.AUID must succeed");
        assert_eq!(all_out.row_count, 2);
        assert_eq!(all_out.rows[0]["unmapped.auid"], serde_json::json!("1000"));
        assert_eq!(all_out.rows[0]["unmapped.AUID_2"], serde_json::json!("opsadmin"));
        assert_eq!(all_out.rows[0]["unmapped.uid"], serde_json::json!("0"));
        assert_eq!(all_out.rows[0]["unmapped.UID_2"], serde_json::json!("root"));
        assert_eq!(all_out.rows[0]["message"], serde_json::json!("canon-msg"));
        assert_eq!(all_out.rows[0]["Message_2"], serde_json::json!("alt-msg"));

        // 2. Targeted SQL querying both the canonical lowercase and disambiguated uppercase columns.
        let sel_out = execute_sandboxed_duckdb_sql_sync_with_options(
            &backend,
            r#"SELECT "unmapped.auid", "unmapped.AUID_2", "unmapped.uid", "unmapped.UID_2" FROM ocsf_events WHERE "unmapped.auid" = '1000' LIMIT 10"#,
            Some(&tr),
            &ScopeSet::unrestricted(),
            &quota,
            10,
            &cancel,
            false,
            None,
        )
        .expect("targeted SELECT on disambiguated auditd columns must succeed");
        assert_eq!(sel_out.row_count, 1);
        assert_eq!(sel_out.rows[0]["unmapped.auid"], serde_json::json!("1000"));
        assert_eq!(sel_out.rows[0]["unmapped.AUID_2"], serde_json::json!("opsadmin"));
        assert_eq!(sel_out.rows[0]["unmapped.uid"], serde_json::json!("0"));
        assert_eq!(sel_out.rows[0]["unmapped.UID_2"], serde_json::json!("root"));

        // 3. Live schema introspection advertises strictly unique ASCII-lowercased column names.
        let live_schema = build_live_schema_for_backend(
            &backend,
            &ScopeSet::unrestricted(),
            &quota,
            Utc::now(),
            false,
        );
        let mut seen_lower = std::collections::HashSet::new();
        for col in &live_schema.promoted_columns {
            assert!(
                seen_lower.insert(col.name.to_ascii_lowercase()),
                "live schema advertised duplicate ASCII-case-insensitive column `{}`",
                col.name
            );
        }
        assert!(live_schema.promoted_columns.iter().any(|c| c.name == "unmapped.auid"));
        assert!(live_schema.promoted_columns.iter().any(|c| c.name == "unmapped.AUID_2"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn p2_1_inherit_agentlane_task_locals_propagates_actor_gdpr_tenant_and_query_class() {
        use nanosiem_core::search::{
            admission::{current_query_class, with_query_class, QueryClass},
            external_executor::{current_gdpr_tenant, with_gdpr_tenant},
            request_actor::{current_request_actor, with_request_actor},
        };

        let actor_id = uuid::Uuid::now_v7();
        let (seen_actor, seen_tenant, seen_class) = with_request_actor(
            actor_id,
            with_gdpr_tenant(
                "tenant-acme",
                with_query_class(QueryClass::Agent, async move {
                    tokio::spawn(inherit_agentlane_task_locals(async move {
                        (
                            current_request_actor(),
                            current_gdpr_tenant(),
                            current_query_class(),
                        )
                    }))
                    .await
                    .expect("spawned worker must complete")
                }),
            ),
        )
        .await;

        assert_eq!(seen_actor, Some(actor_id));
        assert_eq!(seen_tenant.as_deref(), Some("tenant-acme"));
        assert_eq!(seen_class, QueryClass::Agent);
    }
}

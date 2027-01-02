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
    ensure_cold_parquet_cached_pinned_gated, prune_cold_segments, shared_cold_lru_cache,
    stream_cold_parquet_records, trim_duckdb_allocator, DuckDbExecutionPermit,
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
use nanosiem_core::auth::segment_visibility::{
    visible_segment, SegmentHeader, VisibleCoverage, VisibleSegment,
};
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

    /// The one SQL checker is in use. Nothing is wrong with the query.
    #[error("The SQL checker is busy with other queries. Send the same query again in a few seconds.")]
    SqlCheckerBusy,

    #[error("Agent Lane SQL rejected: {0}")]
    SqlRejected(String),

    /// The query is fine, but reads a view this caller has no permission for.
    #[error("{0}")]
    PermissionDenied(String),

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
    /// Some readable rows sit in data blocks shared with sources the caller may not read: the
    /// time range leaves those blocks out and the row count is a minimum.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub incomplete: bool,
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
    /// Some readable rows sit in data blocks shared with sources the caller may not read: the
    /// time range leaves those blocks out and the row count is a minimum.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub incomplete: bool,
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
    /// Some readable rows sit in data blocks shared with sources the caller may not read: the
    /// time range leaves those blocks out and the row count is a minimum.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub incomplete: bool,
}

/// DuckDB materialized view descriptor advertised to external agents.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, utoipa::ToSchema)]
pub struct AgentLaneViewInfo {
    pub name: String,
    pub class_uid: Option<u32>,
    pub description: String,
    pub row_count: u64,
    /// Some readable rows sit in data blocks shared with sources the caller may not read: the
    /// time range leaves those blocks out and the row count is a minimum.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub incomplete: bool,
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

fn is_allowed_view_name(name_lower: &str) -> bool {
    OCSF_VIEWS.iter().any(|v| v.name == name_lower)
        || ENTITY_DIRECTORY_VIEWS.iter().any(|v| v.name == name_lower)
}

/// The relations a query may name at one point: the common table expressions in scope there.
type CteScope = BTreeSet<String>;

/// Where in the tree a node sits.
#[derive(Clone, Copy)]
struct SqlPlace<'a> {
    ctes: &'a CteScope,
    /// Lambdas around this node.
    lambdas: usize,
    /// The direct argument of `unnest()`, which hands a list on in small batches.
    in_unnest: bool,
    /// Names the select lists around this node give to their own expressions. A column with such
    /// a name may stand for a fixed value that DuckDB computes while it plans the query.
    aliases: &'a BTreeSet<String>,
    /// The child that is a lambda. Any other `a -> b` reads a JSON path.
    lambda: Option<&'a Value>,
}

/// What a query was found to read and to build.
#[derive(Default)]
struct SqlFindings {
    /// The OCSF / entity-directory views it reads.
    views: BTreeSet<String>,
    /// Characters per row that `repeat`, `lpad`, `rpad` and field widths may add.
    text: f64,
    /// Values that all its series may build, those in `unnest()` and the others.
    unnested: f64,
    listed: f64,
}

/// Lambdas nested deeper take memory that DuckDB does not count against its limit.
const MAX_LAMBDA_DEPTH: usize = 4;
/// `a.b.c…`: DuckDB resolves struct fields with one level of recursion per part.
const MAX_COLUMN_REF_PARTS: usize = 64;
/// Functions that take a lambda after their list.
const LAMBDA_FUNCTIONS: [&str; 8] = [
    "apply", "array_apply", "array_filter", "array_transform", "filter", "list_apply",
    "list_filter", "list_transform",
];
/// Functions whose second argument is a JSON path to read.
const JSON_PATH_FUNCTIONS: [&str; 10] = [
    "->>", "json_array_length", "json_exists", "json_extract", "json_extract_path",
    "json_extract_path_text", "json_extract_string", "json_keys", "json_type", "json_value",
];
/// Functions whose arguments [`check_sql_function`] reads by position.
const SIZED_FUNCTIONS: [&str; 12] = [
    "aggregate", "array_aggr", "array_aggregate", "format", "generate_series", "list_aggr",
    "list_aggregate", "lpad", "printf", "range", "repeat", "rpad",
];
/// Names DuckDB runs as functions when no column has the name.
const VALUE_NAMES: [&str; 11] = [
    "current_catalog", "current_date", "current_role", "current_schema", "current_time",
    "current_timestamp", "current_user", "localtime", "localtimestamp", "session_user", "user",
];
/// Most characters a query may add to a row with `repeat`, `lpad`, `rpad` and field widths. Two
/// threads each build this for 2,048 rows at a time.
const MAX_ADDED_TEXT: f64 = 20_000.0;
/// Stands for the length of a stored list or text, which is in memory already: enough room for
/// `len(x) - 1` or `len(x) * 2`.
const TYPICAL_LENGTH: f64 = 500.0;
/// Most values the series of a query may build where each row can hold its own list.
const MAX_LISTED_SERIES: f64 = 2_000.0;
/// Most values the constant series inside `unnest()` may build. DuckDB spends about 20 µs on each
/// while it plans the query, where a timeout cannot stop it.
const MAX_SERIES: f64 = 100_000.0;

/// Check every relation, function and type in `sql` on the tree DuckDB itself builds, and return
/// the OCSF / entity-directory views it reads.
///
/// A name counts as a CTE only where DuckDB would resolve it to that CTE: after its definition,
/// or inside it on the recursive side of `WITH RECURSIVE ... UNION`. Anywhere else the same name
/// means a table of the catalog.
fn check_sql_relations(sql: &str) -> Result<BTreeSet<String>, AgentLaneError> {
    check_sql_relations_on(nano_spool::query::sql_ast::process_parser(), sql)
}

fn check_sql_relations_on(
    parser: &nano_spool::query::sql_ast::SqlParser,
    sql: &str,
) -> Result<BTreeSet<String>, AgentLaneError> {
    let checked = parser.with_select_tree(sql, check_sql_tree);
    checked.map_err(sql_tree_error)?
}

fn sql_tree_error(e: nano_spool::query::sql_ast::SqlTreeError) -> AgentLaneError {
    use nano_spool::query::sql_ast::SqlTreeError;
    match e {
        SqlTreeError::Busy => AgentLaneError::SqlCheckerBusy,
        SqlTreeError::Failed(_) => AgentLaneError::Internal(e.to_string()),
        SqlTreeError::Invalid(_) => {
            AgentLaneError::SqlRejected(format!("Could not parse SQL: {e}"))
        }
        SqlTreeError::TooLarge { .. }
        | SqlTreeError::TooDeep
        | SqlTreeError::TooLong { .. }
        | SqlTreeError::TooSlow { .. } => {
            AgentLaneError::SqlRejected(format!("SQL refused: {e}"))
        }
    }
}

/// Check the whole tree of a query and return the views it reads.
fn check_sql_tree(tree: &Value) -> Result<BTreeSet<String>, AgentLaneError> {
    let mut found = SqlFindings::default();
    let top = SqlPlace {
        ctes: &CteScope::new(),
        lambdas: 0,
        in_unnest: false,
        aliases: &BTreeSet::new(),
        lambda: None,
    };
    check_sql_node(tree, top, &mut found).map(|()| found.views)
}

/// Check one node and then every child it has. Children are never skipped by name, so a clause
/// this code does not know is still searched for tables and functions.
fn check_sql_node<'a>(
    node: &'a Value,
    place: SqlPlace<'a>,
    found: &mut SqlFindings,
) -> Result<(), AgentLaneError> {
    let obj = match node {
        Value::Array(items) => {
            return items
                .iter()
                .try_for_each(|item| check_sql_node(item, place, found));
        }
        Value::Object(obj) => obj,
        _ => return Ok(()),
    };
    let text = |key: &str| obj.get(key).and_then(Value::as_str).unwrap_or_default();

    // CTEs of this node. Each sees the ones before it; the rest of the node sees all of them.
    let mut own_ctes: Option<CteScope> = None;
    if let Some(cte_map) = obj.get("cte_map").and_then(Value::as_object) {
        for (key, child) in cte_map {
            if key != "map" {
                check_sql_node(child, place, found)?;
            }
        }
        match cte_map.get("map") {
            Some(Value::Array(entries)) => {
                for cte in entries {
                    let ctes = own_ctes.get_or_insert_with(|| place.ctes.clone());
                    check_sql_node(cte, SqlPlace { ctes, ..place }, found)?;
                    if let Some(name) = cte.get("key").and_then(Value::as_str) {
                        ctes.insert(name.to_ascii_lowercase());
                    }
                }
            }
            Some(other) => check_sql_node(other, place, found)?,
            None => {}
        }
    }

    let kind = text("type");
    match kind {
        "BASE_TABLE" => check_base_table(obj, place.ctes, &mut found.views)?,
        "TABLE_FUNCTION" => {
            let name = obj
                .get("function")
                .and_then(|f| f.get("function_name"))
                .and_then(Value::as_str)
                .unwrap_or("?");
            return Err(AgentLaneError::SqlRejected(format!(
                "Table function `{name}()` is not allowed in FROM/JOIN; query materialized OCSF views instead"
            )));
        }
        // Reads a query runs over rows; everything else that can stand in their place would
        // change data, describe the catalog or is never produced by a plain SELECT.
        "PIVOT" | "SHOW_REF" | "CTE" | "COLUMN_DATA" | "DELIM_GET" | "BOUND_TABLE_REF"
        | "INVALID" | "BOUND_SUBQUERY_NODE" | "STATEMENT_NODE" | "UPDATE_QUERY_NODE"
        | "DELETE_QUERY_NODE" | "INSERT_QUERY_NODE" | "MERGE_QUERY_NODE" | "COPY_QUERY_NODE" => {
            return Err(AgentLaneError::SqlRejected(format!(
                "`{kind}` is not allowed in read-only Agent Lane SQL"
            )));
        }
        _ => {}
    }
    if obj.contains_key("function_name") {
        check_sql_function(obj, place, found)?;
    }
    if obj.contains_key("type_name") {
        check_sql_type(obj)?;
    }
    if let Some(parts) = obj.get("column_names").and_then(Value::as_array) {
        check_sql_column_ref(parts)?;
    }

    if kind == "LAMBDA"
        && text("syntax_type") == "SINGLE_ARROW"
        && !place.lambda.is_some_and(|lambda| std::ptr::eq(lambda, node))
    {
        check_json_path(obj.get("expr").unwrap_or(&Value::Null), place.aliases, "->")?;
    }

    // Names only part of the node can see: the table a CTE node or a recursive union builds.
    let ctes = own_ctes.as_ref().unwrap_or(place.ctes);
    let with_own = matches!(kind, "RECURSIVE_CTE_NODE" | "CTE_NODE").then(|| {
        let mut all = ctes.clone();
        all.insert(text("cte_name").to_ascii_lowercase());
        all
    });
    let with_own = with_own.as_ref().unwrap_or(ctes);
    let unnests = text("function_name").eq_ignore_ascii_case("unnest");
    let own_aliases: Vec<String> = obj
        .get("select_list")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|item| text_of(item, "alias").to_ascii_lowercase())
        .filter(|alias| !alias.is_empty())
        .collect();
    let with_aliases = (!own_aliases.is_empty()).then(|| {
        let mut all = place.aliases.clone();
        all.extend(own_aliases);
        all
    });
    let aliases = with_aliases.as_ref().unwrap_or(place.aliases);
    let lambda = if kind == "STAR" {
        obj.get("expr")
    } else if LAMBDA_FUNCTIONS.contains(&text("function_name").to_ascii_lowercase().as_str()) {
        // `list_filter(items, x -> …)` or `items.list_filter(x -> …)`.
        call_args(node).nth(usize::from(method_object(node).is_none()))
    } else {
        place.lambda.filter(|_| kind.is_empty())
    };
    for (key, child) in obj {
        if key == "cte_map" {
            continue;
        }
        // The `arguments` list and the wrapper around each argument sit between a call and its
        // arguments; both are nodes without a type.
        let in_unnest = (unnests && key == "arguments") || (place.in_unnest && kind.is_empty());
        let mut inner = SqlPlace { ctes, in_unnest, aliases, lambda, ..place };
        match (kind, key.as_str()) {
            ("RECURSIVE_CTE_NODE", "right") => inner.ctes = with_own,
            // `query` defines the table; everything else in the node may use it.
            ("CTE_NODE", other) if other != "query" => inner.ctes = with_own,
            ("LAMBDA", "expr") => inner.lambdas += 1,
            _ => {}
        }
        if inner.lambdas > MAX_LAMBDA_DEPTH {
            return Err(AgentLaneError::SqlRejected(format!(
                "More than {MAX_LAMBDA_DEPTH} lambdas inside each other are not allowed"
            )));
        }
        check_sql_node(child, inner, found)?;
    }
    Ok(())
}

/// Whether a node's `qualified_name` holds anything but `name` itself. A shape we do not know
/// counts as qualified.
fn has_qualifier(obj: &Map<String, Value>, name: &str) -> bool {
    let non_empty = |key: &str| {
        obj.get(key)
            .is_some_and(|v| !v.is_null() && v.as_str() != Some(""))
    };
    if ["schema", "catalog", "schema_name", "catalog_name"]
        .iter()
        .any(|key| non_empty(key))
    {
        return true;
    }
    // `path` is `[catalog, schema…, name]`, with empty parts where the query names none.
    match obj.get("qualified_name") {
        None | Some(Value::Null) => false,
        Some(q) => !q.get("path").and_then(Value::as_array).is_some_and(|path| {
            path.split_last().is_some_and(|(last, qualifiers)| {
                last.as_str() == Some(name) && qualifiers.iter().all(|p| p.as_str() == Some(""))
            })
        }),
    }
}

fn check_sql_function(
    call: &Map<String, Value>,
    place: SqlPlace<'_>,
    found: &mut SqlFindings,
) -> Result<(), AgentLaneError> {
    use nano_spool::query::sql_functions::{review_function, FunctionReview};
    let reject = |why: String| Err(AgentLaneError::SqlRejected(why));
    let name = call
        .get("function_name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let shown: String = name.chars().take(80).collect();
    if review_function(name) != FunctionReview::Allowed {
        return reject(format!(
            "Function `{shown}()` is not allowed in read-only Agent Lane SQL"
        ));
    }
    let lower = name.to_ascii_lowercase();
    let reads_arguments = JSON_PATH_FUNCTIONS.contains(&lower.as_str())
        || SIZED_FUNCTIONS.contains(&lower.as_str());
    if has_qualifier(call, name) {
        // `value.lower()` is `lower(value)`: the object is a column, or a schema we refuse.
        match simple_method_object(call, name) {
            Some(object) if !reads_arguments => check_sql_column_ref(&[Value::from(object)])?,
            Some(object) => {
                return reject(format!(
                    "Write the value inside the call: `{shown}({object}, …)`, not `{object}.{shown}(…)`"
                ))
            }
            None => {
                return reject(format!(
                    "Call `{shown}()` by its plain name: `{shown}(value)`, not `schema.{shown}(…)`"
                ))
            }
        }
    }
    if call.get("export_state").is_some_and(|v| v != &Value::Bool(false)) {
        return reject(format!("`{shown}() EXPORT_STATE` is not allowed in Agent Lane SQL"));
    }

    let arguments = call.get("arguments").and_then(Value::as_array);
    // `repeat(count := 5, string := 'ab')` has no fixed order.
    if reads_arguments && arguments.into_iter().flatten().any(|arg| !text_of(arg, "name").is_empty()) {
        return reject(format!(
            "Give the arguments of `{shown}()` in their usual order, without `name :=`"
        ));
    }
    let args: Vec<&Value> = arguments
        .into_iter()
        .flatten()
        .map(|arg| arg.get("expression").unwrap_or(arg))
        .collect();
    if JSON_PATH_FUNCTIONS.contains(&lower.as_str()) {
        for path in args.iter().skip(1) {
            check_json_path(path, place.aliases, &shown)?;
        }
    }
    let literal = |i: usize, kind: &str| {
        args.get(i)
            .and_then(|arg| arg.get("literal"))
            .filter(|lit| lit.get("kind").and_then(Value::as_str) == Some(kind))
            .and_then(|lit| lit.get("text"))
            .and_then(Value::as_str)
    };
    // A lambda runs once per item of a list.
    let runs = TYPICAL_LENGTH.powi(place.lambdas as i32);
    match lower.as_str() {
        // The second argument names another function.
        "list_aggr" | "list_aggregate" | "aggregate" | "array_aggr" | "array_aggregate" => {
            let inner = literal(1, "STRING");
            if inner.map(review_function) != Some(FunctionReview::Allowed) {
                return reject(format!(
                    "`{shown}()` needs the name of an allowed aggregate as text, for example `{shown}(items, 'sum')`"
                ));
            }
        }
        // DuckDB builds the text and lists of about 2,000 rows at a time outside its memory
        // limit, so their size must be known here.
        "repeat" | "lpad" | "rpad" => {
            // A negative count adds nothing.
            let times = args.get(1).and_then(|arg| series_bound(arg, Side::Upper));
            let size = if name.eq_ignore_ascii_case("repeat") {
                times.zip(literal(0, "STRING")).map(|(n, text)| n * text.len() as f64)
            } else {
                times
            };
            if !add_within(&mut found.text, size.map(|n| runs * n), MAX_ADDED_TEXT) {
                return reject(format!(
                    "`{shown}()` needs a fixed length, and `repeat()` a fixed text: for example `repeat('*', 20)` or `repeat('*', least(count(*), 50))`. All of them in a query can add at most {MAX_ADDED_TEXT} characters"
                ));
            }
        }
        "range" | "generate_series" => {
            let (start, end, step) = match args[..] {
                [end] => (None, end, None),
                [start, end] => (Some(start), end, None),
                [start, end, step] => (Some(start), end, Some(step)),
                _ => return reject(format!("`{shown}()` takes one to three arguments")),
            };
            // An end below the start builds nothing, unless the step can be negative.
            let grows = step.is_none_or(|step| literal_number(step).is_some_and(|n| n > 0.0));
            let end_side = if grows { Side::Upper } else { Side::Both };
            let numbers = || {
                let start = start.map_or(Some(0.0), |start| series_bound(start, Side::Both))?;
                Some(start + series_bound(end, end_side)?)
            };
            let values = match (start, step) {
                (Some(start), Some(step)) => match interval_seconds(step) {
                    Some(step) => time_series_len(start, end, step).or_else(|| {
                        // Only the data can tell: a step of a minute keeps ordinary ranges small.
                        let from_data = |bound: &Value| {
                            time_span(bound).is_some() || reads_rows(bound, place.aliases)
                        };
                        let step_fits = step.abs() >= 60.0;
                        (step_fits && from_data(start) && from_data(end)).then_some(0.0)
                    }),
                    None => numbers().zip(literal_number(step)).map(|(n, step)| n / step.abs()),
                },
                _ => numbers(),
            };
            // `unnest` hands out one constant list bit by bit. Anywhere else, or with bounds that
            // differ by row, about 2,000 rows can each hold their own list.
            let one_list = place.in_unnest && args.iter().all(|arg| is_constant(arg));
            let (total, limit) = if one_list {
                (&mut found.unnested, MAX_SERIES)
            } else {
                (&mut found.listed, MAX_LISTED_SERIES)
            };
            if !add_within(total, values.map(|n| runs * n), limit) {
                return reject(format!(
                    "`{shown}()` would build too many values, or the query does not say how many. With fixed bounds inside `unnest()` a query can build {MAX_SERIES}, elsewhere {MAX_LISTED_SERIES}. For numbers, use plain numbers, `len(items)` or `least(value, 1000)` as bounds. For times, any step above zero works between fixed times such as `TIMESTAMP '2026-01-31 08:00:00'` or from `now()::TIMESTAMP - INTERVAL '10 minutes'` to `now()::TIMESTAMP`; between times read from data the step must be a minute or more"
                ));
            }
        }
        "format" | "printf" => {
            let widths = literal(0, "STRING").and_then(|text| field_widths(text, lower == "printf"));
            if !add_within(&mut found.text, widths.map(|n| runs * n), MAX_ADDED_TEXT) {
                return reject(format!(
                    "`{shown}()` needs a fixed format text that uses each numbered placeholder once, for example `{{0}} {{1}}`, and has no width from another argument. Its field widths can add at most {MAX_ADDED_TEXT} characters"
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

/// The number a literal holds, with any casts around it.
fn literal_number(expr: &Value) -> Option<f64> {
    let kind = expr.pointer("/literal/kind").and_then(Value::as_str);
    match (text_of(expr, "type"), kind) {
        ("OPERATOR_CAST", _) => literal_number(expr.get("child")?),
        (_, Some("INTEGER" | "NUMERIC")) => expr.pointer("/literal/text")?.as_str()?.parse().ok(),
        _ => None,
    }
}

fn text_of<'a>(node: &'a Value, key: &str) -> &'a str {
    node.get(key).and_then(Value::as_str).unwrap_or_default()
}

/// The arguments of a function call node.
fn call_args(call: &Value) -> impl Iterator<Item = &Value> {
    let args = call.get("arguments").and_then(Value::as_array);
    args.into_iter().flatten().map(|arg| arg.get("expression").unwrap_or(arg))
}

/// The name of the function `expr` calls in the ordinary way, else an empty text. In
/// `x."+"(5)` the column is the first argument, so the listed ones are not in their usual places.
fn called_name(expr: &Value) -> String {
    match method_object(expr) {
        None => text_of(expr, "function_name").to_ascii_lowercase(),
        Some(_) => String::new(),
    }
}

/// What stands before the name in `object.name()`.
fn method_object(expr: &Value) -> Option<&str> {
    let path = expr.pointer("/qualified_name/path")?.as_array()?;
    let (_, before) = path.split_last()?;
    before.iter().filter_map(Value::as_str).find(|part| !part.is_empty())
}

/// The column in `column.name()`, or `None` when the name may belong to a schema.
fn simple_method_object<'a>(call: &'a Map<String, Value>, name: &str) -> Option<&'a str> {
    let path = call.get("qualified_name")?.get("path")?.as_array()?;
    match &path[..] {
        [object, last] if last.as_str() == Some(name) => object
            .as_str()
            .filter(|o| !o.is_empty() && !nano_spool::query::sql_functions::is_database_or_schema(o)),
        _ => None,
    }
}

/// Add to a running total and say whether it is still within `limit`. The one place where limits
/// are compared: an unknown, infinite or negative amount and "not a number" are never within.
fn add_within(total: &mut f64, amount: Option<f64>, limit: f64) -> bool {
    match amount {
        Some(amount) if amount.is_finite() && amount >= 0.0 => {
            *total += amount;
            *total <= limit
        }
        _ => false,
    }
}

/// Which way a number must be limited.
#[derive(Clone, Copy, PartialEq)]
enum Side {
    /// It may be far below zero.
    Upper,
    Both,
}

/// How far from zero the value of `expr` can be, or `None` when the query does not say.
fn series_bound(expr: &Value, side: Side) -> Option<f64> {
    if let Some(number) = literal_number(expr) {
        return Some(number.abs());
    }
    if text_of(expr, "type") == "OPERATOR_CAST" {
        return series_bound(expr.get("child")?, side);
    }
    let args: Vec<&Value> = call_args(expr).collect();
    match (called_name(expr).as_str(), &args[..]) {
        ("+", args) => args.iter().map(|arg| series_bound(arg, side)).sum(),
        ("-", [a, b]) => Some(series_bound(a, side)? + series_bound(b, Side::Both)?),
        ("-" | "abs", [only]) => series_bound(only, Side::Both),
        ("*", args) => args.iter().map(|arg| series_bound(arg, Side::Both)).product(),
        // One limited value limits the result from above only.
        ("least", args) if side == Side::Upper => {
            args.iter().filter_map(|arg| series_bound(arg, side)).reduce(f64::min)
        }
        ("least", args) => args
            .iter()
            .map(|arg| series_bound(arg, side))
            .try_fold(0.0, |most: f64, bound| Some(most.max(bound?))),
        ("ceil" | "floor" | "trunc", [first, ..]) => series_bound(first, side),
        ("len" | "length" | "array_length", _) => Some(TYPICAL_LENGTH),
        _ => None,
    }
}

/// The column names of a reference, or the object of a method call.
fn read_name(expr: &Value) -> Option<&str> {
    match expr.get("column_names").and_then(Value::as_array) {
        Some(parts) => parts.first().and_then(Value::as_str),
        None => method_object(expr),
    }
}

fn is_value_name(name: &str) -> bool {
    VALUE_NAMES.iter().any(|value| name.eq_ignore_ascii_case(value))
}

/// Whether `expr` has the same value in every row: it reads no column and no subquery.
fn is_constant(expr: &Value) -> bool {
    match expr {
        Value::Array(items) => items.iter().all(is_constant),
        Value::Object(obj) => match read_name(expr) {
            // `user` may be a column, so only the names of the clock count.
            Some(name) if !is_value_name(name) || name.eq_ignore_ascii_case("user") => false,
            _ => {
                !matches!(text_of(expr, "class"), "SUBQUERY" | "LAMBDA_REF")
                    && obj.values().all(is_constant)
            }
        },
        _ => true,
    }
}

/// Whether the value of `expr` certainly comes from rows, so DuckDB cannot know it while it plans
/// the query. A column that shares its name with an expression of the select list may be fixed.
fn reads_rows(expr: &Value, aliases: &BTreeSet<String>) -> bool {
    match expr {
        Value::Array(items) => items.iter().any(|item| reads_rows(item, aliases)),
        Value::Object(obj) => match read_name(expr) {
            Some(name) if !is_value_name(name) && !aliases.contains(&name.to_ascii_lowercase()) => true,
            _ => {
                text_of(expr, "class") == "SUBQUERY"
                    || obj.values().any(|child| reads_rows(child, aliases))
            }
        },
        _ => false,
    }
}

/// Refuse JSON paths that search every level (`$.**`, `$..name`): DuckDB recurses once per level
/// of the document, without a limit, and a deep document ends the process.
///
/// A path from the rows is safe, because DuckDB refuses every wildcard in it when the query runs.
/// A fixed path that is computed (`'$.*' || '*'`) is not: DuckDB computes it first.
fn check_json_path(
    path: &Value,
    aliases: &BTreeSet<String>,
    function: &str,
) -> Result<(), AgentLaneError> {
    let reject = |why: &str| Err(AgentLaneError::SqlRejected(format!("`{function}`: {why}")));
    if text_of(path, "type") == "OPERATOR_CAST" {
        return check_json_path(path.get("child").unwrap_or(&Value::Null), aliases, function);
    }
    if let Some(text) = path.pointer("/literal/text").and_then(Value::as_str) {
        if text.contains("**") || text.contains("..") {
            return reject(
                "a JSON path with `**` or `..` is not allowed. Name the levels, for example `$.process.name` or `$.items[*].name`",
            );
        }
        return Ok(());
    }
    if called_name(path) == "list_value" {
        return call_args(path).try_for_each(|item| check_json_path(item, aliases, function));
    }
    if reads_rows(path, aliases) {
        return Ok(());
    }
    reject("write the JSON path as one fixed text, for example `'$.process.name'`, or read it from a column that is not named in the same SELECT")
}

/// Seconds in the unit of an interval or of `date_trunc`, written in singular or plural.
fn unit_seconds(unit: &str) -> Option<f64> {
    let unit = unit.to_ascii_lowercase();
    Some(match unit.strip_suffix('s').unwrap_or(&unit) {
        "microsecond" => 1e-6,
        "millisecond" => 1e-3,
        "second" => 1.0,
        "minute" => 60.0,
        "hour" => 3_600.0,
        "day" => 86_400.0,
        "week" => 7.0 * 86_400.0,
        "month" => 30.0 * 86_400.0,
        "quarter" => 91.0 * 86_400.0,
        "year" => 365.0 * 86_400.0,
        _ => return None,
    })
}

/// The length in seconds of a fixed `INTERVAL`.
fn interval_seconds(expr: &Value) -> Option<f64> {
    read_interval(expr).filter(|seconds| seconds.is_finite())
}

fn read_interval(expr: &Value) -> Option<f64> {
    // `INTERVAL '1 hour 30 minutes'` is a cast of the text.
    if text_of(expr, "type") == "OPERATOR_CAST" {
        let text = expr.pointer("/child/literal/text")?.as_str()?;
        let words: Vec<&str> = text.split_whitespace().collect();
        if words.is_empty() || words.len() % 2 != 0 {
            return None;
        }
        return words
            .chunks(2)
            .map(|pair| Some(pair[0].parse::<f64>().ok()? * unit_seconds(pair[1])?))
            .sum();
    }
    // `INTERVAL 1 HOUR` is `to_hours(CAST(trunc(CAST(1 AS DOUBLE)) AS BIGINT))`.
    let unit = unit_seconds(called_name(expr).strip_prefix("to_")?)?;
    let mut amount = call_args(expr).next()?;
    loop {
        if let Some(text) = amount.pointer("/literal/text").and_then(Value::as_str) {
            return Some(text.trim().parse::<f64>().ok()? * unit);
        }
        amount = match text_of(amount, "type") {
            "OPERATOR_CAST" => amount.get("child")?,
            _ if called_name(amount) == "trunc" => call_args(amount).next()?,
            _ => return None,
        };
    }
}

/// The earliest and latest time an expression can stand for, in Unix seconds.
#[derive(Clone, Copy)]
struct TimeSpan {
    earliest: f64,
    latest: f64,
}

/// The time `expr` stands for, or `None` when only the data can tell.
fn time_span(expr: &Value) -> Option<TimeSpan> {
    let name = match expr.get("column_names").and_then(Value::as_array).map(Vec::as_slice) {
        Some([only]) if only.as_str()?.eq_ignore_ascii_case("current_timestamp") => {
            "current_timestamp".to_string()
        }
        Some(_) => return None,
        None => called_name(expr),
    };
    match name.as_str() {
        "now" | "current_timestamp" | "get_current_timestamp" | "transaction_timestamp" => {
            let now = Utc::now().timestamp() as f64;
            return Some(TimeSpan { earliest: now, latest: now });
        }
        "date_trunc" | "datetrunc" => {
            let mut args = call_args(expr);
            let unit = args.next()?.pointer("/literal/text")?.as_str()?;
            let mut span = time_span(args.next()?)?;
            span.earliest -= unit_seconds(unit)? * 1.1;
            return Some(span);
        }
        "+" | "-" => {
            let args: Vec<&Value> = call_args(expr).collect();
            let [time, interval] = args[..] else { return None };
            let mut span = time_span(time)?;
            let shift = interval_seconds(interval)?;
            let shift = if name == "-" { -shift } else { shift };
            span.earliest += shift;
            span.latest += shift;
            return Some(span);
        }
        _ => {}
    }
    if text_of(expr, "type") != "OPERATOR_CAST" {
        return None;
    }
    let to = expr.pointer("/type_expr/type_name").and_then(Value::as_str)?.to_ascii_lowercase();
    let is_date = to == "date";
    if !is_date && !to.starts_with("timestamp") && to != "datetime" {
        return None;
    }
    let child = expr.get("child")?;
    let mut span = match child.pointer("/literal/text").and_then(Value::as_str) {
        Some(text) => {
            let at = parse_time_text(text)?;
            TimeSpan { earliest: at, latest: at }
        }
        None => time_span(child)?,
    };
    if is_date {
        span.earliest -= 86_400.0;
    }
    Some(span)
}

fn parse_time_text(text: &str) -> Option<f64> {
    use chrono::{NaiveDate, NaiveDateTime};
    let text = text.trim();
    if let Ok(at) = DateTime::parse_from_rfc3339(text) {
        return Some(at.timestamp_micros() as f64 / 1e6);
    }
    let naive = ["%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M"]
        .iter()
        .find_map(|format| NaiveDateTime::parse_from_str(text, format).ok())
        .or_else(|| NaiveDate::parse_from_str(text, "%Y-%m-%d").ok()?.and_hms_opt(0, 0, 0))?;
    Some(naive.and_utc().timestamp_micros() as f64 / 1e6)
}

/// The most values a time series can have, or `None` when only the data can tell.
fn time_series_len(start: &Value, end: &Value, step_seconds: f64) -> Option<f64> {
    let (start, end) = (time_span(start)?, time_span(end)?);
    let seconds = (end.latest - start.earliest).abs().max((end.earliest - start.latest).abs());
    Some(seconds / step_seconds.abs())
}

/// The characters that the fields of a `format` or `printf` text can add. `None` when a width
/// comes from another argument (`{:{}}`, `%*d`) or a numbered argument is used twice, which copies
/// a value of any size.
fn field_widths(format: &str, printf: bool) -> Option<f64> {
    let bytes = format.as_bytes();
    let mut used = BTreeSet::new();
    let mut total = 0.0;
    let mut at = 0;
    while let Some(&b) = bytes.get(at) {
        at += 1;
        if b != if printf { b'%' } else { b'{' } {
            continue;
        }
        if bytes.get(at) == Some(&b) {
            at += 1;
            continue;
        }
        let rest = &format.get(at..)?;
        let (argument, spec) = if printf {
            // `%[number$][flags][width][.precision]type`
            let end = rest
                .find(|c: char| !(c.is_ascii_digit() || " +-#0.*$'".contains(c)))
                .unwrap_or(rest.len());
            at += end;
            rest[..end].split_once('$').unwrap_or(("", &rest[..end]))
        } else {
            // `{[number][:[fill]align flags width.precision type]}`
            let head = rest.find([':', '}']).unwrap_or(rest.len());
            at += head;
            let argument = &rest[..head];
            if !rest[head..].starts_with(':') {
                (argument, "")
            } else {
                let mut spec = &rest[head + 1..];
                let mut chars = spec.chars();
                if let (Some(fill), Some('<' | '>' | '^' | '=')) = (chars.next(), chars.next()) {
                    spec = &spec[fill.len_utf8()..];
                }
                let end = spec.find('}').unwrap_or(spec.len());
                at = format.len() - spec.len() + end;
                (argument, &spec[..end])
            }
        };
        if spec.contains(['*', '$', '{']) {
            return None;
        }
        if !argument.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if !argument.is_empty() && !used.insert(argument.trim_start_matches('0').to_string()) {
            return None;
        }
        for digits in spec.split(|c: char| !c.is_ascii_digit()).filter(|digits| !digits.is_empty()) {
            total += digits.parse::<f64>().ok()?;
        }
    }
    Some(total)
}

fn check_sql_type(ty: &Map<String, Value>) -> Result<(), AgentLaneError> {
    let name = ty.get("type_name").and_then(Value::as_str).unwrap_or_default();
    if has_qualifier(ty, name) || !nano_spool::query::sql_functions::is_allowed_type(name) {
        let shown: String = name.chars().take(80).collect();
        return Err(AgentLaneError::SqlRejected(format!(
            "Type `{shown}` is not allowed in read-only Agent Lane SQL"
        )));
    }
    Ok(())
}

fn check_sql_column_ref(parts: &[Value]) -> Result<(), AgentLaneError> {
    if parts.len() > MAX_COLUMN_REF_PARTS {
        return Err(AgentLaneError::SqlRejected(format!(
            "A column name with more than {MAX_COLUMN_REF_PARTS} parts is not allowed"
        )));
    }
    // DuckDB runs these as functions when no column has the name. `user` is one of them too, but
    // people have columns and aliases of that name. Where it is the function, it is only the
    // fixed text `duckdb`, the name of the one user every DuckDB has.
    if let [only] = parts {
        let name = only.as_str().unwrap_or_default();
        if ["current_catalog", "current_schema", "current_role", "current_user", "session_user"].iter().any(|f| name.eq_ignore_ascii_case(f)) {
            return Err(AgentLaneError::SqlRejected(format!(
                "Function `{name}` is not allowed in read-only Agent Lane SQL"
            )));
        }
    }
    Ok(())
}

fn check_base_table(
    table: &Map<String, Value>,
    scope: &CteScope,
    views: &mut BTreeSet<String>,
) -> Result<(), AgentLaneError> {
    let text = |key: &str| table.get(key).and_then(Value::as_str).unwrap_or_default();
    let name = text("table_name");
    let lower = name.to_ascii_lowercase();
    let qualified = has_qualifier(table, name);
    if qualified {
        return Err(AgentLaneError::SqlRejected(format!(
            "Cross-schema table reference to `{name}` is forbidden; query OCSF views directly (e.g. `ocsf_events`, `ocsf_process_activity`)"
        )));
    }
    if table.get("at_clause").is_some_and(|at| !at.is_null()) {
        return Err(AgentLaneError::SqlRejected(format!(
            "`{name} AT (...)` is not allowed; set the time range of the request or filter on event_time_ms"
        )));
    }
    if scope.contains(&lower) {
        return Ok(());
    }
    if is_allowed_view_name(&lower) {
        views.insert(lower);
        return Ok(());
    }
    if name.contains(['/', '\\', '.', ':', '*']) {
        return Err(AgentLaneError::SqlRejected(
            "Direct file or URL path scans in FROM/JOIN are forbidden".to_string(),
        ));
    }
    Err(AgentLaneError::SqlRejected(format!(
        "Unknown or disallowed table `{name}`; query materialized OCSF 1.10.0 views (`ocsf_events`, `ocsf_process_activity`, `ocsf_network_activity`, `ocsf_http_activity`, `ocsf_dns_activity`, `ocsf_authentication`, `ocsf_api_activity`, `ocsf_detection_finding`)"
    )))
}

/// A query that passed every check, with the views it reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedAgentLaneSql {
    /// The query without a trailing semicolon.
    sql: String,
    /// The OCSF and entity-directory views it reads.
    views: BTreeSet<String>,
}

impl ValidatedAgentLaneSql {
    /// Check `sql`, or return the result of an earlier check of the same text.
    ///
    /// A request asks several questions about one query (allowed? which views? which classes?) in
    /// different layers. The answer depends on the text alone, so it is kept for a few queries
    /// and one request parses its SQL once.
    ///
    /// Blocks while other queries are being checked. Async code calls [`Self::check`].
    pub fn parse(sql: &str) -> Result<Arc<Self>, AgentLaneError> {
        if let Some(known) = Self::known(sql) {
            return Ok(known);
        }
        let clean = clean_agentlane_sql(sql)?;
        let views = check_sql_relations(&clean)?;
        Ok(Self::remember(sql, Self { sql: clean, views }))
    }

    fn remember(sql: &str, checked: Self) -> Arc<Self> {
        const KEEP: usize = 32;
        let checked = Arc::new(checked);
        if sql.len() <= MAX_SQL_LENGTH_BYTES {
            let mut recent = Self::recent();
            if !recent.iter().any(|(text, _)| text == sql) {
                recent.truncate(KEEP - 1);
                recent.push_front((sql.to_string(), Arc::clone(&checked)));
            }
        }
        checked
    }

    /// [`Self::parse`] without blocking the async worker. Dropping it leaves the queue.
    ///
    /// Call it only after the caller's rate limit and concurrency limit, as
    /// [`AgentLaneExecutor::execute_sql_with_quota_and_enrichment_access`] does.
    async fn check(sql: &str) -> Result<Arc<Self>, AgentLaneError> {
        if let Some(known) = Self::known(sql) {
            return Ok(known);
        }
        let clean = clean_agentlane_sql(sql)?;
        let views = nano_spool::query::sql_ast::process_parser()
            .select_tree(&clean, check_sql_tree)
            .await
            .map_err(sql_tree_error)??;
        Ok(Self::remember(sql, Self { sql: clean, views }))
    }

    /// Results of recent checks, newest first.
    fn recent() -> std::sync::MutexGuard<'static, VecDeque<(String, Arc<Self>)>> {
        static RECENT: Mutex<VecDeque<(String, Arc<ValidatedAgentLaneSql>)>> =
            Mutex::new(VecDeque::new());
        RECENT.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn known(sql: &str) -> Option<Arc<Self>> {
        if sql.len() > MAX_SQL_LENGTH_BYTES {
            return None;
        }
        Self::recent()
            .iter()
            .find(|(text, _)| text == sql)
            .map(|(_, known)| Arc::clone(known))
    }

    /// Whether it reads the view that needs `detections:view`.
    pub fn reads_detection_findings(&self) -> bool {
        self.views.contains("ocsf_detection_finding")
    }

    /// Whether it reads the lease view, and whether it reads the sensor view. Both need
    /// `enrichments:view`.
    pub fn reads_entity_directory(&self) -> (bool, bool) {
        (
            self.views.contains(ENTITY_DIRECTORY_LEASES_VIEW),
            self.views.contains(ENTITY_DIRECTORY_SENSORS_VIEW),
        )
    }

    /// The OCSF classes it needs (P1-11), so other segments are never opened: `None` for all of
    /// them (`ocsf_events`), an empty set for a query such as `SELECT 1`.
    fn class_uids(&self) -> Option<BTreeSet<u32>> {
        if self.views.contains("ocsf_events") {
            return None;
        }
        Some(
            OCSF_VIEWS
                .iter()
                .filter(|v| self.views.contains(v.name))
                .filter_map(|v| v.class_uid)
                .collect(),
        )
    }
}

/// Strictly validate an Agent Lane DuckDB SQL query as a single read-only `SELECT` (or `WITH ... SELECT`)
/// over materialized OCSF `1.10.0` views. Returns a clean SQL string with any single trailing semicolon
/// stripped.
pub fn validate_agentlane_sql(sql: &str) -> Result<String, AgentLaneError> {
    ValidatedAgentLaneSql::parse(sql).map(|checked| checked.sql.clone())
}

/// Everything that can be checked without DuckDB's parser. Returns the query without its semicolon.
fn clean_agentlane_sql(sql: &str) -> Result<String, AgentLaneError> {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return Err(AgentLaneError::SqlRejected(
            "SQL query must not be empty".to_string(),
        ));
    }
    if trimmed.len() > MAX_SQL_LENGTH_BYTES {
        return Err(AgentLaneError::SqlRejected(format!(
            "SQL query has {} bytes; it exceeds maximum length of {MAX_SQL_LENGTH_BYTES} bytes. Use fewer values in IN lists, or split it into several queries",
            trimmed.len()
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

    Ok(if had_trailing_semi {
        trimmed.trim_end_matches(';').trim().to_string()
    } else {
        trimmed.to_string()
    })
}

/// The scope raw SQL runs under. SQL can take a rule name apart, so relabeling
/// the answer would not hide the rules a tenant user may not see: that user's
/// SQL reads no findings at all (NAN-6308).
pub fn sql_scope(scope: ScopeSet) -> ScopeSet {
    let one_tenant = nanosiem_core::auth::RuleReadScope::for_caller(scope.watch_tenant()).is_limited();
    let denied = scope.signals_denied() || one_tenant;
    scope.with_signals_denied(denied)
}

/// Why `scope` may not name `ocsf_detection_finding` in SQL. One text for every route.
pub fn findings_sql_refusal(scope: &ScopeSet) -> &'static str {
    if nanosiem_core::auth::RuleReadScope::for_caller(scope.watch_tenant()).is_limited() {
        "SQL on ocsf_detection_finding is not available to users of one tenant. \
         Search dataset=signals instead"
    } else {
        "Permission 'detections:view' is required to query ocsf_detection_finding"
    }
}

/// Returns `true` when `sql` explicitly references the `ocsf_detection_finding` view (`class_uid = 2004`).
/// Used by `/api/agentlane/sql` to enforce `detections:view` fail-closed (P0-9).
pub fn sql_references_detection_finding(sql: &str) -> Result<bool, AgentLaneError> {
    Ok(ValidatedAgentLaneSql::parse(sql)?.reads_detection_findings())
}

/// Returns `true` when `sql` references `entity_directory_leases` or `entity_directory_sensors`.
/// Used to enforce `enrichments:view` fail-closed before touching `EntityDirectorySnapshot`.
pub fn sql_references_entity_directory(sql: &str) -> Result<bool, AgentLaneError> {
    let (leases, sensors) = ValidatedAgentLaneSql::parse(sql)?.reads_entity_directory();
    Ok(leases || sensors)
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

/// Aborts a task when the request waiting for it ends, for whatever reason.
struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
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
            deep_scan: None,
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

    /// Check the SQL of a caller that is within its rate limit, and that the caller may read the
    /// views it names. Every way to run SQL goes through here.
    ///
    /// One caller has one query at the checker at a time, so the others wait for at most one of
    /// its queries, however many it sends.
    async fn check_sql(
        &self,
        principal_id: &str,
        sql: &str,
        scope: &ScopeSet,
        allow_entity_directory: bool,
    ) -> Result<Arc<ValidatedAgentLaneSql>, AgentLaneError> {
        let checked = match ValidatedAgentLaneSql::known(sql) {
            Some(known) => Ok(known),
            None => {
                let turns = self.principal_semaphore(&format!("sql-check:{principal_id}"), 1);
                match tokio::time::timeout(Duration::from_secs(2), turns.acquire_owned()).await {
                    Ok(_turn) => ValidatedAgentLaneSql::check(sql).await,
                    Err(_) => Err(AgentLaneError::SqlCheckerBusy),
                }
            }
        };
        let allowed = checked.and_then(|checked| {
            let missing = if scope.signals_denied() && checked.reads_detection_findings() {
                findings_sql_refusal(scope)
            } else if !allow_entity_directory && checked.reads_entity_directory() != (false, false) {
                "Permission 'enrichments:view' is required to query entity_directory_leases or entity_directory_sensors"
            } else {
                return Ok(checked);
            };
            Err(AgentLaneError::PermissionDenied(missing.to_string()))
        });
        if let Err(e) = &allowed {
            let counter = match e {
                AgentLaneError::SqlCheckerBusy => &self.rejected_busy,
                _ => &self.rejected_sql,
            };
            counter.fetch_add(1, Ordering::Relaxed);
        }
        allowed
    }

    /// Run any other query of an agent credential under the limits of
    /// [`Self::execute_npl_search_response`]: rate limit, concurrency and timeout per principal.
    /// The caller caps the rows it asks for with [`Self::quota`].
    ///
    /// `query` gets the token that tells its work to stop. The slot and `also_held` are free again
    /// only when that work has ended (see [`run_to_its_end`]).
    pub(crate) async fn run_within_limits<T, P, Fut>(
        &self,
        principal_id: &str,
        also_held: P,
        query: impl FnOnce(Arc<AgentLaneCancelToken>) -> Fut,
    ) -> Result<T, crate::error::SearchError>
    where
        T: Send + 'static,
        P: Send + 'static,
        Fut: std::future::Future<Output = Result<T, crate::error::SearchError>> + Send + 'static,
    {
        let permit = self
            .acquire_budget(principal_id, &self.quota)
            .map_err(|e| crate::handlers::search::agentlane_search_error(e, false))?;
        let cancel = Arc::new(AgentLaneCancelToken::new());
        let work = query(Arc::clone(&cancel));
        self.run_to_its_end((permit, also_held), cancel, work).await
    }

    /// Run `work` in its own task, which holds `permits` until the work has ended.
    ///
    /// Blocking work cannot be stopped from outside. When the caller goes away or the quota's
    /// time is up, `cancel` tells it to stop, and the permits stay taken until it did. So a caller
    /// that reconnects cannot pile up work.
    pub(crate) async fn run_to_its_end<T, P>(
        &self,
        permits: P,
        cancel: Arc<AgentLaneCancelToken>,
        work: impl std::future::Future<Output = Result<T, crate::error::SearchError>> + Send + 'static,
    ) -> Result<T, crate::error::SearchError>
    where
        T: Send + 'static,
        P: Send + 'static,
    {
        let limit_error = |e| crate::handlers::search::agentlane_search_error(e, false);
        let timeout_secs = self.quota.timeout_secs.max(1);
        let mut stop_when_dropped = crate::nano_ocsf::CancelTokenDropGuard::new(Some(cancel));
        // The memory budget of the request's view covers the work too.
        let view_memory = nanosiem_core::search::view_memory::current();
        let mut handle = tokio::spawn(inherit_agentlane_task_locals(async move {
            let _permits = permits;
            match view_memory {
                Some(ledger) => nanosiem_core::search::view_memory::scope(ledger, work).await,
                None => work.await,
            }
        }));
        match tokio::time::timeout(Duration::from_secs(timeout_secs), &mut handle).await {
            Ok(done) => {
                stop_when_dropped.disarm();
                done.unwrap_or_else(|join_err| {
                    Err(limit_error(AgentLaneError::Internal(format!(
                        "Agent Lane worker failed: {join_err}"
                    ))))
                })
            }
            Err(_) => {
                drop(stop_when_dropped);
                self.timed_out.fetch_add(1, Ordering::Relaxed);
                Err(limit_error(AgentLaneError::QueryTimeout { timeout_secs }))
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
    /// for `entity_directory_leases` and `entity_directory_sensors`. `detections:view` comes from
    /// `scope`. A missing permission is [`AgentLaneError::PermissionDenied`] for every caller.
    pub async fn execute_sql_with_quota_and_enrichment_access(
        &self,
        backend: &Arc<NanoOcsfBackend>,
        principal_id: &str,
        req: &AgentLaneSqlRequest,
        scope: &ScopeSet,
        quota_override: Option<&AgentLaneQuota>,
        allow_entity_directory: bool,
    ) -> Result<AgentLaneSqlResponse, AgentLaneError> {
        // Every SQL route and internal caller ends here, so none can forget it.
        let scope = &sql_scope(scope.clone());
        if let Some(ref tr) = req.time_range {
            tr.validate()
                .map_err(|e| AgentLaneError::BadRequest(e.to_string()))?;
        }

        let eff_quota = quota_override
            .unwrap_or(&self.quota)
            .clone()
            .clamped_to_container_sizing();
        let permit = self.acquire_budget(principal_id, &eff_quota)?;
        let started = Instant::now();
        let validated = self
            .check_sql(principal_id, &req.sql, scope, allow_entity_directory)
            .await?;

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
                super::lanes::QueryLane::from_search_lane(backend.default_search_lane()),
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
        // NAN-6531: Acquire the DuckDB gate matching the actually admitted query lane
        // (`heavy_duckdb_concurrency_gate()` when clamped to `QueryLane::Background` under
        // `QueryClass::Agent`, `global_duckdb_concurrency_gate()` for Interactive dashboards).
        let duck_gate = lane_permit.lane().default_search_lane().duckdb_gate();
        let duck_permit = match duck_gate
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
        let runtime = tokio::runtime::Handle::current();
        let mut handle = tokio::task::spawn_blocking(move || {
            let _permit_guard = worker_permit_release;
            let _lane_permit = lane_permit;
            let materialized = materialize_agentlane_records_sync(
                &backend_clone,
                &validated,
                time_range.as_ref(),
                &scope_clone,
                &quota,
                &worker_cancel,
                allow_entity_directory,
                TenantErasures::from_cache(runtime),
            )?;
            execute_materialized_duckdb_sql_sync(
                &backend_clone,
                &validated.sql,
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
    /// Erasure rules of every tenant whose rows are in the tables.
    erasures: Vec<nanosiem_core::search::external_executor::GdprRedactor>,
}

/// Erasure rules of one tenant, and the salt to compare hash-only rules with.
type ErasureRules = (
    Vec<nanosiem_core::search::external_executor::GdprTombstone>,
    Option<String>,
);

/// GDPR erasures by the tenant a row is STORED under.
///
/// The segment decides the tenant. A tenant name inside the event was written by its sender and
/// must not choose which rules apply. Rules are loaded when the first row of a tenant shows up,
/// so a caller without a tenant gets each tenant's own erasures.
struct TenantErasures {
    /// `None` when the tenant's rules cannot be read right now.
    load: Box<dyn Fn(&str) -> Option<ErasureRules> + Send>,
    by_tenant: HashMap<String, Option<nanosiem_core::search::external_executor::GdprRedactor>>,
}

impl TenantErasures {
    fn new(load: impl Fn(&str) -> Option<ErasureRules> + Send + 'static) -> Self {
        Self {
            load: Box::new(load),
            by_tenant: HashMap::new(),
        }
    }

    /// Rules from the process-wide cache. Call on a blocking thread of `runtime`.
    fn from_cache(runtime: tokio::runtime::Handle) -> Self {
        use nanosiem_core::search::external_executor::global_gdpr_redaction_cache;
        Self::new(move |tenant| {
            runtime.block_on(global_gdpr_redaction_cache().try_tombstones_for_tenant(tenant))
        })
    }

    /// The rules of the tenant a row is stored under, or `None` when they are unknown and its
    /// rows must stay out of the query.
    fn rules(&mut self, stored_tenant: &str) -> Option<&nanosiem_core::search::external_executor::GdprRedactor> {
        let tenant =
            nanosiem_core::search::external_executor::normalize_gdpr_tenant_id(stored_tenant);
        let load = &self.load;
        self.by_tenant
            .entry(tenant)
            .or_insert_with_key(|tenant| {
                load(tenant).map(|(tombstones, salt)| nanosiem_core::search::external_executor::GdprRedactor::new(&tombstones, salt.as_deref()))
            })
            .as_ref()
    }

    /// Remove erased subjects from an event before it becomes a SQL row. `false`: leave the event
    /// out.
    fn clean(&mut self, stored_tenant: &str, payload: &mut Value) -> bool {
        let Some(redactor) = self.rules(stored_tenant) else {
            return false;
        };
        if !redactor.is_empty() {
            nanosiem_core::search::external_executor::redact_json(payload, redactor);
        }
        true
    }

    fn some_unavailable(&self) -> bool {
        self.by_tenant.values().any(Option::is_none)
    }

    /// The rules of every tenant met so far that has any.
    fn into_applied(self) -> Vec<nanosiem_core::search::external_executor::GdprRedactor> {
        self.by_tenant
            .into_values()
            .flatten()
            .filter(|redactor| !redactor.is_empty())
            .collect()
    }
}

/// Whether the column name `text` has to be hidden: the wide question, a column is no record.
fn hides_column_name(text: &str, applied: &[nanosiem_core::search::external_executor::GdprRedactor]) -> bool {
    applied.iter().any(|redactor| {
        nanosiem_core::search::external_executor::redact_object_key(text, redactor).is_some()
    })
}

/// Tenant, its rules, and the salt: what tests pass in place of the process-wide cache.
#[cfg(test)]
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
    let rules = gdpr_ctx.cloned();
    let erasures = TenantErasures::new(move |tenant| {
        Some(match &rules {
            Some((of, tombstones, salt)) if of == tenant => (tombstones.clone(), salt.clone()),
            _ => (Vec::new(), None),
        })
    });
    execute_sandboxed_duckdb_sql_sync_with_erasures(
        backend,
        validated_sql,
        time_range,
        scope,
        quota,
        effective_limit,
        cancel,
        allow_entity_directory,
        erasures,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn execute_sandboxed_duckdb_sql_sync_with_erasures(
    backend: &NanoOcsfBackend,
    validated_sql: &str,
    time_range: Option<&TimeRangeInput>,
    scope: &ScopeSet,
    quota: &AgentLaneQuota,
    effective_limit: usize,
    cancel: &AgentLaneCancelToken,
    allow_entity_directory: bool,
    erasures: TenantErasures,
) -> Result<SqlExecOutput, AgentLaneError> {
    let validated = ValidatedAgentLaneSql::parse(validated_sql)?;
    let (needs_ed_leases, needs_ed_sensors) = validated.reads_entity_directory();
    if !allow_entity_directory && (needs_ed_leases || needs_ed_sensors) {
        return Err(AgentLaneError::PermissionDenied(
            "Permission 'enrichments:view' is required to query entity_directory_leases or entity_directory_sensors"
                .to_string(),
        ));
    }
    let timeout_secs = quota.timeout_secs.max(1);
    let quota = quota.clone().clamped_to_container_sizing();
    // Acquire the lane-scoped DuckDB gate BEFORE Phase-1 record materialization
    // (Carbon #480 #1, NAN-6531: Background / QueryClass::Agent SQL never steals Interactive permits).
    let active_lane = super::lanes::current_active_search_lane().unwrap_or_else(|| {
        if nanosiem_core::search::admission::current_query_class()
            == nanosiem_core::search::admission::QueryClass::Agent
        {
            super::duckdb_pushdown::SearchLane::Background
        } else {
            backend.default_search_lane()
        }
    });
    let duck_permit = active_lane
        .duckdb_gate()
        .acquire_timeout_for(
            backend.tenant_filter(),
            Duration::from_secs(timeout_secs),
            Some(cancel.cancel_flag()),
        )
        .map_err(|_| AgentLaneError::QueryTimeout { timeout_secs })?;
    let materialized = materialize_agentlane_records_sync(
        backend,
        &validated,
        time_range,
        scope,
        &quota,
        cancel,
        allow_entity_directory,
        erasures,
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

/// Move the fields of `unproven` that `payload` holds to `extra`, and stop looking for more once
/// `extra` is full.
fn prove_columns(unproven: &mut Vec<&str>, extra: &mut BTreeSet<String>, payload: &Value) {
    if extra.len() >= MAX_EXTRA_DYNAMIC_COLUMNS {
        unproven.clear();
    }
    unproven.retain(|col| {
        if extra.len() >= MAX_EXTRA_DYNAMIC_COLUMNS {
            return false;
        }
        let seen = lookup_nested_json(payload, col).is_some_and(|v| !v.is_null());
        if seen {
            extra.insert((*col).to_string());
        }
        !seen
    });
}

#[allow(clippy::too_many_arguments)]
fn materialize_agentlane_records_sync(
    backend: &NanoOcsfBackend,
    validated: &ValidatedAgentLaneSql,
    time_range: Option<&TimeRangeInput>,
    scope: &ScopeSet,
    quota: &AgentLaneQuota,
    cancel: &AgentLaneCancelToken,
    allow_entity_directory: bool,
    // Erased subjects are removed from the rows BEFORE SQL runs. Redacting only the result
    // cannot work: `md5(col)`, `substr(col, 1, 3)` or `count(DISTINCT col)` still tell.
    mut erasures: TenantErasures,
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
    let referenced_classes = validated.class_uids();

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
        if erasures.rules(&seg.meta().tenant_id).is_none() {
            continue;
        }
        segments_scanned += 1;
        // A segment's field list covers all its sources. If the caller may not read every row, a
        // field name counts only once it shows up in a row they can read: otherwise `SELECT *`
        // would list the fields of a source they are not allowed to know about.
        let mut unproven_cols: Vec<&str> = seg
            .scalar_columns()
            .iter()
            .map(String::as_str)
            .filter(|col| {
                !canonical_names.contains(col)
                    && !is_internal_segment_col(col)
                    && !extra_cols.contains(*col)
            })
            .collect();
        let whole_segment_readable = seg.meta().source_type_ids.iter().all(|&id| rbac.allows(id))
            && !(scope.is_restricted()
                && (seg.meta().class_uid == 2004 || seg.meta().source_type_ids.is_empty()));
        if whole_segment_readable {
            for col in unproven_cols.drain(..) {
                if extra_cols.len() < MAX_EXTRA_DYNAMIC_COLUMNS {
                    extra_cols.insert(col.to_string());
                }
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
            for (rec_idx, mut rec) in stripe_records.into_iter().enumerate() {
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
                prove_columns(&mut unproven_cols, &mut extra_cols, &rec.payload);
                if erasures.clean(&seg.meta().tenant_id, &mut rec.payload) {
                    records.push(rec);
                }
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
                        let mut payload: Value = serde_json::from_str(&crow.ocsf_json)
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
                        if !erasures.clean(&crow.tenant_id, &mut payload) {
                            return Ok(true);
                        }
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
    let (needs_ed_leases, needs_ed_sensors) = validated.reads_entity_directory();
    if allow_entity_directory && (needs_ed_leases || needs_ed_sensors) {
        let snap = backend.ensure_single_vm_entity_directory_if_cold(Arc::clone(&snap));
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
            // Unknown rules match everything, so the views stay empty. The whole row goes, so only
            // a certain match counts.
            let redactor = erasures.rules(eff_tenant);
            let hits_tombstone = |v: &str| redactor.is_none_or(|redactor| redactor.names_subject(v));
            // The rows that stay are masked before SQL can read them.
            let mask = |v: &mut String| {
                if let Some(redactor) = redactor {
                    redactor.mask_in_place(v);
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
                exported.retain(|l| {
                    !(hits_tombstone(&l.ip)
                        || hits_tombstone(&l.hostname)
                        || hits_tombstone(&l.user))
                });
                if exported.len() > remaining_scan_rows {
                    exported.truncate(remaining_scan_rows);
                    scan_capped = true;
                }
                remaining_scan_rows = remaining_scan_rows.saturating_sub(exported.len());
                for lease in &mut exported {
                    mask(&mut lease.ip);
                    mask(&mut lease.hostname);
                    mask(&mut lease.user);
                }
                entity_dir_leases = exported;
            }
            if needs_ed_sensors {
                let mut sensors = ed.export_sensor_bindings(eff_tenant, Some(&rbac));
                sensors.retain(|s| scope_allows_src(&s.source));
                // Fable R2-6: Drop the ENTIRE sensor row whenever any identity field matches a
                // GDPR Art. 17 tombstone so sensor-to-host bindings of an erased subject are
                // completely omitted from SQL views.
                sensors.retain(|s| {
                    !(hits_tombstone(&s.sensor_id)
                        || hits_tombstone(&s.hostname)
                        || s.fqdn.as_deref().is_some_and(&hits_tombstone))
                });
                if sensors.len() > remaining_scan_rows {
                    sensors.truncate(remaining_scan_rows);
                    scan_capped = true;
                }
                for sensor in &mut sensors {
                    mask(&mut sensor.sensor_id);
                    mask(&mut sensor.hostname);
                    sensor.fqdn.iter_mut().for_each(mask);
                }
                entity_dir_sensors = sensors;
            }
        }
    }

    if erasures.some_unavailable() {
        warnings.push(QueryWarningOutput {
            severity: "warning".to_string(),
            code: "PARTIAL_RESULTS_DEGRADED".to_string(),
            message: "Some rows were left out because the list of erased people (GDPR) for them could not be read"
                .to_string(),
            suggestion: Some("Check that PostgreSQL is reachable, then run the query again".to_string()),
            impact: Some("Results are incomplete".to_string()),
        });
    }
    let erasures = erasures.into_applied();
    // A field name can be the erased value itself (`unmapped.jane@example.com`).
    let extra_col_list: Vec<String> = extra_cols
        .into_iter()
        .filter(|col| !hides_column_name(col, &erasures))
        .collect();
    Ok(MaterializedAgentLaneRecords {
        erasures,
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
        erasures,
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
    let (columns, mut rows) = record_batches_to_rows_limited(&batches, effective_limit);
    // SQL can join the pieces of an erased value again (`first || '.' || last`). A result row no
    // longer says which tenant it came from, so the rules of all of them apply.
    for redactor in &erasures {
        for value in rows.iter_mut().flat_map(BTreeMap::values_mut) {
            nanosiem_core::search::external_executor::redact_json(value, redactor);
        }
    }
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
    let snap = backend.refresh_metadata_snapshot();
    let rbac = backend.scope_set_to_rbac_for_snapshot(scope, &snap);
    let mut inventory = LiveInventory::default();
    inventory.add_snapshot(&snap, &rbac, scope);

    // Lightweight Multi-VM hot catalog metadata (0 remote `.seg` reads) plus at most one newest
    // fully readable remote segment per class to sample its field names.
    let local_ids: BTreeSet<&str> = snap
        .segments
        .iter()
        .map(|s| s.meta().segment_id.as_str())
        .collect();
    let remote_catalog = backend.multi_vm_hot_catalog();
    let mut newest_sample_by_class: BTreeMap<u32, &nano_spool::storage::CatalogSegmentRecord> =
        BTreeMap::new();
    for rec in &remote_catalog {
        if local_ids.contains(rec.segment_id.as_str()) || !rec.allows_rbac(&rbac) {
            continue;
        }
        if rec.class_uid == 2004 && (scope.signals_denied() || scope.is_restricted()) {
            // Fail closed without fetching remote 2004 segment stripes on schema discovery.
            continue;
        }
        let Some(visible) = visible_segment(
            SegmentHeader {
                row_count: rec.row_count,
                source_type_ids: &rec.source_type_ids,
                source_type_counts: &rec.source_type_counts,
                shared_with_other_tenants: rbac.tenant_id.is_some() && rec.tenant_ids.len() > 1,
            },
            rbac.is_source_restricted(),
            |id| rbac.allows(id),
        ) else {
            continue;
        };
        inventory.add_segment(
            rec.class_uid,
            rec.ocsf_version.as_str(),
            &visible,
            &rec.source_type_names,
            (rec.min_event_time_ms, rec.max_event_time_ms),
        );
        if visible.complete {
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
    for (_, rec) in newest_sample_by_class.into_iter().take(16) {
        if inventory.dynamic_cols.len() >= LiveInventory::MAX_DYNAMIC_COLS {
            break;
        }
        if let Some(reader) = backend.open_remote_catalog_segment(rec) {
            inventory.add_columns(reader.scalar_columns());
        }
    }

    inventory.into_schema(&snap, &rbac, scope, quota, now, allow_entity_directory)
}

/// What one caller may know about the stored events: the only source of the counts, times and
/// field names in the live schema.
#[derive(Default)]
struct LiveInventory {
    sources: BTreeMap<String, (VisibleCoverage, BTreeSet<u32>)>,
    classes: BTreeMap<u32, (VisibleCoverage, BTreeSet<String>)>,
    total: VisibleCoverage,
    dynamic_cols: BTreeSet<String>,
}

impl LiveInventory {
    const MAX_DYNAMIC_COLS: usize = 256;

    fn add_columns(&mut self, cols: &[String]) {
        for col in cols {
            if self.dynamic_cols.len() >= Self::MAX_DYNAMIC_COLS {
                break;
            }
            if !is_internal_segment_col(col) {
                self.dynamic_cols.insert(col.clone());
            }
        }
    }

    fn add_segment(
        &mut self,
        class_uid: u32,
        ocsf_version: &str,
        visible: &VisibleSegment,
        names: &BTreeMap<u16, String>,
        time_range: (i64, i64),
    ) {
        let range = visible.complete.then_some(time_range);
        for &(id, rows) in &visible.sources {
            let name = names
                .get(&id)
                .cloned()
                .unwrap_or_else(|| format!("source_type_{id}"));
            let (coverage, classes) = self.sources.entry(name).or_default();
            coverage.add(rows, range, 1);
            classes.insert(class_uid);
        }
        self.total.add(visible.rows, range, 1);
        let (coverage, versions) = self.classes.entry(class_uid).or_default();
        coverage.add(visible.rows, range, 1);
        versions.insert(ocsf_version.to_string());
    }

    fn add_snapshot(&mut self, snap: &LiveStoreSnapshot, rbac: &RbacScope, scope: &ScopeSet) {
        for seg in &snap.segments {
            let meta = seg.meta();
            if scope.signals_denied() && meta.class_uid == 2004 {
                continue;
            }
            if !rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids) {
                continue;
            }
            let time_range = (meta.min_event_time_ms, meta.max_event_time_ms);
            // P0-9: for restricted callers, count ONLY origin-visible `class_uid = 2004` findings
            // via columnar provenance classification (0 `OcsfRecord` allocations).
            if meta.class_uid == 2004 && scope.is_restricted() {
                let rows = seg
                    .open()
                    .ok()
                    .and_then(|reader| {
                        super::adapter::count_visible_2004_rows_reader(
                            &reader, rbac, scope, true, None,
                        )
                        .ok()
                        .flatten()
                    })
                    .unwrap_or(0);
                if rows == 0 {
                    continue;
                }
                let visible = VisibleSegment {
                    sources: vec![(0, Some(rows))],
                    rows: Some(rows),
                    complete: rows == meta.row_count,
                };
                let name = BTreeMap::from([(0u16, "detection_finding".to_string())]);
                self.add_segment(
                    2004,
                    meta.ocsf_version.as_str(),
                    &visible,
                    &name,
                    time_range,
                );
                if visible.complete {
                    self.add_columns(&seg.schema().scalar_columns);
                }
                continue;
            }
            let Some(visible) = visible_segment(
                SegmentHeader {
                    row_count: meta.row_count,
                    source_type_ids: &meta.source_type_ids,
                    source_type_counts: &meta.source_type_counts,
                    shared_with_other_tenants: false,
                },
                rbac.is_source_restricted(),
                |id| rbac.allows(id),
            ) else {
                continue;
            };
            self.add_segment(
                meta.class_uid,
                meta.ocsf_version.as_str(),
                &visible,
                &meta.source_type_names,
                time_range,
            );
            if visible.complete {
                self.add_columns(&seg.schema().scalar_columns);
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
            let Some(visible) = visible_segment(
                SegmentHeader {
                    row_count: cref.row_count,
                    source_type_ids: &cref.source_type_ids,
                    source_type_counts: &cref.source_type_counts,
                    shared_with_other_tenants: rbac.tenant_id.is_some() && cref.tenant_ids.len() > 1,
                },
                rbac.is_source_restricted(),
                |id| rbac.allows(id),
            ) else {
                continue;
            };
            self.add_segment(
                cref.class_uid,
                cref.ocsf_version.as_str(),
                &visible,
                &cref.source_type_names,
                (cref.min_event_time_ms, cref.max_event_time_ms),
            );
        }
    }

    fn into_schema(
        self,
        snap: &LiveStoreSnapshot,
        rbac: &RbacScope,
        scope: &ScopeSet,
        quota: &AgentLaneQuota,
        now: DateTime<Utc>,
        allow_entity_directory: bool,
    ) -> AgentLaneLiveSchema {
        let active_source_types: Vec<LiveSourceTypeInfo> = self
            .sources
            .into_iter()
            .map(|(source_type, (acc, class_uids))| LiveSourceTypeInfo {
                source_type,
                row_count: acc.rows,
                segment_count: acc.segments,
                class_uids: class_uids.into_iter().collect(),
                min_time: acc.min_ms.map(format_epoch_ms_rfc3339),
                max_time: acc.max_ms.map(format_epoch_ms_rfc3339),
                incomplete: acc.incomplete,
            })
            .collect();

        let active_classes: Vec<LiveOcsfClassInfo> = self
            .classes
            .iter()
            .map(|(&class_uid, (acc, versions))| {
                let (class_name, view_name, key_fields) = ocsf_class_metadata(class_uid);
                LiveOcsfClassInfo {
                    class_uid,
                    class_name: class_name.to_string(),
                    view_name: view_name.to_string(),
                    row_count: acc.rows,
                    segment_count: acc.segments,
                    ocsf_versions: versions.iter().cloned().collect(),
                    key_fields: key_fields.iter().map(|s| (*s).to_string()).collect(),
                    incomplete: acc.incomplete,
                }
            })
            .collect();

        let mut views: Vec<AgentLaneViewInfo> = OCSF_VIEWS
            .iter()
            .filter(|v| !(scope.signals_denied() && v.class_uid == Some(2004)))
            .map(|v| {
                let (row_count, incomplete) = match v.class_uid {
                    None => (self.total.rows, self.total.incomplete),
                    Some(cid) => self
                        .classes
                        .get(&cid)
                        .map_or((0, false), |(acc, _)| (acc.rows, acc.incomplete)),
                };
                AgentLaneViewInfo {
                    name: v.name.to_string(),
                    class_uid: v.class_uid,
                    description: v.description.to_string(),
                    row_count,
                    incomplete,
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
        let dynamic_raw: Vec<String> = self
            .dynamic_cols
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
            min_event_time_ms: self.total.min_ms,
            max_event_time_ms: self.total.max_ms,
            min_time: self.total.min_ms.map(format_epoch_ms_rfc3339),
            max_time: self.total.max_ms.map(format_epoch_ms_rfc3339),
            incomplete: self.total.incomplete,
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
            total_segments: self.total.segments,
            total_rows: self.total.rows,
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
            incomplete: false,
        });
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
        md.push_str(&format!("- **Time window**: `{min_t}` .. `{max_t}`"));
        if time_coverage.incomplete {
            md.push_str(" (events outside this range may exist)");
        }
        md.push('\n');
    } else if time_coverage.incomplete {
        md.push_str("- **Time window**: not available\n");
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
                "- `{}` — {} ({} segments, classes: [{}])\n",
                st.source_type,
                VisibleCoverage::events_text(st.row_count, st.incomplete),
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
                "- `class_uid={}` (**{}**) -> view `{}` ({}) — key fields: `{}`\n",
                cls.class_uid,
                cls.class_name,
                cls.view_name,
                VisibleCoverage::events_text(cls.row_count, cls.incomplete),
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
    md.push_str("5. **Functions**: Common scalar, aggregate, window, date, regex, JSON, list, and map functions work. Write plain calls (`lower(x)`, not `x.lower()` or `main.lower(x)`). Functions that read files, settings, or the catalog are refused, and the error names the function. Write lambdas as `lambda x: upper(x)`, and recent times as `now()::TIMESTAMP - INTERVAL '10 minutes'`.\n");
    md.push_str("6. **Unpromoted fields**: Extract arbitrary nested OCSF attributes via `json_extract_string(raw_event_json, '$.path.to.field')`.\n\n");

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

    /// NAN-6307: the source filter must only take rows away. `error* in(…)=0`
    /// lost its word when the filter was added, and returned other rows.
    #[tokio::test]
    async fn a_source_filter_never_adds_rows() {
        let (dir, backend, _now_ms) = write_test_store("scope_adds_no_rows");
        let exec = AgentLaneExecutor::new(AgentLaneQuota::custom(2, 60, 1000, 30, 128));
        let deny = std::collections::BTreeSet::from(["audit".to_string()]);
        let mut extra = Vec::new();
        for query in [
            "powershell* in(status_id, 2)=false",
            "powershell* in(status_id, 2, 7)=0",
            "nosuchword* in(status_id, 200)=false",
            "nosuchword* in(status_id, 200)=0",
            "nosuchword- in(status_id, 200)=false",
            "nosuchword* NOT in(status_id, 200)=true",
            "nosuchword* OR in(status_id, 200)=true",
        ] {
            let scoped = nanosiem_core::search::query_processing::enforce_source_scope(query, &deny)
                .expect("scoped");
            let mut found = Vec::new();
            for text in [query, scoped.as_str()] {
                let request = AgentLaneNplRequest {
                    query: text.to_string(),
                    time_range: None,
                    limit: None,
                    dataset: None,
                };
                let rows = exec
                    .execute_npl(&backend, "token-1", &request, &ScopeSet::unrestricted())
                    .await
                    .unwrap_or_else(|e| panic!("{text}: {e:?}"))
                    .results;
                found.push(rows.iter().map(|r| r.to_string()).collect::<std::collections::BTreeSet<_>>());
            }
            println!("{query}: {} rows, {} as {scoped}", found[0].len(), found[1].len());
            if !found[1].is_subset(&found[0]) {
                extra.push(scoped);
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
        assert!(extra.is_empty(), "these return rows the query does not: {extra:#?}");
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

    /// One segment holding `rows` of (source, payload), as ingest writes them.
    fn one_segment_backend(prefix: &str, rows: Vec<(&str, Value)>) -> (PathBuf, Arc<NanoOcsfBackend>) {
        let dir = make_temp_dir(prefix);
        let now_ms = Utc::now().timestamp_millis();
        let records = rows
            .into_iter()
            .enumerate()
            .map(|(i, (source, payload))| {
                let ts = now_ms - 60_000 - 3_600_000 * i as i64;
                OcsfRecord {
                    id: mint_uuidv8(ts, 1007, 1, i as u64 + 1),
                    event_time_ms: ts,
                    ingest_time_ms: now_ms,
                    class_uid: 1007,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: deterministic_source_type_id(source),
                    source_type: source.to_string(),
                    wire_bytes: payload.to_string().len(),
                    payload,
                    matched_rule_ids: Vec::new(),
                }
            })
            .collect();
        // Before the file exists: opening a manifest adopts segment files it finds.
        let coord = ManifestCoordinator::open(&dir).expect("open manifest");
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.join("one.seg"),
            records,
            WriterConfig {
                segment_id: "one".into(),
                ..Default::default()
            },
        )
        .expect("write segment");
        coord
            .commit_segment(ManifestSegmentEntry::from_meta(&meta, "one.seg".into(), "l0"), None)
            .expect("commit segment");
        let backend = Arc::new(NanoOcsfBackend::open(&dir).expect("open backend"));
        (dir, backend)
    }

    fn mixed_source_rows() -> Vec<(&'static str, Value)> {
        // Two rows: ingest gives a vendor field its own column from the second row on.
        let mut rows = vec![("edr_process_ocsf", json!({
            "class_uid": 1007, "process": { "name": "curl" }, "unmapped": { "edr_tag": "a" }
        })); 2];
        rows.extend((0..8).map(|_| ("hr_payroll", json!({
            "class_uid": 1007, "process": { "name": "payroll" }, "unmapped": { "salary_band": "7" }
        }))));
        rows
    }

    /// f262 + f234: a segment shared with a denied source tells a restricted caller nothing about
    /// that source: no field names, no rows, no time range.
    #[test]
    fn f262_f234_denied_source_in_a_shared_segment_leaves_no_trace() {
        let (dir, backend) = one_segment_backend("f262", mixed_source_rows());
        let quota = AgentLaneQuota::default();
        let restricted = ScopeSet::from_denied(std::iter::once("hr_payroll".to_string()).collect());
        let columns = |scope: &ScopeSet| {
            execute_sandboxed_duckdb_sql_sync(
                &backend,
                "SELECT * FROM ocsf_events",
                None,
                scope,
                &quota,
                50,
                &AgentLaneCancelToken::new(),
            )
            .expect("select star")
            .columns
        };
        let admin_cols = columns(&ScopeSet::unrestricted());
        assert!(admin_cols.iter().any(|c| c == "unmapped.salary_band"), "{admin_cols:?}");
        let cols = columns(&restricted);
        assert!(!cols.iter().any(|c| c.contains("salary_band")), "{cols:?}");
        assert!(cols.iter().any(|c| c == "unmapped.edr_tag"), "own fields stay: {cols:?}");

        let schema = |scope: &ScopeSet| {
            build_live_schema_for_backend(&backend, scope, &quota, Utc::now(), false)
        };
        let admin = schema(&ScopeSet::unrestricted());
        assert_eq!(admin.total_rows, 10);
        assert!(!admin.time_coverage.incomplete && admin.time_coverage.min_time.is_some());
        assert!(!serde_json::to_string(&admin).unwrap().contains("incomplete"));
        let own = schema(&restricted);
        assert_eq!(own.total_rows, 2);
        assert_eq!(own.active_source_types.len(), 1);
        assert_eq!(own.active_source_types[0].row_count, 2);
        assert_eq!(own.active_source_types[0].min_time, None);
        assert!(own.active_source_types[0].incomplete);
        assert!(own.time_coverage.incomplete && own.time_coverage.min_time.is_none());
        let text = serde_json::to_string(&own).unwrap();
        assert!(!text.contains("salary_band") && !text.contains("hr_payroll"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// f127: SQL sees an erased subject only as the placeholder, so no function of the value
    /// (hash, prefix, length, comparison) can bring it back.
    #[test]
    fn f127_erased_subjects_are_gone_before_sql_runs() {
        let (dir, backend) = one_segment_backend(
            "f127",
            vec![
                ("edr_process_ocsf", json!({
                    "class_uid": 1007,
                    "message": "logon by erased.person",
                    "actor": { "user": { "name": "erased.person" } }
                })),
                ("edr_process_ocsf", json!({
                    "class_uid": 1007,
                    "message": "logon by kept.person",
                    "actor": { "user": { "name": "kept.person" } }
                })),
            ],
        );
        let gdpr: GdprRedactionContext = (
            "default".to_string(),
            vec![nanosiem_core::search::external_executor::GdprTombstone {
                tenant_id: "default".to_string(),
                subject_identifier: "erased.person".to_string(),
                subject_hash: None,
                subject_type: "username".to_string(),
                request_id: uuid::Uuid::now_v7(),
            }],
            None,
        );
        let hits = |predicate: &str| {
            let out = execute_sandboxed_duckdb_sql_sync_with_options(
                &backend,
                &format!("SELECT count(*) AS n FROM ocsf_events WHERE {predicate}"),
                None,
                &ScopeSet::unrestricted(),
                &AgentLaneQuota::default(),
                10,
                &AgentLaneCancelToken::new(),
                false,
                Some(&gdpr),
            )
            .expect("sql");
            out.rows[0]["n"].clone()
        };
        for who in ["erased", "kept"] {
            let expected = json!(i32::from(who == "kept"));
            for predicate in [
                format!("\"actor.user.name\" = '{who}.person'"),
                format!("md5(\"actor.user.name\") = md5('{who}.person')"),
                format!("reverse(\"actor.user.name\") = 'nosrep.{}'", who.chars().rev().collect::<String>()),
                format!("substr(message, 10, 4) = '{}'", &who[..4]),
                format!("contains(raw_event_json, '{who}')"),
            ] {
                assert_eq!(hits(&predicate), expected, "{predicate}");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn f165_relation_check_follows_duckdb_name_resolution() {
        for bypass in [
            // The name means the CTE only after its definition, so the body reads the catalog.
            "WITH duckdb_tables AS (SELECT * FROM duckdb_tables) SELECT * FROM duckdb_tables",
            "WITH sqlite_master AS (SELECT * FROM sqlite_master) SELECT * FROM sqlite_master",
            "WITH RECURSIVE pg_class AS (SELECT * FROM pg_class) SELECT * FROM pg_class",
            "WITH RECURSIVE t AS (SELECT * FROM t UNION ALL SELECT * FROM t) SELECT * FROM t",
            "WITH a AS (SELECT * FROM pg_tables), pg_tables AS (SELECT 1) SELECT * FROM a",
            // A CTE of a subquery is not visible outside it.
            "SELECT * FROM (WITH pg_tables AS (SELECT 1 AS x) SELECT * FROM pg_tables) q, pg_tables",
            // First relation inside a parenthesized join.
            "SELECT * FROM (sqlite_master CROSS JOIN ocsf_events)",
            "SELECT * FROM ((duckdb_columns) JOIN ocsf_events ON true)",
            "SELECT * FROM (\"/etc/passwd\" CROSS JOIN ocsf_events)",
            "SELECT (SELECT count(*) FROM (pg_tables CROSS JOIN ocsf_events)) AS n",
            // Functions and other relation forms.
            "SELECT * FROM query('SELECT 1')",
            "SELECT * FROM query_table('ocsf_events')",
            "SELECT * FROM json_execute_serialized_sql('{}')",
            "SELECT * FROM ocsf_events, LATERAL (SELECT * FROM duckdb_functions()) f",
            "SELECT 'temp_directory'.current_setting()",
            "SELECT main.\"getenv\"('HOME')",
            "SELECT * FROM main.ocsf_events",
            "SELECT * FROM temp.ocsf_events",
            "SELECT * FROM memory.main.ocsf_events",
            "FROM ocsf_events",
        ] {
            assert!(
                matches!(validate_agentlane_sql(bypass), Err(AgentLaneError::SqlRejected(_))),
                "must be rejected: {bypass}"
            );
        }
        for normal in [
            "WITH ocsf_events AS (SELECT * FROM ocsf_events WHERE class_uid = 1007) SELECT count(*) FROM ocsf_events",
            "WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM t WHERE n < 5) SELECT * FROM t",
            "WITH a AS (SELECT 1 AS x), b AS (SELECT x FROM a) SELECT * FROM b JOIN a USING (x)",
            "SELECT * FROM (WITH q AS (SELECT * FROM ocsf_events) SELECT * FROM q) LIMIT 5",
            "SELECT * FROM (ocsf_process_activity p JOIN ocsf_authentication a ON p.source_type = a.source_type)",
            "SELECT count(*) FROM ocsf_events WHERE \"user.name\" IS DISTINCT FROM \"actor.user.name\"",
            "SELECT count(*) FROM ocsf_events WHERE \"user.name\" IS NOT DISTINCT FROM 'jdoe'",
            "SELECT substring(source_type FROM 1 FOR 3), trim(BOTH ' ' FROM source_type) FROM ocsf_events",
            "SELECT source_type, count(*) FILTER (WHERE status_id = 2) FROM ocsf_events GROUP BY ALL HAVING count(*) > 1",
            "SELECT *, row_number() OVER (PARTITION BY source_type ORDER BY event_time_ms) AS rn FROM ocsf_events QUALIFY rn = 1",
            "SELECT * EXCLUDE (raw_event_json) FROM ocsf_events UNION ALL BY NAME SELECT * EXCLUDE (raw_event_json) FROM ocsf_events",
            "SELECT json_extract_string(raw_event_json, '$.a.b')::VARCHAR AS b FROM ocsf_events WHERE event_time_ms BETWEEN 1 AND 2",
            "SELECT e.source_type, (SELECT max(event_time_ms) FROM ocsf_authentication a WHERE a.source_type = e.source_type) FROM ocsf_events e",
            "SELECT list_transform([1, 2], x -> x + 1), CASE WHEN 1 IN (SELECT class_uid FROM ocsf_events) THEN 1 ELSE 0 END",
            "SELECT v.x FROM (VALUES (1), (2)) v(x)",
        ] {
            let checked = validate_agentlane_sql(normal);
            assert!(checked.is_ok(), "must be allowed: {normal}: {checked:?}");
        }
    }

    fn rejection(sql: &str) -> String {
        match validate_agentlane_sql(sql) {
            // A syntax error would prove nothing about the guard.
            Err(AgentLaneError::SqlRejected(reason)) if !reason.contains("Could not parse") => reason,
            other => panic!("must be rejected: {sql}: {other:?}"),
        }
    }

    /// Only reviewed functions run, whatever way they are written. The error names the function.
    #[test]
    fn unreviewed_functions_are_refused_by_name() {
        for (call, name) in [
            ("json_serialize_sql(repeat('(', 50000) || '1')", "json_serialize_sql"),
            ("json_serialize_plan('SELECT 1')", "json_serialize_plan"),
            ("json_deserialize_sql('{}')", "json_deserialize_sql"),
            ("sleep_ms(60000)", "sleep_ms"),
            ("pg_get_viewdef(1)", "pg_get_viewdef"),
            ("PG_Get_ViewDef(1)", "pg_get_viewdef"),
            ("\"pg_get_viewdef\"(1)", "pg_get_viewdef"),
            ("current_database()", "current_database"),
            ("current_schemas(true)", "current_schemas"),
            ("current_setting('memory_limit')", "current_setting"),
            ("current_query()", "current_query"),
            ("getenv('HOME')", "getenv"),
            ("version()", "version"),
            ("txid_current()", "txid_current"),
            ("nextval('s')", "nextval"),
            ("getvariable('v')", "getvariable"),
            ("read_text('/etc/passwd')", "read_text"),
            ("no_such_function(1)", "no_such_function"),
            // Reached through another function, a lambda, a window or a filter.
            ("list_transform([1], x -> sleep_ms(x))", "sleep_ms"),
            ("list_filter([1, 2], a -> a > pg_backend_pid())", "pg_backend_pid"),
            // One row is enough to double a text 40 times, outside DuckDB's memory limit.
            ("list_reduce(['a', 'b'], lambda a, b: a || a)", "list_reduce"),
            ("array_reduce(['a', 'b'], lambda a, b: a || a)", "array_reduce"),
            ("reduce(['a', 'b'], lambda a, b: a || a)", "reduce"),
            ("coalesce(NULL, current_setting('threads'))", "current_setting"),
            ("sum(1) OVER (ORDER BY sleep_ms(1))", "sleep_ms"),
            ("count(*) FILTER (WHERE current_schema() = 'main')", "current_schema"),
            ("CASE WHEN true THEN getenv('HOME') END", "getenv"),
        ] {
            let reason = rejection(&format!("SELECT {call} AS x"));
            assert!(reason.contains(name), "{call}: {reason}");
        }
        for sql in [
            // A name with a schema or catalog, and the method form of a call.
            "SELECT main.lower('A')",
            "SELECT system.main.lower('A')",
            "SELECT pg_catalog.pg_get_viewdef(1)",
            "SELECT memory.lower('A')",
            "SELECT memory.main.lower('A')",
            "SELECT e.source_type.lower() FROM ocsf_events e",
            "SELECT source_type.getenv() FROM ocsf_events",
            "SELECT current_user.lower()",
            "SELECT source_type.repeat(5) FROM ocsf_events",
            "SELECT source_type.json_extract('$.a') FROM ocsf_events",
            // Functions written as something else.
            "SELECT current_schema",
            "SELECT current_catalog",
            "SELECT current_user",
            "SELECT list_aggr([1], 'variant_group_array')",
            "SELECT list_aggregate([1], source_type) FROM ocsf_events",
            "SELECT count(*) EXPORT_STATE FROM ocsf_events",
            "SELECT '{}'::variant",
            "SELECT CAST('POINT(1 1)' AS GEOMETRY)",
            "SELECT TRY_CAST([source_type] AS VARIANT[]) FROM ocsf_events",
            // Hidden where a tree walk may not look.
            "SELECT * FROM ocsf_events AT (VERSION => (SELECT sleep_ms(1)))",
            "SELECT * FROM ocsf_events AT (TIMESTAMP => TIMESTAMP '2026-01-01')",
            "WITH q AS MATERIALIZED (SELECT sleep_ms(1) AS x) SELECT * FROM q",
            "WITH q AS NOT MATERIALIZED (SELECT * FROM duckdb_settings()) SELECT * FROM q",
            "WITH RECURSIVE t(a) USING KEY (a) AS (SELECT 1 UNION SELECT sleep_ms(1) FROM t) SELECT * FROM t",
            "SELECT 1 LIMIT (SELECT sleep_ms(1))",
            "SELECT 1 OFFSET (SELECT sleep_ms(1))",
            "SELECT 1 ORDER BY (SELECT sleep_ms(1))",
            "SELECT DISTINCT ON (sleep_ms(1)) 1",
            "SELECT count(*) FROM ocsf_events GROUP BY sleep_ms(1)",
            "SELECT count(*) FROM ocsf_events GROUP BY CUBE (sleep_ms(1))",
            "SELECT count(*) FROM ocsf_events HAVING sleep_ms(1) > 0",
            "SELECT 1 FROM ocsf_events QUALIFY row_number() OVER (ORDER BY sleep_ms(1)) = 1",
            "SELECT * FROM ocsf_events a JOIN ocsf_events b ON sleep_ms(1) = 1",
            "SELECT * FROM ocsf_events TABLESAMPLE 10% WHERE sleep_ms(1) = 1",
            "SELECT * REPLACE (sleep_ms(1) AS source_type) FROM ocsf_events",
            "SELECT COLUMNS(c -> getenv(c) = '') FROM ocsf_events",
            "SELECT * FROM (VALUES (sleep_ms(1))) v",
            "SELECT * FROM (SELECT 1 UNION ALL SELECT sleep_ms(1))",
            "SELECT 1 WHERE EXISTS (SELECT sleep_ms(1))",
            "SELECT sum(1) OVER w WINDOW w AS (PARTITION BY sleep_ms(1))",
            "SELECT * FROM glob('/etc/*')",
            "SELECT * FROM read_csv_auto('/etc/passwd')",
            "SELECT * FROM '/etc/passwd'",
            "SELECT * FROM pragma_table_info('ocsf_events')",
        ] {
            rejection(sql);
        }
    }

    /// Calls whose size comes from their arguments: DuckDB's memory limit does not cover them.
    #[test]
    fn functions_that_grow_memory_are_bounded() {
        for sql in [
            "SELECT repeat('a', 1000000000)",
            "SELECT repeat(repeat('a', 10000), 10000)",
            "SELECT repeat('a', class_uid) FROM ocsf_events",
            "SELECT lpad('a', 1000000000, 'b')",
            "SELECT rpad('a', class_uid * 100000, 'b') FROM ocsf_events",
            "SELECT * FROM range(1000000000000)",
            "SELECT range(0, 1000000000)",
            "SELECT * FROM generate_series(1, 100000000)",
            "SELECT range(0, 100000 * 2000)",
            "SELECT range(-1000000000, 0)",
            "SELECT range(0, 1000000000::BIGINT)",
            "SELECT range(0, '1000000000'::BIGINT)",
            "SELECT range(0, len(message) * 1000) FROM ocsf_events",
            "SELECT range(0, event_time_ms) FROM ocsf_events",
            "SELECT range(0, (SELECT max(event_time_ms) FROM ocsf_events))",
            "SELECT range(0, 100000, 0.0001)",
            "SELECT generate_series(TIMESTAMP '2026-01-01', TIMESTAMP '2026-01-02', INTERVAL '1 millisecond')",
            "SELECT generate_series(TIMESTAMP '2026-01-01', TIMESTAMP '2026-01-03', INTERVAL 1 SECOND)",
            "SELECT generate_series(TIMESTAMP '2020-01-01', now(), INTERVAL 1 MINUTE)",
            "SELECT generate_series(now()::TIMESTAMP - INTERVAL '10 minutes', now()::TIMESTAMP, INTERVAL '1 microsecond')",
            "SELECT generate_series(epoch_ms(min(event_time_ms)), epoch_ms(max(event_time_ms)), INTERVAL 10 SECOND) FROM ocsf_events",
            "SELECT generate_series(TIMESTAMP '2026-01-01', TIMESTAMP '2026-01-02', INTERVAL '1 hour' / 1000000)",
            "SELECT generate_series(TIMESTAMP '2026-01-01', TIMESTAMP '2026-01-02', INTERVAL (0.001) HOUR)",
            "SELECT format('{:1000000000d}', 1)",
            "SELECT format('{:{}d}', 1, 1000000000)",
            "SELECT printf('%1000000000d', 1)",
            "SELECT repeat(message, 100) FROM ocsf_events",
            "SELECT unnest(range(0, 60000)), unnest(range(0, 60000))",
            "SELECT list_transform(range(0, 1000), lambda x: range(0, 1000))",
            "SELECT list_transform(range(0, 1000), lambda x: repeat('a', 1000))",
            "SELECT list_transform(range(0, 10000), lambda x: message || x) FROM ocsf_events",
            "SELECT unnest(list_transform(range(0, 10000), lambda x: message || x)) FROM ocsf_events",
            "SELECT unnest(range(0, least(event_time_ms, 10000))) FROM ocsf_events",
            "SELECT printf('%*d', 1000000000, 1)",
            "SELECT printf(source_type, 1) FROM ocsf_events",
            // Not a number, infinity and a step of zero.
            "SELECT unnest(range(0, 1e999::BIGINT))",
            "SELECT repeat('a', 1e999::BIGINT)",
            "SELECT unnest(range(0, 1e999 * 0))",
            "SELECT unnest(range(0, 10, 0))",
            "SELECT unnest(range(0, 0, 0))",
            "SELECT unnest(generate_series(TIMESTAMP '2026-01-01', TIMESTAMP '2026-01-02', INTERVAL 'nan hours'))",
            "SELECT unnest(generate_series(TIMESTAMP '2026-01-01', TIMESTAMP '2026-01-02', INTERVAL 'inf hours'))",
            "SELECT unnest(generate_series(TIMESTAMP '2026-01-01', TIMESTAMP '2026-01-02', INTERVAL '0 hours'))",
            "SELECT unnest(generate_series(TIMESTAMP '2026-01-01', TIMESTAMP '2026-01-01', INTERVAL 0 HOUR))",
            "SELECT generate_series(epoch_ms(min(event_time_ms)), epoch_ms(max(event_time_ms)), INTERVAL 'inf hours') FROM ocsf_events",
            // Fixed times this code cannot read are not times from the data.
            "SELECT generate_series(epoch_ms(0), epoch_ms(4102444800000), INTERVAL 1 MINUTE)",
            "SELECT generate_series(make_timestamp(1900, 1, 1, 0, 0, 0.0), now()::TIMESTAMP, INTERVAL 1 MINUTE)",
            "SELECT generate_series(strptime('1900', '%Y'), now()::TIMESTAMP, INTERVAL 1 MINUTE)",
            "SELECT TIMESTAMP '1900-01-01' AS now, unnest(generate_series(now, now()::TIMESTAMP, INTERVAL 1 SECOND))",
            "SELECT unnest(range(0, least(user, 50000))) FROM (SELECT class_uid AS user FROM ocsf_events)",
            "SELECT TIMESTAMP '1900-01-01' AS a, generate_series(a, now()::TIMESTAMP, INTERVAL 1 MINUTE)",
            // `least` limits a value from above only.
            "SELECT unnest(range(least(-1000000000, 10), 0))",
            "SELECT unnest(range(0, least(-1000000000, 10), -1))",
            "SELECT unnest(range(0, 0 - least(-1000000000, 10)))",
            "SELECT repeat('a', abs(least(-1000000000, 10)))",
            // One argument, many copies.
            "SELECT printf('%1$s%1$s', message) FROM ocsf_events",
            "SELECT printf('%1$s%01$s', message) FROM ocsf_events",
            "SELECT format('{0}{0}', message) FROM ocsf_events",
            "SELECT format('{:}<1000000000}', message) FROM ocsf_events",
            // Names change the order, and an object is an argument too.
            "SELECT repeat(count := 1000000000, string := 'a')",
            "SELECT unnest(range(0, class_uid.\"+\"(5))) FROM ocsf_events",
            "SELECT array_resize([1], 1000000000)",
            "SELECT list_resize([1], 1000000000)",
        ] {
            rejection(sql);
        }
        let nested = (0..12).fold("1".to_string(), |inner, i| {
            format!("list_transform([1], x{i} -> {inner})")
        });
        rejection(&format!("SELECT {nested}"));
        rejection(&format!("SELECT {}", vec!["a"; 500].join(".")));
    }

    /// `**` and `..` recurse once per level of the document. DuckDB does that for every path it
    /// knows while it plans the query, however the path is written.
    #[test]
    fn recursive_json_paths_are_refused() {
        for path in [
            "'$.**'", "'$**'", "'$.a.**.b'", "'$..a'", "'$..*'", "'$..[0]'", "'x\".**.\"y'",
            "'$.**'::VARCHAR", "['$.a', '$.**']", "'$.*' || '*'", "concat('$.*', '*')",
            "'$.**' COLLATE NOCASE", "'$.*' || left(user, 0) || '*'",
            "'$.*' || left(current_date::VARCHAR, 0) || '*'",
            "json_extract_string('{\"p\":\"$.**\"}', 'p')", "CASE WHEN true THEN '$.**' END",
        ] {
            for sql in [
                format!("SELECT json_extract(raw_event_json, {path}) FROM ocsf_events"),
                format!("SELECT json_extract_string(raw_event_json, {path}) FROM ocsf_events"),
                format!("SELECT json_keys(raw_event_json, {path}) FROM ocsf_events"),
                format!("SELECT raw_event_json::JSON ->> ({path}) FROM ocsf_events"),
                format!("SELECT raw_event_json::JSON -> ({path}) FROM ocsf_events"),
                format!("SELECT {path} AS p, json_extract(raw_event_json, p) FROM ocsf_events"),
                format!("SELECT list_transform([raw_event_json::JSON -> ({path})], lambda x: x) FROM ocsf_events"),
            ] {
                rejection(&sql);
            }
        }
        rejection("SELECT json_extract(path := '$.**', json := raw_event_json) FROM ocsf_events");
        rejection("SELECT json_merge_patch_diff(raw_event_json, raw_event_json) FROM ocsf_events");
        for sql in [
            "SELECT json_extract(raw_event_json, '$.process.*') FROM ocsf_events",
            "SELECT json_extract(raw_event_json, '$.items[*].name') FROM ocsf_events",
            "SELECT json_extract(raw_event_json, ['$.a', '$.b']) FROM ocsf_events",
            "SELECT raw_event_json::JSON -> 'a' -> 0 ->> '$.b' FROM ocsf_events",
            "SELECT k, json_extract(raw_event_json, '$.' || k) FROM (SELECT raw_event_json, unnest(json_keys(raw_event_json)) AS k FROM ocsf_events)",
            "SELECT list_transform([1], lambda x: 1 + 2), list_transform([1], x -> 1 + 2)",
            "SELECT COLUMNS(c -> c LIKE '%name') FROM ocsf_events",
        ] {
            let checked = validate_agentlane_sql(sql);
            assert!(checked.is_ok(), "{sql}: {checked:?}");
        }
    }

    #[test]
    fn field_widths_are_read_like_duckdb_reads_them() {
        for (format, printf, widths) in [
            ("CVE-2026-31337 host=%s", true, Some(0.0)),
            ("since 20260101: %s", true, Some(0.0)),
            ("%-10s|%5.2f|%%99999|%05d", true, Some(22.0)),
            ("%1$10s %2$s", true, Some(10.0)),
            ("100% done", true, Some(0.0)),
            ("%*d", true, None),
            ("%.*f", true, None),
            ("%1$s %1$s", true, None),
            ("%2$s %02$s", true, None),
            ("Alert on port 54321: {}", false, Some(0.0)),
            ("{:>10} {{99999}} {:,}", false, Some(10.0)),
            ("{0:<5} {1:.3f}", false, Some(8.0)),
            ("{:}<70000}", false, Some(70_000.0)),
            ("{:é>7}", false, Some(7.0)),
            ("{0} {0}", false, None),
            ("{:{}}", false, None),
            ("{:.{}}", false, None),
        ] {
            assert_eq!(field_widths(format, printf), widths, "{format}");
        }
    }

    /// The total stays usable after an amount that does not count.
    #[test]
    fn only_real_amounts_are_within_a_limit() {
        for bad in [None, Some(f64::NAN), Some(f64::INFINITY), Some(f64::NEG_INFINITY), Some(-1.0)] {
            assert!(!add_within(&mut 0.0, bad, 10.0), "{bad:?}");
        }
        let mut total = 0.0;
        assert!(add_within(&mut total, Some(10.0), 10.0));
        assert!(!add_within(&mut total, Some(0.5), 10.0));
    }

    /// Text that could exhaust a parser's stack is refused before it is parsed.
    #[test]
    fn deep_sql_is_refused_and_the_guard_keeps_working() {
        for deep in [
            format!("SELECT {}1{}", "(".repeat(50_000), ")".repeat(50_000)),
            format!("SELECT {}1{}", "[".repeat(50_000), "]".repeat(50_000)),
            format!("SELECT {}1", "NOT ".repeat(50_000)),
            format!("SELECT {}1", "- ".repeat(50_000)),
            format!("SELECT 1{}", " + 1".repeat(50_000)),
            format!("SELECT {}1{}", "CASE WHEN true THEN ".repeat(5_000), " END".repeat(5_000)),
            format!("SELECT 1{}", " UNION ALL SELECT 1".repeat(5_000)),
        ] {
            assert!(validate_agentlane_sql(&deep).is_err(), "{}", &deep[..40]);
            validate_agentlane_sql("SELECT count(*) FROM ocsf_events").expect("still works");
        }
        // Short enough for the length limit, so the depth guard has to stop them.
        for (open, close) in [
            ("(", ")"), ("[", "]"), ("{'a':", "}"), ("NOT ", ""), ("- ", ""), ("abs(", ")"),
            ("(SELECT ", ")"), ("CASE WHEN true THEN ", " END"), ("EXISTS (SELECT 1 WHERE ", ")"),
        ] {
            let levels = (MAX_SQL_LENGTH_BYTES - 100) / (open.len() + close.len());
            let body = format!("{}1{}", open.repeat(levels), close.repeat(levels));
            for deep in [format!("SELECT {body}"), format!("SELECT E'\\'' || {body} || E'\\''")] {
                assert!(deep.len() <= MAX_SQL_LENGTH_BYTES);
                let started = std::time::Instant::now();
                assert!(validate_agentlane_sql(&deep).is_err(), "{open}");
                assert!(started.elapsed() < std::time::Duration::from_secs(5), "{open}");
                validate_agentlane_sql("SELECT count(*) FROM ocsf_events").expect("still works");
            }
        }
    }

    /// Queries analysts and agents write every day. They run, not only pass the guard.
    #[test]
    fn realistic_analyst_queries_run() {
        let process = |cmd: &str, user: &str, host: &str| {
            json!({
                "class_uid": 1007, "activity_id": 1, "severity_id": 3,
                "message": format!("process {cmd}"),
                "device": { "hostname": host },
                "actor": { "user": { "name": user }, "process": { "name": "explorer.exe" } },
                "process": { "name": "powershell.exe", "cmd_line": cmd, "pid": 41 },
                "src_endpoint": { "ip": "10.1.6.176" },
                "dst_endpoint": { "ip": "203.0.113.9", "port": 443 },
                "tags": ["a", "b"]
            })
        };
        let (dir, backend) = one_segment_backend(
            "analyst",
            vec![
                ("edr_process_ocsf", process("powershell -enc SQBFAFgA", "jdoe", "ws-1")),
                ("edr_process_ocsf", process("powershell -nop -w hidden", "asmith", "ws-2")),
                ("edr_process_ocsf", process("whoami /all", "jdoe", "ws-1")),
                ("windows_sysmon", process("net user /domain", "svc_backup", "dc-1")),
            ],
        );
        let long_or = (0..150)
            .map(|i| format!("\"src_endpoint.ip\" = '10.0.0.{i}'"))
            .collect::<Vec<_>>()
            .join(" OR ");
        let long_and = (0..150)
            .map(|i| format!("\"process.name\" <> 'tool{i}.exe'"))
            .collect::<Vec<_>>()
            .join(" AND ");
        let many_unions = (0..60)
            .map(|i| format!("SELECT {i} AS rule, count(*) AS n FROM ocsf_events WHERE severity_id > {}", i % 6))
            .collect::<Vec<_>>()
            .join(" UNION ALL ");
        let long_in = (0..1_500).map(|i| format!("'h{i}'")).collect::<Vec<_>>().join(", ");
        let long_case = (0..100).map(|i| format!("WHEN \"process.pid\" = {i} THEN 'p{i}'")).collect::<Vec<_>>().join(" ");
        let mut queries = vec![
            format!("SELECT count(*) FROM ocsf_events WHERE {long_or}"),
            format!("SELECT count(*) FROM ocsf_events WHERE {long_and}"),
            many_unions,
            format!("SELECT count(*) FROM ocsf_events WHERE \"device.hostname\" NOT IN ({long_in})"),
            format!("SELECT CASE {long_case} ELSE 'other' END AS p FROM ocsf_events"),
        ];
        queries.extend([
            r#"SELECT "device.hostname", count(*) AS n FROM ocsf_process_activity GROUP BY 1 ORDER BY n DESC LIMIT 10"#,
            r#"SELECT DISTINCT "actor.user.name" FROM ocsf_events WHERE "process.cmd_line" ILIKE '%-enc%'"#,
            r#"SELECT * FROM ocsf_events WHERE regexp_matches("process.cmd_line", '(?i)powershell.*(enc|hidden)') LIMIT 5"#,
            r#"SELECT regexp_extract("process.cmd_line", '-enc\s+(\S+)', 1) AS payload FROM ocsf_events"#,
            r#"SELECT from_base64('SQBFAFgA')::VARCHAR AS decoded"#,
            r#"SELECT "actor.user.name", count(DISTINCT "device.hostname") AS hosts FROM ocsf_events GROUP BY 1 HAVING count(DISTINCT "device.hostname") >= 1"#,
            r#"SELECT date_trunc('hour', epoch_ms(event_time_ms)) AS hour, count(*) AS n FROM ocsf_events GROUP BY hour ORDER BY hour"#,
            r#"SELECT time_bucket(INTERVAL '15 minutes', epoch_ms(event_time_ms)) AS slot, count(*) FROM ocsf_events GROUP BY slot"#,
            r#"SELECT strftime(epoch_ms(event_time_ms), '%Y-%m-%d %H:%M') AS at, extract('dow' FROM epoch_ms(event_time_ms)) AS dow FROM ocsf_events"#,
            r#"SELECT count(*) FROM ocsf_events WHERE epoch_ms(event_time_ms) > now()::TIMESTAMP - INTERVAL 7 DAY"#,
            r#"SELECT date_diff('minute', min(epoch_ms(event_time_ms)), max(epoch_ms(event_time_ms))) AS span FROM ocsf_events"#,
            r#"SELECT *, lag(event_time_ms) OVER (PARTITION BY "actor.user.name" ORDER BY event_time_ms) AS previous FROM ocsf_events"#,
            r#"SELECT "actor.user.name", rank() OVER (ORDER BY count(*) DESC) AS place FROM ocsf_events GROUP BY 1"#,
            r#"SELECT "device.hostname", count(*) OVER w AS running FROM ocsf_events WINDOW w AS (ORDER BY event_time_ms ROWS BETWEEN 2 PRECEDING AND CURRENT ROW)"#,
            r#"SELECT * FROM ocsf_events QUALIFY row_number() OVER (PARTITION BY "actor.user.name" ORDER BY event_time_ms DESC) = 1"#,
            r#"WITH enc AS (SELECT * FROM ocsf_events WHERE "process.cmd_line" LIKE '%-enc%'), users AS (SELECT DISTINCT "actor.user.name" AS u FROM enc) SELECT e."process.cmd_line" FROM ocsf_events e JOIN users ON e."actor.user.name" = users.u"#,
            r#"SELECT a."device.hostname", b."device.hostname" FROM ocsf_events a JOIN ocsf_events b ON a."actor.user.name" = b."actor.user.name" AND a.event_time_ms < b.event_time_ms"#,
            r#"SELECT p."actor.user.name", count(a.event_time_ms) FROM ocsf_process_activity p LEFT JOIN ocsf_authentication a ON a."user.name" = p."actor.user.name" GROUP BY 1"#,
            r#"SELECT a.event_time_ms FROM ocsf_events a ASOF JOIN ocsf_events b ON a."device.hostname" = b."device.hostname" AND a.event_time_ms >= b.event_time_ms"#,
            r#"SELECT "actor.user.name" FROM ocsf_events e WHERE EXISTS (SELECT 1 FROM ocsf_events x WHERE x."actor.user.name" = e."actor.user.name" AND x."process.cmd_line" LIKE 'whoami%')"#,
            r#"SELECT json_extract_string(raw_event_json, '$.process.cmd_line') AS cmd FROM ocsf_events"#,
            r#"SELECT raw_event_json::JSON ->> '$.device.hostname' AS host, raw_event_json::JSON -> 'process' ->> 'name' AS process FROM ocsf_events"#,
            r#"SELECT json_keys(raw_event_json, '$.process') AS keys, json_array_length(raw_event_json, '$.tags') AS tags FROM ocsf_events"#,
            r#"SELECT unnest(CAST(json_extract(raw_event_json, '$.tags') AS VARCHAR[])) AS tag FROM ocsf_events"#,
            r#"SELECT p.name, p['pid'] FROM (SELECT CAST(json_extract(raw_event_json, '$.process') AS STRUCT(cmd_line VARCHAR, name VARCHAR, pid BIGINT)) AS p FROM ocsf_events)"#,
            r#"SELECT {'user': "actor.user.name", 'host': "device.hostname"} AS who FROM ocsf_events"#,
            r#"SELECT m['jdoe'] FROM (SELECT map_from_entries(list(("actor.user.name", "device.hostname"))) AS m FROM ocsf_events GROUP BY event_time_ms)"#,
            r#"SELECT MAP {'a': 1}['a'] AS one, struct_pack(x := 1).x AS x, [1, 2, 3][1:2] AS part"#,
            r#"SELECT list_filter(string_split("process.cmd_line", ' '), lambda x: starts_with(x, '-')) AS flags FROM ocsf_events"#,
            r#"SELECT list_transform(list_distinct(list("device.hostname")), lambda h: upper(h)) AS hosts FROM ocsf_events"#,
            r#"SELECT [upper(x) FOR x IN string_split("process.cmd_line", ' ') IF length(x) > 2] AS words FROM ocsf_events"#,
            r#"SELECT string_agg("process.name", ', ' ORDER BY event_time_ms) AS chain, arg_max("process.cmd_line", event_time_ms) AS last FROM ocsf_events GROUP BY "device.hostname""#,
            r#"SELECT approx_count_distinct("device.hostname"), quantile_cont(length("process.cmd_line"), 0.95), median("process.pid"), stddev("process.pid") FROM ocsf_events"#,
            r#"SELECT round(avg(length("process.cmd_line")), 2) AS size, sum(CASE WHEN severity_id >= 3 THEN 1 ELSE 0 END) AS high FROM ocsf_events"#,
            r#"SELECT "device.hostname", source_type, count(*) FROM ocsf_events GROUP BY GROUPING SETS (("device.hostname"), (source_type), ())"#,
            r#"SELECT "device.hostname", count(*) FILTER (WHERE source_type = 'windows_sysmon') AS sysmon, count(*) FILTER (WHERE source_type <> 'windows_sysmon') AS other FROM ocsf_events GROUP BY 1"#,
            r#"SELECT coalesce("user.name", "actor.user.name", 'unknown') AS account, nullif("device.hostname", '') AS host FROM ocsf_events"#,
            r#"SELECT split_part("src_endpoint.ip", '.', 1) || '.' || split_part("src_endpoint.ip", '.', 2) AS net, count(*) FROM ocsf_events GROUP BY net"#,
            r#"SELECT md5("process.cmd_line") AS m, sha256("process.cmd_line") AS s, levenshtein("process.name", 'powershel1.exe') AS distance FROM ocsf_events"#,
            r#"SELECT COLUMNS('.*hostname') FROM ocsf_events"#,
            r#"SELECT * EXCLUDE (raw_event_json) REPLACE (upper(source_type) AS source_type) FROM ocsf_events"#,
            r#"WITH RECURSIVE hours(h) AS (SELECT 0 UNION ALL SELECT h + 1 FROM hours WHERE h < 23) SELECT h, count(event_time_ms) FROM hours LEFT JOIN ocsf_events ON hour(epoch_ms(event_time_ms)) = h GROUP BY h"#,
            "SELECT unnest(range(0, len(message) - 1)) AS i FROM ocsf_events",
            "SELECT unnest(range(0, least(class_uid, 1000))) AS i FROM ocsf_events",
            "SELECT unnest(range(10, -10, -2)) AS i",
            "SELECT count(*) FROM (SELECT unnest(range(0, 50000)) AS i)",
            "SELECT list_transform(range(0, 24), lambda h: h * 2) AS hours",
            "SELECT list_transform([1, 255], lambda b: lpad(hex(b), 2, '0')) AS bytes",
            r#"SELECT "process.name", repeat('*', least(count(*), 50)) AS bar FROM ocsf_events GROUP BY 1"#,
            r#"SELECT rpad("process.name", 30, ' ') || lpad(CAST(count(*) AS VARCHAR), 8, ' ') AS line FROM ocsf_events GROUP BY "process.name""#,
            "SELECT unnest(generate_series(now()::TIMESTAMP - INTERVAL '1 day', now()::TIMESTAMP, INTERVAL '1 hour')) AS h",
            "SELECT unnest(generate_series(DATE '2026-01-01', DATE '2026-02-01', INTERVAL 1 DAY)) AS d",
            "SELECT unnest(generate_series(now()::TIMESTAMP - INTERVAL 1 HOUR, now()::TIMESTAMP, to_minutes(5))) AS m",
            "SELECT unnest(generate_series(now()::TIMESTAMP - INTERVAL '10 minutes', now()::TIMESTAMP, INTERVAL '1 second')) AS s",
            "SELECT unnest(generate_series(now()::TIMESTAMP - INTERVAL 10 MINUTE, now()::TIMESTAMP, INTERVAL 10 SECOND)) AS s",
            "SELECT unnest(generate_series(TIMESTAMP '2026-01-01 10:00:00', TIMESTAMP '2026-01-01 10:10:00', INTERVAL '1 second')) AS s",
            "SELECT unnest(generate_series(date_trunc('minute', now()::TIMESTAMP) - INTERVAL '10 minutes', now()::TIMESTAMP, INTERVAL '10 seconds')) AS s",
            "SELECT unnest(range(CAST(now() AS TIMESTAMP) - INTERVAL 1 MINUTE, CAST(now() AS TIMESTAMP), INTERVAL 500 MILLISECONDS)) AS s",
            "SELECT unnest(generate_series(epoch_ms(min(event_time_ms)), epoch_ms(max(event_time_ms)), INTERVAL 1 MINUTE)) AS m FROM ocsf_events",
            r#"SELECT r.day, count(e.event_time_ms) FROM (SELECT unnest(range(0, 7)) AS day) r LEFT JOIN ocsf_events e ON e.class_uid = r.day GROUP BY 1"#,
            r#"SELECT "actor.user.name" FROM ocsf_events WHERE "process.name" = 'powershell.exe' INTERSECT SELECT "actor.user.name" FROM ocsf_events WHERE "process.cmd_line" LIKE 'whoami%'"#,
            r#"SELECT printf('%s@%s', "actor.user.name", "device.hostname") AS who, format('{:>10}', "process.name") AS name, repeat('*', 5) AS bar FROM ocsf_events"#,
            r#"SELECT TRY_CAST("dst_endpoint.port" AS INTEGER) BETWEEN 1 AND 1024 AS low_port, typeof(severity_id) FROM ocsf_events"#,
            // Calls written after the column, and `user` as a name.
            r#"SELECT "process.name".lower() AS name, "actor.user.name".upper().substr(1, 3) AS who FROM ocsf_events"#,
            r#"SELECT "process.cmd_line".string_split(' ').list_filter(lambda x: x <> '') AS words FROM ocsf_events"#,
            r#"SELECT user, count(*) FROM (SELECT "actor.user.name" AS user FROM ocsf_events) GROUP BY user"#,
            r#"SELECT "actor.user.name" AS user, count(*) AS n FROM ocsf_events GROUP BY user ORDER BY user"#,
            // Alert texts.
            r#"SELECT printf('CVE-2026-31337 host=%s', "device.hostname") FROM ocsf_events"#,
            r#"SELECT format('Alert on port 54321: {}', "src_endpoint.ip") FROM ocsf_events"#,
            r#"SELECT printf('since 20260101: %s', message) FROM ocsf_events"#,
            r#"SELECT printf('%-20s %5d', "process.name", count(*)) AS line FROM ocsf_events GROUP BY "process.name""#,
            r#"SELECT format('{1} on {0}', "device.hostname", "actor.user.name") AS text FROM ocsf_events"#,
            // Dashboards.
            r#"SELECT time_bucket(INTERVAL '1 hour', epoch_ms(event_time_ms)) AS bucket, severity_id, count(*) AS n FROM ocsf_events WHERE event_time_ms >= epoch_ms(TIMESTAMP '2026-01-01 00:00:00') GROUP BY ALL ORDER BY bucket"#,
            r#"SELECT count(*) AS total, count(DISTINCT "device.hostname") AS hosts, count(DISTINCT "actor.user.name") AS users FROM ocsf_events"#,
            r#"WITH hours AS (SELECT unnest(generate_series(date_trunc('hour', now()::TIMESTAMP) - INTERVAL 1 DAY, now()::TIMESTAMP, INTERVAL 1 HOUR)) AS h) SELECT h, count(e.event_time_ms) AS n FROM hours LEFT JOIN ocsf_events e ON date_trunc('hour', epoch_ms(e.event_time_ms)) = h GROUP BY h ORDER BY h"#,
            r#"SELECT "process.name", count(*) AS n, round(100.0 * count(*) / sum(count(*)) OVER (), 1) AS percent FROM ocsf_events GROUP BY 1 ORDER BY n DESC LIMIT 20"#,
            r#"SELECT dayname(epoch_ms(event_time_ms)) AS day, hour(epoch_ms(event_time_ms)) AS hour, count(*) AS n FROM ocsf_events GROUP BY ALL"#,
            r#"SELECT "dst_endpoint.port", count(*) FROM ocsf_network_activity WHERE "dst_endpoint.port" IN (22, 3389, 445) GROUP BY 1"#,
            // Hunts.
            r#"SELECT "user.name", "src_endpoint.ip", count(*) FILTER (WHERE status_id = 2) AS failed, count(*) FILTER (WHERE status_id = 1) AS ok FROM ocsf_authentication GROUP BY ALL HAVING count(*) FILTER (WHERE status_id = 2) >= 10 AND count(*) FILTER (WHERE status_id = 1) > 0"#,
            r#"WITH s AS (SELECT "actor.user.name" AS u, event_time_ms, lag(event_time_ms) OVER (PARTITION BY "actor.user.name" ORDER BY event_time_ms) AS p FROM ocsf_events), n AS (SELECT *, sum(CASE WHEN p IS NULL OR event_time_ms - p > 1800000 THEN 1 ELSE 0 END) OVER (PARTITION BY u ORDER BY event_time_ms) AS session FROM s) SELECT u, session, count(*) AS events, max(event_time_ms) - min(event_time_ms) AS length FROM n GROUP BY ALL"#,
            r#"SELECT "query.hostname", length("query.hostname") AS size, "src_endpoint.ip" FROM ocsf_dns_activity WHERE length("query.hostname") > 50 ORDER BY size DESC LIMIT 50"#,
            r#"SELECT "src_endpoint.ip", "dst_endpoint.ip", stddev(gap) / avg(gap) AS jitter FROM (SELECT "src_endpoint.ip", "dst_endpoint.ip", event_time_ms - lag(event_time_ms) OVER (PARTITION BY "src_endpoint.ip", "dst_endpoint.ip" ORDER BY event_time_ms) AS gap FROM ocsf_network_activity) GROUP BY 1, 2 HAVING count(gap) > 20"#,
            r#"SELECT "process.name", count(DISTINCT "device.hostname") AS hosts FROM ocsf_process_activity GROUP BY 1 HAVING count(DISTINCT "device.hostname") = 1"#,
            r#"SELECT k, count(*) FROM (SELECT unnest(json_keys(raw_event_json)) AS k FROM ocsf_events) GROUP BY k ORDER BY k"#,
            r#"SELECT k, json_extract_string(j, '$.' || k) AS v FROM (SELECT raw_event_json AS j, unnest(json_keys(raw_event_json)) AS k FROM ocsf_events) WHERE k = 'message'"#,
            r#"SELECT * FROM ocsf_events WHERE json_extract_string(raw_event_json, '$.device.hostname') IN ('ws-1', 'ws-2') AND epoch_ms(event_time_ms) BETWEEN DATE'2026-01-01' AND now()::TIMESTAMP ORDER BY event_time_ms DESC LIMIT 100"#,
            r#"SELECT bar(count(*), 0, 10, 20) AS chart, mode("process.name") AS usual, entropy("process.name") AS spread FROM ocsf_events"#,
        ].map(str::to_string));
        assert!(queries.len() >= 90);
        // Every server size: 256 MiB, up to 2 GiB, and more.
        for memory in [256, 512, 1_024, 2_048, 16_384] {
            let parser = nano_spool::query::sql_ast::SqlParser::for_memory(memory);
            for sql in &queries {
                let checked = check_sql_relations_on(&parser, sql);
                assert!(checked.is_ok(), "{memory} MiB: {}: {checked:?}", &sql[..sql.len().min(200)]);
            }
        }
        let failed: Vec<String> = queries
            .iter()
            .filter_map(|sql| {
                execute_sandboxed_duckdb_sql_sync(
                    &backend,
                    sql,
                    None,
                    &ScopeSet::unrestricted(),
                    &AgentLaneQuota::default(),
                    1_000,
                    &AgentLaneCancelToken::new(),
                )
                .err()
                .map(|e| format!("{}\n   {e}", &sql[..sql.len().min(200)]))
            })
            .collect();
        assert!(failed.is_empty(), "{} failed:\n{}", failed.len(), failed.join("\n"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The SQL this repo gives to people and models as examples passes its own guard and runs.
    #[test]
    fn documented_sql_examples_pass_the_guard() {
        let coverage = LiveTimeCoverage {
            min_event_time_ms: None,
            max_event_time_ms: None,
            min_time: None,
            max_time: None,
            incomplete: false,
        };
        let pack = build_ocsf_1_10_skill_pack(&[], &[], &coverage, &AgentLaneQuota::default());
        let mut examples: Vec<String> = pack
            .examples
            .into_iter()
            .filter(|example| example.mode == "sql")
            .map(|example| example.query)
            .collect();
        assert!(examples.len() >= 4);
        // Shapes the hunt agent's prompt teaches.
        examples.extend(
            [
                "LOWER(\"actor.user.name\")",
                "COUNT(DISTINCT \"device.hostname\")",
                "COUNT(*) FILTER (WHERE status_id = 2)",
                "DATE_TRUNC('hour', CAST(timestamp AS TIMESTAMP))",
                "AVG(LENGTH(\"query.hostname\"))",
                "ARG_MIN(id, timestamp)",
                // The function list of the advanced SQL prompt.
                "date_diff('hour', TRY_CAST(timestamp AS TIMESTAMP), now()::TIMESTAMP)",
                "quantile_cont(severity_id, 0.95)",
                "list(source_type)",
                "string_agg(source_type, ', ')",
                "unnest([1, 2])",
            ]
            .map(|call| format!("SELECT {call} AS x FROM ocsf_events")),
        );
        let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        for (file, at_least) in [
            ("skills/nano-agentlane/SKILL.md", 3),
            ("nanosiem-melod/src/melod/query_prompts/advanced_sql.rs", 2),
        ] {
            // The open source tree may leave these out.
            let Ok(text) = std::fs::read_to_string(repo.join(file)) else {
                continue;
            };
            // That file also holds the prompt for ClickHouse, which has its own SQL.
            let text = text.split_once("## DuckDB SQL Features").map_or(text.as_str(), |(_, duckdb)| duckdb);
            let text = text.replace("{{logs_table}}", "ocsf_events");
            let before = examples.len();
            examples.extend(
                text.split("```sql\n")
                    .skip(1)
                    .filter_map(|rest| rest.split("```").next())
                    .filter(|sql| sql.contains("FROM ocsf_events") || sql.contains("FROM ocsf_process_activity") || sql.contains("FROM ocsf_detection_finding"))
                    .filter(|sql| !sql.contains("toStartOf") && !sql.contains("JSONExtract"))
                    .map(str::to_string),
            );
            assert!(examples.len() - before >= at_least, "{file}");
        }
        // Also with the smallest parser budget a container can get.
        let smallest = nano_spool::query::sql_ast::SqlParser::for_memory(256);
        for sql in &examples {
            let checked = validate_agentlane_sql(sql);
            assert!(checked.is_ok(), "{sql}: {checked:?}");
            let checked = check_sql_relations_on(&smallest, sql.trim().trim_end_matches(';'));
            assert!(checked.is_ok(), "{sql}: {checked:?}");
        }
        let (dir, backend) = one_segment_backend(
            "examples",
            vec![("edr_process_ocsf", json!({ "class_uid": 1007, "message": "example" }))],
        );
        for sql in &examples {
            let ran = execute_sandboxed_duckdb_sql_sync(
                &backend,
                sql.trim().trim_end_matches(';'),
                None,
                &ScopeSet::unrestricted(),
                &AgentLaneQuota::default(),
                100,
                &AgentLaneCancelToken::new(),
            );
            assert!(ran.is_ok(), "{sql}: {:?}", ran.err());
        }
        let _ = std::fs::remove_dir_all(&dir);
        let longest = examples.iter().map(String::len).max();
        println!("{} documented examples, longest {longest:?} bytes", examples.len());
    }

    /// The SQL text nano's own compiler makes from an nPL query. nano runs it without the guard;
    /// here it stands for the size of a real query.
    fn generated_sql(npl: &str) -> Option<String> {
        use nano_spool::query::gear2_duckdb::{compile_stages_to_duckdb_sql, filter_expr_to_duckdb_sql};
        let now = Utc::now();
        let range = TimeRangeInput::new(now - ChronoDuration::hours(1), now);
        let compiled = super::super::adapter::compile_core_query_with_dataset(
            npl,
            None,
            Some(&range),
            now.timestamp_millis(),
        )
        .ok()?;
        let mut columns: BTreeSet<String> = compiled.plan.required_columns.clone();
        columns.insert("event_time_ms".to_string());
        let columns: Vec<String> = columns.into_iter().collect();
        let filter = filter_expr_to_duckdb_sql(&compiled.plan.scan_filter).ok()?;
        let stages = compile_stages_to_duckdb_sql("_hits", &columns, &compiled.plan.stages).ok()?;
        let list = columns.iter().map(|c| format!("\"{c}\"")).collect::<Vec<_>>().join(", ");
        Some(format!(
            "SELECT * FROM (SELECT {list} FROM _scan WHERE {filter}) AS _hits_source, ({}) AS result",
            stages.trim_end_matches(';')
        ))
    }

    /// The memory for checking a query is smallest on a 256 MiB container (4 MiB) and grows to
    /// 6 MiB at 512 MiB. Normal work fits the smallest one.
    ///
    /// `NANO_QUERY_CORPUS` names a file with one JSON object per line (`name`, `npl` or `sql`) to
    /// check content that lives in other repositories too.
    #[test]
    fn normal_queries_fit_the_smallest_parser_budget() {
        use nano_spool::query::sql_ast::SqlParser;
        let smallest = SqlParser::for_memory(256);
        let tree_bytes = |sql: &str| {
            smallest.with_select_tree(sql, |tree| serde_json::to_string(tree).unwrap().len())
        };
        let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut content: Vec<(String, String)> = Vec::new();
        if let Ok(rules) = std::fs::read_to_string(repo.join("benchmarks/public/detections/rules.json")) {
            let rules: Value = serde_json::from_str(&rules).unwrap();
            for rule in rules["rules"].as_array().unwrap() {
                let text = |key: &str| rule[key].as_str().unwrap().to_string();
                content.push((text("name"), text("query")));
            }
            assert!(content.len() >= 100);
        }
        let mut written: Vec<(String, String)> = Vec::new();
        if let Ok(file) = std::env::var("NANO_QUERY_CORPUS") {
            for line in std::fs::read_to_string(file).unwrap().lines() {
                let item: Value = serde_json::from_str(line).unwrap();
                let name = item["name"].as_str().unwrap().to_string();
                match (item["npl"].as_str(), item["sql"].as_str()) {
                    (Some(npl), _) => content.push((name, npl.to_string())),
                    (_, Some(sql)) => written.push((name, sql.to_string())),
                    _ => panic!("{line}"),
                }
            }
        }
        let total = content.len();
        let mut skipped = Vec::new();
        let mut compiled = BTreeSet::new();
        for (name, npl) in content {
            match generated_sql(&npl) {
                Some(sql) => {
                    compiled.insert(name.clone());
                    written.push((name, sql));
                }
                None => skipped.push(name),
            }
        }
        written.sort_by_key(|(_, sql)| std::cmp::Reverse(sql.len()));
        let mut sizes = Vec::new();
        let mut over = Vec::new();
        for (name, sql) in &written {
            match tree_bytes(sql) {
                Ok(tree) => sizes.push((tree, sql.len(), name)),
                // nano runs the SQL it compiles without this guard, so this is only a measure.
                Err(_) if compiled.contains(name) => over.push((sql.len(), name)),
                Err(e) => panic!("{name}: {e} ({} bytes)\n{sql}", sql.len()),
            }
        }
        sizes.sort_by_key(|(tree, _, _)| std::cmp::Reverse(*tree));
        println!("{} of {total} nPL queries compiled; skipped: {skipped:?}", total - skipped.len());
        println!("tree over 4 MiB: {} compiled queries, the smallest {:?}", over.len(), over.iter().min());
        for memory in [1_024, 16_384] {
            let parser = SqlParser::for_memory(memory);
            let refused = written.iter().filter(|(_, sql)| parser.with_select_tree(sql, |_| ()).is_err());
            println!("refused with {memory} MiB of memory: {} compiled queries", refused.count());
        }
        let fitting = sizes.iter().filter(|(_, text, _)| *text <= MAX_SQL_LENGTH_BYTES);
        println!("tree of the largest within the text limit: {:?}", fitting.max_by_key(|(tree, ..)| *tree));
        for (tree, text, name) in sizes.iter().take(10) {
            println!("tree {tree:>7}  sql {text:>6}  {name}");
        }

        let ips = |n: usize| {
            let list = (0..n)
                .map(|i| format!("'10.{}.{}.{}'", i / 62_500, i / 250 % 250, i % 250))
                .collect::<Vec<_>>();
            format!("SELECT count(*) FROM ocsf_events WHERE \"src_endpoint.ip\" IN ({})", list.join(", "))
        };
        let hashes = |n: usize| {
            let list = (0..n).map(|i| format!("'{i:064x}'")).collect::<Vec<_>>();
            format!("SELECT count(*) FROM ocsf_events WHERE \"file.hashes.sha256\" IN ({})", list.join(", "))
        };
        let ors = |n: usize| {
            let terms = (0..n)
                .map(|i| format!("lower(\"process.cmd_line\") LIKE '%tool{i}%'"))
                .collect::<Vec<_>>();
            format!("SELECT count(*) FROM ocsf_process_activity WHERE {}", terms.join(" OR "))
        };
        let columns = |n: usize| {
            let list = (0..n).map(|i| format!("\"user.name\" AS c{i}")).collect::<Vec<_>>();
            format!("SELECT {} FROM ocsf_events", list.join(", "))
        };
        for (what, sql) in [("1,000 addresses", ips(1_000)), ("200 OR terms", ors(200))] {
            let accepted = check_sql_relations_on(&smallest, &sql);
            assert!(accepted.is_ok(), "{what}: {accepted:?}");
            println!("{what}: sql {}, tree {}", sql.len(), tree_bytes(&sql).unwrap());
        }
        let shapes: [(&str, &dyn Fn(usize) -> String); 4] =
            [("addresses", &ips), ("hashes", &hashes), ("OR terms", &ors), ("columns", &columns)];
        for (what, build) in shapes {
            for memory in [256, 1_024, 16_384] {
                let parser = SqlParser::for_memory(memory);
                let fits = |n: usize| {
                    let sql = build(n);
                    sql.len() <= MAX_SQL_LENGTH_BYTES && check_sql_relations_on(&parser, &sql).is_ok()
                };
                let (mut low, mut high) = (1, 5_000);
                while high - low > 1 {
                    let middle = (low + high) / 2;
                    if fits(middle) { low = middle } else { high = middle }
                }
                println!("{memory} MiB of memory: up to {low} {what}, sql {} bytes", build(low).len());
            }
        }
        // More text than any query may have, whatever the memory: refused with advice.
        let refused = validate_agentlane_sql(&ips(10_000)).unwrap_err().to_string();
        assert!(refused.contains("32768 bytes") && refused.contains("IN lists"), "{refused}");
    }

    /// "Too large" and "busy" are told apart all the way to the API error.
    #[test]
    fn refusals_say_what_to_do() {
        use nano_spool::query::sql_ast::SqlParser;
        let small = SqlParser::for_memory(256);
        let dense = format!("SELECT {}", vec!["[[1]]"; 500].join(","));
        let refused = check_sql_relations_on(&small, &dense).unwrap_err();
        assert!(matches!(refused, AgentLaneError::SqlRejected(_)));
        assert!(refused.to_string().contains("split it into several queries"), "{refused}");

        let busy = AgentLaneError::SqlCheckerBusy;
        assert!(busy.to_string().contains("again in a few seconds"));
        let busy = crate::handlers::search::agentlane_search_error(busy, false);
        assert!(matches!(busy, crate::error::SearchError::AdmissionDenied(_)), "{busy:?}");
    }

    /// Several requests at once share the one parser, and all of them succeed.
    #[tokio::test]
    async fn many_different_queries_at_once_are_all_checked() {
        let checks = (0..64).map(|i| async move {
            let list = (0..500).map(|n| format!("'10.9.{i}.{n}'")).collect::<Vec<_>>().join(", ");
            let sql = format!("SELECT count(*) FROM ocsf_events WHERE \"src_endpoint.ip\" IN ({list})");
            ValidatedAgentLaneSql::check(&sql).await.map(|_| ())
        });
        for result in futures::future::join_all(checks).await {
            assert!(result.is_ok(), "{result:?}");
        }
    }

    /// `user` may be a column. Without one it is a fixed word that says nothing about nano.
    #[test]
    fn bare_user_is_only_a_static_name() {
        let (dir, backend) = one_segment_backend(
            "bare_user",
            vec![("edr_process_ocsf", json!({ "class_uid": 1007, "message": "m", "actor": { "user": { "name": "jdoe" } } }))],
        );
        for (sql, expected) in [
            ("SELECT user AS v FROM ocsf_events", "duckdb"),
            ("SELECT v FROM (SELECT user AS v FROM (SELECT \"actor.user.name\" AS user FROM ocsf_events))", "jdoe"),
        ] {
            let out = execute_sandboxed_duckdb_sql_sync(
                &backend,
                sql,
                None,
                &ScopeSet::unrestricted(),
                &AgentLaneQuota::default(),
                10,
                &AgentLaneCancelToken::new(),
            )
            .expect(sql);
            assert_eq!(out.rows[0]["v"], json!(expected), "{sql}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The rate limit counts refused SQL, and a caller over it never reaches the checker.
    /// Permissions are checked for every way in, with one text.
    #[tokio::test]
    async fn limits_come_before_the_checker_and_permissions_after_it() {
        let (dir, backend) = one_segment_backend(
            "order",
            vec![("edr_process_ocsf", json!({ "class_uid": 1007, "message": "m" }))],
        );
        let exec = AgentLaneExecutor::new(AgentLaneQuota {
            max_queries_per_minute: 3,
            ..AgentLaneQuota::default()
        });
        let run = |who: &'static str, sql: &str, scope: ScopeSet| {
            let req = AgentLaneSqlRequest { sql: sql.to_string(), time_range: None, limit: None };
            let (exec, backend) = (&exec, &backend);
            async move { exec.execute_sql(backend, who, &req, &scope).await }
        };
        for i in 0..3 {
            let refused = run("a", &format!("SELECT getenv('{i}')"), ScopeSet::unrestricted()).await;
            assert!(matches!(refused, Err(AgentLaneError::SqlRejected(_))), "{refused:?}");
        }
        let limited = run("a", "SELECT getenv('4')", ScopeSet::unrestricted()).await;
        assert!(matches!(limited, Err(AgentLaneError::RateLimited { .. })), "{limited:?}");
        assert_eq!(exec.stats().rejected_sql, 3);
        assert_eq!(exec.stats().active_queries, 0);

        let no_detections = ScopeSet::unrestricted().with_signals_denied(true);
        for (scope, sql, text) in [
            (
                no_detections,
                "SELECT count(*) FROM ocsf_detection_finding",
                "Permission 'detections:view' is required to query ocsf_detection_finding",
            ),
            (
                ScopeSet::unrestricted(),
                "SELECT count(*) FROM entity_directory_leases",
                "Permission 'enrichments:view' is required to query entity_directory_leases or entity_directory_sensors",
            ),
        ] {
            match run("b", sql, scope).await {
                Err(e @ AgentLaneError::PermissionDenied(_)) => assert_eq!(e.to_string(), text),
                other => panic!("{sql}: {other:?}"),
            }
        }
        assert!(run("b", "SELECT count(*) FROM ocsf_events", ScopeSet::unrestricted()).await.is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// One caller who keeps sending the largest refused queries does not make others wait.
    #[tokio::test(flavor = "multi_thread")]
    async fn refused_queries_of_one_caller_do_not_slow_the_others() {
        let exec = Arc::new(AgentLaneExecutor::with_global_concurrency(
            AgentLaneQuota { max_concurrent_queries: 16, ..AgentLaneQuota::default() },
            32,
        ));
        let check = move |who: &'static str, sql: String| {
            let exec = Arc::clone(&exec);
            async move { exec.check_sql(who, &sql, &ScopeSet::unrestricted(), false).await }
        };
        let flood: Vec<_> = (0..12)
            .map(|sender| {
                let check = check.clone();
                tokio::spawn(async move {
                    for i in 0.. {
                        let _ = check("noisy", format!("SELECT {}{sender}{i}", "a,".repeat(4_990))).await;
                        tokio::task::yield_now().await;
                    }
                })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(100)).await;
        for i in 0..4 {
            let started = Instant::now();
            let checked = check("quiet", format!("SELECT {i} FROM ocsf_events")).await;
            assert!(checked.is_ok(), "{checked:?} after {:?}", started.elapsed());
        }
        for one in flood {
            one.abort();
        }
    }

    /// One request asks several questions about its SQL; the parser runs once.
    #[test]
    fn sql_is_parsed_once_per_request() {
        let sql = "SELECT count(*) AS parsed_once FROM ocsf_dns_activity";
        let first = ValidatedAgentLaneSql::parse(sql).unwrap();
        validate_agentlane_sql(sql).unwrap();
        assert!(!sql_references_detection_finding(sql).unwrap());
        assert!(!sql_references_entity_directory(sql).unwrap());
        assert!(Arc::ptr_eq(&first, &ValidatedAgentLaneSql::parse(sql).unwrap()));
    }

    #[test]
    fn column_search_stops_at_the_limit() {
        let names: Vec<String> = (0..MAX_EXTRA_DYNAMIC_COLUMNS + 50).map(|i| format!("f{i}")).collect();
        let payload = Value::Object(names.iter().map(|n| (n.clone(), json!(1))).collect());
        let mut unproven: Vec<&str> = names.iter().map(String::as_str).collect();
        let mut extra = BTreeSet::new();
        prove_columns(&mut unproven, &mut extra, &payload);
        assert_eq!(extra.len(), MAX_EXTRA_DYNAMIC_COLUMNS);
        assert!(unproven.is_empty(), "later events are not searched");

        let mut unproven = vec!["f1", "missing"];
        let mut extra = BTreeSet::new();
        prove_columns(&mut unproven, &mut extra, &payload);
        assert_eq!(unproven, ["missing"]);
    }

    fn erase(tenant: &str, subject: &str) -> ErasureRules {
        (
            vec![nanosiem_core::search::external_executor::GdprTombstone {
                tenant_id: tenant.to_string(),
                subject_identifier: subject.to_string(),
                subject_hash: None,
                subject_type: "username".to_string(),
                request_id: uuid::Uuid::now_v7(),
            }],
            None,
        )
    }

    /// A store with one hot segment per tenant and one of tenant `cold` in cold storage.
    fn three_tenant_backend(prefix: &str) -> (PathBuf, Arc<NanoOcsfBackend>) {
        use nano_spool::storage::{
            run_cold_tier_cycle_coordinated, ColdTierConfig, ColdTierFormat, ColdTierOptions,
            LiveOcsfStore, TIER_L2,
        };
        let dir = make_temp_dir(prefix);
        let now_ms = Utc::now().timestamp_millis();
        let coord = ManifestCoordinator::open(&dir).unwrap();
        for (seq, (tenant, tier, age_ms)) in
            [("acme", "l0", 60_000), ("globex", "l0", 90_000), ("cold", TIER_L2, 10 * 86_400_000)]
                .into_iter()
                .enumerate()
        {
            let ts = now_ms - age_ms;
            // Each event claims to belong to another tenant.
            let payload = json!({
                "class_uid": 1007,
                "tenant_id": "default",
                "metadata": { "tenant_uid": "default" },
                "message": format!("logon by {tenant}.person"),
                "actor": { "user": { "name": format!("{tenant}.person") } },
                "unmapped": { format!("{tenant}.person"): "seen" }
            });
            let name = format!("{tenant}.seg");
            let (meta, _) = write_segment_atomic_with_sidecar(
                &dir.join(&name),
                vec![OcsfRecord {
                    id: mint_uuidv8(ts, 1007, 1, seq as u64 + 1),
                    event_time_ms: ts,
                    ingest_time_ms: ts,
                    class_uid: 1007,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: deterministic_source_type_id("edr_process_ocsf"),
                    source_type: "edr_process_ocsf".to_string(),
                    wire_bytes: 200,
                    payload,
                    matched_rule_ids: Vec::new(),
                }],
                WriterConfig {
                    segment_id: tenant.into(),
                    tenant_id: tenant.into(),
                    ..Default::default()
                },
            )
            .unwrap();
            coord
                .commit_segment(ManifestSegmentEntry::from_meta(&meta, name, tier), None)
                .unwrap();
        }
        let cfg = ColdTierConfig::local(&dir.join("bucket"), 7, 90).with_format(ColdTierFormat::Parquet);
        std::fs::create_dir_all(dir.join("bucket")).unwrap();
        let bucket = cfg.build_object_store().unwrap().unwrap();
        let moved = run_cold_tier_cycle_coordinated(
            &coord,
            &cfg,
            bucket.as_ref(),
            &ColdTierOptions::from_config(&cfg, 0),
            now_ms,
        )
        .unwrap();
        assert_eq!(moved.segments_tiered, 1);
        let store = Arc::new(LiveOcsfStore::open_with_cold_tier(&dir, cfg).unwrap());
        (dir, Arc::new(NanoOcsfBackend::from_store(store)))
    }

    fn run_with_erasures(
        backend: &NanoOcsfBackend,
        sql: &str,
        rules: impl Fn(&str) -> Option<ErasureRules> + Send + 'static,
    ) -> SqlExecOutput {
        execute_sandboxed_duckdb_sql_sync_with_erasures(
            backend,
            sql,
            None,
            &ScopeSet::unrestricted(),
            &AgentLaneQuota::default(),
            100,
            &AgentLaneCancelToken::new(),
            false,
            TenantErasures::new(rules),
        )
        .expect("sql")
    }

    /// A caller without a tenant gets each tenant's own erasures, chosen by where the event is
    /// stored and not by a tenant name inside it, in hot and cold storage.
    #[test]
    fn erasures_follow_the_stored_tenant() {
        let (dir, backend) = three_tenant_backend("erase");
        let own_rules = |tenant: &str| Some(erase(tenant, &format!("{tenant}.person")));
        for sql in [
            "SELECT * FROM ocsf_events",
            "SELECT \"actor.user.name\" AS u, message, raw_event_json FROM ocsf_events",
            "SELECT upper(\"actor.user.name\") AS u, reverse(message) AS m FROM ocsf_events",
            "SELECT json_keys(raw_event_json, '$.unmapped') AS k FROM ocsf_events",
            // Put together again from pieces after the event was cleaned.
            "SELECT split_part(message, ' ', 3) || '' AS u FROM ocsf_events",
        ] {
            let out = run_with_erasures(&backend, sql, own_rules);
            assert_eq!(out.rows.len(), 3, "{sql}");
            let shown = serde_json::to_string(&out.rows).unwrap().to_lowercase();
            for tenant in ["acme", "globex", "cold"] {
                let name = format!("{tenant}.person");
                let reversed: String = name.chars().rev().collect();
                assert!(!shown.contains(&name) && !shown.contains(&reversed), "{sql}: {shown}");
            }
        }
        // SQL sees no trace of the name either.
        for predicate in [
            "\"actor.user.name\" LIKE '%.person'",
            "contains(raw_event_json, 'person')",
            "md5(\"actor.user.name\") IN (md5('acme.person'), md5('globex.person'), md5('cold.person'))",
        ] {
            let sql = format!("SELECT count(*) AS n FROM ocsf_events WHERE {predicate}");
            assert_eq!(run_with_erasures(&backend, &sql, own_rules).rows[0]["n"], json!(0), "{predicate}");
        }
        // One tenant's rule does not touch the events of another before SQL runs.
        let out = run_with_erasures(
            &backend,
            "SELECT count(*) AS n FROM ocsf_events WHERE \"actor.user.name\" = 'globex.person'",
            |_| Some(erase("acme", "acme.person")),
        );
        assert_eq!(out.rows[0]["n"], json!(1));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Rows whose erasures cannot be read stay out, and the answer says that it is partial.
    #[test]
    fn unknown_erasures_keep_that_tenants_rows_out() {
        let (dir, backend) = three_tenant_backend("erase_down");
        for down in ["acme", "globex", "cold"] {
            let out = run_with_erasures(
                &backend,
                "SELECT \"actor.user.name\" AS u FROM ocsf_events",
                move |tenant| (tenant != down).then(|| (Vec::new(), None)),
            );
            assert_eq!(out.rows.len(), 2, "{down}");
            assert!(!serde_json::to_string(&out.rows).unwrap().contains(down));
            assert!(
                out.warnings.iter().any(|w| w.code == "PARTIAL_RESULTS_DEGRADED"),
                "{down}: {:?}",
                out.warnings
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// f262 for cold storage: a cold segment that holds several tenants gives a tenant-bound
    /// caller no numbers from its header.
    #[test]
    fn f262_cold_segment_shared_between_tenants_shows_no_numbers() {
        let (dir, backend) = three_tenant_backend("cold_shared");
        let mut snap = backend.store().snapshot().as_ref().clone();
        let mut cold = snap.cold_segments[0].clone();
        let total_rows = |snap: &LiveStoreSnapshot, tenant: Option<&str>| {
            let rbac = RbacScope { tenant_id: tenant.map(str::to_string), ..Default::default() };
            let mut inventory = LiveInventory::default();
            inventory.add_snapshot(snap, &rbac, &ScopeSet::unrestricted());
            inventory.total.rows
        };
        snap.segments = Vec::new();
        cold.row_count = 700;
        cold.source_type_counts = cold.source_type_counts.keys().map(|k| (k.clone(), 700)).collect();
        cold.tenant_ids = vec!["cold".to_string()];
        snap.cold_segments = vec![cold.clone()];
        assert_eq!(total_rows(&snap, Some("cold")), 700);
        cold.tenant_ids.push("acme".to_string());
        snap.cold_segments = vec![cold];
        assert_eq!(total_rows(&snap, Some("cold")), 0);
        assert_eq!(total_rows(&snap, None), 700);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// f165: a CTE named like a protected view must not hide that its body reads the real one.
    #[test]
    fn f165_cte_name_cannot_hide_a_protected_view() {
        assert!(sql_references_detection_finding(
            "WITH ocsf_detection_finding AS (SELECT * FROM ocsf_detection_finding) SELECT * FROM ocsf_detection_finding"
        )
        .unwrap());
        assert!(sql_references_entity_directory(
            "WITH entity_directory_leases AS (SELECT * FROM entity_directory_leases) SELECT * FROM entity_directory_leases"
        )
        .unwrap());
        assert!(sql_references_entity_directory(
            "SELECT * FROM (entity_directory_sensors CROSS JOIN ocsf_events)"
        )
        .unwrap());
        // A CTE that only borrows the name reads nothing protected.
        assert!(!sql_references_detection_finding(
            "WITH ocsf_detection_finding AS (SELECT 1 AS x) SELECT * FROM ocsf_detection_finding"
        )
        .unwrap());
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
        let exec = AgentLaneExecutor::new(AgentLaneQuota::custom(2, 60, 2, 120, 128));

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
        let qpm_exec = AgentLaneExecutor::new(AgentLaneQuota::custom(4, 2, 100, 120, 128));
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
        let sem_exec = Arc::new(AgentLaneExecutor::new(AgentLaneQuota::custom(1, 60, 100, 120, 128)));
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
            deep_scan: None,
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
        let mut quota = AgentLaneQuota::custom(2, 2, 100, 120, 128);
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
        // NAN-6308: a user of one tenant runs SQL under the same rule.
        let one_tenant = ScopeSet::unrestricted().with_watch_tenant(Some("acme".into()));
        assert!(sql_scope(one_tenant).signals_denied());
        assert!(!sql_scope(ScopeSet::unrestricted()).signals_denied());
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
            // Not under test: a real query below must finish on a busy host.
            timeout_secs: 120,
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
                "SELECT * FROM ocsf_events AS \"offset\", ocsf_detection_finding"
            )
            .unwrap(),
            "ocsf_detection_finding after AS \"offset\", ... must be detected"
        );
        // Without quotes DuckDB has no such alias: refused as a syntax error, so it never runs.
        assert!(matches!(
            sql_references_detection_finding(
                "SELECT * FROM ocsf_events AS offset, ocsf_detection_finding"
            ),
            Err(AgentLaneError::SqlRejected(_))
        ));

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
        assert!(matches!(denied, Err(AgentLaneError::PermissionDenied(_))));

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
                // NAN-6331: `wkstn-bob` only has this name in it, so its rows stay, masked.
                nanosiem_core::search::external_executor::GdprTombstone {
                    tenant_id: "default".to_string(),
                    subject_identifier: "wkstn".to_string(),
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
            Some("[REDACTED:GDPR]-bob")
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
            Err(AgentLaneError::PermissionDenied(ref m)) if m.contains("enrichments:view")
        ));
        assert!(matches!(
            exec.execute_sql_with_quota(&backend_a, "u1", &req, &ScopeSet::unrestricted(), None).await,
            Err(AgentLaneError::PermissionDenied(ref m)) if m.contains("enrichments:view")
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

    /// NAN-6289: `OCSF_VIEWS` (unified `ocsf_events` + per-class `(name, class_uid)` views)
    /// must stay in exact parity with `nanosiem_core::query::sql_to_npl::{OCSF_EVENTS_ALIASES, OCSF_CLASS_VIEWS}`
    /// so SQL-to-nPL conversions and implicit `class_uid` filters can never drift from DuckDB view DDL.
    #[test]
    fn ocsf_views_match_sql_to_npl_class_uids() {
        use nanosiem_core::query::sql_to_npl::{OCSF_CLASS_VIEWS, OCSF_EVENTS_ALIASES};

        let unified: BTreeSet<&str> = OCSF_VIEWS
            .iter()
            .filter(|v| v.class_uid.is_none())
            .map(|v| v.name)
            .collect();
        assert_eq!(unified, BTreeSet::from(["ocsf_events"]));
        assert!(OCSF_EVENTS_ALIASES.contains(&"ocsf_events"));

        let catalog_class_views: BTreeSet<(&str, u32)> = OCSF_VIEWS
            .iter()
            .filter_map(|v| v.class_uid.map(|uid| (v.name, uid)))
            .collect();
        let sql_to_npl_class_views: BTreeSet<(&str, u32)> =
            OCSF_CLASS_VIEWS.iter().copied().collect();
        assert_eq!(
            catalog_class_views.len(),
            OCSF_CLASS_VIEWS.len(),
            "duplicate entries in OCSF_CLASS_VIEWS"
        );
        assert_eq!(
            catalog_class_views, sql_to_npl_class_views,
            "OCSF_VIEWS (name, class_uid) drifted from sql_to_npl::OCSF_CLASS_VIEWS"
        );
    }
}

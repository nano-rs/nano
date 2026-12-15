// SPDX-License-Identifier: AGPL-3.0-or-later

//! Enrichment data types

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Enrichment source configuration
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow, utoipa::ToSchema)]
pub struct EnrichmentSource {
    pub id: String,
    pub name: String,
    pub source_type: String,
    pub description: Option<String>,
    pub download_url: Option<String>,
    pub last_sync_at: Option<DateTime<Utc>>,
    pub last_sync_status: Option<String>,
    pub last_sync_error: Option<String>,
    pub record_count: i64,
    /// NAN-1124: rows soft-deleted by the reconcile job (push deprovisioning).
    #[sqlx(default)]
    pub deprovisioned_count: i64,
    pub file_hash: Option<String>,
    pub config: serde_json::Value,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Request to create or update an enrichment source
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct EnrichmentSourceConfig {
    pub id: String,
    pub name: String,
    pub source_type: String,
    pub description: Option<String>,
    pub download_url: Option<String>,
    pub config: Option<serde_json::Value>,
    pub enabled: bool,
}

// NAN-1117: the PG-shaped `IpEnrichment` row struct (id/extra/created_at) was
// removed when the IP enrichment payload moved to ClickHouse. NAN-4959 removed
// the CSV-shaped `IpInfoLiteRecord` with the native sync and the air-gap IP
// import; `IpEnrichmentResult` (lookup output) remains.

/// IP enrichment lookup result (for query-time enrichment)
#[derive(Debug, Clone, Serialize, Deserialize, Default, utoipa::ToSchema)]
pub struct IpEnrichmentResult {
    pub source_id: Option<String>,
    pub network: Option<String>,
    pub country: Option<String>,
    pub country_code: Option<String>,
    pub continent: Option<String>,
    pub continent_code: Option<String>,
    pub asn: Option<String>,
    pub as_name: Option<String>,
    pub as_domain: Option<String>,
}

/// Additive IP context enrichment lookup result (`ip_context_trie_dict` / `ip_context_attrs_dict`,
/// migration 205 / Fable P1-9), carrying merged BulkFeed context attributes (e.g. Spur).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct IpContextResult {
    /// Context namespace (e.g. `"spur"`, or `"multi"` when multiple feeds match one CIDR).
    pub namespace: String,
    /// Contributing BulkFeed slug (or comma-joined sorted slugs when multiple feeds match).
    pub slug: String,
    /// Parsed JSON attributes object from `ip_context_attrs_dict.attrs_json`.
    pub attrs: serde_json::Value,
}

/// Sync status for enrichment sources
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SyncStatus {
    Success,
    Failed,
    InProgress,
    /// Queued for an immediate (re)sync. Used to recover a sync orphaned by a
    /// restart (NAN-1280): the prior process was killed mid-sync, so we
    /// re-queue rather than mark it `Failed`.
    Pending,
}

impl std::fmt::Display for SyncStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SyncStatus::Success => write!(f, "success"),
            SyncStatus::Failed => write!(f, "failed"),
            SyncStatus::InProgress => write!(f, "in_progress"),
            SyncStatus::Pending => write!(f, "pending"),
        }
    }
}

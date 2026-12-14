// SPDX-License-Identifier: AGPL-3.0-or-later

//! Request/response types for prevalence endpoints

use nanosiem_core::prevalence::{PrevalenceData, PrevalenceProductState};
use serde::{Deserialize, Serialize};

/// Query parameters for single artifact prevalence endpoints
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct PrevalenceQuery {
    /// Recency window (1h, 24h, 7d, 30d): the artifact must have been seen
    /// inside it. The host count is always the 30-day prevalence baseline.
    pub window: Option<String>,
}

/// Query parameters for rare artifacts endpoint
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct RareArtifactsQuery {
    /// Time window for prevalence calculation
    pub window: Option<String>,
    /// Filter by artifact type (hash, domain, registered_domain, ip, src_ip, web_src_ip, process_name, parent_child_process)
    #[serde(rename = "type")]
    pub artifact_type: Option<String>,
    /// Maximum number of results per page
    pub limit: Option<i64>,
    /// Offset for pagination
    pub offset: Option<i64>,
}

/// Query parameters for new artifacts endpoint
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct NewArtifactsQuery {
    /// ISO 8601 timestamp for "since" filter
    pub since: Option<String>,
    /// Filter by artifact type (hash, domain, registered_domain, ip, src_ip, web_src_ip, process_name, parent_child_process)
    #[serde(rename = "type")]
    pub artifact_type: Option<String>,
    /// Maximum number of results per page
    pub limit: Option<i64>,
    /// Offset for pagination
    pub offset: Option<i64>,
}

/// Query parameters for export endpoint
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct ExportQuery {
    /// Time window for prevalence calculation
    pub window: Option<String>,
    /// Filter by artifact type (hash, domain, registered_domain, ip, src_ip, web_src_ip, process_name, parent_child_process)
    #[serde(rename = "type")]
    pub artifact_type: Option<String>,
    /// Maximum prevalence (host count) to include
    pub max_prevalence: Option<u64>,
    /// Export format (csv, json)
    pub format: Option<String>,
}

/// Request body for bulk prevalence lookup
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct BulkPrevalenceRequest {
    /// List of artifacts to look up
    pub artifacts: Vec<String>,
    /// Recency window (1h, 24h, 7d, 30d; default 24h): the artifact must have
    /// been seen inside it. The host count is always the 30-day prevalence
    /// baseline, the same count `| prevalence enrich=true` reports.
    pub window: Option<String>,
}

/// Request body for query artifacts endpoint
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct QueryArtifactsRequest {
    /// The search query to extract artifacts from
    pub query: String,
    /// Time range for the query
    pub time_range: serde_json::Value,
}

/// Response for query artifacts endpoint
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct QueryArtifactsResponse {
    pub hash_points: Vec<ArtifactPoint>,
    pub domain_points: Vec<ArtifactPoint>,
    #[serde(default)]
    pub ip_points: Vec<ArtifactPoint>,
    #[serde(default)]
    pub registered_domain_points: Vec<ArtifactPoint>,
    #[serde(default)]
    pub src_ip_points: Vec<ArtifactPoint>,
    #[serde(default)]
    pub web_src_ip_points: Vec<ArtifactPoint>,
    #[serde(default)]
    pub process_points: Vec<ArtifactPoint>,
    #[serde(default)]
    pub parent_child_points: Vec<ArtifactPoint>,
    pub rarity_threshold: u64,
    /// True when the distinct-artifact extraction hit its cap and only a
    /// subset of matching artifacts was scored. Lets the caller distinguish
    /// "the query matched nothing" from "the query matched too much to score
    /// in one pass" (audit P8) — previously an over-cap result was silently
    /// swallowed into an empty 200.
    #[serde(default)]
    pub artifacts_truncated: bool,
    /// Coverage of the lookup window (a miss is unknown unless `ready`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product_state: Option<PrevalenceProductState>,
}

/// Single artifact point for scatter/chart visualization
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ArtifactPoint {
    pub artifact: String,
    /// `null` = unknown (prevalence does not cover the window yet).
    pub host_count: Option<u64>,
    pub first_seen: String,
    pub last_seen: String,
    pub total_occurrences: u64,
    pub is_rare: bool,
    pub prevalence_score: u8,
}

/// Request body for scatter plot data
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct ScatterPlotRequest {
    /// Artifacts to include in scatter plot
    pub artifacts: ScatterArtifacts,
    /// Time window for prevalence calculation
    pub window: Option<String>,
}

/// Artifacts for scatter plot request
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct ScatterArtifacts {
    /// Hash artifacts
    #[serde(default)]
    pub hashes: Vec<String>,
    /// Domain artifacts
    #[serde(default)]
    pub domains: Vec<String>,
    /// Destination IP address artifacts
    #[serde(default)]
    pub ips: Vec<String>,
    /// Registered domain (eTLD+1) artifacts
    #[serde(default)]
    pub registered_domains: Vec<String>,
    /// Non-web source IP address artifacts
    #[serde(default)]
    pub src_ips: Vec<String>,
    /// Web/HTTP/Proxy/WAF client source IP artifacts
    #[serde(default)]
    pub web_src_ips: Vec<String>,
    /// Process executable basename artifacts
    #[serde(default)]
    pub processes: Vec<String>,
    /// Parent->child process lineage artifacts
    #[serde(default)]
    pub parent_child_processes: Vec<String>,
}

/// Response for single artifact prevalence
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct PrevalenceResponse {
    pub data: PrevalenceData,
    /// Coverage of the lookup window (a miss is unknown unless `ready`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product_state: Option<PrevalenceProductState>,
}

/// Response for bulk prevalence lookup
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct BulkPrevalenceResponse {
    pub data: Vec<PrevalenceData>,
    pub total: usize,
    /// Coverage of the lookup window (a miss is unknown unless `ready`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product_state: Option<PrevalenceProductState>,
}

/// Response for rare/new artifacts
#[derive(Debug, Serialize, utoipa::ToSchema)]
// Schema renamed for the spec only (NAN-2270): handlers::artifacts has its own, and the
// OpenAPI component registry is flat. The Rust name stays.
#[schema(as = PrevalenceArtifactListResponse)]
pub struct ArtifactListResponse {
    pub artifacts: Vec<PrevalenceData>,
    pub total: usize,
    pub limit: i64,
    pub offset: i64,
    pub has_more: bool,
    /// Coverage and freshness of the snapshot the list reads.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product_state: Option<PrevalenceProductState>,
}

/// Query parameters for artifact explorer endpoint
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct ArtifactExplorerQuery {
    /// Time window for prevalence calculation (1h, 24h, 7d, 30d)
    pub window: Option<String>,
    /// Filter by artifact type (hash, domain, registered_domain, ip, src_ip, web_src_ip, process_name, parent_child_process)
    #[serde(rename = "type")]
    pub artifact_type: Option<String>,
    /// Risk level filter (rare, new)
    pub risk_level: Option<String>,
    /// Search term to filter artifacts
    pub search: Option<String>,
    /// Maximum number of results per page
    pub limit: Option<i64>,
    /// Offset for pagination
    pub offset: Option<i64>,
}

/// Query parameters for artifact detail endpoint
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct ArtifactDetailQuery {
    /// The artifact value (hash, domain, registered domain, IP, process, or parent->child pair)
    pub artifact: String,
    /// Optional artifact type hint to disambiguate overlapping values (e.g. `process_name`, `src_ip`, `web_src_ip`, `registered_domain`)
    #[serde(rename = "type")]
    pub artifact_type: Option<String>,
    /// Time window for detail queries (1h, 24h, 7d, 30d)
    pub window: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Audit P8: an over-cap query must be distinguishable on the wire from
    /// "matched nothing". The response carries an explicit `artifacts_truncated`
    /// flag; empty points + `true` means "too much to score in one pass".
    #[test]
    fn query_artifacts_response_exposes_truncation_signal() {
        let truncated = QueryArtifactsResponse {
            hash_points: vec![],
            domain_points: vec![],
            ip_points: vec![],
            registered_domain_points: vec![],
            src_ip_points: vec![],
            web_src_ip_points: vec![],
            process_points: vec![],
            parent_child_points: vec![],
            rarity_threshold: 3,
            artifacts_truncated: true,
            product_state: None,
        };
        let json = serde_json::to_value(&truncated).unwrap();
        assert_eq!(json["artifacts_truncated"], serde_json::json!(true));

        // Default (not truncated) path stays false so a genuinely-empty match
        // reads as empty, not truncated.
        let empty = QueryArtifactsResponse {
            hash_points: vec![],
            domain_points: vec![],
            ip_points: vec![],
            registered_domain_points: vec![],
            src_ip_points: vec![],
            web_src_ip_points: vec![],
            process_points: vec![],
            parent_child_points: vec![],
            rarity_threshold: 3,
            artifacts_truncated: false,
            product_state: None,
        };
        let json = serde_json::to_value(&empty).unwrap();
        assert_eq!(json["artifacts_truncated"], serde_json::json!(false));
    }
}

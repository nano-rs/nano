// SPDX-License-Identifier: AGPL-3.0-or-later

//! Parser types and data structures

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use nanosiem_core::typeid;

pub use nanosiem_core::credentials::types::{
    azure_event_hubs_credentials_complete, is_supported_credential_provider,
    normalize_credential_payload, validate_credential_payload, AwsS3Credentials, CloudCredential,
    CloudCredentialVersion, CloudProvider, CreateCloudCredential, GcpPubSubCredentials,
    KafkaCredentials, RollbackCloudCredential, RotateCloudCredential, UpdateCloudCredential,
    CONNECTOR_CREDENTIAL_PROVIDERS, LEGACY_CREDENTIAL_PROVIDERS, SUPPORTED_CREDENTIAL_PROVIDERS,
};

/// Source types for parsers
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SourceType {
    File,
    Syslog,
    Http,
    Kafka,
    Stdin,
    /// Routed source type - receives logs from HTTP router based on X-Source-Type header
    Routed,
    /// AWS S3 bucket via SQS notifications
    AwsS3,
    /// AWS SQS consumed directly — the message body IS the log (NAN-2187)
    AwsSqs,
    /// CrowdStrike Falcon Data Replicator feed (NAN-5005)
    CrowdstrikeFdr,
    /// GCP Pub/Sub subscription
    GcpPubSub,
    /// Azure Event Hubs consumer group (NAN-3764, ported in NAN-4914)
    AzureEventHubs,
}

impl SourceType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Syslog => "syslog",
            Self::Http => "http",
            Self::Kafka => "kafka",
            Self::Stdin => "stdin",
            Self::Routed => "routed",
            Self::AwsS3 => "aws_s3",
            Self::AwsSqs => "aws_sqs",
            Self::CrowdstrikeFdr => "crowdstrike_fdr",
            Self::GcpPubSub => "gcp_pubsub",
            Self::AzureEventHubs => "azure_event_hubs",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "file" => Some(Self::File),
            "syslog" => Some(Self::Syslog),
            "http" => Some(Self::Http),
            "kafka" => Some(Self::Kafka),
            "stdin" => Some(Self::Stdin),
            "routed" => Some(Self::Routed),
            "aws_s3" | "s3" => Some(Self::AwsS3),
            "aws_sqs" | "sqs" => Some(Self::AwsSqs),
            "crowdstrike_fdr" | "fdr" => Some(Self::CrowdstrikeFdr),
            "gcp_pubsub" | "pubsub" => Some(Self::GcpPubSub),
            "azure_event_hubs" => Some(Self::AzureEventHubs),
            _ => None,
        }
    }

    /// Get the list of all valid source type strings
    pub fn all_types() -> &'static [&'static str] {
        &[
            "file",
            "syslog",
            "http",
            "kafka",
            "stdin",
            "routed",
            "aws_s3",
            "aws_sqs",
            "crowdstrike_fdr",
            "gcp_pubsub",
            "azure_event_hubs",
        ]
    }
}

fn default_parser_kind() -> String {
    "log".to_string()
}

/// A parser definition
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Parser {
    #[serde(with = "typeid::parser")]
    #[schema(value_type = String)]
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub source_type: String,
    pub parser_vrl: String,
    pub output_fields: Option<serde_json::Value>,
    #[serde(default, with = "typeid::feed::opt")]
    #[schema(value_type = Option<String>)]
    pub feed_id: Option<Uuid>,
    /// NAN-928: dispatch source-configuration whose route this parser should
    /// consume from (set by the parser-import "DISPATCH FROM" picker).
    /// Surfaced here so the Vector config generator can read it without
    /// re-fetching the LogSource row.
    #[serde(default, with = "typeid::source_config::opt")]
    #[schema(value_type = Option<String>)]
    pub dispatch_source_config_id: Option<Uuid>,
    /// NAN-928: transient route name resolved from
    /// `dispatch_source_config_id` (format: `<safe_name>_route`). The
    /// LogSourceService stamps this just before passing parsers into the
    /// Vector generator so the kafka/aws_s3/gcp_pubsub branches can emit a
    /// `filter inputs = ["<dispatch_route_name>"]` instead of a parser-owned
    /// source. Not persisted; not part of the public API or wire format
    /// (`#[serde(skip)]` keeps it out of JSON in both directions).
    #[serde(default, skip)]
    pub dispatch_route_name: Option<String>,
    pub enabled: bool,
    pub validated: bool,
    pub validation_error: Option<String>,
    /// Category for ClickHouse (e.g., "network", "endpoint", "cloud")
    pub category: Option<String>,
    /// Vendor name (e.g., "Apache", "Microsoft", "Palo Alto")
    pub vendor: Option<String>,
    /// Product name (e.g., "Windows Event Log", "Firewall")
    pub product: Option<String>,
    /// NAN-1149: parser flavor. "log" (default) = a normal log-source parser;
    /// "enrichment" = a push-enrichment normalizer that carries `normalize_vrl`
    /// + `enrich_kind`/`enrich_source`/`target_table` instead of routing a
    /// `source_type`. The Vector config generator splits on this.
    #[serde(default = "default_parser_kind")]
    pub kind: String,
    /// Enrichment kind (identity | ip_context | asset | ioc); set when kind = "enrichment".
    #[serde(default)]
    pub enrich_kind: Option<String>,
    /// Per-source discriminator the enrichment lane routes `.source` by
    /// (e.g. "ad", "entra"); emitted as `enrichment_normalize_<enrich_source>`.
    #[serde(default)]
    pub enrich_source: Option<String>,
    /// Target ClickHouse table the enrichment writes (e.g. "user_registry").
    #[serde(default)]
    pub target_table: Option<String>,
    /// Per-source normalize VRL for enrichment parsers — the remap body emitted
    /// as `[transforms.enrichment_normalize_<enrich_source>]` (NAN-1149).
    #[serde(default)]
    pub normalize_vrl: Option<String>,
    /// Network namespace for identity resolution (from log_sources)
    pub namespace: String,
    /// IANA timezone for timestamps without offset info (e.g., "America/New_York")
    pub timezone: String,
    /// Source type values this parser handles (for routing).
    /// When set, the router matches `.source_type` against these values instead of the parser name.
    #[serde(default)]
    pub match_values: Option<Vec<String>>,
    /// Sample ratio 0.0-1.0 (e.g., 0.1 = keep 10%). None = no sampling (keep all).
    pub sampling_ratio: Option<f64>,
    /// VRL condition for events that are NEVER sampled (e.g., .action != "allow"). None = no exclusions.
    pub sampling_exclude_condition: Option<String>,
    /// Optional VRL overlay chained after _parse, before _output (NAN-874).
    /// Stub case: when parser_vrl is effectively empty and extension_vrl is set,
    /// the extension IS the parser for this source_type.
    #[serde(default)]
    pub extension_vrl: Option<String>,
    /// Toggle whether extension_vrl is deployed (NAN-874).
    #[serde(default)]
    pub extension_enabled: bool,
    /// NAN-5132 (two-phase activation): this source renders PARKED while a
    /// deploy or undeploy verifies it on every ingest host. Its chain reads the
    /// never-matching fan-in slot filter instead of `source_router`, and the
    /// router has no route for it, so ingest routing is unchanged. Loaded from
    /// `log_source_activation_holds` by the effective-deployed query; not
    /// persisted on the source and not part of the API.
    #[serde(default, skip)]
    pub activation_parked: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Request to create a new parser
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct NewParser {
    pub name: String,
    pub description: Option<String>,
    pub source_type: String,
    pub parser_vrl: String,
    pub output_fields: Option<serde_json::Value>,
    #[serde(default, with = "typeid::feed::opt")]
    #[schema(value_type = Option<String>)]
    pub feed_id: Option<Uuid>,
    /// Source configuration that owns transport connection and credentials.
    #[serde(default, with = "typeid::source_config::opt")]
    #[schema(value_type = Option<String>)]
    pub dispatch_source_config_id: Option<Uuid>,
}

/// Request to update a parser
#[derive(Debug, Clone, Serialize, Deserialize, Default, utoipa::ToSchema)]
pub struct UpdateParser {
    pub name: Option<String>,
    pub description: Option<String>,
    pub source_type: Option<String>,
    pub parser_vrl: Option<String>,
    pub output_fields: Option<serde_json::Value>,
    #[serde(default, with = "typeid::feed::opt")]
    #[schema(value_type = Option<String>)]
    pub feed_id: Option<Uuid>,
    /// Source configuration that owns transport connection and credentials.
    #[serde(default, with = "typeid::source_config::opt")]
    #[schema(value_type = Option<String>)]
    pub dispatch_source_config_id: Option<Uuid>,
    pub enabled: Option<bool>,
    /// Sample ratio 0.0-1.0 (e.g., 0.1 = keep 10%). None = no sampling (keep all).
    pub sampling_ratio: Option<f64>,
    /// VRL condition for events that are NEVER sampled.
    pub sampling_exclude_condition: Option<String>,
}

/// VRL validation result
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct VrlValidationResult {
    pub valid: bool,
    pub error: Option<String>,
    pub warnings: Vec<String>,
}

/// Vector configuration validation result
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ValidationResult {
    pub success: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub raw_output: String,
}

/// Parser test result
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ParserTestResult {
    pub success: bool,
    pub input: String,
    pub output: Option<serde_json::Value>,
    pub error: Option<String>,
    pub duration_ms: u64,
}

/// Deployment action types
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeploymentAction {
    Deploy,
    Undeploy,
    Rollback,
}

impl DeploymentAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Deploy => "deploy",
            Self::Undeploy => "undeploy",
            Self::Rollback => "rollback",
        }
    }
}

/// Deployment status types
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeploymentStatus {
    Success,
    Failed,
    RolledBack,
}

impl DeploymentStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failed => "failed",
            Self::RolledBack => "rolled_back",
        }
    }
}

/// Parser deployment record
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ParserDeployment {
    #[serde(with = "typeid::parser")]
    #[schema(value_type = String)]
    pub id: uuid::Uuid,
    #[serde(with = "typeid::parser")]
    #[schema(value_type = String)]
    pub parser_id: uuid::Uuid,
    pub action: String,
    pub status: String,
    pub error_message: Option<String>,
    pub config_snapshot: Option<String>,
    pub deployed_at: chrono::DateTime<chrono::Utc>,
}

/// Result of a deployment operation
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct DeploymentResult {
    pub success: bool,
    #[serde(with = "typeid::parser")]
    #[schema(value_type = String)]
    pub parser_id: uuid::Uuid,
    pub action: String,
    pub message: String,
    pub validation_result: Option<ValidationResult>,
    #[serde(default, with = "typeid::parser::opt")]
    #[schema(value_type = Option<String>)]
    pub deployment_id: Option<uuid::Uuid>,
    /// NAN-5279: role-split (generation) delivery only. `state` is
    /// `acknowledged` when every ingest host installed the deploy's
    /// generation, `pending` when it is published and some hosts are still
    /// installing it (re-check at `status_path`). Absent elsewhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<crate::parsers::vector_config_remote_delivery::GenerationDelivery>,
}

/// Parser category for library organization
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ParserCategory {
    Endpoint,    // Windows Event, Sysmon, EDR
    Network,     // Firewall, IDS/IPS, NetFlow
    Cloud,       // AWS, Azure, GCP
    Identity,    // Okta, Azure AD, LDAP
    Application, // Web servers, databases
    Security,    // AV, DLP, SIEM
}

impl ParserCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Endpoint => "endpoint",
            Self::Network => "network",
            Self::Cloud => "cloud",
            Self::Identity => "identity",
            Self::Application => "application",
            Self::Security => "security",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "endpoint" => Some(Self::Endpoint),
            "network" => Some(Self::Network),
            "cloud" => Some(Self::Cloud),
            "identity" => Some(Self::Identity),
            "application" => Some(Self::Application),
            "security" => Some(Self::Security),
            _ => None,
        }
    }
}

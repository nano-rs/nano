// SPDX-License-Identifier: AGPL-3.0-or-later

//! Cloud and connector credential types and provider payload validation.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::typeid;

/// Canonical `cloud_credentials.provider` values a credential can be created
/// with (the DB check constraint also admits the legacy `azure_blob` /
/// `splunk_hec`, which nothing creates any more).
///
/// `aws_s3`, `gcp_pubsub`, `kafka` and `azure_event_hubs` back source configs;
/// `smtp` is an outbound mail relay password (migration 297, NAN-4911);
/// `okta`, `google_workspace`, `slack` and `saas_api` hold the vendor
/// credentials of connector pull feeds (NAN-4914). Together with
/// [`LEGACY_CREDENTIAL_PROVIDERS`] this is exactly the set migration 298's
/// constraint admits (`provider_tests` checks it).
pub const SUPPORTED_CREDENTIAL_PROVIDERS: &[&str] = &[
    "aws_s3",
    "gcp_pubsub",
    "kafka",
    "smtp",
    "azure_event_hubs",
    "okta",
    "google_workspace",
    "slack",
    "saas_api",
];

/// Providers the DB constraint still admits for old rows but nothing creates.
pub const LEGACY_CREDENTIAL_PROVIDERS: &[&str] = &["azure_blob", "splunk_hec"];

/// Credential providers that hold a connector pull feed's vendor secret
/// (NAN-4914). A feed may only bind a credential of one of these providers.
pub const CONNECTOR_CREDENTIAL_PROVIDERS: &[&str] =
    &["okta", "google_workspace", "slack", "saas_api"];

/// Whether `provider` is one a credential can be created or listed with.
pub fn is_supported_credential_provider(provider: &str) -> bool {
    SUPPORTED_CREDENTIAL_PROVIDERS.contains(&provider)
}

/// NAN-3764: an `azure_event_hubs` credential must authenticate the Event
/// Hub: an Event Hubs connection string, or a complete Entra service
/// principal (tenant id, client id, client secret). The storage connection
/// string for checkpoints is optional (the principal can hold a Storage Blob
/// role instead). A deployment that uses a managed identity attaches no
/// credential at all.
pub fn azure_event_hubs_credentials_complete(credentials: &serde_json::Value) -> bool {
    let present = |key: &str| {
        credentials
            .get(key)
            .and_then(|v| v.as_str())
            .is_some_and(|v| !v.trim().is_empty())
    };
    present("connection_string")
        || (present("azure_tenant_id")
            && present("azure_client_id")
            && present("azure_client_secret"))
}

/// Provider-specific completeness check of a credential payload at create
/// time. `Err` carries the user-facing message. Unknown providers pass (the
/// provider allowlist is checked separately).
pub fn validate_credential_payload(
    provider: &str,
    credentials: &serde_json::Value,
) -> Result<(), String> {
    match provider {
        "aws_s3" => {
            // NAN-2186: two valid postures. Static keys, OR a role this
            // deployment assumes with its own ambient identity (instance
            // profile / IRSA), for a customer who will not mint an access key.
            let has_static_keys = credentials.get("access_key_id").is_some()
                && credentials.get("secret_access_key").is_some();
            let has_assume_role = credentials.get("assume_role_arn").is_some();
            if !has_static_keys && !has_assume_role {
                return Err("AWS S3 credentials must include either 'access_key_id' and \
                     'secret_access_key', or 'assume_role_arn' for cross-account \
                     role assumption"
                    .to_string());
            }
        }
        "smtp"
            if !credentials
                .get("password")
                .and_then(|v| v.as_str())
                .is_some_and(|v| !v.is_empty()) =>
        {
            return Err("SMTP credentials must include 'password'".to_string());
        }
        "gcp_pubsub" => {
            // NAN-4935: service_account, authorized_user (ADC), external_account
            // (workload identity federation) or impersonated_service_account.
            // The project comes from the source configuration, never the
            // credential.
            super::gcp_credentials::validate_gcp_pubsub_payload(credentials)?;
        }
        provider if CONNECTOR_CREDENTIAL_PROVIDERS.contains(&provider) => {
            // NAN-4914: a connector feed's vendor secret is a flat map of the
            // fields its spec's auth plugin reads (e.g. `API_TOKEN`); the
            // feed binding checks the exact fields against the spec.
            let Some(map) = credentials.as_object().filter(|m| !m.is_empty()) else {
                return Err(format!("{provider} credentials must be a non-empty object of fields"));
            };
            if let Some((k, _)) = map
                .iter()
                .find(|(_, v)| !v.as_str().is_some_and(|s| !s.trim().is_empty()))
            {
                return Err(format!("{provider} credential field `{k}` must be a non-empty string"));
            }
        }
        "azure_event_hubs" => {
            if !azure_event_hubs_credentials_complete(credentials) {
                return Err("Azure Event Hubs credentials must include either 'connection_string', \
                     or 'azure_tenant_id', 'azure_client_id' and 'azure_client_secret'"
                    .to_string());
            }
            // Every endpoint inside a connection string must be an Azure host
            // (or admin-allowlisted): Vector dials it carrying the secret.
            super::azure_endpoints::check_credential_endpoints(credentials)?;
        }
        _ => {}
    }
    Ok(())
}

/// NAN-4914: provider-specific convenience rewrites of a credential payload
/// before it is sealed. A `google_workspace` credential may be given as the
/// downloaded service-account key (`credentials_json`); it is stored as the
/// two fields the Google Workspace spec's `google_service_account` auth reads
/// (`CLIENT_EMAIL`, `PRIVATE_KEY`), so the key file's other fields (project,
/// key id, client id) never reach a run.
pub fn normalize_credential_payload(
    provider: &str,
    credentials: &mut serde_json::Value,
) -> Result<(), String> {
    if provider != "google_workspace" {
        return Ok(());
    }
    let Some(map) = credentials.as_object_mut() else {
        return Ok(());
    };
    let Some(raw) = map.remove("credentials_json") else {
        return Ok(());
    };
    let key: serde_json::Value = match &raw {
        serde_json::Value::String(s) => serde_json::from_str(s)
            .map_err(|_| "credentials_json is not a service-account key JSON".to_string())?,
        other => other.clone(),
    };
    let field = |name: &str| {
        key.get(name)
            .and_then(|v| v.as_str())
            .filter(|v| !v.trim().is_empty())
            .map(str::to_string)
            .ok_or_else(|| format!("credentials_json has no `{name}`"))
    };
    map.insert("CLIENT_EMAIL".into(), field("client_email")?.into());
    map.insert("PRIVATE_KEY".into(), field("private_key")?.into());
    Ok(())
}

/// Cloud provider types
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CloudProvider {
    AwsS3,
    GcpPubSub,
    Kafka,
    /// NAN-3764: Event Hubs SAS / storage connection strings or an Entra
    /// service principal.
    AzureEventHubs,
}

impl CloudProvider {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AwsS3 => "aws_s3",
            Self::GcpPubSub => "gcp_pubsub",
            Self::Kafka => "kafka",
            Self::AzureEventHubs => "azure_event_hubs",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "aws_s3" | "s3" => Some(Self::AwsS3),
            "gcp_pubsub" | "pubsub" | "gcp" => Some(Self::GcpPubSub),
            "kafka" => Some(Self::Kafka),
            "azure_event_hubs" => Some(Self::AzureEventHubs),
            _ => None,
        }
    }
}

/// Cloud credential metadata (for listing, excludes actual secrets)
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CloudCredential {
    #[serde(with = "typeid::cloud_credential")]
    #[schema(value_type = String)]
    pub id: Uuid,
    pub name: String,
    pub provider: String,
    pub description: Option<String>,
    pub region: Option<String>,
    /// `sts:ExternalId` for a cross-account role assumption (NAN-2186).
    ///
    /// Stored and returned UNENCRYPTED, unlike the credential payload. An
    /// ExternalId is not a secret — it is an unguessable identifier the account
    /// owner must know to write the trust policy that lets us assume their
    /// role. Keeping it in the encrypted blob made it write-only, since this
    /// struct (what `GET /api/credentials` returns) carries no payload at all.
    /// `None` for static-key and ambient-identity credentials.
    pub external_id: Option<String>,
    /// Optional environment tag — one of "prod" / "staging" / "dev"
    pub environment: Option<String>,
    /// Optional rotation deadline — drives the Health badge in the UI
    pub expires_at: Option<DateTime<Utc>>,
    /// Timestamp of the most recent decrypt-for-deploy (best-effort, set by ParserService)
    pub last_used_at: Option<DateTime<Utc>>,
    /// Currently-active version number; matches `cloud_credential_versions.version_number` where `is_active = true`
    pub active_version: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Request to create cloud credentials
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CreateCloudCredential {
    pub name: String,
    pub provider: String,
    /// See [`CloudCredential::external_id`] — lifted out of `credentials` so it
    /// stays readable after creation.
    #[serde(default)]
    pub external_id: Option<String>,
    /// Provider-specific credential JSON (will be encrypted before storage)
    pub credentials: serde_json::Value,
    pub description: Option<String>,
    pub region: Option<String>,
    pub environment: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
}

/// Request to update cloud credentials (metadata only — to replace secret
/// material use `rotate` which produces a new version row)
#[derive(Debug, Clone, Serialize, Deserialize, Default, utoipa::ToSchema)]
pub struct UpdateCloudCredential {
    pub name: Option<String>,
    pub description: Option<String>,
    pub region: Option<String>,
    pub environment: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
}

/// Request to rotate a credential's secret material — creates a new active
/// version while preserving the prior version for rollback
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RotateCloudCredential {
    /// Provider-specific credential JSON (encrypted before storage)
    pub credentials: serde_json::Value,
    /// See [`CloudCredential::external_id`]. A rotation may change the auth
    /// POSTURE — static keys today, a cross-account role tomorrow — so this
    /// must be rewritten alongside the payload. `None` clears it, which is
    /// correct when rotating from a role back to static keys.
    #[serde(default)]
    pub external_id: Option<String>,
    pub note: Option<String>,
}

/// Request to roll back to a previous credential version
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RollbackCloudCredential {
    /// Version number to roll back to — must reference an existing version
    pub version: i32,
    pub note: Option<String>,
}

/// One row from a credential's version history
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CloudCredentialVersion {
    #[serde(with = "typeid::cloud_credential")]
    #[schema(value_type = String)]
    pub id: Uuid,
    #[serde(with = "typeid::cloud_credential")]
    #[schema(value_type = String)]
    pub credential_id: Uuid,
    pub version_number: i32,
    pub created_at: DateTime<Utc>,
    pub created_by: Option<Uuid>,
    pub note: Option<String>,
    pub is_active: bool,
    /// Set when this version was created by a rollback — points at the source version_number
    pub reverted_from_version: Option<i32>,
}

/// AWS S3 credentials structure (stored encrypted)
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AwsS3Credentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    /// Optional session token for temporary credentials
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_token: Option<String>,
    /// Optional role ARN for cross-account access
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assume_role_arn: Option<String>,
}

/// GCP Pub/Sub credentials structure (stored encrypted)
/// Uses service account JSON key for authentication
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct GcpPubSubCredentials {
    /// Service account JSON key (full JSON content, not path)
    pub credentials_json: String,
}

/// Kafka credentials structure (stored encrypted)
/// Supports SASL/PLAIN, SASL/SCRAM, and SSL authentication
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct KafkaCredentials {
    /// SASL mechanism: "PLAIN", "SCRAM-SHA-256", "SCRAM-SHA-512", or none for unauthenticated
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sasl_mechanism: Option<String>,
    /// SASL username
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sasl_username: Option<String>,
    /// SASL password
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sasl_password: Option<String>,
    /// Enable TLS/SSL
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_enabled: Option<bool>,
    /// CA certificate PEM (for self-signed certs)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_ca_cert: Option<String>,
}

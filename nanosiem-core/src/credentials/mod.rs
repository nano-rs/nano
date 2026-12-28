// SPDX-License-Identifier: AGPL-3.0-or-later

//! Encrypted cloud & connector credential management.
//!
//! Holds the `cloud_credentials` PostgreSQL repository, provider payload
//! validation (GCP ADC/WIF, Azure Event Hubs / Blob endpoint allowlists, AWS,
//! Kafka, SMTP, connector pull feeds), and credential DTOs. Shared across
//! `nanosiem-core`, `nano-connector`, `nanosiem-parsers`, `nanosiem-enterprise`,
//! and `nanosiem-api`.

pub mod azure_endpoints;
pub mod gcp_credentials;
mod repository;
pub mod types;

#[cfg(test)]
mod gcp_credentials_tests;
#[cfg(test)]
#[path = "provider_tests.rs"]
mod provider_tests;

pub use repository::{CredentialRepository, CredentialRepositoryError};
pub use types::{
    azure_event_hubs_credentials_complete, is_supported_credential_provider,
    normalize_credential_payload, validate_credential_payload, AwsS3Credentials, CloudCredential,
    CloudCredentialVersion, CloudProvider, CreateCloudCredential, GcpPubSubCredentials,
    KafkaCredentials, RollbackCloudCredential, RotateCloudCredential, UpdateCloudCredential,
    CONNECTOR_CREDENTIAL_PROVIDERS, LEGACY_CREDENTIAL_PROVIDERS, SUPPORTED_CREDENTIAL_PROVIDERS,
};

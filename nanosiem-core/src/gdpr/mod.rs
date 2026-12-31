// SPDX-License-Identifier: AGPL-3.0-or-later

//! GDPR Data Subject Anonymization
//!
//! Implements the "right to erasure" by anonymizing PII fields in ClickHouse logs
//! using HMAC-SHA256 hashing with a per-deployment salt. This preserves event
//! correlation (same user hashes to same value) while destroying PII.
//!
//! Two-step flow: submit (preview affected rows) → execute (run mutations).
//! The original identifier is never persisted — only its HMAC hash.

pub mod nanostore_jobs;
mod service;
mod subject_fit;
pub(crate) mod subject_text;

pub use service::{stamp_case_packet_owners, AnonymizationService, SubjectEventCount};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Type of identifier being anonymized
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum IdentifierType {
    Username,
    Email,
    Ip,
}

impl std::fmt::Display for IdentifierType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Username => write!(f, "username"),
            Self::Email => write!(f, "email"),
            Self::Ip => write!(f, "ip"),
        }
    }
}

/// The name under which ingest writes the deployment's own data:
/// `NANO_ENCLAVE_ID`, then `NANO_TENANT_ID`, then `"default"`. It is the tenant
/// of every caller without a tenant claim. Reads can use another name; for
/// "everything that belongs to the deployment" use [`deployment_tenant_names`].
pub fn deployment_tenant_id() -> String {
    deployment_tenant_id_from_lookup(|key| std::env::var(key).ok())
}

/// [`deployment_tenant_id`] with the environment passed in.
pub fn deployment_tenant_id_from_lookup(lookup: impl Fn(&str) -> Option<String>) -> String {
    ["NANO_ENCLAVE_ID", "NANO_TENANT_ID"]
        .into_iter()
        .filter_map(lookup)
        .map(|value| value.trim().to_ascii_lowercase())
        .find(|value| !value.is_empty())
        .unwrap_or_else(|| "default".to_string())
}

/// Every name under which the deployment's own tenant has data. Ingest writes
/// with one rule ([`deployment_tenant_id`]) and searches, baselines and cases
/// with another
/// ([`resolve_default_gdpr_tenant_id`](crate::search::external_executor::resolve_default_gdpr_tenant_id)),
/// which looks at more variables. An erasure has to cover both.
pub fn deployment_tenant_names() -> Vec<String> {
    deployment_tenant_names_from_lookup(|key| std::env::var(key).ok())
}

/// [`deployment_tenant_names`] with the environment passed in.
pub fn deployment_tenant_names_from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Vec<String> {
    use crate::search::external_executor::resolve_default_gdpr_tenant_id_from_lookup;
    let mut names = vec![deployment_tenant_id_from_lookup(&lookup)];
    let read_name = resolve_default_gdpr_tenant_id_from_lookup(&lookup);
    if !names.contains(&read_name) {
        names.push(read_name);
    }
    names
}

/// What one erasure request may touch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErasureScope {
    /// The names of the caller's tenant, the caller's own name first.
    names: Vec<String>,
    /// Whether the caller owns data that is stored without a tenant, such as
    /// the user directory (`user_registry`).
    owns_deployment_data: bool,
    /// Whether this installation has more than one tenant.
    multi_tenant: bool,
}

impl ErasureScope {
    /// The rule. `tenant` is the caller's tenant, `claimed` whether it comes
    /// from a tenant claim, `deployment` the result of
    /// [`deployment_tenant_names`], and `other_tenants` whether the
    /// installation holds data or roles of any other tenant.
    pub fn new(tenant: &str, claimed: bool, deployment: &[String], other_tenants: bool) -> Self {
        let tenant = crate::search::external_executor::normalize_gdpr_tenant_id(tenant);
        if !deployment.contains(&tenant) {
            return Self { names: vec![tenant], owns_deployment_data: false, multi_tenant: true };
        }
        let mut names = vec![tenant];
        // With several tenants, a claim for one name is a claim for that name only.
        let all_names = !claimed || !other_tenants;
        if all_names {
            names.extend(deployment.iter().filter(|name| **name != names[0]).cloned().collect::<Vec<_>>());
        }
        Self {
            owns_deployment_data: all_names || deployment.first() == names.first(),
            names,
            multi_tenant: other_tenants,
        }
        .with_unknown_data()
    }

    /// Data without a tenant counts as the tenant `default`: ingest and the detection engine
    /// treat both the same (NAN-6332). So a scope that owns unknown data covers that name too.
    fn with_unknown_data(mut self) -> Self {
        if self.owns_unknown_data() && !self.covers("default") {
            self.names.push("default".into());
        }
        self
    }

    /// The caller's own tenant name.
    pub fn tenant(&self) -> &str {
        &self.names[0]
    }

    /// All names of the caller's tenant.
    pub fn names(&self) -> &[String] {
        &self.names
    }

    /// Whether `tenant` is the caller's tenant, under any of its names.
    pub fn covers(&self, tenant: &str) -> bool {
        self.names.contains(&crate::search::external_executor::normalize_gdpr_tenant_id(tenant))
    }

    pub fn owns_deployment_data(&self) -> bool {
        self.owns_deployment_data
    }

    /// Whether data with an unknown owner must be the caller's: there is
    /// nobody else on this installation.
    pub(crate) fn owns_unknown_data(&self) -> bool {
        self.owns_deployment_data && !self.multi_tenant
    }
}

/// Status of an anonymization request
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum AnonymizationStatus {
    Pending,
    Running,
    Completed,
    Failed,
}

impl std::fmt::Display for AnonymizationStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pending => write!(f, "pending"),
            Self::Running => write!(f, "running"),
            Self::Completed => write!(f, "completed"),
            Self::Failed => write!(f, "failed"),
        }
    }
}

/// An anonymization request record (no original PII stored)
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AnonymizationRequest {
    pub id: Uuid,
    pub identifier_type: IdentifierType,
    /// HMAC-SHA256 hash of the original identifier — plaintext never stored
    pub identifier_hash: String,
    pub status: AnonymizationStatus,
    pub logs_affected: i64,
    pub identity_observations_affected: i64,
    pub cloud_activity_affected: i64,
    pub user_registry_affected: i64,
    pub mutation_ids: serde_json::Value,
    pub justification: Option<String>,
    pub error_message: Option<String>,
    /// NULL once the requesting user is deleted (NAN-5721, ON DELETE SET NULL).
    pub requested_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
}

/// Preview returned after submitting a request (before execution)
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AnonymizationPreview {
    pub request_id: Uuid,
    pub identifier_type: IdentifierType,
    pub status: AnonymizationStatus,
    pub estimated_logs: i64,
    pub estimated_identity_observations: i64,
    pub estimated_cloud_activity: i64,
    pub estimated_user_registry: i64,
    pub limitations: Vec<String>,
}

/// Errors from the anonymization service
#[derive(Debug, thiserror::Error)]
pub enum AnonymizationError {
    #[error("Database error: {0}")]
    Database(#[from] sqlx::Error),

    #[error("ClickHouse error: {0}")]
    ClickHouse(String),

    #[error("Request not found: {0}")]
    NotFound(Uuid),

    #[error("Request is not in pending status")]
    NotPending,

    #[error("GDPR salt not configured")]
    SaltNotConfigured,

    #[error("Invalid identifier: {0}")]
    InvalidIdentifier(String),
}

#[cfg(test)]
mod scope_tests {
    use super::*;

    fn names(vars: &[(&str, &str)]) -> Vec<String> {
        deployment_tenant_names_from_lookup(|key| {
            vars.iter().find(|(k, _)| *k == key).map(|(_, v)| v.to_string())
        })
    }

    /// Whichever variable names the tenant, both the name that ingest writes
    /// with and the name that searches and baselines use belong to it.
    #[test]
    fn deployment_names_cover_the_write_and_the_read_rule() {
        use crate::search::external_executor::DEFAULT_TENANT_ENV_KEYS;
        assert_eq!(names(&[]), ["default"]);
        for key in DEFAULT_TENANT_ENV_KEYS {
            let got = names(&[(key, " Acme ")]);
            assert!(got.contains(&"acme".to_string()), "{key}: {got:?}");
            let ingest_reads_it = matches!(key, "NANO_ENCLAVE_ID" | "NANO_TENANT_ID");
            assert_eq!(got.contains(&"default".to_string()), !ingest_reads_it, "{key}: {got:?}");
        }
        assert_eq!(
            names(&[("NANO_TENANT_ID", "write"), ("NANO_VECTOR_NATIVE_TENANT_ID", "read")]),
            ["write", "read"]
        );
    }

    #[test]
    fn scope_matrix() {
        let own = names(&[("NANO_TENANT_ID", "write"), ("NANO_VECTOR_NATIVE_TENANT_ID", "read")]);
        // tenant, claimed, other tenants => names, directory, unknown data
        for (tenant, claimed, others, want, directory, unknown) in [
            ("write", false, false, vec!["write", "read", "default"], true, true),
            ("write", false, true, vec!["write", "read"], true, false),
            ("read", false, true, vec!["read", "write"], true, false),
            ("READ", true, false, vec!["read", "write", "default"], true, true),
            ("write", true, true, vec!["write"], true, false),
            ("read", true, true, vec!["read"], false, false),
            ("customer", true, true, vec!["customer"], false, false),
            ("customer", true, false, vec!["customer"], false, false),
        ] {
            let scope = ErasureScope::new(tenant, claimed, &own, others);
            let case = format!("{tenant} claimed={claimed} others={others}");
            assert_eq!(scope.names(), want, "{case}");
            assert_eq!(scope.owns_deployment_data(), directory, "{case}");
            assert_eq!(scope.owns_unknown_data(), unknown, "{case}");
        }
    }
}

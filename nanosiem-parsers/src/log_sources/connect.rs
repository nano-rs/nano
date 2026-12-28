// SPDX-License-Identifier: AGPL-3.0-or-later

//! Connect-first onboarding mutation path (`convert_unassigned`), layered above
//! [`nanosiem_core::log_sources::connect`] (NAN-6171).

use sqlx::PgPool;
use uuid::Uuid;

pub use nanosiem_core::log_sources::connect::*;

use super::{LogSourceService, LogSourceServiceError, NewLogSource};
use nanosiem_core::ingest_tokens::{IngestTokenService, IngestTokenServiceError};

#[derive(Debug, thiserror::Error)]
pub enum ConvertError {
    #[error("{0}")]
    InvalidKey(String),
    /// Another log source already routes on this key.
    #[error("log source {0:?} already receives source key {1:?}")]
    AlreadyClaimed(String, String),
    /// The named token is not unbound (active or revoked) or does not exist.
    #[error("{0}")]
    Token(#[from] IngestTokenServiceError),
    #[error("{0}")]
    TokenNotUnbound(String),
    #[error(transparent)]
    Source(#[from] LogSourceServiceError),
    #[error("conversion lock: {0}")]
    Database(#[from] sqlx::Error),
}

/// Converts an unassigned route key into a draft log source, binding an
/// unbound token when one is named. No token value changes, so every sender
/// keeps working: legacy-multiplex senders keep declaring the same type, and a
/// bound token now routes on the key it already carried.
///
/// The token is checked before the source is created, so the common refusals
/// leave nothing behind; if the bind itself then fails (a race), the draft is
/// deleted again.
pub async fn convert_unassigned(
    pool: &PgPool,
    sources: &LogSourceService,
    tokens: &IngestTokenService,
    request: ConvertUnassignedRequest,
    actor: Option<Uuid>,
) -> Result<ConvertUnassignedResponse, ConvertError> {
    let key = request.route_key.trim().to_string();
    validate_route_key(&key).map_err(ConvertError::InvalidKey)?;

    // Check-then-create across API replicas (codex P1-2): a PostgreSQL
    // transaction-scoped advisory lock on the normalized key is held for the
    // claim check, the draft insert and the token bind, so two concurrent
    // conversions of one key (on any replica) cannot both pass the check. The
    // loser waits, then sees the winner's claim and binds nothing. The lock
    // transaction itself writes nothing; ending it releases the lock.
    let mut lock = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext($2))")
        .bind(CONVERT_LOCK_CLASS)
        .bind(&key)
        .execute(&mut *lock)
        .await?;
    let result = convert_locked(sources, tokens, key, request, actor).await;
    if let Err(error) = lock.rollback().await {
        tracing::warn!(%error, "releasing the conversion lock failed; it is released when the connection closes");
    }
    result
}

/// Advisory-lock class for route-key conversions (first `int4` of the pair).
const CONVERT_LOCK_CLASS: i32 = 0x4e34_9120;

async fn convert_locked(
    sources: &LogSourceService,
    tokens: &IngestTokenService,
    key: String,
    request: ConvertUnassignedRequest,
    actor: Option<Uuid>,
) -> Result<ConvertUnassignedResponse, ConvertError> {
    let existing = sources.list(None).await?;
    if let Some(owner) = existing
        .iter()
        .find(|s| claimed_route_keys(std::slice::from_ref(*s)).contains(&key))
    {
        return Err(ConvertError::AlreadyClaimed(owner.name.clone(), key));
    }

    if let Some(id) = request.credential_id {
        let token = tokens.get(id).await?.ok_or(IngestTokenServiceError::NotFound)?;
        if token.state != "unbound" {
            return Err(ConvertError::TokenNotUnbound(format!(
                "Ingest token {:?} is {}; only an unbound token can be assigned",
                token.name, token.state
            )));
        }
        tokens.ensure_delivery()?;
    }

    let name = request
        .name
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .unwrap_or(&key)
        .to_string();
    let log_source = sources
        .create(NewLogSource {
            name,
            description: None,
            namespace: "default".into(),
            timezone: "UTC".into(),
            source_type: "routed".into(),
            parser_vrl: String::new(),
            output_fields: None,
            dispatch_source_config_id: None,
            category: request.category.filter(|v| !v.trim().is_empty()),
            vendor: request.vendor.filter(|v| !v.trim().is_empty()),
            product: request.product.filter(|v| !v.trim().is_empty()),
            icon: None,
            color: None,
            match_field: None,
            match_pattern: None,
            match_values: Some(vec![key.clone()]),
            sampling_ratio: None,
            sampling_exclude_condition: None,
            lifecycle_status: Some("draft".into()),
            auto_heal_enabled: None,
        })
        .await?;

    let Some(credential_id) = request.credential_id else {
        return Ok(ConvertUnassignedResponse {
            log_source,
            bound_token: None,
            publication_pending: false,
        });
    };
    match tokens.bind(credential_id, log_source.id, actor).await {
        Ok(token) => Ok(ConvertUnassignedResponse {
            log_source,
            bound_token: Some(token),
            publication_pending: false,
        }),
        // Bound in the database; only the file write failed. The reconcile
        // republishes it, so the conversion stands.
        Err(IngestTokenServiceError::Publish { .. }) => Ok(ConvertUnassignedResponse {
            bound_token: tokens.get(credential_id).await.ok().flatten(),
            log_source,
            publication_pending: true,
        }),
        Err(error) => {
            if let Err(cleanup) = sources.delete(log_source.id).await {
                tracing::warn!(%cleanup, source_id = %log_source.id, "could not remove the draft source of a failed conversion");
            }
            Err(error.into())
        }
    }
}

/// Marker prefix stored in `log_sources.description` for sources created by Etch
/// autonomous unassigned-route-key registration (`NAN-6208`), enabling bounded
/// per-tenant auto-registration accounting without a separate schema column.
pub const AUTO_REGISTERED_DESCRIPTION_MARKER: &str = "Auto-registered by nano/etch auto-heal";

/// Race-safe, idempotent autonomous registration of a convertible unassigned route key
/// (`NAN-6208`). Acquires the same PostgreSQL transaction-scoped advisory lock as
/// [`convert_unassigned`] so operator clicks and background auto-heal strictly serialize.
///
/// Returns `Ok(Some(log_source))` when newly created, or `Ok(None)` when another source
/// already claims `route_key` or holds its generated Vector identity.
pub async fn auto_register_unassigned_route_key(
    pool: &PgPool,
    sources: &LogSourceService,
    route_key: &str,
) -> Result<Option<crate::log_sources::LogSource>, ConvertError> {
    let key = route_key.trim().to_string();
    validate_route_key(&key).map_err(ConvertError::InvalidKey)?;

    let mut lock = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext($2))")
        .bind(CONVERT_LOCK_CLASS)
        .bind(&key)
        .execute(&mut *lock)
        .await?;

    let result = async {
        let existing = sources.list(None).await?;
        if existing
            .iter()
            .any(|s| claimed_route_keys(std::slice::from_ref(s)).contains(&key))
        {
            return Ok(None);
        }

        match sources
            .create(NewLogSource {
                name: key.clone(),
                description: Some(AUTO_REGISTERED_DESCRIPTION_MARKER.to_string()),
                namespace: "default".into(),
                timezone: "UTC".into(),
                source_type: "routed".into(),
                parser_vrl: String::new(),
                output_fields: None,
                dispatch_source_config_id: None,
                category: None,
                vendor: None,
                product: None,
                icon: None,
                color: None,
                match_field: None,
                match_pattern: None,
                match_values: Some(vec![key.clone()]),
                sampling_ratio: None,
                sampling_exclude_condition: None,
                lifecycle_status: Some("draft".into()),
                auto_heal_enabled: Some(true),
            })
            .await
        {
            Ok(ls) => Ok(Some(ls)),
            Err(LogSourceServiceError::NameCollision(_))
            | Err(LogSourceServiceError::RepositoryError(
                crate::log_sources::LogSourceRepositoryError::DuplicateName(_),
            )) => Ok(None),
            Err(LogSourceServiceError::RepositoryError(
                crate::log_sources::LogSourceRepositoryError::DatabaseError(ref db_err),
            )) if db_err
                .as_database_error()
                .and_then(|d| d.code())
                .as_deref()
                == Some("23505") =>
            {
                Ok(None)
            }
            Err(err) => Err(ConvertError::Source(err)),
        }
    }
    .await;

    if let Err(error) = lock.rollback().await {
        tracing::warn!(%error, "releasing the auto-register conversion lock failed; it is released when the connection closes");
    }
    result
}

// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6112: saved Add Feed wizard progress ("pick up where you left off").
//!
//! - GET    /api/log-sources/add-feed-sessions          - my sessions (`?scope=all`: everyone's, admins)
//! - GET    /api/log-sources/add-feed-sessions/{id}     - one of my sessions, with its state
//! - PUT    /api/log-sources/add-feed-sessions/{id}     - save my session (create or replace)
//! - DELETE /api/log-sources/add-feed-sessions/{id}     - discard (mine, or anyone's for admins)
//!
//! RBAC, on existing permissions:
//! * read own: `log_sources:view`;
//! * save / discard own: `log_sources:view` + (`log_sources:create` or `log_sources:edit`);
//! * list everyone's / discard someone else's: `log_sources:view` + `log_sources:delete`
//!   (the grant that already lets a user delete anyone's draft source).
//!
//! A session's state is only ever returned to its owner; admins see the list
//! (no state) and may discard. Interactive sessions only: an API key's subject
//! is its owner's user id, so a key would otherwise act as that human.
//!
//! The state never holds secrets: the repository strips secret-looking keys
//! before writing (see `nanosiem_parsers::log_sources::add_feed_sessions`).

use axum::{
    extract::{Path, Query, State},
    Extension, Json,
};
use nanosiem_core::audit::{AuditEvent, AuditSource, ClientContext, ADD_FEED_SESSION_DISCARDED};
use nanosiem_parsers::log_sources::add_feed_sessions::{
    AddFeedSession, AddFeedSessionError, AddFeedSessionRepository, AddFeedSessionSummary, SaveAddFeedSession,
    SaveOutcome,
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::AuditExt;
use crate::middleware::{ensure_interactive_session, ensure_permission, AuthContext};
use crate::{error::ApiError, state::AppState};

const LOG_SOURCES_VIEW: &str = "log_sources:view";
const LOG_SOURCES_CREATE: &str = "log_sources:create";
const LOG_SOURCES_EDIT: &str = "log_sources:edit";
const LOG_SOURCES_DELETE: &str = "log_sources:delete";

/// 409 codes: the draft a save names was deleted, or was published.
pub const SOURCE_DELETED: &str = "SOURCE_DELETED";
pub const SOURCE_PUBLISHED: &str = "SOURCE_PUBLISHED";

/// May read their own saved sessions.
pub(crate) fn can_read_own(auth: &AuthContext) -> Result<(), ApiError> {
    ensure_interactive_session(auth)?;
    ensure_permission(auth, LOG_SOURCES_VIEW)
}

/// May save or discard their own saved sessions.
pub(crate) fn can_write_own(auth: &AuthContext) -> Result<(), ApiError> {
    can_read_own(auth)?;
    if auth.has_any_permission(&[LOG_SOURCES_CREATE, LOG_SOURCES_EDIT]) {
        Ok(())
    } else {
        Err(ApiError::Forbidden("Missing permission: log_sources:create or log_sources:edit".to_string()))
    }
}

/// May list everyone's sessions and discard someone else's.
pub(crate) fn can_manage_all(auth: &AuthContext) -> bool {
    !auth.is_api_key && auth.has_permission(LOG_SOURCES_VIEW) && auth.has_permission(LOG_SOURCES_DELETE)
}

fn map_err(e: AddFeedSessionError) -> ApiError {
    match e {
        AddFeedSessionError::Invalid(m) => ApiError::ValidationError(m),
        AddFeedSessionError::NotFound => ApiError::NotFound("Saved progress not found".to_string()),
        AddFeedSessionError::SourceGone => ApiError::ConflictWithDetails {
            code: SOURCE_DELETED,
            message: "That source no longer exists. Start over to set it up again.".to_string(),
            details: serde_json::Value::Null,
        },
        AddFeedSessionError::SourcePublished => ApiError::ConflictWithDetails {
            code: SOURCE_PUBLISHED,
            message: "That source is already published, so its setup is finished.".to_string(),
            details: serde_json::Value::Null,
        },
        AddFeedSessionError::Database(e) => {
            tracing::error!(error = %e, "add feed session query failed");
            ApiError::InternalError("Could not read or save your progress".to_string())
        }
    }
}

fn repo(state: &AppState) -> AddFeedSessionRepository {
    AddFeedSessionRepository::new(state.pool.clone())
}

/// `?scope=` for the list.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ListAddFeedSessionsQuery {
    /// `mine` (default) or `all` (needs log_sources:delete).
    #[serde(default)]
    pub scope: Option<String>,
    /// Only the session attached to this draft log source (TypeID or UUID).
    #[serde(default)]
    pub log_source_id: Option<String>,
}

/// The list reply.
#[derive(Debug, Serialize, ToSchema)]
pub struct AddFeedSessionList {
    pub sessions: Vec<AddFeedSessionSummary>,
    /// True when the caller may list everyone's and discard others'.
    pub can_manage_all: bool,
}

/// List saved Add Feed sessions
#[utoipa::path(
    get,
    path = "/api/log-sources/add-feed-sessions",
    tag = "log_sources",
    params(ListAddFeedSessionsQuery),
    responses(
        (status = 200, description = "Saved sessions, newest first (no state)", body = AddFeedSessionList),
        (status = 403, description = "Requires log_sources:view (scope=all: + log_sources:delete); interactive sessions only"),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_add_feed_sessions(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<ListAddFeedSessionsQuery>,
) -> Result<Json<AddFeedSessionList>, ApiError> {
    can_read_own(&auth)?;
    let manage = can_manage_all(&auth);
    let log_source_id = match query.log_source_id.as_deref().filter(|s| !s.is_empty()) {
        Some(raw) => Some(
            nanosiem_core::typeid::decode(nanosiem_core::typeid::log_source::PREFIX, raw)
                .map_err(|e| ApiError::ValidationError(format!("log_source_id: {e}")))?,
        ),
        None => None,
    };
    let sessions = match query.scope.as_deref() {
        None | Some("mine") => repo(&state).list_for_user(auth.user_id(), log_source_id).await,
        Some("all") => {
            if !manage {
                return Err(ApiError::Forbidden("Missing permission: log_sources:delete".to_string()));
            }
            repo(&state).list_all().await.map(|all| match log_source_id {
                Some(source) => all.into_iter().filter(|s| s.log_source_id == Some(source)).collect(),
                None => all,
            })
        }
        Some(other) => return Err(ApiError::ValidationError(format!("unknown scope {other:?}"))),
    }
    .map_err(map_err)?;
    Ok(Json(AddFeedSessionList { sessions, can_manage_all: manage }))
}

/// Get one of my saved Add Feed sessions, with its state
#[utoipa::path(
    get,
    path = "/api/log-sources/add-feed-sessions/{id}",
    tag = "log_sources",
    params(("id" = Uuid, Path, description = "Session id")),
    responses(
        (status = 200, description = "The session and its saved state", body = AddFeedSession),
        (status = 403, description = "Requires log_sources:view; interactive sessions only"),
        (status = 404, description = "Not found, or not yours"),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_add_feed_session(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<Uuid>,
) -> Result<Json<AddFeedSession>, ApiError> {
    can_read_own(&auth)?;
    // Owner only, admins included: state can hold pasted log samples.
    let session = repo(&state).get_own(id, auth.user_id()).await.map_err(map_err)?;
    Ok(Json(session))
}

/// Save my Add Feed session (create or replace)
#[utoipa::path(
    put,
    path = "/api/log-sources/add-feed-sessions/{id}",
    tag = "log_sources",
    params(("id" = Uuid, Path, description = "Session id (chosen by the client)")),
    request_body = SaveAddFeedSession,
    responses(
        (status = 200, description = "Saved. `conflict` is true when another tab saved since base_revision (last write wins)", body = SaveOutcome),
        (status = 400, description = "Unknown step, state not an object, or too large"),
        (status = 403, description = "Requires log_sources:view + (log_sources:create or log_sources:edit); interactive sessions only"),
        (status = 404, description = "That id belongs to someone else"),
        (status = 409, description = "The log source it names no longer exists (code SOURCE_DELETED) or is already published (code SOURCE_PUBLISHED); saved progress is for drafts only"),
    ),
    security(("bearer_auth" = []))
)]
pub async fn save_add_feed_session(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<Uuid>,
    Json(body): Json<SaveAddFeedSession>,
) -> Result<Json<SaveOutcome>, ApiError> {
    can_write_own(&auth)?;
    let outcome = repo(&state).save(id, auth.user_id(), &body).await.map_err(map_err)?;
    if !outcome.stripped_keys.is_empty() {
        // Paths only, never values.
        tracing::warn!(session = %id, keys = ?outcome.stripped_keys, "add feed session: dropped secret-looking keys");
    }
    Ok(Json(outcome))
}

/// Discard a saved Add Feed session
#[utoipa::path(
    delete,
    path = "/api/log-sources/add-feed-sessions/{id}",
    tag = "log_sources",
    params(("id" = Uuid, Path, description = "Session id")),
    responses(
        (status = 200, description = "Discarded (the draft log source, if any, is kept)", body = AddFeedSessionSummary),
        (status = 403, description = "Requires log_sources:view + (log_sources:create or log_sources:edit); someone else's needs log_sources:delete"),
        (status = 404, description = "Not found, or not yours"),
    ),
    security(("bearer_auth" = []))
)]
pub async fn delete_add_feed_session(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<Uuid>,
) -> Result<Json<AddFeedSessionSummary>, ApiError> {
    let manage = can_manage_all(&auth);
    // An admin may discard without the create/edit grant; everyone else needs it.
    if !manage {
        can_write_own(&auth)?;
    }
    let gone = repo(&state).delete(id, auth.user_id(), manage).await.map_err(map_err)?;
    state.emit_audit(discard_event(&auth, &client, &gone));
    Ok(Json(gone))
}

fn discard_event(auth: &AuthContext, client: &ClientContext, gone: &AddFeedSessionSummary) -> AuditEvent {
    AuditEvent::builder(AuditSource::LogSource, ADD_FEED_SESSION_DISCARDED)
        .actor(Some(auth.user_id()), None)
        .api_key(auth.api_key_id, auth.api_key_name.clone())
        .resource("add_feed_session", Some(gone.id), Some(gone.title.clone()))
        .client_context(client)
        .details(serde_json::json!({
            "owner_id": gone.user_id,
            "on_behalf_of_other_user": gone.user_id != auth.user_id(),
            "log_source_id": gone.log_source_id,
            "step": gone.step,
        }))
        .build()
}

#[derive(utoipa::OpenApi)]
#[openapi(
    paths(list_add_feed_sessions, get_add_feed_session, save_add_feed_session, delete_add_feed_session),
    components(schemas(AddFeedSession, AddFeedSessionSummary, AddFeedSessionList, SaveAddFeedSession, SaveOutcome))
)]
pub struct AddFeedSessionsApiDoc;

#[cfg(test)]
#[path = "add_feed_sessions_tests.rs"]
mod tests;

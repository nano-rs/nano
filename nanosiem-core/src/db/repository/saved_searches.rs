// SPDX-License-Identifier: AGPL-3.0-or-later

//! Saved search repository for CRUD operations

use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgPool};
use thiserror::Error;
use uuid::Uuid;

use crate::models::{
    AffectedUser, NewSavedSearch, SavedSearch, SavedSearchWithContext, ShareResult,
    ShareSavedSearchRequest, SharedGroup, UpdateSavedSearch,
};

/// Internal struct for query results with owner name
#[derive(Debug, FromRow)]
struct SavedSearchWithOwner {
    pub id: Uuid,
    pub name: String,
    pub query: String,
    pub description: Option<String>,
    pub time_range: Option<serde_json::Value>,
    pub created_at: DateTime<Utc>,
    pub user_id: Option<Uuid>,
    #[sqlx(default)]
    pub created_by_api_key_id: Option<Uuid>,
    pub visibility: Option<String>,
    pub updated_at: Option<DateTime<Utc>>,
    pub owner_name: Option<String>,
}

/// Caller identity for saved-search ownership and visibility checks (NAN-6425).
///
/// - [`SavedSearchPrincipal::User`] is a human JWT session (`claims.sub == users.id`).
///   It owns rows where `saved_searches.user_id = uid` (including rows created by its
///   own API keys, so owners can manage them in the UI) and inherits group shares.
/// - [`SavedSearchPrincipal::ApiKey`] is an API key (`api_key_id == api_keys.id`).
///   It owns ONLY rows stamped with its own `created_by_api_key_id` and sees only
///   those rows plus `public` searches — preserving NAN-2145 isolation so a key never
///   inherits its human owner's UI-created or group-shared saved searches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SavedSearchPrincipal {
    User(Uuid),
    ApiKey(Uuid),
}

impl SavedSearchPrincipal {
    /// Build a saved-search principal from the authenticated subject, API-key flag, and key id.
    ///
    /// Fails closed to [`Self::ApiKey`] whenever `is_api_key` is true (even if `api_key_id`
    /// were ever omitted), so an API key can never silently downgrade to a human `User` principal.
    pub fn from_parts(subject_id: Uuid, is_api_key: bool, api_key_id: Option<Uuid>) -> Self {
        if is_api_key {
            Self::ApiKey(api_key_id.unwrap_or(subject_id))
        } else {
            match api_key_id {
                Some(key_id) => Self::ApiKey(key_id),
                None => Self::User(subject_id),
            }
        }
    }

    /// Whether this principal owns a saved search with the given `(user_id, created_by_api_key_id)`.
    pub fn owns_row(&self, user_id: Option<Uuid>, created_by_api_key_id: Option<Uuid>) -> bool {
        match *self {
            Self::User(uid) => user_id == Some(uid),
            Self::ApiKey(kid) => created_by_api_key_id == Some(kid),
        }
    }
}

#[derive(Error, Debug)]
pub enum SavedSearchRepositoryError {
    #[error("Database error: {0}")]
    DatabaseError(#[from] sqlx::Error),
    #[error("Saved search not found: {0}")]
    NotFound(Uuid),
    #[error("Access denied")]
    AccessDenied,
    /// Caller-supplied input the schema would reject (unknown visibility,
    /// nonexistent group id). Safe to show the caller verbatim: it never
    /// carries database text (NAN-5162).
    #[error("{0}")]
    InvalidInput(String),
}

/// The visibility values `saved_searches.visibility` accepts (migration 036
/// CHECK constraint).
pub const SAVED_SEARCH_VISIBILITIES: [&str; 3] = ["private", "public", "group"];

/// Reject a visibility outside [`SAVED_SEARCH_VISIBILITIES`] before it reaches
/// the CHECK constraint (NAN-5162).
pub fn validate_saved_search_visibility(visibility: &str) -> Result<(), SavedSearchRepositoryError> {
    if SAVED_SEARCH_VISIBILITIES.contains(&visibility) {
        Ok(())
    } else {
        Err(SavedSearchRepositoryError::InvalidInput(format!(
            "Invalid visibility '{}': must be one of private, public, group",
            visibility.chars().take(32).collect::<String>()
        )))
    }
}

/// Longest description a saved search accepts (NAN-5696). A note for the
/// team, not a document.
pub const SAVED_SEARCH_DESCRIPTION_MAX_CHARS: usize = 2000;

/// Trim a saved-search description; blank becomes `None` (stored as NULL) and
/// an over-long one is rejected before it reaches the database (NAN-5696).
pub fn normalize_saved_search_description(
    description: Option<&str>,
) -> Result<Option<String>, SavedSearchRepositoryError> {
    let Some(trimmed) = description.map(str::trim) else {
        return Ok(None);
    };
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > SAVED_SEARCH_DESCRIPTION_MAX_CHARS {
        return Err(SavedSearchRepositoryError::InvalidInput(format!(
            "Description is too long: at most {SAVED_SEARCH_DESCRIPTION_MAX_CHARS} characters"
        )));
    }
    Ok(Some(trimmed.to_string()))
}

/// A group-id foreign-key violation raced past [`SavedSearchRepository::ensure_groups_exist`]
/// (the group was deleted in between) maps to the same 400 as the up-front check.
fn map_group_fk(e: sqlx::Error) -> SavedSearchRepositoryError {
    if let sqlx::Error::Database(ref db) = e {
        if db.constraint() == Some("saved_search_groups_group_id_fkey") {
            return SavedSearchRepositoryError::InvalidInput(
                "One or more group_ids do not exist".to_string(),
            );
        }
    }
    SavedSearchRepositoryError::DatabaseError(e)
}

/// Repository for saved search operations
#[derive(Clone)]
pub struct SavedSearchRepository {
    pool: PgPool,
}

impl SavedSearchRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Create a new saved search with ownership
    pub async fn create(
        &self,
        search: &NewSavedSearch,
        user_id: Uuid,
    ) -> Result<SavedSearch, SavedSearchRepositoryError> {
        self.create_with_api_key(search, user_id, None).await
    }

    /// Create a new saved search with ownership and optional creating API key ID (NAN-6425).
    pub async fn create_with_api_key(
        &self,
        search: &NewSavedSearch,
        user_id: Uuid,
        created_by_api_key_id: Option<Uuid>,
    ) -> Result<SavedSearch, SavedSearchRepositoryError> {
        let visibility = search.visibility.as_deref().unwrap_or("private");
        validate_saved_search_visibility(visibility)?;
        let description = normalize_saved_search_description(search.description.as_deref())?;
        if visibility == "group" {
            if let Some(ref group_ids) = search.group_ids {
                self.ensure_groups_exist(group_ids).await?;
            }
        }

        let result = sqlx::query_as::<_, SavedSearch>(
            r#"
            INSERT INTO saved_searches (name, query, time_range, user_id, created_by_api_key_id, visibility, description, updated_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
            RETURNING *
            "#,
        )
        .bind(&search.name)
        .bind(&search.query)
        .bind(&search.time_range)
        .bind(user_id)
        .bind(created_by_api_key_id)
        .bind(visibility)
        .bind(&description)
        .fetch_one(&self.pool)
        .await?;

        // Add group associations if visibility is 'group'
        if visibility == "group" {
            if let Some(ref group_ids) = search.group_ids {
                for group_id in group_ids {
                    sqlx::query(
                        r#"
                        INSERT INTO saved_search_groups (saved_search_id, group_id)
                        VALUES ($1, $2)
                        ON CONFLICT DO NOTHING
                        "#,
                    )
                    .bind(result.id)
                    .bind(group_id)
                    .execute(&self.pool)
                    .await
                    .map_err(map_group_fk)?;
                }
            }
        }

        Ok(result)
    }

    /// Reject group ids that do not exist (NAN-5162). Existence only: which
    /// groups an owner may share with is unchanged.
    pub async fn ensure_groups_exist(&self, group_ids: &[Uuid]) -> Result<(), SavedSearchRepositoryError> {
        if group_ids.is_empty() {
            return Ok(());
        }
        let found: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM groups WHERE id = ANY($1)")
            .bind(group_ids)
            .fetch_all(&self.pool)
            .await?;
        if group_ids.iter().all(|id| found.contains(id)) {
            Ok(())
        } else {
            Err(SavedSearchRepositoryError::InvalidInput(
                "One or more group_ids do not exist".to_string(),
            ))
        }
    }

    /// Find a saved search by ID with access check for a user session
    pub async fn find_by_id_for_user(
        &self,
        id: Uuid,
        user_id: Uuid,
    ) -> Result<SavedSearchWithContext, SavedSearchRepositoryError> {
        self.find_by_id_for_principal(id, SavedSearchPrincipal::User(user_id))
            .await
    }

    /// Find a saved search by ID with access check for a user or API-key principal (NAN-6425).
    pub async fn find_by_id_for_principal(
        &self,
        id: Uuid,
        principal: SavedSearchPrincipal,
    ) -> Result<SavedSearchWithContext, SavedSearchRepositoryError> {
        // Get the search with owner info
        let row = sqlx::query_as::<_, SavedSearchWithOwner>(
            r#"
            SELECT
                ss.id, ss.name, ss.query, ss.description, ss.time_range, ss.created_at,
                ss.user_id, ss.created_by_api_key_id, ss.visibility, ss.updated_at,
                u.name as owner_name
            FROM saved_searches ss
            LEFT JOIN users u ON u.id = ss.user_id
            WHERE ss.id = $1
            "#,
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(SavedSearchRepositoryError::NotFound(id))?;

        // Convert to SavedSearch for access check
        let search = SavedSearch {
            id: row.id,
            name: row.name.clone(),
            query: row.query.clone(),
            description: row.description.clone(),
            time_range: row.time_range.clone(),
            created_at: row.created_at,
            user_id: row.user_id,
            created_by_api_key_id: row.created_by_api_key_id,
            visibility: row.visibility.clone(),
            updated_at: row.updated_at,
        };

        // Check access — return NotFound (not AccessDenied) when hidden to avoid an
        // existence oracle across private/group searches (NAN-5695 / NAN-6425).
        let has_access = self.check_principal_access(&search, principal).await?;
        if !has_access {
            return Err(SavedSearchRepositoryError::NotFound(id));
        }

        // Get shared groups
        let shared_groups = self.get_shared_groups(id).await?;

        Ok(SavedSearchWithContext {
            id: row.id,
            name: row.name,
            query: row.query,
            description: row.description,
            time_range: row.time_range,
            created_at: row.created_at,
            user_id: row.user_id,
            visibility: row.visibility.unwrap_or_else(|| "public".to_string()),
            updated_at: row.updated_at,
            is_owner: principal.owns_row(row.user_id, row.created_by_api_key_id),
            owner_name: row.owner_name,
            shared_groups,
        })
    }

    /// List all saved searches visible to user (own + public + group-shared)
    pub async fn list_for_user(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<SavedSearchWithContext>, SavedSearchRepositoryError> {
        self.list_for_principal(SavedSearchPrincipal::User(user_id))
            .await
    }

    /// List all saved searches visible to a user or API-key principal (NAN-6425).
    pub async fn list_for_principal(
        &self,
        principal: SavedSearchPrincipal,
    ) -> Result<Vec<SavedSearchWithContext>, SavedSearchRepositoryError> {
        let searches = match principal {
            SavedSearchPrincipal::User(user_id) => {
                sqlx::query_as::<_, SavedSearchWithOwner>(
                    r#"
                    SELECT DISTINCT
                        ss.id, ss.name, ss.query, ss.description, ss.time_range, ss.created_at,
                        ss.user_id, ss.created_by_api_key_id, ss.visibility, ss.updated_at,
                        u.name as owner_name
                    FROM saved_searches ss
                    LEFT JOIN users u ON u.id = ss.user_id
                    LEFT JOIN saved_search_groups ssg ON ssg.saved_search_id = ss.id
                    LEFT JOIN user_groups ug ON ug.group_id = ssg.group_id AND ug.user_id = $1
                    WHERE
                        ss.user_id = $1  -- User owns it
                        OR ss.visibility = 'public'  -- It's public
                        OR (ss.visibility = 'group' AND ug.user_id IS NOT NULL)  -- User is in a shared group
                    ORDER BY ss.created_at DESC
                    "#,
                )
                .bind(user_id)
                .fetch_all(&self.pool)
                .await?
            }
            SavedSearchPrincipal::ApiKey(api_key_id) => {
                // NAN-2145 + NAN-6425: an API key sees searches IT created plus public searches;
                // it never inherits its human owner's private or group-shared UI searches.
                sqlx::query_as::<_, SavedSearchWithOwner>(
                    r#"
                    SELECT
                        ss.id, ss.name, ss.query, ss.description, ss.time_range, ss.created_at,
                        ss.user_id, ss.created_by_api_key_id, ss.visibility, ss.updated_at,
                        u.name as owner_name
                    FROM saved_searches ss
                    LEFT JOIN users u ON u.id = ss.user_id
                    WHERE
                        ss.created_by_api_key_id = $1
                        OR ss.visibility = 'public'
                    ORDER BY ss.created_at DESC
                    "#,
                )
                .bind(api_key_id)
                .fetch_all(&self.pool)
                .await?
            }
        };

        let mut result = Vec::new();
        for row in searches {
            let shared_groups = self.get_shared_groups(row.id).await?;
            result.push(SavedSearchWithContext {
                id: row.id,
                name: row.name,
                query: row.query,
                description: row.description,
                time_range: row.time_range,
                created_at: row.created_at,
                user_id: row.user_id,
                visibility: row.visibility.unwrap_or_else(|| "public".to_string()),
                updated_at: row.updated_at,
                is_owner: principal.owns_row(row.user_id, row.created_by_api_key_id),
                owner_name: row.owner_name,
                shared_groups,
            });
        }

        Ok(result)
    }

    /// List only searches shared with user (not owned by user)
    pub async fn list_shared_with_user(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<SavedSearchWithContext>, SavedSearchRepositoryError> {
        self.list_shared_with_principal(SavedSearchPrincipal::User(user_id))
            .await
    }

    /// List only searches shared with principal (not owned by principal) (NAN-6425).
    pub async fn list_shared_with_principal(
        &self,
        principal: SavedSearchPrincipal,
    ) -> Result<Vec<SavedSearchWithContext>, SavedSearchRepositoryError> {
        let searches = match principal {
            SavedSearchPrincipal::User(user_id) => {
                sqlx::query_as::<_, SavedSearchWithOwner>(
                    r#"
                    SELECT DISTINCT
                        ss.id, ss.name, ss.query, ss.description, ss.time_range, ss.created_at,
                        ss.user_id, ss.created_by_api_key_id, ss.visibility, ss.updated_at,
                        u.name as owner_name
                    FROM saved_searches ss
                    LEFT JOIN users u ON u.id = ss.user_id
                    LEFT JOIN saved_search_groups ssg ON ssg.saved_search_id = ss.id
                    LEFT JOIN user_groups ug ON ug.group_id = ssg.group_id AND ug.user_id = $1
                    WHERE
                        (ss.user_id IS NULL OR ss.user_id != $1)  -- Not owned by user
                        AND (
                            ss.visibility = 'public'  -- It's public
                            OR (ss.visibility = 'group' AND ug.user_id IS NOT NULL)  -- User is in a shared group
                        )
                    ORDER BY ss.created_at DESC
                    "#,
                )
                .bind(user_id)
                .fetch_all(&self.pool)
                .await?
            }
            SavedSearchPrincipal::ApiKey(api_key_id) => {
                sqlx::query_as::<_, SavedSearchWithOwner>(
                    r#"
                    SELECT
                        ss.id, ss.name, ss.query, ss.description, ss.time_range, ss.created_at,
                        ss.user_id, ss.created_by_api_key_id, ss.visibility, ss.updated_at,
                        u.name as owner_name
                    FROM saved_searches ss
                    LEFT JOIN users u ON u.id = ss.user_id
                    WHERE
                        (ss.created_by_api_key_id IS NULL OR ss.created_by_api_key_id != $1)
                        AND ss.visibility = 'public'
                    ORDER BY ss.created_at DESC
                    "#,
                )
                .bind(api_key_id)
                .fetch_all(&self.pool)
                .await?
            }
        };

        let mut result = Vec::new();
        for row in searches {
            let shared_groups = self.get_shared_groups(row.id).await?;
            result.push(SavedSearchWithContext {
                id: row.id,
                name: row.name,
                query: row.query,
                description: row.description,
                time_range: row.time_range,
                created_at: row.created_at,
                user_id: row.user_id,
                visibility: row.visibility.unwrap_or_else(|| "public".to_string()),
                updated_at: row.updated_at,
                is_owner: false,
                owner_name: row.owner_name,
                shared_groups,
            });
        }

        Ok(result)
    }

    /// List only user's own saved searches
    pub async fn list_owned_by_user(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<SavedSearchWithContext>, SavedSearchRepositoryError> {
        self.list_owned_by_principal(SavedSearchPrincipal::User(user_id))
            .await
    }

    /// List only saved searches owned by the given user or API-key principal (NAN-6425).
    pub async fn list_owned_by_principal(
        &self,
        principal: SavedSearchPrincipal,
    ) -> Result<Vec<SavedSearchWithContext>, SavedSearchRepositoryError> {
        let searches = match principal {
            SavedSearchPrincipal::User(user_id) => {
                sqlx::query_as::<_, SavedSearchWithOwner>(
                    r#"
                    SELECT
                        ss.id, ss.name, ss.query, ss.description, ss.time_range, ss.created_at,
                        ss.user_id, ss.created_by_api_key_id, ss.visibility, ss.updated_at,
                        u.name as owner_name
                    FROM saved_searches ss
                    LEFT JOIN users u ON u.id = ss.user_id
                    WHERE ss.user_id = $1
                    ORDER BY ss.created_at DESC
                    "#,
                )
                .bind(user_id)
                .fetch_all(&self.pool)
                .await?
            }
            SavedSearchPrincipal::ApiKey(api_key_id) => {
                sqlx::query_as::<_, SavedSearchWithOwner>(
                    r#"
                    SELECT
                        ss.id, ss.name, ss.query, ss.description, ss.time_range, ss.created_at,
                        ss.user_id, ss.created_by_api_key_id, ss.visibility, ss.updated_at,
                        u.name as owner_name
                    FROM saved_searches ss
                    LEFT JOIN users u ON u.id = ss.user_id
                    WHERE ss.created_by_api_key_id = $1
                    ORDER BY ss.created_at DESC
                    "#,
                )
                .bind(api_key_id)
                .fetch_all(&self.pool)
                .await?
            }
        };

        let mut result = Vec::new();
        for row in searches {
            let shared_groups = self.get_shared_groups(row.id).await?;
            result.push(SavedSearchWithContext {
                id: row.id,
                name: row.name,
                query: row.query,
                description: row.description,
                time_range: row.time_range,
                created_at: row.created_at,
                user_id: row.user_id,
                visibility: row.visibility.unwrap_or_else(|| "private".to_string()),
                updated_at: row.updated_at,
                is_owner: true,
                owner_name: row.owner_name,
                shared_groups,
            });
        }

        Ok(result)
    }

    /// List all saved searches (legacy, no user context)
    pub async fn list(&self) -> Result<Vec<SavedSearch>, SavedSearchRepositoryError> {
        let results = sqlx::query_as::<_, SavedSearch>(
            r#"SELECT * FROM saved_searches ORDER BY created_at DESC"#,
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(results)
    }

    /// Find a saved search by ID (legacy, no user context)
    pub async fn find_by_id(&self, id: Uuid) -> Result<SavedSearch, SavedSearchRepositoryError> {
        let result =
            sqlx::query_as::<_, SavedSearch>(r#"SELECT * FROM saved_searches WHERE id = $1"#)
                .bind(id)
                .fetch_optional(&self.pool)
                .await?
                .ok_or(SavedSearchRepositoryError::NotFound(id))?;

        Ok(result)
    }

    /// Search saved searches by name
    pub async fn search_by_name(
        &self,
        name_pattern: &str,
    ) -> Result<Vec<SavedSearch>, SavedSearchRepositoryError> {
        let results = sqlx::query_as::<_, SavedSearch>(
            r#"SELECT * FROM saved_searches WHERE name ILIKE $1 ORDER BY created_at DESC"#,
        )
        .bind(format!("%{}%", name_pattern))
        .fetch_all(&self.pool)
        .await?;

        Ok(results)
    }

    /// Load a saved search the caller owns, for an owner-only mutation.
    ///
    /// A search the caller is not allowed to see is reported exactly like a
    /// missing one, so update/delete/share never confirm that someone else's
    /// private search exists (NAN-5711 semantics, applied here in NAN-5695):
    /// - missing, or not visible to the caller → `NotFound` (404);
    /// - visible (public / shared with the caller's group) but owned by
    ///   someone else → `AccessDenied` (403).
    async fn find_owned(
        &self,
        id: Uuid,
        principal: SavedSearchPrincipal,
    ) -> Result<SavedSearch, SavedSearchRepositoryError> {
        let existing = self.find_by_id(id).await?;
        if principal.owns_row(existing.user_id, existing.created_by_api_key_id) {
            return Ok(existing);
        }
        let visible = self.check_principal_access(&existing, principal).await?;
        Err(owned_mutation_denied_error(id, visible))
    }

    /// Why an owner-scoped write (`... WHERE id = $1 AND ...`) matched
    /// no row: the search is gone, hidden from the caller, or someone else's.
    /// Probed only after the write misses, so the owner's path stays one
    /// statement and a concurrent delete reads as `NotFound`, not a 500.
    async fn owned_write_miss(
        &self,
        id: Uuid,
        principal: SavedSearchPrincipal,
    ) -> SavedSearchRepositoryError {
        match self.find_owned(id, principal).await {
            Err(e) => e,
            // Owned now but the write missed: the row changed hands or
            // vanished and came back between the two statements. Treat it
            // like the delete that most likely raced us.
            Ok(_) => SavedSearchRepositoryError::NotFound(id),
        }
    }

    /// Update a saved search (owner only, human user session)
    pub async fn update(
        &self,
        id: Uuid,
        update: &UpdateSavedSearch,
        user_id: Uuid,
    ) -> Result<SavedSearch, SavedSearchRepositoryError> {
        self.update_for_principal(id, update, SavedSearchPrincipal::User(user_id))
            .await
    }

    /// Update a saved search (owner only, human user or creating API key) (NAN-6425).
    pub async fn update_for_principal(
        &self,
        id: Uuid,
        update: &UpdateSavedSearch,
        principal: SavedSearchPrincipal,
    ) -> Result<SavedSearch, SavedSearchRepositoryError> {
        // NAN-5695: `None` keeps the description; `Some("")` clears it.
        // Validated first: a 400 for bad input says nothing about the row.
        let description_supplied = update.description.is_some();
        let description = normalize_saved_search_description(update.description.as_deref())?;

        // Ownership is part of the write (atomic); a miss is explained after.
        let (owner_sql, owner_id) = match principal {
            SavedSearchPrincipal::User(uid) => (
                r#"
                UPDATE saved_searches SET
                    name = COALESCE($2, name),
                    query = COALESCE($3, query),
                    time_range = COALESCE($4, time_range),
                    description = CASE WHEN $5 THEN $6 ELSE description END,
                    updated_at = NOW()
                WHERE id = $1 AND user_id = $7
                RETURNING *
                "#,
                uid,
            ),
            SavedSearchPrincipal::ApiKey(kid) => (
                r#"
                UPDATE saved_searches SET
                    name = COALESCE($2, name),
                    query = COALESCE($3, query),
                    time_range = COALESCE($4, time_range),
                    description = CASE WHEN $5 THEN $6 ELSE description END,
                    updated_at = NOW()
                WHERE id = $1 AND created_by_api_key_id = $7
                RETURNING *
                "#,
                kid,
            ),
        };
        let result = sqlx::query_as::<_, SavedSearch>(owner_sql)
            .bind(id)
            .bind(&update.name)
            .bind(&update.query)
            .bind(&update.time_range)
            .bind(description_supplied)
            .bind(&description)
            .bind(owner_id)
            .fetch_optional(&self.pool)
            .await?;

        match result {
            Some(updated) => Ok(updated),
            None => Err(self.owned_write_miss(id, principal).await),
        }
    }

    /// Update a saved search's query as a system/admin migration without
    /// requiring a `user_id` ownership match (supports legacy rows where
    /// `user_id IS NULL`), enforcing an optional optimistic lock on
    /// `updated_at`.
    pub async fn update_query_as_system(
        &self,
        id: Uuid,
        query: &str,
        expected_updated_at: Option<DateTime<Utc>>,
    ) -> Result<Option<SavedSearch>, sqlx::Error> {
        sqlx::query_as::<_, SavedSearch>(
            r#"
            UPDATE saved_searches
               SET query = $2,
                   updated_at = NOW()
             WHERE id = $1
               AND ($3::timestamptz IS NULL OR updated_at = $3)
            RETURNING *
            "#,
        )
        .bind(id)
        .bind(query)
        .bind(expected_updated_at)
        .fetch_optional(&self.pool)
        .await
    }

    /// Atomically update a saved search's query as a system/admin migration
    /// ONLY when the currently stored query still matches `expected_current_query`
    /// (trimmed) and, when supplied, `updated_at` matches `expected_updated_at`.
    /// Prevents concurrent analyst edits from being silently overwritten during
    /// forward migration apply or rollback.
    pub async fn update_query_as_system_cas(
        &self,
        id: Uuid,
        new_query: &str,
        expected_current_query: &str,
        expected_updated_at: Option<DateTime<Utc>>,
    ) -> Result<Option<SavedSearch>, sqlx::Error> {
        sqlx::query_as::<_, SavedSearch>(
            r#"
            UPDATE saved_searches
               SET query = $2,
                   updated_at = NOW()
             WHERE id = $1
               AND btrim(query) = btrim($3)
               AND ($4::timestamptz IS NULL OR updated_at = $4)
            RETURNING *
            "#,
        )
        .bind(id)
        .bind(new_query)
        .bind(expected_current_query)
        .bind(expected_updated_at)
        .fetch_optional(&self.pool)
        .await
    }

    /// Check whether `user_id` has read access to saved search `id` (owner,
    /// `public`, or member of a `group` share). Returns `Ok(false)` when the
    /// saved search does not exist or is private to another user.
    pub async fn user_can_view_by_id(
        &self,
        id: Uuid,
        user_id: Uuid,
    ) -> Result<bool, SavedSearchRepositoryError> {
        self.principal_can_view_by_id(id, SavedSearchPrincipal::User(user_id))
            .await
    }

    /// Check whether `principal` (user or API key) has read access to saved search `id` (NAN-6425).
    pub async fn principal_can_view_by_id(
        &self,
        id: Uuid,
        principal: SavedSearchPrincipal,
    ) -> Result<bool, SavedSearchRepositoryError> {
        let search = match self.find_by_id(id).await {
            Ok(s) => s,
            Err(SavedSearchRepositoryError::NotFound(_)) => return Ok(false),
            Err(e) => return Err(e),
        };
        self.check_principal_access(&search, principal).await
    }

    /// Delete a saved search (owner only, human user session)
    pub async fn delete(&self, id: Uuid, user_id: Uuid) -> Result<(), SavedSearchRepositoryError> {
        self.delete_for_principal(id, SavedSearchPrincipal::User(user_id))
            .await
    }

    /// Delete a saved search (owner only, human user or creating API key) (NAN-6425).
    pub async fn delete_for_principal(
        &self,
        id: Uuid,
        principal: SavedSearchPrincipal,
    ) -> Result<(), SavedSearchRepositoryError> {
        // Ownership is part of the delete (atomic); a miss is explained after.
        let (delete_sql, owner_id) = match principal {
            SavedSearchPrincipal::User(uid) => (
                r#"DELETE FROM saved_searches WHERE id = $1 AND user_id = $2"#,
                uid,
            ),
            SavedSearchPrincipal::ApiKey(kid) => (
                r#"DELETE FROM saved_searches WHERE id = $1 AND created_by_api_key_id = $2"#,
                kid,
            ),
        };
        let result = sqlx::query(delete_sql)
            .bind(id)
            .bind(owner_id)
            .execute(&self.pool)
            .await?;

        if result.rows_affected() == 0 {
            return Err(self.owned_write_miss(id, principal).await);
        }

        Ok(())
    }

    /// Share a saved search (change visibility and groups, human user session)
    /// Returns the updated search and a list of users who lost access
    pub async fn share(
        &self,
        id: Uuid,
        request: &ShareSavedSearchRequest,
        user_id: Uuid,
    ) -> Result<ShareResult, SavedSearchRepositoryError> {
        self.share_for_principal(id, request, SavedSearchPrincipal::User(user_id))
            .await
    }

    /// Share a saved search (owner only, human user or creating API key) (NAN-6425).
    pub async fn share_for_principal(
        &self,
        id: Uuid,
        request: &ShareSavedSearchRequest,
        principal: SavedSearchPrincipal,
    ) -> Result<ShareResult, SavedSearchRepositoryError> {
        // NAN-5162: validate before any lookup or write, so a bad request neither
        // leaks row existence/constraint text nor leaves the search half-updated.
        validate_saved_search_visibility(&request.visibility)?;
        if request.visibility == "group" {
            if let Some(ref group_ids) = request.group_ids {
                self.ensure_groups_exist(group_ids).await?;
            }
        }

        let existing = self.find_owned(id, principal).await?;

        // Get current groups BEFORE the change (to track who loses access)
        let old_groups = self.get_shared_groups(id).await?;
        let old_group_ids: std::collections::HashSet<Uuid> =
            old_groups.iter().map(|g| g.id).collect();

        // Determine new group IDs
        let new_group_ids: std::collections::HashSet<Uuid> = if request.visibility == "group" {
            request
                .group_ids
                .as_ref()
                .map(|ids| ids.iter().copied().collect())
                .unwrap_or_default()
        } else {
            std::collections::HashSet::new()
        };

        // Find groups that are being REMOVED (were shared, now aren't)
        let removed_group_ids: Vec<Uuid> =
            old_group_ids.difference(&new_group_ids).copied().collect();

        // Get users in removed groups who will lose access (excluding the owning user)
        let owner_user_id = existing.user_id.unwrap_or(Uuid::nil());
        let users_who_lost_access = if !removed_group_ids.is_empty() {
            self.get_users_in_groups(&removed_group_ids, owner_user_id)
                .await?
        } else {
            Vec::new()
        };

        // Run visibility update + group rewrite + post-state read in one transaction so a
        // mid-flight FK failure or concurrent API-key deletion cannot leave partial state.
        let mut tx = self.pool.begin().await?;

        // Update visibility atomically guarded by ownership
        let (vis_sql, owner_id) = match principal {
            SavedSearchPrincipal::User(uid) => (
                r#"
                UPDATE saved_searches
                SET visibility = $2, updated_at = NOW()
                WHERE id = $1 AND user_id = $3
                RETURNING *
                "#,
                uid,
            ),
            SavedSearchPrincipal::ApiKey(kid) => (
                r#"
                UPDATE saved_searches
                SET visibility = $2, updated_at = NOW()
                WHERE id = $1 AND created_by_api_key_id = $3
                RETURNING *
                "#,
                kid,
            ),
        };
        let Some(updated) = sqlx::query_as::<_, SavedSearch>(vis_sql)
            .bind(id)
            .bind(&request.visibility)
            .bind(owner_id)
            .fetch_optional(&mut *tx)
            .await?
        else {
            drop(tx);
            return Err(self.owned_write_miss(id, principal).await);
        };

        // Clear existing group associations
        sqlx::query(r#"DELETE FROM saved_search_groups WHERE saved_search_id = $1"#)
            .bind(id)
            .execute(&mut *tx)
            .await?;

        // Add new group associations if visibility is 'group'
        if request.visibility == "group" {
            if let Some(ref group_ids) = request.group_ids {
                for group_id in group_ids {
                    sqlx::query(
                        r#"
                        INSERT INTO saved_search_groups (saved_search_id, group_id)
                        VALUES ($1, $2)
                        ON CONFLICT DO NOTHING
                        "#,
                    )
                    .bind(id)
                    .bind(group_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_group_fk)?;
                }
            }
        }

        let owner_name: Option<String> = if let Some(uid) = updated.user_id {
            sqlx::query_scalar("SELECT name FROM users WHERE id = $1")
                .bind(uid)
                .fetch_optional(&mut *tx)
                .await?
        } else {
            None
        };
        let shared_groups: Vec<SharedGroup> = sqlx::query_as::<_, (Uuid, String)>(
            r#"
            SELECT g.id, g.name
            FROM groups g
            JOIN saved_search_groups ssg ON ssg.group_id = g.id
            WHERE ssg.saved_search_id = $1
            "#,
        )
        .bind(id)
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .map(|(gid, gname)| SharedGroup {
            id: gid,
            name: gname,
        })
        .collect();

        tx.commit().await?;

        let search = SavedSearchWithContext {
            id: updated.id,
            name: updated.name,
            query: updated.query,
            description: updated.description,
            time_range: updated.time_range,
            created_at: updated.created_at,
            user_id: updated.user_id,
            visibility: updated.visibility.unwrap_or_else(|| "public".to_string()),
            updated_at: updated.updated_at,
            is_owner: principal.owns_row(updated.user_id, updated.created_by_api_key_id),
            owner_name,
            shared_groups,
        };
        Ok(ShareResult {
            search,
            users_who_lost_access,
        })
    }

    /// Get users in the specified groups (excluding a specific user, e.g., the owner)
    async fn get_users_in_groups(
        &self,
        group_ids: &[Uuid],
        exclude_user_id: Uuid,
    ) -> Result<Vec<AffectedUser>, SavedSearchRepositoryError> {
        if group_ids.is_empty() {
            return Ok(Vec::new());
        }

        let users = sqlx::query_as::<_, (Uuid, String, String)>(
            r#"
            SELECT DISTINCT u.id, u.name, u.email
            FROM users u
            JOIN user_groups ug ON ug.user_id = u.id
            WHERE ug.group_id = ANY($1) AND u.id != $2
            "#,
        )
        .bind(group_ids)
        .bind(exclude_user_id)
        .fetch_all(&self.pool)
        .await?;

        Ok(users
            .into_iter()
            .map(|(user_id, user_name, user_email)| AffectedUser {
                user_id,
                user_name,
                user_email,
            })
            .collect())
    }

    /// Check if a principal (user session or API key) has read access to a saved search (NAN-6425).
    async fn check_principal_access(
        &self,
        search: &SavedSearch,
        principal: SavedSearchPrincipal,
    ) -> Result<bool, SavedSearchRepositoryError> {
        // Owner always has access
        if principal.owns_row(search.user_id, search.created_by_api_key_id) {
            return Ok(true);
        }

        // Public searches are visible to all
        if search.visibility.as_deref() == Some("public") {
            return Ok(true);
        }

        // For group visibility, check if human user is in any shared group.
        // API keys never inherit their owning user's group shares (NAN-2145).
        if search.visibility.as_deref() == Some("group") {
            if let SavedSearchPrincipal::User(user_id) = principal {
                let count: (i64,) = sqlx::query_as(
                    r#"
                    SELECT COUNT(*)
                    FROM saved_search_groups ssg
                    JOIN user_groups ug ON ug.group_id = ssg.group_id
                    WHERE ssg.saved_search_id = $1 AND ug.user_id = $2
                    "#,
                )
                .bind(search.id)
                .bind(user_id)
                .fetch_one(&self.pool)
                .await?;

                return Ok(count.0 > 0);
            }
        }

        // Private searches (or group-shared searches viewed by an API key) — denied
        Ok(false)
    }

    /// Get shared groups for a saved search
    async fn get_shared_groups(
        &self,
        search_id: Uuid,
    ) -> Result<Vec<SharedGroup>, SavedSearchRepositoryError> {
        let groups = sqlx::query_as::<_, (Uuid, String)>(
            r#"
            SELECT g.id, g.name
            FROM groups g
            JOIN saved_search_groups ssg ON ssg.group_id = g.id
            WHERE ssg.saved_search_id = $1
            "#,
        )
        .bind(search_id)
        .fetch_all(&self.pool)
        .await?;

        Ok(groups
            .into_iter()
            .map(|(id, name)| SharedGroup { id, name })
            .collect())
    }
}

/// Why a non-owner's mutation of an existing saved search is refused: 403
/// only when the caller can already see it, otherwise 404 so existence does
/// not leak (NAN-5695).
fn owned_mutation_denied_error(id: Uuid, visible_to_caller: bool) -> SavedSearchRepositoryError {
    if visible_to_caller {
        SavedSearchRepositoryError::AccessDenied
    } else {
        SavedSearchRepositoryError::NotFound(id)
    }
}

#[cfg(test)]
#[path = "saved_searches_tests.rs"]
mod tests;

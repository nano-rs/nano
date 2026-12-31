// SPDX-License-Identifier: AGPL-3.0-or-later

//! Group repository for CRUD operations
//!
//! Requirements: 6.1, 6.2, 6.3, 6.6

use std::collections::HashMap;

use sqlx::PgPool;
use thiserror::Error;
use uuid::Uuid;

use crate::auth::types::{
    builtin_groups, CreateGroupRequest, Group, RoleSummary, UpdateGroupRequest, User,
};

#[derive(Error, Debug)]
pub enum GroupRepositoryError {
    #[error("Database error: {0}")]
    DatabaseError(#[from] sqlx::Error),
    #[error("Group not found: {0}")]
    NotFound(Uuid),
    #[error("Group name already exists: {0}")]
    NameExists(String),
    #[error("Cannot modify system group: {0}")]
    CannotModifySystemGroup(String),
    #[error("Cannot delete system group: {0}")]
    CannotDeleteSystemGroup(String),
    #[error("grant authority changed during validation; retry the request")]
    GrantAuthorityChanged,
    /// NAN-5742: the delete raised an integrity violation (a reference that
    /// does not detach deleted groups, or a NOT NULL / CHECK its SET NULL
    /// cascade broke). Refused, nothing changed.
    #[error("deleting the group would break {} (SQLSTATE {})", .0.label(), .0.sqlstate)]
    DeleteBlocked(super::DeleteIntegrityViolation),
}

/// Repository for group operations
#[derive(Clone)]
pub struct GroupRepository {
    pool: PgPool,
}

impl GroupRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// List all groups
    pub async fn list_groups(&self) -> Result<Vec<Group>, GroupRepositoryError> {
        let groups =
            sqlx::query_as::<_, Group>("SELECT * FROM groups ORDER BY is_system DESC, name ASC")
                .fetch_all(&self.pool)
                .await?;

        Ok(groups)
    }

    /// Get a group by ID
    pub async fn get_group(&self, id: Uuid) -> Result<Group, GroupRepositoryError> {
        sqlx::query_as::<_, Group>("SELECT * FROM groups WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(GroupRepositoryError::NotFound(id))
    }

    /// Create a new group
    /// Requirements: 6.1
    pub async fn create_group(
        &self,
        request: &CreateGroupRequest,
    ) -> Result<Group, GroupRepositoryError> {
        // Check if name already exists
        let existing = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM groups WHERE name = $1")
            .bind(&request.name)
            .fetch_one(&self.pool)
            .await?;

        if existing > 0 {
            return Err(GroupRepositoryError::NameExists(request.name.clone()));
        }

        // Create the group
        let group = sqlx::query_as::<_, Group>(
            r#"
            INSERT INTO groups (name, description, is_system)
            VALUES ($1, $2, FALSE)
            RETURNING *
            "#,
        )
        .bind(&request.name)
        .bind(&request.description)
        .fetch_one(&self.pool)
        .await?;

        // Add roles if provided
        for role_id in &request.role_ids {
            sqlx::query(
                "INSERT INTO group_roles (group_id, role_id) VALUES ($1, $2) ON CONFLICT DO NOTHING"
            )
            .bind(group.id)
            .bind(role_id)
            .execute(&self.pool)
            .await?;
        }

        Ok(group)
    }

    /// Create a group only if the authoritative grant snapshot is still
    /// current, and keep the generation locked through the role assignments.
    pub async fn create_group_authorized(
        &self,
        request: &CreateGroupRequest,
        stamp: crate::auth::GrantAuthorityStamp,
    ) -> Result<Group, GroupRepositoryError> {
        let mut tx = self.pool.begin().await?;
        if !crate::auth::lock_and_verify_grant_authority(&mut tx, stamp).await? {
            return Err(GroupRepositoryError::GrantAuthorityChanged);
        }

        let group = sqlx::query_as::<_, Group>(
            r#"
            INSERT INTO groups (name, description, is_system)
            VALUES ($1, $2, FALSE)
            RETURNING *
            "#,
        )
        .bind(&request.name)
        .bind(&request.description)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| {
            if let sqlx::Error::Database(ref db_err) = e {
                if db_err.constraint() == Some("groups_name_key") {
                    return GroupRepositoryError::NameExists(request.name.clone());
                }
            }
            GroupRepositoryError::DatabaseError(e)
        })?;

        for role_id in &request.role_ids {
            sqlx::query(
                "INSERT INTO group_roles (group_id, role_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
            )
            .bind(group.id)
            .bind(role_id)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(group)
    }

    /// Update a group
    pub async fn update_group(
        &self,
        id: Uuid,
        request: &UpdateGroupRequest,
    ) -> Result<Group, GroupRepositoryError> {
        let existing = self.get_group(id).await?;

        // Check name uniqueness if changing name
        if let Some(ref new_name) = request.name {
            if new_name != &existing.name {
                // Cannot rename system groups
                if existing.is_system {
                    return Err(GroupRepositoryError::CannotModifySystemGroup(
                        existing.name.clone(),
                    ));
                }

                let count = sqlx::query_scalar::<_, i64>(
                    "SELECT COUNT(*) FROM groups WHERE name = $1 AND id != $2",
                )
                .bind(new_name)
                .bind(id)
                .fetch_one(&self.pool)
                .await?;

                if count > 0 {
                    return Err(GroupRepositoryError::NameExists(new_name.clone()));
                }
            }
        }

        let name = request.name.as_ref().unwrap_or(&existing.name);
        let description = request.description.clone().or(existing.description);

        let group = sqlx::query_as::<_, Group>(
            r#"
            UPDATE groups SET
                name = $2,
                description = $3,
                updated_at = NOW()
            WHERE id = $1
            RETURNING *
            "#,
        )
        .bind(id)
        .bind(name)
        .bind(description)
        .fetch_one(&self.pool)
        .await?;

        Ok(group)
    }

    /// Delete a group
    /// Requirements: 6.6
    pub async fn delete_group(&self, id: Uuid) -> Result<(), GroupRepositoryError> {
        let group = self.get_group(id).await?;

        // Cannot delete system groups
        if group.is_system {
            return Err(GroupRepositoryError::CannotDeleteSystemGroup(group.name));
        }

        // Delete group (user_groups and group_roles cascade)
        sqlx::query("DELETE FROM groups WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(|e| match super::DeleteIntegrityViolation::from_sqlx(&e) {
                Some(v) => GroupRepositoryError::DeleteBlocked(v),
                None => GroupRepositoryError::DatabaseError(e),
            })?;

        Ok(())
    }

    /// The roles of every group, by group id.
    pub async fn roles_by_group(
        &self,
    ) -> Result<HashMap<Uuid, Vec<RoleSummary>>, GroupRepositoryError> {
        let rows: Vec<(Uuid, Uuid, String)> = sqlx::query_as(
            "SELECT gr.group_id, r.id, r.name FROM group_roles gr \
             JOIN roles r ON r.id = gr.role_id ORDER BY r.name",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut roles: HashMap<Uuid, Vec<RoleSummary>> = HashMap::new();
        for (group, id, name) in rows {
            roles.entry(group).or_default().push(RoleSummary { id, name });
        }
        Ok(roles)
    }

    /// How many members each group has, by group id; a group without any is
    /// left out. `among` counts only those accounts.
    pub async fn member_counts(
        &self,
        among: Option<&[Uuid]>,
    ) -> Result<HashMap<Uuid, i64>, GroupRepositoryError> {
        let rows: Vec<(Uuid, i64)> = sqlx::query_as(
            "SELECT group_id, COUNT(*) FROM user_groups \
              WHERE $1::uuid[] IS NULL OR user_id = ANY($1) GROUP BY group_id",
        )
        .bind(among)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().collect())
    }

    /// Get roles assigned to a group
    /// Requirements: 6.2
    pub async fn get_group_roles(
        &self,
        group_id: Uuid,
    ) -> Result<Vec<RoleSummary>, GroupRepositoryError> {
        let roles = sqlx::query_as::<_, RoleSummary>(
            r#"
            SELECT r.id, r.name
            FROM roles r
            INNER JOIN group_roles gr ON r.id = gr.role_id
            WHERE gr.group_id = $1
            ORDER BY r.name
            "#,
        )
        .bind(group_id)
        .fetch_all(&self.pool)
        .await?;

        Ok(roles)
    }

    /// Get the restricted `source_type` values this group is granted visibility
    /// into (NAN-1797 per-source RBAC). Group membership therefore confers DATA
    /// visibility beyond role permissions: any member sees these otherwise-hidden
    /// sources. Used by the NAN-2121 privilege-grant validator so a source-scoped
    /// caller cannot place an account in a group that can see a source the caller
    /// itself is denied. Raw string values (not log_sources UUIDs); the caller
    /// normalizes (trim + lowercase) before comparing, matching
    /// `SourceScopeResolver`.
    pub async fn get_group_source_type_grants(
        &self,
        group_id: Uuid,
    ) -> Result<Vec<String>, GroupRepositoryError> {
        let sources = sqlx::query_scalar::<_, String>(
            "SELECT source_type FROM source_type_grants WHERE group_id = $1",
        )
        .bind(group_id)
        .fetch_all(&self.pool)
        .await?;

        Ok(sources)
    }

    /// Set roles for a group (replaces existing)
    /// Requirements: 6.2
    pub async fn set_group_roles(
        &self,
        group_id: Uuid,
        role_ids: &[Uuid],
    ) -> Result<(), GroupRepositoryError> {
        // Verify group exists. NAN-2121: the built-in Everyone group has a FIXED
        // baseline role set that must not be mutated at runtime — a `groups:edit`
        // principal passing an empty/reduced role_ids list would strip Everyone's
        // seeded ReadOnly role and revoke baseline permissions for every user (the
        // empty-list case even slips past the privilege-grant subset check, since
        // granting nothing is vacuously allowed). Guard EVERYONE specifically:
        // other system groups (Admins, and the Triage/Tier queue groups from
        // migration 154, which set is_system only to prevent DELETION) legitimately
        // accept role changes.
        let group = self.get_group(group_id).await?;
        if group_id == builtin_groups::EVERYONE_ID {
            return Err(GroupRepositoryError::CannotModifySystemGroup(group.name));
        }

        // Replace atomically so a bad role_id (FK violation) cannot leave the
        // group with its old assignments already deleted (partial mutation).
        let mut tx = self.pool.begin().await?;

        sqlx::query("DELETE FROM group_roles WHERE group_id = $1")
            .bind(group_id)
            .execute(&mut *tx)
            .await?;

        for role_id in role_ids {
            sqlx::query(
                "INSERT INTO group_roles (group_id, role_id) VALUES ($1, $2) ON CONFLICT DO NOTHING"
            )
            .bind(group_id)
            .bind(role_id)
            .execute(&mut *tx)
            .await?;
        }

        crate::auth::authz_generation::bump_group_members(&mut tx, group_id).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Replace group roles under the generation returned by the authoritative
    /// privilege-grant validator.
    pub async fn set_group_roles_authorized(
        &self,
        group_id: Uuid,
        role_ids: &[Uuid],
        stamp: crate::auth::GrantAuthorityStamp,
    ) -> Result<(), GroupRepositoryError> {
        let mut tx = self.pool.begin().await?;
        if !crate::auth::lock_and_verify_grant_authority(&mut tx, stamp).await? {
            return Err(GroupRepositoryError::GrantAuthorityChanged);
        }
        let group = sqlx::query_as::<_, Group>("SELECT * FROM groups WHERE id = $1 FOR UPDATE")
            .bind(group_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(GroupRepositoryError::NotFound(group_id))?;
        if group_id == builtin_groups::EVERYONE_ID {
            return Err(GroupRepositoryError::CannotModifySystemGroup(group.name));
        }

        sqlx::query("DELETE FROM group_roles WHERE group_id = $1")
            .bind(group_id)
            .execute(&mut *tx)
            .await?;
        for role_id in role_ids {
            sqlx::query(
                "INSERT INTO group_roles (group_id, role_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
            )
            .bind(group_id)
            .bind(role_id)
            .execute(&mut *tx)
            .await?;
        }
        crate::auth::authz_generation::bump_group_members(&mut tx, group_id).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Get members of a group
    /// Requirements: 6.3
    pub async fn get_group_members(
        &self,
        group_id: Uuid,
    ) -> Result<Vec<User>, GroupRepositoryError> {
        // Verify group exists
        self.get_group(group_id).await?;

        let users = sqlx::query_as::<_, User>(
            r#"
            SELECT u.*
            FROM users u
            INNER JOIN user_groups ug ON u.id = ug.user_id
            WHERE ug.group_id = $1
            ORDER BY u.name
            "#,
        )
        .bind(group_id)
        .fetch_all(&self.pool)
        .await?;

        Ok(users)
    }

    /// Add a user to a group
    /// Requirements: 6.3
    pub async fn add_user_to_group(
        &self,
        user_id: Uuid,
        group_id: Uuid,
    ) -> Result<(), GroupRepositoryError> {
        // Verify group exists
        self.get_group(group_id).await?;

        sqlx::query(
            "INSERT INTO user_groups (user_id, group_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(user_id)
        .bind(group_id)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    /// Remove a user from a group
    /// Requirements: 6.3
    pub async fn remove_user_from_group(
        &self,
        user_id: Uuid,
        group_id: Uuid,
    ) -> Result<(), GroupRepositoryError> {
        // Cannot remove from Everyone group
        if group_id == builtin_groups::EVERYONE_ID {
            return Err(GroupRepositoryError::CannotModifySystemGroup(
                "Everyone".to_string(),
            ));
        }

        sqlx::query("DELETE FROM user_groups WHERE user_id = $1 AND group_id = $2")
            .bind(user_id)
            .bind(group_id)
            .execute(&self.pool)
            .await?;

        Ok(())
    }

    /// Get member count for a group
    pub async fn get_member_count(&self, group_id: Uuid) -> Result<i64, GroupRepositoryError> {
        let count =
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM user_groups WHERE group_id = $1")
                .bind(group_id)
                .fetch_one(&self.pool)
                .await?;

        Ok(count)
    }

    /// Count groups
    pub async fn count_groups(&self) -> Result<i64, GroupRepositoryError> {
        let count = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM groups")
            .fetch_one(&self.pool)
            .await?;
        Ok(count)
    }

    /// Check if a user is in a group
    pub async fn is_user_in_group(
        &self,
        user_id: Uuid,
        group_id: Uuid,
    ) -> Result<bool, GroupRepositoryError> {
        let count = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM user_groups WHERE user_id = $1 AND group_id = $2",
        )
        .bind(user_id)
        .bind(group_id)
        .fetch_one(&self.pool)
        .await?;

        Ok(count > 0)
    }

    /// Get all permissions for a user through their group memberships
    pub async fn get_user_permissions(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<String>, GroupRepositoryError> {
        let permissions = sqlx::query_scalar::<_, String>(
            r#"
            SELECT DISTINCT rp.permission_id
            FROM user_groups ug
            INNER JOIN group_roles gr ON ug.group_id = gr.group_id
            INNER JOIN role_permissions rp ON gr.role_id = rp.role_id
            WHERE ug.user_id = $1
            ORDER BY rp.permission_id
            "#,
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;

        Ok(permissions)
    }

    /// Get all role names for a user through their group memberships
    pub async fn get_user_roles(&self, user_id: Uuid) -> Result<Vec<String>, GroupRepositoryError> {
        let roles = sqlx::query_scalar::<_, String>(
            r#"
            SELECT DISTINCT r.name
            FROM user_groups ug
            INNER JOIN group_roles gr ON ug.group_id = gr.group_id
            INNER JOIN roles r ON gr.role_id = r.id
            WHERE ug.user_id = $1
            ORDER BY r.name
            "#,
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;

        Ok(roles)
    }
}

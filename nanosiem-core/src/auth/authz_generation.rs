// SPDX-License-Identifier: AGPL-3.0-or-later
//! Per-user authorization generation (NAN-3904 / NAN-4902 lane H).
//!
//! `users.authz_generation` (open migration 296) is bumped in the writing
//! transaction by a trigger on every effective `user_groups` INSERT/DELETE —
//! the SSO sign-in reconciler, an IdP-group mapping replacement, and admin
//! membership edits alike. The permission, user-status and source-scope caches
//! of EVERY process (api and search replicas) record the generation an entry
//! was computed at and compare it with the current one on each cache hit, so a
//! group shrink takes effect on the next request everywhere instead of at the
//! cache TTL. The check is one primary-key lookup; process-local eviction
//! alone could not reach the other replicas.
//!
//! A change to what a group or role grants touches no `user_groups` row, so its
//! writer calls [`bump_group_members`] or [`bump_role_holders`] in the same
//! transaction (NAN-6308).
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

/// The user's current authorization generation; `None` for an unknown user.
pub async fn current_authz_generation(pool: &PgPool, user_id: Uuid) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar::<_, i64>("SELECT authz_generation FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_optional(pool)
        .await
}

/// End the cached access of everyone in `group_id`.
pub(crate) async fn bump_group_members(conn: &mut PgConnection, group_id: Uuid) -> Result<(), sqlx::Error> {
    bump(conn, "SELECT user_id FROM user_groups WHERE group_id = $1", group_id).await
}

/// End the cached access of everyone who holds `role_id` through a group.
pub(crate) async fn bump_role_holders(conn: &mut PgConnection, role_id: Uuid) -> Result<(), sqlx::Error> {
    bump(
        conn,
        "SELECT ug.user_id FROM user_groups ug JOIN group_roles gr ON gr.group_id = ug.group_id \
          WHERE gr.role_id = $1",
        role_id,
    )
    .await
}

/// Locks in id order, so two of these cannot deadlock.
async fn bump(conn: &mut PgConnection, users: &'static str, id: Uuid) -> Result<(), sqlx::Error> {
    let sql = format!(
        "WITH affected AS (SELECT id FROM users WHERE id IN ({users}) ORDER BY id FOR NO KEY UPDATE) \
         UPDATE users u SET authz_generation = u.authz_generation + 1 \
           FROM affected WHERE u.id = affected.id"
    );
    sqlx::query(sqlx::AssertSqlSafe(sql)).bind(id).execute(conn).await?;
    Ok(())
}

/// Whether a cache entry computed at `cached` may serve a request whose
/// current generation read returned `current`. Any read failure or unknown
/// user is a miss (the caller reloads and applies its own fail-closed rule).
pub fn generation_still_current(cached: Option<i64>, current: &Result<Option<i64>, sqlx::Error>) -> bool {
    matches!((cached, current), (Some(c), Ok(Some(now))) if c == *now)
}

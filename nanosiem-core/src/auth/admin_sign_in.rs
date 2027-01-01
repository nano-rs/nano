// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6308: a change to how people sign in must leave an administrator who can
//! still sign in. An active administrator is not enough: one whose only sign-in
//! is the provider being removed is locked out with everyone else.

use sqlx::PgConnection;

use super::{builtin_roles, RuleReadScope};

/// Serialize sign-in changes with each other and with role changes (which hold
/// the same row), so two changes cannot each count on what the other removes.
/// Take it before any provider row.
pub(crate) async fn lock_sign_in_changes(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT 1 FROM grant_authority_version WHERE singleton = TRUE FOR UPDATE")
        .execute(conn)
        .await?;
    Ok(())
}

/// Whether an active administrator of the whole deployment can sign in as things
/// stand on `conn`. One limited to a single tenant does not count: it cannot
/// repair sign-in for the others. It signs in with a password `AuthService::login`
/// accepts, or through a linked, enabled SSO provider. Run it after the change,
/// inside its transaction.
pub(crate) async fn an_admin_can_sign_in(conn: &mut PgConnection) -> Result<bool, sqlx::Error> {
    // The open edition has no SSO, and so no provider table. Gate the SQL
    // referencing `oidc_providers` at compile time so open builds (and
    // `open_core_relation_inventory`) never reference an enterprise-only table.
    #[cfg(feature = "enterprise")]
    let (by_sso, unlinked) = {
        let has_sso: bool =
            sqlx::query_scalar("SELECT to_regclass('public.oidc_providers') IS NOT NULL")
                .fetch_one(&mut *conn)
                .await?;
        if has_sso {
            (
                "EXISTS (SELECT 1 FROM oidc_providers p WHERE p.id = u.oidc_provider_id AND p.enabled)",
                "NOT EXISTS (SELECT 1 FROM oidc_providers p WHERE p.id = u.oidc_provider_id)",
            )
        } else {
            ("FALSE", "TRUE")
        }
    };
    #[cfg(not(feature = "enterprise"))]
    let (by_sso, unlinked) = ("FALSE", "TRUE");
    // Assembled only from the literals above.
    let sql = format!(
        r#"
        SELECT array_agg(r.name)
          FROM users u
          JOIN user_groups ug ON ug.user_id = u.id
          JOIN group_roles gr ON gr.group_id = ug.group_id
          JOIN roles r ON r.id = gr.role_id
         WHERE u.status = 'active' AND (
                {by_sso}
                OR (
                    ({unlinked} OR u.local_login_break_glass)
                    AND starts_with(u.password_hash, '$2') AND length(u.password_hash) = 60
                    AND COALESCE((SELECT local_password_auth_enabled FROM system_settings
                                  WHERE id = 'default'), TRUE)
                )
            )
         GROUP BY u.id
        HAVING bool_or(r.id = $1)
        "#
    );
    let admins: Vec<Vec<String>> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(builtin_roles::ADMIN_ID)
        .fetch_all(conn)
        .await?;
    Ok(admins.iter().any(|roles| !RuleReadScope::for_roles(roles).is_limited()))
}

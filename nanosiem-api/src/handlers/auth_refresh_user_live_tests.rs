// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6182 — the `user` of a refresh response is what `/api/auth/me` answers
//! for the new token, for unrestricted, source-restricted and demo users, and
//! it is left out rather than guessed when it cannot be read.
//!
//! `NANOSIEM_TEST_DATABASE_URL=postgres://… cargo test -p nanosiem-api --lib -- refresh_user_live --ignored`

use nanosiem_core::auth::{PermissionResolver, SourceScopeResolver, TokenClaims};
use nanosiem_test_db::PgSchema;

use super::*;

fn claims(user: Uuid, roles: &[&str]) -> TokenClaims {
    TokenClaims {
        sid: None,
        iss: "t".into(),
        aud: "t".into(),
        sub: user,
        exp: 0,
        iat: 0,
        roles: roles.iter().map(|r| r.to_string()).collect(),
        // Never trusted: the profile must not echo what the token claims.
        permissions: vec!["claimed:by_token".into()],
        jti: Uuid::now_v7(),
        purpose: "access".into(),
    }
}

/// The same request through the middleware's resolvers and the `/me` body.
async fn me(schema: &PgSchema, user: Uuid, roles: &[&str]) -> CurrentUserResponse {
    let mut claims = claims(user, roles);
    claims.permissions =
        PermissionResolver::new(schema.pool.clone()).resolve_with_roles_and_generation(user, &claims.roles, None).await;
    let denied = SourceScopeResolver::new(schema.pool.clone())
        .resolve_with_generation(user, &claims.roles, &claims.permissions, None)
        .await
        .unwrap();
    let mut auth = AuthContext::from_jwt(claims);
    auth.denied_sources = denied;
    let users = UserRepository::new(schema.pool.clone());
    let row = users.get_user_by_id(user).await.unwrap();
    local_user_profile(&users, row, &auth).await
}

#[tokio::test]
#[ignore = "requires NANOSIEM_TEST_DATABASE_URL (a throwaway migrated Postgres)"]
async fn the_refresh_user_is_the_me_answer() {
    let schema = PgSchema::create("nan6182_refresh", 2).await.unwrap();
    schema
        .clone_public_tables(&[
            "users", "groups", "user_groups", "roles", "group_roles", "role_permissions", "source_type_grants",
            "restricted_source_types", "source_scope_version",
        ])
        .await;
    let [auditor, analyst, demo] = [Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7()];
    for (i, (user, perms)) in
        [(auditor, vec!["search:view", "audit:view"]), (analyst, vec!["search:view"]), (demo, vec![])].iter().enumerate()
    {
        sqlx::query("INSERT INTO users (id, email, name, landing_page) VALUES ($1, $2, $2, 'alerts')")
            .bind(user)
            .bind(format!("user{i}@example.test"))
            .execute(&schema.pool)
            .await
            .unwrap();
        let (group, role) = (Uuid::now_v7(), Uuid::now_v7());
        sqlx::query("INSERT INTO user_groups (user_id, group_id) VALUES ($1, $2)")
            .bind(user)
            .bind(group)
            .execute(&schema.pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO group_roles (group_id, role_id) VALUES ($1, $2)")
            .bind(group)
            .bind(role)
            .execute(&schema.pool)
            .await
            .unwrap();
        for perm in perms {
            sqlx::query("INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2)")
                .bind(role)
                .bind(perm)
                .execute(&schema.pool)
                .await
                .unwrap();
        }
    }
    let scopes = SourceScopeResolver::new(schema.pool.clone());
    let refreshed = |user, roles: &'static [&'static str]| profile_for_claims(&schema.pool, &scopes, claims(user, roles));

    let mut restricted = Vec::new();
    for (user, roles) in [(auditor, &["admin"][..]), (analyst, &["analyst"]), (demo, &["demo_analyst"])] {
        let got = refreshed(user, roles).await.unwrap().expect("a local user has a profile");
        let want = me(&schema, user, roles).await;
        assert_eq!(serde_json::to_value(&got).unwrap(), serde_json::to_value(&want).unwrap());
        assert!(!got.permissions.is_empty() && !got.permissions.contains(&"claimed:by_token".to_string()));
        restricted.push(got.data_scope_restricted);
    }
    assert_eq!(restricted[..2], [false, true], "audit:view lifts the implicit audit deny");

    // A source restricted to nobody restricts the auditor too.
    sqlx::query("INSERT INTO restricted_source_types (source_type) VALUES ('hr_audit')").execute(&schema.pool).await.unwrap();
    let fresh = SourceScopeResolver::new(schema.pool.clone());
    let got = profile_for_claims(&schema.pool, &fresh, claims(auditor, &["admin"])).await.unwrap().unwrap();
    assert!(got.data_scope_restricted);

    // An account `/api/auth/me` refuses has no profile here either.
    for status in ["locked", "disabled", "active"] {
        sqlx::query("UPDATE users SET status = $2 WHERE id = $1")
            .bind(analyst)
            .bind(status)
            .execute(&schema.pool)
            .await
            .unwrap();
        assert_eq!(refreshed(analyst, &["analyst"]).await.unwrap().is_some(), status == "active", "{status}");
    }

    // No profile: a brokered session, a deleted user, a failed lookup.
    assert!(refreshed(auditor, &["mssp:soc_analyst"]).await.unwrap().is_none());
    assert!(refreshed(Uuid::now_v7(), &["analyst"]).await.is_err());
    sqlx::raw_sql("ALTER TABLE role_permissions RENAME COLUMN permission_id TO gone").execute(&schema.pool).await.unwrap();
    assert!(refreshed(analyst, &["analyst"]).await.is_err(), "never an empty permission list");
    schema.drop().await;
}

#[test]
fn a_refresh_without_a_profile_keeps_the_earlier_shape() {
    let body = serde_json::to_value(RefreshTokenResponse {
        access_token: "a".into(),
        refresh_token: "r".into(),
        token_type: "Bearer".into(),
        expires_in: 900,
        user: None,
    })
    .unwrap();
    assert_eq!(
        body,
        serde_json::json!({ "access_token": "a", "refresh_token": "r", "token_type": "Bearer", "expires_in": 900 })
    );
}

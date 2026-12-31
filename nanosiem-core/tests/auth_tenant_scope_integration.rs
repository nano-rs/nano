// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6308: what a login session, a role, a tenant claim and a dashboard owner
//! still allow after each of them changes.
//!
//! `#[ignore]`d DB suite: `NANOSIEM_TEST_DATABASE_URL=...
//! NANOSIEM_ALLOW_DESTRUCTIVE_TESTS=1 cargo test -p nanosiem-core --test
//! auth_tenant_scope_integration -- --ignored`.

mod common;

use nanosiem_core::auth::repository::{GroupRepository, SessionRepository, UserRepository};
use nanosiem_core::auth::{
    groups_in_reach, readable_accounts, AuthConfig, AuthService, HiddenRules, RoleRepository,
    RuleReadScope, SessionConfig, SessionService, TokenClaims,
    TokenConfig, TokenPair, TokenService, User, UserStatusResolver,
};
use nanosiem_core::db::repository::alerts::{AlertListFilter, AlertRepository};
use nanosiem_core::db::repository::notifications::NotificationRepository;
use nanosiem_core::db::repository::{DashboardRepository, DashboardRepositoryError};
use nanosiem_core::models::NewDashboard;
use nanosiem_core::settings::local_auth::{LocalAuthSettings, LocalAuthSettingsError};
use sqlx::PgPool;
use uuid::Uuid;

fn tokens() -> TokenService {
    TokenService::new(TokenConfig::new("test-jwt-secret-not-for-production-32+chars".into()))
}

fn auth_service(pool: &PgPool) -> AuthService {
    AuthService::new(
        UserRepository::new(pool.clone()),
        SessionRepository::new(pool.clone()),
        GroupRepository::new(pool.clone()),
        tokens(),
        AuthConfig::default(),
        LocalAuthSettings::new(pool.clone()),
    )
}

async fn user(pool: &PgPool) -> User {
    let id = Uuid::now_v7();
    sqlx::query_as::<_, User>(
        "INSERT INTO users (id, email, name, password_hash, status) \
         VALUES ($1, $2, 'NAN-6308', 'x', 'active') RETURNING *",
    )
    .bind(id)
    .bind(format!("nan6308-{id}@example.invalid"))
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn sign_in(pool: &PgPool, user: &User, roles: &[String]) -> TokenPair {
    auth_service(pool).create_session_for_user(user, roles, None, None).await.unwrap()
}

fn claims(pair: &TokenPair) -> TokenClaims {
    tokens().validate_access_token(&pair.access_token).unwrap()
}

/// The check both the api and the search middleware make: the roles in force
/// when the token is accepted, `None` when it is refused. `ReadOnly`, which every
/// user holds through the Everyone group, is left out.
async fn admitted(pool: &PgPool, pair: &TokenPair) -> Option<Vec<String>> {
    let mut claims = claims(pair);
    UserStatusResolver::new(pool.clone())
        .admit_token(&mut claims)
        .await
        .unwrap()
        .map(|_| claims.roles.into_iter().filter(|r| r != "ReadOnly").collect())
}

/// A group whose one role is called `role_name`, joined by `user`.
async fn join_role(pool: &PgPool, user: Uuid, role_name: &str) -> Uuid {
    let (role, group) = (Uuid::now_v7(), Uuid::now_v7());
    for (sql, id, name) in [
        ("INSERT INTO roles (id, name, description, is_system) VALUES ($1, $2, 't', FALSE)", role, role_name.to_string()),
        ("INSERT INTO groups (id, name, description, is_system) VALUES ($1, $2, 't', FALSE)", group, format!("nan6308-{group}")),
    ] {
        sqlx::query(sql).bind(id).bind(name).execute(pool).await.unwrap();
    }
    sqlx::query("INSERT INTO group_roles (group_id, role_id) VALUES ($1, $2)")
        .bind(group)
        .bind(role)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO user_groups (user_id, group_id) VALUES ($1, $2)")
        .bind(user)
        .bind(group)
        .execute(pool)
        .await
        .unwrap();
    group
}

/// f041
#[tokio::test]
#[ignore = "requires a live Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
async fn terminating_a_session_ends_its_access_token_and_no_other() {
    let pool = common::migrated_pool().await;
    let u = user(&pool).await;
    let laptop = sign_in(&pool, &u, &[]).await;
    let phone = sign_in(&pool, &u, &[]).await;
    assert!(admitted(&pool, &laptop).await.is_some());

    SessionService::new(
        SessionRepository::new(pool.clone()),
        UserRepository::new(pool.clone()),
        SessionConfig::default(),
    )
    .terminate_session(claims(&laptop).sid.unwrap(), u.id, false, None, None)
    .await
    .unwrap();

    assert!(admitted(&pool, &laptop).await.is_none(), "terminated session's token");
    assert!(admitted(&pool, &phone).await.is_some(), "the other session stays signed in");
    let refreshed =
        auth_service(&pool).refresh_token(&phone.refresh_token, None, None).await.unwrap();
    assert!(admitted(&pool, &refreshed.tokens).await.is_some(), "and so does its refresh");
}

/// A token cannot borrow another user's live session.
#[tokio::test]
#[ignore = "requires a live Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
async fn a_token_naming_another_users_session_is_refused() {
    let pool = common::migrated_pool().await;
    let (a, b) = (user(&pool).await, user(&pool).await);
    let (a_pair, b_pair) = (sign_in(&pool, &a, &[]).await, sign_in(&pool, &b, &[]).await);
    let mut crossed = claims(&a_pair);
    crossed.sid = claims(&b_pair).sid;
    let resolver = UserStatusResolver::new(pool.clone());
    assert!(resolver.admit_token(&mut crossed).await.unwrap().is_none());
}

/// f198
#[tokio::test]
#[ignore = "requires a live Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
async fn a_revocation_in_the_same_second_ends_the_token_and_the_next_sign_in_works() {
    let pool = common::migrated_pool().await;
    let u = user(&pool).await;
    let before = sign_in(&pool, &u, &[]).await;
    sqlx::query("UPDATE users SET tokens_valid_from = clock_timestamp() WHERE id = $1")
        .bind(u.id)
        .execute(&pool)
        .await
        .unwrap();
    let after = sign_in(&pool, &u, &[]).await;
    assert!(admitted(&pool, &before).await.is_none());
    assert!(admitted(&pool, &after).await.is_some(), "signing in again right away must work");
}

/// f172
#[tokio::test]
#[ignore = "requires a live Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
async fn role_and_tenant_names_follow_group_changes_at_once() {
    let pool = common::migrated_pool().await;
    let u = user(&pool).await;
    let tenant = format!("tenant:t{}", Uuid::now_v7().simple());
    let pair = sign_in(&pool, &u, &["admin".into()]).await;
    assert_eq!(admitted(&pool, &pair).await, Some(vec![]), "the token's own role copy is ignored");

    let group = join_role(&pool, u.id, &tenant).await;
    assert_eq!(admitted(&pool, &pair).await, Some(vec![tenant]));

    sqlx::query("DELETE FROM user_groups WHERE user_id = $1 AND group_id = $2")
        .bind(u.id)
        .bind(group)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(admitted(&pool, &pair).await, Some(vec![]));
}

/// A demo user has no groups; its role is injected at sign-in and must survive
/// the role refresh while the demo runs, and not after.
#[tokio::test]
#[ignore = "requires a live Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
async fn a_claimed_demo_role_without_a_demo_session_is_dropped() {
    let pool = common::migrated_pool().await;
    let u = user(&pool).await;
    let pair = sign_in(&pool, &u, &["demo_analyst".into()]).await;
    assert_eq!(admitted(&pool, &pair).await, Some(vec![]));
}

async fn rule(pool: &PgPool, tags: &[&str]) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO detection_rules (id, name, description, query, severity, mode, tags) \
         VALUES ($1, $2, 't', 'error', 'low', 'staging', $3)",
    )
    .bind(id)
    .bind(format!("nan6308_{}", id.simple()))
    .bind(tags.iter().map(|t| t.to_string()).collect::<Vec<_>>())
    .execute(pool)
    .await
    .unwrap();
    id
}

/// f096
#[tokio::test]
#[ignore = "requires a live Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
async fn a_tenant_caller_reads_only_its_own_rules() {
    let pool = common::migrated_pool().await;
    let acme = rule(&pool, &["tenant:acme"]).await;
    let globex = rule(&pool, &["tenant:globex"]).await;
    let shared = rule(&pool, &["windows"]).await;
    let missing = Uuid::now_v7();

    let scope = RuleReadScope::for_caller(Some("acme"));
    let visible = scope.visible_rule_ids(&pool).await.unwrap().expect("limited");
    let hidden = scope.hidden_rule_ids(&pool).await.unwrap();
    assert!(visible.contains(&acme) && !hidden.contains(&acme));
    for id in [globex, shared] {
        assert!(!visible.contains(&id) && hidden.contains(&id));
        assert!(!scope.allows_rule(&pool, id).await.unwrap());
    }
    assert!(scope.allows_rule(&pool, acme).await.unwrap());
    assert!(!scope.allows_rule(&pool, missing).await.unwrap());

    let admin = RuleReadScope::for_caller(None);
    assert_eq!(admin.visible_rule_ids(&pool).await.unwrap(), None);
    assert!(admin.hidden_rule_ids(&pool).await.unwrap().is_empty());
    assert!(admin.allows_rule(&pool, globex).await.unwrap());
}

async fn alert(pool: &PgPool, rule: Option<Uuid>) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO alerts (id, rule_id, severity, matched_events, created_at) \
         VALUES ($1, $2, 'low', '[]', NOW() - INTERVAL '1 minute')",
    )
    .bind(id)
    .bind(rule)
    .execute(pool)
    .await
    .unwrap();
    id
}

/// Review round 1, P2 13: an alert whose rule is gone names no tenant.
#[tokio::test]
#[ignore = "requires a live Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
async fn an_alert_without_a_rule_is_hidden_from_tenant_callers() {
    let pool = common::migrated_pool().await;
    let own = alert(&pool, Some(rule(&pool, &["tenant:acme"]).await)).await;
    let other = alert(&pool, Some(rule(&pool, &["tenant:globex"]).await)).await;
    let ruleless = alert(&pool, None).await;
    let repo = AlertRepository::new(pool.clone());
    let none = Default::default();
    let start = chrono::Utc::now() - chrono::Duration::hours(1);

    for (tenant, expected) in [
        (None, vec![own, other, ruleless]),
        (Some("acme"), vec![own]),
        // A malformed or conflicting claim.
        (Some(nanosiem_core::auth::INVALID_TENANT_SENTINEL), vec![]),
    ] {
        let hidden = RuleReadScope::for_caller(tenant).hidden_rule_ids(&pool).await.unwrap();
        let filter = AlertListFilter { exclude_rule_ids: &hidden, ..Default::default() };
        let listed = repo.list_with(&filter, 10_000, 0, &none).await.unwrap();
        let streamed =
            repo.list_after(start, Uuid::nil(), 10_000, &none, false, &hidden).await.unwrap();
        for alerts in [listed, streamed] {
            let seen: Vec<Uuid> = [own, other, ruleless]
                .into_iter()
                .filter(|id| alerts.iter().any(|a| a.id == *id))
                .collect();
            assert_eq!(seen, expected, "{tenant:?}");
        }
    }
}

/// Review round 1, P2 13: accounts of the same tenant only.
#[tokio::test]
#[ignore = "requires a live Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
async fn a_tenant_caller_reads_only_accounts_of_its_own_tenant() {
    let pool = common::migrated_pool().await;
    let tenant = format!("acme{}", Uuid::now_v7().simple());
    let (caller, colleague, other, both, unscoped) = (
        user(&pool).await.id,
        user(&pool).await.id,
        user(&pool).await.id,
        user(&pool).await.id,
        user(&pool).await.id,
    );
    let own_group = join_role(&pool, caller, &format!("tenant:{tenant}")).await;
    let other_group = join_role(&pool, other, &format!("tenant:globex{}", other.simple())).await;
    for (member, group) in [(colleague, own_group), (both, own_group), (both, other_group)] {
        sqlx::query("INSERT INTO user_groups (user_id, group_id) VALUES ($1, $2)")
            .bind(member)
            .bind(group)
            .execute(&pool)
            .await
            .unwrap();
    }

    let mut read = readable_accounts(&pool, caller, Some(&tenant)).await.unwrap().unwrap();
    read.sort();
    let mut expected = vec![caller, colleague];
    expected.sort();
    assert_eq!(read, expected);
    assert_eq!(
        readable_accounts(&pool, both, Some(nanosiem_core::auth::INVALID_TENANT_SENTINEL))
            .await
            .unwrap(),
        Some(vec![both])
    );
    assert_eq!(readable_accounts(&pool, unscoped, None).await.unwrap(), None);
}

/// Review round 1, P1 4: the open edition has no tuning tables, and its feed
/// still works.
#[tokio::test]
#[ignore = "requires a live Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
async fn a_tenant_feed_leaves_out_deployment_notices() {
    let pool = common::migrated_pool().await;
    let reader = user(&pool).await.id;
    for kind in ["alert_assigned", "system"] {
        sqlx::query("INSERT INTO notifications (user_id, notification_type, title) VALUES ($1, $2, 't')")
            .bind(reader)
            .bind(kind)
            .execute(&pool)
            .await
            .unwrap();
    }
    let repo = NotificationRepository::new(pool.clone());
    for (tenant, expected) in [(None, 2), (Some("acme"), 1)] {
        let readable = RuleReadScope::for_caller(tenant);
        let feed = repo.list_for_user(reader, 100, false, &readable).await.unwrap();
        assert_eq!(feed.len(), expected, "{tenant:?}");
        assert_eq!(
            repo.get_unread_count(reader, &readable).await.unwrap(),
            expected as i64
        );
    }
}

/// Review round 1, P1 9: with no SSO, passwords are the only way in.
#[tokio::test]
#[ignore = "requires a live Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
async fn local_passwords_cannot_be_turned_off_without_sso() {
    let pool = common::migrated_pool().await;
    let settings = LocalAuthSettings::new(pool.clone());
    settings.set_local_password_enabled(true).await.unwrap();
    let refused = settings.set_local_password_enabled(false).await;
    assert!(matches!(refused, Err(LocalAuthSettingsError::NoAdminCanSignIn)), "{refused:?}");
    assert!(settings.is_local_password_enabled().await.unwrap(), "the change was rolled back");
}

/// f142
#[tokio::test]
#[ignore = "requires a live Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
async fn a_private_dashboard_stays_private_when_its_owner_is_deleted() {
    let pool = common::migrated_pool().await;
    let repo = DashboardRepository::new(pool.clone());
    let (owner, other) = (user(&pool).await, user(&pool).await);
    let mut ids = Vec::new();
    for visibility in ["private", "public"] {
        let new = NewDashboard {
            name: format!("nan6308-{}", Uuid::now_v7()),
            description: None,
            layout: serde_json::json!([]),
            panels: serde_json::json!([]),
            refresh_interval: None,
            owner_id: Some(owner.id),
            visibility: visibility.into(),
        };
        ids.push(repo.create(&new).await.unwrap().id);
    }
    let (private, public) = (ids[0], ids[1]);
    sqlx::query("DELETE FROM users WHERE id = $1").bind(owner.id).execute(&pool).await.unwrap();

    let orphan = repo.find_by_id(private).await.unwrap();
    assert_eq!(orphan.owner_id, None);
    assert!(!repo.check_user_access(&orphan, other.id).await.unwrap());
    let shared = repo.find_by_id(public).await.unwrap();
    assert!(repo.check_user_access(&shared, other.id).await.unwrap());
    let listed: Vec<Uuid> =
        repo.list_for_user(other.id, 1000, 0).await.unwrap().iter().map(|d| d.id).collect();
    assert!(!listed.contains(&private) && listed.contains(&public));
    let orphans: Vec<Uuid> =
        repo.list_orphaned(1000, 0).await.unwrap().iter().map(|d| d.id).collect();
    assert!(orphans.contains(&private) && !orphans.contains(&public));

    let given = repo.reassign_owner(private, other.id).await.unwrap();
    assert_eq!((given.owner_id, given.visibility.as_str()), (Some(other.id), "private"));
    assert!(repo.check_user_access(&given, other.id).await.unwrap());
    assert!(matches!(
        repo.reassign_owner(private, owner.id).await,
        Err(DashboardRepositoryError::Conflict(_))
    ));
    assert!(matches!(
        repo.reassign_owner(Uuid::now_v7(), other.id).await,
        Err(DashboardRepositoryError::NotFound(_))
    ));
}

/// Review round 2, P2 9: an earlier permission check of a user is out of date as
/// soon as their group's roles, or those roles' permissions, change.
#[tokio::test]
#[ignore = "requires a live Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
async fn changing_a_groups_roles_or_a_roles_permissions_moves_its_members_on() {
    let pool = common::migrated_pool().await;
    let (member, outsider) = (user(&pool).await.id, user(&pool).await.id);
    let group = join_role(&pool, member, &format!("nan6308-{member}")).await;
    let role: Uuid = sqlx::query_scalar("SELECT role_id FROM group_roles WHERE group_id = $1")
        .bind(group)
        .fetch_one(&pool)
        .await
        .unwrap();
    let generation = async |id: Uuid| -> i64 {
        sqlx::query_scalar("SELECT authz_generation FROM users WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    let (start, outside) = (generation(member).await, generation(outsider).await);

    RoleRepository::new(pool.clone())
        .set_role_permissions(role, &["alerts:view".to_string()])
        .await
        .unwrap();
    let after_permissions = generation(member).await;
    assert!(after_permissions > start, "the role's permissions changed");

    GroupRepository::new(pool.clone()).set_group_roles(group, &[]).await.unwrap();
    assert!(generation(member).await > after_permissions, "the group's roles changed");
    assert_eq!(generation(outsider).await, outside, "nobody else moves");
}

/// A tenant's user shares only with groups that carry no other tenant's role.
#[tokio::test]
#[ignore = "requires a live Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
async fn a_tenant_caller_names_no_other_tenants_group() {
    let pool = common::migrated_pool().await;
    let member = user(&pool).await.id;
    let own = join_role(&pool, member, &format!("tenant:acme{}", member.simple())).await;
    let other = join_role(&pool, member, &format!("tenant:globex{}", member.simple())).await;
    let plain = join_role(&pool, member, &format!("nan6308-{member}")).await;
    let missing = Uuid::now_v7();
    let tenant = format!("acme{}", member.simple());

    for (groups, expected) in [
        (vec![], true),
        (vec![own, plain], true),
        (vec![own, other], false),
        (vec![missing], false),
    ] {
        assert_eq!(groups_in_reach(&pool, &groups, Some(&tenant)).await.unwrap(), expected, "{groups:?}");
        assert!(groups_in_reach(&pool, &groups, None).await.unwrap(), "unchanged for everyone else");
    }
}

/// Review round 2, P1 7: which rule names a tenant caller sees relabeled.
#[tokio::test]
#[ignore = "requires a live Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
async fn only_the_callers_own_rules_keep_their_name() {
    let pool = common::migrated_pool().await;
    let own = rule(&pool, &["tenant:acme"]).await;
    let other = rule(&pool, &["tenant:globex"]).await;
    let shared = rule(&pool, &[]).await;
    let name = |id: Uuid| format!("nan6308_{}", id.simple());

    let hidden = HiddenRules::load(&RuleReadScope::for_caller(Some("acme")), &pool)
        .await
        .unwrap()
        .expect("limited");
    assert!(!hidden.hides(&own.to_string(), &name(own)));
    for id in [other, shared] {
        assert!(hidden.hides(&id.to_string(), &name(id)));
        assert!(hidden.hides_name(&name(id)));
    }
    assert!(HiddenRules::load(&RuleReadScope::for_caller(None), &pool).await.unwrap().is_none());
}

/// A library entry added here has no tenant: only what nano ships is shown to a
/// tenant caller, in the list and in the categories and tags made from it.
#[tokio::test]
#[ignore = "requires a live Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
async fn the_query_library_can_be_cut_to_what_nano_ships() {
    use nanosiem_core::{LibraryFilter, NewLibraryQuery};
    let pool = common::migrated_pool().await;
    let repo = nanosiem_core::QueryLibraryRepository::new(pool.clone());
    let mark = format!("nan6308-{}", Uuid::now_v7());
    let entry: NewLibraryQuery = serde_json::from_value(serde_json::json!({
        "name": mark, "description": "d", "query": "src_endpoint.ip=10.0.0.1",
        "category": mark, "tags": [mark], "difficulty": "beginner",
    }))
    .unwrap();
    let id = repo.create(&entry).await.unwrap().id;
    for (builtin_only, shown) in [(false, true), (true, false)] {
        let filter = LibraryFilter {
            category: None,
            difficulty: None,
            use_case: None,
            tag: None,
            search: None,
            builtin_only: builtin_only.then_some(true),
        };
        let listed = repo.list(&filter).await.unwrap();
        assert_eq!(listed.iter().any(|q| q.id == id), shown);
        let categories = repo.get_categories(builtin_only).await.unwrap();
        assert_eq!(categories.iter().any(|c| c.category == mark), shown);
        assert_eq!(repo.get_tags(builtin_only).await.unwrap().contains(&mark), shown);
    }
    repo.delete(id).await.unwrap();
}

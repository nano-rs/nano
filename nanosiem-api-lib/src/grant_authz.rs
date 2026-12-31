// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-2121: privilege-grant authority.
//!
//! The access-control write capabilities (`users:create`/`users:edit`,
//! `groups:create`/`groups:edit`, `roles:create`/`roles:edit`) authorize
//! mutating a user/group/role *object* — they are NOT authority to grant the
//! *effective privileges* encoded by the groups, roles, or permissions being
//! assigned. Without an additional check, a principal holding only a narrow
//! object capability can assign the built-in Admin role (or an Admin-bearing
//! group, or an arbitrary permission set) and escalate to full administrator.
//!
//! The invariant enforced here (issue requirement #1): **a caller may not grant
//! any effective permission they do not currently hold.** Validation returns an
//! authoritative database generation that the writer locks and verifies in the
//! same transaction as the mutation, so denied or concurrently-stale grants
//! produce no partial mutation. This closes the escalation: Admin's permission
//! set is a superset of any non-admin's, so only an admin can grant Admin.
//!
//! Deferred hardening (tracked on NAN-2121, not required to close the
//! escalation): an explicit privileged-admin boundary for high-impact meta
//! permissions even when held (#2), and session/permission-cache invalidation
//! on membership/role changes (#9).

use std::collections::{BTreeMap, BTreeSet};

use axum::http::StatusCode;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use nanosiem_core::auth::permissions::DEMO_PERMISSIONS;
use nanosiem_core::auth::types::builtin_groups;
use nanosiem_core::auth::GrantAuthorityStamp;

use crate::auth_context::AuthContext;

/// The magic role name `PermissionResolver::resolve_with_roles` keys on to
/// inject the hard-coded `DEMO_PERMISSIONS` set (exact match, mirroring the
/// resolver). A role carrying this name confers those permissions by NAME at
/// auth-resolution time, independent of its stored `role_permissions`.
const DEMO_ROLE_NAME: &str = "demo_analyst";

/// The effective permissions a role could confer to its bearer at auth-resolution
/// time. For a role literally named `demo_analyst` the assignee may receive
/// EITHER set depending on token timing, so the grant check requires the caller
/// to hold their UNION (fail-closed):
/// - a FRESH token whose `claims.roles` carries the name short-circuits
///   `resolve_with_roles`, which RETURNS `DEMO_PERMISSIONS`; but
/// - a STALE token whose `claims.roles` predates the name falls through to the
///   DB permission query and receives the role's STORED `role_permissions`.
/// Modelling only one of the two would let a caller escalate an existing user via
/// the other path, so we union both (`NAN-2121`). For any ordinary role the
/// effective set is exactly its stored permissions.
fn effective_role_permissions(role_name: &str, stored: Vec<String>) -> BTreeSet<String> {
    let mut perms: BTreeSet<String> = stored.into_iter().collect();
    if role_name == DEMO_ROLE_NAME {
        perms.extend(DEMO_PERMISSIONS.iter().map(|s| s.to_string()));
    }
    perms
}

/// Normalize a `source_type` for comparison — trim + lowercase, matching
/// `SourceScopeResolver::normalize_source_type`. The caller's deny set (from
/// `denied_sources`) is already normalized this way, so a group's raw grant
/// values must be normalized before intersecting.
fn normalize_source_type(raw: &str) -> String {
    raw.trim().to_lowercase()
}

/// Mythos f035: a role whose name is `tenant:<id>` is not an ordinary role — it
/// IS the bearer's tenant claim (`AuthContext::explicit_tenant_id`). Granting
/// one moves the bearer into another tenant; revoking one drops the bearer to
/// the unscoped / single-tenant view. Neither is "a permission the caller
/// holds", so the hold-to-grant subset check alone let a delegated admin with
/// `groups:edit` / `users:edit` add or drop tenant claims freely.
///
/// Returns the tenant id the role name claims, by the SAME parse as
/// `explicit_tenant_id` (so `tenant:Acme` and `tenant:acme` are one tenant and a
/// malformed name is a claim no caller matches), or `None` for an ordinary role.
pub fn tenant_claim_of(role_name: &str) -> Option<String> {
    nanosiem_core::auth::explicit_tenant_from_roles([&role_name.to_string()])
}

/// Whether a tenant-claim mutation adds or removes the claim from bearers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TenantRoleOp {
    Grant,
    Revoke,
}

/// Pure half of the f035 gate. `touched` is the set of tenant ids whose claim
/// roles the mutation adds (`Grant`) or removes (`Revoke`); `caller_tenants` is
/// the caller's own authoritative tenant claim set.
///
/// * Any tenant-claim mutation needs ADMINISTRATOR authority (whole catalog) —
///   a delegated admin holding only `groups:edit` / `users:edit` is refused.
/// * A tenant-scoped caller may only GRANT its own (single) tenant — never
///   another tenant's claim (horizontal escape).
/// * Only an UNSCOPED (platform) administrator may REVOKE a tenant claim:
///   dropping the claim widens the bearer to the unscoped view (vertical
///   escape), which a tenant administrator must not be able to confer.
fn ensure_may_mutate_tenant_roles(
    held: &BTreeSet<String>,
    catalog: &BTreeSet<String>,
    caller_tenants: &BTreeSet<String>,
    touched: &BTreeSet<String>,
    op: TenantRoleOp,
) -> Result<(), GrantErr> {
    if touched.is_empty() {
        return Ok(());
    }
    ensure_holds_admin_catalog(held, catalog, "Granting or revoking a tenant claim role")?;
    if caller_tenants.is_empty() {
        return Ok(());
    }
    let allowed = match op {
        TenantRoleOp::Grant => single_tenant(caller_tenants)
            .is_some_and(|own| touched.iter().all(|tenant| tenant == own)),
        TenantRoleOp::Revoke => false,
    };
    if allowed {
        Ok(())
    } else {
        Err(GrantErr::tenant_claim_denied())
    }
}

/// NAN-6308: whether an account carrying the tenant claims `account_tenants`
/// is inside the caller's own scope.
///
/// An unscoped caller is not limited here. A tenant-scoped caller reaches only
/// accounts with exactly its own single claim: an account with no claim has the
/// wider unscoped view, so it is outside too.
fn account_in_caller_tenant(
    caller_tenants: &BTreeSet<String>,
    account_tenants: &BTreeSet<String>,
) -> bool {
    caller_tenants.is_empty()
        || (single_tenant(caller_tenants).is_some() && caller_tenants == account_tenants)
}

/// The one tenant a caller's claims name; `None` when they conflict or are
/// malformed. Two malformed claims parse alike but are not the same tenant.
fn single_tenant(claims: &BTreeSet<String>) -> Option<&String> {
    claims
        .first()
        .filter(|tenant| claims.len() == 1 && *tenant != nanosiem_core::auth::INVALID_TENANT_SENTINEL)
}

/// Upper bound on the number of distinct role/group ids validated in one grant
/// request. The id arrays are caller-supplied and each id drives several DB
/// lookups, so this caps the per-request amplification; a realistic membership
/// mutation is far below this.
const MAX_GRANT_IDS: usize = 256;

/// Deduplicate the caller-supplied id list (a BTreeSet also gives a stable
/// order) and reject it if the distinct count exceeds [`MAX_GRANT_IDS`].
fn dedup_capped(ids: &[Uuid]) -> Result<BTreeSet<Uuid>, GrantErr> {
    let set: BTreeSet<Uuid> = ids.iter().copied().collect();
    if set.len() > MAX_GRANT_IDS {
        return Err(GrantErr::too_many());
    }
    Ok(set)
}

/// A privilege-grant failure, carried as `(status, code, message)` so each
/// access-control handler can map it onto its own error type
/// (`RoleApiError` / `GroupApiError` / `UserApiError`), e.g.
/// `.map_err(|g| (g.status, Json(RoleApiError::new(g.code, &g.message))))?`.
#[derive(Debug)]
pub struct GrantErr {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

impl GrantErr {
    fn denied(missing: &[String]) -> Self {
        GrantErr {
            status: StatusCode::FORBIDDEN,
            code: "forbidden",
            message: format!(
                "You cannot grant permission(s) you do not hold: {}",
                missing.join(", ")
            ),
        }
    }

    /// Deny a group assignment that would grant broader per-source DATA
    /// visibility than the caller holds (NAN-2121 P1). Deliberately generic —
    /// it does NOT name the offending `source_type`, so a source-restricted
    /// caller cannot use this endpoint as an existence oracle for restricted
    /// sources they are denied.
    fn denied_source_scope() -> Self {
        GrantErr {
            status: StatusCode::FORBIDDEN,
            code: "forbidden",
            message: "You cannot assign a group whose source-visibility scope \
                      exceeds your own."
                .to_string(),
        }
    }

    /// Mythos f035: a tenant-scoped caller tried to grant another tenant's
    /// claim, or to revoke any tenant claim. Generic — it does not name the
    /// tenant, so it is not an oracle for other tenants' ids.
    fn tenant_claim_denied() -> Self {
        GrantErr {
            status: StatusCode::FORBIDDEN,
            code: "tenant_claim_reserved",
            message: "Tenant claim roles can only be granted within your own tenant, \
                      and only a platform administrator can revoke them."
                .to_string(),
        }
    }

    /// NAN-5027: the target principal holds permissions the caller does not.
    fn target_exceeds(missing: &[String]) -> Self {
        GrantErr {
            status: StatusCode::FORBIDDEN,
            code: "target_privilege_exceeds_caller",
            message: format!(
                "You cannot manage a user who holds permission(s) you do not hold: {}",
                missing.join(", ")
            ),
        }
    }

    /// NAN-5027: the target can see a source the caller is denied. Generic for
    /// the same no-oracle reason as [`Self::denied_source_scope`].
    fn target_exceeds_source_scope() -> Self {
        GrantErr {
            status: StatusCode::FORBIDDEN,
            code: "target_privilege_exceeds_caller",
            message: "You cannot manage a user whose source-visibility scope exceeds your own."
                .to_string(),
        }
    }

    /// NAN-6308: the target account is not in the caller's own tenant. Generic:
    /// it does not say which tenant, if any, the target belongs to.
    fn target_outside_tenant() -> Self {
        GrantErr {
            status: StatusCode::FORBIDDEN,
            code: "target_outside_tenant",
            message: "You can only manage users in your own tenant.".to_string(),
        }
    }

    /// NAN-6308: a tenant-scoped caller tried to create an account that would
    /// not carry the caller's tenant claim.
    fn account_needs_tenant() -> Self {
        GrantErr {
            status: StatusCode::FORBIDDEN,
            code: "tenant_group_required",
            message: "New users must be placed in a group that belongs to your own tenant."
                .to_string(),
        }
    }

    fn target_not_found() -> Self {
        GrantErr {
            status: StatusCode::NOT_FOUND,
            code: "not_found",
            message: "User not found".to_string(),
        }
    }

    /// `system` service accounts are owned by the platform, not by tenants.
    fn system_account() -> Self {
        GrantErr {
            status: StatusCode::CONFLICT,
            code: "system_account",
            message: "System service accounts cannot be modified through the user API."
                .to_string(),
        }
    }

    /// A repository/database failure. The underlying error is logged
    /// server-side but NOT returned to the client — serializing the raw sqlx/
    /// repo error would leak schema, constraint, or connection details.
    fn repo(e: impl std::fmt::Display) -> Self {
        tracing::error!(error = %e, "privilege-grant validation: repository error");
        GrantErr {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "internal_error",
            message: "Internal error validating privileges".to_string(),
        }
    }

    /// Reject a request whose (deduplicated) id set exceeds [`MAX_GRANT_IDS`],
    /// bounding the per-request database work — the id arrays are caller-supplied,
    /// so an unbounded list would amplify one request into thousands of lookups.
    fn too_many() -> Self {
        GrantErr {
            status: StatusCode::BAD_REQUEST,
            code: "too_many_ids",
            message: format!("Too many ids in one request (max {MAX_GRANT_IDS})"),
        }
    }

    /// NAN-5238: the action needs administrator authority — every permission in
    /// the catalog — and the caller does not hold all of it. The message names
    /// the action (`reason`) and how many permissions are missing, not which:
    /// the list is the whole catalog minus the caller's set and says nothing
    /// actionable.
    fn admin_required(reason: &str, missing: usize) -> Self {
        GrantErr {
            status: StatusCode::FORBIDDEN,
            code: "admin_authority_required",
            message: format!(
                "{reason} requires administrator authority \
                 (you are missing {missing} permission(s) an administrator holds)."
            ),
        }
    }

    /// Reject a grant that references a role that does not exist (400) rather
    /// than treating its absent permissions as a harmless empty set. Without
    /// this, a nonexistent role id passes the subset check and then partially
    /// mutates access-control state on the downstream FK failure (NAN-2121).
    fn unknown_role(id: Uuid) -> Self {
        GrantErr {
            status: StatusCode::BAD_REQUEST,
            code: "unknown_role",
            message: format!("Unknown role id: {id}"),
        }
    }

    /// Reject a grant that references a group that does not exist (400), for the
    /// same partial-mutation reason as [`Self::unknown_role`].
    fn unknown_group(id: Uuid) -> Self {
        GrantErr {
            status: StatusCode::BAD_REQUEST,
            code: "unknown_group",
            message: format!("Unknown group id: {id}"),
        }
    }
}

struct AuthoritySnapshot<'a> {
    tx: Transaction<'a, Postgres>,
    permissions: BTreeSet<String>,
    denied_sources: BTreeSet<String>,
    /// Mythos f035: the caller's tenant claims, from BOTH its token roles and
    /// its CURRENT role memberships (an API key's are its owner's). Non-empty
    /// means the caller is tenant-scoped.
    caller_tenants: BTreeSet<String>,
    stamp: GrantAuthorityStamp,
}

impl AuthoritySnapshot<'_> {
    /// Mythos f035: gate a mutation that adds/removes the tenant claims in
    /// `touched`. Loads the permission catalog only when a tenant role is
    /// actually involved, so ordinary grants pay nothing.
    async fn check_tenant_roles(
        &mut self,
        touched: &BTreeSet<String>,
        op: TenantRoleOp,
    ) -> Result<(), GrantErr> {
        if touched.is_empty() {
            return Ok(());
        }
        let catalog: Vec<String> = sqlx::query_scalar("SELECT id::text FROM permissions")
            .fetch_all(&mut *self.tx)
            .await
            .map_err(GrantErr::repo)?;
        let catalog: BTreeSet<String> = catalog.into_iter().collect();
        ensure_may_mutate_tenant_roles(
            &self.permissions,
            &catalog,
            &self.caller_tenants,
            touched,
            op,
        )
    }

    async fn commit(self) -> Result<GrantAuthorityStamp, GrantErr> {
        let stamp = self.stamp;
        self.tx.commit().await.map_err(GrantErr::repo)?;
        Ok(stamp)
    }
}

/// Resolve a principal's current permissions and source scope from PostgreSQL
/// in one repeatable-read snapshot. Tokens and resolver caches remain the cheap
/// outer request gate; persisted privilege grants use this authoritative view.
async fn authority_snapshot<'a>(
    pool: &'a PgPool,
    auth: &AuthContext,
) -> Result<AuthoritySnapshot<'a>, GrantErr> {
    let mut tx = pool.begin().await.map_err(GrantErr::repo)?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *tx)
        .await
        .map_err(GrantErr::repo)?;

    let version: i64 =
        sqlx::query_scalar("SELECT version FROM grant_authority_version WHERE singleton = TRUE")
            .fetch_one(&mut *tx)
            .await
            .map_err(GrantErr::repo)?;

    let permissions: Vec<String> = if let Some(api_key_id) = auth.api_key_id {
        sqlx::query_scalar(
            r#"
            SELECT p.permission
              FROM api_keys ak
              JOIN users owner ON owner.id = ak.created_by
              CROSS JOIN LATERAL unnest(ak.permissions) AS p(permission)
             WHERE ak.id = $1
               AND ak.enabled
               AND (ak.expires_at IS NULL OR ak.expires_at > NOW())
               AND owner.status = 'active'
               -- NAN-5044: a key's grant authority is its stored set CLAMPED to
               -- what its owner holds NOW, so a key minted before the owner was
               -- demoted cannot use the old authority to re-promote the owner.
               -- Always enforced here (privilege administration), independent
               -- of the request-path audit/enforce switch.
               AND EXISTS (
                   SELECT 1
                     FROM user_groups ug
                     JOIN group_roles gr ON gr.group_id = ug.group_id
                     JOIN role_permissions rp ON rp.role_id = gr.role_id
                    WHERE ug.user_id = owner.id
                      AND rp.permission_id = p.permission
               )
            "#,
        )
        .bind(api_key_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(GrantErr::repo)?
    } else {
        sqlx::query_scalar(
            r#"
            SELECT DISTINCT rp.permission_id
              FROM users u
              JOIN user_groups ug ON ug.user_id = u.id
              JOIN group_roles gr ON gr.group_id = ug.group_id
              JOIN role_permissions rp ON rp.role_id = gr.role_id
             WHERE u.id = $1
               AND u.status = 'active'
            "#,
        )
        .bind(auth.user_id())
        .fetch_all(&mut *tx)
        .await
        .map_err(GrantErr::repo)?
    };
    let permissions: BTreeSet<String> = permissions.into_iter().collect();

    let denied_sources =
        if permissions.contains(nanosiem_core::auth::permissions::SOURCE_SCOPES_VIEW_ALL) {
            BTreeSet::new()
        } else {
            sqlx::query_scalar::<_, String>(
                r#"
            SELECT rst.source_type
              FROM restricted_source_types rst
             WHERE NOT EXISTS (
                   SELECT 1
                     FROM source_type_grants stg
                     JOIN user_groups ug ON ug.group_id = stg.group_id
                    WHERE stg.source_type = rst.source_type
                      AND ug.user_id = $1
             )
            "#,
            )
            .bind(auth.source_scope_principal())
            .fetch_all(&mut *tx)
            .await
            .map_err(GrantErr::repo)?
            .into_iter()
            .map(|source| normalize_source_type(&source))
            .collect()
        };

    // Mythos f035: the caller's tenant claims. Token roles AND current DB role
    // memberships are unioned (fail closed: a claim on either side scopes the
    // caller). `user_id()` is the key OWNER for an API key, whose `claims.roles`
    // is the synthetic `["api_key"]` and would otherwise read as unscoped.
    let db_role_names: Vec<String> = sqlx::query_scalar(
        r#"
        SELECT DISTINCT r.name
          FROM user_groups ug
          JOIN group_roles gr ON gr.group_id = ug.group_id
          JOIN roles r ON r.id = gr.role_id
         WHERE ug.user_id = $1
           AND lower(btrim(r.name)) LIKE 'tenant:%'
        "#,
    )
    .bind(auth.user_id())
    .fetch_all(&mut *tx)
    .await
    .map_err(GrantErr::repo)?;
    let caller_tenants: BTreeSet<String> = auth
        .claims
        .roles
        .iter()
        .chain(db_role_names.iter())
        .filter_map(|name| tenant_claim_of(name))
        .collect();

    Ok(AuthoritySnapshot {
        tx,
        permissions,
        denied_sources,
        caller_tenants,
        stamp: GrantAuthorityStamp::new(version),
    })
}

fn ensure_holds_current(
    held: &BTreeSet<String>,
    granted: &BTreeSet<String>,
) -> Result<(), GrantErr> {
    let missing: Vec<String> = granted
        .iter()
        .filter(|permission| !held.contains(*permission))
        .cloned()
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(GrantErr::denied(&missing))
    }
}

fn ensure_holds_source_scope_current(
    denied_sources: &BTreeSet<String>,
    granted_sources: &BTreeSet<String>,
) -> Result<(), GrantErr> {
    if granted_sources
        .iter()
        .any(|source| denied_sources.contains(source))
    {
        Err(GrantErr::denied_source_scope())
    } else {
        Ok(())
    }
}

/// Permissions in `granted` the caller does NOT hold (pure).
#[cfg(test)]
fn missing_grants(auth: &AuthContext, granted: &BTreeSet<String>) -> Vec<String> {
    granted
        .iter()
        .filter(|perm| !auth.has_permission(perm))
        .cloned()
        .collect()
}

/// Fail-closed if the caller doesn't hold every permission in `granted`.
#[cfg(test)]
fn ensure_holds(auth: &AuthContext, granted: &BTreeSet<String>) -> Result<(), GrantErr> {
    let missing = missing_grants(auth, granted);
    if missing.is_empty() {
        Ok(())
    } else {
        Err(GrantErr::denied(&missing))
    }
}

/// NAN-2121: the caller may assign `role_ids` only if it holds every permission
/// those roles confer. Each role is loaded (validating it exists — a nonexistent
/// id is rejected 400, not passed as an empty set) and its EFFECTIVE permissions
/// — stored plus name-derived `DEMO_PERMISSIONS` — are checked.
pub async fn ensure_can_grant_roles(
    auth: &AuthContext,
    pool: &PgPool,
    required_permission: &str,
    role_ids: &[Uuid],
) -> Result<GrantAuthorityStamp, GrantErr> {
    let mut snapshot = authority_snapshot(pool, auth).await?;
    ensure_holds_current(
        &snapshot.permissions,
        &BTreeSet::from([required_permission.to_string()]),
    )?;
    let role_ids = dedup_capped(role_ids)?;
    let mut granted = BTreeSet::new();
    let mut tenant_claims = BTreeSet::new();
    for role_id in &role_ids {
        let role_name: Option<String> = sqlx::query_scalar("SELECT name FROM roles WHERE id = $1")
            .bind(role_id)
            .fetch_optional(&mut *snapshot.tx)
            .await
            .map_err(GrantErr::repo)?;
        let Some(role_name) = role_name else {
            return Err(GrantErr::unknown_role(*role_id));
        };
        if let Some(tenant) = tenant_claim_of(&role_name) {
            tenant_claims.insert(tenant);
        }
        let stored: Vec<String> =
            sqlx::query_scalar("SELECT permission_id FROM role_permissions WHERE role_id = $1")
                .bind(role_id)
                .fetch_all(&mut *snapshot.tx)
                .await
                .map_err(GrantErr::repo)?;
        granted.extend(effective_role_permissions(&role_name, stored));
    }
    ensure_holds_current(&snapshot.permissions, &granted)?;
    snapshot
        .check_tenant_roles(&tenant_claims, TenantRoleOp::Grant)
        .await?;
    snapshot.commit().await
}

/// Fail-closed if any group-conferred `source_type` (normalized) is in the
/// caller's own per-source deny set — i.e. the caller would grant DATA
/// visibility it does not itself hold. `denied_sources` carries SOURCE scope
/// only (the `audit` gate is not a group-grantable `source_type`), so it is
/// compared RAW, without the `audit:view` augmentation.
#[cfg(test)]
fn ensure_holds_source_scope(
    auth: &AuthContext,
    granted_sources: &BTreeSet<String>,
) -> Result<(), GrantErr> {
    let denied = auth.denied_sources.deny_set();
    if granted_sources.iter().any(|s| denied.contains(s)) {
        Err(GrantErr::denied_source_scope())
    } else {
        Ok(())
    }
}

/// NAN-2121: the caller may assign `group_ids` only if it holds every effective
/// entitlement those groups confer to the target account. A group confers TWO
/// kinds of entitlement, BOTH checked here:
///
/// 1. **Role permissions** (group → roles → permissions) — else the caller could
///    mint an Admin-bearing group member.
/// 2. **Per-source DATA visibility** (`source_type_grants`, NAN-1797) — a group
///    grant un-restricts an otherwise-hidden `source_type` for its members, so a
///    source-scoped caller must not place an account in a group that can see a
///    source the caller itself is denied.
///
/// This entry point validates USER-MEMBERSHIP grants, where the built-in
/// `Everyone` group is an IMPLICIT FLOOR rather than a grantable entitlement
/// (NAN-2223), and is therefore EXCLUDED from validation — see
/// [`strip_implicit_everyone`]. Every explicitly-named group is still checked in
/// full. For grants that do not confer Everyone membership at all (e.g. OIDC
/// claim→group mappings), use [`ensure_can_grant_groups_exact`].
pub async fn ensure_can_grant_groups(
    auth: &AuthContext,
    pool: &PgPool,
    required_permission: &str,
    group_ids: &[Uuid],
) -> Result<GrantAuthorityStamp, GrantErr> {
    let explicit = strip_implicit_everyone(group_ids);
    ensure_can_grant_groups_exact(auth, pool, required_permission, &explicit).await
}

/// Authority to create an account in `group_ids` (direct create and invite).
///
/// Everything [`ensure_can_grant_groups`] checks, plus (NAN-6308) the tenant
/// scope of the result: an account with no `tenant:<id>` role sees every
/// tenant, so a tenant-scoped caller must place the new account in a group that
/// carries the caller's own claim.
pub async fn ensure_can_create_account(
    auth: &AuthContext,
    pool: &PgPool,
    required_permission: &str,
    group_ids: &[Uuid],
) -> Result<GrantAuthorityStamp, GrantErr> {
    let mut snapshot = authority_snapshot(pool, auth).await?;
    ensure_holds_current(
        &snapshot.permissions,
        &BTreeSet::from([required_permission.to_string()]),
    )?;
    let explicit = strip_implicit_everyone(group_ids);
    let account_tenants =
        check_group_grants_in(&mut snapshot, &explicit, TenantRoleOp::Grant).await?;
    if !account_in_caller_tenant(&snapshot.caller_tenants, &account_tenants) {
        return Err(GrantErr::account_needs_tenant());
    }
    snapshot.commit().await
}

/// Drop the built-in `Everyone` group from a USER-MEMBERSHIP grant before it is
/// validated (NAN-2223).
///
/// Everyone is not a privilege the caller *chooses* to confer: a post-insert DB
/// trigger (`trigger_add_user_to_everyone`) joins every new account to it,
/// `set_user_groups` refuses to remove it (`DELETE ... WHERE group_id !=
/// EVERYONE_ID`), and `remove_user_from_group` rejects it outright. Account
/// existence and Everyone membership are the same fact, so a caller authorized to
/// create/edit the account (checked separately as `required_permission`) has no
/// reachable request shape that omits the baseline. Requiring the caller to
/// additionally "hold" that baseline therefore blocks nothing an attacker could
/// otherwise do — it only denies the operation outright.
///
/// And it denied it often. Everyone is permanently bound to the seeded
/// ReadOnly role (21 permissions), and an API key's grant authority is exclusively
/// its frozen `api_keys.permissions` array — never its owner's roles — so a
/// least-privilege provisioning key such as `["users:create","users:view"]` failed
/// the subset check permanently, as did any full-privilege key minted before
/// ReadOnly last grew. The observable symptom was a 403 enumerating all 21
/// permissions on `POST /api/users`, `PUT /api/users/{id}` (with `group_ids`),
/// `PUT /api/users/{id}/groups`, and OIDC provider create/update/enable — the last
/// of which turned a routine client-secret rotation into a 21-permission demand.
///
/// **The exemption cannot be widened into an escalation.** It is keyed on one
/// hard-coded UUID, so every other group id — including any group that happens to
/// carry the ReadOnly role — is still validated in full. Nor can the baseline
/// itself be inflated first: `Everyone`'s role set is immutable through the API
/// (`set_group_roles` / `set_group_roles_authorized` both reject `EVERYONE_ID`
/// with `CannotModifySystemGroup`, and no other write path touches `group_roles`
/// for an existing group), and ReadOnly's permission set is likewise immutable
/// (`update_role_inner` and `set_role_permissions` reject `READONLY_ID` with
/// `CannotModifySystemRole`). Everyone's per-source `source_type_grants` CAN be
/// changed, but only by a caller who already holds `source_scopes:manage` AND is
/// not itself denied that source — and such a grant makes the source visible to
/// every existing account by definition, so it confers nothing on the grantee that
/// creating one more account could add.
///
/// What remains is the honest residual: a principal holding `users:create` can
/// obtain a session carrying the tenant-wide baseline, by creating an account and
/// signing in as it. That is inherent in the authority to create accounts — the
/// pre-NAN-2223 check did not prevent it either, it merely required the caller to
/// already hold the baseline — and it is bounded by the baseline being, by
/// construction, what the tenant grants everyone.
fn strip_implicit_everyone(group_ids: &[Uuid]) -> Vec<Uuid> {
    group_ids
        .iter()
        .copied()
        .filter(|id| *id != builtin_groups::EVERYONE_ID)
        .collect()
}

/// Validate the caller can grant EXACTLY the given groups. Use this where the
/// grant does not itself confer Everyone membership: OIDC claim→group mappings map
/// a claim to the listed local groups, and clearing the mapping (`group_ids = []`)
/// grants nothing and must stay possible. JIT provisioning's unavoidable Everyone
/// baseline is an implicit floor, not a grant — see [`strip_implicit_everyone`].
///
/// Callers that DO confer Everyone membership go through
/// [`ensure_can_grant_groups`], which strips the baseline first; this entry point
/// validates whatever it is handed verbatim.
pub async fn ensure_can_grant_groups_exact(
    auth: &AuthContext,
    pool: &PgPool,
    required_permission: &str,
    group_ids: &[Uuid],
) -> Result<GrantAuthorityStamp, GrantErr> {
    let mut snapshot = authority_snapshot(pool, auth).await?;
    ensure_holds_current(
        &snapshot.permissions,
        &BTreeSet::from([required_permission.to_string()]),
    )?;
    check_group_grants_in(&mut snapshot, group_ids, TenantRoleOp::Grant).await?;
    snapshot.commit().await
}

/// The group-grant half of [`ensure_can_grant_groups_exact`], on an open
/// authority snapshot so it can share one repeatable-read view (and one
/// [`GrantAuthorityStamp`]) with [`ensure_can_manage_principal`]. Returns the
/// tenant claims the groups confer.
async fn check_group_grants_in(
    snapshot: &mut AuthoritySnapshot<'_>,
    group_ids: &[Uuid],
    tenant_op: TenantRoleOp,
) -> Result<BTreeSet<String>, GrantErr> {
    let group_ids = dedup_capped(group_ids)?;
    // First pass: resolve the group→role edges into a set of DISTINCT roles (by
    // id) and the union of source grants. Deduplicating roles globally means a
    // role shared across many groups is fetched ONCE, not per (group, role) edge
    // — otherwise 256 groups × 256 roles would fan out to ~65k permission
    // queries from one caller-controlled request (DB exhaustion).
    let mut distinct_roles: BTreeMap<Uuid, String> = BTreeMap::new();
    let mut granted_sources = BTreeSet::new();
    for group_id in &group_ids {
        // Validate the group exists — reject a nonexistent id (400) rather than
        // treating its absent entitlements as harmless and then partially
        // mutating membership state on the downstream FK failure.
        let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM groups WHERE id = $1)")
            .bind(group_id)
            .fetch_one(&mut *snapshot.tx)
            .await
            .map_err(GrantErr::repo)?;
        if !exists {
            return Err(GrantErr::unknown_group(*group_id));
        }

        let roles: Vec<(Uuid, String)> = sqlx::query_as(
            r#"
            SELECT r.id, r.name
              FROM roles r
              JOIN group_roles gr ON gr.role_id = r.id
             WHERE gr.group_id = $1
            "#,
        )
        .bind(group_id)
        .fetch_all(&mut *snapshot.tx)
        .await
        .map_err(GrantErr::repo)?;
        for (role_id, role_name) in roles {
            distinct_roles.entry(role_id).or_insert(role_name);
        }
        let sources: Vec<String> =
            sqlx::query_scalar("SELECT source_type FROM source_type_grants WHERE group_id = $1")
                .bind(group_id)
                .fetch_all(&mut *snapshot.tx)
                .await
                .map_err(GrantErr::repo)?;
        for source_type in sources {
            granted_sources.insert(normalize_source_type(&source_type));
        }
    }

    // Cap the EXPANDED distinct-role count too (a few groups can still carry many
    // roles), then fetch each distinct role's permissions exactly once.
    if distinct_roles.len() > MAX_GRANT_IDS {
        return Err(GrantErr::too_many());
    }
    let mut granted_perms = BTreeSet::new();
    for (role_id, role_name) in &distinct_roles {
        let stored: Vec<String> =
            sqlx::query_scalar("SELECT permission_id FROM role_permissions WHERE role_id = $1")
                .bind(role_id)
                .fetch_all(&mut *snapshot.tx)
                .await
                .map_err(GrantErr::repo)?;
        granted_perms.extend(effective_role_permissions(role_name, stored));
    }

    ensure_holds_current(&snapshot.permissions, &granted_perms)?;
    ensure_holds_source_scope_current(&snapshot.denied_sources, &granted_sources)?;
    // Mythos f035: a group carrying a `tenant:<id>` role confers (or, on
    // revoke, removes) that tenant claim for every member.
    let tenant_claims: BTreeSet<String> = distinct_roles
        .values()
        .filter_map(|name| tenant_claim_of(name))
        .collect();
    snapshot.check_tenant_roles(&tenant_claims, tenant_op).await?;
    Ok(tenant_claims)
}

/// NAN-5027: authority over ANOTHER principal.
///
/// Changing someone's password, email or MFA, disabling, enabling, unlocking or
/// deleting them, or signing them out confers (or destroys) that principal's
/// entire effective authority — taking over an account IS a grant of every
/// permission it holds. So the NAN-2121 invariant applies to the target as a
/// whole: the caller must currently hold every effective permission the target
/// holds, and must not be denied any source the target can see. Admin's set is
/// a superset of every other, so only an Admin-equivalent caller can act on an
/// Admin, while a delegated role can still manage principals it covers.
///
/// - A SESSION acting on itself is always allowed (it already holds itself).
///   An API key is never "self": a key acting on its owner must cover the owner.
/// - A tenant-scoped caller can only act on accounts in its own tenant
///   (NAN-6308).
/// - `system` service accounts are not manageable through the user API.
/// - `group_ids`, when given, are validated in the SAME snapshot (an update that
///   also replaces memberships needs both checks under one stamp).
///
/// Returns the authoritative stamp the writer must lock and re-verify in the
/// mutating transaction, so a target promoted after this check is refused.
pub async fn ensure_can_manage_principal(
    auth: &AuthContext,
    pool: &PgPool,
    required_permission: &str,
    target_user_id: Uuid,
    group_ids: Option<&[Uuid]>,
) -> Result<GrantAuthorityStamp, GrantErr> {
    let mut snapshot = authority_snapshot(pool, auth).await?;
    ensure_holds_current(
        &snapshot.permissions,
        &BTreeSet::from([required_permission.to_string()]),
    )?;

    let status: Option<String> = sqlx::query_scalar("SELECT status FROM users WHERE id = $1")
        .bind(target_user_id)
        .fetch_optional(&mut *snapshot.tx)
        .await
        .map_err(GrantErr::repo)?;
    let Some(status) = status else {
        return Err(GrantErr::target_not_found());
    };
    if status == "system" {
        return Err(GrantErr::system_account());
    }

    let is_self = !auth.is_api_key && auth.user_id() == target_user_id;
    if !is_self {
        let rows: Vec<(String, Option<String>)> = sqlx::query_as(
            r#"
            SELECT r.name, rp.permission_id
              FROM user_groups ug
              JOIN group_roles gr ON gr.group_id = ug.group_id
              JOIN roles r ON r.id = gr.role_id
              LEFT JOIN role_permissions rp ON rp.role_id = r.id
             WHERE ug.user_id = $1
            "#,
        )
        .bind(target_user_id)
        .fetch_all(&mut *snapshot.tx)
        .await
        .map_err(GrantErr::repo)?;
        let mut by_role: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (role_name, permission) in rows {
            let entry = by_role.entry(role_name).or_default();
            if let Some(permission) = permission {
                entry.push(permission);
            }
        }
        // NAN-6308: taking over an account also takes over its tenant scope, so
        // equal permissions are not enough.
        let target_tenants: BTreeSet<String> =
            by_role.keys().filter_map(|name| tenant_claim_of(name)).collect();
        if !account_in_caller_tenant(&snapshot.caller_tenants, &target_tenants) {
            return Err(GrantErr::target_outside_tenant());
        }
        let mut target_perms = BTreeSet::new();
        for (role_name, stored) in by_role {
            target_perms.extend(effective_role_permissions(&role_name, stored));
        }
        let missing: Vec<String> = target_perms
            .iter()
            .filter(|p| !snapshot.permissions.contains(*p))
            .cloned()
            .collect();
        if !missing.is_empty() {
            return Err(GrantErr::target_exceeds(&missing));
        }

        let target_sources: Vec<String> = sqlx::query_scalar(
            r#"
            SELECT DISTINCT stg.source_type
              FROM source_type_grants stg
              JOIN user_groups ug ON ug.group_id = stg.group_id
             WHERE ug.user_id = $1
            "#,
        )
        .bind(target_user_id)
        .fetch_all(&mut *snapshot.tx)
        .await
        .map_err(GrantErr::repo)?;
        let target_sources: BTreeSet<String> = target_sources
            .iter()
            .map(|s| normalize_source_type(s))
            .collect();
        if target_sources
            .iter()
            .any(|source| snapshot.denied_sources.contains(source))
        {
            return Err(GrantErr::target_exceeds_source_scope());
        }
    }

    if let Some(group_ids) = group_ids {
        // Carbon-22 P1-1: SSO JIT accounts (migration 296) are NOT automatically in `Everyone`.
        // Only strip `EVERYONE_ID` from privilege checks if the target user already belongs to
        // `Everyone`; otherwise validate it as an explicit group grant.
        let already_in_everyone: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM user_groups WHERE user_id = $1 AND group_id = $2)",
        )
        .bind(target_user_id)
        .bind(builtin_groups::EVERYONE_ID)
        .fetch_one(&mut *snapshot.tx)
        .await
        .map_err(GrantErr::repo)?;
        if already_in_everyone {
            let explicit = strip_implicit_everyone(group_ids);
            check_group_grants_in(&mut snapshot, &explicit, TenantRoleOp::Grant).await?;
        } else {
            check_group_grants_in(&mut snapshot, group_ids, TenantRoleOp::Grant).await?;
        }
        // Mythos f035: a membership REPLACEMENT also drops every current group
        // not in the new set. Dropping a group that carries a tenant claim role
        // removes the target's tenant scope — gate it as a revoke.
        let dropped_tenant_roles: Vec<String> = sqlx::query_scalar(
            r#"
            SELECT DISTINCT r.name
              FROM user_groups ug
              JOIN group_roles gr ON gr.group_id = ug.group_id
              JOIN roles r ON r.id = gr.role_id
             WHERE ug.user_id = $1
               AND NOT (ug.group_id = ANY($2))
               AND lower(btrim(r.name)) LIKE 'tenant:%'
            "#,
        )
        .bind(target_user_id)
        .bind(group_ids)
        .fetch_all(&mut *snapshot.tx)
        .await
        .map_err(GrantErr::repo)?;
        let dropped: BTreeSet<String> = dropped_tenant_roles
            .iter()
            .filter_map(|name| tenant_claim_of(name))
            .collect();
        snapshot
            .check_tenant_roles(&dropped, TenantRoleOp::Revoke)
            .await?;
    }
    snapshot.commit().await
}

/// NAN-5027 (sweep): taking authority AWAY from other principals is also a
/// privilege operation. Replacing a group's roles or deleting a group removes
/// what that group currently confers from every member; the caller must
/// currently hold all of it (and not be denied any source it grants), or a
/// narrow `groups:edit` / `groups:delete` holder could strip the Admin role
/// from an admins group and then manage its former members.
pub async fn ensure_can_revoke_group(
    auth: &AuthContext,
    pool: &PgPool,
    required_permission: &str,
    group_id: Uuid,
) -> Result<GrantAuthorityStamp, GrantErr> {
    let mut snapshot = authority_snapshot(pool, auth).await?;
    ensure_holds_current(
        &snapshot.permissions,
        &BTreeSet::from([required_permission.to_string()]),
    )?;
    // An unknown group is reported by the writer (404); nothing to revoke here.
    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM groups WHERE id = $1)")
        .bind(group_id)
        .fetch_one(&mut *snapshot.tx)
        .await
        .map_err(GrantErr::repo)?;
    if exists {
        check_group_grants_in(&mut snapshot, &[group_id], TenantRoleOp::Revoke).await?;
    }
    snapshot.commit().await
}

/// NAN-5027 (sweep): changing or deleting a role removes its current
/// permissions from every holder; the caller must currently hold them.
pub async fn ensure_can_revoke_role(
    auth: &AuthContext,
    pool: &PgPool,
    required_permission: &str,
    role_id: Uuid,
) -> Result<GrantAuthorityStamp, GrantErr> {
    let snapshot = authority_snapshot(pool, auth).await?;
    ensure_holds_current(
        &snapshot.permissions,
        &BTreeSet::from([required_permission.to_string()]),
    )?;
    let mut snapshot = snapshot;
    let name: Option<String> = sqlx::query_scalar("SELECT name FROM roles WHERE id = $1")
        .bind(role_id)
        .fetch_optional(&mut *snapshot.tx)
        .await
        .map_err(GrantErr::repo)?;
    if let Some(name) = name {
        let stored: Vec<String> =
            sqlx::query_scalar("SELECT permission_id FROM role_permissions WHERE role_id = $1")
                .bind(role_id)
                .fetch_all(&mut *snapshot.tx)
                .await
                .map_err(GrantErr::repo)?;
        ensure_holds_current(&snapshot.permissions, &effective_role_permissions(&name, stored))?;
        // Mythos f035: editing/deleting a tenant claim role strips the claim
        // from every bearer.
        let tenant_claims: BTreeSet<String> = tenant_claim_of(&name).into_iter().collect();
        snapshot
            .check_tenant_roles(&tenant_claims, TenantRoleOp::Revoke)
            .await?;
    }
    snapshot.commit().await
}

/// Mythos f035: renaming a role can turn an ordinary role into a tenant claim
/// for every bearer (grant), or turn a tenant claim role into an ordinary one
/// (revoke) — the latter drops the bearers' tenant scope. A rename that leaves
/// the claim unchanged, or that touches no tenant claim, is allowed.
pub async fn ensure_can_rename_role(
    auth: &AuthContext,
    pool: &PgPool,
    required_permission: &str,
    role_id: Uuid,
    new_name: &str,
) -> Result<GrantAuthorityStamp, GrantErr> {
    let mut snapshot = authority_snapshot(pool, auth).await?;
    ensure_holds_current(
        &snapshot.permissions,
        &BTreeSet::from([required_permission.to_string()]),
    )?;
    let old_name: Option<String> = sqlx::query_scalar("SELECT name FROM roles WHERE id = $1")
        .bind(role_id)
        .fetch_optional(&mut *snapshot.tx)
        .await
        .map_err(GrantErr::repo)?;
    // An unknown role is reported by the writer (404).
    if let Some(old_name) = old_name {
        let (revoked, granted) = tenant_rename_delta(&old_name, new_name);
        snapshot
            .check_tenant_roles(&revoked, TenantRoleOp::Revoke)
            .await?;
        snapshot
            .check_tenant_roles(&granted, TenantRoleOp::Grant)
            .await?;
    }
    snapshot.commit().await
}

/// Pure half of [`ensure_can_rename_role`]: the tenant claims a rename removes
/// and adds. Unchanged claims are neither.
fn tenant_rename_delta(old_name: &str, new_name: &str) -> (BTreeSet<String>, BTreeSet<String>) {
    let old = tenant_claim_of(old_name);
    let new = tenant_claim_of(new_name);
    if old == new {
        return (BTreeSet::new(), BTreeSet::new());
    }
    (old.into_iter().collect(), new.into_iter().collect())
}

/// NAN-2121: the caller may assign the named permissions only if it holds each
/// of them (used by role create/update, which take permission names directly).
pub async fn ensure_can_grant_permissions(
    auth: &AuthContext,
    pool: &PgPool,
    required_permission: &str,
    permission_names: &[String],
) -> Result<GrantAuthorityStamp, GrantErr> {
    let snapshot = authority_snapshot(pool, auth).await?;
    let granted: BTreeSet<String> = permission_names.iter().cloned().collect();
    ensure_holds_current(
        &snapshot.permissions,
        &BTreeSet::from([required_permission.to_string()]),
    )?;
    ensure_holds_current(&snapshot.permissions, &granted)?;
    snapshot.commit().await
}

/// NAN-5238: administrator authority, defined structurally.
///
/// The caller must currently hold `required_permission` AND every permission in
/// the `permissions` catalog — the full set the built-in Admin role is seeded
/// with (migration 033 and every later permission migration grant each new
/// permission to Admin). No role name is consulted, so a custom role that
/// carries the whole catalog qualifies and a role merely *named* Admin does not.
///
/// The check runs on the same repeatable-read [`authority_snapshot`] as every
/// other grant check, so for an API key the held set is its frozen permission
/// array clamped to what its owner holds now, and the returned
/// [`GrantAuthorityStamp`] must be locked and re-verified by the writer in the
/// mutating transaction (a caller demoted after this check is refused there).
///
/// `reason` is the action being refused, phrased as a sentence subject, e.g.
/// `"Changing SSO trust settings"`.
///
/// Fails closed on an empty catalog: an unreadable or unseeded catalog must
/// never make the check vacuous.
pub async fn ensure_admin_authority(
    auth: &AuthContext,
    pool: &PgPool,
    required_permission: &str,
    reason: &str,
) -> Result<GrantAuthorityStamp, GrantErr> {
    let mut snapshot = authority_snapshot(pool, auth).await?;
    ensure_holds_current(
        &snapshot.permissions,
        &BTreeSet::from([required_permission.to_string()]),
    )?;
    let catalog: Vec<String> = sqlx::query_scalar("SELECT id::text FROM permissions")
        .fetch_all(&mut *snapshot.tx)
        .await
        .map_err(GrantErr::repo)?;
    let catalog: BTreeSet<String> = catalog.into_iter().collect();
    ensure_holds_admin_catalog(&snapshot.permissions, &catalog, reason)?;
    snapshot.commit().await
}

/// Pure half of [`ensure_admin_authority`]: `held` must cover a non-empty
/// `catalog`.
fn ensure_holds_admin_catalog(
    held: &BTreeSet<String>,
    catalog: &BTreeSet<String>,
    reason: &str,
) -> Result<(), GrantErr> {
    if catalog.is_empty() {
        return Err(GrantErr::admin_required(reason, 0));
    }
    let missing = catalog.difference(held).count();
    if missing == 0 {
        Ok(())
    } else {
        Err(GrantErr::admin_required(reason, missing))
    }
}

/// Authoritatively validate a source-scope mutation against current PostgreSQL
/// state, bypassing the short-lived resolver cache used for ordinary reads.
pub async fn ensure_can_mutate_source(
    auth: &AuthContext,
    pool: &PgPool,
    source_type: &str,
) -> Result<GrantAuthorityStamp, GrantErr> {
    let snapshot = authority_snapshot(pool, auth).await?;
    ensure_holds_current(
        &snapshot.permissions,
        &BTreeSet::from([nanosiem_core::auth::permissions::SOURCE_SCOPES_MANAGE.to_string()]),
    )?;
    ensure_holds_source_scope_current(
        &snapshot.denied_sources,
        &BTreeSet::from([normalize_source_type(source_type)]),
    )?;
    snapshot.commit().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use nanosiem_core::auth::token::{DEFAULT_TOKEN_AUDIENCE, DEFAULT_TOKEN_ISSUER};
    use nanosiem_core::auth::TokenClaims;

    fn auth_with(perms: &[&str]) -> AuthContext {
        let claims = TokenClaims {
            sid: None,
            iss: DEFAULT_TOKEN_ISSUER.to_string(),
            aud: DEFAULT_TOKEN_AUDIENCE.to_string(),
            sub: Uuid::now_v7(),
            roles: vec![],
            permissions: perms.iter().map(|s| s.to_string()).collect(),
            exp: i64::MAX,
            iat: 0,
            jti: Uuid::now_v7(),
            purpose: "access".to_string(),
        };
        AuthContext::from_jwt(claims)
    }

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn grant_of_held_subset_is_allowed() {
        let auth = auth_with(&["users:edit", "search:view", "cases:view"]);
        assert!(ensure_holds(&auth, &set(&["search:view", "cases:view"])).is_ok());
        assert!(ensure_holds(&auth, &set(&[])).is_ok());
    }

    #[test]
    fn grant_of_unheld_permission_is_denied_403() {
        // The escalation case: a narrow key cannot grant permissions (e.g. the
        // Admin-bearing set) it does not itself hold.
        let auth = auth_with(&["users:create"]);
        let err = ensure_holds(
            &auth,
            &set(&["users:create", "settings:system", "users:delete"]),
        )
        .unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);
        assert!(err.message.contains("settings:system"));
        assert!(err.message.contains("users:delete"));
        assert!(!err.message.contains("users:create")); // held → not listed
    }

    #[test]
    fn zero_permission_caller_cannot_grant_anything() {
        let auth = auth_with(&[]);
        assert!(ensure_holds(&auth, &set(&["search:view"])).is_err());
        assert!(ensure_holds(&auth, &set(&[])).is_ok()); // empty grant is vacuous
    }

    #[test]
    fn grant_permissions_by_name_checks_each() {
        let auth = auth_with(&["roles:create", "search:view"]);
        assert!(ensure_holds(&auth, &set(&["search:view"])).is_ok());
        assert!(ensure_holds(&auth, &set(&["settings:system"])).is_err());
    }

    fn auth_with_denied_sources(denied: &[&str]) -> AuthContext {
        let mut auth = auth_with(&[]);
        auth.denied_sources = nanosiem_core::auth::ScopeSet::from_denied(set(denied));
        auth
    }

    #[test]
    fn source_type_is_normalized_for_comparison() {
        assert_eq!(normalize_source_type("  Insider_Threat "), "insider_threat");
        assert_eq!(normalize_source_type("audit"), "audit");
    }

    #[test]
    fn granting_a_source_the_caller_is_denied_is_rejected() {
        // A source-restricted caller cannot assign a group whose source_type
        // grants include a source the caller itself is denied (NAN-2121 P1 #2).
        let auth = auth_with_denied_sources(&["insider_threat"]);
        let err = ensure_holds_source_scope(&auth, &set(&["insider_threat"])).unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);
        // Generic message — must NOT leak the specific restricted source name.
        assert!(!err.message.contains("insider_threat"));
    }

    #[test]
    fn granting_a_source_the_caller_can_see_is_allowed() {
        // The group grants a source outside the caller's deny set → allowed.
        let auth = auth_with_denied_sources(&["insider_threat"]);
        assert!(ensure_holds_source_scope(&auth, &set(&["web_proxy"])).is_ok());
        // Empty grant set is vacuously fine.
        assert!(ensure_holds_source_scope(&auth, &set(&[])).is_ok());
    }

    #[test]
    fn unrestricted_caller_can_grant_any_source_scope() {
        // A caller with an empty deny set (unrestricted / source_scopes:view_all,
        // resolved upstream) is never blocked by the source-scope check.
        let auth = auth_with_denied_sources(&[]);
        assert!(ensure_holds_source_scope(&auth, &set(&["insider_threat", "web_proxy"])).is_ok());
    }

    #[test]
    fn demo_named_role_confers_union_of_stored_and_demo() {
        // Fail-closed: a `demo_analyst` role's assignee may receive DEMO_PERMISSIONS
        // (fresh token, resolver short-circuit) OR its stored role_permissions
        // (stale token, DB fall-through), so the grant check requires the UNION.
        // A stored permission the caller lacks must therefore still be checked.
        let eff = effective_role_permissions("demo_analyst", vec!["settings:system".to_string()]);
        assert!(
            eff.contains("settings:system"),
            "stored perms must be unioned in (reachable via the stale-token path)"
        );
        assert!(
            eff.contains(DEMO_PERMISSIONS[0]),
            "DEMO_PERMISSIONS must be unioned in too"
        );
    }

    #[test]
    fn dedup_capped_dedups_and_rejects_oversized() {
        // Duplicates collapse; distinct count stays under the cap → ok.
        let ids = vec![Uuid::nil(), Uuid::nil(), Uuid::from_u128(2)];
        assert_eq!(dedup_capped(&ids).unwrap().len(), 2);
        // Over the cap → 400 (bounds request-controlled DB amplification).
        let many: Vec<Uuid> = (0..=(MAX_GRANT_IDS as u128)).map(Uuid::from_u128).collect();
        let err = dedup_capped(&many).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
    }

    /// NAN-2223: the membership entry point must not validate the built-in
    /// Everyone baseline — it is conferred by a DB trigger on every account and
    /// cannot be declined, so it is a floor, not a grant.
    #[test]
    fn implicit_everyone_is_not_validated_as_a_grant() {
        // Empty request (create_user with no groups, OIDC JIT) stays empty
        // rather than becoming a one-element `[Everyone]` validation.
        assert!(strip_implicit_everyone(&[]).is_empty());
        // Naming Everyone explicitly is equivalent to omitting it: membership is
        // unconditional either way, so the request shapes must not diverge.
        assert!(strip_implicit_everyone(&[builtin_groups::EVERYONE_ID]).is_empty());
    }

    /// The exemption is keyed on exactly one hard-coded id. Naming Everyone must
    /// not launder any OTHER group past the hold-to-grant check (NAN-2121).
    #[test]
    fn stripping_everyone_preserves_every_other_group() {
        let other = Uuid::from_u128(0xfeed);
        let another = Uuid::from_u128(0xbeef);
        assert_eq!(
            strip_implicit_everyone(&[other, builtin_groups::EVERYONE_ID, another]),
            vec![other, another],
        );
        // Order is preserved and nothing but Everyone is removed.
        assert_eq!(strip_implicit_everyone(&[other]), vec![other]);
    }

    /// NAN-5238: administrator authority is the whole catalog, fail-closed.
    #[test]
    fn admin_authority_needs_the_whole_catalog() {
        let catalog = set(&["settings:system", "users:edit", "roles:edit"]);
        assert!(ensure_holds_admin_catalog(&catalog, &catalog, "X").is_ok());
        // A superset (e.g. a stale permission no longer in the catalog) is fine.
        let mut more = catalog.clone();
        more.insert("legacy:perm".into());
        assert!(ensure_holds_admin_catalog(&more, &catalog, "X").is_ok());

        let err = ensure_holds_admin_catalog(
            &set(&["settings:system"]),
            &catalog,
            "Changing SSO trust settings",
        )
        .unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);
        assert_eq!(err.code, "admin_authority_required");
        assert!(err
            .message
            .starts_with("Changing SSO trust settings requires administrator authority"));
        assert!(err.message.contains("missing 2 permission"));
    }

    #[test]
    fn admin_authority_fails_closed_on_an_empty_catalog() {
        let err = ensure_holds_admin_catalog(&set(&["settings:system"]), &set(&[]), "X")
            .unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);
    }

    // ---- Mythos f035: tenant claim roles are reserved ----

    #[test]
    fn f035_tenant_claim_parse_matches_explicit_tenant_id() {
        assert_eq!(tenant_claim_of("tenant:acme"), Some("acme".into()));
        assert_eq!(tenant_claim_of("  TENANT: acme "), Some("acme".into()));
        assert_eq!(tenant_claim_of("tenant:Acme"), Some("acme".into()));
        assert_eq!(tenant_claim_of("Analyst"), None);
        assert_eq!(tenant_claim_of("tenants"), None);
    }

    /// NAN-6308 review round 1, P2 11.
    #[test]
    fn a_tenant_is_matched_by_value_and_a_malformed_claim_matches_nothing() {
        let claims = |roles: &[&str]| -> BTreeSet<String> {
            roles.iter().filter_map(|role| tenant_claim_of(role)).collect()
        };
        let acme = claims(&["tenant:acme"]);
        assert!(account_in_caller_tenant(&acme, &claims(&["tenant:Acme", "tenant:acme"])));
        assert!(!account_in_caller_tenant(&acme, &claims(&["tenant:globex"])));
        assert!(!account_in_caller_tenant(&acme, &claims(&["Analyst"])));
        let malformed = claims(&["tenant:"]);
        assert_eq!(malformed.len(), 1);
        assert!(!account_in_caller_tenant(&malformed, &malformed));
        let both = claims(&["tenant:acme", "tenant:globex"]);
        assert!(!account_in_caller_tenant(&both, &both));
        assert!(account_in_caller_tenant(&claims(&["Analyst"]), &both));
    }

    #[test]
    fn f035_delegated_admin_cannot_grant_or_revoke_tenant_claims() {
        // A delegated admin holding groups:edit / users:edit but not the whole
        // catalog is refused either way, even when unscoped.
        let catalog = set(&["groups:edit", "users:edit", "settings:system"]);
        let delegated = set(&["groups:edit", "users:edit"]);
        for op in [TenantRoleOp::Grant, TenantRoleOp::Revoke] {
            let err = ensure_may_mutate_tenant_roles(
                &delegated,
                &catalog,
                &set(&[]),
                &set(&["other"]),
                op,
            )
            .unwrap_err();
            assert_eq!(err.status, StatusCode::FORBIDDEN);
            assert_eq!(err.code, "admin_authority_required");
        }
    }

    #[test]
    fn f035_tenant_admin_cannot_grant_another_tenants_claim() {
        let catalog = set(&["groups:edit"]);
        let err = ensure_may_mutate_tenant_roles(
            &catalog,
            &catalog,
            &set(&["acme"]),
            &set(&["globex"]),
            TenantRoleOp::Grant,
        )
        .unwrap_err();
        assert_eq!(err.code, "tenant_claim_reserved");
        assert!(!err.message.contains("globex"), "no tenant-id oracle");
        // Own tenant stays grantable (legitimate tenant-admin onboarding).
        assert!(ensure_may_mutate_tenant_roles(
            &catalog,
            &catalog,
            &set(&["acme"]),
            &set(&["acme"]),
            TenantRoleOp::Grant,
        )
        .is_ok());
    }

    #[test]
    fn f035_tenant_admin_cannot_drop_a_tenant_claim() {
        let catalog = set(&["groups:edit"]);
        let err = ensure_may_mutate_tenant_roles(
            &catalog,
            &catalog,
            &set(&["acme"]),
            &set(&["acme"]),
            TenantRoleOp::Revoke,
        )
        .unwrap_err();
        assert_eq!(err.code, "tenant_claim_reserved");
    }

    #[test]
    fn f035_unscoped_platform_admin_keeps_full_tenant_role_control() {
        let catalog = set(&["groups:edit"]);
        for op in [TenantRoleOp::Grant, TenantRoleOp::Revoke] {
            assert!(ensure_may_mutate_tenant_roles(
                &catalog,
                &catalog,
                &set(&[]),
                &set(&["acme", "globex"]),
                op,
            )
            .is_ok());
        }
        // Ordinary (non-tenant) mutations are untouched by the gate.
        assert!(ensure_may_mutate_tenant_roles(
            &set(&[]),
            &catalog,
            &set(&["acme"]),
            &set(&[]),
            TenantRoleOp::Revoke,
        )
        .is_ok());
    }

    #[test]
    fn f035_rename_delta_detects_claim_add_and_drop() {
        let (rev, add) = tenant_rename_delta("tenant:acme", "Analyst");
        assert_eq!((rev, add), (set(&["acme"]), set(&[])));
        let (rev, add) = tenant_rename_delta("Analyst", "tenant:globex");
        assert_eq!((rev, add), (set(&[]), set(&["globex"])));
        let (rev, add) = tenant_rename_delta("tenant:acme", " TENANT:acme ");
        assert!(rev.is_empty() && add.is_empty());
        let (rev, add) = tenant_rename_delta("Analyst", "Senior Analyst");
        assert!(rev.is_empty() && add.is_empty());
    }

    #[test]
    fn ordinary_role_confers_only_stored_permissions() {
        let eff =
            effective_role_permissions("Analyst", vec!["search:view".into(), "cases:view".into()]);
        assert_eq!(eff, set(&["search:view", "cases:view"]));
    }
}

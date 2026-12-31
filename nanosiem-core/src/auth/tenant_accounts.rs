// SPDX-License-Identifier: AGPL-3.0-or-later

//! Which accounts a tenant-scoped caller may read (NAN-6308).

use std::collections::{BTreeMap, BTreeSet};

use sqlx::PgExecutor;
use uuid::Uuid;

use super::scope::{explicit_tenant_from_roles, INVALID_TENANT_SENTINEL};

/// Ids of the accounts whose tenant claim is exactly `caller_tenant`, plus the
/// caller itself. An account without a claim has the wider unscoped view, so it
/// is not included; a malformed or conflicting claim reaches nobody else.
pub async fn accounts_in_tenant<'e>(
    db: impl PgExecutor<'e>,
    caller: Uuid,
    caller_tenant: &str,
) -> Result<Vec<Uuid>, sqlx::Error> {
    if caller_tenant == INVALID_TENANT_SENTINEL {
        return Ok(vec![caller]);
    }
    // Every claim of the accounts that hold this tenant's: a second, different
    // claim takes an account out of the tenant.
    let claims: Vec<(Uuid, String)> = sqlx::query_as(
        "WITH claims AS ( \
             SELECT ug.user_id, r.name \
               FROM roles r \
               JOIN group_roles gr ON gr.role_id = r.id \
               JOIN user_groups ug ON ug.group_id = gr.group_id \
              WHERE r.name ~* '^[^!-~]*tenant:') \
         SELECT user_id, name FROM claims \
          WHERE user_id IN (SELECT user_id FROM claims WHERE strpos(lower(name), $1) > 0)",
    )
    .bind(caller_tenant)
    .fetch_all(db)
    .await?;
    let mut by_user: BTreeMap<Uuid, Vec<String>> = BTreeMap::new();
    for (user, role) in claims {
        by_user.entry(user).or_default().push(role);
    }
    let mut accounts = vec![caller];
    accounts.extend(
        by_user
            .into_iter()
            .filter(|(user, roles)| {
                *user != caller
                    && explicit_tenant_from_roles(roles).as_deref() == Some(caller_tenant)
            })
            .map(|(user, _)| user),
    );
    Ok(accounts)
}

/// Ids of the accounts a caller may read, given its explicit tenant claim:
/// `None` for no limit (no claim, or the operator of a single-customer enclave).
pub async fn readable_accounts<'e>(
    db: impl PgExecutor<'e>,
    caller: Uuid,
    explicit_tenant: Option<&str>,
) -> Result<Option<Vec<Uuid>>, sqlx::Error> {
    match explicit_tenant {
        Some(tenant) if super::RuleReadScope::for_caller(Some(tenant)).is_limited() => {
            accounts_in_tenant(db, caller, tenant).await.map(Some)
        }
        _ => Ok(None),
    }
}

/// Whether a caller may name every one of `groups`, given its explicit tenant
/// claim. A tenant-limited caller may not name a group that carries another
/// tenant's role; one that does not exist gives the same answer.
pub async fn groups_in_reach<'e>(
    db: impl PgExecutor<'e>,
    groups: &[Uuid],
    explicit_tenant: Option<&str>,
) -> Result<bool, sqlx::Error> {
    let limited = super::RuleReadScope::for_caller(explicit_tenant).is_limited();
    let Some(tenant) = explicit_tenant.filter(|_| limited && !groups.is_empty()) else {
        return Ok(true);
    };
    let rows: Vec<(Uuid, Option<String>)> = sqlx::query_as(
        "SELECT g.id, r.name FROM groups g \
           LEFT JOIN group_roles gr ON gr.group_id = g.id \
           LEFT JOIN roles r ON r.id = gr.role_id \
          WHERE g.id = ANY($1)",
    )
    .bind(groups)
    .fetch_all(db)
    .await?;
    let known: BTreeSet<Uuid> = rows.iter().map(|(group, _)| *group).collect();
    Ok(groups.iter().all(|group| known.contains(group))
        && rows.iter().flat_map(|(_, role)| role).all(|role| {
            explicit_tenant_from_roles([role]).is_none_or(|claimed| claimed == tenant)
        }))
}

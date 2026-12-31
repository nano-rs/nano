// SPDX-License-Identifier: AGPL-3.0-or-later

//! `AuthContext` adapters for the content-repository target-capability policy
//! (NAN-2117/2118/2111/2103/2120).
//!
//! Content-repository import / sync / fixup / remove endpoints are *composite*
//! operations: they authorize the repository catalog action AND materialize,
//! rewrite or delete first-class tenant resources. Every such handler funnels
//! through the two functions here so the repository permission stays **additive**
//! and can never substitute for the target resource's own capability.
//!
//! Usage shape:
//!
//! ```ignore
//! ensure_permission(&auth, permissions::RULE_REPOSITORIES_IMPORT)?;  // catalog side
//! let plan = service.plan_import(repo_id, &path, &req).await?;       // what will it touch?
//! ensure_target_effects(&auth, &plan.required_effects())?;           // target side, before any write
//! let grants = held_target_grants(&auth);                            // re-checked inside the service
//! ```
//!
//! [`held_target_grants`] snapshots *everything* the principal holds (not just
//! the preflighted subset) so a create→update race inside the service resolves
//! against the caller's real capabilities rather than the plan's guess, while
//! still denying anything they lack.

use nanosiem_core::auth::{permissions, ArtifactScope, TargetEffect, TargetGrants};

use crate::error::ApiError;
use crate::middleware::AuthContext;

/// What a source-restricted caller is told when they try to write a hunt.
const HUNT_WRITE_NEEDS_ALL_SOURCES: &str =
    "Your role hides some log sources, and a hunt reads all of them, so you cannot create or change hunts. \
     Ask someone with access to every source to make this change.";

/// NAN-6318 (f140): a sweep reads every source whoever wrote the hunt, so only
/// a caller with no source restriction may write what it does. Temporary: goes
/// away when a hunt can be limited to its author's sources (NAN-5365).
///
/// Every route that creates a hunt or changes its definition calls this before
/// it writes. The `audit` row gate alone is not a source restriction.
pub(crate) fn ensure_may_write_hunts(auth: &AuthContext) -> Result<(), ApiError> {
    if is_source_restricted(auth) {
        return Err(ApiError::Forbidden(HUNT_WRITE_NEEDS_ALL_SOURCES.into()));
    }
    Ok(())
}

/// Whether the caller's roles hide any log source.
pub(crate) fn is_source_restricted(auth: &AuthContext) -> bool {
    !ArtifactScope::from_scope(&auth.effective_viewer_scope()).is_unrestricted()
}

/// Enforce every target-resource capability an operation will consume.
///
/// Returns `403 Missing permission: <capability>` for the first missing effect,
/// byte-identical to what the canonical route for that resource returns, so a
/// denied repository alias is indistinguishable from a denied direct call.
/// A hunt also needs [`ensure_may_write_hunts`], as on its own routes.
pub fn ensure_target_effects(
    auth: &AuthContext,
    effects: &[TargetEffect],
) -> Result<(), ApiError> {
    for effect in effects {
        if !auth.has_permission(effect.permission()) {
            return Err(ApiError::Forbidden(format!(
                "Missing permission: {}",
                effect.permission()
            )));
        }
        if *effect == TargetEffect::HuntCreate {
            ensure_may_write_hunts(auth)?;
        }
    }
    Ok(())
}

/// [`ensure_target_effects`] for a bulk import, which can leave hunts out: a
/// source-restricted caller who holds `hunts:manage` still imports the response
/// playbooks. The service skips and reports the hunts (`with_hunts_skipped`).
pub fn ensure_bulk_import_effects(auth: &AuthContext, effects: &[TargetEffect]) -> Result<(), ApiError> {
    let skip_hunts = is_source_restricted(auth) && auth.has_permission(permissions::HUNTS_MANAGE);
    let needed: Vec<TargetEffect> =
        effects.iter().copied().filter(|e| !(skip_hunts && *e == TargetEffect::HuntCreate)).collect();
    ensure_target_effects(auth, &needed)
}

/// Snapshot the target effects and tenant/rule-tag authority this principal
/// actually holds.
///
/// Handed to `nanosiem-core` services so they can re-check at the exact branch
/// that mutates — the handler preflight decides *which* effects are needed, this
/// decides *which* are available, and the service enforces the intersection at
/// write time (including detection-rule tenant tag isolation).
pub fn held_target_grants(auth: &AuthContext) -> TargetGrants {
    let caller_tenant = auth.explicit_tenant_id();
    let can_manage_rule_tenant_tags =
        auth.has_permission(permissions::SETTINGS_SYSTEM) && caller_tenant.is_none();
    TargetGrants::from_effects(
        TargetEffect::ALL
            .into_iter()
            .filter(|effect| auth.has_permission(effect.permission()))
            .filter(|effect| *effect != TargetEffect::HuntCreate || !is_source_restricted(auth)),
    )
    .with_caller_tenant(caller_tenant)
    .with_rule_tenant_tag_authority(can_manage_rule_tenant_tags)
}

#[cfg(test)]
#[path = "repository_target_authz_tests.rs"]
mod tests;

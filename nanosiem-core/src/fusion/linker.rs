// SPDX-License-Identifier: AGPL-3.0-or-later

//! Strict Session-Attested Entity Linker (`NAN-6532`).
//!
//! Enforces strict principal-binding hygiene across `device <-> user <-> workload`:
//! - ONLY binds via explicit, time-valid authentication (`class_uid = 3002`),
//!   authorize-session (`class_uid = 3003`), or federation session records
//!   carrying both entity keys and a non-empty `session_id` within session validity.
//! - Maximum [`MAX_SESSION_LINKS_PER_ENTITY`] (5) direct verified links per entity.
//! - Strictly NON-TRANSITIVE: `A <-> B` and `B <-> C` NEVER creates or implies
//!   `A <-> C`, and scores/observations are NEVER forwarded across hops.
//! - REFUSES linking on shared IP, NAT gateway, jump host / bastion, or shared /
//!   service accounts.
//! - Computes the **most restrictive compatible visibility scope** and REFUSES
//!   incompatible cross-scope joins (`Private` vs `Public`/`Group`, mismatched
//!   `Private` owners, or disjoint `Group` sets).

use std::collections::{BTreeSet, HashMap};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::types::{
    EntityRef, FusionEntityType, SessionLink, VisibilityScope, MAX_SESSION_LINKS_PER_ENTITY,
};

/// Maximum validity span accepted on a single session attestation (24 hours).
pub const MAX_SESSION_VALIDITY_SECS: i64 = 86_400;

/// Retention horizon past `valid_until` during which expired historical session
/// links remain queryable for late-arriving telemetry (e.g. +4h Entra sign-ins),
/// while correlation still strictly enforces `event_time ∈ [valid_from, valid_until]`.
pub const LATE_ARRIVAL_LINK_RETENTION_SECS: i64 = 86_400;

/// Explicit kind of session attestation record accepted by [`EntityLinker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionAttestationKind {
    /// OCSF `3002` Authentication record (e.g. Windows 4624/4768, Entra sign-in, SSH).
    AuthSession3002,
    /// OCSF `3003` Authorize Session record (e.g. Windows 4672, privilege token bind).
    AuthorizeSession3003,
    /// Explicit cloud/IdP/workload federation record (OIDC/SAML/STS AssumeRoleWithWebIdentity).
    Federation,
}

impl SessionAttestationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AuthSession3002 => "auth_session_3002",
            Self::AuthorizeSession3003 => "authorize_session_3003",
            Self::Federation => "federation",
        }
    }
}

/// Time-valid authentication or federation attestation proposing a direct link
/// between two entities (`device <-> user` or `user <-> workload` or `device <-> workload`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionAttestation {
    pub tenant_id: String,
    pub class_uid: i64,
    pub kind: SessionAttestationKind,
    pub session_id: String,
    pub source: EntityRef,
    pub target: EntityRef,
    pub valid_from: DateTime<Utc>,
    pub valid_until: DateTime<Utc>,
    pub evidence_id: String,
    pub source_scope: VisibilityScope,
    pub target_scope: VisibilityScope,
    /// True if the candidate link was inferred solely from a shared IP address (ALWAYS rejected).
    #[serde(default)]
    pub shared_ip_only: bool,
    /// True if either endpoint is tagged as a NAT gateway, VPN concentrator, or jump host (ALWAYS rejected).
    #[serde(default)]
    pub is_nat_or_jump_host: bool,
}

/// Reason a proposed entity link was rejected by [`EntityLinker`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkRejectReason {
    MissingSessionAttestation,
    InvalidSessionClass,
    InvalidValidityWindow,
    SelfLink,
    SharedIpForbidden,
    NatOrJumpHostForbidden,
    SharedOrServiceAccountForbidden,
    IncompatibleVisibilityScope,
    MaxLinksReached,
}

/// Compute the most restrictive compatible visibility scope across two scopes,
/// failing closed (`None`) when the two scopes are incompatible:
/// - `Public` + `Public` -> `Public`
/// - `Public` + `Group(G)` -> `Group(G)` (if `G` non-empty)
/// - `Group(G1)` + `Group(G2)` -> `Group(G1 ∩ G2)` if non-empty; else `None`
/// - `Private(o1)` + `Private(o2)` -> `Private(o1)` ONLY if `o1 == o2`; else `None`
/// - `Private(_)` + `Public` or `Group(_)` -> `None` (never leaks private data or attaches public to private)
///
/// Always unions `source_types` so any restricted source on either side clamps
/// the resulting case visibility downstream.
pub fn intersect_visibility_scopes(
    left: &VisibilityScope,
    right: &VisibilityScope,
) -> Option<VisibilityScope> {
    let lvis = left.normalized_visibility();
    let rvis = right.normalized_visibility();
    let mut merged_sources: BTreeSet<String> = left.source_types.clone();
    merged_sources.extend(right.source_types.iter().cloned());

    match (lvis, rvis) {
        ("public", "public") => Some(VisibilityScope {
            visibility: "public".to_string(),
            group_ids: BTreeSet::new(),
            private_owner: None,
            source_types: merged_sources,
        }),
        ("public", "group") => {
            if right.group_ids.is_empty() {
                return None;
            }
            Some(VisibilityScope {
                visibility: "group".to_string(),
                group_ids: right.group_ids.clone(),
                private_owner: None,
                source_types: merged_sources,
            })
        }
        ("group", "public") => {
            if left.group_ids.is_empty() {
                return None;
            }
            Some(VisibilityScope {
                visibility: "group".to_string(),
                group_ids: left.group_ids.clone(),
                private_owner: None,
                source_types: merged_sources,
            })
        }
        ("group", "group") => {
            let intersection: BTreeSet<Uuid> = left
                .group_ids
                .intersection(&right.group_ids)
                .copied()
                .collect();
            if intersection.is_empty() {
                return None;
            }
            Some(VisibilityScope {
                visibility: "group".to_string(),
                group_ids: intersection,
                private_owner: None,
                source_types: merged_sources,
            })
        }
        ("private", "private") => {
            let lo = left
                .private_owner
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())?;
            let ro = right
                .private_owner
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())?;
            if lo != ro {
                return None;
            }
            Some(VisibilityScope {
                visibility: "private".to_string(),
                group_ids: BTreeSet::new(),
                private_owner: Some(lo.to_string()),
                source_types: merged_sources,
            })
        }
        // Private never merges with Public or Group.
        _ => None,
    }
}

/// Returns `true` if a device/workload name looks like a shared NAT gateway,
/// bastion, proxy, VPN gateway, or jump host that must never merge unrelated principals.
pub fn is_nat_or_jump_host_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    // Check host label (before first dot) as well as full FQDN tokens.
    let short = lower.split('.').next().unwrap_or(lower.as_str());
    let tokens: Vec<&str> = short
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();

    const EXACT_OR_TOKEN_BLOCKLIST: &[&str] = &[
        "jump",
        "jumphost",
        "jumpbox",
        "bastion",
        "natgw",
        "nat",
        "proxy",
        "egress",
        "rdgw",
        "vpngw",
        "citrixgw",
        "guacamole",
        "cyberark",
    ];

    for tok in &tokens {
        if EXACT_OR_TOKEN_BLOCKLIST.contains(tok) {
            return true;
        }
        if tok.starts_with("jump")
            || tok.starts_with("bastion")
            || tok.starts_with("natgw")
            || tok.starts_with("vpngw")
            || tok.starts_with("rdgw")
        {
            return true;
        }
    }
    false
}

/// Returns `true` if a user principal is a built-in, shared, or service account
/// that must NEVER bridge unrelated devices or workloads.
pub fn is_shared_or_service_account(user: &str) -> bool {
    let lower = user.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }
    // Strip optional DOMAIN\ prefix and @domain suffix to inspect the leaf username.
    let after_slash = lower.rsplit('\\').next().unwrap_or(lower.as_str());
    let leaf = after_slash.split('@').next().unwrap_or(after_slash);

    if lower.starts_with("nt authority\\")
        || lower.starts_with("nt service\\")
        || lower.starts_with("system:serviceaccount:")
    {
        return true;
    }

    const EXACT_BLOCKLIST: &[&str] = &[
        "system",
        "local service",
        "network service",
        "localservice",
        "networkservice",
        "anonymous logon",
        "anonymous",
        "guest",
        "root",
        "nobody",
        "daemon",
        "www-data",
        "nginx",
        "apache",
        "postgres",
        "mysql",
        "redis",
        "kubelet",
        "system:anonymous",
        "system:serviceaccount",
        "shared",
        "helpdesk",
        "kiosk",
    ];
    if EXACT_BLOCKLIST.contains(&leaf) || EXACT_BLOCKLIST.contains(&lower.as_str()) {
        return true;
    }

    if leaf.starts_with("svc_")
        || leaf.starts_with("svc-")
        || leaf.starts_with("service_")
        || leaf.starts_with("service-")
        || leaf.starts_with("sa_")
        || leaf.starts_with("sa-")
        || leaf.starts_with("shared_")
        || leaf.starts_with("shared-")
        || leaf.starts_with("gMSA_")
        || leaf.starts_with("gmsa_")
        || leaf.starts_with("gmsa-")
        || leaf.ends_with('$')
    {
        return true;
    }
    false
}

/// Strict, non-transitive, session-attested entity linker keyed by `(tenant_id, EntityRef)`.
#[derive(Debug, Default, Clone)]
pub struct EntityLinker {
    links: HashMap<(String, EntityRef), Vec<SessionLink>>,
}

impl EntityLinker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Validate and register a bidirectional direct verified session link between
    /// `att.source` and `att.target`.
    ///
    /// Fails closed on any hygiene, validity, scope, or max-links violation.
    pub fn register_attestation(
        &mut self,
        att: &SessionAttestation,
        now: DateTime<Utc>,
    ) -> Result<VisibilityScope, LinkRejectReason> {
        if att.shared_ip_only
            || att.source.entity_type == FusionEntityType::Ip
            || att.target.entity_type == FusionEntityType::Ip
        {
            return Err(LinkRejectReason::SharedIpForbidden);
        }

        if att.source == att.target {
            return Err(LinkRejectReason::SelfLink);
        }

        if att.session_id.trim().is_empty() || att.evidence_id.trim().is_empty() {
            return Err(LinkRejectReason::MissingSessionAttestation);
        }

        // Only explicit 3002/3003 auth sessions or explicit federation attestations are admitted.
        let class_ok = match att.kind {
            SessionAttestationKind::AuthSession3002 => att.class_uid == 3002,
            SessionAttestationKind::AuthorizeSession3003 => att.class_uid == 3003,
            SessionAttestationKind::Federation => {
                att.class_uid == 3002 || att.class_uid == 3003 || att.class_uid == 6003
            }
        };
        if !class_ok {
            return Err(LinkRejectReason::InvalidSessionClass);
        }

        if att.valid_from > att.valid_until
            || (att.valid_until - att.valid_from) > Duration::seconds(MAX_SESSION_VALIDITY_SECS)
        {
            return Err(LinkRejectReason::InvalidValidityWindow);
        }

        if att.is_nat_or_jump_host {
            return Err(LinkRejectReason::NatOrJumpHostForbidden);
        }
        for ent in [&att.source, &att.target] {
            match ent.entity_type {
                FusionEntityType::Device | FusionEntityType::Workload => {
                    if is_nat_or_jump_host_name(&ent.entity_key) {
                        return Err(LinkRejectReason::NatOrJumpHostForbidden);
                    }
                }
                FusionEntityType::User => {
                    if is_shared_or_service_account(&ent.entity_key) {
                        return Err(LinkRejectReason::SharedOrServiceAccountForbidden);
                    }
                }
                FusionEntityType::Ip => return Err(LinkRejectReason::SharedIpForbidden),
            }
        }

        let effective_scope = intersect_visibility_scopes(&att.source_scope, &att.target_scope)
            .ok_or(LinkRejectReason::IncompatibleVisibilityScope)?;

        let tenant = att.tenant_id.trim().to_string();

        // Pre-check capacity on BOTH sides considering currently active links
        // (`valid_until >= now`), while allowing expired historical links kept
        // for late-arrival correlation to be evicted when a brand-new active
        // peer needs a slot.
        for (owner, peer) in [(&att.source, &att.target), (&att.target, &att.source)] {
            if let Some(existing) = self.links.get(&(tenant.clone(), owner.clone())) {
                let active_distinct = existing
                    .iter()
                    .filter(|l| l.valid_until >= now && l.peer != *peer)
                    .count();
                if active_distinct >= MAX_SESSION_LINKS_PER_ENTITY {
                    return Err(LinkRejectReason::MaxLinksReached);
                }
            }
        }

        // Insert/refresh both direct 1-hop edges.
        self.upsert_direct_edge(
            &tenant,
            att.source.clone(),
            SessionLink {
                peer: att.target.clone(),
                session_id: att.session_id.clone(),
                class_uid: att.class_uid,
                attestation_kind: att.kind.as_str().to_string(),
                valid_from: att.valid_from,
                valid_until: att.valid_until,
                evidence_id: att.evidence_id.clone(),
                effective_scope: effective_scope.clone(),
            },
            now,
        );
        self.upsert_direct_edge(
            &tenant,
            att.target.clone(),
            SessionLink {
                peer: att.source.clone(),
                session_id: att.session_id.clone(),
                class_uid: att.class_uid,
                attestation_kind: att.kind.as_str().to_string(),
                valid_from: att.valid_from,
                valid_until: att.valid_until,
                evidence_id: att.evidence_id.clone(),
                effective_scope: effective_scope.clone(),
            },
            now,
        );

        Ok(effective_scope)
    }

    fn upsert_direct_edge(
        &mut self,
        tenant: &str,
        owner: EntityRef,
        link: SessionLink,
        now: DateTime<Utc>,
    ) {
        let retention_cutoff = now - Duration::seconds(LATE_ARRIVAL_LINK_RETENTION_SECS);
        let list = self.links.entry((tenant.to_string(), owner)).or_default();
        // Retain historical links within the 24h late-arrival horizon so +4h late
        // arrivals still correlate against `[valid_from, valid_until]`.
        list.retain(|l| l.valid_until >= retention_cutoff);
        if let Some(existing) = list.iter_mut().find(|l| l.peer == link.peer) {
            if link.valid_until >= existing.valid_until {
                *existing = link;
            }
        } else {
            if list.len() >= MAX_SESSION_LINKS_PER_ENTITY {
                // Only evict the oldest already-expired historical link to make room
                // for a fresh link; active links are protected by the pre-check above.
                if let Some((drop_idx, _)) = list
                    .iter()
                    .enumerate()
                    .filter(|(_, l)| l.valid_until < now)
                    .min_by_key(|(_, l)| l.valid_until)
                {
                    list.remove(drop_idx);
                }
            }
            if list.len() < MAX_SESSION_LINKS_PER_ENTITY {
                list.push(link);
            }
        }
    }

    /// Re-hydrate persisted direct session links loaded from PostgreSQL
    /// (`entity_fusion_state.session_links`) after a worker restart so 1-hop
    /// correlations survive restarts without losing attested edges.
    pub fn hydrate_links(&mut self, tenant_id: &str, owner: &EntityRef, links: &[SessionLink]) {
        if links.is_empty() {
            return;
        }
        let tenant = tenant_id.trim().to_string();
        for link in links {
            if link.peer == *owner {
                continue;
            }
            // Insert forward edge on `owner`.
            {
                let list = self
                    .links
                    .entry((tenant.clone(), owner.clone()))
                    .or_default();
                if let Some(existing) = list.iter_mut().find(|l| l.peer == link.peer) {
                    if link.valid_until >= existing.valid_until {
                        *existing = link.clone();
                    }
                } else if list.len() < MAX_SESSION_LINKS_PER_ENTITY {
                    list.push(link.clone());
                }
            }
            // Also restore symmetric 1-hop reverse edge on `link.peer` so peer-side
            // evaluation immediately sees `owner` after restart.
            {
                let rev = SessionLink {
                    peer: owner.clone(),
                    session_id: link.session_id.clone(),
                    class_uid: link.class_uid,
                    attestation_kind: link.attestation_kind.clone(),
                    valid_from: link.valid_from,
                    valid_until: link.valid_until,
                    evidence_id: link.evidence_id.clone(),
                    effective_scope: link.effective_scope.clone(),
                };
                let peer_list = self
                    .links
                    .entry((tenant.clone(), link.peer.clone()))
                    .or_default();
                if let Some(existing) = peer_list.iter_mut().find(|l| l.peer == *owner) {
                    if rev.valid_until >= existing.valid_until {
                        *existing = rev;
                    }
                } else if peer_list.len() < MAX_SESSION_LINKS_PER_ENTITY {
                    peer_list.push(rev);
                }
            }
        }
    }

    /// Remove all stored links owned by `entity` AND prune dangling reverse
    /// references to `entity` from its peers (called on capacity eviction so
    /// `EntityLinker::links` stays strictly bounded with `FusionEngine::records`).
    pub fn remove_entity_links(&mut self, tenant_id: &str, entity: &EntityRef) {
        let tenant = tenant_id.trim().to_string();
        if let Some(removed) = self.links.remove(&(tenant.clone(), entity.clone())) {
            for link in removed {
                let peer_key = (tenant.clone(), link.peer);
                let empty = if let Some(peer_links) = self.links.get_mut(&peer_key) {
                    peer_links.retain(|l| l.peer != *entity);
                    peer_links.is_empty()
                } else {
                    false
                };
                if empty {
                    self.links.remove(&peer_key);
                }
            }
        }
    }

    /// Total number of entity keys currently tracked in the linker map (for tests/metrics).
    pub fn tracked_entity_count(&self) -> usize {
        self.links.len()
    }

    /// Return ONLY direct 1-hop verified session links valid at `at`.
    /// NEVER follows 2-hop / transitive paths!
    pub fn direct_links_at(
        &self,
        tenant_id: &str,
        entity: &EntityRef,
        at: DateTime<Utc>,
    ) -> Vec<SessionLink> {
        self.links
            .get(&(tenant_id.trim().to_string(), entity.clone()))
            .map(|list| {
                list.iter()
                    .filter(|l| l.is_valid_at(at))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Return all currently stored direct links for `entity` (for state persistence).
    pub fn stored_links(&self, tenant_id: &str, entity: &EntityRef) -> Vec<SessionLink> {
        self.links
            .get(&(tenant_id.trim().to_string(), entity.clone()))
            .cloned()
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_att(
        source: EntityRef,
        target: EntityRef,
        valid_from: DateTime<Utc>,
        valid_until: DateTime<Utc>,
    ) -> SessionAttestation {
        SessionAttestation {
            tenant_id: "acme".to_string(),
            class_uid: 3002,
            kind: SessionAttestationKind::AuthSession3002,
            session_id: "0x3e7a1".to_string(),
            source,
            target,
            valid_from,
            valid_until,
            evidence_id: "evt-auth-1".to_string(),
            source_scope: VisibilityScope::public_with_sources(["windows_event"]),
            target_scope: VisibilityScope::public_with_sources(["entra_id"]),
            shared_ip_only: false,
            is_nat_or_jump_host: false,
        }
    }

    #[test]
    fn linker_enforces_non_transitivity_max_5_and_hygiene_blocks() {
        let mut linker = EntityLinker::new();
        let t0 = DateTime::<Utc>::from_timestamp(1_760_400_000, 0).unwrap();
        let t1 = t0 + Duration::hours(1);

        let dev = EntityRef::device("wks-09").unwrap();
        let alice = EntityRef::user("alice").unwrap();
        let pod = EntityRef::workload("prod-api-7").unwrap();

        // Valid device <-> user (3002) and user <-> workload (federation).
        let scope1 = linker
            .register_attestation(&mk_att(dev.clone(), alice.clone(), t0, t1), t0)
            .expect("valid device<->user link");
        assert!(scope1.source_types.contains("windows_event"));
        assert!(scope1.source_types.contains("entra_id"));

        let mut fed = mk_att(alice.clone(), pod.clone(), t0, t1);
        fed.kind = SessionAttestationKind::Federation;
        fed.class_uid = 6003;
        fed.session_id = "oidc-sess-99".to_string();
        linker
            .register_attestation(&fed, t0)
            .expect("valid user<->workload federation link");

        // Strictly non-transitive: alice sees dev + pod; dev sees ONLY alice; pod sees ONLY alice.
        let alice_links = linker.direct_links_at("acme", &alice, t0 + Duration::minutes(10));
        assert_eq!(alice_links.len(), 2);
        let dev_links = linker.direct_links_at("acme", &dev, t0 + Duration::minutes(10));
        assert_eq!(dev_links.len(), 1);
        assert_eq!(dev_links[0].peer, alice);
        let pod_links = linker.direct_links_at("acme", &pod, t0 + Duration::minutes(10));
        assert_eq!(pod_links.len(), 1);
        assert_eq!(pod_links[0].peer, alice);

        // Expired session returns zero links.
        assert!(linker
            .direct_links_at("acme", &alice, t1 + Duration::seconds(1))
            .is_empty());

        // Shared IP rejected.
        let ip_att = mk_att(
            EntityRef::ip("10.0.0.5").unwrap(),
            alice.clone(),
            t0,
            t1,
        );
        assert_eq!(
            linker.register_attestation(&ip_att, t0),
            Err(LinkRejectReason::SharedIpForbidden)
        );

        // Jump host / NAT gateway rejected.
        let jump_att = mk_att(
            EntityRef::device("bastion-prod-01.corp.local").unwrap(),
            alice.clone(),
            t0,
            t1,
        );
        assert_eq!(
            linker.register_attestation(&jump_att, t0),
            Err(LinkRejectReason::NatOrJumpHostForbidden)
        );

        // Shared/service account rejected.
        let svc_att = mk_att(
            dev.clone(),
            EntityRef::user("svc_backup").unwrap(),
            t0,
            t1,
        );
        assert_eq!(
            linker.register_attestation(&svc_att, t0),
            Err(LinkRejectReason::SharedOrServiceAccountForbidden)
        );

        // Incompatible visibility scopes refused; compatible group intersection clamps cleanly.
        let g1 = Uuid::new_v4();
        let g2 = Uuid::new_v4();
        let g3 = Uuid::new_v4();
        assert!(intersect_visibility_scopes(
            &VisibilityScope::group([g1]),
            &VisibilityScope::group([g2]),
        )
        .is_none());
        let inter = intersect_visibility_scopes(
            &VisibilityScope::group([g1, g2]),
            &VisibilityScope::group([g2, g3]),
        )
        .expect("overlapping groups clamp to intersection");
        assert_eq!(inter.visibility, "group");
        assert_eq!(inter.group_ids.len(), 1);
        assert!(inter.group_ids.contains(&g2));
        assert!(intersect_visibility_scopes(
            &VisibilityScope::private("rule-a"),
            &VisibilityScope::public(),
        )
        .is_none());

        // Max 5 direct links enforced per entity.
        for i in 1..=3 {
            let extra = EntityRef::device(format!("wks-extra-{i}")).unwrap();
            linker
                .register_attestation(&mk_att(extra, alice.clone(), t0, t1), t0)
                .expect("links 3..=5 admitted");
        }
        let sixth = EntityRef::device("wks-extra-6").unwrap();
        assert_eq!(
            linker.register_attestation(&mk_att(sixth, alice.clone(), t0, t1), t0),
            Err(LinkRejectReason::MaxLinksReached)
        );
    }
}

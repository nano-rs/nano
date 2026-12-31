// SPDX-License-Identifier: AGPL-3.0-or-later

//! Source-scope value type for per-source RBAC (NAN-1789 / NAN-1797).
//!
//! `ScopeSet` is a PURE value type — no database or service dependencies —
//! so it can be used from query manipulation and SQL generation without
//! pulling in auth infrastructure.
//!
//! Semantics:
//! - An EMPTY denied set means UNRESTRICTED: the caller sees everything.
//!   This is the SYSTEM-caller / back-compat default (`Default` == unrestricted).
//! - A non-empty denied set lists `source_type` values the caller must never
//!   see; the query injector excludes them at every base-table scan.
//! - The value carries TWO deny sets (NAN-2219): the ROW-FILTER set
//!   ([`ScopeSet::deny_set`]) that governs live log rows, and the
//!   DERIVED-ARTIFACT set ([`ScopeSet::artifact_deny_set`]) that governs
//!   persisted provenance-stamped artifacts. They are identical unless a
//!   composer explicitly marks a deny as row-filter-only via
//!   [`ScopeSet::with_row_filter_only`] — see [`compose_viewer_scope`].
//! - Source-scope RESOLUTION still produces SOURCE-scope only. The `audit`
//!   source gate is composed on top from the `audit:view` permission, and it is
//!   row-filter-only.

use std::collections::BTreeSet;

/// Reserved `source_type` marker meaning "this row's source provenance could
/// NOT be determined" (NAN-2155).
///
/// # Why a sentinel exists at all
///
/// `alerts.source_types` / `detection_matches.source_types` use an EMPTY array
/// to mean "not source-derived" — observability / risk-notable alerts and
/// retro-hunt indicator summaries legitimately have no `source_type` — and the
/// read side deliberately keeps those rows visible to everyone. That makes
/// `'{}'` ambiguous: it cannot distinguish "known to have no source" from "we
/// failed to work out the source", and the failure case then publishes the row
/// to principals denied the source it actually came from, permanently and
/// unrecoverably (the row is written once and never re-derived).
///
/// The producer therefore stamps this value instead of leaving the array empty
/// when it cannot resolve provenance, and every deny-set → SQL binding routes
/// through [`deny_bind_values`] so a restricted caller's deny array always
/// contains it. Net effect: an unresolved-provenance row is visible ONLY to an
/// unrestricted principal — the same posture as the full-restricted-set stamp
/// the producer uses on every other failure branch.
///
/// # Invariants
///
/// * Already normalized (lowercase, no whitespace) so it survives the
///   `trim().to_lowercase()` normalization every stamping/deny path applies.
/// * **Not expressible as an ingested `source_type`** (codex round 3). The `:`
///   is deliberate: every `source_type` allow-list in the codebase is
///   `[A-Za-z0-9_-]` (`log_telemetry::repository::is_safe_source_type`,
///   `sql_hygiene::is_safe_sql_identifier`), so a colon cannot survive them.
///   Without that, an event sender could set `X-Source-Type:
///   __nano_unresolved_source__` and have their OWN detections hidden from
///   every source-restricted analyst — detection suppression by ingest. The
///   charset is the cheap half of the defense; [`is_reserved_source_type`]
///   applied to per-event values is the authoritative half, since nothing
///   guarantees a validator sits on every ingest path.
/// * NOT a member of the `restricted_source_types` registry — adding it there
///   would make every non-bypass principal "restricted" and emit the scope
///   predicate on deployments that have no source scoping configured at all.
pub use nanosiem_query::scope::{deny_bind_values, SourceDenyScope, UNRESOLVED_SOURCE_SENTINEL};

/// Is `source_type` a RESERVED internal marker that no ingested event, log
/// source, or scope-registry row may ever claim?
///
/// Apply this to any `source_type` that originates OUTSIDE the engine — the
/// per-event `source_type` column read by the four
/// "derive source types from matched_events" helpers, and the write boundaries
/// of the restricted-source registry. Only the detection engine's own
/// `_nano_source_types` annotation (which no ingest path can produce — `_nano_*`
/// is an in-memory reserved prefix, never a projected column) may carry
/// [`UNRESOLVED_SOURCE_SENTINEL`].
///
/// Dropping a reserved value from a derived stamp is safe: the row falls back
/// to whatever its other sources say, or to `'{}'` (visible to everyone) —
/// exactly the pre-existing behaviour for an unattributed row. The attacker
/// gains nothing and loses the ability to hide their events.
pub fn is_reserved_source_type(source_type: &str) -> bool {
    source_type.trim().to_lowercase() == UNRESOLVED_SOURCE_SENTINEL
}

/// Prefix of the root keys the detection engine writes onto a matched row
/// (`_nano_source_types`, `_nano_tier`, `_nano_detected_at`, …).
pub const ENGINE_STAMP_PREFIX: &str = "_nano_";

/// Is `key` a root key that only the engine may write?
///
/// An event can carry any key its sender likes, so a `_nano_*` key that arrives
/// INSIDE an event says nothing about what the engine decided (NAN-6320 f056,
/// f213). Every path that turns an event into a detection match drops these keys
/// first, then writes the engine's own values.
///
/// The two size-cap markers are kept: nano writes them when it shortens an event
/// on its way to the engine, and they are only shown to people, never used to
/// decide anything.
pub fn is_engine_stamp_key(key: &str) -> bool {
    key.starts_with(ENGINE_STAMP_PREFIX)
        && !matches!(key, "_nano_truncated" | "_nano_original_bytes")
}

/// Drop every root key of `event` that only the engine may write. Call this on an
/// event BEFORE the engine adds its own stamps. See [`is_engine_stamp_key`].
pub fn strip_sender_engine_stamps(event: &mut serde_json::Value) {
    if let Some(obj) = event.as_object_mut() {
        if obj.keys().any(|k| is_engine_stamp_key(k)) {
            obj.retain(|k, _| !is_engine_stamp_key(k));
        }
    }
}

/// Does a stored source manifest carry [`UNRESOLVED_SOURCE_SENTINEL`]?
///
/// The counterpart to [`deny_bind_values`] for the surfaces that decide
/// visibility in RUST rather than by binding a deny array — the tuning-proposal
/// manifest (`tuning::scope`), the frozen report artifact
/// (`reports::report_artifact_download_allowed`), and the write-time origin
/// redactions (`SourceScopeResolver::any_restricted`).
///
/// Those surfaces use ALLOW-list semantics ("is this manifest disjoint from the
/// deny set / provably unrestricted?"), so an unfamiliar value in the manifest
/// reads as harmless rather than dangerous — the exact opposite of the
/// deny-array surfaces. They must therefore test for the sentinel explicitly.
///
/// Inputs are normalized defensively; a manifest that has been round-tripped
/// through storage is already trimmed and lowercased, but a directly
/// constructed one may not be.
pub fn is_unresolved_provenance(source_types: &[String]) -> bool {
    // Delegates so there is exactly ONE definition of "is this the sentinel".
    // Two copies of the comparison would drift the moment a second reserved
    // marker is added, and the two functions guard opposite-shaped decisions
    // (drop-on-input vs deny-on-read) — the failure would be silent in both.
    source_types.iter().any(|s| is_reserved_source_type(s))
}

/// Origins whose evidence must never reach FINDING STORAGE, independent of the
/// configurable restricted-source registry.
///
/// `audit` is deliberately not seeded into `restricted_source_types`: doing so
/// would source-scope every non-bypass principal on otherwise unscoped
/// deployments. It is nevertheless always restricted for findings, because a
/// finding re-embeds raw audit event content under a different outer
/// `source_type` and then feeds risk scores every analyst reads.
///
/// NAN-2207: this is a FINDINGS-ONLY policy. Webhook egress deliberately does
/// NOT consult it — see [`is_always_restricted_origin`] for why the two
/// write-time boundaries diverged.
pub const ALWAYS_RESTRICTED_ORIGINS: &[&str] = &["audit"];

/// Does a source manifest contain an always-restricted origin?
///
/// The write-time predicate for FINDING STORAGE
/// (`FindingLogger::origin_restricted`). Keep it separate from per-user source
/// visibility: an unrestricted UI principal may inspect audit data, but a
/// finding that re-embeds it is a different, longer-lived artifact.
///
/// # Not for webhook egress (NAN-2207)
///
/// NAN-2155 applied this to webhook payloads too. That silently broke every
/// existing SOAR integration built on an audit-sourced detection rule: the
/// payload kept `matched_event_count` but dropped `matched_events` + `entity`,
/// with no error and no delivery-log signal, on deployments that had never
/// configured source scoping at all. On such a deployment there is no RBAC
/// boundary for the redaction to protect — every analyst can already read audit
/// events in search — so the strip removed evidence from the receiver without
/// hiding it from anyone.
///
/// Webhook egress now redacts an audit origin only when an admin has explicitly
/// registered `audit` in `restricted_source_types`, which is the deployment's
/// own statement that audit is sensitive. Unresolved provenance
/// ([`is_unresolved_provenance`]) still redacts unconditionally on BOTH
/// boundaries: "we could not tell where this came from" is not a policy choice
/// an admin can make in advance.
pub fn is_always_restricted_origin(source_types: &[String]) -> bool {
    source_types.iter().any(|source_type| {
        let normalized = source_type.trim().to_lowercase();
        ALWAYS_RESTRICTED_ORIGINS.contains(&normalized.as_str())
    })
}

// `deny_bind_values` is re-exported above from `nanosiem_query::scope`.

/// Set of `source_type` values denied to a caller.
///
/// Empty denied set = unrestricted = SYSTEM caller.
///
/// # Two scopes, one value (NAN-2219)
///
/// A caller has TWO deny sets that are usually — but not always — the same:
///
/// * the ROW-FILTER set ([`Self::deny_set`]) — what the caller may not see in
///   LIVE data: log rows, `/api/source-types`, alerts, search;
/// * the DERIVED-ARTIFACT set ([`Self::artifact_deny_set`]) — what the caller
///   may not see in PERSISTED, provenance-stamped artifacts: prevalence
///   aggregates, tuning proposals/baselines, SIEM health reports.
///
/// [`Self::from_denied`] makes them identical, which is the fail-closed default
/// and keeps every pre-existing construction byte-identical. Only
/// [`Self::with_row_filter_only`] separates them, and only for denies that a
/// composer has explicitly classified as live-data-only. The one such deny
/// today is the `audit` gate: see [`compose_viewer_scope`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScopeSet {
    denied: BTreeSet<String>,
    /// Always a SUBSET of `denied`. Equal to it unless built by
    /// [`ScopeSet::with_row_filter_only`].
    artifact_denied: BTreeSet<String>,
    /// NAN-5612: the caller may not read the detections dataset
    /// (`dataset=signals`, directly or through a `[dataset=signals …]`
    /// subsearch) because it lacks `detections:view`. `false` for every
    /// constructor (SYSTEM callers read everything); request principals get it
    /// from [`ScopeSet::with_signals_denied`] in the shared composers
    /// (`AuthContext::effective_viewer_scope`, the search service's
    /// `effective_scope`). Enforced by the search service at the same point as
    /// the source gate (`query_processing::enforce_viewer_scope`).
    signals_denied: bool,
    /// Fable rc15 P2-1: the caller's explicit `tenant:<id>` role (see
    /// [`explicit_tenant_from_roles`]), so tenant-keyed read-time policy (the
    /// risk score weights) resolves the SAME tenant on every surface: the
    /// Risk page, `dataset=risk`, and the cloud risk provider. `None` for SYSTEM
    /// callers and dedicated (non-tenant) principals. Not an access boundary:
    /// it never widens or narrows which rows a caller may read.
    watch_tenant: Option<String>,
}

impl SourceDenyScope for ScopeSet {
    fn deny_set(&self) -> &BTreeSet<String> {
        self.deny_set()
    }
}

/// Fail-closed sentinel for a `tenant:` role claim that is present but
/// malformed or conflicting: it never matches a real tenant, and it never falls
/// back to the dedicated (no-tenant) scope.
pub const INVALID_TENANT_SENTINEL: &str = "__invalid_tenant__";

/// Internal tenant partition key for unscoped / single-tenant clear-boundary callers.
/// Contains `$`, which is outside [`is_valid_tenant_id`]'s `[A-Za-z0-9._-]` charset,
/// so no explicit `tenant:<id>` role claim (including `tenant:default`) can ever
/// collide with unscoped rows.
pub const UNSCOPED_RISK_CLEAR_TENANT: &str = "$unscoped";

/// Validate a single tenant identifier extracted after a `tenant:` / `tenant=` prefix.
///
/// Permits `[A-Za-z0-9._-]` up to 64 bytes, rejecting empty strings, `.`, `..`,
/// [`INVALID_TENANT_SENTINEL`] (case-insensitively), colons (`:`), whitespace,
/// path separators, and control characters.
pub fn is_valid_tenant_id(tenant: &str) -> bool {
    !tenant.is_empty()
        && tenant != "."
        && tenant != ".."
        && !tenant.eq_ignore_ascii_case(INVALID_TENANT_SENTINEL)
        && tenant.len() <= 64
        && tenant
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Returns `true` when `tenant_id` matches this process's configured MSSP customer enclave ID
/// (`NANO_ENCLAVE_ID`, which must be a valid UUID).
///
/// In a single-customer MSSP enclave deployment, local customer users have no `tenant:` role
/// claim (unscoped) — so customer detection rules are untagged and risk clears live under
/// [`UNSCOPED_RISK_CLEAR_TENANT`]. Meanwhile, MSSP enclave JWTs carry `tenant:<enclave_id>` so
/// search/ingest/dashboards always align with enclave edge ingest. Treating the local enclave's
/// own UUID identically to unscoped customer ownership for rule-tag mutation and risk clears
/// ensures MSSP `enclave_admin` sessions can manage local customer rules (and local editors can
/// edit rules created by MSSP admins) while still failing closed on any foreign tenant tag.
pub fn is_local_enclave_tenant(tenant_id: &str) -> bool {
    is_local_enclave_tenant_from_lookup(tenant_id, |k| std::env::var(k).ok())
}

/// Deterministic lookup-driven variant of [`is_local_enclave_tenant`] for unit tests.
pub fn is_local_enclave_tenant_from_lookup<F>(tenant_id: &str, lookup: F) -> bool
where
    F: Fn(&str) -> Option<String>,
{
    let Some(raw) = lookup("NANO_ENCLAVE_ID") else {
        return false;
    };
    let enclave = raw.trim();
    if enclave.is_empty() || uuid::Uuid::parse_str(enclave).is_err() {
        return false;
    }
    tenant_id.trim().eq_ignore_ascii_case(enclave)
}

/// Normalize an optional caller explicit tenant (`AuthContext::explicit_tenant_id()`)
/// into a tenant clear-boundary partition key.
///
/// - `None` (unscoped / single-tenant) → [`UNSCOPED_RISK_CLEAR_TENANT`] (`"$unscoped"`)
/// - `Some(local_enclave_id)` (matching valid UUID `NANO_ENCLAVE_ID`) → [`UNSCOPED_RISK_CLEAR_TENANT`]
///   so MSSP enclave operators and local customer users share one risk-clear partition.
/// - `Some(INVALID_TENANT_SENTINEL)` or malformed → [`INVALID_TENANT_SENTINEL`] (fail closed)
/// - `Some(valid)` → ASCII-lowercased `valid` (e.g. `tenant:default` → `"default"`,
///   distinct from `"$unscoped"`).
pub fn risk_clear_tenant_key(explicit_tenant: Option<&str>) -> String {
    risk_clear_tenant_key_with_lookup(explicit_tenant, |k| std::env::var(k).ok())
}

pub fn risk_clear_tenant_key_with_lookup<F>(explicit_tenant: Option<&str>, lookup: F) -> String
where
    F: Fn(&str) -> Option<String>,
{
    match explicit_tenant {
        None => UNSCOPED_RISK_CLEAR_TENANT.to_string(),
        Some(t) => {
            let trimmed = t.trim();
            if is_valid_tenant_id(trimmed) {
                if is_local_enclave_tenant_from_lookup(trimmed, lookup) {
                    UNSCOPED_RISK_CLEAR_TENANT.to_string()
                } else {
                    trimmed.to_ascii_lowercase()
                }
            } else {
                INVALID_TENANT_SENTINEL.to_string()
            }
        }
    }
}

/// Split a reserved tenant-routing detection-rule tag into its raw trimmed value.
///
/// Canonical grammar shared by EVERY producer (API/repo tag validation) and
/// consumer (`nanosiem-search::nano_ocsf::signals::rule_tenant_scope*`):
/// case-insensitive `"tenant"`, optional whitespace, then `:` or `=`, then trimmed value.
fn split_reserved_tenant_tag(tag: &str) -> Option<&str> {
    let trimmed = tag.trim();
    let after_keyword = trimmed
        .get(..6)
        .filter(|p| p.eq_ignore_ascii_case("tenant"))
        .map(|_| trimmed[6..].trim_start())?;
    let value = after_keyword
        .strip_prefix(':')
        .or_else(|| after_keyword.strip_prefix('='))?
        .trim();
    Some(value)
}

/// Returns `true` when `tag` matches the reserved tenant-routing tag syntax:
/// case-insensitive `"tenant"` followed by optional whitespace and `:` or `=`
/// (e.g. `"tenant:x"`, `"tenant :x"`, `"tenant\t=x"`, `"TENANT  :x"`, `"tenant:"`, `"tenant="`).
pub fn is_reserved_tenant_tag(tag: &str) -> bool {
    split_reserved_tenant_tag(tag).is_some()
}

/// Parse a single detection-rule tag for a reserved tenant-routing claim.
///
/// - `None` — ordinary tag (not reserved tenant syntax).
/// - `Some(Ok(tenant_id))` — reserved tag carrying a valid [`is_valid_tenant_id`].
/// - `Some(Err(INVALID_TENANT_SENTINEL))` — reserved tag carrying an empty,
///   sentinel, or malformed tenant identifier (fail closed).
pub fn parse_rule_tenant_tag(tag: &str) -> Option<Result<String, &'static str>> {
    let value = split_reserved_tenant_tag(tag)?;
    if is_valid_tenant_id(value) {
        Some(Ok(value.to_ascii_lowercase()))
    } else {
        Some(Err(INVALID_TENANT_SENTINEL))
    }
}

/// Extract the authoritative tenant scope from a detection rule's `tags`.
///
/// - `None` — zero reserved tenant tags present.
/// - `Some(tenant_id)` — 1+ reserved tenant tags present, all valid and agreeing on
///   the exact same tenant identifier.
/// - `Some(INVALID_TENANT_SENTINEL)` — ANY reserved tenant tag is empty/malformed
///   OR 2+ reserved tenant tags disagree on the tenant identifier (fail closed).
pub fn rule_tenant_scope_from_tags(tags: &[String]) -> Option<String> {
    let mut tenants = BTreeSet::new();
    let mut saw_reserved = false;
    for tag in tags {
        let Some(parsed) = parse_rule_tenant_tag(tag) else {
            continue;
        };
        saw_reserved = true;
        match parsed {
            Ok(tid) => {
                tenants.insert(tid);
            }
            Err(_) => {
                return Some(INVALID_TENANT_SENTINEL.to_string());
            }
        }
    }
    if !saw_reserved {
        None
    } else if tenants.len() == 1 {
        tenants.into_iter().next()
    } else {
        Some(INVALID_TENANT_SENTINEL.to_string())
    }
}

/// Authorization / validation refusal for detection-rule tenant-routing tags.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RuleTenantTagError {
    #[error("Invalid or conflicting tenant scope claim in authentication token")]
    InvalidCallerTenant,
    #[error("Malformed or conflicting 'tenant:' / 'tenant=' tag on detection rule")]
    MalformedRuleTenantTag,
    #[error("Tags starting with 'tenant:' or 'tenant=' are reserved for unscoped system administrators")]
    ForbiddenReservedTenantTag,
    #[error("Cannot assign or modify a detection rule for a different tenant")]
    CrossTenantTagForbidden,
    #[error("Cannot add, modify, or remove a detection rule's tenant scope tag")]
    TenantScopeMutationForbidden,
}

/// Validate and canonicalize detection-rule tags on CREATE / IMPORT.
///
/// - Malformed/conflicting `caller_tenant` (`INVALID_TENANT_SENTINEL`) always fails closed.
/// - Tenant-scoped callers (`caller_tenant == Some(tid)`):
///   - Reject any malformed reserved tenant tag or any reserved tenant tag naming a
///     different tenant.
///   - Server-stamp canonical `format!("tenant:{tid}")` (deduping any whitespace/`=`
///     self-tag variants) so rules created by a tenant-scoped author are ALWAYS pinned
///     to that tenant and never silently fall back to the deployment default.
/// - Unscoped callers without `settings:system`: reject any reserved tenant tag.
/// - Unscoped `settings:system` admins: allow valid non-conflicting reserved tenant tags;
///   reject malformed or conflicting ones.
pub fn reconcile_rule_tags_for_create(
    tags: Option<Vec<String>>,
    caller_tenant: Option<&str>,
    is_unscoped_system_admin: bool,
) -> Result<Option<Vec<String>>, RuleTenantTagError> {
    reconcile_rule_tags_for_create_with_lookup(
        tags,
        caller_tenant,
        is_unscoped_system_admin,
        |k| std::env::var(k).ok(),
    )
}

fn reconcile_rule_tags_for_create_with_lookup<F>(
    tags: Option<Vec<String>>,
    caller_tenant: Option<&str>,
    is_unscoped_system_admin: bool,
    lookup: F,
) -> Result<Option<Vec<String>>, RuleTenantTagError>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(caller_tid) = caller_tenant {
        if !is_valid_tenant_id(caller_tid) {
            return Err(RuleTenantTagError::InvalidCallerTenant);
        }
        let caller_tid = caller_tid.to_ascii_lowercase();
        let is_local_enclave = is_local_enclave_tenant_from_lookup(&caller_tid, lookup);
        let mut out = Vec::new();
        for tag in tags.unwrap_or_default() {
            match parse_rule_tenant_tag(&tag) {
                None => out.push(tag),
                Some(Err(_)) => return Err(RuleTenantTagError::MalformedRuleTenantTag),
                Some(Ok(tag_tid)) if tag_tid != caller_tid => {
                    return Err(RuleTenantTagError::CrossTenantTagForbidden);
                }
                Some(Ok(_)) => {
                    // Own matching tenant tag — canonicalized (or omitted for local enclave
                    // single-customer rules so local customer editors remain able to edit them).
                }
            }
        }
        if !is_local_enclave {
            out.push(format!("tenant:{caller_tid}"));
        }
        return Ok(Some(out));
    }

    let Some(req_tags) = tags else {
        return Ok(None);
    };
    let has_reserved = req_tags.iter().any(|t| is_reserved_tenant_tag(t));
    if !has_reserved {
        return Ok(Some(req_tags));
    }
    if !is_unscoped_system_admin {
        return Err(RuleTenantTagError::ForbiddenReservedTenantTag);
    }
    if rule_tenant_scope_from_tags(&req_tags).as_deref() == Some(INVALID_TENANT_SENTINEL) {
        return Err(RuleTenantTagError::MalformedRuleTenantTag);
    }
    Ok(Some(req_tags))
}

/// Authorize whether a caller may mutate an existing detection rule carrying
/// `existing_tags` (used across PUT, DELETE, lifecycle pause/resume/promote/demote,
/// circuit-breaker reset, bulk-update, version revert, retro-hunt update, trigger,
/// and repository sync update).
///
/// Fail-closed policy:
/// - Malformed/conflicting `caller_tenant` (`INVALID_TENANT_SENTINEL` or invalid) -> `Err(InvalidCallerTenant)`.
/// - Tenant-scoped caller (`caller_tenant == Some(caller_tid)`): allowed ONLY when
///   `rule_tenant_scope_from_tags(existing_tags) == Some(caller_tid)`. Rejects
///   foreign-pinned (`Some(other)`), unpinned/default-tenant (`None`), AND malformed
///   (`Some(INVALID_TENANT_SENTINEL)`) rules with `Err(CrossTenantTagForbidden)`.
/// - Unscoped caller (`caller_tenant == None`) without `settings:system`: allowed
///   ONLY when `rule_tenant_scope_from_tags(existing_tags).is_none()` (cannot mutate
///   tenant-pinned or malformed-sentinel rules).
/// - Unscoped `settings:system` admin: allowed.
pub fn check_caller_can_mutate_rule_scope(
    existing_tags: &[String],
    caller_tenant: Option<&str>,
    is_unscoped_system_admin: bool,
) -> Result<(), RuleTenantTagError> {
    check_caller_can_mutate_rule_scope_with_lookup(
        existing_tags,
        caller_tenant,
        is_unscoped_system_admin,
        |k| std::env::var(k).ok(),
    )
}

fn check_caller_can_mutate_rule_scope_with_lookup<F>(
    existing_tags: &[String],
    caller_tenant: Option<&str>,
    is_unscoped_system_admin: bool,
    lookup: F,
) -> Result<(), RuleTenantTagError>
where
    F: Fn(&str) -> Option<String>,
{
    let existing_scope = rule_tenant_scope_from_tags(existing_tags);

    if let Some(caller_tid) = caller_tenant {
        if !is_valid_tenant_id(caller_tid) {
            return Err(RuleTenantTagError::InvalidCallerTenant);
        }
        let caller_tid = caller_tid.to_ascii_lowercase();
        let is_local_enclave = is_local_enclave_tenant_from_lookup(&caller_tid, lookup);
        return match existing_scope.as_deref() {
            Some(existing_tid) if existing_tid == caller_tid => Ok(()),
            // Local MSSP enclave operator (`tenant:<NANO_ENCLAVE_ID>`) may manage ordinary
            // untagged customer rules on this single-customer enclave.
            None if is_local_enclave => Ok(()),
            _ => Err(RuleTenantTagError::CrossTenantTagForbidden),
        };
    }

    if is_unscoped_system_admin {
        return Ok(());
    }

    match existing_scope {
        None => Ok(()),
        Some(_) => Err(RuleTenantTagError::TenantScopeMutationForbidden),
    }
}

/// Validate and reconcile detection-rule tags on UPDATE so no non-platform caller
/// can ever mutate a rule outside its tenant scope or add, change, or strip a
/// rule's `rule_tenant_scope`.
///
/// - Enforces [`check_caller_can_mutate_rule_scope`] first:
///   - Malformed/conflicting `caller_tenant` always fails closed.
///   - Tenant-scoped callers (`caller_tenant == Some(tid)`) may ONLY update rules
///     already pinned to `tid` (both foreign-pinned AND unpinned default-tenant
///     rules are rejected with `CrossTenantTagForbidden`).
///   - Unscoped callers without `settings:system` may ONLY update unpinned rules
///     (tenant-pinned and malformed-sentinel rules are rejected with
///     `TenantScopeMutationForbidden`).
/// - For tenant-scoped callers updating their own `tid`-pinned rule:
///   - Foreign or malformed reserved tags are rejected, and canonical `tenant:{tid}`
///     is preserved automatically even if omitted from `requested_tags`.
/// - For unscoped non-`settings:system` callers updating an unpinned rule:
///   - Adding any reserved tenant tag is rejected (`ForbiddenReservedTenantTag` /
///     `MalformedRuleTenantTag`).
/// - For unscoped `settings:system` admins:
///   - May set valid non-conflicting tenant tags; malformed/conflicting tags are rejected.
pub fn reconcile_rule_tags_for_update(
    existing_tags: &[String],
    requested_tags: Option<Vec<String>>,
    caller_tenant: Option<&str>,
    is_unscoped_system_admin: bool,
) -> Result<Option<Vec<String>>, RuleTenantTagError> {
    reconcile_rule_tags_for_update_with_lookup(
        existing_tags,
        requested_tags,
        caller_tenant,
        is_unscoped_system_admin,
        |k| std::env::var(k).ok(),
    )
}

fn reconcile_rule_tags_for_update_with_lookup<F>(
    existing_tags: &[String],
    requested_tags: Option<Vec<String>>,
    caller_tenant: Option<&str>,
    is_unscoped_system_admin: bool,
    lookup: F,
) -> Result<Option<Vec<String>>, RuleTenantTagError>
where
    F: Fn(&str) -> Option<String>,
{
    check_caller_can_mutate_rule_scope_with_lookup(
        existing_tags,
        caller_tenant,
        is_unscoped_system_admin,
        &lookup,
    )?;

    let Some(req_tags) = requested_tags else {
        return Ok(None);
    };

    if let Some(caller_tid) = caller_tenant {
        let caller_tid = caller_tid.to_ascii_lowercase();
        let is_local_enclave = is_local_enclave_tenant_from_lookup(&caller_tid, &lookup);
        let existing_was_pinned = rule_tenant_scope_from_tags(existing_tags).is_some();
        let mut out = Vec::new();
        for tag in req_tags {
            match parse_rule_tenant_tag(&tag) {
                None => out.push(tag),
                Some(Err(_)) => return Err(RuleTenantTagError::MalformedRuleTenantTag),
                Some(Ok(tag_tid)) if tag_tid != caller_tid => {
                    return Err(RuleTenantTagError::CrossTenantTagForbidden);
                }
                Some(Ok(_)) => {
                    // Matching own tag — canonicalized below when pinned.
                }
            }
        }
        // Preserve untagged local customer rules as untagged when updated by the local enclave's
        // MSSP operator so local customer editors remain able to manage them; pin all other
        // tenant-scoped callers (or rules that were already pinned).
        if !is_local_enclave || existing_was_pinned {
            out.push(format!("tenant:{caller_tid}"));
        }
        return Ok(Some(out));
    }

    if is_unscoped_system_admin {
        if rule_tenant_scope_from_tags(&req_tags).as_deref() == Some(INVALID_TENANT_SENTINEL) {
            return Err(RuleTenantTagError::MalformedRuleTenantTag);
        }
        return Ok(Some(req_tags));
    }

    // Unscoped caller without `settings:system` on an unpinned rule: never allow
    // attaching any reserved tenant tag (valid or malformed).
    for tag in &req_tags {
        match parse_rule_tenant_tag(tag) {
            None => {}
            Some(Err(_)) => return Err(RuleTenantTagError::MalformedRuleTenantTag),
            Some(Ok(_)) => return Err(RuleTenantTagError::ForbiddenReservedTenantTag),
        }
    }
    Ok(Some(req_tags))
}

/// The caller's explicit tenant from its `tenant:<id>` role claims
/// (case-insensitive prefix, `[A-Za-z0-9._-]` up to 64 bytes, not `.`/`..`).
///
/// Fail-closed semantics:
/// - Returns `None` ONLY when zero `tenant:` roles are present.
/// - Inspects EVERY matching `tenant:` role in `roles`.
/// - Returns `Some(INVALID_TENANT_SENTINEL)` if ANY `tenant:` role is empty or
///   malformed (invalid charset, `.` or `..`, contains `:`, whitespace, or `> 64`
///   bytes) OR if 2+ distinct conflicting `tenant:` values are present.
/// - Returns `Some(tenant)` (ASCII-lowercased) only when 1+ `tenant:` roles are
///   present, all are valid, and all agree case-insensitively on the same tenant
///   identifier (so `"Tenant: Acme"` consistently resolves to `"acme"`).
///
/// This is the ONE canonical definition shared across `nanosiem-api`,
/// `nanosiem-search`, `nanosiem-enterprise`, reports, and SOAR.
pub fn explicit_tenant_from_roles<'a, I>(roles: I) -> Option<String>
where
    I: IntoIterator<Item = &'a String>,
{
    let mut tenants = BTreeSet::new();
    let mut saw_tenant_claim = false;
    for role in roles {
        let trimmed = role.trim();
        if !trimmed
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("tenant:"))
        {
            continue;
        }
        saw_tenant_claim = true;
        let tenant = trimmed[7..].trim();
        if !is_valid_tenant_id(tenant) {
            return Some(INVALID_TENANT_SENTINEL.to_string());
        }
        tenants.insert(tenant.to_ascii_lowercase());
    }
    if !saw_tenant_claim {
        None
    } else if tenants.len() == 1 {
        tenants.into_iter().next()
    } else {
        Some(INVALID_TENANT_SENTINEL.to_string())
    }
}

impl ScopeSet {
    /// An unrestricted scope (empty denied set) — sees everything.
    /// Use for SYSTEM callers (schedulers, internal jobs) only.
    pub fn unrestricted() -> Self {
        Self::default()
    }

    /// Build a scope from an explicit denied set of `source_type` values.
    ///
    /// The deny applies to BOTH live rows and derived artifacts — the
    /// fail-closed reading, and the only correct one for a source-scope
    /// resolution (a source denied by per-source RBAC is denied everywhere).
    pub fn from_denied(denied: BTreeSet<String>) -> Self {
        Self {
            artifact_denied: denied.clone(),
            denied,
            signals_denied: false,
            watch_tenant: None,
        }
    }

    /// Build a scope whose `row_filter_only` denies apply to LIVE DATA ONLY
    /// (NAN-2219).
    ///
    /// `artifact_denied` is the authoritative per-source RBAC deny set — it
    /// governs both live rows and derived artifacts. `row_filter_only` is
    /// unioned on top for live rows and dropped for artifacts. A value present
    /// in both stays denied everywhere, so a composer can pass the audit gate
    /// unconditionally without weakening a tenant that genuinely restricts
    /// `audit` through the registry.
    pub fn with_row_filter_only(
        artifact_denied: BTreeSet<String>,
        row_filter_only: BTreeSet<String>,
    ) -> Self {
        let mut denied = artifact_denied.clone();
        denied.extend(row_filter_only);
        Self {
            denied,
            artifact_denied,
            signals_denied: false,
            watch_tenant: None,
        }
    }

    /// NAN-5612: mark whether this caller is denied the detections dataset
    /// (`!has_permission("detections:view")` for a request principal).
    #[must_use]
    pub fn with_signals_denied(mut self, denied: bool) -> Self {
        self.signals_denied = denied;
        self
    }

    /// Fable rc15 P2-1: carry the caller's explicit tenant (from
    /// [`explicit_tenant_from_roles`]) for tenant-keyed read-time policy.
    #[must_use]
    pub fn with_watch_tenant(mut self, tenant: Option<String>) -> Self {
        self.watch_tenant = tenant;
        self
    }

    /// The caller's explicit tenant, if any (see [`Self::with_watch_tenant`]).
    pub fn watch_tenant(&self) -> Option<&str> {
        self.watch_tenant.as_deref()
    }

    /// NAN-5612: the caller may not read `dataset=signals`.
    pub fn signals_denied(&self) -> bool {
        self.signals_denied
    }

    /// The `source_type` values this caller must never see in LIVE data.
    pub fn deny_set(&self) -> &BTreeSet<String> {
        &self.denied
    }

    /// The `source_type` values this caller must never see in a PERSISTED,
    /// provenance-stamped DERIVED ARTIFACT (NAN-2219).
    ///
    /// A subset of [`Self::deny_set`]; equal to it for every scope that was not
    /// built by [`Self::with_row_filter_only`].
    pub fn artifact_deny_set(&self) -> &BTreeSet<String> {
        &self.artifact_denied
    }

    /// True when at least one source is denied in LIVE data. `false` means
    /// unrestricted.
    pub fn is_restricted(&self) -> bool {
        !self.denied.is_empty()
    }

    /// True when at least one source is denied in DERIVED ARTIFACTS.
    ///
    /// Weaker than [`Self::is_restricted`]: an ordinary analyst with no
    /// per-source grants restricting them is row-filter-restricted (the audit
    /// gate) but NOT artifact-restricted.
    pub fn is_artifact_restricted(&self) -> bool {
        !self.artifact_denied.is_empty()
    }
}

/// Compose a request principal's effective [`ScopeSet`] from its resolved
/// per-source RBAC scope plus the `audit:view` gate (NAN-1801 / NAN-2219).
///
/// This is the ONE definition of the composition. `nanosiem-api` and
/// `nanosiem-search` each carry their own `AuthContext`, and both delegate here
/// so the two request surfaces cannot drift.
///
/// # Why the audit gate is row-filter-only
///
/// Unioning `audit` into the deny set is correct for LIVE data: without
/// `audit:view` a caller must not read audit event rows, and
/// `/api/source-types` once returned audit event counts because a handler
/// forgot exactly this union (NAN-1801 / NAN-2055).
///
/// It is NOT correct for DERIVED ARTIFACTS. `audit:view` is an Admin-only
/// permission, so unioning it made `is_restricted()` true for every Editor,
/// ReadOnly, custom role and API key — including on tenants with an EMPTY
/// `restricted_source_types` registry, which have no per-source boundary at
/// all. NAN-2053 / NAN-2137's fail-closed artifact gates then required
/// `source_types_complete = TRUE`, a column shipped `DEFAULT FALSE` with
/// backfills declined, so those callers read unbackfilled tables and got
/// inverted or blank analytics: every hash/domain/IP looked first-seen and rare
/// (`PrevalenceData::empty`), and tuning analytics returned nothing.
///
/// The artifact half therefore carries per-source RBAC only. ACCEPTED
/// DISCLOSURE (signed off, NAN-2219): a caller without `audit:view` sees
/// aggregate-level audit-derived facts inside those artifacts — a prevalence
/// host-count that includes audit observations, a health score computed over
/// audit volume. It does NOT gain audit event rows, audit field values, or
/// per-source audit counts; those all stay on the row-filter half.
///
/// A tenant that genuinely wants `audit` restricted registers it in
/// `restricted_source_types`, which puts it in `source_scope` and therefore in
/// BOTH halves.
///
/// Search/storage RBAC translation (`scope_set_to_rbac_*`) also reads
/// [`ScopeSet::is_artifact_restricted`] (i.e. `!artifact_deny_set().is_empty()`)
/// to decide whether genuine per-source RBAC restrictions are active — so the
/// admin-only `audit:view` row-filter gate still excludes `"audit"` logs
/// without failing closed on unparsed (`source_type_id == 0` / `"unknown"`) or
/// legacy unattributed customer segments.
pub fn compose_viewer_scope(source_scope: &ScopeSet, has_audit_view: bool) -> ScopeSet {
    let mut row_filter_only = BTreeSet::new();
    if !has_audit_view {
        row_filter_only.insert("audit".to_string());
    }
    ScopeSet::with_row_filter_only(source_scope.deny_set().clone(), row_filter_only)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn explicit_tenant_from_roles_matches_the_api_lib_contract() {
        let roles = |r: &[&str]| r.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(explicit_tenant_from_roles(&roles(&[])), None);
        assert_eq!(explicit_tenant_from_roles(&roles(&["analyst"])), None);
        // Tenant ID casing is normalized to lowercase so `"Tenant: Acme "` matches `"acme"`.
        assert_eq!(
            explicit_tenant_from_roles(&roles(&["analyst", "Tenant: Acme "])).as_deref(),
            Some("acme")
        );
        // Duplicate identical (including mixed-case) tenant roles collapse to the single normalized tenant.
        assert_eq!(
            explicit_tenant_from_roles(&roles(&["tenant:acme", "TENANT: acme"])).as_deref(),
            Some("acme")
        );
        assert_eq!(
            explicit_tenant_from_roles(&roles(&["tenant:acme", "TENANT:Acme"])).as_deref(),
            Some("acme")
        );
        // Maximum 64-byte tenant id is accepted; 65 bytes fails closed.
        let max_len = format!("tenant:{}", "a".repeat(64));
        let over_len = format!("tenant:{}", "a".repeat(65));
        assert_eq!(
            explicit_tenant_from_roles(&roles(&[&max_len])).as_deref(),
            Some("a".repeat(64).as_str())
        );
        assert_eq!(
            explicit_tenant_from_roles(&roles(&[&over_len])).as_deref(),
            Some(INVALID_TENANT_SENTINEL),
            "overlong (>64 bytes) tenant claim must fail closed"
        );
        // Every malformed claim shape fails closed to INVALID_TENANT_SENTINEL.
        for bad in [
            "tenant:",
            "TENANT:   ",
            "tenant:.",
            "tenant:..",
            "tenant:a/b",
            "tenant:a\\b",
            "tenant:north:lab",
            "tenant:a b",
            "tenant:acme\tcorp",
        ] {
            assert_eq!(
                explicit_tenant_from_roles(&roles(&[bad])).as_deref(),
                Some(INVALID_TENANT_SENTINEL),
                "malformed claim {bad:?} must fail closed, never to None"
            );
        }
        // Conflicting distinct tenant claims MUST fail closed.
        assert_eq!(
            explicit_tenant_from_roles(&roles(&["tenant:acme", "tenant:globex"])).as_deref(),
            Some(INVALID_TENANT_SENTINEL),
            "conflicting tenant claims must fail closed"
        );
        assert_eq!(
            explicit_tenant_from_roles(&roles(&["tenant:acme", "TENANT:Globex"])).as_deref(),
            Some(INVALID_TENANT_SENTINEL),
            "conflicting distinct tenant claims must fail closed regardless of case"
        );
        // Valid + malformed claim in any order MUST fail closed (never short-circuit on the valid one).
        assert_eq!(
            explicit_tenant_from_roles(&roles(&["tenant:acme", "tenant:../bad"])).as_deref(),
            Some(INVALID_TENANT_SENTINEL),
            "valid followed by malformed claim must fail closed"
        );
        assert_eq!(
            explicit_tenant_from_roles(&roles(&["tenant:../bad", "tenant:acme"])).as_deref(),
            Some(INVALID_TENANT_SENTINEL),
            "malformed followed by valid claim must fail closed"
        );
        // P2-1: the sentinel itself must never pass `is_valid_tenant_id`.
        assert!(!is_valid_tenant_id(INVALID_TENANT_SENTINEL));
        assert!(!is_valid_tenant_id("__INVALID_TENANT__"));
        assert_eq!(
            explicit_tenant_from_roles(&roles(&[&format!("tenant:{INVALID_TENANT_SENTINEL}")]))
                .as_deref(),
            Some(INVALID_TENANT_SENTINEL)
        );
    }

    #[test]
    fn risk_clear_tenant_key_separates_unscoped_from_explicit_default_and_fails_closed() {
        assert_eq!(risk_clear_tenant_key(None), UNSCOPED_RISK_CLEAR_TENANT);
        assert_eq!(risk_clear_tenant_key(Some("default")), "default");
        assert_ne!(
            risk_clear_tenant_key(None),
            risk_clear_tenant_key(Some("default")),
            "explicit tenant:default must never collide with unscoped rows"
        );
        assert_eq!(risk_clear_tenant_key(Some("Acme-Prod")), "acme-prod");
        assert_eq!(
            risk_clear_tenant_key(Some(INVALID_TENANT_SENTINEL)),
            INVALID_TENANT_SENTINEL
        );
        assert_eq!(risk_clear_tenant_key(Some("")), INVALID_TENANT_SENTINEL);
        assert_eq!(risk_clear_tenant_key(Some("../bad")), INVALID_TENANT_SENTINEL);
        assert!(!is_valid_tenant_id(UNSCOPED_RISK_CLEAR_TENANT));
    }

    #[test]
    fn rule_tenant_tag_parser_handles_whitespace_before_delimiter_and_conflicts() {
        for (raw, expected) in [
            ("tenant:victim", Some(Ok("victim"))),
            ("tenant=victim", Some(Ok("victim"))),
            ("tenant :victim", Some(Ok("victim"))),
            ("tenant  =victim", Some(Ok("victim"))),
            ("TENANT\t:victim", Some(Ok("victim"))),
            ("  TeNaNt \t =  acme-1  ", Some(Ok("acme-1"))),
            ("tenant:", Some(Err(INVALID_TENANT_SENTINEL))),
            ("tenant=", Some(Err(INVALID_TENANT_SENTINEL))),
            ("tenant : ", Some(Err(INVALID_TENANT_SENTINEL))),
            ("tenant=..", Some(Err(INVALID_TENANT_SENTINEL))),
            ("tenant:a/b", Some(Err(INVALID_TENANT_SENTINEL))),
            ("tenant:a:b", Some(Err(INVALID_TENANT_SENTINEL))),
            ("tenant:__invalid_tenant__", Some(Err(INVALID_TENANT_SENTINEL))),
            ("tenants:list", None),
            ("tenant_id:foo", None),
            ("my_tenant:foo", None),
            ("tenant", None),
            ("mitre:T1059", None),
        ] {
            assert_eq!(
                is_reserved_tenant_tag(raw),
                expected.is_some(),
                "is_reserved_tenant_tag({raw:?})"
            );
            assert_eq!(
                parse_rule_tenant_tag(raw)
                    .as_ref()
                    .map(|r| r.as_deref().map_err(|e| *e)),
                expected,
                "parse_rule_tenant_tag({raw:?})"
            );
        }

        let tags = |xs: &[&str]| xs.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        assert_eq!(rule_tenant_scope_from_tags(&tags(&["mitre"])), None);
        assert_eq!(
            rule_tenant_scope_from_tags(&tags(&["tenant :acme", "TENANT=acme"])).as_deref(),
            Some("acme")
        );
        assert_eq!(
            rule_tenant_scope_from_tags(&tags(&["tenant:acme", "tenant :globex"])).as_deref(),
            Some(INVALID_TENANT_SENTINEL)
        );
        assert_eq!(
            rule_tenant_scope_from_tags(&tags(&["tenant:acme", "tenant=.."])).as_deref(),
            Some(INVALID_TENANT_SENTINEL)
        );
    }

    #[test]
    fn reconcile_rule_tags_pins_scoped_authors_and_prevents_stripping_or_spoofing() {
        let tags = |xs: &[&str]| xs.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();

        // Scoped author creating untagged rule -> server stamps tenant:acme.
        let created = reconcile_rule_tags_for_create(None, Some("acme"), false)
            .unwrap()
            .unwrap();
        assert_eq!(rule_tenant_scope_from_tags(&created).as_deref(), Some("acme"));
        assert_eq!(created, vec!["tenant:acme".to_string()]);

        // Scoped author supplying matching whitespace/= variant -> canonicalized to single tenant:acme.
        let created_self = reconcile_rule_tags_for_create(
            Some(tags(&["mitre", "TENANT = acme"])),
            Some("acme"),
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(created_self, vec!["mitre".to_string(), "tenant:acme".to_string()]);

        // Scoped author spoofing another tenant (including whitespace-before-delimiter) -> rejected.
        for spoof in ["tenant:victim", "tenant :victim", "tenant\t=victim"] {
            assert_eq!(
                reconcile_rule_tags_for_create(Some(tags(&[spoof])), Some("acme"), false),
                Err(RuleTenantTagError::CrossTenantTagForbidden)
            );
        }

        // Scoped author updating own acme-pinned rule with `tags: ["foo"]` preserves tenant:acme.
        let updated = reconcile_rule_tags_for_update(
            &tags(&["existing", "tenant:acme"]),
            Some(tags(&["foo"])),
            Some("acme"),
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(rule_tenant_scope_from_tags(&updated).as_deref(), Some("acme"));
        assert!(updated.contains(&"foo".to_string()));

        // Scoped author cannot update another tenant's pinned rule, an unpinned
        // default-tenant rule, OR a malformed-sentinel rule!
        for forbidden_existing in [
            tags(&["tenant:globex"]),
            tags(&["mitre"]),
            Vec::new(),
            tags(&["tenant:acme", "tenant:globex"]),
            tags(&["tenant:"]),
        ] {
            assert_eq!(
                check_caller_can_mutate_rule_scope(&forbidden_existing, Some("acme"), false),
                Err(RuleTenantTagError::CrossTenantTagForbidden),
                "acme caller must be forbidden from mutating {forbidden_existing:?}"
            );
            assert_eq!(
                reconcile_rule_tags_for_update(
                    &forbidden_existing,
                    None,
                    Some("acme"),
                    false,
                ),
                Err(RuleTenantTagError::CrossTenantTagForbidden),
                "acme caller must be forbidden from updating {forbidden_existing:?}"
            );
        }

        // Unscoped non-platform editor cannot mutate a tenant-pinned rule at all
        // (even with `requested_tags: None` or keeping the tag) and cannot strip it.
        assert_eq!(
            check_caller_can_mutate_rule_scope(&tags(&["tenant:acme"]), None, false),
            Err(RuleTenantTagError::TenantScopeMutationForbidden)
        );
        assert_eq!(
            reconcile_rule_tags_for_update(&tags(&["tenant:acme"]), None, None, false),
            Err(RuleTenantTagError::TenantScopeMutationForbidden)
        );
        assert_eq!(
            reconcile_rule_tags_for_update(
                &tags(&["tenant:acme"]),
                Some(tags(&["foo"])),
                None,
                false,
            ),
            Err(RuleTenantTagError::TenantScopeMutationForbidden)
        );
        // Unscoped non-platform editor CAN mutate an unpinned rule with benign tags.
        assert!(check_caller_can_mutate_rule_scope(&tags(&["mitre"]), None, false).is_ok());

        // Unscoped platform admin CAN mutate pinned, unpinned, or sentinel rules.
        assert!(check_caller_can_mutate_rule_scope(&tags(&["tenant:acme"]), None, true).is_ok());
        assert!(check_caller_can_mutate_rule_scope(&tags(&["mitre"]), None, true).is_ok());
        assert!(check_caller_can_mutate_rule_scope(&tags(&["tenant:"]), None, true).is_ok());

        // Malformed caller tenant always fails closed.
        assert_eq!(
            check_caller_can_mutate_rule_scope(
                &tags(&["tenant:acme"]),
                Some(INVALID_TENANT_SENTINEL),
                false,
            ),
            Err(RuleTenantTagError::InvalidCallerTenant)
        );

        // Unscoped non-platform editor cannot add reserved tag (with or without space).
        assert_eq!(
            reconcile_rule_tags_for_update(
                &tags(&["mitre"]),
                Some(tags(&["mitre", "tenant :victim"])),
                None,
                false,
            ),
            Err(RuleTenantTagError::ForbiddenReservedTenantTag)
        );

        // Unscoped platform admin may set valid tags, but not malformed/conflicting ones.
        assert!(
            reconcile_rule_tags_for_create(Some(tags(&["tenant:acme"])), None, true).is_ok()
        );
        assert_eq!(
            reconcile_rule_tags_for_create(Some(tags(&["tenant:"])), None, true),
            Err(RuleTenantTagError::MalformedRuleTenantTag)
        );
        assert_eq!(
            reconcile_rule_tags_for_create(
                Some(tags(&["tenant:acme", "tenant:globex"])),
                None,
                true,
            ),
            Err(RuleTenantTagError::MalformedRuleTenantTag)
        );
    }

    #[test]
    fn rc3_ws3_local_enclave_mssp_operator_shares_untagged_rules_and_unscoped_clear_key_with_local_editors() {
        let tags = |xs: &[&str]| xs.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        let enclave_id = "0195a1b2-c3d4-7e5f-8901-23456789abcd";
        let env_enclave = |k: &str| match k {
            "NANO_ENCLAVE_ID" => Some(enclave_id.to_string()),
            _ => None,
        };

        // 1. Risk clears map to `$unscoped` for BOTH local unscoped users and local enclave MSSP tokens,
        //    while non-enclave tenants stay isolated in their own partition.
        assert_eq!(
            risk_clear_tenant_key_with_lookup(Some(enclave_id), env_enclave),
            UNSCOPED_RISK_CLEAR_TENANT
        );
        assert_eq!(
            risk_clear_tenant_key_with_lookup(Some("other-tenant"), env_enclave),
            "other-tenant"
        );
        assert_eq!(
            risk_clear_tenant_key_with_lookup(Some(enclave_id), |_| None),
            enclave_id
        );

        // 2. MSSP enclave_admin (carrying `tenant:<enclave_id>`) CAN edit/pause/delete ordinary untagged
        //    local customer rules AND rules explicitly tagged with its own enclave UUID.
        assert!(
            check_caller_can_mutate_rule_scope_with_lookup(
                &tags(&["mitre:T1059"]),
                Some(enclave_id),
                false,
                env_enclave,
            )
            .is_ok(),
            "local enclave MSSP operator must be allowed to mutate untagged customer rules"
        );
        let updated_untagged = reconcile_rule_tags_for_update_with_lookup(
            &tags(&["mitre:T1059"]),
            Some(tags(&["mitre:T1059", "tuned"])),
            Some(enclave_id),
            false,
            env_enclave,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            rule_tenant_scope_from_tags(&updated_untagged),
            None,
            "updating an untagged customer rule from MSSP enclave_admin must keep it untagged for local editors"
        );

        // 3. Reverse direction: rules created by MSSP enclave_admin remain untagged so local customer
        //    editors (unscoped, without `settings:system`) can still edit them!
        let created_by_mssp = reconcile_rule_tags_for_create_with_lookup(
            Some(tags(&["soc-rule"])),
            Some(enclave_id),
            false,
            env_enclave,
        )
        .unwrap()
        .unwrap();
        assert_eq!(created_by_mssp, vec!["soc-rule".to_string()]);
        assert!(
            check_caller_can_mutate_rule_scope_with_lookup(&created_by_mssp, None, false, env_enclave)
                .is_ok(),
            "local customer editor without settings:system must be able to edit MSSP-created enclave rules"
        );

        // 4. Foreign tenant tags & malformed tags are STILL strictly forbidden!
        assert_eq!(
            check_caller_can_mutate_rule_scope_with_lookup(
                &tags(&["tenant:foreign"]),
                Some(enclave_id),
                false,
                env_enclave,
            ),
            Err(RuleTenantTagError::CrossTenantTagForbidden)
        );
        assert_eq!(
            reconcile_rule_tags_for_create_with_lookup(
                Some(tags(&["tenant:foreign"])),
                Some(enclave_id),
                false,
                env_enclave,
            ),
            Err(RuleTenantTagError::CrossTenantTagForbidden)
        );
        assert_eq!(
            check_caller_can_mutate_rule_scope_with_lookup(
                &tags(&["mitre:T1059"]),
                Some("foreign-tenant"),
                false,
                env_enclave,
            ),
            Err(RuleTenantTagError::CrossTenantTagForbidden)
        );
    }

    #[test]
    fn watch_tenant_rides_on_the_scope() {
        let scope = ScopeSet::unrestricted().with_watch_tenant(Some("acme".into()));
        assert_eq!(scope.watch_tenant(), Some("acme"));
        assert!(!scope.is_restricted(), "a tenant is not a source restriction");
        assert_eq!(ScopeSet::unrestricted().watch_tenant(), None);
    }

    #[test]
    fn default_is_unrestricted() {
        let scope = ScopeSet::default();
        assert!(!scope.is_restricted());
        assert!(scope.deny_set().is_empty());
        assert_eq!(scope, ScopeSet::unrestricted());
    }

    #[test]
    fn unrestricted_equals_from_empty_denied() {
        assert_eq!(
            ScopeSet::unrestricted(),
            ScopeSet::from_denied(BTreeSet::new())
        );
    }

    #[test]
    fn from_denied_is_restricted_and_exposes_deny_set() {
        let scope = ScopeSet::from_denied(set(&["insider_threat", "audit"]));
        assert!(scope.is_restricted());
        assert_eq!(scope.deny_set(), &set(&["audit", "insider_threat"]));
        // `from_denied` is the fail-closed constructor: the deny applies to
        // derived artifacts as well as to live rows.
        assert!(scope.is_artifact_restricted());
        assert_eq!(scope.artifact_deny_set(), scope.deny_set());
    }

    // ---- NAN-2219: the row-filter / derived-artifact split -----------------

    #[test]
    fn with_row_filter_only_splits_the_two_halves() {
        let scope = ScopeSet::with_row_filter_only(set(&["insider_threat"]), set(&["audit"]));
        assert_eq!(scope.deny_set(), &set(&["audit", "insider_threat"]));
        assert_eq!(scope.artifact_deny_set(), &set(&["insider_threat"]));
        assert!(scope.is_restricted() && scope.is_artifact_restricted());
    }

    #[test]
    fn a_row_filter_only_deny_does_not_make_a_scope_artifact_restricted() {
        let scope = ScopeSet::with_row_filter_only(BTreeSet::new(), set(&["audit"]));
        assert!(scope.is_restricted(), "audit rows are still denied");
        assert!(
            !scope.is_artifact_restricted(),
            "an audit-gate-only deny is not a per-source boundary (NAN-2219)"
        );
        assert!(scope.artifact_deny_set().is_empty());
    }

    #[test]
    fn a_value_in_both_halves_stays_denied_in_both() {
        // The composer passes the audit gate unconditionally; a tenant that has
        // registered `audit` in `restricted_source_types` must keep it denied
        // for artifacts too.
        let scope = ScopeSet::with_row_filter_only(set(&["audit"]), set(&["audit"]));
        assert_eq!(scope.deny_set(), &set(&["audit"]));
        assert_eq!(scope.artifact_deny_set(), &set(&["audit"]));
    }

    #[test]
    fn compose_viewer_scope_matches_the_documented_composition() {
        let unscoped = ScopeSet::unrestricted();
        let scoped = ScopeSet::from_denied(set(&["insider_threat"]));
        let audit_scoped = ScopeSet::from_denied(set(&["audit", "insider_threat"]));

        // No audit:view, no per-source grants restricting them: row-restricted,
        // artifact-unrestricted. This is the NAN-2219 case.
        let s = compose_viewer_scope(&unscoped, false);
        assert_eq!(s.deny_set(), &set(&["audit"]));
        assert!(s.artifact_deny_set().is_empty());

        // audit:view + no per-source grants: fully unrestricted, byte-identical
        // SQL on every path.
        let s = compose_viewer_scope(&unscoped, true);
        assert_eq!(s, ScopeSet::unrestricted());

        // Genuinely source-scoped: real denies survive in BOTH halves.
        let s = compose_viewer_scope(&scoped, false);
        assert_eq!(s.deny_set(), &set(&["audit", "insider_threat"]));
        assert_eq!(s.artifact_deny_set(), &set(&["insider_threat"]));

        // Registry-restricted audit: denied in both halves regardless of the
        // permission.
        for has_audit_view in [false, true] {
            let s = compose_viewer_scope(&audit_scoped, has_audit_view);
            assert_eq!(s.deny_set(), &set(&["audit", "insider_threat"]));
            assert_eq!(s.artifact_deny_set(), &set(&["audit", "insider_threat"]));
        }
    }

    #[test]
    fn composed_row_filter_half_is_byte_identical_to_the_legacy_union() {
        // Every live-data caller reads `deny_set()`; NAN-2219 must not move it.
        for (rbac, has_audit_view) in [
            (set(&[]), false),
            (set(&[]), true),
            (set(&["insider_threat"]), false),
            (set(&["insider_threat"]), true),
            (set(&["audit"]), false),
            (set(&["audit", "zeek"]), true),
        ] {
            let legacy = {
                let mut deny = rbac.clone();
                if !has_audit_view {
                    deny.insert("audit".to_string());
                }
                deny
            };
            let composed = compose_viewer_scope(&ScopeSet::from_denied(rbac), has_audit_view);
            assert_eq!(composed.deny_set(), &legacy);
            assert_eq!(composed.is_restricted(), !legacy.is_empty());
        }
    }

    #[test]
    fn equality_is_order_independent() {
        let a = ScopeSet::from_denied(set(&["b", "a"]));
        let b = ScopeSet::from_denied(set(&["a", "b"]));
        assert_eq!(a, b);
    }

    // ---- NAN-2155: unresolved-provenance sentinel -------------------------

    #[test]
    fn deny_bind_values_unrestricted_stays_empty() {
        // An unrestricted caller must emit NO predicate at all, so the sentinel
        // must not sneak in and turn an empty bind into a filter.
        assert!(deny_bind_values(&BTreeSet::new()).is_empty());
        assert!(deny_bind_values(&set(&["", "   "])).is_empty());
    }

    #[test]
    fn deny_bind_values_restricted_appends_sentinel_and_normalizes() {
        let got = deny_bind_values(&set(&["  Insider_Threat ", "AUDIT"]));
        assert_eq!(
            got,
            vec![
                UNRESOLVED_SOURCE_SENTINEL.to_string(),
                "audit".to_string(),
                "insider_threat".to_string(),
            ],
            "restricted callers deny their own sources PLUS unresolved provenance"
        );
    }

    #[test]
    fn deny_bind_values_is_idempotent_when_sentinel_already_present() {
        // Defensive: a caller that somehow already carries the sentinel must
        // not end up binding it twice.
        let got = deny_bind_values(&set(&["audit", UNRESOLVED_SOURCE_SENTINEL]));
        assert_eq!(
            got.iter()
                .filter(|v| v.as_str() == UNRESOLVED_SOURCE_SENTINEL)
                .count(),
            1
        );
    }

    #[test]
    fn sentinel_is_already_normalized() {
        // The stamping side normalizes with trim+lowercase; if the constant did
        // not survive that round-trip the stamp and the deny value would never
        // overlap and the whole mechanism would silently fail open.
        assert_eq!(
            UNRESOLVED_SOURCE_SENTINEL.trim().to_lowercase(),
            UNRESOLVED_SOURCE_SENTINEL
        );
    }

    #[test]
    fn always_restricted_origin_is_normalized_and_exact() {
        assert!(is_always_restricted_origin(&[" Audit ".to_string()]));
        assert!(!is_always_restricted_origin(&["auditbeat".to_string()]));
        assert!(!is_always_restricted_origin(&[]));
    }

    #[test]
    fn unresolved_provenance_is_independent_of_the_always_restricted_set() {
        // NAN-2207 split the two write-time policies: findings consult BOTH
        // predicates, webhook egress consults only this one. They must therefore
        // stay independently true — an `audit` origin is not "unresolved", and a
        // sentinel origin does not need `audit` to redact.
        assert!(is_unresolved_provenance(&[
            "syslog".to_string(),
            UNRESOLVED_SOURCE_SENTINEL.to_string(),
        ]));
        assert!(!is_unresolved_provenance(&["audit".to_string()]));
        assert!(!is_always_restricted_origin(&[
            UNRESOLVED_SOURCE_SENTINEL.to_string()
        ]));
    }
}

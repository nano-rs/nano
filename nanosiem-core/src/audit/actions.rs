// SPDX-License-Identifier: AGPL-3.0-or-later

//! Audit Action Constants
//!
//! Standardized action names for all audit events (underscore convention).

// =============================================================================
// Authentication Actions
// =============================================================================

/// User successfully logged in
pub const LOGIN_SUCCESS: &str = "login_success";
/// User login attempt failed
pub const LOGIN_FAILED: &str = "login_failed";
/// User logged out
pub const LOGOUT: &str = "logout";
/// Token was refreshed
pub const TOKEN_REFRESH: &str = "token_refresh";
/// Password reset was requested
pub const PASSWORD_RESET_REQUEST: &str = "password_reset_request";
/// Password reset was completed
pub const PASSWORD_RESET_COMPLETE: &str = "password_reset_complete";
/// Password was changed
pub const PASSWORD_CHANGED: &str = "password_changed";
/// OIDC login completed
pub const OIDC_LOGIN: &str = "oidc_login";

// =============================================================================
// Authorization Actions
// =============================================================================

/// Authenticated caller was denied access to a protected endpoint
/// (insufficient permissions, scope, session-only enforcement, or resource ACL).
pub const AUTH_DENIED: &str = "auth_denied";

// =============================================================================
// Detection Rule Actions
// =============================================================================

/// Detection rule was created
pub const RULE_CREATED: &str = "rule_created";
/// Detection rule was updated
pub const RULE_UPDATED: &str = "rule_updated";
/// Detection rule was deleted
pub const RULE_DELETED: &str = "rule_deleted";
/// Detection rule was paused
pub const RULE_PAUSED: &str = "rule_paused";
/// Detection rule was resumed from paused state
pub const RULE_RESUMED: &str = "rule_resumed";
/// Detection rule was promoted (experimental -> production)
pub const RULE_PROMOTED: &str = "rule_promoted";
/// Detection rule was demoted (production -> experimental)
pub const RULE_DEMOTED: &str = "rule_demoted";
/// Detection rule was duplicated
pub const RULE_DUPLICATED: &str = "rule_duplicated";
/// Detection rules were bulk updated (mode change)
pub const RULES_BULK_UPDATED: &str = "rules_bulk_updated";

// =============================================================================
// User Management Actions
// =============================================================================

/// User was created
pub const USER_CREATED: &str = "user_created";
/// User was invited with a single-use cryptographic onboarding link (NAN-6301)
pub const USER_INVITED: &str = "user_invited";
/// Pending user's single-use invite link was rotated / regenerated (NAN-6301)
pub const USER_INVITE_REGENERATED: &str = "user_invite_regenerated";
/// User accepted a single-use invite link and activated their account (NAN-6301)
pub const USER_INVITE_ACCEPTED: &str = "user_invite_accepted";
/// User was updated
pub const USER_UPDATED: &str = "user_updated";
/// User was deleted
pub const USER_DELETED: &str = "user_deleted";
/// User was locked
pub const USER_LOCKED: &str = "user_locked";
/// User was unlocked
pub const USER_UNLOCKED: &str = "user_unlocked";
/// Failed sign-ins for one email across source addresses reached the alert
/// threshold; further attempts for it are delayed (NAN-5149)
pub const LOGIN_ACCOUNT_THROTTLED: &str = "login_account_throttled";
/// User was disabled
pub const USER_DISABLED: &str = "user_disabled";
/// User was enabled
pub const USER_ENABLED: &str = "user_enabled";
/// User's groups were updated
pub const USER_GROUPS_UPDATED: &str = "user_groups_updated";

// =============================================================================
// Tuning Actions
// =============================================================================

/// Tuning proposal was approved
pub const PROPOSAL_APPROVED: &str = "proposal_approved";
/// Tuning proposal was rejected
pub const PROPOSAL_REJECTED: &str = "proposal_rejected";
/// Tuning settings were updated
pub const SETTINGS_UPDATED: &str = "settings_updated";
/// Rule was reverted to a previous version
pub const VERSION_REVERTED: &str = "version_reverted";
/// Time-bounded rule exception lease was created from a tuning proposal approval (NAN-6447)
pub const RULE_EXCEPTION_CREATED: &str = "rule_exception.created";
/// Time-bounded rule exception lease entered the scheduled re-review window (NAN-6447)
pub const RULE_EXCEPTION_REVIEW_DUE: &str = "rule_exception.review_due";
/// Time-bounded rule exception lease was renewed with a new TTL (NAN-6447)
pub const RULE_EXCEPTION_RENEWED: &str = "rule_exception.renewed";
/// Time-bounded rule exception lease was converted to permanent (NAN-6447)
pub const RULE_EXCEPTION_MADE_PERMANENT: &str = "rule_exception.made_permanent";
/// Time-bounded rule exception lease was removed from its detection rule (NAN-6447)
pub const RULE_EXCEPTION_REMOVED: &str = "rule_exception.removed";

// =============================================================================
// Case Actions
// =============================================================================

/// Case was created
pub const CASE_CREATED: &str = "case_created";
/// Case was updated
pub const CASE_UPDATED: &str = "case_updated";
/// Case was deleted
pub const CASE_DELETED: &str = "case_deleted";
/// Case sharing was updated
pub const CASE_SHARED: &str = "case_shared";

// =============================================================================
// API Key Actions
// =============================================================================

/// API key was created
pub const APIKEY_CREATED: &str = "apikey_created";
/// API key was deleted
pub const APIKEY_DELETED: &str = "apikey_deleted";
/// API key was enabled
pub const APIKEY_ENABLED: &str = "apikey_enabled";
/// API key was disabled
pub const APIKEY_DISABLED: &str = "apikey_disabled";
/// API key was updated
pub const APIKEY_UPDATED: &str = "apikey_updated";
/// API key was reset (new key generated)
pub const APIKEY_RESET: &str = "apikey_reset";

// =============================================================================
// Role Actions
// =============================================================================

/// Role was created
pub const ROLE_CREATED: &str = "role_created";
/// Role was updated
pub const ROLE_UPDATED: &str = "role_updated";
/// Role was deleted
pub const ROLE_DELETED: &str = "role_deleted";

// =============================================================================
// Group Actions
// =============================================================================

/// Group was created
pub const GROUP_CREATED: &str = "group_created";
/// Group was updated
pub const GROUP_UPDATED: &str = "group_updated";
/// Group was deleted
pub const GROUP_DELETED: &str = "group_deleted";
/// Group's roles were updated
pub const GROUP_ROLES_UPDATED: &str = "group_roles_updated";
/// Member was added to group
pub const GROUP_MEMBER_ADDED: &str = "group_member_added";
/// Member was removed from group
pub const GROUP_MEMBER_REMOVED: &str = "group_member_removed";

// =============================================================================
// Source Scope Actions (per-source RBAC visibility control — NAN-1799)
// =============================================================================

/// A `source_type` value was registered as restricted (invisible-by-default)
pub const SOURCE_SCOPE_RESTRICTED: &str = "source_scope_restricted";
/// A `source_type` value was un-restricted (removed from the registry)
pub const SOURCE_SCOPE_UNRESTRICTED: &str = "source_scope_unrestricted";
/// A group was granted visibility of a restricted `source_type`
pub const SOURCE_SCOPE_GRANTED: &str = "source_scope_granted";
/// A group's grant on a restricted `source_type` was revoked
pub const SOURCE_SCOPE_REVOKED: &str = "source_scope_revoked";
/// NAN-3222: a source-restricted caller's search explicitly named a source it
/// cannot see (rows withheld, outcome `filtered`), or its raw SQL was refused
/// because it is source-scoped (outcome `refused`). Rate limited per
/// (actor, label, entry point); the user response is unchanged.
pub const SEARCH_SOURCE_SCOPE_DENIED: &str = "search.source_scope_denied";
/// NAN-5437: an AI-written search (pivt, meloD tool loops, the nano MCP,
/// Desktop agents) used an nPL command AI searches may not run (external
/// fetch, AI call, write) and was refused before it ran.
pub const SEARCH_AI_COMMAND_REFUSED: &str = "search.ai_command_refused";
/// NAN-5443: an `inputlookup url=...` fetch was attempted or refused. Details
/// carry the host (never the path or query), the query class and the outcome.
pub const SEARCH_INPUTLOOKUP_FETCH: &str = "search.inputlookup_fetch";
/// NAN-5443: an administrator changed the lookup URL allowlist.
pub const INPUTLOOKUP_ALLOWED_DOMAINS_UPDATED: &str = "inputlookup_allowed_domains_updated";

// =============================================================================
// Credential Actions
// =============================================================================

/// Cloud credential was created
pub const CREDENTIAL_CREATED: &str = "credential_created";
/// Cloud credential metadata was updated (name/description/region/environment/expires_at)
pub const CREDENTIAL_UPDATED: &str = "credential_updated";
/// Cloud credential was deleted
pub const CREDENTIAL_DELETED: &str = "credential_deleted";
/// Cloud credential's secret material was rotated — produced a new active version
pub const CREDENTIAL_ROTATED: &str = "credential_rotated";
/// Cloud credential was rolled back to a previous version's secret material
pub const CREDENTIAL_ROLLED_BACK: &str = "credential_rolled_back";

// =============================================================================
// Search Actions
// =============================================================================

/// Saved search sharing was updated
pub const SAVED_SEARCH_SHARED: &str = "saved_search_shared";

/// A saved search was created (NAN-5571: incl. from a pivt action)
pub const SAVED_SEARCH_CREATED: &str = "saved_search_created";

/// A single search-history entry was deleted (anti-forensics relevant)
pub const SEARCH_HISTORY_DELETED: &str = "search_history_deleted";
/// All of a user's search history was cleared (anti-forensics relevant)
pub const SEARCH_HISTORY_CLEARED: &str = "search_history_cleared";
/// Search-history tracking was turned on
pub const SEARCH_HISTORY_ENABLED: &str = "search_history_enabled";
/// Search-history tracking was turned off (evasion lever — single-filter hunt)
pub const SEARCH_HISTORY_DISABLED: &str = "search_history_disabled";

// =============================================================================
// System Actions
// =============================================================================

// =============================================================================
// Webhook Actions
// =============================================================================

/// Webhook was created
pub const WEBHOOK_CREATED: &str = "webhook_created";
/// Webhook was updated
pub const WEBHOOK_UPDATED: &str = "webhook_updated";
/// Webhook was deleted
pub const WEBHOOK_DELETED: &str = "webhook_deleted";

// =============================================================================
// System Actions
// =============================================================================

/// System was initialized (first-run setup)
pub const SYSTEM_INITIALIZED: &str = "system_initialized";
/// Settings were updated
pub const SYSTEM_SETTINGS_UPDATED: &str = "system_settings_updated";

// =============================================================================
// Marketplace Actions
// =============================================================================

/// Marketplace enrichment was installed
pub const MARKETPLACE_INSTALLED: &str = "marketplace_installed";
/// Marketplace enrichment was uninstalled
pub const MARKETPLACE_UNINSTALLED: &str = "marketplace_uninstalled";
/// Marketplace enrichment was updated
pub const MARKETPLACE_UPDATED: &str = "marketplace_updated";
/// Marketplace enrichment was configured (enabled/disabled/credentials)
pub const MARKETPLACE_CONFIGURED: &str = "marketplace_configured";
/// Marketplace enrichment preview was attempted in the code sandbox (wasm)
pub const MARKETPLACE_PREVIEW_EXECUTED: &str = "marketplace_preview_executed";
/// Marketplace enrichment data sync triggered
pub const MARKETPLACE_SYNC_TRIGGERED: &str = "marketplace_sync_triggered";
/// Marketplace repository was synced
pub const MARKETPLACE_REPO_SYNCED: &str = "marketplace_repo_synced";

// =============================================================================
// Dashboard Actions
// =============================================================================

/// Dashboard was created
pub const DASHBOARD_CREATED: &str = "dashboard_created";
/// Dashboard was updated
pub const DASHBOARD_UPDATED: &str = "dashboard_updated";
/// Dashboard was deleted
pub const DASHBOARD_DELETED: &str = "dashboard_deleted";
/// Dashboard sharing was changed
pub const DASHBOARD_SHARED: &str = "dashboard_shared";
/// Dashboard was exported
pub const DASHBOARD_EXPORTED: &str = "dashboard_exported";
/// Dashboard was imported
pub const DASHBOARD_IMPORTED: &str = "dashboard_imported";

// =============================================================================
// Notebook Actions
// =============================================================================

/// Notebook was created
pub const NOTEBOOK_CREATED: &str = "notebook_created";
/// Notebook was updated
pub const NOTEBOOK_UPDATED: &str = "notebook_updated";
/// Notebook was deleted
pub const NOTEBOOK_DELETED: &str = "notebook_deleted";
/// Notebook sharing was changed
pub const NOTEBOOK_SHARED: &str = "notebook_shared";
/// Entry was added to a notebook
pub const NOTEBOOK_ENTRY_ADDED: &str = "notebook_entry_added";
/// Entry was deleted from a notebook
pub const NOTEBOOK_ENTRY_DELETED: &str = "notebook_entry_deleted";
/// Notebook was escalated to a case
pub const NOTEBOOK_ESCALATED: &str = "notebook_escalated";
/// Notebooks were merged
pub const NOTEBOOK_MERGED: &str = "notebook_merged";

// =============================================================================
// Alert Actions
// =============================================================================

/// Alert was acknowledged
pub const ALERT_ACKNOWLEDGED: &str = "alert_acknowledged";
/// Alert was closed
pub const ALERT_CLOSED: &str = "alert_closed";
/// Alert was assigned to a user
pub const ALERT_ASSIGNED: &str = "alert_assigned";
/// Alerts were bulk acknowledged
pub const ALERT_BULK_ACKNOWLEDGED: &str = "alert_bulk_acknowledged";
/// Alerts were bulk closed
pub const ALERT_BULK_CLOSED: &str = "alert_bulk_closed";
/// Alerts were bulk assigned
pub const ALERT_BULK_ASSIGNED: &str = "alert_bulk_assigned";

// =============================================================================
// Query Library Actions
// =============================================================================

/// Saved query was created
pub const QUERY_CREATED: &str = "query_created";
/// Saved query was deleted
pub const QUERY_DELETED: &str = "query_deleted";

// =============================================================================
// Scheduled Report Actions (NAN-1793)
// =============================================================================

/// Scheduled report definition was created
pub const REPORT_CREATED: &str = "report_created";
/// Scheduled report definition was updated
pub const REPORT_UPDATED: &str = "report_updated";
/// Scheduled report definition was deleted
pub const REPORT_DELETED: &str = "report_deleted";
/// Scheduled report was manually triggered
pub const REPORT_RUN_TRIGGERED: &str = "report_run_triggered";

// =============================================================================
// Artifact Store Actions (NAN-1977)
// =============================================================================

/// Artifact was added to the shared analysis store
pub const ARTIFACT_CREATED: &str = "artifact_created";
/// Artifact was updated (analysis write-back)
pub const ARTIFACT_UPDATED: &str = "artifact_updated";
/// Artifact was removed from the store
pub const ARTIFACT_DELETED: &str = "artifact_deleted";

// =============================================================================
// Log Source Actions
// =============================================================================

/// Log source was created
pub const LOG_SOURCE_CREATED: &str = "log_source_created";
/// Log source was updated
pub const LOG_SOURCE_UPDATED: &str = "log_source_updated";
/// Log source was deleted
pub const LOG_SOURCE_DELETED: &str = "log_source_deleted";
/// Log source was toggled (enabled/disabled)
pub const LOG_SOURCE_TOGGLED: &str = "log_source_toggled";
/// Log source was deployed
pub const LOG_SOURCE_DEPLOYED: &str = "log_source_deployed";
/// Log source was undeployed
pub const LOG_SOURCE_UNDEPLOYED: &str = "log_source_undeployed";
/// Log source was published
pub const LOG_SOURCE_PUBLISHED: &str = "log_source_published";
/// NAN-5079 (D2): an OCSF parser went live on its first publish without a
/// passing sample, on the operator's explicit acknowledgement.
pub const LOG_SOURCE_OCSF_UNATTESTED_PUBLISH: &str = "log_source_ocsf_unattested_publish";
/// NAN-5079: the Add data flow put a parser live on its first deploy without
/// a passing OCSF sample; system-initiated, no operator acknowledgement.
pub const LOG_SOURCE_OCSF_UNATTESTED_SYSTEM_INSTALL: &str =
    "log_source_ocsf_unattested_system_install";
/// Log source was reverted to a previous version
pub const LOG_SOURCE_REVERTED: &str = "log_source_reverted";
/// All log sources were deployed
pub const LOG_SOURCE_DEPLOY_ALL: &str = "log_source_deploy_all";
/// NAN-6112: an unfinished Add Feed session (saved wizard progress) was
/// discarded, by its owner or by an admin on someone else's behalf.
pub const ADD_FEED_SESSION_DISCARDED: &str = "add_feed_session_discarded";
/// Nano Pipe (NAN-4919): recent stored events read as preview samples
pub const PIPE_RECENT_EVENTS_READ: &str = "pipe_recent_events_read";
/// Nano Pipe (NAN-4919): a draft pipeline was previewed in the sandbox
pub const PIPE_PREVIEWED: &str = "pipe_previewed";
/// Nano Pipe (NAN-4919): a live tap session on a source's Vector input started
pub const PIPE_TAP_STARTED: &str = "pipe_tap_started";
/// Nano Pipe (NAN-4919): a live tap session's captured events were read
pub const PIPE_TAP_READ: &str = "pipe_tap_read";
/// Nano Pipe (NAN-4919): a live tap session was stopped
pub const PIPE_TAP_STOPPED: &str = "pipe_tap_stopped";

// =============================================================================
// Integration Collector Actions (NAN-2189)
// =============================================================================

/// A collector instance (one connection to a vendor tenant) was created
pub const INTEGRATION_INSTANCE_CREATED: &str = "integration_instance_created";
/// A collector instance's config, credentials or stream selection changed
pub const INTEGRATION_INSTANCE_UPDATED: &str = "integration_instance_updated";
/// A collector instance was deleted, discarding its cursors
pub const INTEGRATION_INSTANCE_DELETED: &str = "integration_instance_deleted";
/// A collector run was triggered by hand rather than by the scheduler
pub const INTEGRATION_RUN_TRIGGERED: &str = "integration_run_triggered";
/// A user-authored scheduled API collector definition was published
pub const CUSTOM_INTEGRATION_CREATED: &str = "custom_integration_created";
/// A user-authored scheduled API collector definition changed
pub const CUSTOM_INTEGRATION_UPDATED: &str = "custom_integration_updated";
/// A user-authored scheduled API collector definition was deleted
pub const CUSTOM_INTEGRATION_DELETED: &str = "custom_integration_deleted";
/// User-authored collector code was exercised against transient test values
pub const CUSTOM_INTEGRATION_PREVIEWED: &str = "custom_integration_previewed";
/// PIVT generated a collector code candidate from a user-authored definition
pub const CUSTOM_INTEGRATION_CODE_GENERATED: &str = "custom_integration_code_generated";

// =============================================================================
// Playbook Library Actions (NAN-5786)
// =============================================================================
//
// Analyst changes to response playbooks through `/api/playbooks*` and
// `/api/playbook-approvals*` (source `playbook`, resource `playbook`). Every
// event carries `details.kind` and, for a lifecycle change, the status and
// mode (`adaptive` / `library`) before and after. Bodies (the markdown doc,
// notes, review messages) are never copied: only the names of changed fields.
// A 403 is audited centrally as `auth_denied`. Hunt definitions (playbooks of
// kind `hunt`) are audited by the `hunt_*` actions below.

/// A response playbook was created (by hand, or composed from a case).
pub const PLAYBOOK_CREATED: &str = "playbook_created";
/// A response playbook's content or metadata changed. `details.changed`
/// names the fields; `details.status_before/after` show a live playbook an
/// edit returned to draft.
pub const PLAYBOOK_UPDATED: &str = "playbook_updated";
/// A response playbook went live WITHOUT a review: created as `live`, or a
/// PATCH that moved it into `live`. Emitted in place of `playbook_created` /
/// `playbook_updated` (`details.via` says which) so a direct publish is as
/// durable as a reviewed one (`playbook_approved`).
pub const PLAYBOOK_PUBLISHED: &str = "playbook_published";
/// A response playbook was archived (soft delete).
pub const PLAYBOOK_ARCHIVED: &str = "playbook_archived";
/// A response playbook was permanently deleted, with its versions, runs,
/// approvals and permissions.
pub const PLAYBOOK_DELETED: &str = "playbook_deleted";
/// A response playbook was forked into a new detached draft.
pub const PLAYBOOK_FORKED: &str = "playbook_forked";
/// A response playbook was submitted for review.
pub const PLAYBOOK_SUBMITTED_FOR_REVIEW: &str = "playbook_submitted_for_review";
/// A review was approved and its playbook went live.
pub const PLAYBOOK_APPROVED: &str = "playbook_approved";
/// A review was rejected and its playbook went back to draft.
pub const PLAYBOOK_REJECTED: &str = "playbook_rejected";
/// An adaptive (agent-composed) playbook was promoted into the library.
pub const PLAYBOOK_PROMOTED: &str = "playbook_promoted";
/// A per-role ACL entry on a playbook was set (created or changed).
pub const PLAYBOOK_PERMISSION_SET: &str = "playbook_permission_set";
/// A per-role ACL entry on a playbook was removed.
pub const PLAYBOOK_PERMISSION_REMOVED: &str = "playbook_permission_removed";

// =============================================================================
// Hunt Actions (NAN-2238)
// =============================================================================
//
// Deliberately NOT added to `SECURITY_CRITICAL_ACTIONS`. That set is the
// durable-insert list and it is attacker-floodable by construction: an
// unattended sweep reports on its own schedule, so a synchronous audit write
// per lead decision would let a misbehaving runner amplify a flood into a
// self-inflicted DoS on the audit path. These ride the bounded async path like
// every other routine mutation.
//
// The exceptions (NAN-5626) are the analyst-initiated DEFINITION and
// SCHEDULE changes that decide what an unattended agent may do:
// `hunt_execution_policy_changed`, `hunt_archived` and the three
// `hunt_schedule_*` actions. None is emitted by a runner, sweep or the
// scheduler; see the durable set below for the floodability argument.

/// NAN-5626: a hunt was created (API or a built-in template). Inert: a hunt
/// is created disabled. `details` carries its execution policy.
pub const HUNT_CREATED: &str = "hunt_created";
/// NAN-5626: a hunt's content changed (name, prose, tags, hypothesis, ...)
/// and nothing about how it runs. `details.changed_content` names the fields.
pub const HUNT_UPDATED: &str = "hunt_updated";
/// NAN-5626: a PATCH changed what the hunt's agent may do or spend: runner
/// kind, budgets, reviewer, escalation, pivots, sweep query, lookback or
/// schedule. `details.changed_policy` has each field's before and after.
/// Durable.
pub const HUNT_EXECUTION_POLICY_CHANGED: &str = "hunt_execution_policy_changed";
/// NAN-5626: a hunt was archived (disabled, its queued and in-flight sweeps
/// abandoned). Durable: archiving is how a detection gap is opened quietly.
pub const HUNT_ARCHIVED: &str = "hunt_archived";
/// NAN-5626: a person queued a manual sweep of a hunt.
pub const HUNT_SWEEP_TRIGGERED: &str = "hunt_sweep_triggered";

/// A hunt's schedule was enabled — an agent now runs unattended against the estate.
pub const HUNT_SCHEDULE_ENABLED: &str = "hunt_schedule_enabled";
/// A hunt's schedule was disabled.
pub const HUNT_SCHEDULE_DISABLED: &str = "hunt_schedule_disabled";
/// An analyst set or cleared a hunt's cadence (NAN-2252). Distinct from
/// enable/disable: the two are independent halves of "does this run by itself",
/// and an incident review asks about both.
pub const HUNT_SCHEDULE_SET: &str = "hunt_schedule_set";
/// A lead was promoted into a case.
pub const HUNT_LEAD_PROMOTED: &str = "hunt_lead_promoted";
/// A lead was dismissed, writing a tenant-wide suppression.
pub const HUNT_LEAD_DISMISSED: &str = "hunt_lead_dismissed";
/// A suppression was revoked; its shape reaches the bench again.
pub const HUNT_SUPPRESSION_REVOKED: &str = "hunt_suppression_revoked";
/// A SWEEP decided an analyst does not need to look at something (NAN-2240).
/// Audited because that is a security-relevant decision made by a machine, and
/// the audit log is the only record that survives the suppression expiring.
pub const HUNT_SUPPRESSION_RECORDED: &str = "hunt_suppression_recorded";
/// A rule idea was marked sent to detection-as-code.
pub const HUNT_RULE_IDEA_SENT: &str = "hunt_rule_idea_sent";
/// A rule idea was rejected.
pub const HUNT_RULE_IDEA_REJECTED: &str = "hunt_rule_idea_rejected";
/// NAN-5581: a hunt's agent detection passed the gate and went Live.
pub const AGENT_DETECTION_CREATED: &str = "agent_detection_created";
/// NAN-5581: an agent detection was paused, resumed or retired (by a person
/// or its hunt), or auto-paused / retired by the server.
pub const AGENT_DETECTION_STATE_CHANGED: &str = "agent_detection_state_changed";
/// NAN-5581: agent detections were turned on or off for a hunt.
pub const AGENT_DETECTIONS_TOGGLED: &str = "agent_detections_toggled";
/// NAN-5581: the install's agent detection settings changed.
pub const AGENT_DETECTION_SETTINGS_UPDATED: &str = "agent_detection_settings_updated";
/// Near-Real-Time (NRT) Entity Fusion & Autonomous Wake settings updated (NAN-6533)
pub const NRT_FUSION_SETTINGS_UPDATED: &str = "nrt_fusion_settings_updated";
/// Recon ran: it read the whole estate's telemetry, sent aggregates to a model,
/// and created draft hunts. Audited even though every draft it writes is inert,
/// because "who pointed the profiler at production and when" is the question
/// asked after an unexpected ClickHouse load spike.
pub const HUNT_RECON_RAN: &str = "hunt_recon_ran";
/// An agent-authored deployment profile was stored. Distinct from
/// `hunt_recon_ran` because the judgement in it came from somewhere else: the
/// question after a profile that reads wrong is which pipeline wrote it, and
/// the census/surface half is deterministic on both.
pub const HUNT_PROFILE_SAVED: &str = "hunt_profile_saved";
/// Draft hunts were created from proposals. Audited for the same reason recon
/// is — the drafts are inert, but "who added 25 hunts to the library" is asked
/// after somebody finds 25 hunts in the library.
pub const HUNT_DRAFTS_CREATED: &str = "hunt_drafts_created";
/// NAN-5776: `POST /api/hunts/drafts` with `replace_dismissed` replaced recon
/// drafts an analyst had deleted (archived). Durable: it overrides an
/// analyst's decision that a technique is not worth hunting, so who overrode
/// which dismissal must survive log rotation. `details.replaced` pairs each
/// technique's archived draft with the new one.
pub const HUNT_DISMISSAL_REPLACED: &str = "hunt_dismissal_replaced";
/// An analyst revoked something the hunter had learned (NAN-2239).
///
/// Audited because the revocation is PERMANENT and `hunt_knowledge.revoked_by`
/// is `ON DELETE SET NULL` — a departing employee's attribution vanishes from
/// the row, so the audit log is the only durable record of who decided a fact
/// the agent believed was wrong, and why.
pub const HUNT_KNOWLEDGE_REVOKED: &str = "hunt_knowledge_revoked";
/// An analyst confirmed or rejected an inferred source-to-capability binding.
pub const HUNT_SOURCE_CAPABILITY_BOUND: &str = "hunt_source_capability_bound";
/// An analyst removed their override, revealing recon's latest inference again.
pub const HUNT_SOURCE_CAPABILITY_RESET: &str = "hunt_source_capability_reset";
/// NAN-5786: a machine was registered as a hunt runner, eligible to claim
/// unattended sweeps. An administrative act (`hunts:manage`), never one a
/// runner performs for itself; heartbeats and claims are not audited.
pub const HUNT_RUNNER_REGISTERED: &str = "hunt_runner_registered";
/// An administrator explicitly bound, rotated, or cleared the API key
/// exclusively bound to a hunt runner (`hunts:manage`), bumping its fence
/// whenever the binding changed so in-flight leases under the old key cannot
/// continue.
pub const HUNT_RUNNER_API_KEY_REBOUND: &str = "hunt_runner_api_key_rebound";
/// A hunt runner's credential / auth probe degraded (e.g. transitioned to
/// `expiring_soon` or `expired`). Emitted on state transition only.
pub const HUNT_RUNNER_AUTH_DEGRADED: &str = "hunt_runner_auth_degraded";
/// A hunt runner reported an incompatible coding CLI version
/// (`auth_status = 'cli_incompatible'`). Emitted on state transition only.
pub const HUNT_RUNNER_CLI_INCOMPATIBLE: &str = "hunt_runner_cli_incompatible";
/// An analyst authorised one machine to run unattended sweeps on Antigravity
/// (NAN-2264).
///
/// The single most consequential thing on this list, and the reason the waiver
/// is a server-side row rather than a click. Antigravity cannot be given a
/// per-run tool config, so a sweep on it can reach pivt's write-capable key —
/// `log_sources:deploy` among it, which is live VRL in the ingestion pipeline
/// and an undeploy that blinds it. The grant is standing and covers every
/// scheduled run until it is withdrawn, so the question after a sweep does
/// something surprising is "who accepted this, on which machine, and when",
/// and this event is the only place that survives `agy_waiver_granted_by`
/// being `ON DELETE SET NULL`.
pub const HUNT_RUNNER_AGY_WAIVER_GRANTED: &str = "hunt_runner_agy_waiver_granted";
/// That authorisation was withdrawn (NAN-2264). Audited as its own event
/// because "when did this stop being true" is half of the question above, and a
/// grant with no matching revocation is what makes a stale waiver visible.
pub const HUNT_RUNNER_AGY_WAIVER_REVOKED: &str = "hunt_runner_agy_waiver_revoked";
/// A source-scoped hunt report was rendered and saved locally by an analyst.
/// The audit detail stores content hashes and presentation metadata, never PDF bytes.
pub const HUNT_REPORT_EXPORTED: &str = "hunt_report_exported";
/// Device-local report branding changed. Only the sanitized logo hash and
/// dimensions are recorded; the image itself never leaves the workstation.
pub const HUNT_REPORT_BRANDING_UPDATED: &str = "hunt_report_branding_updated";
/// The leader-only hunt retention job (NAN-5542) lapsed idle suppressions or
/// hard-deleted aged hunt history. One event per pass that changed anything,
/// with per-table counts and the windows in force — the only record of what a
/// deleted row was once there for.
pub const HUNT_RETENTION_RAN: &str = "hunt_retention_ran";

// =============================================================================
// Source Config Actions
// =============================================================================

/// Source config was created
pub const SOURCE_CONFIG_CREATED: &str = "source_config_created";
/// Source config was updated
pub const SOURCE_CONFIG_UPDATED: &str = "source_config_updated";
/// Source config was deleted
pub const SOURCE_CONFIG_DELETED: &str = "source_config_deleted";
/// Source config was toggled (enabled/disabled)
pub const SOURCE_CONFIG_TOGGLED: &str = "source_config_toggled";
/// Source config was deployed
pub const SOURCE_CONFIG_DEPLOYED: &str = "source_config_deployed";
/// Source config was undeployed
pub const SOURCE_CONFIG_UNDEPLOYED: &str = "source_config_undeployed";
/// All source configs were deployed
pub const SOURCE_CONFIG_DEPLOY_ALL: &str = "source_config_deploy_all";
/// NAN-4914: a connector pull feed was created
pub const CONNECTOR_FEED_CREATED: &str = "connector_feed_created";
/// NAN-4914: a connector pull feed was paused
pub const CONNECTOR_FEED_PAUSED: &str = "connector_feed_paused";
/// NAN-4914: a connector pull feed was resumed
pub const CONNECTOR_FEED_RESUMED: &str = "connector_feed_resumed";
/// NAN-4914: a connector pull feed was removed
pub const CONNECTOR_FEED_DELETED: &str = "connector_feed_deleted";
/// NAN-4914: a connector pull feed stream was re-anchored point-forward
pub const CONNECTOR_FEED_CHECKPOINT_RESET: &str = "connector_feed_checkpoint_reset";
/// NAN-4931: an operator adopted a newer bundled connector spec for a pull feed
pub const CONNECTOR_FEED_SPEC_ADOPTED: &str = "connector_feed_spec_adopted";
/// NAN-6186: an operator ran a non-destructive live pre-save connection test on a connector pull feed
pub const CONNECTOR_FEED_TESTED: &str = "connector_feed_tested";
/// Routing rule was created
pub const ROUTING_RULE_CREATED: &str = "routing_rule_created";
/// Routing rule was updated
pub const ROUTING_RULE_UPDATED: &str = "routing_rule_updated";
/// Routing rule was deleted
pub const ROUTING_RULE_DELETED: &str = "routing_rule_deleted";
/// Routing rules were reordered
pub const ROUTING_RULE_REORDERED: &str = "routing_rule_reordered";

// =============================================================================
// Enrichment Actions
// =============================================================================

/// Enrichment source was configured
pub const ENRICHMENT_CONFIGURED: &str = "enrichment_configured";
/// Enrichment source data was synced
pub const ENRICHMENT_SYNCED: &str = "enrichment_synced";
/// Enrichment source was enabled
pub const ENRICHMENT_ENABLED: &str = "enrichment_enabled";
/// Enrichment source was disabled
pub const ENRICHMENT_DISABLED: &str = "enrichment_disabled";
/// Enrichment auto-sync was configured
pub const AUTO_SYNC_CONFIGURED: &str = "auto_sync_configured";

// =============================================================================
// Content channel actions (NAN-4955)
// =============================================================================

/// A nano content channel check ran (check now, or the scheduled check).
pub const CONTENT_CHANNELS_CHECKED: &str = "content_channels_checked";
/// A content bundle file was imported (air-gap).
pub const CONTENT_CHANNEL_IMPORTED: &str = "content_channel_imported";
/// A content channel was opted out of or back into online updates.
pub const CONTENT_CHANNEL_UPDATED: &str = "content_channel_updated";

// =============================================================================
// Custom Enrichment Actions
// =============================================================================

/// Custom enrichment was created
pub const CUSTOM_ENRICHMENT_CREATED: &str = "custom_enrichment_created";
/// Custom enrichment was updated
pub const CUSTOM_ENRICHMENT_UPDATED: &str = "custom_enrichment_updated";
/// Custom enrichment was deleted
pub const CUSTOM_ENRICHMENT_DELETED: &str = "custom_enrichment_deleted";
/// Custom enrichment was deployed
pub const CUSTOM_ENRICHMENT_DEPLOYED: &str = "custom_enrichment_deployed";
/// Custom enrichment was disabled
pub const CUSTOM_ENRICHMENT_DISABLED: &str = "custom_enrichment_disabled";
/// Custom enrichment run was triggered
pub const CUSTOM_ENRICHMENT_RUN_TRIGGERED: &str = "custom_enrichment_run_triggered";

// =============================================================================
// IOC List Actions (enterprise code-free IOC lists)
// =============================================================================

/// IOC list was created
pub const IOC_LIST_CREATED: &str = "ioc_list_created";
/// IOC list indicators or metadata changed (append / replace / remove / expiry)
pub const IOC_LIST_UPDATED: &str = "ioc_list_updated";
/// IOC list was deleted (its live indicators withdrawn from ClickHouse)
pub const IOC_LIST_DELETED: &str = "ioc_list_deleted";
/// IOC list publication finished (success or failure; see `success`)
pub const IOC_LIST_PUBLISHED: &str = "ioc_list_published";

// =============================================================================
// Agent Enrichment Actions
// =============================================================================

/// Agent enrichment provider was created
pub const AGENT_ENRICHMENT_CREATED: &str = "agent_enrichment_created";
/// Agent enrichment provider was updated
pub const AGENT_ENRICHMENT_UPDATED: &str = "agent_enrichment_updated";
/// Agent enrichment provider was deleted
pub const AGENT_ENRICHMENT_DELETED: &str = "agent_enrichment_deleted";
/// Agent enrichment provider credentials were updated
pub const AGENT_ENRICHMENT_CREDENTIALS_UPDATED: &str = "agent_enrichment_credentials_updated";

// =============================================================================
// Threat-intel lookup actions (NAN-3763 / NAN-4931)
// =============================================================================

/// A threat-intel lookup provider was installed
pub const THREAT_INTEL_PROVIDER_INSTALLED: &str = "threat_intel_provider_installed";
/// A threat-intel lookup provider's settings or credential changed
pub const THREAT_INTEL_PROVIDER_UPDATED: &str = "threat_intel_provider_updated";
/// A threat-intel lookup provider was uninstalled
pub const THREAT_INTEL_PROVIDER_UNINSTALLED: &str = "threat_intel_provider_uninstalled";
/// One provider result of a threat-intel lookup (fresh, cached or refused)
pub const THREAT_INTEL_LOOKUP_FETCHED: &str = "threat_intel_lookup_fetched";

// =============================================================================
// Session Actions
// =============================================================================

/// Session was terminated
pub const SESSION_TERMINATED: &str = "session_terminated";
/// All sessions for a user were terminated
pub const USER_SESSIONS_TERMINATED: &str = "user_sessions_terminated";

// =============================================================================
// OIDC Actions
// =============================================================================

/// OIDC provider was created
pub const OIDC_PROVIDER_CREATED: &str = "oidc_provider_created";
/// OIDC provider was updated
pub const OIDC_PROVIDER_UPDATED: &str = "oidc_provider_updated";
/// OIDC provider was deleted
pub const OIDC_PROVIDER_DELETED: &str = "oidc_provider_deleted";
/// OIDC provider was enabled
pub const OIDC_PROVIDER_ENABLED: &str = "oidc_provider_enabled";
/// OIDC provider was disabled
pub const OIDC_PROVIDER_DISABLED: &str = "oidc_provider_disabled";
/// OIDC group mappings were updated
pub const OIDC_GROUP_MAPPINGS_UPDATED: &str = "oidc_group_mappings_updated";
/// A new user was just-in-time provisioned on first OIDC login
pub const OIDC_USER_PROVISIONED: &str = "oidc_user_provisioned";
/// NAN-3904: an SSO sign-in was refused (no mapped IdP group for a first-time
/// or JIT user, invitation-only provider, or group membership unknown)
pub const SSO_SIGN_IN_DENIED: &str = "sso_sign_in_denied";
/// NAN-3904: an SSO sign-in reconciled the user's group grants against the
/// groups the IdP asserted (SSO-derived grants added/removed; manual kept)
pub const SSO_GROUP_GRANTS_SYNCHRONIZED: &str = "sso_group_grants_synchronized";

// =============================================================================
// Agent Lane Actions (NAN-5360, enterprise)
// =============================================================================

/// An administrator switched Agent Lane on (agentlane tokens may connect)
pub const AGENTLANE_ENABLED: &str = "agentlane_enabled";
/// An administrator switched Agent Lane off (every agentlane ClickHouse user
/// dropped; NAN-5880: details carry `closed_connections`, the open agent
/// connections the gates dropped)
pub const AGENTLANE_DISABLED: &str = "agentlane_disabled";
/// NAN-5880: an administrator changed the Agent Lane network settings
/// (allowed networks, connect address, limits, trusted proxies). Details
/// carry the before/after diff.
pub const AGENTLANE_NETWORK_UPDATED: &str = "agentlane_network_updated";
/// NAN-5880: nano copied the pre-v2.0.36 Agent Lane install settings
/// (`NANO_AGENTLANE_ALLOW_CIDRS` / `_PUBLIC_URL`) into its database, once.
pub const AGENTLANE_NETWORK_IMPORTED: &str = "agentlane_network_imported";
/// NAN-5880: an administrator chose the Agent Lane certificate (mode,
/// old/new fingerprint, not_after; never the key or the PEM).
pub const AGENTLANE_CERTIFICATE_UPDATED: &str = "agentlane_certificate_updated";
/// NAN-5880: an administrator started an Agent Lane connection test.
pub const AGENTLANE_CONNECTION_TEST: &str = "agentlane_connection_test";
/// NAN-5880: an Agent Lane gate reported a problem (or recovered from one):
/// invalid config or certificate, config expired, ClickHouse unreachable.
/// System actor; one event per transition.
pub const AGENTLANE_GATE_PROBLEM: &str = "agentlane_gate_problem";
/// An agentlane token (and its ClickHouse user) was created
pub const AGENTLANE_TOKEN_CREATED: &str = "agentlane_token_created";
/// An agentlane token was revoked (its ClickHouse user dropped, queries killed)
pub const AGENTLANE_TOKEN_REVOKED: &str = "agentlane_token_revoked";
/// An agentlane token reached its expiry (its ClickHouse user dropped)
pub const AGENTLANE_TOKEN_EXPIRED: &str = "agentlane_token_expired";
/// NAN-5362: one SQL query an agentlane token ran (harvested from ClickHouse
/// `system.query_log`). `success` is false when ClickHouse raised an error;
/// the query text and resource use are in `details`. Routine (not durable):
/// an agent can run many, and `system.query_log` is the record of truth the
/// harvester re-reads until the event is in the audit store.
pub const AGENTLANE_QUERY: &str = "agentlane_query";
/// NAN-5362: ClickHouse refused an agentlane query on its token's quota
/// (code 201) or concurrency cap (code 202).
pub const AGENTLANE_QUERY_REFUSED: &str = "agentlane_query_refused";
/// NAN-5362: a failed ClickHouse login with an agentlane user name (from
/// `system.session_log`, when the install enables it).
pub const AGENTLANE_LOGIN_FAILED: &str = "agentlane_login_failed";

// =============================================================================
// SCIM provisioning Actions (NAN-5274, enterprise)
// =============================================================================

/// A SCIM bearer token was issued for an SSO provider (first issue or rotate)
pub const SCIM_TOKEN_ISSUED: &str = "scim_token_issued";
/// A provider's SCIM bearer token was revoked
pub const SCIM_TOKEN_REVOKED: &str = "scim_token_revoked";
/// A SCIM request was refused before it ran (bad or missing token, rate limit)
pub const SCIM_REQUEST_DENIED: &str = "scim_request_denied";
/// SCIM created a nano user, or linked an existing account to the provider
pub const SCIM_USER_CREATED: &str = "scim_user_created";
/// SCIM changed a user's attributes (name, email, userName, externalId)
pub const SCIM_USER_UPDATED: &str = "scim_user_updated";
/// SCIM deactivated a user (`active=false`); sessions, tokens and API keys revoked
pub const SCIM_USER_DEACTIVATED: &str = "scim_user_deactivated";
/// SCIM re-activated a user it had deactivated
pub const SCIM_USER_REACTIVATED: &str = "scim_user_reactivated";
/// SCIM deleted a user: disabled, credentials revoked, SSO grants removed
pub const SCIM_USER_DELETED: &str = "scim_user_deleted";
/// SCIM created an IdP group
pub const SCIM_GROUP_CREATED: &str = "scim_group_created";
/// SCIM renamed an IdP group or changed its externalId
pub const SCIM_GROUP_UPDATED: &str = "scim_group_updated";
/// SCIM deleted an IdP group (its members' SSO grants re-reconciled)
pub const SCIM_GROUP_DELETED: &str = "scim_group_deleted";
/// SCIM added or removed members of an IdP group (SSO grants re-reconciled)
pub const SCIM_GROUP_MEMBERSHIP_CHANGED: &str = "scim_group_membership_changed";

// =============================================================================
// Playbook Repository Actions (NAN-4947)
// =============================================================================

/// Playbook repository was registered (first-party catalog reconcile)
pub const PLAYBOOK_REPO_CREATED: &str = "playbook_repo_created";
/// Playbook repository was updated (first-party catalog reconcile, or an
/// operator's PATCH; NAN-5784)
pub const PLAYBOOK_REPO_UPDATED: &str = "playbook_repo_updated";
/// NAN-5784: an operator deleted a playbook repository
pub const PLAYBOOK_REPO_DELETED: &str = "playbook_repo_deleted";
/// Playbook repository was synced (scheduled, air-gap bundle, or a manual
/// sync / sync-and-import; `details.source` says which)
pub const PLAYBOOK_REPO_SYNCED: &str = "playbook_repo_synced";
/// NAN-5648: a sync refreshed a linked, uncustomized imported playbook or hunt
/// in place to its new upstream content (pivots, hypothesis, body, ...)
pub const PLAYBOOK_IMPORT_REFRESHED: &str = "playbook_import_refreshed";
/// NAN-5648: an analyst applied an available upstream update to an imported
/// playbook or hunt (overwriting their own customizations)
pub const PLAYBOOK_IMPORT_UPDATE_APPLIED: &str = "playbook_import_update_applied";
/// NAN-5648: re-importing a file restored its archived playbook or hunt and
/// refreshed it to the current upstream content
pub const PLAYBOOK_IMPORT_RESTORED: &str = "playbook_import_restored";
/// NAN-5755: the scheduler (or an air-gap bundle import) delivered new
/// first-party catalog files into the playbook library. NAN-5784: also a
/// manual import, import-all or sync-and-import (`details.source = "manual"`)
pub const PLAYBOOK_LIBRARY_DELIVERED: &str = "playbook_library_delivered";

// =============================================================================
// Parser Repository Actions
// =============================================================================

/// Parser repository was created
pub const PARSER_REPO_CREATED: &str = "parser_repo_created";
/// Parser repository was updated
pub const PARSER_REPO_UPDATED: &str = "parser_repo_updated";
/// Parser repository was deleted
pub const PARSER_REPO_DELETED: &str = "parser_repo_deleted";
/// Parser repository was synced
pub const PARSER_REPO_SYNCED: &str = "parser_repo_synced";
/// Parser was imported from repository
pub const PARSER_IMPORTED: &str = "parser_imported";
/// Parsers were batch imported from repository
pub const PARSER_BATCH_IMPORTED: &str = "parser_batch_imported";
/// All imported parsers were removed
pub const PARSER_ALL_REMOVED: &str = "parser_all_removed";
/// Parser VRL was updated from upstream repository
pub const PARSER_UPSTREAM_APPLIED: &str = "parser_upstream_applied";

// =============================================================================
// Rule Repository Actions
// =============================================================================

/// Rule repository was created
pub const RULE_REPO_CREATED: &str = "rule_repo_created";
/// Rule repository was updated
pub const RULE_REPO_UPDATED: &str = "rule_repo_updated";
/// Rule repository was deleted
pub const RULE_REPO_DELETED: &str = "rule_repo_deleted";
/// Rule repository was synced
pub const RULE_REPO_SYNCED: &str = "rule_repo_synced";

// Detection-as-Code push target actions (NAN-1745)
/// Push target was created
pub const DETECTION_CODE_TARGET_CREATED: &str = "detection_code_target_created";
/// Push target metadata was updated
pub const DETECTION_CODE_TARGET_UPDATED: &str = "detection_code_target_updated";
/// Push target was deleted
pub const DETECTION_CODE_TARGET_DELETED: &str = "detection_code_target_deleted";
/// GitHub token was set/replaced on a push target
pub const DETECTION_CODE_TARGET_TOKEN_SET: &str = "detection_code_target_token_set";
/// A stored push-target credential was used to probe GitHub access
pub const DETECTION_CODE_TARGET_CONNECTION_TESTED: &str = "detection_code_target_connection_tested";
/// A tuning Pull Request was opened in a push target repo
pub const DETECTION_CODE_PR_OPENED: &str = "detection_code_pr_opened";

// Unified Customer Git Integration actions (NAN-6442)
/// Customer Git integration was created
pub const GIT_INTEGRATION_CREATED: &str = "git_integration_created";
/// Customer Git integration settings or credentials were updated
pub const GIT_INTEGRATION_UPDATED: &str = "git_integration_updated";
/// Customer Git integration was deleted
pub const GIT_INTEGRATION_DELETED: &str = "git_integration_deleted";
/// Customer Git integration connectivity was tested
pub const GIT_INTEGRATION_TESTED: &str = "git_integration_tested";
/// Customer Git integration pull sync ran
pub const GIT_INTEGRATION_SYNCED: &str = "git_integration_synced";
/// Customer GitHub App was registered via Manifest conversion
pub const GIT_INTEGRATION_APP_REGISTERED: &str = "git_integration_app_registered";
/// Customer Git integration opened or updated a rolling Pull Request
pub const GIT_INTEGRATION_PR_OPENED: &str = "git_integration_pr_opened";
/// Inbound GitHub webhook delivery was verified and accepted
pub const GIT_INTEGRATION_WEBHOOK_RECEIVED: &str = "git_integration_webhook_received";
/// Rule was imported from repository
pub const RULE_IMPORTED: &str = "rule_imported";
/// Rules were batch imported from repository
pub const RULE_BATCH_IMPORTED: &str = "rule_batch_imported";
/// All imported rules were removed
pub const RULE_ALL_REMOVED: &str = "rule_all_removed";

// =============================================================================
// Case Settings Actions
// =============================================================================

/// Case settings were updated
pub const CASE_SETTINGS_UPDATED: &str = "case_settings_updated";
/// Case grouping rule was created
pub const CASE_GROUPING_RULE_CREATED: &str = "case_grouping_rule_created";
/// Case grouping rule was updated
pub const CASE_GROUPING_RULE_UPDATED: &str = "case_grouping_rule_updated";
/// Case grouping rule was deleted
pub const CASE_GROUPING_RULE_DELETED: &str = "case_grouping_rule_deleted";
/// Case was assigned to a user
pub const CASE_ASSIGNED: &str = "case_assigned";
/// Case was escalated while still active
pub const CASE_ESCALATED: &str = "case_escalated";
/// Case handoff was sent
pub const CASE_HANDOFF_SENT: &str = "case_handoff_sent";
/// Case handoff was accepted
pub const CASE_HANDOFF_ACCEPTED: &str = "case_handoff_accepted";
/// Case handoff was bounced (rejected back to sender)
pub const CASE_HANDOFF_BOUNCED: &str = "case_handoff_bounced";
/// Case handoff was canceled by source
pub const CASE_HANDOFF_CANCELED: &str = "case_handoff_canceled";
/// Case status was changed
pub const CASE_STATUS_CHANGED: &str = "case_status_changed";
/// Cases were bulk status changed
pub const CASE_BULK_STATUS_CHANGED: &str = "case_bulk_status_changed";
/// Cases were merged
pub const CASE_MERGED: &str = "case_merged";
/// Alert was added to a case
pub const CASE_ALERT_ADDED: &str = "case_alert_added";
/// Alert was removed from a case
pub const CASE_ALERT_REMOVED: &str = "case_alert_removed";
/// Notebook was linked to a case
pub const CASE_NOTEBOOK_LINKED: &str = "case_notebook_linked";
/// Notebook was unlinked from a case
pub const CASE_NOTEBOOK_UNLINKED: &str = "case_notebook_unlinked";
/// Notebook was merged into a case
pub const CASE_NOTEBOOK_MERGED: &str = "case_notebook_merged";

// =============================================================================
// Incident Actions (NAN-417)
// =============================================================================

/// Incident was created (promoted from one or more cases)
pub const INCIDENT_CREATED: &str = "incident_created";
/// Case was added to an incident
pub const INCIDENT_CASE_ADDED: &str = "incident_case_added";
/// Case was removed from an incident
pub const INCIDENT_CASE_REMOVED: &str = "incident_case_removed";

// =============================================================================
// Settings Actions
// =============================================================================

/// MeloD configuration was updated
pub const MELOD_CONFIG_UPDATED: &str = "melod_config_updated";
/// MeloD credentials were updated
pub const MELOD_CREDENTIALS_UPDATED: &str = "melod_credentials_updated";
/// MeloD connection was validated
pub const MELOD_CONNECTION_VALIDATED: &str = "melod_connection_validated";
/// NAN-3205: pivt drafted a playbook from an analyst brief. Details carry the
/// brief size, category, step count and whether the single repair pass was
/// needed — never the brief text itself.
pub const MELOD_PLAYBOOK_DRAFTED: &str = "melod_playbook_drafted";
/// NAN-4653: pivt proposed a revision of an open artifact in a conversational
/// edit session (kind, artifact id and base version). Nothing is saved: the
/// page applies the revision as an unsaved change. Details carry sizes, the
/// changed-part count, findings and outcome, never the instruction or the
/// conversation text.
pub const MELOD_ARTIFACT_REVISION_DRAFTED: &str = "melod_artifact_revision_drafted";
/// Retention configuration was updated
pub const RETENTION_CONFIG_UPDATED: &str = "retention_config_updated";
/// Retention was manually triggered
pub const RETENTION_RUN_TRIGGERED: &str = "retention_run_triggered";
/// ClickHouse retention was updated
pub const CH_RETENTION_UPDATED: &str = "ch_retention_updated";
/// NAN-5448: the upgrade restored a delete TTL the pre-2.0.27 cold-storage
/// code had cut (one-time repair by the ClickHouse migrator)
pub const CH_RETENTION_RESTORED: &str = "ch_retention_restored";
/// ClickHouse retention was manually triggered
pub const CH_RETENTION_RUN_TRIGGERED: &str = "ch_retention_run_triggered";
/// Risk configuration was updated
pub const RISK_CONFIG_UPDATED: &str = "risk_config_updated";
/// Risk decay configuration was updated
pub const RISK_DECAY_CONFIG_UPDATED: &str = "risk_decay_config_updated";
/// Risk notable configuration was updated
pub const RISK_NOTABLE_CONFIG_UPDATED: &str = "risk_notable_config_updated";
/// Tiering configuration was updated
pub const TIERING_CONFIG_UPDATED: &str = "tiering_config_updated";
/// Tiering credentials were set
pub const TIERING_CREDENTIALS_SET: &str = "tiering_credentials_set";
/// Tiering connection was tested
pub const TIERING_CONNECTION_TESTED: &str = "tiering_connection_tested";
/// Tiering configuration was applied
pub const TIERING_CONFIG_APPLIED: &str = "tiering_config_applied";
/// Organizational context was updated
pub const ORG_CONTEXT_UPDATED: &str = "org_context_updated";
/// Health monitoring settings were updated
pub const HEALTH_MONITORING_UPDATED: &str = "health_monitoring_updated";
/// Developer settings were updated
pub const DEVELOPER_SETTINGS_UPDATED: &str = "developer_settings_updated";
/// Search admission settings were updated
pub const SEARCH_SETTINGS_UPDATED: &str = "search_settings_updated";
/// nano/etch automatic parser self-healing settings were updated
pub const ETCH_AUTO_HEAL_SETTINGS_UPDATED: &str = "etch_auto_heal_settings_updated";
/// AI provider was updated
pub const AI_PROVIDER_UPDATED: &str = "ai_provider_updated";
/// AI provider connection was validated
pub const AI_PROVIDER_VALIDATED: &str = "ai_provider_validated";
/// Agent model configuration was updated
pub const AGENT_MODEL_CONFIG_UPDATED: &str = "agent_model_config_updated";
/// Every agent model was reset to the catalog's recommended defaults (NAN-6110)
pub const AGENT_MODELS_RESET: &str = "agent_models_reset";
/// Available model was created
pub const AVAILABLE_MODEL_CREATED: &str = "available_model_created";
/// Available model was updated
pub const AVAILABLE_MODEL_UPDATED: &str = "available_model_updated";
/// Available model was deleted
pub const AVAILABLE_MODEL_DELETED: &str = "available_model_deleted";
/// Model catalog was synced from upstream repository
pub const MODEL_CATALOG_SYNCED: &str = "model_catalog_synced";
/// Webhook was tested
pub const WEBHOOK_TESTED: &str = "webhook_tested";

/// A system-health lifecycle was acknowledged by an owner.
pub const SYSTEM_HEALTH_ACKNOWLEDGED: &str = "system_health_acknowledged";
/// A system-health lifecycle was manually resolved by an owner.
pub const SYSTEM_HEALTH_RESOLVED: &str = "system_health_resolved";
/// NAN-5785: an ACTIVE system-health alert's source was deleted, disabled,
/// or had stale alerting turned off. The alert is left open and flagged
/// (details.action, details.health_event_id); recorded durably because a
/// source mutation that coincides with a live "stopped sending" alert is how
/// a blinded feed would be hidden.
pub const SYSTEM_HEALTH_SOURCE_REMOVED: &str = "system_health_source_removed";
/// NAN-5785: an update changed how a log source is monitored: `enabled`,
/// `stale_alert_enabled` or `stale_threshold_minutes` actually changed
/// (details carry before/after). Durable: turning monitoring down before
/// stopping a forwarder is how a feed would be blinded without any alert.
pub const LOG_SOURCE_MONITORING_CHANGED: &str = "log_source_monitoring_changed";
/// Organization tier was changed
pub const TIER_UPDATED: &str = "tier_updated";
/// Tier limits were customized
pub const TIER_LIMITS_UPDATED: &str = "tier_limits_updated";

// =============================================================================
// Tuning Actions (additional)
// =============================================================================

/// Rule version was activated
pub const VERSION_ACTIVATED: &str = "version_activated";
/// Tuning change was reverted
pub const TUNING_REVERTED: &str = "tuning_reverted";

// =============================================================================
// Risk Actions
// =============================================================================

/// Entity risk score was cleared
pub const RISK_ENTITY_CLEARED: &str = "risk_entity_cleared";
/// All risk scores were cleared
pub const RISK_ALL_CLEARED: &str = "risk_all_cleared";

// =============================================================================
// Detection Actions (additional)
// =============================================================================

/// Detection rules were imported
pub const RULES_IMPORTED: &str = "rules_imported";
/// Detection rules were exported (bulk download of the rule corpus)
pub const RULES_EXPORTED: &str = "rules_exported";
/// Detection rule was manually triggered
pub const RULE_TRIGGERED: &str = "rule_triggered";

// =============================================================================
// Audit Subsystem Actions
// =============================================================================

/// Audit trail was exported (bulk download of audit logs)
pub const AUDIT_LOGS_EXPORTED: &str = "audit_logs_exported";

// =============================================================================
// Lookup Table Actions
// =============================================================================

/// Lookup table was created
pub const LOOKUP_TABLE_CREATED: &str = "lookup_table_created";
/// Lookup table was deleted
pub const LOOKUP_TABLE_DELETED: &str = "lookup_table_deleted";
/// Lookup rows were added
pub const LOOKUP_ROWS_ADDED: &str = "lookup_rows_added";
/// Lookup row was updated
pub const LOOKUP_ROW_UPDATED: &str = "lookup_row_updated";
/// Lookup rows were deleted
pub const LOOKUP_ROWS_DELETED: &str = "lookup_rows_deleted";
/// A lookup ingestion job's fetch URL changed while it held stored auth headers
pub const LOOKUP_INGESTION_URL_CHANGED: &str = "lookup_ingestion_url_changed";
/// Expired allowlist lookup rows/entries were automatically purged by the TTL sweeper (NAN-6447)
pub const LOOKUP_ALLOWLIST_EXPIRED: &str = "lookup_allowlist.expired";

// =============================================================================
// MFA Actions
// =============================================================================

/// MFA challenge was issued during login (user prompted for a TOTP/backup code)
pub const MFA_CHALLENGE_ISSUED: &str = "mfa_challenge_issued";
/// MFA challenge was satisfied (valid TOTP or backup code) — login proceeds
pub const MFA_CHALLENGE_SUCCESS: &str = "mfa_challenge_success";
/// MFA challenge failed (invalid/expired code or challenge token)
pub const MFA_CHALLENGE_FAILED: &str = "mfa_challenge_failed";
/// A single-use MFA backup code was consumed to satisfy a challenge
pub const MFA_BACKUP_CODE_USED: &str = "mfa_backup_code_used";
/// MFA setup was initiated (TOTP secret issued, not yet verified)
pub const MFA_SETUP_INITIATED: &str = "mfa_setup_initiated";
/// MFA setup was completed (first valid code verified, MFA now active)
pub const MFA_SETUP_COMPLETE: &str = "mfa_setup_complete";
/// MFA was disabled for an account
pub const MFA_DISABLED: &str = "mfa_disabled";
/// MFA backup codes were regenerated
pub const MFA_BACKUP_CODES_REGENERATED: &str = "mfa_backup_codes_regenerated";
/// An admin reset another user's MFA enrollment
pub const MFA_ADMIN_RESET: &str = "mfa_admin_reset";
/// MFA enforcement was toggled globally
pub const MFA_ENFORCED_GLOBALLY: &str = "mfa_enforced_globally";

// =============================================================================
// Identity Actions (additional)
// =============================================================================

/// Identity provider was created
pub const IDENTITY_PROVIDER_CREATED: &str = "identity_provider_created";
/// Identity provider was updated
pub const IDENTITY_PROVIDER_UPDATED: &str = "identity_provider_updated";
/// Identity provider was deleted
pub const IDENTITY_PROVIDER_DELETED: &str = "identity_provider_deleted";
/// Identity provider credentials were updated
pub const IDENTITY_PROVIDER_CREDENTIALS_UPDATED: &str = "identity_provider_credentials_updated";
/// Identity directory sync was triggered
pub const IDENTITY_SYNC_TRIGGERED: &str = "identity_sync_triggered";
/// Identity directory sync completed
pub const IDENTITY_SYNC_COMPLETED: &str = "identity_sync_completed";

/// Identity users were pushed/synced
pub const IDENTITY_USERS_PUSHED: &str = "identity_users_pushed";

// MITRE ATT&CK catalog
pub const MITRE_CATALOG_SYNCED: &str = "mitre_catalog_synced";

// =============================================================================
// Marketplace Actions (additional)
// =============================================================================

/// Marketplace repository was created
pub const MARKETPLACE_REPO_CREATED: &str = "marketplace_repo_created";
/// Marketplace repository was updated
pub const MARKETPLACE_REPO_UPDATED: &str = "marketplace_repo_updated";
/// Marketplace repository was deleted
pub const MARKETPLACE_REPO_DELETED: &str = "marketplace_repo_deleted";

// =============================================================================
// GDPR Anonymization Actions
// =============================================================================

/// GDPR anonymization request was submitted
pub const GDPR_ANONYMIZATION_SUBMITTED: &str = "gdpr_anonymization_submitted";
/// GDPR anonymization execution started
pub const GDPR_ANONYMIZATION_STARTED: &str = "gdpr_anonymization_started";
/// GDPR anonymization completed successfully
pub const GDPR_ANONYMIZATION_COMPLETED: &str = "gdpr_anonymization_completed";
/// GDPR anonymization execution failed
pub const GDPR_ANONYMIZATION_FAILED: &str = "gdpr_anonymization_failed";

// =============================================================================
// Ingest Token Actions (NAN-4907, ported from NAN-3770 / NAN-3806)
// =============================================================================

/// A named ingest token was issued (the value is never in the audit row)
pub const INGEST_TOKEN_CREATED: &str = "ingest_token_created";
/// A named ingest token was rotated: a new value was issued with the same
/// name and source, and the old value revoked in the same transaction
pub const INGEST_TOKEN_ROTATED: &str = "ingest_token_rotated";
/// A named ingest token was revoked
pub const INGEST_TOKEN_REVOKED: &str = "ingest_token_revoked";
/// An unbound ingest token was bound to a log source
pub const INGEST_TOKEN_BOUND: &str = "ingest_token_bound";
/// The install-wide ingest token's state changed (enabled, mode or binding)
pub const INGEST_TOKEN_SETTINGS_UPDATED: &str = "ingest_token_settings_updated";

// =============================================================================
// Vector Native mTLS Certificate Actions
// =============================================================================

/// A Vector native (:6000) mTLS client certificate and dedicated per-sender CA were minted
pub const VECTOR_MTLS_CERT_CREATED: &str = "vector_mtls_cert_created";
/// A Vector native mTLS client certificate was renewed under its existing per-sender CA
pub const VECTOR_MTLS_CERT_RENEWED: &str = "vector_mtls_cert_renewed";
/// A Vector native mTLS client certificate and its per-sender CA were revoked
pub const VECTOR_MTLS_CERT_REVOKED: &str = "vector_mtls_cert_revoked";
/// Active Vector native mTLS client CA anchors were synced to ingest nodes
pub const VECTOR_MTLS_CA_SYNCED: &str = "vector_mtls_ca_synced";

// =============================================================================
// Ingestion Pause Actions (NAN-5217)
// =============================================================================

/// Ingestion was paused cluster-wide (details.source: `disk_pressure` or
/// `manual`)
pub const INGESTION_PAUSED: &str = "ingestion_paused";
/// Ingestion was resumed after a pause
pub const INGESTION_RESUMED: &str = "ingestion_resumed";

// =============================================================================
// IP Allowlist Actions
// =============================================================================

/// IP allowlist rule was created
pub const IP_ALLOWLIST_CREATED: &str = "ip_allowlist_created";
/// IP allowlist rule was updated
pub const IP_ALLOWLIST_UPDATED: &str = "ip_allowlist_updated";
/// IP allowlist rule was deleted
pub const IP_ALLOWLIST_DELETED: &str = "ip_allowlist_deleted";

// =============================================================================
// Folder Settings Actions (NAN-730)
// =============================================================================

/// Custom folder icon was set or changed
pub const FOLDER_ICON_SET: &str = "folder_icon_set";
/// Custom folder icon was cleared (folder reverts to default icon)
pub const FOLDER_ICON_CLEARED: &str = "folder_icon_cleared";

// =============================================================================
// System Self-Upgrade Actions (NAN-6456, enterprise)
// =============================================================================

/// An administrator ran a self-upgrade preflight check against a target release.
pub const SYSTEM_UPGRADE_PREFLIGHT: &str = "system_upgrade_preflight";
/// An administrator initiated a self-hosted UI upgrade after step-up verification.
pub const SYSTEM_UPGRADE_STARTED: &str = "system_upgrade_started";
/// An administrator initiated a pre-migration self-upgrade rollback after step-up verification.
pub const SYSTEM_UPGRADE_ROLLBACK_STARTED: &str = "system_upgrade_rollback_started";
/// An administrator resumed an interrupted self-upgrade run after step-up verification.
pub const SYSTEM_UPGRADE_RESUMED: &str = "system_upgrade_resumed";

// =============================================================================
// Durable-audit classifier (NAN-1625)
// =============================================================================

/// Audit actions that must be emitted **durably** — i.e. via a synchronous
/// ClickHouse insert (`AuditEmitter::emit_durable`, which forces
/// `async_insert=0` + `wait_end_of_query=1`) rather than the default
/// fire-and-forget async-insert path. After NAN-1622 made ClickHouse the sole
/// audit store, silent loss of these events is a real reliability/compliance
/// gap, so the emit path awaits the write and surfaces failures loudly.
///
/// ## What is (and is NOT) in this set — and WHY
///
/// This is intentionally an **explicit, greppable list, not a prefix match**,
/// so the durability contract is auditable. The list is a *deliberate subset*
/// of all security-relevant actions, chosen to be **non-floodable**:
///
/// - **INCLUDED**: low-volume, successful/completed security **state changes**
///   that require a *valid, authenticated* action to trigger — a login that
///   actually succeeded, an MFA challenge that was satisfied, an API-key
///   lifecycle change, an account lockout transition, JIT user provisioning,
///   session termination, a completed password reset / change. An
///   unauthenticated attacker cannot flood these.
///
/// - **DELIBERATELY EXCLUDED** (kept fire-and-forget) even though they are
///   security-relevant, because they are **high-volume or attacker-floodable**
///   and awaiting a synchronous insert on them would amplify a flood into a
///   self-inflicted DoS on the ClickHouse connection pool:
///     * `auth_denied` — fires on every 403 (very high volume)
///     * `login_failed` — brute-force floodable by an unauthenticated attacker
///     * `mfa_challenge_issued` / `mfa_challenge_failed` — floodable by anyone
///       repeatedly submitting wrong/again
///     * `password_reset_request` — unauthenticated, floodable
///     * `mfa_setup_initiated` — a *non-committed* step (TOTP secret issued,
///       not yet verified) that an authenticated user can re-trigger; only the
///       committed `mfa_setup_complete` transition is durable
///   These are still audited (fire-and-forget, exactly as before) — just not
///   blocking. The dispatch path additionally caps durable-insert concurrency
///   and falls back to fire-and-forget under load, but keeping floodable
///   events out of the durable set is the primary guard.
///
/// The rule of thumb: durable == an **authenticated, committed, low-volume
/// security state change**. All authenticated MFA and API-key state changes
/// qualify; only the floodable challenge/request events and the non-committed
/// `mfa_setup_initiated` step are excluded.
///
/// The unit test below pins this set in lockstep (C2 pattern): adding or
/// removing a member forces a matching test edit in the same commit, keeping
/// the contract reviewable.
pub const SECURITY_CRITICAL_ACTIONS: &[&str] = &[
    // Authentication — a login that actually *succeeded* (not floodable).
    LOGIN_SUCCESS,
    // Password changes that require an authenticated/validated action.
    PASSWORD_RESET_COMPLETE,
    PASSWORD_CHANGED,
    // MFA — all authenticated / committed account-security state changes.
    // (The floodable `mfa_challenge_issued`/`mfa_challenge_failed` and the
    // non-committed `mfa_setup_initiated` are deliberately excluded above.)
    MFA_CHALLENGE_SUCCESS,
    MFA_BACKUP_CODE_USED,
    MFA_SETUP_COMPLETE,
    MFA_DISABLED,
    MFA_ADMIN_RESET,
    MFA_BACKUP_CODES_REGENERATED,
    MFA_ENFORCED_GLOBALLY,
    // Account lockout — once per lock transition, inherently low-volume.
    USER_LOCKED,
    // User onboarding invites (NAN-6301) — admin-gated (`users:create` +
    // group grant authority) for invite/regenerate, and single-use 256-bit
    // cryptographic token consumption for accept (only emitted on committed
    // activation, never on invalid/unauthenticated probes).
    USER_INVITED,
    USER_INVITE_REGENERATED,
    USER_INVITE_ACCEPTED,
    // Distributed sign-in failures for one email (NAN-5149) — once per
    // episode, when the account-wide counter reaches the alert threshold.
    LOGIN_ACCOUNT_THROTTLED,
    // API-key lifecycle — all authenticated, low-volume state changes
    // (create/delete/reset/enable/disable + permission/expiry/rate-limit
    // updates).
    APIKEY_CREATED,
    APIKEY_DELETED,
    APIKEY_RESET,
    APIKEY_ENABLED,
    APIKEY_DISABLED,
    APIKEY_UPDATED,
    // Ingest credential lifecycle (NAN-4907) — admin-gated, low-volume
    // changes to who may write events, and as which source. Durable like the
    // API-key lifecycle.
    INGEST_TOKEN_CREATED,
    INGEST_TOKEN_ROTATED,
    INGEST_TOKEN_REVOKED,
    INGEST_TOKEN_BOUND,
    INGEST_TOKEN_SETTINGS_UPDATED,
    // Vector native mTLS certificate lifecycle — admin-gated (`settings:system`),
    // low-volume changes to who may authenticate on :6000 via mTLS.
    VECTOR_MTLS_CERT_CREATED,
    VECTOR_MTLS_CERT_RENEWED,
    VECTOR_MTLS_CERT_REVOKED,
    // Case settings (NAN-5607, release review P2-16): an admin save, rare. It
    // can turn pivt case-action confirmation off, after which confirm-tier
    // AI case actions apply without an analyst, so the record must survive.
    CASE_SETTINGS_UPDATED,
    // Ingestion pause / resume (NAN-5217) — an admin action or a disk-pressure
    // transition, both rare. Durable: a lost record would hide why data
    // stopped arriving.
    INGESTION_PAUSED,
    INGESTION_RESUMED,
    // Log-source removal (NAN-5785): deleting or disabling a source can blind
    // a feed; rare admin actions. Durable so a dropped write cannot hide who
    // silenced a source, nor that it had a live stale-feed alert.
    LOG_SOURCE_DELETED,
    LOG_SOURCE_TOGGLED,
    LOG_SOURCE_UNDEPLOYED,
    LOG_SOURCE_MONITORING_CHANGED,
    SYSTEM_HEALTH_SOURCE_REMOVED,
    // Federated identity — JIT provisioning of a new user on first OIDC login.
    OIDC_USER_PROVISIONED,
    // Agent Lane (NAN-5360) — who may run SQL directly against the event
    // store. Admin-gated, low-volume; expiry fires once per token.
    AGENTLANE_ENABLED,
    AGENTLANE_DISABLED,
    AGENTLANE_TOKEN_CREATED,
    AGENTLANE_TOKEN_REVOKED,
    AGENTLANE_TOKEN_EXPIRED,
    // NAN-5880: who may reach Agent Lane from where, and with which
    // certificate. Admin-gated (settings:system + administrator authority),
    // optimistic-revision guarded; the import happens once per install.
    AGENTLANE_NETWORK_UPDATED,
    AGENTLANE_NETWORK_IMPORTED,
    AGENTLANE_CERTIFICATE_UPDATED,
    // SCIM provisioning (NAN-5274) — IdP-pushed account and access changes,
    // plus the token that authorizes them. Authenticated, low-volume (the
    // floodable `scim_request_denied` is deliberately excluded).
    SCIM_TOKEN_ISSUED,
    SCIM_TOKEN_REVOKED,
    SCIM_USER_CREATED,
    SCIM_USER_DEACTIVATED,
    SCIM_USER_REACTIVATED,
    SCIM_USER_DELETED,
    SCIM_GROUP_MEMBERSHIP_CHANGED,
    // Session termination — administrative, low-volume.
    SESSION_TERMINATED,
    USER_SESSIONS_TERMINATED,
    // Per-source RBAC visibility control (NAN-1799) — admin-gated
    // (`source_scopes:manage`), low-volume, non-floodable data-access-control
    // changes. Durable so a lost write can never silently widen or narrow what
    // an analyst can see without a recoverable audit trail.
    SOURCE_SCOPE_RESTRICTED,
    SOURCE_SCOPE_UNRESTRICTED,
    SOURCE_SCOPE_GRANTED,
    SOURCE_SCOPE_REVOKED,
    // Hunt definition changes that decide what an unattended agent may do
    // (NAN-5626, release review P2-8): a PATCH that moves a hunt to the server
    // runner, raises its AI budget, turns its reviewer off or changes what it
    // reads, and archiving a hunt. Analyst-initiated only (`hunts:manage` on an
    // authenticated session or API key); no runner, sweep or scheduler path
    // emits them, so an unattended loop cannot amplify them.
    HUNT_EXECUTION_POLICY_CHANGED,
    HUNT_ARCHIVED,
    // NAN-5776: overriding an analyst's dismissal of a recon draft. Needs
    // `hunts:manage` AND the explicit `replace_dismissed` flag; emitted once
    // per request (not per draft) and only when a dismissal was actually
    // released, so each row costs a committed release. Recon runs never set
    // the flag.
    HUNT_DISMISSAL_REPLACED,
    // The schedule decisions themselves (who put an agent on a cadence or
    // turned it on), from the toggle, cadence and PATCH handlers only.
    HUNT_SCHEDULE_ENABLED,
    HUNT_SCHEDULE_DISABLED,
    HUNT_SCHEDULE_SET,
    // NAN-5648: an imported hunt's definition (its pivots, i.e. what an
    // unattended agent reads) replaced from upstream. Same footing as
    // HUNT_EXECUTION_POLICY_CHANGED; see the pinned-set test for the volume
    // argument.
    PLAYBOOK_IMPORT_REFRESHED,
    PLAYBOOK_IMPORT_UPDATE_APPLIED,
    PLAYBOOK_IMPORT_RESTORED,
    // NAN-5786: the response-playbook changes that decide what responders
    // follow or who may change it: a playbook going live (reviewed or direct),
    // a permanent delete, and the per-playbook ACL. See the pinned-set test.
    PLAYBOOK_APPROVED,
    PLAYBOOK_PUBLISHED,
    PLAYBOOK_DELETED,
    PLAYBOOK_PERMISSION_SET,
    PLAYBOOK_PERMISSION_REMOVED,
    // NAN-6456: Enterprise UI self-upgrade mutations. Admin-gated (`settings:system`
    // + interactive admin session + step-up TOTP/password verification), low-volume,
    // non-floodable deployment lifecycle changes.
    SYSTEM_UPGRADE_STARTED,
    SYSTEM_UPGRADE_ROLLBACK_STARTED,
    SYSTEM_UPGRADE_RESUMED,
];

/// Returns `true` when `action` must be emitted durably (synchronous insert,
/// awaited) rather than fire-and-forget. See [`SECURITY_CRITICAL_ACTIONS`] for
/// the exact set and the DoS-amplification rationale behind the exclusions.
#[inline]
pub fn is_security_critical(action: &str) -> bool {
    SECURITY_CRITICAL_ACTIONS.contains(&action) || registered_security_critical(action)
}

/// Security-critical actions registered at startup by builds that add
/// surfaces of their own (an extension crate calls
/// [`register_security_critical_actions`]). Open builds register none. The
/// same durability rule applies: authenticated, committed, low-volume.
static SECURITY_CRITICAL_EXTENSIONS: std::sync::OnceLock<std::sync::Mutex<Vec<&'static str>>> =
    std::sync::OnceLock::new();

/// Register extra security-critical audit actions. Idempotent.
pub fn register_security_critical_actions(extra: &[&'static str]) {
    let lock = SECURITY_CRITICAL_EXTENSIONS.get_or_init(|| std::sync::Mutex::new(Vec::new()));
    let mut list = lock.lock().unwrap_or_else(|e| e.into_inner());
    for a in extra {
        if !a.is_empty() && !SECURITY_CRITICAL_ACTIONS.contains(a) && !list.contains(a) {
            list.push(a);
        }
    }
}

fn registered_security_critical(action: &str) -> bool {
    SECURITY_CRITICAL_EXTENSIONS
        .get()
        .is_some_and(|lock| lock.lock().unwrap_or_else(|e| e.into_inner()).contains(&action))
}

#[cfg(test)]
mod durable_classifier_tests {
    use super::*;

    /// Pins the exact durable set (C2 lockstep). If you change
    /// `SECURITY_CRITICAL_ACTIONS`, update this list in the SAME commit — the
    /// diff makes the durability/DoS contract reviewable.
    #[test]
    fn durable_action_set_is_pinned() {
        let mut expected = vec![
            "login_success",
            "password_reset_complete",
            "password_changed",
            "mfa_challenge_success",
            "mfa_backup_code_used",
            "mfa_setup_complete",
            "mfa_disabled",
            "mfa_admin_reset",
            "mfa_backup_codes_regenerated",
            "mfa_enforced_globally",
            "user_locked",
            // NAN-6301: admin-gated user invite issuance/rotation and committed
            // single-use invite acceptance.
            "user_invited",
            "user_invite_regenerated",
            "user_invite_accepted",
            "login_account_throttled",
            "apikey_created",
            "apikey_deleted",
            "apikey_reset",
            "apikey_enabled",
            "apikey_disabled",
            "apikey_updated",
            "ingest_token_created",
            "ingest_token_rotated",
            "ingest_token_revoked",
            "ingest_token_bound",
            "ingest_token_settings_updated",
            "vector_mtls_cert_created",
            "vector_mtls_cert_renewed",
            "vector_mtls_cert_revoked",
            "ingestion_paused",
            "ingestion_resumed",
            // NAN-5785: removing a log source can blind a feed.
            "log_source_deleted",
            "log_source_toggled",
            "log_source_undeployed",
            "log_source_monitoring_changed",
            "system_health_source_removed",
            "oidc_user_provisioned",
            "session_terminated",
            "user_sessions_terminated",
            "source_scope_restricted",
            "source_scope_unrestricted",
            "source_scope_granted",
            "source_scope_revoked",
            // NAN-5360: Agent Lane switch and token lifecycle.
            "agentlane_enabled",
            "agentlane_disabled",
            "agentlane_token_created",
            "agentlane_token_revoked",
            "agentlane_token_expired",
            // NAN-5880: Agent Lane network, import and certificate.
            "agentlane_network_updated",
            "agentlane_network_imported",
            "agentlane_certificate_updated",
            // bb506d7c5 (#9259): SCIM provisioning. Token-authenticated, rate
            // limited per provider; the floodable scim_request_denied stays out.
            "scim_token_issued",
            "scim_token_revoked",
            "scim_user_created",
            "scim_user_deactivated",
            "scim_user_reactivated",
            "scim_user_deleted",
            "scim_group_membership_changed",
            // NAN-5607 (release review P2-16): case settings saves. Not
            // floodable by low-privilege users: PUT /api/settings/cases
            // requires `settings:system` (admin) on an authenticated session or
            // API key, and sits on the licensed surface. One row per committed
            // settings write (validation failures return before the audit), so
            // each durable row costs the caller a full settings UPDATE. There
            // is no dedicated rate limiter (same footing as
            // ingest_token_settings_updated / agentlane_enabled, also
            // admin-only settings writes). Durable because the save can turn
            // pivt case-action confirmation off.
            "case_settings_updated",
            // NAN-5626 (release review P2-8): hunt definition changes that set
            // what an unattended agent may do. Not floodable by an
            // unauthenticated or low-privilege caller: both need `hunts:manage`
            // on an authenticated session or API key, on the licensed hunts
            // surface. `hunt_execution_policy_changed` is emitted only when a
            // PATCH actually changed a policy field (a no-op or content-only
            // PATCH stays routine), so each durable row costs the caller a
            // committed hunt_specs UPDATE plus a pivot compile; `hunt_archived`
            // costs a committed archive transaction. No runner, sweep,
            // scheduler or retention path emits either, so an unattended loop
            // cannot amplify them. No dedicated rate limiter (same footing as
            // case_settings_updated); the durable dispatch's concurrency cap
            // and fire-and-forget fallback bound a scripted burst.
            "hunt_execution_policy_changed",
            "hunt_archived",
            // NAN-5776: `hunts:manage` + explicit `replace_dismissed`, one row
            // per request that actually released a dismissal.
            "hunt_dismissal_replaced",
            // Same footing: the schedule toggle / cadence / PATCH handlers
            // (`hunts:run` on an authenticated session or API key), one row
            // per committed hunt_specs write; the scheduler and runners never
            // emit them.
            "hunt_schedule_enabled",
            "hunt_schedule_disabled",
            "hunt_schedule_set",
            // NAN-5648: an imported playbook / hunt replaced from upstream.
            // Not floodable: the automatic refresh fires once per linked,
            // uncustomized import per upstream change of an allowlisted
            // first-party repository (nano-rs/playbooks or a signed air-gap
            // bundle), and clears `upstream_changed` in the same transaction,
            // so a sync loop cannot repeat it. The applied and restored
            // variants need `hunts:manage` / `playbooks:manage` on an
            // authenticated session or API key, one row per committed rewrite.
            "playbook_import_refreshed",
            "playbook_import_update_applied",
            "playbook_import_restored",
            // NAN-5786: a response playbook going live (approved review or
            // direct publish), permanent delete and ACL writes. Not floodable:
            // each needs `playbooks:publish` or `playbooks:manage` plus the
            // per-playbook ACL grant on an authenticated session or API key,
            // and is emitted only for a transition the repository committed
            // and returned from inside its own transaction (a re-approve, a
            // delete of an absent entry or an unchanged grant is not an
            // event). No scheduler, runner or sync path emits them.
            "playbook_approved",
            "playbook_published",
            "playbook_deleted",
            "playbook_permission_set",
            "playbook_permission_removed",
            // NAN-6456: Enterprise UI self-upgrade lifecycle mutations (admin +
            // interactive session + TOTP/password step-up verified).
            "system_upgrade_started",
            "system_upgrade_rollback_started",
            "system_upgrade_resumed",
        ];
        let mut actual: Vec<&str> = SECURITY_CRITICAL_ACTIONS.to_vec();
        expected.sort_unstable();
        actual.sort_unstable();
        assert_eq!(
            actual, expected,
            "durable audit action set changed — review DoS-floodability before editing"
        );
    }

    #[test]
    fn classifier_matches_the_durable_set() {
        // Included: low-volume, authenticated, non-floodable security events.
        assert!(is_security_critical(LOGIN_SUCCESS));
        assert!(is_security_critical(MFA_CHALLENGE_SUCCESS));
        assert!(is_security_critical(MFA_BACKUP_CODE_USED));
        assert!(is_security_critical(MFA_SETUP_COMPLETE));
        assert!(is_security_critical(MFA_DISABLED));
        assert!(is_security_critical(MFA_ADMIN_RESET));
        assert!(is_security_critical(APIKEY_CREATED));
        assert!(is_security_critical(APIKEY_RESET));
        assert!(is_security_critical(APIKEY_UPDATED));
        assert!(is_security_critical(USER_LOCKED));
        assert!(is_security_critical(USER_INVITED));
        assert!(is_security_critical(USER_INVITE_REGENERATED));
        assert!(is_security_critical(USER_INVITE_ACCEPTED));
        assert!(is_security_critical(OIDC_USER_PROVISIONED));
        assert!(is_security_critical(USER_SESSIONS_TERMINATED));
        assert!(is_security_critical(PASSWORD_RESET_COMPLETE));
        assert!(is_security_critical(SOURCE_SCOPE_RESTRICTED));
        assert!(is_security_critical(SOURCE_SCOPE_GRANTED));
        assert!(is_security_critical(SOURCE_SCOPE_REVOKED));

        // Deliberately EXCLUDED: floodable / high-volume security events stay
        // fire-and-forget so awaiting them can't amplify a flood into a DoS,
        // plus the non-committed `mfa_setup_initiated` step.
        assert!(!is_security_critical(AUTH_DENIED));
        assert!(!is_security_critical(LOGIN_FAILED));
        assert!(!is_security_critical(MFA_CHALLENGE_ISSUED));
        assert!(!is_security_critical(MFA_CHALLENGE_FAILED));
        assert!(!is_security_critical(MFA_SETUP_INITIATED));
        assert!(!is_security_critical(PASSWORD_RESET_REQUEST));

        // Routine, high-volume mutations are never durable.
        assert!(!is_security_critical(RULE_CREATED));
        // NAN-5626: only the hunt policy change and archive are durable; the
        // inert create, content-only edit and manual trigger stay routine.
        assert!(is_security_critical(HUNT_EXECUTION_POLICY_CHANGED));
        assert!(is_security_critical(HUNT_ARCHIVED));
        assert!(is_security_critical(HUNT_SCHEDULE_ENABLED));
        assert!(!is_security_critical(HUNT_CREATED));
        assert!(!is_security_critical(HUNT_UPDATED));
        assert!(!is_security_critical(HUNT_SWEEP_TRIGGERED));
        assert!(!is_security_critical(SEARCH_HISTORY_CLEARED));
        assert!(!is_security_critical(TOKEN_REFRESH));
        assert!(!is_security_critical("nonexistent_action"));
    }

    #[test]
    fn registered_actions_are_security_critical() {
        // A test-only action: nothing in the product registers it.
        const EXTRA: &str = "zz_registry_test_exported";
        assert!(!is_security_critical(EXTRA));
        register_security_critical_actions(&[EXTRA, EXTRA, ""]);
        assert!(is_security_critical(EXTRA));
        assert!(!is_security_critical(""));
        // The static set is unchanged (the pinned list above still holds).
        assert!(!SECURITY_CRITICAL_ACTIONS.contains(&EXTRA));
    }
}

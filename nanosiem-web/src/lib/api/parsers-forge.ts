// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Autonomous OCSF 1.10.0 Parser Forge API client (NAN-6021 / NAN-6028).
 *
 * Wired to `/api/parsers/forge/{status,profile,synth,validate,repair}` on
 * `nanosiem-api` (which proxies to live `nano-spool` ingest control plane
 * when `NANO_OCSF_INGEST_URL` is configured, or runs in-process otherwise).
 *
 * Model-agnostic by contract: never hardcodes LLM provider or model names;
 * active provider/model metadata is reported dynamically by `/status` via
 * meloD routing or offline deterministic fallback.
 */

export type ForgeEnvelopeKind =
  | 'none'
  | 'aws_event_bridge'
  | 'azure_event_hub'
  | 'splunk_hec'
  | 'syslog_prefix'
  | 'single_message_json'
  | string;

import {
  pollAsyncJob,
  type AsyncJobCallOptions,
  type AsyncJobProgress,
  type AsyncJobStartResponse,
} from './async-job-poll';

export type { AsyncJobCallOptions, AsyncJobProgress, AsyncJobStartResponse };

export type ForgeDetectedFormat =
  | { kind: 'csv'; headers: string[] }
  | { kind: string }
  | string;

export interface ForgeClassCandidate {
  class_uid: number;
  class_name: string;
  score: number;
  rationale: string;
}

export interface ForgeFieldShapeProfile {
  path: string;
  leaf_name: string;
  total_seen: number;
  non_empty_count: number;
  null_rate: number;
  distinct_count: number;
  sample_values: string[];
  is_array: boolean;
}

export interface ForgeSubClusterProfile {
  cluster_id: string;
  discriminator_value: string | null;
  sample_indices: number[];
  sample_count: number;
  fields: Record<string, ForgeFieldShapeProfile>;
  candidate_classes: ForgeClassCandidate[];
  representative_samples: string[];
  profile_hints?: string[];
}

export interface ForgeFeedProfile {
  envelope: ForgeEnvelopeKind;
  format: ForgeDetectedFormat;
  total_samples: number;
  discriminator_path: string[] | null;
  discriminator_mutual_info: number;
  sub_clusters: ForgeSubClusterProfile[];
  unwrapped_samples: string[];
  raw_samples: string[];
}

export interface ForgeDiagnostic {
  gate: string;
  code: string;
  attribute_path: string;
  message: string;
  suggestion?: string | null;
}

export interface ForgeVerificationReport {
  passed: boolean;
  gate1_compile_ok: boolean;
  gate2_runtime_ok: boolean;
  gate3_contract_ok: boolean;
  gate4_linter_ok: boolean;
  gate5_coverage_ok: boolean;
  samples_tested: number;
  samples_parsed_ok: number;
  garbage_routed_to_base: boolean;
  compile_us: number;
  entity_coverage_score: number;
  unmapped_ratio: number;
  class_uid_distribution: Record<string, number>;
  errors: ForgeDiagnostic[];
  warnings: ForgeDiagnostic[];
  counterexample_diff: string;
  /** Up to 5 parsed OCSF output events captured during Gate-2 verification for live preview. */
  parsed_samples?: Record<string, unknown>[];
}

export interface NodeSyncFailure {
  node: string;
  status?: number | null;
  error: string;
}

export interface ForgeDriftPolicy {
  min_events: number;
  max_fallback_ratio: number;
  max_unmapped_spike_ratio: number;
  min_novel_unmapped_keys: number;
  min_drift_samples: number;
  blocked_repair_cooldown_secs?: number;
}

export interface PersistedForgedParser {
  name: string;
  parser_name?: string;
  tenant_id: string;
  current_revision: number;
  status: 'active' | 'disabled' | string;
  fingerprint?: string | null;
  source_hint?: string | null;
  log_source_id?: string | null;
  has_ir?: boolean | null;
  updated_by?: string | null;
  created_at: string;
  updated_at: string;
}

export interface AutoForgedParserStatus {
  parser_name: string;
  source_type: string;
  ocsf_version: string;
  tenant_id: string;
  fingerprints: string[];
  backend_used: string;
  revision: number;
  status?: 'active' | 'disabled' | string;
  updated_at_ms: number;
  yaml_bytes: number;
  persisted_path?: string | null;
  last_drift_blocked_reason?: string | null;
  last_drift_regression_errors?: string[];
}

export interface ParserDriftSnapshot {
  parser_name: string;
  tenant_id?: string | null;
  tenant_scope?: string | null;
  auto_forged: boolean;
  total_events: number;
  base_event_fallbacks: number;
  unmapped_key_spike_events: number;
  fallback_ratio: number;
  unmapped_spike_ratio: number;
  drift_ratio?: number;
  is_drifted?: boolean;
  last_seen_ms?: number | null;
  window_1h_events?: number;
  window_24h_events?: number;
  baseline_initialized: boolean;
  baseline_unmapped_keys: string[];
  novel_unmapped_keys: string[];
  unmapped_key_spike_samples: string[];
}

export interface QuarantinedFingerprintEntry {
  fingerprint: string;
  tenant_id?: string | null;
  event_count: number;
  sample_lines?: string[];
  /** Present when fetched with `includeSamples: false` (`Fable P2-6`). */
  sample_count?: number;
  /** Compact 1-line sample preview when fetched with `includeSamples: false` (`Fable P2-6`). */
  sample_preview?: string | null;
  first_seen_ms?: number | null;
  last_seen_ms?: number | null;
  source_hint?: string | null;
}

export type EtchImpactPolicy = 'review_required' | 'pivt_auto_migrate' | 'auto_promote_notify';
export type EtchMigrateSurface = 'detection_rule' | 'hunt' | 'dashboard' | 'saved_search' | 'report';

export interface EtchAutoHealSettings {
  enabled: boolean;
  effective_enabled: boolean;
  env_override?: string | null;
  use_ai_provider: boolean;
  max_heals_per_day: number;
  min_quarantine_samples: number;
  heals_today: number;
  last_cycle_at?: string | null;
  last_action?: string | null;
  ingest_configured?: boolean;
  impact_policy?: EtchImpactPolicy;
  pivt_auto_migrate?: boolean;
  migrate_surfaces?: EtchMigrateSurface[];
  pivt_available?: boolean;
  pivt_unavailable_reason?: string | null;
  pending_review_count?: number;
}

export interface UpdateEtchAutoHealSettingsRequest {
  enabled?: boolean;
  use_ai_provider?: boolean;
  max_heals_per_day?: number;
  min_quarantine_samples?: number;
  impact_policy?: EtchImpactPolicy;
  pivt_auto_migrate?: boolean;
  migrate_surfaces?: EtchMigrateSurface[];
}

export interface EtchMovedField {
  old_path: string;
  new_path: string;
  confidence: number;
  sample_matches: number;
}

export interface EtchTypeChange {
  path: string;
  old_type: string;
  new_type: string;
}

export interface EtchClassChange {
  old_class_uid: number;
  new_class_uid: number;
  is_base_event_recovery: boolean;
}

export interface EtchFieldDiff {
  added_fields: string[];
  removed_fields: string[];
  moved_fields: EtchMovedField[];
  type_changes: EtchTypeChange[];
  class_uid_changes: EtchClassChange[];
  samples_compared: number;
}

export interface EtchValidationReport {
  parse_ok: boolean;
  removed_fields_cleared: boolean;
  live_exec_ok: boolean;
  live_exec_ms: number;
  live_row_count: number | null;
  sample_check_ok: boolean;
  realtime_compat_ok: boolean;
  projection_ok: boolean;
  errors: string[];
  warnings: string[];
}

export type EtchProposalStatus =
  | 'pending_review'
  | 'auto_migrating'
  | 'promoted_auto'
  | 'promoted_after_review'
  | 'promoted_pivt_auto'
  | 'rejected'
  | 'rolled_back'
  | 'superseded';

export interface EtchChangeProposal {
  id: string;
  tenant_id: string;
  parser_name: string;
  source_type: string;
  trigger_kind: string;
  status: EtchProposalStatus;
  prior_revision: number | null;
  promoted_revision: number | null;
  change_reason: string;
  field_diff: EtchFieldDiff;
  breaking_count: number;
  beneficial_count: number;
  pivt_summary: string | null;
  reviewed_by: string | null;
  reviewed_at: string | null;
  promoted_at: string | null;
  rolled_back_at: string | null;
  created_at: string;
  updated_at: string;
}

export type EtchImpactSeverity = 'breaking' | 'beneficial' | 'informational';
export type EtchRewriteSource = 'deterministic_ast' | 'pivt_ai' | 'manual';
export type EtchValidationStatus = 'unvalidated' | 'passed' | 'failed' | 'skipped';
export type EtchApplyStatus = 'pending' | 'applied' | 'failed' | 'skipped' | 'rolled_back';

export interface EtchImpactItem {
  id: string;
  proposal_id: string;
  object_type: EtchMigrateSurface;
  object_id: string;
  sub_object_id: string;
  object_name: string;
  owner_id: string | null;
  impact_severity: EtchImpactSeverity;
  affected_fields: string[];
  original_query: string;
  proposed_query: string | null;
  rewrite_source: EtchRewriteSource | null;
  rewrite_rationale: string | null;
  validation_status: EtchValidationStatus;
  validation_report: EtchValidationReport | null;
  apply_status: EtchApplyStatus;
  applied_at: string | null;
  apply_error: string | null;
}

export interface EtchProposalListResponse {
  proposals: EtchChangeProposal[];
  total: number;
  pending_review_count: number;
}

export interface EtchProposalDetailResponse {
  proposal: EtchChangeProposal;
  items: EtchImpactItem[];
}

export interface EtchPreviewImpactRequest {
  parser_name: string;
  source_type?: string;
  candidate_yaml: string;
  samples?: string[];
}

export interface EtchPreviewImpactResponse {
  field_diff: EtchFieldDiff;
  items: EtchImpactItem[];
  breaking_count: number;
  beneficial_count: number;
}

export interface EtchMigrateProposalRequest {
  item_id?: string;
  use_pivt?: boolean;
}

/** A hunt a parser change skipped: only someone with access to every log source may change it. */
export interface EtchHuntLeftUnchanged {
  hunt_id: string;
  name: string;
  reason: string;
}

export interface EtchMigrateProposalResponse {
  proposal: EtchChangeProposal;
  items: EtchImpactItem[];
  all_breaking_validated: boolean;
  hunts_left_unchanged?: EtchHuntLeftUnchanged[];
}

export interface EtchUpdateImpactItemQueryRequest {
  proposed_query: string;
  proposed_required_fields?: string[];
}

export interface EtchUpdateImpactItemQueryResponse {
  item: EtchImpactItem;
}

export interface EtchApproveProposalRequest {
  apply_migrations?: boolean;
  force_promote_without_migrations?: boolean;
}

export interface EtchApproveProposalResponse {
  proposal: EtchChangeProposal;
  items: EtchImpactItem[];
  promoted: boolean;
  promoted_revision: number | null;
  hunts_left_unchanged?: EtchHuntLeftUnchanged[];
}

export interface EtchRejectProposalRequest {
  reason?: string;
}

export interface EtchRejectProposalResponse {
  proposal: EtchChangeProposal;
}

export interface EtchRollbackProposalRequest {
  reason?: string;
}

export interface EtchRollbackProposalResponse {
  proposal: EtchChangeProposal;
  items: EtchImpactItem[];
  rolled_back_items: number;
  items_failed?: number;
  parser_rolled_back: boolean;
  hunts_left_unchanged?: EtchHuntLeftUnchanged[];
}

export interface ForgeStatusResponse {
  mode?: string;
  active_backend: string;
  /** True when synthesis routes through the operator's configured meloD AI provider/model. */
  via_melod?: boolean;
  /** Operator-configured AI provider (from meloD / backend env), null/undefined in offline deterministic mode. */
  active_provider?: string | null;
  /** Operator-configured AI model identifier (never hardcoded in UI). */
  active_model?: string | null;
  /** Optional configured escalation/fallback model identifier. */
  fallback_model?: string | null;
  ocsf_version: string;
  auto_parsers_dir?: string | null;
  ingest_proxy_url?: string | null;
  ingest_nodes_configured?: number;
  ingest_nodes_healthy?: number;
  registry_generation: number;
  total_parsers_loaded: number;
  forge_profiles_loaded?: number;
  forge_profiles_revision?: string | null;
  quarantined_fingerprints: number;
  quarantined_events: number;
  /** Active DriftPolicy thresholds used to classify drift alerts. */
  drift_policy?: ForgeDriftPolicy | null;
  /** Optional per-fingerprint quarantine breakdown when exposed by live ingest. */
  quarantined_entries?: QuarantinedFingerprintEntry[];
  /** Postgres-persisted forged parsers with active/disabled status and current revision. */
  persisted_parsers?: PersistedForgedParser[];
  auto_forged_parsers: AutoForgedParserStatus[];
  drift_telemetry: ParserDriftSnapshot[];
  /** Live nano/etch automatic self-healing policy & daily telemetry. */
  auto_heal?: EtchAutoHealSettings | null;
}

export interface BackparseJobSnapshot {
  job_id: string;
  log_source_id: string;
  tenant_id: string;
  source_type: string;
  status: 'idle' | 'queued' | 'running' | 'completed' | 'cancelled' | 'failed' | string;
  segments_replaced: number;
  rows_scanned: number;
  rows_reparsed: number;
  rows_reclassified: number;
  remaining_segments: number;
  remaining_rows: number;
  initial_unparsed_segments: number;
  initial_unparsed_rows: number;
  started_at?: string | null;
  updated_at: string;
  finished_at?: string | null;
  error?: string | null;
}

export interface ForgeBackparseSummary {
  attempted: boolean;
  window_mins: number;
  rows_scanned: number;
  rows_reparsed: number;
  rows_reclassified: number;
  segments_replaced: number;
  older_unparsed_segments: number;
  older_unparsed_rows: number;
  duration_ms: number;
  error?: string | null;
  slow_job?: BackparseJobSnapshot | null;
}

export const logSourceBackparseQueryKey = (id: string) =>
  ['log-sources', 'backparse', id] as const;

export function isBackparseJobActive(status: string | null | undefined): boolean {
  return status === 'queued' || status === 'running';
}

export interface ForgePromoteRequest {
  yaml: string;
  source_hint?: string | null;
  fingerprint?: string | null;
  change_reason?: string | null;
  samples?: string[];
  min_entity_coverage?: number | null;
  /** Optional PostgreSQL log source ID (TypeID `lsrc_...` or UUID) to activate on promote. */
  log_source_id?: string | null;
  /** Automatically back-parse the last 20 minutes of unparsed `class_uid = 0` rows (default true server-side). */
  backparse_recent?: boolean;
  /** Start a throttled slow-lane job for all older unparsed `class_uid = 0` history (default false). */
  backparse_all_historical?: boolean;
}

export interface ForgePromoteResponse {
  promoted: boolean;
  persisted?: boolean;
  revision?: number | null;
  status?: string;
  parser_name: string;
  source_type?: string;
  ocsf_version?: string;
  tenant_id?: string;
  fingerprint?: string | null;
  change_reason?: string | null;
  generation?: number | null;
  hotswap_us: number;
  persisted_path?: string | null;
  fanout_nodes?: number;
  promoted_nodes?: number;
  sync_complete?: boolean;
  synced_nodes?: string[];
  failed_nodes?: NodeSyncFailure[];
  rejection_reason?: string | null;
  golden_total?: number;
  golden_passed?: number;
  golden_failures?: string[];
  verification?: ForgeVerificationReport;
  parser_yaml?: string;
  vrl_code?: string | null;
  log_source_activated?: boolean;
  log_source_id?: string | null;
  /** Why the parser is live but its log source did not change. */
  log_source_message?: string | null;
  backparse?: ForgeBackparseSummary | null;
}

export interface ForgeRevisionItem {
  revision: number;
  change_reason: string;
  created_by?: string | null;
  created_at: string;
  yaml_body: string;
  ir_json?: unknown;
}

export interface ForgeRevisionsResponse {
  parser_name: string;
  tenant_id: string;
  current_revision?: number | null;
  status?: string | null;
  revisions: ForgeRevisionItem[];
}

export interface ForgeRollbackRequest {
  revision?: number | null;
  change_reason?: string | null;
}

export interface ForgeRollbackResponse {
  rolled_back: boolean;
  persisted?: boolean;
  parser_name: string;
  tenant_id?: string;
  rolled_back_to_revision: number;
  revision: number;
  status: string;
  change_reason: string;
  generation?: number | null;
  hotswap_us?: number;
  sync_complete?: boolean;
  synced_nodes?: string[];
  failed_nodes?: NodeSyncFailure[];
  parser_yaml?: string;
}

export interface ForgeStatusUpdateRequest {
  status: 'active' | 'disabled';
}

export interface ForgeStatusUpdateResponse {
  parser_name: string;
  tenant_id?: string;
  status: 'active' | 'disabled' | string;
  current_revision?: number;
  persisted?: boolean;
  sync_complete?: boolean;
  synced_nodes?: string[];
  failed_nodes?: NodeSyncFailure[];
}

export interface ForgeDeleteResponse {
  deleted: boolean;
  persisted?: boolean;
  parser_name: string;
  tenant_id?: string;
  archived_revision?: number | null;
  previous_revision?: number | null;
  sync_complete?: boolean;
  synced_nodes?: string[];
  failed_nodes?: NodeSyncFailure[];
}

export type ForgeSampleMode = 'all' | 'unmatched' | 'drifted';

export interface ForgeShapeSummary {
  shape_hash: string;
  shape_label: string;
  total_count: number;
  unmatched_count: number;
  drifted_count: number;
  exemplar_count: number;
  first_seen_ms: number;
  last_seen_ms: number;
}

export interface ForgeLiveSamplesResponse {
  source_type: string;
  mode: ForgeSampleMode | string;
  source: 'live_catalog' | 'storage_fallback' | 'empty' | string;
  total_shapes_seen: number;
  unmatched_shapes_seen: number;
  samples: string[];
  shapes: ForgeShapeSummary[];
}

export interface ForgeLiveSamplesParams {
  source_type: string;
  log_source_id?: string | null;
  mode?: ForgeSampleMode;
  limit?: number;
}

export function buildForgeLiveSamplesUrl(params: ForgeLiveSamplesParams): string {
  const query = new URLSearchParams();
  if (params.source_type.trim()) {
    query.set('source_type', params.source_type.trim());
  }
  if (params.log_source_id && params.log_source_id.trim()) {
    query.set('log_source_id', params.log_source_id.trim());
  }
  if (params.mode) {
    query.set('mode', params.mode);
  }
  if (params.limit !== undefined) {
    query.set('limit', String(params.limit));
  }
  const qs = query.toString();
  return qs ? `/api/parsers/forge/samples?${qs}` : '/api/parsers/forge/samples';
}

export interface ForgeProfileRequest {
  samples: string[];
}

export interface ForgeProfileResponse {
  ocsf_version: string;
  profile: ForgeFeedProfile;
}

export type ForgeMergeMode = 'auto' | 'additive' | 'replace';

export interface ForgeSynthRequest {
  samples: string[];
  source_hint?: string | null;
  // Tenant scope is strictly derived server-side from AuthContext (never client-supplied).
  fingerprint?: string | null;
  promote?: boolean;
  /** Optional synthesis mode override (e.g. `'offline'` or `'auto'`). */
  provider?: string | null;
  max_rounds?: number | null;
  /** Optional PostgreSQL log source ID (TypeID `lsrc_...` or UUID) to activate on promote. */
  log_source_id?: string | null;
  /** Automatically back-parse the last 20 minutes of unparsed `class_uid = 0` rows when promoted. */
  backparse_recent?: boolean;
  /** Start a throttled slow-lane job for all older unparsed `class_uid = 0` history when promoted. */
  backparse_all_historical?: boolean;
  /** Evolution mode when an active forged parser already exists (`'auto'` additive default, `'additive'`, or `'replace'`). */
  merge_mode?: ForgeMergeMode;
}

export interface ForgeSynthResponse {
  promoted: boolean;
  persisted?: boolean;
  revision?: number | null;
  status?: string;
  parser_name: string;
  source_type: string;
  ocsf_version: string;
  tenant_id: string;
  fingerprint: string;
  backend_used: string;
  rounds_used: number;
  generation?: number | null;
  hotswap_us: number;
  persisted_path?: string | null;
  fanout_nodes?: number;
  promoted_nodes?: number;
  sync_complete?: boolean;
  synced_nodes?: string[];
  failed_nodes?: NodeSyncFailure[];
  rejection_reason?: string | null;
  diagnostics: ForgeDiagnostic[];
  verification: ForgeVerificationReport;
  parser_vrl: string;
  parser_yaml: string;
  /** Declarative Easy Mode IR returned by synthesis for visual/recipe editing. */
  ir?: ForgeParserIr | null;
  /** Concise human-readable Recipe YAML matching `ir`. */
  recipe_yaml?: string | null;
  vrl_code?: string | null;
  log_source_activated?: boolean;
  log_source_id?: string | null;
  /** Why the parser is live but its log source did not change. */
  log_source_message?: string | null;
  backparse?: ForgeBackparseSummary | null;
  /** Additive evolution telemetry (`'create' | 'additive' | 'replace'`). */
  evolution_mode?: 'create' | 'additive' | 'replace' | string;
  prior_revision?: number | null;
  branches_before?: number;
  branches_after?: number;
  branches_added?: number;
  fields_added?: number;
  golden_total?: number;
  golden_passed?: number;
}

export interface ForgeValidateRequest {
  parser_yaml: string;
  samples?: string[];
  min_entity_coverage?: number | null;
}

export interface ForgeValidateResponse {
  parser_name: string;
  ocsf_version: string;
  passed: boolean;
  golden_total: number;
  golden_passed: number;
  golden_failures: string[];
  verification: ForgeVerificationReport;
}

export interface ForgeRepairRequest {
  existing_yaml?: string | null;
  parser_name?: string | null;
  drifted_samples?: string[];
  // Tenant scope is strictly derived server-side from AuthContext (never client-supplied).
  fingerprint?: string | null;
  promote?: boolean;
  provider?: string | null;
  max_rounds?: number | null;
}

export interface ForgeRepairResponse {
  parser_name: string;
  drift_detected: boolean;
  repair_attempted: boolean;
  promotion_allowed: boolean;
  promoted_v2: boolean;
  persisted?: boolean;
  revision?: number | null;
  v1_kept_live: boolean;
  generation?: number | null;
  hotswap_us: number;
  persisted_path?: string | null;
  fanout_nodes?: number;
  promoted_nodes?: number;
  sync_complete?: boolean;
  synced_nodes?: string[];
  failed_nodes?: NodeSyncFailure[];
  blocked_reason?: string | null;
  golden_total: number;
  golden_passed: number;
  branches_before?: number;
  branches_after?: number;
  branches_added?: number;
  fields_added?: number;
  regression_errors: string[];
  backend_used?: string | null;
  verification?: ForgeVerificationReport | null;
  repaired_yaml?: string | null;
}

export interface ForgeProfileSummary {
  id: string;
  display_name: string;
  vendor?: string | null;
  product?: string | null;
  description?: string | null;
  class_uid: number;
  bindings_count: number;
  has_extract_regex: boolean;
  source: 'builtin' | 'remote_sync' | 'local_file' | string;
  digest: string;
}

export interface ForgeProfilesListResponse {
  revision: string;
  loaded_at_ms: number;
  total: number;
  source_url?: string | null;
  default_sync_url: string;
  profiles_dir: string;
  profiles: ForgeProfileSummary[];
}

export interface ForgeProfilesSyncRequest {
  url?: string | null;
  branch?: string | null;
  path?: string | null;
  local_only?: boolean;
}

export interface ForgeProfilesSyncResponse extends ForgeProfilesListResponse {
  synced: boolean;
  mode: 'remote_sync' | 'local_reload' | string;
  persisted_bundle?: string | null;
  synced_nodes: string[];
  failed_nodes: NodeSyncFailure[];
  sync_complete: boolean;
}

export type ForgeHostPortPart = 'host' | 'port';
export type ForgeHashAlgo = 'md5' | 'sha1' | 'sha256' | 'sha512';

export type ForgeTransformOp =
  | { op: 'path'; segments: string[] }
  | { op: 'coalesce'; paths: string[][] }
  | { op: 'constant'; value: unknown }
  | { op: 'lowercase'; input: ForgeTransformOp }
  | { op: 'uppercase'; input: ForgeTransformOp }
  | { op: 'to_int'; input: ForgeTransformOp }
  | { op: 'to_float'; input: ForgeTransformOp }
  | { op: 'to_bool'; input: ForgeTransformOp }
  | { op: 'to_string'; input: ForgeTransformOp }
  | { op: 'wrap_array'; input: ForgeTransformOp }
  | { op: 'split_host_port'; input: ForgeTransformOp; part: ForgeHostPortPart }
  | { op: 'split_index'; input: ForgeTransformOp; delim: string; index: number }
  | { op: 'basename'; input: ForgeTransformOp }
  | { op: 'regex_extract'; input: ForgeTransformOp; pattern: string; group: string }
  | { op: 'parse_timestamp'; input: ForgeTransformOp; format_hint?: string | null }
  | { op: 'kv_hash_extract'; input: ForgeTransformOp; algo: ForgeHashAlgo }
  | { op: 'enum_map'; input: ForgeTransformOp; table: Record<string, unknown>; default: unknown }
  | { op: 'ip_guard'; input: ForgeTransformOp }
  | { op: 'hostname_guard'; input: ForgeTransformOp }
  | { op: 'hash_entry_array'; input: ForgeTransformOp; algo: ForgeHashAlgo }
  | { op: 'concat'; parts: ForgeTransformOp[]; separator?: string }
  | { op: 'object'; fields: Record<string, ForgeTransformOp> }
  | { op: 'object_array'; fields: Record<string, ForgeTransformOp> }
  | {
      op: 'kv_array_lookup';
      array_path: string[];
      key_field: string;
      key_value: string;
      value_field: string;
    };

export interface ForgeFieldBinding {
  target_path: string;
  transform: ForgeTransformOp;
  omit_if_empty?: boolean;
}

export type ForgeActivityRule =
  | { kind: 'constant'; activity_id: number; activity_name: string }
  | {
      kind: 'mapped';
      source: ForgeTransformOp;
      cases: Record<string, [number, string]>;
      default_id: number;
      default_name: string;
    };

export interface ForgeStatusRule {
  source: ForgeTransformOp;
  failure_values?: string[];
  success_values?: string[];
  emit_disposition?: boolean;
}

export interface ForgeNamedRegexRule {
  name: string;
  pattern: string;
}

export interface ForgeFramingSpec {
  envelope: ForgeEnvelopeKind;
  format: { kind: 'csv'; headers: string[] } | { kind: string };
  regex_templates?: ForgeNamedRegexRule[];
}

export type ForgeBranchMatch =
  | { kind: 'equals'; value: string; field_path?: string[] | null }
  | { kind: 'equals_any'; values: string[]; field_path?: string[] | null }
  | { kind: 'starts_with'; prefix: string; field_path?: string[] | null }
  | { kind: 'regex_match'; pattern: string; field_path?: string[] | null };

export interface ForgeBranchSpec {
  name: string;
  match_values?: string[];
  match_conditions?: ForgeBranchMatch[];
  class_uid: number;
  class_name: string;
  category_uid: number;
  category_name: string;
  activity: ForgeActivityRule;
  time?: ForgeTransformOp | null;
  status?: ForgeStatusRule | null;
  severity_source?: ForgeTransformOp | null;
  bindings: ForgeFieldBinding[];
  explicit_profiles?: string[];
}

export interface ForgeRouterSpec {
  discriminator_path?: string[] | null;
  branches: ForgeBranchSpec[];
}

export interface ForgeGoldenSample {
  raw: string;
  expect_class_uid: number;
  expect_activity_id?: number | null;
}

export interface ForgeParserIr {
  parser_name: string;
  source_type: string;
  vendor_name: string;
  product_name: string;
  ocsf_version: string;
  framing: ForgeFramingSpec;
  router: ForgeRouterSpec;
  golden_samples?: ForgeGoldenSample[];
}

export interface OcsfNormalizeReport {
  derived_fields: string[];
  cast_fields: string[];
  spilled_to_unmapped: string[];
  dropped_sentinels: string[];
  added_profiles: string[];
}

export interface ForgeCompileIrRequest {
  ir?: ForgeParserIr | null;
  recipe_yaml?: string | null;
  samples?: string[];
  ocsf_auto_normalize?: boolean;
  min_entity_coverage?: number | null;
}

export interface ForgeCompileIrPreview {
  raw: string;
  ocsf: Record<string, unknown> | null;
  normalization: OcsfNormalizeReport | null;
  error: string | null;
}

export interface ForgeCompileIrResponse {
  ir: ForgeParserIr;
  recipe_yaml: string;
  parser_vrl: string;
  parser_yaml: string;
  ocsf_auto_normalize: boolean;
  ocsf_version: string;
  verification: ForgeVerificationReport | null;
  previews: ForgeCompileIrPreview[];
}

export interface ForgeSchemaActivity {
  id: number;
  name: string;
}

export interface ForgeSchemaClassSummary {
  class_uid: number;
  class_name: string;
  category_uid: number;
  category_name: string;
  activities: ForgeSchemaActivity[];
}

export interface ForgeSchemaCatalogResponse {
  ocsf_version: string;
  classes: ForgeSchemaClassSummary[];
  envelopes: string[];
  formats: string[];
  transforms: string[];
}

export interface ForgeSchemaFieldInfo {
  path: string;
  type_name: string;
  requirement: string;
  is_array: boolean;
  profiles: string[];
  sibling?: string | null;
  enum_values?: Record<string, string> | null;
}

export interface ForgeClassSchemaResponse {
  ocsf_version: string;
  class_uid: number;
  class_name: string;
  category_uid: number;
  category_name: string;
  activities: ForgeSchemaActivity[];
  required_attributes: string[];
  fields: ForgeSchemaFieldInfo[];
}

/** Format a proposal trigger kind into a concise human label. */
export function formatEtchProposalTrigger(trigger: string): string {
  switch (trigger) {
    case 'auto_heal_drift':
      return 'Auto-heal drift';
    case 'auto_heal_quarantine':
      return 'Auto-heal quarantine';
    case 'manual_repair':
      return 'Manual repair';
    case 'manual_promote':
      return 'Manual promote';
    default:
      return trigger.replace(/_/g, ' ');
  }
}

/**
 * Format the active `ocsf-forge` synthesis backend without hardcoding any LLM vendor/model names.
 */
export function formatForgeProviderSummary(status: Pick<
  ForgeStatusResponse,
  'via_melod' | 'active_provider' | 'active_model' | 'active_backend'
>): { modeLabel: string; detail: string; isOffline: boolean } {
  const provider = status.active_provider?.trim() || null;
  const model = status.active_model?.trim() || null;
  const backend = status.active_backend?.trim() || 'deterministic';
  const lower = backend.toLowerCase();

  if (
    provider?.toLowerCase() === 'nano_included' ||
    model?.toLowerCase().startsWith('nano_included') ||
    lower.includes('nano_included')
  ) {
    return {
      modeLabel: 'Included pivt (AI)',
      detail: 'Search & etch',
      isOffline: false,
    };
  }

  if (status.via_melod) {
    const target = [provider, model].filter(Boolean).join(' / ') || backend;
    return {
      modeLabel: 'pivt routing',
      detail: target,
      isOffline: false,
    };
  }

  if (provider || model) {
    const target = [provider, model].filter(Boolean).join(' / ');
    const isOffline = provider?.toLowerCase() === 'offline' || provider?.toLowerCase() === 'deterministic';
    return {
      modeLabel: isOffline ? 'Offline deterministic' : 'Configured provider',
      detail: target,
      isOffline,
    };
  }

  const isOffline = lower.includes('deterministic') || lower.includes('offline');
  return {
    modeLabel: isOffline ? 'Offline deterministic' : 'Active backend',
    detail: backend,
    isOffline,
  };
}

export interface ForgeDraftSelection {
  winner: ForgeSynthResponse;
  keptOffline: boolean;
  notice: string | null;
}

function hasNonBaseClass(report: ForgeVerificationReport): boolean {
  return Object.entries(report.class_uid_distribution ?? {}).some(
    ([uid, count]) => Number(uid) > 0 && count > 0,
  );
}

function countPassedGates(report: ForgeVerificationReport): number {
  return (
    Number(report.gate1_compile_ok) +
    Number(report.gate2_runtime_ok) +
    Number(report.gate3_contract_ok) +
    Number(report.gate4_linter_ok) +
    Number(report.gate5_coverage_ok)
  );
}

export const FORGE_OFFLINE_AUTO_ACCEPT_COVERAGE = 0.9;
export const FORGE_OFFLINE_AUTO_ACCEPT_HIGH_COVERAGE = 0.95;
export const FORGE_OFFLINE_AUTO_ACCEPT_MAX_UNMAPPED = 0.3;

/**
 * Returns true when Stage 1 deterministic offline synthesis already produced a
 * high-confidence, 5-Gate-passing parser (100% samples parsed into a specific
 * non-Base-Event OCSF class, and either >=95% weighted entity coverage or >=90%
 * coverage with <=30% unmapped fields). In this regime, auto-running `pivt` adds
 * latency and token spend with minimal upside, so we auto-accept immediately and
 * expose an optional "Refine with pivt" button instead.
 */
export function shouldSkipAutoPivtUpgrade(
  offlinePreview: ForgeSynthResponse | null,
): boolean {
  if (!offlinePreview) return false;
  const v = offlinePreview.verification;
  if (!v.passed) return false;
  if (v.samples_tested > 0 && v.samples_parsed_ok < v.samples_tested) return false;
  if (!hasNonBaseClass(v)) return false;
  if (v.entity_coverage_score >= FORGE_OFFLINE_AUTO_ACCEPT_HIGH_COVERAGE) return true;
  return (
    v.entity_coverage_score >= FORGE_OFFLINE_AUTO_ACCEPT_COVERAGE &&
    v.unmapped_ratio <= FORGE_OFFLINE_AUTO_ACCEPT_MAX_UNMAPPED
  );
}

/**
 * Select the stronger parser between Stage 1 (deterministic offline) and Stage 2
 * (pivt AI) so AI synthesis can never regress a passing or higher-coverage
 * deterministic offline parser.
 */
export function selectBestForgeDraft(
  offlinePreview: ForgeSynthResponse | null,
  aiResult: ForgeSynthResponse,
): ForgeDraftSelection {
  if (!offlinePreview) {
    return { winner: aiResult, keptOffline: false, notice: null };
  }

  const off = offlinePreview.verification;
  const ai = aiResult.verification;
  const offPct = `${(off.entity_coverage_score * 100).toFixed(1)}%`;
  const aiPct = `${(ai.entity_coverage_score * 100).toFixed(1)}%`;

  // 1. Never regress a passing offline preview into a failing AI draft.
  if (off.passed && !ai.passed) {
    const reason =
      aiResult.rejection_reason || ai.errors[0]?.message || '5-Gate check did not pass';
    return {
      winner: offlinePreview,
      keptOffline: true,
      notice: `pivt draft did not pass 5-Gate check (${reason}) — keeping passing deterministic offline parser (${offPct} coverage).`,
    };
  }
  if (!off.passed && ai.passed) {
    return { winner: aiResult, keptOffline: false, notice: null };
  }

  // 2. Both passed all 5 gates: preserve offline when it parses more samples,
  //    avoids Base Event fallback, or achieves materially higher coverage (>1pp).
  if (off.passed && ai.passed) {
    if (off.samples_parsed_ok > ai.samples_parsed_ok) {
      return {
        winner: offlinePreview,
        keptOffline: true,
        notice: `Deterministic offline parser parsed ${off.samples_parsed_ok}/${off.samples_tested} samples vs pivt ${ai.samples_parsed_ok}/${ai.samples_tested} — keeping offline parser.`,
      };
    }
    if (ai.samples_parsed_ok > off.samples_parsed_ok) {
      return { winner: aiResult, keptOffline: false, notice: null };
    }

    const offNonBase = hasNonBaseClass(off);
    const aiNonBase = hasNonBaseClass(ai);
    if (offNonBase && !aiNonBase) {
      return {
        winner: offlinePreview,
        keptOffline: true,
        notice: `Deterministic offline parser mapped a specific OCSF class while pivt fell back to Base Event — keeping offline parser (${offPct} coverage).`,
      };
    }
    if (aiNonBase && !offNonBase) {
      return { winner: aiResult, keptOffline: false, notice: null };
    }

    if (off.entity_coverage_score > ai.entity_coverage_score + 0.01) {
      return {
        winner: offlinePreview,
        keptOffline: true,
        notice: `Deterministic offline parser achieved higher coverage (${offPct} vs pivt ${aiPct}) — keeping offline parser.`,
      };
    }

    return { winner: aiResult, keptOffline: false, notice: null };
  }

  // 3. Neither passed all 5 gates: keep whichever made more progress.
  const offGates = countPassedGates(off);
  const aiGates = countPassedGates(ai);
  if (
    offGates > aiGates ||
    (offGates === aiGates && off.samples_parsed_ok > ai.samples_parsed_ok) ||
    (offGates === aiGates &&
      off.samples_parsed_ok === ai.samples_parsed_ok &&
      off.entity_coverage_score > ai.entity_coverage_score + 0.01)
  ) {
    return {
      winner: offlinePreview,
      keptOffline: true,
      notice: `Deterministic offline draft scored higher (${offGates}/5 gates, ${offPct} coverage vs pivt ${aiGates}/5, ${aiPct}) — keeping offline draft.`,
    };
  }

  return { winner: aiResult, keptOffline: false, notice: null };
}

/**
 * Fetch zero-scan stratified live raw log samples across all observed event shapes
 * for a source via `GET /api/parsers/forge/samples` (`NAN-6207`).
 */
export async function fetchForgeLiveSamples(
  params: ForgeLiveSamplesParams,
  opts?: { signal?: AbortSignal },
): Promise<ForgeLiveSamplesResponse> {
  const { api } = await import('./index');
  return api.parsersForge.samples(params, opts);
}

export class ParsersForgeApi {
  constructor(
    private request: <T>(
      endpoint: string,
      options?: RequestInit,
      opts?: { timeoutMs?: number; signal?: AbortSignal },
    ) => Promise<T>,
  ) {}

  async status(opts?: { includeSamples?: boolean }): Promise<ForgeStatusResponse> {
    const suffix = opts?.includeSamples === false ? '?include_samples=false' : '';
    return this.request(`/api/parsers/forge/status${suffix}`);
  }

  async samples(
    params: ForgeLiveSamplesParams,
    opts?: { signal?: AbortSignal },
  ): Promise<ForgeLiveSamplesResponse> {
    return this.request(
      buildForgeLiveSamplesUrl(params),
      undefined,
      opts?.signal ? { signal: opts.signal } : undefined,
    );
  }

  async profile(req: ForgeProfileRequest): Promise<ForgeProfileResponse> {
    return this.request('/api/parsers/forge/profile', {
      method: 'POST',
      body: JSON.stringify(req),
    });
  }

  async compileIr(req: ForgeCompileIrRequest): Promise<ForgeCompileIrResponse> {
    const payload: ForgeCompileIrRequest = {
      ...(req.ir !== undefined && req.ir !== null ? { ir: req.ir } : {}),
      ...(req.recipe_yaml !== undefined && req.recipe_yaml !== null ? { recipe_yaml: req.recipe_yaml } : {}),
      ...(req.samples !== undefined ? { samples: req.samples } : {}),
      ...(req.ocsf_auto_normalize !== undefined ? { ocsf_auto_normalize: req.ocsf_auto_normalize } : {}),
      ...(req.min_entity_coverage !== undefined ? { min_entity_coverage: req.min_entity_coverage } : {}),
    };
    return this.request('/api/parsers/forge/compile-ir', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  async schemaCatalog(): Promise<ForgeSchemaCatalogResponse> {
    return this.request('/api/parsers/forge/schema');
  }

  async classSchema(classUid: number): Promise<ForgeClassSchemaResponse> {
    return this.request(`/api/parsers/forge/schema?class_uid=${encodeURIComponent(String(classUid))}`);
  }

  async synth(
    req: ForgeSynthRequest,
    opts?: AsyncJobCallOptions,
  ): Promise<ForgeSynthResponse> {
    const payload: ForgeSynthRequest = {
      samples: req.samples,
      ...(req.source_hint !== undefined ? { source_hint: req.source_hint } : {}),
      ...(req.fingerprint !== undefined ? { fingerprint: req.fingerprint } : {}),
      ...(req.promote !== undefined ? { promote: req.promote } : {}),
      ...(req.provider !== undefined ? { provider: req.provider } : {}),
      ...(req.max_rounds !== undefined ? { max_rounds: req.max_rounds } : {}),
      ...(req.log_source_id !== undefined ? { log_source_id: req.log_source_id } : {}),
      ...(req.backparse_recent !== undefined ? { backparse_recent: req.backparse_recent } : {}),
      ...(req.backparse_all_historical !== undefined
        ? { backparse_all_historical: req.backparse_all_historical }
        : {}),
      ...(req.merge_mode !== undefined ? { merge_mode: req.merge_mode } : {}),
    };
    const started = await this.request<ForgeSynthResponse | AsyncJobStartResponse>(
      '/api/parsers/forge/synth',
      {
        method: 'POST',
        headers: { Prefer: 'respond-async' },
        body: JSON.stringify(payload),
      },
      // Backend FORGE_SYNTH_TIMEOUT_SECS is 180s; give the client 200s for legacy sync fallback.
      opts?.signal ? { timeoutMs: 200_000, signal: opts.signal } : { timeoutMs: 200_000 },
    );
    return pollAsyncJob<ForgeSynthResponse>(
      started,
      (jobId) => `/api/parsers/forge/jobs/${encodeURIComponent(jobId)}`,
      this.request,
      {
        ...opts,
        failureMessage: 'Parser synthesis failed',
      },
    );
  }

  async validate(req: ForgeValidateRequest): Promise<ForgeValidateResponse> {
    return this.request('/api/parsers/forge/validate', {
      method: 'POST',
      body: JSON.stringify(req),
    });
  }

  async repair(
    req: ForgeRepairRequest,
    opts?: AsyncJobCallOptions,
  ): Promise<ForgeRepairResponse> {
    const payload: ForgeRepairRequest = {
      ...(req.existing_yaml !== undefined ? { existing_yaml: req.existing_yaml } : {}),
      ...(req.parser_name !== undefined ? { parser_name: req.parser_name } : {}),
      ...(req.drifted_samples !== undefined ? { drifted_samples: req.drifted_samples } : {}),
      ...(req.fingerprint !== undefined ? { fingerprint: req.fingerprint } : {}),
      ...(req.promote !== undefined ? { promote: req.promote } : {}),
      ...(req.provider !== undefined ? { provider: req.provider } : {}),
      ...(req.max_rounds !== undefined ? { max_rounds: req.max_rounds } : {}),
    };
    const started = await this.request<ForgeRepairResponse | AsyncJobStartResponse>(
      '/api/parsers/forge/repair',
      {
        method: 'POST',
        headers: { Prefer: 'respond-async' },
        body: JSON.stringify(payload),
      },
      // Match backend FORGE_SYNTH_TIMEOUT_SECS (180s) with 20s transport headroom for legacy sync fallback.
      opts?.signal ? { timeoutMs: 200_000, signal: opts.signal } : { timeoutMs: 200_000 },
    );
    return pollAsyncJob<ForgeRepairResponse>(
      started,
      (jobId) => `/api/parsers/forge/jobs/${encodeURIComponent(jobId)}`,
      this.request,
      {
        ...opts,
        failureMessage: 'Drift repair failed',
      },
    );
  }

  async promote(req: ForgePromoteRequest): Promise<ForgePromoteResponse> {
    const payload: ForgePromoteRequest = {
      yaml: req.yaml,
      ...(req.source_hint !== undefined ? { source_hint: req.source_hint } : {}),
      ...(req.fingerprint !== undefined ? { fingerprint: req.fingerprint } : {}),
      ...(req.change_reason !== undefined ? { change_reason: req.change_reason } : {}),
      ...(req.samples !== undefined ? { samples: req.samples } : {}),
      ...(req.min_entity_coverage !== undefined ? { min_entity_coverage: req.min_entity_coverage } : {}),
      ...(req.log_source_id !== undefined ? { log_source_id: req.log_source_id } : {}),
      ...(req.backparse_recent !== undefined ? { backparse_recent: req.backparse_recent } : {}),
      ...(req.backparse_all_historical !== undefined
        ? { backparse_all_historical: req.backparse_all_historical }
        : {}),
    };
    return this.request('/api/parsers/forge/promote', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  async revisions(name: string): Promise<ForgeRevisionsResponse> {
    return this.request(`/api/parsers/forge/${encodeURIComponent(name)}/revisions`);
  }

  async rollback(name: string, req: ForgeRollbackRequest = {}): Promise<ForgeRollbackResponse> {
    const payload: ForgeRollbackRequest = {
      ...(req.revision !== undefined ? { revision: req.revision } : {}),
      ...(req.change_reason !== undefined ? { change_reason: req.change_reason } : {}),
    };
    return this.request(`/api/parsers/forge/${encodeURIComponent(name)}/rollback`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  async updateStatus(name: string, req: ForgeStatusUpdateRequest): Promise<ForgeStatusUpdateResponse> {
    return this.request(`/api/parsers/forge/${encodeURIComponent(name)}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ status: req.status }),
    });
  }

  async deleteParser(name: string): Promise<ForgeDeleteResponse> {
    return this.request(`/api/parsers/forge/${encodeURIComponent(name)}`, {
      method: 'DELETE',
    });
  }

  async listProfiles(): Promise<ForgeProfilesListResponse> {
    return this.request('/api/parsers/forge/profiles');
  }

  async syncProfiles(req: ForgeProfilesSyncRequest = {}): Promise<ForgeProfilesSyncResponse> {
    const payload: ForgeProfilesSyncRequest = {
      ...(req.url !== undefined ? { url: req.url } : {}),
      ...(req.branch !== undefined ? { branch: req.branch } : {}),
      ...(req.path !== undefined ? { path: req.path } : {}),
      ...(req.local_only !== undefined ? { local_only: req.local_only } : {}),
    };
    return this.request('/api/parsers/forge/profiles/sync', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  async getAutoHealSettings(): Promise<EtchAutoHealSettings> {
    return this.request('/api/settings/etch-auto-heal');
  }

  async updateAutoHealSettings(req: UpdateEtchAutoHealSettingsRequest): Promise<EtchAutoHealSettings> {
    return this.request('/api/settings/etch-auto-heal', {
      method: 'PUT',
      body: JSON.stringify(req),
    });
  }

  async listProposals(params?: {
    status?: string;
    parser_name?: string;
    limit?: number;
  }): Promise<EtchProposalListResponse> {
    const query = new URLSearchParams();
    if (params?.status) query.set('status', params.status);
    if (params?.parser_name) query.set('parser_name', params.parser_name);
    if (params?.limit !== undefined) query.set('limit', String(params.limit));
    const qs = query.toString();
    return this.request(qs ? `/api/parsers/forge/proposals?${qs}` : '/api/parsers/forge/proposals');
  }

  async getProposal(id: string): Promise<EtchProposalDetailResponse> {
    return this.request(`/api/parsers/forge/proposals/${encodeURIComponent(id)}`);
  }

  async previewProposalImpact(body: EtchPreviewImpactRequest): Promise<EtchPreviewImpactResponse> {
    return this.request('/api/parsers/forge/proposals/preview', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  async migrateProposal(
    id: string,
    body: EtchMigrateProposalRequest = {},
    opts?: AsyncJobCallOptions,
  ): Promise<EtchMigrateProposalResponse> {
    const payload: EtchMigrateProposalRequest = {
      ...(body.item_id !== undefined ? { item_id: body.item_id } : {}),
      ...(body.use_pivt !== undefined ? { use_pivt: body.use_pivt } : {}),
    };
    const started = await this.request<EtchMigrateProposalResponse | AsyncJobStartResponse>(
      `/api/parsers/forge/proposals/${encodeURIComponent(id)}/migrate`,
      {
        method: 'POST',
        headers: { Prefer: 'respond-async' },
        body: JSON.stringify(payload),
      },
      opts?.signal ? { timeoutMs: 200_000, signal: opts.signal } : { timeoutMs: 200_000 },
    );
    return pollAsyncJob<EtchMigrateProposalResponse>(
      started,
      (jobId) => `/api/parsers/forge/jobs/${encodeURIComponent(jobId)}`,
      this.request,
      {
        ...opts,
        failureMessage: 'Query migration failed',
      },
    );
  }

  async updateImpactItemQuery(
    proposalId: string,
    itemId: string,
    body: EtchUpdateImpactItemQueryRequest,
  ): Promise<EtchUpdateImpactItemQueryResponse> {
    return this.request(
      `/api/parsers/forge/proposals/${encodeURIComponent(proposalId)}/items/${encodeURIComponent(itemId)}`,
      {
        method: 'PUT',
        body: JSON.stringify(body),
      },
    );
  }

  async approveProposal(
    id: string,
    body: EtchApproveProposalRequest = {},
  ): Promise<EtchApproveProposalResponse> {
    const payload: EtchApproveProposalRequest = {
      ...(body.apply_migrations !== undefined ? { apply_migrations: body.apply_migrations } : {}),
      ...(body.force_promote_without_migrations !== undefined
        ? { force_promote_without_migrations: body.force_promote_without_migrations }
        : {}),
    };
    return this.request(`/api/parsers/forge/proposals/${encodeURIComponent(id)}/approve`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  async rejectProposal(
    id: string,
    body: EtchRejectProposalRequest = {},
  ): Promise<EtchRejectProposalResponse> {
    const payload: EtchRejectProposalRequest = {
      ...(body.reason !== undefined ? { reason: body.reason } : {}),
    };
    return this.request(`/api/parsers/forge/proposals/${encodeURIComponent(id)}/reject`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  async rollbackProposal(
    id: string,
    body: EtchRollbackProposalRequest = {},
  ): Promise<EtchRollbackProposalResponse> {
    const payload: EtchRollbackProposalRequest = {
      ...(body.reason !== undefined ? { reason: body.reason } : {}),
    };
    return this.request(`/api/parsers/forge/proposals/${encodeURIComponent(id)}/rollback`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }
}

/**
 * Historical slow-lane back-parse jobs for a log source (NAN-6107).
 *
 * Wired to `GET|POST|DELETE /api/log-sources/:id/backparse` on `nanosiem-api`.
 */
export class LogSourceBackparseApi {
  constructor(
    private request: <T>(endpoint: string, options?: RequestInit, opts?: { timeoutMs?: number }) => Promise<T>,
  ) {}

  async getStatus(id: string): Promise<BackparseJobSnapshot> {
    return this.request<BackparseJobSnapshot>(
      `/api/log-sources/${encodeURIComponent(id)}/backparse`,
    );
  }

  async start(id: string): Promise<BackparseJobSnapshot> {
    return this.request<BackparseJobSnapshot>(
      `/api/log-sources/${encodeURIComponent(id)}/backparse`,
      { method: 'POST' },
    );
  }

  async cancel(id: string): Promise<BackparseJobSnapshot> {
    return this.request<BackparseJobSnapshot>(
      `/api/log-sources/${encodeURIComponent(id)}/backparse`,
      { method: 'DELETE' },
    );
  }
}

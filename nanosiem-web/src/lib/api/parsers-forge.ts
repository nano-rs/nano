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
  first_seen_ms?: number | null;
  last_seen_ms?: number | null;
  source_hint?: string | null;
}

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
}

export interface UpdateEtchAutoHealSettingsRequest {
  enabled?: boolean;
  use_ai_provider?: boolean;
  max_heals_per_day?: number;
  min_quarantine_samples?: number;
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

export interface ForgeProfileRequest {
  samples: string[];
}

export interface ForgeProfileResponse {
  ocsf_version: string;
  profile: ForgeFeedProfile;
}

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
  vrl_code?: string | null;
  log_source_activated?: boolean;
  log_source_id?: string | null;
  backparse?: ForgeBackparseSummary | null;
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

export class ParsersForgeApi {
  constructor(
    private request: <T>(endpoint: string, options?: RequestInit, opts?: { timeoutMs?: number }) => Promise<T>,
  ) {}

  async status(): Promise<ForgeStatusResponse> {
    return this.request('/api/parsers/forge/status');
  }

  async profile(req: ForgeProfileRequest): Promise<ForgeProfileResponse> {
    return this.request('/api/parsers/forge/profile', {
      method: 'POST',
      body: JSON.stringify(req),
    });
  }

  async synth(req: ForgeSynthRequest): Promise<ForgeSynthResponse> {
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
    };
    return this.request(
      '/api/parsers/forge/synth',
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
      // Backend FORGE_SYNTH_TIMEOUT_SECS is 180s; give the client 200s so it never
      // aborts an in-flight multi-round AI synthesis before the server responds.
      { timeoutMs: 200_000 },
    );
  }

  async validate(req: ForgeValidateRequest): Promise<ForgeValidateResponse> {
    return this.request('/api/parsers/forge/validate', {
      method: 'POST',
      body: JSON.stringify(req),
    });
  }

  async repair(req: ForgeRepairRequest): Promise<ForgeRepairResponse> {
    const payload: ForgeRepairRequest = {
      ...(req.existing_yaml !== undefined ? { existing_yaml: req.existing_yaml } : {}),
      ...(req.parser_name !== undefined ? { parser_name: req.parser_name } : {}),
      ...(req.drifted_samples !== undefined ? { drifted_samples: req.drifted_samples } : {}),
      ...(req.fingerprint !== undefined ? { fingerprint: req.fingerprint } : {}),
      ...(req.promote !== undefined ? { promote: req.promote } : {}),
      ...(req.provider !== undefined ? { provider: req.provider } : {}),
      ...(req.max_rounds !== undefined ? { max_rounds: req.max_rounds } : {}),
    };
    return this.request(
      '/api/parsers/forge/repair',
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
      // Match backend FORGE_SYNTH_TIMEOUT_SECS (180s) with 20s transport headroom.
      { timeoutMs: 200_000 },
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

// SPDX-License-Identifier: AGPL-3.0-or-later

// Open-edition stub for systemUpdatesApi. Self-hosted UI self-upgrades are
// enterprise-only (NAN-6458); `/api/system/updates/*` does not exist on open
// builds and no nav entry, banner, or route calls it there.
//
// Exports every wire DTO type mirrored from `src/enterprise/api/system-updates.ts`
// so `tsc -b` succeeds in the stripped open-core mirror (`scripts/check-opencore-web-build.sh`).

const ENTERPRISE_ONLY = (): Promise<never> =>
  Promise.reject(new Error('System Updates is enterprise-only'));

export type SystemUpdateTopology = 'single_compose' | 'role_split_compose' | 'kubernetes' | string;

export type SystemUpdateStorageEngine = 'clickhouse' | 'nanostore' | string;

export type StepUpMethod = 'totp' | 'password' | 'sso_reauth';

export interface SystemUpdateLatestRelease {
  version: string;
  summary?: string | null;
  release_notes_url: string;
  upgrade_url: string;
  security_release: boolean;
}

export interface SystemUpdaterStatus {
  configured: boolean;
  connected: boolean;
  healthy: boolean;
  version?: string | null;
  backup_recipient_configured?: boolean | null;
  private_backup_key_on_host?: boolean | null;
  active_run_id?: string | null;
  reason?: string | null;
}

export interface UpdaterPreflightCheck {
  name: string;
  passed: boolean;
  warning: boolean;
  detail: string;
  node: string;
  note?: string | null;
}

export type UpgradeRunStatus =
  | 'starting'
  | 'running'
  | 'resuming'
  | 'rolling_back'
  | 'completed'
  | 'succeeded'
  | 'failed_reversible'
  | 'failed_resumable'
  | 'failed'
  | 'rolled_back'
  | 'canceled'
  | 'cancelled'
  | string;

export interface SystemUpgradeRunRow {
  id: string;
  from_version: string;
  target_version: string;
  edition: string;
  topology: string;
  status: UpgradeRunStatus;
  plan_sha256?: string | null;
  bundle_sha256?: string | null;
  include_clickhouse_data: boolean;
  actor_id?: string | null;
  actor_email: string;
  reversible: boolean;
  migrations_started: boolean;
  current_step?: string | null;
  error_message?: string | null;
  started_at: string;
  finished_at?: string | null;
  updated_at: string;
}

export interface SystemUpdatesStatusResponse {
  self_upgrade_supported: boolean;
  current_version: string;
  edition: string;
  storage_engine: SystemUpdateStorageEngine;
  topology: SystemUpdateTopology;
  airgap_mode: boolean;
  latest_release?: SystemUpdateLatestRelease | null;
  update_available: boolean;
  required_stops: string[];
  next_allowed_version?: string | null;
  in_app_preflight: UpdaterPreflightCheck[];
  updater: SystemUpdaterStatus;
  cli_command: string;
  enable_updater_command?: string | null;
  gitops_available: boolean;
  step_up_method: StepUpMethod;
  active_run?: SystemUpgradeRunRow | null;
}

export interface SystemUpdatePreflightRequest {
  target_version: string;
  include_clickhouse_data?: boolean;
}

export interface SystemUpdatePreflightResponse {
  from_version: string;
  target_version: string;
  passed: boolean;
  plan_sha256?: string | null;
  bundle_sha256?: string | null;
  required_stops: string[];
  checks: UpdaterPreflightCheck[];
  disk_plan?: unknown;
  warnings: string[];
  notes: string[];
}

export interface SystemUpdateStartRequest {
  target_version: string;
  plan_sha256: string;
  include_clickhouse_data?: boolean;
  acknowledge_forward_only_migrations: true;
  totp_code?: string;
  password?: string;
}

export interface SystemUpgradeStepUpActionRequest {
  totp_code?: string;
  password?: string;
}

export interface UpdaterJournalEvent {
  seq: number;
  timestamp?: string | null;
  step?: string | null;
  level?: string | null;
  event?: string | null;
  message?: string | null;
  details?: unknown;
}

export interface SystemUpgradeRunListResponse {
  runs: SystemUpgradeRunRow[];
}

export interface SystemUpgradeRunDetailResponse {
  run: SystemUpgradeRunRow;
  updater_connected: boolean;
  events: UpdaterJournalEvent[];
  next_seq: number;
  log_tail: string[];
}

export const systemUpdatesApi = {
  getStatus(): Promise<SystemUpdatesStatusResponse> {
    return ENTERPRISE_ONLY();
  },
  preflight(_body: SystemUpdatePreflightRequest): Promise<SystemUpdatePreflightResponse> {
    void _body;
    return ENTERPRISE_ONLY();
  },
  start(_body: SystemUpdateStartRequest): Promise<SystemUpgradeRunRow> {
    void _body;
    return ENTERPRISE_ONLY();
  },
  listRuns(_limit?: number): Promise<SystemUpgradeRunRow[]> {
    void _limit;
    return ENTERPRISE_ONLY();
  },
  getRun(_id: string, _afterSeq?: number): Promise<SystemUpgradeRunDetailResponse> {
    void _id;
    void _afterSeq;
    return ENTERPRISE_ONLY();
  },
  rollback(_id: string, _body: SystemUpgradeStepUpActionRequest): Promise<SystemUpgradeRunRow> {
    void _id;
    void _body;
    return ENTERPRISE_ONLY();
  },
  resume(_id: string, _body: SystemUpgradeStepUpActionRequest): Promise<SystemUpgradeRunRow> {
    void _id;
    void _body;
    return ENTERPRISE_ONLY();
  },
};

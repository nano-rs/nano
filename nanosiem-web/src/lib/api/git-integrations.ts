// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Unified Customer Git / GitHub SIEM Integration API (NAN-6442).
 *
 * Distinct from first-party signed content channels (`rule-repositories`,
 * `parser-repositories`, `playbook-repositories`) and legacy push-only
 * `detection-code-targets`.
 */

import { api } from './index';
import { pathSegment } from './path-segment';

export type GitAuthMode = 'github_app_manifest' | 'github_app_managed' | 'pat';
export type GitSyncMode = 'strict' | 'auto';
export type GitArtifactDomain = 'rules' | 'parsers' | 'etch' | 'playbooks' | 'hunts' | 'soar';
export type GitSyncDirection = 'pull' | 'push';
export type GitSyncTrigger = 'webhook' | 'poll' | 'manual' | 'tuner' | 'etch' | 'hunt_graduate';
export type GitSyncRunStatus = 'running' | 'succeeded' | 'partial' | 'failed' | 'skipped';
export type GitRollingPrState = 'open' | 'merged' | 'closed';

export interface GitPathOverrides {
  rules?: string | null;
  parsers?: string | null;
  etch?: string | null;
  playbooks?: string | null;
  hunts?: string | null;
  soar_flows?: string | null;
  soar_packs?: string | null;
}

export interface GitIntegration {
  id: string;
  name: string;
  owner: string;
  repo: string;
  base_branch: string;
  auth_mode: GitAuthMode;
  sync_mode: GitSyncMode;
  enabled: boolean;
  auto_activate_new_rules: boolean;
  manifest_path_overrides: GitPathOverrides;
  has_credentials: boolean;
  has_webhook_secret: boolean;
  github_app_id: number | null;
  github_installation_id: number | null;
  last_synced_sha: string | null;
  last_synced_at: string | null;
  last_sync_status: string | null;
  last_sync_error: string | null;
  created_by: string | null;
  created_at: string;
  updated_at: string;
}

export interface GitRollingPr {
  id: string;
  integration_id: string;
  domain: GitArtifactDomain;
  branch_name: string;
  pr_number: number;
  pr_url: string;
  head_sha: string;
  state: GitRollingPrState;
  change_count: number;
  created_at: string;
  updated_at: string;
}

export interface GitSyncRun {
  id: string;
  integration_id: string;
  direction: GitSyncDirection;
  trigger: GitSyncTrigger;
  commit_sha: string | null;
  pr_number: number | null;
  pr_url: string | null;
  domain: GitArtifactDomain | null;
  files_changed: number;
  status: GitSyncRunStatus;
  summary_json: Record<string, unknown>;
  error: string | null;
  started_at: string;
  completed_at: string | null;
}

export interface CreateGitIntegrationRequest {
  name: string;
  owner: string;
  repo: string;
  base_branch?: string;
  auth_mode: GitAuthMode;
  sync_mode?: GitSyncMode;
  enabled?: boolean;
  auto_activate_new_rules?: boolean;
  manifest_path_overrides?: GitPathOverrides;
  pat_token?: string;
  github_app_id?: number;
  github_installation_id?: number;
  github_app_private_key_pem?: string;
  managed_broker_token?: string;
  webhook_secret?: string;
}

export interface UpdateGitIntegrationRequest {
  name?: string;
  owner?: string;
  repo?: string;
  base_branch?: string;
  auth_mode?: GitAuthMode;
  sync_mode?: GitSyncMode;
  enabled?: boolean;
  auto_activate_new_rules?: boolean;
  manifest_path_overrides?: GitPathOverrides;
  pat_token?: string;
  github_app_id?: number;
  github_installation_id?: number;
  github_app_private_key_pem?: string;
  managed_broker_token?: string;
  webhook_secret?: string;
}

export interface TestGitIntegrationResult {
  success: boolean;
  can_read: boolean;
  can_write: boolean;
  default_branch: string | null;
  private: boolean;
  error_code: string | null;
  message: string;
}

export interface PullSyncReport {
  run_id: string;
  commit_sha: string;
  status: GitSyncRunStatus;
  files_scanned: number;
  rejected_unsafe_paths: string[];
  rules_created: number;
  rules_updated: number;
  rules_unchanged: number;
  rules_rejected: number;
  parsers_applied: number;
  etch_recipes_applied: number;
  playbooks_applied: number;
  hunts_applied: number;
  soar_packs_applied: number;
  soar_packs_requiring_egress_review: number;
  soar_flows_validated: number;
  errors: string[];
}

export interface GitHubAppManifestResponse {
  manifest: Record<string, unknown>;
  register_url: string;
  state: string;
}

export interface GitHubAppCallbackRequest {
  code: string;
  state: string;
  name: string;
  owner: string;
  repo: string;
  base_branch?: string;
  sync_mode?: GitSyncMode;
  auto_activate_new_rules?: boolean;
  manifest_path_overrides?: GitPathOverrides;
  github_installation_id?: number;
}

export interface GitHubAppCallbackResponse {
  integration: GitIntegration;
  app_slug: string | null;
  app_html_url: string | null;
  install_url: string | null;
}

export class GitIntegrationsApi {
  constructor(
    private request: <T>(endpoint: string, options?: RequestInit) => Promise<T>,
  ) {}

  async list(): Promise<{ integrations: GitIntegration[] }> {
    return this.request('/api/git/integrations');
  }

  async get(id: string): Promise<{ integration: GitIntegration; rolling_prs: GitRollingPr[] }> {
    return this.request(`/api/git/integrations/${pathSegment(id)}`);
  }

  async create(req: CreateGitIntegrationRequest): Promise<GitIntegration> {
    return this.request('/api/git/integrations', {
      method: 'POST',
      body: JSON.stringify(req),
    });
  }

  async update(id: string, req: UpdateGitIntegrationRequest): Promise<GitIntegration> {
    return this.request(`/api/git/integrations/${pathSegment(id)}`, {
      method: 'PUT',
      body: JSON.stringify(req),
    });
  }

  async remove(id: string): Promise<void> {
    return this.request(`/api/git/integrations/${pathSegment(id)}`, {
      method: 'DELETE',
    });
  }

  async testConnection(id: string): Promise<TestGitIntegrationResult> {
    return this.request(`/api/git/integrations/${pathSegment(id)}/test`, {
      method: 'POST',
    });
  }

  async syncNow(id: string): Promise<PullSyncReport> {
    return this.request(`/api/git/integrations/${pathSegment(id)}/sync`, {
      method: 'POST',
    });
  }

  async listRuns(id: string, limit = 25): Promise<{ runs: GitSyncRun[] }> {
    const qs = new URLSearchParams({ limit: String(limit) });
    return this.request(`/api/git/integrations/${pathSegment(id)}/runs?${qs.toString()}`);
  }

  async getGithubAppManifest(params: {
    public_base_url: string;
    name?: string;
    enable_webhooks?: boolean;
    org?: string;
  }): Promise<GitHubAppManifestResponse> {
    const qs = new URLSearchParams({ public_base_url: params.public_base_url });
    if (params.name) qs.set('name', params.name);
    if (params.enable_webhooks !== undefined) qs.set('enable_webhooks', String(params.enable_webhooks));
    if (params.org) qs.set('org', params.org);
    return this.request(`/api/git/integrations/github-app/manifest?${qs.toString()}`);
  }

  async completeGithubAppCallback(req: GitHubAppCallbackRequest): Promise<GitHubAppCallbackResponse> {
    return this.request('/api/git/integrations/github-app/callback', {
      method: 'POST',
      body: JSON.stringify(req),
    });
  }
}

/** Lazy-only singleton (kept out of eager `src/lib/api/index.ts` for bundle budget). */
export const gitIntegrationsApi = new GitIntegrationsApi((endpoint, options) =>
  api.callJson(endpoint, options),
);

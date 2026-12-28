// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
/**
 * NAN-6188 Part 3: Wave 2 Frontend Perf Wiring (from NAN-6182 additive endpoints):
 * - accessOnlyRefreshResult preserves inline `user` while stripping `refresh_token`
 * - RuleRepositoriesApi.listRules serializes `?view=summary`
 * - AuditApi.queryAuditLogs serializes `?exclude_routine=true`
 * - Dashboard computes uncovered MITRE techniques from summary totals when techniques array is omitted
 */
import { describe, expect, it, vi } from 'vitest';
import { accessOnlyRefreshResult } from './refresh-coordinator';
import { RuleRepositoriesApi } from './api/rule-repositories';
import { AuditApi } from './api/audit';
import { ruleImportAccess } from '@/components/repositories/repository-action-policy';

describe('Wave 2 frontend perf API wiring (NAN-6182 / NAN-6188)', () => {
  it('preserves inline user in accessOnlyRefreshResult while stripping refresh_token', () => {
    const user = {
      id: 'usr_1',
      email: 'dan@nano.rs',
      name: 'Dan',
      roles: ['admin'],
      permissions: ['log_sources:view'],
    };
    const shared = accessOnlyRefreshResult({
      access_token: 'eyJ-access',
      refresh_token: 'secret-refresh-never-shared',
      expires_in: 900,
      user,
    });
    expect(shared).toEqual({
      access_token: 'eyJ-access',
      expires_in: 900,
      user,
    });
    expect('refresh_token' in shared).toBe(false);

    const legacy = accessOnlyRefreshResult({
      access_token: 'eyJ-access',
      refresh_token: 'secret-refresh-never-shared',
      expires_in: 900,
    });
    expect(legacy).toEqual({ access_token: 'eyJ-access', expires_in: 900 });
    expect('user' in legacy).toBe(false);
  });

  it('appends view=summary on RuleRepositoriesApi.listRules when requested', async () => {
    const req = vi.fn(async () => []);
    const api = new RuleRepositoriesApi(req as never);
    await api.listRules('repo_1', { view: 'summary' });
    expect(req).toHaveBeenCalledWith('/api/rule-repositories/repo_1/rules?view=summary');
  });

  it('appends exclude_routine=true on AuditApi.queryAuditLogs when set', async () => {
    const req = vi.fn(async () => ({ logs: [], total: 0 }));
    const api = new AuditApi(req as never, vi.fn() as never);
    await api.queryAuditLogs({ exclude_routine: true, limit: 25 });
    expect(req).toHaveBeenCalledWith('/api/audit?exclude_routine=true&limit=25');
  });

  it('never falsely enables rule import on summary-stripped rules when detections:promote is missing', () => {
    const canCreateOnly = (perm: string) =>
      perm === 'rule_repositories:import' || perm === 'detections:create';

    // When view=summary strips raw_content, summaryWithoutBody fails closed and requires detections:promote
    const summaryResult = ruleImportAccess(canCreateOnly, [
      { outcome: 'create', rawContent: '', summaryWithoutBody: true },
    ]);
    expect(summaryResult.allowed).toBe(false);
    expect(summaryResult.missing).toContain('detections:promote');

    // Even explicit staging mode requires promote if raw_content was stripped (could be detection_mode: realtime)
    const summaryStagingResult = ruleImportAccess(canCreateOnly, [
      { outcome: 'create', mode: 'staging', rawContent: '', summaryWithoutBody: true },
    ]);
    expect(summaryStagingResult.allowed).toBe(false);
    expect(summaryStagingResult.missing).toContain('detections:promote');

    // When full frontmatter is loaded, staging + scheduled stays importable without detections:promote
    const fullStagingResult = ruleImportAccess(canCreateOnly, [
      { outcome: 'create', rawContent: '---\nmode: staging\ndetection_mode: scheduled\n---\n', summaryWithoutBody: false },
    ]);
    expect(fullStagingResult.allowed).toBe(true);

    // Full frontmatter alerting rule is denied without detections:promote
    const fullAlertingResult = ruleImportAccess(canCreateOnly, [
      { outcome: 'create', rawContent: '---\nmode: alerting\n---\n', summaryWithoutBody: false },
    ]);
    expect(fullAlertingResult.allowed).toBe(false);
    expect(fullAlertingResult.missing).toContain('detections:promote');

    // Users WITH detections:promote stay allowed on summary rules
    const canPromote = (perm: string) =>
      canCreateOnly(perm) || perm === 'detections:promote';
    expect(
      ruleImportAccess(canPromote, [
        { outcome: 'create', rawContent: '', summaryWithoutBody: true },
      ]).allowed,
    ).toBe(true);
  });
});

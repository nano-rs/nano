// SPDX-License-Identifier: AGPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import {
  buildCoveragePlannerModel,
  buildTenantFeeds,
  defaultNanoSourceKeyForGroup,
  extractTechniqueIds,
  formatFeedKeyName,
  mapSourceTypeToPlannerGroups,
  matchingFeedsForFamily,
  matchingFeedsForSourceTypes,
  type PlannerFeedInput,
} from './coverage-planner-model';
import { unifiedCoverageFixture } from './__fixtures__/unified-coverage';
import type { TechniqueCoverage } from './types';

describe('mapSourceTypeToPlannerGroups', () => {
  it('maps real nano source_type identifiers across all 15 ATT&CK source groups', () => {
    expect(mapSourceTypeToPlannerGroups('windows_event_log')).toEqual(['win']);
    expect(mapSourceTypeToPlannerGroups('windows_sysmon')).toEqual(['sysmon']);
    expect(mapSourceTypeToPlannerGroups('microsoft_sysmon__json_')).toEqual(['sysmon']);
    expect(mapSourceTypeToPlannerGroups('windows_powershell')).toEqual(['ps']);
    expect(mapSourceTypeToPlannerGroups('linux_auditd')).toEqual(['auditd']);
    expect(mapSourceTypeToPlannerGroups('linux_syslog')).toEqual(['linux']);
    expect(mapSourceTypeToPlannerGroups('macos_unified')).toEqual(['mac']);
    expect(mapSourceTypeToPlannerGroups('zeek_conn')).toEqual(['net']);
    expect(mapSourceTypeToPlannerGroups('palo_alto_firewall')).toEqual(['netdev']);
    expect(mapSourceTypeToPlannerGroups('aws_cloudtrail')).toEqual(['aws']);
    expect(mapSourceTypeToPlannerGroups('microsoft_365')).toEqual(['m365']);
    expect(mapSourceTypeToPlannerGroups('azure_ad')).toEqual(['azure']);
    expect(mapSourceTypeToPlannerGroups('gcp_audit')).toEqual(['gcp']);
    expect(mapSourceTypeToPlannerGroups('vmware_esxi')).toEqual(['esxi']);
    expect(mapSourceTypeToPlannerGroups('kubernetes_audit')).toEqual(['k8s']);
    expect(mapSourceTypeToPlannerGroups('okta')).toEqual(['saas']);
  });

  it('handles unknown or empty source types gracefully', () => {
    expect(mapSourceTypeToPlannerGroups('')).toEqual([]);
    expect(mapSourceTypeToPlannerGroups(null)).toEqual([]);
    expect(mapSourceTypeToPlannerGroups('custom_internal_app')).toEqual([]);
  });

  it('returns an onboarding source key for canonical groups and formats feed keys cleanly', () => {
    expect(defaultNanoSourceKeyForGroup('sysmon')).toBe('windows_sysmon');
    expect(defaultNanoSourceKeyForGroup('saas')).toBe('okta');
    expect(defaultNanoSourceKeyForGroup('aws')).toBe('aws_cloudtrail');
    expect(formatFeedKeyName('windows_sysmon')).toBe('Windows Sysmon');
    expect(formatFeedKeyName('linux_auditd')).toBe('Linux auditd');
    expect(formatFeedKeyName('custom_vpn_log')).toBe('Custom Vpn Log');
  });
});

describe('extractTechniqueIds', () => {
  it('normalizes mixed-case IDs and Sigma attack tags', () => {
    const ids = extractTechniqueIds([
      't1059.001',
      'attack.t1110.003',
      'T1003',
      null,
      'invalid',
    ]);
    expect([...ids].sort()).toEqual(['T1003', 'T1059.001', 'T1110.003']);
  });
});

describe('buildTenantFeeds', () => {
  it('deduplicates onboarded log sources, onboarding items, and extra migration keys', () => {
    const feeds = buildTenantFeeds({
      logSources: [
        { id: 'ls-1', name: 'Prod Okta', source_type: 'okta', enabled: true, deployed: true },
        { id: 'ls-2', name: 'Disabled Sysmon', source_type: 'windows_sysmon', enabled: false, deployed: true },
      ],
      onboardingItems: [
        {
          sourceKey: 'okta',
          displayName: 'Okta',
          status: 'connected',
          linkedLogSourceId: 'ls-1',
          telemetry: { state: 'flowing' },
        },
        {
          sourceKey: 'windows_sysmon',
          displayName: 'Windows Sysmon',
          status: 'in_progress',
          linkedLogSourceId: null,
          telemetry: { state: 'missing' },
        },
      ],
      extraOnboardingSourceKeys: ['windows_sysmon', 'aws_cloudtrail', 'okta'],
    });

    expect(feeds).toEqual([
      {
        id: 'ls-1',
        name: 'Prod Okta',
        sourceType: 'okta',
        origin: 'onboarded',
        statusLabel: 'Onboarded',
      },
      {
        id: 'onboarding:windows_sysmon',
        name: 'Windows Sysmon',
        sourceType: 'windows_sysmon',
        origin: 'onboarding',
        statusLabel: 'Onboarding',
      },
      {
        id: 'onboarding:aws_cloudtrail',
        name: 'AWS CloudTrail',
        sourceType: 'aws_cloudtrail',
        origin: 'onboarding',
        statusLabel: 'Onboarding',
      },
    ]);
  });
});

describe('buildCoveragePlannerModel', () => {
  it('returns an empty feed list with zero generic recommendations when tenant has no feeds', () => {
    const empty = buildCoveragePlannerModel({ feeds: [] });
    expect(empty.totalTechniques).toBe(697);
    expect(empty.visibleCount).toBe(0);
    expect(empty.feeds).toEqual([]);
    expect(empty.onboardedCount).toBe(0);
    expect(empty.onboardingCount).toBe(0);
  });

  it('uses platform-aware STIX reach so linux_auditd is never inflated by Windows-only techniques', () => {
    const auditdFeed: PlannerFeedInput = {
      id: 'ls-auditd',
      name: 'Linux Auditd',
      sourceType: 'linux_auditd',
      origin: 'onboarded',
    };

    // Full v19.1 catalog: linux_auditd should reflect Linux-only reach (~351, never 552).
    const fullModel = buildCoveragePlannerModel({ feeds: [auditdFeed] });
    expect(fullModel.visibleCount).toBeLessThan(400);
    expect(fullModel.visibleCount).toBeGreaterThan(200);
    expect(fullModel.feeds[0].totalReach).toBe(fullModel.visibleCount);

    // Even when live /api/mitre/coverage attaches un-OS-filtered linux_auditd to
    // Windows-only T1059.001 (PowerShell) and T1059.003 (Windows Command Shell),
    // linux_auditd must NOT claim visibility on Windows-only techniques.
    const liveModel = buildCoveragePlannerModel({
      coverageTechniques: unifiedCoverageFixture.coverage.techniques,
      coverageTactics: unifiedCoverageFixture.coverage.tactics,
      feeds: [auditdFeed],
    });
    const execCol = liveModel.tactics.find((t) => t.id === 'TA0002');
    const cmdShellCell = execCol?.cells.find((c) => c.id === 'T1059.003');
    expect(cmdShellCell?.status).toBe('blind');
  });

  it('marks onboarded feeds checked by default, onboarding feeds unchecked, hovered highlights, and rule-covered squares', () => {
    const feeds: PlannerFeedInput[] = [
      { id: 'ls-okta', name: 'Prod Okta', sourceType: 'okta', origin: 'onboarded' },
      { id: 'ob-sysmon', name: 'Windows Sysmon', sourceType: 'windows_sysmon', origin: 'onboarding' },
    ];

    const model = buildCoveragePlannerModel({
      feeds,
      coveredTechniqueIds: new Set(['T1059.001', 'T1078']),
      hoveredFeedId: 'ob-sysmon',
    });

    expect(model.feeds).toHaveLength(2);
    expect(model.feeds[0]).toMatchObject({
      id: 'ls-okta',
      origin: 'onboarded',
      statusLabel: 'Onboarded',
      checked: true,
    });
    expect(model.feeds[1]).toMatchObject({
      id: 'ob-sysmon',
      origin: 'onboarding',
      statusLabel: 'Onboarding',
      checked: false,
    });
    expect(model.feeds[1].marginalAdd).toBeGreaterThan(300);
    expect(model.coveredByRulesCount).toBe(2);

    const execCol = model.tactics.find((t) => t.id === 'TA0002');
    const psCell = execCol?.cells.find((c) => c.id === 'T1059.001');
    expect(psCell?.status).toBe('hovered');
    expect(psCell?.tooltip).toContain('added by Windows Sysmon');

    // Hovering an already-checked feed highlights its seen techniques too.
    const hoverChecked = buildCoveragePlannerModel({
      feeds,
      coveredTechniqueIds: new Set(['T1059.001']),
      hoveredFeedId: 'ls-okta',
    });
    const execChecked = hoverChecked.tactics.find((t) => t.id === 'TA0002');
    expect(execChecked?.cells.find((c) => c.id === 'T1059.001')?.status).toBe('covered');
    const validAccounts = hoverChecked.tactics
      .flatMap((t) => t.cells)
      .find((c) => c.id === 'T1078');
    expect(validAccounts?.status).toBe('hovered');
    expect(validAccounts?.tooltip).toContain('seen by Prod Okta');
  });

  it('falls back to exact source_type matching for custom parsers without a canonical STIX group', () => {
    const customTech: TechniqueCoverage = {
      technique_id: 'T9999',
      technique_name: 'Custom App Technique',
      is_subtechnique: false,
      tactic_ids: ['TA0002'],
      rule_count: 0,
      coverage_level: 'none',
      rules: [],
      data_sources: [
        {
          id: 'custom_audit',
          name: 'Custom Audit',
          mapping_known: true,
          configured: true,
          readiness: 'active',
          last_seen_at: null,
          connected: true,
          source_types: ['custom_internal_app'],
        },
      ],
    };
    const model = buildCoveragePlannerModel({
      coverageTechniques: [customTech],
      coverageTactics: [
        {
          tactic_id: 'TA0002',
          tactic_name: 'Execution',
          short_name: 'execution',
          total_techniques: 1,
          covered_techniques: 0,
        },
      ],
      feeds: [
        {
          id: 'ls-custom',
          name: 'Internal App Audit',
          sourceType: 'custom_internal_app',
          origin: 'onboarded',
        },
      ],
    });
    expect(model.visibleCount).toBe(1);
    expect(model.feeds[0].totalReach).toBe(1);
  });
});

describe('matchingFeedsForFamily & matchingFeedsForSourceTypes', () => {
  it('returns only matching actual tenant feeds (onboarded before onboarding) and never generic feeds', () => {
    const feeds: PlannerFeedInput[] = [
      { id: 'ob-win', name: 'Windows Event Log', sourceType: 'windows_event_log', origin: 'onboarding' },
      { id: 'ls-sysmon', name: 'Prod Sysmon', sourceType: 'microsoft_sysmon__json_', origin: 'onboarded' },
      { id: 'ls-okta', name: 'Prod Okta', sourceType: 'okta', origin: 'onboarded' },
    ];

    const t1059Family = unifiedCoverageFixture.coverage.techniques.filter(
      (t) => t.technique_id === 'T1059' || t.parent_id === 'T1059',
    );
    const matched = matchingFeedsForFamily(t1059Family, feeds);
    expect(matched.map((f) => f.name)).toEqual(['Prod Sysmon', 'Windows Event Log']);
    expect(matched.map((f) => f.origin)).toEqual(['onboarded', 'onboarding']);

    // Component matching bridges microsoft_sysmon__json_ -> windows_sysmon group cleanly.
    const compMatches = matchingFeedsForSourceTypes(['windows_sysmon'], feeds);
    expect(compMatches.map((f) => f.name)).toEqual(['Prod Sysmon']);
  });
});

// SPDX-License-Identifier: AGPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import type { Alert } from '@/lib/api/types';
import {
  alertSecondaryRuleLabel,
  deriveAlertHeadline,
  extractAlertFacts,
  extractEventSummary,
  extractPrimaryEntity,
  flattenEventFields,
  formatAlertOwner,
  formatRuleSchedule,
  groupAndFoldAlerts,
  humanizeRuleName,
  isExactIpLiteral,
  isExactIpv6Literal,
  isHiddenInternalKey,
  isHuntFindingAlert,
  resolveHuntLeadId,
  severityLabel,
  severityTextClass,
} from './alertHeadline';

function makeAlert(overrides: Partial<Alert> = {}): Alert {
  return {
    id: 'alrt_001',
    rule_id: 'rule_001',
    rule_name: 'cloudtrail_access_denied_burst',
    severity: 'medium',
    status: 'new',
    kind: 'detection',
    matched_events: [],
    matched_event_count: 1,
    created_at: '2026-12-24T20:00:00Z',
    ...overrides,
  };
}

describe('humanizeRuleName', () => {
  it('converts snake_case and preserves known security acronyms', () => {
    expect(humanizeRuleName('s3_bucket_public_read_enabled')).toBe(
      'S3 bucket public read enabled',
    );
    expect(humanizeRuleName('aws_console_login_no_mfa')).toBe('AWS console login no MFA');
    expect(humanizeRuleName('linux_suid_binary_exec')).toBe('Linux SUID binary exec');
    expect(humanizeRuleName('okta_impossible_travel')).toBe('Okta impossible travel');
  });

  it('keeps already human-spaced titles verbatim', () => {
    expect(humanizeRuleName('Manual Behavioral Cloud IAM Rule')).toBe(
      'Manual Behavioral Cloud IAM Rule',
    );
  });
});

describe('deriveAlertHeadline', () => {
  it('prefers explicit headline or summary fields on matched_events[0]', () => {
    const h = deriveAlertHeadline(
      makeAlert({
        rule_name: 'Manual Behavioral Cloud IAM Rule',
        matched_events: [{ headline: 'svc-deploy-ci read 3 production secrets' }],
      }),
    );
    expect(h).toBe('svc-deploy-ci read 3 production secrets');
  });

  it('synthesizes natural phrasing from real OCSF API fields without fabricating data', () => {
    const h = deriveAlertHeadline(
      makeAlert({
        rule_name: 'Manual Behavioral Cloud IAM Rule',
        matched_event_count: 3,
        matched_events: [
          {
            'actor.user.name': 'svc-deploy-ci',
            'api.operation': 'secretsmanager:GetSecretValue',
            'src_endpoint.ip': '10.42.18.104',
          },
        ],
      }),
    );
    expect(h).toBe('svc-deploy-ci ran secretsmanager:GetSecretValue (3 events)');
    expect(h).not.toContain('—');
  });

  it('synthesizes authentication failure headlines for OCSF class 3002 status_id 2', () => {
    const h = deriveAlertHeadline(
      makeAlert({
        rule_name: 'windows_failed_login_threshold',
        matched_event_count: 31,
        matched_events: [
          {
            class_uid: 3002,
            status_id: 2,
            'device.hostname': 'srv-win-app-11',
          },
        ],
      }),
    );
    expect(h).toBe('31 failed logins on srv-win-app-11');
  });

  it('synthesizes process execution headlines from OCSF process + user + host', () => {
    const h = deriveAlertHeadline(
      makeAlert({
        rule_name: 'suspicious_powershell',
        matched_events: [
          {
            actor: { user: { name: 'jdoe' } },
            process: { name: 'powershell.exe' },
            device: { hostname: 'wkstn-09' },
          },
        ],
      }),
    );
    expect(h).toBe('jdoe ran powershell.exe on wkstn-09');
  });

  it('handles risk notables cleanly without em-dashes', () => {
    const h = deriveAlertHeadline(
      makeAlert({
        kind: 'risk_notable',
        rule_id: undefined,
        rule_name: undefined,
        matched_events: [{ entity: 'svc-deploy-ci', score_24h: 620 }],
      }),
    );
    expect(h).toBe('svc-deploy-ci crossed its risk limit');
    expect(h).not.toContain('—');
  });

  it('falls back to subject + humanized rule name when no specific activity field exists', () => {
    const h = deriveAlertHeadline(
      makeAlert({
        rule_name: 'okta_impossible_travel',
        matched_events: [{ 'user.name': 'u.chen@acme' }],
      }),
    );
    expect(h).toBe('u.chen@acme triggered Okta impossible travel');
  });

  it('falls back to humanized rule name when events are empty', () => {
    const h = deriveAlertHeadline(
      makeAlert({
        rule_name: 's3_bucket_public_read_enabled',
        matched_events: [],
      }),
    );
    expect(h).toBe('S3 bucket public read enabled');
  });

  it('derives meaningful hunt-finding headlines without falling back to Detection alert', () => {
    // Enriched hunt title + entity value
    expect(
      deriveAlertHeadline({
        kind: 'hunt_finding',
        source_id: 'lead_01abc',
        rule_name: undefined,
        hunt_title: 'Webshell to PowerShell execution',
        entity_value: '10.10.1.20',
        matched_events: [],
      }),
    ).toBe('Webshell to PowerShell execution (10.10.1.20)');

    // Stub evidence rows with bare IP + PowerShell message (no hunt_title yet)
    const stubHeadline = deriveAlertHeadline({
      kind: 'hunt_finding',
      source_id: 'lead_01abc',
      rule_name: undefined,
      matched_events: [
        {
          id: '01a2cb4c-82f8-8bba-8003-b45962f77f81',
          message: '10.10.1.20',
          source_type: 'mizan2_windows',
          timestamp: '2026-12-31T08:51:58.840Z',
          _hunt_event_ref: { idx: 0 },
        },
        {
          id: '01a2cb4c-5fbe-83ef-8008-5d0717475638',
          message: 'w3wp.exe -> "powershell.exe" -NonInteractive -ExecutionPolicy Bypass',
          source_type: 'mizan2_windows',
          timestamp: '2026-12-31T08:51:49.822Z',
        },
      ],
    });
    expect(stubHeadline).toBe(
      'Hunt finding: w3wp.exe -> "powershell.exe" -NonInteractive -ExecutionPolicy Bypass',
    );
    expect(stubHeadline).not.toBe('Detection alert');

    // Bare IP message only
    expect(
      deriveAlertHeadline({
        kind: 'hunt_finding',
        source_id: 'lead_01abc',
        rule_name: undefined,
        matched_events: [{ id: '01a2cb4c-82f8-8bba-8003-b45962f77f81', message: '10.10.1.20', source_type: 'mizan2_windows' }],
      }),
    ).toBe('Hunt finding on 10.10.1.20');

    // Source type only
    expect(
      deriveAlertHeadline({
        kind: 'hunt_finding',
        source_id: 'lead_01abc',
        rule_name: undefined,
        matched_events: [{ id: '01a2cb4c-82f8-8bba-8003-b45962f77f81', source_type: 'mizan2_windows' }],
      }),
    ).toBe('Hunt finding in mizan2_windows');

    // Empty hunt finding still says Hunt finding, never Detection alert
    expect(
      deriveAlertHeadline({
        kind: 'hunt_finding',
        source_id: 'lead_01abc',
        rule_name: undefined,
        matched_events: [],
      }),
    ).toBe('Hunt finding');
  });

  it('uses message or source_type before falling back to Detection alert on deleted-rule alerts', () => {
    expect(
      deriveAlertHeadline({
        kind: 'detection',
        rule_name: undefined,
        matched_events: [{ message: 'Unexpected service install on dc01', source_type: 'windows' }],
      }),
    ).toBe('Unexpected service install on dc01');

    expect(
      deriveAlertHeadline({
        kind: 'detection',
        rule_name: undefined,
        source_types: ['mizan2_windows'],
        matched_events: [],
      }),
    ).toBe('Alert in mizan2_windows');
  });
});

describe('hunt finding detection and safe lead ID resolution', () => {
  it('validates safe lead_* IDs and rejects path traversal or query injection', () => {
    expect(isHuntFindingAlert({ kind: 'hunt_finding', source_id: 'lead_01abc' })).toBe(true);
    expect(isHuntFindingAlert({ kind: 'detection', source_id: 'lead_01abc' })).toBe(true);
    expect(resolveHuntLeadId({ kind: 'hunt_finding', source_id: 'lead_01abc' })).toBe('lead_01abc');
    expect(resolveHuntLeadId({ kind: 'hunt_finding', source_id: 'lead_../admin' })).toBeNull();
    expect(resolveHuntLeadId({ kind: 'hunt_finding', source_id: 'lead_abc?foo=1' })).toBeNull();
    expect(resolveHuntLeadId({ kind: 'hunt_finding', source_id: 'rule_01abc' })).toBeNull();
    expect(
      resolveHuntLeadId({
        kind: 'hunt_finding',
        source_id: undefined,
        matched_events: [{ _hunt_lead_id: 'lead_02xyz' }],
      }),
    ).toBe('lead_02xyz');
  });
});

describe('alertSecondaryRuleLabel', () => {
  it('returns raw rule_name or kind fallback', () => {
    expect(alertSecondaryRuleLabel(makeAlert({ rule_name: 'okta_impossible_travel' }))).toBe(
      'okta_impossible_travel',
    );
    expect(
      alertSecondaryRuleLabel(makeAlert({ rule_name: undefined, kind: 'risk_notable' })),
    ).toBe('Risk alert');
    expect(
      alertSecondaryRuleLabel(makeAlert({ rule_name: undefined, kind: 'hunt_finding' })),
    ).toBe('Hunt finding');
    expect(
      alertSecondaryRuleLabel(makeAlert({ rule_name: undefined, kind: 'metric_monitor' })),
    ).toBe('Monitor alert');
  });
});

describe('extractAlertFacts', () => {
  it('extracts 4-6 high-signal OCSF facts without dumping raw bookkeeping fields', () => {
    const facts = extractAlertFacts([
      {
        _nano_detected_at: '2026-12-24T21:43:35Z',
        _match_kind: 'raw',
        'actor.user.name': 'svc-deploy-ci',
        assumed_role: 'prod-deployer-role',
        'src_endpoint.ip': '10.42.18.104',
        'api.operation': 'secretsmanager:GetSecretValue',
        secret: 'prod/db/replica',
        class_uid: 6003,
        metadata: { log_source: 'aws_cloudtrail' },
      },
      {
        'actor.user.name': 'svc-deploy-ci',
        secret: 'prod/stripe/webhook',
      },
      {
        'actor.user.name': 'svc-deploy-ci',
        secret: 'prod/ci/signing-key',
      },
    ]);

    expect(facts.length).toBeGreaterThanOrEqual(4);
    expect(facts.length).toBeLessThanOrEqual(6);
    expect(facts).toContainEqual(expect.objectContaining({ label: 'Account', value: 'svc-deploy-ci' }));
    expect(facts).toContainEqual(expect.objectContaining({ label: 'Role', value: 'prod-deployer-role' }));
    expect(facts).toContainEqual(expect.objectContaining({ label: 'From', value: '10.42.18.104' }));
    expect(facts).toContainEqual(
      expect.objectContaining({ label: 'Action', value: 'secretsmanager:GetSecretValue' }),
    );
    expect(facts).toContainEqual(
      expect.objectContaining({
        label: 'Secrets',
        value: 'prod/db/replica\nprod/stripe/webhook\nprod/ci/signing-key',
        multiline: true,
      }),
    );
    expect(facts.some((f) => f.label.includes('nano'))).toBe(false);
  });

  it('fills aggregate metrics when standard OCSF slots are sparse', () => {
    const facts = extractAlertFacts([
      {
        _match_kind: 'aggregate',
        'actor.user.name': 'bob.wilson',
        'src_endpoint.ip': '105.112.24.18',
        denied_count: 47,
        unique_actions: 12,
        errorCode: 'AccessDenied',
      },
    ]);
    expect(facts.map((f) => f.label)).toContain('Account');
    expect(facts.map((f) => f.label)).toContain('From');
    expect(facts.map((f) => f.label)).toContain('Error');
    expect(facts.map((f) => f.label)).toContain('Denied count');
  });

  it('never emits bare event UUID Id or _hunt_/_match_/_nano_ keys as facts, and surfaces Source', () => {
    const facts = extractAlertFacts([
      {
        id: '01a2cb4c-82f8-8bba-8003-b45962f77f81',
        event_id: '01a2cb4c-82f8-8bba-8003-b45962f77f81',
        message: '10.10.1.20',
        source_type: 'mizan2_windows',
        timestamp: '2026-12-31T08:51:58.840Z',
        _hunt_event_ref: { table: 'ocsf_logs' },
        _match_kind: 'raw',
        _nano_detected_at: '2026-12-31T08:52:00Z',
      },
    ]);
    expect(facts.some((f) => f.label.toLowerCase() === 'id')).toBe(false);
    expect(facts.some((f) => f.value.includes('01a2cb4c-82f8'))).toBe(false);
    expect(facts.some((f) => f.field?.startsWith('_'))).toBe(false);
    expect(facts).toContainEqual(expect.objectContaining({ label: 'Source', value: 'mizan2_windows' }));
  });

  it('hides _hunt_*, _match_*, _nano_* at root and nested paths in flattenEventFields', () => {
    expect(isHiddenInternalKey('_hunt_event_ref')).toBe(true);
    expect(isHiddenInternalKey('_match_entity')).toBe(true);
    expect(isHiddenInternalKey('_nano_late_event_ms')).toBe(true);
    expect(isHiddenInternalKey('unmapped._hunt_trace')).toBe(true);
    expect(isHiddenInternalKey('device.hostname')).toBe(false);

    const flat = flattenEventFields({
      id: 'ev-1',
      source_type: 'mizan2_windows',
      _hunt_event_ref: 'ref-1',
      _match_kind: 'raw',
      _nano_detected_at: '2026-12-31T08:52:00Z',
      unmapped: {
        _hunt_internal: 'secret',
        vendor_code: '4688',
      },
    });
    const keys = flat.map(([k]) => k);
    expect(keys).toContain('source_type');
    expect(keys).toContain('unmapped.vendor_code');
    expect(keys).not.toContain('_hunt_event_ref');
    expect(keys).not.toContain('_match_kind');
    expect(keys).not.toContain('_nano_detected_at');
    expect(keys).not.toContain('unmapped._hunt_internal');
  });

  it('brackets IPv6 targets with ports and strictly validates IPv6 literals', () => {
    // Strict IPv6 validation
    expect(isExactIpv6Literal('2001:db8::1')).toBe(true);
    expect(isExactIpv6Literal('::1')).toBe(true);
    expect(isExactIpv6Literal('::')).toBe(true);
    expect(isExactIpv6Literal('::ffff:10.10.1.20')).toBe(true);
    expect(isExactIpv6Literal('2001:0db8:85a3:0000:0000:8a2e:0370:7334')).toBe(true);

    // Must reject wall-clock times, MAC addresses, malformed compressions, bad IPv4 tails
    expect(isExactIpv6Literal('12:34:56')).toBe(false);
    expect(isExactIpv6Literal('aa:bb:cc:dd:ee:ff')).toBe(false);
    expect(isExactIpv6Literal(':::')).toBe(false);
    expect(isExactIpv6Literal('1::2::3')).toBe(false);
    expect(isExactIpv6Literal('::ffff:999.1.1.1')).toBe(false);
    expect(isExactIpLiteral('12:34:56')).toBe(false);
    expect(isExactIpLiteral('aa:bb:cc:dd:ee:ff')).toBe(false);
    expect(isExactIpLiteral('10.10.1.20')).toBe(true);
    expect(isExactIpLiteral('2001:db8::1')).toBe(true);

    const v6Facts = extractAlertFacts([
      { 'dst_endpoint.ip': '2001:db8::1', 'dst_endpoint.port': 443 },
    ]);
    expect(v6Facts).toContainEqual(
      expect.objectContaining({ label: 'Target', value: '[2001:db8::1]:443', entityType: 'ip' }),
    );

    const v4Facts = extractAlertFacts([
      { 'dst_endpoint.ip': '10.1.2.3', 'dst_endpoint.port': 443 },
    ]);
    expect(v4Facts).toContainEqual(
      expect.objectContaining({ label: 'Target', value: '10.1.2.3:443', entityType: 'ip' }),
    );
  });

  it('safely flattens depth-6 nested objects, null inputs, and circular array elements', () => {
    expect(flattenEventFields(null as unknown as Record<string, unknown>)).toEqual([]);

    const deep = { a: { b: { c: { d: { e: { f: { leaf: 'deep-ok' } } } } } } };
    expect(flattenEventFields(deep)).toContainEqual(['a.b.c.d.e.f.leaf', 'deep-ok']);

    const circular: Record<string, unknown> = { name: 'loop' };
    circular.self = circular;
    const flatCircular = flattenEventFields({ items: [circular] });
    expect(flatCircular).toHaveLength(1);
    expect(flatCircular[0][0]).toBe('items');

    // Deduplicates mixed flat dotted + nested keys so React never sees duplicate keys.
    const mixed = flattenEventFields({
      'device.hostname': 'web-01',
      device: { hostname: 'web-01-nested', ip: '10.0.0.5' },
    });
    expect(mixed.filter(([k]) => k === 'device.hostname')).toHaveLength(1);
    expect(mixed).toContainEqual(['device.hostname', 'web-01']);
    expect(mixed).toContainEqual(['device.ip', '10.0.0.5']);

    // http_request.url.hostname is extracted as Domain (not URL).
    const httpHostFacts = extractAlertFacts([
      { 'http_request.url.hostname': 'beacon.evil.example' },
    ]);
    expect(httpHostFacts).toContainEqual(
      expect.objectContaining({
        label: 'Domain',
        value: 'beacon.evil.example',
        entityType: 'domain',
      }),
    );
  });
});

describe('formatAlertOwner', () => {
  it('uses assignee_name even if assigned_to is missing (fixes list Unassigned mismatch)', () => {
    const owner = formatAlertOwner({ assigned_to: undefined, assignee_name: 'Dan Lussier' });
    expect(owner.isAssigned).toBe(true);
    expect(owner.detailLabel).toBe('Dan Lussier');
    expect(owner.listLabel).toBe('Dan Lussier');
  });

  it('displays You in list view when assignee matches current user by id, name, or email', () => {
    const byId = formatAlertOwner(
      { assigned_to: 'user_abc', assignee_name: 'Dan Lussier' },
      { id: 'user_abc', name: 'Dan Lussier', email: 'dan@example.com' },
    );
    expect(byId.isCurrentUser).toBe(true);
    expect(byId.listLabel).toBe('You');
    expect(byId.detailLabel).toBe('Dan Lussier');

    const byName = formatAlertOwner(
      { assigned_to: undefined, assignee_name: 'Dan Lussier' },
      { id: 'other', name: 'Dan Lussier', email: 'dan@example.com' },
    );
    expect(byName.isCurrentUser).toBe(true);
    expect(byName.listLabel).toBe('You');
  });

  it('returns Unassigned when neither assigned_to nor assignee_name is present', () => {
    const owner = formatAlertOwner({});
    expect(owner.isAssigned).toBe(false);
    expect(owner.listLabel).toBe('Unassigned');
    expect(owner.detailLabel).toBe('Unassigned');
  });
});

describe('formatRuleSchedule', () => {
  it('translates common cron expressions and real-time flags', () => {
    expect(formatRuleSchedule({ detection_mode: 'real-time' })).toBe('Real-time');
    expect(formatRuleSchedule({ schedule_cron: '* * * * *' })).toBe('Runs every minute');
    expect(formatRuleSchedule({ schedule_cron: '*/5 * * * *' })).toBe('Runs every 5 minutes');
    expect(formatRuleSchedule({ schedule_cron: '0 */6 * * *' })).toBe('Runs every 6 hours');
    expect(formatRuleSchedule({ schedule_cron: '0 2 * * *' })).toBe('Runs daily');
  });
});

describe('groupAndFoldAlerts', () => {
  it('groups into New, Acknowledged, Closed, omits empty groups, and sorts New most-severe-first', () => {
    const alerts: Alert[] = [
      makeAlert({
        id: 'a_med',
        rule_id: 'r1',
        rule_name: 'r_med',
        severity: 'medium',
        status: 'new',
        created_at: '2026-12-24T22:00:00Z',
        matched_events: [{ 'user.name': 'u1' }],
      }),
      makeAlert({
        id: 'a_crit',
        rule_id: 'r2',
        rule_name: 'r_crit',
        severity: 'critical',
        status: 'new',
        created_at: '2026-12-24T18:00:00Z',
        matched_events: [{ 'user.name': 'u2' }],
      }),
      makeAlert({
        id: 'a_high',
        rule_id: 'r3',
        rule_name: 'r_high',
        severity: 'high',
        status: 'new',
        created_at: '2026-12-24T21:00:00Z',
        matched_events: [{ 'user.name': 'u3' }],
      }),
      makeAlert({
        id: 'a_closed',
        rule_id: 'r4',
        rule_name: 'r_closed',
        severity: 'low',
        status: 'closed',
        created_at: '2026-12-24T12:00:00Z',
      }),
    ];

    const groups = groupAndFoldAlerts(alerts);
    expect(groups.map((g) => g.id)).toEqual(['new', 'closed']);
    expect(groups[0].rows.map((r) => r.lead.id)).toEqual(['a_crit', 'a_high', 'a_med']);
  });

  it('folds repeated alerts sharing rule and primary entity into one row with all alertIds', () => {
    const alerts: Alert[] = [
      makeAlert({
        id: 'a1',
        rule_id: 'r_burst',
        rule_name: 'cloudtrail_access_denied_burst',
        severity: 'medium',
        status: 'new',
        created_at: '2026-12-24T21:55:00Z',
        matched_event_count: 47,
        matched_events: [{ 'actor.user.name': 'bob.wilson' }],
      }),
      makeAlert({
        id: 'a2',
        rule_id: 'r_burst',
        rule_name: 'cloudtrail_access_denied_burst',
        severity: 'medium',
        status: 'new',
        created_at: '2026-12-24T21:50:00Z',
        matched_event_count: 31,
        matched_events: [{ 'actor.user.name': 'bob.wilson' }],
      }),
      makeAlert({
        id: 'a3',
        rule_id: 'r_burst',
        rule_name: 'cloudtrail_access_denied_burst',
        severity: 'medium',
        status: 'new',
        created_at: '2026-12-24T21:45:00Z',
        matched_event_count: 19,
        matched_events: [{ 'actor.user.name': 'alice.jones' }],
      }),
    ];

    const groups = groupAndFoldAlerts(alerts);
    expect(groups).toHaveLength(1);
    expect(groups[0].alertCount).toBe(3);
    expect(groups[0].rows).toHaveLength(2);
    const bobRow = groups[0].rows.find((r) => r.primaryEntity === 'bob.wilson')!;
    expect(bobRow.count).toBe(2);
    expect(bobRow.alertIds).toEqual(['a1', 'a2']);
    expect(bobRow.lead.id).toBe('a1');
    expect(bobRow.eventCount).toBe(47);
  });

  it('resolves primaryEntity, event summary, flattened fields, and semantic severity tokens', () => {
    const ev = {
      _nano_detected_at: '2026-12-24T21:43:35Z',
      time: '2026-12-24T21:43:32Z',
      'api.operation': 'secretsmanager:GetSecretValue',
      'actor.user.name': 'svc-deploy-ci',
      'src_endpoint.ip': '10.42.18.104',
    };
    expect(extractPrimaryEntity({ matched_events: [ev] })).toBe('svc-deploy-ci');
    expect(extractEventSummary(ev, new Date('2026-12-24T21:43:32Z'))).toEqual({
      time: '21:43:32',
      action: 'secretsmanager:GetSecretValue',
      context: 'svc-deploy-ci from 10.42.18.104',
    });
    const flat = flattenEventFields(ev);
    expect(flat.map(([k]) => k)).not.toContain('_nano_detected_at');
    expect(flat).toContainEqual(['src_endpoint.ip', '10.42.18.104']);
    expect(severityLabel('critical')).toBe('Critical');
    expect(severityTextClass('critical')).toContain('text-destructive');
    expect(severityTextClass('high')).toContain('text-warning');
    expect(severityTextClass('medium')).toContain('text-muted-foreground');
  });
});

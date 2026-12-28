// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest';
import type { DetectionRule } from '@/lib/api/types';
import {
  bandOf,
  buildActivitySeries,
  buildRuleView,
  formatLagCompact,
  formatUtcMinute,
  formatUtcTimeHHMM,
  highlightLogic,
  matchSummary,
  primaryTactic,
  reconcileLastMatchLabel,
  ruleEditPath,
  ruleHasTactic,
  ruleMatchesSearch,
  ruleTactics,
  ruleTestPath,
  tacticId,
  tacticLabel,
} from './helpers';

const rule = (over: Partial<DetectionRule>) => ({ mode: 'live', ...over }) as DetectionRule;

describe('MITRE tactic mapping', () => {
  it('maps ids, slugs and names to the chip label', () => {
    expect(tacticLabel('TA0002')).toBe('Execution');
    expect(tacticLabel('ta0011')).toBe('Command and Control');
    expect(tacticLabel('command-and-control')).toBe('Command and Control');
    expect(tacticLabel('initial_access')).toBe('Initial Access');
    expect(tacticLabel('Stealth')).toBe('Defense Evasion');
    expect(tacticLabel('TA0043')).toBe('Reconnaissance');
  });
  it('maps labels back to ids', () => {
    expect(tacticId('Credential Access')).toBe('TA0006');
    expect(tacticId('TA0040')).toBe('TA0040');
  });
  it('filters on ANY tactic, id- or name-tagged', () => {
    const r = rule({ mitre_tactics: ['TA0001', 'execution'] });
    expect(ruleTactics(r)).toEqual(['Initial Access', 'Execution']);
    expect(primaryTactic(r)).toBe('Initial Access');
    expect(ruleHasTactic(r, 'Execution')).toBe(true);
    expect(ruleHasTactic(r, 'Impact')).toBe(false);
    expect(ruleHasTactic(r, 'All tactics')).toBe(true);
  });
});

describe('bandOf', () => {
  const now = new Date('2026-12-05T12:00:00Z');
  it('a rule matched 10 days ago is active, 31 days ago is silent', () => {
    expect(bandOf(rule({ last_match_at: '2026-11-25T12:00:00Z' }), now)).toBe('active');
    expect(bandOf(rule({ last_match_at: '2026-11-04T12:00:00Z' }), now)).toBe('silent');
    expect(bandOf(rule({}), now)).toBe('silent');
  });
});

describe('highlightLogic', () => {
  it('keeps dotted OCSF fields as one keyword token', () => {
    const parts = highlightLogic("metadata.log_source = 'okta' class_uid=3002 status_id=2");
    const kws = parts.filter((p) => p.type === 'kw').map((p) => p.v);
    expect(kws).toEqual(['metadata.log_source', 'class_uid', 'status_id']);
    expect(parts.find((p) => p.type === 'str')?.v).toBe("'okta'");
  });
});

describe('recent match helpers', () => {
  it('reads the envelope label and entity', () => {
    expect(matchSummary([{ _match_event_label: 'Failed logon', _match_entity: 'jdoe' }])).toEqual({
      label: 'Failed logon',
      entity: 'jdoe',
    });
    expect(matchSummary([])).toEqual({});
  });
  it('formats match time with date and UTC', () => {
    expect(formatUtcMinute('2026-12-05T16:45:03Z')).toBe('2026-12-05 16:45 UTC');
    expect(formatUtcMinute('2026-12-05 16:45:03')).toBe('2026-12-05 16:45 UTC');
    expect(formatUtcMinute(undefined)).toBe('—');
  });
  it('routes retro-hunt rules to their own editor', () => {
    expect(ruleEditPath({ id: 'rule_1', kind: 'retro_hunt' })).toBe('/rules/retro-hunt/rule_1');
    expect(ruleEditPath({ id: 'rule_1', kind: 'standard' })).toBe('/rules/editor/rule_1');
  });
});

describe('NAN-6163 landing page reconciliation and formatting helpers', () => {
  const now = new Date('2026-12-24T17:05:00Z');

  it('reconciles bandOf with todayCount and 28-day dailyStats so matching rules are never silent', () => {
    expect(bandOf(rule({ last_match_at: undefined }), now, { todayCount: 3 })).toBe('active');
    expect(
      bandOf(rule({ last_match_at: undefined }), now, {
        todayCount: 0,
        dailyStats: [{ date: '2026-12-10', match_count: 4, alert_count: 1 }],
      }),
    ).toBe('active');
    expect(bandOf(rule({ mode: 'staging', last_match_at: now.toISOString() }), now, { todayCount: 5 })).toBe('staging');
    expect(bandOf(rule({ mode: 'paused', last_match_at: now.toISOString() }), now, { todayCount: 5 })).toBe('disabled');
  });

  it('reconciles last-match label so a rule that matched today never says Never', () => {
    expect(reconcileLastMatchLabel(rule({ last_match_at: undefined }), 2, undefined, now)).toEqual({
      label: 'Today',
      hasMatched: true,
    });
    expect(
      reconcileLastMatchLabel(rule({ last_match_at: '2026-12-24T17:04:40Z' }), 1, undefined, now),
    ).toEqual({
      label: 'Just now',
      hasMatched: true,
    });
    expect(
      reconcileLastMatchLabel(rule({ last_match_at: '2026-12-20T12:00:00Z' }), 5, undefined, now),
    ).toEqual({
      label: 'Today',
      hasMatched: true,
    });
    expect(
      reconcileLastMatchLabel(
        rule({ last_match_at: undefined }),
        0,
        [{ date: '2026-12-21', match_count: 2, alert_count: 0 }],
        now,
      ),
    ).toEqual({
      label: '3d ago',
      hasMatched: true,
    });
    expect(reconcileLastMatchLabel(rule({ last_match_at: undefined }), 0, [], now)).toEqual({
      label: 'Never',
      hasMatched: false,
    });
  });

  it('builds 28 consecutive UTC days and preserves max(todayCount, statCount) for today', () => {
    const series = buildActivitySeries(
      [
        { date: '2026-12-23', match_count: 7, alert_count: 1 },
        { date: '2026-12-24', match_count: 12, alert_count: 2 },
      ],
      3,
      28,
      now,
    );
    expect(series).toHaveLength(28);
    expect(series[26]).toBe(7);
    expect(series[27]).toBe(12);
  });

  it('formats UTC HH:MM and compact scheduling lag cleanly without em-dashes', () => {
    expect(formatUtcTimeHHMM('2026-12-24T17:05:30Z')).toBe('17:05');
    expect(formatUtcTimeHHMM(undefined)).toBe('--:--');
    expect(formatLagCompact(42)).toBe('42s');
    expect(formatLagCompact(360)).toBe('6m');
    expect(formatLagCompact(3900)).toBe('1h 5m');
    expect(formatLagCompact(7200)).toBe('2h');
  });

  it('matches search across rule name, nPL logic, tactic, and owner', () => {
    const view = buildRuleView(
      rule({
        id: 'r1',
        name: 'cloudtrail_access_denied_burst',
        query: 'metadata.log_source="aws_cloudtrail" | stats count() as denied_count',
        mitre_tactics: ['TA0007'],
        author: 'dlussier',
      }),
      0,
      [],
    );
    expect(ruleMatchesSearch(view, 'cloudtrail')).toBe(true);
    expect(ruleMatchesSearch(view, 'denied_count')).toBe(true);
    expect(ruleMatchesSearch(view, 'discovery')).toBe(true);
    expect(ruleMatchesSearch(view, 'dlussier')).toBe(true);
    expect(ruleMatchesSearch(view, 'unmatched_token')).toBe(false);
  });

  it('picks the right Test on past data destination for edit vs read-only permissions', () => {
    expect(ruleTestPath({ id: 'r1', kind: 'standard', query: 'class_uid=3002' }, { canEdit: true, canSearch: true })).toBe(
      '/rules/editor/r1?test=1',
    );
    expect(ruleTestPath({ id: 'r1', kind: 'standard', query: 'class_uid=3002' }, { canEdit: false, canSearch: true })).toBe(
      '/search?q=class_uid%3D3002',
    );
    expect(ruleTestPath({ id: 'r2', kind: 'retro_hunt', query: '' }, { canEdit: false, canSearch: false })).toBe(
      '/rules/retro-hunt/r2',
    );
    expect(ruleTestPath({ id: 'r1', kind: 'standard', query: 'class_uid=3002' }, { canEdit: false, canSearch: false })).toBeNull();
  });
});

// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest';
import type { DetectionRule } from '@/lib/api/types';
import {
  bandOf,
  formatUtcMinute,
  highlightLogic,
  matchSummary,
  primaryTactic,
  ruleEditPath,
  ruleHasTactic,
  ruleTactics,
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

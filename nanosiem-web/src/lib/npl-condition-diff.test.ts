// SPDX-License-Identifier: AGPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import {
  buildDraftDiffSnapshot,
  computeIntraLineSegments,
  diffRuleVersions,
  formatVersionChangeReason,
  parseNplQueryToLines,
  type RuleVersionDiffSnapshot,
} from './npl-condition-diff';
import type { RuleVersionResponse } from './api/types';

function makeSnap(overrides: Partial<RuleVersionDiffSnapshot> = {}): RuleVersionDiffSnapshot {
  return {
    query: 'class_uid=3002 status_id=2',
    name: 'suspicious_logon',
    description: 'Detects suspicious logon attempts',
    severity: 'high',
    enabled: true,
    metadata_snapshot: {
      author: 'nano.rs',
      mode: 'alerting',
      detection_mode: 'realtime',
      dataset: 'logs',
      folder: 'nano-auth',
      alert_mode: 'grouped',
      mitre_tactics: ['TA0001'],
      mitre_techniques: ['T1078'],
      tags: ['auth', 'tier0'],
      playbook: null,
      schedule: null,
      lookback: null,
      reference_url: null,
      ai_triage_hints: {
        ignore_when: [],
        suspicious_when: [],
      },
    },
    ...overrides,
  };
}

describe('parseNplQueryToLines', () => {
  it('parses nested boolean groups, IN lists, and implicit AND into one condition per line', () => {
    const query =
      'enrichments.name="ioc_match" enrichments.provider="threatfox" action_id!=2 ' +
      '(metadata.log_source IN ("audit", "gcp_audit", "cf_audit") OR ' +
      '(http_response.code>=200 http_response.code<300 http_request.url.hostname!="get.nano.rs" dst_endpoint.hostname!="get.nano.rs"))';

    const parsed = parseNplQueryToLines(query);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;

    expect(parsed.lines.map((l) => `${'  '.repeat(l.indent)}${l.text}`)).toEqual([
      'enrichments.name="ioc_match"',
      'enrichments.provider="threatfox"',
      'action_id!=2',
      '(',
      '  metadata.log_source IN ("audit", "gcp_audit", "cf_audit")',
      '  OR (',
      '    http_response.code>=200',
      '    http_response.code<300',
      '    http_request.url.hostname!="get.nano.rs"',
      '    dst_endpoint.hostname!="get.nano.rs"',
      '  )',
      ')',
    ]);
  });

  it('preserves spaces, operators, pipes, and backslashes inside quoted strings and regex literals', () => {
    const query =
      'process.cmd_line="cmd.exe /c dir C:\\Windows\\System32\\" ' +
      'actor.user.name=/admin|root/i ' +
      'message="foo OR bar | stats" ' +
      '| stats count by actor.user.name ' +
      '| where count > 5';

    const parsed = parseNplQueryToLines(query);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;

    expect(parsed.lines.map((l) => l.text)).toEqual([
      'process.cmd_line="cmd.exe /c dir C:\\Windows\\System32\\"',
      'actor.user.name=/admin|root/i',
      'message="foo OR bar | stats"',
      '| stats count by actor.user.name',
      '| where count > 5',
    ]);
  });

  it('rejects unparseable syntax cleanly', () => {
    expect(parseNplQueryToLines('class_uid=3002 (status_id=2').ok).toBe(false);
    expect(parseNplQueryToLines('class_uid=3002 status_id="unterminated').ok).toBe(false);
    expect(parseNplQueryToLines('class_uid=3002 OR').ok).toBe(false);
    expect(parseNplQueryToLines('class_uid=3002 ()').ok).toBe(false);
    expect(parseNplQueryToLines('class_uid=3002 |').ok).toBe(false);
    expect(parseNplQueryToLines('class_uid=').ok).toBe(false);
    const deep = '('.repeat(70) + 'class_uid=3002' + ')'.repeat(70);
    expect(parseNplQueryToLines(deep).ok).toBe(false);
  });

  it('does not treat *, /, or - as arithmetic chaining in search mode (matches search_expr.rs)', () => {
    const cases: Array<[string, string[]]> = [
      ['host="web-01" * "error"', ['host="web-01"', '*', '"error"']],
      ['error * status_id=2', ['error', '*', 'status_id=2']],
      ['failed / blocked', ['failed', '/', 'blocked']],
      ['error - warning', ['error', '-', 'warning']],
    ];
    for (const [query, expected] of cases) {
      const parsed = parseNplQueryToLines(query);
      expect(parsed.ok, `Expected "${query}" to parse`).toBe(true);
      if (parsed.ok) {
        expect(parsed.lines.map((l) => l.text)).toEqual(expected);
      }
    }

    // Arithmetic chaining still works in `| where` mode on both LHS and RHS
    const whereParsed = parseNplQueryToLines(
      'class_uid=3002 | where last_seen - first_seen >= 300 | where a > 10 * b',
    );
    expect(whereParsed.ok).toBe(true);
    if (whereParsed.ok) {
      expect(whereParsed.lines.map((l) => l.text)).toEqual([
        'class_uid=3002',
        '| where last_seen - first_seen >= 300',
        '| where a > 10 * b',
      ]);
    }
  });

  it('enforces safe size and token ceilings without quadratic blowup', () => {
    // Many glued unmapped quotes parse cleanly in linear time
    const manyUnmapped = Array.from({ length: 120 }, (_, i) => `unmapped."k.${i}"="v${i}"`).join(' ');
    const parsedMany = parseNplQueryToLines(manyUnmapped);
    expect(parsedMany.ok).toBe(true);

    // Oversized query hits size ceiling cleanly and falls back without throwing
    const hugeLeft = 'class_uid=3002 ' + 'a="1234567890" '.repeat(2500);
    const hugeRight = 'class_uid=3002 ' + 'b="0987654321" '.repeat(2500);
    expect(parseNplQueryToLines(hugeLeft).ok).toBe(false);
    const hugeDiff = diffRuleVersions(makeSnap({ query: hugeLeft }), makeSnap({ query: hugeRight }));
    expect(hugeDiff.queryFallback).toBe(true);
    expect(hugeDiff.hasChanges).toBe(true);
    expect(hugeDiff.sections[0].fallbackReason).toBe('Query exceeds diff size limit');

    // Too many conditions (>500 combined) falls back cleanly instead of running Myers on huge arrays
    const wideLeft = Array.from({ length: 260 }, (_, i) => `f${i}=1`).join(' ');
    const wideRight = Array.from({ length: 260 }, (_, i) => `f${i}=2`).join(' ');
    const wideDiff = diffRuleVersions(makeSnap({ query: wideLeft }), makeSnap({ query: wideRight }));
    expect(wideDiff.queryFallback).toBe(true);
    expect(wideDiff.hasChanges).toBe(true);

    // Intra-line token ceiling short-circuits cleanly
    const longLeft = Array.from({ length: 250 }, (_, i) => `t${i}`).join(' ');
    const longRight = Array.from({ length: 250 }, (_, i) => `u${i}`).join(' ');
    const intra = computeIntraLineSegments(longLeft, longRight);
    expect(intra.leftSegments).toEqual([{ text: longLeft, mark: 'removed' }]);
    expect(intra.rightSegments).toEqual([{ text: longRight, mark: 'added' }]);
  });
});

describe('diffRuleVersions', () => {
  it('detects 1 condition changed (highlighting only the added IN item) and 2 conditions added', () => {
    const v2 = makeSnap({
      query:
        'enrichments.name="ioc_match" enrichments.provider="threatfox" action_id!=2 ' +
        '(metadata.log_source IN ("audit", "gcp_audit") OR (http_response.code>=200 http_response.code<300))',
    });
    const v3 = makeSnap({
      query:
        'enrichments.name="ioc_match" enrichments.provider="threatfox" action_id!=2 ' +
        '(metadata.log_source IN ("audit", "gcp_audit", "cf_audit") OR ' +
        '(http_response.code>=200 http_response.code<300 http_request.url.hostname!="get.nano.rs" dst_endpoint.hostname!="get.nano.rs"))',
    });

    const result = diffRuleVersions(v2, v3, { queryStartLine: 17, settingsLineRange: [1, 15] });
    expect(result.hasChanges).toBe(true);
    expect(result.queryFallback).toBe(false);
    expect(result.summary).toBe('1 condition changed, 2 added');
    expect(result.sections[0].id).toBe('query');
    expect(result.sections[0].note).toBe('Line 17, shown one condition per line');

    const changedRow = result.sections[0].rows.find((r) => r.kind === 'changed');
    expect(changedRow).toBeDefined();
    expect(changedRow!.indent).toBe(1);
    expect(changedRow!.rightSegments).toEqual([
      { text: 'metadata.log_source IN ("audit", "gcp_audit"', mark: 'same' },
      { text: ', "cf_audit"', mark: 'added' },
      { text: ')', mark: 'same' },
    ]);
    expect(changedRow!.copyClause).toBe('metadata.log_source IN ("audit", "gcp_audit")');

    const addedRows = result.sections[0].rows.filter((r) => r.kind === 'added');
    expect(addedRows).toHaveLength(2);
    expect(addedRows.map((r) => r.rightSegments.map((s) => s.text).join(''))).toEqual([
      'http_request.url.hostname!="get.nano.rs"',
      'dst_endpoint.hostname!="get.nano.rs"',
    ]);
  });

  it('ignores pure whitespace, formatting, and comment differences', () => {
    const compact = makeSnap({
      query:
        'class_uid=3002 status_id=2 (user.name IN ("alice","bob") OR src_endpoint.ip="10.0.0.1") | where count>5',
    });
    const reformatted = makeSnap({
      query: `// Detect brute force
class_uid = 3002
  AND status_id = 2
  (
    user.name IN ( "alice" ,  "bob" )
    OR src_endpoint.ip = "10.0.0.1"
  )
  | where count   >   5 /* threshold */`,
    });

    const result = diffRuleVersions(compact, reformatted);
    expect(result.hasChanges).toBe(false);
    expect(result.summary).toBe('No differences from current.');
    expect(result.sections.every((s) => !s.hasChanges)).toBe(true);
  });

  it('shows removed conditions and replaced values clearly in both split and inline segments', () => {
    const older = makeSnap({
      query: 'class_uid=1007 process.name="cmd.exe" actor.user.name!="svc_backup" http_response.code>=200',
    });
    const newer = makeSnap({
      query: 'class_uid=1007 process.name="powershell.exe" http_response.code>=400',
    });

    const result = diffRuleVersions(older, newer);
    expect(result.summary).toBe('2 conditions changed, 1 removed');

    const queryRows = result.sections[0].rows;
    const procRow = queryRows.find(
      (r) => r.kind === 'changed' && r.leftSegments.some((s) => s.text.includes('cmd.exe')),
    );
    expect(procRow).toBeDefined();
    expect(procRow!.leftSegments).toEqual([
      { text: 'process.name=', mark: 'same' },
      { text: '"cmd.exe"', mark: 'removed' },
    ]);
    expect(procRow!.rightSegments).toEqual([
      { text: 'process.name=', mark: 'same' },
      { text: '"powershell.exe"', mark: 'added' },
    ]);
    expect(procRow!.inlineSegments).toEqual([
      { text: 'process.name=', mark: 'same' },
      { text: '"cmd.exe"', mark: 'removed' },
      { text: '"powershell.exe"', mark: 'added' },
    ]);

    const removedRow = queryRows.find((r) => r.kind === 'removed');
    expect(removedRow).toBeDefined();
    expect(removedRow!.leftSegments[0].text).toBe('actor.user.name!="svc_backup"');
    expect(removedRow!.rightSegments).toEqual([]);
    expect(removedRow!.copyClause).toBe('actor.user.name!="svc_backup"');
  });

  it('falls back to wrapped word-level diff when either query fails to parse', () => {
    const broken = makeSnap({ query: 'class_uid=3002 (status_id=2 user.name="admin"' });
    const fixed = makeSnap({ query: 'class_uid=3002 (status_id=2 user.name="root")' });

    const result = diffRuleVersions(broken, fixed);
    expect(result.queryFallback).toBe(true);
    expect(result.hasChanges).toBe(true);
    const querySection = result.sections.find((s) => s.id === 'query')!;
    expect(querySection.fallback).toBe(true);
    expect(querySection.rows.length).toBeGreaterThan(0);
    expect(querySection.rows[0].leftSegments.some((s) => s.mark === 'removed')).toBe(true);
    expect(querySection.rows[0].rightSegments.some((s) => s.mark === 'added')).toBe(true);
  });

  it('diffs triage hints and sorts changed sections first', () => {
    const v1 = makeSnap({
      metadata_snapshot: {
        ...makeSnap().metadata_snapshot!,
        ai_triage_hints: { ignore_when: [], suspicious_when: [] },
      },
    });
    const v2 = makeSnap({
      metadata_snapshot: {
        ...makeSnap().metadata_snapshot!,
        ai_triage_hints: {
          ignore_when: ['Known scanner IPs with no successful response are likely benign.'],
          suspicious_when: [],
        },
      },
    });

    const result = diffRuleVersions(v1, v2, { noDiffTargetLabel: 'v1' });
    expect(result.hasChanges).toBe(true);
    expect(result.summary).toBe('1 triage hint added');
    // Changed section ("Triage hints") must come first!
    expect(result.sections.map((s) => s.id)).toEqual(['triage_hints', 'query', 'settings']);
    expect(result.sections[0].note).toBe('1 added');
    expect(result.sections[1].note).toBe('No changes');
    expect(result.sections[2].note).toBe('No changes');
  });

  it('reports honest notCaptured notes for both triage hints and settings when metadata_snapshot is missing', () => {
    const legacy = makeSnap({ metadata_snapshot: null });
    const modern = makeSnap();

    const result = diffRuleVersions(legacy, modern, { settingsLineRange: [1, 15] });
    const hintsSection = result.sections.find((s) => s.id === 'triage_hints')!;
    expect(hintsSection.notCaptured).toBe(true);
    expect(hintsSection.hasChanges).toBe(false);
    expect(hintsSection.note).toBe('Not captured in older versions');

    const settingsSection = result.sections.find((s) => s.id === 'settings')!;
    expect(settingsSection.notCaptured).toBe(true);
    expect(settingsSection.hasChanges).toBe(false);
    expect(settingsSection.note).toBe('Extended settings not captured in older versions');
    expect(settingsSection.note).not.toMatch(/no changes/i);

    // When a basic field differs on a legacy snapshot, keep notCaptured and append the caveat
    const legacyChanged = makeSnap({ severity: 'low', metadata_snapshot: null });
    const changedResult = diffRuleVersions(legacyChanged, modern, { settingsLineRange: [1, 15] });
    const changedSettings = changedResult.sections.find((s) => s.id === 'settings')!;
    expect(changedSettings.notCaptured).toBe(true);
    expect(changedSettings.hasChanges).toBe(true);
    expect(changedSettings.note).toBe(
      'Lines 1 to 15, 1 changed, extended settings not captured in older versions',
    );
  });

  it('diffs YAML frontmatter settings by key and normalizes detection_mode spelling', () => {
    const v1 = makeSnap({
      severity: 'medium',
      metadata_snapshot: {
        ...makeSnap().metadata_snapshot!,
        detection_mode: 'real-time',
        folder: 'nano-auth',
        tags: ['auth'],
      },
    });
    const v2 = makeSnap({
      severity: 'high',
      metadata_snapshot: {
        ...makeSnap().metadata_snapshot!,
        detection_mode: 'realtime', // semantically identical to real-time
        folder: 'nano-identity',
        tags: ['auth', 'tier0'],
      },
    });

    const result = diffRuleVersions(v1, v2);
    const settingsSection = result.sections.find((s) => s.id === 'settings')!;
    expect(settingsSection.hasChanges).toBe(true);
    // severity, folder, tags changed; detection_mode normalized to equal
    expect(settingsSection.rows).toHaveLength(3);
    expect(result.sections[0].id).toBe('settings');
    expect(result.summary).toBe('3 settings changed');
  });

  it('compares saved version against unsaved draft snapshot cleanly', () => {
    const saved = makeSnap();
    const draft = buildDraftDiffSnapshot({
      query: 'class_uid=3002 status_id=2 user.name!="svc_health"',
      metadata: {
        title: 'suspicious_logon',
        description: 'Detects suspicious logon attempts',
        author: 'nano.rs',
        severity: 'high',
        mode: 'alerting',
        detection_mode: 'realtime',
        dataset: 'logs',
        folder: 'nano-auth',
        alert_mode: 'grouped',
        mitre_tactics: 'TA0001',
        mitre_techniques: 'T1078',
        tags: 'auth, tier0',
      },
      triageHints: { ignore_when: [], suspicious_when: [] },
    });

    const result = diffRuleVersions(saved, draft, { noDiffTargetLabel: 'unsaved draft' });
    expect(result.hasChanges).toBe(true);
    expect(result.summary).toBe('1 condition added');
  });
});

describe('formatVersionChangeReason', () => {
  const baseVersion = (overrides: Partial<RuleVersionResponse>): RuleVersionResponse => ({
    id: 10,
    rule_id: 'rule_1',
    version_number: 2,
    query: 'class_uid=3002',
    name: 'test_rule',
    severity: 'high',
    enabled: true,
    is_active: false,
    created_at: new Date().toISOString(),
    change_reason: 'manual_edit',
    ...overrides,
  });

  it('maps stored reason codes to plain English', () => {
    expect(formatVersionChangeReason(baseVersion({ change_reason: 'initial_creation' }))).toBe(
      'Rule created',
    );
    expect(formatVersionChangeReason(baseVersion({ change_reason: 'manual_edit' }))).toBe(
      'Edited',
    );
    expect(formatVersionChangeReason(baseVersion({ change_reason: 'auto_tuning' }))).toBe(
      'Tuned by pivt',
    );
    expect(formatVersionChangeReason(baseVersion({ change_reason: 'repo_sync' }))).toBe(
      'Synced from repository',
    );
    expect(formatVersionChangeReason(baseVersion({ change_reason: 'mode_change_to_realtime' }))).toBe(
      'Switched to real-time',
    );
    expect(
      formatVersionChangeReason(
        baseVersion({ change_reason: 'revert', reverted_from_version: 42 }),
        null,
        [
          { id: 41, version_number: 1 },
          { id: 42, version_number: 2 },
        ],
      ),
    ).toBe('Restored from v2');
  });

  it('infers what was edited on manual_edit when predecessor is provided', () => {
    const v1 = baseVersion({
      id: 1,
      version_number: 1,
      query: 'class_uid=3002',
      severity: 'medium',
      metadata_snapshot: { ai_triage_hints: { ignore_when: [], suspicious_when: [] } },
    });
    const v2Settings = baseVersion({
      id: 2,
      version_number: 2,
      query: 'class_uid=3002',
      severity: 'high',
      change_reason: 'manual_edit',
      metadata_snapshot: { ai_triage_hints: { ignore_when: [], suspicious_when: [] } },
    });
    expect(formatVersionChangeReason(v2Settings, v1)).toBe('Settings edited');

    const v2Hints = baseVersion({
      id: 3,
      version_number: 2,
      query: 'class_uid=3002',
      severity: 'medium',
      change_reason: 'manual_edit',
      metadata_snapshot: {
        ai_triage_hints: { ignore_when: ['Benign scanner'], suspicious_when: [] },
      },
    });
    expect(formatVersionChangeReason(v2Hints, v1)).toBe('Triage hints edited');

    // No semantic diff (e.g. whitespace-only edit) falls through to 'Edited', never 'Query edited'
    const v2Noop = baseVersion({
      id: 4,
      version_number: 2,
      query: '  class_uid = 3002  ',
      severity: 'medium',
      change_reason: 'manual_edit',
      metadata_snapshot: { ai_triage_hints: { ignore_when: [], suspicious_when: [] } },
    });
    expect(formatVersionChangeReason(v2Noop, v1)).toBe('Edited');

    // Combined multi-section edits produce accurate combined labels
    const v2QueryAndSettings = baseVersion({
      id: 5,
      version_number: 2,
      query: 'class_uid=3002 status_id=2',
      severity: 'high',
      change_reason: 'manual_edit',
      metadata_snapshot: { ai_triage_hints: { ignore_when: [], suspicious_when: [] } },
    });
    expect(formatVersionChangeReason(v2QueryAndSettings, v1)).toBe('Query and settings edited');

    const v2QueryAndHints = baseVersion({
      id: 6,
      version_number: 2,
      query: 'class_uid=3002 status_id=2',
      severity: 'medium',
      change_reason: 'manual_edit',
      metadata_snapshot: {
        ai_triage_hints: { ignore_when: ['Scanner'], suspicious_when: [] },
      },
    });
    expect(formatVersionChangeReason(v2QueryAndHints, v1)).toBe('Query and triage hints edited');

    const v2SettingsAndHints = baseVersion({
      id: 7,
      version_number: 2,
      query: 'class_uid=3002',
      severity: 'high',
      change_reason: 'manual_edit',
      metadata_snapshot: {
        ai_triage_hints: { ignore_when: ['Scanner'], suspicious_when: [] },
      },
    });
    expect(formatVersionChangeReason(v2SettingsAndHints, v1)).toBe('Settings and triage hints edited');

    const v2AllThree = baseVersion({
      id: 8,
      version_number: 2,
      query: 'class_uid=3002 status_id=2',
      severity: 'high',
      change_reason: 'manual_edit',
      metadata_snapshot: {
        ai_triage_hints: { ignore_when: ['Scanner'], suspicious_when: [] },
      },
    });
    expect(formatVersionChangeReason(v2AllThree, v1)).toBe(
      'Query, settings, and triage hints edited',
    );
  });
});

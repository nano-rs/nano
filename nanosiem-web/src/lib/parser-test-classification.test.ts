// SPDX-License-Identifier: AGPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import {
  buildEventFieldRows,
  buildVrlFieldLineIndex,
  classifyParserTestResult,
  computeParserDiagnostics,
  deriveEventTitle,
  findFieldSourceLine,
  isFallbackField,
  summarizeParserResults,
} from './parser-test-classification';

describe('classifyParserTestResult (NAN-6202)', () => {
  it('classifies a valid non-zero OCSF class without parse_fallback as matched', () => {
    const res = classifyParserTestResult({
      success: true,
      output: {
        class_uid: 6003,
        class_name: 'API Activity',
        category_uid: 6,
      },
      schema_validation: { valid: true, schema_version: '1.9.0', errors: [], warnings: [] },
    });
    expect(res).toEqual({
      outcome: 'matched',
      label: 'API Activity',
      classUid: 6003,
      className: 'API Activity',
      isParseFallback: false,
    });
  });

  it('falls back to Class <uid> when matched event omits class_name', () => {
    const res = classifyParserTestResult({
      success: true,
      output: { class_uid: 4002 },
    });
    expect(res.outcome).toBe('matched');
    expect(res.label).toBe('Class 4002');
  });

  it('classifies class_uid === 0 as fallback (Base Event, no rule) even when VRL succeeded', () => {
    const res = classifyParserTestResult({
      success: true,
      output: {
        class_uid: 0,
        class_name: 'Base Event',
        category_uid: 0,
        activity_id: 99,
      },
      schema_validation: { valid: true, schema_version: '1.9.0', errors: [], warnings: [] },
    });
    expect(res.outcome).toBe('fallback');
    expect(res.label).toBe('Base Event, no rule');
    expect(res.classUid).toBe(0);
  });

  it('classifies non-zero class_uid with unmapped.parse_fallback=true as Fallback, no rule', () => {
    const res = classifyParserTestResult({
      success: true,
      output: {
        class_uid: 6003,
        class_name: 'API Activity',
        unmapped: { parse_fallback: true },
      },
    });
    expect(res.outcome).toBe('fallback');
    expect(res.label).toBe('Fallback, no rule');
    expect(res.isParseFallback).toBe(true);
  });

  it('does not treat unmapped.parse_fallback=false as fallback', () => {
    const res = classifyParserTestResult({
      success: true,
      output: {
        class_uid: 6003,
        class_name: 'API Activity',
        unmapped: { parse_fallback: false },
      },
    });
    expect(res.outcome).toBe('matched');
    expect(res.label).toBe('API Activity');
  });

  it('classifies OCSF schema errors as error (OCSF error)', () => {
    const res = classifyParserTestResult({
      success: false,
      error: 'OCSF validation failed: time: required',
      output: { class_uid: 6003, class_name: 'API Activity' },
      schema_validation: {
        valid: false,
        schema_version: '1.9.0',
        errors: [{ code: 'MISSING_REQUIRED', attribute_path: 'time', message: 'required' }],
        warnings: [],
      },
    });
    expect(res.outcome).toBe('error');
    expect(res.label).toBe('OCSF error');
  });

  it('classifies VRL parse failure as error (Parse error)', () => {
    const res = classifyParserTestResult({
      success: false,
      error: 'function call error for "parse_json"',
    });
    expect(res.outcome).toBe('error');
    expect(res.label).toBe('Parse error');
  });

  it('supports UDM deployments (isOcsf: false) without treating missing class_uid as Base Event fallback', () => {
    const withEventType = classifyParserTestResult(
      {
        success: true,
        output: {
          event_type: 'USER_LOGIN',
          principal: { user: { userid: 'alice' } },
        },
      },
      { isOcsf: false },
    );
    expect(withEventType.outcome).toBe('matched');
    expect(withEventType.label).toBe('USER_LOGIN');

    const genericUdm = classifyParserTestResult(
      {
        success: true,
        output: { principal: { hostname: 'web-01' } },
      },
      { isOcsf: false },
    );
    expect(genericUdm.outcome).toBe('matched');
    expect(genericUdm.label).toBe('Parsed');

    const udmFallback = classifyParserTestResult(
      {
        success: true,
        output: { unmapped: { parse_fallback: 'unparsable input' } },
      },
      { isOcsf: false },
    );
    expect(udmFallback.outcome).toBe('fallback');
    expect(udmFallback.label).toBe('Fallback, no rule');
  });
});

describe('summarizeParserResults', () => {
  const matched = classifyParserTestResult({
    success: true,
    output: { class_uid: 6003, class_name: 'API Activity' },
  });
  const fallback = classifyParserTestResult({
    success: true,
    output: { class_uid: 0, class_name: 'Base Event' },
  });
  const errored = classifyParserTestResult({
    success: false,
    error: 'boom',
  });

  it('computes honest live summaries (partial, none, all, plus errors)', () => {
    const partial = summarizeParserResults([
      { newParse: matched },
      { newParse: matched },
      ...Array.from({ length: 8 }, () => ({ newParse: fallback })),
    ]);
    expect(partial.text).toBe('10 events, 2 matched a rule');
    expect(partial.errorLabel).toBeNull();

    const none = summarizeParserResults(Array.from({ length: 8 }, () => ({ newParse: fallback })));
    expect(none.text).toBe('8 events, none matched a rule');

    const singleFallback = summarizeParserResults([{ newParse: fallback }]);
    expect(singleFallback.text).toBe('1 event, did not match a rule');

    const all = summarizeParserResults(Array.from({ length: 10 }, () => ({ newParse: matched })));
    expect(all.text).toBe('10 events, all matched a rule');

    const withErr = summarizeParserResults([
      { newParse: matched },
      { newParse: errored },
      { newParse: errored },
    ]);
    expect(withErr.text).toBe('3 events, 1 matched a rule');
    expect(withErr.errorLabel).toBe('2 failed');
  });

  it('computes draft comparison summaries (up from, down from, unchanged)', () => {
    const up = summarizeParserResults([
      { newParse: matched, currentParse: matched },
      { newParse: matched, currentParse: matched },
      ...Array.from({ length: 8 }, () => ({ newParse: matched, currentParse: fallback })),
    ]);
    expect(up.hasComparison).toBe(true);
    expect(up.text).toBe('10 of 10 match a rule, up from 2');

    const unchanged = summarizeParserResults([
      { newParse: matched, currentParse: matched },
      { newParse: matched, currentParse: matched },
      ...Array.from({ length: 8 }, () => ({ newParse: fallback, currentParse: fallback })),
    ]);
    expect(unchanged.text).toBe('2 of 10 match a rule, unchanged');

    const down = summarizeParserResults([
      { newParse: matched, currentParse: matched },
      { newParse: fallback, currentParse: matched },
      { newParse: fallback, currentParse: matched },
      ...Array.from({ length: 7 }, () => ({ newParse: fallback, currentParse: fallback })),
    ]);
    expect(down.text).toBe('1 of 10 matches a rule, down from 3');
  });
});

describe('deriveEventTitle', () => {
  it('prefers api.operation, app.name, HTTP method+path, or raw endpoint KV before generic activity_name', () => {
    expect(
      deriveEventTitle({ 'api.operation': 'storage.buckets.update', activity_name: 'Update' }, '{}', 0),
    ).toBe('storage.buckets.update');

    expect(
      deriveEventTitle({ 'app.name': 'Auth service', activity_name: 'Other' }, 'raw', 0),
    ).toBe('Auth service');

    expect(
      deriveEventTitle(
        { activity_name: 'Other' },
        '2026/12/26 14:31:21 [watchdog.executeEndpoint] Monitored group=Auth; endpoint=Auth service; success=true',
        0,
      ),
    ).toBe('Auth service');

    expect(
      deriveEventTitle({ 'http_request.http_method': 'POST', 'http_request.url.path': '/v1/login' }, '', 0),
    ).toBe('POST /v1/login');
  });
});

describe('buildVrlFieldLineIndex & findFieldSourceLine', () => {
  const sampleVrl = [
    '# GCP parser snippet',
    'if principal != "" {',
    '    user = { "name": principal }',
    '    if contains(principal, "@") { user.email_addr = principal }',
    '}',
    'src = { "ip": "0.0.0.0" }',
    'if is_ipv4(caller_ip) { src = { "ip": downcase(caller_ip) } }',
    'api_obj = { "operation": method_name, "service": { "name": string(pp.serviceName) ?? "unknown" } }',
    'ocsf = {',
    '    "class_uid": 6003,',
    '    "class_name": "API Activity",',
    '    "api": api_obj,',
    '    "actor": { "user": user },',
    '    "src_endpoint": src',
    '}',
    'res = { "uid": rname, "name": rname }',
    'res.type = rtype',
    'ocsf.resources = [res]',
  ].join('\n');

  it('resolves exact keys, variable bindings, and array-normalized paths to 1-based VRL lines', () => {
    const index = buildVrlFieldLineIndex(sampleVrl);
    expect(findFieldSourceLine(index, 'class_uid')).toBe(10);
    expect(findFieldSourceLine(index, 'class_name')).toBe(11);
    expect(findFieldSourceLine(index, 'actor.user.name')).toBe(3);
    expect(findFieldSourceLine(index, 'actor.user.email_addr')).toBe(4);
    expect(findFieldSourceLine(index, 'src_endpoint.ip')).toBe(7);
    expect(findFieldSourceLine(index, 'api.operation')).toBe(8);
    expect(findFieldSourceLine(index, 'api.service.name')).toBe(8);
    expect(findFieldSourceLine(index, 'resources[0].name')).toBe(16);
    expect(findFieldSourceLine(index, 'resources[0].type')).toBe(17);
  });

  it('ignores # inside string literals when stripping inline comments', () => {
    const vrl = [
      'src = { "ip": "10.0.0.1", "label": "prod #1" } # trailing comment',
      'ocsf = { "src_endpoint": src }',
    ].join('\n');
    const index = buildVrlFieldLineIndex(vrl);
    expect(findFieldSourceLine(index, 'src_endpoint.ip')).toBe(1);
    expect(findFieldSourceLine(index, 'src_endpoint.label')).toBe(1);
  });

  it('does not confuse == comparisons with assignments (P2-5) and ignores braces inside regex/strings (P3-6)', () => {
    const vrl = [
      'user = { "name": "alice" }',
      '.class_uid = 6003',
      'if .class_uid == 0 { log("skip") }',
      'if user.name == "admin" { log("admin") }',
      'ocsf = {',
      '  "pattern": parse_regex(.message, r\'\\{(?P<id>[0-9]+)\\}\'),',
      '  "actor": {',
      '    "user": user',
      '  },',
      '  "severity_id": 1',
      '}',
    ].join('\n');
    const index = buildVrlFieldLineIndex(vrl);
    expect(findFieldSourceLine(index, 'class_uid')).toBe(2);
    expect(findFieldSourceLine(index, 'actor.user.name')).toBe(1);
    expect(findFieldSourceLine(index, 'severity_id')).toBe(10);
  });
});

describe('buildEventFieldRows', () => {
  it('tints fallback fields on Base Event rows and hides line links for fallback events', () => {
    const classification = classifyParserTestResult({
      success: true,
      output: { class_uid: 0, class_name: 'Base Event' },
    });
    expect(isFallbackField('class_uid')).toBe(true);
    expect(isFallbackField('cloud.provider')).toBe(false);

    const { rows, totalCount } = buildEventFieldRows({
      newFields: {
        class_uid: '0',
        class_name: 'Base Event',
        'cloud.provider': 'GCP',
      },
      classification,
      lineIndex: buildVrlFieldLineIndex('"class_uid": 0'),
      showLineLinks: true,
      onlyChanges: false,
    });
    expect(totalCount).toBe(3);
    expect(rows.find((r) => r.key === 'class_uid')?.tone).toBe('fallback');
    expect(rows.find((r) => r.key === 'class_uid')?.lineNumber).toBeNull();
    expect(rows.find((r) => r.key === 'cloud.provider')?.tone).toBe('default');
  });

  it('computes new, was <prev>, removed diff annotations and supports onlyChanges filter', () => {
    const classification = classifyParserTestResult({
      success: true,
      output: { class_uid: 6002, class_name: 'Application Lifecycle' },
    });
    const newFields = {
      class_uid: '6002',
      class_name: 'Application Lifecycle',
      'app.name': 'Auth service',
      'cloud.provider': 'GCP',
    };
    const currentFields = {
      class_uid: '0',
      class_name: 'Base Event',
      'cloud.provider': 'GCP',
      'unmapped.old_only': 'gone',
    };

    const all = buildEventFieldRows({
      newFields,
      currentFields,
      classification,
      showLineLinks: false,
      onlyChanges: false,
    });
    expect(all.totalCount).toBe(5);
    expect(all.changedCount).toBe(4);
    expect(all.rows.find((r) => r.key === 'app.name')).toMatchObject({
      value: 'Auth service',
      changeNote: 'new',
      tone: 'changed',
    });
    expect(all.rows.find((r) => r.key === 'class_uid')).toMatchObject({
      value: '6002',
      changeNote: 'was 0',
      tone: 'changed',
    });
    expect(all.rows.find((r) => r.key === 'unmapped.old_only')).toMatchObject({
      value: 'gone',
      changeNote: 'removed',
      tone: 'removed',
    });

    const filtered = buildEventFieldRows({
      newFields,
      currentFields,
      classification,
      showLineLinks: false,
      onlyChanges: true,
    });
    expect(filtered.rows.map((r) => r.key)).not.toContain('cloud.provider');
    expect(filtered.rows).toHaveLength(4);
  });
});

describe('computeParserDiagnostics', () => {
  it('surfaces VRL syntax errors, 0.0.0.0 IP fallback smells, fallback events, and log-level mismatches with jump targets', () => {
    const vrl = [
      'src = { "ip": "0.0.0.0" }',
      '. = merge(., { "class_uid": 0 })',
    ].join('\n');
    const fallbackParse = {
      success: true,
      output: {
        class_uid: 0,
        class_name: 'Base Event',
        metadata: { log_level: 'error' },
      },
    };
    const diags = computeParserDiagnostics({
      vrlCode: vrl,
      validationResult: {
        valid: false,
        errors: ['error[E203]: syntax error'],
        diagnostics: [{ severity: 'error', line: 2, code: 'E203', message: 'unexpected token' }],
      },
      events: [
        {
          input: '2026/12/26 [watchdog] endpoint=Auth service; success=true',
          parse: fallbackParse,
          classification: classifyParserTestResult(fallbackParse),
        },
      ],
    });

    expect(diags.find((d) => d.kind === 'vrl-syntax')?.line).toBe(2);
    expect(diags.find((d) => d.kind === 'vrl-smell')?.line).toBe(1);
    expect(diags.find((d) => d.kind === 'fallback')?.eventIndex).toBe(0);
    expect(diags.find((d) => d.kind === 'level-mismatch')?.eventIndex).toBe(0);
  });

  it('uses accurate diagnostic copy for non-Base-Event parse_fallback and skips pass-through smell for extensions', () => {
    const nonZeroFallback = {
      success: true,
      output: {
        class_uid: 4001,
        class_name: 'Network Activity',
        unmapped: { parse_fallback: 'unparsable input' },
      },
    };
    const diags = computeParserDiagnostics({
      vrlCode: '. = .',
      events: [
        {
          input: 'raw',
          parse: nonZeroFallback,
          classification: classifyParserTestResult(nonZeroFallback),
        },
      ],
      isExtension: true,
    });
    expect(diags.find((d) => d.id === 'vrl-raw-passthrough')).toBeUndefined();
    const fb = diags.find((d) => d.kind === 'fallback');
    expect(fb?.title).toBe('1 of 1 event fell back without a rule match');
    expect(fb?.description).toContain('unmapped.parse_fallback');
  });
});

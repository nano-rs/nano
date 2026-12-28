// SPDX-License-Identifier: AGPL-3.0-or-later
// NAN-5716: a load/save round trip in the rule editor must not rewrite what is
// stored. Before: a description with `"` or `\` gained a layer of escaping on
// every save, and `informational` failed validation (the editor coerced it to
// `low`). Either rewrote a repository-linked rule, which then read DRIFT.
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { parse as parseYaml } from 'yaml';
import {
  createDetectionTemplate,
  findFrontmatterBounds,
  parseDetectionMetadata,
  serializeDetectionMetadata,
  validateMetadata,
} from './detection-metadata';
import { isInYamlSection } from '@/components/editor/detection-language';
import { getAutocompleteSuggestions } from './yaml-autocomplete';
import { highlightYaml } from './syntax-highlight';

function roundTrip(description: string) {
  const yaml = serializeDetectionMetadata({ title: 'rule_a', description, severity: 'low' }, 'class_uid=3002');
  return parseDetectionMetadata(yaml).metadata.description;
}

function extractFrontmatter(doc: string): string {
  const m = doc.match(/^---\n([\s\S]*?)\n---/);
  if (!m) throw new Error(`missing frontmatter in:\n${doc}`);
  return m[1];
}

describe('detection metadata round trip (NAN-5716)', () => {
  it('keeps quotes and backslashes in a description unchanged', () => {
    for (const d of [
      'say "hi"',
      'C:\\Windows\\System32',
      'trailing \\',
      'both \\"x\\"',
      'He said "don\'t"',
      'plain',
    ]) {
      expect(roundTrip(d)).toBe(d);
      // Stable across repeated saves, not one escape layer per save.
      expect(roundTrip(roundTrip(d) ?? '')).toBe(d);
    }
  });

  it('avoids escaped double-quote noise on single-line descriptions containing quotes', () => {
    const serialized = serializeDetectionMetadata(
      { title: 'rule_a', description: 'Detects "suspicious" login', severity: 'low' },
      'class_uid=3002',
    );
    expect(serialized).toContain(`description: 'Detects "suspicious" login'`);
    expect(serialized).not.toContain('\\"');
    const parsed = parseDetectionMetadata(serialized);
    expect(parsed.metadata.description).toBe('Detects "suspicious" login');
    expect((parseYaml(extractFrontmatter(serialized)) as Record<string, unknown>).description).toBe(
      'Detects "suspicious" login',
    );
  });

  it('accepts and keeps the informational severity', () => {
    const yaml = serializeDetectionMetadata({ title: 'rule_a', description: '', severity: 'informational' }, 'x');
    const { metadata } = parseDetectionMetadata(yaml);
    expect(metadata.severity).toBe('informational');
    expect(validateMetadata(metadata)).toEqual([]);
  });

  it('single-quoted scalars are left as written and unescape doubled single quotes', () => {
    const { metadata } = parseDetectionMetadata("---\ntitle: rule_a\ndescription: 'a \\\" b'\n---\nx");
    expect(metadata.description).toBe('a \\" b');

    const { metadata: escaped } = parseDetectionMetadata("---\ntitle: rule_a\ndescription: 'don''t panic'\n---\nx");
    expect(escaped.description).toBe("don't panic");
  });

  it('the editor loads severity and lookback exactly as stored', () => {
    const editor = readFileSync(resolve(__dirname, '../pages/RuleEditorRedesign.tsx'), 'utf8');
    expect(editor).not.toContain("apiRule.severity === 'informational' ? 'low'");
    expect(editor).toContain(
      "const lookback = apiRule.lookback_minutes ? formatMinutesToDuration(apiRule.lookback_minutes) : '';",
    );
  });
});

describe('multi-line YAML block scalars and AI-authored descriptions (NAN-6243)', () => {
  const agentDescription = [
    'A single source IP making six or more requests to the platform authentication surface (/api/auth/get-session, /api/auth/sign-in/social) with successful responses. On 2026-12-27 this was 195.37.190.73, which drove two tight bursts of session+social-signin calls (200/204) with a Chrome UA tagged to a *.pocs.work research host — the only IP in the window to touch these endpoints at all. Bursty session/social-login enumeration from one IP is an account-takeover or auth-bypass probe signal.',
    '',
    'Agent detection written by hunt Nano Edge WAF Bypass & Exploit Follow-Through Hunt (pb_7t97mc206a82va58wb28gakxb8) from finding lead_1phw2bhz349pk95pchc6w0j0dq on 2026-12-27. Live only: it never alerts.',
  ].join('\n');

  it('emits clean YAML literal block scalar (|-) with 2-space indent, zero quote escapes, and lossless round-trip', () => {
    const serialized = serializeDetectionMetadata(
      {
        title: 'agent_nano_edge_waf_bypass_exp_auth_surface_burst_social_signin',
        description: agentDescription,
        author: 'hunt:nano_edge_waf_bypass_exp',
        severity: 'high',
        mode: 'live',
        detection_mode: 'scheduled',
        tags: 'agent-authored, hunt:nano_edge_waf_bypass_exp',
      },
      'class_uid=4002 http_response.code=200 | stats count by src_endpoint.ip | where count >= 6',
    );

    expect(serialized).toContain('description: |-\n  A single source IP');
    expect(serialized).toContain('\n\n  Agent detection written by hunt Nano Edge WAF Bypass');
    expect(serialized).not.toContain('\\"');
    // Blank paragraph line inside block scalar has no trailing spaces.
    expect(serialized).not.toContain('\n  \n');

    // Valid YAML 1.2 — real YAML parser agrees on every field.
    const realYaml = parseYaml(extractFrontmatter(serialized)) as Record<string, unknown>;
    expect(realYaml.description).toBe(agentDescription);
    expect(realYaml.author).toBe('hunt:nano_edge_waf_bypass_exp');

    // Lossless serialize -> parse -> serialize round-trip.
    const parsed = parseDetectionMetadata(serialized);
    expect(parsed.metadata.description).toBe(agentDescription);
    expect(parsed.metadata.author).toBe('hunt:nano_edge_waf_bypass_exp');
    expect(Object.keys(parsed.metadata)).not.toContain('Agent detection written by hunt');
    expect(Object.keys(parsed.metadata).some((k) => k.includes('Live only'))).toBe(false);

    const reserialized = serializeDetectionMetadata(parsed.metadata, parsed.query);
    expect(reserialized).toBe(serialized);
  });

  it('round-trips tricky multi-line values (colons, quotes, backslashes, --- lines, leading spaces, trailing newlines) and matches yaml.parse', () => {
    const cases = [
      'Line one with "double" and \'single\' quotes.\n\nLine two with colon: value and C:\\Windows\\System32',
      'Contains a divider line:\n---\nAfter divider.',
      '  Starts with leading spaces\nNormal second line',
      'Trailing single newline\n',
      'Trailing double newline\n\n',
      '\n',
      'Line 1\n   \nLine 3',
      'Has\ttab\nSecond line',
      '|-',
    ];

    for (const d of cases) {
      const serialized = serializeDetectionMetadata({ title: 'rule_a', description: d, severity: 'low' }, 'class_uid=3002');
      const parsed = parseDetectionMetadata(serialized);
      expect(parsed.metadata.description, `parseDetectionMetadata failed for ${JSON.stringify(d)}`).toBe(d);

      const realYaml = parseYaml(extractFrontmatter(serialized)) as Record<string, unknown>;
      expect(realYaml.description, `yaml.parse disagreed for ${JSON.stringify(d)}`).toBe(d);

      // Idempotent second round-trip.
      const again = serializeDetectionMetadata(parsed.metadata, parsed.query);
      expect(again).toBe(serialized);
    }
  });

  it('parses YAML literal and folded block scalars (|, |-, |+, >, >-, >+, |2-, |-2) identically to YAML 1.2', () => {
    const samples = [
      '---\ntitle: r\ndescription: |\n  line one\n\n  line two\nauthor: dan\n---\nx',
      '---\ntitle: r\ndescription: |-\n  line one\n\n  line two\nauthor: dan\n---\nx',
      '---\ntitle: r\ndescription: |+\n  line one\n  line two\n\nauthor: dan\n---\nx',
      '---\ntitle: r\ndescription: |2-\n    indented\n  normal\nauthor: dan\n---\nx',
      '---\ntitle: r\ndescription: |-2\n    indented\n  normal\nauthor: dan\n---\nx',
      '---\ntitle: r\ndescription: >\n  line one\n  line two\n\n  para two\n  continued\nauthor: dan\n---\nx',
      '---\ntitle: r\ndescription: >-\n  line one\n  line two\n\n  para two\n  continued\nauthor: dan\n---\nx',
      '---\ntitle: r\ndescription: >+\n  line one\n  line two\n\nauthor: dan\n---\nx',
      '---\ntitle: r\ndescription: >-\n  first\n\n    code block\n\n  last\nauthor: dan\n---\nx',
      '---\ntitle: r\ndescription: |-\n\nauthor: dan\n---\nx',
    ];

    for (const doc of samples) {
      const parsed = parseDetectionMetadata(doc);
      const expected = parseYaml(extractFrontmatter(doc)) as Record<string, string>;
      expect(parsed.metadata.description, `mismatch on:\n${doc}`).toBe(expected.description);
      expect(parsed.metadata.author).toBe('dan');
    }
  });

  it('gracefully parses legacy multi-line double-quoted descriptions without corrupting keys', () => {
    const legacyDoc = [
      '---',
      'title: agent_nano_edge_waf_bypass_exp_auth_surface_burst_social_signin',
      'description: "A single source IP making six or more requests to /api/auth/get-session.',
      '',
      'Agent detection written by hunt \\"Nano Edge WAF Bypass & Exploit Follow-Through Hunt\\" (pb_7t97mc206a82va58wb28gakxb8) from finding lead_1phw2bhz349pk95pchc6w0j0dq on 2026-12-27. Live only: it never alerts."',
      'author: "hunt:nano_edge_waf_bypass_exp"',
      'severity: high',
      '---',
      '',
      'class_uid=4002',
    ].join('\n');

    const parsed = parseDetectionMetadata(legacyDoc);
    expect(parsed.metadata.title).toBe('agent_nano_edge_waf_bypass_exp_auth_surface_burst_social_signin');
    expect(parsed.metadata.description).toBe(
      'A single source IP making six or more requests to /api/auth/get-session.\n\n' +
        'Agent detection written by hunt "Nano Edge WAF Bypass & Exploit Follow-Through Hunt" (pb_7t97mc206a82va58wb28gakxb8) from finding lead_1phw2bhz349pk95pchc6w0j0dq on 2026-12-27. Live only: it never alerts.',
    );
    expect(parsed.metadata.author).toBe('hunt:nano_edge_waf_bypass_exp');
    expect(parsed.metadata.severity).toBe('high');
    expect(Object.keys(parsed.metadata)).toEqual(['title', 'description', 'author', 'severity']);

    // Re-serializing upgrades it cleanly into a YAML block scalar with zero \" escapes.
    const upgraded = serializeDetectionMetadata(parsed.metadata, parsed.query);
    expect(upgraded).toContain('description: |-\n  A single source IP');
    expect(upgraded).not.toContain('\\"');
    expect(parseDetectionMetadata(upgraded).metadata.description).toBe(parsed.metadata.description);
  });

  it('does not swallow subsequent keys when a double quote is temporarily unclosed mid-edit', () => {
    const midEditDoc = [
      '---',
      'title: rule_a',
      'description: "typing a description',
      'author: "hunt:test"',
      'severity: high',
      '---',
      'class_uid=3002',
    ].join('\n');

    const parsed = parseDetectionMetadata(midEditDoc);
    expect(parsed.metadata.author).toBe('hunt:test');
    expect(parsed.metadata.severity).toBe('high');
  });

  it('parses YAML block sequences for list fields (parity with backend .npl files)', () => {
    const nplFile = [
      '---',
      'title: agent_spray',
      'description: |-',
      '  Detects password spray.',
      'mitre_tactics: # populated below',
      '  - TA0006 # Credential Access',
      '',
      '  # second tactic',
      '  - TA0001',
      'tags:',
      '- agent-authored',
      '- "hunt:spray" # quoted with comment',
      'severity: high # inline comment',
      '---',
      'class_uid=3002',
    ].join('\n');

    const parsed = parseDetectionMetadata(nplFile);
    expect(parsed.metadata.description).toBe('Detects password spray.');
    expect(parsed.metadata.mitre_tactics).toBe('TA0006, TA0001');
    expect(parsed.metadata.tags).toBe('agent-authored, hunt:spray');
    expect(parsed.metadata.severity).toBe('high');

    // Real YAML 1.2 agrees on every field.
    const realYaml = parseYaml(extractFrontmatter(nplFile)) as Record<string, unknown>;
    expect(realYaml.mitre_tactics).toEqual(['TA0006', 'TA0001']);
    expect(realYaml.tags).toEqual(['agent-authored', 'hunt:spray']);
    expect(realYaml.severity).toBe('high');
  });

  it('round-trips Unicode line/paragraph separators (U+2028/U+2029) and C0/DEL/C1 control chars as valid YAML 1.2', () => {
    const cases = [
      'before\u2028after',
      'para1\u2029para2',
      'nel\u0085break',
      'null\x00bell\x07bs\x08vt\x0bff\x0cesc\x1bdel\x7fc1\x80\x9fend',
      'multi\nline\u2028with\x01ctrl',
    ];

    for (const d of cases) {
      const serialized = serializeDetectionMetadata({ title: 'rule_a', description: d, severity: 'low' }, 'class_uid=3002');
      const parsed = parseDetectionMetadata(serialized);
      expect(parsed.metadata.description, `parseDetectionMetadata failed for ${JSON.stringify(d)}`).toBe(d);

      const realYaml = parseYaml(extractFrontmatter(serialized)) as Record<string, unknown>;
      expect(realYaml.description, `yaml.parse disagreed for ${JSON.stringify(d)}`).toBe(d);
    }

    // Also parse raw unescaped U+2028/U+2029 inside plain/quoted/sequence lines without dropping fields.
    const rawSepDoc = `---\ntitle: raw_sep\ndescription: "a\u2028b\u2029c"\ntags:\n  - x\u2028y\n---\nclass_uid=3002`;
    const parsedRaw = parseDetectionMetadata(rawSepDoc);
    expect(parsedRaw.metadata.description).toBe('a\u2028b\u2029c');
    expect(parsedRaw.metadata.tags).toBe('x\u2028y');
  });

  it('quotes YAML indicator chars, cron schedules, and reserved null/bool literals so output is valid YAML 1.2', () => {
    const tpl = createDetectionTemplate('dan');
    const realTpl = parseYaml(extractFrontmatter(tpl)) as Record<string, unknown>;
    expect(realTpl.schedule).toBe('*/5 * * * *');
    expect(parseDetectionMetadata(tpl).metadata.schedule).toBe('*/5 * * * *');

    const trickyValues = [
      '*/5 * * * *',
      '&anchor',
      '!tag',
      '|pipe',
      '>fold',
      '%directive',
      '@reserved',
      '`backtick',
      '[flow]',
      '{map}',
      '- item',
      '-',
      '? query',
      '?',
      '~',
      'null',
      'Null',
      'true',
      'FALSE',
      'yes',
      'no',
      'on',
      'off',
    ];
    for (const val of trickyValues) {
      const doc = serializeDetectionMetadata({ title: 'rule_a', author: val, description: 'ok' }, 'class_uid=3002');
      const realYaml = parseYaml(extractFrontmatter(doc)) as Record<string, unknown>;
      expect(realYaml.author, `yaml.parse failed/coerced ${JSON.stringify(val)}`).toBe(val);
      expect(parseDetectionMetadata(doc).metadata.author).toBe(val);
    }
  });

  it('round-trips multi-line whitespace-only strings identically across parseDetectionMetadata and yaml.parse', () => {
    for (const ws of ['\n', '\n\n', ' \n', '\n ', '   \n   ', '\t\n ']) {
      const doc = serializeDetectionMetadata({ title: 'rule_a', description: ws, severity: 'low' }, 'class_uid=3002');
      const parsed = parseDetectionMetadata(doc);
      const realYaml = parseYaml(extractFrontmatter(doc)) as Record<string, unknown>;
      expect(parsed.metadata.description, `parseDetectionMetadata mismatch for ${JSON.stringify(ws)}`).toBe(ws);
      expect(realYaml.description, `yaml.parse mismatch for ${JSON.stringify(ws)}`).toBe(ws);
    }
  });

  it('ignores prototype-pollution keys and uses column-0 frontmatter bounds across helpers', () => {
    const polluted = '---\ntitle: safe_rule\n__proto__: bad\nconstructor: bad\nprototype: bad\n---\nclass_uid=3002';
    const { metadata } = parseDetectionMetadata(polluted);
    expect(Object.prototype.hasOwnProperty.call(metadata, '__proto__')).toBe(false);
    expect(Object.prototype.hasOwnProperty.call(metadata, 'constructor')).toBe(false);
    expect(Object.prototype.hasOwnProperty.call(metadata, 'prototype')).toBe(false);
    expect(metadata.title).toBe('safe_rule');

    const withEmbeddedDashes = [
      '---',
      'title: rule_a',
      'description: |-',
      '  First line',
      '  ---',
      '  After dashes',
      'severity: ',
      '---   ',
      'class_uid=3002',
    ].join('\n');

    const bounds = findFrontmatterBounds(withEmbeddedDashes);
    expect(bounds).not.toBeNull();
    expect(withEmbeddedDashes.slice(bounds!.queryStart)).toBe('class_uid=3002');

    // `severity: ` line sits AFTER `  ---` inside description and MUST still be in YAML section.
    const sevPos = withEmbeddedDashes.indexOf('severity: ') + 'severity: '.length;
    expect(isInYamlSection(withEmbeddedDashes, sevPos)).toBe(true);
    expect(getAutocompleteSuggestions(withEmbeddedDashes, sevPos)?.field).toBe('severity');
    expect(isInYamlSection(withEmbeddedDashes, bounds!.queryStart + 1)).toBe(false);
  });

  it('highlightYaml styles block-scalar bodies cleanly and ignores digits inside trailing # comments', () => {
    const yaml = [
      'description: |- # keep 9 lines clean',
      '  line one with note: value',
      '  line two',
      'severity: high',
    ].join('\n');
    const html = highlightYaml(yaml);
    expect(html).toContain('<span style="color:var(--syntax-string)">  line one with note: value</span>');
    expect(html).toContain('<span style="color:var(--syntax-string)">  line two</span>');
    expect(html).toContain('<span style="color:var(--syntax-field);font-weight:500">severity</span>');
  });
});

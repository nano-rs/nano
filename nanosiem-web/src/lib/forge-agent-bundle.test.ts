// SPDX-License-Identifier: AGPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import type { ForgeVerificationReport } from '@/lib/api/parsers-forge';
import {
  MAX_BUNDLE_SAMPLES,
  buildForgeAgentBundle,
  redactSecrets,
} from './forge-agent-bundle';

const sampleVerification: ForgeVerificationReport = {
  passed: false,
  gate1_compile_ok: true,
  gate2_runtime_ok: true,
  gate3_contract_ok: true,
  gate4_linter_ok: false,
  gate5_coverage_ok: false,
  samples_tested: 3,
  samples_parsed_ok: 3,
  garbage_routed_to_base: true,
  compile_us: 245,
  entity_coverage_score: 0.42,
  unmapped_ratio: 0.38,
  class_uid_distribution: { '4001': 3 },
  errors: [
    {
      gate: 'G5',
      code: 'LOW_ENTITY_COVERAGE',
      attribute_path: 'src_endpoint.ip',
      message: 'Entity coverage 0.42 below threshold 0.55',
      suggestion: 'Map client_addr to src_endpoint.ip',
    },
  ],
  warnings: [
    {
      gate: 'G4',
      code: 'UNMAPPED_HIGH',
      attribute_path: 'unmapped',
      message: '38% of fields landed in unmapped.*',
    },
  ],
  counterexample_diff: '- expected src_endpoint.ip = 10.0.0.1\n+ got null',
};

describe('redactSecrets', () => {
  it('redacts nano ingest tokens, Bearer/Splunk auth headers, AWS keys, PEM keys, JWTs, and long opaque tokens', () => {
    const raw = [
      'token=nit_AbCdEfGh1234567890_xyz',
      'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.abc123def456ghi789',
      'Authorization: Splunk 9f1c2a3b-4d5e-4f60-8a7b-0c1d2e3f4a5b',
      'aws_key=AKIAIOSFODNN7EXAMPLE temp=ASIA1234567890ABCDEF',
      '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAsupersecretkeydata\n-----END RSA PRIVATE KEY-----',
      '{"api_key":"my-super-secret-value","password":"hunter2","x-amz-security-token":"IQoJb3JpZ2luX2Vj"}',
      'opaque=aB3dE6fG9hI2jK5lM8nO1pQ4rS7tU0vW3xY6zA9bC2dE',
    ].join('\n');

    const { text, redactedCount } = redactSecrets(raw);

    expect(redactedCount).toBeGreaterThanOrEqual(8);
    expect(text).not.toContain('nit_AbCdEfGh1234567890_xyz');
    expect(text).not.toContain('eyJhbGciOiJIUzI1NiJ9');
    expect(text).not.toContain('9f1c2a3b-4d5e-4f60-8a7b-0c1d2e3f4a5b');
    expect(text).not.toContain('AKIAIOSFODNN7EXAMPLE');
    expect(text).not.toContain('ASIA1234567890ABCDEF');
    expect(text).not.toContain('MIIEpAIBAAKCAQEAsupersecretkeydata');
    expect(text).not.toContain('my-super-secret-value');
    expect(text).not.toContain('hunter2');
    expect(text).not.toContain('IQoJb3JpZ2luX2Vj');
    expect(text).not.toContain('aB3dE6fG9hI2jK5lM8nO1pQ4rS7tU0vW3xY6zA9bC2dE');

    expect(text).toContain('[REDACTED_NANO_TOKEN]');
    expect(text).toContain('Bearer [REDACTED]');
    expect(text).toContain('Splunk [REDACTED]');
    expect(text).toContain('[REDACTED_AWS_KEY]');
    expect(text).toContain('[REDACTED_PRIVATE_KEY]');
    expect(text).toContain('"api_key":"[REDACTED]"');
    expect(text).toContain('"password":"[REDACTED]"');
  });

  it('preserves benign telemetry fields like SHA-256 hex digests, UUIDs, IPs, and timestamps', () => {
    const sha256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
    const uuid = '550e8400-e29b-41d4-a716-446655440000';
    const raw = `{"time":"2026-11-28T12:00:00Z","src_endpoint":{"ip":"10.0.0.5"},"file":{"hashes":{"sha256":"${sha256}"}},"uid":"${uuid}"}`;

    const { text, redactedCount } = redactSecrets(raw);

    expect(redactedCount).toBe(0);
    expect(text).toBe(raw);
  });
});

describe('buildForgeAgentBundle', () => {
  it('builds a concise OCSF 1.10.0 Markdown bundle with capped redacted samples, draft, metrics, and API instructions', () => {
    const manySamples = Array.from({ length: 14 }, (_, i) =>
      JSON.stringify({
        ts: `2026-11-28T12:00:${String(i).padStart(2, '0')}Z`,
        auth: `Bearer secret-jwt-token-${i}-abcdefghij`,
        client: '10.1.2.3',
        key: 'AKIAIOSFODNN7EXAMPLE',
      }),
    );

    const bundle = buildForgeAgentBundle({
      logSourceSlug: 'acme_edge_fw',
      sourceName: 'Acme Edge Firewall',
      logSourceId: 'lsrc_01hzy7abc',
      fingerprint: 'fp:json:acme:v1',
      samples: manySamples,
      parserYaml: 'name: acme_edge_fw_ocsf\nmetadata:\n  log_source: acme_edge_fw\n',
      parserVrl: '."metadata.log_source" = "acme_edge_fw"\n.class_uid = 4001\n',
      verification: sampleVerification,
      rejectionReason: 'Gate 5 coverage below 0.55',
      apiBaseUrl: 'https://siem.example.internal/',
    });

    expect(bundle.sampleCountIncluded).toBe(MAX_BUNDLE_SAMPLES);
    expect(bundle.sampleCountTotal).toBe(14);
    expect(bundle.redactedCount).toBeGreaterThanOrEqual(20);

    expect(bundle.markdown).toContain('OCSF 1.10.0');
    expect(bundle.markdown).toContain('`metadata.log_source`');
    expect(bundle.markdown).toContain('`acme_edge_fw`');
    expect(bundle.markdown).toContain('`lsrc_01hzy7abc`');
    expect(bundle.markdown).toContain('unmapped.*');
    expect(bundle.markdown).toContain('G1 Compile: PASS');
    expect(bundle.markdown).toContain('G5 Coverage: FAIL');
    expect(bundle.markdown).toContain('42.0%');
    expect(bundle.markdown).toContain('LOW_ENTITY_COVERAGE');
    expect(bundle.markdown).toContain('Map client_addr to src_endpoint.ip');
    expect(bundle.markdown).toContain('Sanitized Raw Samples (10 of 14)');
    expect(bundle.markdown).toContain('POST /api/parsers/forge/validate');
    expect(bundle.markdown).toContain('POST /api/parsers/forge/promote');
    expect(bundle.markdown).toContain('https://siem.example.internal/api/parsers/forge/promote');
    expect(bundle.markdown).toContain('"log_source_id":"lsrc_01hzy7abc"');
    expect(bundle.markdown).toContain('ocsf-forge validate parser.yaml');

    // Secrets must never survive into the bundle
    expect(bundle.markdown).not.toContain('secret-jwt-token-0-abcdefghij');
    expect(bundle.markdown).not.toContain('AKIAIOSFODNN7EXAMPLE');

    // Never emit UDM column names or hardcoded LLM vendor names
    expect(bundle.markdown).not.toMatch(/\bsource_type\b/);
    expect(bundle.markdown).not.toMatch(/\bext\.\*/);
    expect(bundle.markdown).not.toMatch(/\bsrc_ip\b/);
    expect(bundle.markdown).not.toMatch(/\b(claude|openai|anthropic|gpt-4|gemini|cursor)\b/i);
  });

  it('safely handles empty samples and triple backticks inside raw log payloads', () => {
    const emptyBundle = buildForgeAgentBundle({
      logSourceSlug: 'empty_feed',
      samples: ['   ', ''],
    });
    expect(emptyBundle.sampleCountIncluded).toBe(0);
    expect(emptyBundle.markdown).toContain('No sample events captured yet');

    const backtickBundle = buildForgeAgentBundle({
      logSourceSlug: 'md_logs',
      samples: ['msg="```inject```"'],
    });
    expect(backtickBundle.markdown).toContain('````ndjson');
  });
});

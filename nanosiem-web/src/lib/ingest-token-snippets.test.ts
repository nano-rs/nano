// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest';
import {
  directOcsfCurl,
  hecCurl,
  httpCurl,
  resolveSnippetEndpoints,
  tokenEnvVar,
} from './ingest-token-snippets';

describe('ingest-token-snippets', () => {
  const endpoints = resolveSnippetEndpoints(
    {
      base_url: 'https://siem.example',
      hec_url: 'https://siem.example:18080',
      hec_event_url: 'https://siem.example:18080/services/collector/event',
      nano_https_url: 'https://siem.example/ingest',
      direct_ocsf_url: 'https://siem.example/v1/direct-ocsf',
      otlp_logs_url: 'https://siem.example/otlp/v1/logs',
    },
    'https://siem.example',
  );

  it('builds a live-timestamp OCSF 1.10.0 Direct OCSF curl snippet that fails loudly', () => {
    const snippet = directOcsfCurl(endpoints, { route_key: 'tenzir_edge' });
    expect(snippet).toMatch(/^curl -sS --fail-with-body https:\/\/siem\.example\/v1\/direct-ocsf/);
    expect(snippet).toContain(`Authorization: Bearer $${tokenEnvVar({ route_key: 'tenzir_edge' })}`);
    expect(snippet).toContain('Content-Type: application/x-ndjson');
    expect(snippet).toContain('"time":\'"$(date +%s)000"\'');
    expect(snippet).not.toContain('1700000000000');

    const dataMatch = snippet.match(/-d '(.+)'$/m);
    expect(dataMatch).not.toBeNull();
    const expanded = dataMatch![1].replace(`'"$(date +%s)000"'`, String(Date.now()));
    const parsed = JSON.parse(expanded);
    expect(parsed).toMatchObject({
      class_uid: 3002,
      category_uid: 3,
      activity_id: 1,
      type_uid: 300201,
      severity_id: 1,
      metadata: { version: '1.10.0' },
      message: 'hello direct ocsf',
    });
    expect(typeof parsed.time).toBe('number');
    expect(parsed.time).toBeGreaterThan(1_700_000_000_000);
  });

  it('keeps HEC and HTTP snippets targeting resolved endpoints with --fail-with-body', () => {
    expect(hecCurl(endpoints, { route_key: 'okta' })).toContain(
      'curl -sS --fail-with-body https://siem.example:18080/services/collector/event',
    );
    expect(httpCurl(endpoints, { route_key: 'okta' })).toContain(
      'curl -sS --fail-with-body https://siem.example/ingest',
    );
  });
});

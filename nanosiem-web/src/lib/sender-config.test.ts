// SPDX-License-Identifier: AGPL-3.0-or-later
/** NAN-4922: sender snippets target this deployment's Vector listeners and never declare a source type. */
import { describe, expect, it } from 'vitest';
import type { IngestEndpoint } from '@/lib/api/types';
import { SENDER_TEMPLATES, identifierLabel, renderSenderTemplate, senderValuesFromEndpoint, templatesForProtocol } from './sender-config';

const endpoint: IngestEndpoint = {
  base_url: 'https://siem.example', hostname: 'siem.example', scheme: 'https', hec_url: 'http://siem.example:8088',
  hec_event_url: 'http://siem.example:8088/services/collector/event', hec_health_url: 'http://siem.example:8088/services/collector/health',
  nano_https_url: 'https://siem.example/ingest', otlp_logs_url: 'https://siem.example/otlp/v1/logs',
  otlp_traces_url: 'https://siem.example/otlp/v1/traces', otlp_metrics_url: 'https://siem.example/otlp/v1/metrics', configured: true,
};

describe('sender templates', () => {
  it('fills every marker in one pass and keeps sender syntax with spaces', () => {
    const body = renderSenderTemplate({ body: 'a={{token}} b={{label}} c={{ field }} d={{unknown}}' },
      senderValuesFromEndpoint(endpoint, { token: 'nit_{{label}}', label: 'Okta prod' }));
    expect(body).toBe('a=nit_{{label}} b=okta_prod c={{ field }} d={{unknown}}');
  });

  it('renders HEC curl with the Splunk scheme at the event URL, HTTP JSON and OTLP with Bearer', () => {
    const values = senderValuesFromEndpoint(endpoint, { token: 'nit_abc', label: 'okta-hec' });
    const hec = renderSenderTemplate(templatesForProtocol('hec')[0], values);
    expect(hec).toContain('"http://siem.example:8088/services/collector/event"');
    expect(hec).toContain('Authorization: Splunk nit_abc');
    expect(hec).toContain('X-Splunk-Request-Channel:');
    const http = renderSenderTemplate(templatesForProtocol('nano_https')[0], values);
    expect(http).toContain('Authorization: Bearer nit_abc');
    expect(http).toContain('"https://siem.example/ingest"');
    const otlp = templatesForProtocol('otlp_http').map((t) => renderSenderTemplate(t, values)).join('\n');
    expect(otlp).toContain('logs_endpoint: https://siem.example/otlp/v1/logs');
  });

  it('has no curl OTLP template: the edge forwards to an OTLP receiver that takes protobuf only', () => {
    expect(templatesForProtocol('otlp_http').map((t) => t.sender)).not.toContain('curl');
  });

  it('never points a sender at raw Vector HTTP/OTLP ports, and fills Fluent Bit edge settings', () => {
    const values = senderValuesFromEndpoint(endpoint, { token: 't', label: 'l' });
    for (const t of SENDER_TEMPLATES) {
      const body = renderSenderTemplate(t, values);
      expect(body).not.toMatch(/:8080|:4318/);
      expect(body).not.toMatch(/\{\{[a-z_]+\}\}/);
    }
    const fb = renderSenderTemplate(SENDER_TEMPLATES.find((t) => t.id === 'fluent-bit-http')!, values);
    expect(fb).toMatch(/Port\s+443/);
    expect(fb).toMatch(/URI\s+\/ingest/);
    expect(fb).toMatch(/TLS\s+On/);
    const fbHec = renderSenderTemplate(SENDER_TEMPLATES.find((t) => t.id === 'fluent-bit-hec')!, values);
    expect(fbHec).toMatch(/Port\s+8088/);
  });

  it('never declares a source type (the token decides the source)', () => {
    for (const t of SENDER_TEMPLATES) {
      expect(t.body).not.toMatch(/sourcetype|X-Source-Type|source_type/i);
      expect(t.body).toContain('{{token}}');
    }
  });

  it('makes every curl snippet fail loudly (NAN-4945): a 401/404 is never a silent exit 0', () => {
    const curls = SENDER_TEMPLATES.filter((t) => t.sender === 'curl');
    expect(curls.length).toBeGreaterThan(0);
    for (const t of curls) expect(t.body).toMatch(/^curl -sS --fail-with-body /);
  });

  it('renders Tenzir TQL sinks for HTTP JSON (Bearer) and HEC (Splunk), both retryable and gzip', () => {
    const values = senderValuesFromEndpoint(endpoint, { token: 'nit_abc', label: 'tz' });
    const httpTpl = SENDER_TEMPLATES.find((t) => t.id === 'tenzir-http')!;
    const hecTpl = SENDER_TEMPLATES.find((t) => t.id === 'tenzir-hec')!;
    expect(httpTpl).toMatchObject({ sender: 'tenzir', sender_name: 'Tenzir', protocol: 'nano_https', format: 'tql' });
    expect(hecTpl).toMatchObject({ sender: 'tenzir', sender_name: 'Tenzir', protocol: 'hec', format: 'tql' });
    expect(templatesForProtocol('nano_https').map((t) => t.id)).toContain('tenzir-http');
    expect(templatesForProtocol('hec').map((t) => t.id)).toContain('tenzir-hec');
    expect(templatesForProtocol('otlp_http').map((t) => t.sender)).not.toContain('tenzir');

    const http = renderSenderTemplate(httpTpl, values);
    expect(http).toContain('to_http "https://siem.example/ingest",');
    expect(http).toContain('"Authorization": "Bearer nit_abc"');
    expect(http).toContain('"Content-Encoding": "gzip"');
    expect(http).toContain('buffer_all=true');
    expect(http).toContain('write_ndjson strip_null_fields=true');
    expect(http).toContain('compress_gzip');

    const hec = renderSenderTemplate(hecTpl, values);
    expect(hec).toContain('to_http "http://siem.example:8088/services/collector/event",');
    expect(hec).toContain('"Authorization": "Splunk nit_abc"');
    expect(hec).toMatch(/"X-Splunk-Request-Channel": "[0-9a-f-]{36}"/);
    expect(hec).toContain('select event=this');
    expect(hec).toContain('buffer_all=true');
    expect(hec).toContain('compress_gzip');
  });

  it('reduces labels to identifiers', () => {
    expect(identifierLabel('  ')).toBe('ingest');
    expect(identifierLabel('A-b.c')).toBe('a_b_c');
  });

  it('sets TLS On for HTTPS Fluent Bit HEC and TLS Off for HTTP Fluent Bit HEC', () => {
    const fbHec = SENDER_TEMPLATES.find((t) => t.id === 'fluent-bit-hec')!;
    const httpRendered = renderSenderTemplate(fbHec, senderValuesFromEndpoint(endpoint, { token: 'nit_abc', label: 'fb' }));
    expect(httpRendered).toMatch(/TLS\s+Off/);

    const httpsEndpoint = {
      ...endpoint,
      hec_url: 'https://siem.example:18080',
      hec_event_url: 'https://siem.example:18080/services/collector/event',
    };
    const httpsRendered = renderSenderTemplate(fbHec, senderValuesFromEndpoint(httpsEndpoint, { token: 'nit_abc', label: 'fb' }));
    expect(httpsRendered).toMatch(/TLS\s+On/);
  });

  it('renders Direct OCSF templates (Tenzir, curl, Cribl) targeting /v1/direct-ocsf', () => {
    const directTemplates = templatesForProtocol('direct_ocsf');
    expect(directTemplates.map((t) => t.id)).toEqual(
      expect.arrayContaining(['tenzir-direct-ocsf', 'curl-direct-ocsf', 'cribl-direct-ocsf']),
    );
    const values = senderValuesFromEndpoint(
      { ...endpoint, direct_ocsf_url: 'https://siem.example/v1/direct-ocsf' },
      { token: 'nit_ocsf', label: 'tz_ocsf' },
    );
    for (const tpl of directTemplates) {
      const rendered = renderSenderTemplate(tpl, values);
      expect(rendered).toContain('https://siem.example/v1/direct-ocsf');
      expect(rendered).toContain('nit_ocsf');
    }

    // The curl test snippet uses a live POSIX epoch-ms timestamp (never a stale hardcoded
    // 2023 epoch that triggers clock-skew clamping) and expands to valid OCSF 1.10.0 JSON.
    const curlTpl = SENDER_TEMPLATES.find((t) => t.id === 'curl-direct-ocsf')!;
    const renderedCurl = renderSenderTemplate(curlTpl, values);
    expect(renderedCurl).toContain('"time":\'"$(date +%s)000"\'');
    expect(renderedCurl).not.toContain('1700000000000');
    const dataMatch = renderedCurl.match(/-d '(.+)'$/m);
    expect(dataMatch).not.toBeNull();
    const expandedJson = dataMatch![1].replace(`'"$(date +%s)000"'`, String(Date.now()));
    const parsed = JSON.parse(expandedJson);
    expect(parsed).toMatchObject({
      class_uid: 0,
      category_uid: 0,
      activity_id: 0,
      type_uid: 0,
      severity_id: 1,
      metadata: { version: '1.10.0' },
      message: 'hello direct ocsf',
    });
    expect(typeof parsed.time).toBe('number');
    expect(parsed.time).toBeGreaterThan(1_700_000_000_000);
  });
});

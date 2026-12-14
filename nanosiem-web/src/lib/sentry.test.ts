// SPDX-License-Identifier: AGPL-3.0-or-later

import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  FrontendRateLimiter,
  REDACTED,
  buildSentryEnvelope,
  captureFrontendException,
  initSentry,
  isSentryEnabled,
  parseSentryDsn,
  resetSentryForTests,
  scrubSensitiveText,
  scrubUnknown,
} from './sentry';

afterEach(() => {
  resetSentryForTests();
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe('parseSentryDsn', () => {
  it('parses standard Sentry.io and self-hosted DSNs', () => {
    const cloud = parseSentryDsn('https://pub123abc@o999.ingest.sentry.io/4501');
    expect(cloud).not.toBeNull();
    expect(cloud?.scheme).toBe('https');
    expect(cloud?.publicKey).toBe('pub123abc');
    expect(cloud?.host).toBe('o999.ingest.sentry.io');
    expect(cloud?.projectId).toBe('4501');
    expect(cloud?.envelopeUrl).toBe('https://o999.ingest.sentry.io/api/4501/envelope/');
    expect(cloud?.authHeader).toBe(
      'Sentry sentry_version=7, sentry_client=nanosiem-web/2.0, sentry_key=pub123abc',
    );

    const selfHosted = parseSentryDsn('http://selfkey@sentry.local:9000/ops/12');
    expect(selfHosted?.envelopeUrl).toBe('http://sentry.local:9000/ops/api/12/envelope/');
    expect(selfHosted?.publicDsn).toBe('http://selfkey@sentry.local:9000/ops/12');
  });

  it('rejects empty and malformed DSNs', () => {
    expect(parseSentryDsn(undefined)).toBeNull();
    expect(parseSentryDsn('')).toBeNull();
    expect(parseSentryDsn('   ')).toBeNull();
    expect(parseSentryDsn('ftp://key@host/1')).toBeNull();
    expect(parseSentryDsn('https://missing-key.example.com/1')).toBeNull();
    expect(parseSentryDsn('https://key@host/non-numeric')).toBeNull();
    expect(parseSentryDsn('https://key with space@host/1')).toBeNull();
  });
});

describe('secret scrubbing', () => {
  it('scrubs tokens, headers, cookies, passwords, and URL userinfo', () => {
    const raw = [
      'Authorization: Bearer super_secret_token_999',
      'Cookie: session=abc123; csrf=xyz',
      'Set-Cookie: sid=def456; HttpOnly',
      'X-Nano-Ingest-Token: ingest_secret_42',
      'X-Nano-Internal-Token: internal_secret_99',
      'token nal_live_abcdef123456',
      'openai sk-proj-secret1234567890',
      'anthropic sk-ant-api03-secret987654',
      'JWT_SECRET=my_jwt_secret POSTGRES_PASSWORD=my_pg_pw NANOSIEM_ENCRYPTION_KEY=enc_key_123',
      'https://alice:hunter2@siem.internal:8443/search?token=qs_tok_123&password=qs_pw&q=ok',
    ].join('\n');

    const scrubbed = scrubSensitiveText(raw);
    for (const leaked of [
      'super_secret_token_999',
      'abc123',
      'def456',
      'ingest_secret_42',
      'internal_secret_99',
      'nal_live_abcdef123456',
      'sk-proj-secret1234567890',
      'sk-ant-api03-secret987654',
      'my_jwt_secret',
      'my_pg_pw',
      'enc_key_123',
      'alice:hunter2',
      'qs_tok_123',
      'qs_pw',
    ]) {
      expect(scrubbed).not.toContain(leaked);
    }

    expect(scrubbed).toContain(`https://${REDACTED}@siem.internal:8443/search`);
    expect(scrubbed).toContain('q=ok');
  });

  it('scrubs NANO_* / VECTOR_* / ANTHROPIC_* env vars, Splunk auth scheme, and nsk_/nano_ tokens', () => {
    const raw = [
      'NANO_INGEST_TOKEN=ingest_env_secret_111',
      'NANO_INGEST_TOKENS=ingest_multi_secret_222',
      'NANO_INTERNAL_CONTROL_TOKEN=ctrl_env_secret_333',
      'VECTOR_AUTH_TOKEN=vec_env_secret_444',
      'ANTHROPIC_API_KEY=anth_env_secret_555',
      'NANO_HUNTS_API_KEY=hunts_env_secret_666',
      'Splunk hec_splunk_secret_777',
      'Authorization: Splunk hec_auth_header_888',
      'key nsk_prod_secret_999 and nano_api_secret_000',
    ].join('\n');

    const scrubbed = scrubSensitiveText(raw);
    for (const leaked of [
      'ingest_env_secret_111',
      'ingest_multi_secret_222',
      'ctrl_env_secret_333',
      'vec_env_secret_444',
      'anth_env_secret_555',
      'hunts_env_secret_666',
      'hec_splunk_secret_777',
      'hec_auth_header_888',
      'nsk_prod_secret_999',
      'nano_api_secret_000',
    ]) {
      expect(scrubbed).not.toContain(leaked);
    }

    expect(scrubbed).toContain(`NANO_INGEST_TOKEN=${REDACTED}`);
    expect(scrubbed).toContain(`NANO_INTERNAL_CONTROL_TOKEN=${REDACTED}`);
    expect(scrubbed).toContain(`VECTOR_AUTH_TOKEN=${REDACTED}`);
    expect(scrubbed).toContain(`ANTHROPIC_API_KEY=${REDACTED}`);
    expect(scrubbed).toContain(`Splunk ${REDACTED}`);

    const objScrubbed = scrubUnknown({
      NANO_INGEST_TOKEN: 'ctx_ingest_secret',
      NANO_INGEST_TOKENS: 'ctx_ingest_list',
      NANO_INTERNAL_CONTROL_TOKEN: 'ctx_ctrl_secret',
      VECTOR_AUTH_TOKEN: 'ctx_vec_secret',
      ANTHROPIC_API_KEY: 'ctx_anth_secret',
      safe_field: 'visible_value',
    }) as Record<string, unknown>;
    expect(objScrubbed.NANO_INGEST_TOKEN).toBe(REDACTED);
    expect(objScrubbed.NANO_INGEST_TOKENS).toBe(REDACTED);
    expect(objScrubbed.NANO_INTERNAL_CONTROL_TOKEN).toBe(REDACTED);
    expect(objScrubbed.VECTOR_AUTH_TOKEN).toBe(REDACTED);
    expect(objScrubbed.ANTHROPIC_API_KEY).toBe(REDACTED);
    expect(objScrubbed.safe_field).toBe('visible_value');
  });

  it('scrubs nested context objects and handles circular references', () => {
    const circular: Record<string, unknown> = {
      Authorization: 'Bearer secret_header_val',
      nested: {
        password: 'pw_value',
        note: 'failed calling https://u:p@api.local/v1',
      },
    };
    circular.self = circular;

    const scrubbed = scrubUnknown(circular) as Record<string, unknown>;
    expect(scrubbed.Authorization).toBe(REDACTED);
    expect((scrubbed.nested as Record<string, unknown>).password).toBe(REDACTED);
    expect((scrubbed.nested as Record<string, unknown>).note).toBe(
      `failed calling https://${REDACTED}@api.local/v1`,
    );
    expect(scrubbed.self).toBe('[CIRCULAR]');
  });
});

describe('FrontendRateLimiter', () => {
  it('enforces 20/min budget and 60s deduplication', () => {
    const t0 = 1_700_000_000_000;
    const limiter = new FrontendRateLimiter(20, 60_000, t0);

    expect(limiter.checkAndRecord('fp-dup', t0)).toBe('allow');
    expect(limiter.checkAndRecord('fp-dup', t0 + 15_000)).toBe('deduplicated');
    expect(limiter.checkAndRecord('fp-dup', t0 + 59_999)).toBe('deduplicated');

    for (let i = 1; i < 20; i += 1) {
      expect(limiter.checkAndRecord(`fp-${i}`, t0)).toBe('allow');
    }

    expect(limiter.checkAndRecord('fp-overflow', t0)).toBe('rate_limited');
    expect(limiter.checkAndRecord('fp-dup', t0 + 60_001)).toBe('allow');
  });
});

describe('Envelope v7 delivery & initSentry opt-in behavior', () => {
  it('is a zero-overhead no-op when VITE_SENTRY_DSN is unset', () => {
    vi.stubEnv('VITE_SENTRY_DSN', '');
    const mockFetch = vi.fn();
    const handle = initSentry({ fetchImpl: mockFetch as unknown as typeof fetch });
    expect(handle.enabled).toBe(false);
    expect(isSentryEnabled()).toBe(false);
    expect(captureFrontendException(new Error('should not send'))).toBe(false);
    expect(mockFetch).not.toHaveBeenCalled();
  });

  it('formats valid Sentry Envelope v7 payloads and dispatches via fetch(keepalive: true)', () => {
    const dsn = parseSentryDsn('https://webkey99@sentry.example.io/77')!;
    const err = new Error('Crash with Bearer my_secret_jwt_12345 at https://admin:pw@nano.local');
    err.stack =
      'Error: Crash\n    at renderPanel (https://admin:pw@nano.local/assets/app.js?token=abc:42:13)';

    const built = buildSentryEnvelope({
      dsn,
      service: 'nanosiem-web',
      environment: 'soak',
      release: '2.0.36',
      error: err,
      context: { 'X-Nano-Ingest-Token': 'secret_ctx', route: '/search' },
      url: 'https://nano.local/search?api_key=leakme&tab=logs',
      eventId: '0123456789abcdef0123456789abcdef',
      nowMs: 1_700_000_000_000,
    });

    const lines = built.body.trimEnd().split('\n');
    expect(lines).toHaveLength(3);

    const envHdr = JSON.parse(lines[0]);
    const itemHdr = JSON.parse(lines[1]);
    const eventJson = JSON.parse(lines[2]);

    expect(envHdr.event_id).toBe('0123456789abcdef0123456789abcdef');
    expect(itemHdr.type).toBe('event');
    expect(itemHdr.length).toBe(new TextEncoder().encode(lines[2]).byteLength);
    expect(eventJson.tags.service).toBe('nanosiem-web');
    expect(eventJson.tags.storage_engine).toBe('nanostore');
    expect(eventJson.exception.values[0].value).not.toContain('my_secret_jwt_12345');
    expect(eventJson.exception.values[0].value).not.toContain('admin:pw');
    expect(eventJson.request.url).not.toContain('leakme');
    expect(eventJson.request.url).toContain('tab=logs');

    const mockFetch = vi.fn().mockResolvedValue(new Response('{}', { status: 200 }));
    let fakeNow = 1_700_000_000_000;
    const handle = initSentry({
      dsn: 'https://webkey99@sentry.example.io/77',
      environment: 'soak',
      release: '2.0.36',
      fetchImpl: mockFetch as unknown as typeof fetch,
      now: () => fakeNow,
    });

    expect(handle.enabled).toBe(true);
    const makeBoom = () => new Error('Boom Bearer tok_abc12345');
    expect(captureFrontendException(makeBoom())).toBe(true);
    // Identical error from the same call site within 60s is deduplicated.
    expect(captureFrontendException(makeBoom())).toBe(false);
    expect(mockFetch).toHaveBeenCalledTimes(1);

    const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toBe(
      'https://sentry.example.io/api/77/envelope/?sentry_version=7&sentry_key=webkey99',
    );
    expect(init.method).toBe('POST');
    expect(init.keepalive).toBe(true);
    expect((init.headers as Record<string, string>)['X-Sentry-Auth']).toBe(
      'Sentry sentry_version=7, sentry_client=nanosiem-web/2.0, sentry_key=webkey99',
    );
    expect(String(init.body)).not.toContain('tok_abc12345');

    // Advancing clock beyond 60s allows re-capture.
    fakeNow += 61_000;
    expect(captureFrontendException(makeBoom())).toBe(true);
    expect(mockFetch).toHaveBeenCalledTimes(2);

    handle.dispose();
    expect(isSentryEnabled()).toBe(false);
  });

  it('captures window error and unhandledrejection events when active', () => {
    const mockFetch = vi.fn().mockResolvedValue(new Response('{}', { status: 200 }));
    const handle = initSentry({
      dsn: 'https://webkey99@sentry.example.io/77',
      fetchImpl: mockFetch as unknown as typeof fetch,
      now: () => 1_700_000_000_000,
    });

    if (typeof window !== 'undefined') {
      window.dispatchEvent(
        new ErrorEvent('error', {
          error: new TypeError('Window boom Bearer secret_win_123'),
          message: 'Window boom Bearer secret_win_123',
        }),
      );
      expect(mockFetch).toHaveBeenCalledTimes(1);
      const [, init] = mockFetch.mock.calls[0] as [string, RequestInit];
      expect(String(init.body)).not.toContain('secret_win_123');
      expect(String(init.body)).toContain('window.onerror');
    }

    handle.dispose();
  });
});

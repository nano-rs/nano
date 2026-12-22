// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
import { afterEach, describe, expect, it } from 'vitest';
import { isHostedHttpsOnlyIngest, normalizeDefaultPortUrl } from './hosted-ingest';

afterEach(() => {
  document.querySelectorAll('meta[name="nano-hosted-ingest"]').forEach((el) => el.remove());
});

describe('hosted-ingest helpers', () => {
  it('returns false when meta tag is absent and true when content="https-only"', () => {
    expect(isHostedHttpsOnlyIngest()).toBe(false);
    const meta = document.createElement('meta');
    meta.setAttribute('name', 'nano-hosted-ingest');
    meta.setAttribute('content', 'https-only');
    document.head.appendChild(meta);
    expect(isHostedHttpsOnlyIngest()).toBe(true);
  });

  it('strips default :443 for https and :80 for http while keeping custom ports', () => {
    expect(normalizeDefaultPortUrl('https://foozbah.us-east-01.cloud.nano.rs:443/services/collector/event')).toBe(
      'https://foozbah.us-east-01.cloud.nano.rs/services/collector/event',
    );
    expect(normalizeDefaultPortUrl('https://foozbah.us-east-01.cloud.nano.rs:443/ingest')).toBe(
      'https://foozbah.us-east-01.cloud.nano.rs/ingest',
    );
    expect(normalizeDefaultPortUrl('http://siem.internal:80/ingest')).toBe(
      'http://siem.internal/ingest',
    );
    expect(normalizeDefaultPortUrl('https://siem.internal:8088/services/collector/event')).toBe(
      'https://siem.internal:8088/services/collector/event',
    );
  });
});

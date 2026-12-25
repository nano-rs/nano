// SPDX-License-Identifier: AGPL-3.0-or-later

import { describe, expect, it, vi } from 'vitest';
import {
  SiemMigrationApi,
  formatOcsfClass,
  isByoAiRequiredError,
  isSelfManagedVendor,
} from './siem-migration';
import { SourceOnboardingApi } from './source-onboarding';

describe('SiemMigrationApi', () => {
  it('calls the exact PR #11030 REST endpoints with camelCase payloads', async () => {
    const request = vi.fn().mockResolvedValue({
      skillVersion: '2026.12.1',
      ocsfVersion: '1.10',
      contentChannel: 'migrations.main',
      aiAvailable: false,
      vendors: [],
    });
    const longRequest = vi.fn().mockResolvedValue({ ok: true });
    const client = new SiemMigrationApi(request, longRequest);

    await client.getVendors();
    expect(request).toHaveBeenCalledWith('/api/siem-migration/vendors');

    await client.pull({
      vendor: 'splunk',
      mode: 'api_pull',
      endpointUrl: 'https://splunk.local:8089',
      credentials: { token: 'tok_secret', tokenScheme: 'bearer' },
      options: { app: 'SplunkEnterpriseSecuritySuite', correlationOnly: true },
      caPem: '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----',
      allowInsecureTls: false,
    });
    expect(longRequest).toHaveBeenNthCalledWith(
      1,
      '/api/siem-migration/pull',
      {
        method: 'POST',
        body: JSON.stringify({
          vendor: 'splunk',
          mode: 'api_pull',
          endpointUrl: 'https://splunk.local:8089',
          credentials: { token: 'tok_secret', tokenScheme: 'bearer' },
          options: { app: 'SplunkEnterpriseSecuritySuite', correlationOnly: true },
          caPem: '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----',
          allowInsecureTls: false,
        }),
      },
      90_000,
    );

    await client.convert({
      sessionId: '00000000-0000-0000-0000-000000000001',
      conversionIds: ['00000000-0000-0000-0000-000000000002'],
      useAi: false,
    });
    expect(longRequest).toHaveBeenNthCalledWith(
      2,
      '/api/siem-migration/convert',
      {
        method: 'POST',
        body: JSON.stringify({
          sessionId: '00000000-0000-0000-0000-000000000001',
          conversionIds: ['00000000-0000-0000-0000-000000000002'],
          useAi: false,
        }),
      },
      180_000,
    );

    await client.importRules({
      sessionId: '00000000-0000-0000-0000-000000000001',
      items: [{ conversionId: '00000000-0000-0000-0000-000000000002', nplOverride: 'class_uid=1007' }],
      mode: 'staging',
      allowNeedsReview: false,
    });
    expect(longRequest).toHaveBeenNthCalledWith(
      3,
      '/api/siem-migration/import',
      {
        method: 'POST',
        body: JSON.stringify({
          sessionId: '00000000-0000-0000-0000-000000000001',
          items: [{ conversionId: '00000000-0000-0000-0000-000000000002', nplOverride: 'class_uid=1007' }],
          mode: 'staging',
          allowNeedsReview: false,
        }),
      },
      90_000,
    );

    await client.listSessions({ limit: 20, includeConversions: true });
    expect(request).toHaveBeenLastCalledWith(
      '/api/siem-migration/sessions?limit=20&includeConversions=true',
    );
  });

  it('detects byo_ai_required errors and formats OCSF 1.10 classes', () => {
    expect(isByoAiRequiredError({ code: 'byo_ai_required', message: 'BYO AI required' })).toBe(true);
    expect(isByoAiRequiredError({ code: 'hosted_ai_agent_not_included' })).toBe(true);
    expect(isByoAiRequiredError({ code: 'BAD_REQUEST' })).toBe(false);
    expect(isByoAiRequiredError(null)).toBe(false);

    expect(formatOcsfClass(3002)).toBe('3002 Authentication');
    expect(formatOcsfClass(1007)).toBe('1007 Process');
    expect(formatOcsfClass(999999)).toBe('999999');

    expect(isSelfManagedVendor('splunk')).toBe(true);
    expect(isSelfManagedVendor('elastic')).toBe(true);
    expect(isSelfManagedVendor('wazuh')).toBe(true);
    expect(isSelfManagedVendor('qradar')).toBe(true);
    expect(isSelfManagedVendor('sentinel')).toBe(false);
    expect(isSelfManagedVendor('chronicle')).toBe(false);
    expect(isSelfManagedVendor('datadog')).toBe(false);
    expect(isSelfManagedVendor('sumo_logic')).toBe(false);
    expect(isSelfManagedVendor('sigma')).toBe(false);
  });
});

describe('SourceOnboardingApi', () => {
  it('calls GET, PATCH with encoded sourceKey and camelCase fields, and POST export.csv', async () => {
    const request = vi.fn().mockResolvedValueOnce({
      backend: 'nano_spool',
      generatedAt: '2026-12-22T22:00:00Z',
      summary: {
        total: 0,
        flowing: 0,
        receivingUnparsed: 0,
        stale: 0,
        missing: 0,
        completed: 0,
        ready: 0,
        withDetections: 0,
        totalMigratedRules: 0,
      },
      items: [],
    });
    const rawBlob = new Blob(['source_key,status\nokta,missing\n'], { type: 'text/csv' });
    const requestRaw = vi.fn().mockResolvedValue({
      headers: new Headers({ 'content-disposition': 'attachment; filename="source-onboarding.csv"' }),
      blob: () => Promise.resolve(rawBlob),
    });

    const client = new SourceOnboardingApi(request, requestRaw);
    await client.list();
    expect(request).toHaveBeenCalledWith('/api/source-onboarding');

    request.mockResolvedValueOnce({ sourceKey: 'aws_cloudtrail', owner: 'secops' });
    const updated = await client.update('aws_cloudtrail', {
      owner: 'secops',
      targetDate: '2026-12-31',
      status: 'in_progress',
      priority: 1,
      wave: 'Wave 1',
      notes: 'Waiting on IAM role',
    });
    expect(request).toHaveBeenLastCalledWith('/api/source-onboarding/aws_cloudtrail', {
      method: 'PATCH',
      body: JSON.stringify({
        owner: 'secops',
        targetDate: '2026-12-31',
        status: 'in_progress',
        priority: 1,
        wave: 'Wave 1',
        notes: 'Waiting on IAM role',
      }),
    });
    expect(updated.owner).toBe('secops');

    const exported = await client.exportCsv();
    expect(requestRaw).toHaveBeenCalledWith('/api/source-onboarding/export.csv', {
      method: 'POST',
    });
    expect(exported.filename).toBe('source-onboarding.csv');
    expect(exported.blob).toBe(rawBlob);
  });
});

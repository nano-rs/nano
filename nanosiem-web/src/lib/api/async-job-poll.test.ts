// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it, vi } from 'vitest';
import { pollAsyncJob } from './async-job-poll';
import { ParsersForgeApi } from './parsers-forge';

describe('pollAsyncJob & Prefer: respond-async clients (NAN-6185)', () => {
  it('returns immediately when server responds synchronously (backward compatibility)', async () => {
    const request = vi.fn();
    const syncPayload = { parser_name: 'acme_ocsf', promoted: false };
    const result = await pollAsyncJob(
      syncPayload,
      (id) => `/api/parsers/forge/jobs/${id}`,
      request,
      { pollIntervalMs: 1, failureMessage: 'Job failed' },
    );
    expect(result).toEqual(syncPayload);
    expect(request).not.toHaveBeenCalled();
  });

  it('polls 202 async job through running progress updates to 200 completion', async () => {
    const progressEvents: Array<{ status: string; message?: string }> = [];
    const request = vi
      .fn()
      .mockResolvedValueOnce({
        job_id: 'job_synth_1',
        kind: 'synth',
        status: 'pending',
        progress: 'Queued',
        created_at: '2026-12-25T00:00:00Z',
        updated_at: '2026-12-25T00:00:00Z',
      })
      .mockResolvedValueOnce({
        job_id: 'job_synth_1',
        kind: 'synth',
        status: 'running',
        progress: 'Synthesizing OCSF parser & running 5-gate verification...',
        created_at: '2026-12-25T00:00:00Z',
        updated_at: '2026-12-25T00:00:01Z',
      })
      .mockResolvedValueOnce({
        job_id: 'job_synth_1',
        kind: 'synth',
        status: 'completed',
        progress: 'Done',
        result_status: 200,
        result: { parser_name: 'acme_ocsf', promoted: true },
        created_at: '2026-12-25T00:00:00Z',
        updated_at: '2026-12-25T00:00:02Z',
      });

    const client = new ParsersForgeApi(request as never);
    const out = await client.synth(
      { samples: ['{"msg":"ok"}'], source_hint: 'acme', promote: true },
      {
        pollIntervalMs: 1,
        onProgress: (info) =>
          progressEvents.push({ status: info.status, message: info.message }),
      },
    );

    expect(out).toEqual({ parser_name: 'acme_ocsf', promoted: true });
    expect(request).toHaveBeenNthCalledWith(
      1,
      '/api/parsers/forge/synth',
      expect.objectContaining({
        method: 'POST',
        headers: { Prefer: 'respond-async' },
      }),
      { timeoutMs: 200_000 },
    );
    expect(request).toHaveBeenNthCalledWith(
      2,
      '/api/parsers/forge/jobs/job_synth_1',
      { method: 'GET' },
      undefined,
    );
    expect(progressEvents.map((e) => e.message)).toContain(
      'Synthesizing OCSF parser & running 5-gate verification...',
    );
  });

  it('returns logical 422 gate-rejection repair payloads without throwing', async () => {
    const logical422Payload = {
      parser_name: 'conduit_proxy_ocsf',
      drift_detected: true,
      repair_attempted: true,
      promotion_allowed: false,
      promoted_v2: false,
      v1_kept_live: true,
      repaired_yaml: 'name: conduit_proxy_ocsf\nparser_vrl: ".class_uid = 4001"\n',
      blocked_reason: 'Golden sample regression detected',
      regression_errors: ['golden[0] class_uid mismatch'],
    };

    const request = vi
      .fn()
      .mockResolvedValueOnce({
        job_id: 'job_repair_422',
        kind: 'repair',
        status: 'pending',
        progress: 'Queued drift repair',
        created_at: '2026-12-25T00:00:00Z',
        updated_at: '2026-12-25T00:00:00Z',
      })
      .mockResolvedValueOnce({
        job_id: 'job_repair_422',
        kind: 'repair',
        status: 'completed',
        result_status: 422,
        result: logical422Payload,
        created_at: '2026-12-25T00:00:00Z',
        updated_at: '2026-12-25T00:00:02Z',
      });

    const client = new ParsersForgeApi(request as never);
    const out = await client.repair(
      { parser_name: 'conduit_proxy_ocsf', promote: true },
      { pollIntervalMs: 1 },
    );
    expect(out).toEqual(logical422Payload);
    expect(request).toHaveBeenNthCalledWith(
      1,
      '/api/parsers/forge/repair',
      expect.objectContaining({
        method: 'POST',
        headers: { Prefer: 'respond-async' },
      }),
      { timeoutMs: 200_000 },
    );
  });

  it('aborts polling cleanly when AbortSignal fires', async () => {
    const controller = new AbortController();
    const request = vi.fn().mockImplementation(async () => {
      controller.abort();
      return {
        job_id: 'job_abort_1',
        kind: 'proposal_migrate',
        status: 'running',
        progress: 'Migrating impacted query 1/3...',
        created_at: '2026-12-25T00:00:00Z',
        updated_at: '2026-12-25T00:00:00Z',
      };
    });

    const client = new ParsersForgeApi(request as never);
    await expect(
      client.migrateProposal(
        'prop_01',
        { use_pivt: true },
        { signal: controller.signal, pollIntervalMs: 50 },
      ),
    ).rejects.toThrow(/aborted/i);
  });

  it('tolerates up to 5 consecutive transient poll failures (network/502/404) before completing (Fable P1-3)', async () => {
    const request = vi
      .fn()
      .mockResolvedValueOnce({
        job_id: 'job_flaky',
        kind: 'synth',
        status: 'pending',
        created_at: '2026-12-25T00:00:00Z',
        updated_at: '2026-12-25T00:00:00Z',
      })
      .mockRejectedValueOnce(new TypeError('Failed to fetch'))
      .mockRejectedValueOnce(Object.assign(new Error('Bad Gateway'), { status: 502 }))
      .mockRejectedValueOnce(Object.assign(new Error('Not Found (rolling pod)'), { status: 404 }))
      .mockResolvedValueOnce({
        job_id: 'job_flaky',
        kind: 'synth',
        status: 'completed',
        result_status: 200,
        result: { parser_name: 'resilient_ocsf', promoted: true },
        created_at: '2026-12-25T00:00:00Z',
        updated_at: '2026-12-25T00:00:03Z',
      });

    const client = new ParsersForgeApi(request as never);
    const out = await client.synth(
      { samples: ['{"ok":1}'], promote: true },
      { pollIntervalMs: 1 },
    );
    expect(out).toEqual({ parser_name: 'resilient_ocsf', promoted: true });
    expect(request).toHaveBeenCalledTimes(5);
  });

  it('fails immediately on 401/403 without retrying transient poll loop (Fable P1-3)', async () => {
    const request = vi
      .fn()
      .mockResolvedValueOnce({
        job_id: 'job_unauth',
        kind: 'synth',
        status: 'pending',
        created_at: '2026-12-25T00:00:00Z',
        updated_at: '2026-12-25T00:00:00Z',
      })
      .mockRejectedValueOnce(Object.assign(new Error('Forbidden'), { status: 403 }));

    const client = new ParsersForgeApi(request as never);
    await expect(
      client.synth({ samples: ['{"ok":1}'] }, { pollIntervalMs: 1 }),
    ).rejects.toThrow(/Forbidden/);
    expect(request).toHaveBeenCalledTimes(2);
  });
});

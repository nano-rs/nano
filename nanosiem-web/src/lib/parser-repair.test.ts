// SPDX-License-Identifier: AGPL-3.0-or-later

/** NAN-6109: the bounded pivt repair loop. The AI is a scripted mock. */
import { describe, expect, it, vi } from 'vitest';

const mockApi = vi.hoisted(() => ({
  validateLogSourceVrl: vi.fn(),
  testLogSourceVrl: vi.fn(),
  testLogSourceVrlBatch: undefined as ReturnType<typeof vi.fn> | undefined,
}));
vi.mock('@/lib/api', () => ({ api: mockApi }));

import {
  MAX_REPAIR_ATTEMPTS,
  buildRepairMessage,
  checkParserVrl,
  parserCheckPasses,
  parserCheckProblems,
  runParserRepair,
  testParserVrl,
  type ParserCheck,
} from './parser-repair';
import type { MelodEditParserResponse } from '@/lib/api';

const BROKEN = '.a = upcase(';
const FIXED = '.a = upcase(.b) ?? ""';

const failing = (message = 'error[E100]: unexpected end of program'): ParserCheck => ({
  validation: { diagnostics: [{ severity: 'error', message, line: 1 }], syntaxValid: false, errorMessages: [message] },
  tests: [{ name: 'sample 1', status: 'fail', extracted: 0, error: 'event dropped' }],
});
const passing: ParserCheck = {
  validation: { diagnostics: [], syntaxValid: true, errorMessages: [] },
  tests: [{ name: 'sample 1', status: 'pass', extracted: 4 }],
};
const reply = (updated_vrl?: string, extra: Partial<MelodEditParserResponse> = {}): MelodEditParserResponse => ({
  session_id: 's',
  message: updated_vrl ? 'Fixed it.' : 'I think it is fine.',
  updated_vrl,
  ...extra,
});

describe('parserCheckPasses', () => {
  it('needs valid VRL, no error diagnostics, and every sample passing', () => {
    expect(parserCheckPasses(passing, 1)).toBe(true);
    expect(parserCheckPasses(failing(), 1)).toBe(false);
    expect(parserCheckPasses({ ...passing, tests: [{ name: 'sample 1', status: 'fail', extracted: 0 }] }, 1)).toBe(false);
  });

  it('never counts "no test results" as a pass when there are samples', () => {
    expect(parserCheckPasses({ ...passing, tests: [] }, 2)).toBe(false);
    expect(parserCheckPasses({ ...passing, tests: [] }, 0)).toBe(true);
  });

  it('is not a pass while validation has not run', () => {
    expect(parserCheckPasses({ ...passing, validation: { ...passing.validation, syntaxValid: null } }, 1)).toBe(false);
  });
});

describe('buildRepairMessage', () => {
  it('sends the measured errors and failing samples to pivt', () => {
    const msg = buildRepairMessage(failing('error[E103]: unhandled fallible'), { attempt: 1 });
    expect(msg).toContain('line 1: error[E103]: unhandled fallible');
    expect(msg).toContain('sample 1 fails: event dropped');
    expect(msg).toContain('```vrl');
  });

  it('says so when the last answer had no code, and counts the try', () => {
    const msg = buildRepairMessage(failing(), { attempt: 2, lastReplyHadNoCode: true });
    expect(msg).toMatch(/last answer had no ```vrl code block/);
    expect(msg).toContain(`try 2 of ${MAX_REPAIR_ATTEMPTS}`);
  });

  it('bounds each problem so a huge error cannot flood the prompt', () => {
    const msg = buildRepairMessage(failing('x'.repeat(5000)), { attempt: 1 });
    expect(msg.length).toBeLessThan(2000);
  });
});

describe('runParserRepair', () => {
  it('applies the fix, re-checks it, and stops at the first pass', async () => {
    const askPivt = vi.fn().mockResolvedValueOnce(reply('.still = broken(')).mockResolvedValueOnce(reply(FIXED, { model: 'mock/big' }));
    const checkParser = vi.fn(async (vrl: string) => (vrl === FIXED ? passing : failing('error[E110]: still bad')));
    const onApply = vi.fn();
    const result = await runParserRepair({ vrl: BROKEN, check: failing(), sampleCount: 1, askPivt, checkParser, onApply });
    expect(result.status).toBe('passed');
    expect(result.vrl).toBe(FIXED);
    expect(result.model).toBe('mock/big');
    expect(askPivt).toHaveBeenCalledTimes(2);
    expect(onApply.mock.calls.map((c) => c[0])).toEqual(['.still = broken(', FIXED]);
    expect(checkParser.mock.calls.map((c) => c[0])).toEqual(['.still = broken(', FIXED]);
    // The second try is asked about the parser the first try produced, with its errors.
    expect(askPivt.mock.calls[1][0]).toBe('.still = broken(');
    expect(askPivt.mock.calls[1][1]).toContain('error[E110]: still bad');
  });

  it(`gives up after ${MAX_REPAIR_ATTEMPTS} tries, keeps the latest try, and never claims a pass`, async () => {
    let n = 0;
    const askPivt = vi.fn(async () => reply(`.try = ${++n}`, { model: 'mock/small' }));
    const checkParser = vi.fn(async () => failing());
    const onApply = vi.fn();
    const result = await runParserRepair({ vrl: BROKEN, check: failing(), sampleCount: 1, askPivt, checkParser, onApply });
    expect(result.status).toBe('failed');
    expect(askPivt).toHaveBeenCalledTimes(MAX_REPAIR_ATTEMPTS);
    expect(result.vrl).toBe(`.try = ${MAX_REPAIR_ATTEMPTS}`);
    expect(onApply).toHaveBeenLastCalledWith(`.try = ${MAX_REPAIR_ATTEMPTS}`);
    expect(result.attempts.every((a) => a.outcome === 'failed')).toBe(true);
    expect(result.model).toBe('mock/small');
    expect(parserCheckProblems(result.check)[0]).toContain('unexpected end of program');
  });

  it('a reply without code changes nothing, is recorded, and the next try asks for the code', async () => {
    const askPivt = vi.fn().mockResolvedValueOnce(reply(undefined)).mockResolvedValueOnce(reply(BROKEN)).mockResolvedValueOnce(reply(FIXED));
    const checkParser = vi.fn(async (vrl: string) => (vrl === FIXED ? passing : failing()));
    const onApply = vi.fn();
    const result = await runParserRepair({ vrl: BROKEN, check: failing(), sampleCount: 1, askPivt, checkParser, onApply });
    expect(result.attempts.map((a) => a.outcome)).toEqual(['no_code', 'no_code', 'passed']);
    expect(askPivt.mock.calls[1][1]).toMatch(/last answer had no ```vrl code block/);
    // The same parser back is "no change", not a fix: it is never applied or re-checked.
    expect(onApply.mock.calls.map((c) => c[0])).toEqual([FIXED]);
    expect(result.status).toBe('passed');
  });

  it('stops at once when the AI call itself fails, and reports why', async () => {
    const askPivt = vi.fn().mockRejectedValue(new Error('AI is not set up'));
    const onApply = vi.fn();
    const result = await runParserRepair({ vrl: BROKEN, check: failing(), sampleCount: 1, askPivt, checkParser: vi.fn(), onApply });
    expect(result.status).toBe('failed');
    expect(result.aiError).toBe('AI is not set up');
    expect(askPivt).toHaveBeenCalledTimes(1);
    expect(onApply).not.toHaveBeenCalled();
    expect(result.vrl).toBe(BROKEN);
  });

  it('stops when cancelled', async () => {
    const controller = new AbortController();
    const askPivt = vi.fn(async () => {
      controller.abort();
      return reply(FIXED);
    });
    const onApply = vi.fn();
    const result = await runParserRepair({ vrl: BROKEN, check: failing(), sampleCount: 1, askPivt, checkParser: vi.fn(), onApply, signal: controller.signal });
    expect(result.status).toBe('cancelled');
    expect(onApply).not.toHaveBeenCalled();
  });
});

describe('testParserVrl and checkParserVrl serialization', () => {
  it('runs validation before sample tests and executes samples sequentially (never tripping 1-per-user 429)', async () => {
    const order: string[] = [];
    let inFlight = 0;
    let maxInFlight = 0;

    mockApi.validateLogSourceVrl.mockImplementationOnce(async () => {
      inFlight++;
      maxInFlight = Math.max(maxInFlight, inFlight);
      order.push('validate:start');
      await new Promise((r) => setTimeout(r, 15));
      order.push('validate:end');
      inFlight--;
      return { valid: true, errors: [], diagnostics: [] };
    });

    mockApi.testLogSourceVrl.mockImplementation(async (_vrl: string, sample: string) => {
      inFlight++;
      maxInFlight = Math.max(maxInFlight, inFlight);
      order.push(`test:${sample}:start`);
      await new Promise((r) => setTimeout(r, 10));
      order.push(`test:${sample}:end`);
      inFlight--;
      return { success: true, extracted_field_count: 5, output: { class_uid: 1007 } };
    });

    const check = await checkParserVrl('.class_uid = 1007', ['s1', 's2', 's3']);
    expect(maxInFlight).toBe(1);
    expect(order).toEqual([
      'validate:start',
      'validate:end',
      'test:s1:start',
      'test:s1:end',
      'test:s2:start',
      'test:s2:end',
      'test:s3:start',
      'test:s3:end',
    ]);
    expect(check.tests.map((t) => t.status)).toEqual(['pass', 'pass', 'pass']);
  });

  it('retries once when a sample hits a transient HTTP 429 from another tab', async () => {
    vi.useFakeTimers();
    try {
      mockApi.testLogSourceVrl
        .mockRejectedValueOnce(Object.assign(new Error('Too many requests: per-user limit of 1 concurrent requests reached'), { status: 429 }))
        .mockResolvedValueOnce({ success: true, extracted_field_count: 3, output: { class_uid: 1007 } });

      const pending = testParserVrl('.class_uid = 1007', ['s1']);
      await vi.advanceTimersByTimeAsync(1600);
      const results = await pending;
      expect(results).toEqual([
        {
          name: 'sample 1',
          input: 's1',
          status: 'pass',
          extracted: 3,
          error: undefined,
          output: { class_uid: 1007 },
          schemaValidation: undefined,
        },
      ]);
    } finally {
      vi.useRealTimers();
    }
  });

  it('uses single-compile testLogSourceVrlBatch when samples.length > 1 and preserves auto-normalize option', async () => {
    const batchFn = vi.fn().mockResolvedValue({
      results: [
        { success: true, extracted_field_count: 6, output: { class_uid: 1007 } },
        { success: false, extracted_field_count: 0, error: 'OCSF validation failed: missing time' },
      ],
    });
    mockApi.testLogSourceVrl.mockClear();
    mockApi.testLogSourceVrlBatch = batchFn;
    try {
      const results = await testParserVrl('.class_uid = 1007', ['s1', 's2'], { ocsfAutoNormalize: true });
      expect(batchFn).toHaveBeenCalledTimes(1);
      expect(batchFn).toHaveBeenCalledWith('.class_uid = 1007', ['s1', 's2'], undefined, true);
      expect(mockApi.testLogSourceVrl).not.toHaveBeenCalled();
      expect(results).toEqual([
        {
          name: 'sample 1',
          input: 's1',
          status: 'pass',
          extracted: 6,
          error: undefined,
          output: { class_uid: 1007 },
          schemaValidation: undefined,
        },
        {
          name: 'sample 2',
          input: 's2',
          status: 'fail',
          extracted: 0,
          error: 'OCSF validation failed: missing time',
          output: undefined,
          schemaValidation: undefined,
        },
      ]);
    } finally {
      mockApi.testLogSourceVrlBatch = undefined;
    }
  });

  it('falls back cleanly to sequential testLogSourceVrl when batch endpoint returns HTTP 404 or 405', async () => {
    const batchFn = vi
      .fn()
      .mockRejectedValueOnce(Object.assign(new Error('Not Found'), { status: 404 }))
      .mockRejectedValueOnce(Object.assign(new Error('Method Not Allowed'), { status: 405 }));
    mockApi.testLogSourceVrl.mockReset().mockResolvedValue({
      success: true,
      extracted_field_count: 4,
      output: { class_uid: 4001 },
    });
    mockApi.testLogSourceVrlBatch = batchFn;
    try {
      const res404 = await testParserVrl('.class_uid = 4001', ['s1', 's2']);
      expect(res404.map((r) => r.status)).toEqual(['pass', 'pass']);
      expect(mockApi.testLogSourceVrl).toHaveBeenCalledTimes(2);

      mockApi.testLogSourceVrl.mockClear();
      const res405 = await testParserVrl('.class_uid = 4001', ['a', 'b']);
      expect(res405.map((r) => r.status)).toEqual(['pass', 'pass']);
      expect(mockApi.testLogSourceVrl).toHaveBeenCalledTimes(2);
    } finally {
      mockApi.testLogSourceVrlBatch = undefined;
    }
  });

  it('chunks batches >20 samples and retries once on transient HTTP 429', async () => {
    vi.useFakeTimers();
    const samples = Array.from({ length: 23 }, (_, i) => `raw-${i}`);
    const batchFn = vi
      .fn()
      .mockRejectedValueOnce(Object.assign(new Error('Too many requests'), { status: 429 }))
      .mockImplementation(async (_vrl: string, chunk: string[]) => ({
        results: chunk.map(() => ({ success: true, extracted_field_count: 2 })),
      }));
    mockApi.testLogSourceVrlBatch = batchFn;
    try {
      const pending = testParserVrl('.x = 1', samples);
      await vi.advanceTimersByTimeAsync(1600);
      const results = await pending;
      expect(results).toHaveLength(23);
      expect(results[0].name).toBe('sample 1');
      expect(results[22].name).toBe('sample 23');
      // 1 failed 429 attempt + 1 retried 20-sample chunk + 1 remaining 3-sample chunk = 3 calls.
      expect(batchFn).toHaveBeenCalledTimes(3);
      expect(batchFn.mock.calls[1][1]).toHaveLength(20);
      expect(batchFn.mock.calls[2][1]).toHaveLength(3);
    } finally {
      mockApi.testLogSourceVrlBatch = undefined;
      vi.useRealTimers();
    }
  });
});

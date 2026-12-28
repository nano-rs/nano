// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest';
import { extractRawLogSample, isIndexedNanoOcsfRow } from './raw-log-sample';

describe('raw-log-sample (NAN-6201)', () => {
  it('detects indexed NanoStore OCSF rows including class_uid=0 Base Event fallbacks', () => {
    expect(
      isIndexedNanoOcsfRow({
        class_uid: 0,
        'metadata.log_source': 'gcp_logging',
        'unmapped.labels.env': 'prod',
      }),
    ).toBe(true);

    expect(
      isIndexedNanoOcsfRow({
        class_uid: 0,
        source_type: 'gcp_logging',
      }),
    ).toBe(true);

    expect(
      isIndexedNanoOcsfRow({
        class_uid: 6003,
        'metadata.version': '1.10.0',
      }),
    ).toBe(true);

    expect(
      isIndexedNanoOcsfRow({
        class_uid: 0,
        'unmapped.jsonPayload.connection.dest_ip': '10.0.0.1',
      }),
    ).toBe(true);
  });

  it('does NOT misclassify genuine raw nested OCSF JSON (e.g. AWS Security Lake) or raw vendor logs', () => {
    expect(
      isIndexedNanoOcsfRow({
        class_uid: 3002,
        category_uid: 3,
        type_uid: 300201,
        metadata: { version: '1.1.0', product: { name: 'CloudTrail' } },
        user: { name: 'alice' },
      }),
    ).toBe(false);

    expect(isIndexedNanoOcsfRow({ logName: 'projects/p/logs/vpc', severity: 'INFO' })).toBe(false);
  });

  it('prefers raw_data over message, checks nested event, and refuses to stringify indexed OCSF rows', () => {
    expect(
      extractRawLogSample({
        raw_data: '{"logName":"projects/p/logs/vpc"}',
        message: 'parsed summary',
        class_uid: 0,
        source_type: 'gcp_logging',
      }),
    ).toBe('{"logName":"projects/p/logs/vpc"}');

    expect(
      extractRawLogSample({
        event: { raw_data: '{"nested_wire":1}' },
        message: 'ignored',
        class_uid: 4001,
        source_type: 'gcp_logging',
      }),
    ).toBe('{"nested_wire":1}');

    // Indexed class_uid=0 row without raw_data or message returns empty string (never stringifies!).
    expect(
      extractRawLogSample({
        class_uid: 0,
        activity_id: 0,
        'metadata.log_source': 'gcp_logging',
        'unmapped.labels.env': 'prod',
      }),
    ).toBe('');

    // Plain non-OCSF raw JSON without raw_data/message falls back to JSON.stringify cleanly.
    const rawVendor = { logName: 'projects/p/logs/vpc', severity: 'INFO' };
    expect(extractRawLogSample(rawVendor)).toBe(JSON.stringify(rawVendor));
  });

  it('skips empty or null/blank-only projection rows instead of returning "{}" (P1-5)', () => {
    expect(extractRawLogSample({})).toBe('');
    expect(extractRawLogSample({ raw_data: null, message: '  ' })).toBe('');
    expect(extractRawLogSample({ raw_data: '', message: '' })).toBe('');
    expect(extractRawLogSample({ raw_data: undefined, message: null, event: {} })).toBe('');
    expect(extractRawLogSample({ tags: [], meta: { note: '   ' } })).toBe('');
  });
});

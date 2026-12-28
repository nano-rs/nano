// SPDX-License-Identifier: AGPL-3.0-or-later
import { beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  search: vi.fn(),
}));

vi.mock('@/lib/api', () => ({
  api: {
    search: mocks.search,
  },
}));

import {
  FORGE_LIVE_SAMPLES_LIMIT,
  MAX_ETCH_SAMPLE_BYTES,
  MAX_ETCH_TOTAL_BYTES,
  OCSF_UNMATCHED_PREDICATE,
  boundEtchSamples,
  buildSourceRawSamplesQuery,
  collectEtchDraftSamples,
  extractSynthesizedVrl,
  extractUniqueRawSamples,
  fetchSourceRawSamples,
  fetchUnmatchedOrLatestSamples,
  formatEtchSampleProgress,
  formatSamplesForTextarea,
  mergeEtchSampleBatches,
  parseEtchSampleInput,
  utf8ByteLength,
} from './fetch-source-samples';
import { parseSampleLines } from '@/components/parser/forge-utils';

beforeEach(() => {
  vi.clearAllMocks();
});

describe('fetch-source-samples (NAN-6204)', () => {
  describe('buildSourceRawSamplesQuery', () => {
    it('builds latest and unmatched queries with exact NAN-6202 predicate and raw_data projection', () => {
      expect(
        buildSourceRawSamplesQuery({
          sourceType: 'gcp_logging',
          unmatchedOnly: false,
        }),
      ).toBe('metadata.log_source="gcp_logging" | fields raw_data, message');

      expect(
        buildSourceRawSamplesQuery({
          sourceType: 'gcp_logging',
          unmatchedOnly: true,
        }),
      ).toBe(
        `metadata.log_source="gcp_logging" AND ${OCSF_UNMATCHED_PREDICATE} | fields raw_data, message`,
      );
      expect(OCSF_UNMATCHED_PREDICATE).toBe(
        '(class_uid=0 OR (unmapped.parse_fallback=* AND unmapped.parse_fallback!=false AND unmapped.parse_fallback!="0"))',
      );
    });

    it('supports multi-alias sourceTypes, custom searchField, and safely quotes special characters', () => {
      expect(
        buildSourceRawSamplesQuery({
          sourceType: 'gcp_logging',
          sourceTypes: ['gcp_audit', 'gcp_logging'],
          unmatchedOnly: true,
        }),
      ).toBe(
        `(metadata.log_source="gcp_logging" OR metadata.log_source="gcp_audit") AND ${OCSF_UNMATCHED_PREDICATE} | fields raw_data, message`,
      );

      // Quote injection attempt cannot escape the double-quoted literal.
      const injected = buildSourceRawSamplesQuery({
        sourceType: 'foo" OR class_uid=3002 | eval x="1',
        searchField: 'source_type',
        unmatchedOnly: false,
      });
      expect(injected).toBe(
        'source_type="foo OR class_uid=3002 | eval x=1" | fields raw_data, message',
      );
    });

    it('returns empty string for blank sourceType so callers never run unfiltered searches', async () => {
      expect(buildSourceRawSamplesQuery({ sourceType: '   ' })).toBe('');
      const res = await fetchSourceRawSamples({ sourceType: '   ' });
      expect(res).toEqual([]);
      expect(mocks.search).not.toHaveBeenCalled();
    });
  });

  describe('extractUniqueRawSamples & fetchSourceRawSamples', () => {
    it('prefers raw_data over message, skips indexed OCSF rows and empty rows, deduplicates, and caps cleanly', () => {
      const rows = [
        // Duplicate raw_data rows
        { raw_data: '{"type":"a","n":1}', message: 'summary a' },
        { raw_data: '{"type":"a","n":1}', message: 'summary a dup' },
        // Nested event.raw_data wins over top-level message
        { event: { raw_data: '{"type":"b","n":2}' }, message: 'ignored summary' },
        // Indexed class_uid=0 Base Event row without raw_data/message MUST be skipped
        { class_uid: 0, 'metadata.log_source': 'gcp_logging', 'unmapped.foo': 'bar' },
        // Empty / null projection rows MUST be skipped
        {},
        { raw_data: null, message: '   ' },
        // Fallback to message when raw_data is empty
        { raw_data: '', message: '2026/12/26 watchdog endpoint=Auth; success=true' },
      ];

      expect(extractUniqueRawSamples(rows, 10)).toEqual([
        '{"type":"a","n":1}',
        '{"type":"b","n":2}',
        '2026/12/26 watchdog endpoint=Auth; success=true',
      ]);

      expect(extractUniqueRawSamples(rows, 2)).toHaveLength(2);
    });

    it('passes canonical query, fields projection, time range, and AbortSignal to api.search', async () => {
      const ctrl = new AbortController();
      mocks.search.mockResolvedValueOnce({
        results: [
          { raw_data: '{"logName":"projects/p/logs/watchdog","msg":"ok"}' },
          { raw_data: '{"logName":"projects/p/logs/watchdog","msg":"ok"}' },
          { class_uid: 0, source_type: 'gcp_logging' },
          { raw_data: '{"logName":"projects/p/logs/audit","method":"buckets.update"}' },
        ],
        total_count: 4,
        execution_time_ms: 12,
        fields: [],
      });

      const samples = await fetchSourceRawSamples({
        sourceType: 'gcp_logging',
        unmatchedOnly: true,
        limit: 10,
        hours: 12,
        signal: ctrl.signal,
      });

      expect(mocks.search).toHaveBeenCalledTimes(1);
      expect(mocks.search).toHaveBeenCalledWith(
        expect.objectContaining({
          query: `metadata.log_source="gcp_logging" AND ${OCSF_UNMATCHED_PREDICATE} | fields raw_data, message`,
          skip_histogram: true,
          skip_field_stats: true,
        }),
        { signal: ctrl.signal },
      );
      expect(samples).toEqual([
        '{"logName":"projects/p/logs/watchdog","msg":"ok"}',
        '{"logName":"projects/p/logs/audit","method":"buckets.update"}',
      ]);
    });
  });

  describe('fetchUnmatchedOrLatestSamples', () => {
    it('returns unmatched samples immediately without a second query when unmatched events exist', async () => {
      mocks.search.mockResolvedValueOnce({
        results: [{ raw_data: 'watchdog endpoint=Auth; success=true' }],
        total_count: 1,
        execution_time_ms: 5,
        fields: [],
      });

      const res = await fetchUnmatchedOrLatestSamples({
        sourceType: 'gcp_logging',
        isOcsf: true,
        limit: 10,
      });

      expect(res).toEqual({
        mode: 'unmatched',
        samples: ['watchdog endpoint=Auth; success=true'],
      });
      expect(mocks.search).toHaveBeenCalledTimes(1);
      expect(mocks.search.mock.calls[0][0].query).toContain(OCSF_UNMATCHED_PREDICATE);
    });

    it('falls back to latest samples when unmatched query returns 0 usable samples', async () => {
      mocks.search
        .mockResolvedValueOnce({
          results: [{ class_uid: 0, 'metadata.log_source': 'gcp_logging' }], // unusable indexed row -> 0 samples
          total_count: 1,
          execution_time_ms: 5,
          fields: [],
        })
        .mockResolvedValueOnce({
          results: [{ raw_data: '{"protoPayload":{"methodName":"storage.buckets.update"}}' }],
          total_count: 1,
          execution_time_ms: 5,
          fields: [],
        });

      const res = await fetchUnmatchedOrLatestSamples({
        sourceType: 'gcp_logging',
        isOcsf: true,
        limit: 10,
      });

      expect(res).toEqual({
        mode: 'latest',
        samples: ['{"protoPayload":{"methodName":"storage.buckets.update"}}'],
      });
      expect(mocks.search).toHaveBeenCalledTimes(2);
      expect(mocks.search.mock.calls[0][0].query).toContain(OCSF_UNMATCHED_PREDICATE);
      expect(mocks.search.mock.calls[1][0].query).toBe(
        'metadata.log_source="gcp_logging" | fields raw_data, message',
      );
    });

    it('skips the OCSF unmatched pass on UDM deployments (isOcsf: false)', async () => {
      mocks.search.mockResolvedValueOnce({
        results: [{ raw_data: '{"event":"USER_LOGIN"}' }],
        total_count: 1,
        execution_time_ms: 3,
        fields: [],
      });

      const res = await fetchUnmatchedOrLatestSamples({
        sourceType: 'okta',
        searchField: 'source_type',
        isOcsf: false,
        limit: 10,
      });

      expect(res).toEqual({
        mode: 'latest',
        samples: ['{"event":"USER_LOGIN"}'],
      });
      expect(mocks.search).toHaveBeenCalledTimes(1);
      expect(mocks.search.mock.calls[0][0].query).toBe(
        'source_type="okta" | fields raw_data, message',
      );
    });
  });

  describe('collectEtchDraftSamples', () => {
    it('includes BOTH unmatched and matched samples so Etch preserves working branches', () => {
      const problems = Array.from({ length: 8 }, (_, i) => `watchdog endpoint=Svc${i}`);
      const matched = [
        '{"protoPayload":{"methodName":"storage.buckets.update"}}',
        '{"protoPayload":{"methodName":"iam.serviceAccounts.create"}}',
      ];
      const out = collectEtchDraftSamples(problems, matched, 12);
      expect(out).toHaveLength(10);
      expect(out.slice(0, 8)).toEqual(problems);
      expect(out.slice(8)).toEqual(matched);
    });

    it('reserves matched slots even when unmatched samples exceed maxSamples', () => {
      const problems = Array.from({ length: 20 }, (_, i) => `watchdog endpoint=Svc${i}`);
      const matched = Array.from(
        { length: 5 },
        (_, i) => `{"protoPayload":{"methodName":"op_${i}"}}`,
      );
      const out = collectEtchDraftSamples(problems, matched, 12);
      expect(out).toHaveLength(12);
      // 8 problem + 4 matched = 12
      expect(out.filter((s) => s.startsWith('watchdog')).length).toBe(8);
      expect(out.filter((s) => s.includes('protoPayload')).length).toBe(4);
    });
  });

  describe('extractSynthesizedVrl & formatSamplesForTextarea', () => {
    it('extracts VRL from parser_vrl, vrl_code, or YAML parser_vrl block', () => {
      expect(extractSynthesizedVrl({ parser_vrl: '.class_uid = 6003' })).toBe('.class_uid = 6003');
      expect(extractSynthesizedVrl({ parser_vrl: '   ', vrl_code: '.class_uid = 4001' })).toBe(
        '.class_uid = 4001',
      );
      expect(
        extractSynthesizedVrl({
          parser_vrl: '',
          parser_yaml: 'name: gcp_ocsf\nparser_vrl: |\n  .class_uid = 6002\n  .app.name = "auth"\n',
        }),
      ).toContain('.class_uid = 6002');
      // P3-1: Nested transform.vrl / transform.source and YAML array guard
      expect(
        extractSynthesizedVrl({
          parser_vrl: '',
          parser_yaml: 'name: nested_vrl\ntransform:\n  vrl: |\n    .class_uid = 4001\n',
        }),
      ).toContain('.class_uid = 4001');
      expect(
        extractSynthesizedVrl({
          parser_vrl: '',
          parser_yaml: 'name: nested_source\ntransform:\n  source: ".class_uid = 3002"\n',
        }),
      ).toBe('.class_uid = 3002');
      expect(
        extractSynthesizedVrl({
          parser_vrl: '',
          parser_yaml: '- item1\n- item2\n',
        }),
      ).toBeNull();
      expect(extractSynthesizedVrl({ parser_vrl: '', parser_yaml: 'name: empty\n' })).toBeNull();
    });

    it('compacts multiline JSON and preserves multiline XML samples across parseSampleLines', () => {
      const pretty = '{\n  "a": 1,\n  "b": "two"\n}';
      expect(formatSamplesForTextarea([pretty, '{"c":3}'])).toBe('{"a":1,"b":"two"}\n{"c":3}');

      const xml1 = '<Event>\n  <EventID>4624</EventID>\n</Event>';
      const xml2 = '<Event>\n  <EventID>4625</EventID>\n</Event>';
      const formatted = formatSamplesForTextarea([xml1, xml2]);
      expect(parseSampleLines(formatted)).toEqual([xml1, xml2]);
    });
  });

  describe('boundEtchSamples & mergeEtchSampleBatches (NAN-6237)', () => {
    it('bounds samples by tight count, per-sample byte cap, and cumulative UTF-8 byte cap without starving smaller subsequent shapes', () => {
      const multiByteEmoji = '🔥'.repeat(30); // 30 code points = 120 UTF-8 bytes
      expect(utf8ByteLength(multiByteEmoji)).toBe(120);

      const out = boundEtchSamples(
        [
          '  {"a":1}  ',
          '{"a":1}', // duplicate after trim
          'x'.repeat(201), // exceeds tight maxSampleBytes=200 -> skipped
          multiByteEmoji, // 120 UTF-8 bytes
          'y'.repeat(180), // 120 + 7 + 180 = 307 > 250 -> skipped via continue
          '{"small":2}', // 11 bytes -> fits!
        ],
        { maxSamples: 10, maxSampleBytes: 200, maxTotalBytes: 250 },
      );

      expect(out).toEqual(['{"a":1}', multiByteEmoji, '{"small":2}']);
      const totalBytes = out.reduce((acc, s) => acc + utf8ByteLength(s), 0);
      expect(totalBytes).toBeLessThanOrEqual(250);
    });

    it('unions problem Test Lab samples FIRST, then matched, then stratified catalog shapes with deduplication', () => {
      const p1 = '{"logName":"stdout","textPayload":"watchdog fail 1"}';
      const m1 = '{"logName":"audit","protoPayload":{"methodName":"buckets.update"}}';
      const s1 = '{"logName":"nat_flows","jsonPayload":{"src":"10.0.0.1"}}';
      const s2 = '{"logName":"vpc_flows","jsonPayload":{"src":"10.0.0.2"}}';

      const merged = mergeEtchSampleBatches({
        problemSamples: [p1],
        matchedSamples: [m1],
        stratifiedSamples: [p1, s1, m1, s2],
      });

      expect(merged).toEqual([p1, m1, s1, s2]);
    });

    it('enforces tight count and byte caps so huge loaded matched payloads never starve stratified catalog shapes', () => {
      // Tight count cap: 5 slots across 4 problems + 2 matched + 4 stratified
      const byCount = mergeEtchSampleBatches({
        problemSamples: ['p1', 'p2', 'p3', 'p4'],
        matchedSamples: ['m1', 'm2'],
        stratifiedSamples: ['s1', 's2', 's3', 's4'],
        maxSamples: 5,
      });
      expect(byCount).toHaveLength(5);
      expect(byCount[0]).toBe('p1');
      expect(byCount).toContain('m1');
      expect(byCount).toContain('s1');
      expect(byCount).toContain('s2');

      // Tight byte cap: 1000B budget with large matched samples that would overflow if uncapped
      const bigProblem = 'P'.repeat(300);
      const bigMatched1 = 'M'.repeat(240);
      const bigMatched2 = 'N'.repeat(240);
      const strat1 = 'S'.repeat(200);
      const strat2 = 'T'.repeat(200);
      const byBytes = mergeEtchSampleBatches({
        problemSamples: [bigProblem],
        matchedSamples: [bigMatched1, bigMatched2],
        stratifiedSamples: [strat1, strat2],
        maxSamples: 10,
        maxSampleBytes: 500,
        maxTotalBytes: 1000,
      });
      expect(byBytes[0]).toBe(bigProblem);
      expect(byBytes).toContain(bigMatched1);
      expect(byBytes).toContain(strat1);
      expect(byBytes).toContain(strat2);
      expect(byBytes.reduce((sum, s) => sum + utf8ByteLength(s), 0)).toBeLessThanOrEqual(1000);

      // Single problem exceeding 50% of maxTotalBytes still lands at index 0
      const largeSingleProblem = 'X'.repeat(700);
      const smallStrat = 'Y'.repeat(200);
      const withLargeProblem = mergeEtchSampleBatches({
        problemSamples: [largeSingleProblem],
        matchedSamples: [],
        stratifiedSamples: [smallStrat, 'Z'.repeat(200)],
        maxSamples: 10,
        maxSampleBytes: 800,
        maxTotalBytes: 1000,
      });
      expect(withLargeProblem).toEqual([largeSingleProblem, smallStrat]);

      // Overflowing problem bucket with repeated shapes diversifies head while keeping index 0 first
      const repeatedTypeA = [
        '{"event_type":"alpha","n":1}',
        '{"event_type":"alpha","n":2}',
        '{"event_type":"alpha","n":3}',
      ];
      const distinctTypeB = '{"event_type":"beta","n":1}';
      const diversified = mergeEtchSampleBatches({
        problemSamples: [...repeatedTypeA, distinctTypeB],
        matchedSamples: ['{"event_type":"matched","n":1}'],
        stratifiedSamples: ['{"event_type":"strat1","n":1}', '{"event_type":"strat2","n":1}'],
        maxSamples: 5,
      });
      expect(diversified[0]).toBe(repeatedTypeA[0]);
      expect(diversified).toContain(distinctTypeB);

      // Tight cap=2 with stratified shapes keeps 1 problem + 1 stratified (does not starve stratified)
      const capTwo = mergeEtchSampleBatches({
        problemSamples: ['p1', 'p2'],
        matchedSamples: ['m1'],
        stratifiedSamples: ['s1'],
        maxSamples: 2,
      });
      expect(capTwo).toEqual(['p1', 's1']);
    });

    it('exports safe backend-aligned constants and formats progress without middle-dots or pipes', () => {
      expect(FORGE_LIVE_SAMPLES_LIMIT).toBe(256);
      expect(MAX_ETCH_SAMPLE_BYTES).toBe(128 * 1024);
      expect(MAX_ETCH_TOTAL_BYTES).toBe(1536 * 1024);

      const withShapes = formatEtchSampleProgress(42, 14);
      expect(withShapes).toBe('Synthesizing OCSF parser across 42 samples (14 event shapes)…');
      expect(withShapes).not.toContain('·');
      expect(withShapes).not.toContain('|');

      expect(formatEtchSampleProgress(1, 1)).toBe(
        'Synthesizing OCSF parser across 1 sample (1 event shape)…',
      );
      expect(formatEtchSampleProgress(3, 0)).toBe('Synthesizing OCSF parser across 3 samples…');
    });

    it('guards non-finite or non-positive cap overrides with safe defaults (P3-4)', () => {
      const sample = '{"ok":1}';
      const oversized = 'Z'.repeat(MAX_ETCH_SAMPLE_BYTES + 1);
      expect(
        boundEtchSamples([sample, oversized], {
          maxSamples: Number.NaN,
          maxSampleBytes: Number.POSITIVE_INFINITY,
          maxTotalBytes: -10,
        }),
      ).toEqual([sample]);
      expect(
        mergeEtchSampleBatches({
          problemSamples: [sample],
          matchedSamples: [],
          stratifiedSamples: [oversized, '{"ok":2}'],
          maxSamples: 0,
          maxSampleBytes: Number.NaN,
          maxTotalBytes: Number.POSITIVE_INFINITY,
        }),
      ).toEqual([sample, '{"ok":2}']);
    });

    it('parseEtchSampleInput preserves multiline XML, pretty JSON, and JSON array inputs without shattering (P2-2)', () => {
      const xml = '<Event>\n  <EventID>4624</EventID>\n</Event>';
      const prettyJson = '{\n  "user": "alice",\n  "action": "login"\n}';
      expect(parseEtchSampleInput(`${xml}\n\n${prettyJson}`)).toEqual([xml, prettyJson]);
      expect(parseEtchSampleInput('[{"a":1},{"b":2}]')).toEqual(['{"a":1}', '{"b":2}']);
      expect(parseEtchSampleInput('   ')).toEqual([]);
    });
  });
});

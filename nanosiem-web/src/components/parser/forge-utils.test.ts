// SPDX-License-Identifier: AGPL-3.0-or-later

import { describe, expect, test } from 'vitest';
import type { ForgeDriftPolicy, ParserDriftSnapshot } from '@/lib/api/parsers-forge';
import {
  DEFAULT_DRIFT_POLICY,
  effectiveDriftRatio,
  isDrifted,
  parseSampleLines,
  selectDiverseSamples,
} from './forge-utils';

function makeSnapshot(overrides: Partial<ParserDriftSnapshot> = {}): ParserDriftSnapshot {
  return {
    parser_name: 'acme_http_ocsf',
    auto_forged: true,
    total_events: 200,
    base_event_fallbacks: 0,
    unmapped_key_spike_events: 0,
    fallback_ratio: 0,
    unmapped_spike_ratio: 0,
    baseline_initialized: true,
    baseline_unmapped_keys: [],
    novel_unmapped_keys: [],
    unmapped_key_spike_samples: [],
    ...overrides,
  };
}

describe('parseSampleLines (NAN-6098 multiline paste support)', () => {
  test('splits NDJSON and single-line syslog events cleanly', () => {
    const ndjson = [
      '{"ts":"2026-11-27T01:00:00Z","src":"10.0.0.1"}',
      '{"ts":"2026-11-27T01:00:01Z","src":"10.0.0.2"}',
    ].join('\n');
    expect(parseSampleLines(ndjson)).toHaveLength(2);

    const syslog = [
      'Nov 27 01:00:00 host sshd[12]: Accepted publickey for alice',
      'Nov 27 01:00:01 host sshd[13]: Failed password for bob',
    ].join('\n');
    expect(parseSampleLines(syslog)).toHaveLength(2);
  });

  test('preserves pretty-printed multiline JSON objects intact', () => {
    const input = `{
  "timestamp": "2026-11-27T01:00:00Z",
  "client": {
    "ip": "10.0.0.5",
    "note": "brace } inside string"
  }
}

{
  "timestamp": "2026-11-27T01:00:05Z",
  "client": {
    "ip": "10.0.0.6"
  }
}`;
    const result = parseSampleLines(input);
    expect(result).toHaveLength(2);
    expect(() => JSON.parse(result[0])).not.toThrow();
    expect(() => JSON.parse(result[1])).not.toThrow();
    expect(JSON.parse(result[0]).client.note).toBe('brace } inside string');
    expect(JSON.parse(result[1]).client.ip).toBe('10.0.0.6');
  });

  test('preserves multiline Windows XML <Event> blocks intact', () => {
    const xml = `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4624</EventID>
    <Computer>DC01.corp.local</Computer>
  </System>
  <EventData>
    <Data Name="TargetUserName">alice</Data>
  </EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4625</EventID>
    <Computer>DC01.corp.local</Computer>
  </System>
</Event>`;
    const result = parseSampleLines(xml);
    expect(result).toHaveLength(2);
    expect(result[0]).toContain('<EventID>4624</EventID>');
    expect(result[0]).toContain('</Event>');
    expect(result[1]).toContain('<EventID>4625</EventID>');
  });

  test('preserves XML with <?xml ...?> declaration and single-line XML events', () => {
    const withDecl = `<?xml version="1.0" encoding="utf-8"?>
<Event>
  <System><EventID>1</EventID></System>
</Event>`;
    expect(parseSampleLines(withDecl)).toHaveLength(1);
    expect(parseSampleLines(withDecl)[0]).toContain('<EventID>1</EventID>');

    const singleLineXml = '<Event><Id>1</Id></Event>\n<Event><Id>2</Id></Event>';
    expect(parseSampleLines(singleLineXml)).toHaveLength(2);
  });

  test('groups indented stack traces and Caused by frames with their root log line', () => {
    const stack = [
      '2026-11-27T01:00:00Z ERROR AuthService failed',
      '    at com.acme.AuthService.verify(AuthService.java:84)',
      '    at com.acme.HttpHandler.handle(HttpHandler.java:21)',
      'Caused by: java.io.IOException: connection reset',
      '    at com.acme.Socket.read(Socket.java:19)',
      '... 12 more',
      '2026-11-27T01:00:01Z INFO Request completed ok',
    ].join('\n');
    const result = parseSampleLines(stack);
    expect(result).toHaveLength(2);
    expect(result[0]).toContain('AuthService failed');
    expect(result[0]).toContain('Caused by: java.io.IOException');
    expect(result[0]).toContain('... 12 more');
    expect(result[1]).toBe('2026-11-27T01:00:01Z INFO Request completed ok');
  });

  test('does not merge equally-indented separate single-line logs', () => {
    const pasted = [
      '  Nov 27 01:00:00 host app: event one',
      '  Nov 27 01:00:01 host app: event two',
    ].join('\n');
    expect(parseSampleLines(pasted)).toHaveLength(2);
  });

  test('splits truncated quarantine JSON lines ending mid-string instead of gluing them into one oversized blob (NAN-6185)', () => {
    const pad = 'a'.repeat(16_000);
    const truncatedMidString1 = `{"action":"completed","pad":"${pad}","releases_url":"https`;
    const truncatedMidString2 = `{"action":"requested","pad":"${pad}","releases_url":"https`;
    const truncatedMidString3 = `{"action":"in_progress","pad":"${pad}","releases_url":"https`;
    const joined = [truncatedMidString1, truncatedMidString2, truncatedMidString3].join('\n');

    const result = parseSampleLines(joined);
    expect(result).toHaveLength(3);
    expect(result[0]).toBe(truncatedMidString1);
    expect(result[1]).toBe(truncatedMidString2);
    expect(result[2]).toBe(truncatedMidString3);
  });

  test('splits truncated JSON lines ending mid-object (depth > 0) when next line starts at column 0 with {', () => {
    const truncatedMidObj1 = '{"action":"completed","workflow_run":{"id":1,"name":"CI"';
    const truncatedMidObj2 = '{"action":"requested","workflow_run":{"id":2,"name":"Deploy"';
    const validObj3 = '{"action":"completed","workflow_run":{"id":3}}';
    const joined = [truncatedMidObj1, truncatedMidObj2, validObj3].join('\n');

    const result = parseSampleLines(joined);
    expect(result).toHaveLength(3);
    expect(result[0]).toBe(truncatedMidObj1);
    expect(result[1]).toBe(truncatedMidObj2);
    expect(result[2]).toBe(validObj3);
  });

  test('preserves unindented pretty-printed JSON objects nested inside arrays or keys (Fable P3)', () => {
    const unindentedPretty = [
      '{',
      '"events": [',
      '{',
      '"id": 1',
      '}',
      ']',
      '}',
    ].join('\n');
    const result = parseSampleLines(unindentedPretty);
    expect(result).toHaveLength(1);
    expect(JSON.parse(result[0])).toEqual({ events: [{ id: 1 }] });
  });
});

describe('isDrifted (DriftPolicy-aware classification)', () => {
  test('does NOT trigger on 1 single novel key when spike ratio is below policy threshold', () => {
    const snap = makeSnapshot({
      total_events: 200,
      fallback_ratio: 0.0,
      unmapped_spike_ratio: 0.02,
      novel_unmapped_keys: ['one_stray_key'],
    });
    expect(isDrifted(snap, DEFAULT_DRIFT_POLICY)).toBe(false);
  });

  test('does NOT trigger below min_events warmup threshold', () => {
    const snap = makeSnapshot({
      total_events: 4,
      fallback_ratio: 0.5,
      unmapped_spike_ratio: 0.5,
      novel_unmapped_keys: ['k1', 'k2'],
    });
    expect(isDrifted(snap, DEFAULT_DRIFT_POLICY)).toBe(false);
  });

  test('triggers when fallback_ratio or unmapped_spike_ratio exceeds DriftPolicy', () => {
    const customPolicy: ForgeDriftPolicy = {
      min_events: 20,
      max_fallback_ratio: 0.1,
      max_unmapped_spike_ratio: 0.2,
      min_novel_unmapped_keys: 2,
      min_drift_samples: 1,
    };

    // Only 1 novel key with 0.30 spike does not meet min_novel_unmapped_keys=2.
    expect(
      isDrifted(
        makeSnapshot({
          total_events: 100,
          unmapped_spike_ratio: 0.3,
          novel_unmapped_keys: ['only_one'],
        }),
        customPolicy,
      ),
    ).toBe(false);

    // 2 novel keys with 0.30 spike breaches customPolicy.
    expect(
      isDrifted(
        makeSnapshot({
          total_events: 100,
          unmapped_spike_ratio: 0.3,
          novel_unmapped_keys: ['k1', 'k2'],
        }),
        customPolicy,
      ),
    ).toBe(true);

    // Fallback ratio breach triggers even without novel unmapped keys.
    expect(
      isDrifted(
        makeSnapshot({
          total_events: 100,
          fallback_ratio: 0.15,
          novel_unmapped_keys: [],
        }),
        customPolicy,
      ),
    ).toBe(true);
  });

  test('honors server-computed is_drifted flag directly and computes effectiveDriftRatio', () => {
    const forcedHealthy = makeSnapshot({
      fallback_ratio: 0.9,
      is_drifted: false,
    });
    expect(isDrifted(forcedHealthy, DEFAULT_DRIFT_POLICY)).toBe(false);

    const forcedDrifted = makeSnapshot({
      fallback_ratio: 0.01,
      unmapped_spike_ratio: 0.04,
      drift_ratio: 0.32,
      is_drifted: true,
    });
    expect(isDrifted(forcedDrifted, DEFAULT_DRIFT_POLICY)).toBe(true);
    expect(effectiveDriftRatio(forcedDrifted)).toBe(0.32);
  });
});

describe('selectDiverseSamples (polymorphic Day-1 stratified sampling)', () => {
  test('surfaces rare CrowdStrike / Sysmon subtypes buried behind high-volume events', () => {
    const noisyCrowdstrike: string[] = [];
    for (let i = 0; i < 120; i += 1) {
      noisyCrowdstrike.push(
        JSON.stringify({ event_simpleName: 'ProcessRollup2', aid: `h-${i}`, ImageFileName: '/bin/sh' }),
      );
    }
    const rareTypes = [
      'DnsRequest',
      'NetworkConnectIP4',
      'NewExecutableWritten',
      'UserLogon',
      'UserLogonFailed',
      'PeFileWritten',
      'DetectionSummaryEvent',
    ];
    for (const ev of rareTypes) {
      noisyCrowdstrike.push(JSON.stringify({ event_simpleName: ev, aid: 'h-rare' }));
    }

    const picked = selectDiverseSamples(noisyCrowdstrike, 16);
    expect(picked).toHaveLength(16);
    const seenTypes = new Set(picked.map((s) => JSON.parse(s).event_simpleName));
    expect(seenTypes.has('ProcessRollup2')).toBe(true);
    for (const ev of rareTypes) {
      expect(seenTypes.has(ev)).toBe(true);
    }
  });

  test('stratifies XML Sysmon EventIDs and multi-blade syslog KV feeds', () => {
    const xmlPool: string[] = [];
    for (let i = 0; i < 40; i += 1) {
      xmlPool.push(`<Event><System><Channel>Microsoft-Windows-Sysmon/Operational</Channel><EventID>1</EventID></System><EventData><Data Name="Image">a${i}.exe</Data></EventData></Event>`);
    }
    for (const eid of [3, 7, 11, 22]) {
      xmlPool.push(`<Event><System><Channel>Microsoft-Windows-Sysmon/Operational</Channel><EventID>${eid}</EventID></System></Event>`);
    }
    const xmlPicked = selectDiverseSamples(xmlPool, 10);
    expect(xmlPicked).toHaveLength(10);
    for (const eid of [1, 3, 7, 11, 22]) {
      expect(xmlPicked.some((s) => s.includes(`<EventID>${eid}</EventID>`))).toBe(true);
    }

    const cpPool: string[] = [];
    for (let i = 0; i < 30; i += 1) {
      cpPool.push(`<134>1 2026-11-28T23:20:00Z fw-01 CheckPoint 1 - [product:"VPN-1 & FireWall-1"; action:"Accept"; seq:"${i}"]`);
    }
    cpPool.push('<134>1 2026-11-28T23:20:01Z fw-01 CheckPoint 1 - [product:"IPS"; action:"Detect"; sig:"CVE-2026-1234"]');
    cpPool.push('<134>1 2026-11-28T23:20:02Z fw-01 CheckPoint 1 - [product:"URL Filtering"; action:"Block"; resource:"https://evil.example"]');
    const cpPicked = selectDiverseSamples(cpPool, 6);
    expect(cpPicked).toHaveLength(6);
    expect(cpPicked.some((s) => s.includes('product:"IPS"'))).toBe(true);
    expect(cpPicked.some((s) => s.includes('product:"URL Filtering"'))).toBe(true);
  });
});

describe('hostile XML samples (NAN-6321)', () => {
  test('tag counting keeps its meaning', () => {
    expect(parseSampleLines('<Event a="1">\n<Event/>\n<Events>\n</Event >\n<Event>x</Event>')).toEqual([
      '<Event a="1">\n<Event/>\n<Events>\n</Event >',
      '<Event>x</Event>',
    ]);
  });

  test('many unclosed tags are scanned in linear time', () => {
    const started = performance.now();
    parseSampleLines(`<Event ${'<Event '.repeat(60_000)}`);
    selectDiverseSamples([`<Event>${'<EventID '.repeat(40_000)}`, 'LEEF:'.repeat(60_000), `<E><EventID>1</EventID><Channel>${' '.repeat(100_000)}`], 2);
    expect(performance.now() - started).toBeLessThan(1_500);
  });
});

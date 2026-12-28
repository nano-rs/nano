import { describe, expect, it } from 'vitest';
import {
  buildEventRowLine,
  eventDetailEntries,
  isOcsfInapplicableDefault,
} from './event-row-line';
import { flattenEventFields, flattenUnmapped } from './event-flatten';
import { readKeyChip } from './key-chips';

// NAN-3010: every source renders the JSON line in the search results stream,
// whether or not the row carries a top-level `message`.
describe('buildEventRowLine', () => {
  const windowsEventRow = {
    id: 'evt-win-1',
    timestamp: '2026-09-28T12:00:00Z',
    _source_table: 'logs',
    source_type: 'windows_event',
    message: 'An account failed to log on.',
    activity_name: 'Logon',
    class_uid: 3002,
    src_ip: '10.0.0.5',
    user: 'alice',
    status: 'Failure',
  };

  const sysmonRow = {
    id: 'evt-sysmon-1',
    timestamp: '2026-09-28T12:00:01Z',
    source_type: 'sysmon',
    activity_name: 'Launch',
    class_uid: 1007,
    process_name: 'powershell.exe',
  };

  it('renders a windows_event row (has message) as the JSON line, message kept as a field', () => {
    const line = buildEventRowLine(windowsEventRow);
    expect(line).not.toBe('An account failed to log on.');
    expect(line?.startsWith('{')).toBe(true);
    const parsed = JSON.parse(line!);
    expect(parsed.message).toBe('An account failed to log on.');
    expect(parsed.activity_name).toBe('Logon');
    expect(parsed.class_uid).toBe(3002);
    expect(parsed).not.toHaveProperty('id');
    expect(parsed).not.toHaveProperty('timestamp');
    expect(parsed).not.toHaveProperty('_source_table');
  });

  it('renders a sysmon row (no message) as the JSON line', () => {
    const line = buildEventRowLine(sysmonRow);
    expect(line).toBe(
      '{"source_type":"sysmon","activity_name":"Launch","class_uid":1007,"process_name":"powershell.exe"}',
    );
  });

  it('renders both sources in the same format', () => {
    for (const row of [windowsEventRow, sysmonRow]) {
      const line = buildEventRowLine(row)!;
      expect(() => JSON.parse(line)).not.toThrow();
      expect(line.includes('\n')).toBe(false);
    }
  });

  it('returns null when there is nothing to show', () => {
    expect(buildEventRowLine(undefined)).toBeNull();
    expect(buildEventRowLine({ id: 'x', timestamp: 't', message: '' })).toBeNull();
  });
});

// NAN-6279: OCSF unmapped "Unknown" sentinels & empty unmapped fields
describe('isOcsfInapplicableDefault (Unknown sentinels)', () => {
  const cfAuditRow = {
    id: 'evt-cf-1',
    timestamp: '2026-12-28T13:02:00Z',
    class_uid: 6003,
    source_type: 'cf_audit',
    'api.operation': 'access',
    status_id: 0,
    status: 'Unknown',
    activity_id: 0,
    activity_name: 'Unknown',
    activity: 'Unknown',
  };

  it('hides status/activity_name/activity "Unknown" when class_uid is set and *_id is 0 or absent', () => {
    expect(isOcsfInapplicableDefault('status', 'Unknown', cfAuditRow)).toBe(true);
    expect(isOcsfInapplicableDefault('activity_name', 'Unknown', cfAuditRow)).toBe(true);
    expect(isOcsfInapplicableDefault('activity', 'Unknown', cfAuditRow)).toBe(true);

    const missingIds = { class_uid: 6003, status: 'Unknown', activity_name: 'Unknown' };
    expect(isOcsfInapplicableDefault('status', 'Unknown', missingIds)).toBe(true);
    expect(isOcsfInapplicableDefault('activity_name', 'Unknown', missingIds)).toBe(true);

    const parsed = JSON.parse(buildEventRowLine(cfAuditRow, false, true)!);
    expect(parsed).not.toHaveProperty('status');
    expect(parsed).not.toHaveProperty('activity_name');
    expect(parsed).not.toHaveProperty('activity');
    expect(parsed['api.operation']).toBe('access');

    const detailKeys = eventDetailEntries(cfAuditRow, true).map(([k]) => k);
    expect(detailKeys).not.toContain('status');
    expect(detailKeys).not.toContain('activity_name');
    expect(detailKeys).not.toContain('activity');

    const inspectorKeys = flattenEventFields(cfAuditRow, true).map(([k]) => k);
    expect(inspectorKeys).not.toContain('status');
    expect(inspectorKeys).not.toContain('activity_name');
    expect(inspectorKeys).not.toContain('activity');

    // Key chips hide "Unknown" placeholders too (Raw/JSON tabs stay verbatim).
    expect(readKeyChip({ label: 'status', candidates: ['status'] }, cfAuditRow).value).toBeUndefined();
    expect(
      readKeyChip({ label: 'activity', candidates: ['activity', 'activity_name'] }, cfAuditRow).value,
    ).toBeUndefined();
  });

  it('preserves status/activity_name on projected rows without class_uid and when *_id is non-zero', () => {
    const projected = { status: 'Unknown', activity_name: 'Unknown' };
    expect(isOcsfInapplicableDefault('status', 'Unknown', projected)).toBe(false);
    expect(isOcsfInapplicableDefault('activity_name', 'Unknown', projected)).toBe(false);
    const projectedParsed = JSON.parse(buildEventRowLine(projected, false, true)!);
    expect(projectedParsed.status).toBe('Unknown');
    expect(projectedParsed.activity_name).toBe('Unknown');
    expect(readKeyChip({ label: 'status', candidates: ['status'] }, projected).value).toBe('Unknown');

    const realRow = {
      class_uid: 6003,
      status_id: 1,
      status: 'Success',
      activity_id: 2,
      activity_name: 'Read',
    };
    expect(isOcsfInapplicableDefault('status', 'Success', realRow)).toBe(false);
    expect(isOcsfInapplicableDefault('activity_name', 'Read', realRow)).toBe(false);
    expect(readKeyChip({ label: 'status', candidates: ['status'] }, realRow).value).toBe('Success');
    expect(
      readKeyChip({ label: 'activity', candidates: ['activity', 'activity_name'] }, realRow).value,
    ).toBe('Read');

    // Non-zero enum id keeps even literal "Unknown" if explicitly mapped to another code.
    const nonZeroId = { class_uid: 6003, status_id: 99, status: 'Unknown', activity_id: 99, activity_name: 'Unknown' };
    expect(isOcsfInapplicableDefault('status', 'Unknown', nonZeroId)).toBe(false);
    expect(isOcsfInapplicableDefault('activity_name', 'Unknown', nonZeroId)).toBe(false);
  });
});

describe('flattenUnmapped (empty value suppression)', () => {
  it('skips empty strings, nulls, empty arrays/objects while keeping explicit false and 0', () => {
    const entries = flattenUnmapped({
      oldValue: '',
      newValue: '',
      oldValueJson: {},
      emptyList: [],
      absent: null,
      owner: { id: 'abc', empty: '' },
      enabled: false,
      retryCount: 0,
    });
    expect(Object.fromEntries(entries)).toEqual({
      'unmapped.owner.id': 'abc',
      'unmapped.enabled': false,
      'unmapped.retryCount': 0,
    });
  });
});

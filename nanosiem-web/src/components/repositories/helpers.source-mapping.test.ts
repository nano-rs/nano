// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest';
import { applyMergedSourceType, applySourceTypeMappings } from './helpers';

describe('rule repository OCSF metadata.log_source and legacy source_type helpers', () => {
  it('rewrites OCSF metadata.log_source equality and IN clauses in applySourceTypeMappings', () => {
    expect(
      applySourceTypeMappings('metadata.log_source="windows_sysmon" AND class_uid=1007', {
        windows_sysmon: 'corp_sysmon',
      }),
    ).toBe('metadata.log_source="corp_sysmon" AND class_uid=1007');

    expect(
      applySourceTypeMappings(
        'metadata.log_source IN ("windows_sysmon", "windows_security") AND class_uid=1007',
        { windows_sysmon: 'corp_sysmon' },
      ),
    ).toBe('metadata.log_source IN ("corp_sysmon", "windows_security") AND class_uid=1007');
  });

  it('merges OCSF metadata.log_source OR-chains and IN lists in applyMergedSourceType', () => {
    expect(
      applyMergedSourceType(
        '(metadata.log_source="windows_sysmon" OR metadata.log_source="windows_security") AND class_uid=1007',
        'corp_windows',
      ),
    ).toBe('metadata.log_source=corp_windows AND class_uid=1007');

    expect(
      applyMergedSourceType(
        'metadata.log_source IN ("windows_sysmon", "windows_security") AND class_uid=1007',
        'corp_windows',
      ),
    ).toBe('metadata.log_source=corp_windows AND class_uid=1007');
  });

  it('preserves backwards compatibility with legacy source_type queries', () => {
    expect(
      applySourceTypeMappings('source_type=windows_sysmon AND event_id=1', {
        windows_sysmon: 'corp_sysmon',
      }),
    ).toBe('source_type=corp_sysmon AND event_id=1');

    expect(
      applyMergedSourceType(
        '(source_type=windows_sysmon OR source_type=windows_security) AND event_id=1',
        'corp_windows',
      ),
    ).toBe('source_type=corp_windows AND event_id=1');
  });
});

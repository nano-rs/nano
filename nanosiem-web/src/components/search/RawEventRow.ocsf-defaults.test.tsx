// SPDX-License-Identifier: AGPL-3.0-or-later

// @vitest-environment jsdom
// NAN-6279 (Fable P1 #4): inline RawEventRow summary strip must suppress OCSF's
// unmapped `status = "Unknown"` sentinel when `status_id` is 0/absent on rows with
// `class_uid`, while keeping real statuses and projected rows without `class_uid`.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import { schemaFieldMap } from '@/lib/schema-fields';
import { RawEventRow, type RawEvent } from './RawEventRow';
import { keyChipSpecs } from './key-chips';

afterEach(cleanup);

function renderInlineRow(fields: Record<string, unknown>, isOcsf = true) {
  const result: RawEvent = {
    id: 'evt-cf-1',
    timestamp: new Date('2026-12-28T13:02:00Z'),
    hasEventTimestamp: true,
    source: 'cf_audit',
    fields,
  };
  return render(
    <RawEventRow
      result={result}
      isLoadingFullData={false}
      isInlineMode
      isExpanded={false}
      isSelected={false}
      isMessageExpanded={false}
      showRaw={false}
      fieldFilterText=""
      expandedDetailValues={new Set()}
      isOcsf={isOcsf}
      knownSchemaFields={new Set(['class_uid', 'status', 'status_id', 'metadata.log_source', 'api.operation'])}
      chipSpecs={keyChipSpecs(schemaFieldMap(isOcsf ? 'ocsf' : 'udm'))}
      highlightTerms={{ free: [], scoped: [] }}
      getQuery={() => undefined}
      onAddToQuery={vi.fn()}
      onActivate={vi.fn()}
      onHoverStart={vi.fn()}
      onHoverEnd={vi.fn()}
      onToggleMessage={vi.fn()}
      onToggleRaw={vi.fn()}
      onFieldFilterChange={vi.fn()}
      onExpandValue={vi.fn()}
    />,
  );
}

describe('RawEventRow inline OCSF inapplicable status default suppression (NAN-6279)', () => {
  it('hides status = Unknown when class_uid is present and status_id is 0', () => {
    renderInlineRow({
      class_uid: 6003,
      'metadata.log_source': 'cf_audit',
      'api.operation': 'access',
      status_id: 0,
      status: 'Unknown',
    });

    const row = screen.getByTestId('event-row');
    expect(row.textContent).toContain('cf_audit');
    expect(row.textContent).not.toContain('status =');
    expect(row.textContent).not.toContain('Unknown');
  });

  it('keeps real OCSF status when status_id is non-zero (e.g. Success)', () => {
    renderInlineRow({
      class_uid: 6003,
      'metadata.log_source': 'cf_audit',
      status_id: 1,
      status: 'Success',
    });

    const row = screen.getByTestId('event-row');
    expect(row.textContent).toContain('status =');
    expect(row.textContent).toContain('Success');
  });

  it('keeps status = Unknown on projected rows without class_uid', () => {
    renderInlineRow({
      'metadata.log_source': 'cf_audit',
      status: 'Unknown',
    });

    const row = screen.getByTestId('event-row');
    expect(row.textContent).toContain('status =');
    expect(row.textContent).toContain('Unknown');
  });
});

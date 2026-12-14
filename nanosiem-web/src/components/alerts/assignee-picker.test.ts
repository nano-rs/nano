// SPDX-License-Identifier: AGPL-3.0-or-later

// The assign picker never hangs on "Loading users…": a failed or empty load
// says so.

import { describe, expect, it } from 'vitest';
import { assigneePickerPlaceholder } from '@/lib/alert-assignee';
import { shortAlertId } from '@/lib/alert-id';

describe('assigneePickerPlaceholder', () => {
  it('reports each load state', () => {
    expect(assigneePickerPlaceholder({ loading: true, error: false, count: 0 })).toBe('Loading users…');
    expect(assigneePickerPlaceholder({ loading: false, error: true, count: 0 })).toBe('Could not load users');
    expect(assigneePickerPlaceholder({ loading: false, error: false, count: 0 })).toBe('No active users');
    expect(assigneePickerPlaceholder({ loading: false, error: false, count: 3 })).toBe('Select an analyst');
  });
});

describe('shortAlertId', () => {
  it('keeps the random tail, not the shared timestamp prefix', () => {
    expect(shortAlertId('alert_01jf8z3k4m5n6p7q8r9s0tabcd')).toBe('alert_0tabcd');
    expect(shortAlertId('alert_01jf8z3k4m5n6p7q8r9s0tabcd')).not.toBe(shortAlertId('alert_01jf8z3k4m5n6p7q8r9s0tzzzz'));
  });
});

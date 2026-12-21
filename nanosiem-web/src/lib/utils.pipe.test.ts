// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest';
import { findFirstUnquotedPipe, injectBeforeFirstPipe } from './utils';
import { findFirstPipePosition } from './npl-pipeline';

describe('findFirstUnquotedPipe / injectBeforeFirstPipe parity with findFirstPipePosition (RC3 P1-3)', () => {
  const cases: Array<[string, string]> = [
    ['Windows trailing backslash before pipe', 'file.path="C:\\Windows\\System32\\" | stats count'],
    ['single-quoted string with embedded pipe', `process.cmd_line='cmd /c "a | b"' | stats count`],
    ['regex literal with alternation', 'actor.user.name=/admin|root/ | table actor.user.name'],
    ['unquoted Unix path before pipe', 'http_request.url.path=/admin | stats count'],
    ['logical OR || before pipe', 'class_uid=3002 || class_uid=3003 | head 10'],
    ['comment containing pipe', 'class_uid=1007 // foo | bar\n| stats count'],
  ];

  it.each(cases)('%s', (_label, query) => {
    const pos = findFirstUnquotedPipe(query);
    expect(pos).toBe(findFirstPipePosition(query));
    expect(pos).toBeGreaterThan(0);
    expect(query[pos]).toBe('|');
    const injected = injectBeforeFirstPipe(query, ' | where prevalence_min <= 5');
    expect(injected).toBe(
      `${query.slice(0, pos)} | where prevalence_min <= 5 ${query.slice(pos)}`,
    );
  });
});

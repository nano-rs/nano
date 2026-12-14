// SPDX-License-Identifier: AGPL-3.0-or-later

import { afterEach, describe, expect, it } from 'vitest';
import {
  clearRecentIssuedTokens,
  forgetRecentToken,
  getRecentIssuedTokens,
  markRecentTokenCopied,
  rememberIssuedToken,
  setRecentTokenHidden,
} from './recent-issued-tokens';

const sampleCred = {
  requestId: 'req-1',
  credentialId: 'cred-1',
  label: 'fooz3-http',
  protocol: 'nano_https',
  sourceSlugs: ['fooz3'],
  token: 'nit_TAB_MEMORY_TEST_TOKEN',
  tokenPrefix: 'nit_TAB_',
};

describe('recent-issued-tokens', () => {
  afterEach(() => clearRecentIssuedTokens());

  it('retains a newly issued token across unmount/remount and supports hide/re-show/forget', () => {
    rememberIssuedToken('lsrc_foo', sampleCred);
    expect(getRecentIssuedTokens('lsrc_foo')).toHaveLength(1);
    expect(getRecentIssuedTokens('lsrc_foo')[0].token).toBe('nit_TAB_MEMORY_TEST_TOKEN');
    expect(getRecentIssuedTokens('lsrc_foo')[0].hidden).toBe(false);

    markRecentTokenCopied('lsrc_foo', 'req-1');
    setRecentTokenHidden('lsrc_foo', 'req-1', true);
    expect(getRecentIssuedTokens('lsrc_foo')[0]).toMatchObject({ copied: true, hidden: true });

    // Re-show restores visibility in the same tab
    setRecentTokenHidden('lsrc_foo', 'req-1', false);
    expect(getRecentIssuedTokens('lsrc_foo')[0].hidden).toBe(false);

    // Explicit forget wipes it immediately
    forgetRecentToken('lsrc_foo', 'req-1');
    expect(getRecentIssuedTokens('lsrc_foo')).toHaveLength(0);
  });

  it('prunes expired tokens automatically', () => {
    rememberIssuedToken('lsrc_exp', sampleCred, { ttlMs: -1 });
    expect(getRecentIssuedTokens('lsrc_exp')).toHaveLength(0);
  });
});

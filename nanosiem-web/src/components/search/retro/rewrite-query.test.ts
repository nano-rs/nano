// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest';
import { rewriteRetroQuery } from './rewrite-query';

describe('rewriteRetroQuery (NAN-6140)', () => {
  it('quotes the indicator so emails and URLs stay valid nPL', () => {
    expect(rewriteRetroQuery('ioc="a@corp.test" | retro by user', 'summary', 'a@corp.test')).toBe('ioc="a@corp.test" | retro');
    expect(rewriteRetroQuery('ioc=1.2.3.4 | retro by asset', 'summary', null)).toBe('ioc="1.2.3.4" | retro');
    expect(rewriteRetroQuery("ioc='http://x.test/a b' | retro", 'summary', null)).toBe('ioc="http://x.test/a b" | retro');
  });

  it('keeps the source clause for list / pivot picks', () => {
    expect(rewriteRetroQuery('ioc in [1.2.3.4, 5.6.7.8] | retro', 'asset', null)).toBe('ioc in [1.2.3.4, 5.6.7.8] | retro by asset');
    expect(rewriteRetroQuery('ioc in [1.2.3.4] | retro by user', 'list', null)).toBe('ioc in [1.2.3.4] | retro');
    expect(rewriteRetroQuery('| retro', 'user', 'a@b.test')).toBe('ioc="a@b.test" | retro by user');
  });

  it('returns null without a retro command', () => {
    expect(rewriteRetroQuery('ioc=1.2.3.4', 'summary', null)).toBeNull();
    expect(rewriteRetroQuery(undefined, 'summary', null)).toBeNull();
  });

  it('ignores a retro stage name inside a quoted indicator (NAN-6321)', () => {
    expect(rewriteRetroQuery('ioc="a | retro by b" | retro by user', 'list', null)).toBe('ioc="a | retro by b" | retro');
  });
});

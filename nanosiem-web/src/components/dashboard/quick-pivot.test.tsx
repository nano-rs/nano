// SPDX-License-Identifier: AGPL-3.0-or-later
/** NAN-4903: dashboard pivots build profile-correct nPL. */
import { describe, expect, it } from 'vitest';
import { buildQuery } from './QuickPivotIntake';

describe('QuickPivotIntake buildQuery', () => {
  it('IP pivot per profile', () => {
    expect(buildQuery('ipv4', '1.2.3.4', 'ocsf')).toBe('src_endpoint.ip="1.2.3.4" OR dst_endpoint.ip="1.2.3.4"');
    expect(buildQuery('ipv4', '1.2.3.4', 'udm')).toBe('src_ip="1.2.3.4" OR dest_ip="1.2.3.4"');
  });

  it('hash and user pivots per profile', () => {
    const h = 'a'.repeat(64);
    expect(buildQuery('sha256', h, 'ocsf')).toBe(
      `(process.file.hashes.value="${h}" OR file.hashes.value="${h}" OR actor.process.file.hashes.value="${h}")`,
    );
    expect(buildQuery('email', 'bob@x.io', 'udm')).toBe('user="bob@x.io"');
    expect(buildQuery('email', 'bob@x.io', 'ocsf')).toBe(
      '(actor.user.name="bob@x.io" OR user.name="bob@x.io" OR actor.user.email_addr="bob@x.io" OR user.email_addr="bob@x.io" OR actor.user.uid="bob@x.io" OR user.uid="bob@x.io")',
    );
  });
});

// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest';
import { logSourceEtchSlugs, matchesEtchSource } from './etch-matching';

describe('etch-matching (NAN-6185, NAN-6240)', () => {
  it('resolves safe_name(name) for routed sources without match_values and excludes generic transport sentinel', () => {
    const slugs = logSourceEtchSlugs({
      name: 'ops_nano_mssp_cp',
      source_type: 'routed',
      match_values: null,
    });
    expect(slugs.has('ops_nano_mssp_cp')).toBe(true);
    expect(slugs.has('ops_nano_mssp_cp_ocsf')).toBe(true);
    expect(slugs.has('routed')).toBe(false);
    expect(matchesEtchSource(['ops_nano_mssp_cp_ocsf'], slugs)).toBe(true);
    expect(matchesEtchSource(['routed_ocsf'], slugs)).toBe(false);
  });

  it('prefers explicit match_values and excludes generic transport sentinels from cross-matching', () => {
    const slugs = logSourceEtchSlugs({
      name: 'Cloudflare MSSP Edge',
      source_type: 'routed',
      match_values: ['ops_cf_mssp_edge'],
    });
    expect(matchesEtchSource(['ops_cf_mssp_edge_ocsf'], slugs)).toBe(true);
    expect(slugs.has('routed')).toBe(false);
  });

  it('keeps non-generic vendor source_type when match_values is empty', () => {
    const slugs = logSourceEtchSlugs({
      name: 'Okta Prod',
      source_type: 'okta_system',
      match_values: [],
    });
    expect(matchesEtchSource(['okta_system_ocsf'], slugs)).toBe(true);
  });

  it('strips _ocsf / _ocsfauto before checking generic transport sentinels and guards punctuation-only names', () => {
    const routedOcsf = logSourceEtchSlugs({
      name: 'ops_nano_mssp_cp',
      source_type: 'routed_ocsf',
      match_values: null,
    });
    expect(matchesEtchSource(['ops_nano_mssp_cp_ocsf'], routedOcsf)).toBe(true);
    expect(routedOcsf.has('routed')).toBe(false);

    const routedAuto = logSourceEtchSlugs({
      name: 'ops_cf_mssp_edge',
      source_type: 'routed_ocsfauto',
      match_values: [],
    });
    expect(matchesEtchSource(['ops_cf_mssp_edge_ocsf'], routedAuto)).toBe(true);
    expect(routedAuto.has('routed')).toBe(false);

    const punctOnly = logSourceEtchSlugs({
      name: '---',
      source_type: 'routed',
      match_values: null,
    });
    expect(punctOnly.has('___')).toBe(false);
    expect(punctOnly.has('routed')).toBe(true);
  });
});

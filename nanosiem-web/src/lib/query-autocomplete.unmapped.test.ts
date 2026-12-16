// SPDX-License-Identifier: AGPL-3.0-or-later
import { beforeEach, describe, expect, it } from 'vitest';
import {
  getQueryAutocompleteSuggestions,
  setAutocompleteDataSource,
  type AutocompleteDataSource,
} from './query-autocomplete';

// NAN-5326: `unmapped.` completes the OCSF spill keys; categories use one case.
beforeEach(() => {
  const source: AutocompleteDataSource = {
    getSourceTypes: async () => [],
    getSchemaFields: async () => ({
      schema: 'ocsf',
      fields: [
        { name: 'src_endpoint.ip', type: 'String', category: 'network' },
        { name: 'src_endpoint.port', type: 'UInt16', category: 'network' },
      ],
    }),
    getLegacyUdmFields: async () => [],
    getFieldUsage: async () => null,
    getSpillFieldNames: async () => [
      'vendor_sev',
      'unmapped.raw_tag',
      'user',
      'origin_source_types',
      '_nano_replay',
      '_match_c2',
    ],
  };
  setAutocompleteDataSource(source);
});

describe('OCSF autocomplete', () => {
  it('"unmapped." lists the spill keys (merged without blocking suggestions)', async () => {
    const q = 'unmapped.';
    await getQueryAutocompleteSuggestions(q, q.length, []);
    await new Promise((r) => setTimeout(r, 0));
    const names = (await getQueryAutocompleteSuggestions(q, q.length, [])).options.map((o) => o.value);
    expect(names).toEqual(
      expect.arrayContaining(['unmapped.vendor_sev', 'unmapped.raw_tag', 'unmapped.user', 'unmapped._match_c2']),
    );
    expect(names).not.toContain('unmapped.origin_source_types');
    expect(names).not.toContain('unmapped._nano_replay');
    expect(names).not.toContain('_nano_replay');
  });

  it('suggests bare non-colliding vendor fields with raw detail while preserving unmapped.* on collision', async () => {
    await getQueryAutocompleteSuggestions('v', 1, []);
    await new Promise((r) => setTimeout(r, 0));
    const vendorOpts = (await getQueryAutocompleteSuggestions('vendor_', 7, [])).options;
    const sev = vendorOpts.find((o) => o.value === 'vendor_sev');
    expect(sev).toBeTruthy();
    expect(sev?.category).toBe('raw');
    expect(sev?.description).toContain('unmapped.vendor_sev');
    // No duplicate `unmapped.vendor_sev` when typing bare prefix
    expect(vendorOpts.some((o) => o.value === 'unmapped.vendor_sev')).toBe(false);

    // Colliding spill field `user` is never emitted bare as a `raw` field; it requires `unmapped.user`.
    const userOpts = (await getQueryAutocompleteSuggestions('user', 4, [])).options;
    expect(userOpts.some((o) => o.value === 'user' && o.category === 'raw')).toBe(false);

    const unmappedUserOpts = (await getQueryAutocompleteSuggestions('unmapped.u', 10, [])).options;
    const unmappedUser = unmappedUserOpts.find((o) => o.value === 'unmapped.user');
    expect(unmappedUser).toBeTruthy();
    expect(unmappedUser?.category).toBe('raw');
    expect(unmappedUser?.description).toContain('collides with a standard OCSF field');
  });

  it('category labels are capitalised consistently', async () => {
    const q = 'src_endpoint.';
    const opts = (await getQueryAutocompleteSuggestions(q, q.length, [])).options;
    const cats = opts.map((o) => o.category).filter(Boolean);
    expect(cats.length).toBeGreaterThan(0);
    expect(cats.every((c) => c === 'Network')).toBe(true);
  });

  it('preserves ext.* under UDM schema profile without stripping prefix', async () => {
    setAutocompleteDataSource({
      getSourceTypes: async () => [],
      getSchemaFields: async () => ({
        schema: 'udm',
        fields: [{ name: 'ext.custom_tag', type: 'String', category: 'extensions' }],
      }),
      getLegacyUdmFields: async () => [],
      getFieldUsage: async () => null,
      getSpillFieldNames: async () => [],
    });
    const opts = (await getQueryAutocompleteSuggestions('ext.c', 5, ['ext.custom_tag'])).options;
    expect(opts.some((o) => o.value === 'ext.custom_tag')).toBe(true);
    expect(opts.some((o) => o.value === 'custom_tag')).toBe(false);
  });
});

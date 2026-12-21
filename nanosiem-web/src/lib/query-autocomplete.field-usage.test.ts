// SPDX-License-Identifier: AGPL-3.0-or-later
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  getQueryAutocompleteSuggestions,
  invalidateFieldUsageCache,
  setAutocompleteDataSource,
  type AutocompleteDataSource,
  type FieldUsage,
  type UdmFieldInfo,
} from './query-autocomplete';

const OCSF_SCHEMA_FIELDS = [
  'metadata.log_source',
  'src_endpoint.ip',
  'dst_endpoint.ip',
  'actor.user.name',
  'device.hostname',
  'process.name',
  'status',
  'src_endpoint.mac',
].map((name) => ({ name, type: 'String', category: 'System' }));

let usage: FieldUsage | null = null;
const getFieldUsage = vi.fn(async () => usage);

function install() {
  const source: AutocompleteDataSource = {
    getSourceTypes: async () => [],
    getSchemaFields: async () => ({ schema: 'ocsf', fields: OCSF_SCHEMA_FIELDS }),
    getLegacyUdmFields: async () => [] as UdmFieldInfo[],
    getFieldUsage,
  };
  setAutocompleteDataSource(source);
}

const suggest = (q: string, explicit = false) => getQueryAutocompleteSuggestions(q, q.length, [], { explicit });

describe('field suggestions use recent + popular + common order (NAN-3812)', () => {
  beforeEach(() => {
    usage = null;
    getFieldUsage.mockClear();
    install();
  });

  it('empty explicit prompt with no history offers the OCSF common list first', async () => {
    const r = await suggest('', true);
    expect(r.context).toBe('field');
    expect(r.options[0]).toMatchObject({ value: 'metadata.log_source', section: 'common' });
  });

  it('empty prompt does not pop without an explicit request, nor inside a pipe', async () => {
    expect((await suggest('')).options).toHaveLength(0);
    expect((await suggest('metadata.log_source="aws" | stats count ', true)).context).not.toBe('field');
  });

  it('after a prior term, explicit prompt offers fields again', async () => {
    const r = await suggest('metadata.log_source="aws" ', true);
    expect(r.context).toBe('field');
    expect(r.options.length).toBeGreaterThan(0);
  });

  it('a field searched recently appears under Recent, then Popular, then Common', async () => {
    usage = { recent: ['status'], popular: ['src_endpoint.mac'] };
    const r = await suggest('', true);
    expect(r.options.slice(0, 3).map((o) => [o.value, o.section])).toEqual([
      ['status', 'recent'],
      ['src_endpoint.mac', 'popular'],
      ['metadata.log_source', 'common'],
    ]);
    const names = r.options.map((o) => o.value);
    expect(new Set(names).size).toBe(names.length);
  });

  it('prefix filters inside groups while typing', async () => {
    usage = { recent: ['status'], popular: ['src_endpoint.ip'] };
    const r = await suggest('s');
    expect(r.options.map((o) => [o.value, o.section])).toEqual([
      ['status', 'recent'],
      ['src_endpoint.ip', 'popular'],
      ['src_endpoint.mac', 'other'],
      ['src_ip_first_seen', 'other'],
      ['src_ip_prevalence', 'other'],
    ]);
  });

  it('caches usage for a short time and refetches after invalidation', async () => {
    usage = { recent: [], popular: [] };
    await suggest('s');
    await suggest('sr');
    expect(getFieldUsage).toHaveBeenCalledTimes(1);
    invalidateFieldUsageCache();
    await suggest('src');
    expect(getFieldUsage).toHaveBeenCalledTimes(2);
  });

  it('a failing usage endpoint falls back to the OCSF common order', async () => {
    getFieldUsage.mockRejectedValueOnce(new Error('503'));
    const r = await suggest('', true);
    expect(r.options[0].value).toBe('metadata.log_source');
  });
});

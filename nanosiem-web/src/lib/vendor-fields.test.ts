// SPDX-License-Identifier: AGPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import {
  bareVendorFieldCollides,
  flattenVendorValue,
  formatVendorField,
  isEmptyJsonContainerString,
  isInternalBookkeepingField,
  isPlainObject,
  MAX_FLATTENED_LEAVES,
  MAX_JSON_PARSE_CHARS,
  tryParseJsonStructured,
  vendorFieldQueryName,
} from './vendor-fields';
import { nplFieldRef, nplFilterFieldRef } from './npl-pipeline';

describe('bareVendorFieldCollides', () => {
  it('allows non-colliding flat and nested vendor keys bare', () => {
    for (const bare of [
      'gcp_resource_type',
      'jsonPayload.backendTargetProjectNumber',
      'event_data.TargetUserName',
      'protoPayload.methodName',
      'client_ip',
      'task',
      'TicketEncryptionType',
      'vendor_sev',
      'raw_tag',
      'custom_field_1',
      // Fable R2 P2-1: camelCase & exempt single-segment vendor fields accepted bare
      'rawData',
      'rawdata',
      'isMfa',
      'ismfa',
      'classUid',
      'class_id',
      'category_id',
      'typeUid',
      'activityId',
      'activityName',
      'className',
      'dispositionId',
      'userId',
      'srcIp',
      'traceid',
      'spanid',
    ]) {
      expect(bareVendorFieldCollides(bare), `${bare} should not collide`).toBe(false);
    }
  });

  it('guards OCSF columns, object roots, UDM aliases, RBA, retired names, and reserved prefixes', () => {
    for (const bare of [
      // OCSF top-level attributes & object roots
      'user',
      'user.custom_tag',
      'status',
      'action',
      'severity',
      'device',
      'device.custom',
      'process',
      'process.custom',
      'file',
      'actor',
      'src_endpoint',
      'dst_endpoint',
      'metadata',
      'metadata.custom',
      'metadata_foo',
      'deviation',
      'deviation.relation',
      'deviation.origin_source_type',
      'cloud',
      'http_request',
      'http_response',
      'query',
      'api',
      'connection_info',
      'traffic',
      'enrichments',
      'observables',
      'evidences',
      'message',
      'raw_data',
      'class_uid',
      'category_uid',
      'activity_id',
      'type_uid',
      'status_id',
      'disposition_id',
      'action_id',
      // Operational / time
      'timestamp',
      'time',
      'time_dt',
      'id',
      'source_type',
      // UDM legacy aliases & columns
      'src_ip',
      'dest_ip',
      'src_host',
      'dest_host',
      'process_name',
      'command_line',
      'auth_result',
      'event_type',
      'rule_name',
      'source_ip',
      // P1 #4: cross-layer normalize_field_name / nano-ocsf aliases
      'domain',
      'method',
      'request_method',
      'http_response_code',
      'resp_code',
      'dns_response',
      'dns_answer',
      'enriched_src_country_name',
      'enriched_dest_country_name',
      // P0 #2: 1-edit Damerau-Levenshtein OCSF typo-gate near-misses (would 400 if bare!)
      'srcip',
      'destip',
      'userid',
      'user_uid',
      'session_uid',
      'process_uid',
      'resource_uid',
      'messages',
      'stats',
      'states',
      'src_id',
      'usre',
      'src_ipp',
      'user.nmae',
      'class_udi',
      'raw_dat',
      // Fable R2 P2-10: dotted keys whose root collides with operational / UDM / RBA / OCSF roots
      'id.orig_h',
      'timestamp.seconds',
      'source_type.foo',
      'src_ip.v4',
      'user_id.foo',
      'protocol.foo',
      'cve.id',
      'risk_score.raw',
      // RBA spill
      'risk_score',
      'risk_level',
      'raw_risk_score',
      'risk_entity',
      'risk_factors',
      // Retired legacy bare names
      'host',
      'hostname',
      'src',
      'dest',
      'app',
      'signature',
      // Reserved namespaces & invalid syntax
      'event.foo',
      'unmapped.foo',
      'ext.foo',
      '_internal',
      'bad field',
    ]) {
      expect(bareVendorFieldCollides(bare), `${bare} must collide`).toBe(true);
    }
  });

  it('respects dynamic knownSchemaFields from /api/schema/fields', () => {
    const known = new Set(['custom_promoted_col', 'custom_root.leaf']);
    expect(bareVendorFieldCollides('custom_promoted_col', known)).toBe(true);
    expect(bareVendorFieldCollides('custom_root.other', known)).toBe(false);
    expect(bareVendorFieldCollides('custom_root.leaf', known)).toBe(true);
  });
});

describe('formatVendorField', () => {
  it('strips unmapped. for non-colliding vendor fields and emits bare queryName + helpful tooltip', () => {
    const flat = formatVendorField('unmapped.gcp_resource_type');
    expect(flat.isVendorField).toBe(true);
    expect(flat.displayName).toBe('gcp_resource_type');
    expect(flat.queryName).toBe('gcp_resource_type');
    expect(flat.canonicalPath).toBe('unmapped.gcp_resource_type');
    expect(flat.collides).toBe(false);
    expect(flat.tooltip).toBe(
      'Vendor field (unmapped.gcp_resource_type): searchable directly as gcp_resource_type or unmapped.gcp_resource_type.',
    );
    expect(flat.tooltip).not.toContain('—');

    const nested = formatVendorField('unmapped.jsonPayload.backendTargetProjectNumber');
    expect(nested.displayName).toBe('jsonPayload.backendTargetProjectNumber');
    expect(nested.queryName).toBe('jsonPayload.backendTargetProjectNumber');
    expect(nested.canonicalPath).toBe('unmapped.jsonPayload.backendTargetProjectNumber');
    expect(nested.collides).toBe(false);
  });

  it('preserves unmapped.<name> on collision with clear collision tooltip', () => {
    for (const colliding of [
      'unmapped.user',
      'unmapped.status',
      'unmapped.action',
      'unmapped.risk_score',
      'unmapped.src_ip',
      'unmapped.user.custom',
      'unmapped.id.orig_h',
      'unmapped.timestamp.seconds',
      'unmapped.source_type.foo',
      'unmapped.src_ip.v4',
    ]) {
      const info = formatVendorField(colliding);
      expect(info.isVendorField).toBe(true);
      expect(info.collides).toBe(true);
      expect(info.displayName).toBe(colliding);
      expect(info.queryName).toBe(colliding);
      expect(info.canonicalPath).toBe(colliding);
      expect(info.tooltip).toContain('collides with a standard OCSF field');
      expect(info.tooltip).toContain(colliding);
    }
  });

  it('strips unmapped. for saved camelCase and exempt vendor keys in parity with Rust validator (P2-1)', () => {
    for (const bare of ['rawData', 'rawdata', 'isMfa', 'classUid', 'class_id', 'activityId']) {
      const info = formatVendorField(`unmapped.${bare}`);
      expect(info.collides, `unmapped.${bare} should not collide`).toBe(false);
      expect(info.displayName).toBe(bare);
      expect(info.queryName).toBe(bare);
    }
  });

  it('never produces doubled unmapped.unmapped.* prefixes', () => {
    const info = formatVendorField('unmapped.unmapped.task');
    expect(info.displayName).toBe('ext.unmapped.task');
    expect(info.queryName).toBe('ext.unmapped.task');
    expect(info.displayName).not.toMatch(/^unmapped\.unmapped\./);
    expect(info.collides).toBe(true);

    const extUnmapped = formatVendorField('ext.unmapped.task');
    expect(extUnmapped.displayName).toBe('ext.unmapped.task');
    expect(extUnmapped.queryName).toBe('ext.unmapped.task');
    expect(extUnmapped.isVendorField).toBe(true);
  });

  it('keeps UDM ext.* intact when isOcsf is false', () => {
    const udm = formatVendorField('ext.custom_key', { isOcsf: false });
    expect(udm.isVendorField).toBe(true);
    expect(udm.displayName).toBe('ext.custom_key');
    expect(udm.queryName).toBe('ext.custom_key');
    expect(udm.collides).toBe(false);
  });

  it('leaves standard OCSF columns unbadged and untouched', () => {
    const info = formatVendorField('src_endpoint.ip');
    expect(info.isVendorField).toBe(false);
    expect(info.displayName).toBe('src_endpoint.ip');
    expect(info.queryName).toBe('src_endpoint.ip');
    expect(info.tooltip).toBeNull();
    expect(vendorFieldQueryName('src_endpoint.ip')).toBe('src_endpoint.ip');
  });

  it('identifies internal bookkeeping spill keys without hiding vendor _match_* keys (P2-12 + P3 #21)', () => {
    expect(isInternalBookkeepingField('unmapped.origin_source_types')).toBe(true);
    expect(isInternalBookkeepingField('unmapped.origin_source_types_csv')).toBe(true);
    expect(isInternalBookkeepingField('origin_source_types')).toBe(true);
    expect(isInternalBookkeepingField('origin_source_types_csv')).toBe(true);
    expect(isInternalBookkeepingField('_nano_replay')).toBe(true);
    expect(isInternalBookkeepingField('unmapped._nano_backcheck')).toBe(true);
    expect(isInternalBookkeepingField('unmapped._match_c2')).toBe(false);
    expect(isInternalBookkeepingField('_match_c2')).toBe(false);
    expect(isInternalBookkeepingField('unmapped.gcp_resource_type')).toBe(false);
  });

  it('keeps typo-near vendor keys prefixed and safely quotes crafted keys via nplFilterFieldRef (P0 #2 + P2 #10)', () => {
    for (const key of ['srcip', 'destip', 'userid', 'user_uid', 'messages', 'stats']) {
      const info = formatVendorField(`unmapped.${key}`);
      expect(info.collides).toBe(true);
      expect(info.displayName).toBe(`unmapped.${key}`);
      expect(info.queryName).toBe(`unmapped.${key}`);
    }
    // RFC 6901 ~0/~1 escaped spill keys stay bare & unquoted
    expect(vendorFieldQueryName('unmapped.labels.app~1kubernetes~1io')).toBe(
      'labels.app~1kubernetes~1io',
    );
    expect(nplFieldRef('labels.app~1kubernetes~1io')).toBe('labels.app~1kubernetes~1io');
    expect(nplFilterFieldRef('labels.app~1kubernetes~1io')).toBe('labels.app~1kubernetes~1io');

    // Crafted non-identifier unmapped key emits a single glued `unmapped."..."` LHS token
    const crafted = vendorFieldQueryName('unmapped.foo="x" OR class_uid');
    expect(crafted).toBe('unmapped.foo="x" OR class_uid');
    expect(nplFilterFieldRef(crafted)).toBe('unmapped."foo=\\"x\\" OR class_uid"');
  });

  it('gives accurate special-character tooltip guidance for @type and hyphenated vendor keys', () => {
    for (const key of [
      'unmapped.request_details.@type',
      'unmapped.jsonPayload.@type',
      'unmapped.x-forwarded-for',
    ]) {
      const info = formatVendorField(key);
      const bare = key.slice('unmapped.'.length);
      expect(info.isVendorField).toBe(true);
      expect(info.collides).toBe(true);
      expect(info.displayName).toBe(key);
      expect(info.queryName).toBe(key);
      expect(info.canonicalPath).toBe(key);
      expect(info.tooltip).toBe(
        `Vendor field (${key}): contains special characters; query using unmapped."${bare}" (or full-text search).`,
      );
      expect(info.tooltip).not.toContain('collides with a standard OCSF field');
      expect(info.tooltip).not.toContain('—');
      expect(nplFilterFieldRef(info.queryName)).toBe(`unmapped."${bare}"`);
    }
  });

  it('guards whitespace-padded, numeric, RFC-6901, empty, leading-underscore, and ext.unmapped special-char keys accurately', () => {
    // Leading/trailing whitespace must collide and emit glued-quoted guidance.
    expect(bareVendorFieldCollides(' gcp_resource_type ')).toBe(true);
    const padded = formatVendorField('unmapped. gcp_resource_type ');
    expect(padded.collides).toBe(true);
    expect(padded.displayName).toBe('unmapped. gcp_resource_type ');
    expect(padded.tooltip).toBe(
      'Vendor field (unmapped. gcp_resource_type ): contains special characters; query using unmapped." gcp_resource_type " (or full-text search).',
    );

    // Numeric and leading RFC-6901 keys require `unmapped.` prefix without false quoting or OCSF collision claim.
    for (const key of ['unmapped.200', 'unmapped.~1hidden']) {
      const info = formatVendorField(key);
      expect(info.collides).toBe(true);
      expect(info.displayName).toBe(key);
      expect(info.tooltip).toBe(
        `Vendor field (${key}): requires the unmapped. prefix; query using ${key}.`,
      );
      expect(nplFilterFieldRef(info.queryName)).toBe(key);
    }

    // Empty / whitespace-only vendor keys explain they are invalid instead of blaming OCSF.
    for (const key of ['unmapped.', 'unmapped.   ']) {
      const info = formatVendorField(key);
      expect(info.collides).toBe(true);
      expect(info.tooltip).toBe(
        `Vendor field (${key}): invalid or empty field name; use full-text search instead.`,
      );
    }

    // Leading underscore vendor keys get reserved-prefix guidance.
    const underscored = formatVendorField('unmapped._custom');
    expect(underscored.collides).toBe(true);
    expect(underscored.tooltip).toBe(
      'Vendor field (unmapped._custom): uses a reserved leading underscore; query using unmapped._custom.',
    );

    // Special-character ext.unmapped.* and unmapped.unmapped.* quote via nplFilterFieldRef.
    const extSpecial = formatVendorField('ext.unmapped.@type');
    expect(extSpecial.tooltip).toBe(
      'Vendor field (ext.unmapped.@type): contains special characters; query using "ext.unmapped.@type" (or full-text search).',
    );
    const nestedSpecial = formatVendorField('unmapped.unmapped.@type');
    expect(nestedSpecial.displayName).toBe('ext.unmapped.@type');
    expect(nestedSpecial.tooltip).toBe(
      'Vendor field (ext.unmapped.@type): contains special characters; query using "ext.unmapped.@type" (or full-text search).',
    );
  });
});

describe('flattenVendorValue', () => {
  it('distinguishes plain objects from Date, RegExp, Map, and Set', () => {
    expect(isPlainObject({})).toBe(true);
    expect(isPlainObject(Object.create(null))).toBe(true);
    expect(isPlainObject(new Date())).toBe(false);
    expect(isPlainObject(/abc/)).toBe(false);
    expect(isPlainObject(new Map())).toBe(false);
    expect(isPlainObject(new Set())).toBe(false);
    expect(isPlainObject([])).toBe(false);
    expect(isPlainObject(null)).toBe(false);
  });

  it('detects empty JSON container strings', () => {
    expect(isEmptyJsonContainerString('{}')).toBe(true);
    expect(isEmptyJsonContainerString(' { } ')).toBe(true);
    expect(isEmptyJsonContainerString('[]')).toBe(true);
    expect(isEmptyJsonContainerString(' [ ] ')).toBe(true);
    expect(isEmptyJsonContainerString('{"a":1}')).toBe(false);
    expect(isEmptyJsonContainerString('plain')).toBe(false);
  });

  it('groups multi-element object arrays without [0]/[1] brackets and drops empty containers, blank strings, and bookkeeping keys', () => {
    const dt = new Date('2026-12-16T00:00:00Z');
    const entries = flattenVendorValue(
      {
        authorization_info: JSON.stringify([
          { granted: true, permission: 'compute.firewalls.delete', roles: ['admin', 'net'] },
          { granted: false, permission: 'compute.networks.updatePolicy', roles: ['sec'] },
        ]),
        empty_obj: {},
        empty_str_obj: '{}',
        empty_arr: [],
        empty_str_arr: '[]',
        blank_str: '   ',
        created_date: dt,
        origin_source_types: ['gcp_audit'],
        _nano_replay: true,
        gcp_resource_type: 'project',
      },
      'unmapped',
    );
    expect(entries).toEqual([
      ['unmapped.authorization_info.granted', [true, false]],
      [
        'unmapped.authorization_info.permission',
        ['compute.firewalls.delete', 'compute.networks.updatePolicy'],
      ],
      ['unmapped.authorization_info.roles', ['admin', 'net', 'sec']],
      ['unmapped.created_date', dt],
      ['unmapped.gcp_resource_type', 'project'],
    ]);
    expect(flattenVendorValue('   ', 'unmapped')).toEqual([]);
  });

  it('drops empty containers at max depth and enforces JSON size and leaf budgets', () => {
    // Empty `{}` / `[]` at depth === 10 must still be dropped, never emitted.
    expect(flattenVendorValue({}, 'unmapped.deep', 10)).toEqual([]);
    expect(flattenVendorValue([], 'unmapped.deep', 10)).toEqual([]);

    // Oversized JSON string (> MAX_JSON_PARSE_CHARS) skips JSON.parse safely.
    const huge = `{"k":"${'x'.repeat(MAX_JSON_PARSE_CHARS + 10)}"}`;
    expect(tryParseJsonStructured(huge)).toBeNull();
    expect(flattenVendorValue(huge, 'unmapped.huge')).toEqual([['unmapped.huge', huge]]);

    // Wide object is capped at MAX_FLATTENED_LEAVES.
    const wide: Record<string, number> = {};
    for (let i = 0; i < MAX_FLATTENED_LEAVES + 100; i++) wide[`k${i}`] = i;
    const flattened = flattenVendorValue(wide, 'unmapped');
    expect(flattened).toHaveLength(MAX_FLATTENED_LEAVES);
  });
});

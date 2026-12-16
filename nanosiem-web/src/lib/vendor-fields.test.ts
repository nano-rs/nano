// SPDX-License-Identifier: AGPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import {
  bareVendorFieldCollides,
  formatVendorField,
  isInternalBookkeepingField,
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
});

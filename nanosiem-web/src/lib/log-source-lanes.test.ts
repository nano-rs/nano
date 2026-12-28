// SPDX-License-Identifier: AGPL-3.0-or-later
/** NAN-4922: lanes on the ClickHouse product come from the connect status, not lake slugs. */
import { expect, it } from 'vitest';
import {
  effectiveSourceType,
  effectiveSourceTypes,
  hasLiveNonPassthroughParser,
  isGenericTransportSourceType,
  isPassthroughVrl,
  logSourceSlugLabel,
  receivingWithoutParser,
  safeLogSourceName,
} from './log-source-lanes';

it('reads "receiving, not parsed" from the connect state', () => {
  expect(receivingWithoutParser({ deployed: false }, { state: 'receiving_unparsed', events_24h: 4 })).toBe(true);
  expect(receivingWithoutParser({ deployed: false }, { state: 'awaiting_data', events_24h: 0 })).toBe(false);
  expect(receivingWithoutParser({ deployed: true }, { state: 'receiving', events_24h: 4 })).toBe(false);
  expect(receivingWithoutParser({ deployed: false }, null)).toBe(false);
  // NAN-6222: live deployed non-passthrough parser is NEVER treated as receivingWithoutParser,
  // whereas a deployed `. = .` passthrough parser IS.
  expect(
    receivingWithoutParser(
      { deployed: true, lifecycle_status: 'active', parser_vrl: 'p = parse_json!(.message)\n.class_uid = 6003' },
      { state: 'receiving_unparsed', events_24h: 10 },
    ),
  ).toBe(false);
  expect(
    receivingWithoutParser(
      { deployed: true, lifecycle_status: 'active', parser_vrl: '# passthrough\n. = .' },
      { state: 'receiving_unparsed', events_24h: 10 },
    ),
  ).toBe(true);
});

it('detects passthrough VRL and live non-passthrough parsers cleanly (NAN-6222)', () => {
  expect(isPassthroughVrl('')).toBe(true);
  expect(isPassthroughVrl('# comment only\n. = .\n')).toBe(true);
  expect(isPassthroughVrl('p = parse_json!(.message)\n.class_uid = 6002')).toBe(false);

  expect(hasLiveNonPassthroughParser({ deployed: false, lifecycle_status: 'draft', parser_vrl: '.class_uid = 6002' })).toBe(false);
  expect(hasLiveNonPassthroughParser({ deployed: true, lifecycle_status: 'draft', parser_vrl: '.class_uid = 6002' })).toBe(false);
  expect(hasLiveNonPassthroughParser({ deployed: true, lifecycle_status: 'active', parser_vrl: '. = .' })).toBe(false);
  expect(
    hasLiveNonPassthroughParser({ deployed: true, lifecycle_status: 'active', parser_vrl: '.class_uid = 6002' }),
  ).toBe(true);
});

it('labels a row with its route key, else its match values, else the transport or canonical name', () => {
  expect(logSourceSlugLabel({ source_type: 'routed', match_values: ['a', 'b'] }, { route_key: 'a' })).toBe('a');
  expect(logSourceSlugLabel({ source_type: 'routed', match_values: ['a', 'b'] })).toBe('a, b');
  expect(logSourceSlugLabel({ source_type: 'splunk_hec', match_values: [] })).toBe('splunk_hec');
  expect(
    logSourceSlugLabel({ name: 'ops_nano_mssp_cp', source_type: 'routed', match_values: null }),
  ).toBe('ops_nano_mssp_cp');
  expect(
    logSourceSlugLabel({ name: 'Ops CF MSSP Edge', source_type: 'http', match_values: [] }),
  ).toBe('ops_cf_mssp_edge');
  // P3-1: strips `_ocsf` on safe-name fallback and guards punctuation-only names.
  expect(
    logSourceSlugLabel({ name: 'ops_nano_mssp_cp_ocsf', source_type: 'routed', match_values: null }),
  ).toBe('ops_nano_mssp_cp');
  expect(
    logSourceSlugLabel({ name: '---', source_type: 'routed', match_values: null }),
  ).toBe('routed');
});

it('NAN-6240: effectiveSourceTypes falls back to safe_name(name) for routed/generic transports without match_values', () => {
  // Exact live Kestrel bug: routed source with match_values = null must resolve to ops_nano_mssp_cp, NEVER "routed".
  expect(
    effectiveSourceTypes({ name: 'ops_nano_mssp_cp', source_type: 'routed', match_values: null }),
  ).toEqual(['ops_nano_mssp_cp']);
  expect(
    effectiveSourceType({ name: 'ops_nano_mssp_cp', source_type: 'routed', match_values: null }),
  ).toBe('ops_nano_mssp_cp');

  // Mirrors backend vector_naming::safe_name for human-readable names and every generic transport sentinel.
  for (const transport of [
    'routed',
    'http',
    'syslog',
    'webhook',
    'otlp',
    'kafka',
    'kinesis',
    'pubsub',
    'gcp_pubsub',
    's3',
    'aws_s3',
    'gcs',
    'azure_event_hub',
    'azure_event_hubs',
    'splunk_hec',
    'generic',
    'custom',
  ]) {
    expect(isGenericTransportSourceType(transport)).toBe(true);
    expect(
      effectiveSourceTypes({ name: 'Ops CF-MSSP Edge', source_type: transport, match_values: [] }),
    ).toEqual(['ops_cf_mssp_edge']);
  }

  // P3-1: `_ocsf` is stripped BEFORE checking generic transport sentinels.
  expect(isGenericTransportSourceType('routed_ocsf')).toBe(true);
  expect(isGenericTransportSourceType('http_ocsf')).toBe(true);
  expect(
    effectiveSourceTypes({ name: 'ops_nano_mssp_cp', source_type: 'routed_ocsf', match_values: null }),
  ).toEqual(['ops_nano_mssp_cp']);

  // Strips trailing `_ocsf` suffix after safe_name fallback too.
  expect(
    effectiveSourceTypes({ name: 'ops_nano_mssp_cp_ocsf', source_type: 'routed', match_values: ['   '] }),
  ).toEqual(['ops_nano_mssp_cp']);

  // Non-generic vendor source_type without match_values stays authoritative.
  expect(isGenericTransportSourceType('gcp_logging')).toBe(false);
  expect(isGenericTransportSourceType('okta_ocsf')).toBe(false);
  expect(
    effectiveSourceTypes({ name: 'My GCP Prod', source_type: 'gcp_logging', match_values: null }),
  ).toEqual(['gcp_logging']);
  expect(
    effectiveSourceTypes({ name: 'My Okta Prod', source_type: 'okta_ocsf', match_values: null }),
  ).toEqual(['okta']);

  // Explicit match_values ALWAYS win and de-duplicate `_ocsf` & mixed-case variants preserving first casing.
  expect(
    effectiveSourceTypes({
      name: 'Ops CF MSSP Edge',
      source_type: 'routed',
      match_values: ['Ops_CF_MSSP_Edge', 'ops_cf_mssp_edge', 'OPS_CF_MSSP_EDGE_OCSF', 'cf_edge_alias'],
    }),
  ).toEqual(['Ops_CF_MSSP_Edge', 'cf_edge_alias']);

  // Leading digits/hyphens, Unicode, and punctuation-only / blank name guards (P3-1).
  expect(
    effectiveSourceTypes({ name: '123-edge-feed', source_type: 'routed', match_values: null }),
  ).toEqual(['123_edge_feed']);
  expect(
    effectiveSourceTypes({ name: '-leading-dash', source_type: 'routed', match_values: null }),
  ).toEqual(['_leading_dash']);
  expect(
    effectiveSourceTypes({ name: 'Café Log 2', source_type: 'routed', match_values: null }),
  ).toEqual(['café_log_2']);
  expect(
    effectiveSourceTypes({ name: '---', source_type: 'routed', match_values: null }),
  ).toEqual(['routed']);
  expect(
    effectiveSourceTypes({ name: '   ', source_type: 'routed', match_values: null }),
  ).toEqual(['routed']);
  expect(safeLogSourceName('My-Feed.Name 01')).toBe('my_feed_name_01');
});

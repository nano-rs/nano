// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Bare vendor (`unmapped.*`) field formatting, schema-collision guard, and
 * tooltip copy shared across Search, Detection Matches, Alerts, Cases,
 * AssetStream, and nPL autocomplete.
 *
 * Mirrors `OcsfProfile::bare_unmapped_collides` / `OcsfProfile::unmapped_query_field`
 * in `nanosiem-core/src/schema/ocsf.rs` so the UI never emits a bare query token
 * that would shadow an OCSF attribute, UDM alias, RBA spill field, retired legacy
 * name, or reserved namespace.
 */

import { UDM_COLUMNS } from '@/lib/udm-fields';
import { nplFilterFieldRef } from '@/lib/npl-pipeline';

/** Safe nPL field identifier syntax (mirrors `validate_field_name_format`). */
const VALID_FIELD_NAME_RE = /^[a-zA-Z_]([a-zA-Z0-9_.]|~[01])*$/;

/**
 * Authoritative OCSF 1.9.0 + 1.10.0 top-level attribute names (345 entries),
 * extracted from `nanosiem-core/src/schema/ocsf_contracts/ocsf-{1.9.0,1.10.0}-contract.json.gz`.
 * Checking the leading dotted segment (`rootLower`) ensures e.g. `unmapped.user`
 * AND `unmapped.user.custom` both register as colliding with OCSF's `user` object.
 */
export const OCSF_TOP_LEVEL_ATTRS: ReadonlySet<string> = new Set([
  'access_analysis_result', 'access_list', 'access_mask', 'access_result',
  'account_switch_type', 'account_switch_type_id', 'action', 'action_id',
  'activity_id', 'activity_name', 'actor', 'actual_permissions',
  'additional_firewall_rules', 'ai_agent', 'ai_capability', 'ai_model',
  'ai_status', 'aircraft', 'analytic', 'anomaly_analyses', 'answers', 'api',
  'app', 'app_name', 'app_protocol_name', 'application', 'applications',
  'assessments', 'assignee', 'assignee_group', 'attacks', 'attempt',
  'attestation_list', 'auth_factors', 'auth_protocol', 'auth_protocol_id',
  'auth_type', 'auth_type_id', 'authentication_token', 'authority',
  'authorizations', 'banner', 'base_address', 'capabilities', 'category_name',
  'category_uid', 'certificate', 'certificate_chain', 'cis_benchmark_result',
  'cis_csc', 'class_name', 'class_uid', 'classification', 'client_dialects',
  'client_hassh', 'clipboard', 'cloud', 'codes', 'command', 'command_responses',
  'command_uid', 'comment', 'compliance', 'component', 'confidence',
  'confidence_id', 'confidence_score', 'connection_info', 'connection_uid',
  'container', 'count', 'countermeasures', 'create_mask', 'cumulative_traffic',
  'data_security', 'data_sources', 'database', 'databucket', 'dce_rpc', 'delay',
  'delegation', 'desc', 'device', 'dialect', 'direction', 'direction_id',
  'dispersion', 'disposition', 'disposition_id', 'dns_additional', 'dns_zone',
  'driver', 'dst_endpoint', 'duration', 'email', 'email_auth', 'email_uid',
  'end_time', 'end_time_dt', 'enrichments', 'entity', 'entity_result',
  'evidence', 'evidences', 'exit_code', 'expiration_time', 'expiration_time_dt',
  'file', 'file_diff', 'file_result', 'finding', 'finding_info',
  'finding_info_list', 'firewall_rule', 'flag_ids', 'flags', 'folder', 'from',
  'group', 'groups', 'http_cookies', 'http_request', 'http_response',
  'http_status', 'iam_role', 'iam_roles', 'identifier_cookie',
  'identity_activity_metrics', 'idp', 'impact', 'impact_id', 'impact_score',
  'initiator', 'initiator_id', 'injection_type', 'injection_type_id',
  'is_alert', 'is_cleartext', 'is_declared_incident', 'is_mfa', 'is_new_logon',
  'is_remote', 'is_renewal', 'is_src_dst_assignment_known',
  'is_suspected_breach', 'ja4_fingerprint_list', 'job', 'kb_article_list',
  'kernel', 'keyboard_info', 'kill_chain', 'last_run_time', 'last_run_time_dt',
  'launch_type', 'launch_type_id', 'lease_dur', 'likelihood', 'likelihood_id',
  'likelihood_score', 'load_balancer', 'log_name', 'log_provider', 'log_type',
  'log_type_id', 'logon_process', 'logon_type', 'logon_type_id', 'malware',
  'malware_scan_info', 'message', 'message_context', 'message_trace_uid',
  'metadata', 'module', 'name', 'network_interfaces',
  'network_observation_point', 'nist', 'notes', 'num_detections', 'num_files',
  'num_folders', 'num_network_items', 'num_processes', 'num_records',
  'num_registry_items', 'num_resolutions', 'num_skipped_items',
  'num_trusted_items', 'observables', 'observation_point',
  'observation_point_id', 'opcode', 'opcode_id', 'open_mask', 'open_type',
  'osint', 'package', 'packet_list', 'peripheral_device',
  'permission_analysis_results', 'physical_site', 'policies', 'policy', 'port',
  'precision', 'prev_reg_key', 'prev_reg_value', 'prev_security_level',
  'prev_security_level_id', 'prev_security_states', 'prev_win_service',
  'priority', 'priority_id', 'privileges', 'process', 'product',
  'programmatic_credentials', 'protocol_name', 'protocol_ver', 'proxy',
  'proxy_connection_info', 'proxy_endpoint', 'proxy_http_request',
  'proxy_http_response', 'proxy_tls', 'proxy_traffic', 'query',
  'query_additional', 'query_evidence', 'query_info', 'query_result',
  'query_result_id', 'query_time', 'query_time_dt', 'raw_data', 'raw_data_hash',
  'raw_data_size', 'rcode', 'rcode_id', 'records', 'reg_key', 'reg_value',
  'region', 'relay', 'remediation', 'remote_display', 'request',
  'requested_permissions', 'resolved_time', 'resolved_time_dt', 'resource',
  'resources', 'response', 'response_additional', 'response_time',
  'response_time_dt', 'risk_details', 'risk_level', 'risk_level_id',
  'risk_score', 'rssi', 'run_count', 'sbom', 'scan', 'schedule_uid', 'script',
  'security_level', 'security_level_id', 'security_states', 'server_hassh',
  'service', 'session', 'severity', 'severity_id', 'share', 'share_type',
  'share_type_id', 'size', 'smtp_hello', 'soa', 'source_process',
  'src_endpoint', 'src_url', 'start_time', 'start_time_dt', 'startup_item',
  'state', 'state_id', 'status', 'status_code', 'status_detail', 'status_id',
  'stratum', 'stratum_id', 'subgroup', 'table', 'terminating_signal',
  'terminating_signal_id', 'ticket', 'tickets', 'time', 'time_dt',
  'timezone_offset', 'tls', 'to', 'total', 'trace', 'traffic',
  'transaction_id', 'transaction_uid', 'transfer_type', 'transfer_type_id',
  'tree_uid', 'tunnel_interface', 'tunnel_type', 'tunnel_type_id', 'type',
  'type_id', 'type_name', 'type_uid', 'unmanned_aerial_system',
  'unmanned_system_operating_area', 'unmanned_system_operator', 'unmapped',
  'updated_entity', 'updated_group', 'updated_job', 'updated_role',
  'updated_soa', 'updated_user', 'updated_web_resources', 'url', 'user',
  'user_result', 'users', 'vendor_attributes', 'verdict', 'verdict_id',
  'version', 'vulnerabilities', 'web_resources', 'web_resources_result',
  'win_resource', 'win_service',
]);

/** Reserved top-level namespaces & OCSF 2.0 object roots. */
const RESERVED_ROOTS: ReadonlySet<string> = new Set([
  'event',
  'unmapped',
  'ext',
  'metadata',
  'deviation',
  'network',
  'endpoint',
  'auth_factor',
  'kerberos',
]);

/** Operational, RBA, retired legacy, pinned typo, and short UDM alias names. */
const COLLIDING_EXACT_NAMES: ReadonlySet<string> = new Set([
  // Operational / bookkeeping / aggregation
  'timestamp',
  '_inserted_at',
  'id',
  'time',
  'time_dt',
  'source_type',
  'source_type_id',
  'sourcetype',
  'event_time_ms',
  'ingest_time_ms',
  'ocsf_version',
  'time_bucket',
  'detection_path',
  'count',
  'percent',
  'first_seen',
  'last_seen',
  'trace_id',
  'span_id',
  'activity',
  // RBA & vendor risk
  'risk_score',
  'raw_risk_score',
  'risk_entity',
  'risk_level',
  'risk_factors',
  'vendor_risk_score',
  'vendor_risk_level',
  // Retired bare legacy names
  'host',
  'hostname',
  'src',
  'dest',
  'dest_domain',
  'app',
  'signature',
  // Pinned typo & short legacy aliases
  'source_ip',
  'dst_ip',
  'dst_port',
  'dst_host',
  'username',
  'target_user',
  'cmd_line',
  'cmdline',
  'pid',
  'ppid',
  'url_path',
  'http_host',
  'referrer',
  'referer',
  'http_status',
  'dns_query',
  'event_code',
  'event_id',
  'api_operation',
  'process',
  'parent_process',
  'dest_hostname',
  'src_hostname',
  'destination_ip',
  'src_address',
  'dest_address',
  'source_port',
  'destination_port',
  'source_mac',
  'destination_mac',
  'uri',
  'useragent',
  'filename',
  'filepath',
  'outcome',
  'response_code',
  'domain',
  'method',
  'request_method',
  'http_response_code',
  'resp_code',
  'dns_response',
  'dns_answer',
  'eventid',
  'service_name',
  'destination',
  'enriched_src_country_name',
  'enriched_dest_country_name',
  'enriched_dst_country',
  'enriched_dst_country_name',
  'enriched_dst_asn',
  'enriched_dst_as_name',
  // Identity provenance
  'identity_source',
  'identity_confidence',
  'reassignment_suspected',
  'identity_gap_secs',
  'identity_candidates',
]);

/**
 * Exact OCSF schema typo-gate candidate set (`len >= 4`) mirrored from
 * `nanosiem-core/src/query/validation/field_validation.rs` (`is_valid_field`
 * under `SchemaId::Ocsf`): operational columns (`source_type`, `timestamp`,
 * `raw_data`, `message`) + promoted OCSF columns (`promoted.json`) +
 * `OCSF_DERIVED_COLUMNS`.
 *
 * Compared case-sensitively with Damerau-Levenshtein <= 1, exempting
 * single-segment underscore-removal and `_uid` → `_id` vendor variants of
 * OCSF-internal columns (`raw_data`, `is_mfa`, `*_uid`, `*_id`, `*_name`).
 */
const OCSF_COLUMN_TYPO_CANDIDATES: readonly string[] = [
  // Operational columns
  'source_type', 'timestamp', 'raw_data', 'message',
  // Promoted OCSF columns (nanosiem-core/docs/ocsf/events/promoted.json)
  'action_id', 'activity_id', 'activity_name', 'actor.process.cmd_line',
  'actor.process.file.hashes.value', 'actor.process.file.path',
  'actor.process.name', 'actor.process.pid', 'actor.process.uid',
  'actor.user.domain', 'actor.user.email_addr', 'actor.user.name',
  'actor.user.type', 'actor.user.uid', 'answers.rdata', 'api.operation',
  'api.service.name', 'auth_protocol', 'auth_protocol_id', 'category_name',
  'category_uid', 'class_name', 'class_uid', 'cloud.account.name',
  'cloud.account.uid', 'cloud.provider', 'cloud.region',
  'connection_info.protocol_num', 'device.hostname', 'device.ip', 'device.uid',
  'disposition_id', 'dst_endpoint.autonomous_system.name',
  'dst_endpoint.autonomous_system.number', 'dst_endpoint.hostname',
  'dst_endpoint.ip', 'dst_endpoint.location.continent',
  'dst_endpoint.location.country', 'dst_endpoint.mac', 'dst_endpoint.port',
  'duration', 'email.from', 'email.message_uid', 'email.subject', 'email.to',
  'enrichments.name', 'enrichments.value', 'file.hashes.value', 'file.name',
  'file.path', 'finding_info.title', 'finding_info.uid',
  'http_request.http_method', 'http_request.referrer',
  'http_request.url.categories', 'http_request.url.hostname',
  'http_request.url.path', 'http_request.url.url_string',
  'http_request.user_agent', 'http_response.code', 'is_mfa', 'logon_type_id',
  'metadata.correlation_uid', 'metadata.event_code', 'metadata.log_name',
  'metadata.log_provider', 'metadata.product.feature.name',
  'metadata.product.name', 'metadata.product.vendor_name', 'metadata.uid',
  'metadata.version', 'module.file.name', 'module.file.path',
  'observables.type_id', 'observables.value', 'process.cmd_line',
  'process.file.hashes.value', 'process.file.path', 'process.name',
  'process.parent_process.cmd_line', 'process.parent_process.name',
  'process.pid', 'process.uid', 'query.hostname', 'reg_key.path',
  'reg_value.data', 'reg_value.name', 'reg_value.path', 'resources.name',
  'resources.type', 'resources.uid', 'session.uid', 'severity', 'severity_id',
  'src_endpoint.autonomous_system.name',
  'src_endpoint.autonomous_system.number', 'src_endpoint.hostname',
  'src_endpoint.ip', 'src_endpoint.location.continent',
  'src_endpoint.location.country', 'src_endpoint.mac', 'src_endpoint.port',
  'status', 'status_id', 'trace.span.uid', 'trace.uid', 'traffic.bytes_in',
  'traffic.bytes_out', 'traffic.packets_in', 'traffic.packets_out', 'type_uid',
  'url.hostname', 'url.url_string', 'user.domain', 'user.email_addr',
  'user.name', 'user.uid', 'vulnerabilities.cve.uid',
  // OCSF_DERIVED_COLUMNS
  'file.hashes.sha256', 'process.file.hashes.sha256',
  'actor.process.file.hashes.sha256', 'enrichments.ioc_src_ip_threat_type',
  'enrichments.ioc_src_ip_malware', 'enrichments.ioc_src_ip_confidence',
  'enrichments.ioc_dest_ip_threat_type', 'enrichments.ioc_dest_ip_malware',
  'enrichments.ioc_dest_ip_confidence', 'enrichments.ioc_domain_threat_type',
  'enrichments.ioc_domain_malware', 'enrichments.ioc_domain_confidence',
  'enrichments.ioc_hash_threat_type', 'enrichments.ioc_hash_malware',
  'enrichments.ioc_hash_confidence', 'enrichments.ioc_url_threat_type',
  'enrichments.ioc_url_malware', 'enrichments.ioc_url_confidence',
  'enrichments.ioc_confidence', 'enrichments.ioc_tags',
  'enrichments.ioc_source', 'enrichments.custom_ioc_src_ip_threat_type',
  'enrichments.custom_ioc_src_ip_malware',
  'enrichments.custom_ioc_src_ip_confidence',
  'enrichments.custom_ioc_dest_ip_threat_type',
  'enrichments.custom_ioc_dest_ip_malware',
  'enrichments.custom_ioc_dest_ip_confidence',
  'enrichments.custom_ioc_domain_threat_type',
  'enrichments.custom_ioc_domain_malware',
  'enrichments.custom_ioc_domain_confidence',
  'enrichments.custom_ioc_hash_threat_type',
  'enrichments.custom_ioc_hash_malware',
  'enrichments.custom_ioc_hash_confidence',
  'enrichments.custom_ioc_url_threat_type',
  'enrichments.custom_ioc_url_malware',
  'enrichments.custom_ioc_url_confidence', 'enrichments.custom_src_ip_tags',
  'enrichments.custom_dest_ip_tags', 'prevalence_file_hash',
  'prevalence_process_hash', 'prevalence_dest_domain', 'prevalence_dest_ip',
  'prevalence_min', 'activity', 'trace_id', 'span_id',
];

/**
 * OCSF-supported UDM aliases (`udm_column_sql`, len >= 4). Any bare lowercase
 * vendor key within case-sensitive Damerau-Levenshtein <= 1 of an alias
 * (`srcip`, `destip`, `userid`, `resource_uid`, `src_id`, `src_ipp`, `usre`)
 * is rejected by the backend validator and MUST keep `unmapped.<key>`.
 */
const OCSF_UDM_ALIAS_TYPO_CANDIDATES: readonly string[] = [
  'action', 'answer', 'auth_result', 'auth_type', 'bytes_in', 'bytes_out',
  'category', 'change_type', 'cloud_account_id', 'cloud_account_name',
  'cloud_provider', 'cloud_region', 'cloud_service', 'command_line',
  'custom_dest_ip_tags', 'custom_ioc_dest_ip_confidence',
  'custom_ioc_dest_ip_malware', 'custom_ioc_dest_ip_threat_type',
  'custom_ioc_domain_confidence', 'custom_ioc_domain_malware',
  'custom_ioc_domain_threat_type', 'custom_ioc_hash_confidence',
  'custom_ioc_hash_malware', 'custom_ioc_hash_threat_type',
  'custom_ioc_src_ip_confidence', 'custom_ioc_src_ip_malware',
  'custom_ioc_src_ip_threat_type', 'custom_ioc_url_confidence',
  'custom_ioc_url_malware', 'custom_ioc_url_threat_type',
  'custom_src_ip_tags', 'dest_host', 'dest_ip', 'dest_mac', 'dest_port',
  'dest_user', 'enriched_dest_as_name', 'enriched_dest_asn',
  'enriched_dest_continent', 'enriched_dest_country',
  'enriched_dest_country_code', 'enriched_src_as_name', 'enriched_src_asn',
  'enriched_src_continent', 'enriched_src_country',
  'enriched_src_country_code', 'event_type', 'file_action', 'file_hash',
  'file_name', 'file_path', 'http_method', 'http_referrer',
  'http_status_code', 'http_user_agent', 'ioc_confidence',
  'ioc_dest_ip_confidence', 'ioc_dest_ip_malware', 'ioc_dest_ip_threat_type',
  'ioc_domain_confidence', 'ioc_domain_malware', 'ioc_domain_threat_type',
  'ioc_hash_confidence', 'ioc_hash_malware', 'ioc_hash_threat_type',
  'ioc_source', 'ioc_src_ip_confidence', 'ioc_src_ip_malware',
  'ioc_src_ip_threat_type', 'ioc_tags', 'ioc_url_confidence',
  'ioc_url_malware', 'ioc_url_threat_type', 'message_id', 'mfa_used',
  'packets_in', 'packets_out', 'parent_command_line', 'parent_process_guid',
  'parent_process_name', 'parent_process_path', 'process_guid', 'process_hash',
  'process_id', 'process_name', 'process_path', 'protocol', 'query',
  'recipient', 'registry_key_name', 'registry_path', 'registry_value_data',
  'registry_value_name', 'resource_id', 'resource_name', 'resource_type',
  'sender', 'session_id', 'src_host', 'src_ip', 'src_mac', 'src_port',
  'src_user', 'status_code', 'subject', 'url_domain', 'user', 'user_agent',
  'user_domain', 'user_id', 'user_type', 'vendor', 'vendor_product',
];

/**
 * All OCSF-supported UDM aliases (including short `< 4`-char aliases `cve`/`url`)
 * and single-segment promoted/derived OCSF column roots. Mirrors Rust's
 * `OcsfProfile::resolve(root)` check in `bare_unmapped_collides` so dotted keys
 * like `unmapped.src_ip.v4`, `unmapped.user_id.foo`, `unmapped.protocol.foo`,
 * `unmapped.id.orig_h`, `unmapped.timestamp.seconds`, `unmapped.source_type.foo`
 * stay explicitly prefixed with `unmapped.`.
 */
const OCSF_UDM_ALIAS_ROOTS: ReadonlySet<string> = new Set([
  'cve',
  'url',
  ...OCSF_UDM_ALIAS_TYPO_CANDIDATES,
]);

const OCSF_COLUMN_ROOTS: ReadonlySet<string> = new Set(
  OCSF_COLUMN_TYPO_CANDIDATES.filter((c) => !c.includes('.')),
);

/**
 * Optimal string alignment (Damerau-Levenshtein) <= 1 check mirroring
 * `damerau_levenshtein_distance` in `field_validation.rs`. Fast-exits in O(1)
 * when lengths differ by > 1 so scanning ~250 candidates takes microseconds.
 */
function isWithinDamerauLevenshteinOne(a: string, b: string): boolean {
  const n = a.length;
  const m = b.length;
  if (Math.abs(n - m) > 1) return false;
  if (a === b) return true;

  if (n === m) {
    // Either 1 substitution OR 1 adjacent transposition
    let diff = -1;
    for (let i = 0; i < n; i++) {
      if (a[i] !== b[i]) {
        if (diff === -1) {
          diff = i;
        } else if (i === diff + 1 && a[diff] === b[i] && a[i] === b[diff]) {
          // Adjacent transposition: rest of string must match identically
          for (let j = i + 1; j < n; j++) {
            if (a[j] !== b[j]) return false;
          }
          return true;
        } else {
          return false;
        }
      }
    }
    return true;
  }

  // Length differs by 1: single insertion/deletion
  const shorter = n < m ? a : b;
  const longer = n < m ? b : a;
  let i = 0;
  let j = 0;
  let skipped = false;
  while (i < shorter.length && j < longer.length) {
    if (shorter[i] === longer[j]) {
      i++;
      j++;
    } else if (!skipped) {
      skipped = true;
      j++;
    } else {
      return false;
    }
  }
  return true;
}

/**
 * True when `shorter` equals `longer` with a single `'_'` removed
 * (mirrors `is_single_underscore_deletion` in `field_validation.rs`).
 */
function isSingleUnderscoreDeletion(shorter: string, longer: string): boolean {
  if (shorter.length + 1 !== longer.length) return false;
  let i = 0;
  while (i < shorter.length && shorter[i] === longer[i]) {
    i++;
  }
  return longer[i] === '_' && shorter.slice(i) === longer.slice(i + 1);
}

/**
 * Mirrors `is_exempt_ocsf_column_variant` in `field_validation.rs` 1:1 so
 * frontend and backend agree on `rawdata`, `class_id`, `category_id`, `ismfa`,
 * etc. while keeping lowercase typos (`srcip`, `userid`, `user_uid`, `src_ipp`,
 * `user.nmae`) prefixed with `unmapped.`.
 */
function isExemptOcsfColumnVariant(fieldName: string, candidate: string): boolean {
  if (fieldName.includes('.') || candidate.includes('.')) return false;
  const isOcsfInternalSnake =
    candidate === 'raw_data' ||
    candidate === 'is_mfa' ||
    candidate.endsWith('_uid') ||
    candidate.endsWith('_id') ||
    candidate.endsWith('_name');
  if (!isOcsfInternalSnake) return false;
  if (isSingleUnderscoreDeletion(fieldName, candidate)) return true;
  if (
    candidate.endsWith('_uid') &&
    fieldName.endsWith('_id') &&
    fieldName.slice(0, -3) === candidate.slice(0, -4)
  ) {
    return true;
  }
  return false;
}

function hitsOcsfTypoGate(fieldName: string, knownSchemaFields?: ReadonlySet<string>): boolean {
  for (let i = 0; i < OCSF_COLUMN_TYPO_CANDIDATES.length; i++) {
    const candidate = OCSF_COLUMN_TYPO_CANDIDATES[i];
    if (
      !isExemptOcsfColumnVariant(fieldName, candidate) &&
      isWithinDamerauLevenshteinOne(fieldName, candidate)
    ) {
      return true;
    }
  }
  for (let i = 0; i < OCSF_UDM_ALIAS_TYPO_CANDIDATES.length; i++) {
    if (isWithinDamerauLevenshteinOne(fieldName, OCSF_UDM_ALIAS_TYPO_CANDIDATES[i])) {
      return true;
    }
  }
  if (knownSchemaFields) {
    for (const field of knownSchemaFields) {
      if (
        field.length >= 4 &&
        !isExemptOcsfColumnVariant(fieldName, field) &&
        isWithinDamerauLevenshteinOne(fieldName, field)
      ) {
        return true;
      }
    }
  }
  return false;
}

const IDENTITY_PROVENANCE_RE =
  /^(?:src|dest|user|host)_identity_(?:source|confidence|reassignment_suspected|gap_secs|candidates)$/;

/**
 * Internal engine/ingest bookkeeping keys stored inside `unmapped.*` (or root)
 * that should stay out of analyst evidence panels (while remaining in Raw JSON).
 */
const INTERNAL_BOOKKEEPING_KEYS: ReadonlySet<string> = new Set([
  'origin_source_types',
  'origin_source_types_csv',
  'unmapped.origin_source_types',
  'unmapped.origin_source_types_csv',
]);

export function isInternalBookkeepingField(rawKey: string): boolean {
  if (INTERNAL_BOOKKEEPING_KEYS.has(rawKey)) return true;
  if (rawKey.startsWith('_nano_') || rawKey.startsWith('unmapped._nano_')) return true;
  return false;
}

const EMPTY_JSON_CONTAINER_RE = /^\{\s*\}$|^\[\s*\]$/;
const VENDOR_FLATTEN_MAX_DEPTH = 10;

/** Max JSON string length parsed by UI event flatteners (256 KB). */
export const MAX_JSON_PARSE_CHARS = 256 * 1024;

/** Max flattened leaf entries emitted per event to keep DOM & memory bounded. */
export const MAX_FLATTENED_LEAVES = 2000;

/**
 * Raw log text columns whose literal payloads (even `"{}"` / `"[]"`) must not
 * be JSON-expanded or omitted as empty containers.
 */
export const RAW_TEXT_FIELDS: ReadonlySet<string> = new Set([
  'message',
  'raw_data',
  'raw_log',
]);

/**
 * True only for plain key/value records (`{}` or `Object.create(null)`).
 * Returns `false` for `Date`, `RegExp`, `Map`, `Set`, arrays, and primitives.
 */
export function isPlainObject(v: unknown): v is Record<string, unknown> {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

function isBlankString(v: unknown): boolean {
  return typeof v === 'string' && v.trim() === '';
}

/** True when `v` is a JSON-encoded empty object (`"{}"`) or empty array (`"[]"`). */
export function isEmptyJsonContainerString(v: unknown): boolean {
  return typeof v === 'string' && EMPTY_JSON_CONTAINER_RE.test(v.trim());
}

export type ParsedJsonStructured =
  | { kind: 'object'; value: Record<string, unknown> }
  | { kind: 'object-array'; value: Record<string, unknown>[] }
  | { kind: 'empty-array' };

/**
 * Parse a JSON-encoded plain object, array of plain objects, or empty array.
 * Returns `null` for non-strings, oversized strings (> `MAX_JSON_PARSE_CHARS`),
 * invalid JSON, or primitive/mixed arrays.
 */
export function tryParseJsonStructured(v: unknown): ParsedJsonStructured | null {
  if (typeof v !== 'string' || v.length > MAX_JSON_PARSE_CHARS) return null;
  const trimmed = v.trim();
  const isObjStr = trimmed.startsWith('{') && trimmed.endsWith('}');
  const isArrStr = trimmed.startsWith('[') && trimmed.endsWith(']');
  if (!isObjStr && !isArrStr) return null;
  try {
    const parsed = JSON.parse(trimmed);
    if (isPlainObject(parsed)) {
      return { kind: 'object', value: parsed };
    }
    if (Array.isArray(parsed)) {
      if (parsed.length === 0) return { kind: 'empty-array' };
      if (parsed.every(isPlainObject)) {
        return { kind: 'object-array', value: parsed };
      }
    }
  } catch {
    // Keep original string when not valid JSON.
  }
  return null;
}

function flattenVendorObjectArrayInto(
  arr: Record<string, unknown>[],
  prefix: string,
  depth: number,
  out: [string, unknown][],
  maxLeaves: number,
): void {
  const grouped = new Map<string, unknown[]>();
  const append = (leafKey: string, val: unknown) => {
    if (val === null || val === undefined || isBlankString(val)) return;
    const list = grouped.get(leafKey);
    if (list) list.push(val);
    else if (out.length + grouped.size < maxLeaves) {
      grouped.set(leafKey, [val]);
    }
  };
  const elemBudget = Math.max(1, maxLeaves - out.length);
  for (const elem of arr) {
    const elemEntries: [string, unknown][] = [];
    flattenVendorInto(elem, prefix, depth + 1, elemEntries, elemBudget);
    for (const [ek, ev] of elemEntries) {
      if (Array.isArray(ev)) {
        for (const item of ev) append(ek, item);
      } else {
        append(ek, ev);
      }
    }
  }
  for (const [gk, gvals] of grouped.entries()) {
    if (out.length >= maxLeaves) break;
    out.push([gk, gvals.length === 1 ? gvals[0] : gvals]);
  }
}

function flattenVendorInto(
  value: unknown,
  prefix: string,
  depth: number,
  out: [string, unknown][],
  maxLeaves: number,
): void {
  if (out.length >= maxLeaves) return;
  if (isInternalBookkeepingField(prefix)) return;
  if (
    value === null ||
    value === undefined ||
    isBlankString(value) ||
    isEmptyJsonContainerString(value)
  ) {
    return;
  }
  // Drop empty `{}` / `[]` BEFORE the depth cap so max-depth empty containers
  // never leak as raw `{}` or `[]` rows.
  if (isPlainObject(value) && Object.keys(value).length === 0) return;
  if (Array.isArray(value) && value.length === 0) return;

  if (depth >= VENDOR_FLATTEN_MAX_DEPTH) {
    out.push([prefix, value]);
    return;
  }
  if (isPlainObject(value)) {
    for (const [k, v] of Object.entries(value)) {
      if (out.length >= maxLeaves) return;
      const childKey = prefix ? `${prefix}.${k}` : k;
      flattenVendorInto(v, childKey, depth + 1, out, maxLeaves);
    }
    return;
  }
  if (Array.isArray(value)) {
    if (value.every(isPlainObject)) {
      flattenVendorObjectArrayInto(value, prefix, depth, out, maxLeaves);
      return;
    }
    out.push([prefix, value]);
    return;
  }
  const parsed = tryParseJsonStructured(value);
  if (parsed) {
    if (parsed.kind === 'empty-array') return;
    if (parsed.kind === 'object') {
      flattenVendorInto(parsed.value, prefix, depth + 1, out, maxLeaves);
      return;
    }
    flattenVendorObjectArrayInto(parsed.value, prefix, depth, out, maxLeaves);
    return;
  }
  out.push([prefix, value]);
}

/**
 * Flatten an `unmapped` / `ext` spill value (plain object, object array, JSON
 * string encoding either, or scalar) into dotted leaf entries.
 *
 * - Groups multi-element object arrays by leaf key WITHOUT `[0]`/`[1]` index
 *   brackets, matching Search's `flattenUnmapped` semantics so non-colliding
 *   vendor keys render bare with `raw` badges instead of tripping the
 *   collision guard.
 * - Drops empty containers (`{}`, `[]`, `"{}"`, `"[]"`), blank strings, and
 *   internal engine bookkeeping keys (`origin_source_types`, `_nano_*`).
 * - Bounds total emitted leaves to `maxLeaves` (default `MAX_FLATTENED_LEAVES`).
 */
export function flattenVendorValue(
  value: unknown,
  prefix: string,
  depth = 0,
  maxLeaves = MAX_FLATTENED_LEAVES,
): [string, unknown][] {
  const out: [string, unknown][] = [];
  flattenVendorInto(value, prefix, depth, out, maxLeaves);
  return out;
}

/**
 * True when a bare vendor field name (without `unmapped.`) collides with a
 * promoted OCSF column, OCSF 1.9/1.10 attribute/object root, UDM legacy alias,
 * RBA spill field, retired bare legacy name, OCSF 2.0 / virtual enrichment /
 * operational column, or reserved prefix (`event.`, `unmapped.`, `ext.`,
 * `metadata.`, `metadata_`).
 */
export function bareVendorFieldCollides(
  bare: string,
  knownSchemaFields?: ReadonlySet<string>,
): boolean {
  const trimmed = bare.trim();
  if (
    !trimmed ||
    bare !== trimmed ||
    trimmed.startsWith('_') ||
    trimmed.startsWith('.') ||
    trimmed.endsWith('.') ||
    trimmed.includes('..') ||
    !VALID_FIELD_NAME_RE.test(trimmed)
  ) {
    return true;
  }

  const lower = trimmed.toLowerCase();
  const dotIdx = lower.indexOf('.');
  const root = dotIdx === -1 ? trimmed : trimmed.slice(0, dotIdx);
  const rootLower = dotIdx === -1 ? lower : lower.slice(0, dotIdx);

  if (
    RESERVED_ROOTS.has(rootLower) ||
    lower.startsWith('metadata_') ||
    COLLIDING_EXACT_NAMES.has(lower) ||
    COLLIDING_EXACT_NAMES.has(rootLower) ||
    OCSF_TOP_LEVEL_ATTRS.has(rootLower) ||
    OCSF_UDM_ALIAS_ROOTS.has(rootLower) ||
    OCSF_COLUMN_ROOTS.has(rootLower)
  ) {
    return true;
  }

  if (
    lower.startsWith('prevalence_') ||
    IDENTITY_PROVENANCE_RE.test(lower) ||
    IDENTITY_PROVENANCE_RE.test(rootLower)
  ) {
    return true;
  }

  if (
    lower.endsWith('.location.country_name') ||
    lower.endsWith('.location.continent_code') ||
    lower.endsWith('.location.continent') ||
    lower.endsWith('.autonomous_system.as_domain') ||
    lower.endsWith('.autonomous_system.domain')
  ) {
    return true;
  }

  if (UDM_COLUMNS.has(lower)) {
    return true;
  }

  if (
    knownSchemaFields &&
    (knownSchemaFields.has(trimmed) ||
      knownSchemaFields.has(lower) ||
      knownSchemaFields.has(root) ||
      knownSchemaFields.has(rootLower))
  ) {
    return true;
  }

  // Mirror the backend OCSF validator's case-sensitive 1-edit Damerau-Levenshtein
  // typo gate (`field_validation.rs`) so click-to-filter never emits a bare key
  // like `srcip`, `userid`, `messages`, `stats`, or `user.nmae` that the API
  // would 400-reject, while allowing camelCase vendor fields (`rawData`, `isMfa`,
  // `classUid`, `activityId`) and exempt single-segment variants (`rawdata`,
  // `class_id`) bare.
  if (hitsOcsfTypoGate(trimmed, knownSchemaFields)) {
    return true;
  }

  return false;
}

export interface VendorFieldInfo {
  /** Original key passed by caller. */
  rawKey: string;
  /** True when the field belongs to the vendor/unmapped spill (`unmapped.*`, `ext.*`, or hinted). */
  isVendorField: boolean;
  /** Bare key without the leading `unmapped.` / `ext.` prefix (`null` for non-vendor fields). */
  bareName: string | null;
  /** Canonical storage path (`unmapped.<bare>` on OCSF, `ext.<bare>` on UDM). */
  canonicalPath: string;
  /** Analyst-facing field label: bare `<bare>` when non-colliding, `unmapped.<bare>` when colliding. */
  displayName: string;
  /** Exact query token to emit for click-to-filter, `| stats`, `| table`, and autocomplete. */
  queryName: string;
  /** True when bare `<bare>` collides with a standard OCSF / UDM / RBA / reserved field. */
  collides: boolean;
  /** Tooltip explanation for the `raw` badge (`null` for non-vendor fields). */
  tooltip: string | null;
}

export interface FormatVendorFieldOptions {
  knownSchemaFields?: ReadonlySet<string>;
  /** Active schema is OCSF (default `true`). Under UDM, `ext.*` keeps its `ext.` prefix. */
  isOcsf?: boolean;
  /** Explicitly mark a bare key as belonging to the vendor spill bucket. */
  isVendorHint?: boolean;
}

function buildCollidingTooltip(canonicalPath: string, bare: string): string {
  if (bare.trim().length === 0) {
    return `Vendor field (${canonicalPath}): invalid or empty field name; use full-text search instead.`;
  }
  const filterRef = nplFilterFieldRef(canonicalPath);
  if (filterRef !== canonicalPath) {
    return `Vendor field (${canonicalPath}): contains special characters; query using ${filterRef} (or full-text search).`;
  }
  if (bare.startsWith('_')) {
    return `Vendor field (${canonicalPath}): uses a reserved leading underscore; query using ${canonicalPath}.`;
  }
  if (!VALID_FIELD_NAME_RE.test(bare)) {
    return `Vendor field (${canonicalPath}): requires the unmapped. prefix; query using ${canonicalPath}.`;
  }
  return `Vendor field (${canonicalPath}): collides with a standard OCSF field; query using ${canonicalPath}.`;
}

function buildOcsfVendorFieldInfo(
  rawKey: string,
  bare: string,
  knownSchemaFields?: ReadonlySet<string>,
): VendorFieldInfo {
  const canonicalPath = `unmapped.${bare}`;
  const collides = bareVendorFieldCollides(bare, knownSchemaFields);
  const displayName = collides ? canonicalPath : bare;
  const queryName = collides ? canonicalPath : bare;
  const tooltip = collides
    ? buildCollidingTooltip(canonicalPath, bare)
    : `Vendor field (${canonicalPath}): searchable directly as ${bare} or ${canonicalPath}.`;

  return {
    rawKey,
    isVendorField: true,
    bareName: bare,
    canonicalPath,
    displayName,
    queryName,
    collides,
    tooltip,
  };
}

/**
 * Resolve display label, query token, canonical storage path, collision flag,
 * and tooltip copy for any field key.
 */
export function formatVendorField(
  rawKey: string,
  opts: FormatVendorFieldOptions = {},
): VendorFieldInfo {
  const { knownSchemaFields, isOcsf = true, isVendorHint = false } = opts;

  // Explicit `ext.unmapped.*` (nested key literally named `unmapped` inside the OCSF spill)
  if (rawKey.startsWith('ext.unmapped.')) {
    const bare = rawKey.slice('ext.'.length);
    const leaf = rawKey.slice('ext.unmapped.'.length);
    return {
      rawKey,
      isVendorField: true,
      bareName: bare,
      canonicalPath: rawKey,
      displayName: rawKey,
      queryName: rawKey,
      collides: true,
      tooltip: buildCollidingTooltip(rawKey, leaf.trim().length === 0 ? '' : bare),
    };
  }

  // `unmapped.*` spill field (or bare key explicitly tagged as OCSF spill)
  if (rawKey.startsWith('unmapped.') || (isVendorHint && isOcsf && !rawKey.startsWith('ext.'))) {
    const bare = rawKey.startsWith('unmapped.') ? rawKey.slice('unmapped.'.length) : rawKey;
    // Never emit `unmapped.unmapped.*` — route through the `ext.` spill alias.
    if (bare.startsWith('unmapped.')) {
      const safe = `ext.${bare}`;
      const leaf = bare.slice('unmapped.'.length);
      return {
        rawKey,
        isVendorField: true,
        bareName: bare,
        canonicalPath: safe,
        displayName: safe,
        queryName: safe,
        collides: true,
        tooltip: buildCollidingTooltip(safe, leaf.trim().length === 0 ? '' : bare),
      };
    }

    return buildOcsfVendorFieldInfo(rawKey, bare, knownSchemaFields);
  }

  // `ext.*` spill field
  if (rawKey.startsWith('ext.')) {
    const bare = rawKey.slice('ext.'.length);
    if (!isOcsf) {
      return {
        rawKey,
        isVendorField: true,
        bareName: bare,
        canonicalPath: rawKey,
        displayName: rawKey,
        queryName: rawKey,
        collides: false,
        tooltip: `Vendor field (${rawKey}): stored in the ext payload.`,
      };
    }
    return buildOcsfVendorFieldInfo(rawKey, bare, knownSchemaFields);
  }

  // Standard non-vendor field
  return {
    rawKey,
    isVendorField: false,
    bareName: null,
    canonicalPath: rawKey,
    displayName: rawKey,
    queryName: rawKey,
    collides: false,
    tooltip: null,
  };
}

/** Return the exact query token to emit for click-to-filter / search bar / stats / table. */
export function vendorFieldQueryName(
  rawKey: string,
  opts: FormatVendorFieldOptions = {},
): string {
  return formatVendorField(rawKey, opts).queryName;
}

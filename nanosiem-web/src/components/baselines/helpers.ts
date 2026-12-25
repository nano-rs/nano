// SPDX-License-Identifier: AGPL-3.0-or-later

import { nplExactEquals } from '@/lib/npl-quote';
import { withDatasetPrefix } from '@/lib/dataset-prefix';
import { toSnakeCase } from '@/lib/detection-metadata';
import type {
  BaselineCoverage,
  BaselineEpisodeSummary,
  BenignCheckType,
} from '@/lib/api/baselines';

export const FAMILY_OPTIONS: Array<{ value: string; label: string }> = [
  { value: 'all', label: 'All families' },
  { value: 'cloud_iam', label: 'Cloud & IAM' },
  { value: 'identity', label: 'Identity' },
  { value: 'process', label: 'Process' },
  { value: 'web_api', label: 'Web & API' },
  { value: 'network', label: 'Network & DNS' },
  { value: 'file', label: 'File' },
  { value: 'registry', label: 'Registry' },
  { value: 'custom', label: 'Custom' },
];

export const STATUS_OPTIONS: Array<{ value: string; label: string }> = [
  { value: 'all', label: 'All statuses' },
  { value: 'open', label: 'Open' },
  { value: 'triaging', label: 'Triaging' },
  { value: 'annotated', label: 'Annotated' },
  { value: 'escalated', label: 'Escalated' },
  { value: 'dismissed', label: 'Dismissed' },
  { value: 'resolved', label: 'Resolved' },
];

export const WINDOW_OPTIONS: Array<{ value: number; label: string }> = [
  { value: 24, label: 'Last 24h' },
  { value: 168, label: 'Last 7d' },
  { value: 720, label: 'Last 30d' },
];

export const PRIVILEGED_BUDGET_CAP = 64;

const FAMILY_LABELS: Record<string, string> = {
  cloud_iam: 'Cloud & IAM',
  identity: 'Identity',
  process: 'Process',
  web_api: 'Web & API',
  network: 'Network & DNS',
  file: 'File',
  registry: 'Registry',
  custom: 'Custom',
};

const BENIGN_CHECK_LABELS: Record<BenignCheckType, string> = {
  prior_human_ruling: 'Prior human ruling',
  tenured_peer_rollout: 'Tenured peer rollout',
  idp_new_account: 'IdP new account',
  analyst_window: 'Analyst window',
  deploy_marker: 'Deploy marker',
  agent_suppression: 'Auto-suppressed by pivt',
};

const HTTP_METHODS: Array<[number, string]> = [
  [1 << 0, 'GET'],
  [1 << 1, 'POST'],
  [1 << 2, 'PUT'],
  [1 << 3, 'DELETE'],
  [1 << 4, 'PATCH'],
  [1 << 5, 'HEAD'],
  [1 << 6, 'OPTIONS'],
  [1 << 7, 'OTHER'],
];

export function normalizeCoverage(
  raw: string | null | undefined,
  activeDays?: number,
): BaselineCoverage {
  if (raw === 'none' || raw === 'thin' || raw === 'warming' || raw === 'established') {
    return raw;
  }
  if (raw === 'no_history' || raw === 'blind') return 'none';
  if (raw === 'ready' || raw === 'sufficient') {
    return (activeDays ?? 14) >= 14 ? 'established' : 'warming';
  }
  return 'none';
}

export function isLowCoverage(
  raw: string | null | undefined,
  activeDays?: number,
): boolean {
  const c = normalizeCoverage(raw, activeDays);
  return c === 'none' || c === 'thin';
}

export function familyLabel(family: string): string {
  return FAMILY_LABELS[family] ?? family.replace(/_/g, ' ');
}

export function benignCheckLabel(type: BenignCheckType | string): string {
  return (BENIGN_CHECK_LABELS as Record<string, string>)[type] ?? type.replace(/_/g, ' ');
}

const RELATION_LABELS: Record<string, string> = {
  // Cloud & IAM
  'cloud.principal_op_family': 'Cloud operation family',
  'cloud.principal_service': 'Cloud service',
  'cloud.principal_region': 'Cloud region',
  'cloud.privileged_op': 'Privileged cloud op',
  'cloud.denied_ops_per_hour': 'Denied API burst',
  'cloud.principal_src_ip': 'Cloud caller IP',
  'cloud.principal_api_operation': 'Cloud API call',
  'principal_api_operation': 'Cloud API call',
  // Identity & Auth
  'auth.user_asn': 'Sign-in ASN',
  'auth.user_country': 'Sign-in country',
  'auth.user_device': 'Sign-in device',
  'auth.user_app': 'Application sign-in',
  'auth.user_mfa_method': 'MFA method change',
  'auth.failure_ratio': 'Auth failure spike',
  'auth.password_spray': 'Password spray',
  'auth.credential_stuffing': 'Credential stuffing',
  'auth.user_auth_path': 'Abnormal auth path',
  'auth.src_ip_saas_fanout': 'Multi-SaaS IP pivot',
  'auth.nonstandard_device_name': 'Non-standard host name',
  'auth.nonexistent_user_probe': 'Unknown user probe',
  'auth.user_spn_fanout': 'Kerberos SPN fan-out',
  'auth.privileged_group_change': 'Privileged group change',
  'auth.user_ip': 'Sign-in IP',
  // Process
  'process.host_process': 'Host process',
  'process.user_process': 'User process',
  'process.host_parent_child': 'Parent → child',
  'process.host_cmdline_skeleton': 'Command line',
  'process.host_file_hash': 'Binary hash',
  // Web & API
  'web.principal_route': 'Principal route',
  'web.route_rate': 'Route rate spike',
  'web.route_discarded_id_cardinality': 'ID enumeration',
  'web.route_query_param': 'Query parameter',
  'web.route_status_waf_bot': 'WAF / bot score shift',
  'web.client_cluster_route': 'Client route anomaly',
  'web.route_method': 'HTTP method',
  // Network & DNS
  'network.host_destination': 'Destination',
  'network.host_bytes_out': 'Outbound bytes spike',
  'network.domain_subdomain_cardinality': 'Subdomain fan-out',
  'network.host_internal_lateral': 'Internal lateral / IMDS',
  'network.process_destination': 'Process → destination',
  'network.host_external_port': 'External port',
  'network.host_dst_port': 'Destination port',
  'dns.host_nxdomain_novel': 'Obscure NXDOMAIN probe',
  'dns.host_rare_query_type': 'Rare DNS record type',
  // File & Registry
  'file.host_sensitive_or_burst': 'Sensitive file / burst',
  'registry.host_persistence': 'Persistence key / task',
};

export function humanRelationLabel(relation: string): string {
  const key = relation.trim().toLowerCase();
  if (RELATION_LABELS[key]) return RELATION_LABELS[key];
  if (key.startsWith('custom.')) {
    const slug = key.slice('custom.'.length).replace(/_/g, ' ').trim();
    if (!slug) return 'Custom baseline';
    return slug.charAt(0).toUpperCase() + slug.slice(1);
  }
  const tail = key.includes('.') ? key.slice(key.indexOf('.') + 1) : key;
  return tail.replace(/_/g, ' ');
}

export function definitionModeLabel(mode: string): string {
  switch (mode) {
    case 'categorical':
      return 'categorical';
    case 'rate_burst':
      return 'rate burst';
    case 'volume':
      return 'volume';
    case 'cardinality':
      return 'cardinality';
    default:
      return mode.replace(/_/g, ' ');
  }
}

export function definitionOriginLabel(origin: string): string {
  switch (origin) {
    case 'builtin':
      return 'built-in';
    case 'channel':
      return 'pack';
    case 'custom':
      return 'custom';
    default:
      return origin;
  }
}

/** Clean up raw backend titles like `Privileged process deviation on host (process.host_cmdline_skeleton)`. */
export function formatEpisodeTitle(title: string): string {
  return title.replace(/\s*\([a-z0-9_]+\.[a-z0-9_]+\)\s*$/i, '').trim();
}

function lowercaseFamilyAfterPrivileged(label: string): string {
  if (!label) return label;
  if (/^[A-Z]{2,}\b/.test(label)) return label;
  return label.charAt(0).toLowerCase() + label.slice(1);
}

/**
 * Format a concise human-readable unusual label for the calm Episodes table & inspector:
 * - `Web-to-EDR RCE on web-shop-07 <- shop.corp.example/...` -> `Web-to-EDR RCE`
 * - `Web-to-Host SSRF/OOB on web-pay-03 <- ...` -> `Web-to-host SSRF/OOB`
 * - `Privileged cloud_iam deviation on backup (cloud.privileged_op)` -> `Privileged cloud & IAM`
 * - `web_api deviation on portal... (web.route_rate)` -> `Web & API`
 * - Bespoke / custom titles are preserved cleanly without trailing `(relation)`.
 */
export function formatUnusualLabel(
  episode: Pick<BaselineEpisodeSummary, 'title' | 'families' | 'privileged'>,
): string {
  const withoutRel = formatEpisodeTitle(episode.title);
  const withoutRoute = withoutRel.replace(/\s*(?:<-|←)\s*.*$/, '').trim();

  const webChainMatch = withoutRoute.match(/^(Web-to-(?:EDR|Host)[^]*?)\s+on\s+/i);
  if (webChainMatch) {
    return webChainMatch[1].trim().replace(/^Web-to-Host\b/i, 'Web-to-host');
  }

  const devMatch = withoutRoute.match(/^(Privileged\s+)?(.+?)\s+deviations?\s+on\s+/i);
  if (devMatch) {
    const isPriv = Boolean(devMatch[1]);
    const rawParts = devMatch[2]
      .split(/\s*\+\s*/)
      .map((p) => p.trim())
      .filter(Boolean);
    const formattedParts = rawParts.map((part) => {
      const lower = part.toLowerCase();
      if (lower === 'behavior') return 'Behavior';
      const mapped = FAMILY_LABELS[lower];
      if (mapped) return mapped;
      const cleaned = part.replace(/_/g, ' ');
      return cleaned.charAt(0).toUpperCase() + cleaned.slice(1);
    });
    if (formattedParts.length > 0) {
      if (isPriv) {
        return `Privileged ${formattedParts.map(lowercaseFamilyAfterPrivileged).join(', ')}`;
      }
      return formattedParts.join(', ');
    }
  }

  if (withoutRoute) return withoutRoute;

  const fallbackFamilies = episode.families.map(familyLabel);
  if (fallbackFamilies.length > 0) {
    return episode.privileged
      ? `Privileged ${fallbackFamilies.map(lowercaseFamilyAfterPrivileged).join(', ')}`
      : fallbackFamilies.join(', ');
  }
  return episode.privileged ? 'Privileged behavior' : 'Unusual behavior';
}

export function formatEpisodeStatusLabel(
  episode: Pick<BaselineEpisodeSummary, 'status' | 'autoSuppressedByAi' | 'triageVerdict'>,
): string {
  if (episode.autoSuppressedByAi || episode.triageVerdict === 'auto_suppressed') {
    return 'Auto-handled';
  }
  switch (episode.status) {
    case 'open':
      return 'Open';
    case 'triaging':
      return 'Triaging';
    case 'annotated':
      return 'Annotated';
    case 'escalated':
      return 'Escalated';
    case 'dismissed':
      return 'Dismissed';
    case 'resolved':
      return 'Resolved';
    default: {
      const s = String(episode.status);
      return s ? s.charAt(0).toUpperCase() + s.slice(1) : 'Open';
    }
  }
}

export function formatBaselineCoverageSummary(
  coverage: string | null | undefined,
  activeDays?: number,
): string {
  const normalized = normalizeCoverage(coverage, activeDays);
  if (normalized === 'none') return 'No history';
  const days = activeDays != null ? `${activeDays} ${activeDays === 1 ? 'day' : 'days'}` : null;
  if (normalized === 'thin') return days ? `${days} (thin)` : 'Thin';
  if (normalized === 'warming') return days ? `${days} (warming)` : 'Warming';
  return days ?? 'Established';
}

export function formatBenignChecksLabel(
  checks: BaselineEpisodeSummary['benignChecks'],
): string {
  if (!checks || checks.length === 0) return 'Pending';
  const confirmed = checks.filter((c) => c.outcome === 'confirmed').length;
  const refuted = checks.filter((c) => c.outcome === 'refuted').length;
  if (confirmed > 0) return confirmed === 1 ? 'Explained' : `Explained (${confirmed})`;
  if (refuted > 0) return 'Unexplained';
  return 'Pending';
}

export function formatFrontDoorTier(tier: string): string {
  switch (tier) {
    case 'exact_trace_or_lb':
      return 'Exact trace / LB';
    case 'timeseries_phase_lock_ip':
      return 'Phase-locked';
    case 'timeseries_phase_lock_route':
      return 'Route phase-locked';
    case 'single_shot_causal':
      return 'Causal match';
    default:
      return tier.replace(/_/g, ' ');
  }
}

export function formatSurpriseNumber(bits: number | null | undefined): string {
  if (typeof bits !== 'number' || !Number.isFinite(bits)) return '-';
  return bits.toFixed(1);
}

export function formatSurpriseBits(bits: number | null | undefined): string {
  if (typeof bits !== 'number' || !Number.isFinite(bits)) return '-';
  return `${bits.toFixed(1)}b`;
}

export function formatMetric(v: number | null | undefined): string {
  if (typeof v !== 'number' || !Number.isFinite(v)) return '-';
  if (Math.abs(v) >= 1000) return v.toLocaleString(undefined, { maximumFractionDigits: 1 });
  if (Math.abs(v) >= 10) return v.toFixed(1);
  if (Number.isInteger(v)) return String(v);
  return v.toFixed(2);
}

export function formatPct(ratio: number | null | undefined): string {
  if (typeof ratio !== 'number' || !Number.isFinite(ratio)) return '-';
  return `${(ratio * 100).toFixed(1)}%`;
}

export function decodeMethodMask(mask: number): string[] {
  if (!Number.isFinite(mask) || mask <= 0) return [];
  const methods: string[] = [];
  for (const [bit, name] of HTTP_METHODS) {
    if ((mask & bit) !== 0) methods.push(name);
  }
  return methods;
}

/** Build `/search#...` URL querying `dataset=deviations` for an episode's subject. */
export function buildDeviationSearchUrl(
  episode: Pick<BaselineEpisodeSummary, 'primarySubject' | 'families'>,
): string {
  const rawQuery = withDatasetPrefix(
    nplExactEquals('deviation.subject', episode.primarySubject),
    'deviations',
  );
  const params = new URLSearchParams();
  params.set('q', rawQuery);
  return `/search#${params.toString()}`;
}

/** Build `/search#...` URL opening raw exemplar events (by metadata.uid when present, else subject). */
export function buildExemplarSearchUrl(
  exemplarUids: string[],
  fallbackSubject: string,
): string {
  const uniqueUids = Array.from(new Set(exemplarUids.filter(Boolean))).slice(0, 20);
  const query =
    uniqueUids.length > 0
      ? uniqueUids.map((uid) => nplExactEquals('metadata.uid', uid)).join(' OR ')
      : `(${nplExactEquals('actor.user.name', fallbackSubject)} OR ${nplExactEquals('user.name', fallbackSubject)} OR ${nplExactEquals('device.hostname', fallbackSubject)} OR ${nplExactEquals('src_endpoint.ip', fallbackSubject)})`;
  const params = new URLSearchParams();
  params.set('q', query);
  return `/search#${params.toString()}`;
}

/** Build `/rules/editor/new?...` URL pre-filled with measurement-only deviations rule query. */
export function buildDeviationsRuleEditorUrl(opts: {
  title: string;
  query: string;
  baselineVersion: number;
  description?: string;
}): string {
  const params = new URLSearchParams();
  params.set('dataset', 'deviations');
  params.set('baselineVersion', String(opts.baselineVersion));
  const slug = toSnakeCase(opts.title) || 'behavioral_deviation_rule';
  params.set('name', slug.slice(0, 64));
  params.set('query', opts.query);
  if (opts.description) params.set('description', opts.description);
  return `/rules/editor/new?${params.toString()}`;
}

// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Reusable Coverage Planner data model (NAN-6152).
 *
 * Strictly reflects a tenant's actual onboarded log sources (and, in SIEM
 * Migration, the actual feeds tracked in their migration/onboarding plan).
 * Uses platform-aware ATT&CK v19.1 STIX source reach for recognized source
 * types so cross-platform data components (like Process Creation) never
 * inflate a Linux feed's count with Windows-only techniques, and falls back
 * to exact `/api/mitre/coverage` `source_types` / rule `source` matching for
 * custom parsers or techniques outside the bundled catalog.
 */

import {
  CANONICAL_PLANNER_SOURCES,
  CANONICAL_TACTICS,
  CANONICAL_TECHNIQUE_ROWS,
  type CanonicalPlannerSource,
  type PlannerSourceId,
} from './attack-catalog';
import { TACTIC_ORDER } from '@/lib/mitre-tactics';
import type { TacticCoverage, TechniqueCoverage } from './types';

export type { PlannerSourceId };

export const PLANNER_SOURCES: readonly CanonicalPlannerSource[] = CANONICAL_PLANNER_SOURCES;

const SOURCE_BY_ID = new Map<PlannerSourceId, CanonicalPlannerSource>(
  CANONICAL_PLANNER_SOURCES.map((s) => [s.id, s]),
);

const TACTIC_SHORT_BY_ID = new Map<string, string>(
  CANONICAL_TACTICS.map((t) => [t.id, t.shortName]),
);

const CANONICAL_MASK_BY_TECHNIQUE_ID = new Map<string, number>(
  CANONICAL_TECHNIQUE_ROWS.map((r) => [r[0], r[3]]),
);

/** Default nano log-source key for onboarding links when a group ID is given. */
const DEFAULT_ONBOARDING_KEY: Readonly<Record<PlannerSourceId, string>> = {
  win: 'windows_security',
  sysmon: 'windows_sysmon',
  ps: 'windows_powershell',
  auditd: 'linux_auditd',
  linux: 'linux_syslog',
  mac: 'macos_unified',
  net: 'zeek',
  netdev: 'palo_alto_firewall',
  aws: 'aws_cloudtrail',
  m365: 'o365',
  azure: 'azure_ad',
  gcp: 'gcp_audit',
  esxi: 'vmware_esxi',
  k8s: 'kubernetes_audit',
  saas: 'okta',
};

export function defaultNanoSourceKeyForGroup(id: PlannerSourceId): string {
  return DEFAULT_ONBOARDING_KEY[id];
}

/** Exact aliases from nano `source_type` / onboarding `sourceKey` to ATT&CK source groups. */
const EXACT_SOURCE_MAP: Readonly<Record<string, readonly PlannerSourceId[]>> = {
  windows_event_log: ['win'],
  windows_event: ['win'],
  windows_security: ['win'],
  windows_system: ['win'],
  windows_ad: ['win'],
  wineventlog: ['win'],
  winlogbeat: ['win'],
  active_directory: ['win'],
  windows_sysmon: ['sysmon'],
  microsoft_sysmon__json_: ['sysmon'],
  sysmon: ['sysmon'],
  microsoft_defender_for_endpoint: ['sysmon'],
  crowdstrike_fdr: ['sysmon'],
  crowdstrike: ['sysmon'],
  sentinelone: ['sysmon'],
  windows_powershell: ['ps'],
  powershell: ['ps'],
  powershell_operational: ['ps'],
  linux_auditd: ['auditd'],
  auditd: ['auditd'],
  linux_syslog: ['linux'],
  syslog: ['linux'],
  sshd: ['linux'],
  linux_auth: ['linux'],
  osquery: ['linux'],
  rsyslog: ['linux'],
  journald: ['linux'],
  macos_unified: ['mac'],
  macos: ['mac'],
  macos_esf: ['mac'],
  jamf: ['mac'],
  netflow: ['net'],
  zeek: ['net'],
  zeek_conn: ['net'],
  zeek_dns: ['net'],
  zeek_http: ['net'],
  zeek_ssl: ['net'],
  zeek_smb: ['net'],
  suricata: ['net'],
  dns: ['net'],
  squid_proxy: ['net'],
  conduit_mitm_proxy: ['net'],
  vpc_flow: ['net'],
  aws_vpc_flow: ['net'],
  palo_alto_firewall: ['netdev'],
  palo_alto: ['netdev'],
  pan_os: ['netdev'],
  fortinet: ['netdev'],
  fortigate: ['netdev'],
  cisco_asa: ['netdev'],
  cisco_ios: ['netdev'],
  cisco_ftd: ['netdev'],
  checkpoint: ['netdev'],
  juniper: ['netdev'],
  pfsense: ['netdev'],
  network_firewall: ['netdev'],
  aws_cloudtrail: ['aws'],
  cloudtrail: ['aws'],
  aws_guardduty: ['aws'],
  aws_waf: ['aws'],
  aws_s3_access: ['aws'],
  aws_iam: ['aws'],
  microsoft_365: ['m365'],
  o365: ['m365'],
  m365: ['m365'],
  office365: ['m365'],
  exchange_online: ['m365'],
  sharepoint: ['m365'],
  azure_ad: ['azure'],
  entra_id: ['azure'],
  microsoft_entra: ['azure'],
  azure_activity: ['azure'],
  azure_signin: ['azure'],
  azure_audit: ['azure'],
  gcp_audit: ['gcp'],
  gcp_cloud_audit: ['gcp'],
  google_cloud_audit: ['gcp'],
  gcp_vpc_flow: ['gcp', 'net'],
  vmware_esxi: ['esxi'],
  esxi: ['esxi'],
  vsphere: ['esxi'],
  vcenter: ['esxi'],
  kubernetes_audit: ['k8s'],
  kubernetes: ['k8s'],
  k8s_audit: ['k8s'],
  k8s: ['k8s'],
  eks_audit: ['k8s'],
  gke_audit: ['k8s'],
  aks_audit: ['k8s'],
  docker: ['k8s'],
  okta: ['saas'],
  okta_system_log: ['saas'],
  github_audit: ['saas'],
  google_workspace: ['saas'],
  gworkspace: ['saas'],
  slack_audit: ['saas'],
  salesforce: ['saas'],
  duo: ['saas'],
  ping_identity: ['saas'],
  onelogin: ['saas'],
};

/**
 * Map a nano `source_type` or migration `sourceKey` string to zero or more
 * platform-aware ATT&CK source groups.
 */
export function mapSourceTypeToPlannerGroups(raw: string | null | undefined): PlannerSourceId[] {
  if (!raw) return [];
  const norm = raw.trim().toLowerCase().replace(/[\s-]+/g, '_');
  if (!norm) return [];

  if (SOURCE_BY_ID.has(norm as PlannerSourceId)) {
    return [norm as PlannerSourceId];
  }
  const exact = EXACT_SOURCE_MAP[norm];
  if (exact) return [...exact];

  const matched = new Set<PlannerSourceId>();
  if (
    norm.includes('sysmon') ||
    norm.includes('defender_for_endpoint') ||
    norm.includes('crowdstrike') ||
    norm.includes('sentinelone')
  ) {
    matched.add('sysmon');
  }
  if (norm.includes('powershell')) {
    matched.add('ps');
  }
  if (
    (norm.includes('windows') || norm.includes('winevent') || norm.includes('active_directory')) &&
    !matched.has('sysmon') &&
    !matched.has('ps')
  ) {
    matched.add('win');
  }
  if (norm.includes('auditd')) {
    matched.add('auditd');
  }
  if (
    norm.includes('syslog') ||
    norm.includes('osquery') ||
    norm.includes('sshd') ||
    norm.includes('journald') ||
    norm.includes('linux_auth')
  ) {
    matched.add('linux');
  }
  if (norm.includes('macos') || norm.includes('darwin') || norm.includes('jamf')) {
    matched.add('mac');
  }
  if (
    norm.includes('zeek') ||
    norm.includes('netflow') ||
    norm.includes('suricata') ||
    norm.includes('proxy') ||
    norm.includes('vpc_flow') ||
    norm === 'dns' ||
    norm.endsWith('_dns')
  ) {
    matched.add('net');
  }
  if (
    norm.includes('firewall') ||
    norm.includes('palo_alto') ||
    norm.includes('forti') ||
    norm.includes('cisco') ||
    norm.includes('juniper') ||
    norm.includes('checkpoint')
  ) {
    matched.add('netdev');
  }
  if (norm.includes('cloudtrail') || norm.includes('aws_')) {
    matched.add('aws');
  }
  if (
    norm.includes('o365') ||
    norm.includes('m365') ||
    norm.includes('microsoft_365') ||
    norm.includes('office365') ||
    norm.includes('exchange') ||
    norm.includes('sharepoint')
  ) {
    matched.add('m365');
  }
  if (norm.includes('azure') || norm.includes('entra')) {
    matched.add('azure');
  }
  if (norm.includes('gcp') || norm.includes('google_cloud')) {
    matched.add('gcp');
  }
  if (
    norm.includes('esxi') ||
    norm.includes('vmware') ||
    norm.includes('vsphere') ||
    norm.includes('vcenter')
  ) {
    matched.add('esxi');
  }
  if (
    norm.includes('kube') ||
    norm.includes('k8s') ||
    norm.includes('docker') ||
    norm.includes('containerd')
  ) {
    matched.add('k8s');
  }
  if (
    norm.includes('okta') ||
    norm.includes('github') ||
    norm.includes('workspace') ||
    norm.includes('slack') ||
    norm.includes('salesforce') ||
    norm.includes('saas')
  ) {
    matched.add('saas');
  }

  return [...matched];
}

export function plannerBitmaskForGroups(ids: Iterable<PlannerSourceId>): number {
  let mask = 0;
  for (const id of ids) {
    const src = SOURCE_BY_ID.get(id);
    if (src) mask |= src.bitMask;
  }
  return mask;
}

export function plannerGroupsFromSourceTypes(sourceTypes: Iterable<string>): Set<PlannerSourceId> {
  const out = new Set<PlannerSourceId>();
  for (const st of sourceTypes) {
    for (const group of mapSourceTypeToPlannerGroups(st)) {
      out.add(group);
    }
  }
  return out;
}

const TECHNIQUE_ID_RE = /\b(T\d{4}(?:\.\d{3})?)\b/gi;

/** Extract normalized uppercase ATT&CK technique IDs (e.g. `T1059.001`) from strings. */
export function extractTechniqueIds(values: Iterable<string | null | undefined>): Set<string> {
  const out = new Set<string>();
  for (const value of values) {
    if (!value) continue;
    const matches = value.matchAll(TECHNIQUE_ID_RE);
    for (const m of matches) {
      out.add(m[1].toUpperCase());
    }
  }
  return out;
}

/**
 * Human-readable display name for a raw `source_type` or onboarding key
 * (e.g. `windows_sysmon` -> `Windows Sysmon`, `okta` -> `Okta`).
 */
export function formatFeedKeyName(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return raw;
  const norm = trimmed.toLowerCase().replace(/[\s-]+/g, '_');
  const known: Record<string, string> = {
    windows_sysmon: 'Windows Sysmon',
    microsoft_sysmon__json_: 'Windows Sysmon',
    windows_event_log: 'Windows Event Log',
    windows_event: 'Windows Event Log',
    windows_security: 'Windows Security',
    windows_powershell: 'Windows PowerShell',
    linux_auditd: 'Linux auditd',
    linux_syslog: 'Linux syslog',
    macos_unified: 'macOS unified log',
    aws_cloudtrail: 'AWS CloudTrail',
    microsoft_365: 'Microsoft 365',
    o365: 'Microsoft 365',
    azure_ad: 'Microsoft Entra ID',
    entra_id: 'Microsoft Entra ID',
    gcp_audit: 'Google Cloud Audit',
    kubernetes_audit: 'Kubernetes audit',
    okta: 'Okta',
    zeek: 'Zeek',
    palo_alto_firewall: 'Palo Alto Firewall',
    vmware_esxi: 'VMware ESXi',
  };
  if (known[norm]) return known[norm];
  return trimmed
    .replace(/[_-]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

export type PlannerFeedOrigin = 'onboarded' | 'onboarding';

export interface PlannerFeedInput {
  /** Stable identifier (e.g. log source UUID or `onboarding:<sourceKey>`). */
  id: string;
  /** Real display name of the feed in nano or the onboarding tracker. */
  name: string;
  /** Exact nano `source_type` or onboarding `sourceKey`. */
  sourceType: string;
  /** Whether the feed is already onboarded in nano or actively being onboarded. */
  origin: PlannerFeedOrigin;
  /** Optional status label shown on the row (defaults to `Onboarded` or `Onboarding`). */
  statusLabel?: string;
}

export interface TenantLogSourceLike {
  id: string;
  name: string;
  source_type: string;
  enabled: boolean;
  deployed: boolean;
}

export interface TenantOnboardingItemLike {
  sourceKey: string;
  displayName?: string | null;
  status: string;
  linkedLogSourceId?: string | null;
  telemetry?: { state?: string | null } | null;
}

/**
 * Build the deduplicated list of a tenant's actual feeds from live onboarded
 * log sources (`GET /api/log-sources`), in-progress onboarding items
 * (`GET /api/source-onboarding`), and optional SIEM Migration required keys.
 */
export function buildTenantFeeds({
  logSources = [],
  onboardingItems = [],
  extraOnboardingSourceKeys = [],
}: {
  logSources?: readonly TenantLogSourceLike[];
  onboardingItems?: readonly TenantOnboardingItemLike[];
  extraOnboardingSourceKeys?: readonly string[];
}): PlannerFeedInput[] {
  const feeds: PlannerFeedInput[] = [];
  const seenLogSourceIds = new Set<string>();
  const onboardedTypes = new Set<string>();
  const seenOnboardingKeys = new Set<string>();

  for (const src of logSources) {
    if (!src.enabled || !src.deployed || !src.source_type?.trim()) continue;
    const st = src.source_type.trim();
    const stLower = st.toLowerCase();
    seenLogSourceIds.add(src.id);
    onboardedTypes.add(stLower);
    feeds.push({
      id: src.id,
      name: src.name?.trim() || formatFeedKeyName(st),
      sourceType: st,
      origin: 'onboarded',
      statusLabel: 'Onboarded',
    });
  }

  for (const item of onboardingItems) {
    const key = item.sourceKey?.trim();
    if (!key) continue;
    const keyLower = key.toLowerCase();
    if (item.linkedLogSourceId && seenLogSourceIds.has(item.linkedLogSourceId)) continue;
    if (onboardedTypes.has(keyLower)) continue;

    const isFlowingOrConnected =
      item.telemetry?.state === 'flowing' ||
      item.status === 'connected' ||
      item.status === 'verified' ||
      item.status === 'completed';

    if (isFlowingOrConnected) {
      onboardedTypes.add(keyLower);
      feeds.push({
        id: `onboarding:${keyLower}`,
        name: item.displayName?.trim() || formatFeedKeyName(key),
        sourceType: key,
        origin: 'onboarded',
        statusLabel: 'Onboarded',
      });
    } else if (!seenOnboardingKeys.has(keyLower)) {
      seenOnboardingKeys.add(keyLower);
      feeds.push({
        id: `onboarding:${keyLower}`,
        name: item.displayName?.trim() || formatFeedKeyName(key),
        sourceType: key,
        origin: 'onboarding',
        statusLabel: 'Onboarding',
      });
    }
  }

  for (const rawKey of extraOnboardingSourceKeys) {
    const key = rawKey?.trim();
    if (!key) continue;
    const keyLower = key.toLowerCase();
    if (onboardedTypes.has(keyLower) || seenOnboardingKeys.has(keyLower)) continue;
    seenOnboardingKeys.add(keyLower);
    feeds.push({
      id: `onboarding:${keyLower}`,
      name: formatFeedKeyName(key),
      sourceType: key,
      origin: 'onboarding',
      statusLabel: 'Onboarding',
    });
  }

  return feeds;
}

export interface MatchedTenantFeed {
  id: string;
  name: string;
  sourceType: string;
  origin: PlannerFeedOrigin;
  statusLabel: string;
}

function liveTechToInternal(t: TechniqueCoverage): InternalTech {
  const reportedSourceTypes = new Set<string>();
  let reportedGroupMask = 0;
  for (const ds of t.data_sources ?? []) {
    for (const st of ds.source_types ?? []) {
      const lower = st.trim().toLowerCase();
      if (!lower) continue;
      reportedSourceTypes.add(lower);
      for (const g of mapSourceTypeToPlannerGroups(lower)) {
        const entry = SOURCE_BY_ID.get(g);
        if (entry) reportedGroupMask |= entry.bitMask;
      }
    }
  }
  for (const rule of t.rules ?? []) {
    if (rule.source) {
      reportedSourceTypes.add(rule.source.trim().toLowerCase());
    }
  }
  const canonical = CANONICAL_MASK_BY_TECHNIQUE_ID.get(t.technique_id);
  return {
    id: t.technique_id,
    name: t.technique_name,
    tacticIds: t.tactic_ids,
    canonicalMask: canonical !== undefined ? canonical : null,
    reportedSourceTypes,
    reportedGroupMask,
  };
}

/**
 * Return ONLY the tenant's actual onboarded or onboarding feeds that observe at
 * least one technique in `family`. Onboarded feeds appear before onboarding
 * feeds. Never fabricates generic un-onboarded feeds.
 */
export function matchingFeedsForFamily(
  family: readonly TechniqueCoverage[],
  feeds: readonly PlannerFeedInput[],
): MatchedTenantFeed[] {
  if (family.length === 0 || feeds.length === 0) return [];
  const internalTechs = family.map(liveTechToInternal);
  const matched: MatchedTenantFeed[] = [];

  for (const feed of feeds) {
    const sourceTypeLower = feed.sourceType.trim().toLowerCase();
    const groups = mapSourceTypeToPlannerGroups(sourceTypeLower);
    const groupMask = plannerBitmaskForGroups(groups);
    const seesAny = internalTechs.some((t) => feedSeesTechnique(t, sourceTypeLower, groupMask));
    if (seesAny) {
      matched.push({
        id: feed.id,
        name: feed.name,
        sourceType: feed.sourceType,
        origin: feed.origin,
        statusLabel: feed.statusLabel ?? (feed.origin === 'onboarded' ? 'Onboarded' : 'Onboarding'),
      });
    }
  }

  return matched.sort(
    (a, b) =>
      (a.origin === b.origin ? 0 : a.origin === 'onboarded' ? -1 : 1) ||
      a.name.localeCompare(b.name),
  );
}

/**
 * Return ONLY the tenant's actual onboarded or onboarding feeds whose
 * `sourceType` matches a data component's reported `sourceTypes`.
 */
export function matchingFeedsForSourceTypes(
  componentSourceTypes: readonly string[],
  feeds: readonly PlannerFeedInput[],
): MatchedTenantFeed[] {
  if (componentSourceTypes.length === 0 || feeds.length === 0) return [];
  const exactSet = new Set(componentSourceTypes.map((s) => s.trim().toLowerCase()).filter(Boolean));
  const groupSet = plannerGroupsFromSourceTypes(exactSet);
  const matched: MatchedTenantFeed[] = [];

  for (const feed of feeds) {
    const lower = feed.sourceType.trim().toLowerCase();
    if (!lower) continue;
    const directHit = exactSet.has(lower);
    const groupHit =
      !directHit && mapSourceTypeToPlannerGroups(lower).some((g) => groupSet.has(g));
    if (directHit || groupHit) {
      matched.push({
        id: feed.id,
        name: feed.name,
        sourceType: feed.sourceType,
        origin: feed.origin,
        statusLabel: feed.statusLabel ?? (feed.origin === 'onboarded' ? 'Onboarded' : 'Onboarding'),
      });
    }
  }

  return matched.sort(
    (a, b) =>
      (a.origin === b.origin ? 0 : a.origin === 'onboarded' ? -1 : 1) ||
      a.name.localeCompare(b.name),
  );
}

export type PlannerSquareStatus = 'covered' | 'visible' | 'hovered' | 'blind';

export interface PlannerSquare {
  id: string;
  name: string;
  status: PlannerSquareStatus;
  tooltip: string;
}

export interface PlannerTacticColumn {
  id: string;
  name: string;
  shortName: string;
  visibleCount: number;
  coveredCount: number;
  totalCount: number;
  cells: PlannerSquare[];
}

export interface PlannerFeedRow {
  id: string;
  name: string;
  sourceType: string;
  origin: PlannerFeedOrigin;
  statusLabel: string;
  checked: boolean;
  /** Total ATT&CK techniques visible from this feed (platform-aware). */
  totalReach: number;
  /**
   * For checked feeds: techniques uniquely seen by this feed (or total reach when highlighted).
   * For unchecked feeds: marginal new techniques enabling this feed would add.
   */
  marginalAdd: number;
  alreadyVisible: number;
  barExistingPct: number;
  barNewPct: number;
  onboardingSourceKey: string;
}

export interface CoveragePlannerModel {
  totalTechniques: number;
  visibleCount: number;
  coveredByRulesCount: number;
  onboardedCount: number;
  onboardingCount: number;
  selectedOnboardedCount: number;
  selectedOnboardingCount: number;
  feeds: PlannerFeedRow[];
  tactics: PlannerTacticColumn[];
}

export interface BuildCoveragePlannerInput {
  coverageTechniques?: readonly TechniqueCoverage[];
  coverageTactics?: readonly TacticCoverage[];
  /** Tenant's actual onboarded feeds (and migrating feeds in SIEM Migration). */
  feeds: readonly PlannerFeedInput[];
  /** Currently checked feed IDs. When omitted, defaults to all `onboarded` feeds. */
  selectedFeedIds?: ReadonlySet<string>;
  /** Technique IDs covered by live/migrated detection rules. */
  coveredTechniqueIds?: ReadonlySet<string>;
  /** Currently hovered/focused feed ID for amber highlight preview on the waffle grid. */
  hoveredFeedId?: string | null;
}

interface InternalTech {
  id: string;
  name: string;
  tacticIds: string[];
  /** Platform-aware STIX source-group bitmask when known (`null` if not in bundled catalog). */
  canonicalMask: number | null;
  /** Lowercased exact `source_type` values reported by `/api/mitre/coverage` data_sources + rules. */
  reportedSourceTypes: Set<string>;
  /** Canonical group bitmask derived from `/api/mitre/coverage` (used ONLY when `canonicalMask === null`). */
  reportedGroupMask: number;
}

function tacticRank(id: string): number {
  const idx = TACTIC_ORDER.indexOf(id);
  return idx === -1 ? TACTIC_ORDER.length : idx;
}

function shortTacticName(id: string, fullName: string): string {
  const known = TACTIC_SHORT_BY_ID.get(id);
  if (known) return known;
  return fullName.length > 10 ? fullName.slice(0, 10) : fullName;
}

/**
 * Determine whether a specific tenant feed sees technique `tech`.
 *
 * 1. If the technique exists in the platform-aware ATT&CK STIX catalog AND the
 *    feed's `sourceType` maps to canonical STIX source group(s), evaluate
 *    strictly against the platform-aware STIX bitmask. This prevents
 *    un-OS-filtered backend data components (such as Process Creation mapping
 *    to `linux_auditd`) from inflating Linux feeds with Windows-only techniques.
 * 2. Otherwise (custom parser with no canonical group, or a technique outside
 *    the bundled STIX table), match directly against exact `source_types` from
 *    `/api/mitre/coverage` (or fallback group mask when the technique isn't in
 *    the bundled catalog).
 */
function feedSeesTechnique(
  tech: InternalTech,
  feedSourceTypeLower: string,
  feedGroupMask: number,
): boolean {
  if (tech.canonicalMask !== null && feedGroupMask !== 0) {
    return (tech.canonicalMask & feedGroupMask) !== 0;
  }
  if (tech.reportedSourceTypes.has(feedSourceTypeLower)) {
    return true;
  }
  if (tech.canonicalMask === null && feedGroupMask !== 0) {
    return (tech.reportedGroupMask & feedGroupMask) !== 0;
  }
  return false;
}

function squareTooltip(
  id: string,
  name: string,
  status: PlannerSquareStatus,
  hoveredFeed: { name: string; checked: boolean } | null,
): string {
  switch (status) {
    case 'covered':
      return `${id} ${name} (covered by rule)`;
    case 'visible':
      return `${id} ${name} (visible via telemetry)`;
    case 'hovered':
      if (!hoveredFeed) return `${id} ${name} (highlighted feed)`;
      return hoveredFeed.checked
        ? `${id} ${name} (seen by ${hoveredFeed.name})`
        : `${id} ${name} (added by ${hoveredFeed.name})`;
    case 'blind':
    default:
      return `${id} ${name} (blind)`;
  }
}

export function buildCoveragePlannerModel({
  coverageTechniques,
  coverageTactics,
  feeds,
  selectedFeedIds,
  coveredTechniqueIds,
  hoveredFeedId = null,
}: BuildCoveragePlannerInput): CoveragePlannerModel {
  const effectiveSelected =
    selectedFeedIds ??
    new Set(feeds.filter((f) => f.origin === 'onboarded').map((f) => f.id));

  const useLiveCatalog = Boolean(coverageTechniques && coverageTechniques.length > 0);
  const techniques: InternalTech[] = useLiveCatalog
    ? (coverageTechniques ?? []).map(liveTechToInternal)
    : CANONICAL_TECHNIQUE_ROWS.map(([id, name, tacIndices, mask]) => ({
        id,
        name,
        tacticIds: tacIndices
          .map((idx) => CANONICAL_TACTICS[idx]?.id)
          .filter((tid): tid is string => Boolean(tid)),
        canonicalMask: mask,
        reportedSourceTypes: new Set<string>(),
        reportedGroupMask: 0,
      }));

  const tacticDescriptors: Array<{ id: string; name: string; shortName: string }> =
    useLiveCatalog && coverageTactics && coverageTactics.length > 0
      ? [...coverageTactics]
          .sort(
            (a, b) =>
              tacticRank(a.tactic_id) - tacticRank(b.tactic_id) ||
              a.tactic_id.localeCompare(b.tactic_id),
          )
          .map((t) => ({
            id: t.tactic_id,
            name: t.tactic_name,
            shortName: shortTacticName(t.tactic_id, t.tactic_name),
          }))
      : CANONICAL_TACTICS.map((t) => ({
          id: t.id,
          name: t.name,
          shortName: t.shortName,
        }));

  // Combine explicitly passed coveredTechniqueIds with live rules on coverageTechniques.
  const coveredSet = new Set<string>(coveredTechniqueIds ?? []);
  if (coverageTechniques) {
    for (const tech of coverageTechniques) {
      const hasLive = (tech.rules ?? []).some((r) => {
        const m = r.mode.toLowerCase();
        return m === 'live' || m === 'alerting';
      });
      if (hasLive) coveredSet.add(tech.technique_id.toUpperCase());
    }
  }

  // Precompute technique visibility sets for each actual tenant feed.
  const preparedFeeds = feeds.map((feed) => {
    const sourceTypeLower = feed.sourceType.trim().toLowerCase();
    const groups = mapSourceTypeToPlannerGroups(sourceTypeLower);
    const groupMask = plannerBitmaskForGroups(groups);
    const seenTechs = new Set<string>();
    for (const t of techniques) {
      if (feedSeesTechnique(t, sourceTypeLower, groupMask)) {
        seenTechs.add(t.id);
      }
    }
    const checked = effectiveSelected.has(feed.id);
    return {
      feed,
      checked,
      seenTechs,
      onboardingSourceKey:
        sourceTypeLower || (groups[0] ? defaultNanoSourceKeyForGroup(groups[0]) : ''),
    };
  });

  // Union of all techniques visible across checked feeds.
  const selectedVisible = new Set<string>();
  for (const pf of preparedFeeds) {
    if (!pf.checked) continue;
    for (const tid of pf.seenTechs) {
      selectedVisible.add(tid);
    }
  }

  const hoveredPrepared = hoveredFeedId
    ? preparedFeeds.find((pf) => pf.feed.id === hoveredFeedId) ?? null
    : null;

  const rawRows = preparedFeeds.map((pf) => {
    const totalReach = pf.seenTechs.size;
    let marginalAdd = 0;
    if (!pf.checked) {
      for (const tid of pf.seenTechs) {
        if (!selectedVisible.has(tid)) marginalAdd += 1;
      }
    }
    return {
      id: pf.feed.id,
      name: pf.feed.name,
      sourceType: pf.feed.sourceType,
      origin: pf.feed.origin,
      statusLabel:
        pf.feed.statusLabel ?? (pf.feed.origin === 'onboarded' ? 'Onboarded' : 'Onboarding'),
      checked: pf.checked,
      totalReach,
      marginalAdd,
      alreadyVisible: pf.checked ? totalReach : totalReach - marginalAdd,
      onboardingSourceKey: pf.onboardingSourceKey,
    };
  });

  const maxReach = Math.max(1, ...rawRows.map((r) => r.totalReach));
  const withBars: PlannerFeedRow[] = rawRows.map((r) => ({
    ...r,
    barExistingPct: (r.alreadyVisible / maxReach) * 100,
    barNewPct: r.checked ? 0 : (r.marginalAdd / maxReach) * 100,
  }));

  // Onboarded feeds first (sorted by reach), then onboarding feeds (sorted by marginal gain).
  const onboardedRows = withBars
    .filter((r) => r.origin === 'onboarded')
    .sort((a, b) => b.totalReach - a.totalReach || a.name.localeCompare(b.name));
  const onboardingRows = withBars
    .filter((r) => r.origin === 'onboarding')
    .sort(
      (a, b) =>
        (a.checked === b.checked ? 0 : a.checked ? -1 : 1) ||
        b.marginalAdd - a.marginalAdd ||
        b.totalReach - a.totalReach ||
        a.name.localeCompare(b.name),
    );
  const orderedFeeds = [...onboardedRows, ...onboardingRows];

  let visibleCount = 0;
  let coveredByRulesCount = 0;
  for (const t of techniques) {
    if (selectedVisible.has(t.id)) visibleCount += 1;
    if (coveredSet.has(t.id.toUpperCase())) coveredByRulesCount += 1;
  }

  const byTactic = new Map<string, InternalTech[]>();
  for (const t of techniques) {
    for (const tid of t.tacticIds) {
      const list = byTactic.get(tid) ?? [];
      list.push(t);
      byTactic.set(tid, list);
    }
  }

  const hoveredMeta = hoveredPrepared
    ? { name: hoveredPrepared.feed.name, checked: hoveredPrepared.checked }
    : null;

  const tactics: PlannerTacticColumn[] = tacticDescriptors.map((td) => {
    const list = byTactic.get(td.id) ?? [];
    let vis = 0;
    let cov = 0;
    const cells: PlannerSquare[] = list.map((t) => {
      const isCovered = coveredSet.has(t.id.toUpperCase());
      const isVisible = selectedVisible.has(t.id);
      const seenByHovered = Boolean(hoveredPrepared?.seenTechs.has(t.id));
      const isHoveredHighlight = hoveredPrepared
        ? hoveredPrepared.checked
          ? seenByHovered
          : seenByHovered && !isVisible
        : false;

      if (isVisible) vis += 1;
      if (isCovered) cov += 1;

      const status: PlannerSquareStatus = isHoveredHighlight
        ? 'hovered'
        : isCovered
          ? 'covered'
          : isVisible
            ? 'visible'
            : 'blind';

      return {
        id: t.id,
        name: t.name,
        status,
        tooltip: squareTooltip(t.id, t.name, status, hoveredMeta),
      };
    });

    return {
      id: td.id,
      name: td.name,
      shortName: td.shortName,
      visibleCount: vis,
      coveredCount: cov,
      totalCount: list.length,
      cells,
    };
  });

  return {
    totalTechniques: techniques.length,
    visibleCount,
    coveredByRulesCount,
    onboardedCount: onboardedRows.length,
    onboardingCount: onboardingRows.length,
    selectedOnboardedCount: onboardedRows.filter((r) => r.checked).length,
    selectedOnboardingCount: onboardingRows.filter((r) => r.checked).length,
    feeds: orderedFeeds,
    tactics,
  };
}

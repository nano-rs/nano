// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Settings section registry — single source of truth for the Settings rail,
 * landing grid, breadcrumb, and search.
 *
 * Maps design-ref section IDs (`design-ref/shadcn/settings-data.jsx`) to the
 * actual app routes + permissions. Sections without a real route yet point at
 * a placeholder hash route under /settings — the shell renders a "coming soon"
 * card. As each section is ported, swap its `href` to the live route.
 *
 * The matchPrefixes array lets the rail light up across legacy URLs (e.g.
 * Access Control children at /settings/access-control/users/... still light up
 * the "Users" rail item even before the route is renamed).
 */

import type { ComponentType, SVGProps } from 'react';
import type { BuildEdition, Capabilities } from '@/hooks/use-capabilities';
import {
  Briefcase,
  Bell,
  // Webhook, — retired with the standalone webhooks rail item (folded into Notifications)
  Activity,
  TrendingUp,
  Gauge,
  Cloud,
  Database,
  Shield,
  ShieldCheck,
  FileCheck2,
  EyeOff,
  KeyRound,
  Users as UsersIcon,
  UserCog,
  MonitorSmartphone,
  ClipboardList,
  Inbox,
  ToggleLeft,
  Layers,
  Timer,
  Route,
  Boxes,
  Cpu,
  MessageSquare,
  Zap,
  Link2,
  Crosshair,
  ScrollText,
  Flag,
  Image as ImageIcon,
  Workflow,
  ArrowUpCircle,
  GitBranch,
  type LucideIcon,
} from 'lucide-react';
import { PivtIcon } from '@/components/icons/PivtIcon';

export type SettingsGroupId = 'admin' | 'workspace' | 'detection';

export interface SettingsSectionChild {
  id: string;
  label: string;
  href: string;
  matchPrefixes?: string[];
  /** ANY of these permissions grants access. */
  permissions?: string | string[];
  /** Build-time capability gate — hides the entry in open-core builds when off. */
  capability?: keyof Capabilities;
  icon?: LucideIcon | ComponentType<SVGProps<SVGSVGElement>>;
}

export interface SettingsSection {
  id: string;
  label: string;
  group: SettingsGroupId;
  icon: LucideIcon | ComponentType<SVGProps<SVGSVGElement>>;
  desc: string;
  /** Where to navigate when clicked. */
  href: string;
  /** Extra prefixes that should mark this rail item active. */
  matchPrefixes?: string[];
  /** ANY of these permissions grants access. Empty = visible to everyone. */
  permissions?: string | string[];
  /** Build-time capability gate — hides the section in open-core builds when off. */
  capability?: keyof Capabilities;
  /**
   * Hide this section from demo users (`demo_analyst`). Use when a section is
   * gated on a permission demo users hold for an unrelated reason — e.g. the AI
   * section keys on `settings:ai`, which demo users have only as a read-only
   * meloD-availability probe for natural-language search, not to view/manage AI
   * settings (NAN-1198). Backend access stays governed by `demo_guard`.
   */
  demoHidden?: boolean;
  /** Only show when the deployment runs in air-gapped mode (`system_config.air_gap`). */
  airgapOnly?: boolean;
  /**
   * Only show in the enterprise build, whatever the license admits. Unlike
   * `capability` (which a missing license switches off), this keeps entries
   * that fix the license itself reachable when nothing is licensed.
   */
  enterpriseOnly?: boolean;
  /**
   * Only show this section when the deployment is confirmed to run on ClickHouse
   * (`storage_engine === 'clickhouse'`). Fails closed while `/api/system/deployment`
   * is loading so `nano/spool` deployments never flicker ClickHouse-only settings
   * (e.g. standalone Agent Lane, which lives under Settings -> API Keys on nano/spool).
   */
  onlyOnClickHouse?: boolean;
  /**
   * Hide on platform-managed (hosted / Cloudflare) deployments and MSSP
   * customer enclaves (NAN-6458: self-hosted Enterprise only).
   */
  selfHostedOnly?: boolean;
  children?: SettingsSectionChild[];
}

export interface SectionVisibilityContext {
  capabilities: Capabilities;
  edition: BuildEdition;
  isDemoUser: boolean;
  isAirGap: boolean;
  /** Active storage engine (`"nanostore"` | `"clickhouse"`), or undefined when unknown. */
  storageEngine?: string;
  /** True when the deployment is platform-managed (`DEPLOYMENT_MODE=managed` or hosted edge). Fails closed unless strictly `false`. */
  isManaged?: boolean;
  /** True when running inside an MSSP customer enclave (`/t/<slug>`). */
  isMsspEnclave?: boolean;
  /** True when the license entitlement operator is platform-hosted. */
  isHostedOperator?: boolean;
  /** False when the current session/user is ineligible for self-upgrade controls (API key, tenant-limited, MSSP role, or non-admin). */
  isSelfUpgradeCallerEligible?: boolean;
  hasPermission: (p: string) => boolean;
  hasAnyPermission: (p: string[]) => boolean;
}

/** Build, deployment and permission gates for one Settings section. */
export function isSectionVisible(s: SettingsSection, ctx: SectionVisibilityContext): boolean {
  if (s.capability && !ctx.capabilities[s.capability]) return false;
  if (s.enterpriseOnly && ctx.edition !== 'enterprise') return false;
  if (s.onlyOnClickHouse && ctx.storageEngine !== 'clickhouse') return false;
  if (s.demoHidden && ctx.isDemoUser) return false;
  if (s.airgapOnly && !ctx.isAirGap) return false;
  if (
    s.selfHostedOnly &&
    (ctx.isManaged !== false ||
      ctx.isMsspEnclave === true ||
      ctx.isHostedOperator === true ||
      ctx.isSelfUpgradeCallerEligible === false)
  ) {
    return false;
  }
  return !s.permissions
    || (Array.isArray(s.permissions) ? ctx.hasAnyPermission(s.permissions) : ctx.hasPermission(s.permissions));
}

/** Build and permission gates for a Settings section child tab. */
export function isSectionChildVisible(
  c: SettingsSectionChild,
  ctx: Pick<SectionVisibilityContext, 'capabilities' | 'hasPermission' | 'hasAnyPermission'>,
): boolean {
  if (c.capability && !ctx.capabilities[c.capability]) return false;
  return !c.permissions
    || (Array.isArray(c.permissions) ? ctx.hasAnyPermission(c.permissions) : ctx.hasPermission(c.permissions));
}

/**
 * Who may open the /settings landing (App.tsx carries the same list as a
 * literal for the e2e RBAC parser; hunting-section.test.ts keeps them equal).
 * A role with none of these, such as hunts:view only (NAN-5850), enters the
 * Settings shell at the first section it can see instead.
 */
export const SETTINGS_LANDING_PERMISSIONS: readonly string[] = [
  'settings:view', 'settings:system', 'settings:ai', 'settings:ai_providers', 'settings:agent_models',
  'settings:retention', 'settings:webhooks', 'users:view', 'groups:view', 'roles:view', 'apikeys:view', 'audit:view',
];

/** Where "Settings" links point: the landing, or the first visible section for a role that cannot open it. */
export function settingsHomeHref(canOpenLanding: boolean, firstVisibleHref: string | undefined): string {
  return canOpenLanding || !firstVisibleHref ? '/settings' : firstVisibleHref;
}

export const SETTINGS_GROUPS: Array<{ id: SettingsGroupId; label: string; desc: string }> = [
  { id: 'admin', label: 'Administration', desc: 'Who can do what, and what the system records.' },
  { id: 'workspace', label: 'Workspace', desc: 'Product surfaces and how work flows through them.' },
  { id: 'detection', label: 'Detection & Search', desc: 'Tune how rules, scoring, and queries behave.' },
];

export const SETTINGS_SECTIONS: SettingsSection[] = [
  // ------- Administration -------
  {
    id: 'access',
    label: 'Access Control',
    group: 'admin',
    icon: Shield,
    desc: 'Users, groups, roles, API keys, sessions.',
    href: '/settings/access-control',
    matchPrefixes: ['/settings/access-control'],
    permissions: ['users:view', 'groups:view', 'roles:view', 'apikeys:view', 'sessions:admin'],
    children: [
      {
        id: 'access-users',
        label: 'Users',
        href: '/settings/access-control?tab=users',
        matchPrefixes: ['/settings/access-control/users'],
        permissions: 'users:view',
        icon: UsersIcon,
      },
      {
        id: 'access-groups',
        label: 'Groups',
        href: '/settings/access-control?tab=groups',
        matchPrefixes: ['/settings/access-control/groups'],
        permissions: 'groups:view',
        icon: UserCog,
      },
      {
        id: 'access-roles',
        label: 'Roles',
        href: '/settings/access-control?tab=roles',
        matchPrefixes: ['/settings/access-control/roles'],
        permissions: 'roles:view',
        icon: KeyRound,
      },
      {
        id: 'access-keys',
        label: 'API Keys',
        href: '/settings/access-control?tab=api-keys',
        matchPrefixes: ['/settings/access-control/api-keys'],
        permissions: 'apikeys:view',
        icon: KeyRound,
      },
      {
        id: 'access-sessions',
        label: 'Sessions',
        href: '/settings/access-control?tab=sessions',
        matchPrefixes: ['/settings/access-control/sessions'],
        permissions: 'sessions:admin',
        icon: MonitorSmartphone,
      },
    ],
  },
  {
    id: 'source-scopes',
    label: 'Source Visibility',
    group: 'admin',
    icon: EyeOff,
    desc: 'Restrict which groups can see events from a log source (metadata.log_source).',
    href: '/settings/source-scopes',
    matchPrefixes: ['/settings/source-scopes'],
    permissions: 'source_scopes:view',
  },
  {
    id: 'sso',
    label: 'Single Sign-On',
    group: 'admin',
    icon: KeyRound,
    desc: 'SAML / OIDC providers, JIT provisioning, group mapping.',
    href: '/settings/oidc',
    matchPrefixes: ['/settings/oidc'],
    permissions: 'settings:system',
    capability: 'sso',
  },
  {
    id: 'agentlane',
    label: 'Agent Lane',
    group: 'admin',
    icon: Route,
    desc: 'Read-only nPL & SQL Agent Lane for AI tools: switch, tokens, quotas, Skill Pack.',
    href: '/settings/agentlane',
    matchPrefixes: ['/settings/agentlane'],
    permissions: 'agentlane:manage',
    // NAN-5880: not `capability` — at the license hard stop the page shows its
    // Paused state, where tokens can still be revoked and the lane switched
    // off, so the entry stays reachable in the enterprise build.
    enterpriseOnly: true,
    // On nano/spool, Agent Lane is carved directly under Settings -> API Keys
    // with zero gateway/TLS/CIDR setup ceremony; keep /settings/agentlane alive
    // for bookmarks/legacy nal_* revocation, but only show the standalone nav
    // item once ClickHouse is confirmed (fail-closed while deployment flags load).
    onlyOnClickHouse: true,
  },
  {
    id: 'audit',
    label: 'Audit Log',
    group: 'admin',
    icon: ClipboardList,
    desc: 'Immutable audit of every configuration change.',
    href: '/settings/audit',
    permissions: 'audit:view',
  },
  {
    id: 'gdpr',
    label: 'GDPR & Compliance',
    group: 'admin',
    icon: ShieldCheck,
    desc: 'Submit and execute GDPR record anonymization requests for usernames, emails, and IPs.',
    href: '/settings/gdpr',
    permissions: 'gdpr:anonymize',
  },
  {
    // NAN-5382: Evidence Pack sits with GDPR & Compliance. A sibling rather than
    // a child, so `compliance:export` alone reaches it without `gdpr:anonymize`.
    // Licensed only (`complianceExport`): open builds and unlicensed enterprise
    // installs get no route target, nav entry or landing card for it.
    id: 'evidence-pack',
    label: 'Evidence Pack',
    group: 'admin',
    icon: FileCheck2,
    desc: 'Metadata-only compliance evidence export for an audit period (JSON, CSV, PDF).',
    href: '/settings/compliance/evidence-pack',
    matchPrefixes: ['/settings/compliance'],
    permissions: 'compliance:export',
    capability: 'complianceExport',
  },
  {
    id: 'license',
    label: 'License',
    group: 'admin',
    icon: KeyRound,
    desc: 'Install, renew, inspect, and recover the license.',
    href: '/settings/license',
    permissions: 'settings:system',
    // NAN-5310: the license page is how an unlicensed enterprise install gets
    // licensed, so it can't hide behind air-gap mode or a license capability.
    enterpriseOnly: true,
  },
  {
    id: 'updates',
    label: 'Updates',
    group: 'admin',
    icon: ArrowUpCircle,
    desc: 'Inspect available releases, run preflight checks, and upgrade nano.',
    href: '/settings/updates',
    matchPrefixes: ['/settings/updates'],
    permissions: 'settings:system',
    demoHidden: true,
    // NAN-6458: Enterprise self-hosted only (hidden on Open Core, managed, demo,
    // and MSSP enclaves; stays reachable even when license is upgrade-locked).
    enterpriseOnly: true,
    selfHostedOnly: true,
  },

  // ------- Workspace -------
  {
    id: 'branding',
    label: 'Branding & Logo',
    group: 'workspace',
    icon: ImageIcon,
    desc: 'Organization name and custom logo for the SIEM header and exported reports.',
    href: '/settings/branding',
    permissions: 'settings:system',
  },
  {
    id: 'case-mgmt',
    label: 'Case Management',
    group: 'workspace',
    icon: Briefcase,
    desc: 'Case statuses, SLA, queues, auto-routing and grouping rules.',
    href: '/settings/cases',
    matchPrefixes: ['/settings/cases/queues'],
    permissions: 'settings:system',
    capability: 'cases',
    children: [
      {
        id: 'case-mgmt-general',
        label: 'General',
        href: '/settings/cases?tab=general',
        icon: ToggleLeft,
        permissions: 'settings:system',
      },
      {
        id: 'case-mgmt-grouping',
        label: 'Grouping Rules',
        href: '/settings/cases?tab=grouping',
        icon: Layers,
        permissions: 'settings:system',
      },
      {
        id: 'case-mgmt-sla',
        label: 'SLA',
        href: '/settings/cases?tab=sla',
        icon: Timer,
        permissions: 'settings:system',
      },
      {
        id: 'case-mgmt-queues',
        label: 'Queues',
        href: '/settings/cases?tab=queues',
        matchPrefixes: ['/settings/cases/queues?tab=queues', '/settings/cases/queues'],
        icon: Inbox,
        permissions: 'settings:system',
      },
      {
        id: 'case-mgmt-routing',
        label: 'Routing Rules',
        href: '/settings/cases?tab=routing',
        matchPrefixes: ['/settings/cases/queues?tab=routing'],
        icon: Route,
        permissions: 'settings:system',
      },
    ],
  },
  {
    id: 'soar',
    label: 'Automation',
    group: 'workspace',
    icon: Workflow,
    desc: 'SOAR switch, pivt case triage, email, webhooks, pack updates and allowlist.',
    href: '/settings/soar',
    matchPrefixes: ['/settings/soar', '/automation/settings'],
    permissions: ['settings:system', 'soar:view'],
    capability: 'soar',
    demoHidden: true,
  },
  // Notification channels (NAN-1790): the unified outbound surface. Absorbs the
  // legacy generic webhooks — Slack / Teams / PagerDuty / generic all live here.
  {
    id: 'notifications',
    label: 'Notifications',
    group: 'workspace',
    icon: Bell,
    desc: 'Slack, Teams, PagerDuty and webhook channels, plus routing.',
    href: '/settings/notifications',
    permissions: 'settings:webhooks',
  },
  // The standalone Webhooks rail item is retired in favor of the unified
  // Notifications surface (generic webhooks are a channel type there). The
  // /settings/webhooks route stays live in App.tsx for existing deep links.
  // {
  //   id: 'webhooks',
  //   label: 'Webhooks',
  //   group: 'workspace',
  //   icon: Webhook,
  //   desc: 'Outbound webhooks for cases, alerts, rule changes.',
  //   href: '/settings/webhooks',
  //   permissions: 'settings:webhooks',
  //   status: 'ok',
  // },

  // ------- Detection & Search -------
  {
    id: 'ai',
    label: 'AI & pivt',
    group: 'detection',
    icon: PivtIcon,
    desc: 'Model selection, guardrails, allowed capabilities, cost caps.',
    href: '/settings/ai',
    permissions: ['settings:ai', 'settings:ai_providers', 'settings:agent_models'],
    capability: 'melod',
    // Demo users hold `settings:ai` only for the meloD-availability probe; the
    // section is otherwise demo-restricted by demo_guard, so hide it (NAN-1198).
    demoHidden: true,
    children: [
      {
        id: 'ai-providers',
        label: 'Providers',
        href: '/settings/ai?tab=providers',
        icon: Cloud,
        permissions: ['settings:ai_providers', 'settings:system'],
      },
      {
        id: 'ai-models',
        label: 'Models',
        href: '/settings/ai?tab=models',
        icon: Boxes,
        permissions: ['settings:agent_models'],
      },
      {
        id: 'ai-agents',
        label: 'Agent Models',
        href: '/settings/ai?tab=agents',
        icon: Cpu,
        permissions: 'settings:agent_models',
      },
      {
        id: 'ai-guidance',
        label: 'Guidance',
        href: '/settings/ai?tab=guidance',
        icon: MessageSquare,
        permissions: 'settings:ai',
      },
      {
        id: 'ai-usage',
        label: 'Usage',
        href: '/settings/ai?tab=usage',
        icon: Activity,
        permissions: 'settings:ai',
      },
    ],
  },
  {
    id: 'rarity',
    label: 'Rarity Thresholds',
    group: 'detection',
    icon: Activity,
    desc: 'Global thresholds for rarity scoring across entity types.',
    href: '/settings/prevalence',
    permissions: 'prevalence:configure',
  },
  // NAN-5850: hunt runners, install defaults and the default charter (were
  // under the Hunts "Hunt settings" entry; /hunts/runners redirects here).
  {
    id: 'hunting',
    label: 'Hunting',
    group: 'workspace',
    icon: Crosshair,
    desc: 'Hunt runners, install defaults, the default hunt charter and actor settings.',
    href: '/settings/hunts',
    matchPrefixes: ['/settings/hunts'],
    permissions: 'hunts:view',
    capability: 'hunts',
    children: [
      {
        id: 'hunting-runners',
        label: 'Runners',
        href: '/settings/hunts',
        icon: Cpu,
        permissions: 'hunts:view',
        capability: 'hunts',
      },
      {
        id: 'hunting-charter',
        label: 'Charter & defaults',
        href: '/settings/hunts/charter',
        icon: ScrollText,
        permissions: 'hunts:view',
        capability: 'hunts',
      },
      // NAN-5859: actor naming, retention and how agent attributions apply.
      {
        id: 'hunting-actors',
        label: 'Actors',
        href: '/settings/hunts/actors',
        icon: Flag,
        permissions: 'hunts:view',
        capability: 'hunts',
      },
    ],
  },
  {
    id: 'risk',
    label: 'Risk Scoring',
    group: 'detection',
    icon: TrendingUp,
    desc: 'Risk model weights, decay, tier boundaries.',
    href: '/settings/risk',
    permissions: 'risk:configure',
    capability: 'risk',
  },
  {
    id: 'search',
    label: 'Search',
    group: 'detection',
    icon: Gauge,
    desc: 'Concurrency limits, query safety caps, and AI search commands.',
    href: '/settings/search',
    permissions: 'settings:system',
  },
  {
    id: 'etch',
    label: 'nano/etch Auto-Heal',
    group: 'detection',
    icon: Zap,
    desc: 'Automatic parser synthesis and drift self-healing.',
    href: '/settings/etch',
    permissions: ['settings:view', 'settings:system', 'parsers:view'],
  },
  {
    id: 'git-integration',
    label: 'Git Integration',
    group: 'detection',
    icon: GitBranch,
    desc: 'Bidirectional customer GitHub repository sync for rules, parsers, etch, playbooks, hunts, and SOAR.',
    href: '/settings/git',
    permissions: 'settings:system',
  },
  {
    // NAN-5443: hosts `inputlookup url=` may fetch from (admin list merged
    // with INPUTLOOKUP_ALLOWED_DOMAINS).
    id: 'lookup-urls',
    label: 'Lookup URLs',
    group: 'detection',
    icon: Link2,
    desc: 'Hosts that inputlookup url= may fetch from.',
    href: '/settings/lookup-urls',
    permissions: ['settings:view', 'settings:system'],
  },
  {
    id: 'storage',
    label: 'Storage & Retention',
    group: 'detection',
    icon: Database,
    desc: 'Hot/warm/cold tiers and retention policies.',
    href: '/settings/storage',
    permissions: 'settings:retention',
  },
];

export const GROUP_LABEL: Record<SettingsGroupId, string> = Object.fromEntries(
  SETTINGS_GROUPS.map(g => [g.id, g.label]),
) as Record<SettingsGroupId, string>;

/**
 * Flat lookup: section.id → section. Children appear here too, with parent
 * back-reference so the breadcrumb can render "Settings / Group / Parent / Child".
 */
export interface FlatSection extends SettingsSection {
  parent?: SettingsSection;
}

export const SECTION_BY_ID: Record<string, FlatSection> = (() => {
  const out: Record<string, FlatSection> = {};
  for (const s of SETTINGS_SECTIONS) {
    out[s.id] = s;
    if (s.children) {
      for (const c of s.children) {
        out[c.id] = {
          ...s,
          ...c,
          group: s.group,
          desc: s.desc,
          icon: c.icon || s.icon,
          parent: s,
        };
      }
    }
  }
  return out;
})();

/**
 * Resolve which section a URL belongs to. Returns the most-specific match
 * (children before parents, longer paths before shorter) so the rail
 * highlights e.g. "Users" not just "Access Control" inside
 * /settings/access-control/users/..., and "Queues & Routing" not "Case
 * Management" inside /settings/cases/queues.
 *
 * Specificity = path length. Children always win over parents when both
 * match — keeps the Access Control nesting working.
 */
export function resolveActiveSection(pathname: string, search?: string): { sectionId: string | null; parentId: string | null } {
  type Candidate = {
    sectionId: string;
    parentId: string | null;
    pathLen: number;
    isChild: boolean;
  };
  const matches: Candidate[] = [];

  for (const s of SETTINGS_SECTIONS) {
    // Check children first
    for (const c of (s.children || [])) {
      const prefixes = [c.href, ...(c.matchPrefixes || [])];
      for (const p of prefixes) {
        const [path, qs] = p.split('?');
        if (qs) {
          // Tab-based child: require exact pathname AND matching ?tab= so a
          // sibling subroute (e.g. /settings/cases/queues) doesn't pick up
          // the Case Management tab children via prefix.
          if (pathname !== path) continue;
          if (!search) continue;
          const want = new URLSearchParams(qs);
          const got = new URLSearchParams(search);
          if (want.get('tab') !== got.get('tab')) continue;
          matches.push({ sectionId: c.id, parentId: s.id, pathLen: path.length + qs.length, isChild: true });
        } else {
          // Path-based child: prefix match.
          if (pathname === path || pathname.startsWith(path + '/')) {
            matches.push({ sectionId: c.id, parentId: s.id, pathLen: path.length, isChild: true });
          }
        }
      }
    }
    // Check the section itself
    const prefixes = [s.href, ...(s.matchPrefixes || [])];
    for (const p of prefixes) {
      const [path] = p.split('?');
      if (pathname === path || pathname.startsWith(path + '/')) {
        matches.push({ sectionId: s.id, parentId: null, pathLen: path.length, isChild: false });
      }
    }
  }

  if (matches.length === 0) return { sectionId: null, parentId: null };

  // Sort: children before parents, then longest path wins (most specific).
  matches.sort((a, b) => {
    if (a.isChild !== b.isChild) return a.isChild ? -1 : 1;
    return b.pathLen - a.pathLen;
  });
  const best = matches[0];
  return { sectionId: best.sectionId, parentId: best.parentId };
}

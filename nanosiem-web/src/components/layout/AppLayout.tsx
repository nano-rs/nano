// SPDX-License-Identifier: AGPL-3.0-or-later

import { ReactNode, useState, useEffect, useCallback, useMemo, useRef, lazy, Suspense } from 'react';
import ReactDOM from 'react-dom';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { useTheme } from 'next-themes';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import {
  AlertTriangle,
  Book,
  Bell,
  BookOpen,
  ChevronDown,
  ChevronRight,
  ChevronsLeft,
  ChevronsUpDown,
  Code,
  ExternalLink,
  Flag,
  FolderInput,
  Inbox,
  Lightbulb,
  List,
  LogOut,
  Menu,
  Moon,
  PenTool,
  Plus,
  Server,
  ShieldCheck,
  Siren,
  Sun,
  Table,
  Target,
  User,
} from 'lucide-react';
import {
  NavHome,
  NavPlusCross,
  NavSearch,
  NavGrid,
  NavLayers,
  NavShield,
  NavList,
  NavChart,
  NavActivity,
  NavBars,
  NavInfo,
  NavSquares,
  NavDownload,
  NavGear,
  NavCollapse,
  NavCrosshair,
} from '@/components/layout/nav-icons';
import { PivtIcon } from '@/components/icons/PivtIcon';
import { ingestionNavigation } from './ingestion-navigation';
import { isHuntsNavItemActive, isUnder } from './hunts-navigation';
import { pivtShortcutFor } from './pivt-shortcut';
import { useNavReadouts, type MitreNavReadout } from './use-nav-readouts';
import { LOG_SOURCES_PATH, ingestionHomeFor } from '@/lib/ingestion-paths';
import { preloadOnIntent, usePreloadWhenIdle } from '@/lib/route-preload';
import { cn } from '@/lib/utils';
import { isDarkAppearance } from '@/lib/theme';
import {
  getEnclaveSessionContext,
  getEnclaveSlug,
  loadEnclaveBannerContext,
  subscribeEnclaveSessionContext,
} from '@/lib/enclave-isolation';
import { useAuth } from '@/contexts/AuthContext';
import { INSTANCE_SETUP_PERMISSION } from '@/lib/onboarding-access';
import { useOnboardingProgress } from '@/hooks/use-api';
import { VersionBadge } from '@/components/VersionBadge';
import { ScrollContainerProvider } from '@/contexts/ScrollContainerContext';
import { SidebarCollapsedProvider } from '@/contexts/SidebarContext';
import { BreadcrumbProvider } from '@/contexts/BreadcrumbContext';
import { DemoBanner } from '@/components/DemoBanner';
import { LicenseBanner } from '@/components/LicenseBanner';
import { UpdateAvailableBanner } from '@/components/UpdateAvailableBanner';
import { BackupStatusBanner } from '@/components/BackupStatusBanner';
import { DiskSpaceBanner } from '@/components/DiskSpaceBanner';
import { CapacityWarningBanner } from '@/components/CapacityWarningBanner';
import { EnclaveContextBanner } from '@/components/enclave/EnclaveContextBanner';
import { AppBreadcrumbs, useCurrentPageTitle } from '@/components/layout/AppBreadcrumbs';
import { usePivtState, type PivtState } from '@/enterprise/hooks/use-pivt-state';
import { AUTOMATION_SECTION_ICON, useAutomationNav } from '@/enterprise/pages/Automation/automation-nav';
import { ApprovalsBell } from '@/enterprise/pages/Automation/ApprovalsBell';
import { useHuntsNavCounts, type HuntsNavCounts } from '@/enterprise/hooks/use-hunts-nav-counts';
import { PivtSummon } from '@/enterprise/components/pivt/PivtSummon';
import { PivtShellOverlay } from '@/enterprise/components/pivt/PivtShellOverlay';
import { useCapabilities, type Capabilities } from '@/hooks/use-capabilities';
import { useDeploymentFlags } from '@/hooks/use-air-gap';
import { useSelfHostedFlags } from '@/lib/update-banner';
import { NotificationBell } from '@/components/NotificationBell';
import { HelpMenu } from '@/components/support/HelpMenu';

import { SettingsLayout } from '@/components/layout/settings/SettingsLayout';
import {
  SETTINGS_LANDING_PERMISSIONS,
  SETTINGS_SECTIONS,
  isSectionVisible,
  settingsHomeHref,
} from '@/components/layout/settings/sections';
const CommandPalette = lazy(() =>
  import('@/components/shared/CommandPalette').then((m) => ({ default: m.CommandPalette })),
);
import { Button } from '@/components/ui/button';
import { BetaBadge } from '@/components/ui/beta-badge';
import { StatusBar } from './StatusBar';
import { Logo } from '@/components/ui/logo';
import { isValidBrandingLogoUrl, useWorkspaceBranding } from '@/lib/workspace-branding';
import { ThemeSwatches } from '@/components/ui/theme-swatches';
import { Sheet, SheetContent, SheetTitle } from '@/components/ui/sheet';

type NavSection = 'cases' | 'detections' | 'hunts' | 'automation' | 'ingestion' | null;

const OPEN_SECTION_STORAGE_KEY = 'nanosiem-nav-open-section';
const VALID_SECTIONS = new Set<string>(['cases', 'detections', 'hunts', 'automation', 'ingestion']);
const ROW_STRIDE_PX = 28;
const ROW_CENTER_OFFSET_PX = 14;

export interface NavItemReadout {
  /** Compact monospace text shown right-aligned (e.g. "4 mine", "2 waiting", "7"). */
  text?: string;
  /** Yellow emphasis: reserved strictly for items requiring human action. */
  warn?: boolean;
  /** Optional `data-testid` for test hooks (e.g. `nav-count` on Hunts/Rule ideas). */
  testId?: string;
  /** Accessible phrase appended to the item's aria-label (e.g. "2 waiting"). */
  accessibleText?: string;
  /** 12-hour sparkline bars. */
  bars?: { values: number[]; label: string };
  /** MITRE tactic coverage ticks. */
  mitre?: MitreNavReadout;
}

/** Resolve a concise environment/enclave label for the bottom environment card. */
function resolveEnvironmentLabel(): string {
  const ctx = getEnclaveSessionContext() ?? loadEnclaveBannerContext();
  if (ctx?.enclaveDisplayName?.trim()) return ctx.enclaveDisplayName.trim();
  const slug = ctx?.enclaveSlug ?? getEnclaveSlug();
  if (slug) return slug;
  if (typeof window !== 'undefined' && window.location?.hostname) {
    const host = window.location.hostname.trim();
    if (host && host !== 'localhost' && host !== '127.0.0.1' && !/^\d+\.\d+\.\d+\.\d+$/.test(host)) {
      return host.split('.')[0] || host;
    }
  }
  return 'nano';
}

function isEditableElement(target: EventTarget | null): boolean {
  const el = target as HTMLElement | null;
  if (!el) return false;
  const tag = el.tagName?.toLowerCase();
  return (
    tag === 'input' ||
    tag === 'textarea' ||
    tag === 'select' ||
    el.isContentEditable === true ||
    Boolean(el.closest?.('.cm-editor'))
  );
}

function isMacPlatform(): boolean {
  if (typeof navigator === 'undefined') return true;
  return /mac|iphone|ipad|ipod/i.test(navigator.platform || navigator.userAgent || '');
}

function hasOpenModalDialog(): boolean {
  if (typeof document === 'undefined') return false;
  return Boolean(document.querySelector('[role="dialog"], [aria-modal="true"]'));
}

function formatWarnRollup(count: number, capped: boolean): string | undefined {
  if (count <= 0) return undefined;
  return capped ? `${count}+` : String(count);
}

function MiniBars({ values, label }: { values: number[]; label: string }) {
  const max = Math.max(...values, 1);
  return (
    <span className="nano-nav-bars" role="img" aria-label={label} title={label}>
      {values.map((v, i) => {
        const px = v <= 0 ? 2 : Math.max(3, Math.round((v / max) * 12));
        return <b key={i} style={{ height: `${px}px` }} />;
      })}
    </span>
  );
}

function MitreTicks({ readout }: { readout: MitreNavReadout }) {
  const label = `${readout.coveredCount} of ${readout.totalCount} tactics covered`;
  return (
    <span className="nano-nav-bars is-cov" role="img" aria-label={label} title={label}>
      {readout.ticks.map((state, i) => (
        <b
          key={i}
          className={state === 'gap' ? 'is-gap' : state === 'partial' ? 'is-partial' : undefined}
        />
      ))}
    </span>
  );
}

function SubItemReadout({ readout }: { readout?: NavItemReadout }) {
  if (!readout) return null;
  if (readout.mitre) return <MitreTicks readout={readout.mitre} />;
  if (readout.bars) return <MiniBars values={readout.bars.values} label={readout.bars.label} />;
  if (readout.text) {
    return (
      <span
        className={cn('nano-nav-end', readout.warn && 'is-warn')}
        data-testid={readout.testId}
      >
        {readout.text}
      </span>
    );
  }
  return null;
}

/**
 * Flyout menu for collapsed sidebar sections.
 * Shows sub-items on hover when sidebar is collapsed. NAN-5844: also a
 * keyboard / screen-reader menu button: Enter, Space, ArrowDown or ArrowRight
 * on the trigger opens it and focuses the first item, ArrowUp/ArrowDown/Home/
 * End move between items, Escape closes it and returns focus to the trigger,
 * and focus leaving both the trigger and the menu closes it.
 */
function CollapsedSectionFlyout({
  icon: Icon,
  label,
  items,
  isActive,
  location,
  handleNavClick,
  iconSize = 'w-4 h-4',
  beta = false,
  isItemActive,
  badges,
  readouts,
  hasAlertDot = false,
  dotWarn = false,
  testId,
  onOpenChange,
}: {
  icon: React.ComponentType<React.SVGProps<SVGSVGElement>>;
  label: string;
  items: NavItem[];
  isActive: boolean;
  location: { pathname: string };
  handleNavClick: (e: React.MouseEvent<HTMLAnchorElement>, href: string) => void;
  iconSize?: string;
  /** Early-access section: the flyout header carries the BETA badge (NAN-5654). */
  beta?: boolean;
  /** Section-specific active rule for an item (NAN-5844: Hunts detail routes). */
  isItemActive?: (pathname: string, item: NavItem) => boolean;
  /** Count shown beside an item, keyed by href (NAN-5844). */
  badges?: Partial<Record<string, string>>;
  /** Structured per-item readouts (counts, yellow warning indicators). */
  readouts?: Partial<Record<string, NavItemReadout>>;
  /** Show compact indicator dot on the collapsed icon button. */
  hasAlertDot?: boolean;
  /** Color the indicator dot yellow for human-action items. */
  dotWarn?: boolean;
  /** `data-testid` on the trigger's wrapper and (with `-flyout`) the open panel. */
  testId?: string;
  /** Told whenever the flyout opens or closes (NAN-5844: Hunts fetches its counts while open). */
  onOpenChange?: (open: boolean) => void;
}) {
  const [open, setOpen] = useState(false);
  const [pos, setPos] = useState({ top: 0, left: 0 });
  const triggerRef = useRef<HTMLDivElement>(null);
  const buttonRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const timeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const focusFirstRef = useRef(false);
  const accessibleLabel = beta ? `${label} (beta)` : label;
  const menuId = `rail-flyout-${label.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`;

  const onOpenChangeRef = useRef(onOpenChange);
  useEffect(() => {
    onOpenChangeRef.current = onOpenChange;
  }, [onOpenChange]);
  const reported = useRef(false);
  useEffect(() => {
    if (reported.current === open) return;
    reported.current = open;
    onOpenChangeRef.current?.(open);
  }, [open]);
  useEffect(() => () => {
    if (timeoutRef.current) clearTimeout(timeoutRef.current);
    if (reported.current) onOpenChangeRef.current?.(false);
  }, []);

  const place = () => {
    if (triggerRef.current) {
      const rect = triggerRef.current.getBoundingClientRect();
      setPos({ top: rect.top, left: rect.right + 6 });
    }
  };
  const handleEnter = () => {
    if (timeoutRef.current) clearTimeout(timeoutRef.current);
    place();
    setOpen(true);
  };
  const handleLeave = () => {
    if (menuRef.current?.contains(document.activeElement)) return;
    timeoutRef.current = setTimeout(() => setOpen(false), 150);
  };

  const menuItems = () =>
    Array.from(menuRef.current?.querySelectorAll<HTMLElement>('[role="menuitem"]') ?? []);
  useEffect(() => {
    if (open && focusFirstRef.current) {
      focusFirstRef.current = false;
      menuItems()[0]?.focus();
    }
  }, [open]);

  const openFromKeyboard = () => {
    if (timeoutRef.current) clearTimeout(timeoutRef.current);
    place();
    if (open) {
      menuItems()[0]?.focus();
    } else {
      focusFirstRef.current = true;
      setOpen(true);
    }
  };
  const closeToTrigger = () => {
    setOpen(false);
    buttonRef.current?.focus();
  };

  const onTriggerKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>) => {
    if (e.key === 'Enter' || e.key === ' ' || e.key === 'ArrowDown' || e.key === 'ArrowRight') {
      e.preventDefault();
      openFromKeyboard();
    } else if (e.key === 'Escape' && open) {
      e.preventDefault();
      setOpen(false);
    }
  };
  const onMenuKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const list = menuItems();
    const at = list.indexOf(document.activeElement as HTMLElement);
    let next: number | null = null;
    if (e.key === 'ArrowDown') next = at < 0 ? 0 : (at + 1) % list.length;
    else if (e.key === 'ArrowUp') next = at < 0 ? list.length - 1 : (at - 1 + list.length) % list.length;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = list.length - 1;
    else if (e.key === 'Escape' || e.key === 'ArrowLeft') {
      e.preventDefault();
      closeToTrigger();
      return;
    }
    if (next !== null && list.length) {
      e.preventDefault();
      list[next].focus();
    }
  };
  const onBlurWithin = (e: React.FocusEvent) => {
    const to = e.relatedTarget as Node | null;
    if (to && (triggerRef.current?.contains(to) || menuRef.current?.contains(to))) return;
    if (to) setOpen(false);
  };

  return (
    <>
      <div ref={triggerRef} onMouseEnter={handleEnter} onMouseLeave={handleLeave} data-testid={testId}>
        <button
          ref={buttonRef}
          type="button"
          aria-label={accessibleLabel}
          title={open ? undefined : accessibleLabel}
          aria-haspopup="menu"
          aria-expanded={open}
          aria-controls={open ? menuId : undefined}
          onClick={() => (open ? setOpen(false) : handleEnter())}
          onKeyDown={onTriggerKeyDown}
          onBlur={onBlurWithin}
          className={cn('nano-nav-row', isActive && 'is-active')}
          data-active={isActive ? 'true' : undefined}
        >
          <Icon className={iconSize} />
          {hasAlertDot && (
            <span className={cn('nano-nav-dot', dotWarn && 'is-warn')} aria-hidden="true" />
          )}
        </button>
      </div>
      {open &&
        ReactDOM.createPortal(
          <div
            ref={menuRef}
            id={menuId}
            role="menu"
            aria-label={accessibleLabel}
            style={{ position: 'fixed', top: pos.top, left: pos.left }}
            className="z-[9999] min-w-[200px] rounded-md border border-border bg-popover p-1.5 shadow-lg animate-in fade-in-0 zoom-in-95 slide-in-from-left-2"
            data-testid={testId ? `${testId}-flyout` : undefined}
            onMouseEnter={handleEnter}
            onMouseLeave={handleLeave}
            onKeyDown={onMenuKeyDown}
            onBlur={onBlurWithin}
          >
            <div
              role="presentation"
              aria-hidden="true"
              className="flex items-center gap-2 px-2.5 py-1.5 text-[11.5px] font-medium text-muted-foreground"
            >
              {label}
              {beta && <BetaBadge />}
            </div>
            {items.map((item) => {
              const matchesPath =
                location.pathname === item.href || location.pathname.startsWith(item.href + '/');
              const hasMoreSpecificMatch = items.some(
                (sibling) =>
                  sibling.href !== item.href &&
                  sibling.href.startsWith(item.href) &&
                  (location.pathname === sibling.href ||
                    location.pathname.startsWith(sibling.href + '/')),
              );
              const itemActive = isItemActive
                ? isItemActive(location.pathname, item)
                : matchesPath && !hasMoreSpecificMatch;
              const readout = readouts?.[item.href];
              const count = readout?.text ?? badges?.[item.href];
              return (
                <Link
                  key={item.name}
                  to={item.href}
                  role="menuitem"
                  tabIndex={-1}
                  aria-current={itemActive ? 'page' : undefined}
                  aria-label={readout?.accessibleText ? `${item.name}, ${readout.accessibleText}` : undefined}
                  onClick={(e) => {
                    handleNavClick(e, item.href);
                    setOpen(false);
                  }}
                  className={cn(
                    'flex items-center gap-2 rounded-lg px-2.5 h-7 text-[13px] transition-colors outline-none focus-visible:bg-accent focus-visible:text-foreground',
                    itemActive
                      ? 'bg-accent text-foreground font-medium'
                      : 'text-muted-foreground hover:bg-accent/60 hover:text-foreground',
                  )}
                >
                  <span className="flex-1 truncate">{item.name}</span>
                  {count && (
                    <span
                      className={cn(
                        'font-mono text-[11px] tabular-nums',
                        readout?.warn ? 'text-warn font-medium' : 'text-muted-foreground',
                      )}
                    >
                      {count}
                    </span>
                  )}
                </Link>
              );
            })}
          </div>,
          document.body,
        )}
    </>
  );
}

/**
 * Expandable navigation group with dynamic trace line tracking active,
 * hovered, and keyboard-focused child rows.
 */
function NavGroup({
  icon: Icon,
  label,
  items,
  isOpen,
  isGroupActive,
  onToggle,
  pathname,
  handleNavClick,
  isItemActive,
  readouts,
  closedWarnLabel,
  beta = false,
  testId,
  itemsTestId,
  iconStrokeWidth,
}: {
  icon: React.ComponentType<React.SVGProps<SVGSVGElement>>;
  label: string;
  items: NavItem[];
  isOpen: boolean;
  isGroupActive: boolean;
  onToggle: () => void;
  pathname: string;
  handleNavClick: (e: React.MouseEvent<HTMLAnchorElement>, href: string) => void;
  isItemActive: (pathname: string, item: NavItem) => boolean;
  readouts?: Partial<Record<string, NavItemReadout>>;
  /** Sum of yellow human-action counts inside this group (shown ONLY while closed). */
  closedWarnLabel?: string;
  beta?: boolean;
  testId?: string;
  itemsTestId?: string;
  iconStrokeWidth?: number;
}) {
  const [hoveredIndex, setHoveredIndex] = useState<number | null>(null);
  const [focusedIndex, setFocusedIndex] = useState<number | null>(null);

  useEffect(() => {
    if (!isOpen) {
      setHoveredIndex(null);
      setFocusedIndex(null);
    }
  }, [isOpen]);

  const activeIndex = useMemo(
    () => items.findIndex((item) => isItemActive(pathname, item)),
    [items, isItemActive, pathname],
  );
  const traceIndex = hoveredIndex ?? focusedIndex ?? (activeIndex >= 0 ? activeIndex : null);
  const traceY = traceIndex !== null ? ROW_CENTER_OFFSET_PX + traceIndex * ROW_STRIDE_PX : 0;

  // Closing a group that holds the current page highlights the parent.
  const parentHighlighted = !isOpen && isGroupActive;
  const baseLabel = beta ? `${label} (beta)` : label;
  const accessibleName = !isOpen && closedWarnLabel ? `${baseLabel}, ${closedWarnLabel} waiting` : baseLabel;
  const groupListId = `nav-group-${label.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`;

  return (
    <div data-testid={testId}>
      <button
        type="button"
        onClick={onToggle}
        data-nav-group-toggle="true"
        aria-label={accessibleName}
        aria-expanded={isOpen}
        aria-controls={isOpen ? groupListId : undefined}
        data-active={parentHighlighted ? 'true' : undefined}
        className={cn('nano-nav-row', parentHighlighted && 'is-active')}
      >
        <Icon className="w-4 h-4" strokeWidth={iconStrokeWidth} />
        <span className="truncate">{label}</span>
        {beta && <BetaBadge />}
        <span className="nano-nav-end">
          {!isOpen && closedWarnLabel && (
            <span
              className="nano-nav-warn-count"
              data-testid={testId ? `${testId}-warn-sum` : undefined}
              title={`${closedWarnLabel} waiting for action`}
            >
              {closedWarnLabel}
            </span>
          )}
          {isOpen ? (
            <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" />
          ) : (
            <ChevronRight className="w-3.5 h-3.5" aria-hidden="true" />
          )}
        </span>
      </button>

      {isOpen && (
        <div
          id={groupListId}
          className="nano-nav-group-items"
          data-testid={itemsTestId}
          onMouseLeave={() => setHoveredIndex(null)}
        >
          {items.map((item, idx) => {
            const itemActive = isItemActive(pathname, item);
            const readout = readouts?.[item.href];
            const linkAriaLabel = readout?.accessibleText
              ? `${item.name}, ${readout.accessibleText}`
              : undefined;
            return (
              <Link
                key={item.name}
                to={item.href}
                onClick={(e) => handleNavClick(e, item.href)}
                onMouseEnter={() => setHoveredIndex(idx)}
                onFocus={() => setFocusedIndex(idx)}
                onBlur={() => setFocusedIndex((prev) => (prev === idx ? null : prev))}
                aria-current={itemActive ? 'page' : undefined}
                aria-label={linkAriaLabel}
                data-active={itemActive ? 'true' : undefined}
                className={cn('nano-nav-subrow', itemActive && 'is-active')}
              >
                <span className="truncate flex-1">{item.name}</span>
                <SubItemReadout readout={readout} />
              </Link>
            );
          })}
          <span
            className={cn('nano-nav-trace', traceIndex !== null && 'is-visible')}
            style={{ '--trace-y': `${traceY}px` } as React.CSSProperties}
            data-testid={testId ? `${testId}-trace` : undefined}
            data-trace-index={traceIndex !== null ? String(traceIndex) : ''}
            aria-hidden="true"
          />
        </div>
      )}
    </div>
  );
}

/**
 * Navigation item with optional permission requirements
 * Requirements: 5.3 - Hide menu items user cannot access
 */
export interface NavItem {
  name: string;
  href: string;
  icon: React.ComponentType<React.SVGProps<SVGSVGElement>>;
  /** Permission(s) required to view this item. If array, user needs ANY of them. */
  permissions?: string | string[];
  /** Build-time capability required to view this item. Hidden in open-core
   *  builds when the capability is off, regardless of user permissions. */
  capability?: keyof Capabilities;
  /** Sub-items for expandable navigation */
  subItems?: NavItem[];
  /** If true, renders as external <a> tag instead of React Router Link */
  external?: boolean;
  /**
   * Extra path prefixes (beyond `href`) that should light the item up as
   * active. Lets a nav entry that points at `/inbox` still highlight when
   * the user is deeper in `/cases/*` — same logical surface, different
   * URL. (NAN-437)
   */
  activePrefixes?: string[];
  /** Early-access surface: show the BETA badge beside the label (NAN-5654). */
  beta?: boolean;
}

/** Accessible name / collapsed-rail tooltip for a nav item (adds "(beta)"). */
function navItemLabel(item: NavItem): string {
  return item.beta ? `${item.name} (beta)` : item.name;
}

/**
 * Main navigation items with permission requirements
 * Requirements: 5.3
 * Kept as static declarations for e2e coverage parsing; grouped visually
 * into Top (unlabeled) / Respond / Detect / Platform below.
 */
const navigation: NavItem[] = [
  { name: 'Home', href: '/', icon: NavHome }, // Always visible
  // Instance-setup wizard: only roles that can read setup status (NAN-5309).
  { name: 'Getting Started', href: '/getting-started', icon: NavPlusCross, permissions: INSTANCE_SETUP_PERMISSION },
  { name: 'Search', href: '/search', icon: NavSearch, permissions: 'search:view' },
  { name: 'Dashboards', href: '/dashboards', icon: NavGrid, permissions: 'dashboards:view' },
  // NAN-1793: scheduled reports — cron a saved search / dashboard into
  // downloadable CSV/HTML artifacts. Gated on search:view (same as Search).
  { name: 'Reports', href: '/reports', icon: NavList, permissions: 'search:view' },
  // NAN-746: Alerts is the open-core triage surface — core, no capability gate.
  { name: 'Alerts', href: '/alerts', icon: Bell, permissions: 'alerts:view' },
  // Observability is a single top-level entry (NAN-1536) routing to /observability.
  { name: 'Observability', href: '/observability', icon: NavActivity, permissions: 'search:execute' },
];

// NAN-6159: Cases is a single unified page (landing + inline search) at /inbox.
const casesNavItem: NavItem = {
  name: 'Cases',
  href: '/inbox',
  icon: NavLayers,
  permissions: 'cases:view',
  capability: 'cases',
};

/**
 * Secondary navigation items placed into Respond / Detect / Platform sections.
 */
const secondaryMainNavigation: NavItem[] = [
  { name: 'Notebooks', href: '/notebooks', icon: NavList, permissions: 'notebooks:view', capability: 'notebooks' },
  { name: 'Risk', href: '/risk', icon: NavBars, permissions: 'risk:view', capability: 'risk' },
  { name: 'Baselines', href: '/baselines', icon: NavChart, permissions: 'prevalence:view', activePrefixes: ['/prevalence'] },
  // NAN-2357: every /api/siem-health handler requires SETTINGS_SYSTEM.
  { name: 'Health', href: '/platform/health', icon: NavInfo, permissions: 'settings:system' },
];

/**
 * Hunts navigation items (expandable section, NAN-5844). Enterprise-only.
 */
const huntsNavigation: NavItem[] = [
  { name: 'Hunts', href: '/hunts', icon: NavCrosshair, permissions: 'hunts:view', capability: 'hunts' },
  { name: 'Findings', href: '/hunts/leads', icon: Inbox, permissions: 'hunts:view', capability: 'hunts' },
  { name: 'Escalations', href: '/hunts/escalations', icon: Siren, permissions: 'hunts:view', capability: 'hunts' },
  { name: 'Actors', href: '/hunts/actors', icon: Flag, permissions: 'hunts:view', capability: 'hunts' },
  { name: 'Knowledge', href: '/hunts/knowledge', icon: BookOpen, permissions: 'hunts:view', capability: 'hunts' },
];

/** Rail active rule for a Hunts entry (detail and settings pages light their parent). */
function isHuntsItemActive(pathname: string, item: NavItem): boolean {
  return isHuntsNavItemActive(pathname, item.href);
}

const RULE_IDEAS_PATH = '/rules/ideas';

/**
 * Detection / Rules navigation items (expandable section)
 */
const detectionNavigation: NavItem[] = [
  { name: 'All Rules', href: '/rules', icon: List, permissions: 'detections:view' },
  { name: 'Rule Editor', href: '/rules/editor', icon: PenTool, permissions: 'detections:create' },
  // NAN-5709: the same permission every repository read endpoint checks.
  { name: 'Repositories', href: '/rules/repositories', icon: FolderInput, permissions: 'rule_repositories:view' },
  { name: 'Lookup Tables', href: '/rules/lookup-tables', icon: Table, permissions: 'lookup:view' },
  { name: 'IOC Lists', href: '/rules/ioc-lists', icon: ShieldCheck, permissions: 'enrichments:view', capability: 'iocLists' },
  { name: 'MITRE Coverage', href: '/rules/coverage', icon: Target, permissions: 'detections:view' },
  { name: 'pivt Tuning', href: '/rules/tuning', icon: PivtIcon, permissions: 'detections:view', capability: 'aiTuning' },
  // Literal href: the e2e rail parser reads it (scripts/release/check-e2e-coverage.py).
  { name: 'Rule ideas', href: '/rules/ideas', icon: Lightbulb, permissions: 'hunts:view', capability: 'hunts' },
];

function isDetectionItemActive(pathname: string, item: NavItem): boolean {
  return item.href === '/rules' ? pathname === '/rules' : pathname.startsWith(item.href);
}

function isAutomationItemActive(pathname: string, item: NavItem): boolean {
  return pathname === item.href || pathname.startsWith(item.href + '/');
}

function isTopLevelItemActive(pathname: string, item: NavItem): boolean {
  return (
    pathname === item.href ||
    (item.href !== '/' && pathname.startsWith(item.href + '/') && !pathname.includes('/settings')) ||
    (item.activePrefixes?.some((p) => pathname === p || pathname.startsWith(p + '/')) ?? false)
  );
}

type SidebarMode = 'expanded' | 'collapsed' | 'hidden';

/**
 * Top bar — compact 42px-tall strip on --panel bg.
 * Desktop collapse lives in the rail header; when fully hidden, a compact
 * restore pill appears before the breadcrumbs to expand the nav back out.
 */
function TopBar({
  onMobileMenuOpen,
  pivt,
  sidebarHidden = false,
  onExpandSidebar,
  hasNavAttention = false,
  modGlyph = '⌘',
}: {
  onMobileMenuOpen: () => void;
  pivt: PivtState;
  sidebarHidden?: boolean;
  onExpandSidebar?: () => void;
  hasNavAttention?: boolean;
  modGlyph?: string;
}) {
  const currentTitle = useCurrentPageTitle();
  const { hasPermission } = useAuth();
  const { capabilities } = useCapabilities();
  const melodEnabled = capabilities.melod;
  void hasPermission;

  return (
    <div
      className="flex items-center gap-2 sm:gap-3 px-2.5 sm:px-3.5 h-[42px] border-b border-border shrink-0"
      style={{ background: 'var(--panel)' }}
    >
      {/* Mobile hamburger menu */}
      <Button
        variant="ghost"
        size="icon"
        onClick={onMobileMenuOpen}
        className="h-[22px] w-[22px] shrink-0 md:hidden"
        aria-label="Open menu"
        title="Open menu"
      >
        <Menu className="h-[15px] w-[15px]" />
      </Button>

      {/* Desktop restore pill when the left rail is fully hidden */}
      {sidebarHidden && onExpandSidebar && (
        <>
          <button
            type="button"
            data-testid="nav-restore-pill"
            onClick={onExpandSidebar}
            className="nano-nav-restore-pill hidden md:inline-flex"
            aria-label="Expand navigation"
            title={`Expand navigation (${modGlyph}B)`}
          >
            <Logo className="w-[13px] h-[13px] shrink-0" size="small" />
            <NavCollapse className="w-3.5 h-3.5 rotate-180 text-muted-foreground" />
            {hasNavAttention && (
              <span className="w-1.5 h-1.5 rounded-full bg-warning shrink-0" aria-hidden="true" />
            )}
          </button>
          <span className="hidden md:block h-3.5 w-px bg-border shrink-0" aria-hidden="true" />
        </>
      )}

      {/* Breadcrumb: ancestor trail then current page title (matching SettingsTopbar & CLAUDE.md) */}
      <div
        className="text-[13px] flex items-center gap-2 whitespace-nowrap min-w-0 overflow-hidden"
        data-testid="topbar-breadcrumb"
      >
        <div className="hidden md:flex empty:hidden items-center gap-2 min-w-0 text-muted-foreground">
          <AppBreadcrumbs />
        </div>
        <span aria-current="page" className="font-medium text-foreground truncate min-w-0">
          {currentTitle}
        </span>
      </div>

      <div className="flex-1 min-w-0" />

      <div className="flex items-center gap-1 shrink-0">
        <ApprovalsBell />
        {melodEnabled && <PivtSummon state={pivt} />}
        <NotificationBell />
        <HelpMenu />
      </div>
    </div>
  );
}

interface AppLayoutProps {
  children: ReactNode;
}

/**
 * Routes under /settings get their own dedicated shell (NAN-537).
 */
export function AppLayout({ children }: AppLayoutProps) {
  const location = useLocation();
  const isSettingsRoute =
    location.pathname === '/settings' || location.pathname.startsWith('/settings/');
  if (isSettingsRoute) {
    return <SettingsLayout>{children}</SettingsLayout>;
  }
  return <MainAppShell>{children}</MainAppShell>;
}

// Account dropdown menu holding theme swatches, light/dark mode toggle,
// User Settings, Docs, API, Sign out, and VersionBadge.
function UserMenuContent({
  onLogout,
  onUserSettings,
}: {
  onLogout: () => void | Promise<void>;
  onUserSettings: () => void;
}) {
  const { resolvedTheme, setTheme } = useTheme();
  const dark = isDarkAppearance(resolvedTheme);
  const itemCls = 'text-[12px] py-1.5 gap-2';

  return (
    <DropdownMenuContent
      side="top"
      align="start"
      sideOffset={8}
      className="w-[228px] rounded-md p-1.5"
    >
      <div className="px-2 pt-1 pb-1" data-testid="user-menu-theme">
        <div className="text-[11.5px] font-medium text-muted-foreground mb-1.5">
          Theme
        </div>
        <ThemeSwatches size="sm" />
      </div>
      <DropdownMenuItem
        data-testid="user-menu-appearance-toggle"
        onSelect={(e) => {
          e.preventDefault();
          setTheme(dark ? 'light' : 'dark');
        }}
        className={itemCls}
      >
        {dark ? (
          <Sun className="w-3.5 h-3.5" />
        ) : (
          <Moon className="w-3.5 h-3.5" />
        )}
        {dark ? 'Light mode' : 'Dark mode'}
      </DropdownMenuItem>
      <DropdownMenuSeparator />
      <DropdownMenuItem onClick={onUserSettings} className={itemCls}>
        <User className="w-3.5 h-3.5" />
        User Settings
      </DropdownMenuItem>
      <DropdownMenuSeparator />
      <DropdownMenuItem asChild className={itemCls}>
        <a href="https://nano.rs/docs/" target="_blank" rel="noopener noreferrer">
          <Book className="w-3.5 h-3.5" />
          Docs
          <ExternalLink className="w-3 h-3 ml-auto opacity-50" />
        </a>
      </DropdownMenuItem>
      <DropdownMenuItem asChild className={itemCls}>
        <a href="/swagger-ui/" target="_blank" rel="noopener noreferrer">
          <Code className="w-3.5 h-3.5" />
          API
          <ExternalLink className="w-3 h-3 ml-auto opacity-50" />
        </a>
      </DropdownMenuItem>
      <DropdownMenuSeparator />
      <DropdownMenuItem
        onClick={onLogout}
        className={cn(itemCls, 'text-destructive focus:text-destructive')}
      >
        <LogOut className="w-3.5 h-3.5" />
        Sign out
      </DropdownMenuItem>
      <VersionBadge withSeparator />
    </DropdownMenuContent>
  );
}

function MainAppShell({ children }: AppLayoutProps) {
  const location = useLocation();
  const navigate = useNavigate();
  const { user, logout, hasPermission, hasAnyPermission, isDemoUser } = useAuth();
  const { data: onboardingProgress } = useOnboardingProgress();
  const scrollContainerRef = useRef<HTMLDivElement>(null);
  const desktopNavRef = useRef<HTMLElement>(null);
  const pivt = usePivtState();
  const { capabilities, edition } = useCapabilities();
  const branding = useWorkspaceBranding();
  const customHeaderLogo =
    branding.showInHeader && isValidBrandingLogoUrl(branding.logoDataUrl)
      ? branding.logoDataUrl
      : null;
  const {
    isAirGap,
    storageEngine,
    isManaged,
    isMsspEnclave,
    isHostedOperator,
    isSelfUpgradeCallerEligible: callerEligible,
  } = useSelfHostedFlags(useDeploymentFlags());

  // ── PIVT keyboard shortcuts (⌘. / ⌘⇧.) ────────────────────────────────
  useEffect(() => {
    if (!capabilities.melod) return;
    const handler = (e: KeyboardEvent) => {
      const action = pivtShortcutFor(e);
      if (!action) return;
      if (isEditableElement(e.target)) return;
      e.preventDefault();
      if (action === 'switch') {
        pivt.switchDockFloat();
      } else {
        pivt.toggle();
      }
    };
    document.addEventListener('keydown', handler);
    return () => document.removeEventListener('keydown', handler);
  }, [capabilities.melod, pivt]);

  /** Filter navigation items based on build capabilities and user permissions. */
  const filterNavItems = useCallback(
    (items: NavItem[]): NavItem[] =>
      items.filter((item) => {
        if (item.capability && !capabilities[item.capability]) return false;
        if (!item.permissions) return true;
        if (Array.isArray(item.permissions)) return hasAnyPermission(item.permissions);
        return hasPermission(item.permissions);
      }),
    [hasPermission, hasAnyPermission, capabilities],
  );

  // Filtered navigation arrays
  const filteredNavigation = useMemo(() => {
    const items = filterNavItems(navigation);
    if (isDemoUser || onboardingProgress?.dismissed || onboardingProgress?.completed_at) {
      return items.filter((item) => item.href !== '/getting-started');
    }
    return items;
  }, [filterNavItems, onboardingProgress, isDemoUser]);

  const filteredSecondaryMainNavigation = useMemo(
    () => filterNavItems(secondaryMainNavigation),
    [filterNavItems],
  );
  const casesItem = useMemo(
    () => filterNavItems([casesNavItem])[0] ?? null,
    [filterNavItems],
  );
  const filteredDetectionNavigation = useMemo(
    () => filterNavItems(detectionNavigation),
    [filterNavItems],
  );
  const filteredHuntsNavigation = useMemo(() => filterNavItems(huntsNavigation), [filterNavItems]);
  const filteredIngestionNavigation = useMemo(
    () =>
      filterNavItems(ingestionNavigation).map((item) =>
        item.href === LOG_SOURCES_PATH ? { ...item, href: ingestionHomeFor(hasPermission) } : item,
      ),
    [filterNavItems, hasPermission],
  );
  const filteredSettingsNavigation = useMemo(
    () =>
      SETTINGS_SECTIONS.filter((s) =>
        isSectionVisible(s, {
          capabilities,
          edition,
          isDemoUser,
          isAirGap,
          storageEngine,
          isManaged,
          isMsspEnclave,
          isHostedOperator,
          isSelfUpgradeCallerEligible: callerEligible,
          hasPermission,
          hasAnyPermission,
        }),
      ),
    [
      capabilities,
      edition,
      isDemoUser,
      isAirGap,
      storageEngine,
      isManaged,
      isMsspEnclave,
      isHostedOperator,
      callerEligible,
      hasPermission,
      hasAnyPermission,
    ],
  );

  const automationNav = useAutomationNav();
  const automationItems = automationNav.items;
  const automationBadges = useMemo(
    () =>
      automationNav.pendingApprovals
        ? { '/automation/approvals': `${automationNav.pendingApprovals} waiting` }
        : undefined,
    [automationNav.pendingApprovals],
  );

  // Organize filtered items into the 4 handoff sections:
  // Top (unlabeled), Respond, Detect, Platform.
  const topUnlabeledItems = useMemo(
    () => filteredNavigation.filter((item) => item.href !== '/alerts' && item.href !== '/observability'),
    [filteredNavigation],
  );
  const alertsItem = useMemo(
    () => filteredNavigation.find((item) => item.href === '/alerts') ?? null,
    [filteredNavigation],
  );
  const observabilityItem = useMemo(
    () => filteredNavigation.find((item) => item.href === '/observability') ?? null,
    [filteredNavigation],
  );
  const notebooksItem = useMemo(
    () => filteredSecondaryMainNavigation.find((item) => item.href === '/notebooks') ?? null,
    [filteredSecondaryMainNavigation],
  );
  const riskItem = useMemo(
    () => filteredSecondaryMainNavigation.find((item) => item.href === '/risk') ?? null,
    [filteredSecondaryMainNavigation],
  );
  const baselinesItem = useMemo(
    () => filteredSecondaryMainNavigation.find((item) => item.href === '/baselines') ?? null,
    [filteredSecondaryMainNavigation],
  );
  const healthItem = useMemo(
    () => filteredSecondaryMainNavigation.find((item) => item.href === '/platform/health') ?? null,
    [filteredSecondaryMainNavigation],
  );

  const canMarketplace = hasPermission('enrichments:view');
  const canSearch = hasPermission('search:view');
  const isCasesActive =
    location.pathname.startsWith('/inbox') ||
    location.pathname.startsWith('/cases');
  const isDetectionActive = location.pathname.startsWith('/rules');
  const isHuntsActive = isUnder(location.pathname, '/hunts');
  const isAutomationActive = location.pathname.startsWith('/automation');
  const isIngestionActive = filteredIngestionNavigation.some((item) =>
    location.pathname.startsWith(item.href),
  );
  const isSettingsActive =
    location.pathname === '/settings' || location.pathname.startsWith('/settings/');
  const isMarketplaceActive =
    location.pathname.startsWith('/marketplace') || location.pathname.startsWith('/enrichments');
  const settingsHome = settingsHomeHref(
    hasAnyPermission([...SETTINGS_LANDING_PERMISSIONS]),
    filteredSettingsNavigation[0]?.href,
  );

  const hasRespondItems =
    Boolean(alertsItem) ||
    Boolean(casesItem) ||
    automationItems.length > 0 ||
    filteredHuntsNavigation.length > 0 ||
    Boolean(notebooksItem);
  const hasDetectItems =
    filteredDetectionNavigation.length > 0 || Boolean(riskItem) || Boolean(baselinesItem);
  const hasPlatformItems =
    Boolean(observabilityItem) ||
    Boolean(healthItem) ||
    filteredIngestionNavigation.length > 0 ||
    canMarketplace ||
    filteredSettingsNavigation.length > 0;

  // Accordion state — one group open at a time, persisted in localStorage,
  // auto-opened when loading a route inside a group.
  const routeActiveSection = (): NavSection => {
    if (isDetectionActive) return 'detections';
    if (isHuntsActive) return 'hunts';
    if (isAutomationActive) return 'automation';
    if (isIngestionActive) return 'ingestion';
    return null;
  };
  const [openSection, setOpenSection] = useState<NavSection>(() => {
    const active = routeActiveSection();
    if (active) return active;
    try {
      const saved = localStorage.getItem(OPEN_SECTION_STORAGE_KEY);
      if (saved && VALID_SECTIONS.has(saved)) return saved as NavSection;
    } catch {
      // ignore storage errors
    }
    return null;
  });

  const toggleSection = useCallback((section: NavSection) => {
    setOpenSection((prev) => {
      const next = prev === section ? null : section;
      try {
        if (next) localStorage.setItem(OPEN_SECTION_STORAGE_KEY, next);
        else localStorage.removeItem(OPEN_SECTION_STORAGE_KEY);
      } catch {
        // ignore storage errors
      }
      return next;
    });
  }, []);

  const detectionsOpen = openSection === 'detections';
  const huntsOpen = openSection === 'hunts';
  const ingestionOpen = openSection === 'ingestion';
  const automationOpen = openSection === 'automation';

  // Auto-expand section when navigating into one of its pages.
  useEffect(() => {
    if (isDetectionActive) setOpenSection('detections');
    else if (isHuntsActive) setOpenSection('hunts');
    else if (isAutomationActive) setOpenSection('automation');
    else if (isIngestionActive) setOpenSection('ingestion');
  }, [isDetectionActive, isHuntsActive, isAutomationActive, isIngestionActive]);

  // Lazy hunts counts — preserved exact NAN-5844 / NAN-5850 fetch contract.
  const [huntsFlyoutOpen, setHuntsFlyoutOpen] = useState(false);
  const [detectionsFlyoutOpen, setDetectionsFlyoutOpen] = useState(false);
  const ruleIdeasVisible = filteredDetectionNavigation.some((item) => item.href === RULE_IDEAS_PATH);
  const huntsCounts: HuntsNavCounts = useHuntsNavCounts(
    (filteredHuntsNavigation.length > 0 && (isHuntsActive || huntsOpen || huntsFlyoutOpen)) ||
      (ruleIdeasVisible && (detectionsOpen || detectionsFlyoutOpen)),
  );

  // Every top-level page this user can open, and the first page of each group.
  usePreloadWhenIdle(
    [
      casesItem,
      ...filteredNavigation,
      ...filteredSecondaryMainNavigation,
      filteredDetectionNavigation[0],
      filteredHuntsNavigation[0],
      automationItems[0],
      filteredIngestionNavigation[0],
    ].flatMap((item) => item?.href ?? []),
  );

  // Live async readouts (strictly permission + capability gated; zero 403s).
  const readouts = useNavReadouts({
    hasPermission,
    capabilities,
    openSection,
    automationEnabled: Boolean(automationNav.soarEnabled),
    isDemoUser,
    enabled: Boolean(user),
  });

  // Per-group readout maps & closed yellow action-count rollups.
  const automationReadouts = useMemo<Partial<Record<string, NavItemReadout>>>(() => {
    const map: Partial<Record<string, NavItemReadout>> = {};
    if (automationNav.pendingApprovals) {
      map['/automation/approvals'] = {
        text: `${automationNav.pendingApprovals} waiting`,
        warn: true,
        accessibleText: `${automationNav.pendingApprovals} waiting`,
      };
    }
    if (readouts.automationRuns12h) {
      map['/automation/runs'] = {
        bars: { values: readouts.automationRuns12h, label: 'Runs, last 12 hours' },
      };
    }
    if (readouts.automationFlowsCount) {
      map['/automation/flows'] = {
        text: String(readouts.automationFlowsCount),
        accessibleText: `${readouts.automationFlowsCount} flows`,
      };
    }
    return map;
  }, [automationNav.pendingApprovals, readouts.automationRuns12h, readouts.automationFlowsCount]);
  const automationClosedWarn = automationNav.pendingApprovals || undefined;

  const huntsReadouts = useMemo<Partial<Record<string, NavItemReadout>>>(() => {
    const map: Partial<Record<string, NavItemReadout>> = {};
    if (huntsCounts['/hunts/leads']) {
      map['/hunts/leads'] = {
        text: huntsCounts['/hunts/leads'],
        testId: 'nav-count',
        accessibleText: `${huntsCounts['/hunts/leads']} open`,
      };
    }
    if (huntsCounts['/hunts/escalations']) {
      map['/hunts/escalations'] = {
        text: huntsCounts['/hunts/escalations'],
        warn: true,
        testId: 'nav-count',
        accessibleText: `${huntsCounts['/hunts/escalations']} unacknowledged`,
      };
    }
    if (huntsCounts['/hunts/actors']) {
      map['/hunts/actors'] = {
        text: huntsCounts['/hunts/actors'],
        testId: 'nav-count',
        accessibleText: `${huntsCounts['/hunts/actors']} active`,
      };
    }
    return map;
  }, [huntsCounts]);
  const huntsClosedWarn = huntsCounts['/hunts/escalations'] || undefined;

  const rulesReadouts = useMemo<Partial<Record<string, NavItemReadout>>>(() => {
    const map: Partial<Record<string, NavItemReadout>> = {};
    if (readouts.ruleHits12h) {
      map['/rules'] = {
        bars: { values: readouts.ruleHits12h, label: 'Rule hits, last 12 hours' },
      };
    }
    if (readouts.lookupTablesCount) {
      map['/rules/lookup-tables'] = {
        text: String(readouts.lookupTablesCount),
        accessibleText: `${readouts.lookupTablesCount} tables`,
      };
    }
    if (readouts.iocIndicatorsCount) {
      map['/rules/ioc-lists'] = {
        text: String(readouts.iocIndicatorsCount),
        accessibleText: `${readouts.iocIndicatorsCount} indicators`,
      };
    }
    if (readouts.mitreCoverage) {
      map['/rules/coverage'] = {
        mitre: readouts.mitreCoverage,
      };
    }
    if (readouts.tuningPendingLabel) {
      map['/rules/tuning'] = {
        text: `${readouts.tuningPendingLabel} to review`,
        warn: true,
        accessibleText: `${readouts.tuningPendingLabel} to review`,
      };
    }
    if (huntsCounts[RULE_IDEAS_PATH]) {
      map[RULE_IDEAS_PATH] = {
        text: huntsCounts[RULE_IDEAS_PATH],
        testId: 'nav-count',
        accessibleText: `${huntsCounts[RULE_IDEAS_PATH]} ready`,
      };
    }
    return map;
  }, [
    readouts.ruleHits12h,
    readouts.lookupTablesCount,
    readouts.iocIndicatorsCount,
    readouts.mitreCoverage,
    readouts.tuningPendingLabel,
    huntsCounts,
  ]);
  const rulesClosedWarn = readouts.tuningPendingLabel;

  const logSourcesHref = ingestionHomeFor(hasPermission);
  const ingestionReadouts = useMemo<Partial<Record<string, NavItemReadout>>>(() => {
    const map: Partial<Record<string, NavItemReadout>> = {};
    if (readouts.silentSourcesCount) {
      map[logSourcesHref] = {
        text: `${readouts.silentSourcesCount} silent`,
        warn: true,
        accessibleText: `${readouts.silentSourcesCount} silent`,
      };
    }
    if (readouts.pipelineEvents12h) {
      map['/ingestion/pipelines'] = {
        bars: { values: readouts.pipelineEvents12h, label: 'Events, last 12 hours' },
      };
    }
    return map;
  }, [logSourcesHref, readouts.silentSourcesCount, readouts.pipelineEvents12h]);
  const ingestionClosedWarn = formatWarnRollup(readouts.silentSourcesCount ?? 0, false);

  const isIngestionItemActive = useCallback(
    (pathname: string, item: NavItem): boolean => {
      const matchesPath = pathname === item.href || pathname.startsWith(item.href + '/');
      const hasMoreSpecificMatch = filteredIngestionNavigation.some(
        (sibling) =>
          sibling.href !== item.href &&
          sibling.href.startsWith(item.href) &&
          (pathname === sibling.href || pathname.startsWith(sibling.href + '/')),
      );
      return matchesPath && !hasMoreSpecificMatch;
    },
    [filteredIngestionNavigation],
  );

  // Mobile menu state
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  // 3-state sidebar mode (expanded 244px → collapsed 60px → hidden 0px with header pill)
  const [sidebarMode, setSidebarMode] = useState<SidebarMode>(() => {
    try {
      const savedMode = localStorage.getItem('nanosiem-sidebar-mode');
      if (savedMode === 'expanded' || savedMode === 'collapsed' || savedMode === 'hidden') {
        return savedMode;
      }
      const savedLegacy = localStorage.getItem('nanosiem-sidebar-collapsed');
      return savedLegacy && Boolean(JSON.parse(savedLegacy)) ? 'collapsed' : 'expanded';
    } catch {
      return 'expanded';
    }
  });
  const sidebarCollapsed = sidebarMode !== 'expanded';
  const sidebarHidden = sidebarMode === 'hidden';

  const autoCollapsedRef = useRef(
    localStorage.getItem('nanosiem-sidebar-auto-collapsed') === 'true',
  );

  const [smartSidebarEnabled, setSmartSidebarEnabled] = useState<boolean>(() => {
    try {
      return localStorage.getItem('nanosiem-smart-sidebar') !== 'false';
    } catch {
      return true;
    }
  });

  useEffect(() => {
    const syncSmartSidebar = () => {
      try {
        setSmartSidebarEnabled(localStorage.getItem('nanosiem-smart-sidebar') !== 'false');
      } catch {
        setSmartSidebarEnabled(true);
      }
    };
    const onStorage = (e: StorageEvent) => {
      if (e.key === 'nanosiem-smart-sidebar') syncSmartSidebar();
    };
    window.addEventListener('nanosiem-smart-sidebar-changed', syncSmartSidebar);
    window.addEventListener('storage', onStorage);
    return () => {
      window.removeEventListener('nanosiem-smart-sidebar-changed', syncSmartSidebar);
      window.removeEventListener('storage', onStorage);
    };
  }, []);

  const pivtVisible = pivt.open === true && pivt.mode !== 'hidden';

  useEffect(() => {
    if (!smartSidebarEnabled) return;

    if (pivtVisible) {
      setSidebarMode((prev) => {
        if (prev === 'expanded') {
          autoCollapsedRef.current = true;
          localStorage.setItem('nanosiem-sidebar-auto-collapsed', 'true');
          return 'collapsed';
        }
        return prev;
      });
    } else if (autoCollapsedRef.current) {
      autoCollapsedRef.current = false;
      localStorage.setItem('nanosiem-sidebar-auto-collapsed', 'false');
      setSidebarMode('expanded');
    }
  }, [pivtVisible, smartSidebarEnabled]);

  useEffect(() => {
    localStorage.setItem('nanosiem-sidebar-mode', sidebarMode);
    localStorage.setItem('nanosiem-sidebar-collapsed', JSON.stringify(sidebarMode !== 'expanded'));
  }, [sidebarMode]);

  const toggleSidebar = useCallback(() => {
    autoCollapsedRef.current = false;
    localStorage.setItem('nanosiem-sidebar-auto-collapsed', 'false');
    setSidebarMode((prev) => (prev === 'expanded' ? 'collapsed' : 'expanded'));
  }, []);

  const hideSidebar = useCallback(() => {
    autoCollapsedRef.current = false;
    localStorage.setItem('nanosiem-sidebar-auto-collapsed', 'false');
    setSidebarMode('hidden');
  }, []);

  const toggleHideSidebar = useCallback(() => {
    autoCollapsedRef.current = false;
    localStorage.setItem('nanosiem-sidebar-auto-collapsed', 'false');
    setSidebarMode((prev) => (prev === 'hidden' ? 'expanded' : 'hidden'));
  }, []);

  const expandSidebar = useCallback(() => {
    autoCollapsedRef.current = false;
    localStorage.setItem('nanosiem-sidebar-auto-collapsed', 'false');
    setSidebarMode('expanded');
  }, []);

  // Scroll current page into view inside the nav list on route change or group open.
  useEffect(() => {
    const navEl = desktopNavRef.current;
    if (!navEl) return;
    const activeEl = navEl.querySelector<HTMLElement>('[aria-current="page"]');
    if (activeEl && typeof activeEl.scrollIntoView === 'function') {
      activeEl.scrollIntoView({ block: 'nearest' });
    }
  }, [location.pathname, openSection, sidebarCollapsed]);

  const handleNavClick = useCallback(
    (e: React.MouseEvent<HTMLAnchorElement>, href: string) => {
      setMobileMenuOpen(false);
      if (location.pathname === href) {
        e.preventDefault();
        navigate(href, { replace: true, state: { resetKey: Date.now() } });
      }
    },
    [location.pathname, navigate],
  );

  const handleNewSearch = useCallback(() => {
    setMobileMenuOpen(false);
    navigate('/search', { state: { resetKey: Date.now() } });
  }, [navigate]);

  const handleLogout = useCallback(async () => {
    await logout();
    navigate('/login', { replace: true });
  }, [logout, navigate]);

  const getUserInitials = () => {
    const name = user?.name?.trim();
    if (!name) return 'U';
    const parts = name.split(/\s+/).filter((p) => p.length > 0);
    if (parts.length >= 2 && parts[0].length > 0 && parts[1].length > 0) {
      return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
    }
    return name.substring(0, 2).toUpperCase() || 'U';
  };

  const getPrimaryRole = () => {
    if (!user?.roles || user.roles.length === 0) return 'User';
    return user.roles[0];
  };

  // Keyboard shortcuts:
  // - Cmd/Ctrl + B toggles sidebar between expanded and collapsed (or restores from hidden)
  // - Cmd/Ctrl + Shift + B toggles full-hidden sidebar into the top-bar pill
  // - Cmd/Ctrl + / starts a New search (Cmd/Ctrl + K stays owned by CommandPalette)
  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.shiftKey && !event.altKey && event.key.toLowerCase() === 'b') {
        if (isEditableElement(event.target)) return;
        event.preventDefault();
        toggleHideSidebar();
      } else if ((event.ctrlKey || event.metaKey) && !event.shiftKey && !event.altKey && event.key.toLowerCase() === 'b') {
        if (isEditableElement(event.target)) return;
        event.preventDefault();
        toggleSidebar();
      } else if ((event.ctrlKey || event.metaKey) && !event.shiftKey && !event.altKey && event.key === '/') {
        if (!canSearch || isEditableElement(event.target) || hasOpenModalDialog()) return;
        event.preventDefault();
        handleNewSearch();
      }
    };
    document.addEventListener('keydown', handleKeyDown);
    return () => document.removeEventListener('keydown', handleKeyDown);
  }, [toggleSidebar, toggleHideSidebar, canSearch, handleNewSearch]);

  const [environmentLabel, setEnvironmentLabel] = useState<string>(() => resolveEnvironmentLabel());
  useEffect(() => {
    setEnvironmentLabel(resolveEnvironmentLabel());
    return subscribeEnclaveSessionContext(() => {
      setEnvironmentLabel(resolveEnvironmentLabel());
    });
  }, []);

  const modGlyph = useMemo(() => (isMacPlatform() ? '⌘' : 'Ctrl'), []);
  const platformProblem = readouts.platformProblemStatus;
  const platformWarningLabel =
    platformProblem === 'critical' ? 'Platform issue' : 'Platform warning';

  /** Render one flat top-level nav link (desktop rail or mobile drawer). */
  const renderFlatLink = (
    item: NavItem,
    opts?: {
      collapsed?: boolean;
      chip?: string;
      activeOverride?: boolean;
    },
  ) => {
    const Icon = item.icon;
    const isActive = opts?.activeOverride ?? isTopLevelItemActive(location.pathname, item);
    const collapsed = opts?.collapsed ?? false;
    const baseLabel = navItemLabel(item);
    const ariaLabel = opts?.chip ? `${baseLabel}, ${opts.chip} open` : baseLabel;

    return (
      <Link
        key={item.name}
        to={item.href}
        onClick={(e) => handleNavClick(e, item.href)}
        aria-current={isActive ? 'page' : undefined}
        aria-label={ariaLabel}
        title={collapsed ? ariaLabel : undefined}
        data-active={isActive ? 'true' : undefined}
        className={cn('nano-nav-row', isActive && 'is-active')}
      >
        <Icon className="w-4 h-4" />
        {!collapsed && <span className="truncate">{item.name}</span>}
        {!collapsed && item.beta && <BetaBadge className="ml-auto" />}
        {!collapsed && opts?.chip && (
          <span
            className="nano-nav-end is-chip"
            data-testid={
              item.href === '/alerts'
                ? 'nav-alerts-chip'
                : item.href === '/inbox'
                  ? 'nav-cases-chip'
                  : undefined
            }
          >
            {opts.chip}
          </span>
        )}
        {collapsed && opts?.chip && <span className="nano-nav-dot" aria-hidden="true" />}
      </Link>
    );
  };

  /** Shared nav items list for expanded desktop rail and mobile sheet. */
  const renderExpandedSections = (isMobile = false) => (
    <>
      {topUnlabeledItems.map((item) => renderFlatLink(item))}

      {hasRespondItems && (
        <>
          <span className="nano-nav-section-label">Respond</span>
          {alertsItem && renderFlatLink(alertsItem, { chip: readouts.alertsChip })}

          {casesItem &&
            renderFlatLink(casesItem, {
              activeOverride: isCasesActive,
              chip: readouts.myCasesLabel,
            })}

          {automationItems.length > 0 && (
            <NavGroup
              icon={AUTOMATION_SECTION_ICON}
              iconStrokeWidth={1.5}
              label="Automation"
              items={automationItems}
              isOpen={automationOpen}
              isGroupActive={isAutomationActive}
              onToggle={() => toggleSection('automation')}
              pathname={location.pathname}
              handleNavClick={handleNavClick}
              isItemActive={isAutomationItemActive}
              readouts={automationReadouts}
              closedWarnLabel={automationClosedWarn}
              beta
              testId={isMobile ? undefined : 'nav-automation'}
              itemsTestId={isMobile ? undefined : 'nav-automation-items'}
            />
          )}

          {filteredHuntsNavigation.length > 0 && (
            <NavGroup
              icon={NavCrosshair}
              label="Hunts"
              items={filteredHuntsNavigation}
              isOpen={huntsOpen}
              isGroupActive={isHuntsActive}
              onToggle={() => toggleSection('hunts')}
              pathname={location.pathname}
              handleNavClick={handleNavClick}
              isItemActive={isHuntsItemActive}
              readouts={huntsReadouts}
              closedWarnLabel={huntsClosedWarn}
              beta
              testId={isMobile ? undefined : 'nav-hunts'}
              itemsTestId={isMobile ? undefined : 'nav-hunts-items'}
            />
          )}

          {notebooksItem && renderFlatLink(notebooksItem)}
        </>
      )}

      {hasDetectItems && (
        <>
          <span className="nano-nav-section-label">Detect</span>
          {filteredDetectionNavigation.length > 0 && (
            <NavGroup
              icon={NavShield}
              label="Rules"
              items={filteredDetectionNavigation}
              isOpen={detectionsOpen}
              isGroupActive={isDetectionActive}
              onToggle={() => toggleSection('detections')}
              pathname={location.pathname}
              handleNavClick={handleNavClick}
              isItemActive={isDetectionItemActive}
              readouts={rulesReadouts}
              closedWarnLabel={rulesClosedWarn}
              testId={isMobile ? undefined : 'nav-rules'}
              itemsTestId={isMobile ? undefined : 'nav-rules-items'}
            />
          )}
          {riskItem && renderFlatLink(riskItem)}
          {baselinesItem && renderFlatLink(baselinesItem)}
        </>
      )}

      {hasPlatformItems && (
        <>
          <span className="nano-nav-section-label">Platform</span>
          {observabilityItem && renderFlatLink(observabilityItem)}
          {healthItem && renderFlatLink(healthItem)}

          {filteredIngestionNavigation.length > 0 && (
            <NavGroup
              icon={NavDownload}
              label="Ingestion"
              items={filteredIngestionNavigation}
              isOpen={ingestionOpen}
              isGroupActive={isIngestionActive}
              onToggle={() => toggleSection('ingestion')}
              pathname={location.pathname}
              handleNavClick={handleNavClick}
              isItemActive={isIngestionItemActive}
              readouts={ingestionReadouts}
              closedWarnLabel={ingestionClosedWarn}
              testId={isMobile ? undefined : 'nav-ingestion'}
              itemsTestId={isMobile ? undefined : 'nav-ingestion-items'}
            />
          )}

          {canMarketplace &&
            renderFlatLink(
              { name: 'Marketplace', href: '/marketplace', icon: NavSquares },
              { activeOverride: isMarketplaceActive },
            )}

          {filteredSettingsNavigation.length > 0 &&
            renderFlatLink(
              { name: 'Settings', href: settingsHome, icon: NavGear },
              { activeOverride: isSettingsActive },
            )}
        </>
      )}
    </>
  );

  return (
    <div
      className="relative h-screen text-foreground flex flex-col overflow-hidden"
      style={{ background: 'var(--background)' }}
    >
      <EnclaveContextBanner />
      <div className="flex-1 min-h-0 flex overflow-hidden">
        {/* Desktop left rail: fixed header + New search, scrollable nav list, fixed env card + account */}
        <aside
          data-testid="app-rail"
          data-mode={sidebarMode}
          data-collapsed={sidebarCollapsed ? 'true' : 'false'}
          aria-hidden={sidebarHidden || undefined}
          inert={sidebarHidden}
          className={cn(
            'nano-left-nav hidden md:flex',
            sidebarMode === 'hidden'
              ? 'is-collapsed is-hidden w-0'
              : sidebarMode === 'collapsed'
                ? 'is-collapsed w-[60px]'
                : 'w-[244px]',
          )}
        >
          {/* Fixed top: Logo + Collapse button + New search */}
          <div className="nano-nav-top">
            <div className="nano-nav-header">
              <Link
                to="/"
                onClick={(e) => handleNavClick(e, '/')}
                aria-label="nano home"
                data-testid={sidebarCollapsed ? 'nav-collapsed-logo' : 'nav-logo'}
                className={cn(
                  'nano-nav-logo-link',
                  sidebarCollapsed ? 'nano-nav-sq' : 'inline-flex items-center rounded-md',
                )}
                title={sidebarCollapsed ? (branding.organizationName || 'nano') : undefined}
              >
                {sidebarCollapsed ? (
                  <Logo className="w-[17px] h-[17px]" size="small" />
                ) : customHeaderLogo ? (
                  <span className="inline-flex items-center gap-2">
                    <img
                      src={customHeaderLogo}
                      alt={branding.organizationName || 'Organization logo'}
                      className="max-h-[22px] max-w-[124px] object-contain"
                      data-testid="nav-custom-logo"
                    />
                    <span className="h-3.5 w-px shrink-0 bg-border" aria-hidden="true" />
                    <Logo className="h-[13px] w-[13px] shrink-0 text-muted-foreground" size="small" alt="" />
                  </span>
                ) : (
                  <Logo className="h-[17px]" size="normal" />
                )}
              </Link>
              {sidebarCollapsed ? (
                <div className="flex items-center justify-center gap-0.5">
                  <button
                    type="button"
                    data-testid="nav-hide-toggle"
                    onClick={hideSidebar}
                    className="nano-nav-sq !w-6 !h-6"
                    aria-label="Hide navigation"
                    title={`Hide navigation (${modGlyph}⇧B)`}
                  >
                    <ChevronsLeft className="w-3.5 h-3.5" strokeWidth={1.75} />
                  </button>
                  <button
                    type="button"
                    data-testid="nav-collapse-toggle"
                    onClick={toggleSidebar}
                    className="nano-nav-sq !w-6 !h-6"
                    aria-label="Expand navigation"
                    title={`Expand navigation (${modGlyph}B)`}
                  >
                    <NavCollapse className="w-3.5 h-3.5 rotate-180" />
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  data-testid="nav-collapse-toggle"
                  onClick={toggleSidebar}
                  className="nano-nav-sq"
                  aria-label="Collapse navigation"
                  title={`Collapse navigation (${modGlyph}B)`}
                >
                  <NavCollapse className="w-4 h-4" />
                </button>
              )}
            </div>

            {canSearch && (
              <button
                type="button"
                data-testid="nav-new-search"
                onClick={handleNewSearch}
                className="nano-nav-go"
                aria-label={sidebarCollapsed ? 'New search' : undefined}
                title={sidebarCollapsed ? `New search (${modGlyph}/)` : `Start a new search (${modGlyph}/)`}
              >
                <Plus className="w-4 h-4" strokeWidth={1.8} aria-hidden="true" />
                {!sidebarCollapsed && (
                  <>
                    <span>New search</span>
                    <span className="nano-nav-end" aria-hidden="true">
                      {modGlyph} /
                    </span>
                  </>
                )}
              </button>
            )}
          </div>

          {/* Scrollable middle navigation list */}
          <nav
            {...preloadOnIntent}
            ref={desktopNavRef}
            aria-label="Main"
            className="nano-nav-scroll scrollbar-thin"
          >
            {sidebarCollapsed ? (
              <>
                {topUnlabeledItems.map((item) => renderFlatLink(item, { collapsed: true }))}

                {hasRespondItems && (
                  <>
                    {topUnlabeledItems.length > 0 && <hr className="nano-nav-divider" />}
                    {alertsItem &&
                      renderFlatLink(alertsItem, { collapsed: true, chip: readouts.alertsChip })}

                    {casesItem &&
                      renderFlatLink(casesItem, {
                        collapsed: true,
                        activeOverride: isCasesActive,
                        chip: readouts.myCasesLabel,
                      })}

                    {automationItems.length > 0 && (
                      <div data-testid="nav-automation">
                        <CollapsedSectionFlyout
                          icon={AUTOMATION_SECTION_ICON}
                          label="Automation"
                          items={automationItems}
                          isActive={isAutomationActive}
                          location={location}
                          handleNavClick={handleNavClick}
                          isItemActive={isAutomationItemActive}
                          badges={automationBadges}
                          readouts={automationReadouts}
                          hasAlertDot={Boolean(automationClosedWarn)}
                          dotWarn
                          beta
                        />
                      </div>
                    )}

                    {filteredHuntsNavigation.length > 0 && (
                      <div data-testid="nav-hunts">
                        <CollapsedSectionFlyout
                          icon={NavCrosshair}
                          label="Hunts"
                          items={filteredHuntsNavigation}
                          isActive={isHuntsActive}
                          location={location}
                          handleNavClick={handleNavClick}
                          beta
                          isItemActive={isHuntsItemActive}
                          badges={huntsCounts}
                          readouts={huntsReadouts}
                          hasAlertDot={Boolean(huntsClosedWarn)}
                          dotWarn
                          testId="nav-hunts-trigger"
                          onOpenChange={setHuntsFlyoutOpen}
                        />
                      </div>
                    )}

                    {notebooksItem && renderFlatLink(notebooksItem, { collapsed: true })}
                  </>
                )}

                {hasDetectItems && (
                  <>
                    <hr className="nano-nav-divider" />
                    {filteredDetectionNavigation.length > 0 && (
                      <CollapsedSectionFlyout
                        icon={NavShield}
                        label="Rules"
                        items={filteredDetectionNavigation}
                        isActive={isDetectionActive}
                        location={location}
                        handleNavClick={handleNavClick}
                        isItemActive={isDetectionItemActive}
                        badges={huntsCounts}
                        readouts={rulesReadouts}
                        hasAlertDot={Boolean(rulesClosedWarn)}
                        dotWarn
                        onOpenChange={setDetectionsFlyoutOpen}
                      />
                    )}
                    {riskItem && renderFlatLink(riskItem, { collapsed: true })}
                    {baselinesItem && renderFlatLink(baselinesItem, { collapsed: true })}
                  </>
                )}

                {hasPlatformItems && (
                  <>
                    <hr className="nano-nav-divider" />
                    {observabilityItem && renderFlatLink(observabilityItem, { collapsed: true })}
                    {healthItem && renderFlatLink(healthItem, { collapsed: true })}
                    {filteredIngestionNavigation.length > 0 && (
                      <CollapsedSectionFlyout
                        icon={NavDownload}
                        label="Ingestion"
                        items={filteredIngestionNavigation}
                        isActive={isIngestionActive}
                        location={location}
                        handleNavClick={handleNavClick}
                        isItemActive={isIngestionItemActive}
                        readouts={ingestionReadouts}
                        hasAlertDot={Boolean(ingestionClosedWarn)}
                        dotWarn
                      />
                    )}
                    {canMarketplace &&
                      renderFlatLink(
                        { name: 'Marketplace', href: '/marketplace', icon: NavSquares },
                        { collapsed: true, activeOverride: isMarketplaceActive },
                      )}
                    {filteredSettingsNavigation.length > 0 &&
                      renderFlatLink(
                        { name: 'Settings', href: settingsHome, icon: NavGear },
                        { collapsed: true, activeOverride: isSettingsActive },
                      )}
                  </>
                )}
              </>
            ) : (
              renderExpandedSections(false)
            )}
          </nav>

          {/* Fixed footer: Environment card + Account button */}
          <div className="nano-nav-footer">
            {(!sidebarCollapsed || platformProblem) && (
              <div className="nano-nav-env-card" data-testid="nav-environment-card">
                {!sidebarCollapsed && (
                  <div className="nano-nav-env-row" title={`Environment: ${environmentLabel}`}>
                    <Server
                      className="w-4 h-4 shrink-0"
                      style={{ color: 'var(--nav-t3)' }}
                      strokeWidth={1.6}
                      aria-hidden="true"
                    />
                    <span className="truncate" data-testid="nav-environment-name">
                      {environmentLabel}
                    </span>
                  </div>
                )}
                {platformProblem && (
                  <Link
                    to="/platform/health"
                    onClick={(e) => handleNavClick(e, '/platform/health')}
                    className="nano-nav-env-row"
                    data-testid="nav-platform-warning"
                    aria-label={platformWarningLabel}
                    title={sidebarCollapsed ? platformWarningLabel : undefined}
                  >
                    <AlertTriangle
                      className="w-4 h-4 shrink-0"
                      style={{
                        color: platformProblem === 'critical' ? 'var(--nav-bad)' : 'var(--nav-warn)',
                      }}
                      strokeWidth={1.7}
                      aria-hidden="true"
                    />
                    {!sidebarCollapsed && (
                      <>
                        <span className="truncate">{platformWarningLabel}</span>
                        <span className="nano-nav-end" aria-hidden="true">
                          <ChevronRight className="w-3.5 h-3.5" />
                        </span>
                      </>
                    )}
                  </Link>
                )}
              </div>
            )}

            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                {!sidebarCollapsed ? (
                  <button
                    type="button"
                    data-testid="user-menu"
                    className="nano-nav-user"
                  >
                    <i className="nano-nav-user-avatar" aria-hidden="true">
                      {getUserInitials()}
                    </i>
                    <span className="nano-nav-user-meta">
                      <span className="nano-nav-user-name">{user?.name || 'User'}</span>
                      <span className="nano-nav-user-role">{getPrimaryRole()}</span>
                    </span>
                    <span className="nano-nav-end" aria-hidden="true">
                      <ChevronsUpDown className="w-4 h-4" />
                    </span>
                  </button>
                ) : (
                  <button
                    type="button"
                    data-testid="user-menu"
                    className="nano-nav-user"
                    aria-label={`Account: ${user?.name || 'User'}`}
                    title={user?.name || 'User'}
                  >
                    <i className="nano-nav-user-avatar" aria-hidden="true">
                      {getUserInitials()}
                    </i>
                  </button>
                )}
              </DropdownMenuTrigger>
              <UserMenuContent
                onLogout={handleLogout}
                onUserSettings={() => navigate('/settings/user')}
              />
            </DropdownMenu>
          </div>
        </aside>

        {/* Main column */}
        <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
          <BreadcrumbProvider>
            <TopBar
              onMobileMenuOpen={() => setMobileMenuOpen(true)}
              pivt={pivt}
              sidebarHidden={sidebarHidden}
              onExpandSidebar={expandSidebar}
              hasNavAttention={Boolean(
                readouts.alertsChip ||
                  automationNav.pendingApprovals ||
                  readouts.tuningPendingCount ||
                  readouts.silentSourcesCount ||
                  platformProblem,
              )}
              modGlyph={modGlyph}
            />

            <div className="flex-1 flex min-h-0 min-w-0 overflow-hidden">
              {(() => {
                const mainContent = (
                  <main className="flex-1 flex flex-col min-w-0 overflow-x-hidden md:[overflow-x:clip]">
                    <DiskSpaceBanner />
                    <LicenseBanner />
                    <UpdateAvailableBanner />
                    <BackupStatusBanner />
                    <CapacityWarningBanner />
                    <DemoBanner />
                    <div
                      ref={scrollContainerRef}
                      className="nano-scrollbar-gutter relative flex-1 overflow-y-auto overflow-x-hidden md:[overflow-x:clip] p-3 min-w-0"
                    >
                      <ScrollContainerProvider value={scrollContainerRef}>
                        <SidebarCollapsedProvider value={sidebarCollapsed}>
                          {children}
                        </SidebarCollapsedProvider>
                      </ScrollContainerProvider>
                    </div>
                  </main>
                );
                return capabilities.melod ? (
                  <PivtShellOverlay state={pivt}>{mainContent}</PivtShellOverlay>
                ) : (
                  mainContent
                );
              })()}
            </div>

            <StatusBar />
          </BreadcrumbProvider>
        </div>
      </div>

      {/* Mobile navigation drawer — mirrors the redesigned desktop left nav */}
      <Sheet open={mobileMenuOpen} onOpenChange={setMobileMenuOpen}>
        <SheetContent side="left" className="w-[264px] p-0 flex flex-col border-r border-border">
          <SheetTitle className="sr-only">Navigation</SheetTitle>
          <div className="nano-left-nav !w-full !border-r-0 flex-1">
            <div className="nano-nav-top">
              <div className="nano-nav-header">
                <Link
                  to="/"
                  onClick={(e) => handleNavClick(e, '/')}
                  className="inline-flex items-center"
                >
                  {customHeaderLogo ? (
                    <span className="inline-flex items-center gap-2">
                      <img
                        src={customHeaderLogo}
                        alt={branding.organizationName || 'Organization logo'}
                        className="max-h-[22px] max-w-[136px] object-contain"
                      />
                      <span className="h-3.5 w-px shrink-0 bg-border" aria-hidden="true" />
                      <Logo className="h-[13px] w-[13px] shrink-0 text-muted-foreground" size="small" alt="" />
                    </span>
                  ) : (
                    <Logo className="h-[17px]" size="normal" />
                  )}
                </Link>
              </div>
              {canSearch && (
                <button type="button" onClick={handleNewSearch} className="nano-nav-go">
                  <Plus className="w-4 h-4" strokeWidth={1.8} aria-hidden="true" />
                  <span>New search</span>
                </button>
              )}
            </div>

            <nav {...preloadOnIntent} aria-label="Mobile navigation" className="nano-nav-scroll scrollbar-thin">
              {renderExpandedSections(true)}
            </nav>

            <div className="nano-nav-footer">
              <div className="nano-nav-env-card">
                <div className="nano-nav-env-row">
                  <Server
                    className="w-4 h-4 shrink-0"
                    style={{ color: 'var(--nav-t3)' }}
                    strokeWidth={1.6}
                    aria-hidden="true"
                  />
                  <span className="truncate">{environmentLabel}</span>
                </div>
                {platformProblem && (
                  <Link
                    to="/platform/health"
                    onClick={(e) => handleNavClick(e, '/platform/health')}
                    className="nano-nav-env-row"
                  >
                    <AlertTriangle
                      className="w-4 h-4 shrink-0"
                      style={{
                        color: platformProblem === 'critical' ? 'var(--nav-bad)' : 'var(--nav-warn)',
                      }}
                      strokeWidth={1.7}
                      aria-hidden="true"
                    />
                    <span className="truncate">{platformWarningLabel}</span>
                    <span className="nano-nav-end" aria-hidden="true">
                      <ChevronRight className="w-3.5 h-3.5" />
                    </span>
                  </Link>
                )}
              </div>

              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <button type="button" data-testid="mobile-user-menu" className="nano-nav-user">
                    <i className="nano-nav-user-avatar" aria-hidden="true">
                      {getUserInitials()}
                    </i>
                    <span className="nano-nav-user-meta">
                      <span className="nano-nav-user-name">{user?.name || 'User'}</span>
                      <span className="nano-nav-user-role">{getPrimaryRole()}</span>
                    </span>
                    <span className="nano-nav-end" aria-hidden="true">
                      <ChevronsUpDown className="w-4 h-4" />
                    </span>
                  </button>
                </DropdownMenuTrigger>
                <UserMenuContent
                  onLogout={handleLogout}
                  onUserSettings={() => {
                    setMobileMenuOpen(false);
                    navigate('/settings/user');
                  }}
                />
              </DropdownMenu>
            </div>
          </div>
        </SheetContent>
      </Sheet>

      {/* Command Palette (Cmd+K) */}
      <Suspense fallback={null}>
        <CommandPalette />
      </Suspense>
    </div>
  );
}

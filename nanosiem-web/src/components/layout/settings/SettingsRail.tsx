// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Settings rail — left navigation strip for the dedicated /settings shell.
 * Mirrors `design-ref/shadcn/settings-shell.jsx` `SettingsRail`.
 *
 * Sections are read from `sections.ts`. Permission-gated items are filtered
 * out before render.
 */

import { useEffect, useMemo, useRef, useState, type CSSProperties } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { ChevronDown, ChevronLeft, ChevronRight, Search as SearchIcon, Settings as SettingsIcon, X } from 'lucide-react';
import { preloadOnIntent } from '@/lib/route-preload';
import { cn } from '@/lib/utils';
import { useAuth } from '@/contexts/AuthContext';
import { useCapabilities } from '@/hooks/use-capabilities';
import { useDeploymentFlags } from '@/hooks/use-air-gap';
import {
  normalizeUpdateVersion,
  useSelfHostedFlags,
  useSystemUpdateStatus,
} from '@/lib/update-banner';
import { RailThemeStrip } from '../RailThemeSwitcher';
import {
  SETTINGS_GROUPS,
  SETTINGS_SECTIONS,
  type SettingsSection,
  type SettingsSectionChild,
  resolveActiveSection,
  isSectionVisible,
} from './sections';

const SUBROW_STRIDE_PX = 28;
const SUBROW_CENTER_OFFSET_PX = 14;

function hasAny(perms: string | string[] | undefined, check: (p: string) => boolean): boolean {
  if (!perms) return true;
  if (Array.isArray(perms)) return perms.length === 0 || perms.some(check);
  return check(perms);
}

interface RailItemBadge {
  label: string;
  tone: 'primary' | 'warning';
  title: string;
}

interface RailItemProps {
  section: SettingsSection;
  activeId: string | null;
  parentId: string | null;
  isOpen: boolean;
  onToggle: () => void;
  filteredChildren: SettingsSectionChild[];
  onNavigate?: () => void;
  badge?: RailItemBadge | null;
}

function RailItem({ section, activeId, parentId, isOpen, onToggle, filteredChildren, onNavigate, badge }: RailItemProps) {
  const navigate = useNavigate();
  const [hoveredIndex, setHoveredIndex] = useState<number | null>(null);
  const [focusedIndex, setFocusedIndex] = useState<number | null>(null);
  const Icon = section.icon;
  const hasChildren = filteredChildren.length > 0;
  const isActive = activeId === section.id || parentId === section.id;

  useEffect(() => {
    if (!isOpen) {
      setHoveredIndex(null);
      setFocusedIndex(null);
    }
  }, [isOpen]);

  const activeChildIdx = filteredChildren.findIndex((c) => c.id === activeId);
  const traceIndex = hoveredIndex ?? focusedIndex ?? (activeChildIdx >= 0 ? activeChildIdx : null);
  const traceY = traceIndex !== null ? traceIndex * SUBROW_STRIDE_PX + SUBROW_CENTER_OFFSET_PX : 0;
  const parentHighlighted = hasChildren
    ? (!isOpen && isActive) || (activeId === section.id && activeChildIdx < 0)
    : isActive;

  const handleClick = () => {
    if (hasChildren) onToggle();
    navigate(section.href);
    onNavigate?.();
  };

  return (
    <div>
      <button
        type="button"
        onClick={handleClick}
        aria-expanded={hasChildren ? isOpen : undefined}
        data-active={parentHighlighted ? 'true' : undefined}
        className={cn('nano-nav-row', parentHighlighted && 'is-active')}
        title={section.desc}
      >
        <Icon className="w-4 h-4" strokeWidth={1.5} aria-hidden="true" />
        <span className="truncate">{section.label}</span>
        {badge && !hasChildren && (
          <span
            className="nano-nav-end inline-flex items-center gap-1"
            data-testid={`settings-rail-${section.id}-badge`}
            title={badge.title}
            aria-label={badge.title}
          >
            <span
              className={cn(
                'h-1.5 w-1.5 rounded-full shrink-0',
                badge.tone === 'warning' ? 'bg-warning' : 'bg-primary',
              )}
              aria-hidden="true"
            />
            {badge.label && (
              <span
                className={cn(
                  'font-mono text-[10px] leading-none',
                  badge.tone === 'warning' ? 'text-warning' : 'text-primary',
                )}
              >
                {badge.label}
              </span>
            )}
          </span>
        )}
        {hasChildren && (
          <span className="nano-nav-end">
            {isOpen ? (
              <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" />
            ) : (
              <ChevronRight className="w-3.5 h-3.5" aria-hidden="true" />
            )}
          </span>
        )}
      </button>

      {hasChildren && isOpen && (
        <div
          className="nano-nav-group-items"
          onMouseLeave={() => setHoveredIndex(null)}
        >
          {filteredChildren.map((c, idx) => {
            const cActive = activeId === c.id;
            return (
              <Link
                key={c.id}
                to={c.href}
                onClick={() => onNavigate?.()}
                onMouseEnter={() => setHoveredIndex(idx)}
                onFocus={() => setFocusedIndex(idx)}
                onBlur={() => setFocusedIndex((prev) => (prev === idx ? null : prev))}
                aria-current={cActive ? 'page' : undefined}
                data-active={cActive ? 'true' : undefined}
                className={cn('nano-nav-subrow', cActive && 'is-active')}
              >
                <span className="truncate flex-1">{c.label}</span>
              </Link>
            );
          })}
          <span
            className={cn('nano-nav-trace', traceIndex !== null && 'is-visible')}
            style={{ '--trace-y': `${traceY}px` } as CSSProperties}
            data-trace-index={traceIndex !== null ? String(traceIndex) : ''}
            aria-hidden="true"
          />
        </div>
      )}
    </div>
  );
}

interface SettingsRailProps {
  onBackToApp: () => void;
  onNavigate?: () => void;
  inDrawer?: boolean;
  className?: string;
}

export function SettingsRail({ onBackToApp, onNavigate, inDrawer = false, className }: SettingsRailProps) {
  const location = useLocation();
  const { hasPermission, hasAnyPermission, isDemoUser, user } = useAuth();
  const { capabilities, edition } = useCapabilities();
  // NAN-5724 / NAN-6458: shared fail-closed deployment + self-hosted eligibility flags.
  const {
    isAirGap,
    storageEngine,
    isManaged,
    isMsspEnclave,
    isHostedOperator,
    isSelfUpgradeCallerEligible: callerEligible,
    canCheckUpdates: updatesCheckEnabled,
  } = useSelfHostedFlags(useDeploymentFlags());
  const [query, setQuery] = useState('');
  const [openGroups, setOpenGroups] = useState<Record<string, boolean>>({ access: true });
  const inputRef = useRef<HTMLInputElement>(null);

  const { data: updateStatus } = useSystemUpdateStatus(updatesCheckEnabled);

  const updatesBadge = useMemo<RailItemBadge | null>(() => {
    if (!updatesCheckEnabled || !updateStatus || updateStatus.airgap_mode) {
      return null;
    }
    if (!updateStatus.update_available || !updateStatus.latest_release?.version) {
      return null;
    }
    const ver = normalizeUpdateVersion(updateStatus.latest_release.version);
    if (!ver) return null;
    const security = updateStatus.latest_release.security_release;
    return {
      label: security ? 'Security' : `v${ver}`,
      tone: security ? 'warning' : 'primary',
      title: security ? `Security update available: v${ver}` : `Update available: v${ver}`,
    };
  }, [updatesCheckEnabled, updateStatus]);

  const { sectionId: activeId, parentId } = useMemo(
    () => resolveActiveSection(location.pathname, location.search),
    [location.pathname, location.search],
  );

  // Auto-open the parent of the active child.
  useEffect(() => {
    if (parentId && !openGroups[parentId]) {
      setOpenGroups(prev => ({ ...prev, [parentId]: true }));
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [parentId]);

  const checkPerm = (p: string) => hasPermission(p);

  // Filter visible sections + their children.
  const visibleSections = useMemo(() => {
    return SETTINGS_SECTIONS
      .map((s): SettingsSection | null => {
        if (
          !isSectionVisible(s, {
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
          })
        ) {
          return null;
        }
        const children = (s.children || []).filter(c => {
          if (c.capability && !capabilities[c.capability]) return false;
          return hasAny(c.permissions, checkPerm);
        });
        return { ...s, children };
      })
      .filter((s): s is SettingsSection => s !== null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hasPermission, hasAnyPermission, isDemoUser, capabilities, edition, isAirGap, storageEngine, isManaged, isMsspEnclave, isHostedOperator, callerEligible]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return visibleSections;
    return visibleSections
      .map((s): SettingsSection | null => {
        const selfMatch = s.label.toLowerCase().includes(q) || s.desc.toLowerCase().includes(q);
        const kids = (s.children || []).filter(c => c.label.toLowerCase().includes(q));
        if (selfMatch || kids.length) return { ...s, children: kids.length ? kids : s.children };
        return null;
      })
      .filter((s): s is SettingsSection => s !== null);
  }, [query, visibleSections]);

  const byGroup = useMemo(() => {
    const out: Record<string, SettingsSection[]> = {};
    for (const g of SETTINGS_GROUPS) out[g.id] = [];
    for (const s of filtered) out[s.group]?.push(s);
    return out;
  }, [filtered]);

  const isLanding = location.pathname === '/settings' || location.pathname === '/settings/';

  // Clear sidebar search when entering /settings landing where the box is hidden (UI-022).
  useEffect(() => {
    if (isLanding) setQuery('');
  }, [isLanding]);

  // ⌘K focuses search on settings sub-pages (desktop rail only; /settings landing owns ⌘K — UI-022).
  useEffect(() => {
    if (inDrawer || isLanding) return;
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === 'k') {
        // Only steal ⌘K when the user is inside the settings shell. Other
        // pages (Search, etc.) might bind it themselves.
        if (location.pathname.startsWith('/settings')) {
          e.preventDefault();
          inputRef.current?.focus();
        }
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [inDrawer, isLanding, location.pathname]);

  const initials = useMemo(() => {
    const name = user?.name?.trim() || user?.email?.trim() || '';
    if (!name) return 'U';
    const parts = name.split(/\s+/).filter(Boolean);
    if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
    return name.substring(0, 2).toUpperCase();
  }, [user]);

  return (
    <aside
      data-testid={inDrawer ? 'settings-rail-mobile' : 'settings-rail'}
      className={cn(
        'nano-left-nav',
        inDrawer ? '!w-full !border-r-0 flex-1' : 'row-span-3 col-start-1',
        className,
      )}
    >
      {/* Header — back-to-app + title + search */}
      <div className="nano-nav-top">
        <div className="nano-nav-header !justify-start gap-2 !pl-0">
          <button
            type="button"
            onClick={onBackToApp}
            className="nano-nav-sq"
            title="Back to app"
            aria-label="Back to app"
          >
            <ChevronLeft className="w-4 h-4" strokeWidth={1.75} aria-hidden="true" />
          </button>
          <div className="flex items-center gap-2 text-[var(--nav-t1)]">
            <SettingsIcon className="w-4 h-4 text-[var(--nav-t2)]" strokeWidth={1.5} aria-hidden="true" />
            <span className="text-[13px] font-medium tracking-[-0.005em]">Settings</span>
          </div>
        </div>

        {/* Search (hidden on /settings landing where LandingSearch owns search + ⌘K — UI-022) */}
        {!isLanding && (
          <div className="nano-nav-go !cursor-text focus-within:border-[var(--nav-acc)]">
            <SearchIcon className="w-4 h-4 shrink-0" strokeWidth={1.7} aria-hidden="true" />
            <input
              ref={inputRef}
              type="text"
              value={query}
              onChange={e => setQuery(e.target.value)}
              placeholder="Search settings…"
              className="flex-1 min-w-0 bg-transparent outline-none focus-visible:!outline-none text-[13px] font-normal text-[var(--nav-t1)] placeholder:text-[var(--nav-t3)]"
            />
            {query ? (
              <button
                type="button"
                onClick={() => setQuery('')}
                aria-label="Clear settings search"
                className="inline-flex items-center justify-center text-[var(--nav-t3)] hover:text-[var(--nav-t1)]"
              >
                <X className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            ) : (
              <span className="nano-nav-end" aria-hidden="true">⌘K</span>
            )}
          </div>
        )}
      </div>

      {/* Body — grouped sections */}
      <nav {...preloadOnIntent} aria-label="Settings" className="nano-nav-scroll scrollbar-thin">
        {SETTINGS_GROUPS.map(g => {
          const items = byGroup[g.id] || [];
          if (!items.length) return null;
          return (
            <div key={g.id} className="flex flex-col gap-[1px]">
              <span className="nano-nav-section-label">
                {g.label}
              </span>
              {items.map(s => (
                <RailItem
                  key={s.id}
                  section={s}
                  activeId={activeId}
                  parentId={parentId}
                  isOpen={!!openGroups[s.id]}
                  onToggle={() => setOpenGroups(o => ({ ...o, [s.id]: !o[s.id] }))}
                  filteredChildren={s.children || []}
                  onNavigate={onNavigate}
                  badge={s.id === 'updates' ? updatesBadge : null}
                />
              ))}
            </div>
          );
        })}

        {query && filtered.length === 0 && (
          <div className="px-3 py-6 text-center text-[12px] text-[var(--nav-t3)]">
            No settings match "<span className="text-[var(--nav-t1)]">{query}</span>".
          </div>
        )}
      </nav>

      {/* User footer */}
      <div className="nano-nav-footer">
        {/* NAN-5858: the Settings shell's light/dark toggle and theme strip
            live here, matching the app rail (the topbar copy is gone). */}
        <RailThemeStrip className="px-0.5" testId="settings-rail-theme" />
        <Link
          to="/settings/user"
          onClick={() => onNavigate?.()}
          title="User settings"
          aria-current={location.pathname === '/settings/user' ? 'page' : undefined}
          className={cn(
            'nano-nav-user no-underline',
            location.pathname === '/settings/user' && 'bg-[var(--nav-on)]',
          )}
        >
          <i className="nano-nav-user-avatar" aria-hidden="true">
            {initials}
          </i>
          <span className="nano-nav-user-meta">
            <span className="nano-nav-user-name">{user?.name || user?.email || 'User'}</span>
            <span className="nano-nav-user-role">{user?.roles?.[0] || 'User'}</span>
          </span>
        </Link>
      </div>
    </aside>
  );
}

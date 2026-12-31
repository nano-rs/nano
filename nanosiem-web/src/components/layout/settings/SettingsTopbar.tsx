// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Settings topbar: breadcrumb + Recent Changes button + PIVT/bell/help.
 * Mirrors `design-ref/shadcn/settings-shell.jsx` `SettingsTopbar`. The
 * light/dark toggle and theme strip live in the rail footer (NAN-5858).
 */

import { Link, useLocation } from 'react-router-dom';
import { Clock, Menu } from 'lucide-react';
import { Separator } from '@/components/ui/separator';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';
import { PivtSummon } from '@/enterprise/components/pivt/PivtSummon';
import { useCapabilities } from '@/hooks/use-capabilities';
import type { PivtState } from '@/enterprise/hooks/use-pivt-state';
import { NotificationBell } from '@/components/NotificationBell';
import { HelpMenu } from '@/components/support/HelpMenu';
import { GROUP_LABEL, SECTION_BY_ID, SETTINGS_LANDING_PERMISSIONS, resolveActiveSection } from './sections';
import { useRecentAuditChanges } from '@/hooks/use-api';
import { useAuth } from '@/contexts/AuthContext';
import { SHELL_READ_PERMISSIONS } from '@/lib/shell-permissions';

interface SettingsTopbarProps {
  onOpenAudit: () => void;
  auditOpen: boolean;
  pivt: PivtState;
  onMobileMenuOpen?: () => void;
}

export function SettingsTopbar({ onOpenAudit, auditOpen, pivt, onMobileMenuOpen }: SettingsTopbarProps) {
  const location = useLocation();
  const { capabilities } = useCapabilities();

  const { sectionId, parentId } = resolveActiveSection(location.pathname, location.search);
  const section = sectionId ? SECTION_BY_ID[sectionId] : null;
  const parent = parentId ? SECTION_BY_ID[parentId] : null;
  const groupLabel = section ? GROUP_LABEL[section.group] : null;

  const isLanding = location.pathname === '/settings' || location.pathname === '/settings/';

  // Pull a count for the "Recent changes" button. Cheap query — last 24h, 50 entries.
  // NAN-5325: only for roles that can read the audit log.
  // UI-022: hidden on the /settings landing page, which already shows Recent changes inline.
  const { hasPermission, hasAnyPermission } = useAuth();
  const canReadAudit = hasPermission(SHELL_READ_PERMISSIONS.audit);
  const showRecentChangesTrigger = canReadAudit && !isLanding;
  // NAN-5850: a role that cannot open the landing (hunts:view only) gets a plain crumb, not a link to Access Denied.
  const canOpenLanding = hasAnyPermission([...SETTINGS_LANDING_PERMISSIONS]);
  const { data: auditData } = useRecentAuditChanges({ limit: 50 }, { skip: !showRecentChangesTrigger });
  const auditCount = auditData?.logs?.length ?? 0;

  const hasSubPage = Boolean(section) || location.pathname === '/settings/user';

  return (
    <div
      className="col-start-1 md:col-start-2 row-start-1 flex items-center px-2.5 md:px-3.5 gap-2 md:gap-3.5 border-b border-border h-[42px]"
      style={{ background: 'var(--panel)' }}
    >
      {onMobileMenuOpen && (
        <Button
          variant="ghost"
          size="icon"
          onClick={onMobileMenuOpen}
          className="h-[22px] w-[22px] shrink-0 md:hidden"
          aria-label="Open settings menu"
          title="Open settings menu"
        >
          <Menu className="h-[15px] w-[15px]" />
        </Button>
      )}
      {/* Breadcrumb */}
      <nav className="text-[13px] flex items-center gap-2 whitespace-nowrap min-w-0 overflow-hidden" aria-label="Breadcrumb">
        {hasSubPage ? (
          <span className="hidden md:contents">
            {canOpenLanding ? (
              <Link to="/settings" className="text-muted-foreground hover:text-foreground transition-colors">Settings</Link>
            ) : (
              <span className="text-muted-foreground">Settings</span>
            )}
            {groupLabel && (
              <>
                <span className="text-muted-foreground/40">/</span>
                <span className="text-muted-foreground">{groupLabel}</span>
              </>
            )}
            {parent && (
              <>
                <span className="text-muted-foreground/40">/</span>
                <span className="text-muted-foreground">{parent.label}</span>
              </>
            )}
            <span className="text-muted-foreground/40">/</span>
          </span>
        ) : canOpenLanding ? (
          <Link to="/settings" className="text-muted-foreground hover:text-foreground transition-colors truncate">Settings</Link>
        ) : (
          <span className="text-muted-foreground truncate">Settings</span>
        )}
        {section && (
          <span className="text-foreground font-medium truncate min-w-0">{section.label}</span>
        )}
        {!section && location.pathname === '/settings/user' && (
          <span className="text-foreground font-medium truncate min-w-0">Account</span>
        )}
      </nav>

      <div className="flex-1 min-w-0" />

      {/* Recent changes trigger (hidden on /settings landing — UI-022) */}
      {showRecentChangesTrigger && (
        <>
          <button
            onClick={onOpenAudit}
            aria-label={auditCount > 0 ? `Recent changes (${auditCount})` : 'Recent changes'}
            className={cn(
              'h-7 px-2 sm:px-2.5 rounded-md border text-[11.5px] flex items-center gap-1.5 transition-colors shrink-0',
              auditOpen
                ? 'border-foreground/20 bg-card text-foreground'
                : 'border-border bg-card text-muted-foreground hover:text-foreground hover:border-foreground/20',
            )}
            title="Recent configuration changes"
          >
            <Clock className="w-[12px] h-[12px] text-muted-foreground" />
            <span className="hidden sm:inline">Recent changes</span>
            {auditCount > 0 && (
              <span className="font-mono text-[11px] text-muted-foreground/60 tabular-nums">{auditCount}</span>
            )}
          </button>

          <Separator orientation="vertical" className="h-5 mx-0.5 sm:mx-1 shrink-0" />
        </>
      )}

      {/* NAN-2356: pivt is enterprise; AppLayout gates the same mount. The
          trailing separator goes with it — otherwise open builds render two
          adjacent dividers where the control used to be. */}
      {capabilities.melod && (
        <>
          <PivtSummon state={pivt} />
          <Separator orientation="vertical" className="h-5 mx-0.5" />
        </>
      )}

      <NotificationBell />
      <HelpMenu />

    </div>
  );
}


// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * SettingsLayout — dedicated shell for the /settings area.
 *
 * Replaces the main `AppLayout` chrome whenever the user is on a /settings
 * route. Owns its own rail / topbar / status bar / Recent Changes drawer.
 *
 * Mirrors `design-ref/settings.html` + `design-ref/shadcn/settings-app.jsx`.
 */

import { ReactNode, useState, useCallback, useEffect, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import { ScrollContainerProvider } from '@/contexts/ScrollContainerContext';
import { BreadcrumbProvider } from '@/contexts/BreadcrumbContext';
import { TooltipProvider } from '@/components/ui/tooltip';
import { Sheet, SheetContent, SheetTitle } from '@/components/ui/sheet';
import { useCapabilities } from '@/hooks/use-capabilities';
import { usePivtState } from '@/enterprise/hooks/use-pivt-state';
import { PivtShellOverlay } from '@/enterprise/components/pivt/PivtShellOverlay';
import { pivtShortcutFor } from '@/components/layout/pivt-shortcut';
import { DiskSpaceBanner } from '@/components/DiskSpaceBanner';
import { LicenseBanner } from '@/components/LicenseBanner';
import { UpdateAvailableBanner } from '@/components/UpdateAvailableBanner';
import { BackupStatusBanner } from '@/components/BackupStatusBanner';
import { CapacityWarningBanner } from '@/components/CapacityWarningBanner';
import { EnclaveContextBanner } from '@/components/enclave/EnclaveContextBanner';
import { DemoBanner } from '@/components/DemoBanner';
import { SettingsRail } from './SettingsRail';
import { SettingsTopbar } from './SettingsTopbar';
import { SettingsStatusBar } from './SettingsStatusBar';
import { RecentChangesDrawer } from './RecentChangesDrawer';

interface SettingsLayoutProps {
  children: ReactNode;
}

export function SettingsLayout({ children }: SettingsLayoutProps) {
  const navigate = useNavigate();
  const { capabilities } = useCapabilities();
  const [auditOpen, setAuditOpen] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const pivt = usePivtState();
  const scrollRef = useRef<HTMLDivElement>(null);

  const onBackToApp = useCallback(() => {
    setMobileNavOpen(false);
    navigate('/');
  }, [navigate]);

  // Match MainAppShell's ⌘. / ⌘⇧. PIVT keyboard shortcut so the shortcut
  // advertised in SettingsTopbar's PivtSummon tooltip works in /settings too.
  useEffect(() => {
    if (!capabilities.melod) return;
    const handler = (e: KeyboardEvent) => {
      const action = pivtShortcutFor(e);
      if (!action) return;
      const target = e.target as HTMLElement | null;
      const tag = target?.tagName?.toLowerCase();
      const isEditable =
        tag === 'input' ||
        tag === 'textarea' ||
        tag === 'select' ||
        target?.isContentEditable === true ||
        Boolean(target?.closest?.('.cm-editor'));
      if (isEditable) return;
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

  const bodyContent = (
    <div ref={scrollRef} className="flex-1 min-w-0 overflow-y-auto scrollbar-thin">
      {children}
    </div>
  );

  return (
    <TooltipProvider>
    <BreadcrumbProvider>
      <ScrollContainerProvider value={scrollRef}>
          <div
            className="relative h-screen text-foreground flex flex-col overflow-hidden"
            style={{ background: 'var(--background)' }}
          >
            <EnclaveContextBanner />
            <DiskSpaceBanner />
            <LicenseBanner />
            <UpdateAvailableBanner />
            <BackupStatusBanner />
            <CapacityWarningBanner />
            <DemoBanner />

            <div className="flex-1 min-h-0 grid grid-cols-1 md:grid-cols-[244px_1fr] grid-rows-[42px_1fr] md:grid-rows-[42px_1fr_22px] relative overflow-hidden">
              {/* Left rail spans all 3 rows of column 1 on desktop; collapses into a drawer on mobile */}
              <SettingsRail onBackToApp={onBackToApp} className="hidden md:flex" />

              {/* Topbar */}
              <SettingsTopbar
                onOpenAudit={() => setAuditOpen(v => !v)}
                auditOpen={auditOpen}
                pivt={pivt}
                onMobileMenuOpen={() => setMobileNavOpen(true)}
              />

              {/* Body — column 1 on mobile, column 2 on desktop, row 2 */}
              <main
                className="col-start-1 md:col-start-2 row-start-2 min-h-0 min-w-0 overflow-hidden flex"
                style={{ background: 'var(--background)' }}
              >
                {capabilities.melod ? (
                  <PivtShellOverlay state={pivt}>{bodyContent}</PivtShellOverlay>
                ) : (
                  bodyContent
                )}
              </main>

              {/* Status bar */}
              <SettingsStatusBar />

              {/* Right-edge drawer */}
              <RecentChangesDrawer open={auditOpen} onClose={() => setAuditOpen(false)} />
            </div>

            {/* Mobile settings rail drawer */}
            <Sheet open={mobileNavOpen} onOpenChange={setMobileNavOpen}>
              <SheetContent side="left" className="w-[244px] p-0 flex flex-col border-r border-border">
                <SheetTitle className="sr-only">Settings Navigation</SheetTitle>
                <SettingsRail
                  onBackToApp={onBackToApp}
                  onNavigate={() => setMobileNavOpen(false)}
                  inDrawer
                />
              </SheetContent>
            </Sheet>
          </div>
      </ScrollContainerProvider>
    </BreadcrumbProvider>
    </TooltipProvider>
  );
}

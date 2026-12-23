// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Settings status bar — bottom strip on the dedicated /settings shell.
 * Mirrors `design-ref/shadcn/settings-shell.jsx` `SettingsStatusBar`.
 */

import { Link } from 'react-router-dom';
import { useSiemHealthLatest } from '@/hooks/use-api';
import { useQuery } from '@tanstack/react-query';
import { api } from '@/lib/api';
import { useCapabilities } from '@/hooks/use-capabilities';
import { useAuth } from '@/contexts/AuthContext';
import { SHELL_READ_PERMISSIONS } from '@/lib/shell-permissions';

export function SettingsStatusBar() {
  // NAN-5325: don't request health a role can't read, and don't claim
  // "platform healthy" when nothing was read.
  const { hasPermission } = useAuth();
  const canReadHealth = hasPermission(SHELL_READ_PERMISSIONS.siemHealth);
  const { data: health } = useSiemHealthLatest({ skip: !canReadHealth });
  const { edition } = useCapabilities();
  const { data: license } = useQuery({
    queryKey: ['license-status'],
    queryFn: () => api.getLicenseStatus(),
    staleTime: 60_000,
    retry: false,
    enabled: edition === 'enterprise',
  });

  // Read `overall_status` from SiemHealthResponse and report overall platform
  // health consistently with the main app status bar (UI-013).
  const overallStatus = health?.overall_status?.toLowerCase();
  const isHealthy = !overallStatus || overallStatus === 'healthy';
  const isUnhealthy = overallStatus === 'unhealthy' || overallStatus === 'critical';
  const showHealth = canReadHealth && !!health;

  // Right-side trail: `nano · settings`. The previous `{section} · {child}`
  // suffix duplicated the SettingsTopbar breadcrumb directly above it
  // (NAN-911 F-13); the topbar is the source of truth for "where am I in
  // settings", and the status-bar trail is just a brand anchor matching the
  // global `nano · {pagename}` pattern used elsewhere.
  const trailText = 'nano · settings';

  return (
    <div
      className="col-start-1 md:col-start-2 row-start-3 flex items-center px-3.5 border-t border-border font-mono text-[10.5px] text-muted-foreground gap-[18px] tracking-wide h-[22px]"
      style={{ background: 'var(--panel)' }}
    >
      {showHealth && (
        <Link
          to="/platform/health"
          className={`hover:underline ${isHealthy ? 'text-emerald-700 dark:text-emerald-400' : isUnhealthy ? 'text-red-700 dark:text-red-400' : 'text-amber-700 dark:text-amber-400'}`}
        >
          ● {isHealthy ? 'platform healthy' : isUnhealthy ? 'platform unhealthy' : 'platform warning'}
        </Link>
      )}
      {license?.entitlement?.kind === 'trial' && (
        <span className={license.state === 'locked' ? 'text-red-700 dark:text-red-400' : license.state === 'grace_period' ? 'text-amber-700 dark:text-amber-400' : 'text-foreground'}>
          {license.state === 'locked'
            ? 'Trial expired'
            : `Trial — ${license.entitlement.days_remaining} day${license.entitlement.days_remaining === 1 ? '' : 's'} left`}
        </span>
      )}
      <span className="flex-1" />
      <span className="text-right">{trailText}</span>
    </div>
  );
}

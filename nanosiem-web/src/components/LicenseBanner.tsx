// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * License enforcement banners
 *
 * Grace period: dismissable warning banner at top of content area
 * Locked: persistent warning; open/core surfaces remain usable
 */

import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { AlertTriangle, X, KeyRound } from 'lucide-react';
import { api } from '../lib/api';
import type { LicenseStatusResponse } from '../lib/api';
import { useCapabilities } from '@/hooks/use-capabilities';
import { useAuth } from '@/contexts/AuthContext';
import { formatUTCDate } from '@/lib/date-utils';

export function LicenseBanner() {
  // License enforcement is enterprise-only — the open edition strips the
  // /api/license endpoint entirely (NAN-1193), so skip the poll (and the
  // 404s it would otherwise generate) and never render in open builds.
  const { edition } = useCapabilities();
  const isEnterprise = edition === 'enterprise';
  const { hasPermission } = useAuth();
  const isAdmin = hasPermission('settings:system');

  const [status, setStatus] = useState<LicenseStatusResponse | null>(null);
  const [dismissed, setDismissed] = useState(false);

  useEffect(() => {
    if (!isEnterprise) return;

    const fetchStatus = async () => {
      try {
        const s = await api.getLicenseStatus();
        setStatus(s);
      } catch {
        // Ignore — endpoint might not exist yet (self-hosted)
      }
    };

    fetchStatus();
    // Keep recovery and hard-stop presentation aligned with live admission.
    const interval = setInterval(fetchStatus, 60_000);
    return () => clearInterval(interval);
  }, [isEnterprise]);

  // All enterprise admission modes are enforced. Keep the air-gap fallback for
  // compatibility with an older API response during rolling upgrades.
  const enforced = !!status?.enforcement_enabled || !!status?.airgap;

  // NAN-5194: the license server refused the token. Only an admin can fix
  // it (.env + install.sh), and it outranks the other license banners because
  // it is the cause of any lock that follows. Not dismissable; it clears after
  // the next successful check-in.
  if (isEnterprise && isAdmin && status?.token_rejected) {
    return <LicenseTokenRejectedBanner rejection={status.token_rejected} />;
  }

  const trial = status?.entitlement?.kind === 'trial' ? status.entitlement : null;
  if (isEnterprise && status && enforced && trial) {
    const warning = trial.warning_days;
    // An older API serialized `warning_days: null` outside a warning step.
    if (status.state === 'active' && (warning === undefined || warning === null)) return null;
    if (dismissed && status.state !== 'locked') return null;
    return (
      <div className={`mx-2 sm:mx-6 mt-3 flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5 rounded-md border px-3 py-2 text-[12px] ${status.state === 'locked'
        ? 'border-destructive/30 bg-destructive/10'
        : 'border-warning/30 bg-warning/10'}`}>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 min-w-0">
          <AlertTriangle className={`h-4 w-4 shrink-0 ${status.state === 'locked' ? 'text-destructive' : 'text-warning'}`} />
          <span className="font-medium">
            {status.state === 'locked'
              ? 'Trial expired'
              : `Trial: ${trial.days_remaining} day${trial.days_remaining === 1 ? '' : 's'} left`}
          </span>
          <span className="text-muted-foreground">
            {status.state === 'locked'
              ? 'The seven-day grace period ended. Licensed-only features are disabled; search, ingest, and all stored data remain available.'
              : status.state === 'grace_period'
                ? `The trial ended; licensed features remain available during grace until ${formatUTCDate(trial.grace_ends_at)}.`
                : `${warning}-day expiry warning.${isAdmin ? ' Contact nano to continue licensed features.' : ''}`}
            {!isAdmin && ` ${ASK_ADMIN}`}
          </span>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          {isAdmin && (
            <a href="https://app.nano.rs" target="_blank" rel="noopener noreferrer"
              className="inline-flex items-center h-7 rounded-md bg-warning px-2.5 text-[12px] font-medium text-warning-foreground hover:bg-warning/90">
              Contact nano
            </a>
          )}
          {status.state !== 'locked' && (
            <button
              onClick={() => setDismissed(true)}
              className="rounded p-1 text-warning hover:bg-warning/10 transition-colors"
              aria-label="Dismiss trial warning"
            >
              <X className="h-3.5 w-3.5" strokeWidth={1.5} />
            </button>
          )}
        </div>
      </div>
    );
  }

  // Don't show anything if not enforced, active, or no status yet
  if (!isEnterprise || !status || !enforced || status.state === 'active') {
    return null;
  }

  // A hard stop removes licensed-only surfaces, not the open/core product.
  if (status.state === 'locked') {
    return <LicenseHardStopBanner status={status} canManageLicense={isAdmin} />;
  }

  // Grace period warning (dismissable)
  if (status.state === 'grace_period' && !dismissed) {
    const legacyUpgrade = status.runtime_state === 'legacy_upgrade_grace';
    const graceEnd = status.grace_ends_at
      ? new Date(status.grace_ends_at)
      : null;
    const daysLeft = graceEnd
      ? Math.max(0, Math.ceil((graceEnd.getTime() - Date.now()) / (1000 * 60 * 60 * 24)))
      : null;

    return (
      <div className="mx-2 sm:mx-6 mt-3 flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5 rounded-md border border-warning/30 bg-warning/10 px-3 py-2 text-[12px]">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 min-w-0">
          <div className="flex items-center gap-1.5 text-warning">
            <AlertTriangle className="h-4 w-4 shrink-0" strokeWidth={1.5} />
            <span className="font-medium">
              {daysLeft !== null ? `${daysLeft} day${daysLeft !== 1 ? 's' : ''} remaining` : 'Expiring soon'}
            </span>
          </div>
          <span className="text-muted-foreground">
            {legacyUpgrade
              ? status.notice || 'Import a license before the legacy upgrade grace ends.'
              : `Your subscription is expiring${graceEnd ? ` on ${formatUTCDate(graceEnd)}` : ''}.${isAdmin ? ' Update your billing to avoid service interruption.' : ''}`}
            {isAdmin ? '' : ` ${ASK_ADMIN}`}
          </span>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          {!isAdmin ? null : status.mode === 'offline' ? (
            <Link
              to="/settings/license"
              className="inline-flex items-center gap-1.5 h-7 rounded-md bg-warning px-2.5 text-[12px] font-medium text-warning-foreground hover:bg-warning/90 transition-colors"
            >
              {legacyUpgrade ? 'Import license' : 'Upload renewal'}
            </Link>
          ) : (
            <a
              href="https://app.nano.rs"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 h-7 rounded-md bg-warning px-2.5 text-[12px] font-medium text-warning-foreground hover:bg-warning/90 transition-colors"
            >
              Update Billing
            </a>
          )}
          <button
            onClick={() => setDismissed(true)}
            className="rounded p-1 text-warning hover:text-warning hover:bg-warning/10 transition-colors"
            aria-label="Dismiss banner"
          >
            <X className="h-3.5 w-3.5" strokeWidth={1.5} />
          </button>
        </div>
      </div>
    );
  }

  return null;
}

/** Shown instead of a license CTA to roles that cannot manage the license. */
export const ASK_ADMIN = 'Ask your administrator to install or renew the license.';

export function LicenseHardStopBanner({ status, canManageLicense }: { status: LicenseStatusResponse; canManageLicense: boolean }) {
  const offline = status.mode === 'offline' || status.airgap;
  return (
    <div className="mx-2 sm:mx-6 mt-3 flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-[12px]">
      <div className="flex items-start gap-3 min-w-0">
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-destructive" />
        <div>
          <div className="font-medium text-destructive">
            Licensed features are unavailable
          </div>
          <div className="text-foreground">
            {status.locked_reason || 'This license reached its hard-stop boundary.'}{' '}
            Open/core features, ingest, search, and stored data remain available.
            {/* NAN-5310: only roles that can manage the license get a CTA. */}
            {!canManageLicense && <> {ASK_ADMIN}</>}
          </div>
        </div>
      </div>
      {!canManageLicense ? null : offline ? (
        <Link
          to="/settings/license"
          className="inline-flex shrink-0 h-7 items-center gap-1.5 rounded-md bg-destructive px-2.5 text-[12px] font-medium text-destructive-foreground transition-colors hover:bg-destructive/90"
        >
          <KeyRound className="h-3.5 w-3.5" />
          Import license
        </Link>
      ) : (
        <a
          href="https://app.nano.rs"
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex shrink-0 h-7 items-center rounded-md bg-destructive px-2.5 text-[12px] font-medium text-destructive-foreground transition-colors hover:bg-destructive/90"
        >
          Renew license
        </a>
      )}
    </div>
  );
}

function LicenseTokenRejectedBanner({ rejection }: { rejection: NonNullable<LicenseStatusResponse['token_rejected']> }) {
  return (
    <div role="alert" className="mx-2 sm:mx-6 mt-3 flex flex-wrap items-start gap-x-3 gap-y-1.5 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-[12px]">
      <KeyRound className="mt-0.5 h-4 w-4 shrink-0 text-destructive" strokeWidth={1.5} />
      <div className="min-w-0">
        <div className="font-medium text-destructive">
          License token rejected <span className="font-mono text-[11px]">HTTP {rejection.http_status}</span>
        </div>
        <div className="text-foreground">{rejection.message}</div>
      </div>
    </div>
  );
}

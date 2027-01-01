// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Lazy-loaded inner body for `UpdateAvailableBanner` (NAN-5114 / NAN-6458).
 *
 * Loaded only when `useSelfHostedFlags().canCheckUpdates` is true (self-hosted
 * Enterprise interactive admin outside air-gap/managed/MSSP/demo), keeping the
 * banner JSX, icons, URL validation, and dismissal persistence out of first-load JS.
 */

import { useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowUpCircle, ShieldAlert, X } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { normalizeUpdateVersion, useSystemUpdateStatus } from '@/lib/update-banner';
import {
  isSafeExternalReleaseUrl,
  readDismissedUpdate,
  shouldShowUpdateBanner,
  writeDismissedUpdate,
} from '@/lib/update-banner-rules';

export function UpdateAvailableBannerContent() {
  const [dismissed, setDismissed] = useState<string | null>(() => readDismissedUpdate());
  const { data: status } = useSystemUpdateStatus(true);

  if (!shouldShowUpdateBanner(status, dismissed) || !status?.latest_release) {
    return null;
  }

  const release = status.latest_release;
  const version = normalizeUpdateVersion(release.version)!;
  const currentVersion = normalizeUpdateVersion(status.current_version) ?? status.current_version;
  const security = release.security_release;
  const Icon = security ? ShieldAlert : ArrowUpCircle;
  const hasReleaseNotes = isSafeExternalReleaseUrl(release.release_notes_url);

  return (
    <div
      role="status"
      data-testid="update-available-banner"
      className={`mx-2 sm:mx-6 mt-3 flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5 rounded-md border px-3 py-2 text-[12px] ${
        security
          ? 'border-warning/30 bg-warning/10'
          : 'border-border bg-muted/40'
      }`}
    >
      <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-0.5">
        <Icon
          className={`h-4 w-4 shrink-0 ${security ? 'text-warning' : 'text-primary'}`}
          strokeWidth={1.5}
          aria-hidden="true"
        />
        <span className="font-medium text-foreground">
          Update available: <span className="font-mono">v{version}</span>
        </span>
        <span className="truncate text-muted-foreground">
          {security ? (
            'Includes security fixes, upgrade recommended.'
          ) : (
            <>
              You run <span className="font-mono">v{currentVersion}</span>.
            </>
          )}
        </span>
      </div>
      <div className="flex shrink-0 items-center gap-2.5">
        {hasReleaseNotes && (
          <a
            href={release.release_notes_url}
            target="_blank"
            rel="noopener noreferrer"
            className="text-primary hover:underline"
          >
            Release notes
          </a>
        )}
        <Button asChild size="xs" variant={security ? 'default' : 'outline'}>
          <Link to="/settings/updates">Review &amp; upgrade</Link>
        </Button>
        <Button
          type="button"
          variant="ghost"
          size="icon-xs"
          onClick={() => {
            writeDismissedUpdate(version);
            setDismissed(version);
          }}
          className="text-muted-foreground hover:text-foreground"
          aria-label={`Dismiss update v${version}`}
        >
          <X className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
        </Button>
      </div>
    </div>
  );
}

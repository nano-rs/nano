// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * NAN-5114 / NAN-6458: Thin eager gate for the self-hosted Enterprise
 * "Update available" banner.
 *
 * Returns `null` immediately (without fetching the lazy banner chunk or polling
 * `/api/system/updates/status`) on Open Core, platform-managed (hosted /
 * Cloudflare) deployments, MSSP customer enclaves, demo sessions, API-key /
 * tenant-limited / MSSP-role / non-admin callers, and air-gapped installs.
 */

import { lazy, Suspense } from 'react';
import { useDeploymentFlags } from '@/hooks/use-air-gap';
import { useSelfHostedFlags } from '@/lib/update-banner';

const UpdateAvailableBannerContent = lazy(() =>
  import('./UpdateAvailableBannerContent').then((m) => ({
    default: m.UpdateAvailableBannerContent,
  })),
);

export function UpdateAvailableBanner() {
  const { canCheckUpdates } = useSelfHostedFlags(useDeploymentFlags());
  if (!canCheckUpdates) return null;
  return (
    <Suspense fallback={null}>
      <UpdateAvailableBannerContent />
    </Suspense>
  );
}

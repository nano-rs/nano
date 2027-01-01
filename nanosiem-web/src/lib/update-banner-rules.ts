// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Pure release-link validation, dismissal persistence, and banner display rules
 * (NAN-5114 / NAN-6458).
 *
 * Kept out of `src/lib/update-banner.ts` so these helpers only load inside the
 * lazy `UpdateAvailableBannerContent` and `SystemUpdates` chunks (zero bytes
 * in first-load JS).
 */

import type { SystemUpdatesStatusResponse } from '@/enterprise/api/system-updates';
import { normalizeUpdateVersion } from '@/lib/update-banner';

export const UPDATE_BANNER_DISMISSED_KEY = 'nano.update-banner.dismissed-version';

export function readDismissedUpdate(): string | null {
  try {
    return window.localStorage.getItem(UPDATE_BANNER_DISMISSED_KEY);
  } catch {
    return null;
  }
}

export function writeDismissedUpdate(version: string) {
  try {
    window.localStorage.setItem(UPDATE_BANNER_DISMISSED_KEY, version);
  } catch {
    // Private mode / blocked storage: dismissal lasts for this page only.
  }
}

/**
 * Strict release-link validation: HTTPS only, no embedded userinfo credentials,
 * and host strictly `nano.rs` or `*.nano.rs`.
 */
export function isSafeExternalReleaseUrl(url: string | null | undefined): boolean {
  if (!url) return false;
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== 'https:') return false;
    if (parsed.username || parsed.password) return false;
    const host = parsed.hostname.toLowerCase();
    return host === 'nano.rs' || host.endsWith('.nano.rs');
  } catch {
    return false;
  }
}

/**
 * Show whenever an online, non-air-gapped deployment reports a newer release
 * that has not been dismissed for that exact version.
 *
 * Intentionally does NOT gate on `self_upgrade_supported` (which only indicates
 * whether 1-click `nano-updater` execution is active): Compose CLI-only and
 * Kubernetes self-hosted deployments still show the banner linking to
 * `/settings/updates`.
 */
export function shouldShowUpdateBanner(
  status: SystemUpdatesStatusResponse | null | undefined,
  dismissedVersion: string | null,
): boolean {
  if (!status || status.airgap_mode || !status.update_available) return false;
  const latest = normalizeUpdateVersion(status.latest_release?.version);
  if (!latest) return false;
  return normalizeUpdateVersion(dismissedVersion) !== latest;
}

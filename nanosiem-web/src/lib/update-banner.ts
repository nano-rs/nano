// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * NAN-5114 / NAN-6458: Compact eager eligibility gate and shared status query
 * for self-hosted Enterprise update chrome (`UpdateAvailableBanner`,
 * `SettingsRail`, `SettingsLanding`, `AppLayout`).
 *
 * Kept minimal so first-load JS stays well under budget; banner JSX, URL
 * validation, and dismissal persistence live in lazy `UpdateAvailableBannerContent`.
 */

import { useQuery } from '@tanstack/react-query';
import type { SystemUpdatesStatusResponse } from '@/enterprise/api/system-updates';
import { ApiClientError } from '@/lib/api';
import { authenticatedFetch } from '@/lib/authenticated-fetch';
import { getServiceUrl } from '@/lib/api/utils';
import { getEnclaveSessionContext, getEnclaveSlug } from '@/lib/enclave-isolation';
import { useAuth } from '@/contexts/AuthContext';
import { useCapabilities } from '@/hooks/use-capabilities';
import type { DeploymentFlagsState } from '@/hooks/use-air-gap';
import { useTierOptional } from '@/hooks/use-tier';

export const SYSTEM_UPDATES_STATUS_QUERY_KEY = ['system', 'updates', 'status'] as const;

export interface SelfUpgradeCaller {
  roles?: readonly string[];
  isApiKey?: boolean;
  tenant_limited?: boolean;
}

/** True when the browser session is inside an isolated `/t/<slug>` MSSP customer enclave. */
export function isMsspEnclaveEnvironment(): boolean {
  return getEnclaveSlug() !== null || getEnclaveSessionContext() !== null;
}

/** Inline hosted-edge check so shell chrome never pulls `hosted-ingest.ts` into first-load JS. */
export function isHostedEdgeEnvironment(): boolean {
  if (typeof document === 'undefined') return false;
  return (
    document
      .querySelector('meta[name="nano-hosted-ingest"]')
      ?.getAttribute('content')
      ?.trim()
      .toLowerCase() === 'https-only'
  );
}

/** Mirrors `has_admin_role` in `nanosiem-enterprise/src/handlers/system_updates.rs`. */
export function hasAdminRole(roles: readonly string[] | undefined): boolean {
  if (!Array.isArray(roles)) return false;
  return roles.some((r) => {
    const lower = r.trim().toLowerCase();
    return lower === 'admin' || lower === 'super_admin';
  });
}

/** Mirrors `has_mssp_role` in `nanosiem-core/src/auth`. */
export function hasMsspRole(roles: readonly string[] | undefined): boolean {
  if (!Array.isArray(roles)) return false;
  return roles.some((r) => r.trim().toLowerCase().startsWith('mssp_'));
}

export function isSelfUpgradeCallerEligible(
  user: SelfUpgradeCaller | null | undefined,
  hasSettingsSystem: boolean,
): boolean {
  return (
    hasSettingsSystem &&
    Boolean(user) &&
    user?.isApiKey !== true &&
    user?.tenant_limited !== true &&
    !hasMsspRole(user?.roles) &&
    hasAdminRole(user?.roles)
  );
}

/** Normalize a version string by stripping any leading `v` prefix. */
export function normalizeUpdateVersion(version: string | null | undefined): string | null {
  if (!version) return null;
  const clean = version.trim().replace(/^v/i, '');
  return clean.length > 0 ? clean : null;
}

/**
 * Shared fail-closed self-hosted visibility & update-check hook used by
 * `AppLayout`, `SettingsRail`, `SettingsLanding`, and `UpdateAvailableBanner`.
 */
export function useSelfHostedFlags(deploymentFlags: DeploymentFlagsState) {
  const { edition } = useCapabilities();
  const { user, hasPermission, isDemoUser } = useAuth();
  const { airGap, managed, storageEngine } = deploymentFlags;
  const tier = useTierOptional();

  const isAirGap = airGap === true;
  const isManaged = managed !== false || isHostedEdgeEnvironment();
  const isMsspEnclave = isMsspEnclaveEnvironment();
  const isHostedOperator = tier?.entitlement.operator === 'hosted';
  const isSelfUpgradeCallerEligibleValue = isSelfUpgradeCallerEligible(
    user,
    hasPermission('settings:system'),
  );
  const canCheckUpdates =
    edition === 'enterprise' &&
    !isDemoUser &&
    !isAirGap &&
    !isManaged &&
    !isMsspEnclave &&
    !isHostedOperator &&
    isSelfUpgradeCallerEligibleValue;

  return {
    isAirGap,
    storageEngine,
    isManaged,
    isMsspEnclave,
    isHostedOperator,
    isSelfUpgradeCallerEligible: isSelfUpgradeCallerEligibleValue,
    canCheckUpdates,
  };
}

/**
 * Fetch `GET /api/system/updates/status`, throwing `ApiClientError` on non-2xx
 * so React Query never caches `null` as a successful response under
 * `SYSTEM_UPDATES_STATUS_QUERY_KEY`.
 */
export async function fetchSystemUpdateStatus(): Promise<SystemUpdatesStatusResponse> {
  const endpoint = '/api/system/updates/status';
  const response = await authenticatedFetch(
    endpoint,
    `${getServiceUrl(endpoint)}${endpoint}`,
    { method: 'GET', headers: { Accept: 'application/json' } },
  );
  if (!response.ok) {
    throw new ApiClientError(
      response.statusText || `Request failed (HTTP ${response.status})`,
      response.status === 403 ? 'FORBIDDEN' : response.status === 404 ? 'NOT_FOUND' : 'HTTP_ERROR',
      undefined,
      response.status,
    );
  }
  return (await response.json()) as SystemUpdatesStatusResponse;
}

/**
 * Shared React Query hook for `UpdateAvailableBannerContent` and `SettingsRail`.
 * Errors stay silent in shell chrome (`data === undefined`, `retry: false`)
 * without poisoning the shared cache key read by `SystemUpdates.tsx`.
 */
export function useSystemUpdateStatus(enabled: boolean) {
  return useQuery<SystemUpdatesStatusResponse>({
    queryKey: SYSTEM_UPDATES_STATUS_QUERY_KEY,
    queryFn: fetchSystemUpdateStatus,
    enabled,
    staleTime: 30 * 60_000,
    refetchInterval: 60 * 60_000,
    retry: false,
  });
}

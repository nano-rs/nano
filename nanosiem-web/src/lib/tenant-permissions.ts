// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * NAN-6308: a user of one tenant can hold a role that names these permissions,
 * but the server refuses everything they open: the deployment's settings and
 * health, hunts and Evidence Packs, which cover every tenant. Without this the app asks anyway,
 * on every page, and each refusal is written to the audit log.
 */
const DEPLOYMENT_PERMISSIONS: ReadonlySet<string> = new Set([
  'settings:system',
  'settings:view',
  'risk:configure',
  'compliance:export',
]);

export function isWithheldFromTenant(
  user: { tenant_limited?: boolean },
  permission: string,
): boolean {
  return (
    user.tenant_limited === true &&
    (DEPLOYMENT_PERMISSIONS.has(permission) || permission.startsWith('hunts:'))
  );
}

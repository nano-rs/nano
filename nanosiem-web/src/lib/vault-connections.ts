// SPDX-License-Identifier: AGPL-3.0-or-later

import type { CloudCredential } from '@/lib/api/types';

/**
 * Positive allow-list of vault credential providers compatible with outbound HTTP/SaaS
 * authentication for lookup ingestion and declarative bulk feeds (R2-13).
 *
 * Mirrors backend `CONNECTOR_CREDENTIAL_PROVIDERS` (`nanosiem-core/src/credentials/types.rs`),
 * excluding non-HTTP providers such as `aws_s3`, `gcp_pubsub`, `kafka`, `azure_event_hubs`,
 * `smtp`, `azure_blob`, and `splunk_hec`.
 */
export const HTTP_COMPATIBLE_CREDENTIAL_PROVIDERS = new Set([
  'okta',
  'google_workspace',
  'slack',
  'saas_api',
]);

const PROVIDER_LABELS: Record<string, string> = {
  saas_api: 'SaaS API',
  okta: 'Okta',
  google_workspace: 'Google Workspace',
  slack: 'Slack',
};

/**
 * Returns true when a vault credential belongs to the positive HTTP/SaaS-compatible
 * provider allow-list (`CONNECTOR_CREDENTIAL_PROVIDERS`), rejecting cloud-storage,
 * message-broker, mail (`smtp`), and legacy (`azure_blob`, `splunk_hec`) providers.
 */
export function isHttpCompatibleCredential(
  credential: Pick<CloudCredential, 'provider'>,
): boolean {
  const provider = String(credential.provider ?? '').trim().toLowerCase();
  return HTTP_COMPATIBLE_CREDENTIAL_PROVIDERS.has(provider);
}

/** Filter saved vault credentials down to HTTP/SaaS-compatible entries. */
export function filterHttpCompatibleCredentials(
  credentials: CloudCredential[],
): CloudCredential[] {
  return credentials.filter(isHttpCompatibleCredential);
}

/** Human-readable provider tag for vault connection dropdown options. */
export function vaultProviderLabel(provider: string): string {
  const key = provider.trim().toLowerCase();
  if (Object.prototype.hasOwnProperty.call(PROVIDER_LABELS, key)) {
    return PROVIDER_LABELS[key];
  }
  return provider.replace(/[_-]+/g, ' ').trim() || 'Vault';
}

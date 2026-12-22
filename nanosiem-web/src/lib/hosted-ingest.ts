// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Detects Cloudflare Hosted enclaves where public ingest terminates strictly over
 * HTTPS at the edge (HTTP JSON `/ingest`, HEC `/services/collector/event`,
 * Direct OCSF `/v1/direct-ocsf`, OTLP/HTTP `/otlp/v1/logs`), without raw TCP/UDP
 * Syslog (`:514/:6514`), Vector native (`:6000`), or OTLP gRPC (`:4317`) listeners.
 */
export function isHostedHttpsOnlyIngest(): boolean {
  if (typeof document === 'undefined') return false;
  const meta = document.querySelector('meta[name="nano-hosted-ingest"]');
  return meta?.getAttribute('content')?.trim().toLowerCase() === 'https-only';
}

/**
 * Strips redundant default ports (`:443` on `https://`, `:80` on `http://`)
 * so Hosted HEC / edge URLs display cleanly without `:443`.
 */
export function normalizeDefaultPortUrl(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return trimmed;
  return trimmed
    .replace(/^(https:\/\/[^/?#:]+):443(?=$|\/|\?|#)/i, '$1')
    .replace(/^(http:\/\/[^/?#:]+):80(?=$|\/|\?|#)/i, '$1');
}

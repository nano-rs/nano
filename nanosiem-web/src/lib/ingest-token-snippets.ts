// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Copy-paste sender snippets for per-source ingest tokens (NAN-4907, ported from NAN-3806).
 *
 * A token decides the source: every event sent with it lands in the source it
 * is bound to, whatever `sourcetype` / `X-Source-Type` the sender declares. So
 * no snippet declares a type, and a Vector aggregator that forwards several
 * log types uses one sink per type, each with the token bound to that type's
 * source. Tokens are never embedded: snippets reference an environment
 * variable (or `<token>`), so a rendered snippet is safe to copy around.
 *
 * `splunk_hec_logs` is Vector's sink type (a wire literal); user-facing text
 * says "HEC".
 */

import type { BindableSource } from '@/lib/api/ingest-tokens';
import type { IngestEndpoint } from '@/lib/api/types';
import { normalizeDefaultPortUrl } from '@/lib/hosted-ingest';

export type SnippetEndpointInput =
  | Pick<IngestEndpoint, 'base_url' | 'hec_url' | 'hec_event_url' | 'nano_https_url' | 'direct_ocsf_url' | 'otlp_logs_url'>
  | null
  | undefined;

export interface ResolvedSnippetEndpoints {
  baseUrl: string;
  hecUrl: string;
  hecEventUrl: string;
  httpIngestUrl: string;
  directOcsfUrl: string;
  otlpLogsUrl: string;
}

/**
 * Resolve live ingest URLs from `GET /api/ingest-endpoint`, falling back to
 * the current browser origin (never hardcoded legacy Vector `:8088`/`:8080` ports).
 */
export function resolveSnippetEndpoints(
  endpoint?: SnippetEndpointInput,
  fallbackOrigin?: string,
): ResolvedSnippetEndpoints {
  const origin = normalizeDefaultPortUrl(
    endpoint?.base_url ||
    fallbackOrigin ||
    (typeof window !== 'undefined' && window.location.origin ? window.location.origin : 'https://nano.example'),
  ).replace(/\/+$/, '');
  const hecUrl = normalizeDefaultPortUrl(endpoint?.hec_url || origin).replace(/\/+$/, '');
  return {
    baseUrl: origin,
    hecUrl,
    hecEventUrl: normalizeDefaultPortUrl(endpoint?.hec_event_url || `${hecUrl}/services/collector/event`),
    httpIngestUrl: normalizeDefaultPortUrl(endpoint?.nano_https_url || `${origin}/ingest`),
    directOcsfUrl: normalizeDefaultPortUrl(endpoint?.direct_ocsf_url || `${origin}/v1/direct-ocsf`),
    otlpLogsUrl: normalizeDefaultPortUrl(endpoint?.otlp_logs_url || `${origin}/otlp/v1/logs`),
  };
}

/** `NANO_TOKEN_<ROUTE_KEY>`: the env var a snippet reads a source's token from. */
export function tokenEnvVar(source: Pick<BindableSource, 'route_key'>): string {
  const key = source.route_key
    .toUpperCase()
    .replace(/[^A-Z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
  return `NANO_TOKEN_${key || 'SOURCE'}`;
}

/** A Vector component id for a source's sink / input. */
function componentId(source: Pick<BindableSource, 'route_key'>): string {
  const id = source.route_key
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
  return id || 'source';
}

export function hecCurl(
  endpoints: Pick<ResolvedSnippetEndpoints, 'hecEventUrl'>,
  source: Pick<BindableSource, 'route_key'>,
): string {
  const env = tokenEnvVar(source);
  return [
    `curl -sS --fail-with-body ${endpoints.hecEventUrl} \\`,
    `  -H "Authorization: Splunk $${env}" \\`,
    `  -H "X-Splunk-Request-Channel: $(uuidgen)" \\`,
    `  -d '{"event": {"message": "hello from nano"}}'`,
  ].join('\n');
}

export function httpCurl(
  endpoints: Pick<ResolvedSnippetEndpoints, 'httpIngestUrl'>,
  source: Pick<BindableSource, 'route_key'>,
): string {
  const env = tokenEnvVar(source);
  return [
    `curl -sS --fail-with-body ${endpoints.httpIngestUrl} \\`,
    `  -H "Authorization: Bearer $${env}" \\`,
    `  -H "Content-Type: application/json" \\`,
    `  -d '{"message": "hello from nano"}'`,
  ].join('\n');
}

export function directOcsfCurl(
  endpoints: Pick<ResolvedSnippetEndpoints, 'directOcsfUrl'>,
  source: Pick<BindableSource, 'route_key'>,
): string {
  const env = tokenEnvVar(source);
  return [
    `curl -sS --fail-with-body ${endpoints.directOcsfUrl} \\`,
    `  -H "Authorization: Bearer $${env}" \\`,
    `  -H "Content-Type: application/x-ndjson" \\`,
    `  -d '{"class_uid":3002,"category_uid":3,"activity_id":1,"type_uid":300201,"severity_id":1,"time":'"$(date +%s)000"',"metadata":{"version":"1.10.0"},"message":"hello direct ocsf"}'`,
  ].join('\n');
}

/**
 * A Vector aggregator forwarding several log types: one HEC sink per type,
 * each authenticating with the token bound to that type's source.
 */
export function vectorAggregator(
  endpoints: Pick<ResolvedSnippetEndpoints, 'hecUrl'>,
  sources: Pick<BindableSource, 'route_key' | 'name'>[],
): string {
  const blocks = sources.map((source) => {
    const id = componentId(source);
    return [
      `# ${source.name}: events land in this source because of the token alone.`,
      `[sinks.nano_${id}]`,
      `type = "splunk_hec_logs"`,
      `inputs = ["${id}_logs"]  # your pipeline for this log type`,
      `endpoint = "${endpoints.hecUrl}"`,
      `default_token = "\${${tokenEnvVar(source)}}"`,
      `encoding.codec = "json"`,
    ].join('\n');
  });
  return [
    '# One sink per log type, each with its own ingest token. The token decides',
    '# the source; a sourcetype on the event is ignored for routing.',
    '',
    blocks.join('\n\n'),
  ].join('\n');
}

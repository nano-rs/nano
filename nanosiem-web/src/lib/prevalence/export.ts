// SPDX-License-Identifier: AGPL-3.0-or-later
//
// NAN-6140: the /prevalence Export button. `window.open('/api/prevalence/export')`
// sent no bearer token (the API authenticates by header), so every export
// opened a tab showing a 401, and a 403 / 500 was never reported. The export
// is fetched with the session's credentials and handed to the browser as a
// Blob download; a failed response throws with the server's message.

import { authenticatedFetch } from '@/lib/authenticated-fetch';

const API_BASE = import.meta.env.VITE_API_URL ?? '';
const ENDPOINT = '/api/prevalence/export';

export interface PrevalenceExportParams {
  window: string;
  /** Artifact type filter; omitted (or `all`) exports every type. */
  type?: string;
}

/** The query string the export endpoint takes (`window`, `type`). */
export function prevalenceExportQuery(params: PrevalenceExportParams): string {
  const q = new URLSearchParams();
  q.set('window', params.window);
  if (params.type && params.type !== 'all') q.set('type', params.type);
  return q.toString();
}

/** `prevalence-24h-2026-12-05T10-00-00.csv`. */
export function prevalenceExportFilename(window: string, now: Date = new Date()): string {
  const stamp = now.toISOString().slice(0, 19).replace(/:/g, '-');
  return `prevalence-${window}-${stamp}.csv`;
}

/** Fetch the CSV export with the session's credentials; throws on a non-2xx. */
export async function fetchPrevalenceExport(params: PrevalenceExportParams): Promise<Blob> {
  const response = await authenticatedFetch(ENDPOINT, `${API_BASE}${ENDPOINT}?${prevalenceExportQuery(params)}`);
  if (!response.ok) {
    const text = (await response.text().catch(() => '')).trim();
    const reason =
      response.status === 403
        ? 'You do not have permission to export prevalence data.'
        : text || `The server returned ${response.status}.`;
    throw new Error(reason);
  }
  return response.blob();
}

/** Fetch and download the export as a file. */
export async function downloadPrevalenceExport(params: PrevalenceExportParams): Promise<void> {
  const blob = await fetchPrevalenceExport(params);
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = prevalenceExportFilename(params.window);
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

// SPDX-License-Identifier: AGPL-3.0-or-later

import type {
  AuditExportQuery,
  AuditLogQuery,
  AuditLogResponse,
} from './types';

function filenameFromDisposition(response: Response, fallback: string): string {
  const disposition = response.headers.get('content-disposition');
  const encoded = disposition?.match(/filename\*=UTF-8''([^;]+)/i)?.[1];
  if (encoded) {
    try {
      return decodeURIComponent(encoded);
    } catch {
      return fallback;
    }
  }
  return disposition?.match(/filename="([^"]+)"/i)?.[1] ?? fallback;
}

const DATETIME_LOCAL_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?$/;
const HAS_TZ_RE = /(?:Z|[+-]\d{2}:?\d{2})$/i;

/**
 * Normalize an audit query timestamp (including HTML `datetime-local` values
 * like `"2026-12-05T14:30"`, interpreted as UTC) into a strict UTC RFC3339
 * string accepted by `chrono::DateTime<Utc>`.
 */
export function normalizeAuditTimestampUtc(value: string | undefined): string | undefined {
  if (!value) return undefined;
  const trimmed = value.trim();
  if (!trimmed) return undefined;
  if (HAS_TZ_RE.test(trimmed)) {
    const parsed = new Date(trimmed);
    return Number.isNaN(parsed.getTime()) ? undefined : trimmed;
  }
  if (DATETIME_LOCAL_RE.test(trimmed)) {
    const parsed = new Date(`${trimmed}Z`);
    return Number.isNaN(parsed.getTime()) ? undefined : parsed.toISOString();
  }
  const parsed = new Date(trimmed);
  return Number.isNaN(parsed.getTime()) ? undefined : parsed.toISOString();
}

/**
 * Format an RFC3339 UTC timestamp (or partial `datetime-local` value) as
 * `YYYY-MM-DDTHH:mm` in UTC for `<Input type="datetime-local">`.
 */
export function toDateTimeLocalUtc(value: string | undefined): string {
  if (!value) return '';
  const trimmed = value.trim();
  if (!trimmed) return '';
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(trimmed)) return trimmed;
  const iso = normalizeAuditTimestampUtc(trimmed);
  if (!iso) return '';
  const parsed = new Date(iso);
  return Number.isNaN(parsed.getTime()) ? '' : parsed.toISOString().slice(0, 16);
}

export class AuditApi {
  constructor(
    private request: <T>(endpoint: string, options?: RequestInit) => Promise<T>,
    private requestRaw: (endpoint: string, options?: RequestInit) => Promise<Response>,
  ) {}

  async queryAuditLogs(query: AuditLogQuery): Promise<AuditLogResponse> {
    const params = new URLSearchParams();
    if (query.user_id) params.append('user_id', query.user_id);
    if (query.action) params.append('action', query.action);
    if (query.resource_type) params.append('resource_type', query.resource_type);
    if (query.source) params.append('source', query.source);
    const startTime = normalizeAuditTimestampUtc(query.start_time);
    const endTime = normalizeAuditTimestampUtc(query.end_time);
    if (startTime) params.append('start_time', startTime);
    if (endTime) params.append('end_time', endTime);
    if (query.success !== undefined) params.append('success', String(query.success));
    if (query.q) params.append('q', query.q);
    if (query.exclude_routine) params.append('exclude_routine', 'true');
    if (query.limit !== undefined) params.append('limit', String(query.limit));
    if (query.offset !== undefined) params.append('offset', String(query.offset));

    const queryString = params.toString();
    return this.request(`/api/audit${queryString ? `?${queryString}` : ''}`);
  }

  /** Distinct actions recorded in the last 90 days (for the Action filter). */
  async getAuditActions(): Promise<string[]> {
    return this.request('/api/audit/actions');
  }

  /** Download every matching audit row, bounded by the server at 100,000. */
  async exportAuditLogs(query: AuditExportQuery): Promise<{ blob: Blob; filename: string }> {
    const params = new URLSearchParams();
    if (query.user_id) params.append('user_id', query.user_id);
    if (query.action) params.append('action', query.action);
    if (query.resource_type) params.append('resource_type', query.resource_type);
    if (query.source) params.append('source', query.source);
    const startTime = normalizeAuditTimestampUtc(query.start_time);
    const endTime = normalizeAuditTimestampUtc(query.end_time);
    if (startTime) params.append('start_time', startTime);
    if (endTime) params.append('end_time', endTime);
    if (query.success !== undefined) params.append('success', String(query.success));
    if (query.q) params.append('q', query.q);
    params.append('format', query.format ?? 'csv');
    params.append('limit', String(Math.min(query.limit ?? 100_000, 100_000)));

    const response = await this.requestRaw(`/api/audit/export?${params.toString()}`, { method: 'POST' });
    return {
      blob: await response.blob(),
      filename: filenameFromDisposition(response, `audit_logs.${query.format ?? 'csv'}`),
    };
  }
}

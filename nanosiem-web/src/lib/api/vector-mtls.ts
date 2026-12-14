// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Vector native (:6000) mutual-TLS client certificate lifecycle API client.
 *
 * Each sender receives a dedicated ECDSA P-256 CA anchor on the server so
 * revoking one sender removes only that sender's CA from ingest nodes without
 * affecting other senders. Client private keys are returned once when minted
 * or renewed in generated mode and are never persisted by nano.
 */

export interface VectorNativeNodeStatus {
  url: string;
  reachable: boolean;
  enabled: boolean;
  listen_addr: string | null;
  client_ca_count: number;
  ui_client_ca_count: number;
  error?: string | null;
}

export interface VectorNativeStatusResponse {
  enabled: boolean;
  listen_addr: string | null;
  server_ca_pem: string | null;
  server_not_after: string | null;
  client_ca_count: number;
  ui_client_ca_count: number;
  ingest_nodes_total: number;
  ingest_nodes_enabled: number;
  ingest_nodes_reachable: number;
  nodes: VectorNativeNodeStatus[];
}

export interface VectorMtlsSyncReport {
  active_certs: number;
  total_nodes: number;
  synced_nodes: number;
  disabled_nodes: number;
  failed_nodes: number;
  errors: string[];
}

export interface VectorMtlsCertSummary {
  id: string;
  name: string;
  description: string;
  source_slug: string | null;
  leaf_cert_pem: string;
  serial_hex: string;
  fingerprint_sha256: string;
  mode: 'generated' | 'csr' | string;
  status: 'active' | 'revoked' | string;
  not_before: string;
  expires_at: string;
  days_remaining: number;
  expired: boolean;
  expiring_soon: boolean;
  renewed_count: number;
  last_renewed_at: string | null;
  revoked_at: string | null;
  created_by_user_id: string | null;
  created_at: string;
  updated_at: string;
}

export interface VectorMtlsCertListResponse {
  certs: VectorMtlsCertSummary[];
  active_count: number;
  expiring_soon_count: number;
  revoked_count: number;
  listener: VectorNativeStatusResponse;
}

export interface CreateVectorMtlsCertRequest {
  name: string;
  description?: string;
  source_slug?: string;
  validity_days?: number;
  csr_pem?: string;
}

export interface RenewVectorMtlsCertRequest {
  validity_days?: number;
  csr_pem?: string;
}

export interface IssuedVectorMtlsCertResponse {
  cert: VectorMtlsCertSummary;
  server_ca_pem: string | null;
  client_cert_pem: string;
  client_key_pem: string | null;
  sender_ca_cert_pem: string;
  vector_toml: string;
  sync: VectorMtlsSyncReport;
}

export interface RevokedVectorMtlsCertResponse {
  cert: VectorMtlsCertSummary;
  sync: VectorMtlsSyncReport;
}

export const VECTOR_MTLS_CERTS_QUERY_KEY = ['vector-mtls', 'certs'] as const;
export const VECTOR_MTLS_STATUS_QUERY_KEY = ['vector-mtls', 'status'] as const;

export const VECTOR_MTLS_VALIDITY_OPTIONS = [
  { value: 90, label: '90 days' },
  { value: 365, label: '365 days' },
  { value: 730, label: '730 days' },
] as const;

/** Normalize a log source slug into a valid Vector mTLS sender slug (`^[a-z0-9][a-z0-9._-]{0,62}$`). */
export function sanitizeVectorSenderName(raw: string): string {
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^[^a-z0-9]+/, '')
    .slice(0, 63);
  return cleaned || 'vector-sender';
}

/** Trigger a client-side file download for a PEM certificate, key, or config snippet. */
export function downloadTextFile(filename: string, content: string): void {
  const blob = new Blob([content], { type: 'application/x-pem-file;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.rel = 'noopener';
  document.body.appendChild(link);
  try {
    link.click();
  } finally {
    document.body.removeChild(link);
    // Defer object URL revocation so Safari/Firefox finish starting the download.
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
}

export class VectorMtlsApi {
  constructor(private request: <T>(endpoint: string, options?: RequestInit) => Promise<T>) {}

  status(): Promise<VectorNativeStatusResponse> {
    return this.request<VectorNativeStatusResponse>('/api/vector-native/status');
  }

  list(): Promise<VectorMtlsCertListResponse> {
    return this.request<VectorMtlsCertListResponse>('/api/vector-native/certs');
  }

  create(req: CreateVectorMtlsCertRequest): Promise<IssuedVectorMtlsCertResponse> {
    return this.request<IssuedVectorMtlsCertResponse>('/api/vector-native/certs', {
      method: 'POST',
      body: JSON.stringify(req),
      cache: 'no-store',
    });
  }

  renew(id: string, req?: RenewVectorMtlsCertRequest): Promise<IssuedVectorMtlsCertResponse> {
    return this.request<IssuedVectorMtlsCertResponse>(
      `/api/vector-native/certs/${encodeURIComponent(id)}/renew`,
      {
        method: 'POST',
        body: JSON.stringify(req ?? {}),
        cache: 'no-store',
      },
    );
  }

  revoke(id: string): Promise<RevokedVectorMtlsCertResponse> {
    return this.request<RevokedVectorMtlsCertResponse>(
      `/api/vector-native/certs/${encodeURIComponent(id)}/revoke`,
      {
        method: 'POST',
      },
    );
  }

  sync(): Promise<VectorMtlsSyncReport> {
    return this.request<VectorMtlsSyncReport>('/api/vector-native/sync', {
      method: 'POST',
    });
  }
}

// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Named, revocable per-source ingest tokens (NAN-4907, ported from NAN-3770 /
 * NAN-3806). Each token is bound to exactly one log source and decides it:
 * every event sent with it lands in that source whatever sourcetype it
 * declares. The install token (`VECTOR_AUTH_TOKEN`) is either strict (bound to
 * one source, or refused) or in the deprecated legacy multiplex mode (routed by
 * the sender's X-Source-Type, as before per-source tokens).
 */

/** A log source a token can be bound to (token-authenticated push lanes: HTTP, HEC, OTLP). */
export interface BindableSource {
  source_id: string;
  name: string;
  source_type: string;
  /** The `source_type` every event of a bound token is routed on. */
  route_key: string;
  enabled: boolean;
  /** Undeployed sources still receive events (unparsed, as `source_type=<route_key>`). */
  deployed?: boolean;
}

export type IngestMode = 'standard' | 'direct_ocsf';

export interface CreateIngestTokenOptions {
  ingest_mode?: IngestMode;
  skip_enrichment?: boolean;
  skip_pipelines?: boolean;
}

export interface IngestToken {
  credential_id: string;
  name: string;
  /** `nit_` + 8 characters; the only part of the value ever shown again. */
  token_prefix: string;
  /** `unbound`: no source (it was deleted), so ingest refuses it until an admin binds it. */
  state: 'active' | 'unbound' | 'revoked';
  source_id?: string | null;
  source_name?: string | null;
  route_key?: string | null;
  source_bound_at?: string | null;
  /** The token this one replaced, when it was issued by a rotation. */
  rotated_from?: string | null;
  /** Requests ingest accepted with this token (sampled, approximate). */
  request_count?: number;
  created_at: string;
  created_by?: string | null;
  last_used_at?: string | null;
  revoked_at?: string | null;
  revoked_by?: string | null;
  revocable: boolean;
  /** `standard` (default) or `direct_ocsf` (accepts pre-normalized OCSF on `/v1/direct-ocsf`). */
  ingest_mode?: IngestMode;
  skip_enrichment?: boolean;
  skip_pipelines?: boolean;
}

export type InstallTokenMode = 'strict' | 'legacy_multiplex';

export interface InstallTokenState {
  name: string;
  enabled: boolean;
  mode: InstallTokenMode;
  /**
   * `legacy_multiplex` = accepted, routed by what the sender declares
   * (deprecated); `active` = strict and bound; `unbound` = strict, refused
   * until bound; `public_refused` = `VECTOR_AUTH_TOKEN` is a publicly known
   * default and is refused for ingest (NAN-5013).
   */
  state: 'legacy_multiplex' | 'active' | 'unbound' | 'disabled' | 'public_refused' | 'not_configured';
  deprecated: boolean;
  source_id?: string | null;
  source_name?: string | null;
  route_key?: string | null;
  source_bound_at?: string | null;
  updated_at?: string | null;
  updated_by?: string | null;
}

export interface IngestTokenList {
  tokens: IngestToken[];
  install_token: InstallTokenState;
  sources: BindableSource[];
  /** How the tokens file reaches Vector. `none`: issuing is refused on this deployment. */
  delivery?: 'shared_volume' | 'http' | 'none';
}

export interface IssuedIngestToken {
  credential: IngestToken;
  /** The token value. Returned once, never stored or readable again. */
  token: string;
  /** On a rotation: the replaced token, now revoked. */
  replaced?: IngestToken | null;
  /** Seconds until every ingest host accepts the token (NAN-5285). */
  active_within_secs?: number;
  /** Whether HEC/HTTP ingest is confirmed to accept the token (NAN-5395). */
  ingest_ready?: IngestReadiness;
}

/** What the issue/rotate call can confirm about the new token on ingest (NAN-5395). */
export interface IngestReadiness {
  /**
   * Confirmed live on HEC and HTTP ingest. Only single-host Compose confirms it
   * (nano-api wrote the file Vector reads and one re-read passed); Helm and
   * role-split installs never do. OTLP accepts a new token at once either way.
   */
  ready: boolean;
  /** How the token reaches ingest. */
  delivery?: 'http' | 'shared_volume' | 'none';
  waited_ms: number;
  /** Set when not ready: retry a HEC/HTTP 401 for up to this many seconds. */
  retry_after_secs?: number;
}

export const INGEST_TOKENS_QUERY_KEY = ['ingest-tokens'] as const;

export class IngestTokensApi {
  constructor(private request: <T>(endpoint: string, options?: RequestInit) => Promise<T>) {}

  list(): Promise<IngestTokenList> {
    return this.request<IngestTokenList>('/api/ingest-tokens');
  }

  /** Issues a token bound to `sourceId` (required; a binding never changes). */
  create(name: string, sourceId: string, options?: CreateIngestTokenOptions): Promise<IssuedIngestToken> {
    const payload: Record<string, unknown> = { name, source_id: sourceId };
    if (options?.ingest_mode && options.ingest_mode !== 'standard') {
      payload.ingest_mode = options.ingest_mode;
      if (options.skip_enrichment !== undefined) payload.skip_enrichment = options.skip_enrichment;
      if (options.skip_pipelines !== undefined) payload.skip_pipelines = options.skip_pipelines;
    }
    return this.request<IssuedIngestToken>('/api/ingest-tokens', {
      method: 'POST',
      body: JSON.stringify(payload),
      cache: 'no-store',
    });
  }

  /** New value, same name and source; the old value is revoked. */
  rotate(credentialId: string): Promise<IssuedIngestToken> {
    return this.request<IssuedIngestToken>(`/api/ingest-tokens/${encodeURIComponent(credentialId)}/rotate`, {
      method: 'POST',
      cache: 'no-store',
    });
  }

  /** Binds an unbound token to a source. */
  bind(credentialId: string, sourceId: string): Promise<IngestToken> {
    return this.request<IngestToken>(`/api/ingest-tokens/${encodeURIComponent(credentialId)}/bind`, {
      method: 'POST',
      body: JSON.stringify({ source_id: sourceId }),
    });
  }

  revoke(credentialId: string): Promise<IngestToken> {
    return this.request<IngestToken>(`/api/ingest-tokens/${encodeURIComponent(credentialId)}/revoke`, {
      method: 'POST',
    });
  }

  setInstallTokenEnabled(enabled: boolean): Promise<InstallTokenState> {
    return this.request<InstallTokenState>('/api/ingest-tokens/install-token', {
      method: 'PUT',
      body: JSON.stringify({ enabled }),
    });
  }

  /** Binds the install token to a source (leaves legacy multiplex mode). */
  bindInstallToken(sourceId: string): Promise<InstallTokenState> {
    return this.request<InstallTokenState>('/api/ingest-tokens/install-token', {
      method: 'PUT',
      body: JSON.stringify({ source_id: sourceId }),
    });
  }

  /** Leaves legacy multiplex mode without binding: the install token is refused. */
  setInstallTokenStrict(): Promise<InstallTokenState> {
    return this.request<InstallTokenState>('/api/ingest-tokens/install-token', {
      method: 'PUT',
      body: JSON.stringify({ mode: 'strict' }),
    });
  }
}

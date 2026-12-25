// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Log Sources → Credentials (route /ingestion/log-sources/credentials).
 *
 * Clean, two-tab home for ingestion auth & secrets:
 *  - Ingest tokens: named per-source HTTP / HEC / OTLP push tokens (paginated,
 *    searchable, with on-demand copy snippets).
 *  - Cloud & connector secrets: AES-256-GCM vault for Cloud pull (AWS/GCP/
 *    Azure/Kafka) and 3rd-Party Feeds (Okta/GWS/Slack/etc.).
 */

import { useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import * as TabsPrimitive from '@radix-ui/react-tabs';
import { KeyRound, Lock, RefreshCw, ShieldCheck } from 'lucide-react';

import { Button } from '@/components/ui/button';
import { InfoTip } from '@/components/ui/info-tip';
import { IngestTokensPanel } from '@/components/add-data/IngestTokensPanel';
import { VectorMtlsPanel } from '@/components/add-data/VectorMtlsPanel';
import { isHostedHttpsOnlyIngest } from '@/lib/hosted-ingest';
import { LogSourcesPageHeader, LogSourcesPageShell } from '@/components/add-data/LogSourcesPageShell';
import { CLOUD_CREDENTIAL_PROVIDERS, CredentialsManager } from '@/components/credentials/CredentialsManager';
import { CONNECTOR_CREDENTIAL_PROVIDERS } from '@/components/credentials/connector-credentials';
import { Term } from '@/components/ui/term';
import { useAuth } from '@/contexts/AuthContext';
import { usePivtPage } from '@/contexts/pivt-page';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { api } from '@/lib/api';
import { INGEST_ENDPOINT_QUERY_KEY } from '@/lib/add-data-sources';
import { INGEST_TOKENS_QUERY_KEY } from '@/lib/api/ingest-tokens';
import {
  VECTOR_MTLS_CERTS_QUERY_KEY,
  VECTOR_MTLS_STATUS_QUERY_KEY,
} from '@/lib/api/vector-mtls';
import { cn } from '@/lib/utils';

type CredentialsSubTab = 'tokens' | 'vector-mtls' | 'secrets';

const ALL_VAULT_PROVIDERS = [...CLOUD_CREDENTIAL_PROVIDERS, ...CONNECTOR_CREDENTIAL_PROVIDERS] as const;

export function IngestCredentials() {
  useDocumentTitle('Credentials');
  const { hasPermission } = useAuth();
  const queryClient = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();

  const canTokens = hasPermission('log_sources:view');
  const canCloudCreds = hasPermission('credentials:view');

  const availableTabs = useMemo(() => {
    const list: CredentialsSubTab[] = [];
    if (canTokens) {
      list.push('tokens');
      list.push('vector-mtls');
    }
    if (canCloudCreds) list.push('secrets');
    return list;
  }, [canTokens, canCloudCreds]);

  // Deep links (?cred=, ?add=, ?tab=secrets) open Cloud & connector secrets
  // directly; otherwise default to Ingest tokens (or secrets for credentials-only roles).
  // Kept in local state so CredentialsManager stripping ?cred=/?add= after
  // opening its sheet doesn't snap the user back to Ingest tokens.
  const resolveTabFromParams = (params: URLSearchParams): CredentialsSubTab => {
    if ((params.has('cred') || params.has('add')) && canCloudCreds) {
      return 'secrets';
    }
    const requested = params.get('tab') as CredentialsSubTab | null;
    if (requested && availableTabs.includes(requested)) {
      return requested;
    }
    return availableTabs[0] ?? 'tokens';
  };

  const [selectedTab, setSelectedTab] = useState<CredentialsSubTab>(() =>
    resolveTabFromParams(searchParams),
  );

  useEffect(() => {
    if ((searchParams.has('cred') || searchParams.has('add')) && canCloudCreds) {
      setSelectedTab('secrets');
      return;
    }
    const requested = searchParams.get('tab') as CredentialsSubTab | null;
    if (requested && availableTabs.includes(requested)) {
      setSelectedTab(requested);
    }
  }, [searchParams, canCloudCreds, availableTabs]);

  const activeTab: CredentialsSubTab = availableTabs.includes(selectedTab)
    ? selectedTab
    : (availableTabs[0] ?? 'tokens');

  const setActiveTab = (next: string) => {
    const tab = next as CredentialsSubTab;
    setSelectedTab(tab);
    const updated = new URLSearchParams(searchParams);
    if (tab === availableTabs[0]) {
      updated.delete('tab');
    } else {
      updated.set('tab', tab);
    }
    setSearchParams(updated, { replace: true });
  };

  const tokens = useQuery({
    queryKey: INGEST_TOKENS_QUERY_KEY,
    queryFn: () => api.ingestTokens.list(),
    enabled: canTokens,
  });
  const endpoint = useQuery({
    queryKey: INGEST_ENDPOINT_QUERY_KEY,
    queryFn: () => api.getIngestEndpoint(),
    staleTime: 60 * 1000,
    retry: 1,
    enabled: canTokens,
  });
  const vectorMtls = useQuery({
    queryKey: VECTOR_MTLS_CERTS_QUERY_KEY,
    queryFn: () => api.vectorMtls.list(),
    enabled: canTokens && Boolean(api.vectorMtls),
  });
  const savedCreds = useQuery({
    queryKey: ['credentials'],
    queryFn: () => api.listCredentials().then((r) => r.credentials),
    enabled: canCloudCreds,
  });

  const tokenList = tokens.data?.tokens ?? [];
  const activeTokens = tokenList.filter((t) => t.state === 'active').length;
  const unboundTokens = tokenList.filter((t) => t.state === 'unbound').length;
  const activeVectorCerts = vectorMtls.data?.active_count ?? 0;
  const secretsCount = useMemo(
    () => (savedCreds.data ?? []).filter((c) => (ALL_VAULT_PROVIDERS as readonly string[]).includes(c.provider)).length,
    [savedCreds.data],
  );

  // Strict no-secret context: expose names, states, providers, and expiry metadata only.
  usePivtPage({
    icon: 'Key',
    getContext: () => ({
      pageKey: 'ingest-credentials',
      title: 'Ingest Credentials',
      facts: [
        { label: 'tab', value: activeTab },
        { label: 'tokens', value: `${activeTokens} active${unboundTokens > 0 ? ` · ${unboundTokens} unbound` : ''}` },
        { label: 'mTLS certs', value: String(activeVectorCerts) },
        { label: 'vault', value: `${secretsCount} saved credentials` },
      ],
      data: {
        active_tab: activeTab,
        endpoint_hostname: endpoint.data?.hostname ?? null,
        counts: {
          active_tokens: activeTokens,
          unbound_tokens: unboundTokens,
          active_vector_certs: activeVectorCerts,
          vault_secrets: secretsCount,
        },
        tokens: tokenList.slice(0, 15).map((t) => ({
          credential_id: t.credential_id,
          name: t.name,
          state: t.state,
          source_name: t.source_name ?? null,
          route_key: t.route_key ?? null,
          last_used_at: t.last_used_at ?? null,
        })),
        vault_credentials: (savedCreds.data ?? [])
          .filter((c) => (ALL_VAULT_PROVIDERS as readonly string[]).includes(c.provider))
          .slice(0, 15)
          .map((c) => ({
            id: c.id,
            name: c.name,
            provider: c.provider,
            updated_at: c.updated_at ?? null,
          })),
      },
    }),
    suggestions: [
      'Which ingest tokens are unbound or expiring soon?',
      'Help me rotate an ingest token or configure Vector mTLS safely',
    ],
  });

  const handleRefresh = () => {
    if (canTokens) {
      void queryClient.invalidateQueries({ queryKey: INGEST_TOKENS_QUERY_KEY });
      void queryClient.invalidateQueries({ queryKey: INGEST_ENDPOINT_QUERY_KEY });
      void queryClient.invalidateQueries({ queryKey: VECTOR_MTLS_CERTS_QUERY_KEY });
      void queryClient.invalidateQueries({ queryKey: VECTOR_MTLS_STATUS_QUERY_KEY });
    }
    if (canCloudCreds) {
      void queryClient.invalidateQueries({ queryKey: ['credentials'] });
    }
  };

  return (
    <LogSourcesPageShell active="credentials" testId="ingest-credentials-page">
      <LogSourcesPageHeader
        icon={KeyRound}
        title={<Term id="ingest-credential">Credentials</Term>}
        description="Issue and rotate HEC tokens, mTLS certificates, and connector credentials for log ingestion."
        actions={
          <Button
            variant="outline"
            size="sm"
            className="h-7 gap-1.5 text-[11.5px]"
            onClick={handleRefresh}
          >
            <RefreshCw className="w-3 h-3" strokeWidth={1.5} /> Refresh
          </Button>
        }
        meta={
          <>
            {tokens.isSuccess && (
              <>
                <span>{activeTokens} active tokens</span>
                {unboundTokens > 0 && (
                  <span className="text-amber-500">{unboundTokens} unbound</span>
                )}
              </>
            )}
            {vectorMtls.isSuccess && <span>{activeVectorCerts} Vector mTLS certs</span>}
            {savedCreds.isSuccess && <span>{secretsCount} vault secrets</span>}
            {endpoint.data && <span className="truncate">endpoint {endpoint.data.hostname}</span>}
            <InfoTip label="About credentials" side="bottom" contentClassName="max-w-[300px]">
              Manage push ingest tokens (used by external senders to authenticate to HTTP, HEC, or
              OTLP) separately from encrypted cloud &amp; 3rd-party connector secrets (used by Nano
              to pull from cloud queues and SaaS APIs).
            </InfoTip>
          </>
        }
      />

      <TabsPrimitive.Root
        value={activeTab}
        onValueChange={setActiveTab}
        className="flex flex-col flex-1 min-h-0"
      >
        {availableTabs.length > 1 && (
          <div className="shrink-0 border-b border-border bg-background/60 px-5 overflow-x-auto">
            <TabsPrimitive.List
              aria-label="Credentials sections"
              className="inline-flex items-end gap-4 whitespace-nowrap"
              data-testid="credentials-subtabs"
            >
              {canTokens && (
                <TabsPrimitive.Trigger
                  value="tokens"
                  data-testid="credentials-tab-tokens"
                  className={cn(
                    'relative inline-flex items-center gap-1.5 py-2.5 text-[12px] font-medium transition-colors',
                    'text-muted-foreground hover:text-foreground',
                    'data-[state=active]:text-foreground',
                    'after:content-[""] after:absolute after:inset-x-0 after:bottom-0 after:h-[2px] after:bg-transparent data-[state=active]:after:bg-primary',
                  )}
                >
                  <KeyRound className="w-3.5 h-3.5" strokeWidth={1.5} />
                  <span>Ingest tokens</span>
                  {tokens.isSuccess && (
                    <span className="font-mono text-[10px] tabular-nums text-muted-foreground">
                      {tokenList.length}
                    </span>
                  )}
                </TabsPrimitive.Trigger>
              )}
              {canTokens && !isHostedHttpsOnlyIngest() && (
                <TabsPrimitive.Trigger
                  value="vector-mtls"
                  data-testid="credentials-tab-vector-mtls"
                  className={cn(
                    'relative inline-flex items-center gap-1.5 py-2.5 text-[12px] font-medium transition-colors',
                    'text-muted-foreground hover:text-foreground',
                    'data-[state=active]:text-foreground',
                    'after:content-[""] after:absolute after:inset-x-0 after:bottom-0 after:h-[2px] after:bg-transparent data-[state=active]:after:bg-primary',
                  )}
                >
                  <ShieldCheck className="w-3.5 h-3.5" strokeWidth={1.5} />
                  <span>Vector mTLS</span>
                  {vectorMtls.isSuccess && (
                    <span className="font-mono text-[10px] tabular-nums text-muted-foreground">
                      {activeVectorCerts}
                    </span>
                  )}
                </TabsPrimitive.Trigger>
              )}
              {canCloudCreds && (
                <TabsPrimitive.Trigger
                  value="secrets"
                  data-testid="credentials-tab-secrets"
                  className={cn(
                    'relative inline-flex items-center gap-1.5 py-2.5 text-[12px] font-medium transition-colors',
                    'text-muted-foreground hover:text-foreground',
                    'data-[state=active]:text-foreground',
                    'after:content-[""] after:absolute after:inset-x-0 after:bottom-0 after:h-[2px] after:bg-transparent data-[state=active]:after:bg-primary',
                  )}
                >
                  <Lock className="w-3.5 h-3.5" strokeWidth={1.5} />
                  <span>Cloud &amp; connector secrets</span>
                  {savedCreds.isSuccess && (
                    <span className="font-mono text-[10px] tabular-nums text-muted-foreground">
                      {secretsCount}
                    </span>
                  )}
                </TabsPrimitive.Trigger>
              )}
            </TabsPrimitive.List>
          </div>
        )}

        <div className="px-5 py-4" data-testid="ingest-credentials-region">
          {canTokens && (
            <TabsPrimitive.Content value="tokens" className="focus-visible:outline-none">
              <IngestTokensPanel />
            </TabsPrimitive.Content>
          )}
          {canTokens && !isHostedHttpsOnlyIngest() && (
            <TabsPrimitive.Content value="vector-mtls" className="focus-visible:outline-none">
              <VectorMtlsPanel />
            </TabsPrimitive.Content>
          )}
          {canCloudCreds && (
            <TabsPrimitive.Content value="secrets" className="focus-visible:outline-none">
              <CredentialsManager
                providers={ALL_VAULT_PROVIDERS}
                addProviders={CLOUD_CREDENTIAL_PROVIDERS}
                title="Cloud & connector secrets"
                description="Encrypted with AES-256-GCM at rest for Cloud pull and 3rd-Party Feeds. Rotate to replace a secret; prior versions stay for rollback."
              />
            </TabsPrimitive.Content>
          )}
        </div>
      </TabsPrimitive.Root>
    </LogSourcesPageShell>
  );
}

export default IngestCredentials;

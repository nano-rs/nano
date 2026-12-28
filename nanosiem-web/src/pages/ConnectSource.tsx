// SPDX-License-Identifier: AGPL-3.0-or-later

import { useCallback, useEffect, useMemo, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowLeft, Check } from 'lucide-react';
import { useAuth } from '@/contexts/AuthContext';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useToast } from '@/hooks/use-toast';
import { api } from '@/lib/api';
import type { CloudCredentialProvider } from '@/lib/api';
import { CONNECT_STATUS_QUERY_KEY } from '@/lib/api/log-source-connect';
import { ADD_DATA_PATH } from '@/lib/add-data-sources';
import { CLOUD_PULL_PATH, PULL_FEEDS_PATH } from '@/lib/ingestion-paths';
import { cn } from '@/lib/utils';
import {
  buildConnectCatalog,
  type ConnectCatalogItem,
} from '@/components/connect-source/catalog';
import { ProductPickerStep } from '@/components/connect-source/ProductPickerStep';
import {
  ConfigurePullStep,
  createInitialDraft,
  suggestFeedName,
  type ConnectDraftState,
} from '@/components/connect-source/ConfigurePullStep';
import {
  buildCloudPullConnectionConfig,
  buildCloudPullInlineCredential,
  CheckEventsStep,
  type CheckEventsHeaderInfo,
} from '@/components/connect-source/CheckEventsStep';

type ConnectStep = 'pick' | 'configure' | 'check';

function credentialProviderForItem(
  item: ConnectCatalogItem,
  specProvider?: string,
): CloudCredentialProvider | null {
  if (item.kind === 'connector') {
    return (specProvider as CloudCredentialProvider | undefined) ?? null;
  }
  switch (item.pullProvider) {
    case 'aws_s3':
    case 'aws_sqs':
    case 'crowdstrike_fdr':
      return 'aws_s3';
    case 'gcp_pubsub':
      return 'gcp_pubsub';
    case 'azure_event_hubs':
      return 'azure_event_hubs';
    case 'kafka':
      return 'kafka';
    default:
      return null;
  }
}

export function ConnectSource() {
  useDocumentTitle('Connect a source');
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const { hasPermission } = useAuth();

  const canViewCreds = hasPermission('credentials:view');
  const canEditSourceConfigs = hasPermission('source_configs:edit');
  const canDeploySourceConfigs = hasPermission('source_configs:deploy');

  const specsQuery = useQuery({
    queryKey: ['connectorSpecs'],
    queryFn: () => api.connectorFeeds.listSpecs(),
    staleTime: 5 * 60_000,
    retry: 1,
  });

  const existingSourcesQuery = useQuery({
    queryKey: ['log-sources'],
    queryFn: () => api.listLogSources(),
    enabled: hasPermission('log_sources:view'),
    staleTime: 30_000,
    retry: 0,
  });

  const credentialsQuery = useQuery({
    queryKey: ['credentials'],
    queryFn: () => api.listCredentials().then((r) => r.credentials),
    enabled: canViewCreds,
    staleTime: 30_000,
    retry: 0,
  });

  const catalog = useMemo(
    () => buildConnectCatalog(specsQuery.data ?? []),
    [specsQuery.data],
  );

  const existingSourceTypes = useMemo(() => {
    const set = new Set<string>();
    for (const ls of existingSourcesQuery.data ?? []) {
      if (ls.source_type) set.add(ls.source_type.toLowerCase());
      for (const mv of ls.match_values ?? []) set.add(mv.toLowerCase());
    }
    return set;
  }, [existingSourcesQuery.data]);

  const [step, setStep] = useState<ConnectStep>('pick');
  const [selectedItemId, setSelectedItemId] = useState<string | null>(
    () => searchParams.get('product') || null,
  );
  const [draft, setDraft] = useState<ConnectDraftState | null>(null);
  const [goingLive, setGoingLive] = useState(false);
  const [goLiveError, setGoLiveError] = useState<string | null>(null);
  const [checkHeader, setCheckHeader] = useState<CheckEventsHeaderInfo>({ phase: 'loading' });

  const selectedItem = useMemo(
    () => (selectedItemId ? catalog.find((c) => c.id === selectedItemId) ?? null : null),
    [catalog, selectedItemId],
  );

  const selectedSpec = useMemo(
    () =>
      selectedItem?.connectorSlug
        ? (specsQuery.data ?? []).find((s) => s.name === selectedItem.connectorSlug)
        : undefined,
    [selectedItem, specsQuery.data],
  );

  // Honor ?product=<id> deep links cleanly once catalog loads.
  useEffect(() => {
    if (!selectedItem || draft !== null) return;
    if (selectedItem.kind === 'push_wizard') {
      navigate(selectedItem.pushHref ?? ADD_DATA_PATH, { replace: true });
      return;
    }
    setDraft(createInitialDraft(selectedItem, selectedSpec));
    setStep('configure');
  }, [selectedItem, selectedSpec, draft, navigate]);

  // Populate default choice selections once connector spec arrives asynchronously.
  useEffect(() => {
    if (!selectedSpec || !draft) return;
    const missingChoices: Record<string, string | string[]> = {};
    let changed = false;
    for (const f of selectedSpec.config_field_info ?? []) {
      if (!(f.key in draft.connectorConfig)) {
        missingChoices[f.key] =
          f.choices && f.choices.length > 0
            ? f.choices.filter((c) => c.default).map((c) => c.value)
            : '';
        changed = true;
      }
    }
    if (changed) {
      setDraft((prev) =>
        prev
          ? { ...prev, connectorConfig: { ...prev.connectorConfig, ...missingChoices } }
          : prev,
      );
    }
  }, [selectedSpec, draft]);

  const handleSelectProduct = useCallback(
    (item: ConnectCatalogItem) => {
      if (item.kind === 'push_wizard') {
        navigate(item.pushHref ?? ADD_DATA_PATH);
        return;
      }
      const spec = item.connectorSlug
        ? (specsQuery.data ?? []).find((s) => s.name === item.connectorSlug)
        : undefined;
      setSelectedItemId(item.id);
      setDraft(createInitialDraft(item, spec));
      setGoLiveError(null);
      setCheckHeader({ phase: 'loading' });
      setStep('configure');
      setSearchParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          next.set('product', item.id);
          return next;
        },
        { replace: true },
      );
    },
    [navigate, specsQuery.data, setSearchParams],
  );

  const handleBackToPick = useCallback(() => {
    setStep('pick');
    setSelectedItemId(null);
    setDraft(null);
    setGoLiveError(null);
    setCheckHeader({ phase: 'loading' });
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        next.delete('product');
        return next;
      },
      { replace: true },
    );
  }, [setSearchParams]);

  const handleDraftPatch = useCallback((patch: Partial<ConnectDraftState>) => {
    setDraft((prev) => (prev ? { ...prev, ...patch } : prev));
  }, []);

  const matchingSavedCredentials = useMemo(() => {
    if (!selectedItem) return [];
    const targetProvider = credentialProviderForItem(
      selectedItem,
      selectedSpec?.credential_provider,
    );
    if (!targetProvider) return [];
    return (credentialsQuery.data ?? []).filter((c) => c.provider === targetProvider);
  }, [selectedItem, selectedSpec, credentialsQuery.data]);

  const handleGoLive = useCallback(async (opts?: { unverifiedPeek?: boolean }) => {
    if (!selectedItem || !draft) return;
    const unverifiedPeek = Boolean(opts?.unverifiedPeek);
    setGoingLive(true);
    setGoLiveError(null);

    try {
      const name = suggestFeedName(selectedItem, draft);

      if (selectedItem.kind === 'connector' && selectedItem.connectorSlug && selectedSpec) {
        const savedCredId =
          draft.credPosture === 'saved' && draft.savedCredentialId
            ? draft.savedCredentialId
            : undefined;
        const cleanSecrets: Record<string, string> = {};
        if (!savedCredId) {
          for (const [k, v] of Object.entries(draft.connectorSecrets)) {
            if (v.trim() !== '') cleanSecrets[k] = v.trim();
          }
        }

        const cleanConfig: Record<string, string> = {};
        for (const [k, v] of Object.entries(draft.connectorConfig)) {
          if (Array.isArray(v)) {
            if (v.length > 0) cleanConfig[k] = v.join(',');
          } else if (v.trim() !== '') {
            cleanConfig[k] = v.trim();
          }
        }

        const created = await api.connectorFeeds.create({
          name,
          connector: selectedItem.connectorSlug,
          config: cleanConfig,
          ...(savedCredId ? { credential_id: savedCredId } : { credentials: cleanSecrets }),
          set_up_log_sources: true,
        });

        await Promise.all([
          queryClient.invalidateQueries({ queryKey: ['connectorFeeds'] }),
          queryClient.invalidateQueries({ queryKey: ['credentials'] }),
          queryClient.invalidateQueries({ queryKey: ['log-sources'] }),
          queryClient.invalidateQueries({ queryKey: CONNECT_STATUS_QUERY_KEY }),
        ]);

        toast({
          title: `${name} is live`,
          description: 'Scheduled pull feed created and enabled.',
        });

        const provisionedId = created.log_sources?.find((ls) => ls.log_source_id)?.log_source_id;
        if (provisionedId) {
          navigate(`/ingestion/log-sources/${encodeURIComponent(provisionedId)}`);
        } else {
          navigate(PULL_FEEDS_PATH);
        }
        return;
      }

      if (selectedItem.kind === 'cloud_pull' && selectedItem.pullProvider) {
        const provider = credentialProviderForItem(selectedItem);
        const isAws =
          selectedItem.pullProvider === 'aws_s3' ||
          selectedItem.pullProvider === 'aws_sqs' ||
          selectedItem.pullProvider === 'crowdstrike_fdr';
        let credentialId: string | undefined = (
          isAws ? draft.awsAuthPosture === 'saved' : draft.credPosture === 'saved'
        )
          ? draft.savedCredentialId || undefined
          : undefined;

        const inlineCred = buildCloudPullInlineCredential(selectedItem, draft);
        let freshlyCreatedCredId: string | null = null;
        if (!credentialId && inlineCred && provider) {
          const createdCred = await api.createCredential({
            name: `${name} credential`,
            provider,
            region: isAws ? draft.awsRegion.trim() || 'us-east-1' : undefined,
            credentials: inlineCred as unknown as Parameters<typeof api.createCredential>[0]['credentials'],
          });
          credentialId = createdCred.id;
          freshlyCreatedCredId = createdCred.id;
        }

        let createdConfigId: string | null = null;
        let deployWarning: string | null = null;
        try {
          const createdConfig = await api.createSourceConfig({
            name,
            config_type: selectedItem.pullProvider,
            connection_config: buildCloudPullConnectionConfig(selectedItem, draft),
            ...(credentialId ? { credential_id: credentialId } : {}),
            default_source_type: selectedItem.sourceTypes[0] || undefined,
          });
          createdConfigId = createdConfig.id;

          if (canEditSourceConfigs) {
            await api.toggleSourceConfig(createdConfig.id, true);
          } else {
            deployWarning =
              'Source saved in disabled state because your role lacks source_configs:edit permission.';
          }

          if (canDeploySourceConfigs && !deployWarning) {
            try {
              const dep = await api.deploySourceConfig(createdConfig.id);
              if (dep && dep.success === false) {
                deployWarning =
                  dep.message || 'Pull source saved, but deploy reported an issue.';
              }
            } catch (deployErr) {
              deployWarning =
                deployErr instanceof Error
                  ? deployErr.message
                  : 'Pull source saved, but deploy failed.';
            }
          } else if (!canDeploySourceConfigs && !deployWarning) {
            deployWarning =
              'Pull source saved and enabled, but your role lacks source_configs:deploy permission.';
          }
        } catch (activateErr) {
          // Best-effort full rollback so retries never collide on name or leak orphan credentials.
          if (createdConfigId) {
            try {
              await api.deleteSourceConfig(createdConfigId);
            } catch {
              // Ignore rollback failure; surface the primary activation error.
            }
          }
          if (freshlyCreatedCredId) {
            try {
              await api.deleteCredential(freshlyCreatedCredId);
            } catch {
              // Ignore rollback failure; surface the primary activation error.
            }
          }
          throw activateErr;
        }

        await Promise.all([
          queryClient.invalidateQueries({ queryKey: ['sourceConfigs'] }),
          queryClient.invalidateQueries({ queryKey: ['credentials'] }),
          queryClient.invalidateQueries({ queryKey: ['log-sources'] }),
          queryClient.invalidateQueries({ queryKey: CONNECT_STATUS_QUERY_KEY }),
        ]);

        toast({
          title: deployWarning
            ? `${name} saved (deploy warning)`
            : unverifiedPeek
              ? `${name} saved (not yet verified)`
              : `${name} is live`,
          description:
            deployWarning ??
            (unverifiedPeek
              ? 'Ensure NANO_CLOUD_PULL_ALLOW_AMBIENT_IAM=true is set on the pull worker (or run in Vector mode) so pulling can start.'
              : 'Cloud pull source saved and activated.'),
          variant: deployWarning ? 'destructive' : 'default',
        });

        // Navigate straight to matching log source detail when available, else Cloud Pull
        const matchedSource = (existingSourcesQuery.data ?? []).find((ls) =>
          selectedItem.sourceTypes.some(
            (st) =>
              ls.source_type.toLowerCase() === st.toLowerCase() ||
              (ls.match_values ?? []).some((mv) => mv.toLowerCase() === st.toLowerCase()),
          ),
        );
        if (matchedSource) {
          navigate(`/ingestion/log-sources/${encodeURIComponent(matchedSource.id)}`);
        } else {
          navigate(CLOUD_PULL_PATH);
        }
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to activate source';
      setGoLiveError(msg);
      toast({
        title: 'Could not activate source',
        description: msg,
        variant: 'destructive',
      });
    } finally {
      setGoingLive(false);
    }
  }, [
    selectedItem,
    draft,
    selectedSpec,
    queryClient,
    toast,
    navigate,
    canEditSourceConfigs,
    canDeploySourceConfigs,
    existingSourcesQuery.data,
  ]);

  const progressSteps: Array<{ number: number; label: string; state: 'done' | 'active' | 'upcoming' }> =
    step === 'configure'
      ? [
          { number: 1, label: 'Connect', state: 'active' },
          { number: 2, label: 'Check real events', state: 'upcoming' },
          { number: 3, label: 'Go live', state: 'upcoming' },
        ]
      : [
          { number: 1, label: 'Connect', state: 'done' },
          { number: 2, label: 'Check real events', state: 'active' },
          { number: 3, label: 'Go live', state: 'upcoming' },
        ];

  const stepHeaderTitle = (() => {
    if (step === 'pick') return 'What do you want to see in nano?';
    if (!selectedItem) return 'Connect a source';
    if (step === 'configure') return `Connect ${selectedItem.name}`;
    if (checkHeader.phase === 'loading') return `Checking ${selectedItem.name}…`;
    if (checkHeader.phase === 'failure') return `${selectedItem.name} did not answer`;
    return `${selectedItem.name} is answering`;
  })();

  const stepHeaderSubtitle = (() => {
    if (step === 'pick' || !selectedItem) return null;
    if (step === 'configure') return selectedItem.description;
    if (checkHeader.phase === 'loading') {
      return 'Nothing is saved until you go live.';
    }
    if (checkHeader.phase === 'failure') {
      return 'Fix the issue below and test again. Nothing has been saved.';
    }
    const count = checkHeader.totalCount ?? 0;
    if (count > 0) {
      return `nano read ${count} real ${count === 1 ? 'event' : 'events'}. Nothing is saved until you go live.`;
    }
    return 'Connection verified. Nothing is saved until you go live.';
  })();

  return (
    <div className="w-full min-w-0 px-6 pt-5 pb-10 space-y-6" data-testid="connect-source-page">
      {/* Header row: Title on left; right-aligned 3-step indicator on Screens 3 & 4 */}
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div className="min-w-0 space-y-1">
          {step !== 'pick' && (
            <button
              type="button"
              onClick={handleBackToPick}
              className="inline-flex items-center gap-1 text-[12px] text-muted-foreground hover:text-foreground transition-colors mb-1"
            >
              <ArrowLeft className="h-3 w-3" strokeWidth={1.5} />
              All products
            </button>
          )}
          <h1 className="text-[22px] leading-[28px] font-semibold tracking-tight text-foreground">
            {stepHeaderTitle}
          </h1>
          {stepHeaderSubtitle && (
            <p className="text-[13px] text-muted-foreground">{stepHeaderSubtitle}</p>
          )}
        </div>

        {step !== 'pick' && (
          <ol
            aria-label="Connect source progress"
            className="flex shrink-0 flex-wrap items-center gap-x-6 gap-y-2 text-[13px]"
          >
            {progressSteps.map((s) => (
              <li
                key={s.number}
                aria-current={s.state === 'active' ? 'step' : undefined}
                className={cn(
                  'inline-flex items-center gap-2',
                  s.state === 'active'
                    ? 'font-semibold text-foreground'
                    : 'text-muted-foreground',
                )}
              >
                <span
                  className={cn(
                    'inline-flex h-6 w-6 items-center justify-center rounded-full font-mono text-[12px] tabular-nums',
                    s.state === 'active'
                      ? 'bg-primary text-primary-foreground font-semibold'
                      : s.state === 'done'
                        ? 'bg-muted text-success font-medium'
                        : 'bg-muted text-muted-foreground',
                  )}
                >
                  {s.state === 'done' ? (
                    <Check className="h-3.5 w-3.5" strokeWidth={2} aria-hidden="true" />
                  ) : (
                    s.number
                  )}
                </span>
                <span>
                  {s.label}
                  {s.state === 'done' && <span className="sr-only"> (completed)</span>}
                </span>
              </li>
            ))}
          </ol>
        )}
      </header>

      {step === 'pick' && (
        <ProductPickerStep
          items={catalog}
          existingSourceTypes={existingSourceTypes}
          onSelect={handleSelectProduct}
        />
      )}

      {step === 'configure' && selectedItem && draft && (
        <ConfigurePullStep
          item={selectedItem}
          spec={selectedSpec}
          specsLoading={specsQuery.isLoading}
          specsError={
            specsQuery.isError
              ? specsQuery.error instanceof Error
                ? specsQuery.error.message
                : 'Failed to load connector schemas'
              : null
          }
          draft={draft}
          savedCredentials={matchingSavedCredentials}
          onChange={handleDraftPatch}
          onBack={handleBackToPick}
          onCheckEvents={() => {
            setGoLiveError(null);
            setCheckHeader({ phase: 'loading' });
            setStep('check');
          }}
        />
      )}

      {step === 'check' && selectedItem && draft && (
        <CheckEventsStep
          item={selectedItem}
          draft={draft}
          goingLive={goingLive}
          goLiveError={goLiveError}
          onHeaderChange={setCheckHeader}
          onEditSettings={() => setStep('configure')}
          onGoLive={(opts) => void handleGoLive(opts)}
        />
      )}
    </div>
  );
}

export default ConnectSource;

// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useMemo, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowRightLeft, ListChecks, ShieldCheck } from 'lucide-react';
import {
  api,
  isByoAiRequiredError,
  SIEM_MIGRATION_VENDORS_QUERY_KEY,
  SOURCE_ONBOARDING_QUERY_KEY,
  type ConvertedRuleRecordResponse,
  type ImportMigrationRulesResponse,
  type ImportRuleOverride,
  type PulledRuleItem,
  type PullMigrationRulesRequest,
  type VendorKind,
} from '@/lib/api';
import {
  allProofGatesPassed,
  buildSourceTelemetryIndex,
  isRuleImportEligible,
  needsOperatorAcknowledgment,
} from '@/components/migration/types';
import { VendorSelectPanel } from '@/components/migration/VendorSelectPanel';
import { PulledRulesTable } from '@/components/migration/PulledRulesTable';
import { ConversionResultsTable } from '@/components/migration/ConversionResultsTable';
import { ProofInspectorDrawer } from '@/components/migration/ProofInspectorDrawer';
import { SourceOnboarding } from '@/pages/SourceOnboarding';
import { useAuth } from '@/contexts/AuthContext';
import { useCapabilities } from '@/hooks/use-capabilities';
import { useToast } from '@/hooks/use-toast';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { LoadErrorBanner } from '@/components/ui/load-error-banner';
import { cn } from '@/lib/utils';

type HubTab = 'workbench' | 'onboarding';
type WorkbenchStep = 'connect' | 'select' | 'results';

function parseTabParam(raw: string | null, defaultTab: HubTab): HubTab {
  if (raw === 'onboarding') return 'onboarding';
  if (raw === 'workbench') return 'workbench';
  return defaultTab;
}

export function SiemMigrationHub() {
  useDocumentTitle('SIEM Migration Hub');
  const { hasPermission, hasAnyPermission } = useAuth();
  const { capabilities } = useCapabilities();
  const canViewDetections = hasPermission('detections:view');
  const canCreateDetections = hasPermission('detections:create');
  const canViewSources = hasPermission('log_sources:view');

  const defaultTab: HubTab = !canViewDetections && canViewSources ? 'onboarding' : 'workbench';
  const [searchParams, setSearchParams] = useSearchParams();
  const activeTab: HubTab = parseTabParam(searchParams.get('tab'), defaultTab);

  const { toast } = useToast();
  const queryClient = useQueryClient();

  const vendorsQuery = useQuery({
    queryKey: SIEM_MIGRATION_VENDORS_QUERY_KEY,
    queryFn: () => api.siemMigration.getVendors(),
    enabled: canViewDetections,
    staleTime: 5 * 60_000,
  });

  const onboardingQuery = useQuery({
    queryKey: SOURCE_ONBOARDING_QUERY_KEY,
    queryFn: () => api.sourceOnboarding.list(),
    enabled: canViewSources,
    refetchInterval: 60_000,
  });

  const vendors = useMemo(() => vendorsQuery.data?.vendors ?? [], [vendorsQuery.data?.vendors]);
  const aiAvailable = vendorsQuery.data?.aiAvailable ?? false;
  const skillVersion = vendorsQuery.data?.skillVersion ?? '';
  const ocsfVersion = vendorsQuery.data?.ocsfVersion ?? '1.10';

  const sourceTelemetryIndex = useMemo(
    () => buildSourceTelemetryIndex(onboardingQuery.data?.items),
    [onboardingQuery.data?.items],
  );
  const onboardingSummary = onboardingQuery.data?.summary;

  // Workbench state (credentials never live here — kept strictly inside VendorSelectPanel)
  const [step, setStep] = useState<WorkbenchStep>('connect');
  const [selectedVendorId, setSelectedVendorId] = useState<VendorKind | null>(null);
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [pulledVendorId, setPulledVendorId] = useState<VendorKind | null>(null);
  const [redactedEndpoint, setRedactedEndpoint] = useState<string | null>(null);
  const [pulledRules, setPulledRules] = useState<PulledRuleItem[]>([]);
  const [pullWarnings, setPullWarnings] = useState<string[]>([]);
  const [selectedPulledIds, setSelectedPulledIds] = useState<Set<string>>(() => new Set());
  const [pullError, setPullError] = useState<string | null>(null);

  const [useAi, setUseAi] = useState(false);
  const [aiUsedInRun, setAiUsedInRun] = useState(false);
  const [runSkillVersion, setRunSkillVersion] = useState('');
  const [byoAiRequired, setByoAiRequired] = useState(false);

  const [conversionResults, setConversionResults] = useState<ConvertedRuleRecordResponse[]>([]);
  const [selectedImportIds, setSelectedImportIds] = useState<Set<string>>(() => new Set());
  const [acknowledgedIds, setAcknowledgedIds] = useState<Set<string>>(() => new Set());
  const [nplOverrides, setNplOverrides] = useState<Record<string, string>>({});
  const [inspectedConversionId, setInspectedConversionId] = useState<string | null>(null);
  const [importSummary, setImportSummary] = useState<ImportMigrationRulesResponse | null>(null);

  const aiInitializedRef = useRef(false);

  // Sync initial default useAi toggle once vendorsQuery reports aiAvailable.
  useEffect(() => {
    if (vendorsQuery.data && !aiInitializedRef.current) {
      aiInitializedRef.current = true;
      setUseAi(vendorsQuery.data.aiAvailable);
    }
  }, [vendorsQuery.data]);

  const effectiveVendorId = selectedVendorId ?? vendors[0]?.vendor ?? null;
  const activeVendor = useMemo(
    () => vendors.find((v) => v.vendor === (pulledVendorId ?? effectiveVendorId)) ?? vendors[0] ?? null,
    [vendors, pulledVendorId, effectiveVendorId],
  );

  const pulledByConversionId = useMemo(
    () => new Map(pulledRules.map((r) => [r.conversionId, r])),
    [pulledRules],
  );

  const inspectedRecord = useMemo(
    () =>
      inspectedConversionId
        ? conversionResults.find((r) => r.conversionId === inspectedConversionId) ?? null
        : null,
    [conversionResults, inspectedConversionId],
  );

  const setActiveTab = (next: HubTab) => {
    setSearchParams(
      (prev) => {
        const params = new URLSearchParams(prev);
        if (next === 'onboarding') {
          params.set('tab', 'onboarding');
        } else {
          params.delete('tab');
        }
        return params;
      },
      { replace: true },
    );
  };

  const pullMutation = useMutation({
    mutationFn: (req: PullMigrationRulesRequest) => api.siemMigration.pull(req),
    onMutate: () => {
      setPullError(null);
    },
    onSuccess: (res) => {
      setSessionId(res.sessionId);
      setPulledVendorId(res.vendor);
      setRedactedEndpoint(res.redactedEndpoint);
      setPulledRules(res.rules);
      setPullWarnings(res.warnings ?? []);
      const enabledIds = res.rules.filter((r) => r.enabled).map((r) => r.conversionId);
      setSelectedPulledIds(
        new Set(enabledIds.length > 0 ? enabledIds : res.rules.map((r) => r.conversionId)),
      );
      setConversionResults([]);
      setSelectedImportIds(new Set());
      setAcknowledgedIds(new Set());
      setNplOverrides({});
      setImportSummary(null);
      setInspectedConversionId(null);
      setByoAiRequired(false);
      setStep('select');
      toast({
        title: `Pulled ${res.pulledCount} ${res.pulledCount === 1 ? 'rule' : 'rules'}`,
        description: res.sessionName,
      });
    },
    onError: (err: Error) => {
      setPullError(err.message);
      toast({
        title: 'Rule pull failed',
        description: err.message,
        variant: 'destructive',
      });
    },
    onSettled: () => {
      // Drop mutation variables immediately so ephemeral vendor tokens do not
      // remain in React Query's mutation state after the pull settles.
      pullMutation.reset();
    },
  });

  const convertMutation = useMutation({
    mutationFn: ({ conversionIds, useAiFlag }: { conversionIds: string[]; useAiFlag: boolean }) =>
      api.siemMigration.convert({
        sessionId: sessionId ?? undefined,
        conversionIds,
        useAi: useAiFlag,
      }),
    onMutate: () => {
      setByoAiRequired(false);
    },
    onSuccess: (res) => {
      setSessionId(res.sessionId);
      setAiUsedInRun(res.aiUsed);
      setRunSkillVersion(res.skillVersion);
      setConversionResults(res.conversions);
      const autoEligible = res.conversions
        .filter((r) => !needsOperatorAcknowledgment(r))
        .map((r) => r.conversionId);
      setSelectedImportIds(new Set(autoEligible));
      setAcknowledgedIds(new Set());
      setNplOverrides({});
      setImportSummary(null);
      setStep('results');
      const passedAll = res.conversions.filter(allProofGatesPassed).length;
      toast({
        title: `Converted ${res.conversions.length} ${res.conversions.length === 1 ? 'rule' : 'rules'}`,
        description: `${passedAll}/${res.conversions.length} passed all synthetic proof gates.`,
      });
    },
    onError: (err: Error) => {
      if (isByoAiRequiredError(err)) {
        setByoAiRequired(true);
        setUseAi(false);
        return;
      }
      toast({
        title: 'Conversion & proof failed',
        description: err.message,
        variant: 'destructive',
      });
    },
  });

  const rerunMutation = useMutation({
    mutationFn: (conversionId: string) =>
      api.siemMigration.convert({
        sessionId: sessionId ?? undefined,
        conversionIds: [conversionId],
        useAi,
      }),
    onSuccess: (res) => {
      const updated = res.conversions[0];
      if (!updated) return;
      setConversionResults((prev) =>
        prev.map((item) => (item.conversionId === updated.conversionId ? updated : item)),
      );
      setNplOverrides((prev) => {
        const next = { ...prev };
        delete next[updated.conversionId];
        return next;
      });
      if (!needsOperatorAcknowledgment(updated)) {
        setSelectedImportIds((prev) => new Set([...prev, updated.conversionId]));
      }
      const passed = allProofGatesPassed(updated);
      toast({
        title: passed ? 'Re-verification passed all gates' : 'Re-verification completed with issues',
        variant: passed ? 'default' : 'info',
      });
    },
    onError: (err: Error) => {
      toast({
        title: 'Re-verification failed',
        description: err.message,
        variant: 'destructive',
      });
    },
  });

  const importMutation = useMutation({
    mutationFn: ({
      items,
      allowNeedsReview,
    }: {
      items: ImportRuleOverride[];
      allowNeedsReview: boolean;
    }) => {
      if (!sessionId) {
        return Promise.reject(new Error('Missing migration session ID'));
      }
      return api.siemMigration.importRules({
        sessionId,
        items,
        mode: 'staging',
        allowNeedsReview,
      });
    },
    onSuccess: async (res) => {
      setImportSummary(res);
      if (canViewSources) {
        await queryClient.invalidateQueries({ queryKey: SOURCE_ONBOARDING_QUERY_KEY });
      }
      const fixturesTotal = res.results.reduce((acc, r) => acc + r.fixturesPersisted, 0);
      toast({
        title: `Imported ${res.importedCount} verified ${res.importedCount === 1 ? 'rule' : 'rules'}`,
        description: `${fixturesTotal} permanent fixtures saved · ${res.linkedOnboardingSources.length} sources linked.`,
      });
    },
    onError: (err: Error) => {
      toast({
        title: 'Rule import failed',
        description: err.message,
        variant: 'destructive',
      });
    },
  });

  const handleTogglePulled = (conversionId: string) => {
    setSelectedPulledIds((prev) => {
      const next = new Set(prev);
      if (next.has(conversionId)) next.delete(conversionId);
      else next.add(conversionId);
      return next;
    });
  };

  const handleSelectManyPulled = (conversionIds: string[], selected: boolean) => {
    setSelectedPulledIds((prev) => {
      const next = new Set(prev);
      for (const id of conversionIds) {
        if (selected) next.add(id);
        else next.delete(id);
      }
      return next;
    });
  };

  const handleConvertSelected = (overrideUseAi?: boolean) => {
    const conversionIds = pulledRules
      .filter((r) => selectedPulledIds.has(r.conversionId))
      .map((r) => r.conversionId);
    if (conversionIds.length === 0) return;
    convertMutation.mutate({
      conversionIds,
      useAiFlag: overrideUseAi ?? useAi,
    });
  };

  const handleToggleImportRule = (conversionId: string) => {
    setSelectedImportIds((prev) => {
      const next = new Set(prev);
      if (next.has(conversionId)) next.delete(conversionId);
      else next.add(conversionId);
      return next;
    });
  };

  const handleToggleAcknowledge = (conversionId: string) => {
    const nowAck = !acknowledgedIds.has(conversionId);
    setAcknowledgedIds((prev) => {
      const next = new Set(prev);
      if (nowAck) next.add(conversionId);
      else next.delete(conversionId);
      return next;
    });
    setSelectedImportIds((prev) => {
      const next = new Set(prev);
      if (nowAck) next.add(conversionId);
      else next.delete(conversionId);
      return next;
    });
  };

  const handleSaveNplOverride = (conversionId: string, npl: string | undefined) => {
    setNplOverrides((prev) => {
      const next = { ...prev };
      if (!npl) delete next[conversionId];
      else next[conversionId] = npl;
      return next;
    });
  };

  const handleImportSelected = () => {
    const ready = conversionResults.filter(
      (r) =>
        selectedImportIds.has(r.conversionId) && isRuleImportEligible(r, acknowledgedIds),
    );
    if (ready.length === 0) return;
    const allowNeedsReview = ready.some((r) => r.outcome.classification === 'needs_review');
    const items: ImportRuleOverride[] = ready.map((r) => {
      const override = nplOverrides[r.conversionId];
      return override
        ? { conversionId: r.conversionId, nplOverride: override }
        : { conversionId: r.conversionId };
    });
    importMutation.mutate({ items, allowNeedsReview });
  };

  const attentionSourceCount = onboardingSummary
    ? onboardingSummary.missing + onboardingSummary.receivingUnparsed + onboardingSummary.stale
    : 0;

  return (
    <div
      className="flex flex-col min-h-full -m-3 bg-background text-[12px]"
      data-testid="siem-migration-hub-page"
    >
      {/* Page header: title + mono meta row */}
      <div className="shrink-0 border-b border-border px-5 pt-3 pb-0">
        <div className="flex items-center gap-2.5 flex-wrap">
          <ArrowRightLeft className="w-4 h-4 text-muted-foreground" strokeWidth={1.5} />
          <h1 className="text-[16px] font-semibold tracking-[-0.01em] text-foreground">
            SIEM migration
          </h1>
          <span className="flex-1" />
          <span className="font-mono text-[10.5px] text-muted-foreground border border-border rounded-sm px-2 py-0.5 bg-card">
            OCSF {ocsfVersion} · 4-gate synthetic proof
          </span>
        </div>
        <div className="flex items-center gap-4 mt-1.5 font-mono text-[10.5px] text-muted-foreground tabular-nums flex-wrap">
          {vendors.length > 0 && <span>{vendors.length} SIEM dialects</span>}
          {skillVersion && <span>skill v{skillVersion}</span>}
          <span>read-only rule pull</span>
          {onboardingSummary && (
            <span>
              {onboardingSummary.flowing}/{onboardingSummary.total} sources flowing
            </span>
          )}
          {onboardingSummary && onboardingSummary.totalMigratedRules > 0 && (
            <span>{onboardingSummary.totalMigratedRules} migrated rules tracked</span>
          )}
        </div>

        {/* 2-tab workspace navigation bar */}
        <div
          role="tablist"
          aria-label="SIEM migration sections"
          className="flex items-end gap-1 mt-3 -mb-px"
        >
          <button
            type="button"
            role="tab"
            id="migration-tab-workbench"
            aria-selected={activeTab === 'workbench'}
            aria-controls="migration-panel-workbench"
            data-testid="tab-workbench"
            onClick={() => setActiveTab('workbench')}
            className={cn(
              'h-8 px-2.5 inline-flex items-center gap-1.5 text-[12px] border-b-2 transition-colors',
              activeTab === 'workbench'
                ? 'border-primary text-foreground font-medium'
                : 'border-transparent text-muted-foreground hover:text-foreground',
            )}
          >
            <ShieldCheck className="w-3.5 h-3.5" strokeWidth={1.5} aria-hidden="true" />
            Rule Migration &amp; Proof Workbench
          </button>

          <button
            type="button"
            role="tab"
            id="migration-tab-onboarding"
            aria-selected={activeTab === 'onboarding'}
            aria-controls="migration-panel-onboarding"
            data-testid="tab-onboarding"
            onClick={() => setActiveTab('onboarding')}
            className={cn(
              'h-8 px-2.5 inline-flex items-center gap-1.5 text-[12px] border-b-2 transition-colors',
              activeTab === 'onboarding'
                ? 'border-primary text-foreground font-medium'
                : 'border-transparent text-muted-foreground hover:text-foreground',
            )}
          >
            <ListChecks className="w-3.5 h-3.5" strokeWidth={1.5} aria-hidden="true" />
            Source Onboarding Tracker
            {attentionSourceCount > 0 && (
              <span className="font-mono text-[10px] rounded-sm border border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-400 px-1 py-px tabular-nums">
                {attentionSourceCount}
              </span>
            )}
          </button>
        </div>
      </div>

      {/* Tab panels */}
      <div className="px-5 py-4 flex-1">
        {activeTab === 'workbench' ? (
          <div
            role="tabpanel"
            id="migration-panel-workbench"
            aria-labelledby="migration-tab-workbench"
            className="space-y-4"
          >
            {!canViewDetections ? (
              <div role="alert" className="border border-border rounded-md bg-card p-6 text-muted-foreground">
                Requires <code className="font-mono text-foreground">detections:view</code> permission to use the Rule Migration &amp; Proof Workbench.
              </div>
            ) : (
              <>
                {/* Step progress strip */}
                <nav
                  aria-label="Migration workflow steps"
                  className="flex flex-wrap items-center gap-1 border border-border rounded-md bg-card p-1.5"
                >
                  {(
                    [
                      { id: 'connect', label: '1. Connect & Pull', enabled: true },
                      {
                        id: 'select',
                        label: `2. Select Rules${pulledRules.length ? ` (${pulledRules.length})` : ''}`,
                        enabled: pulledRules.length > 0,
                      },
                      {
                        id: 'results',
                        label: `3. Proof & Import${conversionResults.length ? ` (${conversionResults.length})` : ''}`,
                        enabled: conversionResults.length > 0,
                      },
                    ] as const
                  ).map((item) => (
                    <button
                      key={item.id}
                      type="button"
                      disabled={!item.enabled}
                      aria-current={step === item.id ? 'step' : undefined}
                      onClick={() => {
                        if (item.enabled) setStep(item.id);
                      }}
                      className={cn(
                        'h-7 px-3 rounded-sm font-mono text-[11px] transition-colors',
                        step === item.id
                          ? 'bg-primary text-primary-foreground font-medium'
                          : item.enabled
                            ? 'text-muted-foreground hover:bg-muted/40 hover:text-foreground'
                            : 'text-muted-foreground/45 cursor-not-allowed',
                      )}
                    >
                      {item.label}
                    </button>
                  ))}
                </nav>

                {vendorsQuery.isError ? (
                  <LoadErrorBanner
                    what="SIEM migration vendors"
                    error={vendorsQuery.error}
                    onRetry={() => {
                      void vendorsQuery.refetch();
                    }}
                    retrying={vendorsQuery.isFetching}
                  />
                ) : vendorsQuery.isPending ? (
                  <p className="py-6 text-muted-foreground" role="status">
                    Loading supported SIEM connectors…
                  </p>
                ) : step === 'connect' ? (
                  <VendorSelectPanel
                    vendors={vendors}
                    selectedVendorId={effectiveVendorId}
                    onSelectVendor={(id) => {
                      setSelectedVendorId(id);
                      setPullError(null);
                      pullMutation.reset();
                    }}
                    onPull={(req) => {
                      pullMutation.mutate(req);
                    }}
                    pulling={pullMutation.isPending}
                    canPull={canCreateDetections}
                    error={pullError}
                  />
                ) : step === 'select' ? (
                  <PulledRulesTable
                    vendorName={activeVendor?.displayName ?? pulledVendorId ?? 'SIEM'}
                    sessionId={sessionId ?? '—'}
                    redactedEndpoint={redactedEndpoint}
                    rules={pulledRules}
                    warnings={pullWarnings}
                    selectedConversionIds={selectedPulledIds}
                    aiAvailable={aiAvailable}
                    useAi={useAi}
                    canConfigureAiSettings={
                      capabilities.melod &&
                      hasAnyPermission(['settings:ai', 'settings:ai_providers', 'settings:agent_models'])
                    }
                    byoAiRequiredError={byoAiRequired}
                    onUseAiChange={setUseAi}
                    onToggleRule={handleTogglePulled}
                    onSelectMany={handleSelectManyPulled}
                    onBackToConnect={() => setStep('connect')}
                    onConvertSelected={handleConvertSelected}
                    converting={convertMutation.isPending}
                    error={convertMutation.error instanceof Error ? convertMutation.error.message : null}
                  />
                ) : (
                  <ConversionResultsTable
                    results={conversionResults}
                    aiUsed={aiUsedInRun}
                    skillVersion={runSkillVersion || skillVersion}
                    selectedForImport={selectedImportIds}
                    acknowledgedConversionIds={acknowledgedIds}
                    nplOverrides={nplOverrides}
                    sourceTelemetryIndex={sourceTelemetryIndex}
                    canImport={canCreateDetections}
                    importing={importMutation.isPending}
                    importSummary={importSummary}
                    error={importMutation.error instanceof Error ? importMutation.error.message : null}
                    onToggleImportRule={handleToggleImportRule}
                    onToggleAcknowledge={handleToggleAcknowledge}
                    onInspectRule={(id) => setInspectedConversionId(id)}
                    onBackToSelection={() => setStep('select')}
                    onImportSelected={handleImportSelected}
                    onOpenOnboardingTab={() => setActiveTab('onboarding')}
                  />
                )}
              </>
            )}
          </div>
        ) : (
          <div
            role="tabpanel"
            id="migration-panel-onboarding"
            aria-labelledby="migration-tab-onboarding"
          >
            <SourceOnboarding embedded />
          </div>
        )}
      </div>

      {/* Slide-over Proof Inspector Drawer */}
      <ProofInspectorDrawer
        record={inspectedRecord}
        pulledRule={
          inspectedRecord ? pulledByConversionId.get(inspectedRecord.conversionId) ?? null : null
        }
        nplOverride={
          inspectedRecord ? nplOverrides[inspectedRecord.conversionId] : undefined
        }
        open={inspectedRecord !== null}
        onOpenChange={(open) => {
          if (!open) setInspectedConversionId(null);
        }}
        sourceTelemetryIndex={sourceTelemetryIndex}
        acknowledged={
          inspectedRecord ? acknowledgedIds.has(inspectedRecord.conversionId) : false
        }
        onToggleAcknowledge={handleToggleAcknowledge}
        onSaveNplOverride={handleSaveNplOverride}
        onRerunConversion={(conversionId) => rerunMutation.mutate(conversionId)}
        rerunning={rerunMutation.isPending}
      />
    </div>
  );
}

export default SiemMigrationHub;

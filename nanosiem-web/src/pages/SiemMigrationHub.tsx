// SPDX-License-Identifier: AGPL-3.0-or-later

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  api,
  isByoAiRequiredError,
  SIEM_MIGRATION_VENDORS_QUERY_KEY,
  SOURCE_ONBOARDING_QUERY_KEY,
  type ConvertedRuleRecordResponse,
  type DetectionRule,
  type ImportRuleOverride,
  type PulledRuleItem,
  type PullMigrationRulesRequest,
  type RuleFormat,
  type RuleProofBundle,
  type StoredRuleConversion,
  type VendorCatalogEntry,
  type VendorKind,
} from '@/lib/api';
import { SIEM_MIGRATION_SESSIONS_QUERY_KEY } from '@/lib/api/siem-migration';
import {
  allProofGatesPassed,
  buildSourceTelemetryIndex,
} from '@/components/migration/types';
import {
  WIZARD_STEP_ORDER,
  WizardHeader,
  type WizardStep,
} from '@/components/migration/WizardHeader';
import { StepVendor } from '@/components/migration/StepVendor';
import { StepConnect } from '@/components/migration/StepConnect';
import { StepRules } from '@/components/migration/StepRules';
import {
  classifyReviewBucket,
  StepReview,
} from '@/components/migration/StepReview';
import {
  MigrationTracker,
  type MigratedRuleTrackerItem,
} from '@/components/migration/MigrationTracker';
import { ProofInspectorDrawer } from '@/components/migration/ProofInspectorDrawer';
import { pluralize } from '@/components/migration/vendor-catalog';
import { SourceOnboarding } from '@/pages/SourceOnboarding';
import { useAuth } from '@/contexts/AuthContext';
import { useCapabilities } from '@/hooks/use-capabilities';
import { useToast } from '@/hooks/use-toast';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { Button } from '@/components/ui/button';
import { LoadErrorBanner } from '@/components/ui/load-error-banner';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { isHostedHttpsOnlyIngest } from '@/lib/hosted-ingest';
import '@/components/migration/wizard-motion.css';

const WIZARD_SESSION_STORAGE_KEY = 'nano-siem-migration-wizard-v1';
const TRACKER_DETECTIONS_QUERY_KEY = ['detections', 'siem-migration-tracker'] as const;

interface PersistedWizardDraft {
  step: WizardStep;
  vendor: VendorKind | null;
  mode: 'api' | 'paste';
  sessionId: string | null;
  pickedIds: string[];
  acceptedIds: string[];
}

const VALID_STEPS: ReadonlySet<string> = new Set(WIZARD_STEP_ORDER);
const VALID_VENDORS: ReadonlySet<string> = new Set([
  'splunk',
  'sentinel',
  'chronicle',
  'elastic',
  'wazuh',
  'datadog',
  'sumo_logic',
  'qradar',
  'sigma',
]);

function parseStepParam(raw: string | null): WizardStep | null {
  if (raw && VALID_STEPS.has(raw)) return raw as WizardStep;
  return null;
}

function readWizardDraft(): Partial<PersistedWizardDraft> | null {
  try {
    const raw = sessionStorage.getItem(WIZARD_SESSION_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    if (!parsed || typeof parsed !== 'object') return null;
    const step = parseStepParam(typeof parsed.step === 'string' ? parsed.step : null);
    const vendor =
      typeof parsed.vendor === 'string' && VALID_VENDORS.has(parsed.vendor)
        ? (parsed.vendor as VendorKind)
        : null;
    const mode = parsed.mode === 'paste' ? 'paste' : 'api';
    const sessionId = typeof parsed.sessionId === 'string' ? parsed.sessionId : null;
    const pickedIds = Array.isArray(parsed.pickedIds)
      ? parsed.pickedIds.filter((x): x is string => typeof x === 'string')
      : [];
    const acceptedIds = Array.isArray(parsed.acceptedIds)
      ? parsed.acceptedIds.filter((x): x is string => typeof x === 'string')
      : [];
    return {
      ...(step ? { step } : {}),
      vendor,
      mode,
      sessionId,
      pickedIds,
      acceptedIds,
    };
  } catch {
    return null;
  }
}

function writeWizardDraft(draft: PersistedWizardDraft): void {
  try {
    // Strictly non-credential wizard progress ONLY. Credentials never enter this object.
    sessionStorage.setItem(WIZARD_SESSION_STORAGE_KEY, JSON.stringify(draft));
  } catch {
    // Ignore storage quota or private-mode errors.
  }
}

function defaultFormatForVendor(vendor: VendorKind): RuleFormat {
  switch (vendor) {
    case 'splunk':
      return 'spl';
    case 'sentinel':
      return 'kql';
    case 'chronicle':
      return 'yaral';
    case 'elastic':
      return 'elastic_json';
    case 'wazuh':
      return 'wazuh_xml';
    case 'datadog':
      return 'datadog_json';
    case 'sumo_logic':
      return 'sumo_json';
    case 'qradar':
      return 'qradar_aql';
    case 'sigma':
      return 'sigma_yaml';
  }
}

function storedToPulledRule(conv: StoredRuleConversion): PulledRuleItem {
  const meta = conv.vendorMetadata ?? {};
  const enabled = typeof meta.enabled === 'boolean' ? meta.enabled : true;
  return {
    conversionId: conv.id,
    vendorRuleId: conv.vendorRuleId,
    name: conv.vendorRuleName,
    description: conv.convertedDescription,
    severity: conv.convertedSeverity,
    enabled,
    format: defaultFormatForVendor(conv.vendor),
    rawRule: conv.vendorRuleRaw,
    mitreTactics: conv.convertedMitreTactics ?? [],
    mitreTechniques: conv.convertedMitreTechniques ?? [],
  };
}

function isRuleProofBundle(raw: unknown): raw is RuleProofBundle {
  if (!raw || typeof raw !== 'object') return false;
  const obj = raw as Record<string, unknown>;
  return (
    typeof obj.gate1Compile === 'object' &&
    obj.gate1Compile !== null &&
    typeof obj.gate2Positive === 'object' &&
    obj.gate2Positive !== null &&
    typeof obj.gate3Negative === 'object' &&
    obj.gate3Negative !== null
  );
}

function storedToConvertedRecord(
  conv: StoredRuleConversion,
): ConvertedRuleRecordResponse | null {
  if (conv.classification === 'pending' || !isRuleProofBundle(conv.proofBundle)) {
    return null;
  }
  return {
    conversionId: conv.id,
    outcome: {
      vendor: conv.vendor,
      vendorRuleId: conv.vendorRuleId,
      vendorRuleName: conv.vendorRuleName,
      convertedNpl: conv.convertedNpl ?? '',
      title: conv.convertedTitle ?? conv.vendorRuleName,
      description: conv.convertedDescription,
      severity: conv.convertedSeverity ?? 'medium',
      detectionMode: conv.convertedDetectionMode ?? 'scheduled',
      scheduleCron: conv.convertedScheduleCron,
      lookbackMinutes: conv.convertedLookbackMinutes,
      mitreTactics: conv.convertedMitreTactics ?? [],
      mitreTechniques: conv.convertedMitreTechniques ?? [],
      classification: conv.classification,
      confidence: conv.confidence,
      adaptationNotes: conv.adaptationNotes ?? [],
      requiredOcsfClasses: conv.requiredOcsfClasses ?? [],
      requiredLogSources: conv.requiredLogSources ?? [],
      requiredSourceDefs: [],
      proofBundle: conv.proofBundle,
    },
  };
}

export function SiemMigrationHub() {
  useDocumentTitle('SIEM migration');
  const { hasPermission, hasAnyPermission } = useAuth();
  const { capabilities } = useCapabilities();
  const canViewDetections = hasPermission('detections:view');
  const canCreateDetections = hasPermission('detections:create');
  const canPromoteDetections = hasPermission('detections:promote');
  const canDeleteDetections = hasPermission('detections:delete');
  const canViewSources = hasPermission('log_sources:view');

  const [searchParams, setSearchParams] = useSearchParams();
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const initialDraft = useMemo(() => readWizardDraft(), []);
  const urlStepParam = parseStepParam(searchParams.get('step'));
  const urlTabParam = searchParams.get('tab');

  const [showingOnboarding, setShowingOnboarding] = useState<boolean>(
    urlTabParam === 'onboarding' || (!canViewDetections && canViewSources),
  );

  // If URL ?step= or sessionStorage specified a step explicitly, respect it immediately;
  // otherwise wait for server sessions to decide between Tracker (existing migration) vs Step 1 (vendor).
  const initialExplicitStep = urlStepParam ?? initialDraft?.step ?? null;
  const [step, setStepState] = useState<WizardStep>(initialExplicitStep ?? 'vendor');
  const [initialStepResolved, setInitialStepResolved] = useState<boolean>(
    initialExplicitStep !== null,
  );
  const [motion, setMotion] = useState<'fwd' | 'bak' | ''>('');

  const [vendorId, setVendorId] = useState<VendorKind | null>(initialDraft?.vendor ?? null);
  const [connectMode, setConnectMode] = useState<'api' | 'paste'>(initialDraft?.mode ?? 'api');
  const [sessionId, setSessionId] = useState<string | null>(initialDraft?.sessionId ?? null);
  const [pulledRules, setPulledRules] = useState<PulledRuleItem[]>([]);
  const [pullWarnings, setPullWarnings] = useState<string[]>([]);
  const [pickedIds, setPickedIds] = useState<Set<string>>(
    () => new Set(initialDraft?.pickedIds ?? []),
  );
  const [pullError, setPullError] = useState<string | null>(null);
  const [pullingUi, setPullingUi] = useState(false);

  const [useAi, setUseAi] = useState(false);
  const [byoAiRequired, setByoAiRequired] = useState(false);
  const [convertError, setConvertError] = useState<string | null>(null);
  const [converted, setConverted] = useState(false);
  const [conversionResults, setConversionResults] = useState<ConvertedRuleRecordResponse[]>([]);
  const [acceptedIds, setAcceptedIds] = useState<Set<string>>(
    () => new Set(initialDraft?.acceptedIds ?? []),
  );
  const [nplOverrides, setNplOverrides] = useState<Record<string, string>>({});
  const [inspectedConversionId, setInspectedConversionId] = useState<string | null>(null);
  const [importError, setImportError] = useState<string | null>(null);
  const [mutatingRuleIds, setMutatingRuleIds] = useState<Set<string>>(() => new Set());
  const [bulkPromoting, setBulkPromoting] = useState(false);
  const [deletingAll, setDeletingAll] = useState(false);

  const headingRef = useRef<HTMLHeadingElement | null>(null);
  const contentScrollRef = useRef<HTMLDivElement | null>(null);
  const pullAbortRef = useRef<AbortController | null>(null);
  const pullAbortedRef = useRef(false);
  const aiInitializedRef = useRef(false);
  const lastAutoConvertKeyRef = useRef<string | null>(null);
  const hydratedSessionRef = useRef<string | null>(null);

  // Sync ?tab=onboarding deep links cleanly.
  useEffect(() => {
    if (urlTabParam === 'onboarding') {
      setShowingOnboarding(true);
    }
  }, [urlTabParam]);

  // Queries
  const vendorsQuery = useQuery({
    queryKey: SIEM_MIGRATION_VENDORS_QUERY_KEY,
    queryFn: () => api.siemMigration.getVendors(),
    enabled: canViewDetections,
    staleTime: 5 * 60_000,
  });

  const sessionsQuery = useQuery({
    queryKey: [...SIEM_MIGRATION_SESSIONS_QUERY_KEY, { includeConversions: true }],
    queryFn: () => api.siemMigration.listSessions({ limit: 50, includeConversions: true }),
    enabled: canViewDetections,
    staleTime: 30_000,
  });

  const detectionsQuery = useQuery({
    queryKey: TRACKER_DETECTIONS_QUERY_KEY,
    queryFn: () => api.listDetections(),
    enabled: canViewDetections,
    staleTime: 30_000,
  });

  const onboardingQuery = useQuery({
    queryKey: SOURCE_ONBOARDING_QUERY_KEY,
    queryFn: () => api.sourceOnboarding.list(),
    enabled: canViewSources,
    refetchInterval: 60_000,
  });

  const vendors = useMemo(() => vendorsQuery.data?.vendors ?? [], [vendorsQuery.data?.vendors]);
  const aiAvailable = vendorsQuery.data?.aiAvailable ?? false;
  const hostedEnclave =
    Boolean(vendorsQuery.data?.hostedEnclave) || isHostedHttpsOnlyIngest();
  const allowInsecureTlsPermitted =
    !hostedEnclave && (vendorsQuery.data?.allowInsecureTlsPermitted ?? true);
  const privateNetworksPermitted =
    !hostedEnclave && (vendorsQuery.data?.privateNetworksPermitted ?? true);

  useEffect(() => {
    if (vendorsQuery.data && !aiInitializedRef.current) {
      aiInitializedRef.current = true;
      setUseAi(vendorsQuery.data.aiAvailable);
    }
  }, [vendorsQuery.data]);

  const sourceTelemetryIndex = useMemo(
    () => buildSourceTelemetryIndex(onboardingQuery.data?.items),
    [onboardingQuery.data?.items],
  );

  const detectionsById = useMemo(() => {
    const map = new Map<string, DetectionRule>();
    for (const rule of detectionsQuery.data ?? []) {
      map.set(rule.id, rule);
    }
    return map;
  }, [detectionsQuery.data]);

  // Real per-tenant migrated rules derived from server sessions joined with live detection rules.
  const migratedTrackerItems: MigratedRuleTrackerItem[] = useMemo(() => {
    const sessions = sessionsQuery.data?.sessions ?? [];
    const seenRuleIds = new Set<string>();
    const items: MigratedRuleTrackerItem[] = [];
    const detectionsLoaded = detectionsQuery.isSuccess;

    for (const entry of sessions) {
      for (const conv of entry.conversions ?? []) {
        if (!conv.importedRuleId || seenRuleIds.has(conv.importedRuleId)) continue;
        const liveRule = detectionsById.get(conv.importedRuleId) ?? null;
        // If detections list loaded and this imported rule was deleted from nano, exclude it.
        if (detectionsLoaded && !liveRule) continue;
        seenRuleIds.add(conv.importedRuleId);
        items.push({
          conversionId: conv.id,
          sessionId: entry.session.id,
          vendor: conv.vendor,
          vendorRuleId: conv.vendorRuleId,
          nanoRuleId: conv.importedRuleId,
          name: liveRule?.name ?? conv.convertedTitle ?? conv.vendorRuleName,
          severity: liveRule?.severity ?? conv.convertedSeverity ?? 'medium',
          requiredLogSources: conv.requiredLogSources ?? [],
          liveRule,
        });
      }
    }
    return items;
  }, [sessionsQuery.data?.sessions, detectionsById, detectionsQuery.isSuccess]);

  const alreadyImportedVendorRuleIds = useMemo(() => {
    const set = new Set<string>();
    for (const item of migratedTrackerItems) {
      set.add(`${item.vendor}:${item.vendorRuleId}`);
    }
    return set;
  }, [migratedTrackerItems]);

  const hasMigratedRules = migratedTrackerItems.length > 0;

  // Resolve initial landing screen once server sessions + detections finish loading.
  useEffect(() => {
    if (initialStepResolved) return;
    if (!canViewDetections) {
      setInitialStepResolved(true);
      return;
    }
    if (sessionsQuery.isPending || detectionsQuery.isPending) return;
    setStepState(migratedTrackerItems.length > 0 ? 'tracker' : 'vendor');
    setInitialStepResolved(true);
  }, [
    initialStepResolved,
    canViewDetections,
    sessionsQuery.isPending,
    detectionsQuery.isPending,
    migratedTrackerItems.length,
  ]);

  // Hydrate pulledRules & conversionResults from server session after page reload.
  useEffect(() => {
    if (!sessionId || pulledRules.length > 0) return;
    if (!sessionsQuery.data?.sessions) return;
    if (hydratedSessionRef.current === sessionId) return;

    const match = sessionsQuery.data.sessions.find((s) => s.session.id === sessionId);
    if (!match || !match.conversions || match.conversions.length === 0) {
      if (step === 'rules' || step === 'review') {
        setStepState(vendorId ? 'connect' : 'vendor');
      }
      return;
    }

    hydratedSessionRef.current = sessionId;
    const restoredPulled = match.conversions.map(storedToPulledRule);
    setPulledRules(restoredPulled);
    if (!vendorId) {
      setVendorId(match.session.vendor);
    }

    const restoredConverted = match.conversions
      .map(storedToConvertedRecord)
      .filter((x): x is ConvertedRuleRecordResponse => x !== null);
    if (restoredConverted.length > 0 && step === 'review') {
      setConversionResults(restoredConverted);
      setConverted(true);
    }
  }, [sessionId, pulledRules.length, sessionsQuery.data?.sessions, step, vendorId]);

  // Persist ONLY non-credential wizard draft state to sessionStorage.
  useEffect(() => {
    if (!initialStepResolved) return;
    writeWizardDraft({
      step,
      vendor: vendorId,
      mode: connectMode,
      sessionId,
      pickedIds: [...pickedIds],
      acceptedIds: [...acceptedIds],
    });
  }, [initialStepResolved, step, vendorId, connectMode, sessionId, pickedIds, acceptedIds]);

  const goToStep = useCallback(
    (next: WizardStep, opts?: { motionOverride?: 'fwd' | 'bak' | '' }) => {
      const prevIdx = WIZARD_STEP_ORDER.indexOf(step);
      const nextIdx = WIZARD_STEP_ORDER.indexOf(next);
      const dir = opts?.motionOverride ?? (nextIdx >= prevIdx ? 'fwd' : 'bak');
      setMotion(dir);
      setStepState(next);
      setShowingOnboarding(false);
      setSearchParams(
        (prev) => {
          const params = new URLSearchParams(prev);
          params.delete('tab');
          if (next === 'vendor' && !hasMigratedRules) {
            params.delete('step');
          } else {
            params.set('step', next);
          }
          return params;
        },
        { replace: true },
      );
      requestAnimationFrame(() => {
        try {
          contentScrollRef.current?.scrollTo({ top: 0 });
          window.scrollTo(0, 0);
        } catch {
          // jsdom no-op
        }
        headingRef.current?.focus({ preventScroll: true });
      });
    },
    [step, setSearchParams, hasMigratedRules],
  );

  // Clamp wizard step if someone navigates directly via ?step=connect|rules|review without state.
  const activeVendor: VendorCatalogEntry | null = useMemo(
    () => (vendorId ? vendors.find((v) => v.vendor === vendorId) ?? null : null),
    [vendors, vendorId],
  );

  const effectiveStep: WizardStep = useMemo(() => {
    if (step === 'tracker' && !hasMigratedRules && !sessionsQuery.isPending && !detectionsQuery.isPending) {
      return 'vendor';
    }
    if ((step === 'connect' || step === 'rules' || step === 'review') && !activeVendor && vendors.length > 0) {
      return 'vendor';
    }
    if ((step === 'rules' || step === 'review') && pulledRules.length === 0 && !sessionsQuery.isPending) {
      return activeVendor ? 'connect' : 'vendor';
    }
    return step;
  }, [
    step,
    hasMigratedRules,
    sessionsQuery.isPending,
    detectionsQuery.isPending,
    activeVendor,
    vendors.length,
    pulledRules.length,
  ]);

  const pulledByConversionId = useMemo(
    () => new Map(pulledRules.map((r) => [r.conversionId, r])),
    [pulledRules],
  );

  const chosenPulledRules = useMemo(
    () =>
      pulledRules.filter(
        (r) =>
          pickedIds.has(r.conversionId) &&
          !alreadyImportedVendorRuleIds.has(`${vendorId}:${r.vendorRuleId}`),
      ),
    [pulledRules, pickedIds, alreadyImportedVendorRuleIds, vendorId],
  );

  const reviewBuckets = useMemo(() => {
    const check: ConvertedRuleRecordResponse[] = [];
    const ready: ConvertedRuleRecordResponse[] = [];
    const failed: ConvertedRuleRecordResponse[] = [];
    for (const rec of conversionResults) {
      const bucket = classifyReviewBucket(rec, acceptedIds, nplOverrides);
      if (bucket === 'check') check.push(rec);
      else if (bucket === 'ready') ready.push(rec);
      else failed.push(rec);
    }
    return { check, ready, failed };
  }, [conversionResults, acceptedIds, nplOverrides]);

  const inspectedRecord = useMemo(
    () =>
      inspectedConversionId
        ? conversionResults.find((r) => r.conversionId === inspectedConversionId) ?? null
        : null,
    [conversionResults, inspectedConversionId],
  );

  // Mutations
  const pullMutation = useMutation({
    mutationFn: (req: PullMigrationRulesRequest) => {
      const controller = new AbortController();
      pullAbortRef.current = controller;
      pullAbortedRef.current = false;
      return api.siemMigration.pull(req, { signal: controller.signal });
    },
    onMutate: () => {
      setPullError(null);
      setPullingUi(true);
    },
    onSuccess: (res) => {
      if (pullAbortedRef.current) return;
      if (res.rules.length === 0) {
        hydratedSessionRef.current = null;
        setSessionId(null);
        setPulledRules([]);
        setPullWarnings(res.warnings ?? []);
        setPickedIds(new Set());
        setConversionResults([]);
        setConverted(false);
        setAcceptedIds(new Set());
        setNplOverrides({});
        setConvertError(null);
        setByoAiRequired(false);
        setImportError(null);
        lastAutoConvertKeyRef.current = null;
        setPullingUi(false);
        setPullError(
          'No rules were found matching those settings. Check your filters, permissions, or try pasting rules instead.',
        );
        void queryClient.invalidateQueries({ queryKey: SIEM_MIGRATION_SESSIONS_QUERY_KEY });
        return;
      }

      hydratedSessionRef.current = res.sessionId;
      setSessionId(res.sessionId);
      setVendorId(res.vendor);
      setPulledRules(res.rules);
      setPullWarnings(res.warnings ?? []);

      // Enabled rules that aren't already in nano start ticked; disabled rules start unticked.
      const defaultPicked = new Set<string>();
      for (const r of res.rules) {
        if (r.enabled && !alreadyImportedVendorRuleIds.has(`${res.vendor}:${r.vendorRuleId}`)) {
          defaultPicked.add(r.conversionId);
        }
      }
      setPickedIds(defaultPicked);
      setConversionResults([]);
      setConverted(false);
      setAcceptedIds(new Set());
      setNplOverrides({});
      setConvertError(null);
      setByoAiRequired(false);
      setImportError(null);
      lastAutoConvertKeyRef.current = null;
      setPullingUi(false);

      void queryClient.invalidateQueries({ queryKey: SIEM_MIGRATION_SESSIONS_QUERY_KEY });
      goToStep('rules', { motionOverride: 'fwd' });
    },
    onError: (err: Error) => {
      setPullingUi(false);
      if (pullAbortedRef.current || err.name === 'AbortError') {
        return;
      }
      setPullError(err.message);
    },
    onSettled: () => {
      pullAbortRef.current = null;
      // Scrub mutation variables immediately so vendor credentials never stay in React Query cache.
      pullMutation.reset();
    },
  });

  const convertMutation = useMutation({
    mutationFn: ({
      conversionIds,
      useAiFlag,
    }: {
      conversionIds: string[];
      useAiFlag: boolean;
    }) =>
      api.siemMigration.convert({
        sessionId: sessionId ?? undefined,
        conversionIds,
        useAi: useAiFlag,
      }),
    onMutate: () => {
      setByoAiRequired(false);
      setConvertError(null);
      setImportError(null);
    },
    onSuccess: (res) => {
      setSessionId(res.sessionId);
      setConversionResults(res.conversions);
      setConverted(true);
      setAcceptedIds(new Set());
      setNplOverrides({});
      void queryClient.invalidateQueries({ queryKey: SIEM_MIGRATION_SESSIONS_QUERY_KEY });
    },
    onError: (err: Error) => {
      if (isByoAiRequiredError(err)) {
        setByoAiRequired(true);
        setUseAi(false);
        return;
      }
      setConvertError(err.message);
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
      const passed = allProofGatesPassed(updated);
      toast({
        title: passed ? 'Re-verification passed all checks' : 'Re-verification completed with issues',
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
    onMutate: () => {
      setImportError(null);
    },
    onSuccess: async (res) => {
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: SIEM_MIGRATION_SESSIONS_QUERY_KEY }),
        queryClient.invalidateQueries({ queryKey: TRACKER_DETECTIONS_QUERY_KEY }),
        queryClient.invalidateQueries({ queryKey: ['detections'] }),
        canViewSources
          ? queryClient.invalidateQueries({ queryKey: SOURCE_ONBOARDING_QUERY_KEY })
          : Promise.resolve(),
      ]);

      // Reset transient wizard state and land on the persistent Tracker.
      setPulledRules([]);
      setPullWarnings([]);
      setPickedIds(new Set());
      setConversionResults([]);
      setConverted(false);
      setAcceptedIds(new Set());
      setNplOverrides({});
      setSessionId(null);
      setInspectedConversionId(null);
      lastAutoConvertKeyRef.current = null;
      hydratedSessionRef.current = null;

      toast({
        title: `Imported ${pluralize(res.importedCount, 'rule')} into staging`,
        description:
          res.linkedOnboardingSources.length > 0
            ? `${pluralize(res.linkedOnboardingSources.length, 'log source')} tracked for onboarding.`
            : 'Rules start in staging so nothing alerts yet.',
      });

      goToStep('tracker', { motionOverride: 'fwd' });
    },
    onError: (err: Error) => {
      setImportError(err.message);
      toast({
        title: 'Import failed',
        description: err.message,
        variant: 'destructive',
      });
    },
  });

  // Auto-trigger conversion on arrival at Step 4 (Review).
  const chosenIdsKey = useMemo(
    () => chosenPulledRules.map((r) => r.conversionId).join(','),
    [chosenPulledRules],
  );

  useEffect(() => {
    if (showingOnboarding || effectiveStep !== 'review') return;
    if (converted || convertMutation.isPending || convertError || byoAiRequired) return;
    if (chosenPulledRules.length === 0) return;

    const runKey = `${sessionId ?? 'nosess'}:${chosenIdsKey}`;
    if (lastAutoConvertKeyRef.current === runKey) return;
    lastAutoConvertKeyRef.current = runKey;

    convertMutation.mutate({
      conversionIds: chosenPulledRules.map((r) => r.conversionId),
      useAiFlag: useAi,
    });
  }, [
    showingOnboarding,
    effectiveStep,
    converted,
    convertMutation,
    convertError,
    byoAiRequired,
    chosenPulledRules,
    sessionId,
    chosenIdsKey,
    useAi,
  ]);

  // Handlers
  const handlePickVendor = (entry: VendorCatalogEntry) => {
    const sameVendor = vendorId === entry.vendor;
    if (!sameVendor) {
      setVendorId(entry.vendor);
      setConnectMode(entry.supportsApiPull ? 'api' : 'paste');
      setSessionId(null);
      setPulledRules([]);
      setPullWarnings([]);
      setPickedIds(new Set());
      setConversionResults([]);
      setConverted(false);
      setAcceptedIds(new Set());
      setNplOverrides({});
      setPullError(null);
      setConvertError(null);
      setByoAiRequired(false);
      setImportError(null);
      lastAutoConvertKeyRef.current = null;
      hydratedSessionRef.current = null;
    } else if (!entry.supportsApiPull) {
      setConnectMode('paste');
    }
    goToStep('connect', { motionOverride: 'fwd' });
  };

  const handleToggleRule = (conversionId: string) => {
    setPickedIds((prev) => {
      const next = new Set(prev);
      if (next.has(conversionId)) next.delete(conversionId);
      else next.add(conversionId);
      return next;
    });
    setConverted(false);
    setConversionResults([]);
    setAcceptedIds(new Set());
    setConvertError(null);
    setByoAiRequired(false);
    lastAutoConvertKeyRef.current = null;
  };

  const handleSelectManyRules = (conversionIds: string[], selected: boolean) => {
    setPickedIds((prev) => {
      const next = new Set(prev);
      for (const id of conversionIds) {
        if (selected) next.add(id);
        else next.delete(id);
      }
      return next;
    });
    setConverted(false);
    setConversionResults([]);
    setAcceptedIds(new Set());
    setConvertError(null);
    setByoAiRequired(false);
    lastAutoConvertKeyRef.current = null;
  };

  const handleRetryConvert = (overrideUseAi?: boolean) => {
    const ids = chosenPulledRules.map((r) => r.conversionId);
    if (ids.length === 0) return;
    if (overrideUseAi !== undefined) {
      setUseAi(overrideUseAi);
    }
    convertMutation.mutate({
      conversionIds: ids,
      useAiFlag: overrideUseAi ?? useAi,
    });
  };

  const handleAcceptRule = (conversionId: string) => {
    setAcceptedIds((prev) => new Set([...prev, conversionId]));
  };

  const handleToggleAcknowledge = (conversionId: string) => {
    setAcceptedIds((prev) => {
      const next = new Set(prev);
      if (next.has(conversionId)) next.delete(conversionId);
      else next.add(conversionId);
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

  const handleImportReady = () => {
    const ready = reviewBuckets.ready;
    if (ready.length === 0 || !canCreateDetections) return;
    const allowNeedsReview = ready.some(
      (r) =>
        r.outcome.classification === 'needs_review' ||
        Boolean(nplOverrides[r.conversionId]),
    );
    const items: ImportRuleOverride[] = ready.map((r) => {
      const override = nplOverrides[r.conversionId];
      return override
        ? { conversionId: r.conversionId, nplOverride: override }
        : { conversionId: r.conversionId };
    });
    importMutation.mutate({ items, allowNeedsReview });
  };

  const handleStartMoreMigration = () => {
    setVendorId(null);
    setConnectMode('api');
    setSessionId(null);
    setPulledRules([]);
    setPullWarnings([]);
    setPickedIds(new Set());
    setConversionResults([]);
    setConverted(false);
    setAcceptedIds(new Set());
    setNplOverrides({});
    setPullError(null);
    setConvertError(null);
    setByoAiRequired(false);
    setImportError(null);
    lastAutoConvertKeyRef.current = null;
    hydratedSessionRef.current = null;
    goToStep('vendor', { motionOverride: 'bak' });
  };

  const refreshTrackerQueries = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: TRACKER_DETECTIONS_QUERY_KEY }),
      queryClient.invalidateQueries({ queryKey: ['detections'] }),
      queryClient.invalidateQueries({ queryKey: SIEM_MIGRATION_SESSIONS_QUERY_KEY }),
      canViewSources
        ? queryClient.invalidateQueries({ queryKey: SOURCE_ONBOARDING_QUERY_KEY })
        : Promise.resolve(),
    ]);
  };

  const handleGoLiveRule = async (ruleId: string, currentMode: DetectionRule['mode']) => {
    setMutatingRuleIds((prev) => new Set([...prev, ruleId]));
    try {
      if (currentMode === 'paused') {
        await api.resumeDetection(ruleId, 'paused');
      } else {
        await api.promoteDetection(ruleId, currentMode);
      }
      await refreshTrackerQueries();
      toast({ title: 'Rule moved to live' });
    } catch (err) {
      toast({
        title: 'Could not move rule to live',
        description: err instanceof Error ? err.message : 'Try again',
        variant: 'destructive',
      });
    } finally {
      setMutatingRuleIds((prev) => {
        const next = new Set(prev);
        next.delete(ruleId);
        return next;
      });
    }
  };

  const handleBackToStagingRule = async (
    ruleId: string,
    currentMode: DetectionRule['mode'],
  ) => {
    setMutatingRuleIds((prev) => new Set([...prev, ruleId]));
    try {
      if (currentMode === 'alerting') {
        await api.demoteDetection(ruleId, 'alerting');
        await api.demoteDetection(ruleId, 'live');
      } else {
        await api.demoteDetection(ruleId, currentMode);
      }
      await refreshTrackerQueries();
      toast({ title: 'Rule moved back to staging' });
    } catch (err) {
      toast({
        title: 'Could not move rule to staging',
        description: err instanceof Error ? err.message : 'Try again',
        variant: 'destructive',
      });
    } finally {
      setMutatingRuleIds((prev) => {
        const next = new Set(prev);
        next.delete(ruleId);
        return next;
      });
    }
  };

  const handleGoLiveAllReady = async (
    targets: Array<{ ruleId: string; currentMode: DetectionRule['mode'] }>,
  ) => {
    if (targets.length === 0) return;
    setBulkPromoting(true);
    try {
      const settled = await Promise.allSettled(
        targets.map((t) =>
          t.currentMode === 'paused'
            ? api.resumeDetection(t.ruleId, 'paused')
            : api.promoteDetection(t.ruleId, t.currentMode),
        ),
      );
      const succeeded = settled.filter((r) => r.status === 'fulfilled').length;
      const failed = settled.length - succeeded;
      await refreshTrackerQueries();
      toast({
        title: `Moved ${pluralize(succeeded, 'rule')} to live`,
        description: failed > 0 ? `${pluralize(failed, 'rule')} could not be updated.` : undefined,
        variant: failed > 0 ? 'destructive' : 'default',
      });
    } finally {
      setBulkPromoting(false);
    }
  };

  const handleDeleteMigration = async (ruleIds: string[]) => {
    if (ruleIds.length === 0) return;
    setDeletingAll(true);
    try {
      const settled = await Promise.allSettled(ruleIds.map((id) => api.deleteDetection(id)));
      const succeeded = settled.filter((r) => r.status === 'fulfilled').length;
      const rejected = settled.filter(
        (r): r is PromiseRejectedResult => r.status === 'rejected',
      );
      const failed = rejected.length;
      await refreshTrackerQueries();

      if (failed > 0) {
        const firstReason = rejected[0]?.reason;
        const firstErrorDetail =
          firstReason instanceof Error
            ? firstReason.message
            : typeof firstReason === 'string' && firstReason.trim()
              ? firstReason
              : 'Check your permissions or try again.';
        toast({
          title:
            succeeded > 0
              ? `Deleted ${pluralize(succeeded, 'rule')}, but ${failed} could not be removed`
              : `Could not remove ${pluralize(failed, 'imported rule')}`,
          description: firstErrorDetail,
          variant: 'destructive',
        });
        return;
      }

      toast({
        title: `Deleted ${pluralize(succeeded, 'imported rule')}`,
      });
      handleStartMoreMigration();
    } finally {
      setDeletingAll(false);
    }
  };

  const handleOpenOnboarding = () => {
    setShowingOnboarding(true);
    setSearchParams(
      (prev) => {
        const params = new URLSearchParams(prev);
        params.set('tab', 'onboarding');
        return params;
      },
      { replace: true },
    );
  };

  const handleCloseOnboarding = () => {
    setShowingOnboarding(false);
    setSearchParams(
      (prev) => {
        const params = new URLSearchParams(prev);
        params.delete('tab');
        return params;
      },
      { replace: true },
    );
    if (hasMigratedRules) {
      goToStep('tracker', { motionOverride: 'bak' });
    }
  };

  const handleConnectBack = () => {
    if (pullingUi) {
      pullAbortedRef.current = true;
      pullAbortRef.current?.abort();
      setPullingUi(false);
      return;
    }
    goToStep('vendor', { motionOverride: 'bak' });
  };

  const isBusy = pullingUi || convertMutation.isPending || importMutation.isPending;
  const motionClass =
    motion === 'fwd' ? 'mig-step-fwd' : motion === 'bak' ? 'mig-step-bak' : '';

  const showFooter =
    !showingOnboarding &&
    canViewDetections &&
    initialStepResolved &&
    !vendorsQuery.isPending &&
    !vendorsQuery.isError &&
    (effectiveStep === 'connect' || effectiveStep === 'rules' || effectiveStep === 'review');

  const isInitialLoading =
    canViewDetections &&
    (vendorsQuery.isPending ||
      (!initialStepResolved && (sessionsQuery.isPending || detectionsQuery.isPending)));

  return (
    <div
      className="flex flex-col h-[calc(100%+1.5rem)] -m-3 overflow-hidden bg-background text-foreground"
      data-testid="siem-migration-hub-page"
    >
      <div className="shrink-0">
        <WizardHeader
          step={effectiveStep}
          vendor={vendorId}
          mode={connectMode}
          selectedRuleCount={chosenPulledRules.length}
          busy={isBusy}
          hasMigratedRules={hasMigratedRules}
          showingOnboarding={showingOnboarding}
          onJumpToStep={(target) => goToStep(target, { motionOverride: 'bak' })}
          onGoToTracker={() => goToStep('tracker', { motionOverride: 'fwd' })}
          onCloseOnboarding={handleCloseOnboarding}
        />
      </div>

      <main className="flex-1 min-h-0 flex flex-col overflow-hidden">
        <div ref={contentScrollRef} className="flex-1 min-h-0 overflow-y-auto flex flex-col">
        {showingOnboarding ? (
          <div className="px-6 py-5 flex-1">
            <SourceOnboarding
              embedded
              onOpenWorkbench={() => {
                setShowingOnboarding(false);
                handleStartMoreMigration();
              }}
            />
          </div>
        ) : !canViewDetections ? (
          <div className="w-full max-w-[720px] mx-auto px-6 py-12">
            <div
              role="alert"
              className="border border-border rounded-lg bg-card p-6 text-[13px] text-muted-foreground"
            >
              Requires <code className="font-mono text-foreground">detections:view</code> permission
              to migrate detection rules.
            </div>
          </div>
        ) : vendorsQuery.isError ? (
          <div className="w-full max-w-[720px] mx-auto px-6 py-12">
            <LoadErrorBanner
              what="SIEM migration vendors"
              error={vendorsQuery.error}
              onRetry={() => {
                void vendorsQuery.refetch();
              }}
              retrying={vendorsQuery.isFetching}
            />
          </div>
        ) : isInitialLoading ? (
          <div
            role="status"
            className="flex-1 flex items-center justify-center gap-2.5 py-16 text-[13px] text-muted-foreground"
          >
            <LoadingIcon className="w-4 h-4 text-primary" />
            <span>Loading SIEM migration…</span>
          </div>
        ) : effectiveStep === 'tracker' ? (
          <MigrationTracker
            key="tracker"
            items={migratedTrackerItems}
            sourceTelemetryIndex={sourceTelemetryIndex}
            canPromote={canPromoteDetections}
            canDelete={canDeleteDetections}
            canViewSources={canViewSources}
            mutatingRuleIds={mutatingRuleIds}
            bulkPromoting={bulkPromoting}
            deletingAll={deletingAll}
            headingRef={headingRef}
            motionClass={motionClass}
            onMigrateMore={handleStartMoreMigration}
            onOpenSourceOnboarding={handleOpenOnboarding}
            onGoLive={(id, mode) => {
              void handleGoLiveRule(id, mode);
            }}
            onBackToStaging={(id, mode) => {
              void handleBackToStagingRule(id, mode);
            }}
            onGoLiveAllReady={(targets) => {
              void handleGoLiveAllReady(targets);
            }}
            onDeleteMigration={(ruleIds) => handleDeleteMigration(ruleIds)}
          />
        ) : effectiveStep === 'vendor' ? (
          <StepVendor
            key="vendor"
            vendors={vendors}
            selectedVendor={vendorId}
            headingRef={headingRef}
            motionClass={motionClass}
            onPickVendor={handlePickVendor}
          />
        ) : effectiveStep === 'connect' && activeVendor ? (
          <StepConnect
            key={`connect-${activeVendor.vendor}`}
            vendor={activeVendor}
            mode={connectMode}
            onModeChange={setConnectMode}
            pulling={pullingUi}
            canPull={canCreateDetections}
            serverError={pullError}
            onClearServerError={() => setPullError(null)}
            hostedEnclave={hostedEnclave}
            allowInsecureTlsPermitted={allowInsecureTlsPermitted}
            privateNetworksPermitted={privateNetworksPermitted}
            headingRef={headingRef}
            motionClass={motionClass}
            onPull={(req) => pullMutation.mutate(req)}
          />
        ) : effectiveStep === 'rules' && activeVendor ? (
          <StepRules
            key="rules"
            vendor={activeVendor.vendor}
            rules={pulledRules}
            warnings={pullWarnings}
            pickedIds={pickedIds}
            alreadyImportedVendorRuleIds={alreadyImportedVendorRuleIds}
            aiAvailable={aiAvailable}
            useAi={useAi}
            onUseAiChange={setUseAi}
            onToggleRule={handleToggleRule}
            onSelectMany={handleSelectManyRules}
            headingRef={headingRef}
            motionClass={motionClass}
          />
        ) : effectiveStep === 'review' && activeVendor ? (
          <StepReview
            key="review"
            vendor={activeVendor.vendor}
            selectedPulledRules={chosenPulledRules}
            pulledByConversionId={pulledByConversionId}
            conversionResults={conversionResults}
            converting={convertMutation.isPending}
            converted={converted}
            convertError={convertError}
            byoAiRequired={byoAiRequired}
            canConfigureAiSettings={
              capabilities.melod &&
              hasAnyPermission(['settings:ai', 'settings:ai_providers', 'settings:agent_models'])
            }
            acceptedIds={acceptedIds}
            nplOverrides={nplOverrides}
            importError={importError}
            headingRef={headingRef}
            motionClass={motionClass}
            onAcceptRule={(id) => handleAcceptRule(id)}
            onInspectRule={(id) => setInspectedConversionId(id)}
            onRetryConvert={handleRetryConvert}
          />
        ) : null}
        </div>

        {/* Pinned Wizard Footer */}
        {showFooter && (
          <footer
            data-testid="wizard-sticky-footer"
            className="shrink-0 z-10 border-t border-border bg-card px-4 sm:px-8 py-3.5 flex items-center justify-between gap-4"
          >
            {effectiveStep === 'connect' ? (
              <>
                <Button
                  type="button"
                  variant="outline"
                  onClick={handleConnectBack}
                  data-testid="wizard-back-btn"
                  className="min-h-[42px] px-5 text-[13px] font-medium"
                >
                  Back
                </Button>
                <Button
                  type="submit"
                  form="migration-connect-form"
                  disabled={pullingUi || !canCreateDetections}
                  data-testid="wizard-next-btn"
                  className="min-h-[42px] px-6 text-[13px] font-semibold"
                >
                  {pullingUi
                    ? 'Pulling rules…'
                    : (activeVendor?.supportsApiPull && connectMode === 'api')
                      ? 'Pull my rules'
                      : 'Read my rules'}
                </Button>
              </>
            ) : effectiveStep === 'rules' ? (
              <>
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => goToStep('connect', { motionOverride: 'bak' })}
                  data-testid="wizard-back-btn"
                  className="min-h-[42px] px-5 text-[13px] font-medium"
                >
                  Back
                </Button>
                <div className="flex items-center gap-4">
                  <span
                    data-testid="wizard-footer-note"
                    className="hidden sm:inline text-[13px] text-muted-foreground tabular-nums"
                  >
                    {chosenPulledRules.length} of {pulledRules.length} selected
                  </span>
                  <Button
                    type="button"
                    disabled={chosenPulledRules.length === 0}
                    onClick={() => {
                      setConverted(false);
                      setConversionResults([]);
                      setAcceptedIds(new Set());
                      setConvertError(null);
                      setByoAiRequired(false);
                      lastAutoConvertKeyRef.current = null;
                      goToStep('review', { motionOverride: 'fwd' });
                    }}
                    data-testid="wizard-next-btn"
                    className="min-h-[42px] px-6 text-[13px] font-semibold"
                  >
                    {chosenPulledRules.length > 0
                      ? `Convert ${pluralize(chosenPulledRules.length, 'rule')}`
                      : 'Choose a rule'}
                  </Button>
                </div>
              </>
            ) : (
              <>
                <Button
                  type="button"
                  variant="outline"
                  disabled={importMutation.isPending}
                  onClick={() => goToStep('rules', { motionOverride: 'bak' })}
                  data-testid="wizard-back-btn"
                  className="min-h-[42px] px-5 text-[13px] font-medium"
                >
                  Back
                </Button>
                <div className="flex items-center gap-4">
                  {converted && (
                    <span
                      data-testid="wizard-footer-note"
                      className="hidden sm:inline text-[13px] text-muted-foreground"
                    >
                      {reviewBuckets.check.length > 0
                        ? `${reviewBuckets.check.length} still to check. `
                        : ''}
                      Rules start in staging, so nothing alerts yet.
                    </span>
                  )}
                  <Button
                    type="button"
                    disabled={
                      !converted ||
                      convertMutation.isPending ||
                      importMutation.isPending ||
                      !canCreateDetections ||
                      reviewBuckets.ready.length === 0
                    }
                    onClick={handleImportReady}
                    data-testid="wizard-next-btn"
                    className="min-h-[42px] px-6 text-[13px] font-semibold"
                  >
                    {importMutation.isPending
                      ? 'Importing…'
                      : !converted
                        ? 'Converting…'
                        : reviewBuckets.ready.length > 0
                          ? `Import ${pluralize(reviewBuckets.ready.length, 'rule')}`
                          : 'Nothing to import'}
                  </Button>
                </div>
              </>
            )}
          </footer>
        )}
      </main>

      {/* Existing 4-Gate Proof Inspector & nPL Override Sheet */}
      <ProofInspectorDrawer
        record={inspectedRecord}
        pulledRule={
          inspectedRecord
            ? pulledByConversionId.get(inspectedRecord.conversionId) ?? null
            : null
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
          inspectedRecord ? acceptedIds.has(inspectedRecord.conversionId) : false
        }
        onToggleAcknowledge={handleToggleAcknowledge}
        onSaveNplOverride={handleSaveNplOverride}
        onRerunConversion={(id) => rerunMutation.mutate(id)}
        rerunning={rerunMutation.isPending}
      />
    </div>
  );
}

export default SiemMigrationHub;

// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * AddFeed (NAN-522 / NAN-6150): Add log source wizard standardized on WizardShell.
 *
 * Four top-level stages in WizardShell (Source -> Connect -> Parse -> Review),
 * preserving the full 6-step linear state machine (`1 Source -> 6 Details ->
 * 5 Transport -> 2 Connect -> 3 Parse -> 4 Review`), autosave/resume, URL params
 * (`?source_id=&stage=`, `?source=`, `?session=`, `?type=`, `?mode=quick`),
 * CloudPullSetup, IssueCredentialPanel, VectorMtlsBundleCard, FirstEventPanel,
 * QuickConnectFlow, ForgeAgentBundleSheet, VRL editor, pivt repair loop, and
 * readiness gate.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowRight, RefreshCw, Zap } from 'lucide-react';
import { TimezonePicker } from '@/components/log-sources/TimezonePicker';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { InfoTip } from '@/components/ui/info-tip';
import { MetaRow } from '@/components/ui/page-header';
import { TooltipProvider } from '@/components/ui/tooltip';
import {
  WizardFooterBar,
  WizardShell,
  type WizardMotionDirection,
  type WizardStepItem,
} from '@/components/ui/wizard-shell';
import type { FirstEventAutoParseHandoff } from '@/components/add-data/FirstEventPanel';
import {
  QuickConnectFlow,
  type QuickConnectVrlHandoff,
} from '@/components/add-data/QuickConnectFlow';
import { computeDeployGate, type GateAction } from '@/components/add-data/deploy-gate';
import {
  libraryNeedsConfigDeploy,
  sourceConfigPairing,
  transportChoiceLocked,
  wizardAddsRoutingRule,
  wizardRedeploysConfig,
  wizardSourceType,
} from '@/components/add-data/source-config-pairing';
import {
  addFeedSessionsApi,
  useAddFeedAutosave,
} from '@/components/add-data/use-add-feed-autosave';
import { AddFeedDetailsStage, AddFeedSourcePicker } from '@/components/add-data/AddFeedSourceStage';
import { AddFeedTransportStage } from '@/components/add-data/AddFeedTransportStage';
import { AddFeedConnectStage } from '@/components/add-data/AddFeedConnectStage';
import { AddFeedParseStage } from '@/components/add-data/AddFeedParseStage';
import { AddFeedReviewStage } from '@/components/add-data/AddFeedReviewStage';
import {
  NAMESPACE_PREFIXES,
  WIZARD_PROTOCOL_LABEL,
  WIZARD_STAGE_ORDER,
  countSamples,
  isTokenPushProtocol,
  linearGateLabel,
  rawParserSample,
  sanitizeFeedId,
  splitSamples,
  stepToStageId,
  type ApplyCheck,
  type NamespacePrefixId,
  type PivtSuggestion,
  type RepairState,
  type SourceConfigWithEvents,
  type WizardPushProtocol,
} from '@/components/add-data/add-feed-types';
import { ResumePrompt, SaveIndicator } from '@/components/add-data/add-feed-types';
import { ForgeAgentBundleSheet } from '@/components/parser/ForgeAgentBundleSheet';
import { useAuth } from '@/contexts/AuthContext';
import { usePivtPage } from '@/contexts/pivt-page';
import {
  PARSER_JOB_MAX_WAIT_MS,
  pollMelodJob,
  useElapsedWhile,
  useMelodJob,
} from '@/enterprise/hooks/use-melod-job';
import { useCapabilities } from '@/hooks/use-capabilities';
import { useToast } from '@/hooks/use-toast';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useIsOcsfOptional, useSchemaFieldMap } from '@/hooks/useSchemaFieldMap';
import { nplFieldEquals } from '@/lib/npl-quote';
import {
  ADD_DATA_SOURCE_PARAM,
  DIRECT_PROTOCOLS,
  INGEST_CREDENTIALS_PATH,
  INGEST_ENDPOINT_QUERY_KEY,
  addDataSources,
  preselectedAddDataSource,
  type AddDataSource,
  type DirectProtocol,
} from '@/lib/add-data-sources';
import {
  LINEAR_ORDER,
  SESSION_PARAM,
  SNAPSHOT_VERSION,
  STAGE_HINT_PARAM,
  STAGE_STEP,
  STEP_STAGE,
  forgetLocalSamples,
  isResumable,
  parseSnapshot,
  restorePosition,
  trimSamples,
  withLocalSamples,
  type AddFeedSnapshot,
} from '@/lib/add-feed-session';
import { ApiClientError, api } from '@/lib/api';
import type {
  MelodEditParserResponse,
  ParserDraftResponse,
  RoutingRule,
  VrlDiagnostic,
} from '@/lib/api';
import {
  ADD_FEED_SESSIONS_QUERY_KEY,
  type AddFeedSession,
  type AddFeedSessionSummary,
} from '@/lib/api/add-feed-sessions';
import { CONNECT_STATUS_QUERY_KEY, connectDetailQueryKey } from '@/lib/api/log-source-connect';
import { fetchForgeLiveSamples, type ForgeSynthResponse } from '@/lib/api/parsers-forge';
import {
  FORGE_LIVE_SAMPLES_LIMIT,
  MAX_ETCH_SAMPLE_BYTES,
  MAX_ETCH_TOTAL_BYTES,
  boundEtchSamples,
  formatSamplesForTextarea,
  isAbortError,
  mergeEtchSampleBatches,
  parseEtchSampleInput,
} from '@/lib/fetch-source-samples';
import { CLOUD_PULL_PATH, isPullConfigType } from '@/lib/cloud-pull';
import type { ConnectStage } from '@/lib/connect-stage';
import { pendingDelivery, toastDeployResult } from '@/lib/deploy-delivery';
import { isHostedHttpsOnlyIngest } from '@/lib/hosted-ingest';
import { parserDraftIncomplete } from '@/lib/parser-draft-verdict';
import {
  parserCheckPasses,
  parserCheckProblems,
  runParserRepair,
  testParserVrl,
  validateParserVrl,
  type ParserCheck,
  type ParserSampleTest,
  type RepairPhase,
} from '@/lib/parser-repair';
import { classifyParserTestResult, summarizeParserResults } from '@/lib/parser-test-classification';
import { parserSlug, systemSource, useSourceCatalog } from '@/lib/source-catalog';
import { cn } from '@/lib/utils';
import { vrlErrorToastDescription } from '@/lib/vrl-error-toast';

/**
 * NAN-6112 / NAN-6114: Start over remounts the wizard on a clean address, so no
 * state from the abandoned setup carries over. `staleSearch` guards against reading
 * the old query params during a React Router transition.
 */
export function AddFeed() {
  const [generation, setGeneration] = useState(0);
  const [staleSearch, setStaleSearch] = useState<string | null>(null);
  const navigate = useNavigate();
  const location = useLocation();
  const searchRef = useRef(location.search);
  searchRef.current = location.search;
  const startOver = useCallback(() => {
    setStaleSearch(searchRef.current);
    navigate('/ingestion/log-sources/new', { replace: true });
    setGeneration((n) => n + 1);
  }, [navigate]);
  useEffect(() => {
    if (staleSearch !== null && location.search !== staleSearch) setStaleSearch(null);
  }, [location.search, staleSearch]);
  return (
    <AddFeedWizard
      key={generation}
      onStartOver={startOver}
      offerResume={generation === 0}
      staleSearch={staleSearch}
    />
  );
}

const RESTORE_TIMEOUT_MS = 10_000;
const RESTORE_FAILED_NOTE =
  'We could not open your saved setup. It may have been deleted. You can start a new one here.';

function isGone(err: unknown): boolean {
  const status = (err as { status?: number } | null)?.status;
  return status === 404 || status === 410;
}

function AddFeedWizard({
  onStartOver,
  offerResume,
  staleSearch = null,
}: {
  onStartOver: () => void;
  offerResume: boolean;
  staleSearch?: string | null;
}) {
  useDocumentTitle('Add source');
  const navigate = useNavigate();
  const location = useLocation();
  const quarantineState = useMemo(() => {
    const raw = location.state as {
      quarantineSamples?: unknown;
      quarantineFingerprint?: unknown;
      sourceHint?: unknown;
    } | null;
    if (!raw || typeof raw !== 'object') return null;
    const samples = Array.isArray(raw.quarantineSamples)
      ? raw.quarantineSamples.filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
      : [];
    const fingerprint =
      typeof raw.quarantineFingerprint === 'string' && raw.quarantineFingerprint.trim()
        ? raw.quarantineFingerprint.trim()
        : null;
    const sourceHint =
      typeof raw.sourceHint === 'string' && raw.sourceHint.trim() ? raw.sourceHint.trim() : '';
    if (samples.length === 0 && !fingerprint) return null;
    return { samples, fingerprint, sourceHint };
  }, [location.state]);
  const { toast } = useToast();
  const { hasPermission } = useAuth();
  const { capabilities } = useCapabilities();
  const canUseParserAi = capabilities.melod && hasPermission('melod:parser');
  const canViewSourceConfigs = hasPermission('source_configs:view');
  const canViewParsers = hasPermission('parsers:view');
  const [routerSearchParams, setSearchParams] = useSearchParams();
  const searchParams = useMemo(
    () =>
      staleSearch !== null && new URLSearchParams(staleSearch).toString() === routerSearchParams.toString()
        ? new URLSearchParams()
        : routerSearchParams,
    [routerSearchParams, staleSearch],
  );
  const isQuickMode = searchParams.get('mode') === 'quick';
  const [quickUnsavedToken, setQuickUnsavedToken] = useState(false);
  const handleSetMode = useCallback(
    (nextMode: 'quick' | 'wizard') => {
      if (
        isQuickMode &&
        nextMode === 'wizard' &&
        quickUnsavedToken &&
        !window.confirm('The token is shown once. Leave without copying it?')
      ) {
        return;
      }
      setSearchParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          if (nextMode === 'quick') next.set('mode', 'quick');
          else next.delete('mode');
          return next;
        },
        { replace: true },
      );
    },
    [isQuickMode, quickUnsavedToken, setSearchParams],
  );
  const [quickSummary, setQuickSummary] = useState<{ slug: string; transportLabel: string } | null>(null);
  const [agentBundleOpen, setAgentBundleOpen] = useState(false);
  const [transport, setTransport] = useState<'push' | 'pull'>('push');
  const hostedHttpsOnly = isHostedHttpsOnlyIngest();
  const [protocol, setProtocol] = useState<WizardPushProtocol>(() => {
    const requested = searchParams.get('transport');
    if (requested === 'hec' || requested === 'otlp_http') {
      return requested;
    }
    if (!hostedHttpsOnly && (requested === 'syslog' || requested === 'vector_native')) {
      return requested;
    }
    return 'nano_https';
  });
  const [otlpSignal, setOtlpSignal] = useState('log');
  const queryClient = useQueryClient();
  const fieldMap = useSchemaFieldMap();
  const isOcsf = useIsOcsfOptional();
  const searchSourceField = fieldMap.field('logSource');
  const identifierTouched = useRef(false);

  // ------------ Step 1: source catalog ------------
  const catalog = useSourceCatalog();
  const [catalogType, setCatalogType] = useState('custom');
  const repositorySource = catalogType !== 'custom';
  const endpointQuery = useQuery({
    queryKey: INGEST_ENDPOINT_QUERY_KEY,
    queryFn: () => api.getIngestEndpoint(),
    staleTime: 60 * 1000,
    retry: 1,
  });
  const registryQuery = useQuery({
    queryKey: ['add-data', 'log-sources'],
    queryFn: () => api.listLogSources(),
    staleTime: 30 * 1000,
  });
  const statusesQuery = useQuery({
    queryKey: CONNECT_STATUS_QUERY_KEY,
    queryFn: () => api.logSourceConnect.listStatus(),
    staleTime: 30 * 1000,
    retry: 1,
  });
  const addSources = useMemo(
    () => addDataSources(registryQuery.data, statusesQuery.data),
    [registryQuery.data, statusesQuery.data],
  );
  const [tokenSaved, setTokenSaved] = useState(false);
  const [credentialIssued, setCredentialIssued] = useState(false);
  const [credentialBusy, setCredentialBusy] = useState(false);
  const connectionLocked = credentialIssued || credentialBusy;

  // Connect sub-state lifted so WizardShell stepper and pinned footer stay in sync.
  const [connectStage, setConnectStage] = useState<ConnectStage>('none');
  const [connectPanelSearchable, setConnectPanelSearchable] = useState(false);
  const [connectPanelForgeReady, setConnectPanelForgeReady] = useState(false);

  // ------------ Step 1/Details state ------------
  const [feedId, setFeedId] = useState(() =>
    quarantineState?.sourceHint ? sanitizeFeedId(quarantineState.sourceHint) : '',
  );
  const [sourceConfigId, setSourceConfigId] = useState('');
  const [nsPrefix, setNsPrefix] = useState<NamespacePrefixId>('default');
  const [nsSuffix, setNsSuffix] = useState('');
  const [name, setName] = useState(() => quarantineState?.sourceHint ?? '');
  const nameTouched = useRef(Boolean(quarantineState?.sourceHint));
  const extraMatchValues = useRef<string[]>([]);
  const matchValuesFor = useCallback(
    (key: string) => [key, ...extraMatchValues.current.filter((v) => v !== key)],
    [],
  );
  const [category, setCategory] = useState('');
  const [vendor, setVendor] = useState('');
  const [product, setProduct] = useState('');
  const [description, setDescription] = useState('');

  // ------------ Parse state ------------
  const [entryPath, setEntryPath] = useState<'paste' | 'existing' | 'manual'>('paste');
  const [sampleText, setSampleText] = useState(() =>
    quarantineState?.samples.length ? quarantineState.samples.join('\n') : '',
  );
  const sampleTextRef = useRef(sampleText);
  sampleTextRef.current = sampleText;
  const receivedSamplesReqSeqRef = useRef(0);
  const receivedSamplesAbortRef = useRef<AbortController | null>(null);
  const [vrl, setVrl] = useState('');
  const [genState, setGenState] = useState<'idle' | 'streaming' | 'done' | 'error'>('idle');
  const [genStatus, setGenStatus] = useState<string>('');
  const genControllerRef = useRef<AbortController | null>(null);
  const genJobIdRef = useRef<string | null>(null);
  const genElapsedMs = useElapsedWhile(genState === 'streaming');
  const [timezone, setTimezone] = useState('UTC');
  const [sidePane, setSidePane] = useState<'diag' | 'tests' | 'ai'>('tests');
  const [diagReveal, setDiagReveal] = useState(0);

  const [validation, setValidation] = useState<{
    diagnostics: VrlDiagnostic[];
    syntaxValid: boolean | null;
    errorMessages: string[];
  }>({ diagnostics: [], syntaxValid: null, errorMessages: [] });
  const [isValidating, setIsValidating] = useState(false);
  const [tests, setTests] = useState<ParserSampleTest[]>([]);
  const [isTesting, setIsTesting] = useState(false);

  usePivtPage({
    icon: 'Package',
    getContext: () => ({
      pageKey: 'add-source',
      title: name ? `Add Source: ${name}` : 'Add Log Source',
      facts: [
        { label: 'mode', value: isQuickMode ? 'quick connect' : `wizard (${transport})` },
        { label: 'protocol', value: transport === 'push' ? protocol : 'pull/config' },
        ...(feedId ? [{ label: 'source_type', value: feedId }] : []),
        ...(validation.syntaxValid !== null
          ? [{ label: 'vrl', value: validation.syntaxValid ? 'valid' : `${validation.errorMessages.length} errors` }]
          : []),
      ],
      data: {
        mode: isQuickMode ? 'quick' : 'wizard',
        transport,
        protocol,
        catalog_type: catalogType,
        source_type: feedId || null,
        name: name || null,
        vendor: vendor || null,
        product: product || null,
        category: category || null,
        entry_path: entryPath,
        sample_lines: sampleText ? sampleText.split(/\r?\n/).filter((l) => l.trim()).length : 0,
        vrl_length: vrl.length,
        vrl_snippet: vrl ? vrl.slice(0, 500) : null,
        validation: {
          syntax_valid: validation.syntaxValid,
          error_messages: validation.errorMessages.slice(0, 8),
          diagnostic_count: validation.diagnostics.length,
        },
        tests: {
          passed: tests.filter((t) => t.status === 'pass').length,
          failed: tests.filter((t) => t.status === 'fail').length,
          errors: tests.filter((t) => t.error).slice(0, 5).map((t) => ({ name: t.name, error: t.error })),
        },
      },
    }),
    suggestions: [
      'Help me write or fix the VRL parser for these sample logs',
      'Which OCSF class_uid and fields fit this log source?',
    ],
  });

  // PIVT (AI tab) & repair state
  const sessionIdRef = useRef<string>(`add-feed-${Date.now()}`);
  const [pivtMessage, setPivtMessage] = useState('');
  const [pivtPending, setPivtPending] = useState(false);
  const [pivtSuggestion, setPivtSuggestion] = useState<PivtSuggestion | null>(null);
  const [pivtApplyCheck, setPivtApplyCheck] = useState<ApplyCheck | null>(null);
  const editParserJob = useMelodJob<MelodEditParserResponse>();
  const [repair, setRepair] = useState<RepairState>({ status: 'idle' });
  const repairControllerRef = useRef<AbortController | null>(null);
  const repairing = repair.status === 'running';
  const [editorFocus, setEditorFocus] = useState(0);
  const validateSeqRef = useRef(0);
  const testSeqRef = useRef(0);
  const checkedKeyRef = useRef<string | null>(null);
  const applySeqRef = useRef(0);
  const repairSamplesKeyRef = useRef<string | null>(null);
  const appliedVrlRef = useRef<string | null>(null);

  // ------------ Review / Deploy state ------------
  const [acceptWarnings, setAcceptWarnings] = useState(false);
  const [draftId, setDraftId] = useState<string | null>(null);
  // The source known to be a draft that was never published. Only this one may be
  // offered for deletion by "Start over"; a resumed live source never is.
  const [unpublishedId, setUnpublishedId] = useState<string | null>(null);
  const connectDetail = useQuery({
    queryKey: connectDetailQueryKey(draftId ?? ''),
    queryFn: () => api.logSourceConnect.getStatus(draftId as string),
    enabled: Boolean(draftId),
    staleTime: 2000,
  });
  const receivedEvents = connectDetail.data?.events_24h ?? 0;
  const autoPersistInFlight = useRef(false);
  const draftIdRef = useRef<string | null>(null);
  const resumedSourceDeployedRef = useRef(false);
  const autoPersistPromiseRef = useRef<Promise<void> | null>(null);
  const debounceTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const [savingDraft, setSavingDraft] = useState(false);
  const [deploying, setDeploying] = useState(false);
  const discardSessionRef = useRef<() => Promise<void>>(async () => undefined);
  const progressSavedRef = useRef(false);
  const unsavedCheckRef = useRef<() => boolean>(() => true);
  const [reachability, setReachability] = useState<{
    transportReady: boolean;
    sourceConfigEnabled: boolean;
    sourceConfigDeployed: boolean;
    checked: boolean;
    error?: string;
  } | null>(null);
  const [namespaceCheck, setNamespaceCheck] = useState<{ valid: boolean; error?: string; checked: boolean } | null>(null);

  // Reset connect panel flags when draft changes.
  useEffect(() => {
    setConnectStage('none');
    setConnectPanelSearchable(false);
    setConnectPanelForgeReady(false);
  }, [draftId]);

  // ------------ Cross-cutting wizard step & directional motion ------------
  // Fable P3: only jump straight to step 3 (Parse) when quarantine handoff carries a
  // non-empty sourceHint; otherwise start at step 2 (Details) so the feed ID is filled first.
  const [activeStep, setActiveStep] = useState(() =>
    quarantineState ? (quarantineState.sourceHint ? 3 : 2) : 1,
  );
  const forgeAbortRef = useRef<AbortController | null>(null);
  const forgeRunSeqRef = useRef(0);
  useEffect(() => {
    return () => {
      forgeAbortRef.current?.abort();
    };
  }, []);
  const [revealedStep, setRevealedStep] = useState(0);
  const [motionDirection, setMotionDirection] = useState<WizardMotionDirection>('');
  const headingRef = useRef<HTMLHeadingElement | null>(null);
  const contentScrollRef = useRef<HTMLDivElement | null>(null);
  const activeRank = LINEAR_ORDER.indexOf(activeStep);

  useEffect(() => {
    setRevealedStep((prev) => Math.max(prev, activeRank));
  }, [activeRank]);

  const goToStep = useCallback((nextStep: number, explicitMotion?: WizardMotionDirection) => {
    setActiveStep((current) => {
      if (current === nextStep) return current;
      const curRank = LINEAR_ORDER.indexOf(current);
      const nextRank = LINEAR_ORDER.indexOf(nextStep);
      setMotionDirection(explicitMotion ?? (nextRank >= curRank ? 'fwd' : 'bak'));
      return nextStep;
    });
  }, []);

  // Move focus to the step heading after explicit step transitions.
  useEffect(() => {
    if (!motionDirection) return;
    const frame = requestAnimationFrame(() => {
      headingRef.current?.focus({ preventScroll: true });
    });
    return () => cancelAnimationFrame(frame);
  }, [activeStep, motionDirection]);

  // ------------ Source configurations ------------
  const [sourceConfigs, setSourceConfigs] = useState<SourceConfigWithEvents[]>([]);
  const [loadingConfigs, setLoadingConfigs] = useState(true);
  const [existingRules, setExistingRules] = useState<RoutingRule[]>([]);
  const [pulledSamples, setPulledSamples] = useState<string[]>([]);

  useEffect(() => {
    if (!canViewSourceConfigs) {
      setSourceConfigs((prev) => (prev.length === 0 ? prev : []));
      setLoadingConfigs(false);
      return;
    }
    let cancelled = false;
    const load = async () => {
      try {
        const configs = await api.listSourceConfigs({ enabled: true });
        if (cancelled) return;
        setSourceConfigs(configs as SourceConfigWithEvents[]);
      } catch (err) {
        if (cancelled) return;
        toast({
          title: 'Failed to load source configurations',
          description: err instanceof Error ? err.message : 'Unknown error',
          variant: 'destructive',
        });
      } finally {
        if (!cancelled) setLoadingConfigs(false);
      }
    };
    void load();
    return () => {
      cancelled = true;
    };
  }, [canViewSourceConfigs, toast]);

  useEffect(() => {
    if (!canViewSourceConfigs || !sourceConfigId) {
      setExistingRules((prev) => (prev.length === 0 ? prev : []));
      return;
    }
    let cancelled = false;
    api
      .listRoutingRules(sourceConfigId)
      .then((rules) => {
        if (!cancelled) setExistingRules(rules);
      })
      .catch(() => {
        if (!cancelled) setExistingRules((prev) => (prev.length === 0 ? prev : []));
      });
    return () => {
      cancelled = true;
    };
  }, [canViewSourceConfigs, sourceConfigId]);

  useEffect(() => {
    if (!nameTouched.current && feedId) {
      setName(feedId);
    }
  }, [feedId]);

  // ------------ Derived state ------------
  const MAX_AUTO_TEST_SAMPLES = 10;
  const sampleCount = useMemo(() => countSamples(sampleText), [sampleText]);
  const errors = validation.diagnostics.filter((d) => d.severity === 'error').length;
  const warningsCount = validation.diagnostics.filter((d) => d.severity === 'warn').length;
  const passingTests = tests.filter((t) => t.status === 'pass').length;
  const failingTests = tests.length - passingTests;
  const honestTestSummary = useMemo(
    () =>
      summarizeParserResults(
        tests.map((t) => ({
          newParse: classifyParserTestResult(
            {
              success: t.status === 'pass',
              output: t.output,
              error: t.error,
              schema_validation: t.schemaValidation,
            },
            { isOcsf },
          ),
        })),
      ),
    [isOcsf, tests],
  );
  const testsRun = tests.length > 0;
  const parserHasProblems =
    Boolean(vrl.trim()) && (validation.syntaxValid === false || errors > 0 || failingTests > 0);
  const canOpenAiSettings = hasPermission('settings:agent_models');

  const sourceConfig = sourceConfigs.find((c) => c.id === sourceConfigId);
  const isNativeCloudPull =
    transport === 'pull' && Boolean(sourceConfig && isPullConfigType(sourceConfig.config_type));
  const canEditSourceConfigs = hasPermission('source_configs:edit');
  const canDeploySourceConfigs = hasPermission('source_configs:deploy');
  const canUseCredentials = hasPermission('credentials:use');
  const pairingFor = useCallback(
    (config: SourceConfigWithEvents) =>
      sourceConfigPairing(config, {
        repositorySource,
        canEditSourceConfigs,
        canDeploySourceConfigs,
        canUseCredentials,
      }),
    [canDeploySourceConfigs, canEditSourceConfigs, canUseCredentials, repositorySource],
  );
  const selectedSourceConfigPairing = sourceConfig ? pairingFor(sourceConfig) : null;
  const transportOk =
    transport === 'push' || (Boolean(sourceConfig) && Boolean(selectedSourceConfigPairing?.usable));

  const [persistedSourceType, setPersistedSourceType] = useState<string | null>(null);
  const savedSourceType =
    persistedSourceType ?? wizardSourceType(transport, sourceConfig, { repositorySource });
  const namespaceFull =
    nsPrefix === 'default'
      ? 'default'
      : `${NAMESPACE_PREFIXES.find((p) => p.id === nsPrefix)?.label ?? ''}${nsSuffix}`;

  const otherTargets = useMemo(
    () => existingRules.filter((r) => r.target_source_type && r.target_source_type !== feedId),
    [existingRules, feedId],
  );

  const rawDeployGate = computeDeployGate({
    transport,
    strictOcsf: false,
    feedId,
    name,
    sourceConfigId,
    vrl,
    syntaxValid: validation.syntaxValid,
    isValidating,
    errors,
    warningMessages: validation.diagnostics.filter((d) => d.severity === 'warn').map((d) => d.message),
    sampleCount: entryPath === 'manual' ? 0 : Math.min(sampleCount, MAX_AUTO_TEST_SAMPLES),
    testsRun,
    isTesting,
    passingTests,
    failingTests,
    transportReady: reachability?.checked ? reachability.transportReady : null,
    transportLabel:
      reachability?.checked && !reachability.transportReady
        ? reachability.error
          ? `Transport: ${reachability.error}`
          : !reachability.sourceConfigEnabled
            ? 'Transport: source config disabled'
            : !reachability.sourceConfigDeployed
              ? 'Transport: source config not deployed'
              : 'Transport: not ready'
        : undefined,
    connection: connectDetail.data
      ? {
          activeTokens: connectDetail.data.active_tokens,
          eventsReceived: connectDetail.data.events_24h,
        }
      : draftId
        ? null
        : { activeTokens: 0, eventsReceived: 0 },
    namespaceValid: namespaceCheck?.checked ? namespaceCheck.valid : null,
    namespaceError: namespaceCheck?.error,
    acknowledged: acceptWarnings,
  });
  const relabel = (check: (typeof rawDeployGate.checks)[number]) => ({
    ...check,
    label: linearGateLabel(check.label),
  });
  const deployGate = {
    ...rawDeployGate,
    checks: rawDeployGate.checks.map(relabel),
    warnings: rawDeployGate.warnings.map(relabel),
    blocker: rawDeployGate.blocker && relabel(rawDeployGate.blocker),
    status: linearGateLabel(rawDeployGate.status),
  };
  const canDeploy = deployGate.canDeploy && !repairing;

  // ------------ First-class etch (OCSF 1.10.0) synthesis ------------
  const [forgingOcsf, setForgingOcsf] = useState(false);
  const [promotingOcsf, setPromotingOcsf] = useState(false);
  const [forgeStartedAt, setForgeStartedAt] = useState<number | null>(null);
  const [forgeElapsedMs, setForgeElapsedMs] = useState(0);
  const [forgeResult, setForgeResult] = useState<ForgeSynthResponse | null>(null);

  useEffect(() => {
    if (!(forgingOcsf || promotingOcsf) || forgeStartedAt === null) return;
    setForgeElapsedMs(Math.max(0, Date.now() - forgeStartedAt));
    const timer = window.setInterval(() => {
      setForgeElapsedMs(Math.max(0, Date.now() - forgeStartedAt));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [forgingOcsf, promotingOcsf, forgeStartedAt]);

  const handleForgeOcsf = useCallback(
    async (promote: boolean) => {
      const editorSamples = parseEtchSampleInput(sampleText);
      const normalizedFeedId = feedId.trim();
      const canFetchLiveShapes =
        receivedEvents > 0 &&
        isOcsf &&
        canViewParsers &&
        typeof api.parsersForge?.samples === 'function' &&
        (normalizedFeedId.length > 0 || Boolean(draftIdRef.current));

      if (editorSamples.length === 0 && !canFetchLiveShapes) {
        toast({
          title: 'No samples',
          description: 'Paste or load at least one raw log sample to run etch.',
          variant: 'destructive',
        });
        return;
      }
      const runId = ++forgeRunSeqRef.current;
      setForgeStartedAt(Date.now());
      setForgeElapsedMs(0);
      if (promote) setPromotingOcsf(true);
      else setForgingOcsf(true);
      forgeAbortRef.current?.abort();
      const ctrl = new AbortController();
      forgeAbortRef.current = ctrl;
      try {
        let stratifiedSamples: string[] = [];
        if (canFetchLiveShapes) {
          try {
            const liveShapes = await fetchForgeLiveSamples(
              {
                source_type: normalizedFeedId,
                log_source_id: draftIdRef.current ?? null,
                mode: 'all',
                limit: FORGE_LIVE_SAMPLES_LIMIT,
              },
              { signal: ctrl.signal },
            );
            if (forgeRunSeqRef.current !== runId || ctrl.signal.aborted) {
              return;
            }
            if (liveShapes && Array.isArray(liveShapes.samples) && liveShapes.samples.length > 0) {
              stratifiedSamples = liveShapes.samples;
            }
          } catch (err) {
            if (forgeRunSeqRef.current !== runId || ctrl.signal.aborted || isAbortError(err)) {
              return;
            }
            // Fall through gracefully with editor samples.
          }
        }

        const samples =
          stratifiedSamples.length > 0
            ? mergeEtchSampleBatches({
                problemSamples: editorSamples,
                matchedSamples: [],
                stratifiedSamples,
                maxSamples: FORGE_LIVE_SAMPLES_LIMIT,
                maxSampleBytes: MAX_ETCH_SAMPLE_BYTES,
                maxTotalBytes: MAX_ETCH_TOTAL_BYTES,
              })
            : boundEtchSamples(editorSamples, {
                maxSamples: FORGE_LIVE_SAMPLES_LIMIT,
                maxSampleBytes: MAX_ETCH_SAMPLE_BYTES,
                maxTotalBytes: MAX_ETCH_TOTAL_BYTES,
              });

        if (samples.length === 0) {
          toast({
            title: editorSamples.length > 0 ? 'Sample too large' : 'No samples',
            description:
              editorSamples.length > 0
                ? 'Each raw log sample must be 128 KiB or smaller for etch synthesis.'
                : 'Paste or load at least one raw log sample to run etch.',
            variant: 'destructive',
          });
          return;
        }

        const res = await api.parsersForge.synth(
          {
            samples,
            source_hint: normalizedFeedId || null,
            ...(draftIdRef.current ? { log_source_id: draftIdRef.current } : {}),
            ...(quarantineState?.fingerprint ? { fingerprint: quarantineState.fingerprint } : {}),
            promote,
          },
          { signal: ctrl.signal },
        );
        if (forgeRunSeqRef.current !== runId || ctrl.signal.aborted) {
          return;
        }
        setForgeResult(res);
        if (res.parser_vrl?.trim()) {
          setVrl(res.parser_vrl);
        }
        if (promote && res.promoted) {
          if (res.log_source_activated) {
            resumedSourceDeployedRef.current = true;
          }
          toast({
            title: `etch promoted ${res.parser_name}`,
            description:
              res.log_source_message ?? `OCSF ${res.ocsf_version} verification passed. Parser is now live.`,
          });
        } else if (promote && !res.promoted) {
          toast({
            title: 'Promotion blocked by 5-Gate check',
            description: res.rejection_reason || 'Review etch gate diagnostics before promoting.',
            variant: 'destructive',
          });
        } else {
          toast({
            title: res.verification.passed
              ? `etch built ${res.parser_name} (OCSF ${res.ocsf_version})`
              : `etch draft ready (${res.parser_name})`,
            description: res.verification.passed
              ? `5-Gate passed via ${res.backend_used} in ${res.rounds_used} round(s).`
              : res.rejection_reason || 'One or more OCSF 5-Gate checks failed.',
            variant: res.verification.passed ? 'default' : 'destructive',
          });
        }
      } catch (err) {
        if (
          ctrl.signal.aborted ||
          forgeRunSeqRef.current !== runId ||
          (err instanceof Error && err.name === 'AbortError') ||
          (err instanceof ApiClientError && err.code === 'ABORTED')
        ) {
          return;
        }
        const message = err instanceof Error ? err.message : 'etch synthesis failed';
        toast({ title: 'etch failed', description: message, variant: 'destructive' });
      } finally {
        if (forgeRunSeqRef.current === runId) {
          if (promote) setPromotingOcsf(false);
          else setForgingOcsf(false);
          setForgeStartedAt(null);
        }
      }
    },
    [canViewParsers, feedId, isOcsf, quarantineState?.fingerprint, receivedEvents, sampleText, toast],
  );

  // ------------ Validation runner ------------
  const validateNow = useCallback(async (code: string) => {
    const seq = ++validateSeqRef.current;
    setIsValidating(true);
    try {
      const result = await validateParserVrl(code);
      if (seq === validateSeqRef.current) setValidation(result);
      return result;
    } finally {
      if (seq === validateSeqRef.current) setIsValidating(false);
    }
  }, []);

  const testNow = useCallback(async (code: string, samples: string[]) => {
    const seq = ++testSeqRef.current;
    if (!code.trim() || samples.length === 0) {
      setTests([]);
      setIsTesting(false);
      return [];
    }
    setIsTesting(true);
    try {
      const results = await testParserVrl(code, samples);
      if (seq === testSeqRef.current) setTests(results);
      return results;
    } finally {
      if (seq === testSeqRef.current) setIsTesting(false);
    }
  }, []);

  const testSamples = useMemo(
    () => (entryPath === 'manual' ? [] : splitSamples(sampleText).slice(0, MAX_AUTO_TEST_SAMPLES)),
    [entryPath, sampleText],
  );

  const checkNow = useCallback(
    async (code: string): Promise<ParserCheck> => {
      checkedKeyRef.current = `${code}\u0000${testSamples.join('\n')}`;
      const result = await validateNow(code);
      const testResults = await testNow(code, testSamples);
      return { validation: result, tests: testResults };
    },
    [testNow, testSamples, validateNow],
  );

  const runValidate = useCallback(
    async (showToast = false): Promise<boolean> => {
      const result = await validateNow(vrl);
      if (showToast) {
        if (result.syntaxValid) {
          toast({ title: 'VRL valid', description: 'Parser syntax is correct' });
        } else {
          setSidePane('diag');
          setDiagReveal((n) => n + 1);
          toast({
            title: 'VRL invalid',
            description: vrlErrorToastDescription(result.errorMessages),
            variant: 'destructive',
          });
        }
      }
      return result.syntaxValid === true;
    },
    [toast, validateNow, vrl],
  );

  useEffect(() => {
    if (!vrl || genState === 'streaming' || repairing) return;
    const key = `${vrl}\u0000${testSamples.join('\n')}`;
    if (checkedKeyRef.current === key) return;
    const t = setTimeout(() => {
      void checkNow(vrl);
    }, 600);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [vrl, testSamples, genState, repairing]);

  // ------------ Streaming parser generation ------------
  const handleRegenerate = useCallback(async () => {
    if (!canUseParserAi) return;
    const samples = splitSamples(sampleText);
    if (samples.length === 0 && entryPath !== 'manual') {
      toast({
        title: 'No samples',
        description: 'Paste at least one sample log to generate a parser.',
        variant: 'destructive',
      });
      return;
    }
    if (!feedId) {
      toast({ title: 'Feed identifier required', description: 'Set a feed identifier first.', variant: 'destructive' });
      return;
    }
    genControllerRef.current?.abort();
    const controller = new AbortController();
    genControllerRef.current = controller;
    genJobIdRef.current = null;
    setGenState('streaming');
    setGenStatus('Starting the draft job…');

    try {
      const draft = await pollMelodJob<ParserDraftResponse>(
        () =>
          api.melodCreateParserJob({
            log_source_type: feedId,
            sample_logs: samples,
            message: `Generate an OCSF 1.10.0 parser for "${feedId}" logs from these ${samples.length} sample event(s). Preserve metadata.log_source="${feedId}" and map all extracted fields to canonical OCSF 1.10.0 attributes (class_uid, category_uid, activity_id, time, endpoints, actor/user, process, file, observables).`,
          }),
        {
          maxWaitMs: PARSER_JOB_MAX_WAIT_MS,
          signal: controller.signal,
          onJobId: (jobId) => {
            if (genControllerRef.current === controller) genJobIdRef.current = jobId;
          },
          onProgress: (message) => {
            if (genControllerRef.current === controller && message) setGenStatus(message);
          },
        },
      );
      if (genControllerRef.current !== controller) return;
      setVrl(draft.parser.vrl_code);
      setGenState('done');
      setGenStatus(draft.message);
      if (parserDraftIncomplete(draft)) {
        toast({ title: 'Draft incomplete', description: draft.message, variant: 'destructive' });
      }
    } catch (err) {
      if (genControllerRef.current !== controller) return;
      const message = err instanceof Error ? err.message : 'Generation failed';
      if (controller.signal.aborted) {
        setGenState('idle');
        setGenStatus('');
        return;
      }
      setGenState('error');
      setGenStatus(message);
      toast({ title: 'Generation failed', description: message, variant: 'destructive' });
    } finally {
      if (genControllerRef.current === controller) {
        genControllerRef.current = null;
        genJobIdRef.current = null;
      }
    }
  }, [canUseParserAi, entryPath, feedId, sampleText, toast]);

  const handleCancelGenerate = useCallback(() => {
    if (!canUseParserAi) return;
    const jobId = genJobIdRef.current;
    genJobIdRef.current = null;
    genControllerRef.current?.abort();
    if (jobId) void api.cancelMelodJob(jobId).catch(() => undefined);
  }, [canUseParserAi]);

  useEffect(() => {
    return () => {
      genControllerRef.current?.abort();
    };
  }, []);

  // ------------ PIVT edit-parser & repair loop ------------
  const askPivt = useCallback(
    (code: string, message: string) => {
      if (!draftId) return Promise.reject(new Error('Save the draft first.'));
      return editParserJob.start(
        () =>
          api.melodEditParser({
            parser_id: draftId,
            current_vrl: code,
            message,
            sample_logs: testSamples,
            session_id: sessionIdRef.current,
          }),
        { maxWaitMs: PARSER_JOB_MAX_WAIT_MS },
      );
    },
    [draftId, editParserJob, testSamples],
  );

  const sendPivtMessage = useCallback(
    async (message: string) => {
      if (!canUseParserAi || repairing) return;
      if (!message.trim() || !vrl.trim()) {
        toast({
          title: 'Need a parser',
          description: 'Generate or paste VRL before chatting with pivt.',
          variant: 'destructive',
        });
        return;
      }
      setPivtPending(true);
      setPivtSuggestion(null);
      applySeqRef.current++;
      setPivtApplyCheck(null);
      const baseVrl = vrl;
      try {
        const result = await askPivt(baseVrl, message);
        setPivtSuggestion({ response: result, baseVrl });
        setPivtMessage('');
      } catch (err) {
        toast({
          title: 'pivt edit failed',
          description: err instanceof Error ? err.message : 'Unknown error',
          variant: 'destructive',
        });
      } finally {
        setPivtPending(false);
      }
    },
    [askPivt, canUseParserAi, repairing, toast, vrl],
  );

  const applyPivtSuggestion = useCallback(async () => {
    const updated = pivtSuggestion?.response.updated_vrl;
    if (!canUseParserAi || repairing || !updated?.trim()) return;
    const seq = ++applySeqRef.current;
    appliedVrlRef.current = updated;
    setVrl(updated);
    setPivtSuggestion(null);
    setPivtApplyCheck({ status: 'checking' });
    const result = await checkNow(updated);
    if (seq !== applySeqRef.current) return;
    setPivtApplyCheck({
      status: 'done',
      passes: parserCheckPasses(result, testSamples.length),
      problems: parserCheckProblems(result),
      passing: result.tests.filter((t) => t.status === 'pass').length,
      total: result.tests.length,
    });
  }, [canUseParserAi, checkNow, pivtSuggestion, repairing, testSamples.length]);

  const startRepair = useCallback(async () => {
    if (!canUseParserAi || !draftId || repairing || !vrl.trim() || repairControllerRef.current) return;
    const controller = new AbortController();
    repairControllerRef.current = controller;
    const beforeVrl = vrl;
    repairSamplesKeyRef.current = testSamples.join('\n');
    setPivtSuggestion(null);
    applySeqRef.current++;
    setPivtApplyCheck(null);
    setSidePane('ai');
    setRepair({ status: 'running', attempt: 1, phase: 'checking', beforeVrl });
    try {
      const startCheck = await checkNow(beforeVrl);
      if (controller.signal.aborted) return;
      if (parserCheckPasses(startCheck, testSamples.length)) {
        setRepair({
          status: 'done',
          beforeVrl,
          result: { status: 'passed', attempts: [], vrl: beforeVrl, check: startCheck },
        });
        return;
      }
      const result = await runParserRepair({
        vrl: beforeVrl,
        check: startCheck,
        sampleCount: testSamples.length,
        askPivt,
        checkParser: checkNow,
        onApply: (code) => {
          if (!controller.signal.aborted) setVrl(code);
        },
        onPhase: (phase: RepairPhase) => {
          if (!controller.signal.aborted) setRepair({ status: 'running', ...phase, beforeVrl });
        },
        signal: controller.signal,
      });
      if (repairControllerRef.current !== controller) return;
      setRepair({ status: 'done', beforeVrl, result });
    } finally {
      if (repairControllerRef.current === controller) repairControllerRef.current = null;
    }
  }, [askPivt, canUseParserAi, checkNow, draftId, repairing, testSamples, vrl]);

  const cancelRepair = useCallback(() => {
    const controller = repairControllerRef.current;
    if (!controller) return;
    controller.abort();
    repairControllerRef.current = null;
    editParserJob.cancel();
    setRepair((prev) =>
      prev.status === 'running'
        ? {
            status: 'done',
            beforeVrl: prev.beforeVrl,
            result: { status: 'cancelled', attempts: [], vrl: '', check: { validation, tests } },
          }
        : prev,
    );
  }, [editParserJob, tests, validation]);

  useEffect(() => {
    if (repairControllerRef.current && repairSamplesKeyRef.current !== testSamples.join('\n')) cancelRepair();
  }, [cancelRepair, testSamples]);

  useEffect(() => {
    if (appliedVrlRef.current !== null && vrl !== appliedVrlRef.current) {
      appliedVrlRef.current = null;
      applySeqRef.current++;
      setPivtApplyCheck(null);
    }
  }, [vrl]);

  const undoRepair = useCallback(() => {
    if (repair.status !== 'done') return;
    setVrl(repair.beforeVrl);
    setRepair({ status: 'idle' });
  }, [repair]);

  const editRepairYourself = useCallback(() => {
    setRepair({ status: 'idle' });
    setSidePane('diag');
    setDiagReveal((n) => n + 1);
    setEditorFocus((n) => n + 1);
  }, []);

  useEffect(() => () => repairControllerRef.current?.abort(), []);

  // ------------ Review checks: namespace + reachability ------------
  useEffect(() => {
    if (activeStep !== 4) return;
    let cancelled = false;
    (async () => {
      try {
        const result = await api.validateNamespace(namespaceFull);
        if (!cancelled) setNamespaceCheck({ valid: result.valid, error: result.error, checked: true });
      } catch (err) {
        if (!cancelled) {
          setNamespaceCheck({
            valid: false,
            error: err instanceof Error ? err.message : 'Namespace validation check failed',
            checked: true,
          });
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [activeStep, namespaceFull]);

  useEffect(() => {
    if (activeStep !== 4 || transport !== 'pull' || !sourceConfigId || !feedId) return;
    let cancelled = false;
    (async () => {
      try {
        const result = await api.checkRoutingRuleReachability(sourceConfigId, {
          target_source_type: feedId,
          match_field: 'source_type',
          match_type: 'exact',
          match_value: feedId,
        });
        if (!cancelled) {
          setReachability({
            transportReady: result.source_config_enabled && result.source_config_deployed,
            sourceConfigEnabled: result.source_config_enabled,
            sourceConfigDeployed: result.source_config_deployed,
            checked: true,
          });
        }
      } catch (err) {
        if (!cancelled) {
          setReachability({
            transportReady: false,
            sourceConfigEnabled: false,
            sourceConfigDeployed: false,
            checked: true,
            error: err instanceof Error ? err.message : 'Reachability check failed',
          });
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [activeStep, transport, sourceConfigId, feedId]);

  const settleAutoPersist = useCallback(async (): Promise<string | null> => {
    if (debounceTimerRef.current) {
      clearTimeout(debounceTimerRef.current);
      debounceTimerRef.current = null;
    }
    if (autoPersistPromiseRef.current) {
      try {
        await autoPersistPromiseRef.current;
      } catch {
        /* auto-persist handles its own errors */
      }
    }
    return draftIdRef.current;
  }, []);

  // ------------ Save draft ------------
  const handleSaveDraft = useCallback(async () => {
    if (repairing) return;
    if (!feedId || !name) {
      toast({
        title: 'Missing fields',
        description: 'Feed identifier and display name are required.',
        variant: 'destructive',
      });
      return;
    }
    setSavingDraft(true);
    try {
      const existingId = await settleAutoPersist();
      const payload = {
        name,
        description: description || undefined,
        namespace: namespaceFull,
        timezone,
        source_type: savedSourceType,
        dispatch_source_config_id: transport === 'pull' ? sourceConfigId || undefined : undefined,
        parser_vrl: vrl,
        category: category || undefined,
        vendor: vendor || undefined,
        product: product || undefined,
        match_values: matchValuesFor(feedId),
      };
      if (existingId) {
        await api.updateLogSource(existingId, payload);
      } else {
        const created = await api.createLogSource({ ...payload, lifecycle_status: 'draft' as const });
        draftIdRef.current = created.id;
        setDraftId(created.id);
        setUnpublishedId(created.id);
      }
      toast({ title: 'Draft saved', description: `Feed "${name}" saved as draft.` });
    } catch (err) {
      toast({
        title: 'Save failed',
        description: err instanceof Error ? err.message : 'Unknown error',
        variant: 'destructive',
      });
    } finally {
      setSavingDraft(false);
    }
  }, [
    category,
    description,
    feedId,
    matchValuesFor,
    name,
    namespaceFull,
    product,
    repairing,
    savedSourceType,
    settleAutoPersist,
    sourceConfigId,
    timezone,
    toast,
    transport,
    vendor,
    vrl,
  ]);

  // ------------ Auto-persist draft ------------
  const autoPersistDraft = useCallback(async () => {
    if (draftId || draftIdRef.current || autoPersistInFlight.current) return;
    if (!feedId || !name) return;
    autoPersistInFlight.current = true;
    try {
      const created = await api.createLogSource({
        name,
        description: description || undefined,
        namespace: namespaceFull,
        timezone,
        source_type: savedSourceType,
        dispatch_source_config_id: transport === 'pull' ? sourceConfigId || undefined : undefined,
        parser_vrl: vrl,
        category: category || undefined,
        vendor: vendor || undefined,
        product: product || undefined,
        match_values: matchValuesFor(feedId),
        lifecycle_status: 'draft' as const,
      });
      draftIdRef.current = created.id;
      resumedSourceDeployedRef.current = false;
      setDraftId(created.id);
      setUnpublishedId(created.id);
    } catch {
      /* best-effort; explicit Save draft surfaces errors */
    } finally {
      autoPersistInFlight.current = false;
    }
  }, [
    category,
    description,
    draftId,
    feedId,
    matchValuesFor,
    name,
    namespaceFull,
    product,
    savedSourceType,
    sourceConfigId,
    timezone,
    transport,
    vendor,
    vrl,
  ]);

  useEffect(() => {
    if (draftId || !feedId || !name || revealedStep < LINEAR_ORDER.indexOf(2)) return;
    debounceTimerRef.current = setTimeout(() => {
      debounceTimerRef.current = null;
      autoPersistPromiseRef.current = autoPersistDraft();
    }, 1200);
    return () => {
      if (debounceTimerRef.current) {
        clearTimeout(debounceTimerRef.current);
        debounceTimerRef.current = null;
      }
    };
  }, [feedId, name, draftId, autoPersistDraft, revealedStep]);

  useEffect(() => {
    const hasUnsavedWork =
      !draftId && (Boolean(feedId) || Boolean(name) || Boolean(vrl.trim()) || Boolean(sampleText.trim()));
    const handler = (e: BeforeUnloadEvent) => {
      if (!hasUnsavedWork || (progressSavedRef.current && !unsavedCheckRef.current())) return;
      e.preventDefault();
      e.returnValue = '';
    };
    window.addEventListener('beforeunload', handler);
    return () => window.removeEventListener('beforeunload', handler);
  }, [draftId, feedId, name, vrl, sampleText]);

  // ------------ Deploy ------------
  const handleDeploy = useCallback(async () => {
    if (!canDeploy || (transport === 'pull' && !sourceConfigId)) return;
    setDeploying(true);
    try {
      let routingRuleCreated = false;
      if (
        transport === 'pull' &&
        sourceConfig &&
        wizardAddsRoutingRule(sourceConfig, repositorySource, feedId, existingRules)
      ) {
        try {
          await api.createRoutingRule(sourceConfigId, {
            match_field: 'source_type',
            match_type: 'exact',
            match_value: feedId,
            target_source_type: feedId,
          });
          routingRuleCreated = true;
        } catch (err) {
          toast({
            title: 'Routing rule warning',
            description: err instanceof Error ? err.message : 'Failed to create routing rule',
            variant: 'destructive',
          });
        }
      }

      const payload = {
        name,
        description: description || undefined,
        namespace: namespaceFull,
        timezone,
        source_type: savedSourceType,
        dispatch_source_config_id: transport === 'pull' ? sourceConfigId : undefined,
        parser_vrl: vrl,
        category: category || undefined,
        vendor: vendor || undefined,
        product: product || undefined,
        match_values: matchValuesFor(feedId),
      };
      const existingId = await settleAutoPersist();
      let createdId = existingId;
      if (existingId) {
        await api.updateLogSource(existingId, payload);
      } else {
        const created = await api.createLogSource(payload);
        createdId = created.id;
        draftIdRef.current = created.id;
        setDraftId(created.id);
      }

      if (routingRuleCreated && sourceConfig && wizardRedeploysConfig(sourceConfig, repositorySource)) {
        try {
          await api.deploySourceConfig(sourceConfigId);
        } catch (err) {
          toast({
            title: 'Source config redeploy failed',
            description: err instanceof Error ? err.message : 'Routing rule saved but transport not yet redeployed.',
            variant: 'destructive',
          });
        }
      }

      let parserDeployFailed = false;
      let parserDeployPending = false;
      if (createdId) {
        try {
          const ocsfSamples = entryPath === 'manual' ? [] : splitSamples(sampleText).slice(0, 50);
          // NAN-6201: When finishing the parser for an ALREADY deployed source (e.g. a
          // source with v1 active), publish creates a new active version (v2) + OCSF
          // attestation from the updated working copy instead of re-deploying stale v1.
          setUnpublishedId(null);
          const deployed =
            existingId && resumedSourceDeployedRef.current && typeof api.publishLogSource === 'function'
              ? await api.publishLogSource(createdId, undefined, {
                  ocsf: { ocsfSampleLogs: ocsfSamples, acknowledgeUnattested: false },
                })
              : await api.deployLogSource(createdId, {
                  ocsf: { ocsfSampleLogs: ocsfSamples, unattestedSystemInstall: ocsfSamples.length === 0 },
                });
          if (deployed && deployed.success === false) {
            throw new Error(deployed.message || 'Log source created but parser not yet deployed.');
          }
          if (pendingDelivery(deployed)) {
            parserDeployPending = true;
            toastDeployResult(toast, (generation) => api.getDeliveryStatus(generation), deployed, {
              title: 'Source published',
              description: `${name} is now parsed.`,
            });
          }
        } catch (err) {
          parserDeployFailed = true;
          toast({
            title: 'Log source deploy failed',
            description: err instanceof Error ? err.message : 'Log source created but parser not yet deployed.',
            variant: 'destructive',
          });
        }
      }

      if (createdId && !parserDeployFailed) await discardSessionRef.current();
      if (!parserDeployFailed && !parserDeployPending) {
        toast({ title: 'Source published', description: `${name} is now parsed.` });
      }
      if (createdId) {
        navigate(`/ingestion/log-sources/${createdId}`);
      } else {
        navigate('/ingestion/log-sources');
      }
    } catch (err) {
      const isApiError = err instanceof ApiClientError;
      toast({
        title: 'Deploy failed',
        description: isApiError ? err.message : err instanceof Error ? err.message : 'Unknown error',
        variant: 'destructive',
      });
    } finally {
      setDeploying(false);
    }
  }, [
    canDeploy,
    category,
    description,
    entryPath,
    existingRules,
    feedId,
    matchValuesFor,
    name,
    namespaceFull,
    navigate,
    product,
    repositorySource,
    sampleText,
    savedSourceType,
    settleAutoPersist,
    sourceConfig,
    sourceConfigId,
    timezone,
    toast,
    transport,
    vendor,
    vrl,
  ]);

  // ------------ Ensure draft / Prepare connection ------------
  const [ensuringDraft, setEnsuringDraft] = useState(false);
  const ensureDraft = useCallback(async (): Promise<string | null> => {
    if (!feedId || !name) return null;
    setEnsuringDraft(true);
    const payload = {
      name,
      description: description || undefined,
      namespace: namespaceFull,
      timezone,
      source_type: savedSourceType,
      dispatch_source_config_id: transport === 'pull' ? sourceConfigId || undefined : undefined,
      parser_vrl: vrl,
      category: category || undefined,
      vendor: vendor || undefined,
      product: product || undefined,
      match_values: matchValuesFor(feedId),
    };
    try {
      const existingId = await settleAutoPersist();
      if (existingId) {
        await api.updateLogSource(existingId, payload);
        return existingId;
      }
      const created = await api.createLogSource({ ...payload, lifecycle_status: 'draft' as const });
      draftIdRef.current = created.id;
      resumedSourceDeployedRef.current = false;
      setDraftId(created.id);
      setUnpublishedId(created.id);
      return created.id;
    } catch (err) {
      toast({
        title: 'Could not create the source',
        description: err instanceof Error ? err.message : 'Unknown error',
        variant: 'destructive',
      });
      return null;
    } finally {
      setEnsuringDraft(false);
    }
  }, [
    category,
    description,
    feedId,
    matchValuesFor,
    name,
    namespaceFull,
    product,
    savedSourceType,
    settleAutoPersist,
    sourceConfigId,
    timezone,
    toast,
    transport,
    vendor,
    vrl,
  ]);

  const chooseCatalog = useCallback(
    (id: string) => {
      setCatalogType(id);
      identifierTouched.current = false;
      if (id === 'custom') {
        nameTouched.current = false;
        setFeedId('');
        setName('');
        setVrl('');
        setVendor('');
        setProduct('');
        setCategory('');
        setDescription('');
        return;
      }
      const parser = catalog.data?.find((p) => p.id === id);
      if (!parser) return;
      nameTouched.current = true;
      setFeedId(parser.match_value);
      setName(parser.display_name ?? parser.name ?? parser.match_value);
      setVendor(parser.vendor ?? '');
      setProduct(parser.product ?? '');
      setCategory(parser.category ?? '');
      setDescription(parser.description ?? '');
      setVrl(parser.parser_vrl ?? '');
    },
    [catalog.data],
  );

  const catalogDeepLinkApplied = useRef(false);
  useEffect(() => {
    const type = searchParams.get('type');
    if (!type || catalogDeepLinkApplied.current || !catalog.data) return;
    const parser = catalog.data.find((p) => p.id === type || p.match_value === type || parserSlug(p) === type);
    if (parser) {
      catalogDeepLinkApplied.current = true;
      chooseCatalog(parser.id);
    }
  }, [searchParams, catalog.data, chooseCatalog]);

  const [preparing, setPreparing] = useState(false);
  const [repositoryDeployed, setRepositoryDeployed] = useState(false);
  const [prepareError, setPrepareError] = useState<string | null>(null);
  const nextStepAfterTransport =
    transport === 'push' || (isNativeCloudPull && !repositorySource) ? 2 : repositorySource ? 4 : 3;

  const prepareConnection = useCallback(async () => {
    setPreparing(true);
    setPrepareError(null);
    try {
      let id: string | null = draftIdRef.current;
      if (repositorySource && !id) {
        const parser = catalog.data?.find((p) => p.id === catalogType);
        if (!parser) throw new Error('Choose an available repository source.');
        let ingestionMethod = 'routed';
        if (transport === 'pull') {
          if (!sourceConfig) throw new Error('Choose a source configuration.');
          const pairing = pairingFor(sourceConfig);
          if (!pairing.usable) throw new Error(pairing.reason);
          ingestionMethod = pairing.ingestionMethod;
        }
        const imported = await api.parserRepositories.importParser(parser.repository_id, parser.file_path, {
          import_type: 'linked',
          source_type: feedId,
          ingestion_method: ingestionMethod,
          dispatch_source_config_id: transport === 'pull' ? sourceConfigId || undefined : undefined,
        });
        id = imported.log_source_id;
        draftIdRef.current = id;
        setDraftId(id);
        setPersistedSourceType(ingestionMethod);
      } else {
        id = await ensureDraft();
        if (!id) {
          setPrepareError('The source could not be saved. Your choices are kept; check the message and try again.');
          return;
        }
      }
      if (repositorySource && id && !repositoryDeployed) {
        setUnpublishedId(null);
        const result = await api.deployLogSource(id, { ocsf: { unattestedSystemInstall: true } });
        if (result.success === false) {
          throw new Error(result.message || 'The repository source could not be deployed.');
        }
        setRepositoryDeployed(true);
      }
      if (isNativeCloudPull && !repositorySource && sourceConfig && feedId) {
        const canMutateConfig =
          canEditSourceConfigs &&
          (!sourceConfig.deployed || canDeploySourceConfigs) &&
          (!sourceConfig.credential_id || canUseCredentials);
        let latestConfig = sourceConfig;
        const existingDefault = sourceConfig.default_source_type?.trim() || '';
        const defaultClaimedByOtherSource =
          Boolean(existingDefault) &&
          existingDefault !== feedId &&
          (registryQuery.data ?? []).some((s) => (s.match_values ?? []).includes(existingDefault));
        const wiringIssues: string[] = [];
        if (
          canMutateConfig &&
          existingRules.length === 0 &&
          (!existingDefault || (!defaultClaimedByOtherSource && existingDefault !== feedId)) &&
          typeof api.updateSourceConfig === 'function'
        ) {
          try {
            const updated = await api.updateSourceConfig(sourceConfig.id, { default_source_type: feedId });
            latestConfig = { ...latestConfig, ...updated, default_source_type: updated.default_source_type ?? feedId };
          } catch (err) {
            wiringIssues.push(`bind default_source_type: ${err instanceof Error ? err.message : String(err)}`);
          }
        }
        if (canEditSourceConfigs && !latestConfig.enabled && typeof api.toggleSourceConfig === 'function') {
          try {
            const toggled = await api.toggleSourceConfig(latestConfig.id, true);
            latestConfig = { ...latestConfig, ...toggled, enabled: true };
          } catch (err) {
            wiringIssues.push(`enable pull source: ${err instanceof Error ? err.message : String(err)}`);
          }
        }
        if (
          !latestConfig.deployed &&
          canDeploySourceConfigs &&
          (!latestConfig.credential_id || canUseCredentials) &&
          typeof api.deploySourceConfig === 'function'
        ) {
          try {
            const dep = await api.deploySourceConfig(latestConfig.id);
            if (dep && dep.success === false) {
              wiringIssues.push(`deploy pull source: ${dep.message || 'deployment failed'}`);
            } else {
              latestConfig = { ...latestConfig, enabled: true, deployed: true };
            }
          } catch (err) {
            wiringIssues.push(`deploy pull source: ${err instanceof Error ? err.message : String(err)}`);
          }
        }
        if (wiringIssues.length > 0) {
          toast({
            title: 'Cloud pull wiring needs attention',
            description: `Some steps did not complete (${wiringIssues.join('; ')}). Check Cloud Pull settings before waiting for events.`,
            variant: 'destructive',
          });
        }
        if (latestConfig !== sourceConfig) {
          setSourceConfigs((prev) =>
            prev.map((cfg) => (cfg.id === latestConfig.id ? { ...cfg, ...latestConfig } : cfg)),
          );
        }
      }
      void queryClient.invalidateQueries({ queryKey: CONNECT_STATUS_QUERY_KEY });
      goToStep(nextStepAfterTransport, 'fwd');
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Try again.';
      setPrepareError(message);
      toast({ title: 'Could not prepare the ingest path', description: message, variant: 'destructive' });
    } finally {
      setPreparing(false);
    }
  }, [
    canDeploySourceConfigs,
    canEditSourceConfigs,
    canUseCredentials,
    catalog.data,
    catalogType,
    ensureDraft,
    existingRules.length,
    feedId,
    goToStep,
    isNativeCloudPull,
    nextStepAfterTransport,
    pairingFor,
    queryClient,
    registryQuery.data,
    repositoryDeployed,
    repositorySource,
    sourceConfig,
    sourceConfigId,
    toast,
    transport,
  ]);

  const handleRebindPullDefault = useCallback(
    async (targetSlug: string) => {
      if (!sourceConfig || !targetSlug || typeof api.updateSourceConfig !== 'function') return;
      try {
        const updated = await api.updateSourceConfig(sourceConfig.id, { default_source_type: targetSlug });
        setSourceConfigs((prev) =>
          prev.map((cfg) =>
            cfg.id === sourceConfig.id
              ? { ...cfg, ...updated, default_source_type: updated.default_source_type ?? targetSlug }
              : cfg,
          ),
        );
        toast({
          title: 'Pull target updated',
          description: `${sourceConfig.name} now routes events to ${targetSlug}.`,
        });
      } catch (err) {
        toast({
          title: 'Could not update pull target',
          description: err instanceof Error ? err.message : 'Unknown error',
          variant: 'destructive',
        });
      }
    },
    [sourceConfig, toast],
  );

  const skipPrepare = useCallback(() => {
    setPrepareError(null);
    void queryClient.invalidateQueries({ queryKey: CONNECT_STATUS_QUERY_KEY });
    goToStep(nextStepAfterTransport, 'fwd');
  }, [goToStep, nextStepAfterTransport, queryClient]);

  // ------------ `?source=<slug>` deep link ------------
  const requestedSource = searchParams.get(ADD_DATA_SOURCE_PARAM);
  const sourceDeepLinkApplied = useRef(false);
  useEffect(() => {
    if (sourceDeepLinkApplied.current || !requestedSource || registryQuery.isLoading || statusesQuery.isLoading) return;
    sourceDeepLinkApplied.current = true;
    const target = preselectedAddDataSource(addSources, requestedSource);
    if (!target?.logSource) return;
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        next.delete(ADD_DATA_SOURCE_PARAM);
        if (next.get('source_id') !== target.logSource!.id) {
          next.set('source_id', target.logSource!.id);
          next.set('stage', 'connect');
        } else if (!next.get('stage')) {
          next.set('stage', 'connect');
        }
        return next;
      },
      { replace: true },
    );
  }, [addSources, registryQuery.isLoading, requestedSource, setSearchParams, statusesQuery.isLoading]);

  // ------------ Received events as samples ------------
  const [loadingReceived, setLoadingReceived] = useState(false);

  // Abort any in-flight received-sample fetch cleanly on unmount or source switch.
  useEffect(() => {
    return () => {
      receivedSamplesReqSeqRef.current += 1;
      receivedSamplesAbortRef.current?.abort();
      receivedSamplesAbortRef.current = null;
      setLoadingReceived(false);
    };
  }, [feedId, draftId]);

  const handleUserSampleTextChange = useCallback((nextText: string) => {
    if (receivedSamplesAbortRef.current !== null) {
      receivedSamplesReqSeqRef.current += 1;
      receivedSamplesAbortRef.current.abort();
      receivedSamplesAbortRef.current = null;
      setLoadingReceived(false);
    }
    sampleTextRef.current = nextText;
    setSampleText(nextText);
  }, []);

  const loadReceivedSamples = useCallback(async (opts?: { auto?: boolean }): Promise<number> => {
    if (!feedId) return 0;
    const reqId = ++receivedSamplesReqSeqRef.current;
    receivedSamplesAbortRef.current?.abort();
    const ctrl = new AbortController();
    receivedSamplesAbortRef.current = ctrl;
    setLoadingReceived(true);
    try {
      if (isOcsf && canViewParsers && typeof api.parsersForge?.samples === 'function') {
        try {
          const liveShapes = await fetchForgeLiveSamples(
            {
              source_type: feedId,
              log_source_id: draftIdRef.current ?? null,
              mode: 'all',
              limit: FORGE_LIVE_SAMPLES_LIMIT,
            },
            { signal: ctrl.signal },
          );
          if (receivedSamplesReqSeqRef.current !== reqId || ctrl.signal.aborted) return 0;
          if (opts?.auto && sampleTextRef.current.trim().length > 0) return 0;
          const bounded = boundEtchSamples(liveShapes?.samples ?? [], {
            maxSamples: FORGE_LIVE_SAMPLES_LIMIT,
            maxSampleBytes: MAX_ETCH_SAMPLE_BYTES,
            maxTotalBytes: MAX_ETCH_TOTAL_BYTES,
          });
          if (bounded.length > 0) {
            const formatted = formatSamplesForTextarea(bounded);
            sampleTextRef.current = formatted;
            setSampleText(formatted);
            setEntryPath('paste');
            return bounded.length;
          }
        } catch (err) {
          if (receivedSamplesReqSeqRef.current !== reqId || ctrl.signal.aborted || isAbortError(err)) {
            return 0;
          }
          // Fall through gracefully to bounded raw search below.
        }
      }
      const end = new Date();
      const result = await api.search(
        {
          query: `${nplFieldEquals(searchSourceField, feedId)} | fields raw_data, message`,
          time_range: { start: new Date(end.getTime() - 24 * 60 * 60 * 1000).toISOString(), end: end.toISOString() },
          limit: 10,
          skip_field_stats: true,
          skip_histogram: true,
        },
        { signal: ctrl.signal },
      );
      if (receivedSamplesReqSeqRef.current !== reqId || ctrl.signal.aborted) return 0;
      if (opts?.auto && sampleTextRef.current.trim().length > 0) return 0;
      const samples = (result.results ?? []).map((e) => rawParserSample(e as Record<string, unknown>)).filter(Boolean);
      if (samples.length > 0) {
        const formatted = samples.join('\n');
        sampleTextRef.current = formatted;
        setSampleText(formatted);
        setEntryPath('paste');
      }
      return samples.length;
    } catch (err) {
      if (receivedSamplesReqSeqRef.current !== reqId || ctrl.signal.aborted || isAbortError(err)) {
        return 0;
      }
      toast({
        title: 'Could not load received events',
        description: err instanceof Error ? err.message : 'Unknown error',
        variant: 'destructive',
      });
      return 0;
    } finally {
      if (receivedSamplesReqSeqRef.current === reqId) {
        if (receivedSamplesAbortRef.current === ctrl) {
          receivedSamplesAbortRef.current = null;
        }
        setLoadingReceived(false);
      }
    }
  }, [canViewParsers, feedId, isOcsf, searchSourceField, toast]);

  const goParse = useCallback(() => goToStep(3, 'fwd'), [goToStep]);

  const receivedAutoLoaded = useRef(false);
  useEffect(() => {
    if (activeStep !== 3 || repairing || receivedAutoLoaded.current || sampleText.trim() || receivedEvents === 0 || !feedId) {
      return;
    }
    receivedAutoLoaded.current = true;
    void loadReceivedSamples({ auto: true });
  }, [activeStep, feedId, loadReceivedSamples, receivedEvents, repairing, sampleText]);

  // ------------ NAN-6112: saved progress (save + resume) ------------
  const resumeSourceId = searchParams.get('source_id');
  const sessionsApi = useMemo(() => addFeedSessionsApi(), []);
  const canSaveProgress =
    Boolean(sessionsApi) &&
    hasPermission('log_sources:view') &&
    (hasPermission('log_sources:create') || hasPermission('log_sources:edit'));
  const canDeleteSources = hasPermission('log_sources:delete');
  const sessionParam = searchParams.get(SESSION_PARAM);
  const [sessionId, setSessionId] = useState<string | null>(sessionParam);
  const savedSessionIdRef = useRef<string | null>(sessionParam);
  savedSessionIdRef.current = sessionId;
  const [restoredRevision, setRestoredRevision] = useState<number | null>(null);
  const deepLinked =
    !offerResume ||
    Boolean(quarantineState) ||
    Boolean(searchParams.get('type') || searchParams.get(ADD_DATA_SOURCE_PARAM));
  const [restore, setRestore] = useState<'checking' | 'prompt' | 'ready' | 'failed'>(() =>
    canSaveProgress && (resumeSourceId || sessionParam || !deepLinked) ? 'checking' : 'ready',
  );
  const [promptSession, setPromptSession] = useState<AddFeedSessionSummary | null>(null);
  const [restoreKey, setRestoreKey] = useState(0);
  const finishRestore = useCallback(() => {
    setRestore('ready');
    setRestoreKey((n) => n + 1);
  }, []);
  const [repairNotice, setRepairNotice] = useState<string | null>(null);

  const applySnapshot = useCallback(
    (snap: AddFeedSnapshot, { hasDraft, identity }: { hasDraft: boolean; identity: boolean }) => {
      if (identity) {
        nameTouched.current = snap.nameTouched;
        identifierTouched.current = snap.identifierTouched;
        extraMatchValues.current = snap.extraMatchValues;
        setFeedId(snap.feedId);
        setName(snap.name);
        const prefix = NAMESPACE_PREFIXES.find((item) => item.id === snap.nsPrefix);
        setNsPrefix(prefix?.id ?? 'default');
        setNsSuffix(prefix && prefix.id !== 'default' ? snap.nsSuffix : '');
        setCategory(snap.category);
        setVendor(snap.vendor);
        setProduct(snap.product);
        setDescription(snap.description);
        setTransport(snap.transport);
        setSourceConfigId(snap.sourceConfigId);
        setVrl(snap.vrl);
        setTimezone(snap.timezone);
      }
      setCatalogType(snap.catalogType);
      setRepositoryDeployed(snap.repositoryDeployed);
      if ((DIRECT_PROTOCOLS as readonly string[]).includes(snap.protocol)) setProtocol(snap.protocol as DirectProtocol);
      setOtlpSignal(snap.otlpSignal);
      setEntryPath(snap.entryPath);
      setSampleText(snap.sampleText);
      if (snap.sampleText.trim()) receivedAutoLoaded.current = true;
      if (snap.repairInterrupted && snap.beforeRepairVrl !== null && snap.beforeRepairVrl !== snap.vrl) {
        setRepairNotice(snap.beforeRepairVrl);
      }
      const position = restorePosition(snap, hasDraft);
      setRevealedStep(position.revealedStep);
      setMotionDirection('');
      setActiveStep(position.activeStep);
    },
    [],
  );

  const setSearchParamsRef = useRef(setSearchParams);
  setSearchParamsRef.current = setSearchParams;
  const navigateRef = useRef(navigate);
  navigateRef.current = navigate;
  const queryClientRef = useRef(queryClient);
  queryClientRef.current = queryClient;

  const [restoreNote, setRestoreNote] = useState<string | null>(null);
  const [restoreFailure, setRestoreFailure] = useState<'error' | 'timeout' | null>(null);
  const restoreEpochRef = useRef(0);
  const restoreRef = useRef(restore);
  restoreRef.current = restore;
  const retryRestoreRef = useRef<(() => void) | null>(null);
  const resumedRef = useRef<string | null>(null);

  const failRestore = useCallback((kind: 'error' | 'timeout') => {
    restoreEpochRef.current += 1;
    setRestoreFailure(kind);
    setRestore('failed');
  }, []);

  const giveUpRestore = useCallback(
    (note: string | null) => {
      restoreEpochRef.current += 1;
      retryRestoreRef.current = null;
      resumedRef.current = null;
      resumedSourceDeployedRef.current = false;
      setRestoreFailure(null);
      setSessionId(null);
      setRestoredRevision(null);
      setPromptSession(null);
      setRestoreNote(note);
      setSearchParamsRef.current(
        (prev) => {
          const next = new URLSearchParams(prev);
          next.delete('source_id');
          next.delete('stage');
          next.delete(STAGE_HINT_PARAM);
          next.delete(SESSION_PARAM);
          return next;
        },
        { replace: true },
      );
      finishRestore();
    },
    [finishRestore],
  );

  const retryRestore = useCallback(() => {
    const retry = retryRestoreRef.current;
    setRestoreFailure(null);
    if (retry) retry();
    else giveUpRestore(null);
  }, [giveUpRestore]);

  useEffect(() => {
    if (restore !== 'checking') return;
    const timer = setTimeout(() => failRestore('timeout'), RESTORE_TIMEOUT_MS);
    return () => clearTimeout(timer);
  }, [failRestore, restore]);

  const stageParamRef = useRef(searchParams.get('stage'));
  stageParamRef.current = searchParams.get('stage');
  const stageHintRef = useRef(searchParams.get(STAGE_HINT_PARAM));
  stageHintRef.current = searchParams.get(STAGE_HINT_PARAM);
  const [resumeRetry, setResumeRetry] = useState(0);

  useEffect(() => {
    if (!resumeSourceId) {
      if (resumedRef.current !== null && (restoreRef.current === 'checking' || restoreRef.current === 'failed')) {
        resumedRef.current = null;
        restoreEpochRef.current += 1;
        retryRestoreRef.current = null;
        setRestoreFailure(null);
        finishRestore();
      }
      return;
    }
    if (resumedRef.current === resumeSourceId) return;
    resumedRef.current = resumeSourceId;
    let cancelled = false;
    const epoch = restoreEpochRef.current;
    const abandoned = () => cancelled || restoreEpochRef.current !== epoch;
    let settled = false;
    retryRestoreRef.current = () => {
      resumedRef.current = null;
      setRestore('checking');
      setResumeRetry((n) => n + 1);
    };
    if (canSaveProgress) setRestore('checking');
    void (async () => {
      try {
        const source = await api.getLogSource(resumeSourceId);
        if (abandoned()) return;
        let saved: AddFeedSession | null = null;
        if (canSaveProgress && sessionsApi) {
          try {
            const known = savedSessionIdRef.current;
            if (known) saved = await sessionsApi.get(known);
            if (!saved || saved.log_source_id !== source.id) {
              saved = null;
              const mine = await sessionsApi.list({ logSourceId: source.id });
              const latest = mine.sessions[0];
              if (latest) saved = await sessionsApi.get(latest.id);
            }
          } catch {
            saved = null;
          }
          if (abandoned()) return;
        }
        if (saved && source.lifecycle_status && source.lifecycle_status !== 'draft') {
          void sessionsApi?.discard(saved.id).catch(() => undefined);
          void queryClientRef.current.invalidateQueries({ queryKey: ADD_FEED_SESSIONS_QUERY_KEY });
          setSessionId(null);
          navigateRef.current(`/ingestion/log-sources/${encodeURIComponent(source.id)}`, { replace: true });
          return;
        }
        draftIdRef.current = source.id;
        resumedSourceDeployedRef.current = Boolean(source.deployed);
        setDraftId(source.id);
        setUnpublishedId(source.lifecycle_status === 'draft' && !source.deployed ? source.id : null);
        nameTouched.current = true;
        identifierTouched.current = true;
        setFeedId(source.match_values?.[0] ?? sanitizeFeedId(source.name));
        extraMatchValues.current = (source.match_values ?? []).slice(1);
        setName(source.name);
        setVendor(source.vendor ?? '');
        setProduct(source.product ?? '');
        setCategory(source.category ?? '');
        setDescription(source.description ?? '');
        setVrl(source.parser_vrl ?? '');
        setTimezone(source.timezone ?? 'UTC');
        setPersistedSourceType(source.source_type || null);
        const prefix = NAMESPACE_PREFIXES.find(
          (item) => item.id !== 'default' && source.namespace?.startsWith(item.label),
        );
        setNsPrefix(prefix?.id ?? 'default');
        setNsSuffix(prefix ? source.namespace.slice(prefix.label.length) : '');
        if (source.dispatch_source_config_id) {
          setTransport('pull');
          setSourceConfigId(source.dispatch_source_config_id);
        } else {
          setTransport('push');
        }
        const snap = saved ? parseSnapshot(saved.state) : null;
        if (saved && snap) {
          const savedIsNewer = !source.updated_at || Date.parse(saved.updated_at) >= Date.parse(source.updated_at);
          const restored = withLocalSamples(snap, saved.id);
          applySnapshot(
            savedIsNewer
              ? {
                  ...restored,
                  transport: source.dispatch_source_config_id ? 'pull' : 'push',
                  sourceConfigId: source.dispatch_source_config_id ?? '',
                }
              : restored,
            { hasDraft: true, identity: savedIsNewer },
          );
          setSessionId(saved.id);
          setRestoredRevision(saved.revision);
          const requested = STAGE_STEP[stageParamRef.current ?? ''];
          if (requested !== undefined) {
            setMotionDirection('');
            setActiveStep(requested);
            setRevealedStep((revealed) => Math.max(revealed, LINEAR_ORDER.indexOf(requested)));
          }
        } else {
          setRevealedStep(LINEAR_ORDER.indexOf(5));
          setMotionDirection('');
          setActiveStep(STAGE_STEP[stageParamRef.current ?? stageHintRef.current ?? ''] ?? 2);
        }
      } catch (err) {
        if (!abandoned()) {
          settled = true;
          if (isGone(err)) giveUpRestore(RESTORE_FAILED_NOTE);
          else failRestore('error');
        }
      } finally {
        if (!abandoned() && !settled) finishRestore();
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [applySnapshot, canSaveProgress, failRestore, finishRestore, giveUpRestore, resumeRetry, resumeSourceId, sessionsApi]);

  const initialRestoreRef = useRef({ restore, resumeSourceId, sessionParam, deepLinked });
  const restoreSession = useCallback(
    async (sessionParamArg: string | null, deepLinkedArg: boolean, isCancelled: () => boolean) => {
      if (!sessionsApi) return;
      const epoch = restoreEpochRef.current;
      const abandoned = () => isCancelled() || restoreEpochRef.current !== epoch;
      retryRestoreRef.current = () => {
        setRestore('checking');
        void restoreSession(sessionParamArg, deepLinkedArg, () => false);
      };
      try {
        if (sessionParamArg) {
          const saved = await sessionsApi.get(sessionParamArg);
          if (abandoned()) return;
          if (saved.log_source_id && isResumable(saved)) {
            setSearchParamsRef.current(
              (prev) => {
                const next = new URLSearchParams(prev);
                next.set('source_id', saved.log_source_id as string);
                return next;
              },
              { replace: true },
            );
            return;
          }
          const snap = saved.log_source_id ? null : parseSnapshot(saved.state);
          if (snap) {
            applySnapshot(withLocalSamples(snap, saved.id), { hasDraft: false, identity: true });
            setRestoredRevision(saved.revision);
          } else {
            void sessionsApi.discard(saved.id).catch(() => undefined);
            void queryClientRef.current.invalidateQueries({ queryKey: ADD_FEED_SESSIONS_QUERY_KEY });
            setSessionId(null);
            setSearchParamsRef.current(
              (prev) => {
                const next = new URLSearchParams(prev);
                next.delete(SESSION_PARAM);
                return next;
              },
              { replace: true },
            );
          }
          finishRestore();
          return;
        }
        if (deepLinkedArg) {
          finishRestore();
          return;
        }
        const { sessions } = await sessionsApi.list();
        if (abandoned()) return;
        for (const done of sessions.filter((s) => !isResumable(s))) {
          void sessionsApi.discard(done.id).catch(() => undefined);
        }
        const open = sessions.find(isResumable);
        if (open) {
          setPromptSession(open);
          setRestore('prompt');
        } else {
          finishRestore();
        }
      } catch (err) {
        if (abandoned()) return;
        if (!sessionParamArg) finishRestore();
        else if (isGone(err)) giveUpRestore(RESTORE_FAILED_NOTE);
        else failRestore('error');
      }
    },
    [applySnapshot, failRestore, finishRestore, giveUpRestore, sessionsApi],
  );

  useEffect(() => {
    const initial = initialRestoreRef.current;
    if (initial.restore !== 'checking' || initial.resumeSourceId || !sessionsApi) return;
    let cancelled = false;
    void restoreSession(initial.sessionParam, initial.deepLinked, () => cancelled);
    return () => {
      cancelled = true;
    };
  }, [restoreSession, sessionsApi]);

  const openPromptedRef = useRef<(chosen: AddFeedSessionSummary) => Promise<void>>(async () => {});
  const openPrompted = useCallback(
    async (chosen: AddFeedSessionSummary) => {
      if (!sessionsApi) return;
      setPromptSession(null);
      setSessionId(chosen.id);
      if (chosen.log_source_id) {
        setSearchParams(
          (prev) => {
            const next = new URLSearchParams(prev);
            next.set(SESSION_PARAM, chosen.id);
            next.set('source_id', chosen.log_source_id as string);
            return next;
          },
          { replace: true },
        );
        setRestore('checking');
        return;
      }
      setRestore('checking');
      const epoch = restoreEpochRef.current;
      retryRestoreRef.current = () => void openPromptedRef.current(chosen);
      try {
        const saved = await sessionsApi.get(chosen.id);
        if (restoreEpochRef.current !== epoch) return;
        const snap = parseSnapshot(saved.state);
        if (snap) {
          applySnapshot(withLocalSamples(snap, saved.id), { hasDraft: false, identity: true });
          setRestoredRevision(saved.revision);
        }
      } catch (err) {
        if (restoreEpochRef.current !== epoch) return;
        if (isGone(err)) giveUpRestore(RESTORE_FAILED_NOTE);
        else failRestore('error');
        return;
      }
      if (restoreEpochRef.current === epoch) finishRestore();
    },
    [applySnapshot, failRestore, finishRestore, giveUpRestore, sessionsApi, setSearchParams],
  );
  openPromptedRef.current = openPrompted;

  const resumePrompted = useCallback(async () => {
    if (promptSession) await openPrompted(promptSession);
  }, [openPrompted, promptSession]);

  // URL sync for ?session=, ?source_id=, ?stage=
  useEffect(() => {
    const want: Array<[string, string]> = [];
    if (sessionId && restore === 'ready') want.push([SESSION_PARAM, sessionId]);
    const pendingResume = Boolean(resumeSourceId && resumedRef.current !== resumeSourceId);
    if (draftId && activeRank >= LINEAR_ORDER.indexOf(2) && !pendingResume) {
      want.push(['source_id', draftId], ['stage', STEP_STAGE[activeStep]]);
    }
    const writesStage = want.some(([key]) => key === 'stage');
    const dropHint = writesStage && searchParams.has(STAGE_HINT_PARAM);
    if (!dropHint && want.every(([key, value]) => searchParams.get(key) === value)) return;
    if (want.some(([key]) => key === 'source_id')) resumedRef.current = draftId;
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        for (const [key, value] of want) next.set(key, value);
        if (writesStage) next.delete(STAGE_HINT_PARAM);
        return next;
      },
      { replace: true },
    );
  }, [activeRank, activeStep, draftId, restore, resumeSourceId, searchParams, sessionId, setSearchParams]);

  // ------------ Autosave ------------
  const snapshot = useMemo((): AddFeedSnapshot => {
    const samples = trimSamples(sampleText);
    return {
      v: SNAPSHOT_VERSION,
      activeStep,
      revealedStep,
      catalogType,
      feedId,
      name,
      nameTouched: nameTouched.current,
      identifierTouched: identifierTouched.current,
      extraMatchValues: extraMatchValues.current,
      nsPrefix,
      nsSuffix,
      category,
      vendor,
      product,
      description,
      transport,
      protocol,
      otlpSignal,
      sourceConfigId,
      entryPath,
      sampleText: samples.text,
      samplesTrimmed: samples.trimmed,
      vrl,
      timezone,
      persistedSourceType,
      repositoryDeployed,
      draftId,
      repairInterrupted: repair.status === 'running' || repairNotice !== null,
      beforeRepairVrl: repair.status === 'running' ? repair.beforeVrl : repairNotice,
    };
  }, [
    activeStep,
    catalogType,
    category,
    description,
    draftId,
    entryPath,
    feedId,
    name,
    nsPrefix,
    nsSuffix,
    otlpSignal,
    persistedSourceType,
    product,
    protocol,
    repair,
    repairNotice,
    repositoryDeployed,
    revealedStep,
    sampleText,
    sourceConfigId,
    timezone,
    transport,
    vendor,
    vrl,
  ]);
  const onNewSessionId = useCallback((id: string) => setSessionId(id), []);
  const autosave = useAddFeedAutosave({
    enabled: canSaveProgress && restore === 'ready' && !deploying && !isQuickMode,
    snapshot,
    sessionId,
    onSessionId: onNewSessionId,
    initialRevision: restoredRevision,
    restoreKey,
  });
  discardSessionRef.current = autosave.discard;
  unsavedCheckRef.current = autosave.hasUnsavedChanges;
  progressSavedRef.current = canSaveProgress && autosave.status === 'saved' && !autosave.hasUnsavedChanges();

  // ------------ Start over ------------
  type StartOverTarget = { sessionId: string | null; draftId: string | null; draftName: string; fromPrompt: boolean };
  const [startOverTarget, setStartOverTarget] = useState<StartOverTarget | null>(null);
  const [deleteDraftToo, setDeleteDraftToo] = useState(false);
  const [startingOver, setStartingOver] = useState(false);
  const askStartOver = useCallback((target: StartOverTarget) => {
    setDeleteDraftToo(false);
    setStartOverTarget(target);
  }, []);

  const confirmStartOver = useCallback(async () => {
    const target = startOverTarget;
    if (!target) return;
    setStartingOver(true);
    try {
      if (target.fromPrompt) {
        if (target.sessionId && sessionsApi) await sessionsApi.discard(target.sessionId).catch(() => undefined);
        if (target.sessionId) forgetLocalSamples(target.sessionId);
        void queryClient.invalidateQueries({ queryKey: ADD_FEED_SESSIONS_QUERY_KEY });
      } else {
        await autosave.discard();
      }
      if (deleteDraftToo && target.draftId) {
        try {
          // It may have been published since (another tab, a teammate).
          const status = await api.logSourceConnect.getStatus(target.draftId);
          if (status.lifecycle_status !== 'draft' || status.deployed) {
            throw new Error('This source is published now, so it was kept. You can delete it from Log Sources.');
          }
          await api.deleteLogSource(target.draftId);
          void queryClient.invalidateQueries({ queryKey: ['add-data', 'log-sources'] });
        } catch (err) {
          toast({
            title: 'Could not delete the draft source',
            description: err instanceof Error ? err.message : 'It is still in Log Sources.',
            variant: 'destructive',
          });
        }
      }
    } finally {
      setStartingOver(false);
      setStartOverTarget(null);
    }
    if (target.fromPrompt) {
      setPromptSession(null);
      finishRestore();
    } else {
      onStartOver();
    }
  }, [autosave, deleteDraftToo, finishRestore, onStartOver, queryClient, sessionsApi, startOverTarget, toast]);

  const onGateAction = useCallback(
    (action: GateAction) => {
      if (action === 'step1') goToStep(6, 'bak');
      else if (action === 'connect') goToStep(transport === 'push' || (isNativeCloudPull && !repositorySource) ? 2 : 5, 'bak');
      else if (action === 'step2') goToStep(3, 'bak');
      else void testNow(vrl, testSamples);
    },
    [goToStep, isNativeCloudPull, repositorySource, testNow, testSamples, transport, vrl],
  );

  const handleConnectReviewParser = useCallback(
    (handoff: FirstEventAutoParseHandoff) => {
      if (handoff.samples.length > 0) {
        receivedAutoLoaded.current = true;
        setSampleText(handoff.samples.join('\n'));
        setEntryPath('paste');
      }
      if (handoff.vrl) setVrl(handoff.vrl);
      if (handoff.forgeResult) setForgeResult(handoff.forgeResult);
      setRevealedStep((prev) => Math.max(prev, LINEAR_ORDER.indexOf(3)));
      goToStep(3, 'fwd');
    },
    [goToStep],
  );

  const handleConnectFinishToSearch = useCallback(
    (searchHref: string) => {
      void queryClient.invalidateQueries({ queryKey: CONNECT_STATUS_QUERY_KEY });
      void queryClient.invalidateQueries({ queryKey: ['add-data', 'log-sources'] });
      navigate(searchHref);
    },
    [navigate, queryClient],
  );

  const handleQuickFinishInVrlEditor = useCallback(
    (handoff: QuickConnectVrlHandoff) => {
      draftIdRef.current = handoff.sourceId;
      resumedSourceDeployedRef.current = false;
      setDraftId(handoff.sourceId);
      resumedRef.current = handoff.sourceId;
      nameTouched.current = true;
      identifierTouched.current = true;
      setCatalogType('custom');
      setName(handoff.name);
      setFeedId(handoff.slug);
      setTransport('push');
      if (handoff.transport !== 'syslog_vector') {
        setProtocol(handoff.transport);
      }
      if (handoff.samples.length > 0) {
        receivedAutoLoaded.current = true;
        setSampleText(handoff.samples.join('\n'));
        setEntryPath('paste');
      }
      if (handoff.vrl) setVrl(handoff.vrl);
      setForgeResult(handoff.forgeResult);
      if (handoff.credentialIssued) {
        setCredentialIssued(true);
        setTokenSaved(true);
      }
      setRevealedStep(LINEAR_ORDER.indexOf(3));
      goToStep(3, 'fwd');
      setSearchParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          next.delete('mode');
          next.set('source_id', handoff.sourceId);
          next.set('stage', 'parse');
          return next;
        },
        { replace: true },
      );
    },
    [goToStep, setSearchParams],
  );

  // ------------ WizardShell stepper & footer ------------
  const issueSource: AddDataSource | null =
    draftId && feedId
      ? {
          slug: feedId,
          protocols: [...DIRECT_PROTOCOLS],
          enrolled: true,
          events24h: connectDetail.data?.events_24h,
          lastEventAt: connectDetail.data?.last_seen ?? null,
        }
      : null;
  const needsParserWork = !repositorySource;
  const finishHref = `/ingestion/log-sources${draftId ? `?highlight=${encodeURIComponent(draftId)}` : ''}`;
  const parseWide = !isQuickMode && activeStep === 3 && needsParserWork;

  const activeStageId = stepToStageId(activeStep);
  const activeStageIdx = WIZARD_STAGE_ORDER.indexOf(activeStageId);
  const connectReceiving =
    connectPanelSearchable || connectStage === 'receiving' || (connectStage === 'none' && receivedEvents > 0);
  const connectAnsweredLabel =
    connectReceiving || credentialIssued || connectPanelForgeReady
      ? 'Connected'
      : transport === 'pull' && sourceConfig
        ? sourceConfig.name
        : WIZARD_PROTOCOL_LABEL[protocol];

  const wizardSteps: WizardStepItem[] = useMemo(
    () => [
      {
        id: 'source',
        label: 'Source',
        answeredLabel: name || feedId || undefined,
        completed: activeStageIdx > 0,
        disabled: connectionLocked || activeStageIdx <= 0,
      },
      {
        id: 'connect',
        label: 'Connect',
        answeredLabel: connectAnsweredLabel,
        completed: activeStageIdx > 1,
        disabled: activeStageIdx <= 1,
      },
      {
        id: 'parse',
        label: 'Parse',
        answeredLabel: repositorySource ? 'Library parser' : 'Parsed',
        completed: activeStageIdx > 2,
        disabled: !needsParserWork || activeStageIdx <= 2,
      },
      {
        id: 'review',
        label: 'Review',
        completed: false,
        disabled: true,
      },
    ],
    [activeStageIdx, connectAnsweredLabel, connectionLocked, feedId, name, needsParserWork, repositorySource],
  );

  const handleStepSelect = useCallback(
    (stepId: string) => {
      if (stepId === 'source' && !connectionLocked) {
        goToStep(1, 'bak');
      } else if (stepId === 'connect') {
        goToStep(transport === 'push' || (isNativeCloudPull && !repositorySource) ? 2 : 5, 'bak');
      } else if (stepId === 'parse' && needsParserWork) {
        goToStep(3, 'bak');
      }
    },
    [connectionLocked, goToStep, isNativeCloudPull, needsParserWork, repositorySource, transport],
  );

  const handleCancel = useCallback(() => {
    if (credentialBusy) return;
    if (!credentialIssued || tokenSaved || window.confirm('The token is shown once. Leave without copying it?')) {
      navigate('/ingestion/log-sources');
    }
  }, [credentialBusy, credentialIssued, navigate, tokenSaved]);

  const panelOwnsConnectActions =
    (connectPanelSearchable || connectPanelForgeReady) &&
    Boolean((isNativeCloudPull || endpointQuery.data) && issueSource && draftId);
  const connectCanFinish = isNativeCloudPull || tokenSaved || !isTokenPushProtocol(protocol);
  const handleConnectFinish = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: CONNECT_STATUS_QUERY_KEY });
    if (needsParserWork) navigate(finishHref);
    else void discardSessionRef.current().finally(() => navigate(finishHref));
  }, [finishHref, navigate, needsParserWork, queryClient]);
  const handleConnectSkip = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: CONNECT_STATUS_QUERY_KEY });
    navigate(finishHref);
  }, [finishHref, navigate, queryClient]);

  const stageFooter = useMemo(() => {
    if (isQuickMode || restore !== 'ready') return undefined;

    if (activeStep === 1) {
      const ok = Boolean(name && feedId);
      return (
        <WizardFooterBar
          note={feedId ? `metadata.log_source=${feedId}` : undefined}
          nextTestId="source-continue"
          nextDisabled={!ok}
          onNext={() => goToStep(6, 'fwd')}
          nextLabel={
            <>
              Continue to details
              <ArrowRight className="w-3.5 h-3.5" strokeWidth={1.5} aria-hidden="true" />
            </>
          }
        />
      );
    }

    if (activeStep === 6) {
      const ok = Boolean(feedId && name && !systemSource(feedId));
      return (
        <WizardFooterBar
          onBack={() => goToStep(1, 'bak')}
          backDisabled={connectionLocked}
          note={feedId ? `metadata.log_source=${feedId}` : undefined}
          nextTestId="details-continue"
          nextDisabled={!ok}
          onNext={() => goToStep(5, 'fwd')}
          nextLabel={
            <>
              Continue to connect
              <ArrowRight className="w-3.5 h-3.5" strokeWidth={1.5} aria-hidden="true" />
            </>
          }
        />
      );
    }

    if (activeStep === 5) {
      const nextText =
        transport === 'push'
          ? 'Continue to connect'
          : sourceConfig && isPullConfigType(sourceConfig.config_type) && !repositorySource
            ? 'Continue to pull & auto-parse'
            : 'Continue to sample & parse';
      return (
        <WizardFooterBar
          onBack={() => goToStep(6, 'bak')}
          backDisabled={connectionLocked || preparing || ensuringDraft}
          extraLeft={
            transport === 'push' ? (
              <TooltipProvider delayDuration={200}>
                <div className="hidden sm:inline-flex items-center gap-1.5 text-[11.5px] text-muted-foreground">
                  <span>What happens next</span>
                  <InfoTip
                    label="How push delivery works"
                    side="top"
                    align="start"
                    contentClassName="max-w-[320px]"
                  >
                    {isTokenPushProtocol(protocol)
                      ? 'Continue creates the source (a draft until its parser is published). The token you issue next decides the source: events sent with it land here whatever source type the sender declares, and are searchable before the parser exists.'
                      : `Continue creates the draft source and gives you copy-paste ${WIZARD_PROTOCOL_LABEL[protocol]} config + live arrival & auto-parse monitoring (no HTTP ingest token required).`}
                  </InfoTip>
                </div>
              </TooltipProvider>
            ) : undefined
          }
          nextTestId="transport-continue"
          nextDisabled={preparing || ensuringDraft || !transportOk || !feedId}
          onNext={() => void prepareConnection()}
          nextLabel={
            <>
              {(preparing || ensuringDraft) && <RefreshCw className="w-3.5 h-3.5 animate-spin" strokeWidth={1.5} />}
              {nextText}
              <ArrowRight className="w-3.5 h-3.5" strokeWidth={1.5} aria-hidden="true" />
            </>
          }
        />
      );
    }

    if (activeStep === 2) {
      if (panelOwnsConnectActions) {
        if (!connectCanFinish && connectionLocked) {
          return (
            <WizardFooterBar
              extraRight={
                <span className="text-[11.5px] text-muted-foreground" data-testid="connect-finish-hint">
                  Confirm you saved the token above before leaving. It is shown only once.
                </span>
              }
            />
          );
        }
        if (!connectionLocked) {
          return <WizardFooterBar onBack={() => goToStep(5, 'bak')} />;
        }
        return undefined;
      }

      const skipOffered = !connectCanFinish && !connectionLocked;
      return (
        <WizardFooterBar
          onBack={() => goToStep(5, 'bak')}
          backDisabled={connectionLocked}
          extraLeft={
            <Link
              to={isNativeCloudPull ? CLOUD_PULL_PATH : INGEST_CREDENTIALS_PATH}
              target="_blank"
              rel="noopener noreferrer"
              className="hidden sm:inline text-[11.5px] text-primary hover:underline"
            >
              {isNativeCloudPull ? 'Manage Cloud pull' : 'Log Sources → Credentials'}
            </Link>
          }
          extraRight={
            <>
              {skipOffered && (
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  className="min-h-[40px] px-3 text-[12.5px]"
                  onClick={handleConnectSkip}
                  data-testid="connect-skip"
                  title="The source is saved. You can create a token later under Log Sources → Credentials."
                >
                  Skip for now
                </Button>
              )}
              {!connectCanFinish && connectionLocked && (
                <span className="text-[11.5px] text-muted-foreground" data-testid="connect-finish-hint">
                  Wait for the token, then confirm you saved it to finish. It is shown only once.
                </span>
              )}
              {needsParserWork && (
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  className="min-h-[40px] px-4 text-[13px] font-medium"
                  onClick={handleConnectFinish}
                  disabled={!connectCanFinish}
                  data-testid="connect-finish"
                >
                  Finish
                </Button>
              )}
            </>
          }
          nextTestId={needsParserWork ? 'connect-continue' : 'connect-finish'}
          nextVariant={needsParserWork ? (connectReceiving ? 'default' : 'outline') : 'default'}
          nextDisabled={needsParserWork ? false : !connectCanFinish}
          nextTitle={
            needsParserWork && !connectReceiving
              ? 'Skip waiting for live events and paste sample logs manually.'
              : undefined
          }
          onNext={needsParserWork ? goParse : handleConnectFinish}
          nextLabel={
            needsParserWork ? (
              <>
                {connectReceiving ? 'Continue to sample & parse' : 'Skip live wait, paste samples'}
                <ArrowRight className="w-3.5 h-3.5" strokeWidth={1.5} aria-hidden="true" />
              </>
            ) : (
              'Finish'
            )
          }
        />
      );
    }

    if (activeStep === 3) {
      const hasParseErrors = errors > 0 && entryPath !== 'manual';
      return (
        <WizardFooterBar
          onBack={() => goToStep(transport === 'push' || (isNativeCloudPull && !repositorySource) ? 2 : 5, 'bak')}
          extraLeft={
            <MetaRow className="hidden md:flex gap-x-3 text-[11.5px]">
              {honestTestSummary.total > 0 ? (
                <>
                  <span
                    className={
                      honestTestSummary.errored > 0
                        ? 'text-destructive'
                        : honestTestSummary.fallback > 0
                          ? 'text-warning'
                          : 'text-success'
                    }
                  >
                    <span className="font-mono tabular-nums">
                      {honestTestSummary.matched}/{honestTestSummary.total}
                    </span>{' '}
                    matched
                  </span>
                  {honestTestSummary.fallback > 0 && (
                    <span className="text-warning">
                      <span className="font-mono tabular-nums">{honestTestSummary.fallback}</span> no rule
                    </span>
                  )}
                  {honestTestSummary.errored > 0 && (
                    <span className="text-destructive">
                      <span className="font-mono tabular-nums">{honestTestSummary.errored}</span> failed
                    </span>
                  )}
                </>
              ) : (
                <span className="text-muted-foreground">0 samples tested</span>
              )}
              <span className={errors > 0 ? 'text-destructive' : 'text-muted-foreground'}>
                <span className="font-mono tabular-nums">{errors}</span> err
              </span>
              <span className={warningsCount > 0 ? 'text-warning' : 'text-muted-foreground'}>
                <span className="font-mono tabular-nums">{warningsCount}</span> warn
              </span>
            </MetaRow>
          }
          extraRight={
            <>
              <TimezonePicker value={timezone} onChange={setTimezone} placement="up" />
              {hasParseErrors && (
                <span
                  className="hidden lg:inline text-[11px] text-muted-foreground max-w-[260px]"
                  data-testid="parse-continue-hint"
                >
                  The parser has errors. You can go on and save a draft; publishing waits until they are fixed.
                </span>
              )}
            </>
          }
          nextTestId="parse-continue"
          nextVariant={hasParseErrors ? 'outline' : 'default'}
          onNext={() => goToStep(4, 'fwd')}
          nextLabel={
            <>
              {hasParseErrors ? 'Continue anyway to review' : 'Continue to review'}
              <ArrowRight className="w-3.5 h-3.5" strokeWidth={1.5} aria-hidden="true" />
            </>
          }
        />
      );
    }

    // activeStep === 4 (Review)
    return (
      <WizardFooterBar
        onBack={() => goToStep(needsParserWork ? 3 : transport === 'push' ? 2 : 5, 'bak')}
        backDisabled={deploying}
        note={
          transport === 'push'
            ? 'Publishes the parser; the source keeps receiving through its tokens.'
            : 'Creates the parser and routing rule, then deploys both.'
        }
        extraRight={
          <Button
            type="button"
            variant="outline"
            className="min-h-[40px] px-4 text-[13px] font-medium"
            onClick={() => void handleSaveDraft()}
            disabled={savingDraft || repairing}
          >
            {savingDraft ? 'Saving…' : 'Save draft'}
          </Button>
        }
        nextTestId="review-publish-btn"
        nextDisabled={!canDeploy || deploying}
        onNext={() => void handleDeploy()}
        nextLabel={
          <>
            <Zap className="w-3.5 h-3.5" strokeWidth={1.5} aria-hidden="true" />
            {deploying ? 'Publishing…' : 'Publish source'}
          </>
        }
      />
    );
  }, [
    activeStep,
    canDeploy,
    connectCanFinish,
    connectReceiving,
    connectionLocked,
    deploying,
    ensuringDraft,
    entryPath,
    errors,
    feedId,
    goParse,
    goToStep,
    handleConnectFinish,
    handleConnectSkip,
    handleDeploy,
    handleSaveDraft,
    honestTestSummary,
    isNativeCloudPull,
    isQuickMode,
    name,
    needsParserWork,
    panelOwnsConnectActions,
    prepareConnection,
    preparing,
    protocol,
    repairing,
    repositorySource,
    restore,
    savingDraft,
    sourceConfig,
    timezone,
    transport,
    transportOk,
    warningsCount,
  ]);

  const headerMeta =
    canSaveProgress && restore === 'ready' && !isQuickMode && autosave.status !== 'idle' ? (
      <SaveIndicator status={autosave.status} />
    ) : isQuickMode && quickSummary?.slug ? (
      <span className="hidden md:inline font-mono text-[11px] text-muted-foreground">{quickSummary.slug}</span>
    ) : undefined;

  const headerRight = (
    <div className="flex items-center gap-2">
      <div
        className="hidden sm:inline-flex items-center h-7 rounded-md border border-border bg-background p-0.5 shrink-0"
        role="group"
        aria-label="Onboarding mode"
        data-testid="add-feed-mode-toggle"
      >
        <button
          type="button"
          aria-pressed={isQuickMode}
          data-testid="mode-quick-btn"
          onClick={() => handleSetMode('quick')}
          className={cn(
            'h-[22px] px-2 rounded-[4px] text-[11px] font-medium transition-colors whitespace-nowrap',
            isQuickMode ? 'bg-primary/15 text-primary' : 'text-muted-foreground hover:text-foreground',
          )}
        >
          Quick connect
        </button>
        <button
          type="button"
          aria-pressed={!isQuickMode}
          data-testid="mode-wizard-btn"
          onClick={() => handleSetMode('wizard')}
          className={cn(
            'h-[22px] px-2 rounded-[4px] text-[11px] font-medium transition-colors whitespace-nowrap',
            !isQuickMode ? 'bg-primary/15 text-primary' : 'text-muted-foreground hover:text-foreground',
          )}
        >
          Full wizard
        </button>
      </div>

      {!isQuickMode && restore === 'ready' && canSaveProgress && (sessionId || draftId) && (
        <button
          type="button"
          disabled={credentialBusy || deploying}
          data-testid="add-feed-start-over"
          onClick={() =>
            askStartOver({
              sessionId,
              draftId: draftId && draftId === unpublishedId && !repositorySource ? draftId : null,
              draftName: name || feedId,
              fromPrompt: false,
            })
          }
          className="min-h-[36px] px-2 rounded-md text-[12px] font-medium text-muted-foreground hover:bg-muted/50 hover:text-foreground disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring whitespace-nowrap"
        >
          Start over
        </button>
      )}

      <button
        type="button"
        disabled={credentialBusy}
        title={credentialBusy ? 'Wait for the token to finish' : undefined}
        data-testid="add-feed-cancel"
        onClick={handleCancel}
        className="min-h-[36px] px-2 rounded-md text-[12.5px] font-medium text-muted-foreground hover:bg-muted/50 hover:text-foreground disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring whitespace-nowrap"
      >
        Cancel
      </button>
    </div>
  );

  return (
    <>
      <WizardShell
        title="Add log source"
        steps={wizardSteps}
        activeStepId={activeStageId}
        onStepSelect={handleStepSelect}
        hideSteps={isQuickMode || restore !== 'ready'}
        headerMeta={headerMeta}
        headerRight={headerRight}
        motionDirection={motionDirection}
        motionKey={isQuickMode ? 'quick' : restore !== 'ready' ? `restore-${restore}` : String(activeStep)}
        contentScrollRef={contentScrollRef}
        footer={stageFooter}
        dataTestId={isQuickMode ? 'add-feed-quick' : 'add-feed-linear'}
      >
        {isQuickMode ? (
          <div className="w-full px-4 sm:px-6 lg:px-8 py-5">
            <QuickConnectFlow
              endpoint={endpointQuery.data}
              endpointError={endpointQuery.error}
              onSummaryChange={setQuickSummary}
              onUnsavedTokenChange={setQuickUnsavedToken}
              onFinishInVrlEditor={handleQuickFinishInVrlEditor}
            />
          </div>
        ) : (
          <div className={cn('flex-1 flex flex-col', parseWide && 'min-h-0')} data-parse-wide={parseWide || undefined}>
            {restore === 'checking' && (
              <div
                className="w-full px-4 sm:px-6 lg:px-8 py-10 text-[13px] text-muted-foreground"
                role="status"
                data-testid="add-feed-restoring"
              >
                Checking for saved progress…
              </div>
            )}

            {restore === 'prompt' && promptSession && (
              <div className="w-full px-4 sm:px-6 lg:px-8 pt-6 pb-8">
                <div className="max-w-[680px]">
                  <ResumePrompt
                    session={promptSession}
                    onResume={() => void resumePrompted()}
                    onStartOver={() =>
                      askStartOver({
                        sessionId: promptSession.id,
                        draftId:
                          promptSession.log_source_id && promptSession.log_source_lifecycle_status === 'draft'
                            ? promptSession.log_source_id
                            : null,
                        draftName: promptSession.log_source_name ?? promptSession.title,
                        fromPrompt: true,
                      })
                    }
                  />
                </div>
              </div>
            )}

            {autosave.status === 'source_gone' && (
              <div className="w-full px-4 sm:px-6 lg:px-8 pt-4">
                <div
                  className="rounded-md border border-warning/40 bg-warning/[0.06] px-3.5 py-2.5 text-[12px]"
                  role="alert"
                  data-testid="add-feed-source-gone"
                >
                  <span className="text-foreground">This source was deleted. </span>
                  <span className="text-muted-foreground">
                    Your progress here can no longer be saved. Start over to set it up again.
                  </span>
                </div>
              </div>
            )}

            {restore === 'failed' && (
              <div className="w-full px-4 sm:px-6 lg:px-8 pt-6 pb-8">
                <div
                  className="max-w-[720px] rounded-md border border-warning/40 bg-warning/[0.06] px-4 py-3.5 text-[12.5px] flex items-center gap-3 flex-wrap"
                  role="alert"
                  data-testid="add-feed-restore-failed"
                >
                  <span className="flex-1 min-w-0">
                    <span className="text-foreground">
                      {restoreFailure === 'timeout'
                        ? 'Loading your saved setup is taking too long. '
                        : 'We could not load your saved setup right now. '}
                    </span>
                    <span className="text-muted-foreground">Your progress is still saved.</span>
                  </span>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-7 text-[11.5px]"
                    onClick={retryRestore}
                    data-testid="add-feed-restore-retry"
                  >
                    Try again
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-7 text-[11.5px]"
                    onClick={() => giveUpRestore(null)}
                    data-testid="add-feed-restore-fresh"
                  >
                    Start fresh
                  </Button>
                </div>
              </div>
            )}

            {restore === 'ready' && restoreNote && (
              <div className="w-full px-4 sm:px-6 lg:px-8 pt-4">
                <div
                  className="rounded-md border border-border bg-card/40 px-3.5 py-2 text-[12px] text-muted-foreground"
                  role="status"
                  data-testid="add-feed-restore-note"
                >
                  {restoreNote}
                </div>
              </div>
            )}

            {restore === 'ready' && activeStep === 1 && (
              <AddFeedSourcePicker
                headingRef={headingRef}
                onContinue={() => goToStep(6, 'fwd')}
                catalogType={catalogType}
                chooseCatalog={chooseCatalog}
                tenantSources={registryQuery.data ?? []}
                name={name}
                setName={(v) => {
                  nameTouched.current = true;
                  setName(v);
                  if (!identifierTouched.current) {
                    const slug = sanitizeFeedId(v);
                    setFeedId(systemSource(slug) ? `custom_${slug}` : slug);
                  }
                }}
                feedId={feedId}
              />
            )}

            {restore === 'ready' && activeStep === 6 && (
              <AddFeedDetailsStage
                headingRef={headingRef}
                onContinue={() => goToStep(5, 'fwd')}
                searchSourceField={searchSourceField}
                feedId={feedId}
                setFeedId={(v) => {
                  identifierTouched.current = true;
                  const slug = sanitizeFeedId(v);
                  setFeedId(systemSource(slug) ? `custom_${slug}` : slug);
                }}
                name={name}
                vendor={vendor}
                setVendor={setVendor}
                product={product}
                setProduct={setProduct}
                category={category}
                setCategory={setCategory}
                description={description}
                setDescription={setDescription}
                nsPrefix={nsPrefix}
                setNsPrefix={setNsPrefix}
                nsSuffix={nsSuffix}
                setNsSuffix={setNsSuffix}
                existingDraft={Boolean(draftId)}
              />
            )}

            {restore === 'ready' && activeStep === 5 && (
              <AddFeedTransportStage
                headingRef={headingRef}
                sourceName={name}
                transport={transport}
                setTransport={setTransport}
                protocol={protocol}
                setProtocol={setProtocol}
                otlpSignal={otlpSignal}
                setOtlpSignal={setOtlpSignal}
                sourceConfigs={sourceConfigs}
                loadingConfigs={loadingConfigs}
                sourceConfigId={sourceConfigId}
                setSourceConfigId={setSourceConfigId}
                otherTargets={otherTargets}
                onUseTarget={(target) => {
                  identifierTouched.current = true;
                  setFeedId(target);
                }}
                feedId={feedId}
                defaultPullName={name || feedId}
                isLibrarySource={repositorySource}
                canCreatePull={hasPermission('source_configs:create')}
                onCreatedPullSource={(result) => {
                  setSourceConfigs((prev) => {
                    const exists = prev.some((c) => c.id === result.sourceConfig.id);
                    return exists
                      ? prev.map((c) =>
                          c.id === result.sourceConfig.id ? (result.sourceConfig as SourceConfigWithEvents) : c,
                        )
                      : [result.sourceConfig as SourceConfigWithEvents, ...prev];
                  });
                  setSourceConfigId(result.sourceConfig.id);
                  if (result.samples.length > 0) {
                    setPulledSamples(result.samples);
                    setSampleText(result.samples.join('\n'));
                    setEntryPath('paste');
                  }
                }}
                onPulledSamples={(samples) => {
                  if (samples.length > 0) {
                    setPulledSamples(samples);
                    setSampleText(samples.join('\n'));
                    setEntryPath('paste');
                  }
                }}
                pairingFor={pairingFor}
                choicesLocked={transportChoiceLocked({
                  sourceExists: Boolean(draftId),
                  repositorySource,
                  persistedSourceType,
                })}
                prepareError={prepareError}
                onSkipPrepare={draftId ? skipPrepare : undefined}
              />
            )}

            {restore === 'ready' && activeStep === 2 && (
              <AddFeedConnectStage
                headingRef={headingRef}
                endpoint={endpointQuery.data}
                endpointError={endpointQuery.error}
                source={issueSource}
                sourceName={name}
                logSourceId={draftId ?? undefined}
                protocol={protocol}
                otlpSignal={otlpSignal}
                pullConfig={isNativeCloudPull ? sourceConfig : undefined}
                pullExistingRules={isNativeCloudPull ? existingRules : undefined}
                canEditPullConfig={Boolean(
                  isNativeCloudPull &&
                    sourceConfig &&
                    canEditSourceConfigs &&
                    (!sourceConfig.deployed || canDeploySourceConfigs) &&
                    (!sourceConfig.credential_id || canUseCredentials),
                )}
                onRebindPullDefault={isNativeCloudPull ? handleRebindPullDefault : undefined}
                initialPullSamples={isNativeCloudPull ? pulledSamples : undefined}
                searchField={searchSourceField}
                receivingNow={receivedEvents > 0}
                connectStage={connectStage}
                onStageChange={setConnectStage}
                onSearchableChange={setConnectPanelSearchable}
                onForgeReadyChange={setConnectPanelForgeReady}
                onBusyChange={setCredentialBusy}
                onTokenSaved={() => setTokenSaved(true)}
                onIssued={() => {
                  setCredentialIssued(true);
                  void queryClient.invalidateQueries({ queryKey: ['add-data', 'log-sources'] });
                }}
                onReviewParser={needsParserWork ? handleConnectReviewParser : undefined}
                onFinishToSearch={handleConnectFinishToSearch}
              />
            )}

            {restore === 'ready' && activeStep === 3 && needsParserWork && (
              <AddFeedParseStage
                headingRef={headingRef}
                canUseParserAi={canUseParserAi}
                entryPath={entryPath}
                setEntryPath={setEntryPath}
                sampleText={sampleText}
                setSampleText={handleUserSampleTextChange}
                sampleCount={sampleCount}
                vrl={vrl}
                setVrl={setVrl}
                genState={genState}
                genElapsedMs={genElapsedMs}
                genStatus={genStatus}
                onRegenerate={handleRegenerate}
                onCancelGenerate={handleCancelGenerate}
                forgingOcsf={forgingOcsf}
                promotingOcsf={promotingOcsf}
                forgeElapsedMs={forgeElapsedMs}
                forgeResult={forgeResult}
                onForgeOcsf={handleForgeOcsf}
                onOpenAgentBundle={() => setAgentBundleOpen(true)}
                onValidate={() => runValidate(true)}
                isValidating={isValidating}
                isTesting={isTesting}
                onRunTests={() => void checkNow(vrl)}
                sidePane={sidePane}
                setSidePane={setSidePane}
                diagReveal={diagReveal}
                feedId={feedId}
                sourceName={name}
                validation={validation}
                tests={tests}
                pivtMessage={pivtMessage}
                setPivtMessage={setPivtMessage}
                onSendPivt={sendPivtMessage}
                pivtPending={pivtPending}
                assist={{
                  suggestion: pivtSuggestion,
                  applySuggestion: () => void applyPivtSuggestion(),
                  applyCheck: pivtApplyCheck,
                  repair,
                  hasProblems: parserHasProblems,
                  onRepair: () => void startRepair(),
                  onCancelRepair: cancelRepair,
                  onUndoRepair: undoRepair,
                  onEditYourself: editRepairYourself,
                  canOpenAiSettings,
                  editorFocus,
                }}
                draftSaved={Boolean(draftId)}
                receivedEvents={receivedEvents}
                loadingReceived={loadingReceived}
                onLoadReceived={() => void loadReceivedSamples()}
                repairNotice={repairNotice}
                onUseBeforeRepair={() => {
                  if (repairNotice !== null) {
                    setVrl(repairNotice);
                    setRepairNotice(null);
                  }
                }}
                onKeepRepairAttempt={() => setRepairNotice(null)}
              />
            )}

            {restore === 'ready' && activeStep === 4 && (needsParserWork || transport === 'pull') && (
              <AddFeedReviewStage
                headingRef={headingRef}
                transport={transport}
                gate={deployGate}
                onGateAction={onGateAction}
                feedId={feedId}
                name={name}
                sourceConfig={sourceConfig}
                namespaceFull={namespaceFull}
                timezone={timezone}
                category={category}
                vendor={vendor}
                product={product}
                description={description}
                vrl={vrl}
                acceptWarnings={acceptWarnings}
                setAcceptWarnings={setAcceptWarnings}
                showConfigDeployNeeded={Boolean(
                  draftId && sourceConfig && libraryNeedsConfigDeploy(sourceConfig, repositorySource),
                )}
              />
            )}
          </div>
        )}
      </WizardShell>

      <ForgeAgentBundleSheet
        open={agentBundleOpen}
        onOpenChange={setAgentBundleOpen}
        logSourceSlug={feedId || 'custom_source'}
        sourceName={name}
        logSourceId={draftId}
        fingerprint={forgeResult?.fingerprint}
        ocsfVersion={forgeResult?.ocsf_version ?? '1.10.0'}
        samples={splitSamples(sampleText)}
        parserYaml={forgeResult?.parser_yaml}
        parserVrl={vrl || forgeResult?.vrl_code || forgeResult?.parser_vrl}
        verification={forgeResult?.verification}
        rejectionReason={forgeResult?.rejection_reason}
      />

      <ConfirmDialog
        open={startOverTarget !== null}
        onOpenChange={(open) => {
          if (!open && !startingOver) setStartOverTarget(null);
        }}
        title="Start over?"
        description="This clears the progress saved for this setup. You can't undo this."
        confirmLabel="Start over"
        variant="warning"
        loading={startingOver}
        onConfirm={() => void confirmStartOver()}
      >
        {startOverTarget?.draftId &&
          (canDeleteSources ? (
            <label
              className="flex items-start gap-2 text-[11.5px] text-foreground cursor-pointer"
              data-testid="start-over-delete-draft"
            >
              <Checkbox
                className="mt-0.5"
                checked={deleteDraftToo}
                onCheckedChange={(checked) => setDeleteDraftToo(checked === true)}
              />
              <span>
                Also delete the draft source <span className="font-mono">{startOverTarget.draftName}</span>. It was
                never published.
              </span>
            </label>
          ) : (
            <p className="text-[11.5px] text-muted-foreground">
              The draft source <span className="font-mono text-foreground">{startOverTarget.draftName}</span> stays in
              Log Sources.
            </p>
          ))}
      </ConfirmDialog>
    </>
  );
}

export default AddFeed;

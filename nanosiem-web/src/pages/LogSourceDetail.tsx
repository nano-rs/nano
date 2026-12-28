// SPDX-License-Identifier: AGPL-3.0-or-later

import { ReactNode, useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  ArrowLeft,
  Check,
  ChevronRight,
  Copy,
  Edit,
  GitCommit,
  History,
  MoreHorizontal,
  Power,
  Rocket,
  RotateCcw,
  Rss,
  Save,
  Upload,
  X,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';

import { Button } from '@/components/ui/button';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { Input } from '@/components/ui/input';
import { MetaRow } from '@/components/ui/page-header';
import { SectionLabel } from '@/components/ui/section-label';
import { StatusText } from '@/components/ui/status-text';
import { Textarea } from '@/components/ui/textarea';
import { Switch } from '@/components/ui/switch';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { Notice } from '@/components/ui/notice';
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from '@/components/ui/tooltip';

import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useDeployJob } from '@/hooks/use-deploy-job';
import { DeployJobProgress } from '@/components/log-sources/DeployJobProgress';
import { useBreadcrumbTitle } from '@/hooks/useBreadcrumbTitle';
import { useToast } from '@/hooks/use-toast';
import { useAuth } from '@/contexts/AuthContext';
import { definePivtAction, usePivtPage } from '@/contexts/pivt-page';
import {
  useDiscardLogSourceDraft,
  useDeployLogSource,
  useLogSource,
  useLogSourceDeployments,
  useLogSourceDraftStatus,
  useLogSourceHealth,
  useLogSourceVersions,
  usePublishLogSource,
  useToggleLogSource,
  useUndeployLogSource,
  useUpdateLogSource,
  useValidateLogSource,
  useValidateLogSourceVrl,
} from '@/hooks/use-api';

import { VrlEditor } from '@/components/editor';
import { VrlLine } from '@/components/editor/VrlHighlight';
import { useVrlHighlight } from '@/components/editor/use-vrl-highlight';
import { ResizablePanelGroup, ResizablePanel, ResizableHandle } from '@/components/ui/resizable';
import { useDefaultLayout } from 'react-resizable-panels';
import {
  deployDialogDescription,
  saveVrlDialogDescription,
} from '@/lib/log-source-deploy-copy';
import {
  effectiveSourceType,
  effectiveSourceTypes,
  hasLiveNonPassthroughParser,
} from '@/lib/log-source-lanes';
import { useVrlDraftGuard } from '@/hooks/use-vrl-draft-guard';
import { showInitialLoader } from '@/lib/detail-initial-loader';
import {
  ParserTestLab,
  type ParserTestLabContextSummary,
  type ParserTestLabTab,
} from '@/components/parser/ParserTestLab';
import { OcsfForgePanel } from '@/components/parser/OcsfForgePanel';
import {
  EMPTY_OCSF_GATE,
  OcsfAttestationBadge,
  OcsfGateFields,
  ocsfGateCanSubmit,
  ocsfGateNeeded,
  ocsfGateRequest,
  type OcsfGateDraft,
} from '@/components/log-sources/OcsfGate';
import type { CollectorError } from '@/lib/api';

import { api, ApiClientError } from '@/lib/api';
import {
  isBackparseJobActive,
  logSourceBackparseQueryKey,
  type BackparseJobSnapshot,
} from '@/lib/api/parsers-forge';
import { toastDeployResult } from '@/lib/deploy-delivery';
import type {
  LogSource,
  LogSourceDeployment,
  LogSourceWithDraftStatus,
  LogSourceVersion,
  SourceConfiguration,
  UpdateLogSource,
} from '@/lib/api';
import { formatRelativeCompact, formatUTCCompact } from '@/lib/date-utils';
import { SOURCE_TYPE_LABELS } from '@/lib/log-source-transports';
import { SourceWritersCard } from '@/components/add-data/SourceWritersCard';
import { LogSourceDelivery } from '@/components/log-sources/LogSourceDelivery';
import { LogSourceHealthPanel } from '@/components/log-sources/LogSourceHealthChart';
import { SourceDeliveryStrip } from '@/components/log-sources/SourceDeliveryStrip';
import { SourceHealthAlertsPanel } from '@/components/log-sources/SourceHealthAlertsPanel';
import { SourceLatestEventsCard } from '@/components/log-sources/SourceLatestEventsCard';
import {
  connectDetailQueryKey,
  type LogSourceConnectDetail,
} from '@/lib/api/log-source-connect';
import { PublishDraftButton, SAVE_DRAFT_TOOLTIP } from '@/components/log-sources/PublishDraftButton';
import type {
  LogSourceHealth,
  LogSourceVrlValidationResult,
  OcsfAttestationStatus,
} from '@/lib/api/types';
import { cn } from '@/lib/utils';
import { nplFieldEquals } from '@/lib/npl-quote';
import { fallbackRate, fallbackWarns, formatShare } from '@/lib/parse-health';
import { isRawPassThroughVrl } from '@/lib/log-source-pivt-context';
import { extractRawLogSample } from '@/lib/raw-log-sample';
import { useQuery } from '@tanstack/react-query';
import { vrlErrorToastDescription } from '@/lib/vrl-error-toast';
import { TimezonePicker } from '@/components/log-sources/TimezonePicker';
import { DEFAULT_SOURCE_TIMEZONE, SOURCE_TIMEZONE_HELP, timezoneDisplay } from '@/lib/source-timezones';
import { Term } from '@/components/ui/term';

const CONFIG_TYPE_TO_SOURCE_TYPE: Record<string, string> = {
  http: 'routed',
  vector: 'vector',
  kafka: 'kafka',
  aws_s3: 'aws_s3',
  gcp_pubsub: 'gcp_pubsub',
  azure_event_hubs: 'azure_event_hubs',
  splunk_hec: 'splunk_hec',
};

const CATEGORY_OPTIONS = [
  { value: 'network', label: 'Network' },
  { value: 'endpoint', label: 'Endpoint' },
  { value: 'cloud', label: 'Cloud' },
  { value: 'application', label: 'Application' },
  { value: 'security', label: 'Security' },
  { value: 'system', label: 'System' },
];

const TAB_IDS = ['overview', 'forge', 'vrl', 'config', 'extension', 'deployments', 'versions'] as const;
type TabId = (typeof TAB_IDS)[number];
function isTabId(value: string | null): value is TabId {
  return value !== null && (TAB_IDS as readonly string[]).includes(value);
}

export { effectiveSourceType, effectiveSourceTypes };

type ValidationResult = LogSourceVrlValidationResult | null;

export function LogSourceDetail() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const { hasPermission } = useAuth();
  const [searchParams, setSearchParams] = useSearchParams();

  const { data: logSource, loading, refetch } = useLogSource(id);
  // NAN-6107: Search links always scope on canonical `metadata.log_source` (never `*_ocsf`).
  const searchSourceField = 'metadata.log_source';
  useDocumentTitle(logSource?.name || 'Log Source', [logSource?.id]);
  useBreadcrumbTitle(logSource?.name);

  const { data: deployments, refetch: refetchDeployments } = useLogSourceDeployments(id);
  const { data: health, refetch: refetchHealth } = useLogSourceHealth(id);
  const { data: draftStatus, refetch: refetchDraftStatus } = useLogSourceDraftStatus(id);
  const { data: versions, refetch: refetchVersions } = useLogSourceVersions(id);
  const { data: connectDetail } = useQuery<LogSourceConnectDetail>({
    queryKey: connectDetailQueryKey(id ?? ''),
    queryFn: () => api.logSourceConnect.getStatus(id!),
    enabled: Boolean(id),
    staleTime: 30_000,
    retry: 0,
  });

  const { mutate: updateLogSource, loading: updating } = useUpdateLogSource();
  const { mutate: toggleLogSource } = useToggleLogSource();
  const { mutate: validateLogSource, loading: validating } = useValidateLogSource();
  const { mutate: validateVrl, loading: validatingVrl } = useValidateLogSourceVrl();
  const isValidating = validating || validatingVrl;
  const { mutate: deployLogSource, loading: deploying } = useDeployLogSource();
  const { mutate: undeployLogSource, loading: undeploying } = useUndeployLogSource();
  const { mutate: publishLogSource, loading: publishing } = usePublishLogSource();
  // NAN-5132: the running (or just finished) deploy job for this source.
  const deployJob = useDeployJob(id);
  const { mutate: discardDraft, loading: discarding } = useDiscardLogSourceDraft();

  // Deployed source-config list (used by the Configuration tab's source-type dropdown)
  const { data: deployedConfigs } = useQuery<SourceConfiguration[]>({
    queryKey: ['source-configs-deployed'],
    queryFn: () => api.listSourceConfigs({ deployed: true }),
    staleTime: 60_000,
  });

  // NAN-6107: historical slow-lane back-parse status (nanostore deployments).
  const [startingBackparse, setStartingBackparse] = useState(false);
  const [cancellingBackparse, setCancellingBackparse] = useState(false);
  const [updatingAutoHeal, setUpdatingAutoHeal] = useState(false);
  const { data: backparseStatus } = useQuery<BackparseJobSnapshot | null>({
    queryKey: logSourceBackparseQueryKey(id ?? ''),
    enabled: Boolean(id && logSource?.deployed),
    retry: false,
    queryFn: async () => {
      try {
        return await api.logSourceBackparse.getStatus(id!);
      } catch (err) {
        // ClickHouse deployments without nanostore return 404/503 — hide cleanly.
        if (err instanceof ApiClientError && (err.status === 404 || err.status === 503)) {
          return null;
        }
        throw err;
      }
    },
    refetchInterval: (query) =>
      isBackparseJobActive(query.state.data?.status) ? 3000 : false,
  });

  const availableSourceTypes = useMemo(() => {
    if (!deployedConfigs?.length) return [];
    const seen = new Set<string>();
    return deployedConfigs
      .filter((c) => {
        if (seen.has(c.config_type)) return false;
        seen.add(c.config_type);
        return true;
      })
      .map((c) => ({
        value: CONFIG_TYPE_TO_SOURCE_TYPE[c.config_type] ?? c.config_type,
        label: SOURCE_TYPE_LABELS[c.config_type] ?? c.config_type,
      }));
  }, [deployedConfigs]);

  // Tab state (persisted in URL so deep-links survive refresh).
  // The legacy `test` tab folded into `vrl` — alias it on read.
  const rawTab = searchParams.get('tab') || 'overview';
  const aliased: TabId = rawTab === 'test' ? 'vrl' : isTabId(rawTab) ? rawTab : 'overview';
  const [activeTab, setActiveTabState] = useState<TabId>(aliased);
  useEffect(() => {
    setActiveTabState(aliased);
  }, [aliased]);
  const setActiveTab = (tab: TabId) => setSearchParams({ tab });

  // Configuration form state
  const [isEditingConfig, setIsEditingConfig] = useState(false);
  const [formData, setFormData] = useState<UpdateLogSource>({});

  // VRL editor state
  const [isEditingVrl, setIsEditingVrl] = useState(false);
  const [editedVrl, setEditedVrl] = useState('');
  const [vrlCodeView, setVrlCodeView] = useState<'file' | 'changes'>('file');
  const [previousUnsavedVrl, setPreviousUnsavedVrl] = useState<string | null>(null);
  // NAN-5323: leave-page warning + local draft restore for the VRL editor.
  const vrlDraft = useVrlDraftGuard({
    id: logSource?.id,
    baseVrl: logSource?.parser_vrl,
    editing: isEditingVrl,
    editedVrl,
  });
  const [validationResult, setValidationResult] = useState<ValidationResult>(null);
  const [validatedJustNow, setValidatedJustNow] = useState(false);

  // VRL side-panel tab (Parsed events / Diagnostics) + interactive line highlight + live test context for global pivt
  const [sidePanelTab, setSidePanelTab] = useState<ParserTestLabTab>('events');
  const [highlightedVrlTarget, setHighlightedVrlTarget] = useState<{ line: number; seq: number } | null>(null);
  const handleSelectVrlLine = (line: number | null) => {
    setHighlightedVrlTarget((prev) =>
      line === null ? null : { line, seq: (prev?.seq ?? 0) + 1 },
    );
  };
  const [testLabSummary, setTestLabSummary] = useState<ParserTestLabContextSummary | null>(null);
  const [testLabRevision, setTestLabRevision] = useState(0);
  const prevRouteIdRef = useRef(id);
  // P2-8: fail-closed fresh draft status fetched immediately before opening Publish from Review and deploy.
  const [draftStatusOverride, setDraftStatusOverride] = useState<LogSourceWithDraftStatus | null>(null);
  useEffect(() => {
    setDraftStatusOverride(null);
  }, [draftStatus]);

  // Versions tab state
  const [openVersion, setOpenVersion] = useState<number | null>(null);

  // Confirmation dialogs
  const [deployDialogOpen, setDeployDialogOpen] = useState(false);
  const [undeployDialogOpen, setUndeployDialogOpen] = useState(false);
  const [saveVrlDialogOpen, setSaveVrlDialogOpen] = useState(false);
  const [savingVrl, setSavingVrl] = useState(false);
  const [publishDialogOpen, setPublishDialogOpen] = useState(false);
  // NAN-5079: OCSF sample / unattested acknowledgement for publish and a first deploy.
  const [ocsfGate, setOcsfGate] = useState<OcsfGateDraft>(EMPTY_OCSF_GATE);
  const [loadingRecentOcsfSample, setLoadingRecentOcsfSample] = useState(false);
  const [recentOcsfSampleError, setRecentOcsfSampleError] = useState<string | null>(null);
  const recentSampleReqRef = useRef(0);
  const [discardDraftDialogOpen, setDiscardDraftDialogOpen] = useState(false);
  const [revertVersionTarget, setRevertVersionTarget] = useState<LogSourceVersion | null>(null);
  // P2-4: reset all editing, form, and dialog state when navigating to a different log source :id.
  useEffect(() => {
    recentSampleReqRef.current += 1;
    setLoadingRecentOcsfSample(false);
    setRecentOcsfSampleError(null);
    setIsEditingVrl(false);
    setEditedVrl('');
    setVrlCodeView('file');
    setPreviousUnsavedVrl(null);
    setValidationResult(null);
    setValidatedJustNow(false);
    setIsEditingConfig(false);
    setFormData({});
    setDeployDialogOpen(false);
    setUndeployDialogOpen(false);
    setSaveVrlDialogOpen(false);
    setPublishDialogOpen(false);
    setDiscardDraftDialogOpen(false);
    setRevertVersionTarget(null);
    setOcsfGate(EMPTY_OCSF_GATE);
    setHighlightedVrlTarget(null);
    setTestLabSummary(null);
    setDraftStatusOverride(null);
    if (prevRouteIdRef.current !== id) {
      prevRouteIdRef.current = id;
      setTestLabRevision((n) => n + 1);
    }
  }, [id]);

  const pivtActions = useMemo(
    () => [
      definePivtAction<{ tab: TabId }>({
        name: 'log_sources.switch_tab',
        description: 'Switch the active tab on this log source detail page (overview, forge, vrl, config, extension, deployments, versions).',
        params: {
          tab: {
            type: 'enum',
            description: 'Tab to open',
            required: true,
            values: [...TAB_IDS],
          },
        },
        permission: 'log_sources:view',
        mutates: false,
        run: async (p) => {
          setSearchParams({ tab: p.tab });
          return { summary: `Switched to ${p.tab} tab` };
        },
      }),
    ],
    [setSearchParams],
  );

  usePivtPage({
    icon: 'Package',
    getContext: () => {
      if (!logSource) {
        return {
          pageKey: 'log-source',
          title: 'Log Source',
          facts: [{ label: 'source', value: id ?? '' }],
        };
      }
      const vrlText = isEditingVrl ? editedVrl : logSource.parser_vrl;
      const sourceSlugs = effectiveSourceTypes(logSource);
      const latestDeploy = deployments?.[0] ?? null;
      const hasUnsaved = isEditingVrl && editedVrl !== logSource.parser_vrl;
      return {
        pageKey: 'log-source',
        title: `Log Source: ${logSource.name}`,
        entity: { kind: 'log_source', id: logSource.id, name: logSource.name },
        facts: [
          { label: 'source_type', value: sourceSlugs.join(', ') },
          { label: 'status', value: `${logSource.deployed ? 'deployed' : 'undeployed'}, ${logSource.enabled ? 'enabled' : 'paused'}` },
          { label: 'tab', value: activeTab },
          ...(health?.parse_success_rate_24h != null
            ? [{ label: 'parsed (24h)', value: formatShare(health.parse_success_rate_24h) }]
            : []),
          ...(hasUnsaved
            ? [{ label: 'draft', value: 'unsaved edits' }]
            : effectiveDraftStatus?.has_draft_changes
              ? [{ label: 'draft', value: 'unpublished changes' }]
              : []),
          ...(testLabSummary ? [{ label: 'test lab', value: testLabSummary.summaryText }] : []),
          ...(validationResult ? [{ label: 'vrl check', value: validationResult.valid ? 'valid' : `${validationResult.errors.length} error(s)` }] : []),
        ],
        data: {
          active_tab: activeTab,
          source: {
            id: logSource.id,
            name: logSource.name,
            source_type: logSource.source_type,
            effective_source_types: sourceSlugs,
            vendor: logSource.vendor ?? null,
            product: logSource.product ?? null,
            category: logSource.category ?? null,
            namespace: logSource.namespace ?? null,
            enabled: logSource.enabled,
            deployed: logSource.deployed,
            has_draft_changes: effectiveDraftStatus?.has_draft_changes ?? false,
            is_raw_passthrough: isRawPassThroughVrl(vrlText),
          },
          vrl: {
            editing: isEditingVrl,
            has_unsaved_edits: hasUnsaved,
            line_count: vrlText.split('\n').length,
            length: vrlText.length,
            snippet: vrlText.slice(0, 500),
            validation_valid: validationResult?.valid ?? null,
            validation_errors: (validationResult?.errors ?? []).slice(0, 8),
          },
          health: health
            ? {
                total_events: health.total_events,
                parse_success_rate_24h: health.parse_success_rate_24h ?? null,
                fallback_rate: fallbackRate(health),
                parse_errors_24h: health.parse_errors_24h ?? null,
              }
            : null,
          test_lab: testLabSummary
            ? {
                source_mode: testLabSummary.sourceMode,
                total: testLabSummary.total,
                matched: testLabSummary.matched,
                fallback: testLabSummary.fallback,
                errored: testLabSummary.errored,
                summary: testLabSummary.summaryText,
                unmatched_samples: testLabSummary.unmatchedSamples,
                recent_samples: testLabSummary.recentSamples,
                ocsf_errors: testLabSummary.ocsfErrors,
              }
            : null,
          latest_deployment: latestDeploy
            ? {
                status: latestDeploy.status,
                action: latestDeploy.action,
                error_message: latestDeploy.error_message ?? null,
                deployed_at: latestDeploy.deployed_at,
              }
            : null,
          backparse: backparseStatus
            ? {
                status: backparseStatus.status,
                rows_reparsed: backparseStatus.rows_reparsed,
                error: backparseStatus.error ?? null,
              }
            : null,
        },
      };
    },
    actions: logSource ? pivtActions : [],
    suggestions: logSource
      ? testLabSummary && testLabSummary.fallback > 0
        ? [
            `Draft a VRL rule for the ${testLabSummary.fallback} unmatched event${testLabSummary.fallback === 1 ? '' : 's'}`,
            'Review this VRL parser for OCSF mapping gaps or errors',
          ]
        : [
            'Review this VRL parser for OCSF mapping gaps or errors',
            'Why might events from this log source hit fallback or fail parsing?',
          ]
      : undefined,
  });

  // ----- early return: loading / 404 -----

  // NAN-5329: a refetch (Validate, Save VRL) must not unmount the page — that
  // wiped the test lab's pasted samples and results.
  if (showInitialLoader(loading, logSource, id)) {
    return (
      <div className="flex items-center justify-center h-full">
        <LoadingIcon className="w-6 h-6 text-muted-foreground" />
      </div>
    );
  }
  if (!logSource) {
    return (
      <div className="flex flex-col items-center justify-center h-full gap-3 px-4 text-center">
        <Rss className="w-10 h-10 text-muted-foreground/50" />
        <div className="text-[13px] font-medium text-foreground">Log source not found</div>
        <Button variant="outline" size="sm" className="h-8" onClick={() => navigate('/ingestion/log-sources')}>
          <ArrowLeft className="w-3.5 h-3.5" />
          Back to log sources
        </Button>
      </div>
    );
  }

  // ----- derived state -----

  const effectiveDraftStatus = draftStatusOverride ?? draftStatus;
  const currentVrl = isEditingVrl ? editedVrl : logSource.parser_vrl;
  const vrlDirty = isEditingVrl && editedVrl !== logSource.parser_vrl;
  const hasDraft = effectiveDraftStatus?.has_draft_changes ?? false;
  // NAN-5079: a source with no published version is going live for the first
  // time; only then may the OCSF sample be skipped (audited).
  const firstGoLive = !effectiveDraftStatus?.active_version_number;
  const ocsfAttestation = effectiveDraftStatus?.ocsf_attestation;
  const publishNeedsOcsf = ocsfGateNeeded(ocsfAttestation);
  const deployNeedsOcsf = publishNeedsOcsf && firstGoLive && !logSource?.deployed;

  // ----- mutation handlers -----

  const handleToggle = async () => {
    try {
      await toggleLogSource({ id: logSource.id, enabled: !logSource.enabled });
      toast({ title: logSource.enabled ? 'Log source disabled' : 'Log source enabled' });
      refetch();
      refetchHealth();
    } catch (err) {
      toast({
        title: 'Error',
        description: err instanceof Error ? err.message : 'Failed to toggle',
        variant: 'destructive',
      });
    }
  };

  const handleStartBackparse = async () => {
    if (startingBackparse) return;
    setStartingBackparse(true);
    try {
      const snap = await api.logSourceBackparse.start(logSource.id);
      queryClient.setQueryData(logSourceBackparseQueryKey(logSource.id), snap);
      void queryClient.invalidateQueries({ queryKey: logSourceBackparseQueryKey(logSource.id) });
      toast({
        title: 'Historical back-parse started',
        description: 'Running in a throttled slow lane without impacting live ingest.',
      });
    } catch (err) {
      toast({
        title: 'Could not start historical back-parse',
        description: err instanceof Error ? err.message : 'Failed to start back-parse',
        variant: 'destructive',
      });
    } finally {
      setStartingBackparse(false);
    }
  };

  const handleCancelBackparse = async () => {
    if (cancellingBackparse) return;
    setCancellingBackparse(true);
    try {
      const snap = await api.logSourceBackparse.cancel(logSource.id);
      queryClient.setQueryData(logSourceBackparseQueryKey(logSource.id), snap);
      void queryClient.invalidateQueries({ queryKey: logSourceBackparseQueryKey(logSource.id) });
      toast({
        title: 'Historical back-parse cancelled',
        description: `${snap.rows_reparsed.toLocaleString()} events already back-parsed remain parsed.`,
      });
    } catch (err) {
      toast({
        title: 'Could not cancel historical back-parse',
        description: err instanceof Error ? err.message : 'Failed to cancel back-parse',
        variant: 'destructive',
      });
    } finally {
      setCancellingBackparse(false);
    }
  };

  const handleLoadRecentOcsfSample = async () => {
    if (loadingRecentOcsfSample) return;
    const reqId = ++recentSampleReqRef.current;
    setLoadingRecentOcsfSample(true);
    setRecentOcsfSampleError(null);
    try {
      const slugs = effectiveSourceTypes(logSource);
      const clauses = slugs.map((slug) => nplFieldEquals(searchSourceField, slug));
      const baseFilter = clauses.length > 1 ? `(${clauses.join(' OR ')})` : clauses[0];
      const now = new Date();
      const start = new Date(now.getTime() - 24 * 60 * 60 * 1000);
      const response = await api.search({
        query: `${baseFilter} | fields raw_data, message`,
        time_range: { start: start.toISOString(), end: now.toISOString() },
        limit: 3,
        skip_histogram: true,
        skip_field_stats: true,
      });
      if (recentSampleReqRef.current !== reqId) return;
      let picked: string | null = null;
      for (const row of response.results ?? []) {
        const rawCandidate = extractRawLogSample(row as Record<string, unknown>);
        if (rawCandidate) {
          // OCSF gate splits samples by newline; compact JSON or collapse CR/LF into 1 line.
          if (/[\r\n]/.test(rawCandidate)) {
            try {
              picked = JSON.stringify(JSON.parse(rawCandidate));
            } catch {
              picked = rawCandidate.replace(/[\r\n]+/g, ' ').trim();
            }
          } else {
            picked = rawCandidate;
          }
          break;
        }
      }
      if (!picked) {
        setRecentOcsfSampleError('No recent raw events found in the last 24 hours. Paste a raw sample manually.');
        return;
      }
      setOcsfGate((prev) => ({ ...prev, sample: picked }));
    } catch (err) {
      if (recentSampleReqRef.current !== reqId) return;
      setRecentOcsfSampleError(
        err instanceof Error ? err.message : 'Could not load a recent sample event.',
      );
    } finally {
      if (recentSampleReqRef.current === reqId) {
        setLoadingRecentOcsfSample(false);
      }
    }
  };

  const handleDeploy = async () => {
    // NAN-5132: the progress strip follows the job; the dialog need not.
    setDeployDialogOpen(false);
    try {
      const result = await deployLogSource({
        id: logSource.id,
        ocsf: deployNeedsOcsf ? ocsfGateRequest(ocsfGate, true) : undefined,
      });
      // NAN-5279: a role-split deploy still being installed reads as in progress, with a re-check.
      toastDeployResult(toast, (generation) => api.getDeliveryStatus(generation), result, {
        title: 'Deployed',
        description: `"${logSource.name}" has been deployed to the ingest pipeline.`,
      });
      setDeployDialogOpen(false);
      setOcsfGate(EMPTY_OCSF_GATE);
      refetchDraftStatus();
      refetch();
      refetchHealth();
      refetchDeployments();
      queryClient.invalidateQueries({ queryKey: ['log-sources'] });
    } catch (err) {
      toast({
        title: 'Deploy failed',
        description: err instanceof Error ? err.message : 'Failed to deploy',
        variant: 'destructive',
      });
    }
  };

  const handleUndeploy = async () => {
    setUndeployDialogOpen(false);
    try {
      const result = await undeployLogSource(logSource.id);
      toast({ title: 'Undeployed', description: result?.message || `"${logSource.name}" has been removed from the ingest pipeline.` });
      setUndeployDialogOpen(false);
      refetch();
      refetchHealth();
      refetchDeployments();
      queryClient.invalidateQueries({ queryKey: ['log-sources'] });
    } catch (err) {
      toast({
        title: 'Undeploy failed',
        description: err instanceof Error ? err.message : 'Failed to undeploy',
        variant: 'destructive',
      });
    }
  };

  const handlePublish = async () => {
    setPublishDialogOpen(false);
    try {
      const result = await publishLogSource({
        id: logSource.id,
        ocsf: publishNeedsOcsf ? ocsfGateRequest(ocsfGate, firstGoLive) : undefined,
      });
      if (result.success) {
        setDraftStatusOverride(null);
        setVrlCodeView('file');
        setPreviousUnsavedVrl(null);
        setTestLabRevision((n) => n + 1);
        toast({
          title: 'Published & deployed',
          description: `Version created and "${logSource.name}" deployed.`,
        });
        // Best-effort: redeploy any source-configs whose routing rules target this parser.
        // If something fails here the parser is still deployed, so we swallow per-config errors.
        const matchValues = logSource.match_values ?? [];
        if (matchValues.length > 0 && deployedConfigs?.length) {
          try {
            await Promise.all(
              deployedConfigs.map(async (config) => {
                const rules = await api.listRoutingRules(config.id);
                if (rules.some((r) => matchValues.includes(r.target_source_type))) {
                  await api.deploySourceConfig(config.id);
                }
              }),
            );
          } catch {
            /* per-config redeploy failures are best-effort */
          }
        }
      } else {
        toast({ title: 'Publish failed', description: result.message, variant: 'destructive' });
      }
      setPublishDialogOpen(false);
      setOcsfGate(EMPTY_OCSF_GATE);
      refetch();
      refetchHealth();
      refetchDeployments();
      refetchDraftStatus();
      refetchVersions();
      queryClient.invalidateQueries({ queryKey: ['log-sources'] });
    } catch (err) {
      toast({
        title: 'Publish failed',
        description: err instanceof Error ? err.message : 'Failed to publish',
        variant: 'destructive',
      });
    }
  };

  const handleDiscardDraft = async () => {
    if (!hasDraft) {
      handleCancelEditVrl();
      setDiscardDraftDialogOpen(false);
      toast({ title: 'Draft discarded', description: 'Unsaved editor changes were cleared.' });
      return;
    }
    try {
      await discardDraft(logSource.id);
      vrlDraft.clear();
      setIsEditingVrl(false);
      setEditedVrl('');
      setVrlCodeView('file');
      setPreviousUnsavedVrl(null);
      setValidationResult(null);
      setValidatedJustNow(false);
      setDraftStatusOverride(null);
      setTestLabRevision((n) => n + 1);
      toast({ title: 'Draft discarded', description: 'Working copy reset to active deployed version.' });
      setDiscardDraftDialogOpen(false);
      refetch();
      refetchDraftStatus();
    } catch (err) {
      toast({
        title: 'Error',
        description: err instanceof Error ? err.message : 'Failed to discard draft',
        variant: 'destructive',
      });
    }
  };

  const handleRevertVersion = async (version: LogSourceVersion) => {
    try {
      await updateLogSource({
        id: logSource.id,
        data: {
          parser_vrl: version.parser_vrl,
          expected_updated_at: logSource.updated_at,
        },
      });
      toast({
        title: 'Draft updated',
        description: `Working copy set to v${version.version_number}'s parser. Publish when ready.`,
      });
      setRevertVersionTarget(null);
      refetch();
      refetchDraftStatus();
    } catch (err) {
      toast({
        title: 'Revert failed',
        description: err instanceof Error ? err.message : 'Failed to revert',
        variant: 'destructive',
      });
    }
  };

  const handleAutoHealChange = async (nextEnabled: boolean) => {
    const currentEnabled = logSource.auto_heal_enabled ?? true;
    if (currentEnabled === nextEnabled || updatingAutoHeal) {
      return;
    }
    setUpdatingAutoHeal(true);
    try {
      await updateLogSource({
        id: logSource.id,
        data: {
          auto_heal_enabled: nextEnabled,
          expected_updated_at: logSource.updated_at,
        },
      });
      toast({
        title: nextEnabled ? 'Auto-heal enabled' : 'Manual mode',
        description: nextEnabled
          ? 'Auto-heal enabled — etch keeps this parser up to date'
          : "Manual mode — etch won't auto-update this parser",
      });
      refetch();
      refetchDraftStatus();
      void queryClient.invalidateQueries({ queryKey: ['log-sources'] });
    } catch (err) {
      if (err instanceof ApiClientError && err.status === 409) {
        refetch();
        refetchDraftStatus();
        void queryClient.invalidateQueries({ queryKey: ['log-sources'] });
        toast({
          title: 'Source updated elsewhere',
          description: 'Refreshed the latest source version. Please try toggling auto-heal again.',
          variant: 'destructive',
        });
      } else {
        toast({
          title: 'Error',
          description: err instanceof Error ? err.message : 'Failed to update auto-heal setting',
          variant: 'destructive',
        });
      }
    } finally {
      setUpdatingAutoHeal(false);
    }
  };

  const handleStartEditConfig = () => {
    setFormData({
      name: logSource.name,
      description: logSource.description || '',
      source_type: logSource.source_type,
      category: logSource.category,
      vendor: logSource.vendor,
      product: logSource.product,
      stale_alert_enabled: logSource.stale_alert_enabled,
      stale_threshold_minutes: logSource.stale_threshold_minutes,
      sampling_ratio: logSource.sampling_ratio,
      sampling_exclude_condition: logSource.sampling_exclude_condition,
      timezone: logSource.timezone || DEFAULT_SOURCE_TIMEZONE,
    });
    setIsEditingConfig(true);
  };

  const handleSaveConfig = async () => {
    try {
      const changed: UpdateLogSource = {};
      if (formData.name !== logSource.name) changed.name = formData.name;
      if (formData.description !== (logSource.description || '')) changed.description = formData.description;
      if (formData.source_type !== logSource.source_type) changed.source_type = formData.source_type;
      if (formData.category !== logSource.category) changed.category = formData.category;
      if (formData.vendor !== logSource.vendor) changed.vendor = formData.vendor;
      if (formData.product !== logSource.product) changed.product = formData.product;
      if (formData.stale_alert_enabled !== logSource.stale_alert_enabled)
        changed.stale_alert_enabled = formData.stale_alert_enabled;
      if (formData.stale_threshold_minutes !== logSource.stale_threshold_minutes)
        changed.stale_threshold_minutes = formData.stale_threshold_minutes;
      if (formData.sampling_ratio !== logSource.sampling_ratio)
        changed.sampling_ratio = formData.sampling_ratio;
      if (formData.sampling_exclude_condition !== logSource.sampling_exclude_condition)
        changed.sampling_exclude_condition = formData.sampling_exclude_condition;
      // NAN-5839: offset-less timestamps are read in this zone.
      if (
        formData.timezone !== undefined &&
        formData.timezone !== (logSource.timezone || DEFAULT_SOURCE_TIMEZONE)
      )
        changed.timezone = formData.timezone;

      if (Object.keys(changed).length === 0) {
        toast({ title: 'No changes', description: 'Nothing was modified.' });
        setIsEditingConfig(false);
        return;
      }
      changed.expected_updated_at = logSource.updated_at;
      await updateLogSource({ id: logSource.id, data: changed });
      toast({ title: 'Configuration updated', description: `"${logSource.name}" has been updated.` });
      setIsEditingConfig(false);
      refetch();
      refetchDraftStatus();
    } catch (err) {
      toast({
        title: 'Error',
        description: err instanceof Error ? err.message : 'Failed to update',
        variant: 'destructive',
      });
    }
  };

  const handleStartEditVrl = () => {
    setEditedVrl(logSource.parser_vrl);
    setIsEditingVrl(true);
    setVrlCodeView('file');
    setPreviousUnsavedVrl(null);
    setValidationResult(null);
    setValidatedJustNow(false);
  };

  const handleApplyEtchDraft = (newVrl: string) => {
    const baselineVrl = effectiveDraftStatus?.active_parser_vrl ?? logSource.parser_vrl;
    if (isEditingVrl && vrlDirty && editedVrl !== newVrl) {
      setPreviousUnsavedVrl(editedVrl);
    } else {
      setPreviousUnsavedVrl(null);
    }
    setEditedVrl(newVrl);
    setIsEditingVrl(true);
    setVrlCodeView(newVrl !== baselineVrl ? 'changes' : 'file');
    setValidationResult(null);
    setValidatedJustNow(false);
  };

  const handleRestorePreviousVrl = () => {
    if (previousUnsavedVrl === null) return;
    setEditedVrl(previousUnsavedVrl);
    setIsEditingVrl(true);
    setVrlCodeView('file');
    setPreviousUnsavedVrl(null);
    setValidationResult(null);
    setValidatedJustNow(false);
    setTestLabRevision((n) => n + 1);
    toast({
      title: 'Previous edits restored',
      description: 'Your earlier unsaved VRL changes are back in the editor.',
    });
  };

  const handleCancelEditVrl = () => {
    vrlDraft.clear();
    setIsEditingVrl(false);
    setEditedVrl('');
    setVrlCodeView('file');
    setPreviousUnsavedVrl(null);
    setValidationResult(null);
    setValidatedJustNow(false);
    setTestLabRevision((n) => n + 1);
  };

  const handleValidate = async () => {
    if (isValidating || updating || publishing) return;
    try {
      const vrl = isEditingVrl ? editedVrl : logSource.parser_vrl;
      const syntaxResult = await validateVrl(vrl);
      if (!syntaxResult.valid) {
        setValidationResult(syntaxResult);
        setSidePanelTab('diag');
        toast({ title: 'VRL invalid', description: vrlErrorToastDescription(syntaxResult.errors), variant: 'destructive' });
        return;
      }
      // For the deployed VRL (no edits) we also persist validated=true on the row
      if (!isEditingVrl) {
        const result = await validateLogSource(logSource.id);
        setValidationResult(result);
        if (result.valid) {
          toast({ title: 'VRL validated', description: 'Validation status saved.' });
          setValidatedJustNow(true);
        } else {
          toast({ title: 'VRL invalid', description: vrlErrorToastDescription(result.errors), variant: 'destructive' });
        }
        refetch();
      } else {
        setValidationResult(syntaxResult);
        toast({ title: 'VRL validated', description: 'Syntax check passed.' });
        setValidatedJustNow(true);
      }
      setSidePanelTab('diag');
    } catch (err) {
      toast({
        title: 'Validation error',
        description: err instanceof Error ? err.message : 'Failed to validate',
        variant: 'destructive',
      });
    }
  };

  const handleSaveVrlClick = async () => {
    if (isValidating || updating || publishing) return;
    try {
      const syntaxResult = await validateVrl(editedVrl);
      setValidationResult(syntaxResult);
      if (!syntaxResult.valid) {
        setSidePanelTab('diag');
        toast({
          title: 'VRL invalid',
          description: 'Fix syntax errors before saving',
          variant: 'destructive',
        });
        return;
      }
      setSaveVrlDialogOpen(true);
    } catch (err) {
      toast({
        title: 'Validation error',
        description: err instanceof Error ? err.message : 'Failed to validate',
        variant: 'destructive',
      });
    }
  };

  const handleSaveVrlConfirmed = async () => {
    if (savingVrl || updating) return;
    setSavingVrl(true);
    try {
      await updateLogSource({
        id: logSource.id,
        data: {
          parser_vrl: editedVrl,
          expected_updated_at: logSource.updated_at,
        },
      });
      vrlDraft.clear();
      // Await fresh source + draft status before exiting edit mode so `hasDraft`
      // is already true and the draft footer / "Draft, not live" never flickers off.
      await Promise.all([refetch(), refetchDraftStatus()]);
      setIsEditingVrl(false);
      setPreviousUnsavedVrl(null);
      setSaveVrlDialogOpen(false);
      setValidatedJustNow(false);
      setDraftStatusOverride(null);
      toast({ title: 'Draft saved', description: 'Publish to apply the change to live parsing.' });
    } catch (err) {
      toast({
        title: 'Error',
        description: err instanceof Error ? err.message : 'Failed to save',
        variant: 'destructive',
      });
    } finally {
      setSavingVrl(false);
    }
  };

  const handleReviewAndDeploy = async () => {
    if (isValidating || updating || publishing) return;
    if (isEditingVrl && vrlDirty) {
      try {
        const syntaxResult = await validateVrl(editedVrl);
        setValidationResult(syntaxResult);
        if (!syntaxResult.valid) {
          setSidePanelTab('diag');
          toast({
            title: 'VRL invalid',
            description: vrlErrorToastDescription(syntaxResult.errors),
            variant: 'destructive',
          });
          return;
        }
        await updateLogSource({
          id: logSource.id,
          data: {
            parser_vrl: editedVrl,
            expected_updated_at: logSource.updated_at,
          },
        });
        vrlDraft.clear();
        setIsEditingVrl(false);
        setPreviousUnsavedVrl(null);
        setValidatedJustNow(false);
        void refetch();
        void refetchDraftStatus();
        // P2-8: fail closed if the fresh draft/OCSF attestation status cannot be fetched
        // so stale `ocsf_attestation: 'current'` can never open an un-gated Publish dialog.
        const freshDraftStatus = await api.getLogSourceDraftStatus(logSource.id);
        setDraftStatusOverride(freshDraftStatus);
        setPublishDialogOpen(true);
      } catch (err) {
        toast({
          title: 'Could not prepare deployment',
          description: err instanceof Error ? err.message : 'Failed to save draft before publishing',
          variant: 'destructive',
        });
      }
      return;
    }

    if (hasDraft) {
      if (!logSource.validated) {
        try {
          const result = await validateLogSource(logSource.id);
          setValidationResult(result);
          if (!result.valid) {
            setSidePanelTab('diag');
            toast({
              title: 'VRL invalid',
              description: vrlErrorToastDescription(result.errors),
              variant: 'destructive',
            });
            return;
          }
          await refetch();
        } catch (err) {
          toast({
            title: 'Validation error',
            description: err instanceof Error ? err.message : 'Failed to validate',
            variant: 'destructive',
          });
          return;
        }
      }
      try {
        const freshDraftStatus = await api.getLogSourceDraftStatus(logSource.id);
        setDraftStatusOverride(freshDraftStatus);
        void refetchDraftStatus();
        setPublishDialogOpen(true);
      } catch (err) {
        toast({
          title: 'Could not prepare deployment',
          description: err instanceof Error ? err.message : 'Failed to refresh draft status before publishing',
          variant: 'destructive',
        });
      }
      return;
    }

    if (!logSource.deployed) {
      if (!logSource.validated) {
        try {
          const result = await validateLogSource(logSource.id);
          setValidationResult(result);
          if (!result.valid) {
            setSidePanelTab('diag');
            toast({
              title: 'VRL invalid',
              description: vrlErrorToastDescription(result.errors),
              variant: 'destructive',
            });
            return;
          }
          await refetch();
        } catch (err) {
          toast({
            title: 'Validation error',
            description: err instanceof Error ? err.message : 'Failed to validate',
            variant: 'destructive',
          });
          return;
        }
      }
      setDeployDialogOpen(true);
      return;
    }

    setIsEditingVrl(false);
    toast({ title: 'No changes to deploy', description: 'This parser is already live.' });
  };

  // ----- render -----

  return (
    <TooltipProvider delayDuration={200}>
      <div className="flex h-full min-h-0 w-full flex-col px-6 pt-5">
        <LogSourceHero
          source={logSource}
          connectDetail={connectDetail ?? null}
          dirty={vrlDirty}
          hasDraft={hasDraft}
          ocsfAttestation={ocsfAttestation}
          activeVersion={effectiveDraftStatus?.active_version_number}
          health={health}
          deploying={deploying}
          undeploying={undeploying}
          onToggleEnabled={handleToggle}
          onDeploy={() => setDeployDialogOpen(true)}
          onUndeploy={() => setUndeployDialogOpen(true)}
          onClone={() => navigate(`/ingestion/log-sources/new?clone=${logSource.id}`)}
          onViewLogs={hasPermission('search:view') ? () => {
            const slugs = effectiveSourceTypes(logSource);
            const clauses = slugs.map((slug) => nplFieldEquals(searchSourceField, slug));
            const q = clauses.length > 1 ? `(${clauses.join(' OR ')})` : clauses[0];
            navigate(`/search#q=${encodeURIComponent(q)}`);
          } : undefined}
        />
        {deployJob && (
          <div className="pt-3">
            <DeployJobProgress job={deployJob} />
          </div>
        )}
        <DraftBanner
          show={hasDraft && activeTab !== 'vrl'}
          activeVersion={effectiveDraftStatus?.active_version_number}
          publishing={publishing}
          discarding={discarding}
          validated={logSource.validated}
          onPublish={() => setPublishDialogOpen(true)}
          onDiscard={() => setDiscardDraftDialogOpen(true)}
        />
        {vrlDraft.restorable !== null && (
          <Notice
            className="mt-3 shrink-0"
            data-testid="vrl-draft-restore"
            actions={
              <>
              <Button variant="outline" size="sm" className="h-7 text-[11.5px]" onClick={vrlDraft.clear}>
                Discard
              </Button>
              <Button
                size="sm"
                className="h-7 text-[11.5px]"
                onClick={() => {
                  setEditedVrl(vrlDraft.restorable ?? '');
                  setIsEditingVrl(true);
                  setValidationResult(null);
                  setValidatedJustNow(false);
                  vrlDraft.dismissRestorable();
                  setActiveTab('vrl');
                }}
              >
                Restore edits
              </Button>
              </>
            }
          >
            <span className="font-medium">Unsaved <Term id="vrl">VRL</Term> edits</span>
            <span className="text-muted-foreground ml-2">from earlier in this tab were kept.</span>
          </Notice>
        )}
        <TabNav active={activeTab} onChange={setActiveTab} />

        <div
          className={cn(
            'flex-1 min-h-0',
            activeTab === 'vrl' ? 'overflow-y-auto lg:overflow-hidden' : 'overflow-auto',
          )}
        >
          {activeTab === 'overview' && (
            <OverviewTab
              source={logSource}
              connectDetail={connectDetail ?? null}
              activeVersion={effectiveDraftStatus?.active_version_number}
              health={health}
              canIssueToken={hasPermission('settings:system')}
              canEditSource={hasPermission('log_sources:edit')}
              canListWebhooks={hasPermission('settings:webhooks')}
              canSearch={hasPermission('search:execute')}
              searchField={searchSourceField}
              backparseStatus={backparseStatus ?? null}
              startingBackparse={startingBackparse}
              cancellingBackparse={cancellingBackparse}
              onStartBackparse={handleStartBackparse}
              onCancelBackparse={handleCancelBackparse}
              updatingAutoHeal={updatingAutoHeal}
              onAutoHealChange={handleAutoHealChange}
              onOpenParserTab={() => setActiveTab('vrl')}
              onOpenConfigTab={() => setActiveTab('config')}
            />
          )}
          {activeTab === 'forge' && (
            <div className="pb-6">
              <OcsfForgePanel
                logSourceId={logSource.id}
                initialSourceHint={effectiveSourceType(logSource)}
                scopeToSource={effectiveSourceType(logSource)}
                sourceSlugs={effectiveSourceTypes(logSource)}
                searchField={searchSourceField}
                onPromoted={() => {
                  refetch();
                  refetchDraftStatus();
                  refetchVersions();
                  refetchHealth();
                  void queryClient.invalidateQueries({ queryKey: ['log-sources'] });
                  void queryClient.invalidateQueries({ queryKey: connectDetailQueryKey(logSource.id) });
                }}
              />
            </div>
          )}
          {activeTab === 'config' && (
            <ConfigurationTab
              source={logSource}
              isEditing={isEditingConfig}
              formData={formData}
              setFormData={setFormData}
              onStartEdit={handleStartEditConfig}
              onCancel={() => {
                setIsEditingConfig(false);
                setFormData({});
              }}
              onSave={handleSaveConfig}
              updating={updating}
              canEditSource={hasPermission('log_sources:edit')}
              updatingAutoHeal={updatingAutoHeal}
              onAutoHealChange={handleAutoHealChange}
              availableSourceTypes={availableSourceTypes}
            />
          )}
          {activeTab === 'vrl' && (
            <VrlEditorTab
              source={logSource}
              currentVrl={currentVrl}
              baselineVrl={effectiveDraftStatus?.active_parser_vrl ?? logSource.parser_vrl}
              searchField={searchSourceField}
              codeView={vrlCodeView}
              onCodeViewChange={setVrlCodeView}
              isEditing={isEditingVrl}
              hasDraft={hasDraft}
              editedVrl={editedVrl}
              setEditedVrl={(next) => {
                setEditedVrl(next);
                if (validatedJustNow) setValidatedJustNow(false);
              }}
              dirty={vrlDirty}
              validating={isValidating}
              updating={updating}
              publishing={publishing}
              discarding={discarding}
              validatedJustNow={validatedJustNow}
              validationResult={validationResult}
              sidePanelTab={sidePanelTab}
              onSidePanelTabChange={setSidePanelTab}
              highlightedLine={highlightedVrlTarget?.line ?? null}
              highlightSeq={highlightedVrlTarget?.seq ?? 0}
              onHighlightLine={handleSelectVrlLine}
              resultsRevision={testLabRevision}
              onTestSummaryChange={setTestLabSummary}
              canEdit={hasPermission('log_sources:edit')}
              canDeploy={hasPermission('log_sources:deploy')}
              onStartEdit={handleStartEditVrl}
              onApplyEtchDraft={handleApplyEtchDraft}
              hasPreviousUnsavedVrl={previousUnsavedVrl !== null}
              onRestorePreviousVrl={handleRestorePreviousVrl}
              onDismissPreviousVrl={() => setPreviousUnsavedVrl(null)}
              onDiscardDraft={() => {
                if (hasDraft || vrlDirty) {
                  setDiscardDraftDialogOpen(true);
                } else {
                  handleCancelEditVrl();
                }
              }}
              onValidate={handleValidate}
              onSaveVrl={handleSaveVrlClick}
              onReviewAndDeploy={() => void handleReviewAndDeploy()}
            />
          )}
          {activeTab === 'extension' && (
            <ExtensionTab
              source={logSource}
              updating={updating}
              onSave={async ({ extension_vrl, extension_enabled }) => {
                await updateLogSource({
                  id: logSource.id,
                  data: {
                    extension_vrl,
                    extension_enabled,
                    expected_updated_at: logSource.updated_at,
                  },
                });
                refetch();
                refetchDraftStatus();
              }}
            />
          )}
          {activeTab === 'deployments' && <DeploymentsTab deployments={deployments ?? null} />}
          {activeTab === 'versions' && (
            <VersionsTab
              versions={versions ?? null}
              hasDraft={hasDraft}
              deployed={logSource.deployed}
              publishing={publishing}
              validated={logSource.validated}
              openVersion={openVersion}
              onToggleOpen={(id) => setOpenVersion(openVersion === id ? null : id)}
              onPublish={() => setPublishDialogOpen(true)}
              onRequestRevert={(v) => setRevertVersionTarget(v)}
            />
          )}
        </div>

        {/* Confirmation dialogs */}
        <ConfirmDialog
          open={deployDialogOpen}
          onOpenChange={(open) => {
            setDeployDialogOpen(open);
            if (!open) {
              recentSampleReqRef.current += 1;
              setLoadingRecentOcsfSample(false);
              setOcsfGate(EMPTY_OCSF_GATE);
              setRecentOcsfSampleError(null);
            }
          }}
          title={logSource.deployed ? 'Redeploy log source' : 'Deploy log source'}
          description={deployDialogDescription(logSource.name, effectiveDraftStatus?.active_version_number, hasDraft)}
          confirmLabel={
            deploying
              ? logSource.deployed
                ? 'Redeploying…'
                : 'Deploying…'
              : logSource.deployed
                ? 'Redeploy'
                : 'Deploy'
          }
          confirmIcon={deploying ? <LoadingIcon className="w-3.5 h-3.5" /> : <Rocket className="w-3.5 h-3.5" />}
          onConfirm={handleDeploy}
          confirmDisabled={deploying || (deployNeedsOcsf && !ocsfGateCanSubmit(ocsfGate, true))}
        >
          {deployNeedsOcsf ? (
            <OcsfGateFields
              draft={ocsfGate}
              onChange={(next) => {
                setOcsfGate(next);
                if (recentOcsfSampleError) setRecentOcsfSampleError(null);
              }}
              firstGoLive
              onLoadRecentSample={hasPermission('search:execute') ? () => void handleLoadRecentOcsfSample() : undefined}
              loadingRecentSample={loadingRecentOcsfSample}
              recentSampleError={recentOcsfSampleError}
            />
          ) : null}
        </ConfirmDialog>
        <ConfirmDialog
          open={undeployDialogOpen}
          onOpenChange={setUndeployDialogOpen}
          title="Undeploy log source"
          description={`Remove "${logSource.name}" from the ingest pipeline. Incoming logs for this source type will no longer be parsed until you redeploy.`}
          confirmLabel={undeploying ? 'Undeploying…' : 'Undeploy'}
          confirmIcon={undeploying ? <LoadingIcon className="w-3.5 h-3.5" /> : <Power className="w-3.5 h-3.5" />}
          variant="warning"
          onConfirm={handleUndeploy}
          confirmDisabled={undeploying}
        />
        <ConfirmDialog
          open={saveVrlDialogOpen}
          onOpenChange={setSaveVrlDialogOpen}
          title="Save VRL changes?"
          description={saveVrlDialogDescription(
            logSource.name,
            effectiveDraftStatus?.active_version_number,
            logSource.deployed,
          )}
          confirmLabel={updating || savingVrl ? 'Saving…' : 'Save changes'}
          confirmIcon={updating || savingVrl ? <LoadingIcon className="w-3.5 h-3.5" /> : <Save className="w-3.5 h-3.5" />}
          onConfirm={handleSaveVrlConfirmed}
          confirmDisabled={updating || savingVrl}
        />
        <ConfirmDialog
          open={publishDialogOpen}
          onOpenChange={(open) => {
            setPublishDialogOpen(open);
            if (!open) {
              recentSampleReqRef.current += 1;
              setLoadingRecentOcsfSample(false);
              setOcsfGate(EMPTY_OCSF_GATE);
              setRecentOcsfSampleError(null);
            }
          }}
          title="Publish log source?"
          description="Creates a version from the draft and deploys it to the ingest pipeline. The previous version stays in history."
          confirmLabel={publishing ? 'Publishing…' : 'Publish'}
          confirmIcon={publishing ? <LoadingIcon className="w-3.5 h-3.5" /> : <Rocket className="w-3.5 h-3.5" />}
          onConfirm={handlePublish}
          confirmDisabled={publishing || (publishNeedsOcsf && !ocsfGateCanSubmit(ocsfGate, firstGoLive))}
        >
          {publishNeedsOcsf ? (
            <OcsfGateFields
              draft={ocsfGate}
              onChange={(next) => {
                setOcsfGate(next);
                if (recentOcsfSampleError) setRecentOcsfSampleError(null);
              }}
              firstGoLive={firstGoLive}
              onLoadRecentSample={hasPermission('search:execute') ? () => void handleLoadRecentOcsfSample() : undefined}
              loadingRecentSample={loadingRecentOcsfSample}
              recentSampleError={recentOcsfSampleError}
            />
          ) : null}
        </ConfirmDialog>
        <ConfirmDialog
          open={discardDraftDialogOpen}
          onOpenChange={setDiscardDraftDialogOpen}
          title="Discard draft changes?"
          description={
            hasDraft
              ? `Reset your working copy to the active deployed version${
                  effectiveDraftStatus?.active_version_number
                    ? ` (v${effectiveDraftStatus.active_version_number})`
                    : ''
                }. Any unsaved edits will be lost.`
              : 'Discard your unsaved VRL editor changes? This cannot be undone.'
          }
          confirmLabel={discarding ? 'Discarding…' : 'Discard draft'}
          confirmIcon={discarding ? <LoadingIcon className="w-3.5 h-3.5" /> : <RotateCcw className="w-3.5 h-3.5" />}
          variant="warning"
          onConfirm={handleDiscardDraft}
          confirmDisabled={discarding}
        />
        <ConfirmDialog
          open={!!revertVersionTarget}
          onOpenChange={(open) => !open && setRevertVersionTarget(null)}
          title={revertVersionTarget ? `Revert to v${revertVersionTarget.version_number}?` : ''}
          description={
            revertVersionTarget
              ? `Update your working copy to v${revertVersionTarget.version_number}'s parser as a draft. Review the changes and publish when ready.`
              : ''
          }
          confirmLabel={updating ? 'Reverting…' : 'Revert to draft'}
          confirmIcon={updating ? <LoadingIcon className="w-3.5 h-3.5" /> : <RotateCcw className="w-3.5 h-3.5" />}
          variant="warning"
          onConfirm={() => {
            if (revertVersionTarget) handleRevertVersion(revertVersionTarget);
          }}
          confirmDisabled={updating}
        />
      </div>
    </TooltipProvider>
  );
}

// ============================================================================
// Hero (NAN-6192 Screen 5)
// ============================================================================

function heroStatusSummary(
  source: LogSource,
  connectDetail: LogSourceConnectDetail | null | undefined,
  health: { last_event_at?: string } | null | undefined,
  dirty: boolean,
  hasDraft: boolean,
): { lead: string; leadClass: string; rest: string } {
  const lastEventIso = connectDetail?.last_seen ?? health?.last_event_at ?? null;
  const lastEventSentence = lastEventIso
    ? `Last event ${formatRelativeCompact(lastEventIso)}.`
    : 'Never received events.';

  if (!source.enabled) {
    return {
      lead: 'Paused.',
      leadClass: 'text-muted-foreground font-medium',
      rest: lastEventSentence,
    };
  }
  if (!source.deployed) {
    return {
      lead: 'Not deployed yet.',
      leadClass: 'text-warning font-medium',
      rest: source.validation_error
        ? `Validation failed: ${source.validation_error}`
        : source.validated
          ? 'Ready to deploy to start receiving.'
          : 'Validate and deploy to start receiving.',
    };
  }
  if (connectDetail?.health_state === 'silent_unexpected') {
    return {
      lead: 'Silent.',
      leadClass: 'text-destructive font-medium',
      rest: connectDetail.health_reason || lastEventSentence,
    };
  }
  if (connectDetail?.health_state === 'volume_dropped') {
    return {
      lead: 'Volume dropped.',
      leadClass: 'text-warning font-medium',
      rest: connectDetail.health_reason || lastEventSentence,
    };
  }
  if (connectDetail?.health_state === 'not_parsed') {
    if (hasLiveNonPassthroughParser(source)) {
      const pct = connectDetail.recent_parsed_pct ?? connectDetail.parsed_pct;
      return {
        lead: 'Low parse rate.',
        leadClass: 'text-warning font-medium',
        rest:
          connectDetail.health_reason ||
          (pct != null && Number.isFinite(pct)
            ? `Only ${pct.toFixed(1)}% of events parsed cleanly.`
            : 'Review unmapped or failing sample events in the parser.'),
      };
    }
    return {
      lead: 'Not parsed.',
      leadClass: 'text-warning font-medium',
      rest: connectDetail.health_reason || 'Events are arriving without an active OCSF parser.',
    };
  }
  if (connectDetail?.health_state === 'quiet_normal') {
    return {
      lead: 'Quiet, normal here.',
      leadClass: 'text-muted-foreground font-medium',
      rest: lastEventSentence,
    };
  }
  if (connectDetail?.state === 'no_recent_data') {
    return {
      lead: 'No recent events.',
      leadClass: 'text-warning font-medium',
      rest: lastEventSentence,
    };
  }
  if (connectDetail?.health_state === 'receiving' || connectDetail?.state === 'receiving') {
    return {
      lead: 'Receiving.',
      leadClass: 'text-success font-medium',
      rest: lastEventSentence,
    };
  }
  if (!connectDetail) {
    return {
      lead: 'Deployed.',
      leadClass: 'text-muted-foreground font-medium',
      rest: lastEventSentence,
    };
  }
  if (dirty || hasDraft) {
    return {
      lead: 'Live.',
      leadClass: 'text-success font-medium',
      rest: 'Unpublished edits pending.',
    };
  }
  return {
    lead: 'Live.',
    leadClass: 'text-success font-medium',
    rest: 'Waiting for first event.',
  };
}

export function LogSourceHero({
  source,
  connectDetail,
  dirty,
  hasDraft = false,
  ocsfAttestation,
  health,
  deploying,
  undeploying,
  onToggleEnabled,
  onDeploy,
  onUndeploy,
  onClone,
  onViewLogs,
}: {
  source: LogSource;
  connectDetail?: LogSourceConnectDetail | null;
  dirty: boolean;
  hasDraft?: boolean;
  ocsfAttestation?: OcsfAttestationStatus;
  activeVersion?: number | null;
  health: { events_last_24h?: number; events_last_hour?: number; last_event_at?: string } | null | undefined;
  deploying: boolean;
  undeploying: boolean;
  onToggleEnabled: () => void;
  onDeploy: () => void;
  onUndeploy: () => void;
  onClone: () => void;
  /** Absent when the role cannot search: the Search these events action is hidden. */
  onViewLogs?: () => void;
}) {
  const statusLine = heroStatusSummary(source, connectDetail, health, dirty, hasDraft);
  return (
    <div className="shrink-0">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div className="min-w-0 space-y-1">
          <h1 className="text-[22px] leading-[28px] font-semibold tracking-tight text-foreground truncate">
            {source.name}
          </h1>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[13px] text-muted-foreground">
            <p data-testid="source-status-summary">
              <span className={statusLine.leadClass}>{statusLine.lead}</span>{' '}
              <span>{statusLine.rest}</span>
            </p>
            {(ocsfAttestation || dirty || source.validation_error) && (
              <MetaRow className="text-[11.5px]">
                <OcsfAttestationBadge attestation={ocsfAttestation} />
                {dirty && <StatusText tone="warning">Unsaved VRL changes</StatusText>}
                {source.validation_error && (
                  <Tooltip>
                    <TooltipTrigger asChild>
                      <span
                        tabIndex={0}
                        className="inline-flex cursor-help focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                      >
                        <StatusText tone="danger">Validation failed</StatusText>
                      </span>
                    </TooltipTrigger>
                    <TooltipContent side="bottom" className="max-w-[420px] text-[11px]">
                      {source.validation_error}
                    </TooltipContent>
                  </Tooltip>
                )}
              </MetaRow>
            )}
          </div>
        </div>

        <div className="flex shrink-0 flex-wrap items-center gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="h-9 px-3.5 text-[13px] font-medium"
            onClick={onToggleEnabled}
            data-testid="source-pause-resume-btn"
          >
            {source.enabled ? 'Pause' : 'Resume'}
          </Button>

          {!source.deployed && (
            <Button
              type="button"
              size="sm"
              disabled={!source.validated || deploying}
              onClick={onDeploy}
              className="h-9 gap-1.5 px-4 text-[13px] font-medium"
              data-testid="source-deploy-btn"
            >
              {deploying && <LoadingIcon className="w-3.5 h-3.5" />}
              Deploy
            </Button>
          )}

          {onViewLogs && (
            <Button
              type="button"
              variant={source.deployed ? 'default' : 'outline'}
              size="sm"
              className="h-9 px-4 text-[13px] font-medium"
              onClick={onViewLogs}
              data-testid="source-search-events-btn"
            >
              Search these events
            </Button>
          )}

          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                type="button"
                variant="outline"
                size="sm"
                aria-label="More source actions"
                className="h-9 w-9 p-0 text-muted-foreground hover:text-foreground"
                data-testid="source-more-actions-btn"
              >
                <MoreHorizontal className="h-4 w-4" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="bg-card border-border">
              {source.deployed && (
                <DropdownMenuItem
                  className="cursor-pointer"
                  disabled={!source.validated || deploying}
                  onClick={onDeploy}
                >
                  <Upload className="w-3.5 h-3.5 mr-2" />
                  Redeploy
                </DropdownMenuItem>
              )}
              <DropdownMenuItem className="cursor-pointer" onClick={onClone}>
                <Copy className="w-3.5 h-3.5 mr-2" />
                Clone source
              </DropdownMenuItem>
              {source.deployed && (
                <>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem
                    className="cursor-pointer text-warning focus:text-warning focus:bg-warning/10"
                    disabled={undeploying}
                    onClick={onUndeploy}
                  >
                    <X className="w-3.5 h-3.5 mr-2" />
                    Undeploy
                  </DropdownMenuItem>
                </>
              )}
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </header>
    </div>
  );
}

// Visual-only toggle for read-only Configuration tab summaries.
function ReadOnlyToggle({ checked }: { checked: boolean }) {
  return (
    <div
      aria-hidden="true"
      className={cn(
        'w-[30px] h-[17px] rounded-full flex items-center relative shrink-0 opacity-70',
        checked ? 'bg-primary/60' : 'bg-foreground/[0.05] border border-border',
      )}
    >
      <span
        className={cn(
          'absolute w-[13px] h-[13px] rounded-full',
          checked ? 'left-[15px] bg-background' : 'left-[2px] bg-muted-foreground',
        )}
      />
    </div>
  );
}

function fmtCount(n: number | null | undefined): string {
  if (n == null) return '-';
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K`;
  return n.toLocaleString();
}

// ============================================================================
// Draft banner
// ============================================================================

function DraftBanner({
  show,
  activeVersion,
  publishing,
  discarding,
  validated,
  onPublish,
  onDiscard,
}: {
  show: boolean;
  activeVersion: number | undefined;
  publishing: boolean;
  discarding: boolean;
  validated: boolean;
  onPublish: () => void;
  onDiscard: () => void;
}) {
  if (!show) return null;
  return (
    <Notice
      tone="warning"
      className="mt-3 shrink-0"
      icon={<AlertTriangle className="w-3.5 h-3.5" strokeWidth={1.5} />}
      actions={
        <>
          <Button
            variant="outline"
            size="sm"
            className="h-7 text-[11.5px]"
            disabled={discarding}
            onClick={onDiscard}
          >
            {discarding ? <LoadingIcon className="w-3 h-3" /> : <RotateCcw className="w-3 h-3" />}
            Discard draft
          </Button>
          <PublishDraftButton
            label="Publish"
            className="bg-warning hover:bg-warning/90 text-warning-foreground"
            publishing={publishing}
            validated={validated}
            onPublish={onPublish}
          />
        </>
      }
    >
      <span className="font-medium"><Term id="publish">Unpublished</Term> changes</span>
      <span className="ml-2 text-muted-foreground">
        Differs from deployed version
        {activeVersion ? ` (v${activeVersion})` : ''}; not live until published.
      </span>
    </Notice>
  );
}

// ============================================================================
// Tab nav
// ============================================================================

function TabNav({ active, onChange }: { active: TabId; onChange: (id: TabId) => void }) {
  const tabs: Array<{ id: TabId; label: string }> = [
    { id: 'overview', label: 'Overview' },
    { id: 'forge', label: 'etch' },
    { id: 'vrl', label: 'VRL editor' },
    { id: 'config', label: 'Configuration' },
    { id: 'extension', label: 'Extension' },
    { id: 'deployments', label: 'Deployments' },
    { id: 'versions', label: 'Versions' },
  ];
  return (
    <div className="mt-4 shrink-0 flex items-center gap-1 overflow-x-auto border-b border-border">
      {tabs.map((t) => (
        <button
          key={t.id}
          type="button"
          data-testid={`log-source-tab-${t.id}`}
          aria-pressed={active === t.id}
          onClick={() => onChange(t.id)}
          className={cn(
            'relative h-9 shrink-0 px-2.5 text-[12px] font-medium transition-colors',
            active === t.id ? 'text-foreground' : 'text-muted-foreground hover:text-foreground/80',
          )}
        >
          {t.label}
          {active === t.id && <span className="absolute left-0 right-0 -bottom-px h-[2px] bg-primary rounded-full" />}
        </button>
      ))}
    </div>
  );
}

// ============================================================================
// LSCard / LSRow primitives (open sections, no box)
// ============================================================================

function LSCard({
  title,
  action,
  children,
  className,
}: {
  title: string;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={cn('min-w-0', className)}>
      <div className="flex min-h-8 flex-wrap items-center gap-x-4 gap-y-1 border-b border-border pb-1.5">
        <h2 className="text-[12.5px] font-semibold leading-5 text-foreground">{title}</h2>
        {action}
      </div>
      <div>{children}</div>
    </section>
  );
}

function LSRow({ label, children, mono }: { label: string; children: ReactNode; mono?: boolean }) {
  return (
    <div className="flex items-start gap-4 py-2 border-b border-border/60 last:border-b-0">
      <SectionLabel as="div" className="w-[140px] shrink-0 pt-[1px] text-[11.5px]">
        {label}
      </SectionLabel>
      <div className={cn('flex-1 text-[12px]', mono ? 'font-mono text-foreground' : 'text-foreground')}>{children}</div>
    </div>
  );
}

// ============================================================================
// Etch auto-heal mode control (NAN-6208)
// ============================================================================

function AutoHealModeControl({
  enabled,
  disabled,
  onChange,
}: {
  enabled: boolean;
  disabled: boolean;
  onChange: (nextEnabled: boolean) => void;
}) {
  return (
    <div
      role="radiogroup"
      aria-label="Etch auto-heal mode"
      className="inline-flex items-center rounded-md border border-border bg-muted/40 p-0.5"
    >
      <button
        type="button"
        role="radio"
        aria-checked={enabled}
        disabled={disabled}
        data-testid="auto-heal-mode-auto"
        onClick={() => onChange(true)}
        className={cn(
          'px-2.5 py-1 text-[12px] font-medium rounded-sm transition-colors disabled:opacity-50',
          enabled
            ? 'bg-background text-foreground border border-border'
            : 'text-muted-foreground hover:text-foreground border border-transparent',
        )}
      >
        Auto
      </button>
      <button
        type="button"
        role="radio"
        aria-checked={!enabled}
        disabled={disabled}
        data-testid="auto-heal-mode-manual"
        onClick={() => onChange(false)}
        className={cn(
          'px-2.5 py-1 text-[12px] font-medium rounded-sm transition-colors disabled:opacity-50',
          !enabled
            ? 'bg-background text-foreground border border-border'
            : 'text-muted-foreground hover:text-foreground border border-transparent',
        )}
      >
        Manual
      </button>
    </div>
  );
}

// ============================================================================
// Overview tab
// ============================================================================

function OverviewTab({
  source,
  connectDetail,
  activeVersion,
  health,
  canIssueToken,
  canEditSource,
  canListWebhooks,
  canSearch,
  searchField,
  backparseStatus,
  startingBackparse,
  cancellingBackparse,
  onStartBackparse,
  onCancelBackparse,
  updatingAutoHeal,
  onAutoHealChange,
  onOpenParserTab,
  onOpenConfigTab,
}: {
  source: LogSource;
  connectDetail: LogSourceConnectDetail | null;
  activeVersion?: number | null;
  canIssueToken: boolean;
  canEditSource: boolean;
  canListWebhooks: boolean;
  canSearch: boolean;
  /** The field Search scopes a source by (`metadata.log_source` on OCSF). */
  searchField: string;
  backparseStatus: BackparseJobSnapshot | null;
  startingBackparse: boolean;
  cancellingBackparse: boolean;
  onStartBackparse: () => void;
  onCancelBackparse: () => void;
  updatingAutoHeal: boolean;
  onAutoHealChange: (nextEnabled: boolean) => void;
  onOpenParserTab: () => void;
  onOpenConfigTab: () => void;
  health:
    | {
        health_status?: string;
        error_rate_24h?: number | null;
        parse_errors_24h?: number;
        parse_attempts_24h?: number;
        parse_success_rate_24h?: number | null;
        parse_fallbacks_24h?: number;
        parse_fallback_rate_24h?: number | null;
        source_claims_ignored_24h?: number;
        events_last_24h?: number;
        events_last_hour?: number;
        last_event_at?: string | null;
        collector_errors?: CollectorError[];
        collector_errors_24h?: number;
        collector_error_hint?: string | null;
      }
    | null
    | undefined;
}) {
  const parseSuccessRate = health?.parse_success_rate_24h;
  const parseErrors = health?.parse_errors_24h ?? 0;
  const parseAttempts = health?.parse_attempts_24h ?? 0;
  const parseFallbacks = health?.parse_fallbacks_24h ?? 0;
  const parseFallbackRate = fallbackRate(health);
  const fallbackWarning = fallbackWarns(health);
  const claimsIgnored = health?.source_claims_ignored_24h ?? 0;

  const collectorErrors = health?.collector_errors ?? [];
  const newestErrorAt = collectorErrors[0]?.timestamp;
  const collectorRecovered =
    Boolean(newestErrorAt) &&
    Boolean(health?.last_event_at) &&
    new Date(health!.last_event_at!).getTime() > new Date(newestErrorAt!).getTime();
  const collectorFailing = collectorErrors.length > 0 && !collectorRecovered;
  return (
    <div className="space-y-7 pt-5 pb-8">
      {source.validation_error && (
        <Notice
          tone="danger"
          icon={<AlertTriangle className="w-3.5 h-3.5" strokeWidth={1.5} />}
          data-testid="source-validation-error-banner"
        >
          <span className="font-medium">Validation error:</span>{' '}
          <span className="font-mono text-[12px] break-words">{source.validation_error}</span>
        </Notice>
      )}

      {/* Screen 5: 4 numbered delivery cards (1. Pull/Push, 2. Credential, 3. Parser, 4. Used by) */}
      <SourceDeliveryStrip
        source={source}
        connect={connectDetail}
        activeVersion={activeVersion}
        parseSuccessRate={parseSuccessRate}
        onOpenParserTab={onOpenParserTab}
        onOpenConfigTab={onOpenConfigTab}
      />

      {/* Screen 5: Events, last 24 hours vertical bar chart with shaded normal band */}
      <LogSourceHealthPanel
        logSourceId={source.id}
        firstDeployedAt={source.first_deployed_at ?? source.deployed_at ?? null}
        normalRangeReady={connectDetail?.normal_range_ready}
        baselineDaysObserved={connectDetail?.baseline_days_observed}
      />

      {/* Screen 5: Bottom 2-column split (Latest events left, Tell me when right) */}
      <div className="grid grid-cols-1 lg:grid-cols-[1.55fr_1fr] gap-8 items-start">
        <SourceLatestEventsCard
          sourceSlugs={effectiveSourceTypes(source)}
          searchField={searchField}
          canSearch={canSearch}
        />
        <SourceHealthAlertsPanel
          logSourceId={source.id}
          canEdit={canEditSource}
          canListChannels={canListWebhooks}
        />
      </div>

      {/* Operational parser diagnostics preserved for quick-start docs & NAN-5264 / NAN-2196 */}
      <LSCard title="Parser diagnostics">
        {collectorFailing && (
          <LSRow label="Collector">
            <StatusText tone="danger" className="text-[12px]">
              Collector failing: not receiving data
            </StatusText>
          </LSRow>
        )}
        <LSRow label="Failures (24h)" mono>
          <div>
            <span className={parseErrors > 0 ? 'text-warning' : 'text-foreground'}>
              {fmtCount(parseErrors)}
            </span>
            {parseAttempts > 0 && (
              <div className="mt-0.5 text-[11px] font-sans text-muted-foreground">
                of {fmtCount(parseAttempts)} production events
              </div>
            )}
          </div>
        </LSRow>
        <LSRow label="Fallbacks (24h)" mono>
          <div>
            <span className={fallbackWarning ? 'text-warning' : 'text-foreground'}>
              {fmtCount(parseFallbacks)}
            </span>
            {parseFallbackRate != null && parseFallbacks > 0 && (
              <span className="ml-1.5 text-[11px] text-muted-foreground">{formatShare(parseFallbackRate)}</span>
            )}
            <div className="mt-0.5 text-[11px] font-sans text-muted-foreground">
              Parser marked the event as a fallback
            </div>
          </div>
        </LSRow>
        {claimsIgnored > 0 && (
          <LSRow label="Ignored claims (24h)" mono>
            <div>
              <span className="text-warning">{fmtCount(claimsIgnored)}</span>
              <div className="mt-0.5 text-[11px] font-sans text-muted-foreground">
                Sender declared another <span className="font-mono">X-Source-Type</span>; the token decides
              </div>
            </div>
          </LSRow>
        )}
        <LSRow label="Etch auto-heal">
          <div className="space-y-1.5">
            <AutoHealModeControl
              enabled={source.auto_heal_enabled ?? true}
              disabled={!canEditSource || updatingAutoHeal}
              onChange={onAutoHealChange}
            />
            <div className="text-[11px] text-muted-foreground">
              {(source.auto_heal_enabled ?? true)
                ? 'Etch keeps this parser up to date as new log shapes arrive.'
                : 'Manual mode. Etch will not auto-update or overwrite this parser.'}
            </div>
          </div>
        </LSRow>
        <LSRow label="Deployed" mono>
          <span className="text-foreground/80">
            {source.deployed_at ? formatUTCCompact(source.deployed_at) : '-'}
          </span>
        </LSRow>
        {fallbackWarning && parseFallbackRate != null && (
          <div className="py-2.5 text-[11.5px] leading-relaxed text-warning border-b border-border">
            {formatShare(parseFallbackRate)} of events in the last 24h fell back (
            <code className="font-mono">unmapped.parse_fallback</code>); the input likely doesn&apos;t match this
            parser, for example a JSON envelope. Compare a stored event&apos;s{' '}
            <code className="font-mono">raw_data</code> with the parser&apos;s samples.
          </div>
        )}
        <div className="py-2.5 text-[11px] leading-relaxed text-muted-foreground">
          Failures are searchable in <code className="font-mono text-foreground/70">metadata.parse_error</code>.
          Success excludes fallbacks.
        </div>
      </LSCard>

      {backparseStatus && (backparseStatus.remaining_rows > 0 || backparseStatus.status !== 'idle') && (
        <HistoricalBackparseCard
          status={backparseStatus}
          starting={startingBackparse}
          cancelling={cancellingBackparse}
          onStart={onStartBackparse}
          onCancel={onCancelBackparse}
        />
      )}

      {collectorErrors.length > 0 && (
        <LSCard
          title="Recent collector errors"
          action={
            <span
              className={cn(
                'text-[11px] font-mono tabular-nums',
                collectorFailing ? 'text-destructive' : 'text-muted-foreground',
              )}
            >
              {fmtCount(health?.collector_errors_24h ?? collectorErrors.length)} in 24h
            </span>
          }
        >
          <div className="py-3 text-[11.5px] leading-relaxed text-foreground/80 border-b border-border">
            {collectorRecovered ? (
              <>
                The collector reported these errors, then recovered. Data has arrived since the last
                one. They stay here because a recovered feed may still have a gap.
              </>
            ) : (
              <>
                The collector reported these, not the parser. They mean data is not arriving, which
                is different from data that arrives but fails to parse.
              </>
            )}
          </div>

          {collectorFailing && health?.collector_error_hint && (
            <div className="py-3 text-[11.5px] leading-relaxed text-warning border-b border-border">
              {health.collector_error_hint}
            </div>
          )}

          <div className="overflow-x-auto">
            <table className="w-full text-[11.5px]">
              <thead>
                <tr className="border-b border-border text-[11.5px] font-medium text-muted-foreground">
                  <th className="text-left font-medium pr-4 py-1.5">Time</th>
                  <th className="text-left font-medium pr-4 py-1.5">Level</th>
                  <th className="text-left font-medium pr-4 py-1.5">Message</th>
                  <th className="text-left font-medium pr-4 py-1.5">Code</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/60">
                {collectorErrors.map((e, i) => (
                  <tr key={`${e.timestamp}-${i}`} className="align-top hover:bg-card/50">
                    <td className="py-1.5 font-mono text-[11px] text-foreground/70 whitespace-nowrap">
                      {formatUTCCompact(e.timestamp)}
                    </td>
                    <td className="py-1.5 font-mono text-[11px] whitespace-nowrap">
                      <span className={e.level === 'ERROR' ? 'text-destructive' : 'text-warning'}>
                        {e.level || '-'}
                      </span>
                    </td>
                    <td className="py-1.5 text-foreground/90">{e.message || '-'}</td>
                    <td className="py-1.5 font-mono text-[11px] text-muted-foreground whitespace-nowrap">
                      {e.error_code || '-'}
                      {e.stage && (
                        <div className="mt-0.5 text-foreground/50">{e.stage}</div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {(health?.collector_errors_24h ?? 0) > collectorErrors.length && (
            <div className="py-2 text-[11px] text-muted-foreground border-t border-border">
              Showing the {collectorErrors.length} most recent of{' '}
              {fmtCount(health?.collector_errors_24h)} in the last 24 hours.
            </div>
          )}
        </LSCard>
      )}

      {/* Below-the-fold delivery paths & inline ingest token controls */}
      <div className="border-t border-border/70 pt-6 space-y-6">
        <SourceWritersCard logSourceId={source.id} canRevoke={canIssueToken} canIssue={canIssueToken} searchField={searchField} />
        <LogSourceDelivery logSourceId={source.id} dispatchSourceConfigId={source.dispatch_source_config_id} matchValues={source.match_values} health={health as LogSourceHealth | null | undefined} />
      </div>
    </div>
  );
}

function HistoricalBackparseCard({
  status,
  starting,
  cancelling,
  onStart,
  onCancel,
}: {
  status: BackparseJobSnapshot;
  starting: boolean;
  cancelling: boolean;
  onStart: () => void;
  onCancel: () => void;
}) {
  const active = isBackparseJobActive(status.status);
  const canStart = !active && status.remaining_rows > 0;
  const showProgressCounters =
    active || status.rows_reparsed > 0 || status.rows_reclassified > 0 || status.segments_replaced > 0;
  const progressPct =
    active && status.initial_unparsed_rows > 0
      ? Math.min(
          100,
          Math.max(
            0,
            Math.round(
              ((status.initial_unparsed_rows - status.remaining_rows) / status.initial_unparsed_rows) *
                100,
            ),
          ),
        )
      : null;

  const statusBadge = active ? (
    <span className="inline-flex items-center gap-1.5 text-[11px] font-medium text-primary">
      <LoadingIcon className="w-3 h-3" strokeWidth={1.5} />
      {status.status === 'queued' ? 'Queued' : 'Running'}
    </span>
  ) : status.status === 'completed' ? (
    <StatusText tone="success">Completed</StatusText>
  ) : status.status === 'failed' ? (
    <StatusText tone="danger">Failed</StatusText>
  ) : status.status === 'cancelled' ? (
    <StatusText tone="neutral">Cancelled</StatusText>
  ) : (
    <StatusText tone="warning">Unparsed data</StatusText>
  );

  return (
    <div data-testid="log-source-backparse-card">
      <LSCard title="Historical back-parse" action={statusBadge}>
        <div className="py-3 flex flex-col sm:flex-row sm:items-center gap-x-8 gap-y-3">
          <div className="space-y-1.5 min-w-0">
            <div className="text-[12px] text-muted-foreground tabular-nums">
              {status.remaining_rows > 0 ? (
                <>
                  <strong className="font-mono text-foreground">{status.remaining_rows.toLocaleString()}</strong> unparsed raw event
                  {status.remaining_rows === 1 ? '' : 's'} across{' '}
                  <strong className="font-mono text-foreground">{status.remaining_segments.toLocaleString()}</strong> segment
                  {status.remaining_segments === 1 ? '' : 's'}
                </>
              ) : status.status === 'completed' ? (
                <span className="text-success">
                  All historical raw events back-parsed into <Term id="ocsf">OCSF</Term>
                </span>
              ) : (
                <span>0 unparsed raw events remaining</span>
              )}
            </div>

            {showProgressCounters && (
              <MetaRow className="gap-x-3.5 gap-y-1 text-[11px] tabular-nums">
                <span>
                  Reparsed <strong className="font-mono text-foreground">{status.rows_reparsed.toLocaleString()}</strong>
                </span>
                <span>
                  Reclassified <strong className="font-mono text-success">{status.rows_reclassified.toLocaleString()}</strong>
                </span>
                <span>
                  Remaining <strong className="font-mono text-foreground">{status.remaining_rows.toLocaleString()}</strong>
                </span>
                <span>
                  Segments replaced <strong className="font-mono text-foreground">{status.segments_replaced.toLocaleString()}</strong>
                </span>
              </MetaRow>
            )}

            {progressPct !== null && (
              <div className="h-1 w-full max-w-[360px] rounded-full bg-muted overflow-hidden">
                <div
                  className="h-full bg-primary transition-all duration-300"
                  style={{ width: `${progressPct}%` }}
                />
              </div>
            )}

            {status.error && (
              <div className="font-mono text-[11px] text-destructive">{status.error}</div>
            )}

            <div className="text-[11px] text-muted-foreground">
              Runs in a throttled slow lane without impacting live ingest. May take a while.
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {active ? (
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-8 text-[12px]"
                data-testid="log-source-cancel-backparse-btn"
                disabled={cancelling}
                onClick={onCancel}
              >
                {cancelling ? (
                  <LoadingIcon className="w-3.5 h-3.5" strokeWidth={1.5} />
                ) : (
                  <X className="w-3.5 h-3.5" strokeWidth={1.5} />
                )}
                {cancelling ? 'Cancelling…' : 'Cancel'}
              </Button>
            ) : canStart ? (
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-8 text-[12px]"
                data-testid="log-source-start-backparse-btn"
                disabled={starting}
                onClick={onStart}
              >
                {starting ? (
                  <LoadingIcon className="w-3.5 h-3.5" strokeWidth={1.5} />
                ) : (
                  <History className="w-3.5 h-3.5" strokeWidth={1.5} />
                )}
                {starting ? 'Starting…' : 'Back-parse all unparsed data'}
              </Button>
            ) : null}
          </div>
        </div>
      </LSCard>
    </div>
  );
}

// ============================================================================
// Configuration tab
// ============================================================================

function ConfigurationTab({
  source,
  isEditing,
  formData,
  setFormData,
  onStartEdit,
  onCancel,
  onSave,
  updating,
  canEditSource,
  updatingAutoHeal,
  onAutoHealChange,
  availableSourceTypes,
}: {
  source: LogSource;
  isEditing: boolean;
  formData: UpdateLogSource;
  setFormData: (f: UpdateLogSource) => void;
  onStartEdit: () => void;
  onCancel: () => void;
  onSave: () => void;
  updating: boolean;
  canEditSource: boolean;
  updatingAutoHeal: boolean;
  onAutoHealChange: (nextEnabled: boolean) => void;
  availableSourceTypes: Array<{ value: string; label: string }>;
}) {
  const sourceType = formData.source_type ?? source.source_type;
  const transportLabel = SOURCE_TYPE_LABELS[sourceType] ?? sourceType;
  const samplingRatio = formData.sampling_ratio ?? source.sampling_ratio;
  const samplingPct = samplingRatio != null ? Math.round(samplingRatio * 100) : null;
  const staleEnabled = isEditing
    ? formData.stale_alert_enabled ?? source.stale_alert_enabled ?? true
    : source.stale_alert_enabled ?? true;
  const staleThreshold = isEditing
    ? formData.stale_threshold_minutes ?? source.stale_threshold_minutes ?? 15
    : source.stale_threshold_minutes ?? 15;

  return (
    <div className="space-y-8 pt-5 pb-6">
      <LSCard
        title="Source configuration"
        action={
          isEditing ? (
            <div className="flex items-center gap-2">
              <Button variant="outline" size="sm" className="h-8 text-[12px]" onClick={onCancel}>
                Cancel
              </Button>
              <Button size="sm" className="h-8 text-[12px] gap-1.5" onClick={onSave} disabled={updating}>
                {updating ? <LoadingIcon className="w-3 h-3" /> : <Save className="w-3 h-3" />}
                Save changes
              </Button>
            </div>
          ) : (
            <Button variant="outline" size="sm" className="h-8 text-[12px] gap-1.5" onClick={onStartEdit}>
              <Edit className="w-3 h-3" />
              Edit
            </Button>
          )
        }
      >
        <LSRow label="Name">
          {isEditing ? (
            <Input
              value={formData.name ?? ''}
              onChange={(e) => setFormData({ ...formData, name: e.target.value })}
              className="h-8 text-[12px] bg-card"
            />
          ) : (
            <span className="text-foreground">{source.name}</span>
          )}
        </LSRow>
        <LSRow label="Source type" mono>
          {isEditing ? (
            <Select
              value={formData.source_type ?? source.source_type}
              onValueChange={(v) => setFormData({ ...formData, source_type: v })}
            >
              <SelectTrigger className="h-8 text-[12px] bg-card">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {availableSourceTypes.map((t) => (
                  <SelectItem key={t.value} value={t.value}>
                    {t.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          ) : (
            // Read view shows what events actually carry (parsed identifier).
            // Edit view above is the transport dropdown — separate concern, edits
            // `source_type` directly which for routed parsers is the `'routed'`
            // sentinel rather than the parsed identifier.
            <span className="text-primary">{effectiveSourceType(source)}</span>
          )}
        </LSRow>
        <LSRow label="Description">
          {isEditing ? (
            <Textarea
              value={formData.description ?? ''}
              onChange={(e) => setFormData({ ...formData, description: e.target.value })}
              className="resize-none text-[12px] bg-card"
              rows={2}
            />
          ) : (
            <div className="text-foreground/80 leading-relaxed whitespace-pre-line">{source.description || '-'}</div>
          )}
        </LSRow>
        <LSRow label="Category" mono>
          {isEditing ? (
            <Select
              value={formData.category ?? ''}
              onValueChange={(v) => setFormData({ ...formData, category: v })}
            >
              <SelectTrigger className="h-8 text-[12px] bg-card">
                <SelectValue placeholder="Select category" />
              </SelectTrigger>
              <SelectContent>
                {CATEGORY_OPTIONS.map((c) => (
                  <SelectItem key={c.value} value={c.value}>
                    {c.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          ) : (
            <span className="text-foreground">{source.category || '-'}</span>
          )}
        </LSRow>
        <LSRow label="Vendor">
          {isEditing ? (
            <Input
              value={formData.vendor ?? ''}
              onChange={(e) => setFormData({ ...formData, vendor: e.target.value })}
              className="h-8 text-[12px] bg-card"
            />
          ) : (
            <span className="text-foreground">{source.vendor || '-'}</span>
          )}
        </LSRow>
        <LSRow label="Product">
          {isEditing ? (
            <Input
              value={formData.product ?? ''}
              onChange={(e) => setFormData({ ...formData, product: e.target.value })}
              className="h-8 text-[12px] bg-card"
            />
          ) : (
            <span className="text-foreground">{source.product || '-'}</span>
          )}
        </LSRow>
        <LSRow label="Transport" mono>
          <span className="text-foreground/85">{transportLabel}</span>
        </LSRow>
      </LSCard>

      <LSCard title="Source timezone">
        <div className="flex items-start gap-4 py-3">
          <div className="flex-1 min-w-0">
            <div className="text-[12px] text-foreground"><Term id="source-timezone">Time zone</Term> of the device clock</div>
            <div className="text-[11px] text-muted-foreground mt-0.5 leading-relaxed">
              {SOURCE_TIMEZONE_HELP} Events are always stored in UTC. A change takes effect for events
              ingested after the next deploy.
            </div>
          </div>
          {isEditing ? (
            <TimezonePicker
              value={formData.timezone ?? source.timezone ?? DEFAULT_SOURCE_TIMEZONE}
              onChange={(tz) => setFormData({ ...formData, timezone: tz })}
            />
          ) : (
            <span className="font-mono text-[12px] text-foreground" data-testid="log-source-timezone">
              {timezoneDisplay(source.timezone)}
            </span>
          )}
        </div>
      </LSCard>

      <LSCard
        title="Etch auto-heal"
        action={
          <span className="text-[11px] text-muted-foreground">
            {(source.auto_heal_enabled ?? true) ? 'Auto' : 'Manual'}
          </span>
        }
      >
        <div className="flex items-start gap-4 py-3">
          <div className="flex-1 min-w-0">
            <div className="text-[12px] text-foreground">Autonomous parser maintenance</div>
            <div className="text-[11px] text-muted-foreground mt-0.5 leading-relaxed">
              {(source.auto_heal_enabled ?? true)
                ? 'Etch automatically finishes unpublished parsers and evolves them additively when unseen log shapes arrive.'
                : 'Manual mode opts this source out of all autonomous Etch synthesis, drift repair, and rare-shape updates.'}
            </div>
          </div>
          <AutoHealModeControl
            enabled={source.auto_heal_enabled ?? true}
            disabled={!canEditSource || updatingAutoHeal}
            onChange={onAutoHealChange}
          />
        </div>
      </LSCard>

      <LSCard
        title="Staleness monitoring"
        action={!staleEnabled ? <span className="text-[11px] text-muted-foreground">Disabled</span> : undefined}
      >
        <div className="flex items-start gap-4 py-3 border-b border-border/60">
          <div className="flex-1 min-w-0">
            <div className="text-[12px] text-foreground">Alert when this feed goes <Term id="stale-source">stale</Term></div>
            <div className="text-[11px] text-muted-foreground mt-0.5 leading-relaxed">
              Platform alert when no events arrive within the threshold.
            </div>
          </div>
          {isEditing ? (
            <Switch
              checked={staleEnabled}
              onCheckedChange={(v) => setFormData({ ...formData, stale_alert_enabled: v })}
            />
          ) : (
            <ReadOnlyToggle checked={staleEnabled} />
          )}
        </div>
        <div
          className={cn(
            'flex items-center gap-4 py-3 transition-opacity',
            staleEnabled ? '' : 'opacity-40 pointer-events-none',
          )}
        >
          <SectionLabel as="div" className="w-[140px] shrink-0">
            Stale threshold
          </SectionLabel>
          <div className="flex items-center gap-2">
            {isEditing ? (
              <Input
                type="number"
                min={1}
                max={1440}
                value={staleThreshold}
                onChange={(e) =>
                  setFormData({ ...formData, stale_threshold_minutes: parseInt(e.target.value) || 15 })
                }
                className="h-7 w-20 text-[12px] bg-card font-mono"
              />
            ) : (
              <span className="font-mono text-[12px] text-foreground tabular-nums">{staleThreshold}</span>
            )}
            <span className="text-[11px] text-muted-foreground">minutes without events</span>
          </div>
        </div>
      </LSCard>

      <LSCard
        title="Event sampling"
        action={samplingPct != null ? <span className="font-mono text-[11px] text-foreground tabular-nums">{samplingPct}%</span> : undefined}
      >
        <div className="flex items-start gap-4 py-3 border-b border-border/60">
          <div className="flex-1 min-w-0">
            <div className="text-[12px] text-foreground"><Term id="source-sampling">Sample</Term> a percentage of incoming events</div>
            <div className="text-[11px] text-muted-foreground mt-0.5 leading-relaxed">
              Randomly drops events before storage. Lossy and irreversible; avoid on audit logs.
            </div>
          </div>
          {isEditing ? (
            <Switch
              checked={samplingPct != null}
              onCheckedChange={(v) =>
                setFormData({ ...formData, sampling_ratio: v ? 0.5 : null })
              }
            />
          ) : (
            <ReadOnlyToggle checked={samplingPct != null} />
          )}
        </div>
        {samplingPct != null && (
          <div className="flex items-center gap-4 py-3 border-b border-border/60">
            <SectionLabel as="div" className="w-[140px] shrink-0">
              Sampling rate
            </SectionLabel>
            <div className="flex items-center gap-2 flex-1 max-w-[460px]">
              {isEditing ? (
                <input
                  type="range"
                  min={1}
                  max={100}
                  value={samplingPct}
                  onChange={(e) => setFormData({ ...formData, sampling_ratio: Number(e.target.value) / 100 })}
                  className="flex-1 accent-primary"
                />
              ) : (
                <div className="flex-1 h-1.5 rounded-full bg-foreground/[0.05] overflow-hidden">
                  <div className="h-full bg-primary" style={{ width: `${samplingPct}%` }} />
                </div>
              )}
              <div className="w-14 text-right font-mono text-[12px] text-foreground tabular-nums">
                {samplingPct}%
              </div>
            </div>
          </div>
        )}
        {samplingPct != null && samplingPct > 0 && samplingPct < 100 && (
          <div className="flex items-start gap-4 py-3">
            <SectionLabel as="div" className="w-[140px] shrink-0 pt-[1px]">
              Exclude condition
            </SectionLabel>
            <div className="flex-1">
              {isEditing ? (
                <Input
                  value={formData.sampling_exclude_condition ?? source.sampling_exclude_condition ?? ''}
                  onChange={(e) =>
                    // NAN-5012: an empty string clears the condition. `null` means
                    // "unchanged" to the API (COALESCE), so a cleared field never
                    // reached the server and the input snapped back to the old value.
                    setFormData({ ...formData, sampling_exclude_condition: e.target.value })
                  }
                  placeholder='.action != "allow"'
                  className="h-8 text-[12px] bg-card font-mono"
                />
              ) : (
                <span className="font-mono text-[12px] text-foreground">
                  {source.sampling_exclude_condition || '-'}
                </span>
              )}
              <div className="text-[11px] text-muted-foreground/70 mt-1">
                Events matching this VRL condition are never dropped.
              </div>
            </div>
          </div>
        )}
      </LSCard>
    </div>
  );
}

// ============================================================================
// VRL editor tab (NAN-6202)
// ============================================================================

function ReadOnlyVrlViewer({
  code,
  highlightedLine,
  highlightSeq = 0,
  onSelectLine,
}: {
  code: string;
  highlightedLine: number | null;
  highlightSeq?: number;
  onSelectLine: (line: number | null) => void;
}) {
  const containerRef = useRef<HTMLDivElement>(null);
  const highlighted = useVrlHighlight(code);
  const lines = useMemo(() => (code || '').split('\n'), [code]);

  useEffect(() => {
    if (highlightedLine == null || !containerRef.current) return;
    const row = containerRef.current.querySelector(`[data-vrl-line="${highlightedLine}"]`);
    if (row && typeof row.scrollIntoView === 'function') {
      row.scrollIntoView({ block: 'center', behavior: 'smooth' });
    }
  }, [highlightedLine, highlightSeq]);

  return (
    <div
      ref={containerRef}
      tabIndex={0}
      role="region"
      aria-label="Parser code"
      data-testid="vrl-readonly-viewer"
      className="h-full min-h-0 flex-1 overflow-auto bg-background py-3 font-mono text-[12.5px] leading-[23px] text-foreground"
    >
      {lines.map((line, idx) => {
        const lineNo = idx + 1;
        const isHighlighted = highlightedLine === lineNo;
        return (
          <div
            key={lineNo}
            data-vrl-line={lineNo}
            data-highlighted={isHighlighted ? 'true' : undefined}
            className={cn(
              'flex min-w-max transition-colors duration-150',
              isHighlighted ? 'bg-primary/15' : 'hover:bg-foreground/[0.025]',
            )}
          >
            <button
              type="button"
              onClick={() => onSelectLine(isHighlighted ? null : lineNo)}
              aria-label={`Line ${lineNo}`}
              className={cn(
                'w-[54px] shrink-0 select-none pr-4 text-right text-[11.5px] tabular-nums transition-colors',
                isHighlighted
                  ? 'font-medium text-primary'
                  : 'text-muted-foreground/70 hover:text-foreground',
              )}
            >
              {lineNo}
            </button>
            <span className="whitespace-pre pr-5">
              {line.length > 0 ? (
                <VrlLine segments={highlighted[idx]} text={line} />
              ) : (
                ' '
              )}
            </span>
          </div>
        );
      })}
    </div>
  );
}

function VrlChangesDiffView({
  baselineVrl,
  draftVrl,
  onSwitchToWholeFile,
}: {
  baselineVrl: string;
  draftVrl: string;
  onSwitchToWholeFile: () => void;
}) {
  const diff = useMemo(() => lineDiff(baselineVrl, draftVrl), [baselineVrl, draftVrl]);
  const oldHl = useVrlHighlight(baselineVrl);
  const newHl = useVrlHighlight(draftVrl);
  const stats = useMemo(() => diffStats(diff), [diff]);

  // Show only changed lines plus 3 lines of surrounding context so large
  // parsers surface draft hunks immediately without scrolling through hundreds
  // of unchanged lines.
  const visibleRows = useMemo(() => {
    const CONTEXT = 3;
    const include = new Array<boolean>(diff.length).fill(false);
    for (let i = 0; i < diff.length; i++) {
      if (diff[i].kind !== 'eq') {
        const start = Math.max(0, i - CONTEXT);
        const end = Math.min(diff.length - 1, i + CONTEXT);
        for (let k = start; k <= end; k++) include[k] = true;
      }
    }
    const items: Array<{ kind: 'gap'; skipped: number } | { kind: 'row'; entry: DiffEntry; index: number }> = [];
    let skipped = 0;
    for (let i = 0; i < diff.length; i++) {
      if (include[i]) {
        if (skipped > 0) {
          items.push({ kind: 'gap', skipped });
          skipped = 0;
        }
        items.push({ kind: 'row', entry: diff[i], index: i });
      } else {
        skipped++;
      }
    }
    if (skipped > 0 && items.length > 0) {
      items.push({ kind: 'gap', skipped });
    }
    return items;
  }, [diff]);

  if (stats.added === 0 && stats.removed === 0) {
    return (
      <div className="flex h-full flex-col items-center justify-center gap-2.5 p-6 text-center">
        <p className="text-[13px] font-medium text-foreground">No changes from live parser yet</p>
        <p className="text-[12px] text-muted-foreground">
          Edit the VRL in <span className="font-medium text-foreground">Whole file</span> to see line-by-line changes here.
        </p>
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="mt-1 h-8 text-[12.5px]"
          onClick={onSwitchToWholeFile}
        >
          Open whole file
        </Button>
      </div>
    );
  }

  return (
    <div
      tabIndex={0}
      role="region"
      aria-label="Parser diff"
      data-testid="vrl-changes-diff-view"
      className="flex h-full min-h-0 flex-1 flex-col overflow-hidden bg-background"
    >
      <div className="flex shrink-0 items-center justify-between gap-3 border-b border-border/60 px-4 py-2 text-[12px] text-muted-foreground">
        <span>Draft changes compared to live parser</span>
        <span className="inline-flex items-center gap-2.5 font-mono text-[11.5px] tabular-nums">
          <span className="text-success">+{stats.added}</span>
          <span className="text-destructive">−{stats.removed}</span>
        </span>
      </div>
      <div className="min-h-0 flex-1 overflow-auto py-3 font-mono text-[12.5px] leading-[23px]">
        {visibleRows.map((item, idx) => {
          if (item.kind === 'gap') {
            return (
              <div
                key={`gap-${idx}`}
                className="flex items-center gap-3 px-4 py-1 text-[11.5px] text-muted-foreground/70 select-none"
              >
                <span className="w-[38px] text-right">…</span>
                <span>{item.skipped} unchanged {item.skipped === 1 ? 'line' : 'lines'}</span>
              </div>
            );
          }
          const d = item.entry;
          const rowBg =
            d.kind === 'add'
              ? 'bg-success/[0.11]'
              : d.kind === 'del'
                ? 'bg-destructive/[0.11]'
                : '';
          const sign = d.kind === 'add' ? '+' : d.kind === 'del' ? '−' : ' ';
          const signColor =
            d.kind === 'add'
              ? 'text-success'
              : d.kind === 'del'
                ? 'text-destructive'
                : 'text-muted-foreground/60';
          return (
            <div key={item.index} className={cn('flex min-w-max', rowBg)}>
              <span
                aria-hidden="true"
                className={cn(
                  'w-[54px] shrink-0 select-none pr-4 text-right font-mono',
                  signColor,
                )}
              >
                {sign}
              </span>
              <span className="whitespace-pre pr-5 text-foreground">
                {d.text.length > 0 ? (
                  <VrlLine
                    segments={d.kind === 'del' ? oldHl[(d.l ?? 0) - 1] : newHl[(d.r ?? 0) - 1]}
                    text={d.text}
                  />
                ) : (
                  ' '
                )}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

function VrlEditorTab({
  source,
  currentVrl,
  baselineVrl,
  searchField,
  codeView,
  onCodeViewChange,
  isEditing,
  hasDraft,
  editedVrl,
  setEditedVrl,
  dirty,
  validating,
  updating,
  publishing,
  discarding,
  validatedJustNow,
  validationResult,
  sidePanelTab,
  onSidePanelTabChange,
  highlightedLine,
  highlightSeq,
  onHighlightLine,
  resultsRevision,
  onTestSummaryChange,
  canEdit,
  canDeploy,
  onStartEdit,
  onApplyEtchDraft,
  hasPreviousUnsavedVrl,
  onRestorePreviousVrl,
  onDismissPreviousVrl,
  onDiscardDraft,
  onValidate,
  onSaveVrl,
  onReviewAndDeploy,
}: {
  source: LogSource;
  currentVrl: string;
  baselineVrl: string;
  searchField: string;
  codeView: 'file' | 'changes';
  onCodeViewChange: (view: 'file' | 'changes') => void;
  isEditing: boolean;
  hasDraft: boolean;
  editedVrl: string;
  setEditedVrl: (v: string) => void;
  dirty: boolean;
  validating: boolean;
  updating: boolean;
  publishing: boolean;
  discarding: boolean;
  validatedJustNow: boolean;
  validationResult: ValidationResult;
  sidePanelTab: ParserTestLabTab;
  onSidePanelTabChange: (id: ParserTestLabTab) => void;
  highlightedLine: number | null;
  highlightSeq: number;
  onHighlightLine: (line: number | null) => void;
  resultsRevision: number;
  onTestSummaryChange: (summary: ParserTestLabContextSummary | null) => void;
  canEdit: boolean;
  canDeploy: boolean;
  onStartEdit: () => void;
  onApplyEtchDraft: (vrl: string) => void;
  hasPreviousUnsavedVrl: boolean;
  onRestorePreviousVrl: () => void;
  onDismissPreviousVrl: () => void;
  onDiscardDraft: () => void;
  onValidate: () => void;
  onSaveVrl: () => void;
  onReviewAndDeploy: () => void;
}) {
  const isDraftState = isEditing || hasDraft;
  const hasDiffFromLive = currentVrl !== baselineVrl;
  const effectiveCodeView: 'file' | 'changes' =
    isDraftState && codeView === 'changes' ? 'changes' : 'file';

  // Reset to Whole file when leaving draft state (e.g., after Discard or Publish).
  useEffect(() => {
    if (!isDraftState && codeView !== 'file') {
      onCodeViewChange('file');
    }
  }, [isDraftState, codeView, onCodeViewChange]);

  const handleHighlightLine = (line: number | null) => {
    if (line !== null && effectiveCodeView === 'changes') {
      onCodeViewChange('file');
    }
    onHighlightLine(line);
  };

  return (
    <div className="flex h-full min-h-0 flex-col">
      {hasPreviousUnsavedVrl && isEditing && (
        <Notice
          className="mt-3 shrink-0"
          data-testid="vrl-etch-previous-edits-notice"
          actions={
            <>
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-7 text-[11.5px]"
                onClick={onDismissPreviousVrl}
                data-testid="vrl-etch-dismiss-previous-btn"
              >
                Dismiss
              </Button>
              <Button
                type="button"
                size="sm"
                className="h-7 text-[11.5px]"
                onClick={onRestorePreviousVrl}
                data-testid="vrl-etch-restore-previous-btn"
              >
                Restore previous edits
              </Button>
            </>
          }
        >
          <span className="font-medium">Etch replaced your unsaved <Term id="vrl">VRL</Term> edits</span>
          <span className="text-muted-foreground ml-2">Your earlier changes can be restored before saving.</span>
        </Notice>
      )}
      {/* Side-by-side cards: Parser VRL (left) + Parsed output & Diagnostics (right) */}
      <div className="grid min-h-0 flex-1 grid-cols-1 gap-5 py-4 lg:grid-cols-2">
        {/* Left card: VRL editor / read-only viewer / changes diff */}
        <section
          aria-label="Parser"
          className="flex min-h-[420px] flex-col overflow-hidden rounded-md border border-border bg-background"
        >
          <div className="flex min-h-[56px] shrink-0 flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-2.5">
            <div className="flex min-w-0 flex-wrap items-baseline gap-x-3 gap-y-0.5">
              <h2 className="truncate font-mono text-[13.5px] font-medium text-foreground">
                {effectiveSourceType(source)}.vrl
              </h2>
              <span
                data-testid="vrl-editor-status"
                className={cn(
                  'text-[12.5px]',
                  isDraftState ? 'text-warning' : 'text-muted-foreground',
                )}
              >
                {isDraftState ? 'Draft, not live' : 'Live, read only'}
              </span>
              {validatedJustNow && !validating && validationResult?.valid && (
                <span className="text-[12px] text-success">Validated</span>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {isDraftState && (
                <div
                  role="group"
                  aria-label="Code view"
                  className="inline-flex items-center gap-0.5"
                >
                  <button
                    type="button"
                    aria-pressed={effectiveCodeView === 'changes'}
                    onClick={() => onCodeViewChange('changes')}
                    data-testid="vrl-view-changes-btn"
                    className={cn(
                      'h-8 rounded-md px-2.5 text-[12.5px] font-medium transition-colors',
                      effectiveCodeView === 'changes'
                        ? 'bg-muted text-foreground'
                        : 'text-muted-foreground hover:text-foreground',
                    )}
                  >
                    Changes
                  </button>
                  <button
                    type="button"
                    aria-pressed={effectiveCodeView === 'file'}
                    onClick={() => onCodeViewChange('file')}
                    data-testid="vrl-view-whole-btn"
                    className={cn(
                      'h-8 rounded-md px-2.5 text-[12.5px] font-medium transition-colors',
                      effectiveCodeView === 'file'
                        ? 'bg-muted text-foreground'
                        : 'text-muted-foreground hover:text-foreground',
                    )}
                  >
                    Whole file
                  </button>
                </div>
              )}

              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-8 gap-1.5 px-3 text-[12.5px] font-medium"
                onClick={onValidate}
                disabled={validating}
                data-testid="vrl-validate-btn"
              >
                {validating && <LoadingIcon className="h-3.5 w-3.5" />}
                Validate
              </Button>

              {!isEditing && (
                <Tooltip>
                  <TooltipTrigger asChild>
                    <span className="inline-flex" tabIndex={!canEdit ? 0 : undefined}>
                      <Button
                        type="button"
                        size="sm"
                        className="h-8 px-3.5 text-[12.5px] font-semibold"
                        onClick={onStartEdit}
                        disabled={!canEdit}
                        data-testid="vrl-edit-btn"
                      >
                        Edit VRL
                      </Button>
                    </span>
                  </TooltipTrigger>
                  {!canEdit && (
                    <TooltipContent className="text-[11px]">
                      Requires log_sources:edit permission.
                    </TooltipContent>
                  )}
                </Tooltip>
              )}
            </div>
          </div>

          <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
            {effectiveCodeView === 'changes' && (
              <VrlChangesDiffView
                baselineVrl={baselineVrl}
                draftVrl={currentVrl}
                onSwitchToWholeFile={() => onCodeViewChange('file')}
              />
            )}
            {isEditing ? (
              <VrlEditor
                value={editedVrl}
                onChange={setEditedVrl}
                highlightedLine={highlightedLine}
                highlightSeq={highlightSeq}
                className={cn(
                  'h-full rounded-none',
                  effectiveCodeView === 'changes' && 'hidden',
                )}
              />
            ) : (
              effectiveCodeView !== 'changes' && (
                <ReadOnlyVrlViewer
                  code={currentVrl}
                  highlightedLine={highlightedLine}
                  highlightSeq={highlightSeq}
                  onSelectLine={onHighlightLine}
                />
              )
            )}
          </div>
        </section>

        {/* Right card: Redesigned ParserTestLab (Parsed events + Diagnostics + Etch + Ask pivt) */}
        <div className="flex min-h-[420px] flex-col overflow-hidden rounded-md border border-border bg-card">
          <ParserTestLab
            logSourceId={source.id}
            vrlCode={currentVrl}
            sourceType={effectiveSourceType(source)}
            sourceSlugs={effectiveSourceTypes(source)}
            searchField={searchField}
            sourceName={source.name}
            currentDeployedVrl={isDraftState && hasDiffFromLive ? baselineVrl : undefined}
            deployedBaselineVrl={baselineVrl}
            validationResult={validationResult}
            activeTab={sidePanelTab}
            onActiveTabChange={onSidePanelTabChange}
            highlightedLine={highlightedLine}
            onHighlightLine={handleHighlightLine}
            isDraftMode={isDraftState && hasDiffFromLive}
            resultsRevision={resultsRevision}
            onTestSummaryChange={onTestSummaryChange}
            onApplyEtchDraft={onApplyEtchDraft}
          />
        </div>
      </div>

      {/* Sticky Draft Action Footer (shown when editing or an unpublished draft exists) */}
      {isDraftState && (
        <footer
          aria-label="Draft actions"
          data-testid="vrl-draft-footer"
          className="flex shrink-0 flex-wrap items-center justify-between gap-3 border-t border-border bg-background py-3"
        >
          <button
            type="button"
            onClick={onDiscardDraft}
            disabled={discarding || updating || (hasDraft && !canEdit)}
            data-testid="vrl-discard-draft-btn"
            className="min-h-[36px] text-[13px] font-medium text-muted-foreground transition-colors hover:text-foreground disabled:cursor-not-allowed disabled:opacity-50"
          >
            {discarding ? 'Discarding…' : 'Discard draft'}
          </button>

          <div className="flex flex-wrap items-center gap-2.5">
            {isEditing && (
              <Tooltip>
                <TooltipTrigger asChild>
                  <span
                    className="inline-flex"
                    tabIndex={!dirty || updating || validating || !canEdit ? 0 : undefined}
                  >
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={onSaveVrl}
                      disabled={!dirty || updating || validating || !canEdit}
                      data-testid="vrl-save-draft-btn"
                      className="h-9 gap-1.5 px-4 text-[13px] font-medium"
                    >
                      {updating && <LoadingIcon className="h-3.5 w-3.5" />}
                      Save draft
                    </Button>
                  </span>
                </TooltipTrigger>
                <TooltipContent className="text-[11px]">
                  {!canEdit
                    ? 'Requires log_sources:edit permission.'
                    : !dirty
                      ? 'No unsaved VRL changes.'
                      : SAVE_DRAFT_TOOLTIP}
                </TooltipContent>
              </Tooltip>
            )}

            <Tooltip>
              <TooltipTrigger asChild>
                <span
                  className="inline-flex"
                  tabIndex={!canDeploy || publishing || updating || validating ? 0 : undefined}
                >
                  <Button
                    type="button"
                    size="sm"
                    onClick={onReviewAndDeploy}
                    disabled={!canDeploy || publishing || updating || validating}
                    data-testid="vrl-review-deploy-btn"
                    className="h-9 gap-1.5 px-4 text-[13px] font-semibold"
                  >
                    {(publishing || updating) && <LoadingIcon className="h-3.5 w-3.5" />}
                    Review and deploy
                  </Button>
                </span>
              </TooltipTrigger>
              {!canDeploy && (
                <TooltipContent className="text-[11px]">
                  Requires log_sources:deploy permission.
                </TooltipContent>
              )}
            </Tooltip>
          </div>
        </footer>
      )}
    </div>
  );
}

// ============================================================================
// Deployments tab
// ============================================================================

function DeploymentsTab({ deployments }: { deployments: LogSourceDeployment[] | null }) {
  if (!deployments || deployments.length === 0) {
    return (
      <div className="pt-5 pb-6">
        <LSCard title="Deployment history">
          <div className="flex flex-col items-center justify-center py-12 gap-2 text-muted-foreground">
            <Upload className="w-5 h-5 opacity-40" />
            <div className="text-[11.5px]">No deployments yet.</div>
            <div className="text-[10.5px] text-muted-foreground/70">
              Deploy this feed to start the history.
            </div>
          </div>
        </LSCard>
      </div>
    );
  }

  return (
    <div className="pt-5 pb-6">
      <LSCard
        title="Deployment history"
        action={
          <span className="text-[11px] text-muted-foreground tabular-nums">
            <span className="font-mono">{deployments.length}</span> event{deployments.length === 1 ? '' : 's'}
          </span>
        }
      >
        <div className="relative">
          {deployments.map((d, i) => {
            const isLast = i === deployments.length - 1;
            const ok = d.status === 'success';
            return (
              <div key={d.id} className="relative flex items-start gap-3 py-3 border-b border-border/60 last:border-b-0">
                {!isLast && <div className="absolute left-[10px] top-[34px] bottom-[-12px] w-px bg-border" />}
                <div
                  className={cn(
                    'w-5 h-5 rounded-full border flex items-center justify-center shrink-0 mt-0.5',
                    ok ? 'border-success/40 bg-success/10' : 'border-destructive/40 bg-destructive/10',
                  )}
                >
                  {ok ? (
                    <Check className="w-3 h-3 text-success" />
                  ) : (
                    <X className="w-3 h-3 text-destructive" />
                  )}
                </div>
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2.5 flex-wrap">
                    <span
                      className={cn(
                        'text-[12px] font-medium whitespace-nowrap',
                        ok ? 'text-foreground' : 'text-destructive',
                      )}
                    >
                      {d.action === 'deploy'
                        ? ok
                          ? 'Deployed successfully'
                          : 'Deployment failed'
                        : ok
                        ? 'Undeployed successfully'
                        : 'Undeploy failed'}
                    </span>
                    {!ok && <StatusText tone="danger">{d.status}</StatusText>}
                    <span className="text-[10.5px] font-mono text-muted-foreground">
                      {formatUTCCompact(d.deployed_at)}
                    </span>
                  </div>
                  {d.error_message && (
                    <div className="text-[11px] text-destructive/90 mt-1 leading-relaxed">{d.error_message}</div>
                  )}
                </div>
                {i === 0 && (
                  <span className="shrink-0 text-[11px] font-medium text-primary self-center">
                    Current
                  </span>
                )}
              </div>
            );
          })}
        </div>
      </LSCard>
    </div>
  );
}

// ============================================================================
// Versions tab
// ============================================================================

function VersionsTab({
  versions,
  hasDraft,
  deployed,
  publishing,
  validated,
  openVersion,
  onToggleOpen,
  onPublish,
  onRequestRevert,
}: {
  versions: LogSourceVersion[] | null;
  hasDraft: boolean;
  deployed: boolean;
  publishing: boolean;
  validated: boolean;
  openVersion: number | null;
  onToggleOpen: (id: number) => void;
  onPublish: () => void;
  onRequestRevert: (v: LogSourceVersion) => void;
}) {
  if (!versions || versions.length === 0) {
    return (
      <div className="pt-5 pb-6">
        <LSCard title="Version history">
          <div className="flex flex-col items-center justify-center py-12 gap-2 text-muted-foreground">
            <GitCommit className="w-5 h-5 opacity-40" />
            <div className="text-[11.5px]">No published versions yet.</div>
            {/* NAN-5264: an unversioned source deploys its working copy, so a deployed one is live as saved. */}
            <div className="text-[10.5px] text-muted-foreground/70">
              {deployed && !hasDraft
                ? 'Live from the saved parser. Publish to start version history.'
                : 'Publish this log source to create the first version.'}
            </div>
          </div>
        </LSCard>
      </div>
    );
  }

  return (
    <div className="pt-5 pb-6">
      <LSCard
        title="Version history"
        action={
          <div className="flex items-center gap-2">
            <span className="text-[11px] text-muted-foreground tabular-nums">
              <span className="font-mono">{versions.length}</span> version{versions.length === 1 ? '' : 's'}
            </span>
            {hasDraft && (
              <PublishDraftButton
                label="Publish current draft"
                publishing={publishing}
                validated={validated}
                onPublish={onPublish}
              />
            )}
          </div>
        }
      >
        <table className="w-full">
          <thead>
            <tr className="border-b border-border">
              <th className="text-left pr-4 py-2 w-[110px] text-[11.5px] font-medium text-muted-foreground">
                Version
              </th>
              <th className="text-left pr-4 py-2 w-[160px] text-[11.5px] font-medium text-muted-foreground">
                Reason
              </th>
              <th className="text-left pr-4 py-2 w-[200px] text-[11.5px] font-medium text-muted-foreground">
                Date
              </th>
              <th className="text-right pl-4 py-2 w-[180px] text-[11.5px] font-medium text-muted-foreground">
                Change
              </th>
              <th className="text-right pl-4 py-2 w-[120px] text-[11.5px] font-medium text-muted-foreground">
                Actions
              </th>
            </tr>
          </thead>
          <tbody>
            {versions.map((v, i) => {
              const open = openVersion === v.id;
              const prev = versions[i + 1] ?? null;
              const stats = prev ? diffStats(lineDiff(prev.parser_vrl, v.parser_vrl)) : null;
              return (
                <VersionRow
                  key={v.id}
                  v={v}
                  prev={prev}
                  open={open}
                  isFirst={i === 0}
                  stats={stats}
                  onToggleOpen={() => onToggleOpen(v.id)}
                  onRequestRevert={() => onRequestRevert(v)}
                />
              );
            })}
          </tbody>
        </table>
      </LSCard>
    </div>
  );
}

function VersionRow({
  v,
  prev,
  open,
  isFirst,
  stats,
  onToggleOpen,
  onRequestRevert,
}: {
  v: LogSourceVersion;
  prev: LogSourceVersion | null;
  open: boolean;
  isFirst: boolean;
  stats: { added: number; removed: number } | null;
  onToggleOpen: () => void;
  onRequestRevert: () => void;
}) {
  return (
    <>
      <tr
        className={cn(
          'border-b border-border/60 hover:bg-card/50 cursor-pointer transition-colors',
          open && 'bg-card/50',
        )}
        onClick={onToggleOpen}
      >
        <td className="pr-4 py-2">
          <div className="flex items-center gap-2">
            <ChevronRight className={cn('w-3 h-3 text-muted-foreground/70 transition-transform', open && 'rotate-90')} />
            <span className="font-mono text-[11.5px] text-foreground">v{v.version_number}</span>
            {v.is_active && (
              <span className="text-[11px] font-medium text-primary">Active</span>
            )}
            {isFirst && !v.is_active && (
              <span className="text-[11px] text-muted-foreground">Latest</span>
            )}
          </div>
        </td>
        <td className="pr-4 py-2">
          <ReasonBadge reason={v.change_reason} />
          {v.reverted_from_version != null && (
            <span className="text-[11px] text-muted-foreground ml-2">from v{v.reverted_from_version}</span>
          )}
        </td>
        <td className="pr-4 py-2">
          <span className="font-mono text-[10.5px] text-muted-foreground">{formatUTCCompact(v.created_at)}</span>
        </td>
        <td className="pl-4 py-2 text-right">
          {stats ? (
            <span className="inline-flex items-center gap-2 font-mono text-[10.5px] tabular-nums">
              <span className="text-success">+{stats.added}</span>
              <span className="text-destructive">−{stats.removed}</span>
              <DiffBar added={stats.added} removed={stats.removed} />
            </span>
          ) : (
            <span className="font-mono text-[10.5px] text-muted-foreground/70">-</span>
          )}
        </td>
        <td className="pl-4 py-2 text-right">
          {!v.is_active && (
            <Button
              variant="outline"
              size="sm"
              className="h-7 text-[11px] gap-1.5"
              onClick={(e) => {
                e.stopPropagation();
                onRequestRevert();
              }}
            >
              <RotateCcw className="w-3 h-3" />
              Revert
            </Button>
          )}
        </td>
      </tr>
      {open && (
        <tr className="border-b border-border">
          <td colSpan={5} className="p-0">
            <VersionDiffPanel v={v} prev={prev} />
          </td>
        </tr>
      )}
    </>
  );
}

function ReasonBadge({ reason }: { reason: string }) {
  const map: Record<string, { label: string; cls: string }> = {
    publish: { label: 'Published', cls: 'text-foreground/85' },
    revert: { label: 'Reverted', cls: 'text-warning font-medium' },
    initial_creation: { label: 'Created', cls: 'text-muted-foreground' },
  };
  const m = map[reason] ?? { label: reason, cls: 'text-foreground/80' };
  return <span className={cn('text-[11.5px]', m.cls)}>{m.label}</span>;
}

function DiffBar({ added, removed }: { added: number; removed: number }) {
  const total = Math.max(1, added + removed);
  const aw = (added / total) * 100;
  const rw = (removed / total) * 100;
  return (
    <span className="inline-flex w-[60px] h-[6px] rounded-sm overflow-hidden bg-foreground/[0.05] border border-border">
      <span className="h-full bg-success" style={{ width: `${aw}%` }} />
      <span className="h-full bg-destructive" style={{ width: `${rw}%` }} />
    </span>
  );
}

function VersionDiffPanel({ v, prev }: { v: LogSourceVersion; prev: LogSourceVersion | null }) {
  const prevVrl = prev?.parser_vrl;
  const oldHl = useVrlHighlight(prevVrl);
  const newHl = useVrlHighlight(v.parser_vrl);
  if (!prevVrl) {
    // First version — show the code as a plain listing with + markers
    const lines = v.parser_vrl.split('\n');
    return (
      <div className="py-3">
        <div className="flex items-center gap-2 mb-2">
          <SectionLabel as="div">Initial VRL</SectionLabel>
          <span className="text-[10.5px] font-mono text-muted-foreground">v{v.version_number}</span>
          <div className="flex-1" />
          <span className="text-[10.5px] font-mono text-success">+{lines.length} lines</span>
        </div>
        <div className="rounded-md border border-border bg-background overflow-auto max-h-[360px]">
          <pre className="font-mono text-[11px] leading-[1.6] p-0 m-0">
            {lines.map((line, i) => (
              <div key={i} className="flex bg-success/[0.06]">
                <span className="w-10 pr-2 text-right shrink-0 text-muted-foreground/70 select-none">{i + 1}</span>
                <span className="w-5 text-center text-success shrink-0 select-none">+</span>
                <span className="text-foreground/80 pr-4 flex-1 whitespace-pre">
                  <VrlLine segments={newHl[i]} text={line} />
                </span>
              </div>
            ))}
          </pre>
        </div>
      </div>
    );
  }

  const diff = lineDiff(prevVrl, v.parser_vrl);
  const stats = diffStats(diff);

  return (
    <div className="py-3">
      <div className="flex items-center gap-2 mb-3 flex-wrap">
        <SectionLabel as="div">VRL diff</SectionLabel>
        <span className="font-mono text-[10.5px] text-muted-foreground">v{prev.version_number}</span>
        <ChevronRight className="w-3 h-3 text-muted-foreground/70" />
        <span className="font-mono text-[10.5px] text-foreground">v{v.version_number}</span>
        <div className="flex-1" />
        <span className="font-mono text-[10.5px] text-success">+{stats.added}</span>
        <span className="font-mono text-[10.5px] text-destructive">−{stats.removed}</span>
      </div>
      <div className="rounded-md border border-border bg-background overflow-auto max-h-[420px]">
        <pre className="font-mono text-[11px] leading-[1.6] p-0 m-0">
          {diff.map((d, i) => {
            const rowBg =
              d.kind === 'add' ? 'bg-success/[0.08]' : d.kind === 'del' ? 'bg-destructive/[0.08]' : '';
            const sign = d.kind === 'add' ? '+' : d.kind === 'del' ? '−' : ' ';
            const signColor =
              d.kind === 'add' ? 'text-success' : d.kind === 'del' ? 'text-destructive' : 'text-muted-foreground/70';
            return (
              <div key={i} className={cn('flex', rowBg)}>
                <span className="w-9 pr-1 text-right shrink-0 text-muted-foreground/70 select-none">{d.l || ''}</span>
                <span className="w-9 pr-1 text-right shrink-0 text-muted-foreground/70 select-none border-r border-border">
                  {d.r || ''}
                </span>
                <span className={cn('w-5 text-center shrink-0 select-none', signColor)}>{sign}</span>
                <span className="pr-4 flex-1 text-foreground/80 whitespace-pre">
                  <VrlLine segments={d.kind === 'del' ? oldHl[(d.l ?? 0) - 1] : newHl[(d.r ?? 0) - 1]} text={d.text} />
                </span>
              </div>
            );
          })}
        </pre>
      </div>
    </div>
  );
}

// ----- diff helpers -----

type DiffEntry = { kind: 'eq' | 'add' | 'del'; text: string; l?: number; r?: number };

// LCS-based line diff with common prefix/suffix trimming and matrix-size guard
// so large VRL parsers stay responsive without excessive allocation (P3-4).
const MAX_DIFF_DP_CELLS = 2_000_000;

function lineDiff(oldText: string, newText: string): DiffEntry[] {
  const a = (oldText || '').split('\n');
  const b = (newText || '').split('\n');
  const n = a.length;
  const m = b.length;

  let prefix = 0;
  while (prefix < n && prefix < m && a[prefix] === b[prefix]) {
    prefix++;
  }

  let suffix = 0;
  while (
    suffix < n - prefix &&
    suffix < m - prefix &&
    a[n - 1 - suffix] === b[m - 1 - suffix]
  ) {
    suffix++;
  }

  const out: DiffEntry[] = [];
  for (let k = 0; k < prefix; k++) {
    out.push({ kind: 'eq', text: a[k], l: k + 1, r: k + 1 });
  }

  const midN = n - prefix - suffix;
  const midM = m - prefix - suffix;

  if (midN === 0) {
    for (let j = 0; j < midM; j++) {
      out.push({ kind: 'add', text: b[prefix + j], r: prefix + j + 1 });
    }
  } else if (midM === 0) {
    for (let i = 0; i < midN; i++) {
      out.push({ kind: 'del', text: a[prefix + i], l: prefix + i + 1 });
    }
  } else if (midN * midM > MAX_DIFF_DP_CELLS) {
    for (let i = 0; i < midN; i++) {
      out.push({ kind: 'del', text: a[prefix + i], l: prefix + i + 1 });
    }
    for (let j = 0; j < midM; j++) {
      out.push({ kind: 'add', text: b[prefix + j], r: prefix + j + 1 });
    }
  } else {
    const dp: Int32Array[] = Array.from({ length: midN + 1 }, () => new Int32Array(midM + 1));
    for (let i = midN - 1; i >= 0; i--) {
      for (let j = midM - 1; j >= 0; j--) {
        dp[i][j] =
          a[prefix + i] === b[prefix + j]
            ? dp[i + 1][j + 1] + 1
            : Math.max(dp[i + 1][j], dp[i][j + 1]);
      }
    }
    let i = 0;
    let j = 0;
    while (i < midN && j < midM) {
      if (a[prefix + i] === b[prefix + j]) {
        out.push({
          kind: 'eq',
          text: a[prefix + i],
          l: prefix + i + 1,
          r: prefix + j + 1,
        });
        i++;
        j++;
      } else if (dp[i + 1][j] >= dp[i][j + 1]) {
        out.push({ kind: 'del', text: a[prefix + i], l: prefix + i + 1 });
        i++;
      } else {
        out.push({ kind: 'add', text: b[prefix + j], r: prefix + j + 1 });
        j++;
      }
    }
    while (i < midN) {
      out.push({ kind: 'del', text: a[prefix + i], l: prefix + i + 1 });
      i++;
    }
    while (j < midM) {
      out.push({ kind: 'add', text: b[prefix + j], r: prefix + j + 1 });
      j++;
    }
  }

  for (let k = 0; k < suffix; k++) {
    const ai = n - suffix + k;
    const bi = m - suffix + k;
    out.push({ kind: 'eq', text: a[ai], l: ai + 1, r: bi + 1 });
  }

  return out;
}

function diffStats(diff: DiffEntry[]) {
  return {
    added: diff.filter((d) => d.kind === 'add').length,
    removed: diff.filter((d) => d.kind === 'del').length,
  };
}

// ============================================================================
// Parser extension tab (NAN-874)
// ============================================================================

function ExtensionTab({
  source,
  updating,
  onSave,
}: {
  source: LogSource;
  updating: boolean;
  onSave: (data: { extension_vrl: string; extension_enabled: boolean }) => Promise<void>;
}) {
  const { toast } = useToast();
  const initialExt = source.extension_vrl ?? '';
  const [editedExt, setEditedExt] = useState(initialExt);
  const [enabled, setEnabled] = useState<boolean>(source.extension_enabled ?? false);
  const [sidePanelTab, setSidePanelTab] = useState<ParserTestLabTab>('events');
  const [highlightedTarget, setHighlightedTarget] = useState<{ line: number; seq: number } | null>(null);
  const handleSelectExtLine = (line: number | null) => {
    setHighlightedTarget((prev) =>
      line === null ? null : { line, seq: (prev?.seq ?? 0) + 1 },
    );
  };
  const [validationResult, setValidationResult] = useState<ValidationResult>(null);
  const [validating, setValidating] = useState(false);
  const [validatedJustNow, setValidatedJustNow] = useState(false);

  // Persist the editor/side-panel split across reloads.
  const extLayout = useDefaultLayout({
    id: 'logsource-extension-tab-v1',
    panelIds: ['extension-editor', 'extension-side-panel'],
    storage: typeof window !== 'undefined' ? window.localStorage : undefined,
  });

  // Reset when navigating to a different log_source.
  useEffect(() => {
    setEditedExt(source.extension_vrl ?? '');
    setEnabled(source.extension_enabled ?? false);
    setValidationResult(null);
    setValidatedJustNow(false);
    setHighlightedTarget(null);
  }, [source.id, source.extension_vrl, source.extension_enabled]);

  const dirty =
    editedExt !== (source.extension_vrl ?? '') || enabled !== (source.extension_enabled ?? false);
  const isStub = !source.parser_vrl || source.parser_vrl.trim() === '';

  const handleValidate = async () => {
    setValidating(true);
    setValidatedJustNow(false);
    try {
      const result = await api.validateLogSourceVrl(editedExt);
      setValidationResult(result);
      setValidatedJustNow(true);
      setTimeout(() => setValidatedJustNow(false), 3000);
      if (!result.valid) {
        // Auto-switch to Diagnostics so the user sees the errors.
        setSidePanelTab('diag');
      }
    } catch (err) {
      toast({
        title: 'Validation failed',
        description: err instanceof Error ? err.message : 'Unable to validate',
        variant: 'destructive',
      });
    } finally {
      setValidating(false);
    }
  };

  const handleSave = async () => {
    try {
      await onSave({ extension_vrl: editedExt, extension_enabled: enabled });
      toast({
        title: 'Extension saved',
        description:
          'Draft updated. Publish to deploy the extension.',
      });
    } catch (err) {
      toast({
        title: 'Save failed',
        description: err instanceof Error ? err.message : 'Unable to save',
        variant: 'destructive',
      });
    }
  };

  return (
    <div className="flex flex-col h-full min-h-0">
      {/* Toolbar */}
      <div className="shrink-0 flex flex-wrap items-center gap-2 py-2 border-b border-border">
        <div className="flex items-center gap-2 min-w-0">
          <span className="text-[12px] font-mono text-foreground truncate">
            {effectiveSourceType(source)}.ext.vrl
          </span>
          {isStub && (
            <span className="text-[11px] text-muted-foreground">
              (stub: the extension is the parser)
            </span>
          )}
          {dirty && <StatusText tone="warning">Unsaved</StatusText>}
        </div>
        <div className="flex-1" />
        <label className="flex items-center gap-1.5 text-[11px] font-medium text-muted-foreground">
          <Switch checked={enabled} onCheckedChange={setEnabled} disabled={updating} />
          <span>Enabled</span>
        </label>
        <Button
          variant="outline"
          size="sm"
          className="h-7 text-[11.5px] gap-1.5"
          onClick={handleValidate}
          disabled={validating}
        >
          {validating ? <LoadingIcon className="w-3 h-3" /> : <Check className="w-3 h-3" />}
          Validate
        </Button>
        <Button
          size="sm"
          className="h-7 text-[11.5px] gap-1.5"
          onClick={handleSave}
          disabled={!dirty || updating}
        >
          {updating ? <LoadingIcon className="w-3 h-3" /> : <Save className="w-3 h-3" />}
          Save
        </Button>
        {validatedJustNow && !validating && validationResult?.valid && (
          <StatusText tone="success" className="ml-1">
            Validated
          </StatusText>
        )}
      </div>

      {/* Resizable editor / side-panel split. extLayout persists drag position via localStorage. */}
      <div className="flex-1 min-h-0">
        <ResizablePanelGroup
          orientation="horizontal"
          defaultLayout={extLayout.defaultLayout}
          onLayoutChanged={extLayout.onLayoutChanged}
          className="divide-x divide-border"
        >
          <ResizablePanel id="extension-editor" defaultSize="58%" minSize="30%">
            <div className="flex flex-col min-h-0 h-full bg-background">
              <VrlEditor
                value={editedExt}
                onChange={setEditedExt}
                highlightedLine={highlightedTarget?.line ?? null}
                highlightSeq={highlightedTarget?.seq ?? 0}
                className="h-full rounded-none"
              />
            </div>
          </ResizablePanel>

          <ResizableHandle withHandle />

          <ResizablePanel id="extension-side-panel" defaultSize="42%" minSize="22%">
            <div className="flex flex-col min-h-0 h-full">
              <ParserTestLab
                logSourceId={source.id}
                vrlCode={source.parser_vrl}
                sourceType={effectiveSourceType(source)}
                sourceSlugs={effectiveSourceTypes(source)}
                sourceName={source.name}
                extensionVrl={editedExt}
                validationResult={validationResult}
                activeTab={sidePanelTab}
                onActiveTabChange={setSidePanelTab}
                highlightedLine={highlightedTarget?.line ?? null}
                onHighlightLine={handleSelectExtLine}
              />
            </div>
          </ResizablePanel>
        </ResizablePanelGroup>
      </div>
    </div>
  );
}

export default LogSourceDetail;

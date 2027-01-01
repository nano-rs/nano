// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-484 — redesigned /rules/editor/:id page.
//
// PR 1 scope (see NAN-484 ship plan): shell + left rule-rail + top bar with
// meta chips + CODE lens (CodeMirror) + bottom status strip + full save/load
// + lifecycle actions (pause/resume/archive/unarchive/delete/duplicate).
//
// Deferred to follow-on PRs in this issue: FORM + FLOW lenses (PR 2), MetaChip
// popover editing (PR 2), Inspector drawer — AI hints / Tests / Docs (PR 3),
// full TestDrawer (PR 4), sunset of the legacy editor (PR 5).
//
// Everything from `pages/RuleEditor.tsx` that isn't yet surfaced in the new
// chrome is preserved end-to-end: the YAML frontmatter round-trips via
// `serializeDetectionMetadata` / `parseDetectionMetadata`, `playbook_selector_mode`
// + `playbook_id` follow the YAML `playbook:` shorthand (NAN-452/NAN-453), and
// save posts the same full field set the legacy editor did.

import { useCallback, useEffect, useMemo, useRef, useState, Suspense } from 'react';
import { useNavigate, useParams, useSearchParams, useLocation } from 'react-router-dom';
import { AlertTriangle, ShieldPlus } from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';

import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useBreadcrumbTitle } from '@/hooks/useBreadcrumbTitle';
import {
  useDetections,
  useDetection,
  useDetectionStats,
  useUpdateDetection,
  useCreateDetection,
  useDeleteDetection,
  usePauseDetection,
  useResumeDetection,
  usePromoteDetection,
  useDemoteDetection,
  useFormatQuery,
  useFolderSettings,
  useSetFolderIcon,
  useClearFolderIcon,
  useMelodStatus,
  useTestDetection,
  useTestQuery,
  useRuleVersions,
} from '@/hooks/use-api';
import { useMitreData, tacticsToOptions, techniquesToOptions } from '@/hooks/useMitreData';
import { useAuth } from '@/contexts/AuthContext';
import { setMitreTactics, setMitreTechniques } from '@/lib/yaml-autocomplete';
import { toast } from 'sonner';
import {
  DEVIATIONS_ALERTING_DISABLED_REASON,
  isDeviationsRule,
  parseDetectionMetadata,
  serializeDetectionMetadata,
  findFrontmatterBounds,
  parseLookbackToMinutes,
  formatMinutesToDuration,
  createDetectionTemplate,
  hasDisallowedDeviationRankReference,
  MAX_LOOKBACK_MINUTES,
  encodePlaybookField,
  decodePlaybookField,
  type DetectionMetadata,
} from '@/lib/detection-metadata';
import { buildDraftDiffSnapshot } from '@/lib/npl-condition-diff';
import { Button } from '@/components/ui/button';
import { resetValidationCache, type CodeMirrorEditorRef } from '@/components/editor';
import type { ValidationState } from '@/components/editor/detection-linter';
import {
  SaveConfirmDialog,
  DeleteConfirmDialog,
  ArchiveConfirmDialog,
} from '@/components/detection';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';

import {
  RuleRail,
  EditorTopBar,
  CodeLens,
  FormLens,
  FlowLens,
  BottomTray,
  InspectorDrawer,
  RuleVersionDiffPane,
  TestDrawer,
  ValidationDetailsDialog,
  ArchivedRuleBanner,
  ruleEditorActionAccess,

  type CompareTarget,
  type DiffLayout,
  type RuleVersionSummary,
  type ViewMode,
} from '@/components/rule-editor';
import { usePivtCommands } from '@/enterprise/components/pivt/commands/router';
import { useRuleEditBridge, type PivtRuleEdit } from '@/hooks/use-rule-edit-bridge';
import { usePivtPage } from '@/contexts/pivt-page';
import { editQueryAction, ruleLifecycleActions, ruleSummary } from './rules/rulesPivt';
import { searchPivotAction } from './alerts/alertsPivt';
import { useCapabilities } from '@/hooks/use-capabilities';
import { UpstreamMergeModal } from '@/components/repositories/UpstreamMergeModal';
import { ruleDiffAccess } from '@/components/repositories/repository-action-policy';
import type {
  AiTriageHints,
  CanaryEventFixture,
  CaseVisibility,
  RuleVersionResponse,
} from '@/lib/api/types';

export function RuleEditorRedesign() {
  const navigate = useNavigate();
  const location = useLocation();
  const { id: routeId } = useParams();
  const [searchParams] = useSearchParams();
  const { user, hasPermission } = useAuth();

  const canCreate = hasPermission('detections:create');
  const canEdit = hasPermission('detections:edit');
  const canDelete = hasPermission('detections:delete');
  const canPromote = hasPermission('detections:promote');
  const upstreamDiffAccess = ruleDiffAccess(hasPermission);
  const isNewMode = location.pathname.endsWith('/new') || routeId === 'new';
  const id = isNewMode ? undefined : routeId;
  const noRuleSelected = !id && !isNewMode;

  // Seed params from AI / content / duplicate flows — all handled identically to
  // the legacy editor so existing entry points keep working.
  const duplicateId = searchParams.get('duplicate');
  const initialContent = searchParams.get('content') || '';
  const initialQuery = searchParams.get('query') || '';
  const initialName = searchParams.get('name') || '';
  const initialDescription = searchParams.get('description') || '';
  const initialSeverity = (searchParams.get('severity') || 'medium') as
    | 'critical'
    | 'high'
    | 'medium'
    | 'low'
    | 'informational';
  const initialNarrative = searchParams.get('narrative') || '';
  const initialTactics = searchParams.get('mitre_tactics')?.split(',').filter(Boolean) || [];
  const initialTechniques = searchParams.get('mitre_techniques')?.split(',').filter(Boolean) || [];
  const initialTags = searchParams.get('tags') || '';
  const rawDatasetParam = searchParams.get('dataset')?.trim().toLowerCase() || '';
  const initialDataset: DetectionMetadata['dataset'] | undefined =
    rawDatasetParam === 'logs' ||
    rawDatasetParam === 'spans' ||
    rawDatasetParam === 'metrics' ||
    rawDatasetParam === 'risk' ||
    rawDatasetParam === 'deviations'
      ? rawDatasetParam
      : undefined;
  const rawBaselineVer =
    (searchParams.get('baselineVersion') || searchParams.get('baseline_version') || '').trim();
  const initialBaselineVersion = /^\d+$/.test(rawBaselineVer) ? rawBaselineVer : '';
  // NAN-5850: "Draft rule" on MITRE Coverage opens `/rules/editor/new?mitre=T1059.001`
  // (plus `mitre_tactics=`); the blank template is seeded with that mapping.
  // Only well-formed ATT&CK ids reach the buffer, so a crafted link cannot
  // smuggle extra metadata lines into the new rule.
  const mitreParam = searchParams.get('mitre')?.trim().toUpperCase() || '';
  const initialMitre = /^T\d{4}(\.\d{3})?$/.test(mitreParam) ? mitreParam : '';
  const initialMitreTactics = (searchParams.get('mitre_tactics') || '')
    .split(',')
    .map((t) => t.trim().toUpperCase())
    .filter((t) => /^TA\d{4}$/.test(t))
    .join(',');

  // The rail's Archived tab lists deleted (archived) rules (NAN-3816).
  const { data: apiRules, loading: rulesLoading, refetch: refetchRules } = useDetections({ includeArchived: true });
  const { data: apiRule, loading: ruleLoading, error: ruleError, refetch: refetchRule } = useDetection(id);
  // NAN-5683: an archived (deleted) rule opened by URL is read-only. It no
  // longer runs and the API refuses every rule action but unarchive (404),
  // so nothing that writes, tests or tunes it is offered.
  const ruleArchived = !isNewMode && Boolean(apiRule?.archived);
  const { data: duplicateRule } = useDetection(duplicateId || undefined);
  const { mutate: updateDetection, loading: updating } = useUpdateDetection();
  const { mutate: createDetection, loading: creating } = useCreateDetection();
  const { mutate: deleteDetection } = useDeleteDetection();
  const { data: detectionStats } = useDetectionStats(28);
  const { mutate: pauseDetection, loading: pausing } = usePauseDetection();
  const { mutate: resumeDetection, loading: resuming } = useResumeDetection();
  const { mutate: promoteDetection, loading: promoting } = usePromoteDetection();
  const { mutate: demoteDetection, loading: demoting } = useDemoteDetection();
  const lifecyclePending = pausing || resuming || promoting || demoting;
  const { mutate: formatQuery } = useFormatQuery();
  const { data: folderSettingsData, refetch: refetchFolderSettings } = useFolderSettings();
  const { mutate: setFolderIconMutation } = useSetFolderIcon();
  const { mutate: clearFolderIconMutation } = useClearFolderIcon();
  const folderSettings = folderSettingsData ?? {};
  const { data: mitreData } = useMitreData();
  const { data: melodStatus } = useMelodStatus();
  const { mutate: testDetectionMut } = useTestDetection();
  const { mutate: testQueryMut } = useTestQuery();

  useDocumentTitle(isNewMode ? 'Editor: New rule' : apiRule?.name ? `Editor: ${apiRule.name}` : 'Rule Editor');
  useBreadcrumbTitle(isNewMode ? 'New Rule' : apiRule?.name || null);

  const editorRef = useRef<CodeMirrorEditorRef>(null);
  const [editorContent, setEditorContent] = useState(() => (isNewMode ? createDetectionTemplate(user?.name || '') : ''));
  const [savedContent, setSavedContent] = useState<string>('');
  // NAN-5683: every control mirrors the server check of the endpoint it calls
  // (see rule-action-access.ts); `canWrite` gates every buffer write.
  const ruleActions = ruleEditorActionAccess({
    isNewMode,
    hasRule: Boolean(id),
    archived: ruleArchived,
    unsavedEdits: !isNewMode && editorContent !== savedContent,
    canView: hasPermission('detections:view'),
    canCreate,
    canEdit,
    canDelete,
    canPromote,
    canSearch: hasPermission('search:execute'),
    canViewAlerts: hasPermission('alerts:view'),
    canMelodDetection: hasPermission('melod:detection'),
  });
  const canWrite = ruleActions.write;
  // Defense in depth: no buffer write lands on a read-only (archived) rule,
  // whatever the source (CodeMirror plugins, pivt, deep links).
  const canWriteRef = useRef(canWrite);
  canWriteRef.current = canWrite;
  const setEditorContentIfWritable = useCallback((next: string) => {
    if (canWriteRef.current) setEditorContent(next);
  }, []);
  const [validation, setValidation] = useState<ValidationState | null>(null);
  const [viewMode, setViewMode] = useState<ViewMode>('code');
  const [showSaveConfirm, setShowSaveConfirm] = useState(false);
  const [showDeleteConfirm, setShowDeleteConfirm] = useState(false);
  const [showArchiveConfirm, setShowArchiveConfirm] = useState(false);
  // Inspector state — collapsed by default on saved rules, expanded on new so
  // authors see the AI hints prompt up front (same heuristic as legacy).
  const [inspectorCollapsed, setInspectorCollapsed] = useState(() => !isNewMode);
  const [triageHints, setTriageHints] = useState<AiTriageHints>({ ignore_when: [], suspicious_when: [] });
  const [triageHintsChanged, setTriageHintsChanged] = useState(false);
  // Case-permissions state — surfaced via the Inspector Cases tab. Rule load
  // seeds these from apiRule (see the load effect); save payload includes
  // them so the backend writes visibility / group_ids / assigned_group.
  const [caseVisibility, setCaseVisibility] = useState<CaseVisibility>('public');
  const [caseGroupIds, setCaseGroupIds] = useState<string[]>([]);
  const [caseAssignedGroupId, setCaseAssignedGroupId] = useState<string | null>(null);
  const [caseChanged, setCaseChanged] = useState(false);
  // NAN-6444 — synthetic positive OCSF 1.10 canary attack fixtures.
  const [canaryEvents, setCanaryEvents] = useState<CanaryEventFixture[]>([]);
  const [canaryEventsChanged, setCanaryEventsChanged] = useState(false);
  const [testDrawerOpen, setTestDrawerOpen] = useState(false);
  const [validationDetailsOpen, setValidationDetailsOpen] = useState(false);
  // NAN-4595: drafting a new rule from a narrative runs in the pivt panel
  // (`@detection`); its "Open in editor" lands here through the rule-editor
  // bridge. The old auto-open NewRuleAiPanel aside is gone.
  const { capabilities } = useCapabilities();
  // NAN-4590: AI tuning runs in the pivt panel (panel-first, NAN-4588). The
  // Tune action sends `@tune`; pivt reads this editor and writes accepted
  // suggestions back through the rule-editor bridge below. A deployment that
  // turned AI tuning off (NAN-3219) gets the explanation in pivt.
  const aiTuningAvailable = capabilities.melod && capabilities.aiTuning;
  const { dispatch: pivtDispatch } = usePivtCommands();
  // `?merge=upstream` entry point — Rule Repositories page sends analysts
  // here when they click "Merge upstream" on a forked rule. Open the modal
  // once; after they apply or close, we leave the URL param alone (clearing
  // it would re-trigger on back-nav).
  const [upstreamMergeOpen, setUpstreamMergeOpen] = useState(false);

  // Version history — shared across Inspector Versions tab, main-pane diff,
  // and BottomTray count header (NAN-6288).
  const {
    data: apiRuleVersions,
    loading: versionsLoading,
    error: versionsError,
    refetch: refetchVersions,
  } = useRuleVersions(id);
  const sortedRuleVersions = useMemo(
    () => [...(apiRuleVersions ?? [])].sort((a, b) => b.version_number - a.version_number),
    [apiRuleVersions],
  );
  const versions = useMemo<RuleVersionSummary[]>(
    () =>
      sortedRuleVersions.map((v) => ({
        id: v.id,
        label: v.version_number != null ? `v${v.version_number}` : `#${v.id}`,
        versionNumber: v.version_number ?? undefined,
        when: v.created_at ? relativeTime(v.created_at) : undefined,
        by: v.created_by_name || v.created_by || undefined,
        msg: v.change_reason,
      })),
    [sortedRuleVersions],
  );
  // NAN-6288 — Read-only version comparison state in the main editor pane.
  // Stays open across right-rail tab switches (pivt/Cases/Versions); resets
  // when switching rules in RuleRail.
  const [comparingVersionId, setComparingVersionId] = useState<number | null>(null);
  const [compareTarget, setCompareTarget] = useState<CompareTarget>('current');
  const [diffLayout, setDiffLayout] = useState<DiffLayout>('split');
  const currentVersionRowRef = useRef<HTMLButtonElement | null>(null);
  const pendingRestoreCloseRef = useRef(false);
  // NAN-622 — when a `?version=` deep link is opened we hand the id to
  // InspectorDrawer; the Versions tab consumes it and clears it via
  // `onPendingVersionConsumed` so the next click re-fires the effect even
  // for the same id.
  const [pendingVersionFocusId, setPendingVersionFocusId] = useState<
    number | string | null
  >(null);

  useEffect(() => {
    pendingRestoreCloseRef.current = false;
    setComparingVersionId(null);
    setCompareTarget('current');
  }, [id]);

  // `?version=<id>` (the Matches Rule logic tab links version rows here):
  // once the rule loads, open the inspector on that version. Once per id.
  const versionParam = searchParams.get('version');
  const [consumedVersionParam, setConsumedVersionParam] = useState<string | null>(null);
  useEffect(() => {
    if (!apiRule || !versionParam || consumedVersionParam === versionParam) return;
    setConsumedVersionParam(versionParam);
    setInspectorCollapsed(false);
    setPendingVersionFocusId(versionParam);
  }, [apiRule, versionParam, consumedVersionParam]);

  // Populate MITRE autocomplete when the directory loads.
  useEffect(() => {
    if (mitreData) {
      if (mitreData.tactics?.length) setMitreTactics(tacticsToOptions(mitreData.tactics));
      if (mitreData.techniques?.length) setMitreTechniques(techniquesToOptions(mitreData.techniques));
    }
  }, [mitreData]);

  // Seed editor from (in priority order): `content` param → AI query → duplicate
  // rule → apiRule → blank template. Each branch runs exactly once per rule ID.
  useEffect(() => {
    if (isNewMode && initialContent) {
      setEditorContent(initialContent);
      setSavedContent('');
      setCanaryEvents([]);
      setCanaryEventsChanged(false);
    }
  }, [isNewMode, initialContent]);

  useEffect(() => {
    if (isNewMode && !initialContent && initialQuery) {
      const nonLogsDataset = Boolean(initialDataset && initialDataset !== 'logs');
      const content = serializeDetectionMetadata(
        {
          title: initialName,
          description: initialDescription,
          author: user?.name || '',
          severity: initialSeverity,
          mode: 'staging',
          detection_mode: nonLogsDataset ? 'scheduled' : 'realtime',
          ...(initialDataset ? { dataset: initialDataset } : {}),
          ...(initialBaselineVersion ? { baseline_version: initialBaselineVersion } : {}),
          ...(nonLogsDataset ? { schedule: '*/15 * * * *', lookback: '1h' } : {}),
          tags: initialTags,
          narrative: initialNarrative,
          mitre_tactics: initialTactics.join(', '),
          mitre_techniques: initialTechniques.join(', '),
        },
        initialQuery,
      );
      setEditorContent(content);
      setSavedContent('');
      setCanaryEvents([]);
      setCanaryEventsChanged(false);
    }
    // initialTactics / initialTechniques are split arrays derived from the
    // query string once per mount — not reactive, so intentionally excluded
    // from the dependency list to avoid re-serializing on every render.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [
    isNewMode,
    initialContent,
    initialQuery,
    initialName,
    initialDescription,
    initialSeverity,
    initialNarrative,
    initialTags,
    initialDataset,
    initialBaselineVersion,
    user?.name,
  ]);

  useEffect(() => {
    if (isNewMode && duplicateRule && duplicateId) {
      const severity = duplicateRule.severity;
      const lookback = duplicateRule.lookback_minutes
        ? formatMinutesToDuration(duplicateRule.lookback_minutes)
        : '15m';
      const content = serializeDetectionMetadata(
        {
          title: `${duplicateRule.name}_copy`,
          description: duplicateRule.description || '',
          author: user?.name || duplicateRule.author || '',
          severity,
          mode: 'staging',
          detection_mode: duplicateRule.detection_mode === 'scheduled' ? 'scheduled' : 'realtime',
          dataset: duplicateRule.dataset || 'logs',
          ...(duplicateRule.baseline_version != null
            ? { baseline_version: String(duplicateRule.baseline_version) }
            : {}),
          schedule: duplicateRule.schedule_cron || '',
          lookback,
          // Carry the source rule's folder into the duplicate so the new rule
          // lands in the same folder by default (NAN-729).
          folder: duplicateRule.folder || '',
          tags: duplicateRule.tags?.join(', ') || '',
          narrative: duplicateRule.narrative || '',
          mitre_tactics: duplicateRule.mitre_tactics?.join(', ') || '',
          mitre_techniques: duplicateRule.mitre_techniques?.join(', ') || '',
          reference_url: duplicateRule.reference_url || '',
          playbook: encodePlaybookField(duplicateRule.playbook_selector_mode, duplicateRule.playbook_id),
        },
        duplicateRule.query,
      );
      setEditorContent(content);
      setSavedContent(content);
      setCanaryEvents(duplicateRule.canary_events ?? []);
      setCanaryEventsChanged(false);
      toast.success('Rule duplicated', {
        description: `Editing copy of "${duplicateRule.name}". Rename before saving.`,
      });
    }
  }, [isNewMode, duplicateRule, duplicateId, user?.name]);

  // Load existing rule → serialize to YAML → seed editor + dirty baseline.
  useEffect(() => {
    resetValidationCache();
    if (apiRule) {
      // NAN-5716: load exactly what is stored. Coercing `informational` to
      // `low`, or filling a NULL lookback with a synthesized `15m`, rewrote
      // those columns on any save (a repository-linked rule then read DRIFT).
      const severity = apiRule.severity;
      const lookback = apiRule.lookback_minutes ? formatMinutesToDuration(apiRule.lookback_minutes) : '';
      const content = serializeDetectionMetadata(
        {
          title: apiRule.name,
          description: apiRule.description || '',
          author: apiRule.author || user?.name || '',
          severity,
          mode: apiRule.mode,
          detection_mode: apiRule.detection_mode === 'scheduled' ? 'scheduled' : 'realtime',
          dataset: apiRule.dataset || 'logs',
          ...(apiRule.baseline_version != null
            ? { baseline_version: String(apiRule.baseline_version) }
            : {}),
          schedule: apiRule.schedule_cron || '',
          lookback,
          // NAN-729: round-trip folder through the YAML body so the meta-row
          // folder picker has a current value to display and the save payload
          // can persist picker changes via `buildPayload` below.
          folder: apiRule.folder || '',
          tags: apiRule.tags?.join(', ') || '',
          narrative: apiRule.narrative || '',
          mitre_tactics: apiRule.mitre_tactics?.join(', ') || '',
          mitre_techniques: apiRule.mitre_techniques?.join(', ') || '',
          reference_url: apiRule.reference_url || '',
          alert_mode: (apiRule.alert_mode || 'grouped') as 'grouped' | 'per_event',
          playbook: encodePlaybookField(apiRule.playbook_selector_mode, apiRule.playbook_id),
        },
        apiRule.query,
      );
      setEditorContent(content);
      setSavedContent(content);
      // Seed the Cases tab state from the loaded rule so edits round-trip.
      setCaseVisibility(apiRule.case_visibility ?? 'public');
      setCaseGroupIds((apiRule.case_groups || []).map((g) => g.id));
      setCaseAssignedGroupId(apiRule.case_assigned_group ?? null);
      setCaseChanged(false);
      // Inspector state follows the rule.
      if (apiRule.ai_triage_hints) {
        setTriageHints({
          ignore_when: apiRule.ai_triage_hints.ignore_when || [],
          suspicious_when: apiRule.ai_triage_hints.suspicious_when || [],
          context: apiRule.ai_triage_hints.context,
        });
      } else {
        setTriageHints({ ignore_when: [], suspicious_when: [] });
      }
      setTriageHintsChanged(false);
      setCanaryEvents(apiRule.canary_events ?? []);
      setCanaryEventsChanged(false);
      if (pendingRestoreCloseRef.current) {
        pendingRestoreCloseRef.current = false;
        setComparingVersionId(null);
        requestAnimationFrame(() => {
          currentVersionRowRef.current?.focus();
        });
      }
    }
  }, [apiRule, user?.name]);

  // Keep comparison open if a post-restore rule refetch hits a transient error
  // so stale unsaved edits never flash into the editor.
  useEffect(() => {
    if (pendingRestoreCloseRef.current && !ruleLoading && ruleError) {
      pendingRestoreCloseRef.current = false;
      toast.error('Restored version, but could not refresh the rule. Retry or reload the page.');
    }
  }, [ruleLoading, ruleError]);


  // Clear stale buffer when landing on bare `/rules/editor` with no rule selected.
  useEffect(() => {
    if (noRuleSelected) {
      setEditorContent('');
      setSavedContent('');
      setValidation(null);
      setTriageHintsChanged(false);
      setCaseChanged(false);
      setCanaryEvents([]);
      setCanaryEventsChanged(false);
    }
  }, [noRuleSelected]);

  // Reset draft when entering /new without any seed params.
  useEffect(() => {
    if (isNewMode && !duplicateId && !initialQuery && !initialContent) {
      const tpl = createDetectionTemplate(user?.name || '', initialMitre ? {
        mitre_techniques: initialMitre,
        mitre_tactics: initialMitreTactics.split(',').map((t) => t.trim()).filter(Boolean).join(', '),
      } : {});
      setEditorContent(tpl);
      setSavedContent(tpl);
      setCanaryEvents([]);
      setCanaryEventsChanged(false);
    }
  }, [isNewMode, duplicateId, initialQuery, initialContent, initialMitre, initialMitreTactics, user?.name]);

  // Open the upstream-merge modal when the analyst arrives from the Rule
  // Repositories page with `?merge=upstream`. We fire once when a saved rule
  // is loaded so the modal has a concrete ID to fetch the diff against.
  useEffect(() => {
    // NAN-5683: a merge writes the buffer, so a read-only (archived) rule
    // ignores the link.
    if (!isNewMode && id && apiRule?.id === id && canWrite && searchParams.get('merge') === 'upstream') {
      setUpstreamMergeOpen(true);
    }
  }, [isNewMode, id, apiRule?.id, canWrite, searchParams]);

  // Auto-open the TestDrawer when arriving with `?test=1` (e.g. from the
  // Matches page's "Open test drawer" button — NAN-495). Fires once per
  // navigation; we don't strip the param so back-nav can re-open it if needed.
  useEffect(() => {
    // NAN-5683: an archived rule has no test (404), so the link is ignored.
    if (!isNewMode && id && apiRule?.id === id && ruleActions.test && searchParams.get('test') === '1') {
      setTestDrawerOpen(true);
    }
  }, [isNewMode, id, apiRule?.id, ruleActions.test, searchParams]);

  const parsed = useMemo(() => parseDetectionMetadata(editorContent), [editorContent]);
  const metadata = parsed.metadata;
  const actualQuery = parsed.query;
  const titleValid = !metadata.title || /^[a-z0-9_-]+$/.test(metadata.title);
  const saving = updating || creating;

  const hasChanges = useMemo(() => {
    if (!isNewMode && ruleLoading) return false;
    if (!isNewMode && !savedContent) return false;
    return editorContent !== savedContent || triageHintsChanged || caseChanged || canaryEventsChanged;
  }, [editorContent, savedContent, isNewMode, ruleLoading, triageHintsChanged, caseChanged, canaryEventsChanged]);

  const detectionModeLens = useMemo<'realtime' | 'scheduled' | null>(() => {
    if (metadata.detection_mode === 'scheduled') return 'scheduled';
    if (metadata.detection_mode === 'realtime') return 'realtime';
    return null;
  }, [metadata.detection_mode]);

  // NAN-1688 — flip a scheduled rule to real-time from the validation-tray
  // nudge. Patches the YAML the same way FormLens's mode toggle does. Only
  // offered when the backend reports the query is real-time eligible (see
  // ValidateCard) AND the dataset supports the MV path — spans/metrics are
  // scheduled-only, mirroring FormLens's lockout.
  const switchToRealtime = useCallback(() => {
    if (!canWrite) return;
    setComparingVersionId(null);
    setEditorContent(serializeDetectionMetadata({ ...metadata, detection_mode: 'realtime' }, actualQuery));
  }, [canWrite, metadata, actualQuery]);

  const realtimeNudgeAvailable =
    canWrite && detectionModeLens === 'scheduled' && (metadata.dataset || 'logs') === 'logs';

  // Browser close / refresh guard — mirrors the legacy editor.
  useEffect(() => {
    const shouldBlock = hasChanges || (isNewMode && (actualQuery.trim() || metadata.title));
    const handler = (e: BeforeUnloadEvent) => {
      if (!shouldBlock) return;
      e.preventDefault();
      e.returnValue = '';
    };
    window.addEventListener('beforeunload', handler);
    return () => window.removeEventListener('beforeunload', handler);
  }, [hasChanges, isNewMode, actualQuery, metadata.title]);

  // In-app nav guard — the app uses BrowserRouter (not a data router) so
  // `useBlocker` isn't available. We intercept nav sources that can fire while
  // the editor is dirty (primarily the left rail) and prompt the user to
  // confirm before navigating away. Browser close / refresh is covered by the
  // beforeunload handler above.
  const shouldBlockNav = hasChanges || (isNewMode && (Boolean(actualQuery.trim()) || Boolean(metadata.title)));
  // A path, or a history delta (`-1` for the top bar's Back).
  const [pendingNavPath, setPendingNavPath] = useState<string | number | null>(null);
  const goTo = useCallback(
    (target: string | number) => {
      if (typeof target === 'number') navigate(target);
      else navigate(target);
    },
    [navigate],
  );
  const requestNav = useCallback(
    (path: string | number) => {
      if (shouldBlockNav) {
        setPendingNavPath(path);
      } else {
        goTo(path);
      }
    },
    [shouldBlockNav, goTo],
  );

  const validateSaveReady = useCallback((): string | null => {
    const name = metadata.title?.trim();
    if (!name || !actualQuery.trim()) return 'Title and query are required.';
    if (!titleValid) {
      return 'Title must use snake_case (lowercase, numbers, underscores, hyphens only, no spaces).';
    }
    const missing: string[] = [];
    if (!metadata.description?.trim()) missing.push('description');
    if (!metadata.author?.trim()) missing.push('author');
    if (!metadata.severity) missing.push('severity');
    if (!metadata.mitre_tactics?.trim()) missing.push('mitre_tactics');
    if (!metadata.mitre_techniques?.trim()) missing.push('mitre_techniques');
    if (missing.length) return `Missing required fields: ${missing.join(', ')}`;
    // NAN-1825: pre-save mirror of the backend feedback-loop guard (NAN-1805).
    // A dataset=risk rule queries accumulated risk — a `| risk` command in its
    // body would feed the rule's own input, and the server rejects it. Catch
    // it here so the analyst gets the message before a failed save round-trip.
    // The regex matches the `| risk` COMMAND only: `risk\b` does not match
    // field references like `| where risk_score > 10` (word boundary fails
    // before the underscore).
    if (metadata.dataset === 'risk' && /\|\s*risk\b/.test(actualQuery)) {
      return 'Risk rules query accumulated risk; they cannot contain a `| risk` command (it would feed the rule\'s own input). Remove the `| risk` pipe.';
    }
    if (isDeviationsRule(metadata.dataset, actualQuery) && metadata.mode === 'alerting') {
      return DEVIATIONS_ALERTING_DISABLED_REASON;
    }
    if (metadata.dataset === 'deviations' && hasDisallowedDeviationRankReference(actualQuery)) {
      return 'Deviations rules cannot reference `deviation.rank` or `deviation.priority_score`. Filter on stable baseline measurements (`deviation.observed`, `deviation.expected`, `deviation.surprise_bits`, `deviation.active_days`, `deviation.coverage`) instead.';
    }
    if (metadata.lookback) {
      const m = parseLookbackToMinutes(metadata.lookback);
      if (m !== null && m > MAX_LOOKBACK_MINUTES) {
        return 'Lookback cannot exceed 7 days (10080 minutes).';
      }
    }
    return null;
  }, [metadata, actualQuery, titleValid]);

  const buildPayload = useCallback(() => {
    const severity = metadata.severity || 'medium';
    const mode = (metadata.mode || 'staging') as 'staging' | 'live' | 'alerting';
    const detectionMode = metadata.detection_mode === 'scheduled' ? 'scheduled' : 'real-time';
    const schedule = metadata.schedule || (detectionMode === 'real-time' ? '*/30 * * * * *' : '');
    const lookbackMinutes = metadata.lookback ? parseLookbackToMinutes(metadata.lookback) : undefined;
    const tags = metadata.tags ? metadata.tags.split(',').map((t) => t.trim()).filter(Boolean) : undefined;
    const mitreTactics = metadata.mitre_tactics
      ? metadata.mitre_tactics.split(',').map((t) => t.trim()).filter(Boolean)
      : undefined;
    const mitreTechniques = metadata.mitre_techniques
      ? metadata.mitre_techniques.split(',').map((t) => t.trim()).filter(Boolean)
      : undefined;
    return {
      name: metadata.title!.trim(),
      description: metadata.description || undefined,
      query: actualQuery,
      severity,
      mode,
      detection_mode: detectionMode as 'scheduled' | 'real-time',
      schedule_cron: schedule || undefined,
      lookback_minutes: lookbackMinutes || undefined,
      // NAN-1561/NAN-1825: send the dataset explicitly whenever the YAML sets
      // one — including 'logs'. Updates are patch-based server-side
      // (COALESCE keeps the stored value when omitted), so omitting 'logs'
      // made it impossible to flip a spans/metrics/risk rule back to logs.
      // Rules whose YAML has no dataset key keep omitting it (unchanged).
      dataset: metadata.dataset || undefined,
      ...(metadata.dataset === 'deviations' &&
      metadata.baseline_version &&
      /^\d+$/.test(metadata.baseline_version.trim())
        ? { baseline_version: Number(metadata.baseline_version.trim()) }
        : {}),
      // NAN-1825: mirror the backend feedback-loop guard (NAN-1805). A
      // dataset=risk rule's findings feed the risk dataset itself, so it must
      // not contribute risk: the server requires risk_score EXPLICITLY 0
      // (omitted falls back to a severity-derived nonzero default) and empty
      // risk_modifiers on the effective post-patch rule. Non-risk rules keep
      // omitting both so existing rule-level values are untouched.
      ...(metadata.dataset === 'risk' ? { risk_score: 0, risk_modifiers: [] } : {}),
      narrative: metadata.narrative || undefined,
      author: metadata.author || undefined,
      tags,
      mitre_tactics: mitreTactics,
      mitre_techniques: mitreTechniques,
      reference_url: metadata.reference_url || undefined,
      alert_mode: metadata.alert_mode || undefined,
      // NAN-729: persist folder edits made via the meta-row folder chip
      // (which round-trip through the YAML body) and the YAML editor
      // directly. RuleRail's drag-drop path also writes this field via a
      // separate eager-save, so dropping a value here just keeps the body
      // and column in lock-step on full saves.
      folder: metadata.folder?.trim() || undefined,
      // Preserve any legacy `playbook:` YAML frontmatter when saving an edited rule.
      ...(() => {
        const { mode, playbookId } = decodePlaybookField(metadata.playbook);
        return {
          playbook_selector_mode: mode,
          playbook_id: mode === 'specific' ? playbookId : null,
        };
      })(),
      // AI triage hints — editable via the Inspector AI tab.
      ai_triage_hints: triageHints,
      // Case-permissions round-trip — editable via the Inspector Cases tab.
      case_visibility: caseVisibility,
      case_group_ids: caseGroupIds,
      case_assigned_group: caseAssignedGroupId,
      // NAN-6444: synthetic positive OCSF 1.10 canary attack fixtures.
      canary_events: canaryEvents,
    };
  }, [
    metadata,
    actualQuery,
    triageHints,
    caseVisibility,
    caseGroupIds,
    caseAssignedGroupId,
    canaryEvents,
  ]);

  const handleConfirmSave = useCallback(async () => {
    if (!id) return;
    const err = validateSaveReady();
    if (err) {
      toast.error('Cannot save rule', { description: err });
      return;
    }
    try {
      const payload = buildPayload();
      const result = await updateDetection({ id, data: payload });
      if (result.warning) {
        toast.warning('Rule updated with changes', { description: result.warning, duration: 8000 });
      } else {
        toast.success('Rule updated');
      }
      setSavedContent(editorContent);
      setTriageHintsChanged(false);
      setCaseChanged(false);
      setCanaryEventsChanged(false);
      setShowSaveConfirm(false);
      refetchVersions();
      refetchRules();
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : 'Failed to update rule.';
      setShowSaveConfirm(false);
      toast.error('Save failed', { description: msg, duration: 10000 });
    }
  }, [id, validateSaveReady, buildPayload, updateDetection, editorContent, refetchRules, refetchVersions]);

  const handleConfirmCreate = useCallback(async () => {
    const err = validateSaveReady();
    if (err) {
      toast.error('Cannot create rule', { description: err });
      return;
    }
    try {
      const payload = buildPayload();
      const result = await createDetection(payload);
      if (result.warning) {
        toast.warning('Rule created with changes', { description: result.warning, duration: 8000 });
      } else {
        toast.success('Rule created');
      }
      setSavedContent(editorContent);
      setTriageHintsChanged(false);
      setCaseChanged(false);
      setCanaryEventsChanged(false);
      refetchRules();
      navigate(`/rules/editor/${result.id}`, { replace: true });
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : 'Failed to create rule.';
      toast.error('Create failed', { description: msg, duration: 10000 });
    }
  }, [validateSaveReady, buildPayload, createDetection, editorContent, navigate, refetchRules]);

  const handleSave = useCallback(() => {
    if (comparingVersionId !== null) return;
    if (isNewMode) {
      handleConfirmCreate();
    } else {
      setShowSaveConfirm(true);
    }
  }, [comparingVersionId, isNewMode, handleConfirmCreate]);

  const handleDiscard = useCallback(() => {
    if (comparingVersionId !== null) return;
    if (apiRule) {
      setEditorContent(savedContent);
      setCanaryEvents(apiRule.canary_events ?? []);
      setCanaryEventsChanged(false);
    }
  }, [comparingVersionId, apiRule, savedContent]);

  const handleFormat = useCallback(async () => {
    if (comparingVersionId !== null) return;
    if (!actualQuery.trim()) {
      toast.error('Nothing to format', { description: 'Query is empty' });
      return;
    }
    try {
      const result = await formatQuery(actualQuery);
      const next = serializeDetectionMetadata(metadata, result.formatted_query);
      setEditorContent(next);
      toast.success('Query formatted');
    } catch (e: unknown) {
      toast.error('Format failed', { description: e instanceof Error ? e.message : 'Unknown error' });
    }
  }, [comparingVersionId, actualQuery, metadata, formatQuery]);

  // NAN-729: meta-row folder picker round-trips through the YAML body — the
  // edit becomes part of the editor's dirty state and ships with the next
  // save. Mirrors how every other meta field works (severity, mode, etc.).
  // RuleRail's drag-drop is a separate eager-save path; the two converge on
  // `apiRule.folder` after the next reload.
  const handleFolderChange = useCallback(
    (folder: string) => {
      const next = serializeDetectionMetadata(
        { ...metadata, folder: folder || '' },
        actualQuery,
      );
      setEditorContent(next);
    },
    [metadata, actualQuery],
  );

  // NAN-729: folder choices for the meta-row picker. Canonical five plus any
  // folder currently set on a rule (case-insensitive dedupe so "endpoint" and
  // "Endpoint" don't both show up). Custom folders the picker creates flow
  // through the YAML body; on save they show up in this list automatically.
  const availableFolders = useMemo(() => {
    const seen = new Set<string>();
    const out: string[] = [];
    for (const r of apiRules || []) {
      // NAN-5773: deleted (archived) rules don't keep their folder listed.
      if (r.archived) continue;
      const f = (r.folder || '').trim();
      if (!f) continue;
      const lower = f.toLowerCase();
      if (seen.has(lower)) continue;
      seen.add(lower);
      out.push(f);
    }
    return out;
  }, [apiRules]);

  const handleDelete = useCallback(async () => {
    if (!id) return;
    try {
      await deleteDetection(id);
      toast.success('Rule deleted');
      setShowDeleteConfirm(false);
      const tpl = createDetectionTemplate(user?.name || '');
      setEditorContent(tpl);
      setSavedContent(tpl);
      refetchRules();
      navigate('/rules/editor/new');
    } catch {
      toast.error('Failed to delete rule');
      setShowDeleteConfirm(false);
    }
  }, [id, deleteDetection, user?.name, refetchRules, navigate]);

  const handleArchive = useCallback(async () => {
    if (!id) return;
    try {
      await updateDetection({ id, data: { archived: true } });
      toast.success('Rule archived');
      refetchRules();
      navigate('/rules/editor/new');
    } catch {
      toast.error('Failed to archive rule');
    }
    setShowArchiveConfirm(false);
  }, [id, updateDetection, refetchRules, navigate]);

  const handleUnarchive = useCallback(async () => {
    if (!id) return;
    try {
      await updateDetection({ id, data: { archived: false, mode: 'staging' } });
      toast.success('Rule unarchived', { description: 'Detection rule moved to staging.' });
      refetchRules();
      refetchRule();
    } catch {
      toast.error('Failed to unarchive rule');
    }
  }, [id, updateDetection, refetchRules, refetchRule]);

  const handleTogglePause = useCallback(async () => {
    if (!id || !apiRule || !canPromote || lifecyclePending) return;
    try {
      if (apiRule.mode === 'paused') {
        await resumeDetection({ id, expectedMode: apiRule.mode });
        toast.success('Rule resumed');
      } else {
        await pauseDetection({ id, expectedMode: apiRule.mode });
        toast.success('Rule paused');
      }
      refetchRules();
      refetchRule();
    } catch {
      toast.error('Failed to update rule status');
    }
  }, [id, apiRule, canPromote, lifecyclePending, pauseDetection, resumeDetection, refetchRules, refetchRule]);

  const handlePromote = useCallback(async () => {
    if (!id || !apiRule || !canPromote || lifecyclePending) return;
    try {
      const updated = await promoteDetection({ id, expectedMode: apiRule.mode });
      toast.success(`Promoted to ${updated.mode}`);
      refetchRules();
      refetchRule();
    } catch {
      toast.error('Failed to promote rule');
    }
  }, [id, apiRule, canPromote, lifecyclePending, promoteDetection, refetchRules, refetchRule]);

  const handleDemote = useCallback(async () => {
    if (!id || !apiRule || !canPromote || lifecyclePending) return;
    try {
      const updated = await demoteDetection({ id, expectedMode: apiRule.mode });
      toast.success(`Demoted to ${updated.mode}`);
      refetchRules();
      refetchRule();
    } catch {
      toast.error('Failed to demote rule');
    }
  }, [id, apiRule, canPromote, lifecyclePending, demoteDetection, refetchRules, refetchRule]);

  const handleOpenTune = useCallback(() => {
    if (!aiTuningAvailable) {
      toast.error('pivt tuning is not available', {
        description: 'This workspace has no AI provider or pivt tuning entitlement.',
      });
      return;
    }
    // Same as typing `@tune` in pivt on this rule: tunes in the pivt panel.
    pivtDispatch('@tune');
  }, [aiTuningAvailable, pivtDispatch]);

  // Rail row actions — act on any rule in the list, not just the focused one.
  // Each short-circuits into the same mutation hooks the topbar uses.
  const railRowActions = useMemo(() => {
    const findRule = (ruleId: string) => apiRules?.find((r) => r.id === ruleId);
    return {
      onViewMatches: (ruleId: string) => navigate(`/rules/${ruleId}/matches`),
      onDuplicate: canCreate
        ? (ruleId: string) => navigate(`/rules/editor/new?duplicate=${ruleId}`)
        : undefined,
      lifecyclePending,
      onTogglePause: canPromote ? async (ruleId: string) => {
        const rule = findRule(ruleId);
        if (!rule || lifecyclePending) return;
        try {
          if (rule.mode === 'paused') {
            await resumeDetection({ id: ruleId, expectedMode: rule.mode });
            toast.success('Rule resumed');
          } else {
            await pauseDetection({ id: ruleId, expectedMode: rule.mode });
            toast.success('Rule paused');
          }
          refetchRules();
          if (ruleId === id) refetchRule();
        } catch {
          toast.error('Failed to update rule status');
        }
      } : undefined,
      onPromote: canPromote ? async (ruleId: string) => {
        const rule = findRule(ruleId);
        if (!rule || lifecyclePending) return;
        try {
          const updated = await promoteDetection({ id: ruleId, expectedMode: rule.mode });
          toast.success(`Promoted to ${updated.mode}`);
          refetchRules();
          if (ruleId === id) refetchRule();
        } catch {
          toast.error('Failed to promote rule');
        }
      } : undefined,
      onDemote: canPromote ? async (ruleId: string) => {
        const rule = findRule(ruleId);
        if (!rule || lifecyclePending) return;
        try {
          const updated = await demoteDetection({ id: ruleId, expectedMode: rule.mode });
          toast.success(`Demoted to ${updated.mode}`);
          refetchRules();
          if (ruleId === id) refetchRule();
        } catch {
          toast.error('Failed to demote rule');
        }
      } : undefined,
      // NAN-5683: archiving IS deleting (NAN-5672), so it needs
      // detections:delete; unarchive restores a lifecycle (edit + promote).
      onArchive: canEdit && canDelete ? async (ruleId: string) => {
        try {
          await updateDetection({ id: ruleId, data: { archived: true } });
          toast.success('Rule archived');
          refetchRules();
          if (ruleId === id) navigate('/rules/editor/new');
        } catch {
          toast.error('Failed to archive rule');
        }
      } : undefined,
      onUnarchive: canEdit && canPromote ? async (ruleId: string) => {
        try {
          await updateDetection({ id: ruleId, data: { archived: false, mode: 'staging' } });
          toast.success('Rule unarchived');
          refetchRules();
          if (ruleId === id) refetchRule();
        } catch {
          toast.error('Failed to unarchive rule');
        }
      } : undefined,
      onDelete: canDelete ? async (ruleId: string) => {
        const rule = findRule(ruleId);
        const name = rule?.name || 'this rule';
        if (!window.confirm(`Delete ${name}? It stops running and moves to Archived; its matches and alerts are kept.`)) return;
        try {
          await deleteDetection(ruleId);
          toast.success('Rule deleted');
          refetchRules();
          if (ruleId === id) navigate('/rules/editor/new');
        } catch {
          toast.error('Failed to delete rule');
        }
      } : undefined,
    };
  }, [
    canCreate,
    canEdit,
    canDelete,
    canPromote,
    lifecyclePending,
    apiRules,
    id,
    navigate,
    pauseDetection,
    resumeDetection,
    promoteDetection,
    demoteDetection,
    updateDetection,
    deleteDetection,
    refetchRules,
    refetchRule,
  ]);

  const handleOpenTest = useCallback(() => {
    if (comparingVersionId !== null) return;
    if (!actualQuery.trim()) {
      toast.error('Nothing to test', { description: 'Query is empty. Write one in Code first.' });
      return;
    }
    setTestDrawerOpen(true);
  }, [comparingVersionId, actualQuery]);

  const handleViewMode = useCallback((m: ViewMode) => {
    setComparingVersionId(null);
    setViewMode(m);
  }, []);

  const activeRuleVersion = useMemo(
    () => sortedRuleVersions.find((v) => v.is_active) ?? sortedRuleVersions[0] ?? null,
    [sortedRuleVersions],
  );
  const selectedCompareIndex = useMemo(
    () =>
      comparingVersionId != null
        ? sortedRuleVersions.findIndex((v) => v.id === comparingVersionId)
        : -1,
    [sortedRuleVersions, comparingVersionId],
  );
  const selectedCompareVersion =
    selectedCompareIndex >= 0 ? sortedRuleVersions[selectedCompareIndex] : null;
  const previousCompareVersion =
    selectedCompareIndex >= 0 ? (sortedRuleVersions[selectedCompareIndex + 1] ?? null) : null;
  const isComparingVersion = selectedCompareVersion !== null;

  const handleSelectVersion = useCallback(
    (version: RuleVersionResponse | null) => {
      if (!version) {
        setComparingVersionId(null);
        return;
      }
      const versionIsCurrent = version.id === activeRuleVersion?.id;
      setComparingVersionId(version.id);
      setCompareTarget(versionIsCurrent && hasChanges ? 'draft' : 'current');
    },
    [activeRuleVersion, hasChanges],
  );

  const handleCloseComparison = useCallback(() => {
    setComparingVersionId(null);
    requestAnimationFrame(() => {
      currentVersionRowRef.current?.focus();
    });
  }, []);

  // Pressing Esc closes read-only version comparison when no modal/menu owns it.
  useEffect(() => {
    if (!isComparingVersion) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      if (
        document.querySelector(
          '[role="alertdialog"][data-state="open"], [role="dialog"][data-state="open"], [role="listbox"][data-state="open"], [role="menu"][data-state="open"]',
        )
      ) {
        return;
      }
      e.preventDefault();
      handleCloseComparison();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isComparingVersion, handleCloseComparison]);

  const draftDiffSnapshot = useMemo(
    () =>
      hasChanges
        ? buildDraftDiffSnapshot({ query: actualQuery, metadata, triageHints })
        : null,
    [hasChanges, actualQuery, metadata, triageHints],
  );

  const yamlLineInfo = useMemo(() => {
    const source =
      compareTarget === 'draft' && hasChanges
        ? editorContent
        : savedContent || editorContent;
    const doc = source.replace(/\r\n?/g, '\n');
    const bounds = findFrontmatterBounds(doc);
    if (!bounds) return { queryStartLine: undefined, settingsLineRange: undefined };
    const closeLine = doc.slice(0, bounds.closeEnd).split('\n').length;
    const afterFrontmatter = doc.slice(bounds.queryStart);
    const leadingBlanks = afterFrontmatter.match(/^(?:[ \t]*\n)*/)?.[0] ?? '';
    const leadingNewlines = (leadingBlanks.match(/\n/g) ?? []).length;
    const queryStartLine = closeLine + 1 + leadingNewlines;
    return {
      queryStartLine,
      settingsLineRange: [1, closeLine] as [number, number],
    };
  }, [compareTarget, hasChanges, savedContent, editorContent]);

  const handleHintsChange = useCallback((next: AiTriageHints) => {
    // NAN-5683: hints are part of the rule; a read-only rule takes no edit.
    if (!canWriteRef.current) return;
    setTriageHints(next);
    setTriageHintsChanged(true);
  }, []);

  // NAN-4590: rule-editor bridge for pivt panel runs. pivt reads the focused
  // rule (query, hints, access) and writes accepted suggestions (a tuned
  // query, triage hints) into the buffer as unsaved edits; Save then writes
  // the rule version + audit like any hand edit.
  const applyPivtEdit = useCallback((edit: PivtRuleEdit) => {
    // NAN-5683: the bridge already refuses a read-only rule; never write past it.
    if (!canWriteRef.current) return;
    setComparingVersionId(null);
    if (edit.kind === 'query') {
      setEditorContent((prev) => serializeDetectionMetadata(parseDetectionMetadata(prev).metadata, edit.query));
    } else if (edit.kind === 'content') {
      // NAN-4595: a pivt-drafted rule for the new-rule editor. Fill what the
      // draft leaves to the editor (author, default detection mode).
      const draft = parseDetectionMetadata(edit.content);
      setEditorContent(
        serializeDetectionMetadata(
          {
            ...draft.metadata,
            author: draft.metadata.author || user?.name || '',
            detection_mode: draft.metadata.detection_mode || 'realtime',
          },
          draft.query,
        ),
      );
    } else {
      handleHintsChange(edit.hints);
      setInspectorCollapsed(false);
    }
  }, [handleHintsChange, user?.name]);
  useRuleEditBridge({
    ready: isNewMode || (!ruleLoading && apiRule?.id === id && savedContent !== ''),
    snapshot: {
      ruleId: isNewMode ? null : (id ?? null),
      ruleName: apiRule?.name || metadata.title || '',
      query: actualQuery,
      hints: triageHints,
      canEdit: canWrite,
      // The AI side of tuning (POST /api/melod/detection/tune's permissions);
      // edit access is `canEdit`, so pivt can say which one is missing.
      tuneAvailable:
        aiTuningAvailable &&
        !ruleArchived &&
        ['detections:view', 'search:execute', 'alerts:view', 'melod:detection'].every((p) => hasPermission(p)),
      archived: ruleArchived,
    },
    onApply: applyPivtEdit,
    navState: location.state,
    clearNavState: () => navigate(`${location.pathname}${location.search}${location.hash}`, { replace: true, state: null }),
  });

  // NAN-5592: pivt knows this rule (saved vs the unsaved buffer, validation)
  // and can propose a query edit (into the buffer, unsaved) or one confirmed
  // lifecycle transition for the saved rule, as the analyst.
  const savedRule = !isNewMode && apiRule && apiRule.id === id ? apiRule : null;
  const bufferQueryRef = useRef(actualQuery);
  bufferQueryRef.current = actualQuery;
  const editorRuleId = isNewMode ? null : (id ?? null);
  const editorRuleIdRef = useRef(editorRuleId);
  editorRuleIdRef.current = editorRuleId;
  // Only once the editor holds the rule (the bridge's own readiness), so a
  // card never diffs against, or writes into, a buffer a load will replace.
  const editorReady = isNewMode || (!ruleLoading && apiRule?.id === id && savedContent !== '');
  const pivtActions = useMemo(
    () => [
      ...(editorReady && !ruleArchived ? [editQueryAction({
        ruleId: () => editorRuleIdRef.current,
        currentQuery: () => bufferQueryRef.current,
        apply: (query) => applyPivtEdit({ kind: 'query', query }),
      })] : []),
      ...(savedRule && !ruleArchived
        ? ruleLifecycleActions(
            {
              visible: () => [savedRule],
              fixed: () => savedRule,
              onChanged: () => {
                refetchRules();
                refetchRule();
              },
            },
            { mode: savedRule.mode },
          )
        : []),
      searchPivotAction(navigate),
    ],
    [editorReady, ruleArchived, savedRule, applyPivtEdit, refetchRules, refetchRule, navigate],
  );
  usePivtPage({
    icon: 'Shield',
    getContext: () => ({
      pageKey: 'rule-editor',
      title: savedRule ? `Rule: ${savedRule.name}` : isNewMode ? 'New rule' : 'Rule editor',
      entity: savedRule ? { kind: 'rule', id: savedRule.id, name: savedRule.name } : undefined,
      facts: noRuleSelected
        ? []
        : [
            ...(savedRule ? [{ label: 'mode', value: savedRule.mode }, { label: 'severity', value: savedRule.severity }] : []),
            { label: 'unsaved', value: hasChanges ? 'yes' : 'no' },
            ...(validation ? [{ label: 'valid', value: validation.valid ? 'yes' : 'no' }] : []),
          ],
      data: {
        rule: savedRule ? ruleSummary(savedRule) : null,
        saved_query: savedRule?.query ?? null,
        editor_query: noRuleSelected ? '' : actualQuery,
        unsaved_changes: noRuleSelected ? false : hasChanges,
        validation: !noRuleSelected && validation ? { valid: validation.valid, error: validation.error ?? null } : null,
      },
    }),
    actions: pivtActions,
    suggestions: savedRule
      ? ['Explain what this rule detects', 'How could this rule be less noisy?']
      : ['Help me write this detection'],
  });

  // The editor's (possibly unsaved) dataset / schedule / lookback, so an
  // unsaved test of a risk, spans or metrics rule runs against that dataset
  // and steps at the rule's own cadence rather than the backend defaults.
  const unsavedTestTarget = useMemo(() => {
    const lookback = metadata.lookback ? parseLookbackToMinutes(metadata.lookback) : null;
    return {
      dataset: metadata.dataset?.trim() || undefined,
      scheduleCron:
        metadata.detection_mode === 'scheduled' && metadata.schedule?.trim()
          ? metadata.schedule.trim()
          : undefined,
      lookbackMinutes: lookback && lookback > 0 ? lookback : undefined,
    };
  }, [metadata.dataset, metadata.detection_mode, metadata.schedule, metadata.lookback]);

  const lastSavedLabel = useMemo(() => {
    if (!apiRule?.updated_at) return undefined;
    return relativeTime(apiRule.updated_at);
  }, [apiRule?.updated_at]);

  // Blank-slate conditions — mirror legacy.
  if (ruleLoading && !isNewMode && id) {
    return (
      <div className="h-full flex items-center justify-center">
        <LoadingIcon variant="tail" className="w-8 h-8 text-muted-foreground" />
      </div>
    );
  }

  // A failed load is not "not found": say what failed and offer a retry.
  if (id && !apiRule && !ruleLoading && !isNewMode && ruleError && ruleError.status !== 404) {
    return (
      <div className="h-full flex items-center justify-center">
        <div className="text-center max-w-md" role="alert">
          <ShieldPlus className="w-12 h-12 text-muted-foreground mx-auto mb-4" strokeWidth={1.5} />
          <p className="text-foreground text-[13px] font-medium">Could not load this rule</p>
          <p className="mt-1 font-mono text-[11px] text-muted-foreground break-all">{ruleError.message}</p>
          <Button variant="outline" onClick={() => refetchRule()} className="mt-4">
            Retry
          </Button>
        </div>
      </div>
    );
  }

  if (id && !apiRule && !ruleLoading && !isNewMode) {
    return (
      <div className="h-full flex items-center justify-center">
        <div className="text-center">
          <ShieldPlus className="w-12 h-12 text-muted-foreground mx-auto mb-4" strokeWidth={1.5} />
          <p className="text-muted-foreground">Rule not found</p>
          <Button variant="outline" onClick={() => navigate('/rules/editor/new')} className="mt-4">
            Create new rule
          </Button>
        </div>
      </div>
    );
  }

  return (
    <div className="-m-3 h-[calc(100%+1.5rem)] flex min-h-0 min-w-0 overflow-hidden bg-background relative">
      {/* Left rule-picker rail */}
      <div className="w-[260px] shrink-0 min-h-0 hidden md:block">
        <RuleRail
          rules={apiRules || []}
          selectedId={id}
          draft={
            isNewMode
              ? { name: metadata.title || 'Untitled Rule', severity: metadata.severity || 'medium' }
              : null
          }
          draftSelected={isNewMode}
          onSelect={(ruleId) => requestNav(`/rules/editor/${ruleId}`)}
          onCreateNew={() => requestNav('/rules/editor/new')}
          onMoveRule={
            canEdit
              ? async (ruleId, folder) => {
                  // NAN-5683: an archived rule takes no edit (PUT is a 404).
                  if (apiRules?.find((r) => r.id === ruleId)?.archived) return;
                  try {
                    await updateDetection({ id: ruleId, data: { folder: folder || undefined } });
                    // NAN-729: when the dragged rule is the one currently
                    // open in the editor, splice the new folder into the
                    // YAML body so the next save doesn't clobber the column
                    // we just updated. Other unsaved edits ride through via
                    // the metadata + actualQuery spread.
                    if (ruleId === id) {
                      setComparingVersionId(null);
                      setEditorContent(
                        serializeDetectionMetadata(
                          { ...metadata, folder: folder || '' },
                          actualQuery,
                        ),
                      );
                    }
                    toast.success(folder ? `Moved to ${folder}` : 'Moved to Uncategorized');
                    refetchRules();
                  } catch {
                    toast.error('Failed to move rule');
                  }
                }
              : undefined
          }
          rowActions={railRowActions}
          loading={rulesLoading}
          folderSettings={folderSettings}
          onSetFolderIcon={
            canEdit
              ? async (name, slug) => {
                  try {
                    if (slug) {
                      await setFolderIconMutation({ name, icon: slug });
                    } else {
                      await clearFolderIconMutation(name);
                    }
                    refetchFolderSettings();
                  } catch {
                    toast.error('Failed to update folder icon');
                  }
                }
              : undefined
          }
        />
      </div>

      {/* Main editor pane — or an honest empty state on bare `/rules/editor`. */}
      {noRuleSelected ? (
        <div
          className="flex-1 min-w-0 flex items-center justify-center px-6"
          data-testid="rule-editor-empty"
        >
          <div className="text-center max-w-sm">
            <ShieldPlus className="w-8 h-8 text-muted-foreground/70 mx-auto mb-3" strokeWidth={1.5} />
            <p className="text-[13px] font-medium text-foreground">
              Pick a rule on the left, or create one
            </p>
            <p className="mt-1 text-[11.5px] text-muted-foreground">
              Select a detection rule to inspect or edit its query
              {canCreate ? ', or use New rule in the sidebar.' : '.'}
            </p>
          </div>
        </div>
      ) : (
        <>
          <div className="flex-1 min-w-0 flex flex-col min-h-0">
            <EditorTopBar
              metadata={metadata}
              query={actualQuery}
              isNewMode={isNewMode}
              apiMode={apiRule?.mode}
              archived={apiRule?.archived}
              comparingVersion={isComparingVersion}
              dirty={hasChanges}
              saving={saving}
              valid={!validation || validation.valid}
              viewMode={viewMode}
              onViewMode={handleViewMode}
              onBack={() => requestNav(-1)}
              onSave={ruleActions.save ? handleSave : undefined}
              onDiscard={ruleActions.discard ? handleDiscard : undefined}
              onFormat={ruleActions.format ? handleFormat : undefined}
              onOpenTest={ruleActions.test ? handleOpenTest : undefined}
              onViewMatches={ruleActions.viewMatches ? () => navigate(`/rules/${id}/matches`) : undefined}
              onDuplicate={ruleActions.duplicate ? () => navigate(`/rules/editor/new?duplicate=${id}`) : undefined}
              onTogglePause={ruleActions.lifecycle ? handleTogglePause : undefined}
              onPromote={ruleActions.lifecycle ? handlePromote : undefined}
              onDemote={ruleActions.lifecycle ? handleDemote : undefined}
              lifecyclePending={lifecyclePending}
              onArchive={ruleActions.archive ? () => setShowArchiveConfirm(true) : undefined}
              onUnarchive={ruleActions.unarchive ? handleUnarchive : undefined}
              onDelete={ruleActions.delete ? () => setShowDeleteConfirm(true) : undefined}
              onOpenTune={ruleActions.tune ? handleOpenTune : undefined}
              enabledLenses={new Set<ViewMode>(['code', 'flow', 'form'])}
              availableFolders={availableFolders}
              onFolderChange={canWrite ? handleFolderChange : undefined}
              folderSettings={folderSettings}
            />

            {ruleArchived && (
              <ArchivedRuleBanner onUnarchive={ruleActions.unarchive ? handleUnarchive : undefined} />
            )}

            {metadata.dataset === 'deviations' && hasDisallowedDeviationRankReference(actualQuery) && (
              <div
                role="alert"
                data-testid="deviations-rank-warning"
                className="flex items-center gap-2 border-b border-border bg-warning/10 px-4 py-1.5 text-[11.5px] text-warning shrink-0"
              >
                <AlertTriangle className="h-3.5 w-3.5 shrink-0" strokeWidth={1.5} />
                <span>
                  <span className="font-mono font-semibold">dataset=deviations</span> rules must query stable measurements (
                  <span className="font-mono">deviation.observed</span>, <span className="font-mono">deviation.expected</span>,{' '}
                  <span className="font-mono">deviation.surprise_bits</span>, <span className="font-mono">deviation.active_days</span>), never{' '}
                  <span className="font-mono">deviation.rank</span> or <span className="font-mono">deviation.priority_score</span>.
                </span>
              </div>
            )}

            <div className="flex-1 min-h-0 flex">
              {isComparingVersion && id && selectedCompareVersion ? (
                <RuleVersionDiffPane
                  ruleId={id}
                  selectedVersion={selectedCompareVersion}
                  isCurrent={selectedCompareVersion.id === activeRuleVersion?.id}
                  currentVersion={activeRuleVersion}
                  previousVersion={previousCompareVersion}
                  draftSnapshot={draftDiffSnapshot}
                  dirty={hasChanges}
                  compareTarget={compareTarget}
                  onCompareTargetChange={setCompareTarget}
                  layout={diffLayout}
                  onLayoutChange={setDiffLayout}
                  canRestore={canWrite && canPromote && !ruleArchived}
                  ruleMode={apiRule?.mode}
                  queryStartLine={yamlLineInfo.queryStartLine}
                  settingsLineRange={yamlLineInfo.settingsLineRange}
                  onClose={handleCloseComparison}
                  onRestored={async () => {
                    pendingRestoreCloseRef.current = true;
                    await Promise.all([refetchRule(), refetchVersions()]);
                    refetchRules();
                    // Close comparison inside the apiRule load effect once React
                    // commits the fresh rule (or keep open on transient refetch error).
                    return false;
                  }}
                />
              ) : (
                <>
                  {viewMode === 'code' && (
                    <CodeLens
                      ref={editorRef}
                      value={editorContent}
                      onChange={setEditorContentIfWritable}
                      onValidationChange={setValidation}
                      readOnly={!canWrite}
                      archived={ruleArchived}
                      detectionMode={detectionModeLens}
                      continuousBaselines={Boolean(capabilities.continuousBaselines)}
                      onFormat={ruleActions.format ? handleFormat : undefined}
                    />
                  )}
                  {viewMode === 'flow' && (
                    <FlowLens query={actualQuery} schedule={metadata.schedule} lookback={metadata.lookback} />
                  )}
                  {viewMode === 'form' && (
                    <FormLens value={editorContent} onChange={setEditorContentIfWritable} readOnly={!canWrite} />
                  )}
                </>
              )}
            </div>

            <BottomTray
              validation={validation}
              matchCount={apiRule?.match_count}
              lastSavedLabel={lastSavedLabel}
              versions={versions}
              // NAN-5842: a rule that never fired has no key in the stats map; once
              // the map has loaded that means zero matches, not "no data".
              dailyStats={id && detectionStats ? (detectionStats[id] ?? []) : undefined}
              ruleId={ruleActions.tuneSettings ? id : undefined}
              readOnly={!canWrite}
              onSwitchToRealtime={realtimeNudgeAvailable ? switchToRealtime : undefined}
              onOpenValidationDetails={() => setValidationDetailsOpen(true)}
            />
          </div>

          <InspectorDrawer
            collapsed={inspectorCollapsed}
            onToggle={() => setInspectorCollapsed((v) => !v)}
            hints={triageHints}
            onHintsChange={handleHintsChange}
            ruleMeta={{
              name: metadata.title,
              description: metadata.description,
              query: actualQuery,
              mitreTactics: metadata.mitre_tactics
                ? metadata.mitre_tactics.split(',').map((s) => s.trim()).filter(Boolean)
                : [],
              mitreTechniques: metadata.mitre_techniques
                ? metadata.mitre_techniques.split(',').map((s) => s.trim()).filter(Boolean)
                : [],
            }}
            melodConnected={melodStatus?.connected}
            ruleId={id}
            readOnly={!canWrite}
            caseVisibility={caseVisibility}
            caseGroupIds={caseGroupIds}
            caseAssignedGroupId={caseAssignedGroupId}
            onCaseVisibilityChange={(v) => {
              setCaseVisibility(v);
              setCaseChanged(true);
            }}
            onCaseGroupIdsChange={(ids) => {
              setCaseGroupIds(ids);
              setCaseChanged(true);
            }}
            onCaseAssignedGroupChange={(gid) => {
              setCaseAssignedGroupId(gid);
              setCaseChanged(true);
            }}
            canaryEvents={canaryEvents}
            onCanaryEventsChange={(next) => {
              if (!canWriteRef.current) return;
              setCanaryEvents(next);
              setCanaryEventsChanged(true);
            }}
            versions={sortedRuleVersions}
            versionsLoading={versionsLoading}
            versionsError={versionsError}
            onRetryVersions={refetchVersions}
            selectedVersionId={comparingVersionId}
            onSelectVersion={handleSelectVersion}
            dirty={hasChanges}
            currentVersionRowRef={currentVersionRowRef}
            pendingVersionFocusId={pendingVersionFocusId}
            onPendingVersionConsumed={() => setPendingVersionFocusId(null)}
          />

          {/* Test drawer — absolute-positioned child of the content row so its
              backdrop dims the rule rail + main pane + inspector, and the
              panel itself slides up from the bottom of the whole row. Mirrors
              `design-ref/shadcn/editor-test-drawer.jsx`. */}
          <TestDrawer
            open={testDrawerOpen && ruleActions.test}
            onClose={() => setTestDrawerOpen(false)}
            query={actualQuery}
            // NAN-5501: the saved-rule endpoint tests the PERSISTED rule, so only
            // use it while the editor matches what's saved — otherwise the drawer
            // would run the stale rule instead of the one being edited.
            ruleId={isNewMode || editorContent !== savedContent ? undefined : id}
            canaryRuleId={isNewMode ? undefined : id}
            canaryEvents={canaryEvents}
            runSavedTest={testDetectionMut}
            runUnsavedTest={testQueryMut}
            dataset={unsavedTestTarget.dataset}
            scheduleCron={unsavedTestTarget.scheduleCron}
            lookbackMinutes={unsavedTestTarget.lookbackMinutes}
            onApplyQuery={
              canWrite
                ? (nextQuery) => {
                    // Rebuild the document with the drawer's working copy as the
                    // new body. The YAML frontmatter carries over unchanged so
                    // metadata the analyst set (severity, mode, MITRE, playbook)
                    // keeps its edits. UNSAVED pill lights up on next render.
                    setComparingVersionId(null);
                    setEditorContent(serializeDetectionMetadata(metadata, nextQuery));
                    toast.success('Applied to editor', {
                      description: 'Switch to CODE or save to persist.',
                    });
                  }
                : undefined
            }
          />
        </>
      )}

      <Suspense fallback={null}>
        {/* Reused legacy dialogs — AlertDialog primitives shared with the redesign. */}
        <SaveConfirmDialog
          open={showSaveConfirm}
          onOpenChange={setShowSaveConfirm}
          onConfirm={handleConfirmSave}
          ruleName={metadata.title}
          mode={(metadata.mode || 'staging') as 'staging' | 'live' | 'alerting' | 'paused'}
          loading={updating}
        />
        <DeleteConfirmDialog
          open={showDeleteConfirm}
          onOpenChange={setShowDeleteConfirm}
          onConfirm={handleDelete}
          ruleName={apiRule?.name}
        />
        <ArchiveConfirmDialog
          open={showArchiveConfirm}
          onOpenChange={setShowArchiveConfirm}
          onConfirm={handleArchive}
          ruleName={apiRule?.name}
        />
      </Suspense>

      <ValidationDetailsDialog
        open={validationDetailsOpen}
        onOpenChange={setValidationDetailsOpen}
        validation={validation}
        onRunTest={ruleActions.test && actualQuery.trim() ? handleOpenTest : undefined}
      />

      {!isNewMode && id && canWrite && (
        <UpstreamMergeModal
          detectionRuleId={id}
          open={upstreamMergeOpen}
          onOpenChange={setUpstreamMergeOpen}
          diffAccess={upstreamDiffAccess}
          onApplyMerge={(mergedQuery) => {
            const merged = serializeDetectionMetadata(metadata, mergedQuery);
            setEditorContentIfWritable(merged);
            toast.success('Upstream changes applied', {
              description: 'Review and save to persist the merge.',
            });
          }}
        />
      )}

      <ConfirmDialog
        open={pendingNavPath !== null}
        onOpenChange={(open) => {
          if (!open) setPendingNavPath(null);
        }}
        variant="warning"
        title="Discard unsaved changes?"
        description="Leaving now loses your unsaved edits."
        cancelLabel="Keep editing"
        confirmLabel="Discard and leave"
        onConfirm={() => {
          const target = pendingNavPath;
          setPendingNavPath(null);
          if (target !== null) goTo(target);
        }}
      />
    </div>
  );
}

// Short relative-time helper for version history + "last saved" labels. Good
// enough for the tray; we can pull in date-fns if we need locale variance.
function relativeTime(iso: string): string {
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return iso;
  const diffMs = Date.now() - then;
  const sec = Math.max(1, Math.floor(diffMs / 1000));
  if (sec < 60) return 'just now';
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min}m ago`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return `${hr}h ago`;
  const day = Math.floor(hr / 24);
  if (day < 30) return `${day}d ago`;
  const mo = Math.floor(day / 30);
  if (mo < 12) return `${mo}mo ago`;
  return `${Math.floor(mo / 12)}y ago`;
}

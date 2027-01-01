// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Customer Git / GitHub SIEM Integration settings page (`/settings/git`, NAN-6442 / NAN-6485).
 *
 * Setup uses a 4-step `WizardShell` card wizard (Auth Mode -> Repository & Credentials ->
 * Sync Policy -> Test Connection). Once connected, renders a clean management overview
 * with quick actions (Test connection, Sync now, Edit setup, Disconnect), connection
 * summary, Open Rolling PRs (anti-PR-spam), and Sync History.
 */

import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
  type KeyboardEvent,
  type ReactNode,
} from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  ArrowRight,
  Building2,
  CheckCircle2,
  CircleCheck,
  ExternalLink,
  Eye,
  EyeOff,
  GitBranch,
  GitPullRequest,
  KeyRound,
  Lock,
  Pencil,
  RefreshCw,
  ShieldCheck,
  Trash2,
  XCircle,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { Button } from '@/components/ui/button';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { Input } from '@/components/ui/input';
import { Notice } from '@/components/ui/notice';
import { MetaRow, PageHeader } from '@/components/ui/page-header';
import { SectionLabel } from '@/components/ui/section-label';
import { StatusText, type StatusTone } from '@/components/ui/status-text';
import { Switch } from '@/components/ui/switch';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import {
  WizardFooterBar,
  WizardShell,
  type WizardMotionDirection,
  type WizardStepItem,
} from '@/components/ui/wizard-shell';
import { useAuth } from '@/contexts/AuthContext';
import { usePivtPage } from '@/contexts/pivt-page';
import { useAirGap } from '@/hooks/use-air-gap';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useToast } from '@/hooks/use-toast';
import {
  gitIntegrationsApi,
  type GitAuthMode,
  type GitIntegration,
  type GitRollingPr,
  type GitSyncMode,
  type GitSyncRun,
  type TestGitIntegrationResult,
} from '@/lib/api/git-integrations';
import { resolveEnclaveUrl } from '@/lib/enclave-isolation';
import { cn } from '@/lib/utils';

type WizardStepId = 'auth' | 'repo' | 'policy' | 'verify';

const STEP_ORDER: readonly WizardStepId[] = ['auth', 'repo', 'policy', 'verify'];
const DEFAULT_INTEGRATION_NAME = 'SIEM GitOps';

interface AuthModeOption {
  id: GitAuthMode;
  title: string;
  shortLabel: string;
  description: string;
  footerNote: string;
  recommended?: string;
  icon: ReactNode;
  iconTone: string;
}

const AUTH_MODE_OPTIONS: readonly AuthModeOption[] = [
  {
    id: 'github_app_manifest',
    title: 'GitHub App (1-Click Setup)',
    shortLabel: 'GitHub App (1-Click)',
    description:
      '1-click private GitHub App creation with short-lived rotating tokens and scoped repo permissions.',
    footerNote: '1-hour rotating tokens',
    recommended: 'Recommended for self-hosted',
    icon: <GitBranch className="w-4 h-4" strokeWidth={1.5} aria-hidden="true" />,
    iconTone: 'text-primary',
  },
  {
    id: 'pat',
    title: 'Fine-Grained PAT',
    shortLabel: 'Fine-Grained PAT',
    description:
      'Zero inbound callback required. Works behind private networks or NAT with outbound HTTPS only.',
    footerNote: 'Outbound HTTPS only',
    icon: <KeyRound className="w-4 h-4" strokeWidth={1.5} aria-hidden="true" />,
    iconTone: 'text-success',
  },
  {
    id: 'github_app_managed',
    title: 'GitHub App (Managed)',
    shortLabel: 'GitHub App (Managed)',
    description:
      'Hosted or brokered GitHub App installation connected via your numeric GitHub Installation ID.',
    footerNote: 'Installation ID',
    icon: <Building2 className="w-4 h-4" strokeWidth={1.5} aria-hidden="true" />,
    iconTone: 'text-muted-foreground',
  },
];

interface SyncModeOption {
  id: GitSyncMode;
  title: string;
  shortLabel: string;
  badge?: string;
  description: string;
  icon: ReactNode;
  iconTone: string;
}

const SYNC_MODE_OPTIONS: readonly SyncModeOption[] = [
  {
    id: 'strict',
    title: 'Strict (Human PR Review)',
    shortLabel: 'Strict',
    badge: 'Recommended',
    description:
      'All AI rule tuning, parser repairs, and graduated hunts wait for human PR approval. Outbound edits batch into one rolling PR per domain to prevent PR spam.',
    icon: <ShieldCheck className="w-4 h-4" strokeWidth={1.5} aria-hidden="true" />,
    iconTone: 'text-primary',
  },
  {
    id: 'auto',
    title: 'Auto (Autonomous + Rolling PR)',
    shortLabel: 'Auto',
    description:
      'Safe autonomous changes apply right away and continuously append to a single rolling sync-back PR per domain (nano/sync/<domain>) so Git stays current without PR spam.',
    icon: <GitPullRequest className="w-4 h-4" strokeWidth={1.5} aria-hidden="true" />,
    iconTone: 'text-success',
  },
];

function errorMessage(err: unknown, fallback: string): string {
  return err instanceof Error && err.message ? err.message : fallback;
}

function statusTone(status: string | null | undefined): StatusTone {
  switch (status) {
    case 'succeeded':
    case 'open':
      return 'success';
    case 'partial':
    case 'running':
      return 'warning';
    case 'failed':
      return 'danger';
    default:
      return 'neutral';
  }
}

function authModeLabel(mode: GitAuthMode): string {
  switch (mode) {
    case 'github_app_manifest':
      return 'GitHub App (1-Click Setup)';
    case 'github_app_managed':
      return 'GitHub App (Managed)';
    case 'pat':
      return 'Fine-Grained PAT';
  }
}

function authModeShortLabel(mode: GitAuthMode): string {
  switch (mode) {
    case 'github_app_manifest':
      return 'GitHub App (1-Click)';
    case 'github_app_managed':
      return 'GitHub App (Managed)';
    case 'pat':
      return 'Fine-Grained PAT';
  }
}

function syncModeLabel(mode: GitSyncMode): string {
  return mode === 'auto'
    ? 'Auto (Autonomous + Rolling PR)'
    : 'Strict (Human PR Review)';
}

function shortSha(sha: string | null | undefined): string {
  if (!sha) return '—';
  return sha.slice(0, 10);
}

function parsePositiveInteger(raw: string): number | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (!/^\d+$/.test(trimmed)) return Number.NaN;
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(parsed) || parsed <= 0) return Number.NaN;
  return parsed;
}

/**
 * Strictly validate any external GitHub link or form target before rendering
 * an anchor or submitting a manifest form (P1-6 XSS / phishing defense).
 */
export function safeGitHubUrl(raw: string | null | undefined): string | null {
  if (!raw) return null;
  try {
    const parsed = new URL(raw);
    if (
      parsed.protocol !== 'https:' ||
      parsed.hostname !== 'github.com' ||
      parsed.port !== '' ||
      parsed.username !== '' ||
      parsed.password !== ''
    ) {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

/** Arrow-key roving focus inside a card-picker grid (matches WizardShell stepper nav). */
function handleCardGridKeyDown(event: KeyboardEvent<HTMLDivElement>) {
  if (
    event.key !== 'ArrowRight' &&
    event.key !== 'ArrowLeft' &&
    event.key !== 'ArrowDown' &&
    event.key !== 'ArrowUp' &&
    event.key !== 'Home' &&
    event.key !== 'End'
  ) {
    return;
  }
  const buttons = Array.from(
    event.currentTarget.querySelectorAll<HTMLButtonElement>('button:not(:disabled)'),
  );
  if (buttons.length === 0) return;
  const currentIndex = buttons.indexOf(document.activeElement as HTMLButtonElement);
  let nextIndex = 0;
  if (event.key === 'ArrowRight' || event.key === 'ArrowDown') {
    nextIndex = currentIndex < 0 ? 0 : (currentIndex + 1) % buttons.length;
  } else if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') {
    nextIndex =
      currentIndex < 0 ? buttons.length - 1 : (currentIndex - 1 + buttons.length) % buttons.length;
  } else if (event.key === 'End') {
    nextIndex = buttons.length - 1;
  }
  event.preventDefault();
  buttons[nextIndex]?.focus();
}

interface RepoFieldErrors {
  name?: string;
  owner?: string;
  repo?: string;
  patToken?: string;
  installationId?: string;
  manifest?: string;
}

interface ConnectionTestCardProps {
  result: TestGitIntegrationResult;
  repoSlug: string;
  baseBranch: string;
  testId?: string;
}

function ConnectionTestCard({
  result,
  repoSlug,
  baseBranch,
  testId = 'git-test-result-card',
}: ConnectionTestCardProps) {
  return (
    <Notice
      data-testid={testId}
      role={result.success ? 'status' : 'alert'}
      tone={result.success ? 'success' : 'danger'}
      title={result.success ? 'Connection verified' : 'Connection check failed'}
      icon={
        result.success ? (
          <CircleCheck className="w-4 h-4" strokeWidth={1.5} aria-hidden="true" />
        ) : (
          <XCircle className="w-4 h-4" strokeWidth={1.5} aria-hidden="true" />
        )
      }
    >
      <div className="space-y-1.5 mt-0.5">
        <p className="text-[12px] text-foreground">{result.message}</p>
        <MetaRow>
          <span className="font-mono">{repoSlug}</span>
          <span>
            Branch: <span className="font-mono">{result.default_branch ?? (baseBranch || 'main')}</span>
          </span>
          <StatusText tone={result.can_read ? 'success' : 'danger'}>
            {result.can_read ? 'Read access' : 'Read missing'}
          </StatusText>
          <StatusText tone={result.can_write ? 'success' : 'danger'}>
            {result.can_write ? 'Write access' : 'Write missing'}
          </StatusText>
          {result.success && (
            <span>{result.private ? 'Private repository' : 'Public repository'}</span>
          )}
          {result.error_code && (
            <span className="font-mono text-destructive">{result.error_code}</span>
          )}
        </MetaRow>
      </div>
    </Notice>
  );
}

export function GitIntegrationSettings() {
  useDocumentTitle('Git Integration');
  const { toast } = useToast();
  const { hasPermission } = useAuth();
  const isAirGap = useAirGap();
  const canManage = hasPermission('settings:system');
  const [searchParams, setSearchParams] = useSearchParams();

  // Manifest callback state
  const [pendingManifestCode, setPendingManifestCode] = useState('');
  const [pendingManifestState, setPendingManifestState] = useState('');
  const [completingManifest, setCompletingManifest] = useState(false);
  const [launchingManifest, setLaunchingManifest] = useState(false);
  const [appInstallUrl, setAppInstallUrl] = useState<string | null>(null);
  const hasManifestCallbackRef = useRef(false);

  // Loaded data
  const [integrations, setIntegrations] = useState<GitIntegration[]>([]);
  const [rollingPrs, setRollingPrs] = useState<GitRollingPr[]>([]);
  const [runs, setRuns] = useState<GitSyncRun[]>([]);
  const [initialLoading, setInitialLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const initializedRef = useRef(false);

  // Wizard / overview view state
  const [view, setView] = useState<'overview' | 'wizard'>('wizard');
  const [step, setStep] = useState<WizardStepId>('auth');
  const [motionDirection, setMotionDirection] = useState<WizardMotionDirection>('');
  const [motionNonce, setMotionNonce] = useState(0);
  const headingRef = useRef<HTMLHeadingElement | null>(null);
  const shouldFocusHeadingRef = useRef(false);

  // Form state for creating or updating the connection
  const [name, setName] = useState(DEFAULT_INTEGRATION_NAME);
  const [owner, setOwner] = useState('');
  const [repo, setRepo] = useState('');
  const [baseBranch, setBaseBranch] = useState('main');
  const [authMode, setAuthMode] = useState<GitAuthMode | null>(null);
  const [syncMode, setSyncMode] = useState<GitSyncMode>('strict');
  const [autoActivateNewRules, setAutoActivateNewRules] = useState(false);
  const [patToken, setPatToken] = useState('');
  const [showPat, setShowPat] = useState(false);
  const [webhookSecret, setWebhookSecret] = useState('');
  const [showWebhookSecret, setShowWebhookSecret] = useState(false);
  const [installationId, setInstallationId] = useState('');
  const [repoErrors, setRepoErrors] = useState<RepoFieldErrors>({});

  // Action states
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [testResult, setTestResult] = useState<TestGitIntegrationResult | null>(null);
  const [lastSyncSummary, setLastSyncSummary] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  const active = useMemo(
    () => integrations.find((i) => i.enabled) ?? integrations[0] ?? null,
    [integrations],
  );

  const hydrateFromIntegration = useCallback((item: GitIntegration) => {
    setName(item.name);
    setOwner(item.owner);
    setRepo(item.repo);
    setBaseBranch(item.base_branch);
    setAuthMode(item.auth_mode);
    setSyncMode(item.sync_mode);
    setAutoActivateNewRules(item.auto_activate_new_rules);
    setInstallationId(item.github_installation_id ? String(item.github_installation_id) : '');
    setPatToken('');
    setWebhookSecret('');
    setShowPat(false);
    setShowWebhookSecret(false);
    setRepoErrors({});
  }, []);

  const resetFormToDefaults = useCallback(() => {
    setName(DEFAULT_INTEGRATION_NAME);
    setOwner('');
    setRepo('');
    setBaseBranch('main');
    setAuthMode(null);
    setSyncMode('strict');
    setAutoActivateNewRules(false);
    setPatToken('');
    setShowPat(false);
    setWebhookSecret('');
    setShowWebhookSecret(false);
    setInstallationId('');
    setRepoErrors({});
    setTestResult(null);
    setLastSyncSummary(null);
  }, []);

  // P0-4: Capture one-time `code` & CSRF `state` into React state on mount and
  // IMMEDIATELY strip both from the browser URL so they never linger in history
  // or Referer headers. Resume wizard directly at Step 2 for GitHub App Manifest.
  useEffect(() => {
    const urlCode = searchParams.get('code')?.trim() || '';
    const urlState = searchParams.get('state')?.trim() || '';
    if (urlCode || urlState) {
      hasManifestCallbackRef.current = true;
      setPendingManifestCode(urlCode);
      setPendingManifestState(urlState);
      if (canManage) {
        setAuthMode('github_app_manifest');
        setStep('repo');
        setView('wizard');
        setMotionDirection('');
        setMotionNonce((n) => n + 1);
      }
      setSearchParams({}, { replace: true });
    }
  }, [searchParams, setSearchParams, canManage]);

  const load = useCallback(
    async (opts?: { background?: boolean; preserveForm?: boolean }) => {
      if (!opts?.background && !initializedRef.current) {
        setInitialLoading(true);
      }
      try {
        const listRes = await gitIntegrationsApi.list();
        setIntegrations(listRes.integrations);
        setLoadError(null);
        const primary =
          listRes.integrations.find((i) => i.enabled) ?? listRes.integrations[0] ?? null;
        if (primary) {
          if (!opts?.preserveForm) {
            hydrateFromIntegration(primary);
          }
          const [detail, runsRes] = await Promise.all([
            gitIntegrationsApi.get(primary.id),
            gitIntegrationsApi.listRuns(primary.id, 20),
          ]);
          setRollingPrs(detail.rolling_prs);
          setRuns(runsRes.runs);
        } else {
          setRollingPrs([]);
          setRuns([]);
        }
        if (!initializedRef.current) {
          initializedRef.current = true;
          if (hasManifestCallbackRef.current && canManage) {
            setAuthMode('github_app_manifest');
            setStep('repo');
            setView('wizard');
          } else if (primary) {
            setView('overview');
          } else {
            setView(canManage ? 'wizard' : 'overview');
          }
        }
      } catch (err) {
        setLoadError(errorMessage(err, 'Could not load Git integration settings'));
        if (!initializedRef.current) {
          initializedRef.current = true;
          setView('overview');
        }
      } finally {
        setInitialLoading(false);
      }
    },
    [canManage, hydrateFromIntegration],
  );

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (shouldFocusHeadingRef.current) {
      shouldFocusHeadingRef.current = false;
      headingRef.current?.focus();
    }
  }, [step, view, motionNonce]);

  usePivtPage({
    icon: 'GitBranch',
    getContext: () => ({
      pageKey: 'settings',
      title: 'Git Integration',
      facts: [
        {
          label: 'status',
          value: active ? `${active.owner}/${active.repo} (${active.sync_mode})` : 'not connected',
        },
        ...(active?.last_synced_sha
          ? [{ label: 'last_synced_sha', value: shortSha(active.last_synced_sha) }]
          : []),
      ],
      data: {
        connected: Boolean(active),
        sync_mode: active?.sync_mode ?? null,
        auth_mode: active?.auth_mode ?? null,
        open_rolling_prs: rollingPrs.filter((p) => p.state === 'open').length,
      },
    }),
    suggestions: [
      'Explain strict vs auto Git sync modes and safety boundaries',
      'How do rolling PRs prevent GitHub PR spam?',
    ],
  });

  const goToStep = useCallback((target: WizardStepId, direction: WizardMotionDirection) => {
    setMotionDirection(direction);
    setMotionNonce((n) => n + 1);
    shouldFocusHeadingRef.current = true;
    setStep(target);
  }, []);

  const handleStepSelect = useCallback(
    (targetStepId: string) => {
      const target = targetStepId as WizardStepId;
      const currentIdx = STEP_ORDER.indexOf(step);
      const targetIdx = STEP_ORDER.indexOf(target);
      if (targetIdx < 0 || targetIdx === currentIdx) return;
      goToStep(target, targetIdx < currentIdx ? 'bak' : 'fwd');
    },
    [step, goToStep],
  );

  const handleSelectAuthMode = useCallback(
    (mode: GitAuthMode) => {
      setAuthMode(mode);
      setRepoErrors({});
      if (active && active.auth_mode !== mode) {
        setTestResult(null);
      }
      goToStep('repo', 'fwd');
    },
    [active, goToStep],
  );

  const handleOpenEditWizard = useCallback(() => {
    if (!canManage) return;
    if (active) {
      hydrateFromIntegration(active);
    }
    setTestResult(null);
    setLastSyncSummary(null);
    setStep('auth');
    setMotionDirection('');
    setMotionNonce((n) => n + 1);
    shouldFocusHeadingRef.current = true;
    setView('wizard');
  }, [active, canManage, hydrateFromIntegration]);

  const handleBackToOverview = useCallback(() => {
    if (active) {
      hydrateFromIntegration(active);
      setTestResult(null);
      setLastSyncSummary(null);
      setView('overview');
      void load({ background: true, preserveForm: true });
    }
  }, [active, hydrateFromIntegration, load]);

  const effectiveAuthMode: GitAuthMode = authMode ?? 'github_app_manifest';
  const requiresFreshPat =
    effectiveAuthMode === 'pat' &&
    (!active || !active.has_credentials || active.auth_mode !== 'pat');
  const hasCompleteManifestCallback = Boolean(pendingManifestCode && pendingManifestState);
  const isPendingManifestRegistration =
    hasCompleteManifestCallback && effectiveAuthMode === 'github_app_manifest' && !active;
  const hasRegisteredManifestApp =
    effectiveAuthMode === 'github_app_manifest' &&
    ((active?.auth_mode === 'github_app_manifest' && active.has_credentials) ||
      isPendingManifestRegistration);

  const parsedInstallId =
    effectiveAuthMode === 'pat' ? null : parsePositiveInteger(installationId);
  const willSkipImmediateTest =
    isPendingManifestRegistration && !(parsedInstallId && !Number.isNaN(parsedInstallId));

  const isDirty = useMemo(() => {
    if (!active) return true;
    if (hasCompleteManifestCallback && effectiveAuthMode === 'github_app_manifest') return true;
    const normalizedInstallId =
      effectiveAuthMode !== 'pat' && parsedInstallId !== null && !Number.isNaN(parsedInstallId)
        ? parsedInstallId
        : null;
    const activeInstallId =
      effectiveAuthMode !== 'pat' ? (active.github_installation_id ?? null) : null;
    return (
      name.trim() !== active.name ||
      owner.trim() !== active.owner ||
      repo.trim() !== active.repo ||
      (baseBranch.trim() || 'main') !== active.base_branch ||
      effectiveAuthMode !== active.auth_mode ||
      syncMode !== active.sync_mode ||
      autoActivateNewRules !== active.auto_activate_new_rules ||
      (effectiveAuthMode === 'pat' && patToken.trim().length > 0) ||
      webhookSecret.trim().length > 0 ||
      normalizedInstallId !== activeInstallId
    );
  }, [
    active,
    hasCompleteManifestCallback,
    parsedInstallId,
    name,
    owner,
    repo,
    baseBranch,
    effectiveAuthMode,
    syncMode,
    autoActivateNewRules,
    patToken,
    webhookSecret,
  ]);

  const validateRepoStep = useCallback((): boolean => {
    const errors: RepoFieldErrors = {};
    if (!name.trim()) {
      errors.name = 'Integration name is required.';
    }
    if (!owner.trim()) {
      errors.owner = 'GitHub owner or organization is required.';
    }
    if (!repo.trim()) {
      errors.repo = 'Repository name is required.';
    }
    if (requiresFreshPat && !patToken.trim()) {
      errors.patToken = 'Fine-Grained PAT is required to connect this repository.';
    }
    if (effectiveAuthMode === 'github_app_managed') {
      if (!installationId.trim()) {
        errors.installationId = 'GitHub Installation ID is required for Managed App mode.';
      } else if (Number.isNaN(parsedInstallId)) {
        errors.installationId = 'GitHub Installation ID must be a positive integer.';
      }
    } else if (
      effectiveAuthMode === 'github_app_manifest' &&
      installationId.trim() &&
      Number.isNaN(parsedInstallId)
    ) {
      errors.installationId = 'GitHub Installation ID must be a positive integer.';
    }
    if (effectiveAuthMode === 'github_app_manifest' && !hasRegisteredManifestApp) {
      errors.manifest = active
        ? 'Disconnect the existing Git integration from the overview before registering a new 1-Click GitHub App.'
        : 'Register your GitHub App on GitHub first, or go back to Step 1 to choose Fine-Grained PAT or Managed App.';
    }

    setRepoErrors(errors);

    const firstInvalidId = errors.name
      ? 'git-name'
      : errors.owner
        ? 'git-owner'
        : errors.repo
          ? 'git-repo'
          : errors.patToken
            ? 'git-pat'
            : errors.installationId
              ? 'git-install-id'
              : null;
    if (firstInvalidId) {
      document.getElementById(firstInvalidId)?.focus();
    }
    return Object.keys(errors).length === 0;
  }, [
    active,
    name,
    owner,
    repo,
    requiresFreshPat,
    patToken,
    effectiveAuthMode,
    installationId,
    parsedInstallId,
    hasRegisteredManifestApp,
  ]);

  const handleStep2Submit = (e: FormEvent) => {
    e.preventDefault();
    if (!validateRepoStep()) return;
    goToStep('policy', 'fwd');
  };

  const runConnectionTest = useCallback(
    async (integrationId: string) => {
      setTesting(true);
      setTestResult(null);
      try {
        const res = await gitIntegrationsApi.testConnection(integrationId);
        setTestResult(res);
        toast({
          title: res.success ? 'Connection verified' : 'Connection check failed',
          description: res.message,
          variant: res.success ? 'default' : 'destructive',
        });
        return res;
      } catch (err) {
        const message = errorMessage(err, 'Could not reach GitHub API');
        const failedResult: TestGitIntegrationResult = {
          success: false,
          can_read: false,
          can_write: false,
          default_branch: null,
          private: false,
          error_code: 'request_failed',
          message,
        };
        setTestResult(failedResult);
        toast({
          title: 'Connection test failed',
          description: message,
          variant: 'destructive',
        });
        return failedResult;
      } finally {
        setTesting(false);
      }
    },
    [toast],
  );

  const persistIntegration = useCallback(async (): Promise<{
    saved: GitIntegration;
    skipImmediateTest: boolean;
  } | null> => {
    if (!canManage || saving) return null;
    if (!owner.trim() || !repo.trim() || !name.trim()) {
      toast({
        title: 'Missing fields',
        description: 'Integration name, GitHub owner, and repository are required.',
        variant: 'destructive',
      });
      return null;
    }

    const installId = effectiveAuthMode === 'pat' ? null : parsePositiveInteger(installationId);
    if (Number.isNaN(installId)) {
      toast({
        title: 'Invalid installation ID',
        description: 'GitHub Installation ID must be a positive integer.',
        variant: 'destructive',
      });
      return null;
    }

    if (requiresFreshPat && !patToken.trim()) {
      toast({
        title: 'Fine-Grained PAT required',
        description: 'Enter a Fine-Grained PAT on Step 2 before saving.',
        variant: 'destructive',
      });
      return null;
    }

    if (effectiveAuthMode === 'github_app_managed' && !installId) {
      toast({
        title: 'Installation ID required',
        description: 'Enter a positive numeric GitHub Installation ID on Step 2 before saving.',
        variant: 'destructive',
      });
      return null;
    }

    if (effectiveAuthMode === 'github_app_manifest' && !hasRegisteredManifestApp) {
      toast({
        title: 'GitHub App registration required',
        description: active
          ? 'Disconnect the existing Git integration from the overview before registering a new 1-Click GitHub App.'
          : 'Complete 1-Click GitHub App registration on Step 2 before saving.',
        variant: 'destructive',
      });
      return null;
    }

    setSaving(true);
    try {
      let saved: GitIntegration;
      let skipImmediateTest = false;
      if (isPendingManifestRegistration) {
        const callbackRes = await gitIntegrationsApi.completeGithubAppCallback({
          code: pendingManifestCode,
          state: pendingManifestState,
          name: name.trim(),
          owner: owner.trim(),
          repo: repo.trim(),
          base_branch: baseBranch.trim() || 'main',
          sync_mode: syncMode,
          auto_activate_new_rules: autoActivateNewRules,
          ...(installId ? { github_installation_id: installId } : {}),
        });
        saved = callbackRes.integration;
        skipImmediateTest = !installId;
        setAppInstallUrl(safeGitHubUrl(callbackRes.install_url));
        toast({ title: 'GitHub App registered and encrypted' });
      } else if (active) {
        saved = await gitIntegrationsApi.update(active.id, {
          name: name.trim(),
          owner: owner.trim(),
          repo: repo.trim(),
          base_branch: baseBranch.trim() || 'main',
          auth_mode: effectiveAuthMode,
          sync_mode: syncMode,
          auto_activate_new_rules: autoActivateNewRules,
          ...(effectiveAuthMode === 'pat' && patToken.trim()
            ? { pat_token: patToken.trim() }
            : {}),
          ...(webhookSecret.trim() ? { webhook_secret: webhookSecret.trim() } : {}),
          ...(effectiveAuthMode !== 'pat' && installId
            ? { github_installation_id: installId }
            : {}),
        });
        toast({ title: 'Git integration updated' });
      } else {
        saved = await gitIntegrationsApi.create({
          name: name.trim(),
          owner: owner.trim(),
          repo: repo.trim(),
          base_branch: baseBranch.trim() || 'main',
          auth_mode: effectiveAuthMode,
          sync_mode: syncMode,
          enabled: true,
          auto_activate_new_rules: autoActivateNewRules,
          ...(effectiveAuthMode === 'pat' && patToken.trim()
            ? { pat_token: patToken.trim() }
            : {}),
          ...(webhookSecret.trim() ? { webhook_secret: webhookSecret.trim() } : {}),
          ...(effectiveAuthMode !== 'pat' && installId
            ? { github_installation_id: installId }
            : {}),
        });
        toast({ title: 'Git integration saved' });
      }

      // Immediately update local integration list & sync non-secret form fields
      // so retries NEVER duplicate create() and isDirty resets cleanly.
      setIntegrations((prev) => {
        const idx = prev.findIndex((i) => i.id === saved.id);
        if (idx >= 0) {
          const next = [...prev];
          next[idx] = saved;
          return next;
        }
        return [saved, ...prev];
      });
      setPendingManifestCode('');
      setPendingManifestState('');
      hasManifestCallbackRef.current = false;
      hydrateFromIntegration(saved);
      return { saved, skipImmediateTest };
    } catch (err) {
      toast({
        title: 'Save failed',
        description: errorMessage(err, 'Could not save Git integration'),
        variant: 'destructive',
      });
      return null;
    } finally {
      setSaving(false);
    }
  }, [
    canManage,
    saving,
    owner,
    repo,
    name,
    installationId,
    requiresFreshPat,
    hasRegisteredManifestApp,
    isPendingManifestRegistration,
    pendingManifestCode,
    pendingManifestState,
    effectiveAuthMode,
    baseBranch,
    syncMode,
    autoActivateNewRules,
    active,
    patToken,
    webhookSecret,
    hydrateFromIntegration,
    toast,
  ]);

  const handleSaveAndTest = async () => {
    if (!canManage || saving || testing || isAirGap) return;
    const outcome = await persistIntegration();
    if (!outcome) return;
    if (!outcome.skipImmediateTest) {
      await runConnectionTest(outcome.saved.id);
    }
    // Refresh rolling PRs & runs in the background while keeping Step 4 mounted.
    void load({ background: true, preserveForm: true });
  };

  const handleTest = async () => {
    if (!active || testing || isAirGap || !canManage) return;
    await runConnectionTest(active.id);
  };

  const handleSyncNow = async () => {
    if (!active || syncing || isAirGap || !canManage) return;
    setSyncing(true);
    try {
      const report = await gitIntegrationsApi.syncNow(active.id);
      const summary = `Commit ${shortSha(report.commit_sha)}: ${report.rules_created} created, ${report.rules_updated} updated rules, ${report.parsers_applied + report.etch_recipes_applied} parsers/etch.`;
      setLastSyncSummary(summary);
      toast({
        title: 'Pull sync completed',
        description: summary,
      });
      await load({ background: true, preserveForm: view === 'wizard' });
    } catch (err) {
      toast({
        title: 'Pull sync failed',
        description: errorMessage(err, 'Could not sync repository'),
        variant: 'destructive',
      });
    } finally {
      setSyncing(false);
    }
  };

  const handleConfirmDelete = async () => {
    if (!canManage || !confirmDeleteId || deleting) return;
    setDeleting(true);
    try {
      await gitIntegrationsApi.remove(confirmDeleteId);
      setConfirmDeleteId(null);
      setAppInstallUrl(null);
      setPendingManifestCode('');
      setPendingManifestState('');
      hasManifestCallbackRef.current = false;
      resetFormToDefaults();
      toast({ title: 'Git integration disconnected' });
      await load({ background: true });
      if (canManage) {
        setStep('auth');
        setMotionDirection('');
        setMotionNonce((n) => n + 1);
        shouldFocusHeadingRef.current = true;
        setView('wizard');
      }
    } catch (err) {
      toast({
        title: 'Delete failed',
        description: errorMessage(err, 'Could not delete Git integration'),
        variant: 'destructive',
      });
    } finally {
      setDeleting(false);
    }
  };

  const handleLaunchGithubAppManifest = async () => {
    if (!canManage || launchingManifest || isAirGap || active) return;
    setLaunchingManifest(true);
    try {
      const enclaveBasePrefix = resolveEnclaveUrl('/').replace(/\/+$/, '');
      const publicBaseUrl = `${window.location.origin.replace(/\/+$/, '')}${enclaveBasePrefix}`;
      const res = await gitIntegrationsApi.getGithubAppManifest({
        public_base_url: publicBaseUrl,
        name: name.trim() || 'nano-siem-gitops',
        enable_webhooks: true,
      });
      const safeRegisterUrl = safeGitHubUrl(res.register_url);
      if (!safeRegisterUrl) {
        toast({
          title: 'Invalid GitHub registration URL',
          description: 'Refused to submit GitHub App manifest to an untrusted host.',
          variant: 'destructive',
        });
        return;
      }
      const actionUrl = new URL(safeRegisterUrl);
      actionUrl.searchParams.set('state', res.state);
      const form = document.createElement('form');
      form.method = 'POST';
      form.action = actionUrl.toString();
      const input = document.createElement('input');
      input.type = 'hidden';
      input.name = 'manifest';
      input.value = JSON.stringify(res.manifest);
      form.appendChild(input);
      document.body.appendChild(form);
      form.submit();
      document.body.removeChild(form);
    } catch (err) {
      toast({
        title: 'Could not prepare GitHub App manifest',
        description: errorMessage(err, 'Manifest generation failed'),
        variant: 'destructive',
      });
    } finally {
      setLaunchingManifest(false);
    }
  };

  const handleCompleteGithubAppManifest = async () => {
    if (!canManage || completingManifest || isAirGap || active) return;
    if (!pendingManifestCode || !pendingManifestState) {
      toast({
        title: 'Incomplete GitHub App callback',
        description:
          'Missing manifest code or CSRF state token. Restart 1-click GitHub App registration.',
        variant: 'destructive',
      });
      return;
    }
    const errors: RepoFieldErrors = {};
    if (!name.trim()) errors.name = 'Integration name is required.';
    if (!owner.trim()) errors.owner = 'GitHub owner or organization is required.';
    if (!repo.trim()) errors.repo = 'Repository name is required.';
    const installId = parsePositiveInteger(installationId);
    if (Number.isNaN(installId)) {
      errors.installationId = 'GitHub Installation ID must be a positive integer.';
    }
    if (Object.keys(errors).length > 0) {
      setRepoErrors(errors);
      toast({
        title: 'Repository details required',
        description:
          'Enter integration name, GitHub owner, and repository before finishing App registration.',
        variant: 'destructive',
      });
      return;
    }

    setCompletingManifest(true);
    try {
      const res = await gitIntegrationsApi.completeGithubAppCallback({
        code: pendingManifestCode,
        state: pendingManifestState,
        name: name.trim(),
        owner: owner.trim(),
        repo: repo.trim(),
        base_branch: baseBranch.trim() || 'main',
        sync_mode: syncMode,
        auto_activate_new_rules: autoActivateNewRules,
        ...(installId ? { github_installation_id: installId } : {}),
      });
      setAppInstallUrl(safeGitHubUrl(res.install_url));
      setPendingManifestCode('');
      setPendingManifestState('');
      hasManifestCallbackRef.current = false;
      hydrateFromIntegration(res.integration);
      setIntegrations((prev) => {
        const idx = prev.findIndex((i) => i.id === res.integration.id);
        if (idx >= 0) {
          const next = [...prev];
          next[idx] = res.integration;
          return next;
        }
        return [res.integration, ...prev];
      });
      toast({ title: 'GitHub App registered and encrypted' });
      goToStep('verify', 'fwd');
      void load({ background: true, preserveForm: true });
    } catch (err) {
      toast({
        title: 'GitHub App registration failed',
        description: errorMessage(err, 'Could not exchange GitHub App manifest code'),
        variant: 'destructive',
      });
    } finally {
      setCompletingManifest(false);
    }
  };

  const openRollingPrs = rollingPrs.filter((p) => p.state === 'open');
  const safeInstallUrl = safeGitHubUrl(appInstallUrl);

  // Initial full-area loading state
  if (initialLoading) {
    return (
      <div className="h-full flex flex-col min-h-0">
        <PageHeader
          className="shrink-0 px-6 pt-5 pb-3 border-b border-border"
          title="Git Integration"
          description="Connect a customer-owned GitHub repository for bidirectional detection rules, parsers, nano/etch recipes, playbooks, hunts, and SOAR packs."
        />
        <div
          className="flex items-center gap-2 text-[13px] text-muted-foreground px-6 py-8"
          role="status"
        >
          <LoadingIcon className="w-4 h-4" />
          <span>Loading Git integration…</span>
        </div>
      </div>
    );
  }

  // Wizard mode: shown when disconnected (and admin) OR when user clicks "Edit setup"
  if (canManage && view === 'wizard') {
    const repoSlug =
      owner.trim() && repo.trim() ? `${owner.trim()}/${repo.trim()}` : undefined;

    const wizardSteps: WizardStepItem[] = [
      {
        id: 'auth',
        label: 'Auth mode',
        answeredLabel: authMode ? authModeShortLabel(authMode) : undefined,
      },
      {
        id: 'repo',
        label: 'Repository',
        answeredLabel: repoSlug,
      },
      {
        id: 'policy',
        label: 'Sync policy',
        answeredLabel: syncMode === 'auto' ? 'Auto' : 'Strict',
      },
      {
        id: 'verify',
        label: 'Test connection',
      },
    ];

    const wizardFooter =
      step === 'auth' ? (
        authMode ? (
          <WizardFooterBar
            note={`Selected: ${authModeShortLabel(authMode)}`}
            nextLabel="Continue"
            onNext={() => goToStep('repo', 'fwd')}
            nextTestId="git-wizard-next-btn"
          />
        ) : undefined
      ) : step === 'repo' ? (
        <WizardFooterBar
          backLabel="Back"
          onBack={() => goToStep('auth', 'bak')}
          backTestId="git-wizard-back-btn"
          nextLabel="Continue"
          nextType="submit"
          nextForm="git-wizard-repo-form"
          nextTestId="git-wizard-next-btn"
        />
      ) : step === 'policy' ? (
        <WizardFooterBar
          backLabel="Back"
          onBack={() => goToStep('repo', 'bak')}
          backTestId="git-wizard-back-btn"
          nextLabel="Continue"
          onNext={() => goToStep('verify', 'fwd')}
          nextTestId="git-wizard-next-btn"
        />
      ) : (
        <WizardFooterBar
          backLabel="Back"
          onBack={() => goToStep('policy', 'bak')}
          backTestId="git-wizard-back-btn"
          extraRight={
            !isDirty && active ? (
              <>
                <Button
                  type="button"
                  variant={testResult?.success ? 'outline' : 'default'}
                  disabled={testing || isAirGap || !canManage}
                  onClick={() => void handleTest()}
                  data-testid="git-wizard-test-btn"
                  className="min-h-[40px] px-4 text-[13px] font-medium"
                >
                  {testing ? (
                    <LoadingIcon className="w-3.5 h-3.5" />
                  ) : (
                    <CheckCircle2 className="w-3.5 h-3.5" strokeWidth={1.5} aria-hidden="true" />
                  )}
                  {testing ? 'Testing…' : 'Test connection'}
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  disabled={syncing || isAirGap || !canManage}
                  onClick={() => void handleSyncNow()}
                  data-testid="git-wizard-sync-btn"
                  className="min-h-[40px] px-4 text-[13px] font-medium"
                >
                  <RefreshCw className="w-3.5 h-3.5" strokeWidth={1.5} aria-hidden="true" />
                  {syncing ? 'Syncing…' : 'Sync now'}
                </Button>
              </>
            ) : undefined
          }
          nextLabel={
            isDirty || !active ? (
              <>
                {(saving || testing) && <LoadingIcon className="w-3.5 h-3.5" />}
                {willSkipImmediateTest
                  ? saving
                    ? 'Registering…'
                    : 'Register GitHub App'
                  : saving
                    ? 'Saving…'
                    : testing
                      ? 'Testing connection…'
                      : 'Save & Test Connection'}
              </>
            ) : (
              'Done — Open Git Integration'
            )
          }
          nextVariant={isDirty || !active ? 'default' : testResult?.success ? 'default' : 'outline'}
          nextDisabled={
            isDirty || !active
              ? saving || testing || isAirGap || !canManage
              : saving || testing
          }
          onNext={
            isDirty || !active
              ? () => void handleSaveAndTest()
              : () => handleBackToOverview()
          }
          nextTestId={
            isDirty || !active ? 'git-wizard-save-and-test-btn' : 'git-wizard-done-btn'
          }
        />
      );

    return (
      <WizardShell
        title="Git Integration"
        steps={wizardSteps}
        activeStepId={step}
        onStepSelect={handleStepSelect}
        motionDirection={motionDirection}
        motionKey={`${step}-${motionNonce}`}
        dataTestId="git-integration-wizard"
        className="h-full m-0"
        headerRight={
          active ? (
            <Button
              type="button"
              variant="ghost"
              size="compact"
              onClick={handleBackToOverview}
              data-testid="git-wizard-overview-btn"
            >
              Back to overview
            </Button>
          ) : undefined
        }
        footer={wizardFooter}
      >
        <div
          className={`w-full mx-auto px-5 sm:px-8 pt-6 pb-8 space-y-5 ${
            step === 'auth' ? 'max-w-[980px]' : 'max-w-[740px]'
          }`}
        >
          {isAirGap && (
            <Notice tone="warning" role="status">
              Air-gapped mode is active. Outbound GitHub requests are blocked; use offline signed bundles instead.
            </Notice>
          )}

          {loadError && (
            <Notice tone="danger" role="alert">
              {loadError}
            </Notice>
          )}

          {safeInstallUrl && (
            <Notice tone="success" role="status" data-testid="git-app-install-notice">
              GitHub App created. Install it on your repository to issue 1-hour rotating tokens:{' '}
              <a
                href={safeInstallUrl}
                target="_blank"
                rel="noreferrer"
                className="font-mono underline"
              >
                {safeInstallUrl}
              </a>
            </Notice>
          )}

          {step === 'auth' && (
            <section data-testid="git-wizard-step-auth">
              <h1
                ref={headingRef}
                tabIndex={-1}
                className="text-[20px] sm:text-[22px] font-semibold tracking-tight leading-[1.25] text-foreground text-balance focus:outline-none"
              >
                How do you want to authenticate with GitHub?
              </h1>
              <p className="mt-1.5 mb-6 text-[13px] text-muted-foreground">
                Connect a customer-owned GitHub repository for bidirectional rules, parsers, etch recipes, playbooks, hunts, and SOAR packs. First-party signed content channels remain independent.
              </p>

              <div
                className="grid grid-cols-1 md:grid-cols-3 gap-3.5"
                onKeyDown={handleCardGridKeyDown}
              >
                {AUTH_MODE_OPTIONS.map((option) => {
                  const isSelected = authMode === option.id;
                  const isCurrentActive = active?.auth_mode === option.id;

                  return (
                    /* deslop-allow: raw-button - full-card wizard choice tile matching ProviderSettings */
                    <button
                      key={option.id}
                      type="button"
                      aria-pressed={isSelected}
                      data-testid={`git-wizard-auth-${option.id}`}
                      onClick={() => handleSelectAuthMode(option.id)}
                      className={cn(
                        'group rounded-md border bg-card px-5 py-5 flex flex-col justify-between gap-4 text-left transition-colors hover:bg-muted/40 hover:border-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                        isSelected
                          ? 'border-primary bg-primary/[0.04]'
                          : option.recommended && !authMode
                            ? 'border-primary/60 bg-primary/[0.03]'
                            : 'border-border',
                      )}
                    >
                      <div className="flex items-start justify-between gap-3">
                        <span
                          className={cn(
                            'w-9 h-9 rounded-md border border-border bg-muted/40 inline-flex items-center justify-center shrink-0',
                            option.iconTone,
                          )}
                        >
                          {option.icon}
                        </span>
                        <ArrowRight
                          className="w-4 h-4 shrink-0 mt-1 text-muted-foreground transition-transform duration-150 group-hover:translate-x-1 group-hover:text-primary"
                          strokeWidth={1.5}
                          aria-hidden="true"
                        />
                      </div>

                      <div className="min-w-0">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="text-[14px] font-medium leading-snug text-foreground">
                            {option.title}
                          </span>
                          {option.recommended && (
                            <StatusText tone="info" dot={false}>
                              {option.recommended}
                            </StatusText>
                          )}
                        </div>
                        <p className="mt-1 text-[12px] leading-relaxed text-muted-foreground">
                          {option.description}
                        </p>
                      </div>

                      <div className="flex items-center justify-between gap-2 pt-2 border-t border-border/60">
                        <span className="text-[11px] text-muted-foreground truncate">
                          {option.footerNote}
                        </span>
                        {isCurrentActive ? (
                          <StatusText tone="success">Current</StatusText>
                        ) : isSelected ? (
                          <StatusText tone="info">Selected</StatusText>
                        ) : null}
                      </div>
                    </button>
                  );
                })}
              </div>
            </section>
          )}

          {step === 'repo' && (
            <section data-testid="git-wizard-step-repo">
              <h1
                ref={headingRef}
                tabIndex={-1}
                className="text-[20px] sm:text-[22px] font-semibold tracking-tight leading-[1.25] text-foreground text-balance focus:outline-none"
              >
                Repository &amp; credentials
              </h1>
              <p className="mt-1.5 mb-5 text-[13px] text-muted-foreground">
                Target repository and authentication credentials for{' '}
                <span className="font-medium text-foreground">
                  {authModeLabel(effectiveAuthMode)}
                </span>
                .
              </p>

              {effectiveAuthMode === 'github_app_manifest' && pendingManifestCode && !active && (
                <Notice
                  tone={pendingManifestState ? 'info' : 'warning'}
                  role={pendingManifestState ? 'status' : 'alert'}
                  className="mb-5"
                  data-testid="git-manifest-callback-card"
                  title={
                    pendingManifestState
                      ? 'GitHub App callback received'
                      : 'Incomplete GitHub App callback'
                  }
                  actions={
                    <Button
                      type="button"
                      size="sm"
                      disabled={completingManifest || isAirGap || !pendingManifestState}
                      onClick={() => void handleCompleteGithubAppManifest()}
                    >
                      {completingManifest ? 'Registering…' : 'Complete GitHub App setup'}
                    </Button>
                  }
                >
                  {pendingManifestState
                    ? 'Enter your GitHub owner and repository below, then complete App registration to store the encrypted private key and webhook secret — or continue to customize Sync Policy first.'
                    : 'The CSRF state token is missing from this callback. Restart 1-click GitHub App registration below to complete setup safely.'}
                </Notice>
              )}

              <form
                id="git-wizard-repo-form"
                onSubmit={handleStep2Submit}
                noValidate
                className="space-y-5"
              >
                <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                  <div className="space-y-1.5">
                    <SectionLabel as="label" htmlFor="git-name">
                      Integration name
                    </SectionLabel>
                    <Input
                      id="git-name"
                      name="name"
                      value={name}
                      onChange={(e) => {
                        setName(e.target.value);
                        setRepoErrors((prev) => ({ ...prev, name: undefined }));
                      }}
                      placeholder={DEFAULT_INTEGRATION_NAME}
                      autoComplete="off"
                      required
                      aria-invalid={Boolean(repoErrors.name)}
                      aria-describedby={repoErrors.name ? 'git-name-error' : undefined}
                    />
                    {repoErrors.name && (
                      <p id="git-name-error" role="alert" className="text-[11.5px] text-destructive">
                        {repoErrors.name}
                      </p>
                    )}
                  </div>

                  <div className="space-y-1.5">
                    <SectionLabel as="label" htmlFor="git-branch">
                      Base branch
                    </SectionLabel>
                    <Input
                      id="git-branch"
                      name="base_branch"
                      value={baseBranch}
                      onChange={(e) => {
                        setBaseBranch(e.target.value);
                        setTestResult(null);
                      }}
                      placeholder="main"
                      autoComplete="off"
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      className="font-mono"
                    />
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                  <div className="space-y-1.5">
                    <SectionLabel as="label" htmlFor="git-owner">
                      GitHub owner
                    </SectionLabel>
                    <Input
                      id="git-owner"
                      name="owner"
                      value={owner}
                      onChange={(e) => {
                        setOwner(e.target.value);
                        setRepoErrors((prev) => ({ ...prev, owner: undefined }));
                        setTestResult(null);
                      }}
                      placeholder="acme-security"
                      autoComplete="off"
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      required
                      aria-invalid={Boolean(repoErrors.owner)}
                      aria-describedby={repoErrors.owner ? 'git-owner-error' : undefined}
                      className="font-mono"
                    />
                    {repoErrors.owner && (
                      <p id="git-owner-error" role="alert" className="text-[11.5px] text-destructive">
                        {repoErrors.owner}
                      </p>
                    )}
                  </div>

                  <div className="space-y-1.5">
                    <SectionLabel as="label" htmlFor="git-repo">
                      Repository
                    </SectionLabel>
                    <Input
                      id="git-repo"
                      name="repo"
                      value={repo}
                      onChange={(e) => {
                        setRepo(e.target.value);
                        setRepoErrors((prev) => ({ ...prev, repo: undefined }));
                        setTestResult(null);
                      }}
                      placeholder="nano-siem-content"
                      autoComplete="off"
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      required
                      aria-invalid={Boolean(repoErrors.repo)}
                      aria-describedby={repoErrors.repo ? 'git-repo-error' : undefined}
                      className="font-mono"
                    />
                    {repoErrors.repo && (
                      <p id="git-repo-error" role="alert" className="text-[11.5px] text-destructive">
                        {repoErrors.repo}
                      </p>
                    )}
                  </div>
                </div>

                {/* Auth-mode-specific credentials */}
                {effectiveAuthMode === 'pat' && (
                  <div className="rounded-md border border-border bg-card/40 p-4 space-y-2.5">
                    <div className="space-y-1">
                      <SectionLabel as="label" htmlFor="git-pat">
                        Fine-Grained PAT{' '}
                        {!requiresFreshPat ? '(leave blank to keep existing)' : ''}
                      </SectionLabel>
                      <p id="git-pat-scopes" className="text-[11.5px] text-muted-foreground">
                        Required repository permissions:{' '}
                        <span className="font-mono text-foreground">Contents: RW</span>,{' '}
                        <span className="font-mono text-foreground">Pull requests: RW</span>,{' '}
                        <span className="font-mono text-foreground">Metadata: R</span>.
                      </p>
                    </div>
                    <div className="relative">
                      <Input
                        id="git-pat"
                        name="pat_token"
                        type={showPat ? 'text' : 'password'}
                        autoComplete="new-password"
                        autoCorrect="off"
                        autoCapitalize="none"
                        spellCheck={false}
                        value={patToken}
                        onChange={(e) => {
                          setPatToken(e.target.value);
                          setRepoErrors((prev) => ({ ...prev, patToken: undefined }));
                          setTestResult(null);
                        }}
                        placeholder={
                          !requiresFreshPat
                            ? 'Stored encrypted (AES-256-GCM)'
                            : 'github_pat_…'
                        }
                        required={requiresFreshPat}
                        aria-invalid={Boolean(repoErrors.patToken)}
                        aria-describedby={
                          repoErrors.patToken ? 'git-pat-scopes git-pat-error' : 'git-pat-scopes'
                        }
                        className="font-mono pr-9"
                      />
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon-compact"
                        aria-pressed={showPat}
                        aria-label={showPat ? 'Hide token' : 'Show token'}
                        className="absolute right-0.5 top-1/2 -translate-y-1/2"
                        onClick={() => setShowPat((v) => !v)}
                      >
                        {showPat ? (
                          <EyeOff
                            className="w-3.5 h-3.5 text-muted-foreground"
                            strokeWidth={1.5}
                            aria-hidden="true"
                          />
                        ) : (
                          <Eye
                            className="w-3.5 h-3.5 text-muted-foreground"
                            strokeWidth={1.5}
                            aria-hidden="true"
                          />
                        )}
                      </Button>
                    </div>
                    {!requiresFreshPat && !patToken && (
                      <div className="text-[11px] text-success flex items-center gap-1.5">
                        <CircleCheck
                          className="w-3.5 h-3.5 shrink-0"
                          strokeWidth={1.5}
                          aria-hidden="true"
                        />
                        <span>Token stored encrypted (AES-256-GCM). Enter a new token to rotate it.</span>
                      </div>
                    )}
                    {repoErrors.patToken && (
                      <p id="git-pat-error" role="alert" className="text-[11.5px] text-destructive">
                        {repoErrors.patToken}
                      </p>
                    )}
                  </div>
                )}

                {effectiveAuthMode === 'github_app_manifest' && (
                  <div className="rounded-md border border-border bg-card/40 p-4 space-y-3">
                    {active ? (
                      active.auth_mode === 'github_app_manifest' && active.has_credentials ? (
                        <div className="space-y-1">
                          <div className="text-[12.5px] font-medium text-foreground flex items-center gap-1.5">
                            <CircleCheck
                              className="w-3.5 h-3.5 text-success shrink-0"
                              strokeWidth={1.5}
                              aria-hidden="true"
                            />
                            <span>GitHub App registered</span>
                          </div>
                          <p className="text-[11.5px] text-muted-foreground">
                            {active.github_app_id ? (
                              <>
                                App ID{' '}
                                <span className="font-mono text-foreground">
                                  {active.github_app_id}
                                </span>{' '}
                                — private key and webhook secret are stored encrypted. Disconnect this integration from the overview first if you need to register a new 1-Click GitHub App.
                              </>
                            ) : (
                              'Private key and webhook secret are stored encrypted. Disconnect this integration from the overview first if you need to register a new 1-Click GitHub App.'
                            )}
                          </p>
                        </div>
                      ) : (
                        <div
                          className="space-y-1"
                          data-testid="git-manifest-disconnect-first-note"
                        >
                          <div className="text-[13px] font-medium text-foreground">
                            Disconnect existing integration to register a 1-Click GitHub App
                          </div>
                          <p className="text-[12px] text-muted-foreground">
                            1-Click GitHub App registration creates a new integration record. Disconnect your existing{' '}
                            <span className="font-mono text-foreground">
                              {active.owner}/{active.repo}
                            </span>{' '}
                            integration from the overview first, then start 1-Click setup.
                          </p>
                        </div>
                      )
                    ) : !hasCompleteManifestCallback ? (
                      <div className="flex items-start justify-between gap-4 flex-wrap">
                        <div className="space-y-1 min-w-0 flex-1">
                          <div className="text-[13px] font-medium text-foreground">
                            1-Click GitHub App Registration
                          </div>
                          <p className="text-[12px] text-muted-foreground">
                            Opens GitHub with a pre-filled App manifest scoped to Contents, Pull requests, and Metadata. GitHub redirects back here automatically to encrypt the private key.
                          </p>
                        </div>
                        <Button
                          type="button"
                          size="sm"
                          disabled={launchingManifest || isAirGap}
                          onClick={() => void handleLaunchGithubAppManifest()}
                          data-testid="git-launch-manifest-btn"
                        >
                          <GitBranch className="w-3.5 h-3.5" strokeWidth={1.5} aria-hidden="true" />
                          {launchingManifest ? 'Preparing…' : 'Register GitHub App on GitHub'}
                        </Button>
                      </div>
                    ) : null}

                    {repoErrors.manifest && (
                      <p role="alert" className="text-[11.5px] text-destructive">
                        {repoErrors.manifest}
                      </p>
                    )}

                    {((active?.auth_mode === 'github_app_manifest' && active.has_credentials) ||
                      isPendingManifestRegistration) && (
                      <div
                        className={cn(
                          'space-y-1.5',
                          (Boolean(active) || !hasCompleteManifestCallback) &&
                            'pt-2 border-t border-border/60',
                        )}
                      >
                        <SectionLabel as="label" htmlFor="git-install-id">
                          GitHub Installation ID (optional)
                        </SectionLabel>
                        <p id="git-install-hint" className="text-[11.5px] text-muted-foreground">
                          Attach after installing the App on your repository if nano should target a specific installation ID.
                        </p>
                        <Input
                          id="git-install-id"
                          name="github_installation_id"
                          inputMode="numeric"
                          autoComplete="off"
                          value={installationId}
                          onChange={(e) => {
                            setInstallationId(e.target.value);
                            setRepoErrors((prev) => ({ ...prev, installationId: undefined }));
                            setTestResult(null);
                          }}
                          placeholder="e.g. 54321098"
                          aria-invalid={Boolean(repoErrors.installationId)}
                          aria-describedby={
                            repoErrors.installationId
                              ? 'git-install-hint git-install-error'
                              : 'git-install-hint'
                          }
                          className="font-mono max-w-[260px]"
                        />
                        {repoErrors.installationId && (
                          <p
                            id="git-install-error"
                            role="alert"
                            className="text-[11.5px] text-destructive"
                          >
                            {repoErrors.installationId}
                          </p>
                        )}
                      </div>
                    )}
                  </div>
                )}

                {effectiveAuthMode === 'github_app_managed' && (
                  <div className="rounded-md border border-border bg-card/40 p-4 space-y-2">
                    <SectionLabel as="label" htmlFor="git-install-id">
                      GitHub Installation ID
                    </SectionLabel>
                    <p id="git-install-hint" className="text-[11.5px] text-muted-foreground">
                      Positive numeric ID from your GitHub App installation settings URL.
                    </p>
                    <Input
                      id="git-install-id"
                      name="github_installation_id"
                      inputMode="numeric"
                      autoComplete="off"
                      value={installationId}
                      onChange={(e) => {
                        setInstallationId(e.target.value);
                        setRepoErrors((prev) => ({ ...prev, installationId: undefined }));
                        setTestResult(null);
                      }}
                      placeholder="e.g. 54321098"
                      required
                      aria-invalid={Boolean(repoErrors.installationId)}
                      aria-describedby={
                        repoErrors.installationId
                          ? 'git-install-hint git-install-error'
                          : 'git-install-hint'
                      }
                      className="font-mono max-w-[280px]"
                    />
                    {repoErrors.installationId && (
                      <p
                        id="git-install-error"
                        role="alert"
                        className="text-[11.5px] text-destructive"
                      >
                        {repoErrors.installationId}
                      </p>
                    )}
                  </div>
                )}
              </form>
            </section>
          )}

          {step === 'policy' && (
            <section className="space-y-6" data-testid="git-wizard-step-policy">
              <div>
                <h1
                  ref={headingRef}
                  tabIndex={-1}
                  className="text-[20px] sm:text-[22px] font-semibold tracking-tight leading-[1.25] text-foreground text-balance focus:outline-none"
                >
                  Choose sync policy
                </h1>
                <p className="mt-1.5 text-[13px] text-muted-foreground">
                  Decide how outbound updates land in GitHub and how newly pulled rules activate in nano.
                </p>
              </div>

              <div
                className="grid grid-cols-1 md:grid-cols-2 gap-3.5"
                onKeyDown={handleCardGridKeyDown}
              >
                {SYNC_MODE_OPTIONS.map((option) => {
                  const isSelected = syncMode === option.id;
                  return (
                    /* deslop-allow: raw-button - full-card wizard choice tile matching ProviderSettings */
                    <button
                      key={option.id}
                      type="button"
                      aria-pressed={isSelected}
                      data-testid={`git-wizard-policy-${option.id}`}
                      onClick={() => setSyncMode(option.id)}
                      className={cn(
                        'group rounded-md border bg-card px-5 py-4 flex flex-col justify-between gap-3 text-left transition-colors hover:bg-muted/40 hover:border-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                        isSelected ? 'border-primary bg-primary/[0.04]' : 'border-border',
                      )}
                    >
                      <div className="flex items-start justify-between gap-3">
                        <span
                          className={cn(
                            'w-9 h-9 rounded-md border border-border bg-muted/40 inline-flex items-center justify-center shrink-0',
                            option.iconTone,
                          )}
                        >
                          {option.icon}
                        </span>
                        {isSelected && (
                          <CircleCheck
                            className="w-4 h-4 shrink-0 mt-1 text-primary"
                            strokeWidth={1.75}
                            aria-hidden="true"
                          />
                        )}
                      </div>
                      <div className="min-w-0">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="text-[14px] font-medium leading-snug text-foreground">
                            {option.title}
                          </span>
                          {option.badge && (
                            <StatusText tone="info" dot={false}>
                              {option.badge}
                            </StatusText>
                          )}
                        </div>
                        <p className="mt-1 text-[12px] leading-relaxed text-muted-foreground">
                          {option.description}
                        </p>
                      </div>
                    </button>
                  );
                })}
              </div>

              <div className="rounded-md border border-border bg-card/40 divide-y divide-border/70">
                <div className="flex items-center justify-between gap-4 p-4">
                  <div className="space-y-0.5 min-w-0">
                    <div className="text-[13px] font-medium text-foreground">
                      Auto-activate newly pulled rules
                    </div>
                    <p className="text-[12px] text-muted-foreground">
                      Off by default: new rules pulled from Git land in Staging. Threat hunts always stay disabled until enabled in UI.
                    </p>
                  </div>
                  <Switch
                    checked={autoActivateNewRules}
                    onCheckedChange={setAutoActivateNewRules}
                    aria-label="Auto-activate newly pulled rules"
                  />
                </div>

                <div className="p-4 space-y-2">
                  {isPendingManifestRegistration ? (
                    <div className="space-y-1" data-testid="git-manifest-auto-webhook-note">
                      <SectionLabel>Inbound webhook secret</SectionLabel>
                      <p className="text-[12px] text-muted-foreground">
                        Generated and encrypted automatically when GitHub App registration completes (verifies HMAC-SHA256 deliveries to{' '}
                        <span className="font-mono text-foreground">POST /api/webhooks/github</span>{' '}
                        alongside the built-in 15-minute poll fallback).
                      </p>
                    </div>
                  ) : (
                    <>
                      <SectionLabel as="label" htmlFor="git-webhook-secret">
                        Inbound webhook secret{' '}
                        {active?.has_webhook_secret
                          ? '(stored encrypted — leave blank to keep)'
                          : '(optional)'}
                      </SectionLabel>
                      <p id="git-webhook-hint" className="text-[11.5px] text-muted-foreground">
                        HMAC-SHA256 secret for instant push triggers on{' '}
                        <span className="font-mono text-foreground">POST /api/webhooks/github</span>.
                        Leave blank to use the built-in 15-minute poll fallback.
                      </p>
                      <div className="relative">
                        <Input
                          id="git-webhook-secret"
                          name="webhook_secret"
                          type={showWebhookSecret ? 'text' : 'password'}
                          autoComplete="new-password"
                          autoCorrect="off"
                          autoCapitalize="none"
                          spellCheck={false}
                          value={webhookSecret}
                          onChange={(e) => setWebhookSecret(e.target.value)}
                          placeholder={
                            active?.has_webhook_secret
                              ? 'Stored encrypted (AES-256-GCM)'
                              : 'Optional HMAC-SHA256 secret'
                          }
                          aria-describedby="git-webhook-hint"
                          className="font-mono pr-9"
                        />
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon-compact"
                          aria-pressed={showWebhookSecret}
                          aria-label={
                            showWebhookSecret ? 'Hide webhook secret' : 'Show webhook secret'
                          }
                          className="absolute right-0.5 top-1/2 -translate-y-1/2"
                          onClick={() => setShowWebhookSecret((v) => !v)}
                        >
                          {showWebhookSecret ? (
                            <EyeOff
                              className="w-3.5 h-3.5 text-muted-foreground"
                              strokeWidth={1.5}
                              aria-hidden="true"
                            />
                          ) : (
                            <Eye
                              className="w-3.5 h-3.5 text-muted-foreground"
                              strokeWidth={1.5}
                              aria-hidden="true"
                            />
                          )}
                        </Button>
                      </div>
                    </>
                  )}
                </div>
              </div>
            </section>
          )}

          {step === 'verify' && (
            <section className="space-y-5" data-testid="git-wizard-step-verify">
              <div>
                <h1
                  ref={headingRef}
                  tabIndex={-1}
                  className="text-[20px] sm:text-[22px] font-semibold tracking-tight leading-[1.25] text-foreground text-balance focus:outline-none"
                >
                  Save &amp; test connection
                </h1>
                <p className="mt-1.5 text-[13px] text-muted-foreground">
                  Review your configuration below, then verify GitHub repository read/write access before finishing setup.
                </p>
              </div>

              <div
                className="rounded-md border border-border bg-card/40 divide-y divide-border/70"
                data-testid="git-wizard-review-summary"
              >
                <div className="flex items-center justify-between gap-4 px-4 py-3">
                  <div className="min-w-0">
                    <div className="text-[11px] text-muted-foreground">Authentication mode</div>
                    <div className="text-[13px] font-medium text-foreground mt-0.5">
                      {authModeLabel(effectiveAuthMode)}
                    </div>
                  </div>
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    aria-label="Change authentication mode"
                    onClick={() => goToStep('auth', 'bak')}
                  >
                    Change
                  </Button>
                </div>

                <div className="flex items-center justify-between gap-4 px-4 py-3">
                  <div className="min-w-0">
                    <div className="text-[11px] text-muted-foreground">Repository</div>
                    <div className="text-[13px] font-mono text-foreground mt-0.5 truncate">
                      {owner.trim()}/{repo.trim()} @ {baseBranch.trim() || 'main'}
                    </div>
                    <div className="text-[11.5px] text-muted-foreground mt-0.5">
                      Name: <span className="text-foreground">{name.trim() || DEFAULT_INTEGRATION_NAME}</span>
                      {installationId.trim() ? (
                        <>
                          {' '}
                          — Installation ID:{' '}
                          <span className="font-mono text-foreground">{installationId.trim()}</span>
                        </>
                      ) : null}
                    </div>
                  </div>
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    aria-label="Edit repository and credentials"
                    onClick={() => goToStep('repo', 'bak')}
                  >
                    Edit
                  </Button>
                </div>

                <div className="flex items-center justify-between gap-4 px-4 py-3">
                  <div className="min-w-0">
                    <div className="text-[11px] text-muted-foreground">Sync policy</div>
                    <div className="text-[13px] font-medium text-foreground mt-0.5">
                      {syncModeLabel(syncMode)}
                    </div>
                    <MetaRow className="mt-1">
                      <span>
                        Auto-activate new rules: {autoActivateNewRules ? 'On' : 'Off (Staging)'}
                      </span>
                      <span>
                        Webhook:{' '}
                        {isPendingManifestRegistration
                          ? 'Generated on App registration'
                          : webhookSecret.trim() || active?.has_webhook_secret
                            ? 'Configured'
                            : '15m poll fallback'}
                      </span>
                    </MetaRow>
                  </div>
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    aria-label="Edit sync policy"
                    onClick={() => goToStep('policy', 'bak')}
                  >
                    Edit
                  </Button>
                </div>
              </div>

              {testResult && (
                <ConnectionTestCard
                  result={testResult}
                  repoSlug={`${owner.trim()}/${repo.trim()}`}
                  baseBranch={baseBranch.trim() || 'main'}
                  testId="git-wizard-test-result"
                />
              )}

              {lastSyncSummary && (
                <Notice tone="success" role="status" title="Pull sync completed">
                  {lastSyncSummary}
                </Notice>
              )}

              <p className="text-[12px] text-muted-foreground">
                nano never pushes directly to{' '}
                <span className="font-mono text-foreground">{baseBranch.trim() || 'main'}</span>,
                scans all outbound commits for secrets, and batches updates into at most one open rolling PR per domain.
              </p>
            </section>
          )}
        </div>
      </WizardShell>
    );
  }

  // Connected management overview (or non-admin read-only state)
  return (
    <div className="h-full flex flex-col min-h-0">
      <PageHeader
        className="shrink-0 px-6 pt-5 pb-3 border-b border-border"
        title="Git Integration"
        description="Connect a customer-owned GitHub repository for bidirectional detection rules, parsers, nano/etch recipes, playbooks, hunts, and SOAR packs."
        meta={
          active ? (
            <MetaRow className="mt-1">
              <span className="font-mono" data-testid="git-repo-slug">
                {active.owner}/{active.repo}
              </span>
              <span className="font-mono">{active.base_branch}</span>
              <span>{authModeLabel(active.auth_mode)}</span>
              <span>Sync mode: {active.sync_mode}</span>
              <StatusText tone={statusTone(active.last_sync_status)}>
                {active.last_sync_status ?? 'Not yet synced'}
              </StatusText>
              {active.last_synced_sha && (
                <span className="font-mono">{shortSha(active.last_synced_sha)}</span>
              )}
            </MetaRow>
          ) : (
            <MetaRow className="mt-1">
              <StatusText tone="neutral">No customer repository connected</StatusText>
              <span>First-party signed content channels remain independent</span>
            </MetaRow>
          )
        }
        actions={
          active ? (
            <div className="flex items-center gap-2 flex-wrap">
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={testing || isAirGap || !canManage}
                onClick={() => void handleTest()}
              >
                <CheckCircle2 className="w-[14px] h-[14px]" strokeWidth={1.5} aria-hidden="true" />
                {testing ? 'Testing…' : 'Test connection'}
              </Button>
              <Button
                type="button"
                size="sm"
                disabled={syncing || isAirGap || !canManage}
                onClick={() => void handleSyncNow()}
              >
                <RefreshCw className="w-[14px] h-[14px]" strokeWidth={1.5} aria-hidden="true" />
                {syncing ? 'Syncing…' : 'Sync now'}
              </Button>
              {canManage && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={handleOpenEditWizard}
                  data-testid="git-edit-setup-btn"
                >
                  <Pencil className="w-[14px] h-[14px]" strokeWidth={1.5} aria-hidden="true" />
                  Edit setup
                </Button>
              )}
              <Button
                type="button"
                variant="ghost"
                size="sm"
                disabled={!canManage || deleting}
                onClick={() => setConfirmDeleteId(active.id)}
                aria-label="Disconnect Git integration"
              >
                <Trash2 className="w-[14px] h-[14px] text-destructive" strokeWidth={1.5} aria-hidden="true" />
              </Button>
            </div>
          ) : undefined
        }
      />

      <div className="flex-1 overflow-y-auto scrollbar-thin px-6 pt-4 pb-6 space-y-6">
        {isAirGap && (
          <Notice tone="warning" role="status">
            Air-gapped mode is active. Outbound GitHub requests are blocked; use offline signed bundles instead.
          </Notice>
        )}

        {loadError && (
          <Notice tone="danger" role="alert">
            {loadError}
          </Notice>
        )}

        {!canManage && (
          <Notice
            tone="neutral"
            data-testid="git-readonly-notice"
            icon={<Lock className="w-3.5 h-3.5" strokeWidth={1.5} aria-hidden="true" />}
          >
            Read-only view. System administration permission (<span className="font-mono">settings:system</span>) is required to configure or sync Git integrations.
          </Notice>
        )}

        {safeInstallUrl && (
          <Notice tone="success" role="status">
            GitHub App created. Install it on your repository to issue 1-hour rotating tokens:{' '}
            <a
              href={safeInstallUrl}
              target="_blank"
              rel="noreferrer"
              className="font-mono underline"
            >
              {safeInstallUrl}
            </a>
          </Notice>
        )}

        {testResult && active && (
          <ConnectionTestCard
            result={testResult}
            repoSlug={`${active.owner}/${active.repo}`}
            baseBranch={active.base_branch}
            testId="git-overview-test-result"
          />
        )}

        {!active ? (
          <div
            className="rounded-md border border-border bg-card/40 px-5 py-6 space-y-2 max-w-[640px]"
            data-testid="git-readonly-empty"
          >
            <div className="text-[14px] font-medium text-foreground">
              No customer Git repository connected
            </div>
            <p className="text-[12.5px] text-muted-foreground leading-relaxed">
              {canManage
                ? 'Connect a GitHub repository to synchronize detection rules, parsers, etch recipes, playbooks, hunts, and SOAR packs.'
                : 'An administrator with settings:system permission can connect a GitHub repository from this page.'}
            </p>
            {canManage && (
              <div className="pt-2">
                <Button type="button" size="sm" onClick={handleOpenEditWizard}>
                  <GitBranch className="w-3.5 h-3.5" strokeWidth={1.5} aria-hidden="true" />
                  Start setup wizard
                </Button>
              </div>
            )}
          </div>
        ) : (
          <>
            {/* Connection Summary Card */}
            <section className="space-y-2.5 border-b border-border pb-6">
              <SectionLabel>Connection summary</SectionLabel>
              <div
                className="rounded-md border border-border bg-card/40 p-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4"
                data-testid="git-connection-summary"
              >
                <div className="space-y-1 min-w-0">
                  <div className="text-[11px] text-muted-foreground">Repository</div>
                  <div className="text-[13px] font-mono text-foreground truncate">
                    {active.owner}/{active.repo}
                  </div>
                  <div className="text-[11.5px] text-muted-foreground">
                    Branch <span className="font-mono text-foreground">{active.base_branch}</span>
                  </div>
                </div>

                <div className="space-y-1 min-w-0">
                  <div className="text-[11px] text-muted-foreground">Authentication</div>
                  <div className="text-[13px] font-medium text-foreground truncate">
                    {authModeLabel(active.auth_mode)}
                  </div>
                  <div className="text-[11.5px] text-muted-foreground">
                    {active.has_credentials ? (
                      <StatusText tone="success">Credentials encrypted</StatusText>
                    ) : (
                      <StatusText tone="warning">Credentials missing</StatusText>
                    )}
                  </div>
                </div>

                <div className="space-y-1 min-w-0">
                  <div className="text-[11px] text-muted-foreground">Sync policy</div>
                  <div className="text-[13px] font-medium text-foreground truncate">
                    {syncModeLabel(active.sync_mode)}
                  </div>
                  <div className="text-[11.5px] text-muted-foreground">
                    {active.auto_activate_new_rules ? 'Auto-activate rules' : 'New rules land in Staging'}
                  </div>
                </div>

                <div className="space-y-1 min-w-0">
                  <div className="text-[11px] text-muted-foreground">Last sync</div>
                  <div className="text-[13px] text-foreground">
                    <StatusText tone={statusTone(active.last_sync_status)}>
                      {active.last_sync_status ?? 'Not yet synced'}
                    </StatusText>
                  </div>
                  <div className="text-[11.5px] text-muted-foreground truncate">
                    {active.last_synced_sha ? (
                      <span className="font-mono">{shortSha(active.last_synced_sha)}</span>
                    ) : active.has_webhook_secret ? (
                      'Webhook active'
                    ) : (
                      '15m poll fallback'
                    )}
                  </div>
                </div>
              </div>

              {active.last_sync_error && (
                <Notice tone="danger" role="alert">
                  Last sync error: {active.last_sync_error}
                </Notice>
              )}

              <p className="text-[12px] text-muted-foreground">
                nano never pushes directly to{' '}
                <span className="font-mono text-foreground">{active.base_branch}</span>, scans all outbound commits for secrets, and batches updates into at most one open rolling PR per domain.
              </p>
            </section>

            {/* Open Rolling Batched PRs (Anti-PR-Spam) */}
            <section className="space-y-2.5 border-b border-border pb-6">
              <SectionLabel>Open rolling pull requests ({openRollingPrs.length})</SectionLabel>
              {openRollingPrs.length === 0 ? (
                <p className="text-[12.5px] text-muted-foreground">
                  No open rolling PRs. Automated rule tuning, nano/etch repairs, and graduated hunt detections append to a single PR per domain (
                  <span className="font-mono">nano/sync/&lt;domain&gt;</span>).
                </p>
              ) : (
                <div className="border border-border rounded-md overflow-hidden">
                  <Table density="compact">
                    <TableHeader>
                      <TableRow>
                        <TableHead>Domain</TableHead>
                        <TableHead>Branch</TableHead>
                        <TableHead>Pull request</TableHead>
                        <TableHead>Batched changes</TableHead>
                        <TableHead>Head SHA</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {openRollingPrs.map((pr) => {
                        const safePrUrl = safeGitHubUrl(pr.pr_url);
                        return (
                          <TableRow key={pr.id}>
                            <TableCell className="font-medium text-foreground">
                              {pr.domain}
                            </TableCell>
                            <TableCell className="font-mono text-[12px] text-muted-foreground">
                              {pr.branch_name}
                            </TableCell>
                            <TableCell>
                              {safePrUrl ? (
                                <a
                                  href={safePrUrl}
                                  target="_blank"
                                  rel="noreferrer"
                                  className="inline-flex items-center gap-1 font-mono text-[12px] text-primary hover:underline"
                                >
                                  <GitPullRequest className="w-3.5 h-3.5" strokeWidth={1.5} aria-hidden="true" />
                                  #{pr.pr_number}
                                  <ExternalLink className="w-3 h-3" strokeWidth={1.5} aria-hidden="true" />
                                </a>
                              ) : (
                                <span className="inline-flex items-center gap-1 font-mono text-[12px] text-muted-foreground">
                                  <GitPullRequest className="w-3.5 h-3.5" strokeWidth={1.5} aria-hidden="true" />
                                  #{pr.pr_number}
                                </span>
                              )}
                            </TableCell>
                            <TableCell className="font-mono tabular-nums text-[12px]">
                              {pr.change_count}
                            </TableCell>
                            <TableCell className="font-mono text-[12px] text-muted-foreground">
                              {shortSha(pr.head_sha)}
                            </TableCell>
                          </TableRow>
                        );
                      })}
                    </TableBody>
                  </Table>
                </div>
              )}
            </section>

            {/* Recent Sync Runs Audit History */}
            <section className="space-y-2.5">
              <SectionLabel>Recent sync runs</SectionLabel>
              {runs.length === 0 ? (
                <p className="text-[12.5px] text-muted-foreground">
                  No sync runs recorded yet. Runs occur on inbound webhooks, every 15 minutes via poll fallback, or on manual sync.
                </p>
              ) : (
                <div className="border border-border rounded-md overflow-hidden">
                  <Table density="compact">
                    <TableHeader>
                      <TableRow>
                        <TableHead>Direction</TableHead>
                        <TableHead>Trigger</TableHead>
                        <TableHead>Status</TableHead>
                        <TableHead>Commit / PR</TableHead>
                        <TableHead>Files</TableHead>
                        <TableHead>Started</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {runs.map((run) => {
                        const safeRunPrUrl = safeGitHubUrl(run.pr_url);
                        return (
                          <TableRow key={run.id}>
                            <TableCell className="text-foreground">{run.direction}</TableCell>
                            <TableCell className="text-muted-foreground">{run.trigger}</TableCell>
                            <TableCell>
                              <StatusText tone={statusTone(run.status)}>{run.status}</StatusText>
                            </TableCell>
                            <TableCell className="font-mono text-[12px]">
                              {safeRunPrUrl && run.pr_number ? (
                                <a
                                  href={safeRunPrUrl}
                                  target="_blank"
                                  rel="noreferrer"
                                  className="text-primary hover:underline"
                                >
                                  #{run.pr_number}
                                </a>
                              ) : run.pr_number ? (
                                <span>#{run.pr_number}</span>
                              ) : (
                                shortSha(run.commit_sha)
                              )}
                            </TableCell>
                            <TableCell className="font-mono tabular-nums text-[12px]">
                              {run.files_changed}
                            </TableCell>
                            <TableCell className="font-mono text-[11.5px] text-muted-foreground">
                              {run.started_at}
                            </TableCell>
                          </TableRow>
                        );
                      })}
                    </TableBody>
                  </Table>
                </div>
              )}
            </section>
          </>
        )}
      </div>

      <ConfirmDialog
        open={confirmDeleteId !== null}
        onOpenChange={(open) => {
          if (!open) setConfirmDeleteId(null);
        }}
        title="Disconnect customer Git repository?"
        description="Removes stored encrypted credentials and stops automated pull/push syncs. Rules and parsers already imported into nano are not deleted."
        confirmLabel="Disconnect"
        variant="danger"
        onConfirm={handleConfirmDelete}
      />
    </div>
  );
}

export default GitIntegrationSettings;

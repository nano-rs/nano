// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Getting Started onboarding page, standardized on WizardShell.
 *
 * Preserves all existing hooks, step status probes, managed-mode AI copy,
 * SSO enterprise-license lock, sequential step completion, and dismiss/finish flows.
 */

import { useMemo, useCallback, useRef, useState } from 'react';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useNavigate, Navigate } from 'react-router-dom';
import {
  AlertTriangle,
  Cloud,
  Building2,
  Users,
  Shield,
  Activity,
  Code,
  Search,
  Check,
  X,
  ExternalLink,
  ArrowRight,
  SkipForward,
  Lock,
  ArrowUpRight,
} from 'lucide-react';
import { PivtIcon } from '@/components/icons/PivtIcon';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { Skeleton } from '@/components/ui/skeleton';
import { StatusText, type StatusTone } from '@/components/ui/status-text';
import {
  WizardFooterBar,
  WizardShell,
  type WizardMotionDirection,
  type WizardStepItem,
} from '@/components/ui/wizard-shell';
import {
  useOnboardingProgress,
  useOnboardingStatus,
  useCompleteOnboardingStep,
  useSkipOnboardingStep,
  useDismissOnboarding,
  useSystemConfig,
} from '@/hooks/use-api';
import { useToast } from '@/hooks/use-toast';
import { useRefetchOnFocus } from '@/hooks/use-refetch-on-focus';
import { useTierContext } from '@/hooks/use-tier';
import { useCapabilities } from '@/hooks/use-capabilities';
import type { Capabilities } from '@/hooks/use-capabilities';
import type { OnboardingStep, OnboardingStatus } from '@/lib/api/onboarding';
import { cn } from '@/lib/utils';
import { useAuth } from '@/contexts/AuthContext';
import { usePivtPage } from '@/contexts/pivt-page';
import { INSTANCE_SETUP_PERMISSION } from '@/lib/onboarding-access';

type OnboardingPhaseId = 'workspace' | 'ingestion' | 'search';

interface SetupStep {
  key: OnboardingStep;
  phase: OnboardingPhaseId;
  label: string;
  icon: typeof Cloud;
  description: string;
  href: string;
  /** Destination when the step is already done; falls back to `href`. */
  doneHref?: string;
  statusKey: keyof OnboardingStatus;
  doneLabel: string;
  todoLabel: string;
  /** Build-time capability gate; open-core builds drop enterprise steps. */
  capability?: keyof Capabilities;
}

const PHASE_META: ReadonlyArray<{
  id: OnboardingPhaseId;
  label: string;
  answeredLabel: string;
  sectionTitle: string;
}> = [
  {
    id: 'workspace',
    label: 'Workspace',
    answeredLabel: 'Workspace ready',
    sectionTitle: 'Workspace and access',
  },
  {
    id: 'ingestion',
    label: 'Log sources',
    answeredLabel: 'Logs connected',
    sectionTitle: 'Log ingestion and parsing',
  },
  {
    id: 'search',
    label: 'Search',
    answeredLabel: 'Search ready',
    sectionTitle: 'First query',
  },
];

const STEPS: SetupStep[] = [
  {
    key: 'ai_setup',
    phase: 'workspace',
    label: 'AI & pivt Setup',
    icon: PivtIcon,
    description: 'Configure an LLM provider to power pivt parsing, detection, and investigations.',
    href: '/settings/ai?tab=providers',
    statusKey: 'has_ai_provider',
    doneLabel: 'Providers configured',
    todoLabel: 'Not configured',
    capability: 'melod',
  },
  {
    key: 'org_context',
    phase: 'workspace',
    label: 'pivt Guidance',
    icon: Building2,
    description: 'Org context for pivt guidance and tuning.',
    href: '/settings/ai?tab=guidance',
    statusKey: 'has_org_context',
    doneLabel: 'Guidance set',
    todoLabel: 'Not configured',
    capability: 'melod',
  },
  {
    key: 'team_setup',
    phase: 'workspace',
    label: 'Team Setup',
    icon: Users,
    description: 'Add users and assign roles.',
    href: '/settings/access-control',
    statusKey: 'has_users',
    doneLabel: 'Team members added',
    todoLabel: 'Only you so far',
  },
  {
    key: 'sso_setup',
    phase: 'workspace',
    label: 'Single Sign-On',
    icon: Shield,
    description: 'Connect your identity provider (Entra ID, Okta, Google).',
    href: '/settings/oidc',
    statusKey: 'has_sso',
    doneLabel: 'SSO configured',
    todoLabel: 'Not configured',
    capability: 'sso',
  },
  {
    key: 'first_feed',
    phase: 'ingestion',
    label: 'Log Source',
    icon: Activity,
    description: 'Connect your first log source.',
    href: '/ingestion/log-sources/new',
    doneHref: '/ingestion/log-sources',
    statusKey: 'has_log_sources',
    doneLabel: 'Source connected',
    todoLabel: 'No sources yet',
  },
  {
    key: 'create_parser',
    phase: 'ingestion',
    label: 'Log Parser',
    icon: Code,
    description: 'Map raw logs to OCSF.',
    href: '/ingestion/log-sources/new',
    doneHref: '/ingestion/log-sources/repositories',
    statusKey: 'has_parsers',
    doneLabel: 'Parser created',
    todoLabel: 'No parsers yet',
  },
  {
    key: 'first_searches',
    phase: 'search',
    label: 'First Search',
    icon: Search,
    description: 'Run your first nPL query.',
    href: '/search',
    statusKey: 'has_search_history',
    doneLabel: 'Searches run',
    todoLabel: 'No searches yet',
  },
];

/**
 * NAN-5309: instance setup is for roles that can read its status. Anyone else
 * goes to their landing page instead of a checklist built from 403 fallbacks.
 */
export function OnboardingWizard() {
  useDocumentTitle('Getting Started');
  const { hasPermission } = useAuth();
  if (!hasPermission(INSTANCE_SETUP_PERMISSION)) return <Navigate to="/" replace />;
  return <InstanceSetupWizard />;
}

function InstanceSetupWizard() {
  const navigate = useNavigate();
  const { toast } = useToast();
  const [busyAction, setBusyAction] = useState<'dismiss' | 'finish' | null>(null);
  const [skippingStep, setSkippingStep] = useState<OnboardingStep | null>(null);
  const [selectedPhaseId, setSelectedPhaseId] = useState<OnboardingPhaseId | null>(null);
  const [motionDirection, setMotionDirection] = useState<WizardMotionDirection>('');
  const [motionNonce, setMotionNonce] = useState(0);
  const phaseSectionRefs = useRef<Partial<Record<OnboardingPhaseId, HTMLElement | null>>>({});

  const { data: progress, loading: progressLoading, refetch: refetchProgress } = useOnboardingProgress();
  const {
    data: status,
    loading: statusLoading,
    error: statusError,
    refetch: refetchStatus,
  } = useOnboardingStatus();

  // NAN-4779: steps are completed on other pages and often in another tab;
  // re-probe whenever the user comes back.
  useRefetchOnFocus(() => {
    void refetchStatus();
    void refetchProgress();
  });

  const { data: systemConfig } = useSystemConfig();
  const {
    status: tierStatus,
    loading: tierLoading,
    error: tierError,
    hasSso,
  } = useTierContext();
  const { capabilities } = useCapabilities();
  const isManaged = systemConfig?.deployment_mode === 'managed';
  // Hold the step list on a skeleton until both status and tier have either
  // loaded or failed (initial load only; focus refetches keep existing rows).
  const statusPending = Boolean(statusLoading) && !status && !statusError;
  const tierPending = Boolean(tierLoading) && !tierStatus && !tierError;
  const stepsLoading = statusPending || tierPending;
  const ssoConfirmedUnavailable = !tierLoading && !tierError && tierStatus != null && !hasSso;

  const steps = useMemo(() => {
    // Build-time capability gate: open-core builds drop enterprise-only steps
    // (AI setup, org context, SSO) so we don't route users to upsell paywalls.
    const enabled = STEPS.filter((step) => !step.capability || capabilities[step.capability]);
    if (!isManaged) return enabled;
    return enabled.map((step) =>
      step.key === 'ai_setup'
        ? {
            ...step,
            description: 'pivt is provisioned automatically for your managed deployment.',
            doneLabel: 'Managed by nano',
            todoLabel: 'Pending provisioning',
          }
        : step,
    );
  }, [isManaged, capabilities]);

  const { mutate: completeStep } = useCompleteOnboardingStep();
  const { mutate: skipStep } = useSkipOnboardingStep();
  const { mutate: dismissOnboarding } = useDismissOnboarding();
  const completedSteps = useMemo(() => progress?.completed_steps || [], [progress]);
  const skippedSteps = useMemo(() => progress?.skipped_steps || [], [progress]);

  const stepStates = useMemo(
    () =>
      steps.map((s) => {
        const isLocked = s.key === 'sso_setup' && ssoConfirmedUnavailable;
        const isDone = (status?.[s.statusKey] ?? false) || completedSteps.includes(s.key);
        const isSkipped = skippedSteps.includes(s.key);
        // A locked step counts as satisfied for progress purposes so the bar
        // can fill to 100% without forcing the user onto an unavailable tier.
        const counted = isDone || isSkipped || isLocked;
        return { step: s, isDone, isSkipped, isLocked, counted };
      }),
    [steps, status, completedSteps, skippedSteps, ssoConfirmedUnavailable],
  );

  const phases = useMemo(
    () =>
      PHASE_META.map((meta) => {
        const items = stepStates.filter((item) => item.step.phase === meta.id);
        const completed = !stepsLoading && items.length > 0 && items.every((item) => item.counted);
        return { ...meta, items, completed };
      }).filter((phase) => phase.items.length > 0),
    [stepStates, stepsLoading],
  );

  const inferredPhaseId: OnboardingPhaseId = useMemo(() => {
    const firstOpen = phases.find((p) => !p.completed);
    return firstOpen?.id ?? phases[phases.length - 1]?.id ?? 'workspace';
  }, [phases]);

  const activePhaseId = selectedPhaseId ?? inferredPhaseId;

  const wizardSteps = useMemo<WizardStepItem[]>(
    () =>
      phases.map((phase) => ({
        id: phase.id,
        label: phase.label,
        answeredLabel: phase.answeredLabel,
        completed: phase.completed,
        disabled: stepsLoading || phase.id === activePhaseId,
      })),
    [activePhaseId, phases, stepsLoading],
  );

  const handlePhaseSelect = useCallback(
    (nextId: string) => {
      const targetId = nextId as OnboardingPhaseId;
      const curIdx = phases.findIndex((p) => p.id === activePhaseId);
      const nextIdx = phases.findIndex((p) => p.id === targetId);
      setMotionDirection(nextIdx >= curIdx ? 'fwd' : 'bak');
      setSelectedPhaseId(targetId);
      setMotionNonce((n) => n + 1);
      requestAnimationFrame(() => {
        phaseSectionRefs.current[targetId]?.scrollIntoView?.({ block: 'nearest', behavior: 'smooth' });
      });
    },
    [activePhaseId, phases],
  );

  const doneCount = stepStates.filter((s) => s.counted).length;
  const remaining = steps.length - doneCount;
  const progressPercent = steps.length > 0 ? Math.round((doneCount / steps.length) * 100) : 100;
  const estMinutes = Math.max(1, remaining * 2);

  usePivtPage({
    icon: 'Home',
    getContext: () => ({
      pageKey: 'onboarding',
      title: 'Getting Started',
      facts: [
        { label: 'progress', value: `${progressPercent}% (${doneCount}/${steps.length} steps)` },
        { label: 'remaining', value: String(remaining) },
      ],
      data: {
        progress_percent: progressPercent,
        steps: stepStates.map((s) => ({
          key: s.step.key,
          label: s.step.label,
          done: s.isDone,
          skipped: s.isSkipped,
          locked: s.isLocked,
        })),
      },
    }),
    suggestions: ['Walk me through the next setup step', 'How do I connect my first log source?'],
  });

  const errorMessage = (err: unknown) => (err instanceof Error ? err.message : 'Request failed');

  const handleSkip = useCallback(
    async (step: OnboardingStep) => {
      if (skippingStep || busyAction) return;
      setSkippingStep(step);
      try {
        await skipStep({ step });
        await refetchProgress();
      } catch (err) {
        toast({
          title: 'Could not skip step',
          description: errorMessage(err),
          variant: 'destructive',
        });
      } finally {
        setSkippingStep(null);
      }
    },
    [skippingStep, busyAction, skipStep, refetchProgress, toast],
  );

  const handleDismiss = useCallback(async () => {
    if (busyAction) return;
    setBusyAction('dismiss');
    try {
      await dismissOnboarding();
      navigate('/');
    } catch (err) {
      toast({
        title: 'Could not dismiss Getting Started',
        description: errorMessage(err),
        variant: 'destructive',
      });
    } finally {
      setBusyAction(null);
    }
  }, [busyAction, dismissOnboarding, navigate, toast]);

  const handleFinish = useCallback(async () => {
    if (busyAction) return;
    setBusyAction('finish');
    try {
      const pending = steps.filter((s) => {
        const isDone = status?.[s.statusKey] ?? false;
        return isDone && !completedSteps.includes(s.key);
      });
      // Complete steps sequentially to avoid concurrent read-modify-write races.
      for (const s of pending) {
        await completeStep({ step: s.key });
      }
      await dismissOnboarding();
      navigate('/');
    } catch (err) {
      toast({
        title: 'Could not finish setup',
        description: errorMessage(err),
        variant: 'destructive',
      });
    } finally {
      setBusyAction(null);
    }
  }, [busyAction, steps, status, completedSteps, completeStep, dismissOnboarding, navigate, toast]);

  // Spinner only on first load; a focus refetch must not blank the page.
  if (progressLoading && !progress) {
    return (
      <WizardShell
        title="Welcome to nano"
        steps={wizardSteps}
        activeStepId={activePhaseId}
        hideSteps
        dataTestId="onboarding-wizard-page"
      >
        <div className="flex flex-1 items-center justify-center py-16">
          <LoadingIcon variant="nano" className="h-6 w-6 text-muted-foreground" />
        </div>
      </WizardShell>
    );
  }

  // Page is for users actively working through setup. Dismissed and completed
  // users redirect home; recovery is User Settings -> Reopen Getting Started.
  if (progress?.dismissed || progress?.completed_at) {
    return <Navigate to="/" replace />;
  }

  const allDone = doneCount === steps.length;

  return (
    <WizardShell
      title="Welcome to nano"
      steps={wizardSteps}
      activeStepId={activePhaseId}
      onStepSelect={handlePhaseSelect}
      motionDirection={motionDirection}
      motionKey={motionNonce}
      dataTestId="onboarding-wizard-page"
      headerRight={
        <button
          type="button"
          disabled={busyAction !== null}
          onClick={handleDismiss}
          className="inline-flex min-h-[36px] shrink-0 items-center gap-1.5 rounded-md px-2.5 text-[12.5px] font-medium text-muted-foreground hover:bg-muted/50 hover:text-foreground disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          <X className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
          {busyAction === 'dismiss' ? 'Dismissing…' : 'Dismiss'}
        </button>
      }
      footer={
        <WizardFooterBar
          note="Finish early any time."
          nextTestId="onboarding-finish-btn"
          nextDisabled={busyAction !== null}
          onNext={() => void handleFinish()}
          nextLabel={
            <>
              <Check className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
              {busyAction === 'finish' ? 'Finishing…' : allDone ? 'Finish setup' : 'Finish early'}
            </>
          }
        />
      }
    >
      <div className="w-full px-6 pt-5 pb-6 space-y-5">
        <div>
          <h1 className="text-[20px] font-semibold tracking-tight leading-tight text-foreground">
            Get nano running.
          </h1>
          <p className="mt-0.5 text-[12px] text-muted-foreground">
            Complete initial setup for team access, log sources, parsers, and pivt assistance.
          </p>
        </div>

        {/* PROGRESS */}
        <div>
          <div className="mb-2 flex flex-wrap items-baseline gap-x-4 gap-y-1 text-[11.5px] text-muted-foreground">
            <h2 className="text-[12.5px] font-semibold text-foreground">Setup progress</h2>
            {stepsLoading ? (
              <span>Checking setup status…</span>
            ) : (
              <>
                <span className="tabular-nums">
                  {doneCount} of {steps.length} steps complete
                </span>
                <span className="tabular-nums">Est. ~{estMinutes} min to finish</span>
              </>
            )}
          </div>
          <div
            className="flex gap-[3px]"
            role="progressbar"
            aria-valuenow={stepsLoading ? 0 : progressPercent}
            aria-valuemin={0}
            aria-valuemax={100}
          >
            {stepStates.map(({ step, counted }) =>
              stepsLoading ? (
                <Skeleton key={step.key} className="h-2 flex-1 rounded-[1px]" />
              ) : (
                <div
                  key={step.key}
                  className={cn(
                    'h-2 flex-1 rounded-[1px]',
                    counted ? 'bg-primary' : 'bg-foreground/[0.06]',
                  )}
                />
              ),
            )}
          </div>
        </div>

        {statusError && (
          <div
            role="alert"
            data-testid="onboarding-status-error"
            className="flex items-center justify-between gap-3 rounded-md border border-warning/40 bg-warning/10 px-4 py-2.5 text-[12px] text-warning"
          >
            <div className="flex items-center gap-2 min-w-0">
              <AlertTriangle className="h-4 w-4 shrink-0" strokeWidth={1.5} aria-hidden="true" />
              <span>
                Could not verify live setup status ({statusError instanceof Error ? statusError.message : String(statusError)}).
                Checklist statuses below may be incomplete.
              </span>
            </div>
            <button
              type="button"
              onClick={() => void refetchStatus()}
              className="inline-flex h-7 shrink-0 items-center rounded-md border border-warning/40 px-2.5 text-[11.5px] font-medium hover:bg-warning/15"
            >
              Retry
            </button>
          </div>
        )}

        {/* STEP ROWS */}
        {stepsLoading ? (
          <div
            className="divide-y divide-border/60"
            role="status"
            aria-label="Loading setup steps"
            data-testid="onboarding-steps-skeleton"
          >
            {steps.map((step) => (
              <div
                key={step.key}
                className="flex items-center gap-3 py-2.5"
              >
                <Skeleton className="h-7 w-7 shrink-0 rounded-md" />
                <div className="min-w-0 flex-1 space-y-1.5">
                  <div className="flex items-center gap-2">
                    <span className="text-[12.5px] font-medium text-foreground">{step.label}</span>
                    <Skeleton className="h-4 w-24" />
                  </div>
                  <Skeleton className="h-3 w-2/3" />
                </div>
                <Skeleton className="h-7 w-20 shrink-0 rounded-md" />
              </div>
            ))}
          </div>
        ) : (
          <div className="space-y-5">
            {phases.map((phase) => (
              <section
                key={phase.id}
                ref={(el) => {
                  phaseSectionRefs.current[phase.id] = el;
                }}
                aria-label={phase.sectionTitle}
              >
                <div className="flex items-baseline gap-2 border-b border-border pb-1.5">
                  <h2 className="text-[12.5px] font-semibold text-foreground">{phase.sectionTitle}</h2>
                  <span className="text-[11px] text-muted-foreground tabular-nums">
                    {phase.items.filter((i) => i.counted).length}/{phase.items.length}
                  </span>
                </div>
                <div className="divide-y divide-border/60">
                  {phase.items.map(({ step, isDone, isSkipped, isLocked }) => {
                    const Icon = step.icon;
                    return (
                      <div
                        key={step.key}
                        className={cn(
                          'group relative flex items-center gap-3 py-2.5 transition-colors hover:bg-card/50',
                          (isLocked || isSkipped) && 'opacity-70',
                        )}
                      >
                        <div
                          className={cn(
                            'flex h-7 w-7 shrink-0 items-center justify-center',
                            isLocked
                              ? 'text-muted-foreground/70'
                              : isDone
                              ? 'text-success'
                              : 'text-muted-foreground',
                          )}
                        >
                          {isLocked ? (
                            <Lock className="h-[14px] w-[14px]" strokeWidth={1.5} />
                          ) : isDone ? (
                            <Check className="h-[14px] w-[14px]" strokeWidth={1.5} />
                          ) : (
                            <Icon className="h-[14px] w-[14px]" strokeWidth={1.5} />
                          )}
                        </div>

                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-2">
                            <span className="text-[12.5px] font-medium text-foreground">{step.label}</span>
                            <StepStatus
                              isDone={isDone}
                              isSkipped={isSkipped}
                              isLocked={isLocked}
                              unknown={!status}
                              step={step}
                            />
                          </div>
                          <p
                            className="mt-0.5 text-[11.5px] leading-[1.45] text-muted-foreground"
                            style={{ textWrap: 'pretty' }}
                          >
                            {isLocked
                              ? 'Single sign-on needs an enterprise license.'
                              : step.description}
                          </p>
                        </div>

                        <div className="flex shrink-0 items-center gap-1">
                          {isLocked ? (
                            <a
                              href="https://nano.rs"
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex h-7 shrink-0 items-center gap-1.5 rounded-md border border-warning/40 bg-warning/10 px-2.5 text-[11.5px] font-medium text-warning hover:bg-warning/15"
                            >
                              Learn more
                              <ArrowUpRight className="h-[11px] w-[11px]" strokeWidth={1.5} />
                            </a>
                          ) : (
                            <>
                              {!isDone && !isSkipped && (
                                <button
                                  type="button"
                                  disabled={skippingStep !== null || busyAction !== null}
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    void handleSkip(step.key);
                                  }}
                                  className="inline-flex h-7 items-center gap-1 rounded-md px-2 text-[11px] text-muted-foreground/70 opacity-0 transition-opacity hover:text-foreground group-hover:opacity-100 group-focus-within:opacity-100 focus-visible:opacity-100 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-primary disabled:opacity-50"
                                >
                                  <SkipForward className="h-3 w-3" strokeWidth={1.5} />
                                  {skippingStep === step.key ? 'Skipping…' : 'Skip'}
                                </button>
                              )}
                              <button
                                type="button"
                                onClick={() => navigate(isDone ? (step.doneHref ?? step.href) : step.href)}
                                className={cn(
                                  'inline-flex h-7 shrink-0 items-center gap-1.5 rounded-md px-2.5 text-[11.5px] font-medium',
                                  isDone
                                    ? 'text-muted-foreground hover:bg-muted/40 hover:text-foreground'
                                    : 'border border-primary/40 bg-primary/10 text-primary hover:bg-primary/15',
                                )}
                              >
                                {isDone ? (
                                  <>
                                    <ExternalLink className="h-[11px] w-[11px]" strokeWidth={1.5} />
                                    Review
                                  </>
                                ) : (
                                  <>
                                    Configure
                                    <ArrowRight className="h-[11px] w-[11px]" strokeWidth={1.5} />
                                  </>
                                )}
                              </button>
                            </>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </section>
            ))}
          </div>
        )}
      </div>
    </WizardShell>
  );
}

interface StepStatusProps {
  isDone: boolean;
  isSkipped: boolean;
  isLocked: boolean;
  /** The status probe failed: never claim "nothing set up" (NAN-5309). */
  unknown?: boolean;
  step: SetupStep;
}

function StepStatus({ isDone, isSkipped, isLocked, unknown, step }: StepStatusProps) {
  const tone: StatusTone = isLocked
    ? 'warning'
    : isDone
    ? 'success'
    : 'neutral';

  const label = isLocked
    ? 'Not included'
    : isDone
    ? step.doneLabel
    : isSkipped
    ? 'Skipped'
    : unknown
    ? 'Status unavailable'
    : step.todoLabel;

  return (
    <StatusText tone={tone} dot={isDone || isLocked}>
      {label}
    </StatusText>
  );
}

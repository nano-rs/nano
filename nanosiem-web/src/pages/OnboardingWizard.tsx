// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * NAN-577 — Getting Started page. Ported to Wave 18+ aesthetic.
 *
 * Source of truth: design-ref/onboarding.html.
 *
 * Behavior is unchanged from the previous shadcn implementation — same
 * hooks, same step list, same managed-mode AI override, same SSO
 * enterprise-license lock, same dismiss/finish flows. Only the visual
 * language is new (numbered rail, mono status pills, segmented progress
 * bar, brand-accent buttons, pulse-dot footer).
 */

import { useMemo, useCallback, useState } from 'react';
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
  Flag,
} from 'lucide-react';
import { PivtIcon } from '@/components/icons/PivtIcon';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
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

interface SetupStep {
  key: OnboardingStep;
  label: string;
  icon: typeof Cloud;
  description: string;
  href: string;
  /** Destination when the step is already done — falls back to `href`. Used so
   *  "Review" navigates to a list/detail page rather than the create-wizard. */
  doneHref?: string;
  statusKey: keyof OnboardingStatus;
  doneLabel: string;
  todoLabel: string;
  /** Build-time capability gate — open-core builds drop enterprise steps. */
  capability?: keyof Capabilities;
}

const STEPS: SetupStep[] = [
  {
    key: 'ai_setup',
    label: 'AI Setup',
    icon: PivtIcon,
    description: 'Configure an LLM provider to power AI-assisted parsing, detection, and investigations.',
    href: '/settings/ai?tab=providers',
    statusKey: 'has_ai_provider',
    doneLabel: 'Providers configured',
    todoLabel: 'Not configured',
    capability: 'melod',
  },
  {
    key: 'org_context',
    label: 'AI Guidance',
    icon: Building2,
    description: 'Org context for AI guidance and tuning.',
    href: '/settings/ai?tab=guidance',
    statusKey: 'has_org_context',
    doneLabel: 'Guidance set',
    todoLabel: 'Not configured',
    capability: 'melod',
  },
  {
    key: 'team_setup',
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
    label: 'First Search',
    icon: Search,
    description: 'Run your first nPL query.',
    href: '/search',
    statusKey: 'has_search_history',
    doneLabel: 'Searches run',
    todoLabel: 'No searches yet',
  },
];

const Eyebrow = ({ children }: { children: React.ReactNode }) => (
  <span className="font-mono text-[10px] font-semibold uppercase tracking-[0.14em] text-muted-foreground">
    {children}
  </span>
);

/**
 * NAN-5309: instance setup is for roles that can read its status. Anyone else
 * goes to their landing page instead of a checklist built from 403 fallbacks.
 */
export function OnboardingWizard() {
  const { hasPermission } = useAuth();
  if (!hasPermission(INSTANCE_SETUP_PERMISSION)) return <Navigate to="/" replace />;
  return <InstanceSetupWizard />;
}

function InstanceSetupWizard() {
  const navigate = useNavigate();
  const { toast } = useToast();
  const [busyAction, setBusyAction] = useState<'dismiss' | 'finish' | null>(null);
  const [skippingStep, setSkippingStep] = useState<OnboardingStep | null>(null);
  const { data: progress, loading: progressLoading, refetch: refetchProgress } = useOnboardingProgress();
  const {
    data: status,
    loading: statusLoading,
    error: statusError,
    refetch: refetchStatus,
  } = useOnboardingStatus();
  // NAN-4779: steps are completed on other pages and often in another tab
  // (Add data, Ingest tokens, Settings); re-probe whenever the user comes back.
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
  // loaded or failed (initial load only — focus refetches keep existing rows).
  const statusPending = Boolean(statusLoading) && !status && !statusError;
  const tierPending = Boolean(tierLoading) && !tierStatus && !tierError;
  const stepsLoading = statusPending || tierPending;
  const ssoConfirmedUnavailable = !tierLoading && !tierError && tierStatus != null && !hasSso;

  const steps = useMemo(() => {
    // Build-time capability gate — open-core builds drop enterprise-only steps
    // (AI setup, org context, SSO) so we don't route users to upsell paywalls.
    const enabled = STEPS.filter((step) => !step.capability || capabilities[step.capability]);
    if (!isManaged) return enabled;
    return enabled.map((step) =>
      step.key === 'ai_setup'
        ? {
            ...step,
            description: 'AI is provisioned automatically for your managed deployment.',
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
        // A locked step counts as "satisfied" for progress purposes so the bar
        // can fill to 100% without forcing the user onto an unavailable tier.
        const counted = isDone || isSkipped || isLocked;
        return { step: s, isDone, isSkipped, isLocked, counted };
      }),
    [steps, status, completedSteps, skippedSteps, ssoConfirmedUnavailable],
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
      <div className="flex h-[60vh] items-center justify-center">
        <LoadingIcon className="h-6 w-6 text-muted-foreground" />
      </div>
    );
  }

  // Page is for users actively working through setup. Dismissed (Skip /
  // Finish Early / Dismiss) and completed users redirect home; the
  // recovery path for both is User Settings → Reopen Getting Started,
  // which calls /api/onboarding/reset before navigating back.
  if (progress?.dismissed || progress?.completed_at) {
    return <Navigate to="/" replace />;
  }

  const allDone = doneCount === steps.length;

  return (
    <div className="mx-auto w-full max-w-[820px] space-y-3">
      {/* HEADER CARD */}
      <div className="rounded-md border border-border bg-card p-4">
        <div className="mb-2 flex items-center gap-2">
          <Flag className="h-3 w-3 text-primary" />
          <Eyebrow>Getting Started</Eyebrow>
        </div>
        <div className="mb-2 flex flex-wrap items-center gap-x-2 gap-y-1 font-mono text-[10.5px] text-muted-foreground/70">
          <span>instance setup</span>
          <span className="text-muted-foreground/40">·</span>
          <span>first data source</span>
          <span className="text-muted-foreground/40">·</span>
          <span>search readiness</span>
        </div>
        <div className="flex items-center justify-between gap-4">
          <div className="min-w-0">
            <h1 className="text-[20px] font-semibold leading-tight tracking-[-0.015em] text-foreground">
              Get nano running.
            </h1>
          </div>
          <button
            type="button"
            disabled={busyAction !== null}
            onClick={handleDismiss}
            className="inline-flex h-7 shrink-0 items-center gap-1 rounded-md border border-border/70 px-2.5 text-[11.5px] text-muted-foreground hover:bg-muted/50 hover:text-foreground disabled:opacity-50"
          >
            <X className="h-[11px] w-[11px]" />
            {busyAction === 'dismiss' ? 'Dismissing…' : 'Dismiss'}
          </button>
        </div>
      </div>

      {/* PROGRESS CARD */}
      <div className="rounded-md border border-border bg-card p-4">
        <div className="mb-2.5 flex items-center gap-2">
          <Eyebrow>Setup progress</Eyebrow>
          <div className="flex-1" />
          <span className="font-mono text-[18px] leading-none tabular-nums text-foreground">
            {stepsLoading ? '—' : doneCount}
            <span className="text-muted-foreground/70">/{steps.length}</span>
          </span>
        </div>
        <div className="flex gap-[3px]" role="progressbar" aria-valuenow={stepsLoading ? 0 : progressPercent} aria-valuemin={0} aria-valuemax={100}>
          {stepStates.map(({ step, counted }) => (
            <div
              key={step.key}
              className={cn(
                'h-2 flex-1 rounded-[1px]',
                stepsLoading ? 'animate-pulse bg-foreground/[0.08]' : counted ? 'bg-primary' : 'bg-foreground/[0.06]',
              )}
            />
          ))}
        </div>
        <div className="mt-2 flex items-center justify-between">
          {stepsLoading ? (
            <span className="font-mono text-[10.5px] text-muted-foreground/70">
              Checking setup status…
            </span>
          ) : (
            <>
              <span className="font-mono text-[10.5px] text-muted-foreground/70">
                {progressPercent}% complete &middot;{' '}
                <span className="text-muted-foreground">{remaining}</span> remaining
              </span>
              <span className="font-mono text-[10.5px] text-muted-foreground/70">
                est. <span className="text-muted-foreground">~ {estMinutes} min</span> to finish
              </span>
            </>
          )}
        </div>
      </div>

      {statusError && (
        <div
          role="alert"
          data-testid="onboarding-status-error"
          className="flex items-center justify-between gap-3 rounded-md border border-amber-500/40 bg-amber-500/10 px-4 py-2.5 text-[12px] text-amber-700 dark:text-amber-400"
        >
          <div className="flex items-center gap-2 min-w-0">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>
              Could not verify live setup status ({statusError instanceof Error ? statusError.message : String(statusError)}).
              Checklist statuses below may be incomplete.
            </span>
          </div>
          <button
            type="button"
            onClick={() => void refetchStatus()}
            className="inline-flex h-7 shrink-0 items-center rounded-md border border-amber-500/40 px-2.5 text-[11.5px] font-medium hover:bg-amber-500/15"
          >
            Retry
          </button>
        </div>
      )}

      {/* STEP ROWS */}
      {stepsLoading ? (
        <div
          className="space-y-1.5"
          role="status"
          aria-label="Loading setup steps"
          data-testid="onboarding-steps-skeleton"
        >
          {steps.map((step, idx) => (
            <div
              key={step.key}
              className="flex items-center gap-3 rounded-md border border-border bg-card px-3.5 py-2.5"
            >
              <div className="flex shrink-0 items-center gap-2.5">
                <span className="w-4 text-right font-mono text-[10px] tabular-nums text-muted-foreground/40">
                  {String(idx + 1).padStart(2, '0')}
                </span>
                <div className="h-7 w-7 shrink-0 animate-pulse rounded-md border border-border/70 bg-muted/40" />
              </div>
              <div className="min-w-0 flex-1 space-y-1.5">
                <div className="flex items-center gap-2">
                  <span className="text-[13px] font-semibold text-foreground">{step.label}</span>
                  <span className="h-4 w-24 animate-pulse rounded bg-muted/60" />
                </div>
                <div className="h-3 w-2/3 animate-pulse rounded bg-muted/40" />
              </div>
              <div className="h-7 w-20 shrink-0 animate-pulse rounded-md bg-muted/40" />
            </div>
          ))}
        </div>
      ) : (
      <div className="space-y-1.5">
        {stepStates.map(({ step, isDone, isSkipped, isLocked }, idx) => {
          const Icon = step.icon;
          return (
            <div
              key={step.key}
              className={cn(
                'group relative flex items-center gap-3 rounded-md border bg-card px-3.5 py-2.5 transition-colors',
                isLocked
                  ? 'border-border/60 opacity-70'
                  : isDone
                  ? 'border-emerald-500/25 hover:border-emerald-500/40'
                  : isSkipped
                  ? 'border-border/60 opacity-70'
                  : 'border-border hover:border-border/70 hover:bg-muted/30',
              )}
            >
              {/* leading number + icon */}
              <div className="flex shrink-0 items-center gap-2.5">
                <span className="w-4 text-right font-mono text-[10px] tabular-nums text-muted-foreground/40">
                  {String(idx + 1).padStart(2, '0')}
                </span>
                <div
                  className={cn(
                    'flex h-7 w-7 shrink-0 items-center justify-center rounded-md border',
                    isLocked
                      ? 'border-border/70 bg-muted/30 text-muted-foreground/70'
                      : isDone
                      ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-500'
                      : 'border-border/70 bg-foreground/[0.025] text-muted-foreground',
                  )}
                >
                  {isLocked ? (
                    <Lock className="h-[14px] w-[14px]" />
                  ) : isDone ? (
                    <Check className="h-[14px] w-[14px]" />
                  ) : (
                    <Icon className="h-[14px] w-[14px]" />
                  )}
                </div>
              </div>

              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  <span className="text-[13px] font-semibold text-foreground">{step.label}</span>
                  <StatusPill isDone={isDone} isSkipped={isSkipped} isLocked={isLocked} unknown={!status} step={step} />
                </div>
                <p
                  className="mt-0.5 text-[11.5px] leading-[1.45] text-muted-foreground/80"
                  style={{ textWrap: 'pretty' }}
                >
                  {isLocked
                    ? 'Single sign-on needs an enterprise license.'
                    : step.description}
                </p>
              </div>

              <div className="flex shrink-0 items-center gap-1">
                {isLocked ? (
                  // No self-serve billing page exists yet (NAN-912 F-14); previously
                  // routed to /settings/billing which 404'd. Send to marketing instead.
                  <a
                    href="https://nano.rs"
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex h-7 shrink-0 items-center gap-1.5 rounded-md border border-amber-500/40 bg-amber-500/10 px-2.5 text-[11.5px] font-medium text-amber-500 hover:bg-amber-500/15"
                  >
                    Learn more
                    <ArrowUpRight className="h-[11px] w-[11px]" />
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
                        <SkipForward className="h-3 w-3" />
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
                          <ExternalLink className="h-[11px] w-[11px]" />
                          Review
                        </>
                      ) : (
                        <>
                          Configure
                          <ArrowRight className="h-[11px] w-[11px]" />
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
      )}

      {/* FOOTER ACTION ROW */}
      <div className="flex items-center gap-3 rounded-md border border-border bg-card px-4 py-2.5">
        <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-primary" />
        <span className="text-[12px] text-muted-foreground">
          Finish early any time.
        </span>
        <div className="flex-1" />
        <button
          type="button"
          disabled={busyAction !== null}
          onClick={handleFinish}
          className="inline-flex h-8 items-center gap-1.5 rounded-md bg-primary px-3 text-[12px] font-medium text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
        >
          <Check className="h-[12px] w-[12px]" />
          {busyAction === 'finish' ? 'Finishing…' : allDone ? 'Finish setup' : 'Finish early'}
        </button>
      </div>

      {/* NAN-936 F-3: full sub-footer row removed. NAN-911 removed the
          "nano · home · first run" breadcrumb half but left the orphan
          "talk to support" link; NAN-911's spec was no body-rendered
          chrome, so the whole row goes. Support is reachable from the
          user menu (Docs entry) and from the global TopBar. */}
    </div>
  );
}

interface StatusPillProps {
  isDone: boolean;
  isSkipped: boolean;
  isLocked: boolean;
  /** The status probe failed: never claim "nothing set up" (NAN-5309). */
  unknown?: boolean;
  step: SetupStep;
}

function StatusPill({ isDone, isSkipped, isLocked, unknown, step }: StatusPillProps) {
  const tone = isLocked
    ? 'bg-amber-500/10 border-amber-500/30 text-amber-700 dark:text-amber-400'
    : isDone
    ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-700 dark:text-emerald-400'
    : isSkipped || unknown
    ? 'bg-muted/40 border-border/70 text-muted-foreground'
    : 'bg-amber-500/10 border-amber-500/30 text-amber-700 dark:text-amber-400';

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
    <span
      className={cn(
        'inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[9.5px] uppercase tracking-[0.1em]',
        tone,
      )}
    >
      {isDone && (
        <span className="h-1 w-1 rounded-full bg-emerald-500" />
      )}
      {label}
    </span>
  );
}

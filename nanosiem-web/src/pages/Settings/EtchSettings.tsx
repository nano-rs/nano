// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useId, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  ExternalLink,
  Eye,
  RefreshCw,
  RotateCcw,
  Save,
  ShieldCheck,
  Wrench,
} from 'lucide-react';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useAuth } from '@/contexts/AuthContext';
import { usePivtPage } from '@/contexts/pivt-page';
import { useCapabilities } from '@/hooks/use-capabilities';
import { useToast } from '@/hooks/use-toast';
import { api } from '@/lib/api';
import {
  formatEtchProposalTrigger,
  type EtchAutoHealSettings,
  type EtchImpactPolicy,
  type EtchMigrateSurface,
  type EtchProposalDetailResponse,
  type EtchProposalListResponse,
  type UpdateEtchAutoHealSettingsRequest,
} from '@/lib/api/parsers-forge';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { NumberInput } from '@/components/ui/number-input';
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group';
import { Switch } from '@/components/ui/switch';
import { Term } from '@/components/ui/term';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { SettingsGroup, SettingsPageHeader, SettingsRow } from '@/components/settings/SettingsForm';
import { formatUTC, formatUTCCompact } from '@/lib/date-utils';
import { cn } from '@/lib/utils';
import { EtchProposalSheet, ProposalStatusBadge } from './EtchProposalSheet';

const DEFAULT_MIGRATE_SURFACES: EtchMigrateSurface[] = [
  'detection_rule',
  'hunt',
  'dashboard',
  'saved_search',
  'report',
];

const DEFAULTS = {
  enabled: true,
  use_ai_provider: false,
  max_heals_per_day: 20,
  min_quarantine_samples: 10,
  impact_policy: 'review_required' as EtchImpactPolicy,
  pivt_auto_migrate: false,
  migrate_surfaces: DEFAULT_MIGRATE_SURFACES,
} as const;

const IMPACT_POLICY_LABELS: Record<EtchImpactPolicy, string> = {
  review_required: 'Require human review (Recommended)',
  pivt_auto_migrate: 'Auto-update & validate with pivt',
  auto_promote_notify: 'Auto-promote and notify only',
};

const IMPACT_POLICY_OPTIONS: Array<{
  value: EtchImpactPolicy;
  label: string;
  description: string;
  requiresPivt?: boolean;
}> = [
  {
    value: 'review_required',
    label: IMPACT_POLICY_LABELS.review_required,
    description:
      'Stage breaking parser field changes as review proposals. Downstream queries are analyzed and held until an admin validates and promotes.',
  },
  {
    value: 'pivt_auto_migrate',
    label: IMPACT_POLICY_LABELS.pivt_auto_migrate,
    description:
      'Automatically rewrite impacted queries on eligible surfaces. Every rewritten query is parsed, live-executed, and regression-checked before promotion — failing closed to human review if any item fails.',
    requiresPivt: true,
  },
  {
    value: 'auto_promote_notify',
    label: IMPACT_POLICY_LABELS.auto_promote_notify,
    description:
      'Promote passing parsers immediately and record impacted downstream content for follow-up without blocking ingestion.',
  },
];

const SURFACE_OPTIONS: Array<{
  id: EtchMigrateSurface;
  label: string;
  requiresHunts?: boolean;
}> = [
  { id: 'detection_rule', label: 'Detection rules' },
  { id: 'hunt', label: 'Hunts', requiresHunts: true },
  { id: 'dashboard', label: 'Dashboards' },
  { id: 'saved_search', label: 'Saved searches' },
  { id: 'report', label: 'Reports' },
];

type ProposalQueueFilter = 'pending_review' | 'auto_migrated' | 'all';

function sameSurfaceSet(a: EtchMigrateSurface[], b: EtchMigrateSurface[]): boolean {
  if (a.length !== b.length) return false;
  const setB = new Set(b);
  return a.every((s) => setB.has(s));
}

export function EtchSettings() {
  useDocumentTitle('nano/etch Auto-Heal Settings');

  const { hasPermission } = useAuth();
  const { capabilities } = useCapabilities();
  const canEdit = hasPermission('settings:system');
  const canManageProposals = hasPermission('parsers:edit');
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const baseId = useId();

  const {
    data: settings,
    isLoading,
    error,
    refetch,
  } = useQuery<EtchAutoHealSettings, Error>({
    queryKey: ['settings', 'etch-auto-heal'],
    queryFn: () => api.parsersForge.getAutoHealSettings(),
  });

  const defaultSurfaces = useMemo<EtchMigrateSurface[]>(
    () =>
      capabilities.hunts
        ? DEFAULT_MIGRATE_SURFACES
        : DEFAULT_MIGRATE_SURFACES.filter((s) => s !== 'hunt'),
    [capabilities.hunts],
  );

  const [enabled, setEnabled] = useState<boolean>(DEFAULTS.enabled);
  const [useAiProvider, setUseAiProvider] = useState<boolean>(DEFAULTS.use_ai_provider);
  const [maxHealsPerDay, setMaxHealsPerDay] = useState<number>(DEFAULTS.max_heals_per_day);
  const [minQuarantineSamples, setMinQuarantineSamples] = useState<number>(
    DEFAULTS.min_quarantine_samples,
  );
  const [impactPolicy, setImpactPolicy] = useState<EtchImpactPolicy>(DEFAULTS.impact_policy);
  const [pivtAutoMigrate, setPivtAutoMigrate] = useState<boolean>(DEFAULTS.pivt_auto_migrate);
  const [migrateSurfaces, setMigrateSurfaces] = useState<EtchMigrateSurface[]>(defaultSurfaces);

  const [queueFilter, setQueueFilter] = useState<ProposalQueueFilter>('pending_review');
  const [selectedProposalId, setSelectedProposalId] = useState<string | null>(null);

  useEffect(() => {
    if (settings) {
      const nextPolicy = settings.impact_policy ?? DEFAULTS.impact_policy;
      setEnabled(settings.enabled);
      setUseAiProvider(settings.use_ai_provider);
      setMaxHealsPerDay(settings.max_heals_per_day);
      setMinQuarantineSamples(settings.min_quarantine_samples);
      setImpactPolicy(nextPolicy);
      setPivtAutoMigrate(settings.pivt_auto_migrate ?? nextPolicy === 'pivt_auto_migrate');
      setMigrateSurfaces(
        settings.migrate_surfaces ? [...settings.migrate_surfaces] : [...defaultSurfaces],
      );
    }
  }, [settings, defaultSurfaces]);

  const queueStatusParam =
    queueFilter === 'pending_review'
      ? 'pending_review'
      : queueFilter === 'auto_migrated'
        ? 'promoted_pivt_auto'
        : undefined;

  const {
    data: proposalsData,
    isLoading: proposalsLoading,
    isFetching: proposalsFetching,
    error: proposalsError,
    refetch: refetchProposals,
  } = useQuery<EtchProposalListResponse, Error>({
    queryKey: ['parsers-forge', 'proposals', queueFilter],
    queryFn: () =>
      api.parsersForge.listProposals({
        ...(queueStatusParam ? { status: queueStatusParam } : {}),
        limit: 50,
      }),
    enabled: Boolean(settings),
  });

  const {
    data: proposalDetail,
    isLoading: proposalDetailLoading,
    error: proposalDetailError,
    refetch: refetchProposalDetail,
  } = useQuery<EtchProposalDetailResponse, Error>({
    queryKey: ['parsers-forge', 'proposal', selectedProposalId],
    queryFn: () => api.parsersForge.getProposal(selectedProposalId!),
    enabled: selectedProposalId !== null,
  });

  const selectedListProposal = useMemo(
    () =>
      selectedProposalId
        ? (proposalsData?.proposals.find((p) => p.id === selectedProposalId) ?? null)
        : null,
    [proposalsData?.proposals, selectedProposalId],
  );

  const inspectedProposal = proposalDetail?.proposal ?? selectedListProposal;
  const inspectedItems = proposalDetail?.items ?? [];

  const saveMutation = useMutation<EtchAutoHealSettings, Error, UpdateEtchAutoHealSettingsRequest>({
    mutationFn: (req) => api.parsersForge.updateAutoHealSettings(req),
    onSuccess: (updated) => {
      queryClient.setQueryData(['settings', 'etch-auto-heal'], updated);
      void queryClient.invalidateQueries({ queryKey: ['parsers-forge', 'status'] });
      toast({
        title: 'Settings saved',
        description: updated.effective_enabled
          ? 'nano/etch automatic parser healing is active.'
          : 'nano/etch automatic parser healing is disabled.',
      });
    },
    onError: (err) => {
      toast({
        title: 'Failed to save settings',
        description: err.message || 'Could not update nano/etch auto-heal settings.',
        variant: 'destructive',
      });
    },
  });

  const baselineImpactPolicy: EtchImpactPolicy = settings?.impact_policy ?? DEFAULTS.impact_policy;
  const baselinePivtAutoMigrate =
    settings?.pivt_auto_migrate ?? baselineImpactPolicy === 'pivt_auto_migrate';
  const baselineMigrateSurfaces: EtchMigrateSurface[] =
    settings?.migrate_surfaces ?? defaultSurfaces;

  const hasChanges =
    settings != null &&
    (enabled !== settings.enabled ||
      useAiProvider !== settings.use_ai_provider ||
      maxHealsPerDay !== settings.max_heals_per_day ||
      minQuarantineSamples !== settings.min_quarantine_samples ||
      impactPolicy !== baselineImpactPolicy ||
      pivtAutoMigrate !== baselinePivtAutoMigrate ||
      !sameSurfaceSet(migrateSurfaces, baselineMigrateSurfaces));

  const envLockedOff = settings?.env_override === 'disabled_by_env';
  const ingestConfigured = settings?.ingest_configured !== false;
  const pivtAvailable = Boolean(settings?.pivt_available && capabilities.melod);
  const pivtUnavailableReason =
    settings?.pivt_unavailable_reason ||
    (!capabilities.melod
      ? 'pivt AI is not enabled in this deployment.'
      : 'Configure a pivt AI provider to enable automatic query migration.');

  const pendingReviewCount =
    proposalsData?.pending_review_count ?? settings?.pending_review_count ?? 0;

  const visibleSurfaceOptions = useMemo(
    () => SURFACE_OPTIONS.filter((opt) => !opt.requiresHunts || Boolean(capabilities.hunts)),
    [capabilities.hunts],
  );

  const showSurfaceCheckboxes = impactPolicy === 'pivt_auto_migrate' || pivtAutoMigrate;

  const handleSelectPolicy = (next: EtchImpactPolicy) => {
    setImpactPolicy(next);
    setPivtAutoMigrate(next === 'pivt_auto_migrate');
  };

  const handleToggleSurface = (surface: EtchMigrateSurface, checked: boolean) => {
    setMigrateSurfaces((prev) => {
      if (checked) {
        return prev.includes(surface) ? prev : [...prev, surface];
      }
      return prev.filter((s) => s !== surface);
    });
  };

  const handleSave = () => {
    const allowedSurfaces = capabilities.hunts
      ? migrateSurfaces
      : migrateSurfaces.filter((s) => s !== 'hunt');
    saveMutation.mutate({
      enabled,
      use_ai_provider: useAiProvider,
      max_heals_per_day: maxHealsPerDay,
      min_quarantine_samples: minQuarantineSamples,
      impact_policy: impactPolicy,
      pivt_auto_migrate: pivtAutoMigrate,
      migrate_surfaces: allowedSurfaces,
    });
  };

  const handleReset = () => {
    setEnabled(DEFAULTS.enabled);
    setUseAiProvider(DEFAULTS.use_ai_provider);
    setMaxHealsPerDay(DEFAULTS.max_heals_per_day);
    setMinQuarantineSamples(DEFAULTS.min_quarantine_samples);
    setImpactPolicy(DEFAULTS.impact_policy);
    setPivtAutoMigrate(DEFAULTS.pivt_auto_migrate);
    setMigrateSurfaces([...defaultSurfaces]);
  };

  usePivtPage({
    icon: 'Bolt',
    getContext: () => ({
      pageKey: 'settings',
      title: 'nano/etch Auto-Heal Settings',
      ...(inspectedProposal
        ? {
            entity: {
              kind: 'etch_proposal',
              id: inspectedProposal.id,
              name: inspectedProposal.parser_name,
            },
          }
        : {}),
      facts: [
        { label: 'status', value: envLockedOff ? 'locked off by env' : enabled ? 'enabled' : 'disabled' },
        { label: 'daily budget', value: `${maxHealsPerDay} heals/day · min ${minQuarantineSamples} samples` },
        { label: 'impact policy', value: IMPACT_POLICY_LABELS[impactPolicy] },
        { label: 'pending reviews', value: String(pendingReviewCount) },
        ...(inspectedProposal
          ? [
              {
                label: 'inspecting',
                value: `${inspectedProposal.parser_name} (${inspectedProposal.status})`,
              },
            ]
          : []),
      ],
      data: {
        enabled,
        effective_enabled: settings?.effective_enabled ?? null,
        use_ai_provider: useAiProvider,
        max_heals_per_day: maxHealsPerDay,
        min_quarantine_samples: minQuarantineSamples,
        env_locked_off: envLockedOff,
        ingest_configured: ingestConfigured,
        impact_policy: impactPolicy,
        pivt_auto_migrate: pivtAutoMigrate,
        migrate_surfaces: migrateSurfaces,
        pivt_available: pivtAvailable,
        pending_review_count: pendingReviewCount,
        ...(inspectedProposal
          ? {
              inspected_proposal: {
                id: inspectedProposal.id,
                parser_name: inspectedProposal.parser_name,
                log_source: inspectedProposal.source_type,
                status: inspectedProposal.status,
                trigger_kind: inspectedProposal.trigger_kind,
                prior_revision: inspectedProposal.prior_revision,
                promoted_revision: inspectedProposal.promoted_revision,
                diff_counts: {
                  added: inspectedProposal.field_diff.added_fields.length,
                  removed: inspectedProposal.field_diff.removed_fields.length,
                  moved: inspectedProposal.field_diff.moved_fields.length,
                  type_changes: inspectedProposal.field_diff.type_changes.length,
                  class_changes: inspectedProposal.field_diff.class_uid_changes.length,
                  samples_compared: inspectedProposal.field_diff.samples_compared,
                },
                breaking_count: inspectedProposal.breaking_count,
                beneficial_count: inspectedProposal.beneficial_count,
                pivt_summary: inspectedProposal.pivt_summary,
                breaking_and_failed_items: inspectedItems
                  .filter(
                    (item) =>
                      item.impact_severity === 'breaking' ||
                      item.validation_status === 'failed' ||
                      item.apply_status === 'failed',
                  )
                  .slice(0, 15)
                  .map((item) => ({
                    object_type: item.object_type,
                    object_name: item.object_name,
                    impact_severity: item.impact_severity,
                    validation_status: item.validation_status,
                    apply_status: item.apply_status,
                    affected_fields: item.affected_fields.slice(0, 10),
                    errors: [
                      ...(item.validation_report?.errors ?? []),
                      ...(item.apply_error ? [item.apply_error] : []),
                    ].slice(0, 5),
                  })),
              },
            }
          : {}),
      },
    }),
    suggestions: inspectedProposal
      ? [
          'Why did validation fail for these breaking items?',
          'Summarize the field diff and downstream impact for this proposal',
        ]
      : [
          'How does nano/etch impact policy protect detection rules?',
          'When does pivt auto-migrate queries vs require human review?',
        ],
  });

  if (isLoading && !settings) {
    return (
      <div className="flex items-center justify-center py-12">
        <LoadingIcon className="w-5 h-5 text-muted-foreground" />
      </div>
    );
  }

  if (error) {
    return (
      <div className="px-6 py-5">
        <div className="rounded-md border border-red-500/30 bg-red-500/10 px-4 py-4 flex items-start gap-2.5">
          <AlertTriangle className="w-4 h-4 text-red-600 dark:text-red-400 mt-0.5 shrink-0" />
          <div className="flex-1 min-w-0">
            <div className="text-[12.5px] font-medium text-red-700 dark:text-red-400">
              Failed to load nano/etch settings
            </div>
            <div className="text-[11px] text-muted-foreground mt-0.5">{error.message}</div>
            <Button
              onClick={() => void refetch()}
              variant="outline"
              size="sm"
              className="h-7 text-[11.5px] px-2.5 mt-2 border-red-500/30 text-red-700 dark:text-red-400"
            >
              Try again
            </Button>
          </div>
        </div>
      </div>
    );
  }

  const maxPerDayId = `${baseId}-max-per-day`;
  const minSamplesId = `${baseId}-min-samples`;
  const policyGroupName = `${baseId}-impact-policy`;
  const proposals = proposalsData?.proposals ?? [];

  return (
    <div className="px-6 py-5 space-y-7 max-w-5xl">
      <SettingsPageHeader
        title="nano/etch Auto-Heal"
        description="Automatically synthesize OCSF 1.10.0 parsers for quarantined unknown sources and repair parsers when live schema drift or Base Event fallbacks spike."
      />

      {envLockedOff && (
        <div
          role="status"
          data-testid="etch-env-override-banner"
          className="rounded-md border border-amber-500/35 bg-amber-500/10 px-3.5 py-2.5 flex items-start gap-2.5 text-[12px]"
        >
          <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400 mt-0.5 shrink-0" />
          <div className="text-foreground/90">
            Locked off by environment variable{' '}
            <code className="font-mono text-[11px]">NANO_ETCH_AUTO_HEAL_ENABLED=false</code>.
            Remove or change that setting in <code className="font-mono text-[11px]">.env</code> and
            restart <code className="font-mono text-[11px]">nano-jobs</code> to re-enable.
          </div>
        </div>
      )}

      {!ingestConfigured && (
        <div
          role="status"
          data-testid="etch-no-ingest-banner"
          className="rounded-md border border-amber-500/35 bg-amber-500/10 px-3.5 py-2.5 flex items-start gap-2.5 text-[12px]"
        >
          <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400 mt-0.5 shrink-0" />
          <div className="text-foreground/90">
            No <code className="font-mono text-[11px]">nano/spool</code> ingest node is configured (
            <code className="font-mono text-[11px]">NANO_OCSF_INGEST_URL</code> is unset). Settings
            below are saved in PostgreSQL, but background drift/quarantine scans are skipped until a{' '}
            <code className="font-mono text-[11px]">nano/spool</code>{' '}
            <Term id="ingest-endpoint">ingest endpoint</Term> is attached.
          </div>
        </div>
      )}

      <SettingsGroup title="Autonomous parser healing">
        <div className="flex flex-col">
          <SettingsRow
            label="Enable nano/etch auto-heal"
            hint="On by default. Runs on the jobs leader after parser reconciliation: every synthesized or repaired parser must pass all 5 OCSF 1.10.0 validation gates and golden-sample regression checks before hot-swapping, and is saved as a reversible revision in PostgreSQL."
          >
            <Switch
              aria-label="Enable nano/etch auto-heal"
              data-testid="etch-auto-heal-toggle"
              checked={envLockedOff ? false : enabled}
              disabled={!canEdit || envLockedOff}
              onCheckedChange={setEnabled}
            />
          </SettingsRow>

          <SettingsRow
            label="Use configured AI provider for background auto-heal"
            hint="Off by default: background auto-heal uses nano's deterministic offline synthesizer ($0 API cost, air-gap safe). Turn on to allow background auto-heal to call your configured AI provider."
          >
            <Switch
              aria-label="Use configured AI provider for background auto-heal"
              data-testid="etch-use-ai-toggle"
              checked={useAiProvider}
              disabled={!canEdit || envLockedOff || !enabled}
              onCheckedChange={setUseAiProvider}
            />
          </SettingsRow>
        </div>
      </SettingsGroup>

      <SettingsGroup title="Safety guardrails">
        <div className="flex flex-col">
          <SettingsRow
            label="Max auto-heals per day"
            hint="Cluster-wide daily cap across drift repairs and quarantine syntheses (1–200). Each parser also enforces a 1-hour promotion cooldown and never re-enables a parser you manually disabled."
            htmlFor={maxPerDayId}
          >
            <NumberInput
              id={maxPerDayId}
              data-testid="etch-max-per-day-input"
              min={1}
              max={200}
              value={maxHealsPerDay}
              disabled={!canEdit || envLockedOff || !enabled}
              onChange={(val) => setMaxHealsPerDay(Math.min(200, Math.max(1, val)))}
              className="w-28"
            />
          </SettingsRow>

          <SettingsRow
            label="Minimum quarantined events"
            hint="Minimum quarantined events required for a named unknown log source (metadata.log_source, with at least 3 distinct samples) before auto-forging a parser (1–10,000)."
            htmlFor={minSamplesId}
          >
            <NumberInput
              id={minSamplesId}
              data-testid="etch-min-samples-input"
              min={1}
              max={10000}
              value={minQuarantineSamples}
              disabled={!canEdit || envLockedOff || !enabled}
              onChange={(val) => setMinQuarantineSamples(Math.min(10000, Math.max(1, val)))}
              className="w-28"
            />
          </SettingsRow>
        </div>
      </SettingsGroup>

      <SettingsGroup
        title="Change Impact & pivt Auto-Migration"
        description="Control what happens when automatic nano/etch drift repairs remove, rename, or re-type an OCSF field referenced by detections, hunts, dashboards, saved searches, or reports."
        testId="etch-impact-policy-group"
      >
        <div className="flex flex-col">
          <div className="border-b border-border/60 py-3 space-y-2.5">
            <div>
              <div className="text-[12.5px] font-medium text-foreground">
                Breaking Change Policy
              </div>
              <div className="mt-0.5 text-[11px] text-muted-foreground">
                Applies to automatic nano/etch drift repairs with breaking downstream field impact
                (manual promote and repair are unaffected).
              </div>
            </div>

            <RadioGroup
              name={policyGroupName}
              aria-label="Breaking Change Policy"
              value={impactPolicy}
              onValueChange={(next) => {
                const policy = next as EtchImpactPolicy;
                if (policy === 'pivt_auto_migrate' && !pivtAvailable) return;
                handleSelectPolicy(policy);
              }}
              disabled={!canEdit || envLockedOff || !enabled}
              className="grid grid-cols-1 gap-2"
            >
              {IMPACT_POLICY_OPTIONS.map((option) => {
                const optionBlockedByPivt = Boolean(option.requiresPivt && !pivtAvailable);
                const optionDisabled =
                  !canEdit || envLockedOff || !enabled || optionBlockedByPivt;
                const isSelected = impactPolicy === option.value;
                const radioId = `${baseId}-policy-${option.value}`;

                return (
                  <label
                    key={option.value}
                    htmlFor={radioId}
                    data-testid={`etch-policy-option-${option.value}`}
                    className={cn(
                      'flex items-start gap-2.5 rounded border px-3 py-2.5 transition-colors',
                      isSelected
                        ? 'border-primary/70 bg-primary/5'
                        : 'border-border bg-card/40 hover:bg-accent/30',
                      optionDisabled ? 'opacity-65 cursor-not-allowed' : 'cursor-pointer',
                    )}
                  >
                    <RadioGroupItem
                      id={radioId}
                      value={option.value}
                      data-testid={`etch-policy-radio-${option.value}`}
                      disabled={optionDisabled}
                      className="mt-0.5"
                    />
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-[12.5px] font-medium text-foreground">
                          {option.label}
                        </span>
                        {option.requiresPivt && (
                          <span
                            data-testid="etch-pivt-policy-status"
                            className={cn(
                              'inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px]',
                              pivtAvailable
                                ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400'
                                : 'border-amber-500/35 bg-amber-500/10 text-amber-700 dark:text-amber-400',
                            )}
                          >
                            <ShieldCheck className="w-2.5 h-2.5 shrink-0" />
                            {pivtAvailable ? 'pivt ready' : 'Unavailable'}
                          </span>
                        )}
                      </div>
                      <p className="mt-0.5 text-[11px] text-muted-foreground leading-relaxed">
                        {option.description}
                      </p>
                      {optionBlockedByPivt && (
                        <p
                          data-testid="etch-pivt-unavailable-reason"
                          className="mt-1 font-mono text-[10.5px] text-amber-700 dark:text-amber-400"
                        >
                          {pivtUnavailableReason}
                        </p>
                      )}
                    </div>
                  </label>
                );
              })}
            </RadioGroup>
          </div>

          {showSurfaceCheckboxes && (
            <SettingsRow
              label="Eligible Surfaces for Auto-Migration"
              hint="Choose which content surfaces pivt may automatically rewrite and validate. Unchecked surfaces fail closed to manual review."
              testId="etch-migrate-surfaces-row"
            >
              <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
                {visibleSurfaceOptions.map((surface) => {
                  const checked = migrateSurfaces.includes(surface.id);
                  const checkboxId = `${baseId}-surface-${surface.id}`;
                  return (
                    <label
                      key={surface.id}
                      htmlFor={checkboxId}
                      className={cn(
                        'inline-flex items-center gap-1.5 text-[12px] text-foreground select-none',
                        !canEdit || envLockedOff || !enabled
                          ? 'opacity-60 cursor-not-allowed'
                          : 'cursor-pointer',
                      )}
                    >
                      <Checkbox
                        id={checkboxId}
                        data-testid={`etch-surface-checkbox-${surface.id}`}
                        checked={checked}
                        disabled={!canEdit || envLockedOff || !enabled}
                        onCheckedChange={(val) => handleToggleSurface(surface.id, val === true)}
                      />
                      <span>{surface.label}</span>
                    </label>
                  );
                })}
              </div>
            </SettingsRow>
          )}
        </div>
      </SettingsGroup>

      {settings && (
        <SettingsGroup title="Live status">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 py-2 text-[12px]">
            <div className="rounded border border-border bg-card/40 px-3 py-2">
              <div className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
                State
              </div>
              <div
                data-testid="etch-effective-state"
                className={`mt-0.5 font-mono text-[13px] font-semibold ${
                  settings.effective_enabled && ingestConfigured
                    ? 'text-emerald-600 dark:text-emerald-400'
                    : settings.effective_enabled
                      ? 'text-amber-600 dark:text-amber-400'
                      : 'text-muted-foreground'
                }`}
              >
                {!settings.effective_enabled
                  ? 'Disabled'
                  : ingestConfigured
                    ? 'Active'
                    : 'Inactive (no nano/spool ingest)'}
              </div>
            </div>
            <div className="rounded border border-border bg-card/40 px-3 py-2">
              <div className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
                Heals today (UTC)
              </div>
              <div className="mt-0.5 font-mono text-[13px] font-semibold tabular-nums text-foreground">
                {settings.heals_today} / {settings.max_heals_per_day}
              </div>
            </div>
            <div className="rounded border border-border bg-card/40 px-3 py-2">
              <div className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
                Last scan (UTC)
              </div>
              <div
                data-testid="etch-last-cycle-at"
                className="mt-0.5 font-mono text-[11.5px] text-foreground truncate"
              >
                {settings.last_cycle_at ? formatUTC(settings.last_cycle_at) : 'Pending first cycle'}
              </div>
            </div>
          </div>
          {settings.last_action && (
            <div className="text-[11.5px] text-muted-foreground pb-2 flex items-center gap-1.5">
              <Wrench className="w-3.5 h-3.5 text-primary shrink-0" />
              <span>Last action: {settings.last_action}</span>
            </div>
          )}
          <div className="pt-1 pb-2">
            <Link
              to="/ingestion/log-sources"
              className="inline-flex items-center gap-1 text-[12px] text-primary hover:underline"
            >
              Review forged parsers, drift telemetry, and revision rollbacks
              <ExternalLink className="w-3 h-3" />
            </Link>
          </div>
        </SettingsGroup>
      )}

      {canEdit && (
        <div className="flex items-center gap-2 pt-2 border-t border-border">
          <Button
            type="button"
            size="sm"
            data-testid="etch-save-button"
            disabled={!hasChanges || saveMutation.isPending || envLockedOff}
            onClick={handleSave}
          >
            <Save className="w-3.5 h-3.5 mr-1.5" />
            {saveMutation.isPending ? 'Saving…' : 'Save changes'}
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={saveMutation.isPending || envLockedOff}
            onClick={handleReset}
          >
            <RotateCcw className="w-3.5 h-3.5 mr-1.5" />
            Reset defaults
          </Button>
        </div>
      )}

      <SettingsGroup
        title="Parser Change Proposals & Impact Queue"
        description="Inspect field-level parser diffs, validate downstream nPL query migrations, promote approved changes, or roll back promoted revisions."
        testId="etch-proposals-queue-group"
        actions={
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={proposalsFetching}
            onClick={() => void refetchProposals()}
            className="h-7 px-2.5 text-[11px]"
          >
            <RefreshCw className={cn('w-3 h-3 mr-1.5', proposalsFetching && 'animate-spin')} />
            Refresh
          </Button>
        }
      >
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Proposal filters">
            {(
              [
                { key: 'pending_review', label: 'Pending review', badge: pendingReviewCount },
                { key: 'auto_migrated', label: 'Auto-migrated' },
                { key: 'all', label: 'All history' },
              ] as const
            ).map((tab) => {
              const active = queueFilter === tab.key;
              return (
                <button
                  key={tab.key}
                  type="button"
                  data-testid={`etch-proposals-filter-${tab.key}`}
                  aria-pressed={active}
                  onClick={() => setQueueFilter(tab.key)}
                  className={cn(
                    'inline-flex items-center gap-1.5 rounded border px-2.5 py-1 text-[11.5px] font-medium transition-colors',
                    active
                      ? 'border-primary/70 bg-primary/10 text-foreground'
                      : 'border-border bg-card/40 text-muted-foreground hover:bg-accent/40 hover:text-foreground',
                  )}
                >
                  <span>{tab.label}</span>
                  {'badge' in tab && (
                    <span
                      data-testid="etch-pending-review-count"
                      className={cn(
                        'rounded px-1 py-0.25 font-mono text-[10px] tabular-nums',
                        tab.badge > 0
                          ? 'bg-amber-500/20 text-amber-800 dark:text-amber-300'
                          : 'bg-muted text-muted-foreground',
                      )}
                    >
                      {tab.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </div>

          {proposalsLoading ? (
            <div className="flex items-center justify-center gap-2 rounded border border-border bg-card/30 py-8 text-[11.5px] text-muted-foreground">
              <LoadingIcon className="w-4 h-4" />
              <span>Loading parser change proposals…</span>
            </div>
          ) : proposalsError ? (
            <div className="rounded border border-red-500/30 bg-red-500/10 px-3.5 py-3 flex items-center justify-between gap-2 text-[11.5px]">
              <div className="flex items-center gap-2 text-red-700 dark:text-red-400">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>Failed to load proposals: {proposalsError.message}</span>
              </div>
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() => void refetchProposals()}
                className="h-7 text-[11px]"
              >
                Retry
              </Button>
            </div>
          ) : proposals.length === 0 ? (
            <div
              data-testid="etch-proposals-empty"
              className="rounded border border-border bg-card/30 px-4 py-6 text-center text-[11.5px] text-muted-foreground"
            >
              {queueFilter === 'pending_review'
                ? 'No parser change proposals awaiting review.'
                : queueFilter === 'auto_migrated'
                  ? 'No auto-migrated parser changes recorded yet.'
                  : 'No parser change proposals recorded yet.'}
            </div>
          ) : (
            <div className="overflow-x-auto rounded border border-border bg-card/30">
              <table className="w-full border-collapse text-left text-[12px]">
                <thead>
                  <tr className="border-b border-border bg-card/60 font-mono text-[10px] uppercase tracking-[0.08em] text-muted-foreground">
                    <th className="px-3 py-2 font-medium">Parser / Log source</th>
                    <th className="px-2.5 py-2 font-medium">Trigger</th>
                    <th className="px-2.5 py-2 font-medium">Field diff</th>
                    <th className="px-2.5 py-2 font-medium">Impacted</th>
                    <th className="px-2.5 py-2 font-medium">Status</th>
                    <th className="px-2.5 py-2 font-medium">Updated (UTC)</th>
                    <th className="px-3 py-2 font-medium text-right">
                      <span className="sr-only">Action</span>
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/60">
                  {proposals.map((proposal) => {
                    const diff = proposal.field_diff;
                    return (
                      <tr
                        key={proposal.id}
                        data-testid={`etch-proposal-row-${proposal.id}`}
                        onClick={() => setSelectedProposalId(proposal.id)}
                        className="cursor-pointer transition-colors hover:bg-accent/35"
                      >
                        <td className="px-3 py-2 align-middle">
                          <div className="font-mono text-[12px] font-medium text-foreground">
                            {proposal.parser_name}
                          </div>
                          <div className="font-mono text-[10.5px] text-muted-foreground">
                            {proposal.source_type}
                          </div>
                        </td>
                        <td className="px-2.5 py-2 align-middle font-mono text-[11px] text-muted-foreground whitespace-nowrap">
                          {formatEtchProposalTrigger(proposal.trigger_kind)}
                        </td>
                        <td className="px-2.5 py-2 align-middle font-mono text-[11px] whitespace-nowrap">
                          <span
                            className={
                              diff.added_fields.length > 0
                                ? 'text-emerald-600 dark:text-emerald-400'
                                : 'text-muted-foreground'
                            }
                          >
                            +{diff.added_fields.length}
                          </span>
                          <span className="text-muted-foreground/60 mx-1">/</span>
                          <span
                            className={
                              diff.removed_fields.length > 0
                                ? 'text-red-600 dark:text-red-400'
                                : 'text-muted-foreground'
                            }
                          >
                            -{diff.removed_fields.length}
                          </span>
                          <span className="text-muted-foreground/60 mx-1">/</span>
                          <span
                            className={
                              diff.moved_fields.length > 0
                                ? 'text-amber-600 dark:text-amber-400'
                                : 'text-muted-foreground'
                            }
                          >
                            {diff.moved_fields.length} moved
                          </span>
                        </td>
                        <td className="px-2.5 py-2 align-middle font-mono text-[11px] whitespace-nowrap">
                          <span
                            className={
                              proposal.breaking_count > 0
                                ? 'text-red-600 dark:text-red-400 font-medium'
                                : 'text-muted-foreground'
                            }
                          >
                            {proposal.breaking_count} breaking
                          </span>
                          <span className="text-muted-foreground/60 mx-1">·</span>
                          <span
                            className={
                              proposal.beneficial_count > 0
                                ? 'text-emerald-600 dark:text-emerald-400'
                                : 'text-muted-foreground'
                            }
                          >
                            {proposal.beneficial_count} unblocked
                          </span>
                        </td>
                        <td className="px-2.5 py-2 align-middle">
                          <ProposalStatusBadge status={proposal.status} />
                        </td>
                        <td className="px-2.5 py-2 align-middle font-mono text-[10.5px] text-muted-foreground whitespace-nowrap">
                          {formatUTCCompact(proposal.updated_at || proposal.created_at)}
                        </td>
                        <td className="px-3 py-2 align-middle text-right">
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            data-testid={`etch-inspect-proposal-${proposal.id}`}
                            onClick={(e) => {
                              e.stopPropagation();
                              setSelectedProposalId(proposal.id);
                            }}
                            className="h-6 px-2 text-[11px]"
                          >
                            <Eye className="w-3 h-3 mr-1" />
                            Inspect
                          </Button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </SettingsGroup>

      <EtchProposalSheet
        open={selectedProposalId !== null}
        onOpenChange={(open) => {
          if (!open) setSelectedProposalId(null);
        }}
        proposal={inspectedProposal}
        items={inspectedItems}
        isLoading={proposalDetailLoading}
        error={proposalDetailError}
        onRetry={() => void refetchProposalDetail()}
        canManageProposals={canManageProposals}
        pivtCanRun={pivtAvailable}
      />
    </div>
  );
}

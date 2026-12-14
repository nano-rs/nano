// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useId, useState } from 'react';
import { Link } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, ExternalLink, RotateCcw, Save, Wrench } from 'lucide-react';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useAuth } from '@/contexts/AuthContext';
import { usePivtPage } from '@/contexts/pivt-page';
import { useToast } from '@/hooks/use-toast';
import { api } from '@/lib/api';
import type { EtchAutoHealSettings, UpdateEtchAutoHealSettingsRequest } from '@/lib/api/parsers-forge';
import { Button } from '@/components/ui/button';
import { NumberInput } from '@/components/ui/number-input';
import { Switch } from '@/components/ui/switch';
import { Term } from '@/components/ui/term';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { SettingsGroup, SettingsPageHeader, SettingsRow } from '@/components/settings/SettingsForm';
import { formatUTC } from '@/lib/date-utils';

const DEFAULTS = {
  enabled: true,
  use_ai_provider: false,
  max_heals_per_day: 20,
  min_quarantine_samples: 10,
} as const;

export function EtchSettings() {
  useDocumentTitle('nano/etch Auto-Heal Settings');

  const { hasPermission } = useAuth();
  const canEdit = hasPermission('settings:system');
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

  const [enabled, setEnabled] = useState<boolean>(DEFAULTS.enabled);
  const [useAiProvider, setUseAiProvider] = useState<boolean>(DEFAULTS.use_ai_provider);
  const [maxHealsPerDay, setMaxHealsPerDay] = useState<number>(DEFAULTS.max_heals_per_day);
  const [minQuarantineSamples, setMinQuarantineSamples] = useState<number>(DEFAULTS.min_quarantine_samples);

  useEffect(() => {
    if (settings) {
      setEnabled(settings.enabled);
      setUseAiProvider(settings.use_ai_provider);
      setMaxHealsPerDay(settings.max_heals_per_day);
      setMinQuarantineSamples(settings.min_quarantine_samples);
    }
  }, [settings]);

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

  const hasChanges =
    settings != null &&
    (enabled !== settings.enabled ||
      useAiProvider !== settings.use_ai_provider ||
      maxHealsPerDay !== settings.max_heals_per_day ||
      minQuarantineSamples !== settings.min_quarantine_samples);

  const envLockedOff = settings?.env_override === 'disabled_by_env';
  const ingestConfigured = settings?.ingest_configured !== false;

  const handleSave = () => {
    saveMutation.mutate({
      enabled,
      use_ai_provider: useAiProvider,
      max_heals_per_day: maxHealsPerDay,
      min_quarantine_samples: minQuarantineSamples,
    });
  };

  const handleReset = () => {
    setEnabled(DEFAULTS.enabled);
    setUseAiProvider(DEFAULTS.use_ai_provider);
    setMaxHealsPerDay(DEFAULTS.max_heals_per_day);
    setMinQuarantineSamples(DEFAULTS.min_quarantine_samples);
  };

  usePivtPage({
    icon: 'Bolt',
    getContext: () => ({
      pageKey: 'settings',
      title: 'nano/etch Auto-Heal Settings',
      facts: [
        { label: 'status', value: envLockedOff ? 'locked off by env' : enabled ? 'enabled' : 'disabled' },
        { label: 'daily budget', value: `${maxHealsPerDay} heals/day · min ${minQuarantineSamples} samples` },
      ],
      data: {
        enabled,
        effective_enabled: settings?.effective_enabled ?? null,
        use_ai_provider: useAiProvider,
        max_heals_per_day: maxHealsPerDay,
        min_quarantine_samples: minQuarantineSamples,
        env_locked_off: envLockedOff,
        ingest_configured: ingestConfigured,
      },
    }),
    suggestions: ['How does nano/etch auto-heal quarantined parsers?', 'What happens when the daily heal limit is reached?'],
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
            <div className="text-[12.5px] font-medium text-red-700 dark:text-red-400">Failed to load nano/etch settings</div>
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

  return (
    <div className="px-6 py-5 space-y-7 max-w-3xl">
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
            Locked off by environment variable <code className="font-mono text-[11px]">NANO_ETCH_AUTO_HEAL_ENABLED=false</code>.
            Remove or change that setting in <code className="font-mono text-[11px]">.env</code> and restart <code className="font-mono text-[11px]">nano-jobs</code> to re-enable.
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
            below are saved in PostgreSQL, but background drift/quarantine scans are skipped until
            a <code className="font-mono text-[11px]">nano/spool</code> <Term id="ingest-endpoint">ingest endpoint</Term> is attached.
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

      {settings && (
        <SettingsGroup title="Live status">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 py-2 text-[12px]">
            <div className="rounded border border-border bg-card/40 px-3 py-2">
              <div className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">State</div>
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
                    : 'Inactive (no nanostore ingest)'}
              </div>
            </div>
            <div className="rounded border border-border bg-card/40 px-3 py-2">
              <div className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">Heals today (UTC)</div>
              <div className="mt-0.5 font-mono text-[13px] font-semibold tabular-nums text-foreground">
                {settings.heals_today} / {settings.max_heals_per_day}
              </div>
            </div>
            <div className="rounded border border-border bg-card/40 px-3 py-2">
              <div className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">Last scan (UTC)</div>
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
    </div>
  );
}
